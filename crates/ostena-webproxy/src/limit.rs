//! The largest file a session may send or fetch (ADR-0030, amendment on the
//! size of the files).
//!
//! **Sent.** Every request body counts whole, whatever its type: the size of
//! a multipart form is that of its files and of their envelope. A part of a
//! larger file (`Content-Range`) and a compressed body are refused.
//!
//! **Fetched.** Counts a response that is a file to save, or of a type a
//! page is not made of ([`is_file`]). The application is asked not to
//! compress; a compressed file, or a part that goes past the limit, is
//! refused.
//!
//! A size known in advance refuses before the first byte. Otherwise the
//! frame that would pass the limit is not relayed, and the message is cut
//! short: neither side can take it for a whole one.
//!
//! What this does not see: a file an application splits itself into several
//! requests, sends over a WebSocket, or shows as a page.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, SizeHint};
use hyper::header::{self, HeaderMap, HeaderValue};

use crate::error::{Code, Denial};
use crate::upstream::BoxError;

type Boxed = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;

/// The refusal of a file above `limit` bytes.
pub(crate) fn too_large(limit: u64) -> Denial {
    Denial::new(
        Code::FileTooLarge,
        format!(
            "fichier au-delà de la taille maximale du droit ({} Mio au plus)",
            limit >> 20
        ),
    )
}

fn unmeasured(what: &str) -> Denial {
    Denial::new(
        Code::FileTooLarge,
        format!("{what} : taille du fichier non mesurable, sous une taille maximale"),
    )
}

/// How long, and how much of, a refused body is still read.
const DISCARD_TIME: Duration = Duration::from_secs(10);
const DISCARD_BYTES: u64 = 64 << 20;

/// Reads `body` and keeps nothing of it, within [`DISCARD_TIME`] and
/// [`DISCARD_BYTES`]. A body dropped at once closes the stream under a
/// sender still writing, which then sees a broken connection and not the
/// refusal; past these bounds, that is what it gets.
pub(crate) async fn discard<B: Body<Data = Bytes>>(body: B) {
    let mut body = std::pin::pin!(body);
    let mut read = 0u64;
    let _ = tokio::time::timeout(DISCARD_TIME, async {
        while let Some(Ok(frame)) = body.frame().await {
            read += frame.data_ref().map_or(0, |d| d.len() as u64);
            if read > DISCARD_BYTES {
                break;
            }
        }
    })
    .await;
}

/// Whether the body is compressed: its size is not that of the file.
fn encoded(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|v| !v.as_bytes().trim_ascii().eq_ignore_ascii_case(b"identity"))
}

/// The size of the file that `Content-Range` tells of: its length if known,
/// and at least the end of the part. `None` if it cannot be read.
fn ranged(value: &HeaderValue) -> Option<u64> {
    let rest = value.to_str().ok()?.trim().strip_prefix("bytes ")?;
    let (range, total) = rest.trim().split_once('/')?;
    let total = match total {
        "*" => 0,
        n => n.parse().ok()?,
    };
    let end = match range {
        "*" => 0,
        r => r.split_once('-')?.1.parse::<u64>().ok()?.checked_add(1)?,
    };
    Some(end.max(total))
}

/// Checks every `Content-Range` against `limit`.
fn check_ranges(headers: &HeaderMap, limit: u64) -> Result<(), Denial> {
    for value in headers.get_all(header::CONTENT_RANGE) {
        match ranged(value) {
            Some(size) if size <= limit => {}
            Some(_) => return Err(too_large(limit)),
            None => return Err(unmeasured("Content-Range illisible")),
        }
    }
    Ok(())
}

/// Checks the head of a request whose body has `size`.
pub(crate) fn check_request(
    headers: &HeaderMap,
    size: &SizeHint,
    limit: u64,
) -> Result<(), Denial> {
    if size.lower() > limit {
        return Err(too_large(limit));
    }
    if encoded(headers) {
        return Err(unmeasured("envoi compressé"));
    }
    check_ranges(headers, limit)
}

/// Checks the head of a response whose body has `size`: whether its body
/// is to be counted.
pub(crate) fn check_response(
    headers: &HeaderMap,
    size: &SizeHint,
    limit: u64,
) -> Result<bool, Denial> {
    if !is_file(headers) {
        return Ok(false);
    }
    if size.lower() > limit {
        return Err(too_large(limit));
    }
    if encoded(headers) {
        return Err(unmeasured("fichier compressé par l'application"));
    }
    let kind = crate::rights::media_type(headers).unwrap_or_default();
    if kind == "multipart/byteranges" {
        return Err(unmeasured("plusieurs parties de fichier"));
    }
    check_ranges(headers, limit)?;
    Ok(true)
}

/// Whether a response is a file rather than a piece of a page:
/// `Content-Disposition: attachment`, or no type, or a type that browsers
/// save rather than show or run.
pub fn is_file(headers: &HeaderMap) -> bool {
    if crate::rights::is_download(headers) {
        return true;
    }
    let Some(kind) = crate::rights::media_type(headers) else {
        return true;
    };
    let Some((family, name)) = kind.split_once('/') else {
        return true;
    };
    match family {
        "text" | "image" | "font" | "audio" | "video" => false,
        "multipart" => name != "x-mixed-replace",
        "application" => {
            !(matches!(
                name,
                "javascript" | "x-javascript" | "ecmascript" | "json" | "xml" | "wasm"
            ) || name.ends_with("+json")
                || name.ends_with("+xml"))
        }
        _ => true,
    }
}

/// A body cut before the byte that would pass a limit.
pub(crate) struct Limited {
    inner: Boxed,
    limit: u64,
    left: u64,
    /// Set when the limit stopped the body.
    over: Arc<AtomicBool>,
}

impl Limited {
    pub(crate) fn new(inner: Boxed, limit: u64, over: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            limit,
            left: limit,
            over,
        }
    }
}

impl Body for Limited {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.over.load(Ordering::Relaxed) {
            return Poll::Ready(Some(Err(too_large(self.limit).into())));
        }
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
        {
            let Some(left) = self.left.checked_sub(data.len() as u64) else {
                self.over.store(true, Ordering::Relaxed);
                return Poll::Ready(Some(Err(too_large(self.limit).into())));
            };
            self.left = left;
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        !self.over.load(Ordering::Relaxed) && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use proptest::prelude::*;

    use super::*;

    const LIMIT: u64 = 1000;

    fn head(pairs: &[(&'static str, &str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| {
                (
                    header::HeaderName::from_static(k),
                    HeaderValue::from_str(v).unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn files_are_told_from_pages() {
        for page in [
            "text/html; charset=utf-8",
            "text/javascript",
            "application/JSON",
            "application/problem+json",
            "application/wasm",
            "image/svg+xml",
            "font/woff2",
            "multipart/x-mixed-replace; boundary=x",
        ] {
            assert!(!is_file(&head(&[("content-type", page)])), "{page}");
        }
        for file in [
            "application/octet-stream",
            "application/zip",
            "application/gzip",
            "application/pdf",
            "multipart/byteranges; boundary=x",
            "chemical/x-pdb",
            "nothing",
        ] {
            assert!(is_file(&head(&[("content-type", file)])), "{file}");
        }
        assert!(is_file(&HeaderMap::new()));
        assert!(is_file(&head(&[
            ("content-type", "text/html"),
            ("content-disposition", "attachment"),
        ])));
    }

    #[test]
    fn parts_of_a_larger_file_and_compressed_ones_are_refused() {
        let zip = ("content-type", "application/zip");
        let none = SizeHint::with_exact(10);
        for (range, fits) in [
            ("bytes 0-9/1000", true),
            ("bytes 990-999/*", true),
            ("bytes 0-9/1001", false),
            ("bytes 991-1000/*", false),
            ("bytes */5000", false),
            ("bytes 0-18446744073709551615/*", false),
            ("bytes 5", false),
            ("octets 0-9/10", false),
        ] {
            let h = head(&[zip, ("content-range", range)]);
            assert_eq!(check_request(&h, &none, LIMIT).is_ok(), fits, "{range}");
            assert_eq!(check_response(&h, &none, LIMIT).is_ok(), fits, "{range}");
        }
        let h = head(&[zip, ("content-encoding", "gzip")]);
        assert!(check_request(&h, &none, LIMIT).is_err());
        assert!(check_response(&h, &none, LIMIT).is_err());
        let h = head(&[zip, ("content-encoding", "Identity")]);
        assert!(check_request(&h, &none, LIMIT).is_ok());
        assert_eq!(check_response(&h, &none, LIMIT), Ok(true));
        let h = head(&[("content-type", "multipart/byteranges; boundary=x")]);
        assert!(check_response(&h, &none, LIMIT).is_err());
    }

    #[test]
    fn a_known_size_is_refused_at_once() {
        let zip = head(&[("content-type", "application/zip")]);
        let (fits, over) = (SizeHint::with_exact(LIMIT), SizeHint::with_exact(LIMIT + 1));
        assert!(check_request(&zip, &fits, LIMIT).is_ok());
        assert!(check_request(&HeaderMap::new(), &over, LIMIT).is_err());
        assert_eq!(check_response(&zip, &fits, LIMIT), Ok(true));
        assert!(check_response(&zip, &over, LIMIT).is_err());
        let page = head(&[("content-type", "text/html")]);
        assert_eq!(check_response(&page, &over, LIMIT), Ok(false));
    }

    proptest! {
        /// Whatever the frames, never a byte past the limit, and a body
        /// that is too large never ends well.
        #[test]
        fn nothing_passes_the_limit(sizes in proptest::collection::vec(0_usize..700, 0..8)) {
            let total: usize = sizes.iter().sum();
            let frames = sizes
                .into_iter()
                .map(|n| Ok::<_, BoxError>(Frame::data(Bytes::from(vec![0; n]))));
            let over = Arc::new(AtomicBool::new(false));
            let inner = Frames(frames).boxed_unsync();
            let mut body = Limited::new(inner, LIMIT, over.clone());
            let (mut passed, mut failed) = (0, false);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            for _ in 0..12 {
                match Pin::new(&mut body).poll_frame(&mut cx) {
                    Poll::Ready(Some(Ok(f))) => passed += f.data_ref().map_or(0, Bytes::len),
                    Poll::Ready(Some(Err(_))) => failed = true,
                    _ => break,
                }
            }
            prop_assert!(passed as u64 <= LIMIT);
            prop_assert_eq!(failed, total as u64 > LIMIT);
            prop_assert_eq!(over.load(Ordering::Relaxed), failed);
        }
    }

    /// The frames of an iterator, always ready.
    struct Frames<I>(I);

    impl<I: Iterator<Item = Result<Frame<Bytes>, BoxError>> + Unpin> Body for Frames<I> {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<I::Item>> {
            Poll::Ready(self.0.next())
        }
    }
}
