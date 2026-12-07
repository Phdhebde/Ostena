//! Entry points of the cargo-fuzz targets (`fuzz/`) and of the stable
//! tests that replay their corpora. Each takes arbitrary bytes from the
//! target and must never panic. Not part of the API.

use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::tls::target::TargetTrust;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::rustls::pki_types::ServerName;

use crate::decode::{tight, zlib::ZlibStream, zrle};
use crate::framebuffer::{Framebuffer, Limits, Rect};
use crate::handshake::{Credentials, HandshakeConfig, Legacy, handshake};
use crate::messages::{Decoder, Event, Progress};
use crate::wire::{Reader, Short};

/// A target that sends `data` and swallows what the client writes.
struct Replay<'a> {
    data: &'a [u8],
}

impl AsyncRead for Replay<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = self.data.len().min(buf.remaining());
        buf.put_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Replay<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(b.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Polls a future whose I/O never waits.
fn drive<F: Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..64 {
        if let Poll::Ready(v) = future.as_mut().poll(&mut cx) {
            return Some(v);
        }
    }
    None
}

/// The client handshake against a target that sends `data`. The first
/// byte picks the declared security and the credentials; the screen of a
/// handshake that goes through is within the bounds.
pub fn handshake_input(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let credentials = match pick % 3 {
        0 => Credentials::None,
        1 => Credentials::Password(SecretBytes::from(b"secret".to_vec())),
        _ => Credentials::Account {
            username: "admin".into(),
            password: SecretString::from(String::from("secret")),
        },
    };
    let Ok(server_name) = ServerName::try_from("vnc.example.test") else {
        return;
    };
    let config = HandshakeConfig {
        vencrypt: (pick & 0x80 != 0).then_some(TargetTrust::Pinned([0; 32])),
        legacy: Legacy {
            none: pick & 0x04 != 0,
            vnc_auth: pick & 0x08 != 0,
            ard: pick & 0x10 != 0,
            plain: pick & 0x20 != 0,
        },
        credentials,
        server_name,
        shared: true,
        limits: Limits::default(),
    };
    if let Some(Ok(done)) = drive(handshake(Replay { data: rest }, &config)) {
        assert!(
            Limits::default()
                .check(done.init.width, done.init.height)
                .is_ok()
        );
        assert!(done.init.name.len() <= 200);
    }
}

/// The native listener against a client that sends `data`: the first byte
/// picks the part. Even: the negotiation before the TLS, then the login
/// (read in clear here); odd: the client messages, cut every
/// `first byte / 2 + 1` bytes, which must give the same messages as read
/// whole.
pub fn native_client_input(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    if pick % 2 == 0 {
        let mut stream = Replay { data: rest };
        if let Some(Ok(_)) = drive(crate::server::negotiate(&mut stream))
            && let Some(Ok(login)) = drive(crate::server::read_login(&mut stream))
        {
            assert!(login.username.len() <= crate::server::MAX_USERNAME);
        }
        return;
    }
    let whole = client_messages(rest, rest.len().max(1));
    let cut = client_messages(rest, usize::from(pick / 2) + 1);
    assert_eq!(whole, cut);
}

fn client_messages(data: &[u8], chunk: usize) -> (Vec<String>, bool) {
    use crate::server::{ClientProgress, parse_client_message};
    let mut seen = Vec::new();
    let mut buffer = Vec::new();
    for piece in data.chunks(chunk) {
        buffer.extend_from_slice(piece);
        loop {
            match parse_client_message(&buffer) {
                Ok(ClientProgress::More(n)) => {
                    assert!(n > 0, "More(0)");
                    break;
                }
                Ok(ClientProgress::Message(n, m)) => {
                    assert!(n > 0 && n <= buffer.len());
                    buffer.drain(..n);
                    seen.push(format!("{m:?}"));
                }
                Err(_) => return (seen, true),
            }
        }
    }
    (seen, false)
}

fn run(data: &[u8], chunk: usize) -> (Vec<Event>, bool, Framebuffer) {
    let Ok(mut decoder) = Decoder::new(64, 48, Limits::default()) else {
        return (Vec::new(), true, empty());
    };
    let mut events = Vec::new();
    let mut buffer = Vec::new();
    for piece in data.chunks(chunk.max(1)) {
        buffer.extend_from_slice(piece);
        loop {
            match decoder.decode(&buffer) {
                Ok(Progress::More(n)) => {
                    assert!(n > 0, "More(0)");
                    break;
                }
                Ok(Progress::Event(n, e)) => {
                    assert!(n <= buffer.len());
                    buffer.drain(..n);
                    events.push(e);
                }
                Err(_) => return (events, true, decoder.framebuffer().clone()),
            }
        }
    }
    (events, false, decoder.framebuffer().clone())
}

fn empty() -> Framebuffer {
    // 1 × 1 is within any bounds.
    Framebuffer::new(1, 1, &Limits::default()).unwrap_or_else(|_| unreachable!())
}

/// The server messages on a 64 × 48 screen: never panics, and gives the
/// same events, the same refusal and the same screen whatever the cut of
/// the input into reads.
pub fn server_messages(data: &[u8]) {
    let whole = run(data, data.len());
    let chunk = usize::from(data.first().copied().unwrap_or(1) % 32) + 1;
    let cut = run(data, chunk);
    assert!(whole == cut, "events depend on the cut of the input");
}

fn rect_of(data: &[u8]) -> Option<(Rect, &[u8])> {
    let (head, rest) = data.split_at_checked(4)?;
    let area = Rect {
        x: u16::from(head[0] % 16),
        y: u16::from(head[1] % 16),
        width: u16::from(head[2] % 112),
        height: u16::from(head[3] % 80),
    };
    Some((area, rest))
}

/// ZRLE: the tiles of a rectangle (the first 4 bytes give it) from
/// inflated data, then the same bytes through the zlib stream.
pub fn zrle_input(data: &[u8]) {
    let Some((area, rest)) = rect_of(data) else {
        return;
    };
    let Ok(mut fb) = Framebuffer::new(128, 96, &Limits::default()) else {
        return;
    };
    let mut tile = Vec::new();
    let _ = zrle::decode(rest, area, &mut fb, &mut tile);
    let mut z = ZlibStream::default();
    let mut out = Vec::new();
    if z.inflate(rest, &mut out, zrle::inflated_bound(area))
        .is_ok()
    {
        assert!(out.len() <= zrle::inflated_bound(area));
        let _ = zrle::decode(&out, area, &mut fb, &mut tile);
    }
}

/// Tight: rectangles (the first 4 bytes give the size) read and applied
/// one after the other, over the same four zlib streams.
pub fn tight_input(data: &[u8]) {
    let Some((area, rest)) = rect_of(data) else {
        return;
    };
    let Ok(mut fb) = Framebuffer::new(128, 96, &Limits::default()) else {
        return;
    };
    let mut streams: [ZlibStream; 4] = Default::default();
    let (mut scratch, mut pixels) = (Vec::new(), Vec::new());
    let mut r = Reader::new(rest);
    for _ in 0..64 {
        let before = r.position();
        match tight::parse(&mut r, area) {
            Ok(t) => {
                if t.apply(area, &mut streams, &mut fb, &mut scratch, &mut pixels)
                    .is_err()
                {
                    return;
                }
            }
            Err(Short::More(_) | Short::Error(_)) => return,
        }
        if r.position() == before {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use proptest::prelude::*;

    proptest! {
        #[test]
        fn entry_points_never_panic(data in proptest::collection::vec(any::<u8>(), 0..700)) {
            super::handshake_input(&data);
            super::server_messages(&data);
            super::zrle_input(&data);
            super::tight_input(&data);
            super::native_client_input(&data);
        }

        /// Mutations of the seeds reach deeper than random bytes.
        #[test]
        fn mutated_seeds_never_panic(
            target in 0usize..5, seed in 0usize..8, at in any::<usize>(), byte in any::<u8>(), cut in any::<usize>()
        ) {
            let (name, f): (&str, fn(&[u8])) = [
                ("rfb_handshake", super::handshake_input as fn(&[u8])),
                ("rfb_server_messages", super::server_messages),
                ("rfb_zrle", super::zrle_input),
                ("rfb_tight", super::tight_input),
                ("rfb_native_client", super::native_client_input),
            ][target];
            let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus").join(name);
            let mut files: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
            files.sort();
            let mut data = std::fs::read(&files[seed % files.len()]).unwrap();
            if !data.is_empty() {
                let i = at % data.len();
                data[i] = byte;
                data.truncate(cut % (data.len() + 1));
            }
            f(&data);
        }
    }

    fn replay(target: &str, f: fn(&[u8])) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus")
            .join(target);
        let mut count = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            f(&std::fs::read(entry.unwrap().path()).unwrap());
            count += 1;
        }
        assert!(count > 0, "empty corpus {}", dir.display());
    }

    fn write(target: &str, seeds: &[(&str, Vec<u8>)]) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fuzz/corpus")
            .join(target);
        std::fs::create_dir_all(&dir).unwrap();
        for (name, data) in seeds {
            std::fs::write(dir.join(name), data).unwrap();
        }
    }

    fn init() -> Vec<u8> {
        let mut v = vec![
            0, 16, 0, 8, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0,
        ];
        v.extend_from_slice(&[0, 0, 0, 4]);
        v.extend_from_slice(b"desk");
        v
    }

    /// Regenerates the seed inputs:
    /// `cargo test -p ostena-rfb -- --ignored write_seed_corpus`.
    #[test]
    #[ignore = "writes files; run on demand"]
    #[allow(clippy::too_many_lines, reason = "one list of seeds per target")]
    fn write_seed_corpus() {
        let cat = |parts: &[&[u8]]| parts.concat();
        let none33 = cat(&[&[0x04], b"RFB 003.003\n", &[0, 0, 0, 1], &init()]);
        let vnc38 = cat(&[
            &[0x09],
            b"RFB 003.008\n",
            &[1, 2],
            &[7; 16],
            &[0, 0, 0, 0],
            &init(),
        ]);
        let refused = cat(&[&[0x09], b"RFB 003.008\n", &[0, 0, 0, 0, 3], b"bye"]);
        let failed = cat(&[&[0x09], b"RFB 003.007\n", &[1, 2], &[7; 16], &[0, 0, 0, 1]]);
        let mut ard = cat(&[&[0x12], b"RFB 003.889\n", &[1, 30], &[0, 2, 0, 128]]);
        ard.extend(std::iter::repeat_n(0xff, 128));
        ard.extend(std::iter::repeat_n(0x05, 128));
        ard.extend_from_slice(&[0, 0, 0, 0]);
        ard.extend(init());
        let plain = cat(&[
            &[0x22],
            b"RFB 003.008\n",
            &[1, 19, 0, 2, 0, 1, 0, 0, 1, 0],
            &[0, 0, 0, 0],
            &init(),
        ]);
        let x509 = cat(&[
            &[0x81],
            b"RFB 003.008\n",
            &[1, 19, 0, 2, 0, 2, 0, 0, 1, 5, 0, 0, 1, 1, 1],
        ]);
        write(
            "rfb_handshake",
            &[
                ("seed-none-3.3", none33),
                ("seed-vnc-auth-3.8", vnc38),
                ("seed-refused", refused),
                ("seed-failed-3.7", failed),
                ("seed-ard", ard),
                ("seed-plain", plain),
                ("seed-x509", x509),
            ],
        );
        let rect = |x: u16, y: u16, w: u16, h: u16, e: i32| {
            let mut v = Vec::new();
            for n in [x, y, w, h] {
                v.extend_from_slice(&n.to_be_bytes());
            }
            v.extend_from_slice(&e.to_be_bytes());
            v
        };
        let z = crate::decode::zlib::tests::stored_stream(&[&[1, 9, 8, 7]]);
        let mut zrle_rect = rect(0, 2, 8, 2, 16);
        zrle_rect.extend_from_slice(&u32::try_from(z[0].len()).unwrap().to_be_bytes());
        zrle_rect.extend_from_slice(&z[0]);
        let update = cat(&[
            &[3, 0, 0, 5],
            &rect(0, 0, 2, 1, 0),
            &[1, 2, 3, 0, 4, 5, 6, 0],
            &rect(4, 4, 2, 1, 1),
            &[0, 0, 0, 0],
            &zrle_rect,
            &rect(6, 6, 2, 2, 7),
            &[0x80, 1, 2, 3],
            &rect(0, 0, 32, 32, -223),
        ]);
        // The first byte is the cut; an update starts with 0.
        let mut update = update;
        update[1] = 0;
        let others = cat(&[
            &[
                5, 2, 1, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6, 3, 0, 0, 0, 0, 0, 0, 2,
            ],
            b"ok",
        ]);
        let last = cat(&[
            &[0, 0, 0xff, 0xff],
            &rect(0, 0, 0, 0, -224),
            &[0, 0, 0, 1],
            &rect(1, 0, 10, 10, -308),
            &[1, 0, 0, 0],
            &[0; 16],
        ]);
        write(
            "rfb_server_messages",
            &[
                ("seed-update", update),
                ("seed-others", others),
                ("seed-last-rect", last),
            ],
        );
        write(
            "rfb_zrle",
            &[
                ("seed-solid", vec![0, 0, 8, 2, 1, 9, 8, 7]),
                ("seed-raw", vec![0, 0, 2, 1, 0, 1, 2, 3, 4, 5, 6]),
                (
                    "seed-palette",
                    vec![0, 0, 3, 2, 2, 0, 0, 0, 0xff, 0xff, 0xff, 0xa0, 0x40],
                ),
                (
                    "seed-rle",
                    vec![0, 0, 65, 5, 128, 1, 0, 0, 1, 2, 0, 0, 255, 62, 1, 3, 0, 0],
                ),
                (
                    "seed-palette-rle",
                    vec![0, 0, 4, 1, 130, 9, 0, 0, 8, 0, 0, 1, 0x80, 2],
                ),
                ("seed-zlib", cat(&[&[0, 0, 4, 1], &z[0]])),
            ],
        );
        let login = cat(&[
            &[0],
            b"RFB 003.008\n",
            &[19, 0, 2, 0, 0, 1, 6],
            &[0, 0, 0, 5, 0, 0, 0, 5],
            b"vnc01",
            b"grant",
        ]);
        let messages = cat(&[
            &[7],
            &crate::server::tests_support::pixel_format_message(),
            &crate::messages::client::set_encodings_of(&[16, 0, -223]),
            &crate::messages::client::update_request(
                true,
                &crate::framebuffer::Rect {
                    x: 0,
                    y: 0,
                    width: 16,
                    height: 8,
                },
            ),
            &crate::messages::client::key(true, 0x61),
            &crate::messages::client::pointer(1, 3, 4),
            &crate::messages::client::cut_text(b"abc").unwrap_or_default(),
        ]);
        write(
            "rfb_native_client",
            &[
                ("seed-login", login),
                ("seed-v37", cat(&[&[2], b"RFB 003.007\n", &[19, 0, 2]])),
                ("seed-messages", messages),
            ],
        );
        let zt = crate::decode::zlib::tests::stored_stream(&[&(1..=12).collect::<Vec<u8>>()]);
        write(
            "rfb_tight",
            &[
                ("seed-fill", vec![0, 0, 4, 2, 0x80, 1, 2, 3]),
                (
                    "seed-palette",
                    vec![
                        0, 0, 4, 2, 0x40, 1, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0x90, 0x60,
                    ],
                ),
                ("seed-copy", vec![0, 0, 3, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
                (
                    "seed-zlib",
                    cat(&[
                        &[0, 0, 4, 1, 0x10, u8::try_from(zt[0].len()).unwrap()],
                        &zt[0],
                    ]),
                ),
                ("seed-gradient", vec![0, 0, 1, 1, 0x40, 2, 10, 20, 30]),
            ],
        );
    }

    #[test]
    fn replay_corpora() {
        replay("rfb_handshake", super::handshake_input);
        replay("rfb_server_messages", super::server_messages);
        replay("rfb_zrle", super::zrle_input);
        replay("rfb_tight", super::tight_input);
        replay("rfb_native_client", super::native_client_input);
    }
}
