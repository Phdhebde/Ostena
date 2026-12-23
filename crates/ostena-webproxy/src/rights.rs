//! What a session may do beyond reading (ADR-0030, « Mise en œuvre de la
//! PR 7 »): the allowed paths of the application, the upload and the
//! download, each checked on the requests and responses the engine relays.
//!
//! These are guards against a wrong move, not guarantees: a console may
//! change its state through a `GET`, send a file as JSON, or build a file
//! in the browser from data it fetched. The journal shows what passed.

use hyper::HeaderMap;
use hyper::header;

use crate::error::SpecError;

/// Most allowed path prefixes of an application.
pub const MAX_PATHS: usize = 32;
/// Longest allowed path prefix.
pub const MAX_PATH_LEN: usize = 256;

/// The media types of a request body taken as an upload.
const UPLOAD_TYPES: &[&str] = &["multipart/form-data", "application/octet-stream"];

/// Whether `prefix` is a valid allowed path: starts with `/`, printable
/// ASCII without `%`, `?`, `#`, `\`, nor a `.` or `..` segment.
pub fn valid_prefix(prefix: &str) -> bool {
    prefix.starts_with('/')
        && prefix.len() <= MAX_PATH_LEN
        && prefix
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'%' | b'?' | b'#' | b'\\'))
        && !prefix.split('/').any(|s| s == "." || s == "..")
}

/// Checks the allowed path prefixes of a session description.
///
/// # Errors
///
/// [`SpecError`] for too many prefixes or an invalid one.
pub fn check_prefixes(prefixes: &[String]) -> Result<(), SpecError> {
    if prefixes.len() > MAX_PATHS {
        return Err(SpecError(format!("au plus {MAX_PATHS} chemins autorisés")));
    }
    if let Some(bad) = prefixes.iter().find(|p| !valid_prefix(p)) {
        return Err(SpecError(format!(
            "chemin autorisé invalide : {}",
            bad.chars().take(64).collect::<String>()
        )));
    }
    Ok(())
}

/// Whether the request path `path` (without the query) falls under one of
/// `prefixes`; no prefix allows every path.
///
/// With prefixes, a path the application could read otherwise than the
/// bastion is refused: an encoded `.`, `/` or `\`, a `\`, a `.` or `..`
/// segment, including one followed by segment parameters (`..;x`, which
/// some servers read as `..`), or an empty segment (`//`), so that the
/// prefix compared is the one the application serves. A prefix matches on a segment boundary:
/// `/ui` allows `/ui` and `/ui/x`, not `/uix`.
pub fn path_allowed(path: &str, prefixes: &[String]) -> bool {
    if prefixes.is_empty() {
        return true;
    }
    if !path.starts_with('/') || path.contains('\\') || path.contains("//") {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if ["%2e", "%2f", "%5c", "%00"]
        .iter()
        .any(|e| lower.contains(e))
    {
        return false;
    }
    if path.split('/').any(|s| {
        let s = s.split_once(';').map_or(s, |(name, _)| name);
        s == "." || s == ".."
    }) {
        return false;
    }
    prefixes.iter().any(|p| {
        path == p
            || path
                .strip_prefix(p.as_str())
                .is_some_and(|rest| p.ends_with('/') || rest.starts_with('/'))
    })
}

/// The media type of `Content-Type`, lower case, without parameters.
pub(crate) fn media_type(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|t| t.trim().to_ascii_lowercase())
}

/// Whether a request with `headers` sends a file: a body
/// `multipart/form-data` or `application/octet-stream`.
pub fn is_upload(headers: &HeaderMap) -> bool {
    media_type(headers).is_some_and(|t| UPLOAD_TYPES.contains(&t.as_str()))
}

/// Whether a response with `headers` is a file to save:
/// `Content-Disposition: attachment`.
pub fn is_download(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONTENT_DISPOSITION)
        .iter()
        .any(|v| {
            v.as_bytes()
                .split(|&b| b == b';')
                .next()
                .is_some_and(|t| t.trim_ascii().eq_ignore_ascii_case(b"attachment"))
        })
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderValue;
    use proptest::prelude::*;

    use super::*;

    fn p(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn prefixes_match_on_segments() {
        let ui = p(&["/ui", "/api/v1/"]);
        for ok in ["/ui", "/ui/", "/ui/x.js", "/api/v1/", "/api/v1/status"] {
            assert!(path_allowed(ok, &ui), "{ok}");
        }
        for no in [
            "/",
            "/uix",
            "/api/v1",
            "/api/v2/x",
            "/ui/../admin",
            "/ui/./x",
            "/ui/%2e%2e/admin",
            "/ui/%2E%2e/admin",
            "/ui%2fadmin",
            "/ui\\..\\admin",
            "/ui//x",
            "ui",
            "/ui/%5c",
            "/ui/%00",
        ] {
            assert!(!path_allowed(no, &ui), "{no}");
        }
        assert!(path_allowed("/anything/../x", &[]));
    }

    /// PT-M3-01: a dot segment followed by segment parameters is read as a
    /// dot segment by some servers, and left the allowed prefix.
    #[test]
    fn dot_segments_with_parameters_are_refused() {
        let ui = p(&["/ui"]);
        for no in [
            "/ui/..;/admin",
            "/ui/..;x=1/admin",
            "/ui/.;/x",
            "/ui/..;",
            "/ui/a/..;jsessionid=1/../../admin",
        ] {
            assert!(!path_allowed(no, &ui), "{no}");
        }
        for ok in ["/ui/a;v=1", "/ui/x.js;jsessionid=abc", "/ui/...;x"] {
            assert!(path_allowed(ok, &ui), "{ok}");
        }
    }

    #[test]
    fn prefixes_are_checked() {
        assert!(check_prefixes(&p(&["/", "/ui/", "/a-b_c.d~"])).is_ok());
        for bad in [
            "", "ui", "/a/../b", "/a/./b", "/a%2f", "/a?b", "/a#", "/a b", "/a\\",
        ] {
            assert!(check_prefixes(&p(&[bad])).is_err(), "{bad}");
        }
        assert!(check_prefixes(&vec!["/a".to_owned(); MAX_PATHS + 1]).is_err());
        assert!(check_prefixes(&[format!("/{}", "a".repeat(MAX_PATH_LEN))]).is_err());
    }

    #[test]
    fn uploads_and_downloads() {
        let mut h = HeaderMap::new();
        assert!(!is_upload(&h) && !is_download(&h));
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("Multipart/Form-Data; boundary=x"),
        );
        assert!(is_upload(&h));
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert!(!is_upload(&h));
        h.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("inline; filename=a.txt"),
        );
        assert!(!is_download(&h));
        h.append(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static(" ATTACHMENT ; filename=\"backup.conf\""),
        );
        assert!(is_download(&h));
    }

    proptest! {
        #[test]
        fn a_dot_segment_never_passes(a in "[a-z/]{0,8}", b in "[a-z/]{0,8}") {
            let prefixes = p(&["/"]);
            let path = format!("/{a}/../{b}");
            prop_assert!(!path_allowed(&path, &prefixes));
            let path = format!("/{a}/..;{b}");
            prop_assert!(!path_allowed(&path, &prefixes));
        }

        #[test]
        fn never_panics(path in ".{0,64}", prefix in ".{0,16}") {
            let _ = path_allowed(&path, std::slice::from_ref(&prefix));
            let _ = valid_prefix(&prefix);
        }
    }
}
