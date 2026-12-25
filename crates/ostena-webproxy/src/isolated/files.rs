//! What the pages say of the files and of the clipboard of an isolated
//! browser (ADR-0013). A hostile page writes all of it: bounded, checked,
//! and fuzzed (`webproxy_browser`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hyper::header::{self, HeaderMap};
use ostena_common::config::notice::is_disguising;
use ostena_frame::payload::{FileName, UNKNOWN_SIZE};
use serde_json::Value;

use crate::rights::media_type;

/// Largest file either way, whatever the right says: it is held once in
/// the browser of the person, and once in the isolated one for a deposit.
pub const MAX_FILE: u64 = 256 * 1024 * 1024;
/// Largest text of the clipboard either way: the bound of the portal.
pub const MAX_CLIPBOARD: usize = 256 * 1024;

/// The name of the function that the pages call to tell something, taken
/// away from them by [`HOOKS`].
pub const TELL: &str = "__ostena";

/// Run in each page before its own scripts:
///
/// - what it copies is told, whether by the keys, a menu or a button;
/// - what it prints is told: there is no printer here;
/// - what it made and offers to save (`blob:`) stays readable a minute
///   after it forgot it;
/// - the choice of a file goes by a field, which the bridge stops.
pub const HOOKS: &str = r"(() => {
const tell = globalThis.__ostena;
delete globalThis.__ostena;
if (!tell) return;
const say = (kind, text) => { if (text.length <= 262144) tell(kind + text); };
const chosen = () => {
  let at = document.activeElement;
  while (at?.shadowRoot?.activeElement) at = at.shadowRoot.activeElement;
  if (at?.type === 'password') return '';
  if (typeof at?.selectionStart === 'number') {
    return at.value.slice(at.selectionStart, at.selectionEnd);
  }
  return String(getSelection() ?? '');
};
for (const name of ['copy', 'cut']) addEventListener(name, (event) => {
  if (!event.isTrusted) return;
  say('c', event.defaultPrevented ? event.clipboardData.getData('text/plain') : chosen());
});
if (globalThis.Clipboard) {
  const { write, writeText } = Clipboard.prototype;
  Clipboard.prototype.writeText = function (text) {
    say('c', String(text));
    return writeText.call(this, text);
  };
  Clipboard.prototype.write = function (items) {
    for (const item of items) {
      if (item.types.includes('text/plain')) {
        item.getType('text/plain').then((blob) => blob.text()).then((text) => say('c', text));
      }
    }
    return write.call(this, items);
  };
}
globalThis.print = () => say('p', '');
const made = new Map();
Object.defineProperty(globalThis, '__ostenaMade', { value: made });
const { createObjectURL, revokeObjectURL } = URL;
URL.createObjectURL = (source) => {
  const url = createObjectURL.call(URL, source);
  if (source instanceof Blob) made.set(url, source);
  return url;
};
URL.revokeObjectURL = (url) => {
  setTimeout(() => made.delete(String(url)), 60000);
  revokeObjectURL.call(URL, url);
};
for (const name of ['showOpenFilePicker', 'showSaveFilePicker', 'showDirectoryPicker']) {
  delete globalThis[name];
}
})()";

/// Finds what [`HOOKS`] kept for the address given after it, in the page
/// or in its frames.
pub const FIND_MADE: &str = "((url) => { const look = (w) => { \
    try { const made = w.__ostenaMade?.get(url); if (made) return made; } catch { return; } \
    for (let i = 0; i < w.length; i++) { const made = look(w[i]); if (made) return made; } }; \
    return look(globalThis); })";

/// What a page told by [`TELL`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Told {
    /// It copied this text.
    Copied(String),
    /// It prints.
    Print,
}

/// Reads what a page told.
pub fn told(payload: &str) -> Option<Told> {
    match payload.split_at_checked(1)? {
        ("c", text) if !text.is_empty() && text.len() <= MAX_CLIPBOARD => {
            Some(Told::Copied(text.to_owned()))
        }
        ("p", "") => Some(Told::Print),
        _ => None,
    }
}

/// `name` as every workstation accepts it, or `other` if nothing is left.
pub fn clean_name(name: &str, other: &str) -> String {
    let mut out = String::new();
    for c in name.trim().chars() {
        let c = match c {
            // Nor what would show `exe.pdf` for `fdp.exe`.
            c if c.is_control() || is_disguising(c) => continue,
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c => c,
        };
        if out.len() + c.len_utf8() > 200 {
            break;
        }
        out.push(c);
    }
    let kept = out.trim_end_matches([' ', '.']).len();
    out.truncate(kept);
    if FileName::new(&out).is_ok() {
        return out;
    }
    // A name reserved by Windows.
    let marked = format!("_{out}");
    if !out.is_empty() && FileName::new(&marked).is_ok() {
        marked
    } else {
        other.to_owned()
    }
}

fn percent_decoded(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        let mut digit = || char::from(bytes.next()?).to_digit(16);
        out.push(u8::try_from(digit()? * 16 + digit()?).ok()?);
    }
    Some(out)
}

/// The name of the file that a response carries: `filename*` (RFC 8187,
/// UTF-8), then `filename`, then the end of its path.
pub fn response_name(headers: &HeaderMap, path: &str) -> String {
    let disposition = headers
        .get(header::CONTENT_DISPOSITION)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .unwrap_or_default();
    let parameter = |name: &str| {
        let lower = disposition.to_ascii_lowercase();
        let mut from = 0;
        loop {
            let at = from + lower[from..].find(name)?;
            let before = lower[..at].trim_end();
            let after = disposition[at + name.len()..].trim_start();
            if before.ends_with(';')
                && let Some(value) = after.strip_prefix('=')
            {
                return Some(value.trim_start().to_owned());
            }
            from = at + name.len();
        }
    };
    let extended = parameter("filename*").and_then(|value| {
        let value = value.split(';').next()?.trim();
        let (charset, rest) = value.split_once('\'')?;
        let (_, text) = rest.split_once('\'')?;
        let bytes = percent_decoded(text)?;
        charset
            .eq_ignore_ascii_case("utf-8")
            .then(|| String::from_utf8(bytes).ok())?
    });
    let plain = || {
        parameter("filename").map(|value| match value.strip_prefix('"') {
            Some(quoted) => {
                let mut out = String::new();
                let mut chars = quoted.chars();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => out.extend(chars.next()),
                        c => out.push(c),
                    }
                }
                out
            }
            None => value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned(),
        })
    };
    let last = path.rsplit('/').next().unwrap_or_default();
    let last = percent_decoded(last)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default();
    clean_name(&extended.or_else(plain).unwrap_or(last), "fichier")
}

/// The size that a response announces, [`UNKNOWN_SIZE`] when it does not:
/// with an encoding, it says another one.
pub fn response_size(headers: &HeaderMap) -> u64 {
    if headers.contains_key(header::CONTENT_ENCODING) {
        return UNKNOWN_SIZE;
    }
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(UNKNOWN_SIZE)
}

/// Whether a document with `headers` is displayed: text, images, sound and
/// video. The rest is a file, PDF included: its reader is one more thing
/// to attack in the browser.
pub fn is_displayed(headers: &HeaderMap) -> bool {
    let Some(kind) = media_type(headers) else {
        return true;
    };
    let family = kind.split('/').next().unwrap_or_default();
    ["", "text", "image", "audio", "video", "multipart"].contains(&family)
        || ["json", "javascript", "ecmascript", "xml"]
            .iter()
            .any(|end| kind.ends_with(end))
}

/// The bytes of a `data:` address.
pub fn data_url(url: &str) -> Option<Vec<u8>> {
    let (about, data) = url.strip_prefix("data:")?.split_once(',')?;
    let bytes = percent_decoded(data)?;
    if about.trim_end().to_ascii_lowercase().ends_with(";base64") {
        STANDARD.decode(bytes).ok()
    } else {
        Some(bytes)
    }
}

/// A piece of a stream of the browser (`IO.read`): its bytes, and whether
/// it is the last one.
pub fn piece(answer: &Value) -> Option<(Vec<u8>, bool)> {
    let data = answer["data"].as_str()?;
    let bytes = if answer["base64Encoded"].as_bool().unwrap_or(false) {
        STANDARD.decode(data).ok()?
    } else {
        data.as_bytes().to_vec()
    };
    Some((bytes, answer["eof"].as_bool()?))
}

/// The media type that a page reads on a file of this name, as a browser
/// says it: some applications look at it.
pub fn type_of(name: &str) -> &'static str {
    let extension = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    match extension.as_deref() {
        Some("csv") => "text/csv",
        Some("gif") => "image/gif",
        Some("htm" | "html") => "text/html",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("json") => "application/json",
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("txt" | "log") => "text/plain",
        Some("xml") => "text/xml",
        Some("zip") => "application/zip",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn headers(list: &[(&'static str, &str)]) -> HeaderMap {
        list.iter()
            .map(|(name, value)| {
                (
                    header::HeaderName::from_static(name),
                    header::HeaderValue::from_bytes(value.as_bytes()).unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn a_file_has_the_name_its_response_gives() {
        for (disposition, expected) in [
            ("attachment; filename=\"rapport 1.pdf\"", "rapport 1.pdf"),
            ("attachment; filename=a.txt; size=3", "a.txt"),
            ("attachment;filename = \"a\\\"b.txt\"", "a_b.txt"),
            (
                "attachment; filename=\"x.txt\"; filename*=UTF-8''%C3%A9t%C3%A9.txt",
                "été.txt",
            ),
            ("attachment; filename*=UTF-8''%zz; filename=b.txt", "b.txt"),
            (
                "attachment; filename=\"../../etc/passwd\"",
                ".._.._etc_passwd",
            ),
            (
                "attachment; filename*=UTF-8''facture%E2%80%AEfdp%E2%80%8B.exe",
                "facturefdp.exe",
            ),
            ("attachment; filename=\"CON\"", "_CON"),
            ("attachment; filename=\"...\"", "fichier"),
            ("attachment", "f 1.bin"),
        ] {
            let headers = headers(&[("content-disposition", disposition)]);
            assert_eq!(response_name(&headers, "/d/f%201.bin"), expected);
        }
        assert_eq!(response_name(&HeaderMap::new(), "/d/"), "fichier");
    }

    #[test]
    fn what_a_browser_displays_is_not_a_file() {
        for (kind, displayed) in [
            ("text/html; charset=utf-8", true),
            ("application/json", true),
            ("application/xhtml+xml", true),
            ("image/png", true),
            ("application/pdf", false),
            ("application/zip", false),
            ("application/octet-stream", false),
        ] {
            assert_eq!(is_displayed(&headers(&[("content-type", kind)])), displayed);
        }
        assert!(is_displayed(&HeaderMap::new()));
        assert_eq!(response_size(&headers(&[("content-length", "12")])), 12);
        let zipped = headers(&[("content-length", "12"), ("content-encoding", "gzip")]);
        assert_eq!(response_size(&zipped), UNKNOWN_SIZE);
    }

    #[test]
    fn a_page_tells_a_copy_or_a_print() {
        assert_eq!(told("cété"), Some(Told::Copied("été".into())));
        assert_eq!(told("p"), Some(Told::Print));
        let long = format!("c{}", "a".repeat(MAX_CLIPBOARD + 1));
        for wrong in ["", "c", "px", "x", "é", long.as_str()] {
            assert_eq!(told(wrong), None);
        }
    }

    #[test]
    fn a_data_address_is_decoded() {
        assert_eq!(data_url("data:text/csv;base64,YSxi").unwrap(), b"a,b");
        assert_eq!(data_url("data:,a%20b").unwrap(), b"a b");
        assert_eq!(data_url("data:;base64,*"), None);
        assert_eq!(data_url("https://a/,b"), None);
    }

    proptest! {
        #[test]
        fn any_name_becomes_a_valid_one(name in "\\PC{0,300}|[ .a/\\\\:]{0,8}|con|LPT1.txt") {
            let clean = clean_name(&name, "fichier");
            prop_assert!(FileName::new(&clean).is_ok(), "{clean:?}");
            prop_assert!(!clean.chars().any(is_disguising), "{clean:?}");
        }

        #[test]
        fn any_disposition_gives_a_valid_name(value in "\\PC{0,80}|attachment; filename[*=\"a-z';% ]{0,40}") {
            if let Ok(value) = header::HeaderValue::from_bytes(value.as_bytes()) {
                let mut headers = HeaderMap::new();
                headers.insert(header::CONTENT_DISPOSITION, value);
                let name = response_name(&headers, "/a/%ff%");
                prop_assert!(FileName::new(&name).is_ok(), "{name:?}");
            }
        }
    }
}
