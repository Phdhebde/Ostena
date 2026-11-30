//! URL encoding (RFC 3986) of the query strings of the redirections, and
//! reading of the query strings and form bodies
//! (`application/x-www-form-urlencoded`) that the identity providers send.
//!
//! Reading is strict: 64 fields and 64 KiB at most (a SAML response
//! excepted, see [`parse`]), a field named twice is refused, a malformed
//! escape is refused, the values must be UTF-8.

/// Most fields in a query or a form.
pub const MAX_FIELDS: usize = 64;

/// Why a query or a form is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("paramètres de requête ou de formulaire invalides")]
pub struct FormError;

/// Appends `value` percent-encoded: every byte but the unreserved
/// characters (`A-Z a-z 0-9 - . _ ~`).
pub fn encode_into(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
}

/// `base?name=value&…`, the values percent-encoded (`base` may already
/// carry a query: then `&` is used).
pub fn url(base: &str, fields: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(base.len() + 256);
    out.push_str(base);
    let mut sep = if base.contains('?') { '&' } else { '?' };
    for (name, value) in fields {
        out.push(sep);
        encode_into(&mut out, name);
        out.push('=');
        encode_into(&mut out, value);
        sep = '&';
    }
    out
}

/// A form body `name=value&…`, percent-encoded.
pub fn body(fields: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(256);
    for (i, (name, value)) in fields.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        encode_into(&mut out, name);
        out.push('=');
        encode_into(&mut out, value);
    }
    out
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode(text: &str) -> Result<String, FormError> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let (Some(h), Some(l)) = (
                    bytes.get(i + 1).copied().and_then(hex),
                    bytes.get(i + 2).copied().and_then(hex),
                ) else {
                    return Err(FormError);
                };
                out.push(h << 4 | l);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).map_err(|_| FormError)
}

/// The fields of a query string or form body, decoded, of `max_len` bytes
/// at most.
///
/// # Errors
///
/// [`FormError`]: too long, too many fields, a field twice, a field
/// without `=`, a bad escape, a value that is not UTF-8.
pub fn parse(text: &str, max_len: usize) -> Result<Vec<(String, String)>, FormError> {
    if text.len() > max_len {
        return Err(FormError);
    }
    let mut out: Vec<(String, String)> = Vec::new();
    if text.is_empty() {
        return Ok(out);
    }
    for pair in text.split('&') {
        let (name, value) = pair.split_once('=').ok_or(FormError)?;
        let name = decode(name)?;
        if out.len() == MAX_FIELDS || out.iter().any(|(n, _)| *n == name) {
            return Err(FormError);
        }
        out.push((name, decode(value)?));
    }
    Ok(out)
}

/// The value of `name` in parsed fields.
pub fn get<'a>(fields: &'a [(String, String)], name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let u = url(
            "https://idp.test/auth?x=1",
            &[
                ("redirect_uri", "https://b.test/cb?a=b&c"),
                ("scope", "openid profile"),
            ],
        );
        assert_eq!(
            u,
            "https://idp.test/auth?x=1&redirect_uri=https%3A%2F%2Fb.test%2Fcb%3Fa%3Db%26c&scope=openid%20profile"
        );
        let query = u.split_once('?').unwrap().1;
        let fields = parse(query, 4096).unwrap();
        assert_eq!(
            get(&fields, "redirect_uri"),
            Some("https://b.test/cb?a=b&c")
        );
        assert_eq!(get(&fields, "scope"), Some("openid profile"));
        assert_eq!(parse("a=b+c%2b", 64).unwrap()[0].1, "b c+");
        assert_eq!(body(&[("a", "é")]), "a=%C3%A9");
    }

    #[test]
    fn malformed_input_is_refused() {
        for bad in ["a", "a=1&a=2", "a=%2", "a=%zz", "a=%ff", "=&="] {
            assert!(parse(bad, 64).is_err(), "{bad}");
        }
        assert!(parse("a=1", 2).is_err());
        let many: Vec<String> = (0..=MAX_FIELDS).map(|i| format!("f{i}=1")).collect();
        assert!(parse(&many.join("&"), 4096).is_err());
        assert_eq!(parse("", 1).unwrap(), Vec::new());
    }

    proptest::proptest! {
        #[test]
        fn encoded_values_parse_back(name in "[a-z_]{1,8}", value in "\\PC{0,64}") {
            let text = body(&[(&name, &value)]);
            let fields = parse(&text, 4096).unwrap();
            proptest::prop_assert_eq!(get(&fields, &name), Some(value.as_str()));
        }
    }
}
