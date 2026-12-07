//! Origins and URLs, parsed strictly (ADR-0030, section 5).
//!
//! The values parsed here come from the applications (`Location`,
//! `Content-Location`, `Refresh`, `Access-Control-Allow-Origin`) and from
//! the browser (`Origin`, `Referer`, `Host`): hostile input, fuzzed
//! (`webproxy_url`). The parser refuses rather than guesses: any form a
//! browser could read differently (control characters, spaces, `\`,
//! percent-encoded or user-info authorities, `https:path`) is refused.

use std::fmt;
use std::net::IpAddr;

use ostena_scope::{Host, parse_host};

/// Largest URL accepted in a rewritten header.
pub const MAX_URL: usize = 8192;

/// An `https` origin of an application: host and port. Plain `http` is not
/// supported (ADR-0030).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AppOrigin {
    host: Host,
    port: u16,
}

/// Why an origin was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("origine invalide : {0}")]
pub struct OriginError(pub &'static str);

impl AppOrigin {
    /// Parses `https://host[:port]`, with at most a trailing `/`.
    ///
    /// # Errors
    ///
    /// [`OriginError`] for another scheme, a path, user information, an
    /// empty or zero port, or a host refused by `ostena-scope`'s parser.
    pub fn parse(input: &str) -> Result<Self, OriginError> {
        let rest = strip_scheme(input, "https").ok_or(OriginError("schéma https:// attendu"))?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = parse_authority(rest).ok_or(OriginError("autorité invalide"))?;
        Ok(Self {
            host,
            port: port.unwrap_or(443),
        })
    }

    /// The host.
    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// `host` or `host:port` (port omitted when 443): the `Host` header.
    pub fn authority(&self) -> String {
        if self.port == 443 {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Whether `host` and `port` designate this origin.
    pub fn matches(&self, host: &Host, port: u16) -> bool {
        self.host == *host && self.port == port
    }
}

impl fmt::Display for AppOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}", self.authority())
    }
}

/// `scheme://` stripped, case-insensitively for the scheme.
fn strip_scheme<'a>(input: &'a str, scheme: &str) -> Option<&'a str> {
    let n = scheme.len();
    let head = input.get(..n)?;
    if !head.eq_ignore_ascii_case(scheme) {
        return None;
    }
    input.get(n..)?.strip_prefix("://")
}

/// Parses `host[:port]`. Refuses user information, percent-encoding,
/// empty labels and ports, and anything `ostena-scope` refuses.
pub fn parse_authority(input: &str) -> Option<(Host, Option<u16>)> {
    if input.is_empty()
        || input.len() > 300
        || input
            .bytes()
            .any(|b| matches!(b, b'@' | b'%' | b'/' | b'\\' | b'?' | b'#') || !is_visible(b))
    {
        return None;
    }
    let (host, port) = if let Some(rest) = input.strip_prefix('[') {
        let end = rest.find(']')?;
        let after = &rest[end + 1..];
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?),
        };
        (&input[..end + 2], port)
    } else {
        match input.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (input, None),
        }
    };
    let port = match port {
        None => None,
        Some(p) => Some(parse_port(p)?),
    };
    let host = parse_host(host).ok()?;
    // A bare IPv6 without brackets is not an authority.
    if matches!(host, Host::Ip(IpAddr::V6(_))) && !input.starts_with('[') {
        return None;
    }
    Some((host, port))
}

fn parse_port(p: &str) -> Option<u16> {
    if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) || p.starts_with('0') {
        return None;
    }
    p.parse().ok().filter(|port| *port != 0)
}

/// Printable ASCII, no space.
fn is_visible(b: u8) -> bool {
    (0x21..0x7f).contains(&b)
}

/// A URL value as a browser would read it, classified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlRef<'a> {
    /// Relative to the current document (path, query or fragment): kept
    /// as is.
    Relative,
    /// Absolute or scheme-relative, to an `https` authority, with the rest
    /// (path, query, fragment) after the authority.
    Https {
        /// The host.
        host: Host,
        /// The port (443 if absent).
        port: u16,
        /// Path, query and fragment, possibly empty.
        rest: &'a str,
    },
}

/// Classifies a URL value.
///
/// # Errors
///
/// [`OriginError`] for a value a browser could read differently from us,
/// another scheme than `https` (including `http`, `javascript:`, `data:`),
/// or an invalid authority.
pub fn classify(value: &str) -> Result<UrlRef<'_>, OriginError> {
    if value.is_empty() || value.len() > MAX_URL {
        return Err(OriginError("URL vide ou trop longue"));
    }
    // Browsers strip leading and trailing C0 and spaces, and remove tabs
    // and newlines anywhere: refuse instead of reproducing it.
    if !value.bytes().all(is_visible) {
        return Err(OriginError("caractère de contrôle ou espace"));
    }
    // `\` is read as `/` by browsers in special URLs: `/\host` would become
    // an authority. Refuse it before the query.
    let before_query = value.split(['?', '#']).next().unwrap_or("");
    if before_query.contains('\\') {
        return Err(OriginError("barre oblique inverse"));
    }
    if let Some(rest) = value.strip_prefix("//") {
        return https_ref(rest);
    }
    if let Some(colon) = value.find(':') {
        let scheme = &value[..colon];
        let is_scheme = scheme
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        // A colon after the first `/`, `?` or `#` belongs to the path.
        let in_path = value[..colon].contains(['/', '?', '#']);
        if is_scheme && !in_path {
            if !scheme.eq_ignore_ascii_case("https") {
                return Err(OriginError("schéma autre que https"));
            }
            let rest = value[colon + 1..]
                .strip_prefix("//")
                .ok_or(OriginError("https: sans autorité"))?;
            return https_ref(rest);
        }
    }
    Ok(UrlRef::Relative)
}

fn https_ref(rest: &str) -> Result<UrlRef<'_>, OriginError> {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (host, port) = parse_authority(authority).ok_or(OriginError("autorité invalide"))?;
    Ok(UrlRef::Https {
        host,
        port: port.unwrap_or(443),
        rest: tail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn https(v: &str) -> (String, u16, String) {
        match classify(v).unwrap() {
            UrlRef::Https { host, port, rest } => (host.to_string(), port, rest.to_owned()),
            UrlRef::Relative => panic!("relative: {v}"),
        }
    }

    #[test]
    fn origins() {
        let o = AppOrigin::parse("https://BMC.Example:8443/").unwrap();
        assert_eq!(o.to_string(), "https://bmc.example:8443");
        assert_eq!(o.authority(), "bmc.example:8443");
        let o = AppOrigin::parse("https://[2001:db8::1]").unwrap();
        assert_eq!(o.to_string(), "https://[2001:db8::1]");
        assert_eq!(o.port(), 443);
        for bad in [
            "http://a.example",
            "https://a.example/x",
            "https://u@a.example",
            "https://a.example:0",
            "https://a.example:",
            "https://a.example:08",
            "https://a.example:65536",
            "https://localhost",
            "https://0x7f.1",
            "https://a%2eexample",
            "https://2001:db8::1",
            "https://",
            "ftp://a.example",
        ] {
            assert!(AppOrigin::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn classification() {
        assert_eq!(classify("/a/b?c#d").unwrap(), UrlRef::Relative);
        assert_eq!(classify("a/b:c").unwrap(), UrlRef::Relative);
        assert_eq!(classify("?x=https://e").unwrap(), UrlRef::Relative);
        assert_eq!(classify("#x").unwrap(), UrlRef::Relative);
        assert_eq!(
            https("https://a.example/x?y"),
            ("a.example".into(), 443, "/x?y".into())
        );
        assert_eq!(
            https("HTTPS://a.example:8443"),
            ("a.example".into(), 8443, String::new())
        );
        assert_eq!(
            https("//a.example#f"),
            ("a.example".into(), 443, "#f".into())
        );
        assert_eq!(
            https("https://127.0.0.1/"),
            ("127.0.0.1".into(), 443, "/".into())
        );
        for bad in [
            "http://a.example/",
            "javascript:alert(1)",
            "data:text/html,x",
            "https:a.example",
            "/\\evil.example",
            "\\\\evil.example",
            " https://a.example",
            "https://a.example/\tx",
            "https://user@a.example/",
            "https://a%2eexample/",
            "https://a.example:99999/",
            "",
        ] {
            assert!(classify(bad).is_err(), "{bad:?}");
        }
    }
}
