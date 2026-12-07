//! The cookie jar of a session, kept on the bastion (ADR-0030, section 5).
//!
//! Every `Set-Cookie` of an application is removed from the response and
//! stored here; the requests to the application carry the matching
//! cookies. The browser never sees a cookie of the application, and the
//! cookies it would send are removed.
//!
//! The parser follows RFC 6265, section 5.2 (and the cookie-date algorithm
//! of section 5.1.1), strictly bounded: it reads hostile input and is
//! fuzzed (`webproxy_cookie`). `HttpOnly` and `SameSite` have no meaning on
//! the bastion side; every application is reached over HTTPS, so `Secure`
//! cookies are always sent. There is no public suffix list: a `Domain`
//! attribute must have a dot and domain-match the origin, and the jar only
//! ever sends to the allowed origins of its own session.

use std::sync::{Mutex, PoisonError};

/// Largest name plus value of one cookie (RFC 6265, section 6.1).
pub const MAX_COOKIE: usize = 4096;
/// Most cookies in the jar of one session.
pub const MAX_COOKIES: usize = 256;
/// Most bytes (names, values, domains, paths) in the jar of one session.
pub const MAX_JAR_BYTES: usize = 128 * 1024;

/// A parsed `Set-Cookie`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetCookie {
    /// Name.
    pub name: String,
    /// Value.
    pub value: String,
    /// `Domain`, lower case, without its leading dot.
    pub domain: Option<String>,
    /// `Path`, if it starts with `/`.
    pub path: Option<String>,
    /// `Secure`.
    pub secure: bool,
    /// Expiry in Unix seconds: `Max-Age` first, then `Expires`.
    pub expires: Option<i64>,
}

/// Parses a `Set-Cookie` value; `None` for one that must be ignored.
pub fn parse_set_cookie(value: &str, now: i64) -> Option<SetCookie> {
    if value.len() > MAX_COOKIE + 1024 {
        return None;
    }
    let (pair, attrs) = value.split_once(';').unwrap_or((value, ""));
    let (name, val) = pair.split_once('=')?;
    let (name, val) = (name.trim_matches(is_ws), val.trim_matches(is_ws));
    if name.is_empty()
        || name.len() + val.len() > MAX_COOKIE
        || !name.bytes().all(is_token)
        || !val.bytes().all(is_value)
    {
        return None;
    }
    let mut c = SetCookie {
        name: name.to_owned(),
        value: val.to_owned(),
        domain: None,
        path: None,
        secure: false,
        expires: None,
    };
    let mut max_age = None;
    let mut expires = None;
    for attr in attrs.split(';') {
        let (k, v) = attr.split_once('=').unwrap_or((attr, ""));
        let (k, v) = (k.trim_matches(is_ws), v.trim_matches(is_ws));
        if k.eq_ignore_ascii_case("expires") {
            expires = cookie_date(v);
        } else if k.eq_ignore_ascii_case("max-age") {
            max_age = parse_max_age(v, now).or(max_age);
        } else if k.eq_ignore_ascii_case("domain") {
            let d = v.strip_prefix('.').unwrap_or(v).to_ascii_lowercase();
            c.domain = (!d.is_empty()).then_some(d);
        } else if k.eq_ignore_ascii_case("path") {
            c.path = v.starts_with('/').then(|| v.to_owned());
        } else if k.eq_ignore_ascii_case("secure") {
            c.secure = true;
        }
    }
    c.expires = max_age.or(expires);
    // Cookie prefixes (RFC 6265bis, section 4.1.3).
    if c.name.starts_with("__Secure-") && !c.secure {
        return None;
    }
    if c.name.starts_with("__Host-")
        && (!c.secure || c.domain.is_some() || c.path.as_deref() != Some("/"))
    {
        return None;
    }
    Some(c)
}

fn is_ws(c: char) -> bool {
    c == ' ' || c == '\t'
}

fn is_token(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'(' | b')'
                | b'<'
                | b'>'
                | b'@'
                | b','
                | b';'
                | b':'
                | b'\\'
                | b'"'
                | b'/'
                | b'['
                | b']'
                | b'?'
                | b'='
                | b'{'
                | b'}'
        )
}

fn is_value(b: u8) -> bool {
    (b == b' ' || b.is_ascii_graphic()) && b != b';'
}

fn parse_max_age(v: &str, now: i64) -> Option<i64> {
    let digits = v.strip_prefix('-').unwrap_or(v);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if v.starts_with('-') {
        return Some(i64::MIN);
    }
    // Saturates: a huge Max-Age is "never" for the life of a session.
    let secs: i64 = digits.parse().unwrap_or(i64::MAX);
    Some(now.saturating_add(secs))
}

/// The cookie-date algorithm of RFC 6265, section 5.1.1, in Unix seconds.
pub fn cookie_date(input: &str) -> Option<i64> {
    let delimiter =
        |b: u8| matches!(b, 0x09 | 0x20..=0x2f | 0x3b..=0x40 | 0x5b..=0x60 | 0x7b..=0x7e);
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    for token in input.as_bytes().split(|b| delimiter(*b)) {
        if token.is_empty() {
            continue;
        }
        if time.is_none()
            && let Some(t) = parse_time(token)
        {
            time = Some(t);
            continue;
        }
        if day.is_none()
            && let Some(d) = leading_digits(token, 1, 2)
        {
            day = Some(d);
            continue;
        }
        if month.is_none() && token.len() >= 3 {
            const MONTHS: [&[u8; 3]; 12] = [
                b"jan", b"feb", b"mar", b"apr", b"may", b"jun", b"jul", b"aug", b"sep", b"oct",
                b"nov", b"dec",
            ];
            let prefix = token[..3].to_ascii_lowercase();
            if let Some(m) = (1u32..).zip(MONTHS).find(|(_, m)| m[..] == prefix[..]) {
                month = Some(m.0);
                continue;
            }
        }
        if year.is_none()
            && let Some(y) = leading_digits(token, 2, 4)
        {
            year = Some(y);
        }
    }
    let (h, mi, s) = time?;
    let (day, month) = (day?, month?);
    let mut year = year?;
    if (70..=99).contains(&year) {
        year += 1900;
    } else if year <= 69 {
        year += 2000;
    }
    if !(1..=31).contains(&day) || year < 1601 || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    let days = days_from_civil(i64::from(year), month, day);
    Some(days * 86_400 + i64::from(h) * 3600 + i64::from(mi) * 60 + i64::from(s))
}

/// `1*2DIGIT ":" 1*2DIGIT ":" 1*2DIGIT ( non-digit *OCTET )`.
fn parse_time(token: &[u8]) -> Option<(u32, u32, u32)> {
    let mut parts = token.splitn(3, |b| *b == b':');
    let h = all_digits(parts.next()?, 1, 2)?;
    let m = all_digits(parts.next()?, 1, 2)?;
    let s = leading_digits(parts.next()?, 1, 2)?;
    Some((h, m, s))
}

fn all_digits(t: &[u8], min: usize, max: usize) -> Option<u32> {
    (t.len() >= min && t.len() <= max && t.iter().all(u8::is_ascii_digit))
        .then(|| t.iter().fold(0, |n, d| n * 10 + u32::from(d - b'0')))
}

/// `min..=max` digits, then anything that is not a digit.
fn leading_digits(t: &[u8], min: usize, max: usize) -> Option<u32> {
    let n = t.iter().take_while(|b| b.is_ascii_digit()).count();
    all_digits(&t[..n], min, max)
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Debug, Clone)]
struct Stored {
    name: String,
    value: String,
    domain: String,
    host_only: bool,
    path: String,
    expires: Option<i64>,
    created: u64,
}

impl Stored {
    fn size(&self) -> usize {
        self.name.len() + self.value.len() + self.domain.len() + self.path.len()
    }

    fn matches(&self, host: &str, path: &str, now: i64) -> bool {
        self.expires.is_none_or(|e| e > now)
            && if self.host_only {
                self.domain == host
            } else {
                domain_match(host, &self.domain)
            }
            && path_match(path, &self.path)
    }
}

/// `host` equals `domain` or ends with `.domain` (and is not an IP).
fn domain_match(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
            && host.parse::<std::net::IpAddr>().is_err())
}

/// RFC 6265, section 5.1.4.
fn path_match(request: &str, cookie: &str) -> bool {
    request == cookie
        || (request.starts_with(cookie)
            && (cookie.ends_with('/') || request.as_bytes().get(cookie.len()) == Some(&b'/')))
}

/// RFC 6265, section 5.1.4: the directory of the request path.
fn default_path(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(i) => path[..i].to_owned(),
    }
}

/// The jar of one session: in memory, bounded, gone with the session.
#[derive(Debug, Default)]
pub struct Jar {
    inner: Mutex<JarInner>,
}

#[derive(Debug, Default)]
struct JarInner {
    cookies: Vec<Stored>,
    bytes: usize,
    counter: u64,
}

/// What [`Jar::store`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreOutcome {
    /// Stored or replaced.
    Kept,
    /// Removed (expired).
    Removed,
    /// Ignored (malformed, foreign domain, prefix rules).
    Ignored,
}

impl Jar {
    /// Stores a `Set-Cookie` received from `host` for `request_path`. The
    /// oldest cookies make room when a bound is reached.
    pub fn store(&self, host: &str, request_path: &str, value: &str, now: i64) -> StoreOutcome {
        let Some(c) = parse_set_cookie(value, now) else {
            return StoreOutcome::Ignored;
        };
        let (domain, host_only) = match c.domain {
            None => (host.to_owned(), true),
            Some(d) if d.contains('.') && domain_match(host, &d) => (d, false),
            Some(_) => return StoreOutcome::Ignored,
        };
        let path = c.path.unwrap_or_else(|| default_path(request_path));
        let mut jar = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let existing = jar
            .cookies
            .iter()
            .position(|s| s.name == c.name && s.domain == domain && s.path == path);
        let created = if let Some(i) = existing {
            let old = jar.cookies.remove(i);
            jar.bytes -= old.size();
            old.created
        } else {
            jar.counter += 1;
            jar.counter
        };
        if c.expires.is_some_and(|e| e <= now) {
            return StoreOutcome::Removed;
        }
        let stored = Stored {
            name: c.name,
            value: c.value,
            domain,
            host_only,
            path,
            expires: c.expires,
            created,
        };
        jar.cookies.retain(|s| s.expires.is_none_or(|e| e > now));
        jar.bytes = jar.cookies.iter().map(Stored::size).sum();
        while !jar.cookies.is_empty()
            && (jar.cookies.len() >= MAX_COOKIES || jar.bytes + stored.size() > MAX_JAR_BYTES)
        {
            let oldest = jar
                .cookies
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.created)
                .map_or(0, |(i, _)| i);
            let old = jar.cookies.remove(oldest);
            jar.bytes -= old.size();
        }
        jar.bytes += stored.size();
        jar.cookies.push(stored);
        StoreOutcome::Kept
    }

    /// The `Cookie` header for a request to `host` and `path`, if any
    /// cookie matches: longest paths first, then oldest.
    pub fn header(&self, host: &str, path: &str, now: i64) -> Option<String> {
        let jar = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut matching: Vec<&Stored> = jar
            .cookies
            .iter()
            .filter(|s| s.matches(host, path, now))
            .collect();
        if matching.is_empty() {
            return None;
        }
        matching.sort_by(|a, b| {
            b.path
                .len()
                .cmp(&a.path.len())
                .then(a.created.cmp(&b.created))
        });
        Some(
            matching
                .iter()
                .map(|s| format!("{}={}", s.name, s.value))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    /// Number of cookies held.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cookies
            .len()
    }

    /// Whether the jar is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes held (names, values, domains, paths).
    pub fn bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_796_000_000;

    #[test]
    fn parsing() {
        let c = parse_set_cookie(
            "SID=abc; Path=/app; Domain=.Lan.Example; Secure; HttpOnly; Max-Age=60",
            NOW,
        )
        .unwrap();
        assert_eq!(c.name, "SID");
        assert_eq!(c.value, "abc");
        assert_eq!(c.domain.as_deref(), Some("lan.example"));
        assert_eq!(c.path.as_deref(), Some("/app"));
        assert!(c.secure);
        assert_eq!(c.expires, Some(NOW + 60));
        let c = parse_set_cookie("a=b; Path=relative; Max-Age=-1", NOW).unwrap();
        assert_eq!(c.path, None);
        assert_eq!(c.expires, Some(i64::MIN));
        for bad in [
            "",
            "=v",
            "novalue",
            "a b=c",
            "a=b\u{1}",
            "__Host-x=1; Path=/",
            "__Host-x=1; Secure; Path=/; Domain=a.example",
            "__Secure-x=1",
        ] {
            assert!(parse_set_cookie(bad, NOW).is_none(), "{bad:?}");
        }
        assert!(parse_set_cookie("__Host-x=1; Secure; Path=/", NOW).is_some());
        assert!(parse_set_cookie(&format!("a={}", "x".repeat(MAX_COOKIE)), NOW).is_none());
    }

    #[test]
    fn dates() {
        assert_eq!(
            cookie_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(
            cookie_date("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(cookie_date("Sun Nov  6 08:49:37 1994"), Some(784_111_777));
        assert_eq!(cookie_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            cookie_date("Wed, 29 Feb 2028 12:00:00 GMT"),
            Some(1_835_438_400)
        );
        assert_eq!(cookie_date("Sun, 06 Nov 1994 24:49:37 GMT"), None);
        assert_eq!(cookie_date("Sun, 32 Nov 1994 08:49:37 GMT"), None);
        assert_eq!(cookie_date("garbage"), None);
        assert_eq!(cookie_date("06 Nov 1500 08:49:37"), None);
    }

    #[test]
    fn jar_matching() {
        let jar = Jar::default();
        assert_eq!(
            jar.store("bmc.lan.example", "/ui/login", "SID=1", NOW),
            StoreOutcome::Kept
        );
        assert_eq!(
            jar.store("bmc.lan.example", "/", "lang=fr; Path=/", NOW),
            StoreOutcome::Kept
        );
        assert_eq!(
            jar.store("bmc.lan.example", "/", "wide=1; Domain=lan.example", NOW),
            StoreOutcome::Kept
        );
        assert_eq!(
            jar.store("bmc.lan.example", "/", "evil=1; Domain=other.example", NOW),
            StoreOutcome::Ignored
        );
        assert_eq!(
            jar.store("bmc.lan.example", "/", "tld=1; Domain=example", NOW),
            StoreOutcome::Ignored
        );
        assert_eq!(
            jar.header("bmc.lan.example", "/ui/page", NOW).unwrap(),
            "SID=1; lang=fr; wide=1"
        );
        assert_eq!(
            jar.header("bmc.lan.example", "/uix", NOW).unwrap(),
            "lang=fr; wide=1"
        );
        assert_eq!(
            jar.header("sw.lan.example", "/ui/x", NOW).unwrap(),
            "wide=1"
        );
        assert_eq!(jar.header("lan.example.evil", "/", NOW), None);
        // Replacement, then removal by an expiry in the past.
        jar.store("bmc.lan.example", "/ui/x", "SID=2", NOW);
        assert_eq!(
            jar.header("bmc.lan.example", "/ui/", NOW).unwrap(),
            "SID=2; lang=fr; wide=1"
        );
        assert_eq!(
            jar.store(
                "bmc.lan.example",
                "/ui/x",
                "SID=; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
                NOW
            ),
            StoreOutcome::Removed
        );
        assert_eq!(
            jar.header("bmc.lan.example", "/ui/", NOW).unwrap(),
            "lang=fr; wide=1"
        );
        // Expiry by the clock.
        jar.store("bmc.lan.example", "/", "short=1; Max-Age=10", NOW);
        assert!(
            jar.header("bmc.lan.example", "/", NOW)
                .unwrap()
                .contains("short=1")
        );
        assert!(
            !jar.header("bmc.lan.example", "/", NOW + 10)
                .unwrap()
                .contains("short=1")
        );
    }

    #[test]
    fn jar_is_bounded() {
        let jar = Jar::default();
        for i in 0..MAX_COOKIES + 10 {
            jar.store("a.example", "/", &format!("c{i}=v"), NOW);
        }
        assert_eq!(jar.len(), MAX_COOKIES);
        let h = jar.header("a.example", "/", NOW).unwrap();
        assert!(!h.contains("c0=") && h.contains(&format!("c{}=", MAX_COOKIES + 9)));
        let jar = Jar::default();
        let big = "x".repeat(MAX_COOKIE - 10);
        for i in 0..64 {
            jar.store("a.example", "/", &format!("b{i}={big}"), NOW);
        }
        assert!(jar.bytes() <= MAX_JAR_BYTES);
    }

    #[test]
    fn ip_hosts_only_take_host_cookies() {
        let jar = Jar::default();
        assert_eq!(
            jar.store("10.0.0.5", "/", "a=1; Domain=0.0.5", NOW),
            StoreOutcome::Ignored
        );
        assert_eq!(jar.store("10.0.0.5", "/", "a=1", NOW), StoreOutcome::Kept);
        assert_eq!(jar.header("10.0.0.5", "/", NOW).unwrap(), "a=1");
        assert_eq!(jar.header("110.0.0.5", "/", NOW), None);
    }
}
