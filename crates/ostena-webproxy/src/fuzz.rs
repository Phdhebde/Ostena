//! Entry points shared by the cargo-fuzz targets (`fuzz/`) and the stable
//! tests that replay their corpus. Not part of the API.

use std::sync::OnceLock;

use hyper::Method;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};

use crate::headers::{check_provenance, rewrite_request, rewrite_response};
use crate::site::{Mapping, PublicSite};
use crate::url::{AppOrigin, UrlRef, classify, parse_authority};

fn mapping() -> Option<&'static Mapping> {
    static MAPPING: OnceLock<Option<Mapping>> = OnceLock::new();
    MAPPING
        .get_or_init(|| {
            let site = PublicSite::new("abcdefghijklmnopqrstuvwxyz", "apps.example", 443).ok()?;
            let origins = vec![
                AppOrigin::parse("https://app.lan.example").ok()?,
                AppOrigin::parse("https://app.lan.example:8443").ok()?,
                AppOrigin::parse("https://[2001:db8::1]").ok()?,
            ];
            Some(Mapping::new(site, origins))
        })
        .as_ref()
}

/// The `CONNECT` request of an isolated browser: what is accepted names one
/// destination, that reads the same when written again.
pub fn connect(data: &[u8]) {
    if let Ok((host, port)) = crate::egress::parse_connect(data) {
        let again = format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\n");
        assert_eq!(
            crate::egress::parse_connect(again.as_bytes()),
            Ok((host, port))
        );
    }
}

/// Never asked: the answers are made here.
struct NoProvider;

impl crate::identity::Provider for NoProvider {
    fn ask(&self, _: bool, _: String) -> crate::identity::Asking<'_> {
        Box::pin(std::future::ready(Err(String::new())))
    }
}

/// The messages of an isolated browser, that a hostile page may control:
/// a first byte for the rights, then one message by line.
///
/// Properties: a request that goes on is for an allowed origin and a method
/// the session has; the size read in an image is never zero.
pub fn browser(data: &[u8]) {
    use crate::error::{Code, Denial};
    use crate::isolated::{cdp, control, files, keys};
    static ORIGINS: OnceLock<Vec<AppOrigin>> = OnceLock::new();
    let origins = ORIGINS.get_or_init(|| {
        AppOrigin::parse("https://app.lan.example")
            .into_iter()
            .collect()
    });
    let Some((rights, data)) = data.split_first() else {
        return;
    };
    let read_only = rights & 1 != 0;
    let rules = control::Rules {
        session: "fuzz".into(),
        origins: origins.clone(),
        read_only,
        paths: Vec::new(),
        upload: rights & 2 != 0,
        download: rights & 4 != 0,
        identity: Some(crate::identity::Identity {
            url: "https://bastion.example/sso".into(),
            provider: std::sync::Arc::new(NoProvider),
        }),
    };
    let journal = std::sync::Arc::new(crate::journal::MemoryJournal::default());
    let mut control = control::Control::new(rules, journal);
    let mut keyboard = keys::Keyboard::default();
    for line in data.split(|b| *b == b'\n').take(16) {
        if let Some((width, height)) = ostena_recorder::jpeg::size(line) {
            assert!(width > 0 && height > 0);
        }
        if let [a, b, c, d, pressed, ..] = line {
            let _ = keyboard.key(u32::from_be_bytes([*a, *b, *c, *d]), pressed & 1 != 0);
        }
        if let Ok(text) = std::str::from_utf8(line) {
            let _ = files::told(text);
            let _ = files::data_url(text);
        }
        let params = match cdp::parse(line) {
            Ok(cdp::Message::Event { params, .. }) => params,
            Ok(cdp::Message::Answer { result, .. }) => {
                let _ = files::piece(&result);
                continue;
            }
            Err(_) => continue,
        };
        let command = match control.decide("", &params) {
            control::Outcome::Go((command, _)) | control::Outcome::Denied((command, _), _) => {
                command
            }
            control::Outcome::Assert(asked) => {
                let refused = Denial::new(Code::Assertion, asked.parameters.as_str());
                let (command, _) = control.answer(&asked, Err(refused));
                assert_eq!(command, "Fetch.fulfillRequest");
                let _ = crate::identity::posting_page("https://app/", &asked.parameters);
                continue;
            }
            control::Outcome::File(taken) => {
                assert!(rights & 4 != 0);
                assert!(ostena_frame::payload::FileName::new(&taken.name).is_ok());
                continue;
            }
        };
        if command == "Fetch.failRequest" {
            continue;
        }
        let url = params["request"]["url"].as_str().unwrap_or_default();
        let answered =
            params["responseStatusCode"].is_u64() || params["responseErrorReason"].is_string();
        let local = ["data:", "blob:", "about:"]
            .iter()
            .any(|s| url.starts_with(s));
        if answered || local {
            continue;
        }
        let known = matches!(classify(url), Ok(UrlRef::Https { host, port, .. })
            if origins.iter().any(|o| o.matches(&host, port)));
        assert!(known, "foreign origin");
        let method = params["request"]["method"].as_str().unwrap_or_default();
        assert!(!read_only || ["GET", "HEAD", "OPTIONS"].contains(&method));
    }
}

/// URL classification and translation, both ways, on arbitrary text.
///
/// Properties: a translated URL to the browser is relative or names a
/// public origin of the session; translating it back gives the original
/// origin.
pub fn url(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = AppOrigin::parse(text);
    let _ = parse_authority(text);
    let Some(m) = mapping() else { return };
    if let Ok(public) = m.to_public(text) {
        match classify(text) {
            Ok(UrlRef::Relative) => assert_eq!(public, text),
            Ok(UrlRef::Https { .. }) => {
                let back = m.to_upstream(&public);
                assert!(back.is_some(), "public URL not recognised: {public}");
            }
            Err(e) => unreachable!("translated an unreadable URL: {e}"),
        }
    }
    let _ = m.to_upstream(text);
}

/// Header rewriting on arbitrary headers: lines `name: value`.
pub fn headers(data: &[u8]) {
    let Some(m) = mapping() else { return };
    let mut map = HeaderMap::new();
    for line in data.split(|b| *b == b'\n').take(64) {
        let Some(colon) = line.iter().position(|b| *b == b':') else {
            continue;
        };
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(&line[..colon]),
            HeaderValue::from_bytes(line[colon + 1..].trim_ascii()),
        ) else {
            continue;
        };
        map.append(name, value);
    }
    let _ = check_provenance(&Method::POST, &map, m);
    let mut req = map.clone();
    if rewrite_request(&mut req, m, 1).is_ok() {
        assert!(!req.contains_key("cookie"));
        assert_eq!(req.get_all("host").iter().count(), 1);
    }
    let mut resp = map;
    if rewrite_response(&mut resp, m).is_ok() {
        assert!(!resp.contains_key("set-cookie"));
        if let Some(l) = resp.get("location").and_then(|v| v.to_str().ok()) {
            assert!(matches!(classify(l), Ok(UrlRef::Relative)) || m.to_upstream(l).is_some());
        }
    }
}

/// `Set-Cookie` parsing, cookie dates and the jar on arbitrary input:
/// lines stored for one host, then the header computed for two hosts.
///
/// Properties: the jar stays within its bounds, and never sends a cookie
/// to a host outside the domain it was stored for.
pub fn cookie(data: &[u8]) {
    use crate::cookie::{Jar, MAX_COOKIES, MAX_JAR_BYTES, cookie_date, parse_set_cookie};
    const NOW: i64 = 1_796_000_000;
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let jar = Jar::default();
    for line in text.lines().take(512) {
        let _ = cookie_date(line);
        let _ = parse_set_cookie(line, NOW);
        jar.store("app.lan.example", "/ui/page", line, NOW);
    }
    assert!(jar.len() <= MAX_COOKIES);
    assert!(jar.bytes() <= MAX_JAR_BYTES);
    let _ = jar.header("app.lan.example", "/ui/page", NOW);
    assert_eq!(jar.header("other.example", "/", NOW), None);
    assert_eq!(jar.header("example", "/", NOW), None);
}

/// The login page of an application (ADR-0030, amendment of 2026-12-23),
/// on arbitrary bytes.
///
/// Properties: the fields taken stay within the bounds and never repeat a
/// configured field; a page accepted asks for the password.
pub fn form(data: &[u8]) {
    use crate::form::{
        MAX_FIELD_NAME, MAX_FIELD_VALUE, MAX_FIELDS, MAX_FIELDS_BYTES, asks_for_password,
        login_form,
    };
    let Some(origin) = mapping().and_then(|m| m.origin(0)) else {
        return;
    };
    let asked = asks_for_password(data, "p");
    let Ok(fields) = login_form(data, origin, "/login", "u", "p") else {
        return;
    };
    assert!(asked);
    assert!(fields.hidden.len() <= MAX_FIELDS);
    let mut bytes = 0;
    for (name, value) in fields.hidden.iter().chain(&fields.button) {
        assert!(!name.is_empty() && name != "u" && name != "p");
        assert!(name.len() <= MAX_FIELD_NAME && value.len() <= MAX_FIELD_VALUE);
        bytes += name.len() + value.len();
    }
    assert!(bytes <= MAX_FIELDS_BYTES);
}
