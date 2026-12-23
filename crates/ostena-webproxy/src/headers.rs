//! Header rewriting, both ways (ADR-0030, section 5).

use hyper::Method;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};

use crate::error::{Code, Denial};
use crate::site::Mapping;

/// Connection-specific headers (RFC 9110, § 7.6.1), never forwarded.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Request headers that belong to the bastion or would describe it.
const REQUEST_DROPPED: [&str; 6] = ["cookie", "forwarded", "x-real-ip", "via", "expect", "host"];

/// Request header prefixes that belong to the bastion or describe it.
const REQUEST_DROPPED_PREFIXES: [&str; 2] = ["x-ostena-", "x-forwarded-"];

/// Response headers of the application that never reach the browser:
/// cookies (kept on the bastion), what would outlive the session or act on
/// the public origin, reporting endpoints, banners, and what the bastion
/// imposes itself.
const RESPONSE_DROPPED: [&str; 22] = [
    "set-cookie",
    "set-cookie2",
    "strict-transport-security",
    "alt-svc",
    "clear-site-data",
    "public-key-pins",
    "public-key-pins-report-only",
    "expect-ct",
    "report-to",
    "reporting-endpoints",
    "nel",
    "server",
    "x-powered-by",
    "x-content-type-options",
    "referrer-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
    "origin-agent-cluster",
    "permissions-policy",
    "cache-control",
    "pragma",
];

/// Removes the hop-by-hop headers, and those named by `Connection`.
fn drop_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

/// Whether the method is allowed in read-only mode.
pub fn is_safe(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Checks where a browser request comes from (`Origin`, fetch metadata).
///
/// # Errors
///
/// [`Code::ForeignOrigin`] for an `Origin` outside the session, a
/// cross-site request, or a same-site request that is neither a `GET`
/// navigation nor from a session origin.
pub fn check_provenance(
    method: &Method,
    headers: &HeaderMap,
    mapping: &Mapping,
) -> Result<(), Denial> {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let origin = origins.next();
    if origins.next().is_some() {
        return Err(Denial::new(
            Code::ForeignOrigin,
            "plusieurs en-têtes Origin",
        ));
    }
    let from_session = match origin.map(HeaderValue::to_str) {
        None | Some(Ok("null")) => false,
        Some(Ok(v)) if mapping.to_upstream(v).is_some() && !v["https://".len()..].contains('/') => {
            true
        }
        Some(_) => {
            return Err(Denial::new(
                Code::ForeignOrigin,
                "en-tête Origin hors des origines de la session",
            ));
        }
    };
    let site = headers
        .get("sec-fetch-site")
        .map(|v| v.to_str().unwrap_or("invalid"));
    match site {
        None | Some("none" | "same-origin") => Ok(()),
        Some("same-site") => {
            let navigate = headers
                .get("sec-fetch-mode")
                .is_some_and(|v| v.as_bytes() == b"navigate");
            if from_session || (navigate && *method == Method::GET) {
                Ok(())
            } else {
                Err(Denial::new(
                    Code::ForeignOrigin,
                    "requête d'un site voisin hors de la session",
                ))
            }
        }
        Some(_) => Err(Denial::new(Code::ForeignOrigin, "requête d'un autre site")),
    }
}

/// Rewrites the headers of a browser request for origin `index`: `Host`,
/// `Origin` and `Referer` translated, connection and bastion headers and
/// the browser cookies removed.
///
/// # Errors
///
/// [`Code::BadRequest`] if a header value cannot be rebuilt.
pub fn rewrite_request(
    headers: &mut HeaderMap,
    mapping: &Mapping,
    index: usize,
) -> Result<(), Denial> {
    drop_hop_by_hop(headers);
    for name in REQUEST_DROPPED {
        headers.remove(name);
    }
    let prefixed: Vec<HeaderName> = headers
        .keys()
        .filter(|k| {
            REQUEST_DROPPED_PREFIXES
                .iter()
                .any(|p| k.as_str().starts_with(p))
        })
        .cloned()
        .collect();
    for name in prefixed {
        headers.remove(name);
    }
    let origin = mapping
        .origin(index)
        .ok_or_else(|| Denial::new(Code::UnknownHost, "origine inconnue"))?;
    headers.insert(header::HOST, value(&origin.authority())?);
    if let Some(v) = headers.get(header::ORIGIN)
        && v.as_bytes() != b"null"
    {
        let up = v
            .to_str()
            .ok()
            .and_then(|v| mapping.to_upstream(v))
            .ok_or_else(|| Denial::new(Code::ForeignOrigin, "Origin non traduisible"))?;
        headers.insert(header::ORIGIN, value(&up)?);
    }
    if let Some(v) = headers.get(header::REFERER) {
        match v.to_str().ok().and_then(|v| mapping.to_upstream(v)) {
            Some(up) => {
                headers.insert(header::REFERER, value(&up)?);
            }
            None => {
                headers.remove(header::REFERER);
            }
        }
    }
    Ok(())
}

fn value(s: &str) -> Result<HeaderValue, Denial> {
    HeaderValue::from_str(s).map_err(|_| Denial::new(Code::BadRequest, "valeur d'en-tête invalide"))
}

/// What the rewriting of a response removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResponseRewrite {
    /// `Set-Cookie` headers removed (captured by the jar, if any).
    pub cookies: usize,
}

/// Rewrites the headers of an application response: `Location` translated
/// or refused, `Content-Location`, `Refresh` and
/// `Access-Control-Allow-Origin` translated or removed, cookies and
/// dropped headers removed. The security headers are added by the caller.
///
/// # Errors
///
/// [`Code::RedirectDenied`] if `Location` names an origin outside the list
/// or cannot be read.
pub fn rewrite_response(
    headers: &mut HeaderMap,
    mapping: &Mapping,
) -> Result<ResponseRewrite, Denial> {
    drop_hop_by_hop(headers);
    let cookies = headers.get_all(header::SET_COOKIE).iter().count();
    for name in RESPONSE_DROPPED {
        headers.remove(name);
    }
    let mut locations = headers.get_all(header::LOCATION).iter();
    if let Some(v) = locations.next() {
        if locations.next().is_some() {
            return Err(Denial::new(
                Code::RedirectDenied,
                "plusieurs en-têtes Location",
            ));
        }
        let public = v
            .to_str()
            .map_err(|_| Denial::new(Code::RedirectDenied, "Location illisible"))
            .and_then(|v| {
                mapping
                    .to_public(v)
                    .map_err(|r| Denial::new(Code::RedirectDenied, r))
            })?;
        headers.insert(
            header::LOCATION,
            HeaderValue::from_str(&public)
                .map_err(|_| Denial::new(Code::RedirectDenied, "Location invalide"))?,
        );
    }
    translate_or_drop(headers, header::CONTENT_LOCATION, |v| {
        mapping.to_public(v).ok()
    });
    translate_or_drop(headers, HeaderName::from_static("refresh"), |v| {
        refresh(v, mapping)
    });
    translate_or_drop(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, |v| {
        if v == "*" || v == "null" {
            Some(v.to_owned())
        } else {
            match mapping.to_public(v).ok()? {
                p if p.starts_with("https://") && !p["https://".len()..].contains('/') => Some(p),
                _ => None,
            }
        }
    });
    Ok(ResponseRewrite { cookies })
}

/// Keeps a single value of `name`, translated by `f`, or removes it.
fn translate_or_drop(
    headers: &mut HeaderMap,
    name: HeaderName,
    f: impl Fn(&str) -> Option<String>,
) {
    let mut all = headers.get_all(&name).iter();
    let (Some(first), None) = (all.next(), all.next()) else {
        headers.remove(&name);
        return;
    };
    match first
        .to_str()
        .ok()
        .and_then(f)
        .and_then(|v| HeaderValue::from_str(&v).ok())
    {
        Some(v) => {
            headers.insert(name, v);
        }
        None => {
            headers.remove(name);
        }
    }
}

/// `Refresh: <seconds>[; url=<url>]`, its URL translated.
fn refresh(v: &str, mapping: &Mapping) -> Option<String> {
    let (delay, rest) = match v.find([';', ',']) {
        Some(i) => (&v[..i], &v[i + 1..]),
        None => (v, ""),
    };
    let delay = delay.trim();
    if delay.is_empty() || !delay.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let rest = rest.trim_start();
    if rest.is_empty() {
        return Some(delay.to_owned());
    }
    let url = rest
        .get(..4)
        .filter(|p| p.eq_ignore_ascii_case("url="))
        .map_or(rest, |_| &rest[4..])
        .trim();
    let url = url
        .strip_prefix('\'')
        .and_then(|u| u.strip_suffix('\''))
        .or_else(|| url.strip_prefix('"').and_then(|u| u.strip_suffix('"')))
        .unwrap_or(url);
    mapping
        .to_public(url)
        .ok()
        .map(|u| format!("{delay}; url={u}"))
}

/// The security headers imposed on every response of origin `index`.
pub fn security_headers(mapping: &Mapping, index: usize) -> Vec<(HeaderName, HeaderValue)> {
    let others: Vec<String> = (0..mapping.len())
        .filter(|i| *i != index)
        .map(|i| mapping.site.origin(i))
        .collect();
    let list = others.join(" ");
    let wss: Vec<String> = others
        .iter()
        .map(|o| o.replacen("https://", "wss://", 1))
        .collect();
    let sep = |s: &str| {
        if s.is_empty() {
            String::new()
        } else {
            format!(" {s}")
        }
    };
    let csp = format!(
        "default-src 'self'{l} data: blob: 'unsafe-inline' 'unsafe-eval'; \
         connect-src 'self'{l}{w}; frame-ancestors 'self'{l}; form-action 'self'{l}; \
         base-uri 'self'; object-src 'none'",
        l = sep(&list),
        w = sep(&wss.join(" ")),
    );
    let mut out = vec![(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp).unwrap_or(HeaderValue::from_static("default-src 'none'")),
    )];
    for (name, v) in [
        ("strict-transport-security", "max-age=63072000"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "same-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-site"),
        ("origin-agent-cluster", "?1"),
        (
            "permissions-policy",
            "accelerometer=(), autoplay=(), bluetooth=(), camera=(), \
             clipboard-read=(), clipboard-write=(self), display-capture=(), \
             fullscreen=(self), geolocation=(), gyroscope=(), hid=(), \
             magnetometer=(), microphone=(), midi=(), payment=(), \
             publickey-credentials-create=(), publickey-credentials-get=(), \
             serial=(), usb=(), xr-spatial-tracking=()",
        ),
        ("cache-control", "no-store"),
    ] {
        out.push((HeaderName::from_static(name), HeaderValue::from_static(v)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::site::PublicSite;
    use crate::url::AppOrigin;

    const TOKEN: &str = "abcdefghijklmnopqrstuvwxyz";

    fn mapping() -> Mapping {
        Mapping::new(
            PublicSite::new(TOKEN, "apps.example", 443).unwrap(),
            vec![
                AppOrigin::parse("https://sw.lan.example").unwrap(),
                AppOrigin::parse("https://sw.lan.example:8443").unwrap(),
            ],
        )
    }

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn request_rewriting() {
        let m = mapping();
        let p0 = m.site.origin(0);
        let mut h = map(&[
            ("host", &m.site.host(0)),
            ("origin", &p0),
            ("referer", &format!("{p0}/page?x=1")),
            ("cookie", "a=b"),
            ("connection", "keep-alive, x-secret"),
            ("x-secret", "1"),
            ("x-ostena-session", "s"),
            ("x-forwarded-for", "10.0.0.1"),
            ("forwarded", "for=10.0.0.1"),
            ("accept", "*/*"),
        ]);
        rewrite_request(&mut h, &m, 1).unwrap();
        assert_eq!(h["host"], "sw.lan.example:8443");
        assert_eq!(h["origin"], "https://sw.lan.example");
        assert_eq!(h["referer"], "https://sw.lan.example/page?x=1");
        for gone in [
            "cookie",
            "connection",
            "x-secret",
            "x-ostena-session",
            "x-forwarded-for",
            "forwarded",
        ] {
            assert!(!h.contains_key(gone), "{gone}");
        }
        assert_eq!(h["accept"], "*/*");

        let mut h = map(&[("referer", "https://elsewhere.example/")]);
        rewrite_request(&mut h, &m, 0).unwrap();
        assert!(!h.contains_key("referer"));
        let mut h = map(&[("origin", "https://elsewhere.example")]);
        assert_eq!(
            rewrite_request(&mut h, &m, 0).unwrap_err().code,
            Code::ForeignOrigin
        );
    }

    #[test]
    fn provenance() {
        let m = mapping();
        let p1 = m.site.origin(1);
        let ok = |pairs: &[(&str, &str)], method: Method| {
            check_provenance(&method, &map(pairs), &m).is_ok()
        };
        assert!(ok(&[], Method::POST));
        assert!(ok(
            &[("origin", &p1), ("sec-fetch-site", "same-site")],
            Method::POST
        ));
        assert!(ok(&[("sec-fetch-site", "same-origin")], Method::POST));
        assert!(ok(
            &[
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "navigate")
            ],
            Method::GET
        ));
        assert!(!ok(
            &[
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "navigate")
            ],
            Method::POST
        ));
        assert!(!ok(&[("sec-fetch-site", "same-site")], Method::GET));
        assert!(!ok(&[("sec-fetch-site", "cross-site")], Method::GET));
        assert!(!ok(&[("origin", "https://portal.example")], Method::GET));
        assert!(!ok(&[("origin", &format!("{p1}/x"))], Method::GET));
        assert!(!ok(&[("origin", &p1), ("origin", &p1)], Method::GET));
        assert!(ok(&[("origin", "null")], Method::GET));
    }

    #[test]
    fn response_rewriting() {
        let m = mapping();
        let mut h = map(&[
            ("location", "https://sw.lan.example:8443/next"),
            ("set-cookie", "sid=1; HttpOnly"),
            ("set-cookie", "b=2"),
            ("strict-transport-security", "max-age=1; includeSubDomains"),
            ("clear-site-data", "\"*\""),
            ("content-location", "https://other.example/"),
            ("refresh", "0; url=https://sw.lan.example/x"),
            ("access-control-allow-origin", "https://sw.lan.example"),
            ("content-type", "text/html"),
        ]);
        let r = rewrite_response(&mut h, &m).unwrap();
        assert_eq!(r.cookies, 2);
        assert_eq!(h["location"], format!("{}/next", m.site.origin(1)));
        assert_eq!(h["refresh"], format!("0; url={}/x", m.site.origin(0)));
        assert_eq!(h["access-control-allow-origin"], m.site.origin(0));
        for gone in [
            "set-cookie",
            "strict-transport-security",
            "clear-site-data",
            "content-location",
        ] {
            assert!(!h.contains_key(gone), "{gone}");
        }
        assert_eq!(h["content-type"], "text/html");

        for bad in [
            "http://127.0.0.1/",
            "https://127.0.0.1/",
            "https://evil.example/",
            "/\\evil.example",
        ] {
            let mut h = map(&[("location", bad)]);
            assert_eq!(
                rewrite_response(&mut h, &m).unwrap_err().code,
                Code::RedirectDenied,
                "{bad}"
            );
        }
        let mut h = map(&[("location", "/relative")]);
        rewrite_response(&mut h, &m).unwrap();
        assert_eq!(h["location"], "/relative");
        let mut h = map(&[("refresh", "5; url='https://evil.example/'")]);
        rewrite_response(&mut h, &m).unwrap();
        assert!(!h.contains_key("refresh"));
    }

    #[test]
    fn security_headers_name_the_other_origins_only() {
        let m = mapping();
        let h = security_headers(&m, 0);
        let csp = h[0].1.to_str().unwrap();
        assert!(csp.contains(&m.site.origin(1)));
        assert!(!csp.contains(&m.site.origin(0)));
        assert!(csp.contains("object-src 'none'"));
        assert!(
            h.iter()
                .any(|(n, v)| n == "cache-control" && v == "no-store")
        );
    }
}
