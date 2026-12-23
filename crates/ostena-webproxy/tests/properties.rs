//! Properties of the translation of URLs, origins and headers.

#![allow(clippy::unwrap_used, reason = "test helpers outside #[test] functions")]

use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use ostena_webproxy::cookie::{Jar, MAX_COOKIES, parse_set_cookie};
use ostena_webproxy::headers::{rewrite_request, rewrite_response};
use ostena_webproxy::url::{UrlRef, classify};
use ostena_webproxy::{AppOrigin, Mapping, PublicSite};
use proptest::prelude::*;

const TOKEN: &str = "abcdefghijklmnopqrstuvwxyz";

fn mapping() -> Mapping {
    Mapping::new(
        PublicSite::new(TOKEN, "apps.example", 443).unwrap(),
        vec![
            AppOrigin::parse("https://app.lan.example").unwrap(),
            AppOrigin::parse("https://app.lan.example:8443").unwrap(),
            AppOrigin::parse("https://10.0.0.5").unwrap(),
        ],
    )
}

fn path() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        "/[!-~&&[^\\\\]]{0,40}",
        "\\?[!-~]{0,20}",
        "#[!-~]{0,20}",
    ]
}

fn host() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9-]{0,10}(\\.[a-z][a-z0-9-]{0,10}){1,3}"
}

proptest! {
    #[test]
    fn allowed_origins_round_trip(i in 0usize..3, p in path()) {
        let m = mapping();
        let upstream = format!("{}{p}", m.origin(i).unwrap());
        let public = m.to_public(&upstream).unwrap();
        let expected = format!("https://{}{p}", PublicSite::new(TOKEN, "apps.example", 443).unwrap().host(i));
        prop_assert_eq!(&public, &expected);
        prop_assert_eq!(m.to_upstream(&public), Some(upstream));
    }

    #[test]
    fn other_hosts_are_never_translated(h in host(), port in 1u16.., p in path()) {
        prop_assume!(h != "app.lan.example");
        let m = mapping();
        let a = format!("https://{h}:{port}{p}");
        let b = format!("//{h}{p}");
        let c = format!("http://app.lan.example{p}");
        prop_assert!(m.to_public(&a).is_err());
        prop_assert!(m.to_public(&b).is_err());
        prop_assert!(m.to_public(&c).is_err());
    }

    #[test]
    fn translation_never_leaks_an_upstream_authority(s in "[ -~]{0,80}") {
        let m = mapping();
        if let Ok(out) = m.to_public(&s) {
            match classify(&s) {
                Ok(UrlRef::Relative) => prop_assert_eq!(out, s),
                Ok(UrlRef::Https { .. }) => {
                    let prefix = format!("https://{TOKEN}");
                    prop_assert!(out.starts_with(&prefix));
                    prop_assert!(m.to_upstream(&out).is_some());
                }
                Err(_) => prop_assert!(false, "translated an unreadable URL"),
            }
        }
    }

    #[test]
    fn foreign_public_hosts_are_not_session_hosts(h in host()) {
        let site = PublicSite::new(TOKEN, "apps.example", 443).unwrap();
        prop_assume!(!h.starts_with(TOKEN));
        prop_assert_eq!(site.index_of_host(&h, 16), None);
        let sub = format!("{h}.apps.example");
        prop_assert_eq!(site.index_of_host(&sub, 16), None);
    }

    #[test]
    fn rewritten_headers_never_carry_cookies(
        headers in prop::collection::vec(
            (
                prop_oneof![
                    Just("cookie"), Just("set-cookie"), Just("Set-Cookie2"),
                    Just("connection"), Just("x-ostena-grant"), Just("x-forwarded-host"),
                    Just("location"), Just("origin"), Just("referer"), Just("accept"),
                    Just("upgrade"), Just("transfer-encoding"), Just("host"),
                ],
                "[ -~]{0,40}",
            ),
            0..12,
        )
    ) {
        let m = mapping();
        let mut map = HeaderMap::new();
        for (k, v) in &headers {
            if let Ok(v) = HeaderValue::from_str(v) {
                map.append(HeaderName::from_bytes(k.as_bytes()).unwrap(), v);
            }
        }
        let mut req = map.clone();
        if rewrite_request(&mut req, &m, 2).is_ok() {
            for gone in ["cookie", "connection", "x-ostena-grant", "x-forwarded-host", "upgrade", "transfer-encoding"] {
                prop_assert!(!req.contains_key(gone));
            }
            prop_assert_eq!(req.get_all("host").iter().count(), 1);
            prop_assert_eq!(&req["host"], "10.0.0.5");
        }
        let mut resp = map;
        if rewrite_response(&mut resp, &m).is_ok() {
            prop_assert!(!resp.contains_key("set-cookie"));
            prop_assert!(!resp.contains_key("set-cookie2"));
            if let Some(l) = resp.get("location") {
                let l = l.to_str().unwrap();
                prop_assert!(matches!(classify(l), Ok(UrlRef::Relative)) || m.to_upstream(l).is_some());
            }
        }
    }
}

const NOW: i64 = 1_796_000_000;

proptest! {
    #[test]
    fn set_cookie_keeps_name_and_value(
        name in "[A-Za-z0-9_.!#$&*+^`|~-]{1,20}",
        value in "[!#-+--:<-~]{0,40}",
        max_age in 1i64..1_000_000,
    ) {
        prop_assume!(!name.starts_with("__"));
        let c = parse_set_cookie(&format!("{name}={value}; Max-Age={max_age}; Path=/p"), NOW).unwrap();
        prop_assert_eq!(c.name, name);
        prop_assert_eq!(c.value, value);
        prop_assert_eq!(c.expires, Some(NOW + max_age));
        prop_assert_eq!(c.path.as_deref(), Some("/p"));
    }

    #[test]
    fn jar_only_sends_to_matching_hosts(
        lines in prop::collection::vec("[ -~]{0,60}", 0..40),
        other in host(),
    ) {
        prop_assume!(!other.ends_with("lan.example"));
        let jar = Jar::default();
        for l in &lines {
            jar.store("app.lan.example", "/", l, NOW);
        }
        prop_assert!(jar.len() <= MAX_COOKIES);
        prop_assert_eq!(jar.header(&other, "/", NOW), None);
    }

    #[test]
    fn expired_cookies_are_never_sent(n in 1usize..20, age in 1i64..1000) {
        let jar = Jar::default();
        for i in 0..n {
            jar.store("a.example", "/", &format!("c{i}=v; Max-Age={age}"), NOW);
        }
        prop_assert!(jar.header("a.example", "/", NOW).is_some());
        prop_assert_eq!(jar.header("a.example", "/", NOW + age), None);
    }
}
