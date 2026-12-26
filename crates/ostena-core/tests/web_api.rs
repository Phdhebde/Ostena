//! The web listener against an in-memory store (ADR-0020): the route
//! enumeration test (every refusal on every route of the table), the
//! session cookie, CSRF, security headers, bounds and TLS groups. No
//! database: `tests/web_pg.rs` covers the PostgreSQL store.

#![allow(clippy::unwrap_used, reason = "test")]

mod web_stub;

use std::net::IpAddr;

use hyper::StatusCode;
use ostena_common::api::web::{LoginSessionList, SessionInfo};
use ostena_core::web::portal::{Asset, Portal, Variant};
use ostena_core::web::routes::{Access, ROUTES, Verb};
use ostena_core::web::session::SessionEnd;
use ostena_core::web::{OPENAPI, SECURITY_HEADERS, WebSettings};
use ostena_crypto::tls::WebGroups;
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use web_stub::{Connection, Fixture, ORIGIN, Reply, bare, cookie, login_body, now, request};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn settings() -> WebSettings {
    WebSettings::new(ORIGIN.into())
}

const ID: &str = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";

/// A concrete path for a pattern.
fn concrete(pattern: &str) -> String {
    pattern.replace("{id}", ID)
}

/// A body the route would accept, so that only the check under test fails.
fn body_for(path: &str, method: Verb) -> String {
    match (method, path) {
        (Verb::Post, "/api/v1/session") => login_body("alice"),
        (Verb::Post, "/api/v1/session/reauthenticate") => {
            r#"{"password":"good","totp":"123456"}"#.into()
        }
        (Verb::Delete, "/api/v1/login-sessions/{id}") => r#"{"reason":"test"}"#.into(),
        (Verb::Post, "/api/v1/session/negotiate" | "/api/v1/session/second-factor") => {
            r#"{"totp":"123456"}"#.into()
        }
        _ => String::new(),
    }
}

/// Every security header, with its value, and no `Server` header.
fn assert_secured(reply: &Reply, at: &str) {
    for (name, value) in SECURITY_HEADERS {
        assert_eq!(
            reply.headers.get(*name).map(|v| v.to_str().unwrap()),
            Some(*value),
            "{at}: {name}"
        );
    }
    assert!(reply.headers.get("server").is_none(), "{at}: server");
    assert!(reply.headers.get("cache-control").is_some(), "{at}: cache");
    assert!(reply.headers.get("content-encoding").is_none(), "{at}");
}

#[test]
fn public_routes_are_a_closed_list() {
    let public: Vec<_> = ROUTES
        .iter()
        .filter(|r| r.access == Access::Public)
        .map(|r| (r.method, r.path))
        .collect();
    assert_eq!(
        public,
        [
            (Verb::Get, "/"),
            (Verb::Get, "/api/v1/health"),
            (Verb::Post, "/api/v1/csp-report"),
            (Verb::Post, "/api/v1/session"),
            (Verb::Post, "/api/v1/session/negotiate"),
            (Verb::Get, "/api/v1/sso/providers"),
            (Verb::Get, "/api/v1/notice"),
            (Verb::Get, "/api/v1/sso/oidc/start"),
            (Verb::Get, "/api/v1/sso/oidc/callback"),
            (Verb::Get, "/api/v1/sso/saml/start"),
            (Verb::Post, "/api/v1/sso/saml/acs"),
            (Verb::Post, "/api/v1/sso/saml/slo"),
            (Verb::Get, "/api/v1/sso/saml/slo"),
            (Verb::Post, "/api/v1/sso/oidc/backchannel-logout"),
            (Verb::Post, "/api/v1/webauthn/challenge"),
            (Verb::Get, "/api/v1/federation/oidc/authorize"),
            (Verb::Get, "/.well-known/openid-configuration"),
            (Verb::Get, "/api/v1/federation/oidc/keys"),
            (Verb::Post, "/api/v1/federation/oidc/token"),
            (Verb::Get, "/api/v1/federation/oidc/userinfo"),
            (Verb::Post, "/api/v1/federation/oidc/userinfo"),
            (Verb::Get, "/api/v1/federation/saml/sso"),
            (Verb::Post, "/api/v1/federation/saml/sso"),
            (Verb::Get, "/api/v1/federation/saml/metadata"),
            (Verb::Get, "/api/v1/federation/saml/metadata-rsa"),
            // The token of the link is the proof (ADR-0052).
            (Verb::Post, "/api/v1/invitation"),
            (Verb::Post, "/api/v1/invitation/accept"),
        ]
    );
}

/// The enumeration test of ADR-0020: walks the table itself, so that a
/// route added without a test is covered.
#[test]
#[expect(clippy::too_many_lines, reason = "one pass over the whole route table")]
fn every_route_refuses_what_it_must() {
    runtime().block_on(async {
        let f = Fixture::start(settings(), 600).await;
        let stub = &f.stub;
        let now = now();
        let (user, d) = cookie();
        stub.insert(d, "alice", |_| {});
        let (admin, d) = cookie();
        stub.insert(d, "root", |_| {});
        let (stale_admin, d) = cookie();
        stub.insert(d, "root", |r| r.authenticated_at = now - 301);
        let (unknown, _) = cookie();
        let (expired, d) = cookie();
        stub.insert(d, "root", |r| {
            r.authenticated_at = now - 100;
            r.last_activity_at = now - 10;
            r.expires_at = now - 1;
        });
        let (revoked, d) = cookie();
        stub.insert(d, "root", |r| r.revoked = true);
        let (disabled, d) = cookie();
        stub.insert(d, "root", |r| r.user_active = false);
        let (idle, d) = cookie();
        stub.insert(d, "root", |r| {
            r.authenticated_at = now - 1000;
            r.last_activity_at = now - 901;
        });
        let refused = [
            None,
            Some(unknown.as_str()),
            Some(expired.as_str()),
            Some(revoked.as_str()),
            Some(disabled.as_str()),
            Some(idle.as_str()),
            Some("not-a-cookie"),
        ];

        for route in ROUTES {
            let method = route.method.method();
            let method = method.as_str();
            let path = concrete(route.path);
            let body = body_for(route.path, route.method);
            let at = format!("{method} {path}");

            if route.access != Access::Public {
                let before = stub.effects();
                for cookie in refused {
                    let reply = f.send(request(method, &path, cookie, &body)).await;
                    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{at} {cookie:?}");
                    assert_eq!(reply.code(), "WEB-E001", "{at} {cookie:?}");
                    assert!(reply.cookie().is_none(), "{at}");
                    assert_secured(&reply, &at);
                }
                assert_eq!(stub.effects(), before, "{at}: no effect without a session");
            }
            if let Access::Role(_) = route.access {
                let before = stub.effects();
                let reply = f.send(request(method, &path, Some(&user), &body)).await;
                assert_eq!(reply.status, StatusCode::FORBIDDEN, "{at}");
                assert_eq!(reply.code(), "WEB-E004", "{at}");
                assert_secured(&reply, &at);
                assert!(stub.effects() <= before + 1, "{at}: at most the activity");
            }
            if route.fresh {
                let reply = f
                    .send(request(method, &path, Some(&stale_admin), &body))
                    .await;
                assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{at}");
                assert_eq!(reply.code(), "WEB-E007", "{at}");
            }
            if route.method != Verb::Get && route.csrf {
                let session = (route.access != Access::Public).then_some(admin.as_str());
                let cookie_header = session.map(|c| format!("__Host-ostena_session={c}"));
                let cases: [(&[(&str, &str)], &str); 9] = [
                    (&[("origin", "")], "WEB-E002"),
                    (&[("origin", "https://evil.test")], "WEB-E002"),
                    (&[("origin", "https://core.test/")], "WEB-E002"),
                    (&[("origin", "http://core.test")], "WEB-E002"),
                    (&[("origin", "null")], "WEB-E002"),
                    (&[("sec-fetch-site", "cross-site")], "WEB-E003"),
                    (&[("sec-fetch-site", "same-site")], "WEB-E003"),
                    (&[("content-type", "text/plain")], "WEB-E003"),
                    (
                        &[("content-type", "application/x-www-form-urlencoded")],
                        "WEB-E003",
                    ),
                ];
                let before = stub.effects();
                for (changes, code) in cases {
                    let mut builder = hyper::Request::builder()
                        .method(method)
                        .uri(&path)
                        .header("host", "core.test");
                    for (name, default) in [
                        ("origin", ORIGIN),
                        ("sec-fetch-site", "same-origin"),
                        ("content-type", "application/json"),
                    ] {
                        let value = changes
                            .iter()
                            .find(|(n, _)| *n == name)
                            .map_or(default, |(_, v)| *v);
                        if !value.is_empty() {
                            builder = builder.header(name, value);
                        }
                    }
                    if let Some(c) = &cookie_header {
                        builder = builder.header("cookie", c);
                    }
                    let req = builder
                        .body(http_body_util::Full::new(hyper::body::Bytes::from(
                            body.clone(),
                        )))
                        .unwrap();
                    let reply = f.send(req).await;
                    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{at} {changes:?}");
                    assert_eq!(reply.code(), code, "{at} {changes:?}");
                    assert_secured(&reply, &at);
                }
                // Two Origin headers, one of them right: refused.
                let mut builder = hyper::Request::builder()
                    .method(method)
                    .uri(&path)
                    .header("host", "core.test")
                    .header("origin", ORIGIN)
                    .header("origin", "https://evil.test")
                    .header("content-type", "application/json");
                if let Some(c) = &cookie_header {
                    builder = builder.header("cookie", c);
                }
                let req = builder
                    .body(http_body_util::Full::new(hyper::body::Bytes::from(
                        body.clone(),
                    )))
                    .unwrap();
                assert_eq!(f.send(req).await.code(), "WEB-E002", "{at}");
                // Only the activity of the admin session may have been
                // recorded, nothing on behalf of the requests.
                assert!(
                    stub.effects() <= before + 1,
                    "{at}: CSRF refusal had an effect"
                );
            }
        }

        // Unknown routes: 401 without a session, 404 with one.
        for (method, path) in [
            ("GET", "/api/v1/nothing"),
            ("POST", "/api/v1/nothing"),
            ("PUT", "/api/v1/session"),
            ("GET", "/api/v1/session/x"),
            ("GET", "/api/v1/login-sessions/not-a-uuid"),
            ("GET", "/api/"),
        ] {
            for cookie in refused {
                let reply = f.send(request(method, path, cookie, "")).await;
                assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
                assert_eq!(reply.code(), "WEB-E001");
                assert_secured(&reply, path);
            }
            let reply = f.send(request(method, path, Some(&user), "")).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method} {path}");
            assert_eq!(reply.code(), "WEB-E005");
            assert_secured(&reply, path);
        }
        // The idle session was revoked by the core, with its record.
        let ended = stub.ended.lock().unwrap().clone();
        assert!(ended.iter().all(|(_, e)| *e == SessionEnd::Idle));
        assert_ne!(ended, []);
        f.listener.close();
    });
}

#[test]
fn a_session_lives_rotates_and_ends() {
    runtime().block_on(async {
        let f = Fixture::start(settings(), 600).await;
        // A wrong factor: AUTH-E001, no cookie.
        let bad = r#"{"username":"alice","password":"bad","totp":"123456"}"#;
        let reply = f.send(request("POST", "/api/v1/session", None, bad)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.code(), "AUTH-E001");
        assert!(reply.headers.get("set-cookie").is_none());

        let reply = f
            .send(request(
                "POST",
                "/api/v1/session",
                None,
                &login_body("alice"),
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        assert_secured(&reply, "login");
        let set = reply.headers["set-cookie"].to_str().unwrap().to_owned();
        assert!(set.starts_with("__Host-ostena_session="));
        for attribute in ["; Path=/", "; Secure", "; HttpOnly", "; SameSite=Strict"] {
            assert!(set.contains(attribute), "{set}");
        }
        assert!(!set.contains("Domain") && !set.contains("Max-Age") && !set.contains("Expires"));
        let first = reply.cookie().unwrap();
        assert_eq!(first.len(), 43);
        let info = SessionInfo::parse(&reply.body).unwrap();
        assert_eq!(info.username, "alice");
        assert!(info.expires_at <= now() + 8 * 3600);
        assert!(info.idle_expires_at <= now() + 15 * 60);
        // The store keeps the digest, never the value.
        let stored: Vec<_> = f.stub.sessions.lock().unwrap().keys().copied().collect();
        assert_eq!(stored.len(), 1);
        assert_ne!(&stored[0][..], first.as_bytes());

        let reply = f.send(bare("GET", "/api/v1/session", Some(&first))).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(SessionInfo::parse(&reply.body).unwrap(), info);
        // The API is never compressed, nor cached.
        let mut get = bare("GET", "/api/v1/session", Some(&first));
        get.headers_mut()
            .insert("accept-encoding", "gzip, br".parse().unwrap());
        let reply = f.send(get).await;
        assert!(reply.headers.get("content-encoding").is_none());
        assert_eq!(reply.headers["cache-control"], "no-store");

        // Re-authentication: a new value, the old one is dead.
        let reply = f
            .send(request(
                "POST",
                "/api/v1/session/reauthenticate",
                Some(&first),
                r#"{"password":"good","totp":"123456"}"#,
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let second = reply.cookie().unwrap();
        assert_ne!(first, second);
        let reply = f.send(bare("GET", "/api/v1/session", Some(&first))).await;
        assert_eq!(reply.code(), "WEB-E001");
        let reply = f.send(bare("GET", "/api/v1/session", Some(&second))).await;
        assert_eq!(reply.status, StatusCode::OK);
        // A wrong factor on re-authentication: refused, the session stays.
        let reply = f
            .send(request(
                "POST",
                "/api/v1/session/reauthenticate",
                Some(&second),
                r#"{"password":"bad","totp":"123456"}"#,
            ))
            .await;
        assert_eq!(reply.code(), "AUTH-E001");
        assert!(reply.cookie().is_none());

        // The OpenAPI document, to sessions only.
        let reply = f
            .send(bare("GET", "/api/v1/openapi.json", Some(&second)))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.body, OPENAPI.as_bytes());

        // Logout: revoked, cookie cleared, site data cleared.
        let reply = f
            .send(request("DELETE", "/api/v1/session", Some(&second), ""))
            .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
        assert_eq!(reply.headers["clear-site-data"], "\"cookies\", \"storage\"");
        let cleared = reply.headers["set-cookie"].to_str().unwrap();
        assert!(cleared.starts_with("__Host-ostena_session=;") && cleared.contains("Max-Age=0"));
        let reply = f.send(bare("GET", "/api/v1/session", Some(&second))).await;
        assert_eq!(reply.code(), "WEB-E001");
        f.listener.close();
    });
}

/// `Negotiate`: without a ticket, `WEB-E010` and `WWW-Authenticate:
/// Negotiate` (no attempt counted); with one, the session and the answer
/// token; a wrong ticket or code, `AUTH-E001` without a challenge.
#[test]
fn negotiate_asks_for_a_ticket_then_opens_a_session() {
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    runtime().block_on(async {
        let f = Fixture::start(settings(), 600).await;
        let path = "/api/v1/session/negotiate";
        let body = r#"{"totp":"123456"}"#;
        for authorization in [
            None,
            Some("Basic YWxpY2U6Z29vZA==".to_owned()),
            Some("Negotiate ".to_owned()),
            Some("Negotiate !!!".to_owned()),
            Some(format!("Negotiate {}", "A".repeat(88_000))),
        ] {
            let mut req = request("POST", path, None, body);
            if let Some(a) = &authorization {
                req.headers_mut()
                    .insert("authorization", a.parse().unwrap());
            }
            let reply = f.send(req).await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{authorization:?}");
            assert_eq!(reply.code(), "WEB-E010");
            assert_eq!(reply.headers["www-authenticate"], "Negotiate");
            assert!(reply.cookie().is_none());
            assert_secured(&reply, path);
        }
        assert_eq!(f.stub.effects(), 0, "no attempt without a ticket");

        let with = |ticket: &[u8], body: &str| {
            let mut req = request("POST", path, None, body);
            let value = format!("Negotiate {}", b64(ticket));
            req.headers_mut()
                .insert("authorization", value.parse().unwrap());
            req
        };
        for (ticket, body) in [
            (&b"other"[..], r#"{"totp":"123456"}"#),
            (web_stub::TICKET, r#"{"totp":"000000"}"#),
        ] {
            let reply = f.send(with(ticket, body)).await;
            assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
            assert_eq!(reply.code(), "AUTH-E001");
            assert!(reply.headers.get("www-authenticate").is_none());
            assert!(reply.cookie().is_none());
        }
        let reply = f.send(with(web_stub::TICKET, body)).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        assert_secured(&reply, path);
        assert_eq!(
            reply.headers["www-authenticate"].to_str().unwrap(),
            format!("Negotiate {}", b64(web_stub::ANSWER))
        );
        let info = SessionInfo::parse(&reply.body).unwrap();
        assert_eq!(info.username, "alice");
        let cookie = reply.cookie().unwrap();
        let reply = f.send(bare("GET", "/api/v1/session", Some(&cookie))).await;
        assert_eq!(reply.status, StatusCode::OK);
        f.listener.close();
    });
}

#[test]
fn bodies_are_bounded_and_strict() {
    runtime().block_on(async {
        let f = Fixture::start(settings(), 600).await;
        for (body, status) in [
            ("{", StatusCode::BAD_REQUEST),
            (
                r#"{"username":"alice","password":"good"}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"username":"alice","password":"good","totp":"1","admin":true}"#,
                StatusCode::BAD_REQUEST,
            ),
            (
                r#"{"username":"Alice","password":"good","totp":"123456"}"#,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let reply = f.send(request("POST", "/api/v1/session", None, body)).await;
            assert_eq!(reply.status, status, "{body}");
            assert_eq!(reply.code(), "WEB-E006", "{body}");
        }
        let big = " ".repeat(64 * 1024 + 1);
        let reply = f.send(request("POST", "/api/v1/session", None, &big)).await;
        assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(reply.code(), "WEB-E006");
        assert_eq!(f.stub.effects(), 0);
        f.listener.close();
    });
}

#[test]
fn a_session_is_bound_to_its_source() {
    runtime().block_on(async {
        let here: IpAddr = "127.0.0.1".parse().unwrap();
        let there: IpAddr = "127.0.0.2".parse().unwrap();
        let f = Fixture::start(settings(), 600).await;
        let reply = f
            .send(request(
                "POST",
                "/api/v1/session",
                None,
                &login_body("alice"),
            ))
            .await;
        let value = reply.cookie().unwrap();
        let mut elsewhere = f.connect_from(there).await;
        let reply = elsewhere
            .send(bare("GET", "/api/v1/session", Some(&value)))
            .await;
        assert_eq!(reply.code(), "WEB-E001");
        // Revoked for good, also from its own source.
        let reply = f
            .connect_from(here)
            .await
            .send(bare("GET", "/api/v1/session", Some(&value)))
            .await;
        assert_eq!(reply.code(), "WEB-E001");
        let ended = f.stub.ended.lock().unwrap().clone();
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].1, SessionEnd::SourceChanged);
        f.listener.close();

        // Unbound (development only): another source is accepted.
        let f = Fixture::start(
            WebSettings {
                bind_source: false,
                ..settings()
            },
            600,
        )
        .await;
        let reply = f
            .send(request(
                "POST",
                "/api/v1/session",
                None,
                &login_body("alice"),
            ))
            .await;
        let value = reply.cookie().unwrap();
        let reply = f
            .connect_from(there)
            .await
            .send(bare("GET", "/api/v1/session", Some(&value)))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        f.listener.close();
    });
}

#[test]
fn login_attempts_share_the_limiter() {
    runtime().block_on(async {
        let f = Fixture::start(settings(), 2).await;
        let bad = r#"{"username":"alice","password":"bad","totp":"123456"}"#;
        for _ in 0..2 {
            let reply = f.send(request("POST", "/api/v1/session", None, bad)).await;
            assert_eq!(reply.code(), "AUTH-E001");
        }
        let reply = f
            .send(request(
                "POST",
                "/api/v1/session",
                None,
                &login_body("alice"),
            ))
            .await;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reply.code(), "AUTH-E002");
        // The login listener of `ostena login` sees the same counter.
        assert!(matches!(
            f.attempts.admit("127.0.0.1".parse().unwrap(), now()),
            ostena_core::api::Admission::Refused { .. }
        ));
        f.listener.close();
    });
}

#[test]
fn administrators_list_and_revoke_sessions() {
    runtime().block_on(async {
        let f = Fixture::start(settings(), 600).await;
        let alice = f
            .send(request(
                "POST",
                "/api/v1/session",
                None,
                &login_body("alice"),
            ))
            .await
            .cookie()
            .unwrap();
        let root = f
            .send(request(
                "POST",
                "/api/v1/session",
                None,
                &login_body("root"),
            ))
            .await
            .cookie()
            .unwrap();
        let reply = f
            .send(bare("GET", "/api/v1/login-sessions", Some(&root)))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        let list = LoginSessionList::parse(&reply.body).unwrap();
        assert_eq!(list.sessions.len(), 2);
        let target = list
            .sessions
            .iter()
            .find(|s| s.username == "alice")
            .unwrap()
            .id
            .clone();
        let path = format!("/api/v1/login-sessions/{target}");
        let reply = f
            .send(request("DELETE", &path, Some(&root), r#"{"reason":""}"#))
            .await;
        assert_eq!(reply.code(), "WEB-E006");
        let reply = f
            .send(request(
                "DELETE",
                &path,
                Some(&root),
                r#"{"reason":"poste perdu"}"#,
            ))
            .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
        let reply = f.send(bare("GET", "/api/v1/session", Some(&alice))).await;
        assert_eq!(reply.code(), "WEB-E001");
        assert_eq!(f.stub.revoked.lock().unwrap()[0].1, "poste perdu");
        let reply = f
            .send(request(
                "DELETE",
                &format!("/api/v1/login-sessions/{ID}"),
                Some(&root),
                r#"{"reason":"x"}"#,
            ))
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert_eq!(reply.code(), "WEB-E005");
        f.listener.close();
    });
}

#[test]
fn public_routes_health_reports_and_portal() {
    runtime().block_on(async {
        let f = Fixture::start(settings(), 600).await;
        let reply = f.send(bare("GET", "/api/v1/health", None)).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
        assert_eq!(reply.body, b"");
        assert_secured(&reply, "health");
        // Active, but its writes wait for the other node of the pair.
        f.stub
            .stalled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let reply = f.send(bare("GET", "/api/v1/health", None)).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(reply.body, b"");
        assert_secured(&reply, "health, stalled");
        f.stub
            .stalled
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // CSP reports: no Origin needed, their own content types, 8 KiB.
        let report = |content_type: &str, body: String| {
            hyper::Request::builder()
                .method("POST")
                .uri("/api/v1/csp-report")
                .header("host", "core.test")
                .header("content-type", content_type)
                .body(http_body_util::Full::new(hyper::body::Bytes::from(body)))
                .unwrap()
        };
        for content_type in ["application/csp-report", "application/reports+json"] {
            let reply = f.send(report(content_type, "{}".into())).await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "{content_type}");
        }
        let reply = f.send(report("application/json", "{}".into())).await;
        assert_eq!(reply.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(reply.code(), "WEB-E006");
        let reply = f
            .send(report("application/csp-report", "x".repeat(8 * 1024 + 1)))
            .await;
        assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
        f.listener.close();
    });
}

/// No portal in the binary (built without `portal/dist/`).
static NO_PORTAL: Portal = Portal::new(None, &[]);

/// A small portal: an index, a hashed asset with a brotli variant, a file
/// outside `assets/`.
static TEST_PORTAL: Portal = Portal::new(
    Some("test sums"),
    &[
        Asset {
            path: "index.html",
            content_type: "text/html; charset=utf-8",
            sha256: "0",
            raw: Variant {
                bytes: b"<!doctype html>",
                etag: "\"index\"",
            },
            brotli: None,
        },
        Asset {
            path: "assets/app-1a2b.js",
            content_type: "text/javascript; charset=utf-8",
            sha256: "1",
            raw: Variant {
                bytes: b"console.log(1)",
                etag: "\"app\"",
            },
            brotli: Some(Variant {
                bytes: b"BR",
                etag: "\"br-app\"",
            }),
        },
        Asset {
            path: "theme.js",
            content_type: "text/javascript; charset=utf-8",
            sha256: "2",
            raw: Variant {
                bytes: b"theme",
                etag: "\"theme\"",
            },
            brotli: None,
        },
    ],
);

#[test]
fn the_portal_is_served_or_absent() {
    runtime().block_on(async {
        let f = Fixture::start(
            WebSettings {
                portal: &NO_PORTAL,
                ..settings()
            },
            600,
        )
        .await;
        for path in ["/", "/index.html", "/assets/app.js"] {
            let reply = f.send(bare("GET", path, None)).await;
            assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert_eq!(reply.code(), "WEB-E008");
            assert_secured(&reply, path);
        }
        let reply = f.send(request("POST", "/", None, "")).await;
        assert_eq!(reply.code(), "WEB-E005");
        f.listener.close();

        let f = Fixture::start(
            WebSettings {
                portal: &TEST_PORTAL,
                ..settings()
            },
            600,
        )
        .await;
        let header = |reply: &Reply, name: &str| {
            reply
                .headers
                .get(name)
                .map(|v| v.to_str().unwrap().to_owned())
        };
        for path in ["/", "/index.html"] {
            let reply = f.send(bare("GET", path, None)).await;
            assert_eq!(reply.status, StatusCode::OK, "{path}");
            assert_eq!(reply.body, b"<!doctype html>");
            assert_eq!(
                header(&reply, "content-type").unwrap(),
                "text/html; charset=utf-8"
            );
            assert_eq!(header(&reply, "cache-control").unwrap(), "no-store");
            assert_eq!(header(&reply, "etag").unwrap(), "\"index\"");
            assert!(header(&reply, "content-encoding").is_none());
            assert_secured(&reply, path);
        }
        // Brotli to a browser that accepts it, the file itself otherwise.
        let get = |encoding: Option<&str>, etag: Option<&str>| {
            let mut r = bare("GET", "/assets/app-1a2b.js", None);
            if let Some(e) = encoding {
                r.headers_mut()
                    .insert("accept-encoding", e.parse().unwrap());
            }
            if let Some(e) = etag {
                r.headers_mut().insert("if-none-match", e.parse().unwrap());
            }
            r
        };
        let reply = f.send(get(Some("gzip, deflate, br"), None)).await;
        assert_eq!(reply.body, b"BR");
        assert_eq!(header(&reply, "content-encoding").unwrap(), "br");
        assert_eq!(header(&reply, "vary").unwrap(), "Accept-Encoding");
        assert_eq!(
            header(&reply, "cache-control").unwrap(),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(header(&reply, "etag").unwrap(), "\"br-app\"");
        assert!(header(&reply, "content-security-policy").is_some());
        let reply = f.send(get(Some("gzip"), None)).await;
        assert_secured(&reply, "/assets/app-1a2b.js");
        assert_eq!(reply.body, b"console.log(1)");
        assert!(header(&reply, "content-encoding").is_none());
        assert_eq!(header(&reply, "vary").unwrap(), "Accept-Encoding");
        // Revalidation by ETag.
        let reply = f.send(get(Some("br"), Some("\"br-app\""))).await;
        assert_eq!(reply.status, StatusCode::NOT_MODIFIED);
        assert_eq!(reply.body, b"");
        let reply = f.send(get(None, Some("\"br-app\""))).await;
        assert_eq!(reply.status, StatusCode::OK);
        let reply = f.send(bare("GET", "/theme.js", None)).await;
        assert_eq!(header(&reply, "cache-control").unwrap(), "no-cache");
        // Unknown files, other methods, paths that are not files.
        for path in [
            "/missing.js",
            "/assets/",
            "/assets",
            "/../index.html",
            "//index.html",
        ] {
            let reply = f.send(bare("GET", path, None)).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(reply.code(), "WEB-E005");
            assert_secured(&reply, path);
        }
        let reply = f.send(request("POST", "/", None, "")).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        let reply = f.send(request("DELETE", "/theme.js", None, "")).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        // The API is unchanged by the portal.
        let reply = f.send(bare("GET", "/api/v1/unknown", None)).await;
        assert_eq!(reply.code(), "WEB-E001");
        f.listener.close();
    });
}

#[test]
fn connections_are_persistent() {
    runtime().block_on(async {
        let f = Fixture::start(settings(), 600).await;
        let mut connection = f.connect_from("127.0.0.1".parse().unwrap()).await;
        let value = connection
            .send(request(
                "POST",
                "/api/v1/session",
                None,
                &login_body("alice"),
            ))
            .await
            .cookie()
            .unwrap();
        for _ in 0..20 {
            let reply = connection
                .send(bare("GET", "/api/v1/session", Some(&value)))
                .await;
            assert_eq!(reply.status, StatusCode::OK);
        }
        f.listener.close();
    });
}

#[test]
fn browsers_need_a_hybrid_group() {
    runtime().block_on(async {
        let f = Fixture::start(settings(), 600).await;
        let root = f.pki.root_anchor();
        let from: IpAddr = "127.0.0.1".parse().unwrap();
        for offer in [Offer::Secp256r1, Offer::X25519, Offer::Aes128Suite] {
            let config = browser_client_config(offer, &root).unwrap();
            assert!(
                Connection::open(f.addr(), from, config).await.is_err(),
                "{offer:?}"
            );
        }
        let ok = browser_client_config(Offer::X25519MlKem768, &root).unwrap();
        assert!(Connection::open(f.addr(), from, ok).await.is_ok());
        f.listener.close();

        // The classical fallback (refused in production) accepts P-256.
        let f = Fixture::start_with(settings(), 600, WebGroups::HybridThenClassic).await;
        let config = browser_client_config(Offer::Secp256r1, &f.pki.root_anchor()).unwrap();
        let mut c = Connection::open(f.addr(), from, config).await.unwrap();
        assert_eq!(
            c.send(bare("GET", "/api/v1/health", None)).await.status,
            StatusCode::NO_CONTENT
        );
        f.listener.close();
    });
}

/// The information notice of the login page: public, the template by
/// default, the configured text otherwise (`[core.notice]`).
#[test]
fn notice_is_public_and_configurable() {
    use ostena_common::api::web::NoticeBody;
    use ostena_common::config::Notice;
    runtime().block_on(async {
        let f = Fixture::start(settings(), 600).await;
        let reply = f.send(bare("GET", "/api/v1/notice", None)).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_secured(&reply, "notice");
        let body = NoticeBody::parse(&reply.body).unwrap();
        assert_eq!(body, NoticeBody::of(&Notice::template()));
        assert!(!body.configured && body.fr.contains("[["));
        f.listener.close();

        let notice = Notice {
            configured: true,
            fr: "Vos sessions sont enregistrées.".into(),
            en: "Your sessions are recorded.".into(),
        };
        let f = Fixture::start(settings().with_notice(&notice), 600).await;
        let reply = f.send(bare("GET", "/api/v1/notice", None)).await;
        assert_eq!(
            NoticeBody::parse(&reply.body).unwrap(),
            NoticeBody::of(&notice)
        );
        f.listener.close();
    });
}
