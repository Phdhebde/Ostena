//! The engine against a local HTTPS application served by hyper: what
//! reaches the application, what reaches the browser, and what never
//! leaves the bastion.

#![allow(clippy::unwrap_used, reason = "test helpers outside #[test] functions")]

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ostena_common::config::Mode;
use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_crypto::tls::target::testing::{KeyKind, Versions, self_signed, server_config};
use ostena_crypto::tls::webapp::spki_sha256;
use ostena_scope::{
    CompiledPolicy, Hostname, LocalAddresses, ResolveError, Resolver, Scope, SharedLocalAddresses,
};
use ostena_webproxy::{
    AppOrigin, Limits, OriginSpec, ProxyBody, PublicSite, SessionSpec, WebSession, WebTrust,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const TOKEN: &str = "k7q2m9x4c8v1b6n3z5l0p2r7t4";
const DOMAIN: &str = "apps.example";
const APP: &str = "app.lan.example";
/// The application listens here: the only loopback address excepted from
/// the floor, so that `127.0.0.1` stays refused.
const APP_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// A resolver from a table, whose answers can change (DNS rebinding), and
/// that counts its calls.
#[derive(Clone, Default)]
struct FakeResolver {
    answers: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    calls: Arc<AtomicUsize>,
}

impl FakeResolver {
    fn set(&self, name: &str, ip: impl Into<IpAddr>) {
        self.answers
            .lock()
            .unwrap()
            .insert(name.to_owned(), vec![ip.into()]);
    }
}

impl Resolver for FakeResolver {
    fn resolve(
        &self,
        name: &Hostname,
    ) -> impl Future<Output = Result<Vec<IpAddr>, ResolveError>> + Send {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let answer = self
            .answers
            .lock()
            .unwrap()
            .get(name.as_str())
            .cloned()
            .ok_or_else(|| ResolveError("inconnu".into()));
        std::future::ready(answer)
    }
}

fn scope(port: u16, resolver: FakeResolver) -> Arc<Scope<FakeResolver>> {
    let spec = PolicySpec {
        gateway_group: "web-tests".into(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["127.0.0.0/8".into(), "169.254.0.0/16".into()],
            ports: vec![port.to_string()],
        }],
        floor_exceptions: vec![FloorExceptionSpec {
            network: "127.0.0.2/32".into(),
            reason: "tests: application sur la boucle locale".into(),
        }],
        ..PolicySpec::default()
    };
    let policy = CompiledPolicy::compile(&spec, Mode::Development).unwrap();
    Arc::new(Scope::new(
        Arc::new(policy),
        SharedLocalAddresses::new(LocalAddresses::from_addrs([])),
        resolver,
    ))
}

/// What the application saw.
#[derive(Default)]
struct Seen {
    requests: AtomicUsize,
    connections: AtomicUsize,
    last_headers: Mutex<Vec<(String, String)>>,
}

type AppBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

async fn app(
    req: Request<Incoming>,
    seen: Arc<Seen>,
    port: u16,
) -> Result<Response<AppBody>, Infallible> {
    seen.requests.fetch_add(1, Ordering::SeqCst);
    *seen.last_headers.lock().unwrap() = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("?").to_owned()))
        .collect();
    let full = |s: String| Full::new(Bytes::from(s)).boxed();
    let resp = match req.uri().path() {
        "/login" => Response::builder()
            .header("set-cookie", "SID=secret-session; Path=/; HttpOnly; Secure")
            .header("set-cookie", "theme=dark")
            .header("strict-transport-security", "max-age=1; includeSubDomains")
            .header("clear-site-data", "\"cookies\"")
            .body(full("welcome".into())),
        "/redirect-loopback" => Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "http://127.0.0.1/admin")
            .body(full(String::new())),
        "/redirect-internal" => Response::builder()
            .status(StatusCode::FOUND)
            .header("location", format!("https://{APP}:{port}/next?x=1"))
            .body(full(String::new())),
        "/upload" => {
            let n = req
                .into_body()
                .collect()
                .await
                .map_or(0, |b| b.to_bytes().len());
            Response::builder().body(full(n.to_string()))
        }
        "/download" => {
            // 1 MiB in 64 chunks, streamed.
            Response::builder().body(Chunks(64).boxed())
        }
        _ => Response::builder().body(full("ok".into())),
    };
    Ok(resp.unwrap())
}

/// A body of `count` chunks of 16 KiB, produced one by one.
struct Chunks(usize);

impl hyper::body::Body for Chunks {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.0 == 0 {
            return std::task::Poll::Ready(None);
        }
        self.0 -= 1;
        std::task::Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'x'; 16 * 1024])))))
    }
}

/// Starts the application; returns its port, its SPKI pin and what it saw.
async fn start_app() -> (u16, [u8; 32], Arc<Seen>) {
    let id = self_signed(KeyKind::Rsa2048, APP).unwrap();
    let pin = spki_sha256(id.certificate.as_ref()).unwrap();
    let acceptor = TlsAcceptor::from(server_config(&id, Versions::Tls13).unwrap());
    let listener = TcpListener::bind(SocketAddr::from((APP_IP, 0)))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            seen2.connections.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let seen = seen2.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |req| app(req, seen.clone(), port));
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (port, pin, seen)
}

struct Fixture {
    session: WebSession<FakeResolver>,
    resolver: FakeResolver,
    seen: Arc<Seen>,
    port: u16,
}

async fn fixture(
    read_only: bool,
    pin: Option<[u8; 32]>,
    extra: &[&str],
    max_idle: usize,
) -> Fixture {
    let (port, real_pin, seen) = start_app().await;
    let resolver = FakeResolver::default();
    resolver.set(APP, APP_IP);
    let mut origins = vec![OriginSpec {
        origin: AppOrigin::parse(&format!("https://{APP}:{port}")).unwrap(),
        trust: WebTrust::SpkiPin(pin.unwrap_or(real_pin)),
    }];
    for host in extra {
        origins.push(OriginSpec {
            origin: AppOrigin::parse(&format!("https://{host}:{port}")).unwrap(),
            trust: WebTrust::SpkiPin(real_pin),
        });
    }
    let spec = SessionSpec {
        session_id: "s-1".into(),
        site: PublicSite::new(TOKEN, DOMAIN, 443).unwrap(),
        origins,
        read_only,
        limits: Limits {
            connect_timeout: Duration::from_secs(2),
            response_timeout: Duration::from_secs(5),
            max_idle_per_origin: max_idle,
        },
    };
    let session = WebSession::new(spec, scope(port, resolver.clone())).unwrap();
    Fixture {
        session,
        resolver,
        seen,
        port,
    }
}

fn get(path: &str, index: usize) -> hyper::http::request::Builder {
    let host = if index == 0 {
        format!("{TOKEN}.{DOMAIN}")
    } else {
        format!("{TOKEN}-{index}.{DOMAIN}")
    };
    Request::get(path).header("host", host)
}

async fn body(resp: Response<ProxyBody>) -> String {
    String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn empty() -> Full<Bytes> {
    Full::new(Bytes::new())
}

#[test]
fn cookies_of_the_application_never_reach_the_browser() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let req = get("/login", 0)
            .header("cookie", "portal=should-not-pass")
            .header("x-ostena-session", "internal")
            .header("x-forwarded-for", "10.1.2.3")
            .body(empty())
            .unwrap();
        let resp = f.session.handle(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let h = resp.headers().clone();
        assert!(!h.contains_key("set-cookie"));
        assert!(!h.contains_key("clear-site-data"));
        assert_eq!(h["strict-transport-security"], "max-age=63072000");
        assert_eq!(h["cache-control"], "no-store");
        assert!(
            h["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("object-src 'none'")
        );
        assert_eq!(body(resp).await, "welcome");

        let seen = f.seen.last_headers.lock().unwrap().clone();
        let names: Vec<&str> = seen.iter().map(|(k, _)| k.as_str()).collect();
        assert!(!names.contains(&"cookie"), "{names:?}");
        assert!(!names.contains(&"x-ostena-session"));
        assert!(!names.contains(&"x-forwarded-for"));
        let host = &seen.iter().find(|(k, _)| k == "host").unwrap().1;
        assert_eq!(host, &format!("{APP}:{}", f.port));
    });
}

#[test]
fn redirect_to_loopback_is_refused_and_not_followed() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let resp = f
            .session
            .handle(get("/redirect-loopback", 0).body(empty()).unwrap())
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert!(!resp.headers().contains_key("location"));
        assert_eq!(body(resp).await, "WPX-E004\n");
        // One request: the redirect was not followed.
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn redirect_inside_the_list_is_rewritten() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let resp = f
            .session
            .handle(get("/redirect-internal", 0).body(empty()).unwrap())
            .await;
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers()["location"],
            format!("https://{TOKEN}.{DOMAIN}/next?x=1")
        );
    });
}

#[test]
fn foreign_origin_is_refused_before_any_connection() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        for (name, value) in [
            ("origin", "https://portal.example"),
            ("sec-fetch-site", "cross-site"),
        ] {
            let req = get("/", 0).header(name, value).body(empty()).unwrap();
            let resp = f.session.handle(req).await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert_eq!(body(resp).await, "WPX-E002\n");
        }
        let resp = f
            .session
            .handle(
                Request::get("/")
                    .header("host", "evil.example")
                    .body(empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 0);
        assert_eq!(f.resolver.calls.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn origin_of_the_session_is_translated() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let req = Request::post("/upload")
            .header("host", format!("{TOKEN}.{DOMAIN}"))
            .header("origin", format!("https://{TOKEN}.{DOMAIN}"))
            .header("referer", format!("https://{TOKEN}.{DOMAIN}/form"))
            .body(Full::new(Bytes::from_static(b"abc")))
            .unwrap();
        let resp = f.session.handle(req).await;
        assert_eq!(body(resp).await, "3");
        let seen = f.seen.last_headers.lock().unwrap().clone();
        let get = |n: &str| seen.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        assert_eq!(get("origin").unwrap(), format!("https://{APP}:{}", f.port));
        assert_eq!(
            get("referer").unwrap(),
            format!("https://{APP}:{}/form", f.port)
        );
    });
}

#[test]
fn name_resolving_into_the_floor_is_refused() {
    rt().block_on(async {
        let f = fixture(false, None, &["meta.lan.example", "loop.lan.example"], 4).await;
        f.resolver
            .set("meta.lan.example", Ipv4Addr::new(169, 254, 169, 254));
        f.resolver.set("loop.lan.example", Ipv4Addr::LOCALHOST);
        for index in [1, 2] {
            let resp = f
                .session
                .handle(get("/", index).body(empty()).unwrap())
                .await;
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(body(resp).await, "WPX-E005\n");
        }
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn dns_rebinding_has_no_effect() {
    rt().block_on(async {
        // No idle connection: every request connects again.
        let f = fixture(false, None, &[], 0).await;
        let resp = f.session.handle(get("/", 0).body(empty()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        f.resolver.set(APP, Ipv4Addr::LOCALHOST);
        let resp = f.session.handle(get("/", 0).body(empty()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(f.resolver.calls.load(Ordering::SeqCst), 1);
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 2);
        assert_eq!(f.seen.connections.load(Ordering::SeqCst), 2);
    });
}

#[test]
fn connections_are_reused() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        for _ in 0..3 {
            let resp = f.session.handle(get("/", 0).body(empty()).unwrap()).await;
            assert_eq!(body(resp).await, "ok");
        }
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 3);
        assert_eq!(f.seen.connections.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn key_not_pinned_is_refused() {
    rt().block_on(async {
        let f = fixture(false, Some([9; 32]), &[], 4).await;
        let resp = f.session.handle(get("/", 0).body(empty()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(body(resp).await, "WPX-E007\n");
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn read_only_refuses_unsafe_methods() {
    rt().block_on(async {
        let f = fixture(true, None, &[], 4).await;
        let req = Request::post("/upload")
            .header("host", format!("{TOKEN}.{DOMAIN}"))
            .body(empty())
            .unwrap();
        let resp = f.session.handle(req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(body(resp).await, "WPX-E003\n");
        let resp = f.session.handle(get("/", 0).body(empty()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn malformed_requests_are_refused() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let absolute = Request::get(format!("https://{APP}/"))
            .header("host", format!("{TOKEN}.{DOMAIN}"))
            .body(empty())
            .unwrap();
        assert_eq!(
            f.session.handle(absolute).await.status(),
            StatusCode::BAD_REQUEST
        );
        let trace = get("/", 0).method("TRACE").body(empty()).unwrap();
        assert_eq!(
            f.session.handle(trace).await.status(),
            StatusCode::BAD_REQUEST
        );
        let two_hosts = get("/", 0)
            .header("host", "x.example")
            .body(empty())
            .unwrap();
        assert_eq!(
            f.session.handle(two_hosts).await.status(),
            StatusCode::MISDIRECTED_REQUEST
        );
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn bodies_are_streamed_both_ways() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let resp = f
            .session
            .handle(get("/download", 0).body(empty()).unwrap())
            .await;
        assert_eq!(body(resp).await.len(), 1024 * 1024);
        let req = Request::post("/upload")
            .header("host", format!("{TOKEN}.{DOMAIN}"))
            .body(Chunks(32))
            .unwrap();
        let resp = f.session.handle(req).await;
        assert_eq!(body(resp).await, (512 * 1024).to_string());
    });
}

#[test]
fn protocol_upgrades_are_refused_for_now() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let req = get("/ws", 0)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .body(empty())
            .unwrap();
        let resp = f.session.handle(req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(body(resp).await, "WPX-E009\n");
    });
}
