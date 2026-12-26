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
use ostena_common::secret::SecretString;
use ostena_crypto::tls::target::testing::{KeyKind, Versions, self_signed, server_config};
use ostena_crypto::tls::webapp::spki_sha256;
use ostena_scope::{
    CompiledPolicy, Hostname, LocalAddresses, ResolveError, Resolver, Scope, SharedLocalAddresses,
};
use ostena_webproxy::identity::{Asking, Assertion, Identity, Provider};
use ostena_webproxy::{
    AppAuth, AppOrigin, Limits, MemoryJournal, OriginSpec, ProxyBody, PublicSite, SessionSpec,
    WebSession, WebTls, WebTrust,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    last_body: Mutex<String>,
    /// Bytes of the bodies sent to `/count`, and how many came whole.
    received: AtomicUsize,
    whole: AtomicUsize,
    /// `/fw`: the sessions, their token (key, value) and their account.
    firewall: Mutex<HashMap<String, FirewallSession>>,
    /// `/page`: the login page served, and the forms it received.
    page: Mutex<String>,
    posts: AtomicUsize,
}

#[derive(Clone, Default)]
struct FirewallSession {
    key: String,
    token: String,
    user: Option<String>,
}

/// 128 random bits, enough for a test (the hasher keys of the standard
/// library are random).
fn random() -> String {
    use std::hash::{BuildHasher, Hasher};
    let half = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    format!("{:016x}{:016x}", half(), half())
}

/// The login of `OPNsense`, from its public sources (`csrf.inc`,
/// `authgui.inc`): a session cookie from the first page, a hidden field
/// whose name and value are drawn for the session, `403` for a form without
/// it, `200` and the page again for a refused account, a new session
/// identifier and a redirect for an accepted one. The submit button counts.
async fn firewall(req: Request<Incoming>, seen: &Seen) -> Response<AppBody> {
    let full = |s: String| Full::new(Bytes::from(s)).boxed();
    let sid = req
        .headers()
        .get("cookie")
        .and_then(|c| c.to_str().ok())
        .and_then(|c| c.split("; ").find_map(|c| c.strip_prefix("PHPSESSID=")))
        .filter(|sid| seen.firewall.lock().unwrap().contains_key(*sid))
        .map_or_else(random, ToOwned::to_owned);
    let mut session = seen
        .firewall
        .lock()
        .unwrap()
        .get(&sid)
        .cloned()
        .unwrap_or_else(|| FirewallSession {
            key: random(),
            token: random(),
            user: None,
        });
    let html = |status: u16, sid: &str, body: String| {
        Response::builder()
            .status(status)
            .header("content-type", "text/html; charset=UTF-8")
            .header(
                "set-cookie",
                format!("PHPSESSID={sid}; path=/; secure; HttpOnly"),
            )
            .body(full(body))
            .unwrap()
    };
    let path = req.uri().path().to_owned();
    let mut error = "&nbsp;";
    if req.method() == hyper::Method::POST {
        let form = String::from_utf8(req.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
        form.clone_into(&mut seen.last_body.lock().unwrap());
        let field = |n: &str| {
            form.split('&')
                .find_map(|f| f.split_once('=').filter(|(k, _)| *k == n))
                .map(|(_, v)| v.to_owned())
        };
        if field(&session.key).as_ref() != Some(&session.token) {
            return html(403, &sid, "<html><p>CSRF check failed</p></html>".into());
        }
        if field("login").is_some() {
            seen.posts.fetch_add(1, Ordering::SeqCst);
            if field("usernamefld").as_deref() == Some("root")
                && field("passwordfld").as_deref() == Some("s3cr%26t")
            {
                let new = random();
                session.user = Some("root".into());
                let mut sessions = seen.firewall.lock().unwrap();
                sessions.remove(&sid);
                sessions.insert(new.clone(), session);
                let mut resp = html(302, &new, String::new());
                resp.headers_mut()
                    .insert("location", "/fw/ui/core/dashboard".parse().unwrap());
                return resp;
            }
            error = "Wrong username or password.";
        }
    }
    seen.firewall
        .lock()
        .unwrap()
        .insert(sid.clone(), session.clone());
    if let Some(user) = session.user {
        return html(
            200,
            &sid,
            format!("<html><h1>{path}</h1><p>{user}</p></html>"),
        );
    }
    html(
        200,
        &sid,
        format!(
            "<!doctype html><html><head><script>\"<form method='post'>\"</script></head><body>\
             <div id=\"inputerrors\">{error}</div>\
             <form class=\"clearfix\" id=\"iform\" name=\"iform\" method=\"post\" autocomplete=\"off\">\
             <input type=\"hidden\" name=\"{}\" value=\"{}\" autocomplete=\"new-password\" />\
             <input id=\"usernamefld\" type=\"text\" name=\"usernamefld\" />\
             <input id=\"passwordfld\" type=\"password\" name=\"passwordfld\" />\
             <button type=\"submit\" name=\"login\" value=\"1\">Login</button></form></body></html>",
            session.key, session.token
        ),
    )
}

type AppBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

#[allow(clippy::too_many_lines, reason = "one route per arm")]
async fn app(
    mut req: Request<Incoming>,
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
    if req.uri().path().starts_with("/fw") {
        return Ok(firewall(req, &seen).await);
    }
    let resp = match req.uri().path() {
        "/page" if req.method() == hyper::Method::GET => Response::builder()
            .header("content-type", "text/html")
            .body(full(seen.page.lock().unwrap().clone())),
        "/page" => {
            seen.posts.fetch_add(1, Ordering::SeqCst);
            Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header("location", "/page")
                .body(full(String::new()))
        }
        "/moved" => Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "/fw")
            .body(full(String::new())),
        "/login" => Response::builder()
            .header("set-cookie", "SID=secret-session; Path=/; HttpOnly; Secure")
            .header("set-cookie", "theme=dark")
            .header("strict-transport-security", "max-age=1; includeSubDomains")
            .header("clear-site-data", "\"cookies\"")
            .body(full("welcome".into())),
        "/sso-start" => Response::builder()
            .status(StatusCode::FOUND)
            .header("set-cookie", "state=s1; Path=/auth")
            .header("location", "https://bastion.example/sso?state=s1#x")
            .body(full(String::new())),
        "/auth/cb" => {
            let known = req
                .headers()
                .get("cookie")
                .is_some_and(|c| c.to_str().unwrap().contains("state=s1"));
            let sent = format!("{} {}", req.method(), req.uri());
            let form = req.into_body().collect().await.unwrap().to_bytes();
            let form = String::from_utf8_lossy(&form).into_owned();
            *seen.last_body.lock().unwrap() = format!("{sent} {form}");
            Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(
                    "set-cookie",
                    if known { "sid=alice; Path=/" } else { "x=1" },
                )
                .header("location", "welcome#top")
                .body(full(String::new()))
        }
        "/redirect-loopback" => Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "http://127.0.0.1/admin")
            .body(full(String::new())),
        "/redirect-internal" => Response::builder()
            .status(StatusCode::FOUND)
            .header("location", format!("https://{APP}:{port}/next?x=1"))
            .body(full(String::new())),
        "/ws" => {
            let key = req.headers()["sec-websocket-key"].as_bytes().to_vec();
            let upgrade = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                let mut io = TokioIo::new(upgrade.await.unwrap());
                let mut buf = [0u8; 1024];
                loop {
                    let n = io.read(&mut buf).await.unwrap_or(0);
                    if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
            Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .header(
                    "sec-websocket-accept",
                    ostena_crypto::websocket::accept_key(&key),
                )
                .header("set-cookie", "ws=1")
                .body(full(String::new()))
        }
        "/upload" => {
            let n = req
                .into_body()
                .collect()
                .await
                .map_or(0, |b| b.to_bytes().len());
            Response::builder().body(full(n.to_string()))
        }
        "/count" => {
            let mut body = req.into_body();
            let mut whole = true;
            while let Some(frame) = body.frame().await {
                match frame {
                    Ok(f) => {
                        let n = f.data_ref().map_or(0, Bytes::len);
                        seen.received.fetch_add(n, Ordering::SeqCst);
                    }
                    Err(_) => whole = false,
                }
            }
            seen.whole.fetch_add(usize::from(whole), Ordering::SeqCst);
            Response::builder().body(full("done".into()))
        }
        // `/zip/<n>`: a file of n chunks, of unknown size;
        // `/sized/<n>`: the same, its size known.
        p if p.starts_with("/zip/") => Response::builder()
            .header("content-type", "application/zip")
            .body(Chunks(p[5..].parse().unwrap()).boxed()),
        p if p.starts_with("/sized/") => {
            let n: usize = p[7..].parse().unwrap();
            Response::builder()
                .header("content-disposition", "attachment")
                .body(full("x".repeat(n * 16 * 1024)))
        }
        // Taken by the application, never answered.
        "/silent" => std::future::pending().await,
        "/part" => Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header("content-type", "application/zip")
            .header("content-range", "bytes 1048576-1048579/*")
            .body(full("more".into())),
        "/gzip" => Response::builder()
            .header("content-type", "application/zip")
            .header("content-encoding", "gzip")
            .body(full("small".into())),
        "/attachment" => Response::builder()
            .header(
                "content-disposition",
                "attachment; filename=\"backup.conf\"",
            )
            .body(full("backup".into())),
        "/download" => {
            // 1 MiB in 64 chunks, streamed.
            Response::builder().body(Chunks(64).boxed())
        }
        "/protected" => Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header("www-authenticate", "Basic realm=\"bmc\"")
            .body(full(String::new())),
        "/form-login" if req.method() == hyper::Method::GET => Response::builder()
            .header("set-cookie", "pre=1; Path=/")
            .body(full("<form>".into())),
        "/form-login" => {
            let had_pre = req
                .headers()
                .get("cookie")
                .is_some_and(|c| c.to_str().unwrap_or("").contains("pre=1"));
            let form =
                String::from_utf8(req.into_body().collect().await.unwrap().to_bytes().to_vec())
                    .unwrap();
            let accepted = had_pre && form == "user=admin&pass=s3cr%26t";
            *seen.last_body.lock().unwrap() = form;
            if accepted {
                Response::builder()
                    .status(StatusCode::FOUND)
                    .header("location", "/ui")
                    .header("set-cookie", "SID=form-session; Path=/; HttpOnly")
                    .body(full(String::new()))
            } else {
                Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(full("bad".into()))
            }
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
                let served = AtomicUsize::new(0);
                let svc = service_fn(move |req: Request<Incoming>| {
                    // `/closing`: the connection is closed on its second
                    // request, without a response.
                    let stale =
                        served.fetch_add(1, Ordering::SeqCst) > 0 && req.uri().path() == "/closing";
                    let seen = seen.clone();
                    async move {
                        if stale {
                            return Err(std::io::Error::other("closed"));
                        }
                        let Ok(resp) = app(req, seen, port).await;
                        Ok(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    (port, pin, seen)
}

struct Fixture {
    session: WebSession<Scope<FakeResolver>>,
    journal: Arc<MemoryJournal>,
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
    fixture_with(read_only, pin, extra, max_idle, |_| {}).await
}

async fn fixture_with(
    read_only: bool,
    pin: Option<[u8; 32]>,
    extra: &[&str],
    max_idle: usize,
    edit: impl FnOnce(&mut SessionSpec),
) -> Fixture {
    let (port, real_pin, seen) = start_app().await;
    let resolver = FakeResolver::default();
    resolver.set(APP, APP_IP);
    let mut origins = vec![OriginSpec {
        origin: AppOrigin::parse(&format!("https://{APP}:{port}")).unwrap(),
        trust: WebTrust::SpkiPin(pin.unwrap_or(real_pin)),
        tls: WebTls::Tls13,
    }];
    for host in extra {
        origins.push(OriginSpec {
            origin: AppOrigin::parse(&format!("https://{host}:{port}")).unwrap(),
            trust: WebTrust::SpkiPin(real_pin),
            tls: WebTls::Tls13,
        });
    }
    let mut spec = SessionSpec {
        session_id: "s-1".into(),
        site: PublicSite::new(TOKEN, DOMAIN, 443).unwrap(),
        origins,
        read_only,
        paths: vec![],
        upload: true,
        download: true,
        max_file_bytes: None,
        limits: Limits {
            connect_timeout: Duration::from_secs(2),
            response_timeout: Duration::from_secs(5),
            max_idle_per_origin: max_idle,
        },
        auth: AppAuth::None,
        identity: None,
    };
    edit(&mut spec);
    let journal = Arc::new(MemoryJournal::default());
    let session = WebSession::new(spec, scope(port, resolver.clone()), journal.clone()).unwrap();
    Fixture {
        session,
        journal,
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

/// The browser leaves before the response: the application took the request,
/// the journal says so.
#[test]
fn a_request_left_without_its_response_is_written() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let req = Request::delete("/silent?id=1")
            .header("host", format!("{TOKEN}.{DOMAIN}"))
            .header("origin", format!("https://{TOKEN}.{DOMAIN}"))
            .body(empty())
            .unwrap();
        tokio::select! {
            _ = f.session.handle(req) => panic!("answered"),
            () = async {
                while f.seen.requests.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } => {}
        }
        let lines = f.journal.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        for part in [
            "\"kind\":\"request\"",
            "\"method\":\"DELETE\",\"path\":\"/silent\",\"status\":502",
            "\"code\":\"WPX-E008\"",
        ] {
            assert!(lines[0].contains(part), "{part}: {}", lines[0]);
        }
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
fn a_reused_connection_closed_by_the_application_is_replaced_once() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        for _ in 0..2 {
            let req = get("/closing", 0).body(empty()).unwrap();
            assert_eq!(body(f.session.handle(req).await).await, "ok");
        }
        assert_eq!(f.seen.connections.load(Ordering::SeqCst), 2);
        // The application may have acted on a POST: never sent again.
        let mut post = get("/closing", 0).body(empty()).unwrap();
        *post.method_mut() = hyper::Method::POST;
        let origin = format!("https://{TOKEN}.{DOMAIN}");
        post.headers_mut().insert("origin", origin.parse().unwrap());
        let resp = f.session.handle(post).await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(body(resp).await.trim(), "WPX-E008");
        assert_eq!(f.seen.connections.load(Ordering::SeqCst), 2);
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
fn paths_outside_the_allowed_ones_are_refused() {
    rt().block_on(async {
        let f = fixture_with(false, None, &[], 4, |s| {
            s.paths = vec!["/ui".into(), "/login".into()];
        })
        .await;
        for (path, status) in [
            ("/ui/app.js", StatusCode::OK),
            ("/login", StatusCode::OK),
            ("/admin", StatusCode::FORBIDDEN),
            ("/ui/../admin", StatusCode::FORBIDDEN),
            ("/ui/%2e%2e/admin", StatusCode::FORBIDDEN),
            ("/uix", StatusCode::FORBIDDEN),
        ] {
            let resp = f.session.handle(get(path, 0).body(empty()).unwrap()).await;
            assert_eq!(resp.status(), status, "{path}");
            if status == StatusCode::FORBIDDEN {
                assert_eq!(body(resp).await, "WPX-E012\n");
            }
        }
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 2);
        assert!(f.journal.lines().iter().any(|l| l.contains("WPX-E012")));
    });
}

#[test]
fn upload_and_download_follow_their_functions() {
    rt().block_on(async {
        let f = fixture_with(false, None, &[], 4, |s| {
            s.upload = false;
            s.download = false;
        })
        .await;
        let upload = Request::post("/upload")
            .header("host", format!("{TOKEN}.{DOMAIN}"))
            .header("content-type", "multipart/form-data; boundary=x")
            .body(Full::new(Bytes::from_static(b"--x--")))
            .unwrap();
        let resp = f.session.handle(upload).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(body(resp).await, "WPX-E013\n");
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 0);
        // A form of the console is not an upload.
        let form = Request::post("/upload")
            .header("host", format!("{TOKEN}.{DOMAIN}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(b"a=1")))
            .unwrap();
        assert_eq!(f.session.handle(form).await.status(), StatusCode::OK);
        let resp = f
            .session
            .handle(get("/attachment", 0).body(empty()).unwrap())
            .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(body(resp).await, "WPX-E014\n");

        let f = fixture(false, None, &[], 4).await;
        let resp = f
            .session
            .handle(get("/attachment", 0).body(empty()).unwrap())
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body(resp).await, "backup");
    });
}

/// A session whose files are of 1 MiB at most: 64 chunks.
async fn limited() -> Fixture {
    fixture_with(false, None, &[], 4, |s| s.max_file_bytes = Some(1 << 20)).await
}

fn post<B>(path: &str, body: B) -> Request<B> {
    Request::post(path)
        .header("host", format!("{TOKEN}.{DOMAIN}"))
        .header("content-type", "application/octet-stream")
        .body(body)
        .unwrap()
}

/// The sender of a refused file reads why, even while it still writes: a
/// stream closed at once would only show it a broken connection.
#[test]
fn a_refused_file_still_being_sent_gets_its_answer() {
    rt().block_on(async {
        let session = Arc::new(limited().await.session);
        for size in [(1 << 20) + 1, 8 << 20] {
            // Far smaller than the file: the sender is still writing.
            let (near, far) = tokio::io::duplex(4096);
            let session = session.clone();
            tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(
                TokioIo::new(far),
                service_fn(move |request| {
                    let session = session.clone();
                    async move { Ok::<_, Infallible>(session.handle(request).await) }
                }),
            ));
            // The answer travels slower than the end of the stream.
            let (mut answers, writes) = tokio::io::split(near);
            let (late, mut relay) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = answers.read(&mut buf).await {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    relay.write_all(&buf[..n]).await.unwrap();
                }
            });
            let io = TokioIo::new(tokio::io::join(late, writes));
            let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
            tokio::spawn(connection);
            let file = Full::new(Bytes::from(vec![0; size]));
            let resp = sender.send_request(post("/count", file)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
            let text = resp.into_body().collect().await.unwrap().to_bytes();
            assert!(text.starts_with(b"WPX-E018 "), "{text:?}");
        }
    });
}

#[test]
fn a_file_sent_stops_at_the_limit() {
    rt().block_on(async {
        let f = limited().await;
        // Exactly the limit, with and without a known size.
        let whole = Full::new(Bytes::from(vec![0; 1 << 20]));
        let resp = f.session.handle(post("/count", whole)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = f.session.handle(post("/count", Chunks(64))).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(f.seen.received.swap(0, Ordering::SeqCst), 2 << 20);
        assert_eq!(f.seen.whole.swap(0, Ordering::SeqCst), 2);

        // One byte more, announced: nothing leaves.
        let before = f.seen.requests.load(Ordering::SeqCst);
        let over = Full::new(Bytes::from(vec![0; (1 << 20) + 1]));
        let resp = f.session.handle(post("/count", over)).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let text = body(resp).await;
        assert!(
            text.starts_with("WPX-E018 ") && text.contains("1 Mio"),
            "{text}"
        );
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), before);

        // Not announced: cut at the limit, never taken for a whole file.
        let resp = f.session.handle(post("/count", Chunks(200))).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(f.seen.received.load(Ordering::SeqCst) <= 1 << 20);
        assert_eq!(f.seen.whole.load(Ordering::SeqCst), 0);
        let refused = f
            .journal
            .lines()
            .iter()
            .filter(|l| l.contains("WPX-E018"))
            .count();
        assert_eq!(refused, 2);
        // The session goes on.
        let resp = f.session.handle(get("/", 0).body(empty()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::OK);
    });
}

#[test]
fn a_file_sent_in_parts_compressed_or_under_another_type_is_refused() {
    rt().block_on(async {
        let f = limited().await;
        let mut part = post("/count", Full::new(Bytes::from_static(b"end")));
        part.headers_mut().insert(
            "content-range",
            "bytes 1048576-1048578/1048579".parse().unwrap(),
        );
        let mut packed = post("/count", Full::new(Bytes::from_static(b"x")));
        packed
            .headers_mut()
            .insert("content-encoding", "gzip".parse().unwrap());
        for req in [part, packed] {
            let resp = f.session.handle(req).await;
            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        }
        let mut other = post("/count", Chunks(65));
        other
            .headers_mut()
            .insert("content-type", "application/json".parse().unwrap());
        let resp = f.session.handle(other).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(f.seen.whole.load(Ordering::SeqCst), 0);
    });
}

/// The bytes read of a response, and whether it ended well.
async fn read(resp: Response<ProxyBody>) -> (usize, bool) {
    let mut body = resp.into_body();
    let mut n = 0;
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(f) => n += f.data_ref().map_or(0, Bytes::len),
            Err(_) => return (n, false),
        }
    }
    (n, true)
}

#[test]
fn a_file_fetched_stops_at_the_limit() {
    rt().block_on(async {
        let f = limited().await;
        let ask = async |path: &str| f.session.handle(get(path, 0).body(empty()).unwrap()).await;
        assert_eq!(read(ask("/zip/64").await).await, (1 << 20, true));
        assert_eq!(read(ask("/sized/64").await).await, (1 << 20, true));
        // The application is asked for the bytes of the file.
        assert!(
            f.seen
                .last_headers
                .lock()
                .unwrap()
                .contains(&("accept-encoding".into(), "identity".into()))
        );
        for path in ["/sized/65", "/part", "/gzip"] {
            let resp = ask(path).await;
            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
            assert!(body(resp).await.starts_with("WPX-E018 "), "{path}");
        }
        // Of unknown size: cut, and the browser sees it cut.
        let (n, whole) = read(ask("/zip/200").await).await;
        assert!(n <= 1 << 20 && !whole);
        let lines = f.journal.lines();
        let last = lines.last().unwrap();
        assert!(
            last.contains("WPX-E018") && last.contains("denied"),
            "{last}"
        );
        // A page is not a file; the session goes on.
        assert_eq!(ask("/").await.status(), StatusCode::OK);
        assert!(read(ask("/login").await).await.1);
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

fn journal(f: &Fixture) -> Vec<serde_json::Value> {
    f.journal
        .lines()
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn cookies_are_kept_in_the_jar_and_sent_to_the_application() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let resp = f
            .session
            .handle(get("/login", 0).body(empty()).unwrap())
            .await;
        assert!(!resp.headers().contains_key("set-cookie"));
        body(resp).await;
        assert_eq!(f.session.jar().len(), 2);
        let req = get("/next", 0)
            .header("cookie", "SID=forged-by-the-browser")
            .body(empty())
            .unwrap();
        let resp = f.session.handle(req).await;
        assert!(!resp.headers().contains_key("set-cookie"));
        body(resp).await;
        let seen = f.seen.last_headers.lock().unwrap().clone();
        let cookies: Vec<&str> = seen
            .iter()
            .filter(|(k, _)| k == "cookie")
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(cookies, ["SID=secret-session; theme=dark"]);
    });
}

#[test]
fn journal_has_one_line_per_request_without_values() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let req = Request::post("/upload?token=secret")
            .header("host", format!("{TOKEN}.{DOMAIN}"))
            .header("cookie", "a=secret")
            .body(Full::new(Bytes::from_static(b"12345")))
            .unwrap();
        body(f.session.handle(req).await).await;
        body(
            f.session
                .handle(get("/redirect-loopback", 0).body(empty()).unwrap())
                .await,
        )
        .await;
        let lines = journal(&f);
        assert_eq!(lines.len(), 2, "{lines:?}");
        let e = &lines[0];
        assert_eq!(e["v"], "web-jsonl-v1");
        assert_eq!(e["kind"], "request");
        assert_eq!(e["session"], "s-1");
        assert_eq!(e["method"], "POST");
        assert_eq!(e["path"], "/upload");
        assert_eq!(e["status"], 200);
        assert_eq!(e["bytes_in"], 5);
        assert_eq!(e["bytes_out"], 1);
        assert_eq!(e["origin"], format!("https://{APP}:{}", f.port));
        let e = &lines[1];
        assert_eq!(e["kind"], "denied");
        assert_eq!(e["code"], "WPX-E004");
        assert_eq!(e["status"], 502);
        let all = f.journal.lines().join("\n");
        assert!(!all.contains("secret"), "{all}");
    });
}

#[test]
fn scope_refusals_carry_their_code() {
    rt().block_on(async {
        let f = fixture(false, None, &["meta.lan.example"], 4).await;
        f.resolver
            .set("meta.lan.example", Ipv4Addr::new(169, 254, 169, 254));
        body(f.session.handle(get("/", 1).body(empty()).unwrap()).await).await;
        let e = &journal(&f)[0];
        assert_eq!(e["code"], "WPX-E005");
        assert_eq!(e["scope_code"], "SCP-E011");
    });
}

/// Serves the session over plain HTTP/1.1 on the loopback, as the agent
/// would over a tunnel stream; returns its address.
async fn front(session: Arc<WebSession<Scope<FakeResolver>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let session = session.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let session = session.clone();
                    async move { Ok::<_, Infallible>(session.handle(req).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

async fn read_head(tcp: &mut tokio::net::TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(tcp.read(&mut byte).await.unwrap(), 1, "connection closed");
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap().to_ascii_lowercase()
}

#[test]
fn websocket_is_relayed() {
    rt().block_on(async {
        let f = fixture(false, None, &[], 4).await;
        let journal = f.journal.clone();
        let session = Arc::new(f.session);
        let addr = front(session.clone()).await;
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let origin = format!("https://{TOKEN}.{DOMAIN}");
        tcp.write_all(
            format!(
                "GET /ws HTTP/1.1\r\nHost: {TOKEN}.{DOMAIN}\r\nOrigin: {origin}\r\n\
                 Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: {key}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let head = read_head(&mut tcp).await;
        assert!(head.starts_with("http/1.1 101"), "{head}");
        assert!(
            head.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="),
            "{head}"
        );
        assert!(!head.contains("set-cookie"), "{head}");
        assert_eq!(session.jar().len(), 1);
        // Opaque bytes, echoed by the application through the relay.
        tcp.write_all(b"\x81\x85masked-frame").await.unwrap();
        let mut echo = [0u8; 14];
        tcp.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"\x81\x85masked-frame");
        // The application saw the translated Origin.
        let seen = f.seen.last_headers.lock().unwrap().clone();
        let origin_seen = seen.iter().find(|(k, _)| k == "origin").unwrap().1.clone();
        assert_eq!(origin_seen, format!("https://{APP}:{}", f.port));
        drop(tcp);
        for _ in 0..100 {
            if journal.lines().iter().any(|l| l.contains("ws_close")) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let lines = journal.lines();
        assert!(
            lines.iter().any(|l| l.contains("\"kind\":\"ws_open\"")),
            "{lines:?}"
        );
        let close: serde_json::Value =
            serde_json::from_str(lines.iter().find(|l| l.contains("ws_close")).unwrap()).unwrap();
        assert_eq!(close["bytes_in"], 14);
        assert_eq!(close["bytes_out"], 14);
    });
}

#[test]
fn websocket_is_refused_in_read_only_and_other_upgrades_always() {
    rt().block_on(async {
        let f = fixture(true, None, &[], 4).await;
        let ws = || {
            get("/ws", 0)
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        };
        let resp = f.session.handle(ws().body(empty()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(body(resp).await, "WPX-E009\n");
        let f = fixture(false, None, &[], 4).await;
        let h2c = get("/", 0)
            .header("connection", "upgrade")
            .header("upgrade", "h2c")
            .body(empty())
            .unwrap();
        let resp = f.session.handle(h2c).await;
        assert_eq!(body(resp).await, "WPX-E009\n");
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 0);
    });
}

fn header_seen(f: &Fixture, name: &str) -> Vec<String> {
    f.seen
        .last_headers
        .lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
        .collect()
}

/// Basic authentication played by the bastion (PR 7b2): the header of the
/// browser is replaced, the application never prompts the browser.
#[test]
fn basic_authentication_is_played_by_the_bastion() {
    rt().block_on(async {
        let f = fixture_with(false, None, &[], 4, |s| {
            s.auth = AppAuth::Basic {
                user: "admin".into(),
                password: SecretString::from("pw".to_owned()),
            };
        })
        .await;
        let req = get("/ui", 0)
            .header("authorization", "Basic Zm9yZ2VkOnBhc3M=")
            .body(empty())
            .unwrap();
        assert_eq!(f.session.handle(req).await.status(), StatusCode::OK);
        assert_eq!(header_seen(&f, "authorization"), ["Basic YWRtaW46cHc="]);
        let resp = f
            .session
            .handle(get("/protected", 0).body(empty()).unwrap())
            .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(!resp.headers().contains_key("www-authenticate"));
        assert!(f.journal.lines().iter().all(|l| !l.contains("YWRtaW46cHc")));
    });
}

/// A header played by the bastion replaces the one of the browser.
#[test]
fn an_authentication_header_is_played_by_the_bastion() {
    rt().block_on(async {
        let f = fixture_with(false, None, &[], 4, |s| {
            s.auth = AppAuth::Header {
                name: "X-Api-Key".into(),
                prefix: "Token ".into(),
                secret: SecretString::from("k-123".to_owned()),
            };
        })
        .await;
        let req = get("/ui", 0)
            .header("x-api-key", "forged")
            .body(empty())
            .unwrap();
        assert_eq!(f.session.handle(req).await.status(), StatusCode::OK);
        assert_eq!(header_seen(&f, "x-api-key"), ["Token k-123"]);
    });
}

/// The login form: the page first (its cookie), then the form; the
/// session cookie stays in the jar and goes with the next requests; both
/// requests are journaled, without the secret.
#[test]
fn the_login_form_is_played_and_its_cookie_kept() {
    rt().block_on(async {
        let form = |password: &str| {
            let password = password.to_owned();
            move |s: &mut SessionSpec| {
                s.auth = AppAuth::Form {
                    path: "/form-login".into(),
                    username_field: "user".into(),
                    password_field: "pass".into(),
                    hidden_fields: false,
                    user: "admin".into(),
                    password: SecretString::from(password),
                };
            }
        };
        let f = fixture_with(false, None, &[], 4, form("s3cr&t")).await;
        f.session.login().await.unwrap();
        assert_eq!(
            *f.seen.last_body.lock().unwrap(),
            "user=admin&pass=s3cr%26t"
        );
        assert_eq!(
            header_seen(&f, "origin"),
            [format!("https://{APP}:{}", f.port)]
        );
        let lines = f.journal.lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines.iter().all(|l| l.contains("\"kind\":\"login\"")));
        assert!(lines[1].contains("\"method\":\"POST\"") && lines[1].contains("\"status\":302"));
        assert!(lines.iter().all(|l| !l.contains("s3cr")));
        let resp = f.session.handle(get("/ui", 0).body(empty()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key("set-cookie"));
        let cookie = header_seen(&f, "cookie").join("; ");
        assert!(cookie.contains("SID=form-session"), "{cookie}");

        let refused = fixture_with(false, None, &[], 4, form("wrong")).await;
        let e = refused.session.login().await.unwrap_err();
        assert_eq!(e.code.as_str(), "WPX-E015");
    });
}

fn page_form(path: &str, password: &str) -> impl FnOnce(&mut SessionSpec) {
    let (path, password) = (path.to_owned(), password.to_owned());
    move |s| {
        s.auth = AppAuth::Form {
            path,
            username_field: "usernamefld".into(),
            password_field: "passwordfld".into(),
            hidden_fields: true,
            user: "root".into(),
            password: SecretString::from(password),
        };
    }
}

/// A form whose hidden field changes at every display (`OPNsense`): the
/// agent reads the page, sends the token, keeps the cookies; the browser
/// is logged in without having seen the password, the token or a cookie.
#[test]
fn a_form_with_a_random_hidden_field_is_filled() {
    rt().block_on(async {
        let f = fixture_with(false, None, &[], 4, page_form("/fw", "s3cr&t")).await;
        f.session.login().await.unwrap();
        assert!(f.session.secret_sent());
        assert_eq!(f.seen.posts.load(Ordering::SeqCst), 1);
        let form = f.seen.last_body.lock().unwrap().clone();
        assert!(
            form.ends_with("&usernamefld=root&passwordfld=s3cr%26t&login=1"),
            "{form}"
        );
        let token = form.split(['=', '&']).nth(1).unwrap().to_owned();
        assert_eq!(token.len(), 32);
        let resp = f
            .session
            .handle(get("/fw/ui", 0).body(empty()).unwrap())
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key("set-cookie"));
        let page = body(resp).await;
        assert_eq!(page, "<html><h1>/fw/ui</h1><p>root</p></html>");
        let lines = f.journal.lines();
        assert!(
            lines
                .iter()
                .all(|l| !l.contains("s3cr") && !l.contains(&token))
        );
        let logins: Vec<_> = lines
            .iter()
            .filter(|l| l.contains("\"kind\":\"login\""))
            .collect();
        assert_eq!(logins.len(), 3, "page, form, landing page: {lines:?}");
        assert!(logins.iter().all(|l| !l.contains("\"code\"")));

        // The fixed form, unchanged, is what this application refuses.
        let fixed = fixture_with(false, None, &[], 4, |s| {
            page_form("/fw", "s3cr&t")(s);
            if let AppAuth::Form { hidden_fields, .. } = &mut s.auth {
                *hidden_fields = false;
            }
        })
        .await;
        let e = fixed.session.login().await.unwrap_err();
        assert_eq!(e.code.as_str(), "WPX-E015");
        assert!(fixed.journal.lines()[1].contains("\"status\":403,"));
        assert!(fixed.journal.lines()[1].contains("\"code\":\"WPX-E015\""));
    });
}

/// The browser arrives while the form is still being played: its request
/// waits, and finds the application logged in.
#[test]
fn a_request_waits_for_the_end_of_the_login() {
    rt().block_on(async {
        for hidden in [true, false] {
            let f = fixture_with(false, None, &[], 4, |s| {
                page_form(if hidden { "/fw" } else { "/form-login" }, "s3cr&t")(s);
                if !hidden && let AppAuth::Form { hidden_fields, .. } = &mut s.auth {
                    *hidden_fields = false;
                }
            })
            .await;
            let early = f.session.handle(get("/fw/ui", 0).body(empty()).unwrap());
            tokio::pin!(early);
            let waited = tokio::time::timeout(Duration::from_millis(200), &mut early).await;
            assert!(waited.is_err(), "served before the login");
            assert_eq!(f.seen.requests.load(Ordering::SeqCst), 0);
            let _ = f.session.login().await;
            let resp = tokio::time::timeout(Duration::from_secs(10), early)
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(body(resp).await.contains("<p>root</p>"), hidden);
        }
    });
}

/// A refused account (status 200, the login page again) is seen, sent once,
/// and the session closed to the browser with a page that says so.
#[test]
fn a_refused_account_is_sent_once_and_explained() {
    rt().block_on(async {
        let f = fixture_with(false, None, &[], 4, page_form("/fw", "wrong-pw")).await;
        let e = f.session.login().await.unwrap_err();
        assert_eq!(e.code.as_str(), "WPX-E015");
        assert!(f.session.secret_sent());
        let before = f.seen.requests.load(Ordering::SeqCst);
        for path in ["/fw", "/fw/ui", "/"] {
            let resp = f.session.handle(get(path, 0).body(empty()).unwrap()).await;
            assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
            assert_eq!(resp.headers()["content-type"], "text/html; charset=utf-8");
            assert!(resp.headers().contains_key("content-security-policy"));
            let page = body(resp).await;
            assert!(page.contains("WPX-E015") && page.contains("Connexion automatique impossible"));
            assert!(!page.contains("wrong-pw"));
        }
        assert_eq!(
            f.seen.requests.load(Ordering::SeqCst),
            before,
            "nothing relayed"
        );
        assert_eq!(f.seen.posts.load(Ordering::SeqCst), 1, "never sent again");
        assert!(f.journal.lines()[1].contains("\"code\":\"WPX-E015\""));

        let held = fixture_with(false, None, &[], 4, page_form("/fw", "s3cr&t")).await;
        held.session.suspend_login();
        let resp = held
            .session
            .handle(get("/fw", 0).body(empty()).unwrap())
            .await;
        assert!(body(resp).await.contains("WPX-E017"));
        assert_eq!(held.seen.requests.load(Ordering::SeqCst), 0);
    });
}

/// The pages of a compromised equipment: the secret never leaves, whatever
/// the page says; and an answer that would send it again is not followed.
#[test]
fn the_secret_does_not_leave_for_a_hostile_page() {
    let inputs = "<input name=usernamefld><input type=password name=passwordfld>";
    rt().block_on(async {
        for page in [
            format!("<form method=post action=https://evil.example/page>{inputs}</form>"),
            format!("<form method=post action=//evil.example/page>{inputs}</form>"),
            format!("<form method=post action=/collect>{inputs}</form>"),
            format!("<form method=post>{inputs}<button formaction=/collect>x</button></form>"),
            format!("<form method=get>{inputs}</form>"),
            format!("<form method=post>{inputs}</form><form method=post>{inputs}</form>"),
            "<p>Maintenance</p>".to_owned(),
            format!("{}<form method=post>{inputs}</form>", " ".repeat(300_000)),
        ] {
            let f = fixture_with(false, None, &[], 4, page_form("/page", "s3cr&t")).await;
            page.clone_into(&mut f.seen.page.lock().unwrap());
            let e = f.session.login().await.unwrap_err();
            assert_eq!(
                e.code.as_str(),
                "WPX-E016",
                "{}",
                &page[..page.len().min(90)]
            );
            assert!(!f.session.secret_sent());
            assert_eq!(f.seen.requests.load(Ordering::SeqCst), 1, "the page only");
        }
        // The login page elsewhere: the path is the operator's to give.
        let f = fixture_with(false, None, &[], 4, page_form("/moved", "s3cr&t")).await;
        assert_eq!(
            f.session.login().await.unwrap_err().code.as_str(),
            "WPX-E016"
        );
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 1);
        // 307: the browser would send the form again.
        let f = fixture_with(false, None, &[], 4, page_form("/page", "s3cr&t")).await;
        *f.seen.page.lock().unwrap() = format!("<form method=post>{inputs}</form>");
        assert_eq!(
            f.session.login().await.unwrap_err().code.as_str(),
            "WPX-E015"
        );
        assert_eq!(f.seen.posts.load(Ordering::SeqCst), 1);
    });
}

/// The core, that answers with what it holds, and what it was asked.
#[derive(Default)]
struct Ostena {
    answer: Mutex<Option<Assertion>>,
    asked: Mutex<Vec<(bool, String)>>,
}

impl Provider for Ostena {
    fn ask(&self, post: bool, parameters: String) -> Asking<'_> {
        self.asked.lock().unwrap().push((post, parameters));
        let answer = self.answer.lock().unwrap().clone();
        Box::pin(std::future::ready(
            answer.ok_or("FED-E001 : inconnue".into()),
        ))
    }
}

#[test]
fn the_assertion_never_reaches_the_browser() {
    rt().block_on(async {
        let ostena = Arc::new(Ostena::default());
        let provider = ostena.clone();
        // Neither the paths nor the read-only mode are those of the agent.
        let f = fixture_with(true, None, &[], 4, |spec| {
            spec.paths = vec!["/sso-start".into(), "/me".into()];
            spec.identity = Some(Identity {
                url: "https://bastion.example/sso".into(),
                provider,
            });
        })
        .await;
        let start = || {
            let request = get("/sso-start", 0).header("user-agent", "Firefox");
            f.session.handle(request.body(empty()).unwrap())
        };
        // Refused: the person reads why, the application gets nothing.
        let resp = start().await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(body(resp).await, "WPX-E020 FED-E001 : inconnue\n");
        let answer = |url: String, form: Option<&str>| {
            *ostena.answer.lock().unwrap() = Some(Assertion {
                url,
                form: form.map(Into::into),
            });
        };
        answer("https://other.lan.example/auth/cb".into(), None);
        let resp = start().await;
        assert!(body(resp).await.starts_with("WPX-E020"));
        assert_eq!(f.seen.requests.load(Ordering::SeqCst), 2);

        let at = format!("https://{APP}:{}/auth/cb", f.port);
        for (url, form, sent) in [
            (format!("{at}?code=c1"), None, "GET /auth/cb?code=c1 "),
            (
                at.clone(),
                Some("SAMLResponse=c1"),
                "POST /auth/cb SAMLResponse=c1",
            ),
        ] {
            answer(url, form);
            let resp = start().await;
            assert_eq!(resp.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                resp.headers()["location"],
                format!("https://{TOKEN}.{DOMAIN}/auth/welcome#top")
            );
            assert!(!resp.headers().contains_key("set-cookie"));
            assert_eq!(*f.seen.last_body.lock().unwrap(), sent);
            assert_eq!(header_seen(&f, "user-agent"), ["Firefox"]);
            let origin: &[&str] = match form {
                Some(_) => &["https://bastion.example"],
                None => &[],
            };
            assert_eq!(header_seen(&f, "origin"), origin);
        }
        // The session of the application is in the jar.
        let resp = f.session.handle(get("/me", 0).body(empty()).unwrap()).await;
        drop(resp);
        assert!(header_seen(&f, "cookie")[0].contains("sid=alice"));
        let asked = ostena.asked.lock().unwrap().clone();
        assert_eq!(asked, vec![(false, "state=s1".to_owned()); 4]);

        let lines = journal(&f);
        let logins: Vec<_> = lines.iter().filter(|l| l["kind"] == "login").collect();
        assert_eq!(logins.len(), 2);
        assert_eq!(logins[0]["path"], "/auth/cb");
        assert_eq!(logins[1]["method"], "POST");
        assert!(!f.journal.lines().concat().contains("c1"));
    });
}

/// The test of a destination (ADR-0054): the key is read whether it is
/// trusted or not, and no request is made.
#[test]
fn the_key_of_an_application_is_read_without_any_request() {
    rt().block_on(async {
        let (port, pin, seen) = start_app().await;
        let addr = [SocketAddr::from((APP_IP, port))];
        for (trust, verified) in [(pin, true), ([0; 32], false)] {
            let trust = WebTrust::SpkiPin(trust);
            let key = ostena_webproxy::presented_key(&addr, APP, &trust, WebTls::Tls13)
                .await
                .unwrap();
            assert_eq!((key.spki_sha256, key.verified), (pin, verified));
        }
        assert_eq!(seen.requests.load(Ordering::SeqCst), 0);
        let closed = [SocketAddr::from((APP_IP, 1))];
        let trust = WebTrust::SpkiPin(pin);
        let refused = ostena_webproxy::presented_key(&closed, APP, &trust, WebTls::Tls13).await;
        assert!(refused.is_err());
    });
}
