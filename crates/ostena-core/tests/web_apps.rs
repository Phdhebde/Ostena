//! The web applications on the web listener of the core (ADR-0030): the
//! real core on a PostgreSQL server with `core.web.apps_domain`, an agent
//! of `ostena-tunnel` whose test driver keeps the lifeline of a web
//! session and answers the request streams with an echo application, and
//! an HTTP client in Rust that plays the browser on the public host.
//!
//! Access for protocol `web`, launch (code for cookie, single use), relay
//! with the cookie of the host (the `Cookie` header never reaches the
//! agent), refusals (no cookie, path of the core, the two worlds mixed),
//! audit records, and the end of the session with its login session.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;
mod web_stub;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{TestDb, block_on};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Bytes;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ostena_common::api::portal::ResourceWeb;
use ostena_common::api::web::AccessGrant;
use ostena_common::config::scope::{AllowRuleSpec, PolicySpec};
use ostena_common::config::{CoreConfig, Mode, WormSetting};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_core::cache::AgentCache;
use ostena_core::credential::{self, TotpKey};
use ostena_core::functions::Functions;
use ostena_core::inventory::{
    self, Admin, NewRule, NewTarget, RuleEffect, RuleSubject, RuleTarget, WebSettings,
};
use ostena_core::server::{Keys, RunningCore, StartInfo};
use ostena_core::ssh_ca::SshAuthorities;
use ostena_core::store::PgStore;
use ostena_core::testing::free_port;
use ostena_core::transcripts::Transcripts;
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_crypto::pki::{pem_certificate, pem_private_key};
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use ostena_crypto::tls::{self, Identity};
use ostena_crypto::totp::{TotpAlgorithm, step_at};
use ostena_grant::{Issuer, MemoryReplayStore, Protocol, Rights};
use ostena_platform::private_file::{self, Reader};
use ostena_scope::{LocalAddresses, SharedLocalAddresses};
use ostena_tunnel::browser::{self, BrowserDriver, Ended};
use ostena_tunnel::enroll::AgentRegistry;
use ostena_tunnel::gateway::{Gateway, GatewayParams, GatewayState, Session};
use ostena_tunnel::link::{AgentLink, Backoff, LinkParams, SystemClock};
use ostena_tunnel::{Channel, Hello, Limits, StreamClass, Uuid};
use web_stub::{Connection, request};

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";
const PASSWORD: &str = "correct horse battery";
const DOMAIN: &str = "apps.test";
const WAIT: Duration = Duration::from_secs(15);

fn now() -> u64 {
    ostena_grant::unix_now()
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(port: u16) -> CoreConfig {
    toml::from_str(&format!(
        "tunnel_listen = \"127.0.0.1:{port}\"\n\
         enrollment_listen = \"127.0.0.1:{}\"\n\
         tls_root_ca = \"/unused/root.pem\"\n\
         tls_certificate = \"/unused/server.pem\"\n\
         tls_private_key = {{ credential = \"server.key\" }}\n\
         issuing_certificate = \"/unused/issuing.pem\"\n\
         issuing_private_key = {{ credential = \"issuing.key\" }}\n\
         grant_signing_key = {{ credential = \"grant.key\" }}\n\
         [audit]\nsigning_key = {{ credential = \"audit.key\" }}\nhead_interval_secs = 1\n\
         [login]\nlisten = \"127.0.0.1:0\"\ntotp_key = {{ credential = \"totp.key\" }}\n\
         ssh_hosts = [\"bastion.lab\"]\nmax_failures = 3\nlockout_minutes = 15\n\
         [web]\nlisten = \"127.0.0.1:0\"\norigin = \"{}\"\napps_domain = \"{DOMAIN}\"\n",
        free_port(),
        web_stub::ORIGIN,
    ))
    .unwrap()
}

fn keys(pki: TestPki, totp: Arc<TotpKey>, transcripts: &Path) -> Keys {
    let (server_key, server_pkcs8) = SigningKey::generate().unwrap();
    let server = pki
        .root
        .sign_server(
            &server_key.verifying_key(),
            &["127.0.0.1", "core.test", "*.apps.test"],
            valid(),
        )
        .unwrap();
    Keys {
        root: pki.root_anchor(),
        server: Identity::new(vec![server], server_pkcs8).unwrap(),
        issuing: Arc::new(pki.issuing),
        audit: Arc::new(SigningKey::generate().unwrap().0).into(),
        grant: Arc::new(Issuer::new(SigningKey::generate().unwrap().0)),
        ssh: Some(Arc::new(
            SshAuthorities::new(
                SigningKey::generate().unwrap().0,
                SigningKey::generate().unwrap().0,
                30,
            )
            .unwrap(),
        )),
        listener: None,
        rdp_files: None,
        federation: None,
        totp: Some(totp),
        transcripts: Some(Arc::new(
            Transcripts::open(
                transcripts,
                HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
                WormSetting::Disabled,
            )
            .unwrap(),
        )),
        name_mac: Some(Arc::new(ostena_core::name_mac::NameMac::new(
            HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
        ))),
        directories: None,
        saml: None,
    }
}

fn allow_lab() -> PolicySpec {
    PolicySpec {
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["10.20.0.0/16".into()],
            ports: vec!["443".into()],
        }],
        ..PolicySpec::default()
    }
}

/// The agent: its link and gateway, files in `dir`.
fn agent(dir: &Path, port: u16, keys: &Keys, cert_pem: &str, key_pem: &[u8]) -> Arc<Gateway> {
    let certificate = dir.join("agent.crt");
    let private_key = dir.join("agent.key");
    std::fs::write(&certificate, cert_pem).unwrap();
    private_file::create(&private_key, key_pem, Reader::CurrentProcess).unwrap();
    let group = Uuid::parse(GROUP).unwrap();
    let link = Arc::new(AgentLink::spawn(LinkParams {
        core_addresses: vec![format!("127.0.0.1:{port}")],
        known_term: Arc::new(
            ostena_tunnel::term::KnownTerm::open(dir.join("core.term"), |path, bytes| {
                private_file::create(path, bytes, Reader::CurrentProcess)
            })
            .unwrap(),
        ),
        certificate,
        private_key,
        root: tls::TrustAnchor::from_der(keys.root.certificate().clone()),
        hello: Hello {
            agent_version: "test".into(),
            gateway_group: group,
            config_fingerprint: format!("sha256:{}", "0".repeat(64)),
        },
        transport: ostena_tunnel::TransportMode::Auto,
        limits: Limits::default(),
        backoff: Backoff {
            base: Duration::from_millis(100),
            max: Duration::from_millis(400),
            stable_after: Duration::from_secs(60),
        },
        clock: Arc::new(SystemClock),
        write_key: |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
    }));
    let state = GatewayState::open(GatewayParams {
        gateway_group: group,
        mode: Mode::Production,
        local_policy: PolicySpec {
            gateway_group: GROUP.into(),
            ..allow_lab()
        },
        infrastructure: Arc::new(Mutex::new(Vec::new())),
        local_addresses: SharedLocalAddresses::new(LocalAddresses::from_addrs([])),
        keyset_state: dir.join("keyset.version"),
        write_private: |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
        grant_policy: ostena_grant::Policy::default(),
    })
    .unwrap();
    Arc::new(Gateway::start(Arc::new(state), link).unwrap())
}

/// What the test driver saw.
#[derive(Default)]
struct Seen {
    /// The parameters and rights of the web session.
    session: Mutex<Option<(serde_json::Value, Rights)>>,
    /// The lifeline ended.
    ended: AtomicBool,
    /// The next session is refused by the agent.
    refuse: AtomicBool,
}

/// The test driver: keeps the lifeline of a web session until the core
/// closes it.
struct Lifeline(Arc<Seen>);

impl BrowserDriver for Lifeline {
    fn serves(&self, protocol: Protocol) -> bool {
        protocol == Protocol::Web
    }

    async fn run(&self, session: Session, mut channel: Channel) -> Ended {
        if self.0.refuse.load(Ordering::SeqCst) {
            let _ = channel.send.finish();
            return Ended {
                reason: "application web refusée".into(),
                bytes_to_target: 0,
                bytes_from_target: 0,
                redirected_to: None,
            };
        }
        *self.0.session.lock().unwrap() =
            Some((session.web.clone().unwrap(), session.grant.claims.rights));
        let mut buf = [0u8; 64];
        while let Ok(Some(_)) = channel.recv.read(&mut buf).await {}
        let _ = channel.send.finish();
        self.0.ended.store(true, Ordering::SeqCst);
        Ended {
            reason: "fin de la ligne de vie".into(),
            bytes_to_target: 0,
            bytes_from_target: 0,
            redirected_to: None,
        }
    }
}

/// The echo application of the agent on a request stream: the method,
/// the path, the host and whether a `Cookie` header arrived. `/ui/cut` is
/// a file the agent stops at the limit of the right (ADR-0030).
fn serve_requests(channel: Channel) {
    tokio::spawn(async move {
        let (io, _copies) = ostena_tunnel::pipe::duplex(channel, 64 * 1024);
        let service =
            hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                let text = format!(
                    "{} {} host={} cookie={}",
                    req.method(),
                    req.uri().path(),
                    req.headers()
                        .get("host")
                        .and_then(|h| h.to_str().ok())
                        .unwrap_or("-"),
                    req.headers().contains_key("cookie"),
                );
                let cut = req.uri().path() == "/ui/cut";
                let body = Full::new(Bytes::from(text)).map_err(std::io::Error::other);
                Ok::<_, Infallible>(Response::new(if cut {
                    Cut(None).boxed_unsync()
                } else {
                    body.boxed_unsync()
                }))
            });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(io), service)
            .await;
    });
}

/// A body of unknown size that fails after its first bytes, once they are
/// gone.
struct Cut(Option<std::pin::Pin<Box<tokio::time::Sleep>>>);

impl hyper::body::Body for Cut {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, std::io::Error>>> {
        if let Some(sleep) = self.0.as_mut() {
            std::task::ready!(sleep.as_mut().poll(cx));
            return std::task::Poll::Ready(Some(Err(std::io::Error::other("limit"))));
        }
        self.0 = Some(Box::pin(tokio::time::sleep(Duration::from_millis(100))));
        std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(
            b"start",
        )))))
    }
}

/// One request to the web listener with `sni` as server name: status,
/// headers and body, `(cut)` for a body that does not end.
async fn fetch(
    addr: SocketAddr,
    root: &tls::TrustAnchor,
    sni: &str,
    host: &str,
    path: &str,
    cookie: Option<&str>,
) -> (StatusCode, hyper::HeaderMap, String) {
    let headers = cookie.map(|c| ("cookie", c));
    fetch_with(addr, root, sni, host, path, headers).await
}

/// [`fetch`] with one header more.
async fn fetch_with(
    addr: SocketAddr,
    root: &tls::TrustAnchor,
    sni: &str,
    host: &str,
    path: &str,
    header: Option<(&str, &str)>,
) -> (StatusCode, hyper::HeaderMap, String) {
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let config = browser_client_config(Offer::X25519MlKem768, root).unwrap();
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(
            tokio_rustls::rustls::pki_types::ServerName::try_from(sni.to_owned()).unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(connection);
    let mut builder = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", host);
    if let Some((name, value)) = header {
        builder = builder.header(name, value);
    }
    let response = sender
        .send_request(builder.body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = match response.into_body().collect().await {
        Ok(body) => String::from_utf8_lossy(&body.to_bytes()).into_owned(),
        Err(_) => "(cut)".to_owned(),
    };
    (status, headers, body)
}

async fn audit_count(pool: &sqlx::PgPool, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event = $1")
        .bind(kind)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[test]
fn web_application_end_to_end() {
    block_on(async {
        let Some(db) = TestDb::create("web_application_end_to_end").await else {
            return;
        };
        db.migrate().await;
        let pool = db.pool().await;
        let dir =
            Dir(std::env::temp_dir().join(format!("ostena-core-web-apps-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();

        // PKI, agent registered, a web application, alice with both factors
        // and a right to write and download on it.
        let pki = TestPki::new("Ostena web apps").unwrap();
        let group = Uuid::parse(GROUP).unwrap();
        let agent_id = Uuid::random().unwrap();
        let (agent_key, agent_pkcs8) = SigningKey::generate().unwrap();
        let agent_cert = pki
            .issuing
            .issue_agent(
                &agent_key.verifying_key(),
                GROUP,
                &agent_id.to_string(),
                valid(),
            )
            .unwrap();
        let bytes: [u8; 32] = ostena_crypto::rand::array().unwrap();
        let totp_key =
            Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes.to_vec()), &[]).unwrap());
        let keys = keys(pki, totp_key.clone(), &dir.0.join("transcripts"));
        let store = PgStore::new(pool.clone(), Arc::new(AgentCache::default()));
        ostena_core::audit::ensure_genesis(&pool).await.unwrap();
        store
            .register(tls::fingerprint(&agent_cert), group, agent_id)
            .await
            .unwrap();
        inventory::create_group(&pool, Some(group), "lab", &["bastion.lab".into()])
            .await
            .unwrap();
        inventory::set_group_policy(&pool, "lab", &allow_lab())
            .await
            .unwrap();
        inventory::add_user(&pool, "alice", "Alice").await.unwrap();
        credential::set_password(&pool, "alice", SecretString::from(PASSWORD.to_owned()))
            .await
            .unwrap();
        let totp = credential::enroll_totp(&pool, &totp_key, "alice", TotpAlgorithm::Sha1)
            .await
            .unwrap();
        credential::confirm_totp(&pool, &totp_key, "alice", &totp.code(step_at(now())))
            .await
            .unwrap();
        let web = WebSettings::of(&ResourceWeb {
            origins: vec!["https://10.20.0.7".into()],
            spki_sha256: vec!["ab".repeat(32)],
            mode: ostena_common::api::portal::WebMode::Proxy,
            tls12: false,
            paths: vec!["/ui".into()],
            auth: ostena_common::api::portal::WebAuth::Form {
                path: "/ui/login".into(),
                username_field: "user".into(),
                password_field: "password".into(),
                hidden_fields: true,
            },
        })
        .unwrap();
        inventory::add_resource_by(
            &pool,
            Admin::Database,
            &NewTarget {
                name: "bmc-lab01",
                host: "10.20.0.7",
                port: 443,
                group: "lab",
                ssh_host_key: None,
                rdp: None,
                web: Some(&web),
                vnc: None,
            },
        )
        .await
        .unwrap();
        inventory::add_account(&pool, "bmc-lab01", "admin")
            .await
            .unwrap();
        inventory::create_rule(
            &pool,
            &NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account {
                    resource: "bmc-lab01",
                    account: "admin",
                },
                protocols: vec![ostena_policy::Protocol::Web],
                effect: RuleEffect::Allow {
                    functions: Functions::parse(&["write", "download"]).unwrap(),
                    max_session_secs: 1800,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(now() + 86_400),
                schedule: None,
                network: None,
                on_request: false,
            },
        )
        .await
        .unwrap();

        // The core, then the agent with its lifeline driver and the echo
        // application on the request streams.
        let port = free_port();
        let running = RunningCore::start(
            &config(port),
            PgStore::new(pool.clone(), Arc::new(AgentCache::default())),
            &keys,
            &StartInfo::default(),
        )
        .await
        .unwrap();
        let addr = running.web_addr().unwrap();
        // SECRET-EXPOSURE: test only, the key file `agent enroll` would write.
        #[expect(clippy::disallowed_methods)]
        let key_pem = pem_private_key(&agent_pkcs8).expose_secret().to_vec();
        let gateway = agent(&dir.0, port, &keys, &pem_certificate(&agent_cert), &key_pem);
        let deadline = Instant::now() + WAIT;
        while gateway.state().versions().policy.is_none()
            || gateway.state().versions().keyset.is_none()
        {
            assert!(Instant::now() < deadline, "poussées du core non reçues");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let seen = Arc::new(Seen::default());
        let journal = Arc::new(MemoryReplayStore::new());
        let mut incoming = gateway.link().take_incoming().unwrap();
        {
            let (gateway, seen) = (gateway.clone(), seen.clone());
            tokio::spawn(async move {
                while let Some((_, class, channel)) = incoming.recv().await {
                    if class == StreamClass::Transfer {
                        serve_requests(channel);
                        continue;
                    }
                    let (gateway, journal, seen) = (gateway.clone(), journal.clone(), seen.clone());
                    tokio::spawn(async move {
                        browser::serve(&gateway, channel, &*journal, &Lifeline(seen), now()).await;
                    });
                }
            });
        }

        // Login on the portal.
        let root = keys.root.clone();
        let connect = || async {
            let config = browser_client_config(Offer::X25519MlKem768, &root).unwrap();
            Connection::open(addr, "127.0.0.1".parse().unwrap(), config)
                .await
                .unwrap()
        };
        sqlx::query("UPDATE user_credential SET totp_last_step = 0")
            .execute(&pool)
            .await
            .unwrap();
        // SECRET-EXPOSURE: test builds the request body.
        #[expect(clippy::disallowed_methods)]
        let code = totp.code(step_at(now())).expose_secret().to_owned();
        let body = format!(r#"{{"username":"alice","password":"{PASSWORD}","totp":"{code}"}}"#);
        let reply = connect()
            .await
            .send(request("POST", "/api/v1/session", None, &body))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let session_cookie = reply.cookie().unwrap();

        // The access answers a launch URL; the core opened the session.
        let body = r#"{"resource":"bmc-lab01","account":"admin","protocol":"web","desktop":null}"#;
        let reply = connect()
            .await
            .send(request(
                "POST",
                "/api/v1/access",
                Some(&session_cookie),
                body,
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let grant = AccessGrant::parse(&reply.body).unwrap();
        let launch = grant.launch.clone().unwrap();
        let rest = launch.strip_prefix("https://").unwrap();
        let (host, path) = rest.split_at(rest.find('/').unwrap());
        let label = host.strip_suffix(&format!(".{DOMAIN}")).unwrap().to_owned();
        assert_eq!(label.len(), 26);
        assert!(path.starts_with("/.ostena/launch?code="));
        // The agent received the parameters and the rights of the right.
        let deadline = Instant::now() + WAIT;
        while seen.session.lock().unwrap().is_none() {
            assert!(Instant::now() < deadline, "session web non ouverte");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (params, rights) = seen.session.lock().unwrap().clone().unwrap();
        assert_eq!(rights, Rights::WEB_WRITE.with(Rights::FILE_DOWNLOAD));
        assert_eq!(params["site"], label.as_str());
        assert_eq!(params["apps_domain"], DOMAIN);
        assert_eq!(params["origins"][0], "https://10.20.0.7");
        assert_eq!(params["paths"][0], "/ui");
        // The authentication of the inventory, never a secret.
        assert_eq!(params["auth"]["kind"], "form");
        assert_eq!(params["auth"]["path"], "/ui/login");
        assert_eq!(params["auth"]["password_field"], "password");

        // Before the launch: no cookie, no session.
        let (status, _, body) = fetch(addr, &root, host, host, "/ui/", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.starts_with("APP-E001"), "{body}");
        // The launch: the cookie of the host, then the move to the first allowed path.
        let (status, headers, body) = fetch(addr, &root, host, host, path, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let set = headers["set-cookie"].to_str().unwrap().to_owned();
        assert!(set.starts_with("__Host-ostena_app="), "{set}");
        assert!(set.contains("Secure") && set.contains("HttpOnly"));
        assert!(set.contains("SameSite=Strict") && !set.contains("Domain"));
        assert!(body.contains(&format!("url=https://{host}/ui\"")), "{body}");
        assert!(
            headers["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("default-src 'none'")
        );
        let app_cookie = set.split(';').next().unwrap().to_owned();
        // A code works once.
        let (status, _, body) = fetch(addr, &root, host, host, path, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.starts_with("APP-E002"), "{body}");
        // Relayed with the cookie; the cookies of the browser stay here.
        let both = format!("{app_cookie}; other=1");
        let (status, _, body) = fetch(addr, &root, host, host, "/ui/index", Some(&both)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, format!("GET /ui/index host={host} cookie=false"));
        // A file cut by the agent reaches the browser cut, never whole.
        let (_, _, body) = fetch(addr, &root, host, host, "/ui/cut", Some(&both)).await;
        assert_eq!(body, "(cut)");
        // Another cookie value opens nothing.
        let (status, _, _) = fetch(
            addr,
            &root,
            host,
            host,
            "/ui/",
            Some("__Host-ostena_app=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        // The paths of the core are never relayed.
        let (status, _, body) =
            fetch(addr, &root, host, host, "/.ostena/other", Some(&app_cookie)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.starts_with("APP-E003"), "{body}");
        // The two worlds never meet.
        let (status, _, body) =
            fetch(addr, &root, "core.test", host, "/ui/", Some(&app_cookie)).await;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
        assert!(body.starts_with("APP-E005"), "{body}");
        let (status, _, _) = fetch(addr, &root, host, "core.test", "/api/v1/session", None).await;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
        // An unknown label under the domain.
        let other = format!("{}.{DOMAIN}", "a".repeat(26));
        let (status, _, _) = fetch(addr, &root, &other, &other, "/", Some(&app_cookie)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Audit: the grant with its functions, the launch.
        let deadline = Instant::now() + WAIT;
        while audit_count(&pool, "web_app.launched").await == 0 {
            assert!(Instant::now() < deadline, "web_app.launched absent");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(audit_count(&pool, "access.web_granted").await, 1);

        // A session the agent refuses: its launch URL is already given, the
        // answer says so instead of a code that would be wrong.
        seen.refuse.store(true, Ordering::SeqCst);
        let body = r#"{"resource":"bmc-lab01","account":"admin","protocol":"web","desktop":null}"#;
        let reply = connect()
            .await
            .send(request(
                "POST",
                "/api/v1/access",
                Some(&session_cookie),
                body,
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let refused = AccessGrant::parse(&reply.body).unwrap().launch.unwrap();
        let rest = refused.strip_prefix("https://").unwrap();
        let (refused_host, refused_path) = rest.split_at(rest.find('/').unwrap());
        let deadline = Instant::now() + WAIT;
        loop {
            let (status, _, body) =
                fetch(addr, &root, refused_host, refused_host, refused_path, None).await;
            if body.starts_with("APP-E007") {
                assert_eq!(status, StatusCode::BAD_GATEWAY);
                break;
            }
            assert!(Instant::now() < deadline, "{status} {body}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Any page of it, and with a way back for a person.
        let (status, headers, body) = fetch_with(
            addr,
            &root,
            refused_host,
            refused_host,
            "/ui",
            Some(("sec-fetch-mode", "navigate")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(headers["content-type"], "text/html; charset=utf-8");
        assert!(body.contains("APP-E007"), "{body}");
        assert!(
            body.contains(&format!("href=\"{}/\"", web_stub::ORIGIN)),
            "{body}"
        );
        // The session open beside it goes on.
        let (status, _, _) = fetch(addr, &root, host, host, "/ui/index", Some(&app_cookie)).await;
        assert_eq!(status, StatusCode::OK);

        // Logout: the login session ends, so does the web session, and its
        // cookie opens nothing more.
        let reply = connect()
            .await
            .send(request(
                "DELETE",
                "/api/v1/session",
                Some(&session_cookie),
                "",
            ))
            .await;
        assert!(reply.status.is_success(), "{}", reply.code());
        let deadline = Instant::now() + WAIT;
        while !seen.ended.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "ligne de vie non fermée");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (status, _, body) = fetch(addr, &root, host, host, "/ui/", Some(&app_cookie)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        let deadline = Instant::now() + WAIT;
        while audit_count(&pool, "gateway.closed").await == 0 {
            assert!(Instant::now() < deadline, "gateway.closed absent");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        running.stop().await;
        pool.close().await;
        db.drop_database().await;
    });
}
