//! The browser gateway end to end (ADR-0020, § 4): the real core with its
//! web listener on a PostgreSQL server, an agent of `ostena-tunnel` that
//! serves browser streams with a test driver, and a WebSocket client in
//! Rust. Login, `POST /api/v1/access`, `GET /api/v1/gateway`, frames relayed
//! both ways (round-trip time measured), refusals, and the cut of the
//! gateway session when its login session is revoked.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;
mod web_stub;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{TestDb, block_on};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use ostena_common::api::portal::{
    AccessSessionList, Catalog, Protocol as PortalProtocol, ResourceWeb, SessionChannel, WebAuth,
    WebMode,
};
use ostena_common::api::web::{AccessGrant, SessionInfo};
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
use ostena_core::transcripts::{RecordingKey, RecordingKeys, Transcripts};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_crypto::pki::{pem_certificate, pem_private_key};
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use ostena_crypto::tls::{self, Identity};
use ostena_crypto::totp::{TotpAlgorithm, step_at};
use ostena_frame::payload::Opaque;
use ostena_frame::{Decoded, Direction, Flags, Payload, decode_stream};
use ostena_grant::{Issuer, MemoryReplayStore, Protocol};
use ostena_platform::private_file::{self, Reader};
use ostena_scope::{LocalAddresses, SharedLocalAddresses};
use ostena_tunnel::browser::{self, BrowserDriver, Ended};
use ostena_tunnel::enroll::AgentRegistry;
use ostena_tunnel::gateway::{Gateway, GatewayParams, GatewayState, Session};
use ostena_tunnel::link::{AgentLink, Backoff, LinkParams, SystemClock};
use ostena_tunnel::{Channel, Hello, Limits, Uuid};
use ostena_ws::Opcode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use web_stub::{Connection, ORIGIN, request};

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";
const PASSWORD: &str = "correct horse battery";
const WAIT: Duration = Duration::from_secs(15);
const PINGS: usize = 500;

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
         [web]\nlisten = \"127.0.0.1:0\"\norigin = \"{ORIGIN}\"\n",
        free_port()
    ))
    .unwrap()
}

fn keys(pki: TestPki, totp: Arc<TotpKey>, transcripts: &Path) -> Keys {
    let (server_key, server_pkcs8) = SigningKey::generate().unwrap();
    let server = pki
        .root
        .sign_server(
            &server_key.verifying_key(),
            &["127.0.0.1", "core.test"],
            valid(),
        )
        .unwrap();
    Keys {
        root: pki.root_anchor(),
        server: Identity::new(vec![server], server_pkcs8).unwrap(),
        issuing: Arc::new(pki.issuing),
        audit: Arc::new(SigningKey::generate().unwrap().0).into(),
        // In double signature (ADR-0004, v3), as a new installation.
        grant: Arc::new(
            Issuer::new(SigningKey::generate().unwrap().0).with_hybrid(
                ostena_crypto::hybrid::signature::SigningKey::generate()
                    .unwrap()
                    .0,
            ),
        ),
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
            // Browser streams write no transcript: rights only, so that the
            // temporary directory can be removed (ADR-0012, PR 11a).
            Transcripts::open(
                transcripts,
                HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
                WormSetting::Disabled,
            )
            .unwrap()
            .with_recording_keys(RecordingKeys::new(
                RecordingKey::new(&SecretBytes::from((1..=32).collect::<Vec<u8>>())).unwrap(),
                Vec::new(),
            )),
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
            ports: vec!["22".into(), "443".into()],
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

/// The test driver of the agent: answers Hello with HelloAck (version 1)
/// and each Ping with its Pong, as a protocol driver answers the browser.
struct Pinger;

impl BrowserDriver for Pinger {
    fn serves(&self, protocol: Protocol) -> bool {
        matches!(protocol, Protocol::Ssh | Protocol::Web)
    }

    fn grace(&self, _: &Session) -> Duration {
        Duration::from_secs(60)
    }

    async fn run(&self, _: Session, mut channel: Channel) -> Ended {
        let mut pending: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        let mut sequence = 0u64;
        let mut received = 0u64;
        let reason = 'session: loop {
            loop {
                let (reply, used) = match decode_stream(&pending, Direction::ToGateway) {
                    Ok(Decoded::Frame(frame, used)) => {
                        let reply = match frame.payload {
                            Payload::Hello { .. } => Some((
                                Payload::HelloAck {
                                    version: 1,
                                    capabilities: 0,
                                },
                                0,
                            )),
                            Payload::Ping { token } => Some((Payload::Pong { token }, 1)),
                            _ => None,
                        };
                        (reply, used)
                    }
                    Ok(Decoded::Incomplete { .. }) => break,
                    Err(_) => break 'session "trame refusée par l'agent",
                };
                pending.drain(..used);
                if let Some((payload, version)) = reply {
                    let mut out = Vec::new();
                    ostena_frame::encode(
                        &payload,
                        Direction::ToBrowser,
                        version,
                        0,
                        Flags::NONE,
                        sequence,
                        &mut out,
                    )
                    .unwrap();
                    sequence += 1;
                    if channel.send.write_all(&out).await.is_err() {
                        break 'session "flux perdu";
                    }
                }
            }
            match channel.recv.read(&mut buf).await {
                Ok(Some(n)) => {
                    received += n as u64;
                    pending.extend_from_slice(&buf[..n]);
                }
                _ => break "fin du flux navigateur",
            }
        };
        let _ = channel.send.finish();
        Ended {
            reason: reason.into(),
            bytes_to_target: received,
            bytes_from_target: 0,
            redirected_to: None,
        }
    }
}

/// A WebSocket client over the upgraded connection.
struct Ws {
    io: TokioIo<hyper::upgrade::Upgraded>,
    buf: Vec<u8>,
    sequence: u64,
}

impl Ws {
    async fn send(&mut self, opcode: Opcode, payload: &[u8]) {
        let mut out = Vec::new();
        ostena_ws::client::encode(opcode, true, payload, [7, 1, 9, 3], &mut out);
        self.io.write_all(&out).await.unwrap();
    }

    /// Sends one frame towards the gateway, with the next sequence number.
    async fn frame(&mut self, payload: &Payload<'_>, version: u8) {
        let mut out = Vec::new();
        ostena_frame::encode(
            payload,
            Direction::ToGateway,
            version,
            0,
            Flags::NONE,
            self.sequence,
            &mut out,
        )
        .unwrap();
        self.sequence += 1;
        self.send(Opcode::Binary, &out).await;
    }

    /// The next message: opcode and payload.
    async fn recv(&mut self) -> (u8, Vec<u8>) {
        loop {
            if let Some((used, frame)) = ostena_ws::client::decode(&self.buf) {
                let message = (frame.opcode, frame.payload.to_vec());
                self.buf.drain(..used);
                return message;
            }
            let mut chunk = vec![0u8; 16 * 1024];
            let n = tokio::time::timeout(WAIT, self.io.read(&mut chunk))
                .await
                .expect("message attendu")
                .unwrap();
            assert!(n > 0, "connexion fermée sans trame de fermeture");
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

/// The close code of a close frame payload.
fn close_code(payload: &[u8]) -> u16 {
    u16::from_be_bytes([payload[0], payload[1]])
}

/// The answer to a WebSocket handshake on `/api/v1/gateway`.
enum Upgrade {
    Open(Ws),
    Refused(StatusCode, String),
}

/// Where the browser of the tests connects from.
const LOCAL: [u8; 4] = [127, 0, 0, 1];

async fn open_ws(
    from: [u8; 4],
    addr: SocketAddr,
    cookie: &str,
    protocols: &str,
    origin: &str,
    root: &tls::TrustAnchor,
) -> Upgrade {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind((from, 0).into()).unwrap();
    let tcp = socket.connect(addr).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let config = browser_client_config(Offer::X25519MlKem768, root).unwrap();
    let tls = tokio_rustls::TlsConnector::from(config)
        .connect(
            tokio_rustls::rustls::pki_types::ServerName::try_from("core.test").unwrap(),
            tcp,
        )
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(connection.with_upgrades());
    let request = Request::builder()
        .method("GET")
        .uri("/api/v1/gateway")
        .header("host", "core.test")
        .header("origin", origin)
        .header("cookie", format!("__Host-ostena_session={cookie}"))
        .header("upgrade", "websocket")
        .header("connection", "Upgrade")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-protocol", protocols)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status();
    if status != StatusCode::SWITCHING_PROTOCOLS {
        use http_body_util::BodyExt;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let code = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["code"].as_str().map(str::to_owned))
            .unwrap_or_default();
        return Upgrade::Refused(status, code);
    }
    let headers = response.headers();
    assert_eq!(headers["sec-websocket-protocol"], "ostena-frame.v1");
    assert_eq!(
        headers["sec-websocket-accept"],
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    let upgraded = hyper::upgrade::on(response).await.unwrap();
    Upgrade::Open(Ws {
        io: TokioIo::new(upgraded),
        buf: Vec::new(),
        sequence: 0,
    })
}

fn percentile(sorted: &[Duration], p: usize) -> Duration {
    sorted[(sorted.len() * p / 100).min(sorted.len() - 1)]
}

#[test]
fn browser_gateway_end_to_end() {
    block_on(async {
        let Some(db) = TestDb::create("browser_gateway_end_to_end").await else {
            return;
        };
        db.migrate().await;
        let pool = db.pool().await;
        let dir =
            Dir(std::env::temp_dir()
                .join(format!("ostena-core-web-gateway-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();

        // PKI, agent registered, inventory, alice with both factors.
        let pki = TestPki::new("Ostena gateway").unwrap();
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
        let target = SigningKey::generate().unwrap().0.verifying_key();
        inventory::add_resource(&pool, "srv-lab01", "10.20.0.5", 22, "lab", &target)
            .await
            .unwrap();
        inventory::add_account(&pool, "srv-lab01", "root")
            .await
            .unwrap();
        inventory::grant_right(
            &pool,
            "alice",
            "srv-lab01",
            "root",
            now() + 86_400,
            1800,
            Functions::NONE,
            None,
        )
        .await
        .unwrap();

        // The core, then the agent with its browser driver.
        let port = free_port();
        let running = RunningCore::start(
            &config(port),
            PgStore::new(pool.clone(), Arc::new(AgentCache::default())),
            &keys,
            &StartInfo::default(),
        )
        .await
        .unwrap();
        let web = running.web_addr().unwrap();
        // SECRET-EXPOSURE: test only, the key file `agent enroll` would write.
        #[expect(clippy::disallowed_methods)]
        let key_pem = pem_private_key(&agent_pkcs8).expose_secret().to_vec();
        let pushed = async |gateway: &Gateway| {
            let deadline = Instant::now() + WAIT;
            while gateway.state().versions().policy.is_none()
                || gateway.state().versions().keyset.is_none()
            {
                assert!(Instant::now() < deadline, "poussées du core non reçues");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        // The same agent before it was killed: its tunnel still looks open,
        // and nobody answers there. The core takes the last one.
        let killed = dir.0.join("killed");
        std::fs::create_dir(&killed).unwrap();
        let killed = agent(
            &killed,
            port,
            &keys,
            &pem_certificate(&agent_cert),
            &key_pem,
        );
        pushed(&killed).await;
        let gateway = agent(&dir.0, port, &keys, &pem_certificate(&agent_cert), &key_pem);
        pushed(&gateway).await;
        let journal = Arc::new(MemoryReplayStore::new());
        let mut incoming = gateway.link().take_incoming().unwrap();
        {
            let gateway = gateway.clone();
            tokio::spawn(async move {
                while let Some((_, _, channel)) = incoming.recv().await {
                    let (gateway, journal) = (gateway.clone(), journal.clone());
                    tokio::spawn(async move {
                        browser::serve(&gateway, channel, &*journal, &Pinger, now()).await;
                    });
                }
            });
        }

        // Login on the portal, then an access.
        let root = keys.root.clone();
        let connect = || async {
            let config = browser_client_config(Offer::X25519MlKem768, &root).unwrap();
            Connection::open(web, "127.0.0.1".parse().unwrap(), config)
                .await
                .unwrap()
        };
        // The step used by the confirmation is forgotten (one use each).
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
        let cookie = reply.cookie().unwrap();
        let info = SessionInfo::parse(&reply.body).unwrap();
        let ask = || async {
            let body = r#"{"resource":"srv-lab01","account":"root","protocol":"ssh"}"#;
            let reply = connect()
                .await
                .send(request("POST", "/api/v1/access", Some(&cookie), body))
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            AccessGrant::parse(&reply.body).unwrap().grant
        };
        // The catalogue: the right of alice, openable in the browser.
        let get = |path: &'static str| {
            let cookie = cookie.clone();
            let connect = &connect;
            async move {
                connect()
                    .await
                    .send(request("GET", path, Some(&cookie), ""))
                    .await
            }
        };
        let reply = get("/api/v1/catalog").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let catalog = Catalog::parse(&reply.body).unwrap();
        assert!(!catalog.truncated);
        assert!(catalog.policy_version > 0);
        assert_eq!(catalog.items.len(), 1);
        let item = &catalog.items[0];
        assert_eq!(
            (item.resource.as_str(), item.account.as_str()),
            ("srv-lab01", "root")
        );
        assert_eq!(item.accesses.len(), 1);
        assert_eq!(item.accesses[0].protocol, PortalProtocol::Ssh);
        assert!(item.accesses[0].browser);
        assert!(item.accesses[0].max_session_secs <= 1800);
        let reply = get("/api/v1/catalog?q=ROOT%40srv").await;
        assert_eq!(Catalog::parse(&reply.body).unwrap().items.len(), 1);
        let reply = get("/api/v1/catalog?q=absente").await;
        assert_eq!(Catalog::parse(&reply.body).unwrap().items.len(), 0);
        let reply = get("/api/v1/catalog?x=1").await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::BAD_REQUEST, "WEB-E006".into())
        );
        // No session yet.
        let reply = get("/api/v1/access-sessions").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let sessions = AccessSessionList::parse(&reply.body).unwrap().sessions;
        assert_eq!(sessions.len(), 0, "{sessions:?}");

        let grant = ask().await;
        let protocols = |grant: &str| format!("ostena-frame.v1, ostena-grant.{grant}");

        // Refusals before the upgrade: origin, sub-protocol, grant.
        let refused = |u: Upgrade| match u {
            Upgrade::Refused(status, code) => (status, code),
            Upgrade::Open(_) => panic!("WebSocket ouverte"),
        };
        assert_eq!(
            refused(
                open_ws(
                    LOCAL,
                    web,
                    &cookie,
                    &protocols(&grant),
                    "https://evil.test",
                    &root
                )
                .await
            ),
            (StatusCode::FORBIDDEN, "WEB-E002".into())
        );
        assert_eq!(
            refused(
                open_ws(
                    LOCAL,
                    web,
                    &cookie,
                    &format!("ostena-grant.{grant}"),
                    ORIGIN,
                    &root
                )
                .await
            ),
            (StatusCode::BAD_REQUEST, "GTW-E002".into())
        );
        assert_eq!(
            refused(open_ws(LOCAL, web, "AAAA", &protocols(&grant), ORIGIN, &root).await).0,
            StatusCode::UNAUTHORIZED
        );
        // Not the same one: the last character of a signature is any.
        let (kept, last) = grant.split_at(grant.len() - 1);
        let forged = format!("{kept}{}", if last == "B" { "C" } else { "B" });
        assert_eq!(
            refused(open_ws(LOCAL, web, &cookie, &protocols(&forged), ORIGIN, &root).await),
            (StatusCode::FORBIDDEN, "GTW-E001".into())
        );

        // The gateway session: negotiation, then pings measured.
        let Upgrade::Open(mut ws) =
            open_ws(LOCAL, web, &cookie, &protocols(&grant), ORIGIN, &root).await
        else {
            panic!("WebSocket refusée");
        };
        ws.frame(
            &Payload::Hello {
                versions: 1,
                capabilities: 0,
            },
            0,
        )
        .await;
        let (opcode, ack) = ws.recv().await;
        assert_eq!(opcode, Opcode::Binary as u8);
        let decoded = ostena_frame::decode_message(&ack, Direction::ToBrowser).unwrap();
        assert!(matches!(
            decoded.payload,
            Payload::HelloAck { version: 1, .. }
        ));
        let mut rtts = Vec::with_capacity(PINGS);
        for token in 0..PINGS as u64 {
            let started = Instant::now();
            ws.frame(&Payload::Ping { token }, 1).await;
            let (_, pong) = ws.recv().await;
            rtts.push(started.elapsed());
            let decoded = ostena_frame::decode_message(&pong, Direction::ToBrowser).unwrap();
            assert_eq!(decoded.payload, Payload::Pong { token });
        }
        rtts.sort();
        let (p50, p99) = (percentile(&rtts, 50), percentile(&rtts, 99));
        eprintln!(
            "gateway.rtt: {PINGS} allers-retours navigateur → core → agent → core → navigateur, \
             p50 {} µs, p99 {} µs",
            p50.as_micros(),
            p99.as_micros()
        );
        assert!(p99 < Duration::from_millis(100), "p99 {p99:?}");

        // Messages larger than what the core reads at once, one after the
        // other: each reaches the agent whole.
        for index in 0..40 {
            let chunk = Payload::FileChunk {
                transfer: 1,
                offset: index * 16 * 1024,
                data: Opaque::new(&[7; 16 * 1024]),
            };
            ws.frame(&chunk, 1).await;
        }
        ws.frame(&Payload::Ping { token: 40 }, 1).await;
        let (opcode, pong) = ws.recv().await;
        assert_eq!(opcode, Opcode::Binary as u8, "{pong:?}");
        let decoded = ostena_frame::decode_message(&pong, Direction::ToBrowser).unwrap();
        assert_eq!(decoded.payload, Payload::Pong { token: 40 });

        // The same grant again: already presented.
        assert_eq!(
            refused(open_ws(LOCAL, web, &cookie, &protocols(&grant), ORIGIN, &root).await),
            (StatusCode::FORBIDDEN, "GTW-E001".into())
        );

        // A frame out of sequence closes the session (1002).
        ws.sequence += 5;
        ws.frame(&Payload::Ping { token: 1 }, 1).await;
        let (opcode, payload) = ws.recv().await;
        assert_eq!((opcode, close_code(&payload)), (Opcode::Close as u8, 1002));

        // A text message closes the session (1003).
        let Upgrade::Open(mut ws) =
            open_ws(LOCAL, web, &cookie, &protocols(&ask().await), ORIGIN, &root).await
        else {
            panic!("WebSocket refusée");
        };
        ws.send(Opcode::Text, b"hello").await;
        let (opcode, payload) = ws.recv().await;
        assert_eq!((opcode, close_code(&payload)), (Opcode::Close as u8, 1003));

        // The sessions of alice, from the portal, most recent first.
        let reply = get("/api/v1/access-sessions").await;
        let sessions = AccessSessionList::parse(&reply.body).unwrap().sessions;
        assert_eq!(sessions.len(), 2, "{sessions:?}");
        assert!(sessions.iter().all(|s| s.resource == "srv-lab01"
            && s.account == "root"
            && s.channel == SessionChannel::Web));
        assert!(sessions[0].opened_at >= sessions[1].opened_at);

        // The logout revokes the login session: its gateway session is cut.
        let Upgrade::Open(mut ws) =
            open_ws(LOCAL, web, &cookie, &protocols(&ask().await), ORIGIN, &root).await
        else {
            panic!("WebSocket refusée");
        };
        ws.frame(
            &Payload::Hello {
                versions: 1,
                capabilities: 0,
            },
            0,
        )
        .await;
        let _ = ws.recv().await;
        let reply = connect()
            .await
            .send(request("DELETE", "/api/v1/session", Some(&cookie), ""))
            .await;
        assert!(reply.status.is_success(), "{}", reply.code());
        let (opcode, payload) = ws.recv().await;
        assert_eq!((opcode, close_code(&payload)), (Opcode::Close as u8, 1008));

        // The records: opened (granting), refused, closed.
        let count = |event: &'static str, least: i64| {
            let pool = pool.clone();
            async move {
                let deadline = Instant::now() + WAIT;
                loop {
                    let n: i64 =
                        sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event = $1")
                            .bind(event)
                            .fetch_one(&pool)
                            .await
                            .unwrap();
                    if n >= least || Instant::now() > deadline {
                        return n;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        };
        assert_eq!(count("gateway.opened", 3).await, 3);
        assert!(count("gateway.refused", 2).await >= 2);
        // Recorded before the browser answers the close, which it never does
        // here: the last one in less than the 2 seconds the core waits.
        let asked = Instant::now();
        assert!(count("gateway.closed", 3).await >= 3);
        assert!(asked.elapsed() < Duration::from_millis(1_500));
        let presented: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM access_grant WHERE channel = 'web' AND presented_at IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(presented, 3);
        let _ = info;
        running.stop().await;
        pool.close().await;
        db.drop_database().await;
    });
}

/// The core, an agent whose driver answers, alice and bob.
struct Bench {
    db: TestDb,
    pool: sqlx::PgPool,
    dir: Dir,
    keys: Keys,
    port: u16,
    totp: Vec<(&'static str, ostena_crypto::totp::TotpSecret)>,
    rights: Vec<Uuid>,
    /// `core.web.bind_source`, read at the start of a core.
    bind_source: bool,
    /// Where the browser connects from.
    from: [u8; 4],
    running: Option<RunningCore>,
    gateway: Option<Arc<Gateway>>,
}

/// A page of the portal that shows a session, and can resume it.
struct Page {
    cookie: String,
    ticket: String,
    /// Frames sent and received, the numbers of its sequences.
    ws: Ws,
    received: u64,
    /// Resumptions the core recorded for it.
    resumed: i64,
}

fn ticket() -> String {
    use base64::Engine as _;
    let raw: [u8; 32] = ostena_crypto::rand::array().unwrap();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

impl Bench {
    async fn start(name: &str) -> Option<Self> {
        let db = TestDb::create(name).await?;
        db.migrate().await;
        let pool = db.pool().await;
        let dir = Dir(std::env::temp_dir().join(format!("ostena-{name}-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();
        let pki = TestPki::new("Ostena gateway").unwrap();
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
        let target = SigningKey::generate().unwrap().0.verifying_key();
        inventory::add_resource(&pool, "srv-lab01", "10.20.0.5", 22, "lab", &target)
            .await
            .unwrap();
        inventory::add_account(&pool, "srv-lab01", "root")
            .await
            .unwrap();
        let mut totps = Vec::new();
        for user in ["alice", "bob"] {
            inventory::add_user(&pool, user, user).await.unwrap();
            credential::set_password(&pool, user, SecretString::from(PASSWORD.to_owned()))
                .await
                .unwrap();
            let totp = credential::enroll_totp(&pool, &totp_key, user, TotpAlgorithm::Sha1)
                .await
                .unwrap();
            credential::confirm_totp(&pool, &totp_key, user, &totp.code(step_at(now())))
                .await
                .unwrap();
            totps.push((user, totp));
        }
        let mut bench = Self {
            db,
            pool,
            dir,
            keys,
            port: free_port(),
            totp: totps,
            rights: Vec::new(),
            bind_source: true,
            from: LOCAL,
            running: None,
            gateway: None,
        };
        bench.allow("alice").await;
        bench.allow("bob").await;
        bench.core().await;
        // SECRET-EXPOSURE: test only, the key file `agent enroll` would write.
        #[expect(clippy::disallowed_methods)]
        let key_pem = pem_private_key(&agent_pkcs8).expose_secret().to_vec();
        let gateway = agent(
            &bench.dir.0,
            bench.port,
            &bench.keys,
            &pem_certificate(&agent_cert),
            &key_pem,
        );
        let deadline = Instant::now() + WAIT;
        while gateway.state().versions().policy.is_none()
            || gateway.state().versions().keyset.is_none()
        {
            assert!(Instant::now() < deadline, "poussées du core non reçues");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut incoming = gateway.link().take_incoming().unwrap();
        let journal = Arc::new(MemoryReplayStore::new());
        let served = gateway.clone();
        tokio::spawn(async move {
            while let Some((_, _, channel)) = incoming.recv().await {
                let (gateway, journal) = (served.clone(), journal.clone());
                tokio::spawn(async move {
                    browser::serve(&gateway, channel, &*journal, &Pinger, now()).await;
                });
            }
        });
        bench.gateway = Some(gateway);
        Some(bench)
    }

    /// Gives `user` the access, and waits for a running core to know it.
    async fn allow(&mut self, user: &str) {
        let right = inventory::grant_right(
            &self.pool,
            user,
            "srv-lab01",
            "root",
            now() + 86_400,
            1800,
            Functions::NONE,
            None,
        )
        .await
        .unwrap();
        self.rights.push(right);
    }

    /// Starts a core on the database, in place of the one that ran.
    async fn core(&mut self) {
        if let Some(running) = self.running.take() {
            running.stop().await;
        }
        let deadline = Instant::now() + WAIT;
        let running = loop {
            // The streams of the former one hold its address a moment.
            match RunningCore::start(
                &CoreConfig {
                    web: config(self.port).web.map(|mut web| {
                        web.bind_source = self.bind_source;
                        web
                    }),
                    ..config(self.port)
                },
                PgStore::new(self.pool.clone(), Arc::new(AgentCache::default())),
                &self.keys,
                &StartInfo::default(),
            )
            .await
            {
                Ok(running) => break running,
                Err(e) => assert!(Instant::now() < deadline, "{e}"),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        self.running = Some(running);
    }

    fn web(&self) -> SocketAddr {
        self.running.as_ref().unwrap().web_addr().unwrap()
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: &str,
    ) -> web_stub::Reply {
        let config = browser_client_config(Offer::X25519MlKem768, &self.keys.root).unwrap();
        Connection::open(self.web(), "127.0.0.1".parse().unwrap(), config)
            .await
            .unwrap()
            .send(request(method, path, cookie, body))
            .await
    }

    async fn login(&self, user: &str) -> String {
        sqlx::query("UPDATE user_credential SET totp_last_step = 0")
            .execute(&self.pool)
            .await
            .unwrap();
        let totp = &self.totp.iter().find(|(u, _)| *u == user).unwrap().1;
        // SECRET-EXPOSURE: test builds the request body.
        #[expect(clippy::disallowed_methods)]
        let code = totp.code(step_at(now())).expose_secret().to_owned();
        let body = format!(r#"{{"username":"{user}","password":"{PASSWORD}","totp":"{code}"}}"#);
        let reply = self.send("POST", "/api/v1/session", None, &body).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        reply.cookie().unwrap()
    }

    async fn ws(&self, cookie: &str, protocols: &str) -> Upgrade {
        let protocols = format!("ostena-frame.v1, {protocols}");
        open_ws(
            self.from,
            self.web(),
            cookie,
            &protocols,
            ORIGIN,
            &self.keys.root,
        )
        .await
    }

    async fn open(&self, cookie: &str) -> Page {
        let body = r#"{"resource":"srv-lab01","account":"root","protocol":"ssh"}"#;
        self.open_as(cookie, body).await.1
    }

    async fn open_as(&self, cookie: &str, body: &str) -> (AccessGrant, Page) {
        let deadline = Instant::now() + WAIT;
        let reply = loop {
            let reply = self
                .send("POST", "/api/v1/access", Some(cookie), body)
                .await;
            // A right just given is not in the policy yet.
            if reply.status == StatusCode::OK || Instant::now() > deadline {
                break reply;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let grant = AccessGrant::parse(&reply.body).unwrap();
        let ticket = ticket();
        let protocols = format!("ostena-grant.{}, ostena-ticket.{ticket}", grant.grant);
        let Upgrade::Open(ws) = self.ws(cookie, &protocols).await else {
            panic!("WebSocket refusée");
        };
        let mut page = Page {
            cookie: cookie.to_owned(),
            ticket,
            ws,
            received: 0,
            resumed: 0,
        };
        let hello = Payload::Hello {
            versions: 1,
            capabilities: 0,
        };
        page.ws.frame(&hello, 0).await;
        assert!(matches!(page.next().await, Received::Other(_)), "HelloAck");
        assert_eq!(page.next().await, Received::Ack(0), "reprise annoncée");
        page.ping(1).await;
        (grant, page)
    }

    /// The answer to a resumption with `ticket`: a WebSocket that goes on,
    /// or its close code and reason.
    async fn resume(&self, cookie: &str, ticket: &str, next: &str) -> Result<Ws, (u16, String)> {
        let protocols = format!("ostena-resume.{ticket}, ostena-ticket.{next}");
        let Upgrade::Open(mut ws) = self.ws(cookie, &protocols).await else {
            panic!("la page ne verrait pas ce refus");
        };
        let (opcode, payload) = ws.recv().await;
        if opcode == Opcode::Close as u8 {
            let reason = String::from_utf8(payload[2..].to_vec()).unwrap();
            return Err((close_code(&payload), reason));
        }
        // The first frame of the agent, given back for the page to read.
        let mut frame = vec![0x80 | opcode, u8::try_from(payload.len()).unwrap()];
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&ws.buf);
        ws.buf = frame;
        Ok(ws)
    }

    /// Resumes `page`, trying again while it is told to. As the portal does
    /// (ADR-0041), it goes on with the other ticket if an attempt that
    /// failed had used up the first one: the core decided and recorded the
    /// resumption, then did not reach the agent.
    async fn go_on(&self, page: &mut Page) {
        let deadline = Instant::now() + WAIT;
        let mut next = ticket();
        let mut tried = false;
        let mut ws = loop {
            match self.resume(&page.cookie, &page.ticket, &next).await {
                Ok(ws) => break ws,
                Err((4005, code)) => {
                    assert!(Instant::now() < deadline, "reprise trop longue : {code}");
                    tried = true;
                }
                Err((4004, code)) if tried && code == "GTW-E008" => {
                    page.ticket = std::mem::replace(&mut next, ticket());
                    page.resumed += 1;
                    tried = false;
                    continue;
                }
                Err(e) => panic!("{e:?}"),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        page.resumed += 1;
        let frame =
            ostena_frame::resume::resume_frame(Direction::ToGateway, 1, page.received - 1).unwrap();
        ws.send(Opcode::Binary, &frame).await;
        let (_, first) = ws.recv().await;
        let (_, highest) = ostena_frame::resume::read_resume(&first, Direction::ToBrowser).unwrap();
        // Nothing of the page was in flight.
        assert_eq!(highest, page.ws.sequence - 1);
        ws.sequence = page.ws.sequence;
        page.ws = ws;
        page.ticket = next;
    }

    async fn count(&self, event: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event = $1")
            .bind(event)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn end(mut self) {
        self.running.take().unwrap().stop().await;
        self.pool.close().await;
        self.db.drop_database().await;
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Received {
    Ack(u64),
    Pong(u64),
    Other(u8),
}

impl Page {
    /// The next frame, whose number must follow.
    async fn next(&mut self) -> Received {
        let (opcode, frame) = self.ws.recv().await;
        assert_eq!(opcode, Opcode::Binary as u8, "{frame:?}");
        let frame = ostena_frame::decode_message(&frame, Direction::ToBrowser).unwrap();
        assert_eq!(frame.header.sequence, self.received);
        self.received += 1;
        match frame.payload {
            Payload::Ack { sequence } => Received::Ack(sequence),
            Payload::Pong { token } => Received::Pong(token),
            _ => Received::Other(frame.header.frame_type as u8),
        }
    }

    async fn ping(&mut self, token: u64) {
        self.ws.frame(&Payload::Ping { token }, 1).await;
        while self.next().await != Received::Pong(token) {}
    }

    /// The connection ends without a close of the WebSocket.
    async fn cut(&mut self) {
        self.ws.io.shutdown().await.unwrap();
    }
}

/// ADR-0064: a session of the portal goes on from the network of its rule,
/// and is not resumed from elsewhere. By default the whole login ends with
/// the address of the browser; without it, the decision point refuses.
#[test]
fn a_session_is_not_resumed_from_another_network() {
    block_on(async {
        let Some(mut b) = Bench::start("a_session_is_not_resumed_from_another_network").await
        else {
            return;
        };
        for right in b.rights.clone() {
            inventory::revoke_right(&b.pool, right).await.unwrap();
        }
        let site = inventory::NewNetwork {
            name: "site",
            prefixes: vec![ostena_policy::Prefix::parse("127.0.0.0/31").unwrap()],
        };
        inventory::create_network(&b.pool, &site).await.unwrap();
        let rule = NewRule {
            subject: RuleSubject::User("alice"),
            target: RuleTarget::Account {
                resource: "srv-lab01",
                account: "root",
            },
            protocols: vec![ostena_policy::Protocol::Ssh],
            effect: RuleEffect::Allow {
                functions: Functions::NONE,
                max_session_secs: 1800,
                max_file_mib: None,
                emergency_secs: None,
            },
            valid_until: Some(now() + 86_400),
            schedule: None,
            network: Some("site"),
            on_request: false,
        };
        inventory::create_rule(&b.pool, &rule).await.unwrap();
        let alice = b.login("alice").await;
        let mut page = b.open(&alice).await;
        page.cut().await;
        b.from = [127, 0, 0, 2];
        let answer = b.resume(&alice, &page.ticket, &ticket()).await;
        assert_eq!(answer.map(|_| ()), Err((4004, "WEB-E001".to_owned())));

        b.bind_source = false;
        b.core().await;
        b.from = LOCAL;
        let alice = b.login("alice").await;
        let mut page = b.open(&alice).await;
        page.cut().await;
        b.from = [127, 0, 0, 2];
        let answer = b.resume(&alice, &page.ticket, &ticket()).await;
        assert_eq!(answer.map(|_| ()), Err((4004, "POL-E008".to_owned())));
        assert_eq!(b.count("gateway.resumed").await, page.resumed);

        // Back on the network: it goes on where it was.
        b.from = LOCAL;
        b.go_on(&mut page).await;
        page.ping(2).await;
        b.end().await;
    });
}

/// ADR-0041, section 9: the page that opened a session, and no other,
/// resumes it, once for each ticket, on this core or on the one that takes
/// its place, as long as the policy allows it.
#[test]
fn a_session_is_resumed_by_its_page_only() {
    block_on(async {
        let Some(mut b) = Bench::start("a_session_is_resumed_by_its_page_only").await else {
            return;
        };
        let alice = b.login("alice").await;
        let elsewhere = b.login("alice").await;
        let bob = b.login("bob").await;
        let mut page = b.open(&alice).await;
        let first = page.ticket.clone();
        page.cut().await;

        // Another person, another browser of the same person, nobody.
        let refused = |code: &str| Err((4004, code.to_owned()));
        for (cookie, code) in [
            (bob.as_str(), "GTW-E008"),
            (&elsewhere, "GTW-E008"),
            ("AAAA", "WEB-E001"),
        ] {
            let answer = b.resume(cookie, &first, &ticket()).await;
            assert_eq!(answer.map(|_| ()), refused(code));
        }
        // The page itself with a ticket nobody gave.
        let answer = b.resume(&alice, &ticket(), &ticket()).await;
        assert_eq!(answer.map(|_| ()), refused("GTW-E008"));
        // Another site, and tickets malformed or missing.
        let protocols = format!("ostena-frame.v1, ostena-resume.{first}, ostena-ticket.{first}");
        let evil = open_ws(
            b.from,
            b.web(),
            &alice,
            &protocols,
            "https://evil.test",
            &b.keys.root,
        )
        .await;
        assert!(matches!(evil, Upgrade::Refused(StatusCode::FORBIDDEN, c) if c == "WEB-E002"));
        for protocols in [
            format!("ostena-resume.{first}"),
            format!("ostena-resume.{first}, ostena-ticket.AAAA"),
            format!("ostena-resume.{first}, ostena-ticket.{first}, ostena-grant.AAAA"),
        ] {
            let answer = b.ws(&alice, &protocols).await;
            assert!(matches!(
                answer,
                Upgrade::Refused(StatusCode::BAD_REQUEST, _)
            ));
        }

        // Its page: the session goes on where it was.
        b.go_on(&mut page).await;
        page.ping(2).await;
        // Its ticket is used up, and the session does not suffer from it.
        let answer = b.resume(&alice, &first, &ticket()).await;
        assert_eq!(answer.map(|_| ()), refused("GTW-E008"));
        page.ping(3).await;
        assert_eq!(b.count("gateway.resumed").await, page.resumed);

        // Another core on the same database, while the page is open.
        b.core().await;
        page.cut().await;
        b.go_on(&mut page).await;
        page.ping(4).await;
        assert_eq!(b.count("gateway.resumed").await, page.resumed);
        assert_eq!(b.count("access.session_opened").await, 1);
        let open: i64 =
            sqlx::query_scalar("SELECT count(*) FROM access_session WHERE closed_at IS NULL")
                .fetch_one(&b.pool)
                .await
                .unwrap();
        assert_eq!(open, 1);

        // The value of a ticket is nowhere in the database.
        let kept: Vec<u8> = sqlx::query_scalar("SELECT ticket_sha256 FROM gateway_ticket")
            .fetch_one(&b.pool)
            .await
            .unwrap();
        assert_eq!(
            Some(kept.as_slice()),
            ostena_core::web::resume::ticket_digest(&page.ticket)
                .as_ref()
                .map(|d| &d[..])
        );

        // The policy refuses the access meanwhile: not resumed.
        page.cut().await;
        inventory::revoke_right(&b.pool, b.rights[0]).await.unwrap();
        let deadline = Instant::now() + WAIT;
        while b.count("access.session_deadline_changed").await == 0 {
            assert!(Instant::now() < deadline, "politique non appliquée");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let answer = b.resume(&alice, &page.ticket, &ticket()).await;
        assert_eq!(answer.map(|_| ()), refused("POL-E001"));

        b.allow("alice").await;

        // A page left on purpose ends its session: nothing to resume.
        let resumed = page.resumed;
        let mut page = b.open(&alice).await;
        page.ws.send(Opcode::Close, &1000u16.to_be_bytes()).await;
        let deadline = Instant::now() + WAIT;
        loop {
            let closed: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM access_session s JOIN gateway_ticket t ON t.session_id = s.id
                 WHERE t.ticket_sha256 = $1 AND s.closed_at IS NOT NULL",
            )
            .bind(&ostena_core::web::resume::ticket_digest(&page.ticket).unwrap()[..])
            .fetch_one(&b.pool)
            .await
            .unwrap();
            if closed == 1 {
                break;
            }
            assert!(Instant::now() < deadline, "session non terminée");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let answer = b.resume(&alice, &page.ticket, &ticket()).await;
        assert_eq!(answer.map(|_| ()), refused("GTW-E009"));

        // The logout, while the connection is lost.
        let mut page = b.open(&alice).await;
        page.cut().await;
        let reply = b.send("DELETE", "/api/v1/session", Some(&alice), "").await;
        assert!(reply.status.is_success(), "{}", reply.code());
        let answer = b.resume(&alice, &page.ticket, &ticket()).await;
        assert_eq!(answer.map(|_| ()), refused("WEB-E001"));
        assert_eq!(b.count("gateway.resumed").await, resumed);
        b.end().await;
    });
}

/// A target out of the scope of its agent: the page reads the code of the
/// agent in the close of its WebSocket. A handshake refused in HTTP would
/// tell a script nothing.
#[test]
fn a_page_reads_why_its_agent_refuses_a_target() {
    block_on(async {
        let name = "a_page_reads_why_its_agent_refuses_a_target";
        let Some(b) = Bench::start(name).await else {
            return;
        };
        // The scope of the group allows 10.20.0.0/16 only.
        let key = SigningKey::generate().unwrap().0.verifying_key();
        inventory::add_resource(&b.pool, "srv-out", "10.99.0.5", 22, "lab", &key)
            .await
            .unwrap();
        inventory::add_account(&b.pool, "srv-out", "root")
            .await
            .unwrap();
        inventory::grant_right(
            &b.pool,
            "alice",
            "srv-out",
            "root",
            now() + 86_400,
            1800,
            Functions::NONE,
            None,
        )
        .await
        .unwrap();
        let alice = b.login("alice").await;
        let body = r#"{"resource":"srv-out","account":"root","protocol":"ssh"}"#;
        let deadline = Instant::now() + WAIT;
        let reply = loop {
            let reply = b.send("POST", "/api/v1/access", Some(&alice), body).await;
            // A right just given is not in the policy yet.
            if reply.status == StatusCode::OK || Instant::now() > deadline {
                break reply;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let grant = AccessGrant::parse(&reply.body).unwrap().grant;
        let protocols = format!("ostena-grant.{grant}");
        let Upgrade::Open(mut ws) = b.ws(&alice, &protocols).await else {
            panic!("la page ne verrait pas ce refus");
        };
        let (opcode, payload) = ws.recv().await;
        assert_eq!((opcode, close_code(&payload)), (Opcode::Close as u8, 4004));
        assert_eq!(&payload[2..], b"SCP-E009");
        // The grant is used up: it opens nothing more.
        let Upgrade::Refused(status, code) = b.ws(&alice, &protocols).await else {
            panic!("grant présenté deux fois");
        };
        assert_eq!((status, code.as_str()), (StatusCode::FORBIDDEN, "GTW-E001"));
        b.end().await;
    });
}

/// A session that the core ends while its page is still writing: the page
/// reads why, instead of a connection reset, which it would take for a lost
/// network.
#[test]
fn a_page_that_writes_reads_why_its_session_ends() {
    block_on(async {
        let name = "a_page_that_writes_reads_why_its_session_ends";
        let Some(b) = Bench::start(name).await else {
            return;
        };
        for round in 0..5 {
            let alice = b.login("alice").await;
            let mut page = b.open(&alice).await;
            let stop = Instant::now() + Duration::from_millis(400);
            let writing = async {
                // The answers wait: the queue to the page fills up too.
                while Instant::now() < stop {
                    page.ws.frame(&Payload::Ping { token: 9 }, 1).await;
                    tokio::time::sleep(Duration::from_micros(200)).await;
                }
            };
            let logout = async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                b.send("DELETE", "/api/v1/session", Some(&alice), "").await
            };
            let ((), reply) = tokio::join!(writing, logout);
            assert!(reply.status.is_success(), "{}", reply.code());
            let close = loop {
                let (opcode, payload) = page.ws.recv().await;
                if opcode == Opcode::Close as u8 {
                    break payload;
                }
            };
            assert_eq!(close_code(&close), 1008, "tour {round}");
            assert_eq!(&close[2..], "session de connexion révoquée".as_bytes());
            // Its close in answer, then the core ends the connection at once.
            page.ws.send(Opcode::Close, &close[..2]).await;
            let answered = Instant::now();
            let end = page.ws.io.read(&mut [0u8; 16]).await;
            assert!(matches!(end, Ok(0) | Err(_)), "{end:?}");
            assert!(answered.elapsed() < Duration::from_secs(1));
        }
        b.end().await;
    });
}

/// ADR-0045: a supervisor sees the session of someone else, writes to its
/// user and cuts it; the agent has the order in less than a second, again
/// until it reports the end, and the page cannot resume the session.
#[test]
fn a_supervisor_writes_to_a_session_and_cuts_it() {
    block_on(async {
        use ostena_common::api::supervision::{CutAnswer, LiveSessionList};
        use ostena_common::api::web::Role;
        use ostena_policy::roles::Separation;
        use ostena_tunnel::gateway::SupervisorOrder;

        const LIST: &str = "/api/v1/supervision/sessions";
        let Some(b) = Bench::start("a_supervisor_writes_to_a_session_and_cuts_it").await else {
            return;
        };
        let mut orders = b.gateway.as_ref().unwrap().subscribe_supervisor_orders();
        let alice = b.login("alice").await;
        let page = b.open(&alice).await;

        // Without the role: nothing, not even the list.
        let bob = b.login("bob").await;
        let unknown = format!("{LIST}/{}", Uuid::random().unwrap());
        for (method, path, body) in [
            ("GET", LIST.to_owned(), ""),
            ("POST", format!("{unknown}/cut"), r#"{"reason":"essai"}"#),
            ("POST", format!("{unknown}/message"), r#"{"text":"essai"}"#),
        ] {
            let reply = b.send(method, &path, Some(&bob), body).await;
            assert_eq!(
                (reply.status, reply.code()),
                (StatusCode::FORBIDDEN, "WEB-E004".into()),
                "{path}"
            );
        }
        assert!(
            inventory::grant_role(&b.pool, "bob", Role::Supervisor, Separation::Strict)
                .await
                .unwrap()
        );
        // Who watches does not decide the accesses.
        for role in [Role::Admin, Role::Policy] {
            let refused = inventory::grant_role(&b.pool, "bob", role, Separation::Strict)
                .await
                .unwrap_err();
            assert_eq!(refused.code(), "POL-E006");
        }

        let bob = b.login("bob").await;
        let list = async |query: &str| {
            let reply = b
                .send("GET", &format!("{LIST}{query}"), Some(&bob), "")
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            LiveSessionList::parse(&reply.body).unwrap().sessions
        };
        let live = list("?q=ALICE").await;
        assert_eq!(live.len(), 1);
        assert_eq!(
            (live[0].user.as_str(), live[0].account.as_str()),
            ("alice", "root")
        );
        assert!(live[0].messages && !live[0].cut && live[0].ends_at.is_some());
        assert_eq!(list("?q=personne").await.len(), 0);
        let id = Uuid::parse(&live[0].id).unwrap();
        let act = async |session: &str, act: &str, body: &str| {
            b.send("POST", &format!("{LIST}/{session}/{act}"), Some(&bob), body)
                .await
        };

        // A message: recorded, then shown once.
        let reply = act(&live[0].id, "message", r#"{"text":"a\u001b[2Jb"}"#).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert_eq!(b.count("access.session_message_sent").await, 0);
        let text = "Merci d'enregistrer : coupure à 18 h.";
        let body = format!(r#"{{"text":"{text}"}}"#);
        let reply = act(&live[0].id, "message", &body).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        assert_eq!(b.count("access.session_message_sent").await, 1);
        let order = tokio::time::timeout(WAIT, orders.recv()).await.unwrap();
        assert_eq!(
            order.unwrap(),
            SupervisorOrder::Tell {
                session_id: id,
                text: text.into()
            }
        );

        // The cut: a reason, less than a second, once in the chain.
        let reply = act(&live[0].id, "cut", r#"{"reason":" "}"#).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        let body = r#"{"reason":"Commande inattendue"}"#;
        let asked = Instant::now();
        let (reply, order) = tokio::join!(act(&live[0].id, "cut", body), async {
            let order = tokio::time::timeout(WAIT, orders.recv()).await.unwrap();
            (order.unwrap(), asked.elapsed())
        });
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        assert!(CutAnswer::parse(&reply.body).unwrap().delivered);
        assert_eq!(order.0, SupervisorOrder::Cut { session_id: id });
        assert!(order.1 < Duration::from_secs(1), "{:?}", order.1);
        println!("ordre de coupure reçu par l'agent en {:?}", order.1);
        let reply = act(&live[0].id, "cut", body).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        assert_eq!(b.count("access.session_cut").await, 1);
        assert!(list("").await[0].cut);
        // No message to a session already cut.
        let reply = act(&live[0].id, "message", r#"{"text":"trop tard"}"#).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::NOT_FOUND, "WEB-E005".into())
        );

        // Said again with the deadlines, as the end is not reported.
        while orders.try_recv().is_ok() {}
        let again = tokio::time::timeout(WAIT, orders.recv()).await.unwrap();
        assert_eq!(again.unwrap(), SupervisorOrder::Cut { session_id: id });

        // The page cannot take the session back.
        let mut page = page;
        page.cut().await;
        let answer = b.resume(&alice, &page.ticket, &ticket()).await;
        assert_eq!(answer.map(|_| ()), Err((4004, "GTW-E009".to_owned())));

        // The end reported: no longer in progress, no longer repeated.
        sqlx::query("UPDATE access_session SET closed_at = opened_at WHERE id = $1::uuid")
            .bind(id.to_string())
            .execute(&b.pool)
            .await
            .unwrap();
        assert_eq!(list("").await.len(), 0);
        let reply = act(&live[0].id, "cut", body).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::NOT_FOUND, "WEB-E005".into())
        );
        let pending = ostena_core::deadlines::pending(&b.pool, None, now(), |_| {
            ostena_tunnel::control::MESSAGES_VERSION
        })
        .await
        .unwrap();
        assert!(pending.is_empty(), "{pending:?}");

        // No agent: a message is refused, a cut waits for its connection.
        let mut page = b.open(&alice).await;
        page.ping(2).await;
        let live = list("").await;
        b.gateway.as_ref().unwrap().link().stop().await;
        let deadline = Instant::now() + WAIT;
        loop {
            let reply = act(&live[0].id, "message", r#"{"text":"bonjour"}"#).await;
            if reply.status == StatusCode::SERVICE_UNAVAILABLE {
                assert_eq!(reply.code(), "SUP-E001");
                break;
            }
            assert!(Instant::now() < deadline, "agent toujours connecté");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let reply = act(&live[0].id, "cut", body).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        assert!(!CutAnswer::parse(&reply.body).unwrap().delivered);
        let pending = ostena_core::deadlines::pending(&b.pool, None, now(), |_| 5)
            .await
            .unwrap();
        // An agent of the version before is told in words it knows.
        assert!(matches!(
            pending.as_slice(),
            [(
                _,
                ostena_tunnel::control::CoreMessage::SessionDeadline {
                    deadline_secs: 1,
                    ..
                }
            )]
        ));
        b.end().await;
    });
}

/// ADR-0045, section 7: a session that needs a supervisor is shown to them
/// as waiting, and nobody is the supervisor of their own.
#[test]
fn a_supervised_session_waits_for_someone_else() {
    block_on(async {
        use ostena_common::api::portal::Catalog;
        use ostena_common::api::supervision::LiveSessionList;
        use ostena_common::api::web::Role;
        use ostena_policy::roles::Separation;
        use ostena_recorder::{Event, Frame, encode};

        const LIST: &str = "/api/v1/supervision/sessions";
        let Some(b) = Bench::start("a_supervised_session_waits_for_someone_else").await else {
            return;
        };
        for name in ["alice", "bob"] {
            inventory::grant_role(&b.pool, name, Role::Supervisor, Separation::Strict)
                .await
                .unwrap();
        }
        let alice = b.login("alice").await;
        let bob = b.login("bob").await;
        let _free = b.open(&alice).await;
        inventory::require_supervision(
            &b.pool,
            Admin::Database,
            inventory::RequirementScope::Everything,
        )
        .await
        .unwrap();
        let _held = b.open(&alice).await;
        let catalog = b.send("GET", "/api/v1/catalog", Some(&alice), "").await;
        let catalog = Catalog::parse(&catalog.body).unwrap();
        assert!(catalog.items.iter().all(|i| i.supervised));

        let list = async || {
            let reply = b.send("GET", LIST, Some(&bob), "").await;
            let list = LiveSessionList::parse(&reply.body).unwrap();
            let flags: Vec<_> = list
                .sessions
                .iter()
                .map(|s| (s.supervised, s.waiting))
                .collect();
            (list.sessions[0].id.clone(), flags)
        };
        let (id, flags) = list().await;
        assert_eq!(flags, [(true, true), (false, false)]);
        let gateway = b.gateway.clone().unwrap();
        let (frames, queue) = tokio::sync::mpsc::channel(ostena_tunnel::recording::QUEUE);
        let stream = gateway
            .open_recording(Uuid::parse(&id).unwrap())
            .await
            .unwrap();
        tokio::spawn(ostena_tunnel::recording::pump(queue, stream));
        let mut start = Vec::new();
        let event = Event::Start {
            cols: 80,
            rows: 24,
            started_ms: 1_800_000_000_000,
            term: "xterm-256color".into(),
            command: None,
        };
        encode(&Frame { at_us: 0, event }, &mut start).unwrap();
        frames.send(start).await.unwrap();

        let path = format!("{LIST}/{id}/watch");
        let reason = r#"{"reason":"Changement prévu ce soir"}"#;
        let watch = async |who: &str| {
            let deadline = Instant::now() + WAIT;
            loop {
                let reply = b.send("POST", &path, Some(who), reason).await;
                let code = if reply.status == StatusCode::NO_CONTENT {
                    String::new()
                } else {
                    reply.code()
                };
                if code != "SUP-E003" || Instant::now() > deadline {
                    return code;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        assert_eq!(watch(&alice).await, "SUP-E004");
        assert_eq!(watch(&bob).await, "");
        assert_eq!(list().await.1, [(true, false), (false, false)]);
        // Gone without a word: the session waits again.
        let gone = Instant::now();
        while !list().await.1[0].1 {
            assert!(gone.elapsed() < WAIT, "toujours surveillée");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            gone.elapsed() > Duration::from_secs(6),
            "{:?}",
            gone.elapsed()
        );
        b.end().await;
    });
}

/// ADR-0045, section 5: a supervisor watches the terminal of someone else
/// from the recording being written, whose user is told; what they leave
/// ends, and nothing is shown without the agent.
#[test]
fn a_supervisor_watches_a_session_whose_user_is_told() {
    block_on(async {
        use ostena_common::api::web::Role;
        use ostena_policy::roles::Separation;
        use ostena_recorder::{EndReason, Event, Frame, encode};
        use ostena_tunnel::gateway::SupervisorOrder;

        const LIST: &str = "/api/v1/supervision/sessions";
        let Some(b) = Bench::start("a_supervisor_watches_a_session_whose_user_is_told").await
        else {
            return;
        };
        let gateway = b.gateway.clone().unwrap();
        let mut orders = gateway.subscribe_supervisor_orders();
        let mut told = async || {
            let order = tokio::time::timeout(WAIT, orders.recv()).await.unwrap();
            match order.unwrap() {
                SupervisorOrder::Observed {
                    session_id,
                    observers,
                } => (session_id, observers),
                other => panic!("{other:?}"),
            }
        };
        let alice = b.login("alice").await;
        let _page = b.open(&alice).await;
        let id: String =
            sqlx::query_scalar("SELECT id::text FROM access_session WHERE closed_at IS NULL")
                .fetch_one(&b.pool)
                .await
                .unwrap();
        let session = Uuid::parse(&id).unwrap();
        let path = format!("{LIST}/{id}/watch");
        let reason = r#"{"reason":"Changement prévu ce soir"}"#;

        // Without the role: nothing.
        let bob = b.login("bob").await;
        for (method, body) in [("POST", reason), ("GET", ""), ("DELETE", "")] {
            let reply = b.send(method, &path, Some(&bob), body).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method}");
        }
        inventory::grant_role(&b.pool, "bob", Role::Supervisor, Separation::Strict)
            .await
            .unwrap();
        let bob = b.login("bob").await;
        let refused = async |method: &str, body: &str| {
            let reply = b.send(method, &path, Some(&bob), body).await;
            (reply.status, reply.code())
        };
        // Nothing recorded yet; nothing to read without an observation.
        assert_eq!(
            refused("POST", reason).await,
            (StatusCode::CONFLICT, "SUP-E003".into())
        );
        assert_eq!(
            refused("GET", "").await,
            (StatusCode::NOT_FOUND, "WEB-E005".into())
        );

        // The agent records.
        let (frames, queue) = tokio::sync::mpsc::channel(ostena_tunnel::recording::QUEUE);
        let stream = gateway.open_recording(session).await.unwrap();
        let pumped = tokio::spawn(ostena_tunnel::recording::pump(queue, stream));
        let show = async |at_us: u64, event: Event| {
            let mut bytes = Vec::new();
            encode(&Frame { at_us, event }, &mut bytes).unwrap();
            frames.send(bytes).await.unwrap();
        };
        let start = Event::Start {
            cols: 80,
            rows: 24,
            started_ms: 1_800_000_000_000,
            term: "xterm-256color".into(),
            command: None,
        };
        show(0, start).await;
        show(1000, Event::Output(b"avant ".to_vec())).await;
        assert_eq!(
            refused("POST", r#"{"reason":" "}"#).await.0,
            StatusCode::BAD_REQUEST
        );
        let deadline = Instant::now() + WAIT;
        loop {
            let reply = b.send("POST", &path, Some(&bob), reason).await;
            if reply.status == StatusCode::NO_CONTENT {
                break;
            }
            assert_eq!(reply.code(), "SUP-E003");
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(b.count("access.session_observed").await, 1);
        assert_eq!(told().await, (session, 1));

        // From the start, then as it comes.
        let mut from = "0.0".to_owned();
        let mut window = async || {
            let reply = b
                .send("GET", &format!("{path}?from={from}"), Some(&bob), "")
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            let next = reply.headers.get("ostena-recording-next");
            let over = next.is_none();
            if let Some(next) = next {
                next.to_str().unwrap().clone_into(&mut from);
            }
            (String::from_utf8(reply.body).unwrap(), over)
        };
        let mut seen = String::new();
        while !seen.contains("avant ") {
            seen += &window().await.0;
        }
        assert!(seen.starts_with(r#"{"version":2"#), "{seen}");
        let mut slowest = Duration::ZERO;
        for n in 0..20u64 {
            let text = format!("ligne-{n}.");
            let (((bytes, over), seen), shown) =
                tokio::join!(async { (window().await, Instant::now()) }, async {
                    // The request waits already.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let shown = Instant::now();
                    show(2000 + n, Event::Output(text.clone().into_bytes())).await;
                    shown
                });
            slowest = slowest.max(seen.duration_since(shown));
            assert!(bytes.contains(&text) && !over, "{bytes}");
        }
        println!("affichage vu au plus tard {slowest:?} après l'agent");
        assert!(slowest < Duration::from_secs(1), "{slowest:?}");

        // Said again while it lasts, once recorded.
        assert_eq!(told().await, (session, 1));
        // Left, then taken back: two observations in the chain.
        let left = async || {
            let reply = b.send("DELETE", &path, Some(&bob), "").await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        };
        left().await;
        left().await;
        while told().await.1 != 0 {}
        assert_eq!(
            refused("GET", "").await,
            (StatusCode::NOT_FOUND, "WEB-E005".into())
        );
        let reply = b.send("POST", &path, Some(&bob), reason).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        assert_eq!(told().await, (session, 1));

        // The end of the session: read to its end, then no position.
        let output_bytes = 6
            + (0..20)
                .map(|n| format!("ligne-{n}.").len() as u64)
                .sum::<u64>();
        let end = Event::End {
            reason: EndReason::Closed,
            output_bytes,
        };
        show(3000, end).await;
        drop(frames);
        pumped.await.unwrap().unwrap();
        let deadline = Instant::now() + WAIT;
        while !window().await.1 {
            assert!(Instant::now() < deadline);
        }
        while told().await.1 != 0 {}
        let deadline = Instant::now() + WAIT;
        while b.count("access.session_observation_ended").await < 2 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(b.count("access.session_observed").await, 2);

        // No longer recorded, then no agent: nothing to watch.
        assert_eq!(refused("POST", reason).await.1, "SUP-E003");
        gateway.link().stop().await;
        let deadline = Instant::now() + WAIT;
        while refused("POST", reason).await != (StatusCode::SERVICE_UNAVAILABLE, "SUP-E001".into())
        {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        b.end().await;
    });
}

/// ADR-0013: an application in the isolated browser is a session that the
/// page of the portal shows itself, as a desktop, without the domain of the
/// web applications; no launch address leads to it.
#[test]
fn an_isolated_application_is_shown_by_the_page() {
    block_on(async {
        use ostena_common::api::supervision::LiveSessionList;
        use ostena_common::api::web::Role;
        use ostena_policy::roles::Separation;
        use ostena_recorder::graphics::{GraphicsWriter, Header, Profile};

        const LIST: &str = "/api/v1/supervision/sessions";
        let Some(bench) = Bench::start("an_isolated_application_is_shown_by_the_page").await else {
            return;
        };
        let web = |mode, auth| ResourceWeb {
            origins: vec!["https://10.20.0.7".into()],
            spki_sha256: vec!["ab".repeat(32)],
            mode,
            tls12: false,
            paths: vec![],
            auth,
        };
        // No secret enters this browser.
        let basic = web(WebMode::Isolated, WebAuth::Basic {});
        assert!(WebSettings::of(&basic).is_err());
        for (name, mode) in [("console", WebMode::Isolated), ("proxied", WebMode::Proxy)] {
            let web = WebSettings::of(&web(mode, WebAuth::None {})).unwrap();
            let target = NewTarget {
                name,
                host: "10.20.0.7",
                port: 443,
                group: "lab",
                ssh_host_key: None,
                rdp: None,
                web: Some(&web),
                vnc: None,
            };
            inventory::add_resource_by(&bench.pool, Admin::Database, &target)
                .await
                .unwrap();
            inventory::add_account(&bench.pool, name, "admin")
                .await
                .unwrap();
            let rule = NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account {
                    resource: name,
                    account: "admin",
                },
                protocols: vec![ostena_policy::Protocol::Web],
                effect: RuleEffect::Allow {
                    functions: Functions::parse(&["write", "download", "clipboard"]).unwrap(),
                    max_session_secs: 1800,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(now() + 86_400),
                schedule: None,
                network: None,
                on_request: false,
            };
            inventory::create_rule(&bench.pool, &rule).await.unwrap();
        }
        let cookie = bench.login("alice").await;
        let body = |name: &str| {
            format!(r#"{{"resource":"{name}","account":"admin","protocol":"web","desktop":null}}"#)
        };
        let (grant, mut page) = bench.open_as(&cookie, &body("console")).await;
        assert!(grant.isolated);
        assert_eq!(grant.launch, None);
        page.ping(2).await;
        assert_eq!(bench.count("gateway.opened").await, 1);
        // Its screen and its requests are recorded in one file, that a
        // supervisor sees being written (ADR-0045).
        let gateway = bench.gateway.clone().unwrap();
        let id: String =
            sqlx::query_scalar("SELECT id::text FROM access_session WHERE closed_at IS NULL")
                .fetch_one(&bench.pool)
                .await
                .unwrap();
        let session = Uuid::parse(&id).unwrap();
        // The header of a JPEG of 640 × 480.
        let jpeg = [
            0xff, 0xd8, 0xff, 0xc0, 0, 11, 8, 1, 0xe0, 2, 0x80, 1, 1, 0x11, 0,
        ];
        let recorded = |profile| {
            let header = Header {
                profile,
                session: session.to_bytes(),
                started_ms: 1_800_000_000_000,
                width: 640,
                height: 480,
            };
            let mut bytes = Vec::new();
            let writer = GraphicsWriter::new(&header, &mut bytes);
            (bytes, writer)
        };
        let send = async |bytes: Vec<u8>| {
            let (frames, queue) = tokio::sync::mpsc::channel(ostena_tunnel::recording::QUEUE);
            let stream = gateway.open_recording(session).await.unwrap();
            let pumped = tokio::spawn(ostena_tunnel::recording::pump(queue, stream));
            frames.send(bytes).await.unwrap();
            (frames, pumped)
        };
        let (mut bytes, mut writer) = recorded(Profile::Web);
        writer.image(40, (640, 480), &jpeg, &mut bytes);
        let (frames, pumped) = send(bytes).await;
        inventory::grant_role(&bench.pool, "bob", Role::Supervisor, Separation::Strict)
            .await
            .unwrap();
        let bob = bench.login("bob").await;
        let list = bench.send("GET", LIST, Some(&bob), "").await;
        let list = LiveSessionList::parse(&list.body).unwrap().sessions;
        assert_eq!(list.len(), 1);
        assert!(list[0].isolated && list[0].messages);
        let watch = format!("{LIST}/{id}/watch");
        let reason = r#"{"reason":"Changement prévu ce soir"}"#;
        let deadline = Instant::now() + WAIT;
        loop {
            let reply = bench.send("POST", &watch, Some(&bob), reason).await;
            if reply.status == StatusCode::NO_CONTENT {
                break;
            }
            assert_eq!(reply.code(), "SUP-E003");
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let window = bench
            .send("GET", &format!("{watch}?from=0.0"), Some(&bob), "")
            .await;
        assert_eq!(window.status, StatusCode::OK, "{}", window.code());
        assert!(window.body.windows(jpeg.len()).any(|w| w == jpeg));
        let mut end = Vec::new();
        writer.end(50, ostena_recorder::EndReason::Closed, &mut end);
        frames.send(end).await.unwrap();
        drop(frames);
        pumped.await.unwrap().unwrap();
        let deadline = Instant::now() + WAIT;
        let kept: (String, String, i64, i64) = loop {
            let kept = sqlx::query_as(
                "SELECT format, state, events, output_bytes FROM session_transcript
                  WHERE state <> 'recording'",
            )
            .fetch_optional(&bench.pool)
            .await
            .unwrap();
            if let Some(kept) = kept {
                break kept;
            }
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let size = i64::try_from(jpeg.len()).unwrap();
        assert_eq!(kept, ("mkv-web".into(), "sealed".into(), 1, size));
        // It goes on after a cut, as a desktop does.
        page.cut().await;
        bench.go_on(&mut page).await;
        page.ping(3).await;

        // The catalogue tells the portal which one it shows.
        let reply = bench
            .send("GET", "/api/v1/catalog", Some(&cookie), "")
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let mut shown = Vec::new();
        for item in Catalog::parse(&reply.body).unwrap().items {
            let mut accesses = item.accesses.iter();
            if let Some(web) = accesses.find(|a| a.protocol == PortalProtocol::Web) {
                shown.push((item.resource.clone(), web.isolated));
            }
        }
        shown.sort();
        assert_eq!(
            shown,
            [("console".to_owned(), true), ("proxied".to_owned(), false)]
        );
        // The proxy still needs its domain.
        let reply = bench
            .send("POST", "/api/v1/access", Some(&cookie), &body("proxied"))
            .await;
        assert_eq!(reply.code(), "GTW-E007");
        // One of them can be watched: the only one offered where a
        // supervisor must watch.
        inventory::require_supervision(
            &bench.pool,
            Admin::Database,
            inventory::RequirementScope::Everything,
        )
        .await
        .unwrap();
        let reply = bench
            .send("GET", "/api/v1/catalog", Some(&cookie), "")
            .await;
        let mut offered = Vec::new();
        for item in Catalog::parse(&reply.body).unwrap().items {
            let mut accesses = item.accesses.iter();
            if accesses.any(|a| a.protocol == PortalProtocol::Web && a.browser) {
                offered.push(item.resource.clone());
            }
        }
        assert_eq!(offered, ["console"]);
        bench.end().await;
    });
}

/// Internal pentest of M5 (docs/securite/grille-test-intrusion-m5.md),
/// D1.5: who loses the role stops watching at once, and the person is told.
#[test]
fn a_withdrawn_role_ends_the_observation() {
    block_on(async {
        use ostena_common::api::web::Role;
        use ostena_policy::roles::Separation;
        use ostena_recorder::{Event, Frame, encode};
        use ostena_tunnel::gateway::SupervisorOrder;

        let Some(b) = Bench::start("a_withdrawn_role_ends_the_observation").await else {
            return;
        };
        inventory::grant_role(&b.pool, "bob", Role::Supervisor, Separation::Strict)
            .await
            .unwrap();
        let gateway = b.gateway.clone().unwrap();
        let mut orders = gateway.subscribe_supervisor_orders();
        let alice = b.login("alice").await;
        let _page = b.open(&alice).await;
        let bob = b.login("bob").await;
        let id: String =
            sqlx::query_scalar("SELECT id::text FROM access_session WHERE closed_at IS NULL")
                .fetch_one(&b.pool)
                .await
                .unwrap();
        let (frames, queue) = tokio::sync::mpsc::channel(ostena_tunnel::recording::QUEUE);
        let stream = gateway
            .open_recording(Uuid::parse(&id).unwrap())
            .await
            .unwrap();
        tokio::spawn(ostena_tunnel::recording::pump(queue, stream));
        let show = async |at_us: u64, event: Event| {
            let mut bytes = Vec::new();
            encode(&Frame { at_us, event }, &mut bytes).unwrap();
            frames.send(bytes).await.unwrap();
        };
        let start = Event::Start {
            cols: 80,
            rows: 24,
            started_ms: 1_800_000_000_000,
            term: "xterm-256color".into(),
            command: None,
        };
        show(0, start).await;
        let path = format!("/api/v1/supervision/sessions/{id}/watch");
        let deadline = Instant::now() + WAIT;
        loop {
            let reason = r#"{"reason":"Changement prévu ce soir"}"#;
            let reply = b.send("POST", &path, Some(&bob), reason).await;
            if reply.status == StatusCode::NO_CONTENT {
                break;
            }
            assert!(Instant::now() < deadline, "{}", reply.code());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let read = async |from: &str| {
            b.send("GET", &format!("{path}?from={from}"), Some(&bob), "")
                .await
        };
        let first = read("0.0").await;
        assert_eq!(first.status, StatusCode::OK);
        let next = first.headers["ostena-recording-next"].to_str().unwrap();

        // Withdrawn while a request waits for what comes next.
        let (waiting, ()) = tokio::join!(read(next), async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            inventory::revoke_role(&b.pool, "bob", Role::Supervisor)
                .await
                .unwrap();
            show(1000, Event::Output(b"secret".to_vec())).await;
        });
        assert_eq!(waiting.status, StatusCode::FORBIDDEN, "still shown");
        show(2000, Event::Output(b"secret".to_vec())).await;
        let reply = read("0.0").await;
        assert!(
            [StatusCode::FORBIDDEN, StatusCode::UNAUTHORIZED].contains(&reply.status),
            "{}",
            reply.status
        );
        // The person no longer sees anyone, and the chain has its end.
        loop {
            let order = tokio::time::timeout(WAIT, orders.recv()).await.unwrap();
            if let SupervisorOrder::Observed { observers: 0, .. } = order.unwrap() {
                break;
            }
        }
        let deadline = Instant::now() + WAIT;
        while b.count("access.session_observation_ended").await < 1 {
            assert!(Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        b.end().await;
    });
}
