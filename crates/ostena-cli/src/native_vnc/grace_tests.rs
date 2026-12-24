//! The grace of the native listener (ADR-0041, section 8): a workstation, a
//! target on the loopback and the test core, which stops and comes back.

use std::sync::atomic::{AtomicUsize, Ordering};

use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_grant::Rights;
use ostena_platform::private_file::{self, Reader};
use ostena_recorder::graphics::{Content, GraphicsReader, Limits as ReadLimits};
use ostena_rfb::handshake::{HandshakeConfig, Legacy, handshake};
use ostena_rfb::server::{ClientMessage, ClientProgress, parse_client_message};
use ostena_scope::{LocalAddresses, SharedLocalAddresses};
use ostena_tunnel::control::CoreMessage;
use ostena_tunnel::gateway::{GatewayParams, GatewayState};
use ostena_tunnel::link::{AgentLink, Backoff, LinkParams, LinkState, SystemClock};
use ostena_tunnel::testing::{Behaviour, TestCore};
use ostena_tunnel::{Hello, Uuid};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::pki_types::ServerName;

use super::*;

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";
const NAME: &str = "agent.test";
const WIDTH: u16 = 64;
const HEIGHT: u16 = 32;

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn loopback() -> PolicySpec {
    PolicySpec {
        gateway_group: GROUP.into(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["127.0.0.0/8".into()],
            ports: vec!["1-65535".into()],
        }],
        floor_exceptions: vec![FloorExceptionSpec {
            network: "127.0.0.0/8".into(),
            reason: "tests: cible sur la boucle locale".into(),
        }],
        ..PolicySpec::default()
    }
}

/// A target without authentication: each key pressed paints one pixel, at
/// once. Counts them.
async fn target(keys: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(b"RFB 003.008\n").await.unwrap();
        s.read_exact(&mut [0u8; 12]).await.unwrap();
        s.write_all(&[1, 1]).await.unwrap();
        s.read_exact(&mut [0u8; 1]).await.unwrap();
        s.write_all(&[0; 4]).await.unwrap();
        s.read_exact(&mut [0u8; 1]).await.unwrap();
        let mut init = [WIDTH.to_be_bytes(), HEIGHT.to_be_bytes()].concat();
        init.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
        init.extend([0, 0, 0, 3]);
        init.extend(b"tgt");
        s.write_all(&init).await.unwrap();
        let mut buf = Vec::new();
        loop {
            let message = match parse_client_message(&buf).unwrap() {
                ClientProgress::Message(n, message) => {
                    buf.drain(..n);
                    message
                }
                ClientProgress::More(_) => match s.read_buf(&mut buf).await {
                    Ok(1..) => continue,
                    _ => return,
                },
            };
            let (x, colour) = match message {
                ClientMessage::Key { down: true, keysym } => {
                    keys.fetch_add(1, Ordering::SeqCst);
                    (u16::try_from(keysym % u32::from(WIDTH)).unwrap(), keysym)
                }
                ClientMessage::UpdateRequest {
                    incremental: false, ..
                } => (0, 0x0012_3456),
                _ => continue,
            };
            let mut update = vec![0, 0, 0, 1];
            for v in [x, 0, 1, 1] {
                update.extend(v.to_be_bytes());
            }
            update.extend(0i32.to_be_bytes());
            update.extend(colour.to_le_bytes());
            if s.write_all(&update).await.is_err() {
                return;
            }
        }
    });
    port
}

/// The gateway of an agent connected to `core`, its policy applied.
async fn gateway(core: &TestCore, dir: &Dir) -> Gateway {
    let group = Uuid::parse(GROUP).unwrap();
    let (cert, key) = core.agent_files(group, valid()).unwrap();
    let [certificate, private_key] = ["agent.crt", "agent.key"].map(|name| dir.0.join(name));
    std::fs::write(&certificate, cert).unwrap();
    // SECRET-EXPOSURE: test only, the key file `agent enroll` would write.
    #[expect(clippy::disallowed_methods)]
    std::fs::write(&private_key, key.expose_secret()).unwrap();
    let term = ostena_tunnel::term::KnownTerm::open(dir.0.join("core.term"), |path, bytes| {
        private_file::create(path, bytes, Reader::CurrentProcess)
    });
    let link = Arc::new(AgentLink::spawn(LinkParams {
        core_addresses: vec![core.addr().to_string()],
        known_term: Arc::new(term.unwrap()),
        certificate,
        private_key,
        root: core.trust_anchor(),
        hello: Hello {
            agent_version: "test".into(),
            gateway_group: group,
            config_fingerprint: format!("sha256:{}", "0".repeat(64)),
        },
        transport: ostena_tunnel::TransportMode::Auto,
        limits: ostena_tunnel::Limits::default(),
        backoff: Backoff::default(),
        clock: Arc::new(SystemClock),
        write_key: |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
    }));
    let state = GatewayState::open(GatewayParams {
        gateway_group: group,
        mode: Mode::Development,
        local_policy: loopback(),
        infrastructure: Arc::default(),
        local_addresses: SharedLocalAddresses::new(LocalAddresses::from_addrs([])),
        keyset_state: dir.0.join("keyset"),
        write_private: |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
        grant_policy: ostena_grant::Policy::default(),
    });
    let gateway = Gateway::start(Arc::new(state.unwrap()), link).unwrap();
    // What the core pushes, applied at once.
    gateway.state().apply_policy(1, &loopback()).unwrap();
    until("the link", || {
        matches!(gateway.link().status().state, LinkState::Connected { .. })
    })
    .await;
    core.push(&CoreMessage::KeySet {
        version: 1,
        keys: vec![core.grant_key()],
        hybrid_keys: vec![],
    })
    .await;
    until("the keys", || gateway.state().versions().keyset == Some(1)).await;
    gateway
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < Duration::from_secs(20), "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A workstation on a desktop, through the listener of an agent whose
/// sessions survive the loss of the core for `grace`.
struct Desktop {
    core: TestCore,
    keys: Arc<AtomicUsize>,
    client: Arc<ostena_rfb::Session<TcpStream>>,
    /// Ends with the connection.
    reading: JoinHandle<()>,
    sessions: SessionManager,
    _dir: Dir,
}

impl Desktop {
    async fn open(name: &str, grace: Duration) -> Self {
        let dir = Dir(std::env::temp_dir().join(format!("ostena-{name}-{}", std::process::id())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let core = TestCore::start(ostena_tunnel::Limits::default(), Behaviour::default()).unwrap();
        let gateway = gateway(&core, &dir).await;
        let shared = Arc::new(OnceLock::new());
        assert!(shared.set(gateway).is_ok());
        let pki = TestPki::new("Ostena test").unwrap();
        let tls = vnc_listener_config(&pki.server(&[NAME]).unwrap()).unwrap();
        let (_, tls) = watch::channel(Some(tls));
        let native = AgentVncNativeConfig {
            listen: Vec::new(),
            names: Vec::new(),
            max_unauthenticated: 4,
            max_unauthenticated_per_source: 4,
            login_grace_secs: 10,
        };
        let sessions = SessionManager::new(ostena_session::Limits::new(4), Vec::new());
        let journal = FileReplayStore::open(&dir.0.join("replay.journal")).unwrap();
        let listener = Arc::new(listener_of(
            &native,
            tls,
            (shared, Arc::new(journal)),
            VncDriver::new(VncPolicy {
                production: false,
                limits: Limits::default(),
            }),
            (None, None, None, Duration::from_secs(5), grace),
            sessions.clone(),
        ));
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        tokio::spawn(listener.serve(socket));

        let keys = Arc::new(AtomicUsize::new(0));
        let target = target(keys.clone()).await;
        let params = VncTargetParams {
            account: "admin".into(),
            resource: "kvm01".into(),
            security: VncSecurity::Legacy,
            target_name: None,
            certificate_sha256: None,
            legacy: vec![VncLegacy::None],
            credentials: VncCredentials::None,
        };
        let grant = core.issue_vnc_grant(
            Uuid::parse(GROUP).unwrap(),
            ("127.0.0.1", target),
            &params,
            Uuid::random().unwrap(),
            Rights::NONE,
        );
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let config = HandshakeConfig {
            vencrypt: Some(TargetTrust::Pki(vec![pki.root_anchor()])),
            legacy: Legacy::default(),
            credentials: Credentials::Account {
                username: "kvm01".into(),
                password: SecretString::from(grant.unwrap()),
            },
            server_name: ServerName::try_from(NAME).unwrap(),
            shared: true,
            limits: Limits::default(),
        };
        let established = handshake(tcp, &config).await.unwrap();
        let client = ostena_rfb::Session::start(established, Limits::default()).await;
        let client = Arc::new(client.unwrap());
        let reading = tokio::spawn({
            let client = client.clone();
            async move { while client.next_event().await.is_ok() {} }
        });
        Self {
            core,
            keys,
            client,
            reading,
            sessions,
            _dir: dir,
        }
    }

    /// Types `n` keys, one after the other, until the target has them.
    async fn types(&self, n: u32) {
        for i in 0..n {
            let before = self.keys.load(Ordering::SeqCst);
            self.client.key(true, 0x21 + i % 60).await.unwrap();
            until("a key", || self.keys.load(Ordering::SeqCst) > before).await;
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    /// The recording of its only session, once whole: pictures, and end.
    async fn recorded(&self) -> (usize, Option<ostena_recorder::EndReason>) {
        until("the report", || !self.core.sessions_closed().is_empty()).await;
        let id = Uuid::parse(&self.core.sessions_closed()[0].0).unwrap();
        let within = Duration::from_secs(10);
        let (bytes, _) = self.core.finished_recording(id, within).await.unwrap();
        let mut reader = GraphicsReader::new(ReadLimits::default());
        reader.feed(&bytes);
        let (mut pictures, mut end) = (0, None);
        while let Some(unit) = reader.next_unit().unwrap() {
            match unit.content {
                Content::Message { .. } => pictures += 1,
                Content::End { reason, .. } => end = Some(reason),
                Content::Header(_) => {}
            }
        }
        reader.finish().unwrap();
        (pictures, end)
    }
}

/// The core goes away for less than the grace: the workstation keeps its
/// desktop, and the recording holds what was shown meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_desktop_survives_the_absence_of_the_core() {
    let desktop = Desktop::open("vnc-grace", Duration::from_secs(30)).await;
    desktop.types(20).await;
    desktop.core.stop();
    desktop.types(60).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!desktop.reading.is_finished());
    desktop.core.restart().await.unwrap();
    desktop.types(20).await;
    assert_eq!(desktop.keys.load(Ordering::SeqCst), 100);
    desktop.client.shutdown().await;
    let (pictures, end) = desktop.recorded().await;
    // Two seconds and more of absence, five pictures per second.
    assert!(pictures >= 10, "{pictures}");
    assert_eq!(end, Some(ostena_recorder::EndReason::Closed));
}

/// Past the grace the desktop is cut, and its place given back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_desktop_is_cut_at_the_end_of_the_grace() {
    let mut desktop = Desktop::open("vnc-grace-over", Duration::from_secs(2)).await;
    desktop.types(10).await;
    desktop.core.stop();
    let start = Instant::now();
    desktop.types(5).await;
    tokio::time::timeout(Duration::from_secs(20), &mut desktop.reading)
        .await
        .expect("the desktop is cut")
        .unwrap();
    assert!(start.elapsed() >= Duration::from_secs(2), "{start:?}");
    until("the place given back", || desktop.sessions.is_empty()).await;
}
