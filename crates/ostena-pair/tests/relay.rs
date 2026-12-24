//! Two relays on the loopback, with a stand-in for each PostgreSQL: what
//! goes through, what is refused, what is bounded. The replication of real
//! instances is tested with the binary (`ostena-cli`, `tests/pair.rs`).

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use ostena_common::config::Config;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_crypto::pki::{pem_certificate, pem_private_key};
use ostena_crypto::tls::pair::{PeerPins, connector_config, server_name};
use ostena_crypto::tls::{Identity, fingerprint};
use ostena_pair::mark;
use ostena_pair::recordings;
use ostena_pair::relay::{self, Limits, Settings};
use ostena_pair::status::{self, LinkState};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(10);

fn account() -> String {
    let uid = std::fs::metadata("/proc/self").unwrap().uid().to_string();
    std::fs::read_to_string("/etc/passwd")
        .unwrap()
        .lines()
        .find(|l| l.split(':').nth(2) == Some(&uid))
        .and_then(|l| l.split(':').next())
        .expect("the account of the test must be in /etc/passwd")
        .to_owned()
}

/// A port below those the system gives to outgoing connections (32768 and
/// above): no other test takes it between two starts of a relay. Never
/// given twice.
fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let rank = std::process::id()
            .wrapping_mul(97)
            .wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let port = 20_000 + u16::try_from(rank % 12_000).unwrap();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A node: its directory, its identity, the port of its relay.
struct Node {
    name: &'static str,
    dir: PathBuf,
    port: u16,
    identity: Identity,
}

struct Site {
    dir: PathBuf,
    pki: TestPki,
    nodes: [Node; 2],
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn node(pki: &TestPki, site: &Path, name: &'static str) -> Node {
    let dir = site.join(name);
    std::fs::create_dir_all(dir.join("pg")).unwrap();
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let certificate = pki
        .root
        .sign_pair(&key.verifying_key(), name, valid())
        .unwrap();
    std::fs::write(dir.join("pair.pem"), pem_certificate(&certificate)).unwrap();
    std::fs::write(
        dir.join("root.pem"),
        pem_certificate(pki.root_anchor().certificate()),
    )
    .unwrap();
    // SECRET-EXPOSURE: test only, the key file `ostena ca key new` writes.
    #[expect(clippy::disallowed_methods)]
    std::fs::write(
        dir.join("pair.key"),
        pem_private_key(&pkcs8).expose_secret(),
    )
    .unwrap();
    Node {
        name,
        dir,
        port: free_port(),
        identity: Identity::new(vec![certificate], pkcs8).unwrap(),
    }
}

impl Site {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "op-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let pki = TestPki::new("pair").unwrap();
        let nodes = ["a", "b"].map(|name| node(&pki, &dir, name));
        Self { dir, pki, nodes }
    }

    /// The configuration of node `own`, which pins `pin`.
    fn config(&self, own: usize, pin: &[u8; 32], extra: &str) -> Config {
        let (node, peer) = (&self.nodes[own], &self.nodes[1 - own]);
        let path = |name: &str| node.dir.join(name).display().to_string();
        let config = Config::from_toml_str(&format!(
            r#"mode = "development"
[core]
tunnel_listen = "127.0.0.1:1"
tls_root_ca = "{root}"
tls_certificate = "/none"
tls_private_key = {{ credential = "server.key" }}
issuing_certificate = "/none"
issuing_private_key = {{ credential = "issuing.key" }}
grant_signing_key = {{ credential = "grant.key" }}
audit = {{ signing_key = {{ credential = "audit.key" }} }}
[core.database]
socket_dir = "{pg}"
[pair]
node = "{own}"
peer_node = "{other}"
listen = "127.0.0.1:{port}"
peer_address = "127.0.0.1:{peer_port}"
certificate = "{certificate}"
private_key = {{ file = "{key}" }}
peer_fingerprints = ["{pin}"]
socket_dir = "{run}"
state_dir = "{state}"
postgresql_account = "{account}"
{extra}"#,
            root = path("root.pem"),
            pg = path("pg"),
            own = node.name,
            other = peer.name,
            port = node.port,
            peer_port = peer.port,
            certificate = path("pair.pem"),
            key = path("pair.key"),
            pin = hex(pin),
            run = path("run"),
            state = path("state"),
            account = account(),
        ))
        .unwrap();
        config.validate().unwrap();
        config
    }

    fn pin(&self, node: usize) -> [u8; 32] {
        fingerprint(self.nodes[node].identity.certificate())
    }

    /// Starts the relay of `own`, which expects the certificate of the
    /// other node.
    async fn start(&self, own: usize) -> Running {
        self.start_with(own, &self.pin(1 - own), "", Limits::default())
            .await
    }

    async fn start_with(&self, own: usize, pin: &[u8; 32], extra: &str, limits: Limits) -> Running {
        let config = self.config(own, pin, extra);
        let settings = Settings::load(
            config.pair.as_ref().unwrap(),
            config.core.as_ref().unwrap(),
            None,
            limits,
        )
        .unwrap();
        Self::run(settings).await
    }

    fn postgresql(&self, node: usize) -> UnixListener {
        UnixListener::bind(self.nodes[node].dir.join("pg/.s.PGSQL.5432")).unwrap()
    }

    /// Connects as the PostgreSQL of `node`, towards the other one.
    async fn dial(&self, node: usize) -> UnixStream {
        UnixStream::connect(self.nodes[node].dir.join("run/.s.PGSQL.5432"))
            .await
            .unwrap()
    }

    async fn status(&self, node: usize) -> status::RelayStatus {
        let dir = self.nodes[node].dir.join("run");
        tokio::task::spawn_blocking(move || status::query(&dir))
            .await
            .unwrap()
            .unwrap()
    }

    /// A TLS connection to the relay of node 0, with the identity of node 1.
    async fn raw(&self) -> tokio_rustls::client::TlsStream<TcpStream> {
        self.connect(&self.nodes[1], &self.nodes[0]).await
    }

    /// A TLS connection to the relay of `to`, with the identity of `own`.
    async fn connect(&self, own: &Node, to: &Node) -> tokio_rustls::client::TlsStream<TcpStream> {
        let own = &own.identity;
        let pins = PeerPins::new(vec![fingerprint(to.identity.certificate())], own).unwrap();
        let tls = connector_config(&self.pki.root_anchor(), own, &pins).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", to.port)).await.unwrap();
        tokio_rustls::TlsConnector::from(tls)
            .connect(server_name(to.name).unwrap(), tcp)
            .await
            .unwrap()
    }

    /// What the relay of `to` answers when `own` asks for each of the known
    /// destinations.
    async fn answers(&self, own: &Node, to: &Node) -> Vec<u8> {
        let mut answers = Vec::new();
        for destination in [0x01, 0x02, 0x04, 0x05] {
            let mut stream = self.connect(own, to).await;
            // The number that follows 0x04; read by nobody otherwise.
            let mut header = vec![destination];
            header.extend(if destination == 4 { &[0u8; 8][..] } else { &[] });
            stream.write_all(&header).await.unwrap();
            stream.flush().await.unwrap();
            answers.push(within(stream.read_u8()).await.unwrap());
        }
        answers
    }

    async fn run(settings: Settings) -> Running {
        let (ready, listening) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            relay::run(
                settings,
                || ready.send(()).unwrap(),
                std::future::pending::<()>(),
            )
            .await
            .unwrap();
        });
        listening.await.unwrap();
        Running(task)
    }

    /// The configuration of the witness `w` of the two nodes.
    fn witness(&self, w: &Node, port: u16) -> Config {
        let path = |name: &str| w.dir.join(name).display().to_string();
        let nodes: Vec<String> = self
            .nodes
            .iter()
            .map(|n| {
                format!(
                    "{{ node = \"{}\", address = \"127.0.0.1:{}\", fingerprints = [\"{}\"] }},",
                    n.name,
                    n.port,
                    hex(&fingerprint(n.identity.certificate()))
                )
            })
            .collect();
        let nodes = nodes.concat();
        let config = Config::from_toml_str(&format!(
            r#"mode = "development"
[witness]
node = "{name}"
listen = "127.0.0.1:{listen}"
tls_root_ca = "{root}"
certificate = "{certificate}"
private_key = {{ file = "{key}" }}
nodes = [{nodes}]
postgresql_socket_dir = "{pg}"
postgresql_account = "{account}"
port = {port}
connect_timeout_secs = 1
"#,
            name = w.name,
            listen = w.port,
            root = path("root.pem"),
            certificate = path("pair.pem"),
            key = path("pair.key"),
            pg = path("pg"),
            account = account(),
        ))
        .unwrap();
        config.validate().unwrap();
        config
    }
}

struct Running(JoinHandle<()>);

impl Running {
    /// Returns once its sockets are closed, so that another relay can take
    /// them over: `abort` alone does not wait.
    async fn stop(mut self) {
        self.0.abort();
        let _ = (&mut self.0).await;
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future).await.expect("too slow")
}

/// Whether the other end closed, in order or not.
async fn is_closed(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> bool {
    !matches!(within(stream.read(&mut [0u8; 16])).await, Ok(n) if n > 0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn from_socket_to_socket_in_both_directions() {
    let site = Site::new();
    let (_a, _b) = (site.start(0).await, site.start(1).await);
    let primary = site.postgresql(0);
    let mut standby = site.dial(1).await;
    let (mut server, _) = within(primary.accept()).await.unwrap();

    // More than every buffer on the way.
    let sent: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    let expected = sent.clone();
    let writer = tokio::spawn(async move {
        server.write_all(&sent).await.unwrap();
        server
    });
    let mut got = vec![0u8; expected.len()];
    within(standby.read_exact(&mut got)).await.unwrap();
    let differs = got.iter().zip(&expected).position(|(a, b)| a != b);
    assert_eq!(differs, None);
    let mut server = writer.await.unwrap();
    standby.write_all(b"flushed").await.unwrap();
    let mut got = [0u8; 7];
    within(server.read_exact(&mut got)).await.unwrap();
    assert_eq!(&got, b"flushed");

    // This order: the probe behind a status stays, on the other node, until
    // its PostgreSQL has closed it, and this one never accepts it.
    assert_eq!(site.status(0).await.connections_in, 1);
    assert_eq!(site.status(1).await.connections_out, 1);
    // PostgreSQL goes away: the other side is told.
    drop(server);
    assert!(is_closed(&mut standby).await);
}

/// The cores of the two nodes are joined, once the passive one waits; only
/// the account of the core uses the socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_two_cores_are_joined_for_the_recordings() {
    let site = Site::new();
    let core = format!("core_account = \"{}\"", account());
    let start = async |own: usize, extra: &str| {
        site.start_with(own, &site.pin(1 - own), extra, Limits::default())
            .await
    };
    let (_a, b) = (start(0, &core).await, start(1, &core).await);
    let connect = async |node: usize, role: u8| {
        let socket = site.nodes[node].dir.join("run").join(recordings::SOCKET);
        let mut stream = UnixStream::connect(socket).await.unwrap();
        stream.write_u8(role).await.unwrap();
        stream
    };
    // Nobody waits on b: closed, and said on the wire.
    assert!(is_closed(&mut connect(0, recordings::SEND).await).await);
    let mut wire = site.raw().await;
    wire.write_all(&[0x03]).await.unwrap();
    wire.flush().await.unwrap();
    let refused = within(wire.read_u8()).await.unwrap();
    assert_ne!(refused, 0);

    for _ in 0..2 {
        let mut passive = connect(1, recordings::RECEIVE).await;
        // Until it is parked, the active core finds nobody.
        let mut active = loop {
            let mut active = connect(0, recordings::SEND).await;
            let _ = active.write_all(b"from a").await;
            let mut bytes = [0u8; 6];
            let read =
                tokio::time::timeout(Duration::from_millis(300), passive.read_exact(&mut bytes))
                    .await;
            if read.is_ok_and(|r| r.is_ok()) {
                assert_eq!(&bytes, b"from a");
                break active;
            }
        };
        passive.write_all(b"from b").await.unwrap();
        let mut bytes = [0u8; 6];
        within(active.read_exact(&mut bytes)).await.unwrap();
        assert_eq!(&bytes, b"from b");
        // One end gone, the other one sees it.
        drop(passive);
        assert!(is_closed(&mut active).await);
    }
    // An unknown role.
    assert!(is_closed(&mut connect(0, 7).await).await);
    b.stop().await;
}

/// Without the account of the core on the machine, the relay serves the
/// replication and refuses the recordings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_other_account_reaches_the_recordings() {
    let site = Site::new();
    let extra = "core_account = \"daemon\"";
    let _a = site
        .start_with(0, &site.pin(1), extra, Limits::default())
        .await;
    let socket = site.nodes[0].dir.join("run").join(recordings::SOCKET);
    let mut stream = UnixStream::connect(socket).await.unwrap();
    let _ = stream.write_u8(recordings::RECEIVE).await;
    assert!(is_closed(&mut stream).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_status_tells_why_the_other_node_does_not_answer() {
    let site = Site::new();
    let _b = site.start(1).await;
    assert_eq!(site.status(1).await.link, LinkState::RelayStopped);
    let _a = site.start(0).await;
    let answer = site.status(1).await;
    assert_eq!(answer.link, LinkState::PostgresqlStopped);
    assert_eq!(
        (answer.node.as_str(), answer.peer_node.as_str()),
        ("b", "a")
    );
    assert!(answer.certificate_not_after > 1_700_000_000);
    let _primary = site.postgresql(0);
    assert_eq!(site.status(1).await.link, LinkState::Ready);
    // A probe holds no connection.
    within(async { while site.status(1).await.connections_out > 0 {} }).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_named_certificates_pass() {
    let site = Site::new();
    let primary = site.postgresql(0);
    // Node a expects a certificate of b that the root signed, but which is
    // not the one b presents.
    let other = site.pki.pair("b", valid()).unwrap();
    let _a = site
        .start_with(0, &fingerprint(other.certificate()), "", Limits::default())
        .await;
    let b = site.start(1).await;
    let answer = site.status(1).await;
    assert_eq!(answer.link, LinkState::Rejected, "{answer:?}");
    let mut standby = site.dial(1).await;
    assert!(is_closed(&mut standby).await);
    b.stop().await;

    // The other way round: b does not recognise a.
    let site_b = site
        .start_with(1, &fingerprint(other.certificate()), "", Limits::default())
        .await;
    // Its sockets were taken over from the relay stopped above.
    let answer = site.status(1).await;
    assert_eq!(answer.link, LinkState::Rejected);
    assert!(
        answer.detail.unwrap().contains("pair.peer_fingerprints"),
        "the reason names the field"
    );
    site_b.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), primary.accept())
            .await
            .is_err(),
        "PostgreSQL must never see a refused connection"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_header_outside_the_list_is_answered_and_closed() {
    let site = Site::new();
    let primary = site.postgresql(0);
    let _a = site.start(0).await;
    for byte in [0x00, 0x02, 0x05, 0x06, b'\n', 0xff] {
        let mut stream = site.raw().await;
        stream.write_all(&[byte]).await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(within(stream.read_u8()).await.unwrap(), 0x01, "{byte:#x}");
        assert!(is_closed(&mut stream).await);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(200), primary.accept())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_left_behind_remembers_it() {
    let site = Site::new();
    let send = async |mark| {
        let dir = site.nodes[0].dir.join("run");
        tokio::task::spawn_blocking(move || mark::send(&dir, mark))
            .await
            .unwrap()
    };
    assert_eq!(send(1).await.unwrap_err().code(), "PAIR-E003");
    let _a = site.start(0).await;
    // Nobody to tell: said, never silent.
    assert_eq!(send(1).await.unwrap_err().code(), "PAIR-E005");
    // The PostgreSQL of the other node is stopped: its relay is enough.
    let b = site.start(1).await;
    assert_eq!(site.status(1).await.left_behind, None);
    send(7).await.unwrap();
    send(5).await.unwrap();
    assert_eq!(site.status(1).await.left_behind, Some(7));
    assert_eq!(site.status(0).await.left_behind, None);
    b.stop().await;
    let _b = site.start(1).await;
    assert_eq!(site.status(1).await.left_behind, Some(7), "on its disk");
    // A header cut short leaves nothing.
    let mut cut = site.raw().await;
    cut.write_all(&[0x04, 0, 0]).await.unwrap();
    cut.shutdown().await.unwrap();
    assert!(is_closed(&mut cut).await);
    assert_eq!(site.status(0).await.left_behind, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_are_bounded_in_number_and_in_time() {
    let site = Site::new();
    let limits = Limits {
        handshake: Duration::from_millis(500),
        idle: Duration::from_millis(1500),
        drain: Duration::from_millis(200),
        ..Limits::default()
    };
    let _primary = site.postgresql(0);
    let _a = site
        .start_with(0, &site.pin(1), "max_connections = 2", limits)
        .await;
    // Neither TLS nor a header: closed after the delay of the handshake.
    let mut silent = TcpStream::connect(("127.0.0.1", site.nodes[0].port))
        .await
        .unwrap();
    let mut no_header = site.raw().await;
    assert!(is_closed(&mut silent).await);
    assert!(is_closed(&mut no_header).await);

    let mut held = Vec::new();
    for expected in [0x00, 0x00, 0x03] {
        let mut stream = site.raw().await;
        stream.write_all(&[0x01]).await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(within(stream.read_u8()).await.unwrap(), expected);
        held.push(stream);
    }
    // Nothing moves on the first ones: their places are given back.
    assert!(is_closed(&mut held[0]).await);
    assert!(is_closed(&mut held[1]).await);
    let mut stream = site.raw().await;
    stream.write_all(&[0x01]).await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(within(stream.read_u8()).await.unwrap(), 0x00);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_relay_checks_its_directory_and_its_start() {
    let site = Site::new();
    let load = |config: &Config| {
        Settings::load(
            config.pair.as_ref().unwrap(),
            config.core.as_ref().unwrap(),
            None,
            Limits::default(),
        )
    };
    // The certificate of this node, pinned as the other one.
    let own = site.config(0, &site.pin(0), "");
    assert_eq!(load(&own).err().unwrap().code(), "PAIR-E001");
    let mut config = site.config(0, &site.pin(1), "");
    config.pair.as_mut().unwrap().postgresql_account = "no-such-account".into();
    assert_eq!(load(&config).err().unwrap().code(), "PAIR-E001");

    // A directory where others could replace the sockets.
    let dir = site.nodes[0].dir.join("run");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let settings = load(&site.config(0, &site.pin(1), "")).ok().unwrap();
    let error = relay::run(settings, || (), std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(error.code(), "PAIR-E002");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711)).unwrap();

    // A second relay on the same sockets.
    let _first = site.start(0).await;
    let mut config = site.config(0, &site.pin(1), "");
    config.pair.as_mut().unwrap().listen = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let settings = load(&config).ok().unwrap();
    let error = relay::run(settings, || (), std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(error.code(), "PAIR-E002");
    assert_eq!(site.status(0).await.link, LinkState::RelayStopped);
}

/// A machine that takes the connection and says nothing is not a machine
/// that is off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mute_machine_is_not_unreachable() {
    let site = Site::new();
    let _mute = TcpListener::bind(("127.0.0.1", site.nodes[1].port))
        .await
        .unwrap();
    let limits = Limits {
        handshake: Duration::from_millis(300),
        ..Limits::default()
    };
    let _a = site.start_with(0, &site.pin(1), "", limits).await;
    assert_eq!(site.status(0).await.link, LinkState::Rejected);
}

/// The witness sees whether the PostgreSQL of a node answers, and nothing
/// else: neither the replication nor a mark. A node reaches the witness,
/// and never becomes its health check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_machine_asks_only_for_what_is_its_own() {
    let site = Site::new();
    let w = node(&site.pki, &site.dir, "w");
    let port = free_port();
    let extra = format!(
        "[pair.witness]\nnode = \"w\"\naddress = \"127.0.0.1:{}\"\nfingerprints = [\"{}\"]\n",
        w.port,
        hex(&fingerprint(w.identity.certificate()))
    );
    let mut config = site.config(0, &site.pin(1), &extra);
    config.core.as_mut().unwrap().database.port = port;
    let settings = Settings::load(
        config.pair.as_ref().unwrap(),
        config.core.as_ref().unwrap(),
        None,
        Limits::default(),
    )
    .unwrap();
    let running = Site::run(settings).await;
    let (a, b) = (&site.nodes[0], &site.nodes[1]);
    let _socket = UnixListener::bind(a.dir.join(format!("pg/.s.PGSQL.{port}"))).unwrap();
    assert_eq!(site.answers(b, a).await, [0x00, 0x01, 0x00, 0x01]);
    // Not listening on its loopback address yet: known, unavailable.
    assert_eq!(site.answers(&w, a).await, [0x01, 0x01, 0x01, 0x02]);
    let loopback = TcpListener::bind(("127.0.84.1", port)).await.unwrap();
    assert_eq!(site.answers(&w, a).await, [0x01, 0x01, 0x01, 0x00]);
    running.stop().await;
    drop(loopback);

    // The witness itself.
    let config = site.witness(&w, port);
    let settings =
        Settings::load_witness(config.witness.as_ref().unwrap(), None, Limits::default()).unwrap();
    let _running = Site::run(settings).await;
    let _socket = UnixListener::bind(w.dir.join(format!("pg/.s.PGSQL.{port}"))).unwrap();
    for node in [a, b] {
        assert_eq!(site.answers(node, &w).await, [0x01, 0x00, 0x01, 0x01]);
    }
}

/// From the loopback address that stands for the witness to its PostgreSQL,
/// both ways; the relay of the node tells the state of that link.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loopback_address_leads_to_the_witness() {
    let site = Site::new();
    let w = node(&site.pki, &site.dir, "w");
    // A stand-in for the relay of the witness: it takes the header, then
    // answers the first question only.
    let own = &w.identity;
    let pins = PeerPins::new(vec![site.pin(0)], own).unwrap();
    let tls =
        ostena_crypto::tls::pair::listener_config(&site.pki.root_anchor(), own, &pins).unwrap();
    let network = TcpListener::bind(("127.0.0.1", w.port)).await.unwrap();
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        while let Ok((tcp, _)) = network.accept().await {
            let mut stream = acceptor.accept(tcp).await.unwrap();
            tokio::spawn(async move {
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await?;
                assert_eq!(byte, [0x02]);
                stream.write_all(&[0x00]).await?;
                stream.read_exact(&mut byte).await?;
                stream.write_all(b"!").await?;
                stream.flush().await?;
                std::future::pending::<std::io::Result<()>>().await
            });
        }
    });
    let port = free_port();
    let extra = format!(
        "[pair.witness]\nnode = \"w\"\naddress = \"127.0.0.1:{}\"\nfingerprints = [\"{}\"]\n",
        w.port,
        hex(&fingerprint(w.identity.certificate()))
    );
    let mut config = site.config(0, &site.pin(1), &extra);
    config.core.as_mut().unwrap().database.port = port;
    let settings = Settings::load(
        config.pair.as_ref().unwrap(),
        config.core.as_ref().unwrap(),
        None,
        Limits {
            answer: Duration::from_millis(500),
            ..Limits::default()
        },
    )
    .unwrap();
    let _running = Site::run(settings).await;
    let mut client = TcpStream::connect(("127.0.84.3", port)).await.unwrap();
    client.write_all(b"?").await.unwrap();
    assert_eq!(within(client.read_u8()).await.unwrap(), b'!');
    // The link is silent from now on: PostgreSQL is told by the end of its
    // own connection.
    client.write_all(b"?").await.unwrap();
    assert!(is_closed(&mut client).await);
    let witness = site.status(0).await.witness.unwrap();
    assert_eq!(
        (witness.node.as_str(), witness.link),
        ("w", LinkState::Ready)
    );
    assert!(witness.certificate_not_after.is_some());
}
