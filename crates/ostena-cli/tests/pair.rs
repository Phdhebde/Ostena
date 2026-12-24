//! A pair of nodes (ADR-0041) with two real PostgreSQL instances and the
//! real binary: replication through two relays, synchronous; what is
//! acknowledged survives the brutal loss of the primary.
//!
//! The instances are the test's own, in a temporary directory, without a
//! network listener; as root, they run as `postgres`. Skipped where
//! PostgreSQL 16 is not installed, unless `OSTENA_REQUIRE_PAIR` is set.
//!
//! The active and passive cores, their failover and its barriers are in
//! `pair/active.rs`, on the helpers of this file; the automatic failover, on
//! three machines, is in `pair/witness.rs` (tests/pair/witness-lab.sh).

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers outside #[test] functions"
)]

use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, chown};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ostena_common::config::{Config, DatabaseConfig, Mode};
use ostena_core::db::{self, Pool, Role};
use ostena_core::pair as core_pair;
use ostena_core::testing::chain_contains;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_crypto::pki::{pem_certificate, pem_private_key};
use ostena_crypto::tls::fingerprint;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

#[path = "pair/active.rs"]
mod active;
#[path = "pair/witness.rs"]
mod witness;

const OSTENA: &str = env!("CARGO_BIN_EXE_ostena");
const WAIT: Duration = Duration::from_secs(30);

/// The newest PostgreSQL of the machine, 16 or later.
fn postgresql() -> Option<PathBuf> {
    let found = std::fs::read_dir("/usr/lib/postgresql")
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let path = e.ok()?.path();
            let version: u32 = path.file_name()?.to_str()?.parse().ok()?;
            let bin = path.join("bin");
            (version >= 16 && bin.join("initdb").exists() && bin.join("pg_basebackup").exists())
                .then_some((version, bin))
        })
        .max()
        .map(|(_, bin)| bin);
    if found.is_none() {
        assert!(
            std::env::var_os("OSTENA_REQUIRE_PAIR").is_none(),
            "OSTENA_REQUIRE_PAIR is set, but PostgreSQL 16 is not installed"
        );
        eprintln!("skipped: no PostgreSQL 16 under /usr/lib/postgresql");
    }
    found
}

/// An account of the machine.
#[derive(Clone)]
struct Account {
    name: String,
    uid: u32,
    gid: u32,
}

fn account(matches: impl Fn(&str, u32) -> bool) -> Option<Account> {
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap();
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        let (uid, gid) = (f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?);
        matches(f[0], uid).then(|| Account {
            name: f[0].to_owned(),
            uid,
            gid,
        })
    })
}

/// A port below those the system gives to outgoing connections (32768 and
/// above): the many connections of the test never take it before its
/// listener does. Never given twice.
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

/// A process of the test, killed at the end.
struct Running(Child);

impl Running {
    /// `SIGKILL`: nothing is flushed nor closed in order.
    fn kill(mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn ok(out: &Output) -> String {
    assert!(out.status.success(), "{}", text(out));
    text(out)
}

fn refused(out: &Output, expected: &str) {
    let text = text(out);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains(expected), "« {expected} » not in: {text}");
}

fn ostena(args: &[&str], stdin: &str, env: &[(&str, &Path)]) -> Output {
    let mut child = Command::new(OSTENA)
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that asks nothing may be gone already.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

/// Waits for `condition`, or fails with `what`.
fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < WAIT, "too slow: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

struct Node {
    name: &'static str,
    dir: PathBuf,
    port: u16,
    /// Its core, once active.
    tunnel: u16,
    enrollment: u16,
}

impl Node {
    fn path(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }

    fn config(&self) -> String {
        self.path("core.toml")
    }
}

struct Site {
    dir: PathBuf,
    bin: PathBuf,
    /// Runs PostgreSQL.
    postgres: Account,
    /// Runs the test and the relays.
    own: Account,
    pki: TestPki,
    a: Node,
    b: Node,
}

impl Drop for Site {
    fn drop(&mut self) {
        // What the relays and PostgreSQL said, with the failure.
        if std::thread::panicking() {
            for node in [&self.a, &self.b] {
                for log in ["relay.log", "postgresql.log", "core.log"] {
                    let text = std::fs::read_to_string(node.dir.join(log)).unwrap_or_default();
                    let from = text.len().saturating_sub(4096);
                    let from = text.ceil_char_boundary(from);
                    eprintln!("--- {} {log}\n{}", node.name, &text[from..]);
                }
            }
        }
        // The instances were stopped by their guards.
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Makes a pair identity for `node`, signed by the root, in `<prefix>.pem`
/// and `<prefix>.key`; returns its fingerprint.
fn identity(pki: &TestPki, node: &Node, prefix: &str) -> [u8; 32] {
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let certificate = pki
        .root
        .sign_pair(&key.verifying_key(), node.name, valid())
        .unwrap();
    std::fs::write(
        node.dir.join(format!("{prefix}.pem")),
        pem_certificate(&certificate),
    )
    .unwrap();
    let path = node.dir.join(format!("{prefix}.key"));
    // SECRET-EXPOSURE: test key, in the file of the relay.
    #[expect(clippy::disallowed_methods)]
    std::fs::write(&path, pem_private_key(&pkcs8).expose_secret()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    fingerprint(&certificate)
}

impl Site {
    fn new(bin: PathBuf) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let uid = std::fs::metadata("/proc/self").unwrap().uid();
        let own = account(|_, u| u == uid).expect("the account of the test");
        // PostgreSQL refuses to run as root.
        let postgres = if uid == 0 {
            account(|name, _| name == "postgres").expect("the account postgres")
        } else {
            own.clone()
        };
        let dir = std::env::temp_dir().join(format!(
            "ostena-pair-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let [a, b] = ["a", "b"].map(|name| {
            let node = Node {
                name,
                dir: dir.join(name),
                port: free_port(),
                tunnel: free_port(),
                enrollment: free_port(),
            };
            for sub in ["pg", "keys"] {
                std::fs::create_dir_all(node.dir.join(sub)).unwrap();
            }
            chown(node.dir.join("pg"), Some(postgres.uid), Some(postgres.gid)).unwrap();
            node
        });
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            dir,
            bin,
            postgres,
            own,
            pki: TestPki::new("pair").unwrap(),
            a,
            b,
        }
    }

    /// Writes the configuration of `node`, whose relay reaches the other one
    /// on `peer_port` and expects the certificate `pin`.
    fn configure(&self, node: &Node, prefix: &str, peer_port: u16, pin: &[u8; 32]) {
        let peer = if node.name == "a" { &self.b } else { &self.a };
        std::fs::write(
            node.dir.join("root.pem"),
            pem_certificate(self.pki.root_anchor().certificate()),
        )
        .unwrap();
        // Certificates of the core, read by `ostena core run` alone.
        for name in ["server", "issuing"] {
            let path = node.dir.join(format!("{name}.pem"));
            if !path.exists() {
                std::fs::copy(node.dir.join("root.pem"), path).unwrap();
            }
        }
        let config = format!(
            r#"mode = "development"
[core]
tunnel_listen = "127.0.0.1:{tunnel}"
enrollment_listen = "127.0.0.1:{enrollment}"
tls_root_ca = "{root}"
tls_certificate = "{server}"
tls_private_key = {{ credential = "server.key" }}
issuing_certificate = "{issuing}"
issuing_private_key = {{ credential = "issuing.key" }}
grant_signing_key = {{ credential = "grant.key" }}
audit = {{ signing_key = {{ credential = "audit.key" }}, head_interval_secs = 1 }}
[core.database]
socket_dir = "{pg}"
user = "ostena_core"
migration_user = "ostena_admin"
[pair]
node = "{name}"
peer_node = "{other}"
listen = "127.0.0.1:{port}"
peer_address = "127.0.0.1:{peer_port}"
certificate = "{certificate}"
private_key = {{ file = "{key}" }}
peer_fingerprints = ["{pin}"]
socket_dir = "{run}"
state_dir = "{state}"
connect_timeout_secs = 3
postgresql_account = "{account}"
"#,
            tunnel = node.tunnel,
            enrollment = node.enrollment,
            root = node.path("root.pem"),
            server = node.path("server.pem"),
            issuing = node.path("issuing.pem"),
            pg = node.path("pg"),
            name = node.name,
            other = peer.name,
            port = node.port,
            certificate = node.path(&format!("{prefix}.pem")),
            key = node.path(&format!("{prefix}.key")),
            pin = hex(pin),
            run = node.path("run"),
            state = node.path("relay-state"),
            account = self.postgres.name,
        );
        std::fs::write(node.config(), config).unwrap();
    }

    /// A program of PostgreSQL, under its account.
    fn program(&self, name: &str) -> Command {
        let mut command = Command::new(self.bin.join(name));
        if self.postgres.uid != self.own.uid {
            command.uid(self.postgres.uid).gid(self.postgres.gid);
        }
        command.current_dir("/").env_clear().env("LC_ALL", "C");
        command
    }

    fn data(node: &Node) -> String {
        node.path("pg/data")
    }

    /// A new cluster on `node`, authentication by `peer` alone, as in
    /// production; the test plays every account.
    fn create_cluster(&self, node: &Node) {
        let data = Self::data(node);
        ok(&self
            .program("initdb")
            .args(["-D", &data, "-U", "postgres", "--data-checksums"])
            .args(["--encoding=UTF8", "--locale=C", "--no-instructions"])
            .output()
            .unwrap());
        let write = |file: &str, content: &str| {
            std::fs::write(Path::new(&data).join(file), content).unwrap();
        };
        write(
            "pg_hba.conf",
            "local replication ostena_repl peer map=ostena_pair\nlocal all all peer map=test\n",
        );
        let own = &self.own.name;
        write(
            "pg_ident.conf",
            &format!(
                "ostena_pair ostena_pair ostena_repl\nostena_pair {own} ostena_repl\n\
                 test {own} all\ntest {} all\n",
                self.postgres.name
            ),
        );
        Self::instance_settings(node);
    }

    /// The settings of an instance, on top of the file of the cluster.
    fn instance_settings(node: &Node) {
        let path = Path::new(&Self::data(node)).join("postgresql.conf");
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        writeln!(
            file,
            "\nlisten_addresses = ''\nunix_socket_directories = '{}'\nshared_buffers = 16MB\n\
             max_connections = 30\nwal_retrieve_retry_interval = 300ms",
            node.path("pg")
        )
        .unwrap();
    }

    fn start_postgresql(&self, node: &Node) -> Running {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(node.dir.join("postgresql.log"))
            .unwrap();
        let child = self
            .program("postgres")
            .args(["-D", &Self::data(node)])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let running = Running(child);
        wait_for("PostgreSQL", || {
            self.program("pg_isready")
                .args(["-q", "-h", &node.path("pg")])
                .status()
                .unwrap()
                .success()
        });
        running
    }

    /// Stops an instance in order.
    fn stop_postgresql(&self, node: &Node, mut running: Running) {
        ok(&self
            .program("pg_ctl")
            .args(["-D", &Self::data(node), "-m", "fast", "stop"])
            .output()
            .unwrap());
        running.0.wait().unwrap();
    }

    fn start_relay(node: &Node) -> Running {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(node.dir.join("relay.log"))
            .unwrap();
        let child = Command::new(OSTENA)
            .args(["pair", "run", "--config", &node.config()])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut running = Running(child);
        let port = node.port;
        wait_for("the relay", || {
            assert!(running.0.try_wait().unwrap().is_none(), "the relay ended");
            std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        });
        running
    }

    /// `ostena core pair …` on `node`.
    fn pair(node: &Node, args: &[&str], stdin: &str) -> Output {
        let config = node.config();
        let mut all = vec!["core", "pair"];
        all.extend(args);
        all.extend(["--config", &config]);
        ostena(&all, stdin, &[])
    }

    fn status(node: &Node) -> (bool, serde_json::Value) {
        let out = Self::pair(node, &["status", "--json"], "");
        let json = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{}", text(&out)));
        (out.status.success(), json)
    }

    async fn pool(node: &Node) -> Pool {
        let config = Config::from_toml_str(&std::fs::read_to_string(node.config()).unwrap())
            .unwrap()
            .core
            .unwrap()
            .database;
        let config = DatabaseConfig {
            user: "postgres".into(),
            max_connections: 6,
            ..config
        };
        db::connect(&config, Mode::Development, Role::Login)
            .await
            .unwrap()
    }
}

/// A TCP proxy that keeps what it carries, both ways.
struct Tap {
    port: u16,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl Tap {
    async fn new(to: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::<Mutex<Vec<u8>>>::default();
        let keep = seen.clone();
        tokio::spawn(async move {
            while let Ok((near, _)) = listener.accept().await {
                let Ok(far) = TcpStream::connect(("127.0.0.1", to)).await else {
                    continue;
                };
                near.set_nodelay(true).unwrap();
                far.set_nodelay(true).unwrap();
                let (near_read, near_write) = near.into_split();
                let (far_read, far_write) = far.into_split();
                tokio::spawn(copy(near_read, far_write, keep.clone()));
                tokio::spawn(copy(far_read, near_write, keep.clone()));
            }
        });
        Self { port, seen }
    }

    fn contains(&self, needle: &[u8]) -> bool {
        let seen = self.seen.lock().unwrap();
        seen.windows(needle.len()).any(|w| w == needle)
    }

    fn len(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

async fn copy(
    mut from: impl tokio::io::AsyncRead + Unpin,
    mut to: impl tokio::io::AsyncWrite + Unpin,
    keep: Arc<Mutex<Vec<u8>>>,
) {
    let mut buffer = vec![0u8; 16 * 1024];
    while let Ok(n) = from.read(&mut buffer).await {
        if n == 0 || to.write_all(&buffer[..n]).await.is_err() {
            break;
        }
        keep.lock().unwrap().extend_from_slice(&buffer[..n]);
    }
    let _ = to.shutdown().await;
}

/// A value recognisable in a stream of WAL.
fn mark(writer: u32, i: u32) -> [u8; 32] {
    let mut out = *b"PAIR-TEST-MARK-0000-00000000-end";
    out[15..19].copy_from_slice(format!("{writer:04}").as_bytes());
    out[20..28].copy_from_slice(format!("{i:08}").as_bytes());
    out
}

/// One record of the audit chain, returned once PostgreSQL acknowledged it.
async fn write(pool: &Pool, mark: [u8; 32]) -> bool {
    core_pair::record_keys_exported(pool, "test", mark, [0; 32])
        .await
        .is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, reason = "the life of one pair, in order")]
async fn nothing_acknowledged_is_lost_with_the_primary() {
    let Some(bin) = postgresql() else { return };
    let site = Site::new(bin);
    let (a, b) = (&site.a, &site.b);
    let (pin_a, pin_b) = (
        identity(&site.pki, a, "pair"),
        identity(&site.pki, b, "pair"),
    );
    // Everything node b exchanges with node a goes through the tap.
    let tap = Tap::new(a.port).await;
    site.configure(a, "pair", b.port, &pin_b);
    site.configure(b, "pair", tap.port, &pin_a);

    // Node a, alone at first.
    site.create_cluster(a);
    let pg_a = site.start_postgresql(a);
    ok(&ostena(
        &["core", "db", "init", "--config", &a.config()],
        "",
        &[],
    ));
    ok(&ostena(
        &["core", "migrate", "--config", &a.config()],
        "",
        &[],
    ));
    let out = ok(&Site::pair(a, &["init"], ""));
    assert!(out.contains("rôle ostena_repl créé"), "{out}");
    assert!(
        out.contains("redémarré pour : wal_log_hints"),
        "not restarted yet: {out}"
    );
    // The account of the test stands for the one of the relay: seen.
    if site.own.name != "ostena_pair" {
        assert!(
            out.contains("retirez la ligne qui donne ostena_repl"),
            "{out}"
        );
    }
    site.stop_postgresql(a, pg_a);
    let pg_a = site.start_postgresql(a);
    let out = ok(&Site::pair(a, &["init"], ""));
    assert!(out.contains("Réglages déjà en place"), "{out}");
    assert!(!out.contains("doit être redémarré"), "{out}");
    let (covered, state) = Site::status(a);
    assert!(!covered && state["database"]["required"] == "", "{state}");

    // The copy, by both relays.
    let relay_a = Site::start_relay(a);
    let relay_b = Site::start_relay(b);
    ok(&site
        .program("pg_basebackup")
        .args([
            "-d",
            &format!(
                "host={} user=ostena_repl requirepeer={} application_name=b",
                b.path("run"),
                site.own.name
            ),
            "-D",
            &Site::data(b),
        ])
        .args(["-S", "ostena_pair", "-X", "stream", "-R", "-c", "fast"])
        .output()
        .unwrap());
    Site::instance_settings(b);
    let pg_b = site.start_postgresql(b);
    let out = ok(&Site::pair(b, &["init"], ""));
    assert!(out.contains("Ce PostgreSQL est la réplique"), "{out}");
    wait_for("the standby", || {
        Site::pair(a, &["solo", "--end"], "").status.success()
    });
    for node in [a, b] {
        let (covered, state) = Site::status(node);
        assert!(covered, "{state}");
    }
    refused(&Site::pair(a, &["solo"], "b\n"), "rien à lever");
    refused(&Site::pair(b, &["solo"], "a\n"), "est la réplique");

    let pool = Site::pool(a).await;
    assert!(write(&pool, mark(0, 1)).await);
    // The commit is acknowledged once flushed on b, not yet replayed.
    let pool_b = Site::pool(b).await;
    let replayed = tokio::time::timeout(WAIT, async {
        while !chain_contains(&pool_b, &mark(0, 1)).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    replayed.await.expect("not replicated");
    // It crossed the network, and nothing of it can be read there.
    assert!(tap.len() > 1_000_000, "{}", tap.len());
    for clear in [&b"PAIR-TEST-MARK"[..], b"ostena_repl", b"START_REPLICATION"] {
        assert!(!tap.contains(clear), "in clear: {clear:?}");
    }

    // The relay killed: writes wait, then go on by themselves.
    relay_a.kill();
    let waiting = {
        let pool = pool.clone();
        tokio::spawn(async move { write(&pool, mark(0, 2)).await })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!waiting.is_finished(), "acknowledged on one disk only");
    let relay_a = Site::start_relay(a);
    assert!(tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap());

    // Another certificate, though signed by the same root: refused, and the
    // writes wait.
    relay_b.kill();
    identity(&site.pki, b, "other");
    site.configure(b, "other", tap.port, &pin_a);
    let relay_b = Site::start_relay(b);
    let waiting = {
        let pool = pool.clone();
        tokio::spawn(async move { write(&pool, mark(0, 3)).await })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !waiting.is_finished(),
        "replicated by an unknown certificate"
    );
    let (covered, state) = Site::status(b);
    assert!(!covered);
    assert_eq!(state["relay"]["link"], "rejected", "{state}");
    relay_b.kill();
    site.configure(b, "pair", tap.port, &pin_a);
    let relay_b = Site::start_relay(b);
    assert!(tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap());

    // The standby stopped: the writes wait until the operator says so.
    pool_b.close().await;
    site.stop_postgresql(b, pg_b);
    let waiting = {
        let pool = pool.clone();
        tokio::spawn(async move { write(&pool, mark(0, 4)).await })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    refused(&Site::pair(a, &["solo"], "a\n"), "non confirmé");
    refused(&Site::pair(a, &["solo", "--end"], ""), "aucune réplique b");
    assert!(!waiting.is_finished());
    let out = ok(&Site::pair(a, &["solo"], "b\n"));
    assert!(out.contains("NE PROMOUVEZ PLUS b"), "{out}");
    assert!(tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap());
    assert!(chain_contains(&pool, b"core.pair_solo").await);
    refused(&Site::pair(a, &["solo"], "b\n"), "n'attend déjà");
    let pg_b = site.start_postgresql(b);
    wait_for("the standby again", || {
        Site::pair(a, &["solo", "--end"], "").status.success()
    });
    assert!(chain_contains(&pool, b"core.pair_restored").await);

    // Four writers, then the primary and its relay die at once.
    let acknowledged = Arc::<Mutex<Vec<[u8; 32]>>>::default();
    let stop = Arc::new(AtomicBool::new(false));
    let writers: Vec<_> = (1..=4)
        .map(|writer| {
            let (pool, acknowledged, stop) = (pool.clone(), acknowledged.clone(), stop.clone());
            tokio::spawn(async move {
                for i in 0.. {
                    if stop.load(Ordering::Relaxed) || !write(&pool, mark(writer, i)).await {
                        break;
                    }
                    acknowledged.lock().unwrap().push(mark(writer, i));
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(2)).await;
    relay_a.kill();
    pg_a.kill();
    stop.store(true, Ordering::Relaxed);
    for writer in writers {
        tokio::time::timeout(WAIT, writer).await.unwrap().unwrap();
    }
    let acknowledged = acknowledged.lock().unwrap().clone();
    assert!(acknowledged.len() > 50, "{}", acknowledged.len());

    // By hand, as docs/exploitation/paire-de-noeuds.md says.
    let (covered, state) = Site::status(b);
    assert!(!covered);
    // The tap still takes the connection in place of the dead node.
    assert_eq!(state["relay"]["link"], "rejected", "{state}");
    ok(&site
        .program("pg_ctl")
        .args(["-D", &Site::data(b), "-w", "promote"])
        .output()
        .unwrap());
    let pool = Site::pool(b).await;
    // Promoted, it acknowledges nothing alone until told to.
    let waiting = {
        let pool = pool.clone();
        tokio::spawn(async move { write(&pool, mark(9, 1)).await })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!waiting.is_finished());
    ok(&Site::pair(b, &["solo"], "a\n"));
    assert!(tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap());

    let mut lost = 0;
    for mark in acknowledged
        .iter()
        .chain(&(1..=4).map(|i| mark(0, i)).collect::<Vec<_>>())
    {
        lost += u32::from(!chain_contains(&pool, mark).await);
    }
    assert_eq!(lost, 0, "lost out of {}", acknowledged.len());
    eprintln!(
        "{} records acknowledged before the loss, all on the other node",
        acknowledged.len()
    );
    // One chain, without a gap nor a fork.
    // No head was signed, which is a finding of its own.
    let report = ostena_core::audit::verify_online(&pool, ostena_audit::TrustedKeys::new(), None)
        .await
        .unwrap();
    assert_eq!(report.first_seq, Some(1));
    assert_eq!(report.last_seq, Some(report.records));
    assert!(report.records > acknowledged.len() as u64);
    assert_eq!(report.errors, 0, "{:?}", report.findings);
    pool.close().await;
    site.stop_postgresql(b, pg_b);
    drop(relay_b);
}

/// A stand-in for `systemd-creds`, which needs the machine of a service.
const SYSTEMD_CREDS: &str = "#!/bin/sh\n[ \"$1\" = encrypt ] && [ \"$3$4\" = -- ] || exit 2\n\
                             printf '%s|' \"$2\" && cat\n";

#[test]
#[allow(clippy::too_many_lines, reason = "one transfer, in order")]
fn the_shared_keys_reach_the_other_node_sealed() {
    let Some(bin) = postgresql() else { return };
    let site = Site::new(bin);
    let (a, b) = (&site.a, &site.b);
    let pins = [
        identity(&site.pki, a, "pair"),
        identity(&site.pki, b, "pair"),
    ];
    site.configure(a, "pair", b.port, &pins[1]);
    site.configure(b, "pair", a.port, &pins[0]);
    site.create_cluster(a);
    let _pg = site.start_postgresql(a);
    ok(&ostena(
        &["core", "db", "init", "--config", &a.config()],
        "",
        &[],
    ));
    ok(&ostena(
        &["core", "migrate", "--config", &a.config()],
        "",
        &[],
    ));
    for name in ["issuing", "grant", "audit", "server"] {
        std::fs::write(
            a.dir.join(format!("keys/{name}.key")),
            format!("the {name} key of a"),
        )
        .unwrap();
    }
    let tool = b.path("systemd-creds");
    std::fs::write(&tool, SYSTEMD_CREDS).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();

    let shown = |out: &str| {
        out.lines()
            .skip_while(|l| !l.starts_with("Empreinte"))
            .nth(1)
            .unwrap()
            .trim()
            .to_owned()
    };
    let (ephemeral, request) = (b.path("ephemeral.key"), b.path("request"));
    let envelope = a.path("envelope");
    let asked = shown(&ok(&Site::pair(
        b,
        &["keys", "request", "--key", &ephemeral, "--out", &request],
        "",
    )));
    assert_eq!(std::fs::metadata(&ephemeral).unwrap().mode() & 0o777, 0o600);

    let export = |fingerprint: &str| {
        ostena(
            &[
                "core",
                "pair",
                "keys",
                "export",
                "--request",
                &request,
                "--fingerprint",
                fingerprint,
                "--out",
                &envelope,
                "--config",
                &a.config(),
            ],
            "",
            &[("CREDENTIALS_DIRECTORY", &a.dir.join("keys"))],
        )
    };
    let contains = |needle: &'static [u8]| {
        ostena_core::testing::block_on(async {
            let pool = Site::pool(a).await;
            let found = chain_contains(&pool, needle).await;
            pool.close().await;
            found
        })
    };
    refused(&export(&"00".repeat(32)), "PAIR-E004");
    assert!(!Path::new(&envelope).exists());
    assert!(!contains(b"core.pair_keys_exported"));
    let out = ok(&export(&asked));
    assert!(contains(b"core.pair_keys_exported"));
    assert!(
        !out.contains("core.tls_private_key"),
        "the key of the machine stays: {out}"
    );
    let sealed = std::fs::read(&envelope).unwrap();
    assert!(!sealed.windows(5).any(|w| w == b"key o"), "in clear");
    refused(&export(&asked), "existe déjà");
    let sent = shown(&out);

    let credentials = b.path("keys");
    let import = |fingerprint: &str, more: &[&str]| {
        let mut args = vec![
            "keys",
            "import",
            "--envelope",
            &envelope,
            "--fingerprint",
            fingerprint,
            "--key",
            &ephemeral,
            "--credentials",
            &credentials,
            "--systemd-creds",
            &tool,
        ];
        args.extend(more);
        Site::pair(b, &args, "")
    };
    refused(&import(&asked, &[]), "PAIR-E004");
    // One key is there already: nothing is touched.
    let grant = b.dir.join("keys/grant.key.cred");
    std::fs::write(&grant, "former").unwrap();
    refused(&import(&sent, &[]), "--replace");
    assert_eq!(std::fs::read(&grant).unwrap(), b"former");
    // The tool fails: nothing is replaced, the ephemeral key stays.
    std::fs::write(&tool, "#!/bin/sh\ncat >/dev/null; exit 1\n").unwrap();
    refused(&import(&sent, &["--replace"]), "systemd-creds");
    assert_eq!(std::fs::read(&grant).unwrap(), b"former");
    assert!(Path::new(&ephemeral).exists());
    std::fs::write(&tool, SYSTEMD_CREDS).unwrap();

    ok(&import(&sent, &["--replace"]));
    let mut installed: Vec<_> = std::fs::read_dir(&credentials)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    installed.sort();
    assert_eq!(
        installed,
        ["audit.key.cred", "grant.key.cred", "issuing.key.cred"]
    );
    assert_eq!(
        std::fs::read_to_string(&grant).unwrap(),
        "--name=grant.key|the grant key of a"
    );
    assert_eq!(std::fs::metadata(&grant).unwrap().mode() & 0o777, 0o600);
    assert!(!Path::new(&ephemeral).exists(), "destroyed");
    refused(&import(&sent, &["--replace"]), "ephemeral.key");
}

/// The standby stayed away longer than the WAL kept for it.
#[test]
fn a_slot_that_lost_wal_is_made_again() {
    let Some(bin) = postgresql() else { return };
    let site = Site::new(bin);
    let a = &site.a;
    let pin = identity(&site.pki, &site.b, "pair");
    identity(&site.pki, a, "pair");
    site.configure(a, "pair", site.b.port, &pin);
    site.create_cluster(a);
    let _pg = site.start_postgresql(a);
    ok(&ostena(
        &["core", "db", "init", "--config", &a.config()],
        "",
        &[],
    ));
    let sql = |text: &str| {
        ok(&site
            .program("psql")
            .args(["-h", &a.path("pg"), "-U", "postgres", "-qAt", "-c", text])
            .output()
            .unwrap())
    };
    sql("ALTER SYSTEM SET max_slot_wal_keep_size = '16MB'");
    sql("SELECT pg_reload_conf()");
    sql("SELECT pg_create_physical_replication_slot('ostena_pair', true)");
    for i in 0..6 {
        sql(&format!("CREATE TABLE t{i} ()"));
        sql("SELECT pg_switch_wal()");
    }
    sql("CHECKPOINT");
    let (covered, state) = Site::status(a);
    assert!(
        !covered && state["database"]["slot_lost"] == true,
        "{state}"
    );
    let out = ok(&Site::pair(a, &["init"], ""));
    assert!(
        out.contains("emplacement de réplication ostena_pair créé"),
        "{out}"
    );
    // The bound chosen by the operator stays.
    assert!(!out.contains("max_slot_wal_keep_size"), "{out}");
    let (_, state) = Site::status(a);
    assert_eq!(state["database"]["slot_lost"], false, "{state}");
}
