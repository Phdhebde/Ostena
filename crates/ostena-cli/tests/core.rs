//! The M1 demonstration of the core base (ADR-0011), with the real binary
//! on both ends: the agent enrols with the core, which restarts without
//! losing it; once revoked, the agent is cut off and stays refused after
//! another restart. Needs a PostgreSQL server (see `ostena_core::testing`).

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions"
)]

use std::io::{BufRead, Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ostena_audit::{ExportReader, Frame, Record};
use ostena_common::config::Mode;
use ostena_common::secret::SecretBytes;
use ostena_core::testing::{TestDb, block_on};
use ostena_crypto::hybrid::{key_file, signature as hybrid};
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_crypto::pki::{pem_certificate, pem_private_key};
use ostena_crypto::totp::{TotpAlgorithm, TotpSecret, step_at};

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";
const WAIT: Duration = Duration::from_secs(20);

/// A port free over TCP and over UDP: the tunnel listens on both. Below the
/// ephemeral range, so that no outgoing connection and no port asked with 0
/// takes it before the process under test, and never twice.
fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let rank = std::process::id()
            .wrapping_mul(97)
            .wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let port = 20_000 + u16::try_from(rank % 12_000).unwrap();
        let address = (Ipv4Addr::LOCALHOST, port);
        if TcpListener::bind(address).is_ok() && UdpSocket::bind(address).is_ok() {
            return port;
        }
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

/// A process whose standard output is read line by line in a thread.
struct Process {
    child: Child,
    lines: mpsc::Receiver<String>,
    seen: String,
}

impl Process {
    fn spawn(args: &[&str], config: &Path) -> Self {
        let credentials = config.parent().unwrap().join("credentials");
        let mut child = Command::new(env!("CARGO_BIN_EXE_ostena"))
            .args(args)
            .arg("--config")
            .arg(config)
            .env("CREDENTIALS_DIRECTORY", credentials)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines,
            seen: String::new(),
        }
    }

    /// Waits for a line containing `needle`; returns it.
    fn wait_for(&mut self, needle: &str) -> String {
        let deadline = Instant::now() + WAIT;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    self.seen.push_str(&line);
                    self.seen.push('\n');
                    if line.contains(needle) {
                        return line;
                    }
                }
                Err(_) => break,
            }
        }
        panic!("« {needle} » attendu ; journal :\n{}", self.seen);
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Sends SIGTERM (what systemd does) and waits for a clean exit.
    fn terminate(&mut self) {
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status} ; journal :\n{}", self.seen);
                return;
            }
            assert!(Instant::now() < deadline, "pas d'arrêt après SIGTERM");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Runs a one-shot command; returns its standard output, or panics with
/// its standard error.
fn command(args: &[&str], config: &Path) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(args)
        .arg("--config")
        .arg(config)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?} : {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Runs `args` with `config` and its credentials, and checks that it fails
/// with `code`, on standard output (the log) or standard error.
fn refused(lab: &Lab, args: &[&str], config: &Path, code: &str) {
    let out = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(args)
        .arg("--config")
        .arg(config)
        .env("CREDENTIALS_DIRECTORY", lab.dir.join("credentials"))
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{args:?} : {text}");
    assert!(text.contains(code), "{args:?} : {code} attendu : {text}");
}

struct Lab {
    dir: PathBuf,
    core_config: PathBuf,
    /// The same configuration in production mode, when the database is
    /// reached as in production (socket, peer): the single test account
    /// plays both login roles, which production refuses (`CORE-E014`).
    production_config: Option<PathBuf>,
    /// Whether the host allows write-once files: the production
    /// configuration requires them, so without them the service refuses to
    /// start (`REC-E006`) before it reads the database.
    worm_available: bool,
    agent_config: PathBuf,
    login_port: u16,
    /// Ports of the metrics of the core, then of the agent.
    metrics: [u16; 2],
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The keys of the core besides TLS, as credentials in `dir/credentials`:
/// the head signing key of the audit chain (its public key in
/// `dir/audit.pub`, for the auditor), the grant signing key and the two SSH
/// authorities (what `ostena ca key new` writes), and the command and
/// recording keys (what `ostena ca key new-mac` writes).
fn write_service_keys(dir: &Path) {
    let mac = ostena_crypto::rand::array::<32>().unwrap();
    write_private(&dir.join("credentials").join("mac.key"), &mac);
    let recording = ostena_crypto::rand::array::<32>().unwrap();
    write_private(&dir.join("credentials").join("recording.key"), &recording);
    // SECRET-EXPOSURE: test only, the key files `ostena ca key new` writes.
    #[expect(clippy::disallowed_methods)]
    let write = |name: &str, key: &SecretBytes| {
        write_private(&dir.join("credentials").join(name), key.expose_secret());
    };
    // The heads in double signature (ADR-0044); the other tests of the
    // service keep a P-256 key.
    let (audit, encoded) = hybrid::SigningKey::generate().unwrap();
    std::fs::write(
        dir.join("audit.pub"),
        key_file::encode_public(audit.verifying_key()),
    )
    .unwrap();
    write("audit.key", &key_file::encode_private(&encoded));
    for name in ["grant.key", "user_ca.key", "host_ca.key"] {
        let (_, pkcs8) = SigningKey::generate().unwrap();
        write(name, &pem_private_key(&pkcs8));
    }
}

/// Creates `dir`, the directory of the agent, and the transcript directory
/// private (CFG-P016), as an installation does: absent, the directories
/// above it would be checked, and the system temporary directory is
/// writable by all.
fn create_dirs(dir: &Path) {
    std::fs::create_dir_all(dir.join("agent")).unwrap();
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir.join("transcripts")).unwrap();
}

/// The PKI after a ceremony, the core configuration on `db`, and an agent
/// configuration pointing at it.
#[expect(
    clippy::too_many_lines,
    reason = "the files of one lab, written in order"
)]
fn lab(db: &TestDb) -> Lab {
    let dir = std::env::temp_dir().join(format!("ostena-core-demo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    create_dirs(&dir);
    let pki = TestPki::new("Ostena demo").unwrap();
    let (server_key, server_pkcs8) = SigningKey::generate().unwrap();
    let server = pki
        .root
        .sign_server(&server_key.verifying_key(), &["127.0.0.1"], valid())
        .unwrap();
    let root_pem = pem_certificate(pki.root_anchor().certificate());
    std::fs::write(dir.join("root.pem"), &root_pem).unwrap();
    std::fs::write(dir.join("agent/root.pem"), &root_pem).unwrap();
    std::fs::write(dir.join("server.pem"), pem_certificate(&server)).unwrap();
    std::fs::write(
        dir.join("issuing.pem"),
        pem_certificate(&pki.issuing_certificate),
    )
    .unwrap();
    // The keys as systemd hands them over (LoadCredentialEncrypted=): files
    // in $CREDENTIALS_DIRECTORY, which the core is started with.
    std::fs::create_dir_all(dir.join("credentials")).unwrap();
    // SECRET-EXPOSURE: test only, the key files `ostena ca key new` writes.
    #[expect(clippy::disallowed_methods)]
    write_private(
        &dir.join("credentials/server.key"),
        pem_private_key(&server_pkcs8).expose_secret(),
    );
    // SECRET-EXPOSURE: test only, the key files `ostena ca key new` writes.
    #[expect(clippy::disallowed_methods)]
    write_private(
        &dir.join("credentials/issuing.key"),
        pem_private_key(&pki.issuing_key).expose_secret(),
    );
    write_service_keys(&dir);
    // The key of the TOTP secrets: 32 random bytes.
    let totp_key: [u8; 32] = ostena_crypto::rand::array().unwrap();
    write_private(&dir.join("credentials/totp.key"), &totp_key);

    let (tunnel, enrollment, login_port) = (free_port(), free_port(), free_port());
    let (core_metrics, agent_metrics) = (free_port(), free_port());
    let p = |name: &str| dir.join(name).display().to_string();
    let database = &db.config;
    let connection = match &database.tcp {
        None => format!("socket_dir = \"{}\"\n", database.socket_dir.display()),
        Some(tcp) => format!(
            "[core.database.tcp]\nhost = \"{}\"\n{}",
            tcp.host,
            tcp.password_file
                .as_ref()
                .map(|f| format!("password_file = \"{}\"\n", f.display()))
                .unwrap_or_default()
        ),
    };
    // One test account plays the service and the migrations: development
    // mode, which tolerates it (ADR-0011); production is checked to refuse
    // it.
    let core_config = dir.join("core.toml");
    let text = format!(
        "[core]\ntunnel_listen = \"127.0.0.1:{tunnel}\"\n\
             enrollment_listen = \"127.0.0.1:{enrollment}\"\ntls_root_ca = \"{}\"\n\
             tls_certificate = \"{}\"\ntls_private_key = {{ credential = \"server.key\" }}\n\
             issuing_certificate = \"{}\"\nissuing_private_key = {{ credential = \"issuing.key\" }}\n\
             grant_signing_key = {{ credential = \"grant.key\" }}\n\n\
             [core.ssh]\nuser_ca_key = {{ credential = \"user_ca.key\" }}\n\
             host_ca_key = {{ credential = \"host_ca.key\" }}\n\
             command_mac_key = {{ credential = \"mac.key\" }}\n\
             recording_key = {{ credential = \"recording.key\" }}\n\
             transcripts_dir = \"{}\"\n\n\
             [core.login]\nlisten = \"127.0.0.1:{login_port}\"\n\
             totp_key = {{ credential = \"totp.key\" }}\nssh_hosts = [\"bastion.lab\"]\n\n\
             [core.audit]\nsigning_key = {{ credential = \"audit.key\" }}\nhead_interval_secs = 1\n\
             heartbeat_secs = 60\n\n\
             [core.retention]\nrecordings_days = 180\naudit_days = 365\nsessions_days = 365\naccounts_days = 365\n\n\
             [core.database]\nport = {}\nname = \"{}\"\nuser = \"{}\"\nmigration_user = \"{}\"\n\
             {connection}",
        p("root.pem"),
        p("server.pem"),
        p("issuing.pem"),
        p("transcripts"),
        database.port,
        database.name,
        database.user,
        database.migration_user,
    );
    // Development: write-once files only where the host allows them (CI
    // runners do not have CAP_LINUX_IMMUTABLE), logged as CFG-P024.
    let worm_available = ostena_platform::worm::probe(&dir).is_ok();
    let worm = if worm_available {
        "required"
    } else {
        "disabled"
    };
    let development = text.replace(
        "heartbeat_secs = 60\n",
        &format!("heartbeat_secs = 60\nworm = \"{worm}\"\n"),
    );
    std::fs::write(
        &core_config,
        format!(
            "mode = \"development\"\n\n[metrics]\nlisten = \"127.0.0.1:{core_metrics}\"\n\n{development}"
        ),
    )
    .unwrap();
    let production_config = (db.mode == Mode::Production).then(|| {
        let path = dir.join("core-production.toml");
        std::fs::write(&path, format!("mode = \"production\"\n\n{text}")).unwrap();
        path
    });
    let agent_config = dir.join("agent/ostena.toml");
    std::fs::write(
        &agent_config,
        format!(
            "mode = \"development\"\n\n[metrics]\nlisten = \"127.0.0.1:{agent_metrics}\"\n\n\
             [agent]\ngateway_group = \"{GROUP}\"\n\
             core_address = \"127.0.0.1:{tunnel}\"\nenrollment_address = \"127.0.0.1:{enrollment}\"\n\
             tls_certificate = \"{}\"\ntls_private_key = \"{}\"\ntls_core_ca = \"{}\"\n\
             replay_journal = \"{}\"\nshutdown_grace_secs = 2\ncontrol_endpoint = \"{}\"\n",
            p("agent/agent.crt"),
            p("agent/agent.key"),
            p("agent/root.pem"),
            p("agent/replay.journal"),
            p("agent/run/agent.sock"),
        ),
    )
    .unwrap();
    Lab {
        dir,
        core_config,
        production_config,
        worm_available,
        agent_config,
        login_port,
        metrics: [core_metrics, agent_metrics],
    }
}

/// No retention period chosen: refused in production (ADR-0033).
fn refused_without_retention(lab: &Lab, production: &Path) {
    let unset = lab.dir.join("core-production-no-retention.toml");
    let text = std::fs::read_to_string(production).unwrap().replace(
        "[core.retention]\nrecordings_days = 180\naudit_days = 365\nsessions_days = 365\naccounts_days = 365\n",
        "",
    );
    assert!(!text.contains("[core.retention]"));
    std::fs::write(&unset, text).unwrap();
    refused(lab, &["core", "run"], &unset, "CFG-P034");
}

/// Litigation holds (ADR-0033): none yet; an unknown session is refused,
/// and so is a hold without a real reason.
fn check_holds(lab: &Lab) {
    let holds = command(&["core", "retention", "hold", "list"], &lab.core_config);
    assert_eq!(holds.trim(), "session\tdepuis\tpar\tmotif");
    let unknown = "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e";
    for (reason, code) in [("plainte n° 2026-114", "CORE-E009"), ("court", "CORE-E012")] {
        refused(
            lab,
            &[
                "core",
                "retention",
                "hold",
                "add",
                unknown,
                "--reason",
                reason,
            ],
            &lab.core_config,
            code,
        );
    }
}

#[test]
fn the_agent_enrols_survives_core_restarts_and_is_cut_off_once_revoked() {
    let Some(db) = block_on(TestDb::create(
        "the_agent_enrols_survives_core_restarts_and_is_cut_off_once_revoked",
    )) else {
        return;
    };
    let lab = lab(&db);
    // The core never migrates (ADR-0011): refused until `core migrate`.
    refused(&lab, &["core", "run"], &lab.core_config, "CORE-E005");
    // One account for the service and the migrations: refused in
    // production, before anything is created (ADR-0011).
    if let Some(production) = &lab.production_config {
        let superuser = db.config.user.as_str();
        refused(
            &lab,
            &["core", "db", "init", "--superuser", superuser],
            production,
            "CORE-E014",
        );
    }
    // TestDb set up the roles and the database as `core db init` does:
    // nothing left to do.
    let init = command(
        &["core", "db", "init", "--superuser", &db.config.user],
        &lab.core_config,
    );
    assert!(init.contains("rien à faire"), "{init}");
    let migrated = command(&["core", "migrate"], &lab.core_config);
    assert!(migrated.contains("appliquées"), "{migrated}");
    let again = command(&["core", "migrate"], &lab.core_config);
    assert!(!again.contains("appliquées"), "{again}");
    command(&["core", "migrate", "--check"], &lab.core_config);
    // Migrated, the service and the administration commands still refuse
    // these roles in production; development tolerates them, logged.
    if let Some(production) = &lab.production_config {
        let code = if lab.worm_available {
            "CORE-E014"
        } else {
            "REC-E006"
        };
        refused(&lab, &["core", "run"], production, code);
        refused(&lab, &["core", "user", "list"], production, "CORE-E014");
        refused_without_retention(&lab, production);
    }
    let mut core = Process::spawn(&["core", "run"], &lab.core_config);
    core.wait_for("core.started");
    check_holds(&lab);

    // Enrolment with a token issued by the administration command.
    let token = lab.dir.join("token");
    command(
        &[
            "core",
            "agent",
            "token",
            "--group",
            GROUP,
            "--out",
            token.to_str().unwrap(),
        ],
        &lab.core_config,
    );
    core.wait_for("enroll.listener_opened");
    let out = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(["agent", "enroll", "--timeout", "5", "--config"])
        .arg(&lab.agent_config)
        .arg("--token-file")
        .arg(&token)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    core.wait_for("enroll.accepted");

    let mut agent = Process::spawn(&["agent", "run"], &lab.agent_config);
    agent.wait_for("agent.core_connected");
    core.wait_for("tunnel.agent_connected");
    let list = command(&["core", "agent", "list"], &lab.core_config);
    let row = list.lines().nth(1).expect("une ligne par agent");
    let fields: Vec<&str> = row.split('\t').collect();
    assert_eq!(fields[1], GROUP, "{list}");
    assert_eq!((fields[3], fields[4]), ("1", "-"), "{list}");
    let agent_id = fields[0].to_owned();

    inventory_is_administered(&lab, &mut agent);
    login_and_logout(&lab, &mut core);
    metrics_name_nobody(&lab);

    // The core restarts: the agent comes back without enrolling again.
    core.stop();
    agent.wait_for("agent.core_disconnected");
    let mut core = Process::spawn(&["core", "run"], &lab.core_config);
    core.wait_for("core.started");
    agent.wait_for("agent.core_connected");
    core.wait_for("tunnel.agent_connected");

    // Revocation: the running core closes the tunnel at once.
    command(&["core", "agent", "revoke", &agent_id], &lab.core_config);
    core.wait_for("agent.revocation_applied");
    let cut = agent.wait_for("agent.core_disconnected");
    assert!(cut.contains("TUN-E005"), "{cut}");

    // And after another restart, the agent stays refused.
    core.stop();
    let mut core = Process::spawn(&["core", "run"], &lab.core_config);
    core.wait_for("core.started");
    let refused = agent.wait_for("TUN-E005");
    assert!(!refused.contains("agent.core_connected"), "{refused}");
    let list = command(&["core", "agent", "list"], &lab.core_config);
    assert!(!list.lines().nth(1).unwrap().ends_with("\t-"), "{list}");
    agent.stop();

    audit_chain_is_exported_and_verified(&lab, &db, &mut core);

    core.stop();
    drop(lab);
    block_on(db.drop_database());
}

/// The metrics of both roles (ADR-0051), after a login and a refusal.
fn metrics_name_nobody(lab: &Lab) {
    let read = |port: u16| {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        for name in ["alice", "root", "srv-", "bastion", "127.0.0.1", GROUP] {
            assert!(!text.contains(name), "{name} in {text}");
        }
        text
    };
    let [core, agent] = lab.metrics.map(read);
    for line in [
        "ostena_core_active 1",
        "ostena_database_up 1",
        "ostena_agents_connected 1",
        "ostena_agents_enrolled 1",
        "ostena_sessions_open{protocol=\"rdp\"} 0",
        "ostena_audit_protective_failures_total 0",
        "ostena_log_events_total{event=\"core.started\",level=\"info\"} 1",
        "ostena_audit_events_total{event=\"core.started\"} 1",
    ] {
        assert!(core.lines().any(|l| l == line), "{line} in {core}");
    }
    for line in [
        "ostena_core_link_up 1",
        "ostena_sessions_open{protocol=\"ssh\"} 0",
        "ostena_log_events_total{event=\"agent.started\",level=\"info\"} 1",
    ] {
        assert!(agent.lines().any(|l| l == line), "{line} in {agent}");
    }
}

/// The minimal inventory with the administration commands (ADR-0014): the
/// policy of the group reaches the connected agent at once; the dry run
/// says whether an access would be granted.
#[expect(clippy::too_many_lines, reason = "one scenario of commands")]
fn inventory_is_administered(lab: &Lab, agent: &mut Process) {
    let config = &lab.core_config;
    let group = command(
        &[
            "core",
            "group",
            "add",
            "lab",
            "--id",
            GROUP,
            "--host-name",
            "bastion.lab",
        ],
        config,
    );
    assert_eq!(group.trim(), GROUP);
    let policy = lab.dir.join("lab-policy.toml");
    std::fs::write(
        &policy,
        "[[allow]]\nnetworks = [\"10.20.0.0/16\"]\nports = [\"22\"]\n",
    )
    .unwrap();
    let version = command(
        &["core", "group", "policy", "lab", policy.to_str().unwrap()],
        config,
    );
    assert!(version.contains("version"), "{version}");
    agent.wait_for("agent.policy_applied");
    command(
        &[
            "core",
            "user",
            "add",
            "alice",
            "--display-name",
            "Alice Martin",
        ],
        config,
    );
    let host_key = lab.dir.join("ssh_host_ecdsa_key.pub");
    let (target, _) = SigningKey::generate().unwrap();
    std::fs::write(
        &host_key,
        ostena_ssh::keys::public_line(&target.verifying_key(), "root@srv-lab01"),
    )
    .unwrap();
    command(
        &[
            "core",
            "resource",
            "add",
            "srv-lab01",
            "--host",
            "10.20.0.5",
            "--group",
            "lab",
            "--host-key",
            host_key.to_str().unwrap(),
        ],
        config,
    );
    command(
        &["core", "account", "add", "--resource", "srv-lab01", "root"],
        config,
    );
    // A Windows target without SSH, served by RDP (ADR-0019).
    command(
        &[
            "core",
            "resource",
            "add",
            "win-lab01",
            "--host",
            "10.20.0.9",
            "--group",
            "lab",
            "--rdp-port",
            "3389",
            "--rdp-name",
            "win-lab01.corp.example",
        ],
        config,
    );
    // Its farm (ADR-0042).
    let farm = |args: &[&str]| {
        let mut all = vec!["core", "resource", "farm"];
        all.extend_from_slice(args);
        command(&all, config)
    };
    farm(&["add", "win-lab01", "RDSH1.corp.example"]);
    let pin = "ab".repeat(32);
    farm(&[
        "add",
        "win-lab01",
        "rdsh1.corp.example",
        "--certificate-sha256",
        &pin,
        "--replace",
    ]);
    farm(&["add", "win-lab01", "rdsh2.corp.example"]);
    farm(&["load-balance-info", "win-lab01", "tsv://x.1.Admins"]);
    let listed = farm(&["list"]);
    assert!(
        listed.contains(&format!(
            "win-lab01\trdsh1.corp.example\t3389\t{pin}\ttsv://x.1.Admins\n\
             win-lab01\trdsh2.corp.example\t3389\tpki\ttsv://x.1.Admins"
        )),
        "{listed}"
    );
    farm(&["remove", "win-lab01", "rdsh1.corp.example"]);
    let last = farm(&["remove", "win-lab01", "rdsh2.corp.example"]);
    assert!(last.contains("plus de ferme"), "{last}");
    assert!(!farm(&["list", "win-lab01"]).contains("rdsh"));
    // A web application without SSH nor RDP (ADR-0030).
    command(
        &[
            "core",
            "resource",
            "add",
            "bmc-lab01",
            "--host",
            "bmc-lab01.corp.example",
            "--port",
            "443",
            "--group",
            "lab",
            "--web-origin",
            "https://bmc-lab01.corp.example",
            "--web-spki-sha256",
            &"ab".repeat(32),
            "--web-path",
            "/ui",
            "--web-tls12",
        ],
        config,
    );
    command(
        &[
            "core",
            "resource",
            "add",
            "kvm-lab01",
            "--host",
            "10.20.0.40",
            "--group",
            "lab",
            "--vnc-port",
            "5900",
            "--vnc-security",
            "legacy",
            "--vnc-legacy",
            "plain",
            "--vnc-legacy",
            "ard",
            "--vnc-credentials",
            "account",
        ],
        config,
    );
    let right = command(
        &[
            "core",
            "right",
            "grant",
            "--user",
            "alice",
            "--resource",
            "srv-lab01",
            "--account",
            "root",
            "--days",
            "30",
            "--max-session-mins",
            "30",
        ],
        config,
    );
    let check = command(
        &[
            "core",
            "access",
            "check",
            "--user",
            "alice",
            "--resource",
            "srv-lab01",
            "--account",
            "root",
        ],
        config,
    );
    assert!(check.starts_with("autorisé"), "{check}");
    assert!(check.contains(right.trim()), "{check}");
    assert!(check.contains("1800 s"), "{check}");
    command(&["core", "right", "revoke", right.trim()], config);
    let refused = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args([
            "core",
            "access",
            "check",
            "--user",
            "alice",
            "--resource",
            "srv-lab01",
        ])
        .args(["--account", "root", "--config"])
        .arg(config)
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("ACC-E006"));
    let resources = command(&["core", "resource", "list"], config);
    assert!(
        resources.contains("srv-lab01\t10.20.0.5:22\tlab\toui\t-\t-\t-\troot"),
        "{resources}"
    );
    assert!(
        resources.contains(
            "win-lab01\t10.20.0.9:22\tlab\tnon\twin-lab01.corp.example:3389 restricted_admin\t-\t-\t-"
        ),
        "{resources}"
    );
    assert!(
        resources.contains(
            "bmc-lab01\tbmc-lab01.corp.example:443\tlab\tnon\t-\t-\t\
             https://bmc-lab01.corp.example proxy épinglé tls1.2\t-"
        ),
        "{resources}"
    );
    assert!(
        resources.contains(
            "kvm-lab01\t10.20.0.40:22\tlab\tnon\t-\t-:5900 legacy ard,plain account\t-\t-"
        ),
        "{resources}"
    );
    let reason = "demande d'effacement n° 2026-031";
    let erase = ["core", "user", "erase", "alice", "--reason", reason];
    let (ok, shown, err) = run_with_input(&erase, Some(config), "");
    assert!(
        !ok && format!("{shown}{err}").contains("CORE-E012"),
        "{shown}{err}"
    );
    command(&["core", "user", "disable", "alice"], config);
    let users = command(&["core", "user", "list"], config);
    assert!(users.contains("alice\tAlice Martin\tdisabled"), "{users}");
    // The keyed hash of the reason needs the credential of the core.
    let (ok, shown, err) = run_with_input(&erase, Some(config), "");
    assert!(ok, "{err}");
    assert!(shown.contains("alice effacé"), "{shown}");
    let users = command(&["core", "user", "list"], config);
    assert!(!users.contains("Alice Martin"), "{users}");
}

/// Runs `args` with `CREDENTIALS_DIRECTORY` and `input` on its standard
/// input; returns (success, stdout, stderr).
fn run_with_input(args: &[&str], config: Option<&Path>, input: &str) -> (bool, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ostena"));
    command.args(args);
    if let Some(config) = config {
        command.arg("--config").arg(config).env(
            "CREDENTIALS_DIRECTORY",
            config.parent().unwrap().join("credentials"),
        );
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// RFC 4648 base32 without padding, as shown by `totp-enroll`.
fn base32_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("base32 : {c}"),
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).unwrap());
        }
    }
    out
}

/// `ostena login` against the running core (ADR-0010, step 1): the
/// administrator sets the password and enrols the TOTP of bob, who logs in
/// with the real client and logs out.
fn login_and_logout(lab: &Lab, core: &mut Process) {
    // The login listener is bound before `core.started`.
    let config = &lab.core_config;
    command(
        &["core", "user", "add", "bob", "--display-name", "Bob Durand"],
        config,
    );
    let password = "un mot de passe assez long";
    let (ok, _, err) = run_with_input(
        &["core", "user", "set-password", "bob", "--stdin"],
        Some(config),
        &format!("{password}\n"),
    );
    assert!(ok, "{err}");
    let (ok, shown, err) =
        run_with_input(&["core", "user", "totp-enroll", "bob"], Some(config), "");
    assert!(ok, "{err}");
    assert!(shown.contains("otpauth://totp/"), "{shown}");
    let base32 = shown
        .lines()
        .find_map(|l| l.trim().strip_prefix("clé : "))
        .expect("clé affichée");
    let secret = TotpSecret::from_bytes(
        TotpAlgorithm::Sha1,
        SecretBytes::from(base32_decode(base32)),
    )
    .unwrap();
    let otp = |step: u64| {
        // SECRET-EXPOSURE: test only, the code an authenticator shows.
        #[expect(clippy::disallowed_methods)]
        let shown = secret.code(step).expose_secret().to_owned();
        shown
    };
    let step = step_at(ostena_grant::unix_now());
    let (ok, _, err) = run_with_input(
        &["core", "user", "totp-enroll", "bob", "--confirm", "--stdin"],
        Some(config),
        &format!("{}\n", otp(step)),
    );
    assert!(ok, "{err}");
    let users = command(&["core", "user", "list"], config);
    assert!(
        users.contains("bob\tBob Durand\tactive\toui\toui\t-"),
        "{users}"
    );

    // The client: password and code on standard input.
    let dir = lab.dir.join("bob");
    let core_address = format!("127.0.0.1:{}", lab.login_port);
    let root = lab.dir.join("root.pem");
    let login = |otp: String| {
        run_with_input(
            &[
                "login",
                "--core",
                &core_address,
                "--root",
                root.to_str().unwrap(),
                "--user",
                "bob",
                "--dir",
                dir.to_str().unwrap(),
                "--stdin",
            ],
            None,
            &format!("{password}\n{otp}\n"),
        )
    };
    // The confirmed code is spent.
    let (ok, _, err) = login(otp(step));
    assert!(!ok && err.contains("AUTH-E001"), "{err}");
    let (ok, out, err) = login(otp(step + 1));
    assert!(ok, "{err}");
    assert!(out.contains("Connecté : session"), "{out}");
    for name in [
        "id_ecdsa",
        "id_ecdsa-cert.pub",
        "known_hosts",
        "ssh_config",
        "root.pem",
    ] {
        assert!(dir.join(name).exists(), "{name}");
    }
    core.wait_for("login.succeeded");

    let (ok, out, err) = run_with_input(&["logout", "--dir", dir.to_str().unwrap()], None, "");
    assert!(ok, "{err}");
    assert!(out.contains("fermée"), "{out}");
    assert!(!dir.join("id_ecdsa").exists());
    core.wait_for("login_session.revoked");
}

/// `ostena audit verify <export> --key audit.pub`: exit code and report.
fn verify(lab: &Lab, export: &Path) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(["audit", "verify"])
        .arg(export)
        .arg("--key")
        .arg(lab.dir.join("audit.pub"))
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// A young chain is in its first epoch (ADR-0034), with none to export.
fn first_epoch_is_current(lab: &Lab) {
    let epochs = command(&["core", "audit", "epoch", "list"], &lab.core_config);
    assert!(
        epochs.starts_with("époque 1\ten cours\tdepuis le n° 1"),
        "{epochs}"
    );
    let none = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(["core", "audit", "export", "--epoch", "1", "--out"])
        .arg(lab.dir.join("epoch-1.ostaud"))
        .arg("--config")
        .arg(&lab.core_config)
        .output()
        .unwrap();
    assert!(
        !none.status.success(),
        "the current epoch was exported as closed"
    );
    assert!(!lab.dir.join("epoch-1.ostaud").exists());
}

/// An export and its directory of names (ADR-0036), read offline.
fn the_names_are_apart(lab: &Lab) {
    let (out, names) = (lab.dir.join("named.ostaud"), lab.dir.join("named.names"));
    let (o, n) = (out.to_str().unwrap(), names.to_str().unwrap());
    let said = command(
        &["core", "audit", "export", "--out", o, "--names", n],
        &lab.core_config,
    );
    assert!(said.contains("à détruire en premier"), "{said}");
    let read = |more: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ostena"))
            .args(["audit", "read", o])
            .args(more)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    // Alice was erased, bob is still there.
    let created = |more: &[&str]| -> Vec<String> {
        let text = read(more);
        let lines = text.lines().filter(|l| l.contains("user.created"));
        lines.map(str::to_owned).collect()
    };
    let hidden = created(&[]);
    assert!(hidden.len() >= 2, "{hidden:?}");
    assert!(
        hidden.iter().all(|l| l.contains("  name=ref:")),
        "{hidden:?}"
    );
    let opened = created(&["--names", n]);
    assert!(opened[0].contains("  name=ref:"), "{opened:?}");
    assert!(
        opened.iter().any(|l| l.contains("  name=\"bob\"")),
        "{opened:?}"
    );
    let directory = std::fs::read_to_string(&names).unwrap().to_lowercase();
    assert!(directory.contains(" bob\n") && !directory.contains("alice"));
    assert!(created(&["--names", n, "--json"])[0].starts_with('{'));
    assert_eq!(verify(lab, &out).0 & 1, 0, "the names change nothing");
}

/// The audit chain of the demonstration: exported, then verified offline
/// with the public key only; a graceful stop ends it with `core.stopped`
/// and a last head; an edit by the database owner is found.
fn audit_chain_is_exported_and_verified(lab: &Lab, db: &TestDb, core: &mut Process) {
    let mut attempt = 0;
    let deadline = Instant::now() + WAIT;
    let report = loop {
        attempt += 1;
        let export = lab.dir.join(format!("audit-{attempt}.ostaud"));
        let out = command(
            &["core", "audit", "export", "--out", export.to_str().unwrap()],
            &lab.core_config,
        );
        assert!(out.contains("enregistrements"), "{out}");
        let (exit, report) = verify(lab, &export);
        if exit == 0 || Instant::now() > deadline {
            assert_eq!(exit, 0, "{report}");
            break report;
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    assert!(report.contains("Résultat : chaîne intacte"), "{report}");
    let again = lab.dir.join("audit-1.ostaud");
    the_names_are_apart(lab);
    let refused = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(["core", "audit", "export", "--out", again.to_str().unwrap()])
        .arg("--config")
        .arg(&lab.core_config)
        .output()
        .unwrap();
    assert!(!refused.status.success(), "an export was overwritten");
    let head = command(&["core", "audit", "head"], &lab.core_config);
    assert!(head.starts_with("ostena-audit-head-v2:"), "{head}");
    first_epoch_is_current(lab);
    let online = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(["core", "audit", "verify", "--key"])
        .arg(lab.dir.join("audit.pub"))
        .arg("--config")
        .arg(&lab.core_config)
        .output()
        .unwrap();
    assert!(
        matches!(online.status.code(), Some(0 | 2)),
        "{}",
        String::from_utf8_lossy(&online.stdout)
    );

    // SIGTERM: the core writes core.stopped, then signs a last head over it.
    core.terminate();
    let stopped = lab.dir.join("audit-stopped.ostaud");
    command(
        &[
            "core",
            "audit",
            "export",
            "--out",
            stopped.to_str().unwrap(),
        ],
        &lab.core_config,
    );
    let (exit, report) = verify(lab, &stopped);
    assert_eq!(exit, 0, "{report}");
    let frames: Vec<Frame> = ExportReader::new(std::fs::File::open(&stopped).unwrap())
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let last = frames
        .iter()
        .rposition(|f| matches!(f, Frame::Record(_)))
        .unwrap();
    let Frame::Record(body) = &frames[last] else {
        unreachable!()
    };
    let record = Record::decode(body).unwrap();
    assert_eq!(record.event, "core.stopped");
    assert!(
        matches!(&frames[last + 1], Frame::Head(h) if h.record_seq() == record.seq),
        "{:?}",
        &frames[last + 1..]
    );

    // The owner of the database edits a record behind the triggers: the
    // next export does not verify.
    block_on(db.execute(
        "ALTER TABLE audit_record DISABLE TRIGGER USER;
         UPDATE audit_record SET body = overlay(body placing '\\xffff'::bytea from 60 for 2)
             WHERE seq = 2;
         ALTER TABLE audit_record ENABLE TRIGGER USER;",
    ));
    let tampered = lab.dir.join("audit-tampered.ostaud");
    command(
        &[
            "core",
            "audit",
            "export",
            "--out",
            tampered.to_str().unwrap(),
        ],
        &lab.core_config,
    );
    let (exit, report) = verify(lab, &tampered);
    assert_eq!(exit, 1, "{report}");
    assert!(report.contains("AUD-E007"), "{report}");
}
