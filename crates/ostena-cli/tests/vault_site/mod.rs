//! One vault, one core and one agent with the real binary: each has its own
//! process, its own files and, for the first two, its own database. Needs a
//! PostgreSQL server (see `ostena_core::testing`).

#![allow(dead_code, reason = "each test uses a part of it")]

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ostena_crypto::hybrid::{key_file, signature as hybrid};
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_crypto::pki::{encode_public_key, pem_certificate, pem_private_key};
use serde_json::Value;

pub(crate) const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";
pub(crate) const WAIT: Duration = Duration::from_secs(30);

/// What a test adds to the configurations.
#[derive(Default)]
pub(crate) struct Extra {
    /// The PKI of the bastion; a new one otherwise.
    pub(crate) pki: Option<TestPki>,
    /// Sections added to the one of the core.
    pub(crate) core: String,
    /// `[agent.vault]`, when it is not the one of the core.
    pub(crate) agent_vault: Option<String>,
    /// Sections added to the one of the agent.
    pub(crate) agent: String,
}

/// The files of the three machines, removed at the end.
pub(crate) struct Site {
    pub(crate) dir: PathBuf,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub(crate) struct Process {
    pub(crate) child: Child,
    log: PathBuf,
}

impl Process {
    /// Stops it as the service manager does: its connections are closed.
    pub(crate) fn stop(mut self) {
        let pid = self.child.id().to_string();
        let sent = Command::new("kill").args(["-TERM", &pid]).status();
        assert!(sent.unwrap().success());
        assert!(self.child.wait().unwrap().success(), "{}", self.seen());
    }

    pub(crate) fn seen(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    #[track_caller]
    pub(crate) fn wait_for(&self, needle: &str) {
        let start = Instant::now();
        while !self.seen().contains(needle) {
            assert!(
                start.elapsed() < WAIT,
                "« {needle} » attendu ; journal :\n{}",
                self.seen()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

pub(crate) fn tcp_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

/// Free for both QUIC and its fallback on TCP.
pub(crate) fn tunnel_port() -> u16 {
    loop {
        let port = tcp_port();
        if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

impl Site {
    pub(crate) fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ov-{name}-{}", std::process::id()));
        for name in [
            "",
            "vault",
            "vault/state",
            "core",
            "core/credentials",
            "core/transcripts",
            "core/vault",
            "agent",
        ] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(dir.join(name))
                .unwrap();
        }
        Self { dir }
    }

    pub(crate) fn path(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }

    /// `ostena <args> --config <role>.toml`; `args` begins with the role.
    pub(crate) fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ostena"));
        command
            .args(args)
            .arg("--config")
            .arg(self.dir.join(args[0]).join("ostena.toml"))
            .env("CREDENTIALS_DIRECTORY", self.dir.join("core/credentials"));
        command
    }

    /// Whether the command succeeded, its standard output and its error.
    pub(crate) fn run(&self, args: &[&str], input: &str) -> (bool, String, String) {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(format!("{input}\n").as_bytes());
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    }

    #[track_caller]
    pub(crate) fn ok(&self, args: &[&str], input: &str) -> String {
        let (done, stdout, stderr) = self.run(args, input);
        assert!(done, "{args:?}: {stdout}{stderr}");
        stdout
    }

    #[track_caller]
    pub(crate) fn refused(&self, args: &[&str], input: &str, code: &str) {
        let (done, stdout, stderr) = self.run(args, input);
        assert!(!done, "{args:?}: {stdout}");
        assert!(stderr.contains(code), "{args:?}: {code}: {stderr}");
    }

    pub(crate) fn start(&self, role: &str) -> Process {
        let log = self.dir.join(role).join("service.log");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        let child = self
            .command(&[role, "run"])
            .stdout(file.try_clone().unwrap())
            .stderr(file)
            .spawn()
            .unwrap();
        Process { child, log }
    }

    pub(crate) fn vault_config(&self, db: &ostena_vault::testing::TestDb, port: u16) {
        let database = &db.config;
        let place = match &database.tcp {
            None => format!("socket_dir = \"{}\"\n", database.socket_dir.display()),
            Some(tcp) => {
                let file = tcp.password_file.as_ref().map_or(String::new(), |f| {
                    format!(", password_file = \"{}\"", f.display())
                });
                format!("tcp = {{ host = {:?}{file} }}\n", tcp.host)
            }
        };
        let text = format!(
            "mode = \"development\"\n\n[vault]\nlisten = \"127.0.0.1:{port}\"\n\
             state_dir = \"{}\"\ncontrol_socket = \"{}\"\n\n[vault.database]\nname = {:?}\n\
             user = {:?}\nmigration_user = {:?}\nport = {}\n{place}",
            self.path("vault/state"),
            self.path("vault/run/control.sock"),
            database.name,
            database.user,
            database.migration_user,
            database.port,
        );
        write_private(&self.dir.join("vault/ostena.toml"), text.as_bytes());
    }

    /// Certificates and keys of the core, in `core/`; the root in `agent/`.
    pub(crate) fn core_keys(&self, pki: &TestPki) {
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let server = pki
            .root
            .sign_server(&key.verifying_key(), &["127.0.0.1"], valid())
            .unwrap();
        let root = pem_certificate(pki.root_anchor().certificate());
        for (name, pem) in [
            ("core/root.pem", &root),
            ("agent/root.pem", &root),
            ("core/server.pem", &pem_certificate(&server)),
            (
                "core/issuing.pem",
                &pem_certificate(&pki.issuing_certificate),
            ),
        ] {
            std::fs::write(self.dir.join(name), pem).unwrap();
        }
        let credentials = self.dir.join("core/credentials");
        for name in ["mac.key", "recording.key", "totp.key"] {
            let bytes: [u8; 32] = ostena_crypto::rand::array().unwrap();
            write_private(&credentials.join(name), &bytes);
        }
        let mut signing = vec![("server.key", pkcs8)];
        for name in ["audit.key", "grant.key", "user_ca.key", "host_ca.key"] {
            let (key, pkcs8) = SigningKey::generate().unwrap();
            if name == "audit.key" {
                let public = encode_public_key(&key.verifying_key());
                std::fs::write(self.dir.join("core/audit.pub"), public).unwrap();
            }
            signing.push((name, pkcs8));
        }
        // The grants in double signature: the vault then refuses the others.
        let (_, hybrid) = hybrid::SigningKey::generate().unwrap();
        // SECRET-EXPOSURE: test only, as below.
        #[expect(clippy::disallowed_methods)]
        write_private(
            &credentials.join("grant-hybrid.key"),
            key_file::encode_private(&hybrid).expose_secret(),
        );
        let issuing = ("issuing.key", &pki.issuing_key);
        let all = signing.iter().map(|(name, pkcs8)| (*name, pkcs8));
        for (name, pkcs8) in all.chain([issuing]) {
            // SECRET-EXPOSURE: test only, the key files `ostena ca key new` writes.
            #[expect(clippy::disallowed_methods)]
            write_private(
                &credentials.join(name),
                pem_private_key(pkcs8).expose_secret(),
            );
        }
    }

    /// Starts the vault and waits for its control plane.
    pub(crate) fn start_the_vault(&self) -> Process {
        let vault = self.start("vault");
        let start = Instant::now();
        while self.vault_status().is_none() {
            assert!(start.elapsed() < WAIT, "{}", vault.seen());
            std::thread::sleep(Duration::from_millis(50));
        }
        vault
    }

    /// The configurations of the core and of the agent, both with the vault
    /// at `vault` (unless `extra` has another one for the agent).
    pub(crate) fn bastion_config(
        &self,
        db: &ostena_core::testing::TestDb,
        vault: &str,
        extra: &Extra,
    ) {
        let own;
        let pki = if let Some(pki) = &extra.pki {
            pki
        } else {
            own = TestPki::new("Ostena pairing").unwrap();
            &own
        };
        self.core_keys(pki);
        let (tunnel, enrollment, login) = (tunnel_port(), tunnel_port(), tcp_port());
        let p = |name: &str| self.path(name);
        let database = &db.config;
        let connection = match &database.tcp {
            None => format!("socket_dir = \"{}\"\n", database.socket_dir.display()),
            Some(tcp) => {
                let mut text = format!("[core.database.tcp]\nhost = \"{}\"\n", tcp.host);
                if let Some(file) = &tcp.password_file {
                    writeln!(text, "password_file = \"{}\"", file.display()).unwrap();
                }
                text
            }
        };
        let core = format!(
            "mode = \"development\"\n\n[core]\ntunnel_listen = \"127.0.0.1:{tunnel}\"\n\
             enrollment_listen = \"127.0.0.1:{enrollment}\"\ntls_root_ca = \"{}\"\n\
             tls_certificate = \"{}\"\ntls_private_key = {{ credential = \"server.key\" }}\n\
             issuing_certificate = \"{}\"\nissuing_private_key = {{ credential = \"issuing.key\" }}\n\
             grant_signing_key = {{ credential = \"grant.key\" }}\n\
             grant_hybrid_key = {{ credential = \"grant-hybrid.key\" }}\n\n\
             [core.ssh]\nuser_ca_key = {{ credential = \"user_ca.key\" }}\n\
             host_ca_key = {{ credential = \"host_ca.key\" }}\n\
             command_mac_key = {{ credential = \"mac.key\" }}\n\
             recording_key = {{ credential = \"recording.key\" }}\n\
             transcripts_dir = \"{}\"\n\n\
             [core.login]\nlisten = \"127.0.0.1:{login}\"\n\
             totp_key = {{ credential = \"totp.key\" }}\nssh_hosts = [\"bastion.lab\"]\n\n\
             [core.audit]\nsigning_key = {{ credential = \"audit.key\" }}\nhead_interval_secs = 1\n\
             heartbeat_secs = 60\nworm = \"disabled\"\n\n\
             [core.vault]\n{vault}state_dir = \"{}\"\n\n\
             [core.database]\nport = {}\nname = \"{}\"\nuser = \"{}\"\nmigration_user = \"{}\"\n\
             {connection}{}",
            p("core/root.pem"),
            p("core/server.pem"),
            p("core/issuing.pem"),
            p("core/transcripts"),
            p("core/vault"),
            database.port,
            database.name,
            database.user,
            database.migration_user,
            extra.core,
        );
        write_private(&self.dir.join("core/ostena.toml"), core.as_bytes());
        let agent = format!(
            "mode = \"development\"\n\n[agent]\ngateway_group = \"{GROUP}\"\n\
             core_address = \"127.0.0.1:{tunnel}\"\nenrollment_address = \"127.0.0.1:{enrollment}\"\n\
             tls_certificate = \"{}\"\ntls_private_key = \"{}\"\ntls_core_ca = \"{}\"\n\
             replay_journal = \"{}\"\nshutdown_grace_secs = 2\ncontrol_endpoint = \"{}\"\n\n\
             [agent.vault]\n{}\n[[agent.infrastructure]]\nrole = \"vault\"\n\
             addresses = [\"127.0.0.1\"]\n{}",
            p("agent/agent.crt"),
            p("agent/agent.key"),
            p("agent/root.pem"),
            p("agent/replay.journal"),
            p("agent/run/agent.sock"),
            extra.agent_vault.as_deref().unwrap_or(vault),
            extra.agent,
        );
        write_private(&self.dir.join("agent/ostena.toml"), agent.as_bytes());
    }

    pub(crate) fn vault_status(&self) -> Option<Value> {
        let (done, stdout, _) = self.run(&["vault", "status", "--json"], "");
        done.then(|| serde_json::from_str(&stdout).unwrap())
    }

    /// The peers of the vault whose role is `role`.
    pub(crate) fn peers(&self, role: &str) -> Vec<Value> {
        let text = self.ok(&["vault", "peer", "list", "--json"], "");
        let all: Vec<Value> = serde_json::from_str(&text).unwrap();
        all.into_iter().filter(|p| p["role"] == role).collect()
    }

    /// A token for the core, or for the agent `agent`.
    pub(crate) fn token(&self, agent: Option<&str>) -> String {
        let mut args = vec!["vault", "peer", "token", "--role"];
        match agent {
            None => args.push("core"),
            Some(id) => args.extend(["agent", "--agent", id, "--group", GROUP]),
        }
        let token = self.ok(&args, "").trim().to_owned();
        assert!(token.starts_with("ostena-vault-pair-v1."), "{token}");
        token
    }
}

/// The value after the last space of the line that contains `needle`.
pub(crate) fn word_after(text: &str, needle: &str) -> String {
    let at = text.find(needle).unwrap_or_else(|| panic!("{text}")) + needle.len();
    let word = text[at..].split_whitespace().next().unwrap();
    word.trim_matches(',').to_owned()
}

/// The ceremony of the vault: initialised, unsealed. Returns the shares.
pub(crate) fn open_the_vault(site: &Site) -> Vec<String> {
    let printed = site.ok(&["vault", "init"], "");
    let shares: Vec<String> = printed
        .lines()
        .filter_map(|l| l.strip_prefix("part ")?.split_once(" : "))
        .map(|(_, share)| share.to_owned())
        .collect();
    unseal(site, &shares);
    shares
}

pub(crate) fn unseal(site: &Site, shares: &[String]) {
    for share in &shares[..3] {
        site.ok(&["vault", "unseal", "--stdin"], share);
    }
    assert_eq!(site.vault_status().unwrap()["state"], "unsealed");
}

/// Enrols the agent with the core; returns its identifier.
pub(crate) fn enrol_with_the_core(site: &Site, core: &Process) -> String {
    let file = site.path("agent/token");
    site.ok(
        &["core", "agent", "token", "--group", GROUP, "--out", &file],
        "",
    );
    core.wait_for("enroll.listener_opened");
    site.ok(
        &["agent", "enroll", "--timeout", "10", "--token-file", &file],
        "",
    );
    let list = site.ok(&["core", "agent", "list"], "");
    let row = list.lines().nth(1).expect("une ligne par agent");
    row.split('\t').next().unwrap().to_owned()
}

/// Exports the chain of `role` and verifies it with its public key.
pub(crate) fn verified_chain(site: &Site, role: &str, key: &str) -> String {
    let out = site.path(&format!("{role}/export.ndjson"));
    site.ok(&[role, "audit", "export", "--out", &out], "");
    let verify = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(["audit", "verify", "--key", key, &out])
        .output()
        .unwrap();
    assert_eq!(
        verify.status.code(),
        Some(0),
        "{}{}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
    String::from_utf8_lossy(&std::fs::read(&out).unwrap()).into_owned()
}

/// The cookies of `count` sessions of `user` on the portal, as its login
/// leaves them.
pub(crate) async fn portal_logins(
    pool: &ostena_core::db::Pool,
    user: ostena_tunnel::Uuid,
    count: usize,
) -> Vec<String> {
    let now = ostena_grant::unix_now();
    let mut cookies = Vec::new();
    for _ in 0..count {
        let (cookie, digest) = ostena_core::web::session::new_cookie().unwrap();
        let session = ostena_core::login::new_session_id().unwrap();
        let mut tx = pool.begin().await.unwrap();
        ostena_core::login::open_web_session(&mut tx, session, user, now, now + 3600)
            .await
            .unwrap();
        ostena_core::testing::add_browser_cookie(
            &mut tx,
            &session.to_string(),
            digest.as_ref(),
            now,
        )
        .await;
        tx.commit().await.unwrap();
        cookies.push(cookie.to_string());
    }
    cookies
}

/// Starts the agent and waits for the events `ready`.
pub(crate) fn start_agent(site: &Site, ready: &[&str]) -> Process {
    // A new journal: the events awaited are those of this start.
    let _ = std::fs::remove_file(site.dir.join("agent/service.log"));
    let agent = site.start("agent");
    for event in ready {
        agent.wait_for(event);
    }
    agent
}

/// p50, p99 and maximum of `duration_us` of the lines `event` of `agent`
/// since `from` bytes of its journal, in milliseconds, and their number.
pub(crate) fn latency(agent: &Process, event: &str, from: usize) -> (usize, [f64; 3]) {
    let mut all: Vec<f64> = agent.seen()[from..]
        .lines()
        .filter(|l| l.contains(event))
        .map(|l| {
            let line: Value = serde_json::from_str(l).unwrap();
            line["fields"]["duration_us"].as_f64().unwrap() / 1000.0
        })
        .collect();
    all.sort_by(f64::total_cmp);
    let at = |percent: usize| all[(all.len() * percent).div_ceil(100).max(1) - 1];
    (all.len(), [at(50), at(99), at(100)])
}

/// The exit code and the text of `ostena audit reconcile`.
pub(crate) fn reconciled(site: &Site, name: &str) -> (i32, String) {
    reconciled_as(site, name, &[])
}

/// The same, with more options.
pub(crate) fn reconciled_as(site: &Site, name: &str, options: &[&str]) -> (i32, String) {
    // The heads that cover the last records.
    std::thread::sleep(Duration::from_secs(2));
    let mut paths = Vec::new();
    for role in ["core", "vault"] {
        let out = site.path(&format!("{role}/{name}.audit"));
        let names = format!("{out}.names");
        let export = [role, "audit", "export", "--out", &out, "--names", &names];
        site.ok(&export, "");
        paths.push(out);
    }
    let key = site.path("vault/vault.pub");
    std::fs::write(&key, site.ok(&["vault", "audit", "public-key"], "")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(["audit", "reconcile", &paths[0], &paths[1]])
        .args(["--core-key", &site.path("core/audit.pub")])
        .args(["--vault-key", &key])
        .args(["--core-names", &format!("{}.names", paths[0])])
        .args(["--vault-names", &format!("{}.names", paths[1])])
        .args(options)
        .output()
        .unwrap();
    let text = [out.stdout, out.stderr].concat();
    (out.status.code().unwrap(), String::from_utf8(text).unwrap())
}

/// A network namespace with one interface, joined to this host: the scope
/// control refuses the addresses of the host itself as targets.
pub(crate) struct Namespace {
    pub(crate) name: String,
    /// The three first bytes of its network: this host is `.1`, the
    /// namespace `.2` and `.3`.
    pub(crate) net: String,
    /// What runs in it, killed at the end.
    pub(crate) processes: Vec<Child>,
}

fn ip(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl Namespace {
    /// `None` without root or `ip netns`. `prefix`: two bytes, and one
    /// letter of its own for each test.
    pub(crate) fn new(prefix: &str, letter: char) -> Option<Self> {
        let pid = std::process::id();
        let name = format!("ov{letter}{pid}");
        if !ip(&["netns", "add", &name]) {
            return None;
        }
        let this = Self {
            net: format!("{prefix}.{}", pid % 250),
            name,
            processes: Vec::new(),
        };
        let (here, there) = (format!("o{letter}h{pid}"), format!("o{letter}t{pid}"));
        let (one, two) = (format!("{}.1/24", this.net), format!("{}.2/24", this.net));
        let three = format!("{}.3/24", this.net);
        let link = ["link", "add", &here, "type", "veth", "peer", "name", &there];
        let done = ip(&[&link[..], &["netns", &this.name]].concat())
            && ip(&["addr", "add", &one, "dev", &here])
            && ip(&["link", "set", &here, "up"])
            && ip(&["-n", &this.name, "addr", "add", &two, "dev", &there])
            && ip(&["-n", &this.name, "addr", "add", &three, "dev", &there])
            && ip(&["-n", &this.name, "link", "set", &there, "up"]);
        done.then_some(this)
    }

    /// `program` in the namespace, to complete and to spawn.
    pub(crate) fn command(&self, program: &Path) -> Command {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", &self.name]).arg(program);
        command
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        for child in &mut self.processes {
            let _ = child.kill();
            let _ = child.wait();
        }
        ip(&["netns", "del", &self.name]);
    }
}
