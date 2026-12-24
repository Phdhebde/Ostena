//! The core and an agent paired with the vault (ADR-0038, sections 3 and
//! 4), with the real binary in the three roles: one vault, one core, one
//! agent, each with its own process, its own files and, for the first two,
//! its own database. Needs a PostgreSQL server (see
//! `ostena_core::testing`).

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions"
)]

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ostena_core::testing::block_on;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_crypto::pki::{encode_public_key, pem_certificate, pem_private_key};
use serde_json::Value;

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";
const WAIT: Duration = Duration::from_secs(30);

/// The files of the three machines, removed at the end.
struct Site {
    dir: PathBuf,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Process {
    child: Child,
    log: PathBuf,
}

impl Process {
    fn seen(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    #[track_caller]
    fn wait_for(&self, needle: &str) {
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

fn write_private(path: &Path, bytes: &[u8]) {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}

fn tcp_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

/// Free for both QUIC and its fallback on TCP.
fn tunnel_port() -> u16 {
    loop {
        let port = tcp_port();
        if UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

impl Site {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("ov-pairing-{}", std::process::id()));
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

    fn path(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }

    /// `ostena <args> --config <role>.toml`; `args` begins with the role.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ostena"));
        command
            .args(args)
            .arg("--config")
            .arg(self.dir.join(args[0]).join("ostena.toml"))
            .env("CREDENTIALS_DIRECTORY", self.dir.join("core/credentials"));
        command
    }

    /// Whether the command succeeded, its standard output and its error.
    fn run(&self, args: &[&str], input: &str) -> (bool, String, String) {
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
    fn ok(&self, args: &[&str], input: &str) -> String {
        let (done, stdout, stderr) = self.run(args, input);
        assert!(done, "{args:?}: {stdout}{stderr}");
        stdout
    }

    #[track_caller]
    fn refused(&self, args: &[&str], input: &str, code: &str) {
        let (done, stdout, stderr) = self.run(args, input);
        assert!(!done, "{args:?}: {stdout}");
        assert!(stderr.contains(code), "{args:?}: {code}: {stderr}");
    }

    fn start(&self, role: &str) -> Process {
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

    fn vault_config(&self, db: &ostena_vault::testing::TestDb, port: u16) {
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
    fn core_keys(&self) {
        let pki = TestPki::new("Ostena pairing").unwrap();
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
        let mut signing = vec![("server.key", pkcs8), ("issuing.key", pki.issuing_key)];
        for name in ["audit.key", "grant.key", "user_ca.key", "host_ca.key"] {
            let (key, pkcs8) = SigningKey::generate().unwrap();
            if name == "audit.key" {
                let public = encode_public_key(&key.verifying_key());
                std::fs::write(self.dir.join("core/audit.pub"), public).unwrap();
            }
            signing.push((name, pkcs8));
        }
        for (name, pkcs8) in signing {
            // SECRET-EXPOSURE: test only, the key files `ostena ca key new` writes.
            #[expect(clippy::disallowed_methods)]
            write_private(
                &credentials.join(name),
                pem_private_key(&pkcs8).expose_secret(),
            );
        }
    }

    /// The configurations of the core and of the agent, both with the vault
    /// at `vault`.
    fn bastion_config(&self, db: &ostena_core::testing::TestDb, vault: &str) {
        self.core_keys();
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
             grant_signing_key = {{ credential = \"grant.key\" }}\n\n\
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
             {connection}",
            p("core/root.pem"),
            p("core/server.pem"),
            p("core/issuing.pem"),
            p("core/transcripts"),
            p("core/vault"),
            database.port,
            database.name,
            database.user,
            database.migration_user,
        );
        write_private(&self.dir.join("core/ostena.toml"), core.as_bytes());
        let agent = format!(
            "mode = \"development\"\n\n[agent]\ngateway_group = \"{GROUP}\"\n\
             core_address = \"127.0.0.1:{tunnel}\"\nenrollment_address = \"127.0.0.1:{enrollment}\"\n\
             tls_certificate = \"{}\"\ntls_private_key = \"{}\"\ntls_core_ca = \"{}\"\n\
             replay_journal = \"{}\"\nshutdown_grace_secs = 2\ncontrol_endpoint = \"{}\"\n\n\
             [agent.vault]\n{vault}\n[[agent.infrastructure]]\nrole = \"vault\"\n\
             addresses = [\"127.0.0.1\"]\n",
            p("agent/agent.crt"),
            p("agent/agent.key"),
            p("agent/root.pem"),
            p("agent/replay.journal"),
            p("agent/run/agent.sock"),
        );
        write_private(&self.dir.join("agent/ostena.toml"), agent.as_bytes());
    }

    fn vault_status(&self) -> Option<Value> {
        let (done, stdout, _) = self.run(&["vault", "status", "--json"], "");
        done.then(|| serde_json::from_str(&stdout).unwrap())
    }

    /// The peers of the vault whose role is `role`.
    fn peers(&self, role: &str) -> Vec<Value> {
        let text = self.ok(&["vault", "peer", "list", "--json"], "");
        let all: Vec<Value> = serde_json::from_str(&text).unwrap();
        all.into_iter().filter(|p| p["role"] == role).collect()
    }

    /// A token for the core, or for the agent `agent`.
    fn token(&self, agent: Option<&str>) -> String {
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
fn word_after(text: &str, needle: &str) -> String {
    let at = text.find(needle).unwrap_or_else(|| panic!("{text}")) + needle.len();
    let word = text[at..].split_whitespace().next().unwrap();
    word.trim_matches(',').to_owned()
}

/// The ceremony of the vault: initialised, unsealed. Returns the shares.
fn open_the_vault(site: &Site) -> Vec<String> {
    let printed = site.ok(&["vault", "init"], "");
    let shares: Vec<String> = printed
        .lines()
        .filter_map(|l| l.strip_prefix("part ")?.split_once(" : "))
        .map(|(_, share)| share.to_owned())
        .collect();
    unseal(site, &shares);
    shares
}

fn unseal(site: &Site, shares: &[String]) {
    for share in &shares[..3] {
        site.ok(&["vault", "unseal", "--stdin"], share);
    }
    assert_eq!(site.vault_status().unwrap()["state"], "unsealed");
}

/// Enrols the agent with the core; returns its identifier.
fn enrol_with_the_core(site: &Site, core: &Process) -> String {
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

/// The core pairs, an administrator of the vault reads the fingerprint and
/// validates it. Returns the identifier of the core and the spent token.
fn pair_the_core(site: &Site) -> (String, String) {
    let pair = ["core", "vault", "pair", "--stdin"];
    // Refused before the vault is asked: not a token.
    site.refused(&pair, "ostena-vault-pair-v1.nothing", "VLT-E011");
    let token = site.token(None);
    let printed = site.ok(&pair, &token);
    let id = word_after(&printed, "ostena vault peer confirm ");
    let fingerprint = word_after(&printed, "--fingerprint ");
    // Already paired: the token would be spent for nothing.
    site.refused(&pair, &token, "VLT-E030");

    assert!(
        site.ok(&["core", "vault", "status"], "")
            .contains("à valider sur le coffre")
    );
    assert_eq!(site.peers("core")[0]["state"], "unconfirmed");
    let wrong = "0".repeat(64);
    let confirm = ["vault", "peer", "confirm", &id, "--fingerprint"];
    site.refused(&[&confirm[..], &[&wrong]].concat(), "", "VLT-E021");
    site.ok(&[&confirm[..], &[&fingerprint]].concat(), "");
    let status = site.ok(&["core", "vault", "status"], "");
    assert!(status.contains(&format!("{id}, validé")), "{status}");
    assert!(!status.contains("en a d'autres"), "{status}");
    assert_eq!(site.peers("core")[0]["state"], "active");
    (id, token)
}

/// The agent enrols with the vault; returns its spent token.
fn enrol_with_the_vault(site: &Site, agent: &str) -> String {
    let enroll = ["agent", "vault-enroll", "--stdin"];
    // Made for another agent: refused.
    let other = site.token(Some("99999999-9999-4999-8999-999999999999"));
    site.refused(&enroll, &other, "VLT-E011");
    let token = site.token(Some(agent));
    let printed = site.ok(&enroll, &token);
    let envelope = word_after(&printed, "clé d'enveloppe : ");
    let peers = site.peers("agent");
    let peer = peers.iter().find(|p| p["id"] == agent).unwrap();
    assert_eq!(peer["state"], "active");
    assert_eq!(peer["group"], GROUP);
    // The vault holds the key the agent printed, not one from the core.
    assert_eq!(peer["envelope_sha256"], envelope.as_str());
    site.refused(&enroll, &token, "existe déjà");
    // The spent token, with the identity set aside: refused by the vault.
    site.refused(
        &["agent", "vault-enroll", "--stdin", "--replace"],
        &token,
        "VLT-E011",
    );
    token
}

/// Exports the chain of `role` and verifies it with its public key.
fn verified_chain(site: &Site, role: &str, key: &str) -> String {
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

#[test]
fn a_core_and_an_agent_are_paired_with_the_vault_then_cut_off() {
    let name = "a_core_and_an_agent_are_paired_with_the_vault_then_cut_off";
    let Some(core_db) = block_on(ostena_core::testing::TestDb::create(name)) else {
        return;
    };
    let vault_db = block_on(ostena_vault::testing::TestDb::create(name)).unwrap();
    let site = Site::new();
    let port = tcp_port();
    site.vault_config(&vault_db, port);
    let vault = site.start("vault");
    let start = Instant::now();
    while site.vault_status().is_none() {
        assert!(start.elapsed() < WAIT, "{}", vault.seen());
        std::thread::sleep(Duration::from_millis(50));
    }
    let shares = open_the_vault(&site);
    let status = site.vault_status().unwrap();
    let authority = status["authority"].as_str().unwrap();
    let link = |fingerprint: &str| {
        format!("address = \"127.0.0.1:{port}\"\nauthority_fingerprint = \"{fingerprint}\"\n")
    };
    site.bastion_config(&core_db, &link(authority));
    site.ok(&["core", "migrate"], "");
    let core = site.start("core");
    core.wait_for("core.started");

    let (core_id, core_token) = pair_the_core(&site);
    let agent_id = enrol_with_the_core(&site, &core);
    let agent_token = enrol_with_the_vault(&site, &agent_id);

    // Another authority behind the address: nothing is said to it.
    let config = site.dir.join("agent/ostena.toml");
    let good = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, good.replace(authority, &"0a".repeat(32))).unwrap();
    let token = site.token(Some(&agent_id));
    let again = ["agent", "vault-enroll", "--stdin", "--replace"];
    site.refused(&again, &token, "VLT-E012");
    std::fs::write(&config, good).unwrap();

    // Sealed: nobody is served, and the tokens are gone with the seal.
    site.ok(&["vault", "seal"], "");
    site.refused(&["core", "vault", "status"], "", "VLT-E001");
    site.refused(&again, &token, "VLT-E001");
    unseal(&site, &shares);
    site.ok(&["core", "vault", "status"], "");

    // Revoked on the core, the agent is revoked on the vault by the core.
    site.ok(&["core", "agent", "revoke", &agent_id], "");
    let start = Instant::now();
    while site
        .peers("agent")
        .iter()
        .any(|p| p["id"] == agent_id.as_str() && p["state"] != "revoked")
    {
        assert!(start.elapsed() < 4 * WAIT, "{}", core.seen());
        std::thread::sleep(Duration::from_millis(500));
    }
    site.ok(&["vault", "peer", "revoke", &core_id], "");
    site.refused(&["core", "vault", "status"], "", "VLT-E002");

    let public = site.path("vault/vault.pub");
    std::fs::write(&public, site.ok(&["vault", "audit", "public-key"], "")).unwrap();
    let journal = verified_chain(&site, "vault", &public);
    for class in [
        "vault.authority_created",
        "vault.server_certified",
        "vault.peer_invited",
        "vault.peer_enrolled",
        "vault.peer_confirmed",
        "vault.peer_refused",
        "vault.peer_revoked",
    ] {
        assert!(journal.contains(class), "{class}");
    }
    let chain = verified_chain(&site, "core", &site.path("core/audit.pub"));
    assert!(chain.contains("core.vault_paired"));
    for text in [&vault.seen(), &core.seen(), &journal, &chain] {
        for token in [&core_token, &agent_token, &token] {
            let secret = token.rsplit('.').next().unwrap();
            assert!(!text.contains(secret), "a token in a log");
        }
    }
    drop((vault, core, site));
    block_on(vault_db.drop_database());
    block_on(core_db.drop_database());
}
