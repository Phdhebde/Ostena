//! The SSH sessions of an account at the vault (ADR-0038, section 11), with
//! the real binary as vault, core and agent, in front of a real OpenSSH
//! server: from an OpenSSH client and from the terminal of the portal,
//! directly then through the core. The target also holds the permanent key
//! of the agent: no session may use it.
//!
//! The scope control refuses the addresses of this host as targets, so the
//! targets are in a network namespace of their own: the test needs root,
//! `ip netns`, `ssh`, `sshd` and a PostgreSQL server (see
//! `ostena_core::testing`). It is skipped, and says so, without one of them.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers outside #[test] functions"
)]

mod vault_site;

use std::cell::Cell;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ostena_core::functions::Functions;
use ostena_core::inventory::{self, NewRule, RuleEffect, RuleSubject, RuleTarget};
use ostena_core::login;
use ostena_core::testing::block_on;
use ostena_core::web::session::new_cookie;
use ostena_crypto::p256::{SigningKey, VerifyingKey};
use ostena_crypto::pki::pkcs8_from_pem;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use ostena_frame::payload::{Opaque, TerminalSize};
use ostena_frame::{Decoded, Direction, Flags, Outgoing, Payload, Sender, decode_stream};
use ostena_ssh::cert::{self, Kind, Template};
use ostena_ssh::keys;
use ostena_tunnel::Uuid;
use ostena_ws::Opcode;
use sqlx::PgPool;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use vault_site::{
    Extra, GROUP, Namespace, Process, Site, WAIT, enrol_with_the_core, latency, open_the_vault,
    reconciled, reconciled_as, start_agent, tcp_port, unseal, word_after, write_private,
};

/// The name of the agents, in the host certificate.
const BASTION: &str = "bastion.lab";
/// Accesses asked for by each browser session.
const PER_COOKIE: usize = 10;
/// Sessions measured, for each client on each path.
const MEASURED: usize = 100;
/// Between two of them: the core lets an agent ask for ten a second.
const PACE: Duration = Duration::from_millis(110);
const CERTIFIED: &str = "vault_link.certificate_received";

// ------------------------------------------------------------ the targets

fn key_file(path: &Path) -> VerifyingKey {
    let generated = keys::generate("test").unwrap();
    // SECRET-EXPOSURE: throwaway key of the test.
    #[expect(clippy::disallowed_methods)]
    write_private(path, generated.private.expose_secret());
    let (key, _) = keys::decode(&generated.private).unwrap();
    key.verifying_key()
}

/// Two servers with the same trust, each with its own host key: the good
/// target at `.2` and the machine of an attacker at `.3`.
struct Targets {
    dir: PathBuf,
    good: VerifyingKey,
    evil: VerifyingKey,
}

impl Targets {
    fn new(dir: PathBuf) -> Self {
        std::fs::create_dir(&dir).unwrap();
        let good = key_file(&dir.join("0.key"));
        let evil = key_file(&dir.join("1.key"));
        Self { dir, good, evil }
    }

    /// Starts them, once `ca.pub` and `authorized` are there.
    fn start(&self, sshd: &Path, namespace: &mut Namespace) {
        let at = self.dir.display();
        for rank in 0..2 {
            let config = self.dir.join(format!("{rank}.conf"));
            let text = format!(
                "Port 22\nListenAddress {}.{}\nHostKey {at}/{rank}.key\nPidFile none\nUsePAM no\n\
                 StrictModes no\nLogLevel VERBOSE\nPermitRootLogin prohibit-password\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                 TrustedUserCAKeys {at}/ca.pub\nAuthorizedKeysFile {at}/authorized\n",
                namespace.net,
                rank + 2
            );
            std::fs::write(&config, text).unwrap();
            let log = std::fs::File::create(self.dir.join(format!("{rank}.log"))).unwrap();
            let child = namespace
                .command(sshd)
                .args(["-D", "-e", "-f"])
                .arg(&config)
                .stdout(Stdio::null())
                .stderr(log)
                .spawn()
                .unwrap();
            namespace.processes.push(child);
            let start = Instant::now();
            while !self.log(rank).contains("Server listening") {
                assert!(start.elapsed() < WAIT, "{}", self.log(rank));
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    fn log(&self, rank: usize) -> String {
        std::fs::read_to_string(self.dir.join(format!("{rank}.log"))).unwrap()
    }

    /// `(key id, serial)` of every login of the good target, which must all
    /// be with a certificate.
    fn certificates(&self) -> Vec<(String, String)> {
        let log = self.log(0);
        let accepted = log.lines().filter(|l| l.contains("Accepted publickey"));
        accepted
            .map(|line| {
                let (_, rest) = line.split_once("ECDSA-CERT").expect(line);
                let id = word_after(rest, " ID ");
                let serial = word_after(rest, "(serial ");
                (id, serial.trim_end_matches(')').to_owned())
            })
            .collect()
    }
}

// ------------------------------------------------------ the native client

/// What `ostena login` leaves on the workstation.
struct Workstation {
    dir: PathBuf,
    /// The certificate, as the login session names it.
    certificate: [u8; 32],
    port: u16,
}

impl Workstation {
    fn new(site: &Site, user: Uuid, login: Uuid, port: u16) -> Self {
        let dir = site.dir.join("workstation");
        std::fs::create_dir(&dir).unwrap();
        let authority = |name: &str| {
            let pem = std::fs::read(site.dir.join("core/credentials").join(name)).unwrap();
            SigningKey::from_pkcs8(&pkcs8_from_pem(&pem.into()).unwrap()).unwrap()
        };
        let now = ostena_grant::unix_now();
        let blob = cert::issue(
            &Template {
                kind: Kind::User,
                public: key_file(&dir.join("user")),
                serial: 1,
                key_id: login.to_string(),
                principals: vec![user.to_string()],
                valid_after: now - 60,
                valid_before: now + 3600,
                critical_options: vec![],
                extensions: vec![],
            },
            &authority("user_ca.key"),
        )
        .unwrap();
        let line = format!("{} {} user\n", cert::CERT_TYPE, STANDARD.encode(&blob));
        std::fs::write(dir.join("user-cert.pub"), line).unwrap();
        let certificate = ostena_crypto::sha256::digest(&blob);
        let hosts = keys::public_line(&authority("host_ca.key").verifying_key(), "hosts");
        std::fs::write(dir.join("known"), format!("@cert-authority * {hosts}\n")).unwrap();
        Self {
            dir,
            certificate,
            port,
        }
    }

    fn ssh(&self, command: &str) -> Output {
        let at = |name: &str| self.dir.join(name).display().to_string();
        Command::new("ssh")
            .args([
                "-F",
                "none",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
            ])
            .args([
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "IdentityAgent=none",
            ])
            .args(["-o", &format!("UserKnownHostsFile={}", at("known"))])
            .args([
                "-o",
                "GlobalKnownHostsFile=/dev/null",
                "-o",
                "ConnectTimeout=10",
            ])
            .args(["-o", &format!("HostKeyAlias={BASTION}")])
            .args(["-o", &format!("CertificateFile={}", at("user-cert.pub"))])
            .args(["-i", &at("user"), "-p", &self.port.to_string()])
            .args(["-l", "root@srv01", "127.0.0.1", command])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    #[track_caller]
    fn session(&self) {
        let out = self.ssh("echo native-$((40+2))");
        assert_eq!(out.stdout, b"native-42\n", "{out:?}");
    }

    /// Refused, and the user is told `code`.
    #[track_caller]
    fn refused(&self, code: &str) {
        let out = self.ssh("true");
        assert!(!out.status.success());
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains(code), "{code}: {said}");
    }
}

// ------------------------------------------------------------ the browser

/// The browser of alice, logged in to the portal. The core lets a browser
/// session ask for ten accesses in a row: there are several.
struct Browser {
    pki: TestPki,
    port: u16,
    cookies: Vec<String>,
    asked: Cell<usize>,
}

/// The terminal of one session.
struct Terminal {
    tls: TlsStream<TcpStream>,
    raw: Vec<u8>,
    frames: Vec<u8>,
    sender: Sender,
}

impl Browser {
    async fn send(&self, head: &str, body: &str) -> (TlsStream<TcpStream>, String, Vec<u8>) {
        let tcp = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let config = browser_client_config(Offer::X25519MlKem768, &self.pki.root_anchor()).unwrap();
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let connector = tokio_rustls::TlsConnector::from(config);
        let mut tls = connector.connect(name, tcp).await.unwrap();
        let origin = format!("127.0.0.1:{}", self.port);
        let request = format!(
            "{head}host: {origin}\r\norigin: https://{origin}\r\nsec-fetch-site: same-origin\r\n\
             cookie: __Host-ostena_session={}\r\n\
             content-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            self.cookies[self.asked.get() / PER_COOKIE],
            body.len()
        );
        tls.write_all(request.as_bytes()).await.unwrap();
        let mut read = Vec::new();
        loop {
            if let Some(at) = read.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8(read[..at].to_vec()).unwrap();
                return (tls, head, read.split_off(at + 4));
            }
            let n = tls.read_buf(&mut read).await.unwrap();
            assert!(n > 0, "{}", String::from_utf8_lossy(&read));
        }
    }

    /// The body of the answer to `POST path`.
    async fn post(&self, path: &str, body: &str) -> serde_json::Value {
        let head = format!("POST {path} HTTP/1.1\r\n");
        let (mut tls, head, mut read) = self.send(&head, body).await;
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "{head} {}",
            String::from_utf8_lossy(&read)
        );
        let length: usize = word_after(&head, "content-length: ").parse().unwrap();
        while read.len() < length {
            assert!(tls.read_buf(&mut read).await.unwrap() > 0);
        }
        serde_json::from_slice(&read).unwrap()
    }

    /// Opens a terminal, at the point where the target is to be joined.
    async fn terminal(&self) -> Terminal {
        let ask = r#"{"resource":"srv01","account":"root","protocol":"ssh"}"#;
        let grant = self.post("/api/v1/access", ask).await;
        let grant = grant["grant"].as_str().unwrap();
        let head = format!(
            "GET /api/v1/gateway HTTP/1.1\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
             sec-websocket-version: 13\r\nsec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             sec-websocket-protocol: ostena-frame.v1, ostena-grant.{grant}\r\n"
        );
        let (tls, head, raw) = self.send(&head, "").await;
        self.asked.set(self.asked.get() + 1);
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        let mut terminal = Terminal {
            tls,
            raw,
            frames: Vec::new(),
            sender: Sender::new(Direction::ToGateway),
        };
        let hello = Payload::Hello {
            versions: 0b11,
            capabilities: 0,
        };
        terminal.send(&hello).await;
        let (_, version, _) = terminal.next().await.unwrap();
        terminal.sender.set_version(u8::try_from(version).unwrap());
        let size = TerminalSize {
            cols: 100,
            rows: 30,
        };
        terminal.send(&Payload::TerminalSize(size)).await;
        terminal
    }

    /// A session with a command, then a clean end.
    async fn session(&self) {
        let mut terminal = self.terminal().await;
        let typed = Opaque::new(b"echo web-$((40+2)); exit\r");
        terminal.send(&Payload::TerminalInput(typed)).await;
        let mut seen = Vec::new();
        while let Some((_, _, data)) = terminal.next().await {
            seen.extend_from_slice(&data);
        }
        let text = String::from_utf8_lossy(&seen);
        assert!(text.contains("web-42"), "{text}");
    }
}

impl Terminal {
    async fn send(&mut self, payload: &Payload<'_>) {
        let frame = Outgoing::new(payload, Direction::ToGateway, 0, Flags::NONE).unwrap();
        let (mut frames, mut out) = (Vec::new(), Vec::new());
        self.sender.encode(&frame, &mut frames).unwrap();
        ostena_ws::client::encode(Opcode::Binary, true, &frames, [7, 1, 9, 3], &mut out);
        self.tls.write_all(&out).await.unwrap();
    }

    /// The type, the number and the data of the next frame, until the
    /// WebSocket closes.
    async fn next(&mut self) -> Option<(u8, u16, Vec<u8>)> {
        loop {
            if let Decoded::Frame(frame, used) =
                decode_stream(&self.frames, Direction::ToBrowser).unwrap()
            {
                let kind = frame.header.frame_type as u8;
                let (number, data) = match frame.payload {
                    Payload::HelloAck { version, .. } => (u16::from(version), Vec::new()),
                    Payload::Close { reason } => (reason, Vec::new()),
                    Payload::Error { code, .. } => (code, Vec::new()),
                    Payload::TerminalOutput(data) => (0, data.as_bytes().to_vec()),
                    _ => (0, Vec::new()),
                };
                self.frames.drain(..used);
                return Some((kind, number, data));
            }
            if let Some((used, frame)) = ostena_ws::client::decode(&self.raw) {
                let closed = frame.opcode == Opcode::Close as u8;
                self.frames.extend_from_slice(frame.payload);
                self.raw.drain(..used);
                if closed {
                    return None;
                }
                continue;
            }
            let read = self.tls.read_buf(&mut self.raw);
            let read = tokio::time::timeout(WAIT, read).await.expect("a frame");
            if read.unwrap_or(0) == 0 {
                return None;
            }
        }
    }
}

// ------------------------------------------------------------- the site

/// The group, the target, its account and the right of alice on it.
async fn inventory_of(pool: &PgPool, host: &str, key: &VerifyingKey) -> (Uuid, Uuid) {
    let resource = inventory::add_resource(pool, "srv01", host, 22, "lab", key)
        .await
        .unwrap();
    inventory::add_account(pool, "srv01", "root").await.unwrap();
    let user = inventory::add_user(pool, "alice", "Alice").await.unwrap();
    let rule = NewRule {
        subject: RuleSubject::User("alice"),
        target: RuleTarget::Account {
            resource: "srv01",
            account: "root",
        },
        protocols: vec![ostena_policy::Protocol::Ssh],
        effect: RuleEffect::Allow {
            functions: Functions::NONE,
            max_session_secs: 600,
            max_file_mib: None,
            emergency_secs: None,
        },
        valid_until: Some(ostena_grant::unix_now() + 86_400),
        schedule: None,
    };
    inventory::create_rule(pool, &rule).await.unwrap();
    (resource, user)
}

/// The browser sessions of alice on the portal, as its login leaves them.
async fn browser_of(pool: &PgPool, user: Uuid, pki: TestPki, port: u16) -> Browser {
    let now = ostena_grant::unix_now();
    let mut cookies = Vec::new();
    for _ in 0..=(2 * MEASURED + 4) / PER_COOKIE {
        let (cookie, digest) = new_cookie().unwrap();
        let session = login::new_session_id().unwrap();
        let mut tx = pool.begin().await.unwrap();
        login::open_web_session(&mut tx, session, user, now, now + 3600)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO web_session (login_session_id, cookie_sha256, source,
                                      authenticated_at, last_activity_at)
             VALUES ($1::text::uuid, $2, '127.0.0.1', $3, $3)",
        )
        .bind(session.to_string())
        .bind(digest.to_vec())
        .bind(i64::try_from(now).unwrap())
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        cookies.push(cookie.to_string());
    }
    Browser {
        pki,
        port,
        cookies,
        asked: Cell::new(0),
    }
}

fn ready(site: &Site) -> Process {
    start_agent(
        site,
        &[
            "agent.policy_applied",
            "agent.keyset_applied",
            "agent.ssh_identity_ready",
        ],
    )
}

#[test]
#[expect(clippy::too_many_lines, reason = "one scenario, on one site")]
fn ssh_sessions_open_with_a_certificate_of_the_vault_and_nothing_else() {
    let name = "ssh_sessions_open_with_a_certificate";
    let sshd = Path::new("/usr/sbin/sshd");
    if !sshd.exists() || Command::new("ssh").arg("-V").output().is_err() {
        eprintln!("test skipped: no OpenSSH client or server");
        return;
    }
    let Some(core_db) = block_on(ostena_core::testing::TestDb::create(name)) else {
        return;
    };
    let Some(mut namespace) = Namespace::new("10.214", 's') else {
        eprintln!("test skipped: no network namespace (root and `ip netns` needed)");
        block_on(core_db.drop_database());
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let vault_db = block_on(ostena_vault::testing::TestDb::create(name)).unwrap();
    let site = Site::new("ssh");
    let targets = Targets::new(site.dir.join("targets"));
    let host = format!("{}.2", namespace.net);

    // The vault, with limits above what is measured here.
    let port = tcp_port();
    site.vault_config(&vault_db, port);
    std::fs::OpenOptions::new()
        .append(true)
        .open(site.dir.join("vault/ostena.toml"))
        .unwrap()
        .write_all(b"\n[vault.limits]\nagent_per_minute = 1000\nagent_per_hour = 1000\ntotal_per_minute = 1000\n")
        .unwrap();
    let vault = site.start_the_vault();
    site.refused(&["vault", "ssh-ca"], "", "VLT-E001");
    let shares = open_the_vault(&site);
    let authority = site.ok(&["vault", "ssh-ca"], "");
    assert!(
        authority.starts_with("ecdsa-sha2-nistp256 AAAA"),
        "{authority}"
    );
    std::fs::write(targets.dir.join("ca.pub"), &authority).unwrap();
    let status = site.vault_status().unwrap();
    let known = status["authority"].as_str().unwrap();
    let known = format!("authority_fingerprint = \"{known}\"\n");
    let direct = format!("address = \"127.0.0.1:{port}\"\n{known}");

    // The core with its portal, the agent with its SSH server.
    let (web, native) = (tcp_port(), tcp_port());
    let extra = Extra {
        pki: Some(TestPki::new("Ostena SSH").unwrap()),
        core: format!(
            "\n[core.web]\nlisten = \"127.0.0.1:{web}\"\norigin = \"https://127.0.0.1:{web}\"\n"
        ),
        agent_vault: Some(direct.clone()),
        agent: format!(
            "\n[[agent.scope.allow]]\nnetworks = [\"10.214.0.0/16\"]\nports = [\"22\"]\n\n\
             [agent.ssh]\nlisten = [\"127.0.0.1:{native}\"]\n"
        ),
    };
    site.bastion_config(&core_db, &direct, &extra);
    site.ok(&["core", "migrate"], "");
    let core = site.start("core");
    core.wait_for("core.started");
    let pool = runtime.block_on(core_db.pool());
    let group = Some(Uuid::parse(GROUP).unwrap());
    runtime
        .block_on(inventory::create_group(
            &pool,
            group,
            "lab",
            &[BASTION.into()],
        ))
        .unwrap();
    let policy = site.path("core/policy.toml");
    let allowed = "[[allow]]\nnetworks = [\"10.214.0.0/16\"]\nports = [\"22\"]\n";
    std::fs::write(&policy, allowed).unwrap();
    site.ok(&["core", "group", "policy", "lab", &policy], "");
    let (resource, user) = runtime.block_on(inventory_of(&pool, &host, &targets.good));
    let source = |source: &str| {
        let place = ["core", "account", "source", "--resource", "srv01", "root"];
        site.ok(&[&place[..], &[source]].concat(), "");
    };
    source("vault");

    // Paired and enrolled; the account is declared, and has no secret.
    let printed = site.ok(&["core", "vault", "pair", "--stdin"], &site.token(None));
    let id = word_after(&printed, "ostena vault peer confirm ");
    let fingerprint = word_after(&printed, "--fingerprint ");
    let confirm = ["vault", "peer", "confirm", &id, "--fingerprint"];
    site.ok(&[&confirm[..], &[&fingerprint]].concat(), "");
    let agent_id = enrol_with_the_core(&site, &core);
    let token = site.token(Some(&agent_id));
    site.ok(&["agent", "vault-enroll", "--stdin"], &token);
    let pin = keys::fingerprint(&targets.good);
    let destination = format!("{host}:22,ssh-host-key={pin}");
    let resource = resource.to_string();
    let put = [
        "vault",
        "secret",
        "put",
        "--type",
        "ssh-certificate",
        "--resource",
        &resource,
        "--group",
        GROUP,
        "--account",
        "root",
        "--destination",
        &destination,
    ];
    site.ok(&put, "");

    let opened_login = login::new_session_id().unwrap();
    let native = Workstation::new(&site, user, opened_login, native);
    runtime.block_on(async {
        let mut tx = pool.begin().await.unwrap();
        let until = ostena_grant::unix_now() + 7200;
        login::open_session(&mut tx, opened_login, user, native.certificate, until)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    });
    let pki = extra.pki.unwrap();
    let browser = runtime.block_on(browser_of(&pool, user, pki, web));
    // Grants older than the opening of the vault, clocks aside, are refused.
    std::thread::sleep(Duration::from_secs(6));

    // The targets also hold the permanent key of the agent.
    let agent = ready(&site);
    let permanent = site.ok(
        &["agent", "ssh-key", "--line", "--from", "10.214.0.0/16"],
        "",
    );
    std::fs::write(targets.dir.join("authorized"), permanent).unwrap();
    targets.start(sshd, &mut namespace);

    // No address known of the agent: no certificate that would be of use
    // from anywhere.
    native.refused("VLT-E033");
    let from = format!("{}.1", namespace.net);
    site.ok(&["vault", "peer", "addresses", &agent_id, &from], "");

    // Directly, then through the core.
    let measure = |agent: &Process| {
        native.session();
        runtime.block_on(browser.session());
        let mark = agent.seen().len();
        for _ in 0..MEASURED {
            std::thread::sleep(PACE);
            native.session();
        }
        let (count, by_ssh) = latency(agent, CERTIFIED, mark);
        assert_eq!(count, MEASURED);
        let mark = agent.seen().len();
        for _ in 0..MEASURED {
            std::thread::sleep(PACE);
            runtime.block_on(browser.session());
        }
        let (count, by_web) = latency(agent, CERTIFIED, mark);
        assert_eq!(count, MEASURED);
        (by_ssh, by_web)
    };
    let directly = measure(&agent);
    agent.stop();
    let config = site.dir.join("agent/ostena.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    let relayed = text.replace(&direct, &format!("via = \"core\"\n{known}"));
    std::fs::write(&config, &relayed).unwrap();
    let agent = ready(&site);
    // Enrolled again, by the tunnel of the running agent; its addresses
    // stay.
    let token = site.token(Some(&agent_id));
    let pid = agent.child.id().to_string();
    let enroll = ["agent", "vault-enroll", "--stdin", "--replace", "--pid"];
    site.ok(&[&enroll[..], &[&pid]].concat(), &token);
    let through = measure(&agent);
    eprintln!("certificate asked by the agent, ms (p50, p99, max), {MEASURED} sessions each:");
    eprintln!(
        "  directly:         native {:.2?}, portal {:.2?}",
        directly.0, directly.1
    );
    eprintln!(
        "  through the core: native {:.2?}, portal {:.2?}",
        through.0, through.1
    );

    // What sshd wrote down is what the vault released, one for one.
    let opened = 4 * MEASURED + 4;
    let (exit, text) = reconciled(&site, "honest");
    // To look into: the session refused above, before the address.
    assert_eq!(exit, 2, "{text}");
    assert!(text.contains("Écarts : 0 ; à examiner : 1"), "{text}");
    assert!(text.contains("(VLT-E033)"), "{text}");
    let counted = format!("Libérations du coffre : {opened}, dont {opened} certificat(s) SSH");
    assert!(text.contains(&counted), "{text}");
    let (_, json) = reconciled_as(&site, "listed", &["--json"]);
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    let listed = json["certificates"].as_array().unwrap().iter();
    let mut listed: Vec<_> = listed
        .map(|c| {
            (
                c["id"].as_str().unwrap().to_owned(),
                c["serial"].to_string(),
            )
        })
        .collect();
    let mut seen = targets.certificates();
    listed.sort();
    seen.sort();
    assert_eq!(seen.len(), opened);
    assert_eq!(seen, listed);

    // Served by the permanent key again once the core says so, as before.
    source("local");
    native.session();
    assert_eq!(
        targets.log(0).matches("Accepted publickey").count(),
        opened + 1
    );
    source("vault");
    let connections = || targets.log(0).matches("Connection from").count();
    let before = connections();

    // Sealed: no session, the user is told why, and the target, which would
    // take the permanent key, is not even called.
    site.ok(&["vault", "seal"], "");
    native.refused("SSH-E025");
    native.refused("VLT-E001");
    runtime.block_on(async {
        let mut terminal = browser.terminal().await;
        while let Some((kind, _, _)) = terminal.next().await {
            assert_ne!(kind, 0x23, "no output");
        }
    });
    agent.wait_for("[VLT-E001] accès au secret impossible");
    assert_eq!(connections(), before);
    unseal(&site, &shares);
    let (exit, text) = reconciled(&site, "sealed");
    assert_eq!(exit, 2, "{text}");
    assert!(text.contains("session_without_release"), "{text}");

    // The core turns: it sends the agent to a machine of the attacker,
    // whose host key it pins.
    std::thread::sleep(Duration::from_secs(6));
    runtime.block_on(async {
        sqlx::query(
            "UPDATE resource SET host = $1, ssh_host_p256_public = $2 WHERE name = 'srv01'",
        )
        .bind(format!("{}.3", namespace.net))
        .bind(targets.evil.to_bytes().to_vec())
        .execute(&core_db.owner_pool().await)
        .await
        .unwrap();
    });
    native.refused("VLT-E008");
    assert!(!targets.log(1).contains("Connection from"));
    let (exit, text) = reconciled(&site, "attacked");
    assert_eq!(exit, 1, "{text}");
    assert!(text.contains("other_destination"), "{text}");

    // An agent without vault opens nothing either.
    agent.stop();
    let without = relayed.replace(&format!("[agent.vault]\nvia = \"core\"\n{known}"), "");
    assert_ne!(without, relayed);
    std::fs::write(&config, without).unwrap();
    let agent = ready(&site);
    native.refused("VLT-E012");
    assert_eq!(connections(), before);
    assert!(!targets.log(1).contains("Connection from"));

    runtime.block_on(pool.close());
    drop((agent, core, vault, site, namespace));
    block_on(vault_db.drop_database());
    block_on(core_db.drop_database());
}
