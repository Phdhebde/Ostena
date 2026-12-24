//! The password of a VNC session comes from the vault (ADR-0038, sections 5,
//! 6 and 10), with the real binary as vault, core and agent, directly then
//! through the core. The test plays the portal (the grant, issued with the
//! key of the core), the workstation (a VeNCrypt client that presents the
//! grant to the agent) and the target, which writes down what it is sent.
//!
//! The scope control refuses the addresses of this host as targets, so the
//! targets are in a network namespace of their own: the test needs root and
//! `ip netns`, and a PostgreSQL server (see `ostena_core::testing`). It is
//! skipped, and says so, without one of them.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers outside #[test] functions"
)]

mod vault_site;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ostena_common::api::portal::{ResourceVnc, VncCredentials, VncSecurity};
use ostena_common::api::web::AccessChannel;
use ostena_common::secret::SecretString;
use ostena_core::access::{self, WebRequest};
use ostena_core::functions::Functions;
use ostena_core::grant_keys::GrantAuthority;
use ostena_core::inventory::{
    self, Admin, NewRule, NewTarget, RuleEffect, RuleSubject, RuleTarget, VncSettings,
};
use ostena_core::policy::Policies;
use ostena_core::testing::block_on;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_crypto::pki::{pem_certificate, pem_private_key, pkcs8_from_pem};
use ostena_crypto::tls::target::TargetTrust;
use ostena_crypto::tls::vnc_listener::vnc_listener_config;
use ostena_crypto::tls::{self, Identity};
use ostena_grant::Issuer;
use ostena_rfb::handshake::{Credentials, HandshakeConfig, Legacy, handshake};
use ostena_rfb::{Limits, RfbError};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::ServerName;
use vault_site::{
    Extra, GROUP, Process, Site, WAIT, enrol_with_the_core, open_the_vault, tcp_port, unseal,
    word_after, write_private,
};

/// At the vault, in a file of the agent, and never seen by the core.
const AT_VAULT: &str = "v4ult-Passw0rd-7c1e";
const LOCAL: &str = "l0cal-Passw0rd-93af";
const LISTENER: &str = "agent.test";
/// Sessions measured on each path.
const MEASURED: usize = 100;

// ------------------------------------------------------------- the target

/// The environment of the process that plays the targets.
const PLAY: &str = "OSTENA_TEST_VNC_TARGET";

/// Not a test: this binary again, inside the namespace. A VNC server on
/// each address, which appends to `seen` every login it is sent.
#[test]
#[ignore = "the target of the other test, started by it in a network namespace"]
fn play_the_targets() {
    let Some(dir) = std::env::var_os(PLAY).map(PathBuf::from) else {
        return;
    };
    let addresses = std::fs::read_to_string(dir.join("addresses")).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for (rank, address) in addresses.lines().enumerate() {
            let pem = std::fs::read(dir.join(format!("{rank}.pem"))).unwrap();
            let identity = Identity::from_pem(&pem, &pem.clone().into()).unwrap();
            let tls = vnc_listener_config(&identity).unwrap();
            let listener = TcpListener::bind(address).await.unwrap();
            tokio::spawn(serve(listener, tls, dir.join(format!("{rank}.seen"))));
        }
        std::fs::write(dir.join("ready"), "").unwrap();
        std::future::pending::<()>().await;
    });
}

async fn serve(listener: TcpListener, tls: Arc<tokio_rustls::rustls::ServerConfig>, seen: PathBuf) {
    let note = move |line: &str| {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&seen)
            .unwrap();
        writeln!(file, "{line}").unwrap();
    };
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        note("connection");
        let (tls, note) = (tls.clone(), note.clone());
        tokio::spawn(async move {
            let Ok(pending) = ostena_rfb::server::accept(tcp, tls).await else {
                return;
            };
            // SECRET-EXPOSURE: throwaway test value, compared by the test.
            #[expect(clippy::disallowed_methods)]
            let password = pending.login.password.expose_secret();
            note(&format!("login {} {password}", pending.login.username));
            let Ok(mut client) = pending.accept(64, 48, "target").await else {
                return;
            };
            // Silent, until the agent leaves.
            let mut byte = [0; 1024];
            while let Ok(1..) = tokio::io::AsyncReadExt::read(&mut client.stream, &mut byte).await {
            }
        });
    }
}

/// A namespace with one interface, joined to this host.
struct Namespace {
    name: String,
    net: String,
    targets: Option<Child>,
}

fn ip(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

impl Namespace {
    fn new() -> Option<Self> {
        let pid = std::process::id();
        let name = format!("ovr{pid}");
        if !ip(&["netns", "add", &name]) {
            return None;
        }
        let this = Self {
            net: format!("10.213.{}", pid % 250),
            name,
            targets: None,
        };
        let (here, there) = (format!("ovh{pid}"), format!("ovt{pid}"));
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

    /// The good target and the machine of an attacker, on port 5900.
    fn play(&mut self, dir: &Path, certificates: &[String]) {
        std::fs::create_dir(dir).unwrap();
        let mut addresses = String::new();
        for (rank, pem) in certificates.iter().enumerate() {
            write_private(&dir.join(format!("{rank}.pem")), pem.as_bytes());
            std::fs::write(dir.join(format!("{rank}.seen")), "").unwrap();
            writeln!(addresses, "{}.{}:5900", self.net, rank + 2).unwrap();
        }
        std::fs::write(dir.join("addresses"), addresses).unwrap();
        let child = Command::new("ip")
            .args(["netns", "exec", &self.name])
            .arg(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "play_the_targets"])
            .env(PLAY, dir)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        self.targets = Some(child);
        let start = Instant::now();
        while !dir.join("ready").exists() {
            assert!(start.elapsed() < WAIT, "the targets do not start");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        if let Some(mut child) = self.targets.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        ip(&["netns", "del", &self.name]);
    }
}

// ------------------------------------------------- portal and workstation

struct Portal {
    /// One for the whole test: the pool belongs to it.
    runtime: tokio::runtime::Runtime,
    pool: PgPool,
    policies: Arc<Policies>,
    authority: GrantAuthority,
    user: Uuid,
    login: Uuid,
    agent: Uuid,
    pki: TestPki,
    port: u16,
}

impl Portal {
    fn grant(&self) -> String {
        let request = WebRequest {
            subject: self.user,
            login_session: self.login,
            account: "admin".into(),
            resource: "kvm01".into(),
            protocol: ostena_common::api::portal::Protocol::Vnc,
            desktop: None,
            channel: AccessChannel::VncNative,
            client_address: "192.0.2.7:443".into(),
        };
        let now = ostena_grant::unix_now();
        self.runtime
            .block_on(access::web_grant(
                &self.pool,
                &self.policies,
                &self.authority,
                &request,
                |_| Some(self.agent),
                now,
            ))
            .unwrap()
            .grant
    }

    /// Opens a session with a new grant, then leaves it.
    fn session(&self) -> Result<(), RfbError> {
        let grant = self.grant();
        self.runtime.block_on(async {
            let tcp = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
            let config = HandshakeConfig {
                vencrypt: Some(TargetTrust::Pki(vec![self.pki.root_anchor()])),
                legacy: Legacy::default(),
                credentials: Credentials::Account {
                    username: String::new(),
                    password: SecretString::from(grant),
                },
                server_name: ServerName::try_from(LISTENER).unwrap(),
                shared: true,
                limits: Limits::default(),
            };
            handshake(tcp, &config).await.map(|_| ())
        })
    }
}

/// The certificate and the key of a target, and its fingerprint.
fn target_certificate() -> (String, String) {
    let pki = TestPki::new("target").unwrap();
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let der = pki
        .root
        .sign_server(&key.verifying_key(), &["target.lab"], valid())
        .unwrap();
    // SECRET-EXPOSURE: throwaway key of a test target.
    #[expect(clippy::disallowed_methods)]
    let key = String::from_utf8(pem_private_key(&pkcs8).expose_secret().to_vec()).unwrap();
    let fingerprint = tls::fingerprint(&der).map(|b| format!("{b:02x}")).concat();
    (pem_certificate(&der) + &key, fingerprint)
}

/// The group, the target, its account and the right of alice on it.
async fn inventory_of(pool: &PgPool, host: &str, pin: &str) -> (Uuid, Uuid) {
    let vnc = VncSettings::of(&ResourceVnc {
        port: 5900,
        security: VncSecurity::Vencrypt,
        target_name: None,
        certificate_sha256: Some(pin.to_owned()),
        legacy: vec![],
        credentials: VncCredentials::Account,
    })
    .unwrap();
    let target = NewTarget {
        name: "kvm01",
        host,
        port: 22,
        group: "lab",
        ssh_host_key: None,
        rdp: None,
        web: None,
        vnc: Some(&vnc),
    };
    let resource = inventory::add_resource_by(pool, Admin::Database, &target)
        .await
        .unwrap();
    inventory::add_account(pool, "kvm01", "admin")
        .await
        .unwrap();
    let user = inventory::add_user(pool, "alice", "Alice").await.unwrap();
    let rule = NewRule {
        subject: RuleSubject::User("alice"),
        target: RuleTarget::Account {
            resource: "kvm01",
            account: "admin",
        },
        protocols: vec![ostena_policy::Protocol::Vnc],
        effect: RuleEffect::Allow {
            functions: Functions::NONE,
            max_session_secs: 600,
            max_file_mib: None,
        },
        valid_until: Some(ostena_grant::unix_now() + 86_400),
        schedule: None,
    };
    inventory::create_rule(pool, &rule).await.unwrap();
    (resource, user)
}

// ------------------------------------------------------------- the checks

/// The logins that a target was sent.
fn logins(dir: &Path, rank: usize) -> Vec<String> {
    let seen = std::fs::read_to_string(dir.join(format!("{rank}.seen"))).unwrap();
    let logins = seen.lines().filter_map(|l| l.strip_prefix("login "));
    logins.map(str::to_owned).collect()
}

/// p50, p99 and maximum of `duration_us` of the secrets that `agent` got
/// since `from` bytes of its journal, in milliseconds.
fn latency(agent: &Process, from: usize) -> (usize, [f64; 3]) {
    let mut all: Vec<f64> = agent.seen()[from..]
        .lines()
        .filter(|l| l.contains("vault_link.secret_received"))
        .map(|l| {
            let line: serde_json::Value = serde_json::from_str(l).unwrap();
            line["fields"]["duration_us"].as_f64().unwrap() / 1000.0
        })
        .collect();
    all.sort_by(f64::total_cmp);
    let at = |percent: usize| all[(all.len() * percent).div_ceil(100).max(1) - 1];
    (all.len(), [at(50), at(99), at(100)])
}

/// The exit code and the text of `ostena audit reconcile`.
fn reconciled(site: &Site, name: &str) -> (i32, String) {
    // The heads that cover the last records.
    std::thread::sleep(Duration::from_secs(2));
    let mut paths = Vec::new();
    for role in ["core", "vault"] {
        let out = site.path(&format!("{role}/{name}.audit"));
        site.ok(&[role, "audit", "export", "--out", &out], "");
        paths.push(out);
    }
    let key = site.path("vault/vault.pub");
    std::fs::write(&key, site.ok(&["vault", "audit", "public-key"], "")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(["audit", "reconcile", &paths[0], &paths[1]])
        .args(["--core-key", &site.path("core/audit.pub")])
        .args(["--vault-key", &key])
        .output()
        .unwrap();
    let text = [out.stdout, out.stderr].concat();
    (out.status.code().unwrap(), String::from_utf8(text).unwrap())
}

fn with_vault(site: &Site, vault: &str) -> Extra {
    let pki = TestPki::new("Ostena release").unwrap();
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let certificate = pki
        .root
        .sign_listener(&key.verifying_key(), "listeners", &[], valid())
        .unwrap();
    let listener = site.path("core/listener.pem");
    std::fs::write(&listener, pem_certificate(&certificate)).unwrap();
    // SECRET-EXPOSURE: test only, a key file of the core.
    #[expect(clippy::disallowed_methods)]
    write_private(
        &site.dir.join("core/credentials/listener.key"),
        pem_private_key(&pkcs8).expose_secret(),
    );
    std::fs::create_dir(site.dir.join("agent/accounts")).unwrap();
    write_private(
        &site.dir.join("agent/accounts/admin.cred"),
        LOCAL.as_bytes(),
    );
    Extra {
        pki: Some(pki),
        core: format!(
            "\n[core.rdp_native]\nlistener_certificate = \"{listener}\"\n\
             listener_private_key = {{ credential = \"listener.key\" }}\n"
        ),
        agent_vault: Some(vault.to_owned()),
        agent: format!(
            "\n[[agent.scope.allow]]\nnetworks = [\"10.213.0.0/16\"]\nports = [\"5900\"]\n\n\
             [agent.vnc]\naccounts_dir = \"{}\"\nsecret_storage = \"plain\"\n\
             connect_timeout_secs = 5\n\n\
             [agent.vnc_native]\nlisten = [\"127.0.0.1:{}\"]\nnames = [\"{LISTENER}\"]\n",
            site.path("agent/accounts"),
            tcp_port(),
        ),
    }
}

fn start_the_agent(site: &Site) -> Process {
    // A new journal: the events awaited are those of this start.
    let _ = std::fs::remove_file(site.dir.join("agent/service.log"));
    let agent = site.start("agent");
    for event in [
        "agent.policy_applied",
        "agent.keyset_applied",
        "agent.rdp_listener_certified",
    ] {
        agent.wait_for(event);
    }
    agent
}

#[test]
#[expect(clippy::too_many_lines, reason = "one scenario, on one site")]
fn a_vnc_password_comes_from_the_vault_directly_then_through_the_core() {
    let name = "a_vnc_password_comes_from_the_vault";
    let Some(core_db) = block_on(ostena_core::testing::TestDb::create(name)) else {
        return;
    };
    let Some(mut namespace) = Namespace::new() else {
        eprintln!("test skipped: no network namespace (root and `ip netns` needed)");
        block_on(core_db.drop_database());
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let vault_db = block_on(ostena_vault::testing::TestDb::create(name)).unwrap();
    let site = Site::new("release");
    let played = site.dir.join("targets");
    let (good, evil) = (target_certificate(), target_certificate());
    namespace.play(&played, &[good.0, evil.0]);
    let host = format!("{}.2", namespace.net);

    // The vault, with limits above what is measured here.
    let port = tcp_port();
    site.vault_config(&vault_db, port);
    let mut config = std::fs::OpenOptions::new()
        .append(true)
        .open(site.dir.join("vault/ostena.toml"))
        .unwrap();
    config
        .write_all(b"\n[vault.limits]\nagent_per_minute = 1000\nagent_per_hour = 1000\ntotal_per_minute = 1000\n")
        .unwrap();
    let vault = site.start_the_vault();
    let shares = open_the_vault(&site);
    let status = site.vault_status().unwrap();
    let authority = status["authority"].as_str().unwrap().to_owned();
    let known = format!("authority_fingerprint = \"{authority}\"\n");
    let direct = format!("address = \"127.0.0.1:{port}\"\n{known}");
    let extra = with_vault(&site, &direct);
    let listener_port = extra.agent.split("127.0.0.1:").nth(1).unwrap();
    let listener_port = listener_port.split('"').next().unwrap().parse().unwrap();
    site.bastion_config(&core_db, &direct, &extra);

    // The core and its inventory: the account is at the vault.
    site.ok(&["core", "migrate"], "");
    let core = site.start("core");
    core.wait_for("core.started");
    let pool = runtime.block_on(core_db.pool());
    let group = Uuid::parse(GROUP).unwrap();
    runtime
        .block_on(inventory::create_group(
            &pool,
            Some(group),
            "lab",
            &[LISTENER.into()],
        ))
        .unwrap();
    let policy = site.path("core/policy.toml");
    std::fs::write(
        &policy,
        "[[allow]]\nnetworks = [\"10.213.0.0/16\"]\nports = [\"5900\"]\n",
    )
    .unwrap();
    site.ok(&["core", "group", "policy", "lab", &policy], "");
    let (resource, user) = runtime.block_on(inventory_of(&pool, &host, &good.1));
    let source = |source: &str| {
        let place = ["core", "account", "source", "--resource", "kvm01", "admin"];
        site.ok(&[&place[..], &[source]].concat(), "");
    };
    source("vault");
    assert!(
        site.ok(&["core", "resource", "list"], "")
            .contains("admin (coffre)")
    );

    // Paired, enrolled, and the password deposited.
    let printed = site.ok(&["core", "vault", "pair", "--stdin"], &site.token(None));
    let id = word_after(&printed, "ostena vault peer confirm ");
    let fingerprint = word_after(&printed, "--fingerprint ");
    let confirm = ["vault", "peer", "confirm", &id, "--fingerprint"];
    site.ok(&[&confirm[..], &[&fingerprint]].concat(), "");
    let agent_id = enrol_with_the_core(&site, &core);
    let token = site.token(Some(&agent_id));
    site.ok(&["agent", "vault-enroll", "--stdin"], &token);
    let destination = format!("{host}:5900,certificate-sha256={}", good.1);
    let resource = resource.to_string();
    site.ok(
        &[
            "vault",
            "secret",
            "put",
            "--stdin",
            "--resource",
            &resource,
            "--group",
            GROUP,
            "--account",
            "admin",
            "--destination",
            &destination,
        ],
        AT_VAULT,
    );

    let login = ostena_core::login::new_session_id().unwrap();
    runtime.block_on(async {
        let mut tx = pool.begin().await.unwrap();
        let until = ostena_grant::unix_now() + 7200;
        ostena_core::login::open_session(&mut tx, login, user, [0xc5; 32], until)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    });
    let key = std::fs::read(site.dir.join("core/credentials/grant.key")).unwrap();
    let key = SigningKey::from_pkcs8(&pkcs8_from_pem(&key.into()).unwrap()).unwrap();
    let issuer = Arc::new(Issuer::new(key));
    let (authority_of_grants, activated) = runtime
        .block_on(GrantAuthority::load(&pool, issuer))
        .unwrap();
    assert!(activated.is_none(), "the key of the core");
    let portal = Portal {
        runtime,
        pool: pool.clone(),
        policies: Policies::new(),
        authority: authority_of_grants,
        user,
        login,
        agent: Uuid::parse(&agent_id).unwrap(),
        pki: extra.pki.unwrap(),
        port: listener_port,
    };
    // Grants older than the opening of the vault, clocks aside, are refused.
    std::thread::sleep(Duration::from_secs(6));

    // Directly, then through the core.
    let agent = start_the_agent(&site);
    portal.session().unwrap();
    assert_eq!(logins(&played, 0), [format!("admin {AT_VAULT}")]);
    let mark = agent.seen().len();
    for _ in 0..MEASURED {
        portal.session().unwrap();
    }
    let (count, direct_ms) = latency(&agent, mark);
    assert_eq!(count, MEASURED);
    drop(agent);
    let config = site.dir.join("agent/ostena.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        text.replace(&direct, &format!("via = \"core\"\n{known}")),
    )
    .unwrap();
    let agent = start_the_agent(&site);
    // Enrolled again, by the tunnel of the running agent.
    let token = site.token(Some(&agent_id));
    let pid = agent.child.id().to_string();
    let enroll = ["agent", "vault-enroll", "--stdin", "--replace", "--pid"];
    site.ok(&[&enroll[..], &[&pid]].concat(), &token);
    portal.session().unwrap();
    let mark = agent.seen().len();
    for _ in 0..MEASURED {
        portal.session().unwrap();
    }
    let (count, relayed_ms) = latency(&agent, mark);
    assert_eq!(count, MEASURED);
    let sent = logins(&played, 0);
    assert_eq!(sent.len(), 2 * MEASURED + 2);
    assert!(sent.iter().all(|l| *l == format!("admin {AT_VAULT}")));
    eprintln!("secret asked by the agent, ms (p50, p99, max), {MEASURED} sessions each:");
    eprintln!("  directly:         {direct_ms:.2?}\n  through the core: {relayed_ms:.2?}");

    // The accounts left in a file are served from it, as before.
    source("local");
    portal.session().unwrap();
    assert_eq!(
        logins(&played, 0).last().unwrap(),
        &format!("admin {LOCAL}")
    );
    source("vault");
    let sent = logins(&played, 0).len();
    let status = site.ok(&["agent", "status", "--pid", &pid], "");
    assert!(status.contains("Secrets encore en fichier sur cet agent : 1"));
    assert!(status.contains("admin.cred"), "{status}");
    let (exit, text) = reconciled(&site, "honest");
    assert_eq!(exit, 0, "{text}");
    assert!(text.contains(&format!("Concordantes : {}", 2 * MEASURED + 2)));

    // Sealed: no session, and no fallback to the file.
    site.ok(&["vault", "seal"], "");
    assert!(portal.session().is_err());
    agent.wait_for("[VLT-E001] accès au secret impossible");
    unseal(&site, &shares);
    let (exit, text) = reconciled(&site, "sealed");
    assert_eq!(exit, 2, "{text}");
    assert!(text.contains("session_without_release"), "{text}");

    // The core turns: it sends the agent to a machine of the attacker,
    // whose certificate it pins.
    std::thread::sleep(Duration::from_secs(6));
    portal.runtime.block_on(async {
        sqlx::query(
            "UPDATE resource SET host = $1, vnc_certificate_sha256 = decode($2, 'hex')
              WHERE name = 'kvm01'",
        )
        .bind(format!("{}.3", namespace.net))
        .bind(&evil.1)
        .execute(&core_db.owner_pool().await)
        .await
        .unwrap();
    });
    assert!(portal.session().is_err());
    agent.wait_for("[VLT-E008] accès au secret impossible");
    let seen = std::fs::read_to_string(played.join("1.seen")).unwrap();
    assert_eq!(seen, "", "the machine of the attacker was not even called");
    assert_eq!(logins(&played, 0).len(), sent);
    let (exit, text) = reconciled(&site, "attacked");
    assert_eq!(exit, 1, "{text}");
    assert!(text.contains("other_destination"), "{text}");

    // Nobody wrote a password down.
    for text in [vault.seen(), core.seen(), agent.seen(), text] {
        assert!(!text.contains(AT_VAULT) && !text.contains(LOCAL));
    }
    for (role, name) in [("core", "attacked"), ("vault", "attacked")] {
        let export = std::fs::read(site.dir.join(role).join(format!("{name}.audit"))).unwrap();
        assert!(!String::from_utf8_lossy(&export).contains(AT_VAULT));
    }
    portal.runtime.block_on(pool.close());
    drop((agent, core, vault, site, namespace));
    block_on(vault_db.drop_database());
    block_on(core_db.drop_database());
}
