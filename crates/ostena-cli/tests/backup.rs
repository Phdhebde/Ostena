//! Encrypted backups with the real binary (ADR-0043): the core and the vault
//! are backed up, lost, restored on an empty database with the key of one
//! backup only, and their audit chains tell the restoration from a
//! truncation. Needs a PostgreSQL server on its Unix socket and its client
//! programs (see `ostena_core::testing`).

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions"
)]

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ostena_core::audit::{self, Cadence, HeadSigner, Recorder, SystemClock};
use ostena_core::testing::block_on;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::encode_public_key;

const PASSWORD: &str = "Zq9!never-printed-7f3e";
const WAIT: Duration = Duration::from_secs(20);

/// A directory of this test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ob-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(dir.join("out")).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }

    fn write(&self, name: &str, text: &str) -> String {
        let path = self.path(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `ostena <args>`: the exit code, then both outputs.
fn run(args: &[&str], input: &str) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = writeln!(child.stdin.take().unwrap(), "{input}");
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    assert!(!text.contains(PASSWORD), "{args:?}");
    (out.status.code(), text)
}

#[track_caller]
fn ok(args: &[&str]) -> String {
    let (code, text) = run(args, "");
    assert_eq!(code, Some(0), "{args:?}: {text}");
    text
}

#[track_caller]
fn refused(args: &[&str], why: &str) {
    let (code, text) = run(args, "");
    assert_eq!(code, Some(1), "{args:?}: {text}");
    assert!(text.contains(why), "{args:?}: {text}");
}

fn after<'a>(text: &'a str, label: &str) -> &'a str {
    text.lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("{label} : {text}"))
}

/// What the offline workstation and the machine exchange for one backup.
struct Backup {
    file: String,
    sha256: String,
    opening: String,
}

/// `<role> backup create`, then `backup unlock` on the workstation.
fn back_up(dir: &Dir, role: &str, config: &str, name: &str) -> Backup {
    let out = ok(&[
        role,
        "backup",
        "create",
        "--config",
        config,
        "--recovery-key",
        &dir.path("recovery.pub"),
        "--out-dir",
        &dir.path("out"),
    ]);
    let file = after(&out, "sauvegarde : ").to_owned();
    let sha256 = after(&out, "sha256 : ").to_owned();
    let opening = dir.path(name);
    ok(&[
        "backup",
        "unlock",
        &file,
        "--key",
        &dir.path("recovery.key"),
        "--out",
        &opening,
    ]);
    assert!(ok(&["backup", "show", &file]).contains(&sha256));
    Backup {
        file,
        sha256,
        opening,
    }
}

fn restore<'a>(role: &'a str, config: &'a str, b: &'a Backup) -> [&'a str; 10] {
    [
        role,
        "backup",
        "restore",
        &b.file,
        "--config",
        config,
        "--opening-key",
        &b.opening,
        "--sha256",
        &b.sha256,
    ]
}

/// The recovery key, drawn on the workstation.
fn recovery(dir: &Dir) {
    let (private, public) = (dir.path("recovery.key"), dir.path("recovery.pub"));
    let args = [
        "backup",
        "key-new",
        "--private-out",
        &private,
        "--public-out",
        &public,
    ];
    ok(&args);
    let mode = std::fs::metadata(&private).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // Never overwritten.
    refused(&args, "existe déjà");
}

fn check_chain(dir: &Dir, export: &str, heads: &str, known: &[&str]) -> (Option<i32>, String) {
    let key = dir.path("heads.pub");
    let mut args = vec![
        "backup",
        "check-chain",
        export,
        "--key",
        &key,
        "--heads",
        heads,
    ];
    for sha256 in known {
        args.extend(["--backup-sha256", sha256]);
    }
    run(&args, "")
}

fn signer(pool: &ostena_core::db::Pool, key: &Arc<SigningKey>) -> HeadSigner {
    let cadence = Cadence {
        head_interval: Duration::from_secs(60),
        heartbeat_secs: 3600,
        max_records: 1000,
    };
    HeadSigner::new(
        pool.clone(),
        Arc::clone(key),
        cadence,
        Arc::new(SystemClock),
        Arc::new(Recorder::default()),
    )
}

/// The core writes `count` more records, covered by a head it publishes.
async fn live(pool: &ostena_core::db::Pool, key: &Arc<SigningKey>, count: u64) -> String {
    for seq in 1..=count {
        audit::acknowledge_break(pool, seq).await.unwrap();
    }
    signer(pool, key).sign_now().await.unwrap();
    let head = audit::last_head(pool).await.unwrap().unwrap();
    format!("{}\n", head.to_text())
}

async fn export(pool: &ostena_core::db::Pool, path: &str) {
    let file = std::fs::File::create(path).unwrap();
    audit::export(pool, file, None).await.unwrap();
}

#[test]
fn the_core_is_restored_and_its_chain_says_so() {
    let title = "the_core_is_restored_and_its_chain_says_so";
    let Some(db) = block_on(ostena_core::testing::TestDb::create(title)) else {
        return;
    };
    if db.config.tcp.is_some() {
        eprintln!("{title} : sauté (socket Unix requis)");
        return;
    }
    let dir = Dir::new("core");
    recovery(&dir);
    let config = dir.write("core.toml", &core_config(&db.config));
    let key = Arc::new(SigningKey::generate().unwrap().0);
    dir.write("heads.pub", &encode_public_key(&key.verifying_key()));

    ok(&["core", "migrate", "--config", &config]);
    let first = block_on(async {
        let pool = db.pool().await;
        let head = live(&pool, &key, 3).await;
        pool.close().await;
        head
    });
    let backup = back_up(&dir, "core", &config, "opening");
    let other = back_up(&dir, "core", &config, "other-opening");

    // Life goes on: two more heads leave the machine, then the base is lost.
    let (second, third) = block_on(async {
        let pool = db.pool().await;
        let second = live(&pool, &key, 2).await;
        let third = live(&pool, &key, 40).await;
        // Both backups are in the chain.
        let created = db
            .number("SELECT count(*) FROM audit_record WHERE event = 'backup.created'")
            .await;
        assert_eq!(created, 2);
        export(&pool, &dir.path("before")).await;
        pool.close().await;
        (second, third)
    });
    let heads = dir.write("heads.txt", &format!("{first}{second}{third}"));
    let (code, text) = check_chain(&dir, &dir.path("before"), &heads, &[]);
    assert_eq!(code, Some(0), "{text}");

    refusals("core", &config, &backup, &other);
    // The database is not empty: nothing is replaced.
    refused(&restore("core", &config, &backup), "n'est pas vide");
    recreate(
        &db.config.name,
        &["core", "db", "init"],
        &config,
        &db.config.user,
    );
    let out = ok(&restore("core", &config, &backup));
    assert!(out.contains("base restaurée"), "{out}");
    refused(&restore("core", &config, &backup), "n'est pas vide");
    ok(&["core", "migrate", "--check", "--config", &config]);

    // The restored core signs on: its chain is intact, and shorter.
    block_on(async {
        let pool = db.pool().await;
        live(&pool, &key, 1).await;
        export(&pool, &dir.path("after")).await;
        pool.close().await;
    });
    let after = dir.path("after");
    let (code, text) = check_chain(&dir, &after, &heads, &[&backup.sha256]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("présente"), "{text}");
    assert_eq!(text.matches("expliquée par la restauration").count(), 2);
    // The same chain, for who was told of no restoration or of another one.
    for known in [&[][..], &[&other.sha256[..]]] {
        let (code, text) = check_chain(&dir, &after, &heads, known);
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("INCONNUE"), "{text}");
        assert!(text.contains("PERDUE SANS RESTAURATION"), "{text}");
    }

    // The same database put back without a word: a truncation.
    recreate(
        &db.config.name,
        &["core", "db", "init"],
        &config,
        &db.config.user,
    );
    ok(&restore("core", &config, &backup));
    block_on(async {
        db.execute("ALTER TABLE audit_record DISABLE TRIGGER ALL")
            .await;
        db.execute("DELETE FROM audit_record WHERE event = 'audit.restored'")
            .await;
        let pool = db.pool().await;
        live(&pool, &key, 1).await;
        export(&pool, &dir.path("truncated")).await;
        pool.close().await;
    });
    let (code, text) = check_chain(&dir, &dir.path("truncated"), &heads, &[&backup.sha256]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("PERDUE SANS RESTAURATION"), "{text}");

    block_on(db.drop_database());
}

/// What is refused before the database is touched.
fn refusals(role: &str, config: &str, backup: &Backup, other: &Backup) {
    let with = |file: &str, opening: &str, sha256: &str| Backup {
        file: file.into(),
        sha256: sha256.into(),
        opening: opening.into(),
    };
    let wrong_sum = with(&backup.file, &backup.opening, &other.sha256);
    refused(&restore(role, config, &wrong_sum), "rien n'est restauré");
    let wrong_key = with(&backup.file, &other.opening, &backup.sha256);
    refused(&restore(role, config, &wrong_key), "ne s'ouvre pas");
    // Truncated, with the sum of what is left.
    let cut = format!("{}.cut", backup.file);
    let bytes = std::fs::read(&backup.file).unwrap();
    std::fs::write(&cut, &bytes[..bytes.len() - 20]).unwrap();
    let shown = ok(&["backup", "show", &cut]);
    let truncated = with(&cut, &backup.opening, after(&shown, "sha256 : "));
    refused(&restore(role, config, &truncated), "tronquée");
    // One bit changed anywhere, header included, with the sum that suits it.
    let altered = format!("{}.altered", backup.file);
    for at in [12, 60, bytes.len() / 2, bytes.len() - 1] {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        std::fs::write(&altered, &changed).unwrap();
        let sum = ostena_crypto::release::hex(&ostena_crypto::sha256::digest(&changed));
        let forged = with(&altered, &backup.opening, &sum);
        // Before the database is looked at: it is not empty here.
        refused(&restore(role, config, &forged), "ne s'ouvre pas");
    }
    let role_of_other = if role == "core" { "vault" } else { "core" };
    assert!(shown.contains(&format!("origine : {role}")));
    assert!(!shown.contains(&format!("origine : {role_of_other}")));
}

/// The machine is lost: the database is dropped, then `db init` makes an
/// empty one.
fn recreate(name: &str, init: &[&str], config: &str, user: &str) {
    let owner = if init[0] == "core" {
        ostena_common::config::OWNER_ROLE
    } else {
        ostena_common::config::VAULT_OWNER_ROLE
    };
    let drop = || {
        Command::new("psql")
            .args(["--quiet", "--dbname", "postgres", "--host"])
            .arg(std::env::var("OSTENA_TEST_DB_SOCKET").unwrap())
            .args(["--username", user, "--set", "ON_ERROR_STOP=1"])
            .args(["--command", &format!("SET ROLE {owner}")])
            .args(["--command", &format!("DROP DATABASE {name} WITH (FORCE)")])
            .status()
            .unwrap()
            .success()
    };
    // Refused while autovacuum visits the database: its owner may not end
    // that process, which does not stay long.
    let dropped = (0..20).any(|_| {
        drop() || {
            std::thread::sleep(Duration::from_millis(500));
            false
        }
    });
    assert!(dropped, "{name} is not dropped");
    ok(&[init, &["--superuser", user, "--config", config]].concat());
}

fn database(
    section: &str,
    socket_dir: &Path,
    port: u16,
    name: &str,
    user: &str,
    migration: &str,
) -> String {
    format!(
        "\n[{section}.database]\nsocket_dir = \"{}\"\nport = {port}\nname = {name:?}\n\
         user = {user:?}\nmigration_user = {migration:?}\n",
        socket_dir.display()
    )
}

fn core_config(d: &ostena_common::config::DatabaseConfig) -> String {
    format!(
        r#"mode = "development"

[core]
tunnel_listen = "127.0.0.1:7001"
enrollment_listen = "127.0.0.1:7002"
tls_root_ca = "/nonexistent/root.pem"
tls_certificate = "/nonexistent/server.pem"
tls_private_key = {{ credential = "server.key" }}
issuing_certificate = "/nonexistent/issuing.pem"
issuing_private_key = {{ credential = "issuing.key" }}
grant_signing_key = {{ credential = "grant.key" }}

[core.audit]
signing_key = {{ credential = "audit.key" }}

[core.retention]
recordings_days = 180
audit_days = 365
sessions_days = 365
accounts_days = 365
{}"#,
        database(
            "core",
            &d.socket_dir,
            d.port,
            &d.name,
            &d.user,
            &d.migration_user
        )
    )
}

/// `ostena vault run`, stopped by SIGTERM.
struct Service(Child);

impl Service {
    fn start(dir: &Dir, config: &str) -> Self {
        let log = std::fs::File::create(dir.path("service.log")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_ostena"))
            .args(["vault", "run", "--config", config])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let service = Self(child);
        let start = Instant::now();
        while std::os::unix::net::UnixStream::connect(dir.path("run/control.sock")).is_err() {
            let log = || std::fs::read_to_string(dir.path("service.log")).unwrap();
            assert!(start.elapsed() < WAIT, "{}", log());
            std::thread::sleep(Duration::from_millis(20));
        }
        service
    }

    fn stop(mut self) {
        let pid = self.0.id().to_string();
        let kill = Command::new("kill").args(["-TERM", &pid]).status();
        assert!(kill.unwrap().success());
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn the_vault_is_restored_and_opens_with_its_shares() {
    let title = "the_vault_is_restored_and_opens_with_its_shares";
    let Some(db) = block_on(ostena_vault::testing::TestDb::create(title)) else {
        return;
    };
    if db.config.tcp.is_some() {
        eprintln!("{title} : sauté (socket Unix requis)");
        return;
    }
    let dir = Dir::new("vault");
    recovery(&dir);
    let d = &db.config;
    let config = dir.write(
        "vault.toml",
        &format!(
            "mode = \"development\"\n\n[vault]\ncontrol_socket = \"{}\"\n{}",
            dir.path("run/control.sock"),
            database(
                "vault",
                &d.socket_dir,
                d.port,
                &d.name,
                &d.user,
                &d.migration_user
            )
        ),
    );
    let vault = |args: &[&str]| ok(&[&["vault"], args, &["--config", &config]].concat());
    let typed = |args: &[&str], input: &str| {
        let args = [&["vault"], args, &["--stdin", "--config", &config]].concat();
        let (code, text) = run(&args, input);
        assert_eq!(code, Some(0), "{args:?}: {text}");
        text
    };

    let service = Service::start(&dir, &config);
    let shares: Vec<String> = vault(&["init"])
        .lines()
        .filter_map(|l| Some(l.strip_prefix("part ")?.split_once(" : ")?.1.to_owned()))
        .collect();
    let unseal = || {
        for share in &shares[..3] {
            typed(&["unseal"], share);
        }
    };
    unseal();
    let put = |account: &str| {
        let resource = "11111111-1111-1111-1111-111111111111";
        let args = [
            "secret",
            "put",
            "--resource",
            resource,
            "--group",
            "22222222-2222-2222-2222-222222222222",
            "--account",
            account,
            "--destination",
            "srv1.corp.example:3389,pki-name=srv1.corp.example",
        ];
        typed(&args, PASSWORD).trim().to_owned()
    };
    let kept = put("CORP\\kept");
    std::fs::write(dir.path("heads.pub"), vault(&["audit", "public-key"])).unwrap();
    let first = vault(&["audit", "head"]);

    // Made while the vault serves, and open.
    let backup = back_up(&dir, "vault", &config, "opening");
    let other = back_up(&dir, "vault", &config, "other-opening");
    let gone = put("CORP\\lost");
    let second = vault(&["audit", "head"]);
    let heads = dir.write("heads.txt", &format!("{first}\n{second}\n"));

    refused(
        &restore("vault", &config, &backup),
        "un autre service du coffre",
    );
    service.stop();
    refusals("vault", &config, &backup, &other);
    refused(&restore("vault", &config, &backup), "n'est pas vide");
    recreate(&d.name, &["vault", "db", "init"], &config, &d.user);
    ok(&restore("vault", &config, &backup));
    vault(&["migrate", "--check"]);

    let service = Service::start(&dir, &config);
    unseal();
    let list = vault(&["secret", "list"]);
    assert!(list.contains(&kept) && !list.contains(&gone), "{list}");
    vault(&["secret", "check"]);
    vault(&["rotation", "check", "--all"]);
    vault(&["audit", "export", "--out", &dir.path("after")]);
    let after = dir.path("after");
    let (code, text) = check_chain(&dir, &after, &heads, &[&backup.sha256]);
    assert_eq!(code, Some(2), "{text}");
    let (code, text) = check_chain(&dir, &after, &heads, &[]);
    assert_eq!(code, Some(1), "{text}");
    service.stop();
    block_on(db.drop_database());
}
