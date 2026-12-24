//! `ostena vault` with the real binary (ADR-0038): the database, the
//! ceremony, a secret, a restart, a change of custodians, the journal
//! verified by `ostena audit verify`, and a service killed in the middle of
//! an act. Needs a PostgreSQL server (see
//! `ostena_vault::testing`).

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions"
)]

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use ostena_common::config::VaultDatabaseConfig;
use ostena_vault::testing::{TestDb, block_on};

const RESOURCE: &str = "11111111-1111-1111-1111-111111111111";
const GROUP: &str = "22222222-2222-2222-2222-222222222222";
const PASSWORD: &str = "Zq9!never-printed-7f3e";
const WAIT: Duration = Duration::from_secs(20);

/// A directory of this test, removed at the end.
struct Site {
    dir: PathBuf,
}

impl Site {
    fn new(name: &str, database: &VaultDatabaseConfig, mode: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ov-{name}-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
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
            "mode = \"{mode}\"\n\n[vault]\ncontrol_socket = \"{}\"\n\n[vault.database]\n\
             name = {:?}\nuser = {:?}\nmigration_user = {:?}\nport = {}\n{place}",
            dir.join("run/control.sock").display(),
            database.name,
            database.user,
            database.migration_user,
            database.port,
        );
        let config = dir.join("vault.toml");
        std::fs::write(&config, text).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self { dir }
    }

    fn config(&self) -> PathBuf {
        self.dir.join("vault.toml")
    }

    /// Runs `ostena vault <args>`, `input` on its standard input.
    fn run(&self, args: &[&str], input: &str) -> Output {
        let mut child = vault(args, &self.config())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{input}\n").as_bytes());
        child.wait_with_output().unwrap()
    }

    /// The standard output of a command that succeeds.
    #[track_caller]
    fn ok(&self, args: &[&str], input: &str) -> String {
        let out = self.run(args, input);
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(out.status.success(), "{args:?}: {stderr}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        for text in [&stdout, &stderr] {
            assert!(!text.contains(PASSWORD), "{args:?}");
        }
        stdout
    }

    /// The error of a command that fails.
    #[track_caller]
    fn refused(&self, args: &[&str], input: &str) -> String {
        let out = self.run(args, input);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        String::from_utf8(out.stderr).unwrap()
    }

    fn start(&self) -> Service {
        let log = self.dir.join("service.log");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        let child = vault(&["run"], &self.config())
            .stdout(file.try_clone().unwrap())
            .stderr(file)
            .spawn()
            .unwrap();
        let service = Service { child };
        let start = Instant::now();
        // A killed service leaves its socket behind.
        let socket = self.dir.join("run/control.sock");
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(
                start.elapsed() < WAIT,
                "{}",
                std::fs::read_to_string(&log).unwrap()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        service
    }

    /// `ostena vault audit export` to a new file of this directory.
    #[track_caller]
    fn export(&self, name: &str) -> PathBuf {
        let out = self.dir.join(name);
        self.ok(&["audit", "export", "--out", out.to_str().unwrap()], "");
        out
    }

    /// `ostena audit verify` with the public key noted in `vault.pub`: the
    /// exit code and the report.
    fn verify(&self, export: &Path, more: &[&str]) -> (Option<i32>, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_ostena"))
            .args(["audit", "verify", "--key"])
            .arg(self.dir.join("vault.pub"))
            .args(more)
            .arg(export)
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.code(), String::from_utf8(text).unwrap())
    }

    fn state(&self) -> serde_json::Value {
        serde_json::from_str(&self.ok(&["status", "--json"], "")).unwrap()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn vault(args: &[&str], config: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ostena"));
    command.arg("vault").args(args).arg("--config").arg(config);
    command
}

struct Service {
    child: Child,
}

impl Service {
    /// SIGTERM, as systemd does; the service ends without error.
    fn stop(mut self) {
        let pid = self.child.id().to_string();
        assert!(
            Command::new("kill")
                .args(["-TERM", &pid])
                .status()
                .unwrap()
                .success()
        );
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The shares printed by `init` or by the last `rekey start`.
fn shares(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("part ")?.split_once(" : "))
        .map(|(_, share)| share.to_owned())
        .collect()
}

/// The database is in place: `db init` and `migrate` say so and change
/// nothing. Without the service, nothing answers.
fn the_database_is_ready(site: &Site, user: &str) {
    let out = site.ok(&["db", "init", "--superuser", user], "");
    assert!(out.contains("rien à faire"), "{out}");
    assert!(site.ok(&["migrate", "--check"], "").contains("à jour"));
    assert!(site.refused(&["status"], "").contains("VLT-E025"));
}

#[test]
fn the_whole_ceremony() {
    let Some(db) = block_on(TestDb::create("the_whole_ceremony")) else {
        return;
    };
    let site = Site::new("life", &db.config, "development");

    the_database_is_ready(&site, &db.config.user);
    let service = site.start();
    assert_eq!(site.state()["state"], "uninitialised");
    let first = shares(&site.ok(&["init"], ""));
    assert_eq!(first.len(), 5);
    assert!(site.refused(&["init"], "").contains("VLT-E018"));
    assert_eq!(site.state()["state"], "sealed");

    let put = [
        "secret",
        "put",
        "--stdin",
        "--resource",
        RESOURCE,
        "--group",
        GROUP,
        "--account",
        "CORP\\svc-web",
        "--destination",
        "srv1.corp.example:3389,pki-name=srv1.corp.example",
        "--label",
        "frontal",
    ];
    assert!(site.refused(&put, PASSWORD).contains("VLT-E001"));

    // A mistyped share does not count; three good ones open the vault.
    let unseal = ["unseal", "--stdin"];
    assert!(site.refused(&unseal, "AAAA").contains("VLT-E019"));
    assert!(site.ok(&unseal, &first[4]).contains("1 sur 3"));
    assert!(site.ok(&unseal, &first[0]).contains("2 sur 3"));
    assert!(site.ok(&unseal, &first[2]).contains("coffre ouvert"));

    let id = site.ok(&put, PASSWORD).trim().to_owned();
    assert!(site.refused(&put, PASSWORD).contains("VLT-E023"));
    let new = site.ok(
        &["secret", "new-version", &id, "--stdin"],
        &format!("{PASSWORD}-2"),
    );
    assert_eq!(new.trim(), "version 2");
    let list = site.ok(&["secret", "list"], "");
    assert!(
        list.contains(&id) && list.contains("version 2") && list.contains("frontal"),
        "{list}"
    );
    let show = site.ok(&["secret", "show", &id], "");
    assert!(show.contains("version 2 (en service)"), "{show}");
    assert!(show.contains("pki-name=srv1.corp.example"), "{show}");
    let noted = the_auditor_reads(&site);

    // A restart seals the vault; the secrets are still there.
    service.stop();
    let service = site.start();
    assert_eq!(site.state()["state"], "sealed");
    for share in &first[..3] {
        site.ok(&unseal, share);
    }
    assert_eq!(site.state()["state"], "unsealed");

    // New custodians: 2 shares of 3 from now on.
    let start = [
        "rekey",
        "start",
        "--shares",
        "3",
        "--threshold",
        "2",
        "--stdin",
    ];
    let mut printed = String::new();
    for share in &first[1..4] {
        printed = site.ok(&start, share);
    }
    let second = shares(&printed);
    assert_eq!(second.len(), 3);
    assert_eq!(site.state()["rekey_pending"], true);
    let confirm = ["rekey", "confirm", "--stdin"];
    site.ok(&confirm, &second[0]);
    assert!(site.ok(&confirm, &second[2]).contains("en service"));

    // A new master key, then everything still opens.
    let rotate = ["rotate-key", "--stdin"];
    let before = site.state()["master_key"].clone();
    site.ok(&rotate, &second[0]);
    site.ok(&rotate, &second[1]);
    assert_ne!(site.state()["master_key"], before);
    let begin = Instant::now();
    while site.state()["retiring_keys"] != 0 {
        assert!(begin.elapsed() < WAIT);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(site.ok(&["secret", "check"], "").contains("2 version(s)"));

    site.ok(&["seal"], "");
    assert!(site.refused(&["secret", "check"], "").contains("VLT-E001"));
    // The former shares open nothing any more.
    site.ok(&unseal, &first[0]);
    assert!(site.refused(&unseal, &first[1]).contains("VLT-E020"));
    site.ok(&unseal, &second[1]);
    site.ok(&unseal, &second[2]);
    site.ok(&["secret", "disable", &id], "");
    assert!(site.ok(&["secret", "list"], "").contains("désactivée"));

    let printed: Vec<&str> = first.iter().chain(&second).map(String::as_str).collect();
    the_auditor_comes_back(&site, &noted, &printed);
    service.stop();

    nothing_in_the_service_log(&site, &printed);
    block_on(db.drop_database());
}

/// The public key and a head, noted; an export, verified offline. Returns
/// the head.
fn the_auditor_reads(site: &Site) -> String {
    let key = site.ok(&["audit", "public-key"], "");
    std::fs::write(site.dir.join("vault.pub"), key).unwrap();
    let head = site.ok(&["audit", "head"], "").trim().to_owned();
    // A new vault signs with a hybrid key (ADR-0044): nothing to replace.
    assert!(head.starts_with("ostena-audit-head-v2:"), "{head}");
    assert!(!site.run(&["audit", "upgrade-key"], "").status.success());
    let out = site.export("first.bin");
    let (code, text) = site.verify(&out, &["--head", &head]);
    assert_eq!(code, Some(0), "{text}");
    let mode = std::fs::metadata(&out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // Never overwritten; nothing left of an export that fails.
    let path = out.to_str().unwrap();
    // The names apart (ADR-0036), and the account of a sheet in them only.
    let (export, names) = (site.dir.join("named.bin"), site.dir.join("named.names"));
    let (n, d) = (export.to_str().unwrap(), names.to_str().unwrap());
    let said = site.ok(&["audit", "export", "--out", n, "--names", d], "");
    assert!(said.contains("à détruire en premier"), "{said}");
    let mode = std::fs::metadata(&names).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let read = |more: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_ostena"))
            .args(["audit", "read", n])
            .args(more)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    assert!(!read(&[]).contains("uid:"), "{}", read(&[]));
    assert!(read(&["--names", d]).contains("admin:\"uid:"));
    let taken = ["audit", "export", "--out", "/nonexistent/x", "--names", d];
    assert!(site.refused(&taken, "").contains("existe déjà"));
    let again = site.refused(&["audit", "export", "--out", path], "");
    assert!(again.contains("existe déjà"), "{again}");
    let none = site.dir.join("none.bin");
    let args = ["audit", "export", "--from-head", "9999", "--out"];
    let args = [&args[..], &[none.to_str().unwrap()]].concat();
    assert!(site.refused(&args, "").contains("VLT-E021"));
    assert!(!none.exists());
    head
}

/// The same key, and the head `noted` before, still hold; a sealed vault,
/// then an altered and a cut export. None of the `shares` is in them.
fn the_auditor_comes_back(site: &Site, noted: &str, shares: &[&str]) {
    let out = site.export("last.bin");
    let (code, text) = site.verify(&out, &["--head", noted]);
    assert_eq!(code, Some(0), "{text}");
    // Sealed: what follows the last head is told, not refused.
    site.ok(&["seal"], "");
    let out = site.export("sealed.bin");
    let (code, text) = site.verify(&out, &[]);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("AUD-W001"), "{text}");
    // One bit changed.
    let mut bytes = std::fs::read(&out).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    let forged = site.dir.join("forged.bin");
    std::fs::write(&forged, &bytes).unwrap();
    assert_eq!(site.verify(&forged, &[]).0, Some(1));
    // Cut short.
    std::fs::write(&forged, &std::fs::read(&out).unwrap()[..middle]).unwrap();
    assert_eq!(site.verify(&forged, &[]).0, Some(1));
    for file in ["last.bin", "sealed.bin"] {
        let bytes = std::fs::read(site.dir.join(file)).unwrap();
        for hidden in shares.iter().chain(&[PASSWORD]) {
            assert!(!bytes.windows(hidden.len()).any(|w| w == hidden.as_bytes()));
        }
    }
}

/// Neither a share nor a password in the journal of the service.
fn nothing_in_the_service_log(site: &Site, shares: &[&str]) {
    let log = std::fs::read_to_string(site.dir.join("service.log")).unwrap();
    assert!(log.contains("vault.unsealed"), "{log}");
    for hidden in shares.iter().chain(&[PASSWORD]) {
        assert!(!log.contains(hidden));
    }
}

/// `kill -9` while the record of an act is being written: neither the act
/// nor the record remains, and the chain goes on.
#[test]
fn killed_between_the_act_and_its_record() {
    let Some(db) = block_on(TestDb::create("killed_between")) else {
        return;
    };
    let site = Site::new("kill", &db.config, "development");
    let mut service = site.start();
    let parts = shares(&site.ok(&["init"], ""));
    for share in &parts[..3] {
        site.ok(&["unseal", "--stdin"], share);
    }
    let put = [
        "secret",
        "put",
        "--stdin",
        "--resource",
        RESOURCE,
        "--group",
        GROUP,
        "--account",
        "svc",
        "--destination",
        "srv1.corp.example:3389,pki-name=srv1.corp.example",
    ];
    let sheets = "SELECT count(*) FROM secret";
    let records = "SELECT count(*) FROM audit_record";
    let before = block_on(async {
        let before = db.number(records).await;
        let lock = db.lock_journal().await;
        let mut client = vault(&put, &site.config())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        client
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{PASSWORD}\n").as_bytes())
            .unwrap();
        lock.wait_for_a_record().await;
        // SIGKILL.
        service.child.kill().unwrap();
        service.child.wait().unwrap();
        assert!(!client.wait().unwrap().success());
        lock.release().await;
        // PostgreSQL sees that the service is gone.
        let begin = Instant::now();
        let held = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database =
                    (SELECT oid FROM pg_database WHERE datname = current_database())";
        while db.number(held).await > 0 {
            assert!(begin.elapsed() < WAIT);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        before
    });

    let service = site.start();
    for share in &parts[..3] {
        site.ok(&["unseal", "--stdin"], share);
    }
    // A start, two shares, the opening and its signing key: no other record.
    block_on(async {
        assert_eq!(db.number(sheets).await, 0);
        assert_eq!(db.number(records).await, before + 5);
    });
    site.ok(&put, PASSWORD);
    let key = site.ok(&["audit", "public-key"], "");
    std::fs::write(site.dir.join("vault.pub"), key).unwrap();
    let (code, text) = site.verify(&site.export("killed.bin"), &[]);
    assert_eq!(code, Some(0), "{text}");
    service.stop();
    block_on(db.drop_database());
}

/// The production mode is no longer refused for want of a journal
/// (`VLT-E024`, retired): here, only the missing database stops it, or an
/// active swap.
#[test]
fn production_is_not_refused_as_such() {
    let database = VaultDatabaseConfig {
        socket_dir: "/nonexistent".into(),
        ..VaultDatabaseConfig::default()
    };
    let site = Site::new("prod", &database, "production");
    let out = site.run(&["run"], "");
    assert_eq!(out.status.code(), Some(1));
    let text = [out.stdout, out.stderr].concat();
    let text = String::from_utf8(text).unwrap();
    assert!(
        text.contains("VLT-E013") || text.contains("VLT-E026"),
        "{text}"
    );
}

#[test]
fn neither_a_share_nor_a_password_is_an_argument() {
    let site = Site::new("args", &VaultDatabaseConfig::default(), "development");
    for args in [
        &["unseal", "AAAA"][..],
        &["rekey", "confirm", "AAAA"],
        &["rotate-key", "AAAA"],
        &["secret", "new-version", RESOURCE, PASSWORD],
        &["secret", "put", "--password", PASSWORD],
    ] {
        assert_eq!(site.run(args, "").status.code(), Some(2), "{args:?}");
    }
}
