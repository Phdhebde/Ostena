//! `ostena vault` with the real binary (ADR-0038): the database, the
//! ceremony, a secret, a restart, a change of custodians, and the refusal
//! of the production mode. Needs a PostgreSQL server (see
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
        while !self.dir.join("run/control.sock").exists() {
            assert!(
                start.elapsed() < WAIT,
                "{}",
                std::fs::read_to_string(&log).unwrap()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        service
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
    service.stop();

    // Neither a share nor a password in the journal of the service.
    let log = std::fs::read_to_string(site.dir.join("service.log")).unwrap();
    assert!(log.contains("vault.unsealed"), "{log}");
    assert!(!log.contains(PASSWORD));
    for share in first.iter().chain(&second) {
        assert!(!log.contains(share.as_str()));
    }
    block_on(db.drop_database());
}

#[test]
fn production_is_refused() {
    // Refused before the database is reached: none is needed.
    let site = Site::new("prod", &VaultDatabaseConfig::default(), "production");
    let out = site.run(&["run"], "");
    assert_eq!(out.status.code(), Some(1));
    let text = [out.stdout, out.stderr].concat();
    let text = String::from_utf8(text).unwrap();
    assert!(text.contains("VLT-E024"), "{text}");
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
