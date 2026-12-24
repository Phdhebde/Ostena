//! The rotation of passwords (ADR-0038, section 12) by the real binary, and
//! the vault killed (SIGKILL) at every step of it.
//!
//! - Active Directory: the test directory of `ostena-ldap` over LDAPS, never
//!   a real domain controller.
//! - Linux: a real OpenSSH server, `sudo` and `chpasswd`, in a network and a
//!   mount namespace with a copy of `/etc`. It needs root, `ip netns`,
//!   `unshare`, `sshd` and `sudo`; skipped, and says so, without one of
//!   them.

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
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ostena_crypto::pki::pem_certificate;
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage, Versions, server_config};
use ostena_ldap::testing::{Directory, Hold, serve};
use ostena_ssh::keys;
use ostena_vault::testing::{TestDb, block_on};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use vault_site::{GROUP, Namespace, Process, Site, WAIT, open_the_vault, tcp_port, unseal};

const RESOURCE: &str = "11111111-1111-4111-8111-111111111111";
const OLD: &str = "canary-0ld-Passw0rd";
const BIND: &str = "canary-b1nd-Passw0rd";
const RESETTER: &str = "CN=ostena-rotation,OU=Service,DC=corp,DC=test";
const ACCOUNT: &str = "CN=svc-app,OU=Comptes,DC=corp,DC=test";
/// `vault.rotation.timeout_secs`.
const TIMEOUT: Duration = Duration::from_secs(3);

// -------------------------------------------------------------- the vault

/// One vault with the rotation on, and the sheet of one account.
struct Bench {
    site: Site,
    db: TestDb,
    shares: Vec<String>,
    vault: Option<Process>,
    /// The sheet.
    id: String,
}

impl Bench {
    /// The vault, open; `scope` completes `[vault.scope]`.
    fn start(name: &str, db: TestDb, rotation: &str, scope: &str) -> Self {
        let site = Site::new(name);
        site.vault_config(&db, tcp_port());
        let text = format!(
            "\n[vault.rotation]\nretry_secs = 1\ntimeout_secs = {}\n{rotation}\n\
             [[vault.scope.infrastructure]]\nrole = \"core\"\nnetworks = [\"192.0.2.1\"]\n{scope}",
            TIMEOUT.as_secs()
        );
        std::fs::OpenOptions::new()
            .append(true)
            .open(site.dir.join("vault/ostena.toml"))
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        let vault = site.start_the_vault();
        let shares = open_the_vault(&site);
        Self {
            site,
            db,
            shares,
            vault: Some(vault),
            id: String::new(),
        }
    }

    fn put(&self, options: &[&str], value: &str) -> String {
        let args = [&["vault", "secret", "put", "--stdin"], options].concat();
        self.site.ok(&args, value).trim().to_owned()
    }

    fn rotation(&self, args: &[&str]) -> (bool, String, String) {
        self.site.run(&[&["vault", "rotation"], args].concat(), "")
    }

    #[track_caller]
    fn rotated(&self, args: &[&str]) -> String {
        let (done, out, error) = self.rotation(args);
        assert!(done, "{args:?}: {out}{error}{}", self.log());
        out
    }

    fn log(&self) -> String {
        self.vault.as_ref().map_or_else(String::new, Process::seen)
    }

    /// Its line in the status.
    fn line(&self) -> Value {
        let (_, out, error) = self.rotation(&["status", "--json"]);
        let lines: Vec<Value> = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{error}"));
        lines
            .into_iter()
            .find(|l| l["id"] == self.id.as_str())
            .unwrap()
    }

    /// The version in use, and the last one kept.
    fn versions(&self) -> (u64, u64) {
        let shown = self
            .site
            .ok(&["vault", "secret", "show", &self.id, "--json"], "");
        let shown: Value = serde_json::from_str(&shown).unwrap();
        (
            shown["sheet"]["current_version"].as_u64().unwrap(),
            shown["versions"][0]["version"].as_u64().unwrap(),
        )
    }

    /// Waits for a rotation to be over, without asking for anything.
    fn settled(&self) {
        let start = Instant::now();
        loop {
            let line = self.line();
            if line["stage"].is_null() && line["ordered"].is_null() {
                return;
            }
            assert!(start.elapsed() < WAIT, "{line} {}", self.log());
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// No warning, no chance to write anything.
    fn kill(&mut self) {
        let mut vault = self.vault.take().unwrap();
        vault.child.kill().unwrap();
        vault.child.wait().unwrap();
    }

    fn restart(&mut self) {
        self.vault = Some(self.site.start_the_vault());
        unseal(&self.site, &self.shares);
    }

    /// What the database says, the vault being dead.
    async fn stage(&self) -> Option<String> {
        let pool = self.db.owner_pool().await;
        let stage = sqlx::query_scalar("SELECT stage FROM rotation")
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        stage
    }

    /// The password in use is the one of the target: the vault tries it.
    fn is_valid(&self) {
        self.rotated(&["check", &self.id]);
        self.settled();
        assert!(self.line()["last_code"].is_null(), "{}", self.line());
    }

    /// Nothing secret in the logs, the vault is whole.
    async fn end(mut self, secrets: &[&str]) {
        self.site.ok(&["vault", "secret", "check"], "");
        self.vault.take().unwrap().stop();
        let log = std::fs::read_to_string(self.site.dir.join("vault/service.log")).unwrap();
        for secret in secrets {
            assert!(!log.contains(secret));
        }
        self.db.drop_database().await;
    }
}

fn until(what: &str, bench: &Bench, reached: impl Fn() -> bool) {
    let start = Instant::now();
    while !reached() {
        assert!(start.elapsed() < WAIT, "{what} {}", bench.log());
        std::thread::sleep(Duration::from_millis(20));
    }
}

// ------------------------------------------------------- Active Directory

/// A domain controller: LDAPS on an address of this host, which only the
/// development mode lets the vault join.
#[derive(Clone)]
struct Controller {
    directory: Arc<Mutex<Directory>>,
    /// Accepts the connections, and goes no further.
    stalls: Arc<AtomicBool>,
    stalled: Arc<AtomicUsize>,
    port: u16,
}

impl Controller {
    async fn start(ca: &TargetCa) -> Self {
        let certificate = ca
            .issue(
                KeyKind::Rsa2048,
                &["dc1.corp.test"],
                Some(Usage::ServerAuth),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(server_config(&certificate, Versions::Tls13).unwrap());
        let listener = TcpListener::bind("127.0.0.2:0").await.unwrap();
        let mut directory = Directory::new();
        for (dn, password) in [(RESETTER, BIND), (ACCOUNT, OLD)] {
            directory.add(dn, &[]);
            directory.set_password(dn, password);
        }
        directory.delegate_reset(RESETTER);
        let this = Self {
            directory: Arc::new(Mutex::new(directory)),
            stalls: Arc::default(),
            stalled: Arc::default(),
            port: listener.local_addr().unwrap().port(),
        };
        let served = this.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                if served.stalls.load(Ordering::SeqCst) {
                    served.stalled.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        tokio::time::sleep(WAIT).await;
                        drop(tcp);
                    });
                    continue;
                }
                let (acceptor, directory) = (acceptor.clone(), Arc::clone(&served.directory));
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let _ = serve(directory, tls).await;
                    }
                });
            }
        });
        this
    }

    fn directory(&self) -> MutexGuard<'_, Directory> {
        self.directory
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn is_old(&self) -> bool {
        self.directory().has_password(ACCOUNT, OLD)
    }
}

/// Where the vault is killed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The next password is drawn, its commit is not done.
    Preparing,
    /// It is committed; the controller is being joined.
    Joining,
    /// Its commit before the sending is not done.
    Starting,
    /// The controller received the reset, and did nothing.
    Sent,
    /// The controller did it; the vault has no answer.
    Applied,
    /// The proof was asked for; the vault has no answer.
    Proving,
    /// The controller proved it; the commit is not done.
    Concluding,
}

#[test]
#[expect(clippy::too_many_lines, reason = "one scenario, on one vault")]
fn an_account_of_a_directory_is_rotated_whatever_kills_the_vault() {
    block_on(async {
        let name = "an_account_of_a_directory_is_rotated_whatever_kills_the_vault";
        let Some(db) = TestDb::create(name).await else {
            return;
        };
        let ca = TargetCa::new("Corp CA").unwrap();
        let controller = Controller::start(&ca).await;
        let anchor = std::env::temp_dir().join(format!("ov-rotation-ca-{}", std::process::id()));
        std::fs::write(&anchor, pem_certificate(ca.anchor().certificate())).unwrap();
        let port = controller.port;
        let mut bench = Bench::start(
            "rotation-ad",
            db,
            &format!("directory_ca = \"{}\"\n", anchor.display()),
            &format!(
                "[[vault.scope.allow]]\nnetworks = [\"127.0.0.0/8\"]\nports = [\"{port}\"]\n\
                 [[vault.scope.floor_exceptions]]\nnetwork = \"127.0.0.2/32\"\nreason = \"test\"\n"
            ),
        );
        let account = |host: &str| {
            let server = format!("{host}:{port},pki-name=dc1.corp.test");
            let options = ["--type", "rotation-account", "--account", RESETTER];
            bench.put(&[&options[..], &["--destination", &server]].concat(), BIND)
        };
        // One names the bastion host itself: never joined.
        let (credential, forbidden) = (account("127.0.0.2"), account("127.0.0.1"));
        let options = ["--resource", RESOURCE, "--group", GROUP, "--account"];
        let destination = [
            "--destination",
            "srv1.corp.test:3389,pki-name=srv1.corp.test",
        ];
        let id = bench.put(&[&options[..], &["svc-app"], &destination].concat(), OLD);
        bench.id.clone_from(&id);
        let set = |credential: &str| {
            let ad = ["set", &id, "--ad-dn", ACCOUNT, "--credential", credential];
            bench.rotated(&ad);
        };
        set(&forbidden);
        let (done, _, error) = bench.rotation(&["run", &id, "--wait", "1"]);
        assert!(!done && error.contains("SCP-"), "{error}");
        assert_eq!(bench.stage().await.as_deref(), Some("prepared"));
        assert!(controller.is_old());
        set(&credential);
        bench.rotated(&["run", &id, "--wait", "30"]);
        // Its first draw went with the former settings, unsent.
        assert_eq!(bench.versions(), (3, 3));
        assert!(!controller.is_old());
        bench.is_valid();

        let mut version = 3;
        for step in [
            Step::Preparing,
            Step::Joining,
            Step::Starting,
            Step::Sent,
            Step::Applied,
            Step::Proving,
            Step::Concluding,
        ] {
            // A password of the test, to tell whether the target changed.
            controller.directory().set_password(ACCOUNT, OLD);
            bench
                .site
                .ok(&["vault", "secret", "new-version", &id, "--stdin"], OLD);
            version += 1;
            let held = controller.directory().held();
            let mut lock = None;
            match step {
                Step::Preparing | Step::Starting | Step::Joining => {
                    controller.stalls.store(true, Ordering::SeqCst);
                }
                Step::Sent => controller.directory().hold(Hold::BeforeReset),
                Step::Applied | Step::Concluding => controller.directory().hold(Hold::AfterReset),
                Step::Proving => controller.directory().hold(Hold::Bind),
            }
            let stalled = controller.stalled.load(Ordering::SeqCst);
            if step == Step::Preparing {
                // Ordered behind its back: the order needs the journal too.
                lock = Some(bench.db.lock_journal().await);
                bench
                    .db
                    .execute("UPDATE rotation SET ordered = 'rotate', not_before = now()")
                    .await;
            } else {
                bench.rotated(&["run", &id]);
            }
            match step {
                Step::Preparing => {}
                Step::Joining | Step::Starting => {
                    until("joined", &bench, || {
                        controller.stalled.load(Ordering::SeqCst) > stalled
                    });
                }
                _ => until("held", &bench, || controller.directory().held() > held),
            }
            if step == Step::Starting {
                // The present attempt fails; the next one waits to record.
                until("failed", &bench, || bench.line()["failures"] != 0);
                lock = Some(bench.db.lock_journal().await);
                controller.stalls.store(false, Ordering::SeqCst);
            }
            if step == Step::Concluding {
                lock = Some(bench.db.lock_journal().await);
            }
            if let Some(lock) = &lock {
                lock.wait_for_a_record().await;
            }
            bench.kill();
            if let Some(lock) = lock {
                lock.release().await;
            }
            controller.stalls.store(false, Ordering::SeqCst);

            let applied = matches!(step, Step::Applied | Step::Proving | Step::Concluding);
            assert_eq!(controller.is_old(), !applied, "{step:?}");
            let stage = match step {
                Step::Preparing => None,
                Step::Joining | Step::Starting => Some("prepared"),
                _ => Some("applying"),
            };
            assert_eq!(bench.stage().await.as_deref(), stage, "{step:?}");

            // Nothing is asked for: it goes on by itself.
            bench.restart();
            bench.settled();
            version += 1;
            // One version more, in use: no other was drawn.
            assert_eq!(bench.versions(), (version, version), "{step:?}");
            assert!(!controller.is_old(), "{step:?}");
            bench.is_valid();
            eprintln!("vault killed while {step:?} (stage {stage:?}): version {version} valid");
        }

        // Changed behind the vault: found out, and said.
        controller.directory().set_password(ACCOUNT, "by hand");
        bench.rotated(&["check", "--all"]);
        until("incident", &bench, || bench.line()["stage"] == "incident");
        let (done, out, _) = bench.rotation(&["status"]);
        assert!(!done && out.contains("INCIDENT"), "{out}");
        bench.site.ok(
            &["vault", "secret", "new-version", &id, "--stdin"],
            "by hand",
        );
        bench.rotated(&["run", &id, "--wait", "30"]);
        bench.is_valid();
        std::fs::remove_file(&anchor).unwrap();
        bench.end(&[OLD, BIND, "by hand"]).await;
    });
}

// ------------------------------------------------------------------ Linux

fn found(program: &str) -> Option<PathBuf> {
    ["/usr/sbin", "/usr/bin"]
        .iter()
        .map(|dir| Path::new(dir).join(program))
        .find(|path| path.exists())
}

/// A Linux machine: its own network, its own `/etc`, and a `chpasswd` that
/// stops where the test asks.
struct Machine {
    dir: PathBuf,
    namespace: Namespace,
    host_key: String,
}

impl Machine {
    fn new(dir: PathBuf, namespace: Namespace) -> Self {
        std::fs::create_dir(&dir).unwrap();
        let generated = keys::generate("host").unwrap();
        // SECRET-EXPOSURE: throwaway key of the test.
        #[expect(clippy::disallowed_methods)]
        vault_site::write_private(&dir.join("host.key"), generated.private.expose_secret());
        let public = keys::parse_public_line(&generated.public).unwrap();
        Self {
            dir,
            namespace,
            host_key: keys::fingerprint(&public),
        }
    }

    /// Starts it, with the authority `ca` of the vault.
    fn start(&mut self, sshd: &Path, ca: &str) {
        let at = self.dir.display().to_string();
        let etc = self.dir.join("etc");
        let copied = Command::new("cp").args(["-a", "/etc"]).arg(&etc).status();
        assert!(copied.unwrap().success());
        for (file, lines) in [
            (
                "passwd",
                "ostena-rotation:x:61001:61001::/tmp:/bin/sh\nsvc-app:x:61002:61002::/tmp:/bin/sh\n",
            ),
            ("group", "ostena-rotation:x:61001:\nsvc-app:x:61002:\n"),
            (
                "shadow",
                "ostena-rotation:*:20000:0:99999:7:::\nsvc-app:*:20000:0:99999:7:::\n",
            ),
        ] {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(etc.join(file))
                .unwrap();
            file.write_all(lines.as_bytes()).unwrap();
        }
        std::fs::write(
            etc.join("sudoers"),
            "root ALL=(ALL) ALL\nostena-rotation ALL=(root) NOPASSWD: /usr/sbin/chpasswd \"\"\n",
        )
        .unwrap();
        std::fs::write(self.dir.join("ca.pub"), ca).unwrap();
        std::fs::write(
            self.dir.join("sshd.conf"),
            format!(
                "Port 22\nListenAddress {}.2\nHostKey {at}/host.key\nPidFile none\nUsePAM no\n\
                 StrictModes no\nLogLevel VERBOSE\nPasswordAuthentication yes\n\
                 KbdInteractiveAuthentication no\nTrustedUserCAKeys {at}/ca.pub\n",
                self.namespace.net
            ),
        )
        .unwrap();
        // `gate` holds the name of the step to stop at; `held` says so.
        std::fs::write(
            self.dir.join("chpasswd"),
            format!(
                "#!/bin/sh\nstop() {{ if [ \"$(cat {at}/gate 2>/dev/null)\" = \"$1\" ]; then \
                 rm {at}/gate; touch {at}/held; sleep 60; fi; }}\n\
                 line=$(cat)\nstop before\nprintf '%s\\n' \"$line\" | {at}/chpasswd.real || exit 1\n\
                 stop after\n"
            ),
        )
        .unwrap();
        let mut start = String::from("set -e\n");
        for command in [
            format!("cp -p /usr/sbin/chpasswd {at}/chpasswd.real"),
            format!("chmod 755 {at}/chpasswd"),
            format!("mount --bind {at}/etc /etc"),
            format!("mount --bind {at}/chpasswd /usr/sbin/chpasswd"),
            format!("printf '%s' 'svc-app:{OLD}' | {at}/chpasswd.real"),
            "mkdir -p /run/sshd".into(),
            format!("exec {} -D -e -f {at}/sshd.conf", sshd.display()),
        ] {
            writeln!(start, "{command}").unwrap();
        }
        let log = std::fs::File::create(self.dir.join("sshd.log")).unwrap();
        let child = self
            .namespace
            .command(Path::new("unshare"))
            .args(["--mount", "--propagation", "private", "sh", "-c", &start])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        self.namespace.processes.push(child);
        let start = Instant::now();
        while !self.log().contains("Server listening") {
            assert!(start.elapsed() < WAIT, "{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("sshd.log")).unwrap()
    }

    /// The hash of the password of the account, as the machine keeps it.
    fn hash(&self) -> String {
        let shadow = std::fs::read_to_string(self.dir.join("etc/shadow")).unwrap();
        let line = shadow.lines().find(|l| l.starts_with("svc-app:")).unwrap();
        line.split(':').nth(1).unwrap().to_owned()
    }

    fn stop_at(&self, step: &str) {
        let _ = std::fs::remove_file(self.dir.join("held"));
        std::fs::write(self.dir.join("gate"), step).unwrap();
    }

    fn is_held(&self) -> bool {
        self.dir.join("held").exists()
    }
}

#[test]
fn an_account_of_a_linux_machine_is_rotated_whatever_kills_the_vault() {
    block_on(async {
        let name = "an_account_of_a_linux_machine_is_rotated_whatever_kills_the_vault";
        let (Some(sshd), Some(_), Some(_)) = (found("sshd"), found("sudo"), found("unshare"))
        else {
            eprintln!("{name} : sauté (sshd, sudo ou unshare absent)");
            return;
        };
        let Some(namespace) = Namespace::new("10.217", 'p') else {
            eprintln!("{name} : sauté (root et ip netns nécessaires)");
            return;
        };
        let Some(db) = TestDb::create(name).await else {
            return;
        };
        let net = namespace.net.clone();
        let mut bench = Bench::start(
            "rotation-ssh",
            db,
            "",
            &format!("[[vault.scope.allow]]\nnetworks = [\"{net}.0/24\"]\nports = [\"22\"]\n"),
        );
        let mut machine = Machine::new(bench.site.dir.join("machine"), namespace);
        machine.start(&sshd, &bench.site.ok(&["vault", "ssh-ca"], ""));
        let options = ["--resource", RESOURCE, "--group", GROUP, "--account"];
        let destination = [
            "--destination",
            "srv1.corp.test:3389,pki-name=srv1.corp.test",
        ];
        let id = bench.put(&[&options[..], &["svc-app"], &destination].concat(), OLD);
        bench.id.clone_from(&id);
        let server = format!("{net}.2:22,ssh-host-key={}", machine.host_key);
        let linux = ["--linux", &server, "--linux-user", "ostena-rotation"];
        bench.rotated(&[&["set", &id][..], &linux].concat());
        let first = machine.hash();
        bench.is_valid();
        bench.rotated(&["run", &id, "--wait", "30"]);
        assert_eq!(bench.versions(), (2, 2));
        assert_ne!(machine.hash(), first);
        bench.is_valid();

        // Killed during the command, before and after what it does.
        let mut version = 2;
        for (step, applied) in [("before", false), ("after", true)] {
            let before = machine.hash();
            machine.stop_at(step);
            bench.rotated(&["run", &id]);
            until("held", &bench, || machine.is_held());
            bench.kill();
            assert_eq!(machine.hash() != before, applied, "{step}");
            assert_eq!(bench.stage().await.as_deref(), Some("applying"));
            bench.restart();
            bench.settled();
            version += 1;
            assert_eq!(bench.versions(), (version, version), "{step}");
            assert_ne!(machine.hash(), before);
            bench.is_valid();
        }

        // The certificate opens the command and nothing else, and the
        // passwords went through no argument.
        let log = machine.log();
        assert!(
            log.contains("Accepted publickey for ostena-rotation"),
            "{log}"
        );
        assert!(log.contains("forced-command (key-option) '/usr/bin/sudo -n /usr/sbin/chpasswd'"));
        // Another host key at this address: nothing is sent.
        let hash = machine.hash();
        let other = format!("{net}.2:22,ssh-host-key=SHA256:{}", "A".repeat(43));
        let linux = ["--linux", &other, "--linux-user", "ostena-rotation"];
        bench.rotated(&[&["set", &id][..], &linux].concat());
        let (done, _, error) = bench.rotation(&["run", &id, "--wait", "2"]);
        assert!(!done && error.contains("SSH-"), "{error}");
        assert_eq!(bench.stage().await.as_deref(), Some("prepared"));
        assert_eq!(machine.hash(), hash);
        bench.end(&[OLD]).await;
    });
}
