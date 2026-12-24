//! The authority of the SSH certificates replaced under a real site
//! (ADR-0038, section 11): the real binary as vault, core and agent, two
//! real OpenSSH servers and an OpenSSH client. One session stays open from
//! the first step to the last; others are opened at every step, and `sshd`
//! says which authority signed their certificate. The vault is killed
//! (SIGKILL) in the middle of the steps and after them.
//!
//! As `vault_ssh.rs`, it needs root, `ip netns`, `ssh`, `sshd` and a
//! PostgreSQL server; skipped, and says so, without one of them.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers outside #[test] functions"
)]

#[path = "vault_site/ssh.rs"]
mod ssh_site;
mod vault_site;

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;

use ostena_core::inventory;
use ostena_core::login;
use ostena_core::testing::block_on;
use ostena_ssh::keys;
use ostena_tunnel::Uuid;
use ssh_site::{BASTION, Targets, Workstation, inventory_of, log_in, ready};
use vault_site::{
    Extra, GROUP, Namespace, Process, Site, enrol_with_the_core, open_the_vault, reconciled,
    tcp_port, unseal, word_after,
};

/// The vault of the site, that the test kills.
struct Vault<'a> {
    site: &'a Site,
    db: &'a ostena_vault::testing::TestDb,
    runtime: &'a tokio::runtime::Runtime,
    shares: Vec<String>,
    process: Option<Process>,
}

impl Vault<'_> {
    #[track_caller]
    fn ca(&self, args: &[&str]) -> String {
        self.site.ok(&[&["vault", "ssh-ca"], args].concat(), "")
    }

    #[track_caller]
    fn refused(&self, args: &[&str], code: &str) {
        let args = [&["vault", "ssh-ca"], args].concat();
        self.site.refused(&args, "", code);
    }

    /// Killed, started and opened again.
    fn killed(&mut self) {
        drop(self.process.take());
        self.process = Some(self.site.start_the_vault());
        unseal(self.site, &self.shares);
        // Grants older than the opening of the vault, clocks aside, are
        // refused.
        std::thread::sleep(Duration::from_secs(6));
    }

    /// Killed while `args` is being done: all is written, not committed.
    fn killed_during(&mut self, args: &[&str]) {
        let before = self.printed();
        let lock = self.runtime.block_on(self.db.lock_journal());
        let mut command = self
            .site
            .command(&[&["vault", "ssh-ca"], args].concat())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.runtime.block_on(lock.wait_for_a_record());
        assert!(command.try_wait().unwrap().is_none(), "{args:?} is over");
        drop(self.process.take());
        assert!(!command.wait().unwrap().success());
        self.runtime.block_on(lock.release());
        self.process = Some(self.site.start_the_vault());
        unseal(self.site, &self.shares);
        std::thread::sleep(Duration::from_secs(6));
        assert_eq!(self.printed(), before, "{args:?}");
    }

    /// The fingerprints of the lines printed, the one in use first.
    fn printed(&self) -> Vec<String> {
        let lines = self.ca(&[]);
        lines
            .lines()
            .map(|l| keys::fingerprint(&keys::parse_public_line(l).unwrap()))
            .collect()
    }
}

/// A session that answers each line it is given.
struct Kept {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    said: usize,
}

impl Kept {
    fn open(native: &Workstation) -> Self {
        let mut child = native
            .command("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut kept = Self {
            child,
            stdin,
            stdout,
            said: 0,
        };
        kept.answers();
        kept
    }

    #[track_caller]
    fn answers(&mut self) {
        self.said += 1;
        let line = format!("still here {}\n", self.said);
        self.stdin.write_all(line.as_bytes()).unwrap();
        let mut read = String::new();
        self.stdout.read_line(&mut read).unwrap();
        assert_eq!(read, line);
    }

    fn close(mut self) {
        drop(self.stdin);
        assert!(self.child.wait().unwrap().success());
    }
}

/// A new session opens, with a certificate of `authority`; the one kept
/// goes on.
#[track_caller]
fn opens(native: &Workstation, kept: &mut Kept, targets: &Targets, authority: &str) {
    native.session();
    kept.answers();
    let log = targets.log(0);
    let last = log.lines().rfind(|l| l.contains("Accepted publickey"));
    let last = last.unwrap();
    assert!(last.contains(&format!("CA ECDSA {authority}")), "{last}");
}

#[test]
#[expect(clippy::too_many_lines, reason = "one scenario, on one site")]
fn the_ssh_authority_is_replaced_under_open_sessions_whatever_kills_the_vault() {
    let name = "the_ssh_authority_is_replaced";
    let sshd = Path::new("/usr/sbin/sshd");
    if !sshd.exists() || Command::new("ssh").arg("-V").output().is_err() {
        eprintln!("test skipped: no OpenSSH client or server");
        return;
    }
    let Some(core_db) = block_on(ostena_core::testing::TestDb::create(name)) else {
        return;
    };
    let Some(mut namespace) = Namespace::new("10.218", 'c') else {
        eprintln!("test skipped: no network namespace (root and `ip netns` needed)");
        block_on(core_db.drop_database());
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let vault_db = block_on(ostena_vault::testing::TestDb::create(name)).unwrap();
    let site = Site::new("ssh-ca");
    let targets = Targets::new(site.dir.join("targets"));
    let net = namespace.net.clone();
    let host = |rank: usize| format!("{net}.{}", rank + 2);

    // The vault, allowed to join the targets.
    let port = tcp_port();
    site.vault_config(&vault_db, port);
    std::fs::OpenOptions::new()
        .append(true)
        .open(site.dir.join("vault/ostena.toml"))
        .unwrap()
        .write_all(
            format!(
                "\n[vault.rotation]\ntimeout_secs = 5\n\n[[vault.scope.infrastructure]]\n\
                 role = \"core\"\nnetworks = [\"192.0.2.1\"]\n\n[[vault.scope.allow]]\n\
                 networks = [\"{net}.0/24\"]\nports = [\"22\"]\n"
            )
            .as_bytes(),
        )
        .unwrap();
    let process = site.start_the_vault();
    let mut vault = Vault {
        site: &site,
        db: &vault_db,
        runtime: &runtime,
        shares: open_the_vault(&site),
        process: Some(process),
    };
    let first = vault.printed().remove(0);
    let first_line = vault.ca(&[]);
    for rank in 0..2 {
        targets.trust(rank, &first_line);
    }
    let known = site.vault_status().unwrap();
    let known = known["authority"].as_str().unwrap();
    let link = format!("address = \"127.0.0.1:{port}\"\nauthority_fingerprint = \"{known}\"\n");

    // The core, the agent, the right of alice and her workstation.
    let native = tcp_port();
    let extra = Extra {
        agent: format!(
            "\n[[agent.scope.allow]]\nnetworks = [\"10.218.0.0/16\"]\nports = [\"22\"]\n\n\
             [agent.ssh]\nlisten = [\"127.0.0.1:{native}\"]\n"
        ),
        ..Extra::default()
    };
    site.bastion_config(&core_db, &link, &extra);
    site.ok(&["core", "migrate"], "");
    let core = site.start("core");
    core.wait_for("core.started");
    let pool = runtime.block_on(core_db.pool());
    let group = Some(Uuid::parse(GROUP).unwrap());
    let names = [BASTION.into()];
    let created = inventory::create_group(&pool, group, "lab", &names);
    runtime.block_on(created).unwrap();
    let policy = site.path("core/policy.toml");
    let allowed = "[[allow]]\nnetworks = [\"10.218.0.0/16\"]\nports = [\"22\"]\n";
    std::fs::write(&policy, allowed).unwrap();
    site.ok(&["core", "group", "policy", "lab", &policy], "");
    let (resource, user) = runtime.block_on(inventory_of(&pool, &host(0), &targets.good));
    let source = ["core", "account", "source", "--resource", "srv01", "root"];
    site.ok(&[&source[..], &["vault"]].concat(), "");
    let printed = site.ok(&["core", "vault", "pair", "--stdin"], &site.token(None));
    let id = word_after(&printed, "ostena vault peer confirm ");
    let fingerprint = word_after(&printed, "--fingerprint ");
    let confirm = ["vault", "peer", "confirm", &id, "--fingerprint"];
    site.ok(&[&confirm[..], &[&fingerprint]].concat(), "");
    let agent_id = enrol_with_the_core(&site, &core);
    let token = site.token(Some(&agent_id));
    site.ok(&["agent", "vault-enroll", "--stdin"], &token);
    site.ok(
        &["vault", "peer", "addresses", &agent_id, &format!("{net}.1")],
        "",
    );
    // One sheet, two machines: the second one is an access too.
    let resource = resource.to_string();
    let mut put = vec!["vault", "secret", "put", "--type", "ssh-certificate"];
    put.extend(["--resource", &resource, "--group", GROUP]);
    put.extend(["--account", "root"]);
    let destinations = [(0, &targets.good), (1, &targets.evil)]
        .map(|(rank, key)| format!("{}:22,ssh-host-key={}", host(rank), keys::fingerprint(key)));
    for destination in &destinations {
        put.extend(["--destination", destination]);
    }
    site.ok(&put, "");
    let session = login::new_session_id().unwrap();
    let native = Workstation::new(&site, user, session, native);
    runtime.block_on(log_in(&pool, session, user, &native));
    std::thread::sleep(Duration::from_secs(6));
    let agent = ready(&site);
    std::fs::write(targets.dir.join("authorized"), "").unwrap();
    targets.start(sshd, &mut namespace);
    let mut kept = Kept::open(&native);
    opens(&native, &mut kept, &targets, &first);

    // Prepared, once not killed on the way.
    vault.killed_during(&["prepare"]);
    opens(&native, &mut kept, &targets, &first);
    vault.ca(&["prepare"]);
    vault.killed();
    let both = vault.printed();
    let new = both[1].clone();
    assert_eq!((both.len(), &both[0]), (2, &first));
    opens(&native, &mut kept, &targets, &first);

    // The targets get both lines one after the other: no switch meanwhile.
    vault.refused(&["switch"], "VLT-E036");
    vault.refused(&["check"], "2 accès sur 2");
    let lines = vault.ca(&[]);
    targets.trust(0, &lines);
    let (done, out, _) = site.run(&["vault", "ssh-ca", "check"], "");
    assert!(!done, "{out}");
    let on = |rank: usize| format!("root@{}:22  ", host(rank));
    assert!(out.contains(&format!("{}confirmé par une connexion", on(0))));
    assert!(
        out.contains(&format!("{}REFUSE la nouvelle", on(1))),
        "{out}"
    );
    vault.refused(&["switch"], &format!("root@{}:22", host(1)));
    // The second one by its file, as if the vault did not reach it.
    targets.trust(1, &lines);
    let server = format!("{}:22", host(1));
    let file = targets.dir.join("1-ca.pub").display().to_string();
    vault.ca(&["confirm", &server, "--file", &file]);
    opens(&native, &mut kept, &targets, &first);

    // Switched, back, and switched again.
    vault.killed_during(&["switch"]);
    opens(&native, &mut kept, &targets, &first);
    vault.ca(&["switch"]);
    opens(&native, &mut kept, &targets, &new);
    vault.killed();
    opens(&native, &mut kept, &targets, &new);
    vault.ca(&["revert"]);
    opens(&native, &mut kept, &targets, &first);
    vault.ca(&["switch"]);
    opens(&native, &mut kept, &targets, &new);

    // The last certificate of the former one was signed just now.
    let withdraw = ["withdraw", "--fingerprint", &first];
    vault.refused(&withdraw, "un certificat signé avant");
    vault.refused(&["withdraw", "--fingerprint", &new], "VLT-E021");
    ostena_vault::testing::block_on(
        vault_db
            .execute("UPDATE released_grant SET released_at = released_at - interval '10 minutes'"),
    );
    vault.killed_during(&withdraw);
    assert_eq!(vault.printed().len(), 2);
    opens(&native, &mut kept, &targets, &new);
    vault.ca(&withdraw);
    vault.killed();
    assert_eq!(vault.printed(), [new.as_str()]);
    opens(&native, &mut kept, &targets, &new);
    // The former line leaves the targets last.
    for rank in 0..2 {
        targets.trust(rank, &vault.ca(&[]));
    }
    opens(&native, &mut kept, &targets, &new);
    kept.close();

    // The two journals tell the same story, the chain of the vault whole
    // through its four steps and its kills.
    let (exit, text) = reconciled(&site, "replaced");
    assert!(exit == 0 && text.contains("Écarts : 0"), "{exit} {text}");

    runtime.block_on(pool.close());
    drop((agent, core, vault));
    drop((site, namespace));
    block_on(vault_db.drop_database());
    block_on(core_db.drop_database());
}
