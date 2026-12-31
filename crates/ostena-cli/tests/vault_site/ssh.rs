//! The SSH side of a site with a vault: real OpenSSH servers as targets, an
//! OpenSSH client as workstation, and the right of alice between both.

#![allow(dead_code, reason = "each test uses a part of it")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ostena_core::db::Pool;
use ostena_core::functions::Functions;
use ostena_core::inventory::{self, NewRule, RuleEffect, RuleSubject, RuleTarget};
use ostena_core::login;
use ostena_crypto::p256::{SigningKey, VerifyingKey};
use ostena_crypto::pki::pkcs8_from_pem;
use ostena_ssh::cert::{self, Kind, Template};
use ostena_ssh::keys;
use ostena_tunnel::Uuid;

use crate::vault_site::{Namespace, Process, Site, WAIT, start_agent, word_after, write_private};

/// The name of the agents, in the host certificate.
pub(crate) const BASTION: &str = "bastion.lab";

pub(crate) fn key_file(path: &Path) -> VerifyingKey {
    let generated = keys::generate("test").unwrap();
    // SECRET-EXPOSURE: throwaway key of the test.
    #[expect(clippy::disallowed_methods)]
    write_private(path, generated.private.expose_secret());
    let (key, _) = keys::decode(&generated.private).unwrap();
    key.verifying_key()
}

/// Two servers with the same trust, each with its own host key: the good
/// target at `.2` and the machine of an attacker at `.3`.
pub(crate) struct Targets {
    pub(crate) dir: PathBuf,
    pub(crate) good: VerifyingKey,
    pub(crate) evil: VerifyingKey,
}

impl Targets {
    pub(crate) fn new(dir: PathBuf) -> Self {
        std::fs::create_dir(&dir).unwrap();
        let good = key_file(&dir.join("0.key"));
        let evil = key_file(&dir.join("1.key"));
        Self { dir, good, evil }
    }

    /// Writes the authorities that the server `rank` trusts.
    pub(crate) fn trust(&self, rank: usize, lines: &str) {
        std::fs::write(self.dir.join(format!("{rank}-ca.pub")), lines).unwrap();
    }

    /// Starts them, once their authorities and `authorized` are there.
    pub(crate) fn start(&self, sshd: &Path, namespace: &mut Namespace) {
        let at = self.dir.display();
        for rank in 0..2 {
            let config = self.dir.join(format!("{rank}.conf"));
            let text = format!(
                "Port 22\nListenAddress {}.{}\nHostKey {at}/{rank}.key\nPidFile none\nUsePAM no\n\
                 StrictModes no\nLogLevel VERBOSE\nPermitRootLogin prohibit-password\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                 TrustedUserCAKeys {at}/{rank}-ca.pub\nAuthorizedKeysFile {at}/authorized\n",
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

    pub(crate) fn log(&self, rank: usize) -> String {
        std::fs::read_to_string(self.dir.join(format!("{rank}.log"))).unwrap()
    }

    /// `(key id, serial)` of every login of the good target, which must all
    /// be with a certificate.
    pub(crate) fn certificates(&self) -> Vec<(String, String)> {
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

/// What `ostena login` leaves on the workstation.
pub(crate) struct Workstation {
    pub(crate) dir: PathBuf,
    /// The certificate, as the login session names it.
    pub(crate) certificate: [u8; 32],
    port: u16,
}

impl Workstation {
    pub(crate) fn new(site: &Site, user: Uuid, login: Uuid, port: u16) -> Self {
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

    /// The client that runs `command` on the target, to spawn.
    pub(crate) fn command(&self, command: &str) -> Command {
        let at = |name: &str| self.dir.join(name).display().to_string();
        let mut client = Command::new("ssh");
        client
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
            .args(["-l", "root@srv01", "127.0.0.1", command]);
        client
    }

    pub(crate) fn ssh(&self, command: &str) -> Output {
        let mut client = self.command(command);
        client.stdin(Stdio::null()).output().unwrap()
    }

    #[track_caller]
    pub(crate) fn session(&self) {
        let out = self.ssh("echo native-$((40+2))");
        assert_eq!(out.stdout, b"native-42\n", "{out:?}");
    }

    /// Refused, and the user is told `code`.
    #[track_caller]
    pub(crate) fn refused(&self, code: &str) {
        let out = self.ssh("true");
        assert!(!out.status.success());
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains(code), "{code}: {said}");
    }
}

/// The group, the target, its account and the right of alice on it.
pub(crate) async fn inventory_of(pool: &Pool, host: &str, key: &VerifyingKey) -> (Uuid, Uuid) {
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
        network: None,
        on_request: false,
    };
    inventory::create_rule(pool, &rule).await.unwrap();
    (resource, user)
}

/// The agent, started, its SSH server ready.
pub(crate) fn ready(site: &Site) -> Process {
    start_agent(
        site,
        &[
            "agent.policy_applied",
            "agent.keyset_applied",
            "agent.ssh_identity_ready",
        ],
    )
}

/// Opens the login session of `workstation` at the core, for two hours.
pub(crate) async fn log_in(pool: &Pool, session: Uuid, user: Uuid, workstation: &Workstation) {
    let mut tx = pool.begin().await.unwrap();
    let until = ostena_grant::unix_now() + 7200;
    login::open_session(&mut tx, session, user, workstation.certificate, until)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}
