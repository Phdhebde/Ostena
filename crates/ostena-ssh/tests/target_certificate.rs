//! The certificates of the vault (ADR-0038, section 11) in front of a real
//! OpenSSH server: what it accepts, what it refuses, and what it writes down
//! of them. The server runs as the user of the test, who is the account of
//! the target. Skipped without `sshd`, unless `OSTENA_REQUIRE_SSHD=1`.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stderr,
    clippy::panic,
    reason = "test helpers outside #[test] functions; notices go to stderr"
)]

mod common;

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Dir, dir, events, events_with, keygen, load, loopback, openssh, point, public};
use ostena_common::secret::SecretBytes;
use ostena_crypto::p256::SigningKey;
use ostena_grant::Rights;
use ostena_session::Driver;
use ostena_ssh::cert::format_uuid;
use ostena_ssh::driver::{Credentials, SessionCredential, SshDriver, TargetParams, TargetSession};
use ostena_ssh::target_cert::{self, Issued, Session, Source};
use ostena_ssh::{SshError, keys};

const JTI: [u8; 16] = [0x5a; 16];

/// A certificate ready to serve, or none.
#[derive(Debug)]
struct Ready(Option<SessionCredential>);

impl Credentials for Ready {
    fn obtain(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<SessionCredential, SshError>> + Send + '_>> {
        let credential = self.0.clone();
        Box::pin(async { credential.ok_or(SshError::NoCredential("VLT-E001".into())) })
    }
}

struct Sshd {
    child: Child,
    port: u16,
    log: Arc<Mutex<Vec<String>>>,
    host_key: ostena_crypto::p256::VerifyingKey,
    /// The permanent key of the agent, that the target accepts too.
    agent: PathBuf,
    account: String,
    authority: SigningKey,
    _dir: Dir,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn whoami() -> String {
    let out = Command::new("id").arg("-un").output().unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

impl Sshd {
    /// A server that trusts its own authority, and `authorized` as the key
    /// of the agent.
    fn start(name: &str) -> Option<Self> {
        events();
        let sshd = ["/usr/sbin/sshd", "/usr/bin/sshd"].map(PathBuf::from);
        let (Some(sshd), Some(keygen_bin)) =
            (sshd.into_iter().find(|p| p.exists()), openssh("ssh-keygen"))
        else {
            assert!(
                std::env::var("OSTENA_REQUIRE_SSHD").as_deref() != Ok("1"),
                "sshd introuvable alors que OSTENA_REQUIRE_SSHD=1"
            );
            eprintln!("sshd introuvable : test sauté");
            return None;
        };
        let dir = dir(name);
        let (host, host_line) = keygen(&keygen_bin, &dir.0, "host");
        let (agent, agent_line) = keygen(&keygen_bin, &dir.0, "agent");
        let (authority, _) = SigningKey::generate().unwrap();
        let line = keys::public_line(&authority.verifying_key(), "ostena-vault");
        std::fs::write(dir.0.join("ca.pub"), line).unwrap();
        std::fs::write(dir.0.join("authorized"), agent_line).unwrap();
        // Free when it is asked; taken again at once by the server.
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let at = dir.0.display();
        let config = format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile none\nUsePAM no\n\
             StrictModes no\nLogLevel VERBOSE\nPermitRootLogin prohibit-password\n\
             PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
             TrustedUserCAKeys {at}/ca.pub\nAuthorizedKeysFile {at}/authorized\n",
            host.display()
        );
        let file = dir.0.join("sshd_config");
        std::fs::write(&file, config).unwrap();
        let mut child = Command::new(sshd)
            .args(["-D", "-e", "-f"])
            .arg(&file)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        let stderr = child.stderr.take().unwrap();
        std::thread::spawn({
            let log = log.clone();
            move || {
                for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                    log.lock().unwrap().push(line);
                }
            }
        });
        let started = Self {
            child,
            port,
            log,
            host_key: point(&public(&host_line)),
            agent,
            account: whoami(),
            authority,
            _dir: dir,
        };
        started.logged("Server listening");
        Some(started)
    }

    /// Waits for a line of the log with `text`.
    fn logged(&self, text: &str) -> String {
        for _ in 0..500 {
            let log = self.log.lock().unwrap();
            if let Some(line) = log.iter().find(|l| l.contains(text)) {
                return line.clone();
            }
            drop(log);
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("« {text} » absent : {:#?}", self.log.lock().unwrap());
    }

    /// Joins it, as the agent does.
    async fn join(&self, label: &str, own: Option<Ready>) -> Result<TargetSession, SshError> {
        let params = TargetParams {
            channels: None,
            credentials: own.map(|c| Arc::new(c) as Arc<dyn Credentials>),
            host_key: self.host_key,
            account: self.account.clone(),
            label: label.to_owned(),
        };
        SshDriver::new(Arc::new(load(&self.agent)))
            .connect(&loopback(self.port).await, params, Duration::from_secs(10))
            .await
    }
}

/// What a test changes of a right certificate.
struct Wanted<'a> {
    account: &'a str,
    rights: Rights,
    now: u64,
    from: &'a str,
    authority: &'a SigningKey,
}

impl<'a> Wanted<'a> {
    fn right(sshd: &'a Sshd) -> Self {
        Self {
            account: &sshd.account,
            rights: Rights::NONE,
            now: ostena_grant::unix_now(),
            from: "127.0.0.1",
            authority: &sshd.authority,
        }
    }

    fn issue(&self) -> (Issued, Ready) {
        let file: SecretBytes = keys::generate("").unwrap().private;
        let (key, _) = keys::decode(&file).unwrap();
        let session = Session {
            key: &key.verifying_key(),
            account: self.account,
            jti: JTI,
            rights: self.rights,
            now: self.now,
        };
        let from = [Source::parse(self.from).unwrap()];
        let issued = target_cert::issue(&session, &from, self.authority).unwrap();
        let own = SessionCredential::new(&file, &issued.blob).unwrap();
        (issued, Ready(Some(own)))
    }
}

async fn output(session: &TargetSession, command: &str) -> String {
    let mut channel = session.open_session().await.unwrap();
    channel.exec(true, command).await.unwrap();
    let mut out = Vec::new();
    while let Some(message) = channel.wait().await {
        if let russh::ChannelMsg::Data { data } = message {
            out.extend_from_slice(&data);
        }
    }
    String::from_utf8(out).unwrap()
}

#[test]
fn a_real_server_takes_the_certificate_and_names_it_in_its_log() {
    let Some(sshd) = Sshd::start("target-cert-ok") else {
        return;
    };
    let (issued, own) = Wanted::right(&sshd).issue();
    common::runtime().block_on(async {
        let session = sshd.join("cert-ok", Some(own)).await.unwrap();
        assert_eq!(output(&session, "echo $USER-ok").await.trim(), {
            format!("{}-ok", sshd.account)
        });
        session.close().await;
    });
    let line = sshd.logged("Accepted publickey");
    let ca = keys::fingerprint(&sshd.authority.verifying_key());
    let id = format!(
        "ID {} (serial {}) CA ECDSA {ca}",
        format_uuid(&JTI),
        issued.serial
    );
    assert!(line.contains(&id), "{line}");
    assert!(line.contains("ECDSA-CERT"), "{line}");
}

#[test]
fn a_real_server_refuses_every_other_certificate() {
    let Some(sshd) = Sshd::start("target-cert-no") else {
        return;
    };
    let (stranger, _) = SigningKey::generate().unwrap();
    let right = || Wanted::right(&sshd);
    let past = ostena_grant::unix_now() - target_cert::VALIDITY_SECS - 1;
    for (label, wanted, why) in [
        (
            "cert-expired",
            Wanted {
                now: past,
                ..right()
            },
            "Certificate invalid: expired",
        ),
        (
            "cert-principal",
            Wanted {
                account: "someone-else",
                ..right()
            },
            "Certificate invalid: name is not a listed principal",
        ),
        (
            "cert-authority",
            Wanted {
                authority: &stranger,
                ..right()
            },
            "",
        ),
        (
            "cert-source",
            Wanted {
                from: "192.0.2.7",
                ..right()
            },
            "not from a permitted source address",
        ),
    ] {
        let own = wanted.issue().1;
        let refused = common::runtime().block_on(sshd.join(label, Some(own)));
        assert_eq!(refused.unwrap_err().code(), "SSH-E015", "{label}");
        assert_eq!(
            events_with("ssh.target_auth_failed", "target", label).len(),
            1
        );
        if !why.is_empty() {
            sshd.logged(why);
        }
    }
    // The key of the agent is in `authorized_keys` there: it was never
    // tried in place of a refused certificate.
    let log = sshd.log.lock().unwrap().join("\n");
    assert!(!log.contains("Accepted"), "{log}");
    let agent = keys::parse_public_line(
        &std::fs::read_to_string(sshd.agent.with_extension("pub")).unwrap(),
    );
    assert!(!log.contains(&keys::fingerprint(&agent.unwrap())), "{log}");
}

#[test]
fn the_functions_of_the_grant_bound_the_session() {
    let Some(sshd) = Sshd::start("target-cert-functions") else {
        return;
    };
    let forwarded = |rights| {
        let wanted = Wanted {
            rights,
            ..Wanted::right(&sshd)
        };
        let own = wanted.issue().1;
        common::runtime().block_on(async {
            let session = sshd.join("cert-functions", Some(own)).await.unwrap();
            let port = u32::from(sshd.port);
            let opened = session.open_direct_tcpip("127.0.0.1", port, "127.0.0.1", 1);
            let opened = opened.await.is_ok();
            session.close().await;
            opened
        })
    };
    assert!(!forwarded(Rights::NONE));
    assert!(!forwarded(Rights::SSH_AGENT_FORWARDING));
    assert!(forwarded(Rights::SSH_PORT_FORWARDING));
}

#[test]
fn without_a_certificate_the_target_is_not_even_called() {
    let Some(sshd) = Sshd::start("target-cert-none") else {
        return;
    };
    common::runtime().block_on(async {
        // The permanent key opens this target: it does not serve here.
        let refused = sshd.join("cert-none", Some(Ready(None))).await;
        let e = refused.unwrap_err();
        assert_eq!(e.code(), "SSH-E025");
        assert!(e.to_string().ends_with("(VLT-E001)"), "{e}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let calls = |s: &Sshd| {
            let log = s.log.lock().unwrap();
            log.iter().filter(|l| l.contains("Connection from")).count()
        };
        assert_eq!(calls(&sshd), 0);
        sshd.join("cert-none", None).await.unwrap().close().await;
        sshd.logged("Accepted publickey");
        assert_eq!(calls(&sshd), 1);
    });
}

/// The test of a destination (ADR-0054): the host key is read without
/// authenticating anyone, then the key of the agent is tried on an account,
/// without any session.
#[test]
fn a_real_server_is_tested_without_any_session() {
    let Some(sshd) = Sshd::start("target-tested") else {
        return;
    };
    let timeout = Duration::from_secs(10);
    common::runtime().block_on(async {
        let target = loopback(sshd.port).await;
        let key = ostena_ssh::driver::host_key(&target, timeout).await;
        assert_eq!(key, Ok(sshd.host_key));
        let agent = SshDriver::new(Arc::new(load(&sshd.agent)));
        assert_eq!(agent.public_point().map(<[u8]>::len), Some(65));
        agent
            .try_account(&target, &sshd.host_key, &sshd.account, timeout)
            .await
            .unwrap();
        let stranger = SshDriver::new(Arc::new(load(&sshd.agent.with_file_name("host"))));
        let refused = stranger
            .try_account(&target, &sshd.host_key, &sshd.account, timeout)
            .await;
        assert!(matches!(refused, Err(SshError::TargetAuth)), "{refused:?}");
        let other = sshd.authority.verifying_key();
        let refused = agent
            .try_account(&target, &other, &sshd.account, timeout)
            .await;
        assert!(
            matches!(refused, Err(SshError::TargetHostKey)),
            "{refused:?}"
        );
        // What answers without speaking SSH, and what does not answer.
        let mute = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = mute.local_addr().unwrap().port();
        tokio::spawn(async move { while mute.accept().await.is_ok() {} });
        let silent = ostena_ssh::driver::host_key(&loopback(port).await, timeout).await;
        assert!(matches!(silent, Err(SshError::Refused(_))), "{silent:?}");
        let closed = ostena_ssh::driver::host_key(&loopback(1).await, timeout).await;
        assert!(
            matches!(closed, Err(SshError::TargetUnreachable(_))),
            "{closed:?}"
        );
    });
    let log = sshd.log.lock().unwrap().join("\n");
    assert_eq!(log.matches("Accepted publickey").count(), 1, "{log}");
    assert!(!log.contains("Starting session"), "{log}");
}
