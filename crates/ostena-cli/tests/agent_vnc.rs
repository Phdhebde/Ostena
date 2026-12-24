//! The native VNC listener through the real agent (ADR-0029): `ostena
//! agent run` with `[agent.vnc]` and `[agent.vnc_native]`, against the
//! in-process test core. The test plays the core (key set, scope policy,
//! listener certificate for the key of the agent, VNC grants) and the
//! workstation (the VeNCrypt X509Plain client of `ostena-rfb`, trusting the
//! root of the core).
//!
//! The target is an address of a private network that answers nothing
//! (the scope control refuses the addresses of this host): the path is
//! checked up to the connection, which times out, then reported closed to
//! the core. A wrong grant, and a user name naming another resource, are
//! refused before that. Then the same target through the VNC desktop of the
//! portal: a browser stream, the frames negotiated, the end reported.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions"
)]

use std::io::BufRead;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ostena_common::api::portal::{VncCredentials, VncSecurity};
use ostena_common::config::scope::{AllowRuleSpec, PolicySpec};
use ostena_common::secret::SecretString;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_crypto::pki::{ListenerAuthority, pem_certificate, pem_private_key};
use ostena_crypto::tls::target::TargetTrust;
use ostena_frame::header::{Direction, Flags};
use ostena_frame::payload::Payload;
use ostena_frame::{Decoded, Outgoing, SUPPORTED_VERSIONS, Sender, decode_stream};
use ostena_grant::Rights;
use ostena_recorder::EndReason;
use ostena_recorder::graphics::{Content, GraphicsReader, Limits as RecordingLimits, Profile};
use ostena_rfb::handshake::{Credentials, HandshakeConfig, Legacy, handshake};
use ostena_rfb::{Limits, RfbError};
use ostena_tunnel::control::{CoreMessage, VncTargetParams};
use ostena_tunnel::testing::{Behaviour, TestCore};
use ostena_tunnel::{Limits as TunnelLimits, Uuid};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";
/// A private address that answers nothing, allowed by the policy.
const TARGET: &str = "10.255.255.1";
const NAME: &str = "agent.test";

struct Agent {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
    dir: PathBuf,
    port: u16,
    listener_key: SigningKey,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Agent {
    fn start(core: &TestCore, name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ostena-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).unwrap();
        let (cert, key) = core
            .agent_files(Uuid::parse(GROUP).unwrap(), valid())
            .unwrap();
        std::fs::write(dir.join("agent.crt"), cert).unwrap();
        // SECRET-EXPOSURE: test only, the key file `agent enroll` would write.
        #[expect(clippy::disallowed_methods)]
        std::fs::write(dir.join("agent.key"), key.expose_secret()).unwrap();
        std::fs::write(
            dir.join("root.pem"),
            pem_certificate(core.trust_anchor().certificate()),
        )
        .unwrap();
        // The listener key, as the agent would create it: the test core
        // does not issue listener certificates, the test does.
        let (listener_key, pkcs8) = SigningKey::generate().unwrap();
        // SECRET-EXPOSURE: test only.
        #[expect(clippy::disallowed_methods)]
        std::fs::write(
            dir.join("state/rdp_listener_key"),
            pem_private_key(&pkcs8).expose_secret(),
        )
        .unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let path = |p: &str| dir.join(p).display().to_string();
        let config = format!(
            "mode = \"development\"\n\n[agent]\ngateway_group = \"{GROUP}\"\n\
             core_address = \"{}\"\ntls_certificate = \"{}\"\ntls_private_key = \"{}\"\n\
             tls_core_ca = \"{}\"\nreplay_journal = \"{}\"\n\
             shutdown_grace_secs = 3\ncontrol_endpoint = \"{}\"\n\n\
             [[agent.scope.allow]]\nnetworks = [\"0.0.0.0/0\"]\nports = [\"1-65535\"]\n\n\
             [agent.vnc]\nconnect_timeout_secs = 2\n\n\
             [agent.vnc_native]\nlisten = [\"127.0.0.1:{port}\"]\nnames = [\"{NAME}\"]\n\
             login_grace_secs = 10\n",
            core.addr(),
            path("agent.crt"),
            path("agent.key"),
            path("root.pem"),
            path("state/replay.journal"),
            path("run/agent.sock"),
        );
        let config_path = dir.join("ostena.toml");
        std::fs::write(&config_path, config).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_ostena"))
            .args(["agent", "run", "--config"])
            .arg(&config_path)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let log: Arc<Mutex<Vec<String>>> = Arc::default();
        std::thread::spawn({
            let log = log.clone();
            move || {
                for line in std::io::BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    log.lock().unwrap().push(line);
                }
            }
        });
        Self {
            child,
            log,
            dir,
            port,
            listener_key,
        }
    }

    /// The log lines of `event`, waiting up to 20 s for `count` of them.
    fn wait_events(&self, event: &str, count: usize) -> Vec<String> {
        let needle = format!("\"event\":\"{event}\"");
        for _ in 0..400 {
            let found: Vec<String> = self
                .log
                .lock()
                .unwrap()
                .iter()
                .filter(|l| l.contains(&needle))
                .cloned()
                .collect();
            if found.len() >= count {
                return found;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "événement {event} absent ; journal :\n{}",
            self.log.lock().unwrap().join("\n")
        );
    }
}

fn params(resource: &str) -> VncTargetParams {
    VncTargetParams {
        account: "admin".into(),
        resource: resource.into(),
        security: VncSecurity::Vencrypt,
        target_name: None,
        certificate_sha256: Some("ab".repeat(32)),
        legacy: Vec::new(),
        credentials: VncCredentials::None,
    }
}

/// The workstation: VeNCrypt X509Plain, the grant as password.
async fn viewer(port: u16, pki: &TestPki, username: &str, grant: &str) -> Result<(), RfbError> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let config = HandshakeConfig {
        vencrypt: Some(TargetTrust::Pki(vec![pki.root_anchor()])),
        legacy: Legacy::default(),
        credentials: Credentials::Account {
            username: username.into(),
            password: SecretString::from(grant.to_owned()),
        },
        server_name: ServerName::try_from(NAME).unwrap(),
        shared: true,
        limits: Limits::default(),
    };
    handshake(tcp, &config).await.map(|_| ())
}

/// Opens a browser stream with `grant`, sends Hello, and tells whether the
/// agent answers HelloAck.
async fn browser_hello(core: &TestCore, grant: &str) -> bool {
    let (answer, mut channel) = core.open_browser(grant).await.unwrap();
    assert!(
        matches!(answer, ostena_tunnel::browser::Answer::Opened { .. }),
        "{answer:?}"
    );
    let hello = Outgoing::new(
        &Payload::Hello {
            versions: SUPPORTED_VERSIONS,
            capabilities: 0,
        },
        Direction::ToGateway,
        0,
        Flags::NONE,
    )
    .unwrap();
    let mut out = Vec::new();
    Sender::new(Direction::ToGateway)
        .encode(&hello, &mut out)
        .unwrap();
    channel.send.write_all(&out).await.unwrap();
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 4096];
    loop {
        if let Decoded::Frame(frame, _) = decode_stream(&buf, Direction::ToBrowser).unwrap() {
            return matches!(frame.payload, Payload::HelloAck { .. });
        }
        match channel.recv.read(&mut chunk).await {
            Ok(Some(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return false,
        }
    }
}

#[test]
fn the_native_listener_checks_the_grant_then_joins_the_target() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let core = runtime
        .block_on(async { TestCore::start(TunnelLimits::default(), Behaviour::default()) })
        .unwrap();
    let agent = Agent::start(&core, "agent-vnc");
    agent.wait_events("agent.vnc_native_started", 1);
    agent.wait_events("agent.core_connected", 1);
    // The listener authority of the core, under the root the viewer trusts.
    let pki = TestPki::new("Ostena test").unwrap();
    let (authority_key, authority_pkcs8) = SigningKey::generate().unwrap();
    let authority_certificate = pki
        .root
        .sign_listener(&authority_key.verifying_key(), "listeners", &[], valid())
        .unwrap();
    let authority =
        ListenerAuthority::from_certificate(&authority_pkcs8, authority_certificate).unwrap();
    let leaf = authority
        .issue_listener(&agent.listener_key.verifying_key(), &[NAME], valid())
        .unwrap();
    runtime.block_on(async {
        core.push(&CoreMessage::KeySet {
            version: 1,
            keys: vec![core.grant_key()],
            hybrid_keys: vec![],
        })
        .await;
        core.push(&CoreMessage::Policy {
            version: 1,
            policy: PolicySpec {
                gateway_group: GROUP.into(),
                allow: vec![AllowRuleSpec {
                    label: Some("tests".into()),
                    networks: vec!["10.0.0.0/8".into()],
                    ports: vec!["1-65535".into()],
                }],
                ..PolicySpec::default()
            },
        })
        .await;
        core.push(&CoreMessage::RdpListenerCertificate {
            certificate: format!("{}{}", pem_certificate(&leaf), authority.certificate_pem()),
            not_after: valid().not_after,
        })
        .await;
    });
    agent.wait_events("agent.policy_applied", 1);
    agent.wait_events("agent.keyset_applied", 1);
    agent.wait_events("agent.rdp_listener_certified", 1);
    let group = Uuid::parse(GROUP).unwrap();
    let login = Uuid::random().unwrap();

    // A wrong grant: refused before the core is asked.
    let refused = runtime.block_on(viewer(agent.port, &pki, "", "not-a-grant"));
    assert!(refused.is_err(), "{refused:?}");
    assert!(agent.wait_events("vnc.native_refused", 1)[0].contains("RFB-E014"));

    // A user name naming another resource: refused, reported closed.
    let grant = core
        .issue_vnc_grant(group, (TARGET, 5900), &params("kvm01"), login, Rights::NONE)
        .unwrap();
    let refused = runtime.block_on(viewer(agent.port, &pki, "kvm02", &grant));
    assert!(refused.is_err(), "{refused:?}");
    let lines = agent.wait_events("vnc.native_refused", 2);
    assert!(lines[1].contains("ne désigne pas"), "{}", lines[1]);

    // A good grant: up to the target, which answers nothing.
    let grant = core
        .issue_vnc_grant(group, (TARGET, 5900), &params("kvm01"), login, Rights::NONE)
        .unwrap();
    let refused = runtime.block_on(viewer(agent.port, &pki, "admin#kvm01", &grant));
    assert!(refused.is_err(), "{refused:?}");
    agent.wait_events("vnc.native_target_failed", 1);
    agent.wait_events("vnc.native_session_closed", 1);
    let closed = sessions_closed(&core, 2);
    assert!(closed[0].1.contains("ne désigne pas"), "{closed:?}");
    // Refused at once, or dropped until the deadline (runners of the CI).
    assert!(
        closed[1].1.starts_with("[RFB-E001]") || closed[1].1.starts_with("[RFB-E008]"),
        "{closed:?}"
    );

    // The VNC desktop of the portal (ADR-0029, section 9): the same grant
    // presented on a browser stream, the frames negotiated, then the same
    // target, which answers nothing; the end is reported to the core.
    let grant = core
        .issue_vnc_grant(group, (TARGET, 5900), &params("kvm01"), login, Rights::NONE)
        .unwrap();
    let negotiated = runtime.block_on(browser_hello(&core, &grant));
    assert!(negotiated, "HelloAck attendu");
    agent.wait_events("vnc.web_target_failed", 1);
    agent.wait_events("vnc.web_session_closed", 1);
    let closed = sessions_closed(&core, 3);

    // Each session that went for the target is recorded (ADR-0029, section
    // 10).
    for (id, _) in &closed[1..] {
        recorded_without_screen(&runtime, &core, id);
    }
}

/// The `n` sessions reported closed to the core.
fn sessions_closed(core: &TestCore, n: usize) -> Vec<(String, String)> {
    let mut closed = Vec::new();
    for _ in 0..400 {
        closed = core.sessions_closed();
        if closed.len() >= n {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(closed.len(), n, "{closed:?}");
    closed
}

/// The recording of a session whose target never answered: a screen of
/// 0 × 0, no picture, the end in error.
fn recorded_without_screen(runtime: &tokio::runtime::Runtime, core: &TestCore, id: &str) {
    let session = Uuid::parse(id).unwrap();
    let (bytes, finished) = runtime
        .block_on(core.finished_recording(session, Duration::from_secs(10)))
        .expect("enregistrement reçu");
    assert!(finished);
    let mut reader = GraphicsReader::new(RecordingLimits::default());
    reader.feed(&bytes);
    let mut contents = Vec::new();
    while let Some(unit) = reader.next_unit().unwrap() {
        contents.push(unit.content);
    }
    reader.finish().unwrap();
    let [Content::Header(header), Content::End { reason, .. }] = contents.as_slice() else {
        panic!("{contents:?}");
    };
    assert_eq!(header.profile, Profile::Vnc);
    assert_eq!((header.width, header.height), (0, 0));
    assert_eq!(*reason, EndReason::Error);
}
