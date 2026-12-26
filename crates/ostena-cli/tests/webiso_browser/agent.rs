//! The same browser behind the real agent: `ostena agent run` with
//! `[agent.web.isolated]`, against the test core that relays the frames of
//! the page.
//!
//! The scope control refuses the addresses of this host as targets, so the
//! application is in a network namespace of its own: that test needs root
//! and `ip netns`, and says so when it is skipped.

use std::io::BufRead as _;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ostena_common::api::portal::WebAuth;
use ostena_common::config::scope::{AllowRuleSpec, PolicySpec};
use ostena_crypto::pki::pem_certificate;
use ostena_frame::payload::{Payload, Size};
use ostena_grant::Rights;
use ostena_recorder::EndReason;
use ostena_recorder::graphics::{
    Content, GraphicsReader, Limits as RecordingLimits, Message, Profile,
};
use ostena_tunnel::browser::Answer;
use ostena_tunnel::control::{CoreMessage, WebTargetParams};
use ostena_tunnel::testing::{Behaviour, TestCore, valid};
use ostena_tunnel::{Limits, Uuid};
use ostena_webproxy::isolated::link::SOCKET;

use crate::netns::Namespace;
use crate::support::{Asked, Portal, Service, application, service};

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";

struct Agent {
    process: Child,
    log: Arc<Mutex<Vec<String>>>,
    dir: PathBuf,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Agent {
    /// `isolated`: the lines of `[agent.web.isolated]`, if any.
    fn start(core: &TestCore, name: &str, isolated: Option<&Service>) -> Self {
        let dir = std::env::temp_dir().join(format!("ostena-wa-{name}-{}", std::process::id()));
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
        let path = |p: &str| dir.join(p).display().to_string();
        let isolated = isolated.map_or_else(String::new, |service| {
            format!(
                "[agent.web.isolated]\nservice_dir = \"{}\"\negress_dir = \"{}\"\n",
                service.dir.join("run").display(),
                service.dir.join("ways").display(),
            )
        });
        let config = format!(
            "mode = \"development\"\n\n[agent]\ngateway_group = \"{GROUP}\"\n\
             core_address = \"{}\"\ntls_certificate = \"{}\"\ntls_private_key = \"{}\"\n\
             tls_core_ca = \"{}\"\nreplay_journal = \"{}\"\nshutdown_grace_secs = 3\n\
             control_endpoint = \"{}\"\n\n[[agent.scope.allow]]\n\
             networks = [\"10.0.0.0/8\"]\nports = [\"1-65535\"]\n\n\
             [agent.web]\n{isolated}",
            core.addr(),
            path("agent.crt"),
            path("agent.key"),
            path("root.pem"),
            path("state/replay.journal"),
            path("run/agent.sock"),
        );
        let config_path = dir.join("ostena.toml");
        std::fs::write(&config_path, config).unwrap();
        let mut process = Command::new(env!("CARGO_BIN_EXE_ostena"))
            .args(["agent", "run", "--config"])
            .arg(&config_path)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = process.stdout.take().unwrap();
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
        Self { process, log, dir }
    }

    async fn event(&self, event: &str) -> String {
        let needle = format!("\"event\":\"{event}\"");
        for _ in 0..400 {
            let found = self
                .log
                .lock()
                .unwrap()
                .iter()
                .find(|line| line.contains(&needle))
                .cloned();
            if let Some(found) = found {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no {event} in:\n{}", self.log.lock().unwrap().join("\n"));
    }
}

/// Names the address where `play_the_application` serves.
const PLAY: &str = "OSTENA_TEST_APPLICATION";

/// Not a test: the application of the other one, on the output its address
/// and what it is asked.
#[tokio::test]
#[ignore = "the application of the other test, started by it in a network namespace"]
async fn play_the_application() {
    let Ok(ip) = std::env::var(PLAY) else {
        return;
    };
    let asked = Asked::default();
    let (port, pin) = application(asked.clone(), ip.parse().unwrap()).await;
    println!("\n{PLAY} {port} {pin}");
    let mut told = 0;
    loop {
        for what in asked.all().split_off(told) {
            println!("{PLAY} {what}");
            told += 1;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Starts the application; what it is asked goes to `asked`.
async fn play(namespace: &mut Namespace, asked: Asked) -> (u16, String) {
    let mut child = namespace
        .command(&std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--nocapture"])
        .arg("agent::play_the_application")
        .env(PLAY, format!("{}.2", namespace.net))
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| Some(line.strip_prefix(PLAY)?.trim_start().to_owned()));
    namespace.processes.push(child);
    let (first, lines) = tokio::task::spawn_blocking(move || (lines.next().unwrap(), lines))
        .await
        .unwrap();
    std::thread::spawn(move || lines.for_each(|what| asked.note(what)));
    let (port, pin) = first.split_once(' ').unwrap();
    (port.parse().unwrap(), pin.to_owned())
}

/// The core, its agent, and the settings of the application behind it.
async fn site(name: &str, isolated: Option<&Service>) -> (TestCore, Agent) {
    let core = TestCore::start(Limits::default(), Behaviour::default()).unwrap();
    let agent = Agent::start(&core, name, isolated);
    agent.event("agent.core_connected").await;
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
                label: None,
                networks: vec!["10.0.0.0/8".into()],
                ports: vec!["1-65535".into()],
            }],
            ..PolicySpec::default()
        },
    })
    .await;
    agent.event("agent.policy_applied").await;
    agent.event("agent.keyset_applied").await;
    (core, agent)
}

fn hex(byte: u8) -> [char; 2] {
    [byte >> 4, byte & 15].map(|half| char::from_digit(half.into(), 16).unwrap())
}

fn params(host: &str, port: u16, pin: &str) -> WebTargetParams {
    let pin = STANDARD.decode(pin).unwrap();
    WebTargetParams {
        account: "admin".into(),
        site: String::new(),
        apps_domain: String::new(),
        public_port: 443,
        origins: vec![format!("https://{host}:{port}")],
        spki_sha256: vec![pin.iter().flat_map(|b| hex(*b)).collect()],
        tls12: false,
        paths: vec![],
        auth: WebAuth::None {},
        isolated: true,
        assertion_url: None,
    }
}

async fn open(core: &TestCore, host: &str, port: u16, pin: &str) -> (Uuid, Portal) {
    open_with(core, (host, port, pin), Rights::WEB_WRITE).await
}

async fn open_with(
    core: &TestCore,
    (host, port, pin): (&str, u16, &str),
    rights: Rights,
) -> (Uuid, Portal) {
    let group = Uuid::parse(GROUP).unwrap();
    let grant = core
        .issue_web_grant(group, host, port, &params(host, port, pin), rights)
        .unwrap();
    let (answer, channel) = core.open_browser(&grant).await.unwrap();
    let Answer::Opened { session } = answer else {
        panic!("session refused: {answer:?}");
    };
    let (stream, _) = ostena_tunnel::pipe::duplex(channel, 1 << 20);
    let mut portal = Portal::new(stream).await;
    assert!(portal.read().await, "the version of the frames");
    (session, portal)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_opens_an_application_and_records_it() {
    let Some(service) = service("agent").await else {
        return;
    };
    let Some(mut namespace) = Namespace::new("10.219", 'i') else {
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
        assert!(uid != 0 || std::env::var_os("OSTENA_TEST_SANDBOX").is_none());
        eprintln!("test skipped: no network namespace (root and `ip netns` needed)");
        return;
    };
    assert!(service.dir.join("run").join(SOCKET).exists());
    let (core, agent) = site("open", Some(&service)).await;
    let asked = Asked::default();
    let (port, pin) = play(&mut namespace, asked.clone()).await;
    let host = format!("{}.2", namespace.net);
    let (session, mut portal) = open(&core, &host, port, &pin).await;
    portal
        .send(&Payload::ResizeRequest(Size {
            width: 900,
            height: 500,
            scale_percent: 100,
        }))
        .await;
    portal.until(&asked, "ready").await;
    while portal.size != Some((900, 500)) {
        assert!(portal.read().await, "closed");
    }
    portal.key(0x61).await;
    portal.until(&asked, "typed-a").await;
    // Its way out is there for the session only.
    let way = service.dir.join("ways").join(format!("{session}.sock"));
    assert!(way.exists());

    portal.send(&Payload::Close { reason: 1 }).await;
    while portal.read().await {}
    assert!(portal.closed.is_some());
    agent.event("web.isolated_closed").await;
    assert!(!way.exists());
    let (recording, finished) = core
        .finished_recording(session, Duration::from_secs(10))
        .await
        .expect("a recording");
    assert!(finished);
    let mut reader = GraphicsReader::new(RecordingLimits::default());
    reader.feed(&recording);
    let (mut images, mut journal, mut end) = (Vec::new(), String::new(), None);
    let mut last = 0;
    while let Some(unit) = reader.next_unit().unwrap() {
        match unit.content {
            Content::Header(header) => {
                assert_eq!(header.profile, Profile::Web);
                assert_eq!(header.session, session.to_bytes());
            }
            Content::Message {
                time_ms, message, ..
            } => {
                assert!(time_ms >= last);
                last = time_ms;
                match message {
                    Message::Image {
                        width,
                        height,
                        jpeg,
                    } => images.push((width, height, jpeg)),
                    Message::Request(line) => {
                        journal += std::str::from_utf8(&line).unwrap();
                        journal.push('\n');
                    }
                    other => panic!("{other:?}"),
                }
            }
            Content::End { reason, .. } => end = Some(reason),
        }
    }
    // The last image is the last that the person saw.
    let shown = images.last().expect("an image");
    assert_eq!((shown.0, shown.1), (900, 500));
    assert_eq!(end, Some(EndReason::Closed));
    assert!(journal.contains("/say/typed-a"), "{journal}");
    assert!(journal.contains("\"code\":\"WPX-E002\""), "{journal}");
}

/// Under a required supervisor (ADR-0045, section 7), the application opens
/// and shows, and nothing the person types reaches it until one watches.
#[tokio::test(flavor = "multi_thread")]
async fn a_required_supervisor_holds_the_inputs_only() {
    let Some(service) = service("supervised").await else {
        return;
    };
    let Some(mut namespace) = Namespace::new("10.220", 's') else {
        let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
        assert!(uid != 0 || std::env::var_os("OSTENA_TEST_SANDBOX").is_none());
        eprintln!("test skipped: no network namespace (root and `ip netns` needed)");
        return;
    };
    let (core, agent) = site("supervised", Some(&service)).await;
    let asked = Asked::default();
    let (port, pin) = play(&mut namespace, asked.clone()).await;
    let host = format!("{}.2", namespace.net);
    let rights = Rights::WEB_WRITE.with(Rights::SUPERVISED);
    let (session, mut portal) = open_with(&core, (&host, port, &pin), rights).await;
    portal.until(&asked, "ready").await;
    agent.event("agent.session_supervised").await;
    // Typed under nobody's eyes.
    portal.key(0x62).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    core.push(&CoreMessage::SessionObserved {
        session_id: session.to_string(),
        observers: 1,
    })
    .await;
    portal.reach("a supervisor", |p| p.observers == 1).await;
    portal.key(0x61).await;
    portal.until(&asked, "typed-a").await;
    let asked = asked.all();
    assert!(!asked.iter().any(|a| a.contains("typed-b")), "{asked:?}");
}

/// An agent without this service says so to the person.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_without_isolated_browser_says_so() {
    let (core, agent) = site("without", None).await;
    let (_, mut portal) = open(&core, "10.255.255.1", 443, &STANDARD.encode([7; 32])).await;
    while portal.read().await {}
    assert!(portal.closed.is_some());
    assert!(
        portal.notices[0].contains("non configuré"),
        "{:?}",
        portal.notices
    );
    agent.event("web.isolated_refused").await;
}
