//! The web applications through the real agent (ADR-0030): `ostena agent
//! run` with `[agent.web]`, against the in-process test core, which plays
//! the core: it presents a web grant on a browser stream (the lifeline),
//! then relays HTTP/1.1 requests on request streams of the session, as the
//! web listener of the core does for the browser.
//!
//! The application is an address of a private network that answers
//! nothing (the scope control refuses the addresses of this host): the
//! path is checked up to the connection, refused or timed out
//! (`WPX-E006`), and the rights of the grant are checked before it (read
//! only `WPX-E003`, allowed paths `WPX-E012`). Every request is in the
//! journal of the session (`web-jsonl-v1`) that the test core receives; a
//! core that refuses the journal leaves no session open. The full path to
//! a console is the end-to-end test of the portal.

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

use http_body_util::{BodyExt as _, Empty};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use ostena_common::config::scope::{AllowRuleSpec, PolicySpec};
use ostena_crypto::pki::pem_certificate;
use ostena_grant::Rights;
use ostena_recorder::web::Kind;
use ostena_tunnel::browser::Answer;
use ostena_tunnel::control::{CoreMessage, WebTargetParams};
use ostena_tunnel::testing::{Behaviour, TestCore, valid};
use ostena_tunnel::{Limits, Uuid};

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";
const SITE: &str = "abcdefghijklmnopqrstuvwxyz";
const DOMAIN: &str = "apps.example";
/// A private address that answers nothing, allowed by the policy.
const APP: &str = "10.255.255.1";

struct Agent {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
    dir: PathBuf,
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
        let path = |p: &str| dir.join(p).display().to_string().replace('\\', "\\\\");
        let endpoint = if cfg!(windows) {
            format!(r"\\\\.\\pipe\\ostena-cli-{name}-{}", std::process::id())
        } else {
            path("run/agent.sock")
        };
        let config = format!(
            "mode = \"development\"\n\n[agent]\ngateway_group = \"{GROUP}\"\n\
             core_address = \"{}\"\ntls_certificate = \"{}\"\ntls_private_key = \"{}\"\n\
             tls_core_ca = \"{}\"\nreplay_journal = \"{}\"\nshutdown_grace_secs = 3\n\
             control_endpoint = \"{endpoint}\"\n\n[[agent.scope.allow]]\n\
             networks = [\"0.0.0.0/0\"]\nports = [\"1-65535\"]\n\n[agent.web]\n",
            core.addr(),
            path("agent.crt"),
            path("agent.key"),
            path("root.pem"),
            path("state/replay.journal"),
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
        Self { child, log, dir }
    }

    /// The log lines of `event`, waiting up to 20 s for one.
    fn wait_event(&self, event: &str) -> Vec<String> {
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
            if !found.is_empty() {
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

fn params(tls12: bool) -> WebTargetParams {
    WebTargetParams {
        account: "admin".into(),
        site: SITE.into(),
        apps_domain: DOMAIN.into(),
        public_port: 443,
        origins: vec![format!("https://{APP}")],
        spki_sha256: vec!["ab".repeat(32)],
        tls12,
        paths: vec!["/ui".into()],
        auth: ostena_common::api::portal::WebAuth::default(),
        isolated: false,
        assertion_url: None,
    }
}

/// One request on a new request stream of `session`: its status and body.
async fn request(core: &TestCore, session: Uuid, method: &str, path: &str) -> (u16, String) {
    let channel = core.open_transfer(session).await.unwrap();
    let (io, _copies) = ostena_tunnel::pipe::duplex(channel, 64 * 1024);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", format!("{SITE}.{DOMAIN}"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(30), sender.send_request(request))
        .await
        .expect("pas de réponse de l'agent")
        .unwrap();
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// The grant keys and the scope policy of the group, pushed to the agent.
async fn configure(core: &TestCore) {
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
}

/// The journal of the session: the three refusals, then its end line.
fn check_journal(journal: Vec<u8>, session: Uuid) {
    let mut reader = ostena_recorder::web::JournalReader::new(
        ostena_recorder::web::Limits::default(),
        &session.to_string(),
    );
    reader.feed(&journal);
    let mut kinds = Vec::new();
    while let Some(line) = reader.next_line().unwrap() {
        kinds.push(line.event.kind);
    }
    reader.finish().unwrap();
    assert_eq!(
        kinds,
        [Kind::Denied, Kind::Denied, Kind::Denied, Kind::End],
        "{}",
        String::from_utf8_lossy(&journal)
    );
    let text = String::from_utf8(journal).unwrap();
    assert!(text.contains("\"code\":\"WPX-E003\"") && text.contains("\"code\":\"WPX-E012\""));
    assert!(text.contains("\"reason\":\"closed\""));
}

#[test]
fn a_web_session_is_served_on_request_streams() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let core = runtime
        .block_on(async { TestCore::start(Limits::default(), Behaviour::default()) })
        .unwrap();
    let agent = Agent::start(&core, "agent-web");
    agent.wait_event("agent.core_connected");
    runtime.block_on(configure(&core));
    let group = Uuid::parse(GROUP).unwrap();

    // A read-only session (no function), TLS 1.2 admitted: logged.
    let grant = core
        .issue_web_grant(group, APP, 443, &params(true), Rights::NONE)
        .unwrap();
    agent.wait_event("agent.policy_applied");
    agent.wait_event("agent.keyset_applied");
    let session = runtime.block_on(async {
        match core.open_browser(&grant).await.unwrap() {
            (Answer::Opened { session }, channel) => (session, channel),
            (other, _) => panic!("session refusée : {other:?}"),
        }
    });
    let (session, lifeline) = session;
    agent.wait_event("web.session_opened");
    assert!(agent.wait_event("web.tls12_admitted")[0].contains(&session.to_string()));
    runtime.block_on(async {
        let (status, body) = request(&core, session, "POST", "/ui/save").await;
        assert_eq!((status, body.trim()), (403, "WPX-E003"));
        let (status, body) = request(&core, session, "GET", "/admin").await;
        assert_eq!((status, body.trim()), (403, "WPX-E012"));
        // Allowed: up to the application, which answers nothing.
        let (status, body) = request(&core, session, "GET", "/ui/").await;
        assert!(status >= 500, "{status} {body}");
        assert!(body.starts_with("WPX-E00"), "{body}");
        // A request stream of an unknown session is refused.
        let channel = core.open_transfer(Uuid::random().unwrap()).await.unwrap();
        let (io, _copies) = ostena_tunnel::pipe::duplex(channel, 1024);
        assert!(
            hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(io))
                .await
                .map(|(mut s, c)| {
                    tokio::spawn(c);
                    async move {
                        s.send_request(hyper::Request::new(Empty::new()))
                            .await
                            .is_err()
                    }
                })
                .unwrap()
                .await
        );
    });
    agent.wait_event("web.stream_refused");

    // The end of the lifeline ends the session; the agent reports it.
    drop(lifeline);
    let mut closed = Vec::new();
    for _ in 0..400 {
        closed = core.sessions_closed();
        if closed.iter().any(|(s, _)| *s == session.to_string()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        closed.iter().any(|(s, _)| *s == session.to_string()),
        "{closed:?}"
    );
    // Its journal reached the core, one line per request, without any
    // query, and ends with its end line.
    let (journal, finished) = runtime
        .block_on(core.finished_recording(session, Duration::from_secs(10)))
        .expect("journal reçu");
    assert!(finished);
    check_journal(journal, session);
    // Its request streams open nothing more.
    runtime.block_on(async {
        let channel = core.open_transfer(session).await.unwrap();
        let (io, _copies) = ostena_tunnel::pipe::duplex(channel, 1024);
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(io))
                .await
                .unwrap();
        tokio::spawn(connection);
        assert!(
            sender
                .send_request(hyper::Request::new(Empty::new()))
                .await
                .is_err()
        );
    });
}

/// The limit on the files travels in the grant: the agent refuses a larger
/// one before it asks the application for anything.
#[test]
fn a_file_above_the_limit_of_the_grant_is_refused() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let core = runtime
        .block_on(async { TestCore::start(Limits::default(), Behaviour::default()) })
        .unwrap();
    let agent = Agent::start(&core, "agent-web-limit");
    agent.wait_event("agent.core_connected");
    runtime.block_on(configure(&core));
    agent.wait_event("agent.policy_applied");
    agent.wait_event("agent.keyset_applied");
    let group = Uuid::parse(GROUP).unwrap();
    let rights = Rights::WEB_WRITE.with(Rights::FILE_UPLOAD);
    core.limit_files(std::num::NonZeroU16::MIN);
    let grant = core
        .issue_web_grant(group, APP, 443, &params(false), rights)
        .unwrap();
    runtime.block_on(async {
        let (Answer::Opened { session }, _lifeline) = core.open_browser(&grant).await.unwrap()
        else {
            panic!("session refusée");
        };
        let send = async |size: usize| {
            let channel = core.open_transfer(session).await.unwrap();
            let (io, _copies) = ostena_tunnel::pipe::duplex(channel, 64 * 1024);
            let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
                .await
                .unwrap();
            tokio::spawn(connection);
            let request = hyper::Request::post("/ui/upload")
                .header("host", format!("{SITE}.{DOMAIN}"))
                .header("content-type", "application/octet-stream")
                .body(http_body_util::Full::new(Bytes::from(vec![0; size])))
                .unwrap();
            let response =
                tokio::time::timeout(Duration::from_secs(30), sender.send_request(request))
                    .await
                    .expect("pas de réponse de l'agent")
                    .unwrap();
            let status = response.status().as_u16();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&body).into_owned())
        };
        let (status, body) = send((1 << 20) + 1).await;
        assert_eq!(status, 413, "{body}");
        assert!(
            body.starts_with("WPX-E018 ") && body.contains("1 Mio"),
            "{body}"
        );
        // Within the limit: up to the application, which answers nothing.
        let (status, body) = send(1 << 20).await;
        assert!(
            status >= 500 && !body.contains("WPX-E018"),
            "{status} {body}"
        );
    });
    assert!(agent.wait_event("web.request_denied")[0].contains("WPX-E018"));
}

/// A core that refuses the journal of a web session: the agent serves
/// nothing of it (fail closed).
#[test]
fn a_web_session_without_its_journal_is_cut() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let core = runtime
        .block_on(async {
            TestCore::start(
                Limits::default(),
                Behaviour {
                    refuse_recordings: true,
                    ..Behaviour::default()
                },
            )
        })
        .unwrap();
    let agent = Agent::start(&core, "agent-web-nojournal");
    agent.wait_event("agent.core_connected");
    runtime.block_on(configure(&core));
    agent.wait_event("agent.policy_applied");
    agent.wait_event("agent.keyset_applied");
    let grant = core
        .issue_web_grant(
            Uuid::parse(GROUP).unwrap(),
            APP,
            443,
            &params(false),
            Rights::WEB_WRITE,
        )
        .unwrap();
    let session = runtime.block_on(async {
        match core.open_browser(&grant).await.unwrap() {
            (Answer::Opened { session }, _channel) => session,
            (other, _) => panic!("réponse inattendue : {other:?}"),
        }
    });
    agent.wait_event("web.journal_lost");
    let mut closed = Vec::new();
    for _ in 0..400 {
        closed = core.sessions_closed();
        if closed.iter().any(|(s, _)| *s == session.to_string()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        closed.iter().any(|(s, _)| *s == session.to_string()),
        "{closed:?}"
    );
    assert!(core.refused_recordings().contains(&session));
}

/// An application that authenticates with the secret of the account, on
/// an agent without `[agent.web] accounts_dir`: refused before anything
/// is served, the cause in the log, never a secret.
#[test]
fn a_web_session_without_the_secret_it_plays_is_refused() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let core = runtime
        .block_on(async { TestCore::start(Limits::default(), Behaviour::default()) })
        .unwrap();
    let agent = Agent::start(&core, "agent-web-nosecret");
    agent.wait_event("agent.core_connected");
    runtime.block_on(configure(&core));
    agent.wait_event("agent.policy_applied");
    agent.wait_event("agent.keyset_applied");
    let params = WebTargetParams {
        auth: ostena_common::api::portal::WebAuth::Basic {},
        ..params(false)
    };
    let grant = core
        .issue_web_grant(Uuid::parse(GROUP).unwrap(), APP, 443, &params, Rights::NONE)
        .unwrap();
    let _answer = runtime.block_on(core.open_browser(&grant)).unwrap();
    let refused = agent.wait_event("web.session_refused");
    assert!(refused[0].contains("accounts_dir"), "{refused:?}");
}
