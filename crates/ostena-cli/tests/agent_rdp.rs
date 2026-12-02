//! RDP sessions of the portal through the real Windows agent (ADR-0019,
//! ADR-0023): `ostena agent run` with `[agent.rdp]`, against the
//! in-process test core, towards an RDP target that is **not the host of
//! the agent**. The test plays the core and the
//! browser: it issues an RDP grant whose session parameters carry the
//! account and the pinned certificate of the target, opens the browser
//! stream as the core does for the WebSocket of the portal, negotiates the
//! graphics, acknowledges the frames, then closes.
//!
//! - The recording reaches the core complete: its stream is finished by
//!   the agent, read by the strict Matroska reader, holds the session in its
//!   header, every graphics byte the browser received in the same order,
//!   and the end block (`closed`). Its seal by the real core is tested with
//!   PostgreSQL (`ostena-core`, ADR-0023 section 8).
//! - A core that refuses the recording: the session is cut (`RDP-E026`,
//!   `rdp.recording_unavailable`), and the report says why.
//!
//! The target of the Windows CI runner (`tests/rdp/windows-target.ps1`)
//! cannot serve here: it listens on the loopback of the runner, which is
//! also the host of the agent, and the scope control of the agent refuses
//! both the loopback and its own addresses. A local floor exception does
//! not help: the policy pushed by the core keeps the floor, and cannot lift
//! it (`TUN-E010`, ADR-0005). The test runs against a machine of the lab
//! (ADR-0025), named by the `OSTENA_AGENT_RDP_TARGET_*` variables: `NAME`
//! (DNS name, resolved by the agent), `NETWORK` (CIDR allowed by the scope,
//! RDP and SMB ports), `PORT` (3389 by default), `USER`, `PASSWORD`,
//! `SHA256` (certificate of the target). The agent runs in development
//! mode, NTLM admitted (ADR-0026). Skipped without them; mandatory with
//! `OSTENA_REQUIRE_AGENT_RDP_TARGET`.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stderr,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers outside #[test] functions"
)]

use std::io::{BufRead, Write as _};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ostena_common::api::portal::RdpMode;
use ostena_common::config::scope::{AllowRuleSpec, PolicySpec};
use ostena_crypto::pki::pem_certificate;
use ostena_frame::header::{Direction, Flags};
use ostena_frame::{
    Decoded, DecoderCapabilities, GraphicsAck, GraphicsKind, Outgoing, Payload, Receiver,
    SUPPORTED_VERSIONS, Sender, decode_stream,
};
use ostena_recorder::EndReason;
use ostena_recorder::graphics::{Content, GraphicsReader, Limits as ReaderLimits, Message};
use ostena_tunnel::browser::Answer;
use ostena_tunnel::control::{CoreMessage, RdpTargetParams};
use ostena_tunnel::testing::{Behaviour, TestCore, valid};
use ostena_tunnel::{Channel, Limits, Uuid};

const GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";
/// SMB, for the channel that logs the Windows sessions off (ADR-0026).
const SMB: u16 = 445;
/// `RDPGFX_CMDID_ENDFRAME`.
const END_FRAME: u16 = 0x000c;

#[derive(Clone)]
struct Lab {
    port: u16,
    name: String,
    network: String,
    user: String,
    password: String,
    sha256: String,
    /// Kerberos (`OSTENA_AGENT_RDP_TARGET_REALM`, `_KDC` as `host:port`,
    /// `_KDC_NETWORK`): the agent authenticates with Kerberos, NTLM refused.
    kerberos: Option<(String, String, String)>,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn lab() -> Option<Lab> {
    let found = (|| {
        Some(Lab {
            port: var("OSTENA_AGENT_RDP_TARGET_PORT").map_or(Some(3389), |p| p.parse().ok())?,
            name: var("OSTENA_AGENT_RDP_TARGET_NAME")?,
            network: var("OSTENA_AGENT_RDP_TARGET_NETWORK")?,
            user: var("OSTENA_AGENT_RDP_TARGET_USER")?,
            password: var("OSTENA_AGENT_RDP_TARGET_PASSWORD")?,
            sha256: var("OSTENA_AGENT_RDP_TARGET_SHA256")?.to_ascii_lowercase(),
            kerberos: var("OSTENA_AGENT_RDP_TARGET_REALM").and_then(|realm| {
                Some((
                    realm,
                    var("OSTENA_AGENT_RDP_TARGET_KDC")?,
                    var("OSTENA_AGENT_RDP_TARGET_KDC_NETWORK")?,
                ))
            }),
        })
    })();
    if found.is_none() {
        assert!(
            var("OSTENA_REQUIRE_AGENT_RDP_TARGET").is_none(),
            "OSTENA_REQUIRE_AGENT_RDP_TARGET: variables OSTENA_AGENT_RDP_TARGET_* absentes"
        );
        eprintln!("cible RDP du laboratoire absente : test sauté");
    }
    found
}

/// The agent process and its log, read in the background; the log is
/// printed when the test fails.
struct Agent {
    child: Child,
    log: Arc<Mutex<Vec<String>>>,
    dir: PathBuf,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // EXPERIMENT (lab only): the PDUs traced after CredSSP.
        if let Ok(l) = self.log.lock() {
            for line in l.iter().filter(|l| l.contains("rdp.exp_")) {
                eprintln!("EXP {line}");
            }
        }
        if std::thread::panicking() {
            eprintln!(
                "journal de l'agent :\n{}",
                self.log.lock().map(|l| l.join("\n")).unwrap_or_default()
            );
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Agent {
    fn start(core: &TestCore, name: &str, lab: &Lab) -> Self {
        let dir = std::env::temp_dir().join(format!("ostena-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("state")).unwrap();
        std::fs::create_dir_all(dir.join("accounts")).unwrap();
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
        let config = format!(
            "mode = \"development\"\n\n[agent]\ngateway_group = \"{GROUP}\"\n\
             core_address = \"{}\"\ntls_certificate = \"{}\"\ntls_private_key = \"{}\"\n\
             tls_core_ca = \"{}\"\nreplay_journal = \"{}\"\nshutdown_grace_secs = 10\n\
             control_endpoint = \"\\\\\\\\.\\\\pipe\\\\ostena-cli-{name}-{}\"\n\n\
             [[agent.scope.allow]]\nnetworks = [\"{}\"]\nports = [\"{}\", \"{SMB}\"]\n\n\
             [agent.rdp]\naccounts_dir = \"{}\"\nsecret_storage = \"plain\"\n\n\
             [rdp]\nntlm_fallback = {}\n{}",
            core.addr(),
            path("agent.crt"),
            path("agent.key"),
            path("root.pem"),
            path("state/replay.journal"),
            std::process::id(),
            lab.network,
            lab.port,
            path("accounts"),
            lab.kerberos.is_none(),
            lab.kerberos
                .as_ref()
                .map_or_else(String::new, |(realm, kdc, network)| format!(
                    "\n[[agent.rdp.kerberos]]\nrealm = \"{realm}\"\nkdcs = [\"{kdc}\"]\n\n\
                     [[agent.scope.allow]]\nnetworks = [\"{network}\"]\nports = [\"88\"]\n"
                )),
        );
        let config_path = dir.join("ostena.toml");
        std::fs::write(&config_path, config).unwrap();

        // The secret of the account, as an operator deposits it.
        let mut secret = Command::new(env!("CARGO_BIN_EXE_ostena"))
            .args([
                "agent",
                "rdp-secret",
                "set",
                "--account",
                &lab.user,
                "--stdin",
            ])
            .arg("--config")
            .arg(&config_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = secret
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{}\n", lab.password).as_bytes());
        let out = secret.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "rdp-secret set : {}",
            String::from_utf8_lossy(&out.stderr)
        );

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

    /// The log lines of `event`, waiting up to `within` for one.
    fn wait_event_within(&self, event: &str, within: Duration) -> Vec<String> {
        let needle = format!("\"event\":\"{event}\"");
        let deadline = Instant::now() + within;
        loop {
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
            assert!(Instant::now() < deadline, "événement {event} absent");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_event(&self, event: &str) -> Vec<String> {
        self.wait_event_within(event, Duration::from_secs(30))
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// The agent connected to `core`, the grant key and the scope of the
/// group pushed: the loopback of the runner, its RDP and SMB ports.
fn ready_agent(runtime: &tokio::runtime::Runtime, core: &TestCore, name: &str, lab: &Lab) -> Agent {
    let agent = Agent::start(core, name, lab);
    agent.wait_event("agent.rdp_started");
    agent.wait_event("agent.core_connected");
    runtime.block_on(async {
        core.push(&CoreMessage::KeySet {
            version: 1,
            keys: vec![core.grant_key()],
        })
        .await;
        let mut allow = vec![AllowRuleSpec {
            label: Some("cible RDP du laboratoire".into()),
            networks: vec![lab.network.clone()],
            ports: vec![lab.port.to_string(), SMB.to_string()],
        }];
        if let Some((_, _, network)) = &lab.kerberos {
            allow.push(AllowRuleSpec {
                label: Some("KDC du laboratoire".into()),
                networks: vec![network.clone()],
                ports: vec!["88".into()],
            });
        }
        core.push(&CoreMessage::Policy {
            version: 1,
            policy: PolicySpec {
                gateway_group: GROUP.into(),
                allow,
                ..PolicySpec::default()
            },
        })
        .await;
    });
    agent.wait_event("agent.keyset_applied");
    agent.wait_event("agent.policy_applied");
    agent
}

/// An RDP session of the portal on the target of the lab.
fn grant(core: &TestCore, lab: &Lab) -> String {
    core.issue_rdp_grant(
        Uuid::parse(GROUP).unwrap(),
        &lab.name,
        lab.port,
        &RdpTargetParams {
            account: lab.user.clone(),
            target_name: Some(lab.name.clone()),
            certificate_sha256: Some(lab.sha256.clone()),
            mode: RdpMode::RestrictedAdmin,
            width: 1024,
            height: 768,
        },
    )
    .unwrap()
}

/// What the browser received, by kind of graphics message.
#[derive(Default)]
struct Seen {
    egfx: Vec<u8>,
    bitmaps: Vec<u8>,
    messages: u32,
    frames: u32,
}

/// The browser side of the stream (ostena-frame, ADR-0006).
struct Browser {
    channel: Channel,
    sender: Sender,
    receiver: Receiver,
    buf: Vec<u8>,
}

enum Next {
    Graphics(GraphicsKind, Vec<u8>),
    Other,
    End,
}

impl Browser {
    fn new(channel: Channel) -> Self {
        Self {
            channel,
            sender: Sender::new(Direction::ToGateway),
            receiver: Receiver::new(),
            buf: Vec::new(),
        }
    }

    async fn send(&mut self, payload: &Payload<'_>) {
        let frame = Outgoing::new(payload, Direction::ToGateway, 0, Flags::NONE).unwrap();
        let mut out = Vec::new();
        self.sender.encode(&frame, &mut out).unwrap();
        // The agent may have ended the stream already.
        let _ = self.channel.send.write_all(&out).await;
    }

    /// Reads more bytes; `false` at the end of the stream.
    async fn fill(&mut self) -> bool {
        let mut chunk = vec![0u8; 64 * 1024];
        match self.channel.recv.read(&mut chunk).await {
            Ok(Some(n)) if n > 0 => {
                self.buf.extend_from_slice(&chunk[..n]);
                true
            }
            _ => false,
        }
    }

    /// The `Hello` of the portal (AVC420 and the tile codecs), then its
    /// answer.
    async fn negotiate(&mut self) -> bool {
        // EXPERIMENT: `none` plays a portal without WebCodecs (no decoder
        // announced), as the portal does when H.264 is not supported.
        let decoder = if var("OSTENA_AGENT_RDP_DECODER").as_deref() == Some("none") {
            DecoderCapabilities::default()
        } else {
            DecoderCapabilities::AVC420.union(DecoderCapabilities::TILES)
        };
        self.send(&Payload::Hello {
            versions: SUPPORTED_VERSIONS,
            capabilities: decoder.bits(),
        })
        .await;
        loop {
            match decode_stream(&self.buf, Direction::ToBrowser).unwrap() {
                Decoded::Frame(frame, used) => {
                    self.receiver.accept(&frame).unwrap();
                    let ack = matches!(frame.payload, Payload::HelloAck { .. });
                    self.buf.drain(..used);
                    if ack {
                        self.sender.set_version(2);
                        self.receiver.set_version(2);
                        return true;
                    }
                    return false;
                }
                Decoded::Incomplete { .. } => {
                    if !self.fill().await {
                        return false;
                    }
                }
            }
        }
    }

    /// The next complete message.
    async fn next(&mut self) -> Next {
        let mut message = Vec::new();
        loop {
            match decode_stream(&self.buf, Direction::ToBrowser).unwrap() {
                Decoded::Frame(frame, used) => {
                    self.receiver.accept(&frame).unwrap();
                    let more = frame.header.flags.more();
                    let found = match frame.payload {
                        Payload::GraphicsPdu { kind, data } => {
                            Some((kind, data.as_bytes().to_vec()))
                        }
                        Payload::Close { .. } => {
                            self.buf.drain(..used);
                            return Next::End;
                        }
                        _ => None,
                    };
                    self.buf.drain(..used);
                    match found {
                        Some((kind, data)) => {
                            message.extend_from_slice(&data);
                            if !more {
                                return Next::Graphics(kind, message);
                            }
                        }
                        None => return Next::Other,
                    }
                }
                Decoded::Incomplete { .. } => {
                    if !self.fill().await {
                        return Next::End;
                    }
                }
            }
        }
    }
}

/// The `EndFrame` identifiers of EGFX PDUs laid end to end.
fn end_frames(mut pdus: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    while pdus.len() >= 8 {
        let cmd = u16::from_le_bytes([pdus[0], pdus[1]]);
        let len = u32::from_le_bytes([pdus[4], pdus[5], pdus[6], pdus[7]]) as usize;
        if len < 8 || len > pdus.len() {
            break;
        }
        if cmd == END_FRAME && len >= 12 {
            out.push(u32::from_le_bytes([pdus[8], pdus[9], pdus[10], pdus[11]]));
        }
        pdus = &pdus[len..];
    }
    out
}

/// Shows the desktop for `hold` after its first image, acknowledging every
/// frame, then closes as the portal does.
async fn browse(browser: &mut Browser, hold: Duration) -> Seen {
    let mut seen = Seen::default();
    let mut first: Option<Instant> = None;
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if first.is_some_and(|t| t.elapsed() >= hold) {
            break;
        }
        assert!(Instant::now() < deadline, "aucune image en 60 s");
        let wait = first.map_or(Duration::from_secs(5), |t| hold.saturating_sub(t.elapsed()));
        let Ok(next) =
            tokio::time::timeout(wait.max(Duration::from_millis(50)), browser.next()).await
        else {
            continue;
        };
        match next {
            Next::Graphics(kind, data) => {
                first.get_or_insert_with(Instant::now);
                seen.messages += 1;
                match kind {
                    GraphicsKind::Egfx => {
                        for frame_id in end_frames(&data) {
                            seen.frames += 1;
                            browser
                                .send(&Payload::GraphicsAck(GraphicsAck::Frame {
                                    frame_id,
                                    queue_depth: 0,
                                    total_decoded: seen.frames,
                                }))
                                .await;
                        }
                        seen.egfx.extend_from_slice(&data);
                    }
                    GraphicsKind::Bitmap => seen.bitmaps.extend_from_slice(&data),
                }
            }
            Next::Other => {}
            Next::End => panic!("session terminée par l'agent avant la fermeture"),
        }
    }
    browser.send(&Payload::Close { reason: 1 }).await;
    // What was relayed before the close is still read.
    let _ = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match browser.next().await {
                Next::Graphics(GraphicsKind::Egfx, data) => seen.egfx.extend_from_slice(&data),
                Next::Graphics(GraphicsKind::Bitmap, data) => {
                    seen.bitmaps.extend_from_slice(&data);
                }
                Next::Other => {}
                Next::End => break,
            }
        }
    })
    .await;
    seen
}

/// A session of the portal is recorded by the agent, and its recording
/// reaches the core complete, holding what the browser was shown.
#[test]
fn a_portal_session_is_recorded_and_reaches_the_core() {
    let Some(lab) = lab() else { return };
    let runtime = runtime();
    let core = runtime
        .block_on(async { TestCore::start(Limits::default(), Behaviour::default()) })
        .unwrap();
    let agent = ready_agent(&runtime, &core, "agent-rdp", &lab);
    let grant = grant(&core, &lab);

    let started = Instant::now();
    let (session, seen) = runtime.block_on(async {
        let (answer, channel) = core.open_browser(&grant).await.unwrap();
        let Answer::Opened { session } = answer else {
            panic!("session refusée : {answer:?}");
        };
        let mut browser = Browser::new(channel);
        assert!(browser.negotiate().await, "négociation refusée");
        let seen = browse(&mut browser, Duration::from_secs(3)).await;
        (session, seen)
    });
    assert!(seen.messages > 0);

    // Finished by the agent once the end block is written.
    let (file, finished) = runtime
        .block_on(core.finished_recording(session, Duration::from_secs(30)))
        .expect("enregistrement non terminé");
    assert!(finished);
    let mut reader = GraphicsReader::new(ReaderLimits::default());
    reader.feed(&file);
    let (mut header, mut end) = (None, None);
    let (mut egfx, mut bitmaps, mut messages) = (Vec::new(), Vec::new(), 0u64);
    while let Some(unit) = reader.next_unit().unwrap() {
        match unit.content {
            Content::Header(h) => header = Some(h),
            Content::Message { message, .. } => {
                messages += 1;
                match message {
                    Message::Egfx(pdu) => egfx.extend(pdu),
                    Message::Bitmap(update) => bitmaps.extend(update),
                }
            }
            Content::End { reason, .. } => end = Some(reason),
        }
    }
    reader.finish().unwrap();
    let header = header.expect("en-tête absent");
    assert_eq!(header.session, session.to_bytes());
    assert_eq!((header.width, header.height), (1024, 768));
    assert_eq!(end, Some(EndReason::Closed));
    // Every graphics byte the browser received, in order: nothing shown
    // that was not recorded first.
    assert!(egfx.starts_with(&seen.egfx), "flux EGFX différent");
    assert!(
        bitmaps.starts_with(&seen.bitmaps),
        "mises à jour différentes"
    );

    let ended = agent.wait_event("rdp.recording_ended");
    assert!(ended[0].contains(&session.to_string()), "{}", ended[0]);
    agent.wait_event("agent.browser_closed");
    // The report of the session reaches the core after the agent logs the
    // close of the browser stream: waited for, within a bound.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let closed = core.sessions_closed();
        if let Some((_, reason)) = closed.iter().find(|(s, _)| *s == session.to_string()) {
            assert!(reason.contains("fermée"), "{reason}");
            break;
        }
        assert!(Instant::now() < deadline, "bilan absent : {closed:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(core.refused_recordings(), Vec::<Uuid>::new());

    let line = format!(
        "| enregistrement d'une session du portail | {messages} messages, {} octets, {} images acquittées, {:.1} s |\n",
        file.len(),
        seen.frames,
        started.elapsed().as_secs_f64()
    );
    eprint!("{line}");
    if let Some(summary) = var("OSTENA_AGENT_RDP_TARGET_SUMMARY") {
        let _ = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(summary)
            .and_then(|mut f| f.write_all(line.as_bytes()));
    }
}

/// A core that refuses the recording: the session is cut, and its report
/// says why (`RDP-E026`).
#[test]
fn a_session_whose_recording_is_refused_is_cut() {
    let Some(lab) = lab() else { return };
    let runtime = runtime();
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
    let agent = ready_agent(&runtime, &core, "agent-rdp-refused", &lab);
    let grant = grant(&core, &lab);
    let session = runtime.block_on(async {
        let (answer, channel) = core.open_browser(&grant).await.unwrap();
        let Answer::Opened { session } = answer else {
            panic!("session refusée : {answer:?}");
        };
        let mut browser = Browser::new(channel);
        // The agent may cut the session before or after the negotiation.
        if browser.negotiate().await {
            let ended = tokio::time::timeout(Duration::from_secs(60), async {
                loop {
                    if let Next::End = browser.next().await {
                        break;
                    }
                }
            })
            .await;
            assert!(ended.is_ok(), "session non coupée");
        }
        session
    });
    let refused = agent.wait_event_within("rdp.recording_unavailable", Duration::from_secs(60));
    assert!(refused[0].contains("RDP-E026"), "{}", refused[0]);
    assert_eq!(core.refused_recordings(), [session]);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let closed = core.sessions_closed();
        if let Some((_, reason)) = closed.iter().find(|(s, _)| *s == session.to_string()) {
            assert!(reason.contains("RDP-E026"), "{reason}");
            break;
        }
        assert!(Instant::now() < deadline, "bilan absent : {closed:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(core.recording(session).is_none());
}
