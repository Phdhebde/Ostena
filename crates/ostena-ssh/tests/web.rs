//! The terminal of the portal, agent side (ADR-0020, § 4): `ostena-frame`
//! v2 frames in, an SSH session on a test target, the transcript written as
//! for the native access, and every refusal.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers outside #[test] functions; measures go to stderr"
)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{EchoTarget, dir, events, keygen, load, loopback, openssh, point, public};
use ostena_frame::payload::{Opaque, TerminalSize, close_reason};
use ostena_frame::{Decoded, Direction, Flags, Outgoing, Payload, Sender, decode_stream};
use ostena_recorder::{EndReason, Event as Recorded, Frame};
use ostena_session::{Claim, Limits, Protocol, SessionManager};
use ostena_ssh::driver::SshDriver;
use ostena_ssh::transcript::Transcript;
use ostena_ssh::web::{self, BrowserRecv, BrowserSend, WebEnd, WebTerminal};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};

struct Recv(ReadHalf<DuplexStream>);
struct Send(WriteHalf<DuplexStream>);

impl BrowserRecv for Recv {
    async fn read(&mut self, buf: &mut [u8]) -> Option<usize> {
        self.0.read(buf).await.ok().filter(|n| *n > 0)
    }
}

impl BrowserSend for Send {
    async fn write(&mut self, bytes: &[u8]) -> bool {
        self.0.write_all(bytes).await.is_ok()
    }

    fn finish(&mut self) {}
}

/// The browser end: encodes towards the agent, decodes what comes back.
struct Browser {
    io: DuplexStream,
    sender: Sender,
    pending: Vec<u8>,
}

impl Browser {
    async fn send(&mut self, payload: &Payload<'_>) {
        let frame = Outgoing::new(payload, Direction::ToGateway, 0, Flags::NONE).unwrap();
        let mut out = Vec::new();
        self.sender.encode(&frame, &mut out).unwrap();
        self.io.write_all(&out).await.unwrap();
    }

    /// Sends raw bytes as they are.
    async fn raw(&mut self, bytes: &[u8]) {
        self.io.write_all(bytes).await.unwrap();
    }

    /// The next frame: its type code and payload as owned values.
    async fn next(&mut self) -> Option<(u8, u16, Vec<u8>)> {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            if let Decoded::Frame(frame, used) =
                decode_stream(&self.pending, Direction::ToBrowser).unwrap()
            {
                let t = frame.header.frame_type as u8;
                let (code, data) = match frame.payload {
                    Payload::HelloAck { version, .. } => (u16::from(version), Vec::new()),
                    Payload::Close { reason } => (reason, Vec::new()),
                    Payload::Error { code, detail } => (code, detail.to_be_bytes().to_vec()),
                    Payload::TerminalOutput(data) => (0, data.as_bytes().to_vec()),
                    Payload::Pong { token } => (0, token.to_be_bytes().to_vec()),
                    Payload::Notice(text) => (0, text.as_str().as_bytes().to_vec()),
                    Payload::ObserverPresence { observers, .. } => (observers, Vec::new()),
                    _ => (0, Vec::new()),
                };
                self.pending.drain(..used);
                return Some((t, code, data));
            }
            let n = tokio::time::timeout(Duration::from_secs(10), self.io.read(&mut buf))
                .await
                .expect("frame in time")
                .unwrap();
            if n == 0 {
                return None;
            }
            self.pending.extend_from_slice(&buf[..n]);
        }
    }

    /// Reads outputs until `want` was printed; returns everything read.
    async fn output_until(&mut self, want: &[u8]) -> Vec<u8> {
        let mut seen = Vec::new();
        while !seen.windows(want.len()).any(|w| w == want) {
            let (t, _, data) = self.next().await.expect("output");
            assert_eq!(t, 0x23, "terminal output expected");
            seen.extend_from_slice(&data);
        }
        seen
    }

    /// Reads until the `Close`; returns its reason and the error code seen.
    async fn close(&mut self) -> (u16, Option<(u16, Vec<u8>)>) {
        let mut error = None;
        while let Some((t, code, data)) = self.next().await {
            match t {
                0x03 => return (code, error),
                0x04 => error = Some((code, data)),
                _ => {}
            }
        }
        panic!("no Close")
    }
}

struct Setup {
    driver: SshDriver,
    target: ostena_scope::PinnedTarget,
    host_key: ostena_crypto::p256::VerifyingKey,
    _dir: common::Dir,
}

async fn setup(name: &str) -> Option<Setup> {
    let keygen_bin = openssh("ssh-keygen")?;
    let dir = dir(name);
    let (agent_path, agent_public) = keygen(&keygen_bin, &dir.0, "agent");
    let (host_path, host_public) = keygen(&keygen_bin, &dir.0, "target_host");
    let addr = common::serve_handler(
        load(&host_path),
        EchoTarget {
            allowed: public(&agent_public),
        },
        name,
    )
    .await;
    Some(Setup {
        driver: SshDriver::new(Arc::new(load(&agent_path))),
        target: loopback(addr.port()).await,
        host_key: point(&public(&host_public)),
        _dir: dir,
    })
}

/// Starts a browser session; the browser end, the transcript frames and
/// the end of the session.
fn start(
    setup: &Setup,
    sessions: &SessionManager,
    max: Duration,
) -> (
    Browser,
    tokio::task::JoinHandle<WebEnd>,
    tokio::task::JoinHandle<Vec<u8>>,
) {
    start_as(setup, sessions, max, ostena_crypto::rand::array().unwrap())
}

/// [`start`] for the session `session_id`.
fn start_as(
    setup: &Setup,
    sessions: &SessionManager,
    max: Duration,
    session_id: [u8; 16],
) -> (
    Browser,
    tokio::task::JoinHandle<WebEnd>,
    tokio::task::JoinHandle<Vec<u8>>,
) {
    start_watched(setup, sessions, max, session_id, false)
}

/// [`start_as`], for a session that needs a supervisor if `supervised`.
fn start_watched(
    setup: &Setup,
    sessions: &SessionManager,
    max: Duration,
    session_id: [u8; 16],
    supervised: bool,
) -> (
    Browser,
    tokio::task::JoinHandle<WebEnd>,
    tokio::task::JoinHandle<Vec<u8>>,
) {
    let (browser, agent) = tokio::io::duplex(64 * 1024);
    let (recv, send) = tokio::io::split(agent);
    let (transcript, mut frames) = Transcript::channel(64);
    let recorded = tokio::spawn(async move {
        let mut all = Vec::new();
        while let Some(frame) = frames.recv().await {
            all.extend_from_slice(&frame);
        }
        all
    });
    let managed = sessions
        .open(
            Claim {
                protocol: Protocol::Ssh,
                subject: [1; 16],
                login_session: session_id,
                target: Arc::from("srv"),
            },
            session_id,
            max,
        )
        .unwrap();
    if supervised {
        managed.supervise();
    }
    let params = WebTerminal {
        session_id,
        target: setup.target.clone(),
        host_key: setup.host_key,
        account: "admin".into(),
        credentials: None,
        label: "admin@srv".into(),
        transcript,
        connect_timeout: Duration::from_secs(10),
    };
    let driver = setup.driver.clone();
    let ended =
        tokio::spawn(
            async move { web::run(&driver, params, managed, Recv(recv), Send(send)).await },
        );
    let browser = Browser {
        io: browser,
        sender: Sender::new(Direction::ToGateway),
        pending: Vec::new(),
    };
    (browser, ended, recorded)
}

fn decode(bytes: &[u8]) -> Vec<Frame> {
    let mut decoder = ostena_recorder::Decoder::new(ostena_recorder::Limits::default());
    decoder.feed(bytes);
    let mut frames = Vec::new();
    while let Some(frame) = decoder.next_frame().unwrap() {
        frames.push(frame);
    }
    frames
}

async fn negotiate(browser: &mut Browser, versions: u32) -> (u8, u16) {
    browser
        .send(&Payload::Hello {
            versions,
            capabilities: 0,
        })
        .await;
    let (t, code, _) = browser.next().await.unwrap();
    if t == 0x02 {
        browser.sender.set_version(u8::try_from(code).unwrap());
    }
    (t, code)
}

fn manager() -> SessionManager {
    SessionManager::new(Limits::new(8), Vec::new())
}

#[test]
fn a_terminal_session_is_relayed_and_recorded_as_the_native_access() {
    let runtime = common::runtime();
    runtime.block_on(async {
        let Some(setup) = setup("web-session").await else {
            return;
        };
        let sessions = manager();
        let (mut browser, ended, recorded) = start(&setup, &sessions, Duration::from_secs(60));
        assert_eq!(negotiate(&mut browser, 0b11).await, (0x02, 2));
        browser
            .send(&Payload::TerminalSize(TerminalSize {
                cols: 100,
                rows: 30,
            }))
            .await;
        browser
            .send(&Payload::TerminalInput(Opaque::new(b"echo bonjour\r")))
            .await;
        let seen = browser.output_until(b"echo bonjour\r").await;
        assert!(seen.ends_with(b"echo bonjour\r"));
        // A paste in fragments arrives whole and in order.
        let paste: Vec<u8> = (0..3000u32).map(|i| b'a' + (i % 26) as u8).collect();
        for chunk in paste.chunks(1024) {
            browser
                .send(&Payload::TerminalInput(Opaque::new(chunk)))
                .await;
        }
        browser.output_until(&paste[2990..]).await;
        // A window change, recorded before the next output.
        browser
            .send(&Payload::TerminalSize(TerminalSize {
                cols: 132,
                rows: 43,
            }))
            .await;
        browser
            .send(&Payload::TerminalInput(Opaque::new(b"!")))
            .await;
        browser.output_until(b"!").await;
        browser.send(&Payload::Ping { token: 9 }).await;
        let (t, _, token) = browser.next().await.unwrap();
        assert_eq!((t, token), (0x06, 9u64.to_be_bytes().to_vec()));
        browser.send(&Payload::Close { reason: 1 }).await;
        assert_eq!(browser.close().await, (close_reason::CLOSED, None));
        let end = ended.await.unwrap();
        assert_eq!(end.reason, "fermée");
        assert_eq!(end.bytes_to_target, 13 + 3000 + 1);
        assert_eq!(end.bytes_from_target, end.bytes_to_target);
        let frames = decode(&recorded.await.unwrap());
        let Recorded::Start {
            cols,
            rows,
            term,
            command,
            ..
        } = &frames[0].event
        else {
            panic!("start first: {frames:?}")
        };
        assert_eq!((*cols, *rows, term.as_str()), (100, 30, "xterm-256color"));
        assert_eq!(*command, None);
        let outputs: Vec<u8> = frames
            .iter()
            .filter_map(|f| match &f.event {
                Recorded::Output(data) => Some(data.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(outputs.len() as u64, end.bytes_from_target);
        assert!(frames.iter().any(|f| matches!(
            f.event,
            Recorded::Resize {
                cols: 132,
                rows: 43
            }
        )));
        let Recorded::End {
            reason,
            output_bytes,
        } = frames.last().unwrap().event
        else {
            panic!("end last")
        };
        assert_eq!(
            (reason, output_bytes),
            (EndReason::Closed, end.bytes_from_target)
        );
        assert!(sessions.is_empty());
    });
}

#[test]
fn a_browser_without_v2_is_refused() {
    let runtime = common::runtime();
    runtime.block_on(async {
        let Some(setup) = setup("web-v1").await else {
            return;
        };
        let sessions = manager();
        let (mut browser, ended, recorded) = start(&setup, &sessions, Duration::from_secs(60));
        browser
            .send(&Payload::Hello {
                versions: 0b1,
                capabilities: 0,
            })
            .await;
        let (reason, error) = browser.close().await;
        assert_eq!(reason, close_reason::REFUSED);
        assert_eq!(error.unwrap().0, 9);
        assert_eq!(ended.await.unwrap().reason, "refusée");
        let frames = decode(&recorded.await.unwrap());
        assert!(matches!(
            frames.last().unwrap().event,
            Recorded::End {
                reason: EndReason::Error,
                ..
            }
        ));
    });
}

#[test]
fn frames_the_terminal_does_not_serve_end_the_session() {
    let runtime = common::runtime();
    runtime.block_on(async {
        let Some(setup) = setup("web-refused").await else {
            return;
        };
        events();
        let sessions = manager();
        // A file offer: no file transfer in the browser.
        let (mut browser, ended, _) = start(&setup, &sessions, Duration::from_secs(60));
        negotiate(&mut browser, 0b11).await;
        browser
            .send(&Payload::TerminalSize(TerminalSize { cols: 80, rows: 24 }))
            .await;
        browser
            .send(&Payload::FileCancel {
                transfer: 1,
                reason: 0,
            })
            .await;
        let (reason, error) = browser.close().await;
        assert_eq!(reason, close_reason::REFUSED);
        assert_eq!(error, Some((4, vec![0, 0x43])));
        assert_eq!(ended.await.unwrap().reason, "refusée");
        // A frame out of sequence.
        let (mut browser, ended, _) = start(&setup, &sessions, Duration::from_secs(60));
        negotiate(&mut browser, 0b11).await;
        let mut out = Vec::new();
        ostena_frame::encode(
            &Payload::TerminalInput(Opaque::new(b"x")),
            Direction::ToGateway,
            2,
            0,
            Flags::NONE,
            7,
            &mut out,
        )
        .unwrap();
        browser.raw(&out).await;
        let (reason, error) = browser.close().await;
        assert_eq!(reason, close_reason::REFUSED);
        assert_eq!(error.unwrap().0, 10);
        assert_eq!(ended.await.unwrap().reason, "refusée");
        assert!(sessions.is_empty());
    });
}

#[test]
fn the_session_ends_at_its_maximum_length() {
    let runtime = common::runtime();
    runtime.block_on(async {
        let Some(setup) = setup("web-expired").await else {
            return;
        };
        let sessions = manager();
        let (mut browser, ended, recorded) = start(&setup, &sessions, Duration::from_secs(2));
        negotiate(&mut browser, 0b11).await;
        browser
            .send(&Payload::TerminalSize(TerminalSize { cols: 80, rows: 24 }))
            .await;
        assert_eq!(browser.close().await.0, close_reason::EXPIRED);
        assert_eq!(ended.await.unwrap().reason, "expirée");
        let frames = decode(&recorded.await.unwrap());
        assert!(matches!(
            frames.last().unwrap().event,
            Recorded::End {
                reason: EndReason::Expired,
                ..
            }
        ));
    });
}

/// ADR-0045, section 7: what is typed while nobody watches a supervised
/// session never reaches the target, not even later.
#[test]
fn a_supervised_terminal_takes_nothing_while_nobody_watches() {
    let runtime = common::runtime();
    runtime.block_on(async {
        let Some(setup) = setup("web-supervised").await else {
            return;
        };
        let sessions = manager();
        let id = [0x4e; 16];
        let (mut browser, ended, _recorded) =
            start_watched(&setup, &sessions, Duration::from_secs(60), id, true);
        negotiate(&mut browser, 0b11).await;
        let input = async |browser: &mut Browser, data: &[u8]| {
            browser
                .send(&Payload::TerminalInput(Opaque::new(data)))
                .await;
        };
        // Nothing but the answer to the ping: no echo came before it.
        let silent = async |browser: &mut Browser, token: u64| {
            browser.send(&Payload::Ping { token }).await;
            let (t, _, answer) = browser.next().await.unwrap();
            assert_eq!((t, answer), (0x06, token.to_be_bytes().to_vec()));
        };
        // Before the shell, then in it.
        input(&mut browser, b"tot ").await;
        browser
            .send(&Payload::TerminalSize(TerminalSize { cols: 80, rows: 24 }))
            .await;
        input(&mut browser, b"seul ").await;
        silent(&mut browser, 1).await;
        assert_eq!(sessions.observed(id, 1), Some(true));
        assert_eq!(browser.next().await.unwrap().0, 0x50);
        input(&mut browser, b"vu\r").await;
        assert_eq!(browser.output_until(b"vu\r").await, b"vu\r");
        // The supervisor leaves: the session goes on, shut.
        assert_eq!(sessions.observed(id, 0), Some(true));
        assert_eq!(browser.next().await.unwrap().0, 0x50);
        input(&mut browser, b"apres").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        silent(&mut browser, 2).await;
        browser.send(&Payload::Close { reason: 1 }).await;
        browser.close().await;
        assert_eq!(ended.await.unwrap().bytes_to_target, 3);
    });
}

#[test]
fn a_revocation_warns_in_the_terminal_then_cuts() {
    let runtime = common::runtime();
    runtime.block_on(async {
        let Some(setup) = setup("web-revoked").await else {
            return;
        };
        let sessions = SessionManager::new(
            Limits {
                end_warning: Duration::from_secs(1),
                ..Limits::new(8)
            },
            Vec::new(),
        );
        let id = [0x5e; 16];
        let (mut browser, ended, _recorded) =
            start_as(&setup, &sessions, Duration::from_secs(60), id);
        negotiate(&mut browser, 0b11).await;
        browser
            .send(&Payload::TerminalSize(TerminalSize { cols: 80, rows: 24 }))
            .await;
        browser
            .send(&Payload::TerminalInput(Opaque::new(b"up\r")))
            .await;
        browser.output_until(b"up\r").await;
        // The core refuses the access now (ADR-0031): warned, then cut.
        let started = Instant::now();
        assert_eq!(
            sessions.apply_core_deadline(id, None, tokio::time::Instant::now()),
            ostena_session::Shortened::Shortened
        );
        let seen = browser
            .output_until("(droit d'accès retiré)".as_bytes())
            .await;
        assert!(
            String::from_utf8_lossy(&seen).contains("[ostena] La session sera coupée dans 1 s"),
            "{seen:?}"
        );
        assert_eq!(browser.close().await.0, close_reason::REVOKED);
        assert_eq!(ended.await.unwrap().reason, "révoquée");
        assert!(started.elapsed() < Duration::from_secs(10));
    });
}

/// ADR-0045: the message of a supervisor in a frame of its own from version
/// 4 on, in the terminal before; then the cut, at once.
#[test]
fn a_supervisor_writes_to_a_terminal_then_cuts_it() {
    let runtime = common::runtime();
    runtime.block_on(async {
        let Some(setup) = setup("web-supervised").await else {
            return;
        };
        for (versions, id) in [(0b11, [0x5a; 16]), (0b1111, [0x5b; 16])] {
            let sessions = manager();
            let (mut browser, ended, recorded) =
                start_as(&setup, &sessions, Duration::from_secs(60), id);
            negotiate(&mut browser, versions).await;
            browser
                .send(&Payload::TerminalSize(TerminalSize { cols: 80, rows: 24 }))
                .await;
            browser
                .send(&Payload::TerminalInput(Opaque::new(b"up\r")))
                .await;
            browser.output_until(b"up\r").await;
            let text = "Coupure à 18 h.";
            assert!(sessions.tell(id, text.into()));
            if versions == 0b11 {
                let line = format!("[ostena] Message d'un superviseur : {text}\r\n");
                browser.output_until(line.as_bytes()).await;
            } else {
                let (kind, _, data) = browser.next().await.unwrap();
                assert_eq!((kind, data), (0x51, text.as_bytes().to_vec()));
            }
            // Who watches: a frame every browser knows.
            for observers in [1, 0] {
                assert_eq!(sessions.observed(id, observers), Some(true));
                let (kind, code, _) = browser.next().await.unwrap();
                assert_eq!((kind, code), (0x50, observers));
            }
            let asked = Instant::now();
            assert_eq!(
                sessions.cut_where(|s| s.session_id == Some(id), ostena_session::EndReason::Cut),
                1
            );
            assert_eq!(browser.close().await.0, close_reason::CUT);
            assert!(asked.elapsed() < Duration::from_secs(1));
            assert_eq!(ended.await.unwrap().reason, "coupée par un superviseur");
            // Neither the text nor the cut comes from the target: the
            // recording has no word of the first, and ends as revoked.
            let bytes = recorded.await.unwrap();
            assert!(!bytes.windows(9).any(|w| w == b"Coupure \xc3"));
            assert!(matches!(
                decode(&bytes).last().unwrap().event,
                Recorded::End {
                    reason: EndReason::Revoked,
                    ..
                }
            ));
        }
    });
}

#[test]
fn a_lost_transcript_cuts_the_session() {
    let runtime = common::runtime();
    runtime.block_on(async {
        let Some(setup) = setup("web-lost").await else {
            return;
        };
        let sessions = manager();
        let (browser, agent) = tokio::io::duplex(64 * 1024);
        let (recv, send) = tokio::io::split(agent);
        let (transcript, frames) = Transcript::channel(4);
        let session_id = [3; 16];
        let managed = sessions
            .open(
                Claim {
                    protocol: Protocol::Ssh,
                    subject: [1; 16],
                    login_session: session_id,
                    target: Arc::from("srv"),
                },
                session_id,
                Duration::from_secs(60),
            )
            .unwrap();
        let params = WebTerminal {
            session_id,
            target: setup.target.clone(),
            host_key: setup.host_key,
            account: "admin".into(),
            credentials: None,
            label: "admin@srv".into(),
            transcript,
            connect_timeout: Duration::from_secs(10),
        };
        let driver = setup.driver.clone();
        let ended = tokio::spawn(async move {
            web::run(&driver, params, managed, Recv(recv), Send(send)).await
        });
        let mut browser = Browser {
            io: browser,
            sender: Sender::new(Direction::ToGateway),
            pending: Vec::new(),
        };
        negotiate(&mut browser, 0b11).await;
        browser
            .send(&Payload::TerminalSize(TerminalSize { cols: 80, rows: 24 }))
            .await;
        browser
            .send(&Payload::TerminalInput(Opaque::new(b"a")))
            .await;
        browser.output_until(b"a").await;
        // The core drops the stream.
        drop(frames);
        assert_eq!(browser.close().await.0, close_reason::ERROR);
        assert_eq!(ended.await.unwrap().reason, "transcript perdu");
    });
}

/// The time from a keystroke to its echo, through the agent end of the
/// terminal (frames, transcript, SSH channel to a loopback target):
/// printed, with a bound far above the goal so that a loaded runner does
/// not fail it (the goal, 10 ms at p99 for the browser, is measured end to
/// end by the E2E of the portal).
#[test]
fn keystroke_to_echo_latency() {
    let runtime = common::runtime();
    runtime.block_on(async {
        let Some(setup) = setup("web-latency").await else {
            return;
        };
        let sessions = manager();
        let (mut browser, ended, _) = start(&setup, &sessions, Duration::from_secs(60));
        negotiate(&mut browser, 0b11).await;
        browser
            .send(&Payload::TerminalSize(TerminalSize { cols: 80, rows: 24 }))
            .await;
        let mut samples = Vec::new();
        for i in 0..300u32 {
            let key = [b'a' + u8::try_from(i % 26).unwrap()];
            let at = Instant::now();
            browser
                .send(&Payload::TerminalInput(Opaque::new(&key)))
                .await;
            browser.output_until(&key).await;
            samples.push(at.elapsed());
        }
        samples.sort();
        let p50 = samples[samples.len() / 2];
        let p99 = samples[samples.len() * 99 / 100];
        eprintln!("terminal web, frappe → écho (agent, cible locale) : p50 {p50:?}, p99 {p99:?}");
        assert!(p99 < Duration::from_millis(250), "p99 {p99:?}");
        browser.send(&Payload::Close { reason: 1 }).await;
        browser.close().await;
        ended.await.unwrap();
    });
}
