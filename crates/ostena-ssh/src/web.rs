//! The SSH terminal of the portal (ADR-0020, § 4): the agent end of a
//! browser session, between the `ostena-frame` stream that the core relays
//! from the WebSocket and the target.
//!
//! Only the front changes from the native access ([`server`](crate::server)):
//! frames received through the tunnel instead of the SSH server of the
//! agent. The target is joined by the same [`SshDriver`], with the key of
//! the agent and the pinned host key, behind the pre-check; the session is
//! one of the agent's [`SessionManager`](ostena_session::SessionManager)
//! (quotas, maximum length, idle delay, revocation, stop); the
//! [`Transcript`] is the same, written the same way: the start with the
//! terminal, every output of the target **before** it reaches the browser,
//! the window changes, the exit and the end (ADR-0016). Fail closed: a
//! transcript that cannot reach the core cuts the session.
//!
//! **What the browser may do.** Version 2 of `ostena-frame` at least (the
//! terminal frames); then terminal input, terminal size, `Ping`, `Ack` and
//! `Close`. Nothing else: no file transfer, no forwarding (the target may
//! open no channel towards the agent), no clipboard frame (a paste is
//! terminal input, as an SSH client types it). Any other frame is refused
//! (`Error` with code 4 and the type, then `Close` 7) and the session ends.
//! A frame that breaks the format or the sequence ends it the same way,
//! with its `FRM-E…` code.
//!
//! **Order of the opening.** Negotiation (`Hello`, `HelloAck`), connection
//! to the target within the delay of the agent, first terminal size (the
//! portal sends it right after the `Hello`; 80 × 24 after 2 s without one),
//! `pty-req` with `xterm-256color`, start of the transcript, then `shell`.
//! Input received meanwhile is kept (64 KiB at most) and sent once the
//! shell runs.
//!
//! **Backpressure.** The frames of the browser are read by a task of their
//! own into a bounded queue: a target that no longer reads fills it, then
//! the tunnel stream stops being read and the browser slows down. The
//! outputs of the target go through a bounded queue to the writer: a
//! browser that no longer reads stops the reading of the SSH channel, whose
//! window closes. A `Pong` or the final `Close` passes before the queued
//! outputs.
//!
//! Events: `ssh.web_opened`, `ssh.web_refused` (`SSH-E017`, with the code
//! of the frame refused), `ssh.web_closed`; `ssh.session_expired`,
//! `ssh.session_idle`, `ssh.session_revoked` and `ssh.transcript_lost` as
//! for the native access, with `channel = "web"`; the driver's own
//! (`ssh.target_unreachable`, `ssh.target_host_key_mismatch`,
//! `ssh.target_auth_failed`, `ssh.target_channel_refused`).

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ostena_crypto::p256::VerifyingKey;
use ostena_frame::payload::{NoticeText, Opaque, TerminalSize, close_reason};
use ostena_frame::{
    Code, Decoded, Direction, Flags, FrameError, FrameType, MAX_FRAGMENT, Outgoing, Payload,
    Receiver, SUPPORTED_VERSIONS, Sender, decode_stream, negotiate,
};
use ostena_recorder::{EndReason, Exit};
use ostena_scope::PinnedTarget;
use ostena_session::{Driver, EndReason as SessionEnd, Session as ManagedSession, SessionEvent};
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, client};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::cert::format_uuid;
use crate::driver::{Credentials, SshDriver, TargetParams, TargetSession};
use crate::error::SshError;
use crate::server::CUT;
use crate::transcript::{Terminal, Transcript};

/// The terminal type asked of the target: the one the terminal of the
/// portal emulates.
pub const TERM: &str = "xterm-256color";

/// The first version of `ostena-frame` with the terminal frames.
pub const MIN_VERSION: u8 = 2;

/// The size used when the portal sends none in time.
pub const DEFAULT_SIZE: TerminalSize = TerminalSize { cols: 80, rows: 24 };

/// How long the `Hello` may take.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the first terminal size may take, once the target is joined.
const SIZE_WAIT: Duration = Duration::from_secs(2);
/// How long the target may take to answer `pty-req` or `shell`.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the end may take to reach the browser.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Input kept before the shell runs.
const MAX_EARLY_INPUT: usize = 64 * 1024;
/// Frames of the browser waiting for the session.
const EVENTS: usize = 64;
/// Outputs waiting for the browser.
const OUTPUTS: usize = 16;
/// Control frames waiting for the browser (`Pong`, `Error`).
const CONTROLS: usize = 8;
/// Read buffer: a whole frame of the largest browser type and more.
const READ_BUF: usize = 16 * 1024;

/// The stream from the browser, as the agent receives it from the core.
pub trait BrowserRecv: Send + 'static {
    /// Reads some bytes into `buf`; `None` at the end of the stream or on
    /// an error.
    fn read(&mut self, buf: &mut [u8]) -> impl Future<Output = Option<usize>> + Send;
}

/// The stream towards the browser.
pub trait BrowserSend: Send + 'static {
    /// Writes all of `bytes`; `false` if the stream is gone.
    fn write(&mut self, bytes: &[u8]) -> impl Future<Output = bool> + Send;

    /// Ends the stream (best effort).
    fn finish(&mut self);
}

/// A browser session to run: what the core and the scope control decided.
#[derive(Debug, Clone)]
pub struct WebTerminal {
    /// Session identifier given by the core.
    pub session_id: [u8; 16],
    /// The target, pinned by the scope control.
    pub target: PinnedTarget,
    /// Its host key, pinned in the inventory.
    pub host_key: VerifyingKey,
    /// Account on the target.
    pub account: String,
    /// Gives the certificate of the session, for an account that the vault
    /// serves; none: the key of the agent serves.
    pub credentials: Option<Arc<dyn Credentials>>,
    /// Names the target in events (`account@resource`, sanitised).
    pub label: String,
    /// Its transcript, towards the core: no session without one.
    pub transcript: Transcript,
    /// How long the target may take to accept the agent.
    pub connect_timeout: Duration,
}

/// How a browser session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebEnd {
    /// Why, as for the native access (`fermée`, `expirée`, `inactive`,
    /// `révoquée`, `arrêt`, `coupée`, `transcript perdu`, `injoignable`,
    /// `refusée`, `sans certificat`).
    pub reason: &'static str,
    /// The end told to the session manager.
    pub end: SessionEnd,
    /// The `Close` reason sent to the browser.
    pub close: u16,
    /// Bytes relayed to the target.
    pub bytes_to_target: u64,
    /// Bytes relayed from the target.
    pub bytes_from_target: u64,
}

/// What the reader of the browser hands to the session.
#[derive(Debug)]
enum Event {
    Input(Vec<u8>),
    Size(TerminalSize),
    Ping(u64),
    Close,
    Refused(Refusal),
    Ended,
}

/// Why a frame of the browser ends the session.
#[derive(Debug, Clone, Copy)]
enum Refusal {
    /// The format, the sequence or the negotiation (`FRM-E…`).
    Frame(FrameError),
    /// A type this session does not serve.
    Type(FrameType),
}

impl Refusal {
    /// The `Error` frame told to the browser: code and detail.
    fn error(self) -> (u16, u16) {
        match self {
            Self::Frame(e) => (e.code.number(), 0),
            Self::Type(t) => (Code::UnknownType.number(), u16::from(t as u8)),
        }
    }

    fn describe(self) -> String {
        match self {
            Self::Frame(e) => e.to_string(),
            Self::Type(FrameType::FileOffer | FrameType::FileChunk | FrameType::FileEnd) => {
                "transfert de fichiers absent du terminal web".into()
            }
            Self::Type(t) => format!("type {:#04x} non servi par le terminal web", t as u8),
        }
    }

    fn code(self) -> &'static str {
        match self {
            Self::Frame(e) => e.code.as_str(),
            Self::Type(_) => Code::UnknownType.as_str(),
        }
    }
}

/// The control frame of `payload`, towards the browser.
fn control(payload: &Payload<'_>) -> Option<Outgoing> {
    Outgoing::new(payload, Direction::ToBrowser, 0, Flags::NONE).ok()
}

/// Reads frames from the browser until `Hello`: the negotiated version,
/// the receive state and the bytes read past the `Hello`.
async fn hello<R: BrowserRecv>(
    recv: &mut R,
    buf: &mut [u8],
) -> Result<(u8, Receiver, Vec<u8>), Refusal> {
    let mut pending = Vec::new();
    let mut receiver = Receiver::new();
    loop {
        match decode_stream(&pending, Direction::ToGateway) {
            Ok(Decoded::Frame(frame, used)) => {
                receiver.accept(&frame).map_err(Refusal::Frame)?;
                let Payload::Hello { versions, .. } = frame.payload else {
                    return Err(Refusal::Type(frame.header.frame_type));
                };
                let version = negotiate(SUPPORTED_VERSIONS, versions).map_err(Refusal::Frame)?;
                if version < MIN_VERSION {
                    return Err(Refusal::Frame(FrameError {
                        code: Code::NoCommonVersion,
                        reason: "terminal absent de la version commune",
                    }));
                }
                receiver.set_version(version);
                pending.drain(..used);
                return Ok((version, receiver, pending));
            }
            Ok(Decoded::Incomplete { .. }) => {}
            Err(e) => return Err(Refusal::Frame(e)),
        }
        match recv.read(buf).await {
            Some(n) if n > 0 => pending.extend_from_slice(&buf[..n]),
            _ => {
                return Err(Refusal::Frame(FrameError {
                    code: Code::Truncated,
                    reason: "flux fermé avant le Hello",
                }));
            }
        }
    }
}

/// The event of one frame of the browser, once negotiated.
fn event_of(payload: Payload<'_>, frame_type: FrameType) -> Option<Event> {
    match payload {
        Payload::TerminalInput(data) => Some(Event::Input(data.as_bytes().to_vec())),
        Payload::TerminalSize(size) => Some(Event::Size(size)),
        Payload::Ping { token } => Some(Event::Ping(token)),
        Payload::Close { .. } | Payload::Error { .. } => Some(Event::Close),
        Payload::Pong { .. } | Payload::Ack { .. } => None,
        _ => Some(Event::Refused(Refusal::Type(frame_type))),
    }
}

/// Reads the frames of the browser into `events` until the stream ends or
/// a frame is refused: each frame is decoded and checked (version,
/// sequence, fragmentation) before anything else.
async fn read_frames<R: BrowserRecv>(
    mut recv: R,
    mut receiver: Receiver,
    mut pending: Vec<u8>,
    events: mpsc::Sender<Event>,
) {
    let mut buf = vec![0u8; READ_BUF];
    loop {
        loop {
            let (event, used) = match decode_stream(&pending, Direction::ToGateway) {
                Ok(Decoded::Frame(frame, used)) => match receiver.accept(&frame) {
                    Ok(()) => (event_of(frame.payload, frame.header.frame_type), used),
                    Err(e) => (Some(Event::Refused(Refusal::Frame(e))), used),
                },
                Ok(Decoded::Incomplete { .. }) => break,
                Err(e) => (Some(Event::Refused(Refusal::Frame(e))), pending.len()),
            };
            pending.drain(..used);
            if let Some(event) = event {
                let last = matches!(event, Event::Refused(_) | Event::Close);
                if events.send(event).await.is_err() || last {
                    return;
                }
            }
        }
        match recv.read(&mut buf).await {
            Some(n) if n > 0 => pending.extend_from_slice(&buf[..n]),
            _ => {
                let _ = events.send(Event::Ended).await;
                return;
            }
        }
    }
}

/// Writes the frames to the browser, controls first, then the final
/// `Close` with the reason in `close` once both queues are closed.
async fn write_frames<W: BrowserSend>(
    mut send: W,
    mut sender: Sender,
    mut controls: mpsc::Receiver<Outgoing>,
    mut outputs: mpsc::Receiver<Outgoing>,
    close: Arc<AtomicU16>,
) {
    let mut buf = Vec::with_capacity(MAX_FRAGMENT + ostena_frame::HEADER_LEN);
    loop {
        let frame = tokio::select! {
            biased;
            Some(frame) = controls.recv() => frame,
            Some(frame) = outputs.recv() => frame,
            else => break,
        };
        buf.clear();
        if sender.encode(&frame, &mut buf).is_err() || !send.write(&buf).await {
            send.finish();
            return;
        }
    }
    let reason = close.load(Ordering::SeqCst);
    if let Some(frame) = control(&Payload::Close { reason }) {
        buf.clear();
        if sender.encode(&frame, &mut buf).is_ok() {
            let _ = send.write(&buf).await;
        }
    }
    send.finish();
}

/// Waits for the answer of the target to a request sent with `want_reply`.
async fn reply(channel: &mut russh::Channel<client::Msg>) -> bool {
    let wait = async {
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Success => return true,
                ChannelMsg::Failure | ChannelMsg::Close | ChannelMsg::Eof => return false,
                _ => {}
            }
        }
        false
    };
    tokio::time::timeout(REPLY_TIMEOUT, wait)
        .await
        .unwrap_or(false)
}

/// From the target to the browser: each output recorded, then queued.
/// Ends with the channel, a lost transcript or a browser gone.
async fn target_to_browser(
    mut target: ChannelReadHalf,
    outputs: mpsc::Sender<Outgoing>,
    transcript: Transcript,
    count: Arc<AtomicU64>,
) -> Result<(), SshError> {
    while let Some(message) = target.wait().await {
        match message {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                transcript.output(&data).await?;
                count.fetch_add(data.len() as u64, Ordering::Relaxed);
                let parts = Outgoing::fragments(
                    &Payload::TerminalOutput(Opaque::new(&data)),
                    Direction::ToBrowser,
                    0,
                    MAX_FRAGMENT,
                )
                .map_err(|e| SshError::Refused(e.reason))?;
                for part in parts {
                    if outputs.send(part).await.is_err() {
                        return Ok(());
                    }
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                transcript.exit(Exit::Status(exit_status)).await?;
            }
            ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                ..
            } => {
                let name = crate::server::signal_text(&signal_name);
                transcript.exit(Exit::Signal { name, core_dumped }).await?;
            }
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    Ok(())
}

/// The ends of the session, as the native access maps them.
fn ends(reason: &'static str) -> (EndReason, SessionEnd, u16) {
    match reason {
        "révoquée" => (
            EndReason::Revoked,
            SessionEnd::Revoked,
            close_reason::REVOKED,
        ),
        // The transcript has no reason of its own for it (ADR-0045).
        CUT => (EndReason::Revoked, SessionEnd::Cut, close_reason::CUT),
        "expirée" => (
            EndReason::Expired,
            SessionEnd::Expired,
            close_reason::EXPIRED,
        ),
        // The transcript has no idle reason (ADR-0016).
        "inactive" => (EndReason::Expired, SessionEnd::Idle, close_reason::IDLE),
        "arrêt" => (
            EndReason::Shutdown,
            SessionEnd::Shutdown,
            close_reason::SHUTDOWN,
        ),
        "refusée" => (EndReason::Error, SessionEnd::Error, close_reason::REFUSED),
        "injoignable" => (
            EndReason::Error,
            SessionEnd::Error,
            close_reason::UNREACHABLE,
        ),
        "fermée" => (EndReason::Closed, SessionEnd::Closed, close_reason::CLOSED),
        _ => (EndReason::Error, SessionEnd::Error, close_reason::ERROR),
    }
}

/// The reason of an end decided by the session manager, logged as for the
/// native access.
fn managed_reason(end: SessionEnd, session: &str) -> &'static str {
    match end {
        SessionEnd::Revoked => {
            tracing::warn!(
                event = "ssh.session_revoked",
                session,
                channel = "web",
                "session révoquée"
            );
            "révoquée"
        }
        SessionEnd::Cut => {
            tracing::warn!(
                event = "ssh.session_cut",
                session,
                channel = "web",
                "session coupée par un superviseur"
            );
            CUT
        }
        SessionEnd::Expired => {
            tracing::warn!(
                event = "ssh.session_expired",
                session,
                channel = "web",
                "durée maximale de la session atteinte"
            );
            "expirée"
        }
        SessionEnd::Idle => {
            tracing::warn!(
                event = "ssh.session_idle",
                session,
                channel = "web",
                "délai d'inactivité de la session atteint"
            );
            "inactive"
        }
        SessionEnd::Shutdown => "arrêt",
        SessionEnd::Closed | SessionEnd::Error => "coupée",
    }
}

fn transcript_lost(session: &str, error: &SshError) -> &'static str {
    tracing::warn!(
        event = "ssh.transcript_lost",
        code = error.code(),
        session,
        channel = "web",
        "{error}"
    );
    "transcript perdu"
}

fn refused(session: &str, refusal: Refusal) -> &'static str {
    let error = SshError::Refused("trame du navigateur refusée");
    tracing::warn!(
        event = "ssh.web_refused",
        code = error.code(),
        cause = refusal.code(),
        session,
        "{error} : {}",
        refusal.describe()
    );
    "refusée"
}

/// The parts of a running session, released at its end.
struct Running {
    session: String,
    controls: mpsc::Sender<Outgoing>,
    outputs: Option<mpsc::Sender<Outgoing>>,
    close: Arc<AtomicU16>,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
    from_target: Arc<AtomicU64>,
    to_target: u64,
}

impl Running {
    fn refuse(&self, refusal: Refusal) -> &'static str {
        let (code, detail) = refusal.error();
        if let Some(frame) = control(&Payload::Error { code, detail }) {
            let _ = self.controls.try_send(frame);
        }
        refused(&self.session, refusal)
    }

    /// Hands a `Pong` to the writer; never waits (a browser that pings
    /// faster than it reads loses answers, not the session).
    fn pong(&self, token: u64) {
        if let Some(frame) = control(&Payload::Pong { token }) {
            let _ = self.controls.try_send(frame);
        }
    }
}

/// Negotiates with the browser (`Hello`, `HelloAck`), then starts the
/// reader and the writer of its frames; `Err` ends the session before it
/// started.
async fn start<R: BrowserRecv, W: BrowserSend>(
    mut recv: R,
    mut send: W,
    session: &str,
) -> Result<(Running, mpsc::Receiver<Event>, u8), &'static str> {
    let mut buf = vec![0u8; READ_BUF];
    let negotiated = tokio::time::timeout(HELLO_TIMEOUT, hello(&mut recv, &mut buf))
        .await
        .unwrap_or(Err(Refusal::Frame(FrameError {
            code: Code::NotNegotiated,
            reason: "Hello non reçu à temps",
        })));
    let (version, receiver, pending) = match negotiated {
        Ok(negotiated) => negotiated,
        Err(refusal) => {
            let reason = refused(session, refusal);
            refuse_hello(&mut send, refusal).await;
            return Err(reason);
        }
    };
    let mut sender = Sender::new(Direction::ToBrowser);
    let mut ack = Vec::new();
    let acked = match control(&Payload::HelloAck {
        version,
        capabilities: 0,
    }) {
        Some(frame) => sender.encode(&frame, &mut ack).is_ok() && send.write(&ack).await,
        None => false,
    };
    if !acked {
        send.finish();
        return Err("fermée");
    }
    sender.set_version(version);

    let (events_tx, events) = mpsc::channel(EVENTS);
    let (controls, controls_rx) = mpsc::channel(CONTROLS);
    let (outputs, outputs_rx) = mpsc::channel(OUTPUTS);
    let close = Arc::new(AtomicU16::new(close_reason::CLOSED));
    let running = Running {
        session: session.to_owned(),
        reader: tokio::spawn(read_frames(recv, receiver, pending, events_tx)),
        writer: tokio::spawn(write_frames(
            send,
            sender,
            controls_rx,
            outputs_rx,
            close.clone(),
        )),
        controls,
        outputs: Some(outputs),
        close,
        from_target: Arc::new(AtomicU64::new(0)),
        to_target: 0,
    };
    Ok((running, events, version))
}

/// Runs the browser session `params` over `recv` and `send` until it ends,
/// within the managed session `managed`, joining the target with
/// `driver`; records its end in the transcript and tells the browser why
/// (`Close`). The managed session is finished with the end.
pub async fn run<R: BrowserRecv, W: BrowserSend>(
    driver: &SshDriver,
    params: WebTerminal,
    mut managed: ManagedSession,
    recv: R,
    send: W,
) -> WebEnd {
    let session = format_uuid(&params.session_id);
    let transcript = params.transcript.clone();
    let (mut running, mut events, version) = match start(recv, send, &session).await {
        Ok(started) => started,
        Err(reason) => return finish(&params, managed, reason, 0, 0).await,
    };

    // The target, while the frames of the browser wait in their queue.
    let target_params = TargetParams {
        channels: None,
        credentials: params.credentials.clone(),
        host_key: params.host_key,
        account: params.account.clone(),
        label: params.label.clone(),
    };
    let connect = driver.connect(&params.target, target_params, params.connect_timeout);
    let target = tokio::select! {
        biased;
        end = managed.ended() => Err(managed_reason(end, &session)),
        () = transcript.closed() => Err(transcript_lost(
            &session,
            &SshError::TranscriptLost("flux vers le core perdu".into()),
        )),
        joined = connect => joined.map_err(|e| match e {
            SshError::NoCredential(_) => "sans certificat",
            _ => "injoignable",
        }),
    };
    let target = match target {
        Ok(target) => target,
        Err(reason) => return end(params, managed, running, None, reason).await,
    };

    // The first size, and what was typed meanwhile.
    let (size, early) = match first_size(&mut events, &running).await {
        Ok(first) => first,
        Err(reason) => return end(params, managed, running, Some(target), reason).await,
    };
    let terminal = Terminal {
        term: TERM.into(),
        cols: u32::from(size.cols),
        rows: u32::from(size.rows),
    };

    // pty-req, the start of the transcript, then the shell.
    let opened = open_shell(&target, &terminal, &transcript, &session).await;
    let (target_read, target_write) = match opened {
        Ok(halves) => halves,
        Err(reason) => return end(params, managed, running, Some(target), reason).await,
    };
    tracing::info!(
        event = "ssh.web_opened",
        session = %session,
        target = %params.label,
        version,
        cols = size.cols,
        rows = size.rows,
        "terminal web ouvert"
    );
    let activity = managed.activity();
    let gate = managed.gate();
    let mut pump = tokio::spawn(target_to_browser(
        target_read,
        running
            .outputs
            .clone()
            .unwrap_or_else(|| mpsc::channel(1).0),
        transcript.clone(),
        running.from_target.clone(),
    ));
    // Typed while nobody watched: dropped, never kept for later.
    for data in early.into_iter().filter(|_| gate.is_open()) {
        running.to_target += data.len() as u64;
        if target_write.data_bytes(data).await.is_err() {
            pump.abort();
            return end(params, managed, running, Some(target), "fermée").await;
        }
    }

    let reason = loop {
        tokio::select! {
            biased;
            event = managed.next() => {
                if let Some(reason) = on_managed(event, &running, version, &session).await {
                    break reason;
                }
            }
            () = transcript.closed() => break transcript_lost(
                &session,
                &SshError::TranscriptLost("flux vers le core perdu".into()),
            ),
            pumped = &mut pump => break match pumped {
                Ok(Err(e @ SshError::TranscriptLost(_))) => transcript_lost(&session, &e),
                _ => "fermée",
            },
            event = events.recv() => {
                let step = on_event(event, &mut running, &target_write, &transcript, (&activity, &gate)).await;
                if let Some(reason) = step {
                    break reason;
                }
            }
        }
    };
    pump.abort();
    let _ = target_write.close().await;
    end(params, managed, running, Some(target), reason).await
}

/// Handles an event of the session manager; the reason of the end, if it is
/// one.
async fn on_managed(
    event: SessionEvent,
    running: &Running,
    version: u8,
    session: &str,
) -> Option<&'static str> {
    match event {
        SessionEvent::Ended(end) => return Some(managed_reason(end, session)),
        SessionEvent::Warning(warning) => warn_browser(running, warning, session).await,
        SessionEvent::Message(text) => tell_browser(running, &text, version, session).await,
        SessionEvent::Observed(observers) => {
            tracing::info!(event = "ssh.web_supervisor_observes", session = %session, observers);
            let presence = Payload::ObserverPresence {
                observers,
                recording: true,
            };
            if let Some(frame) = control(&presence) {
                // The end of the relay shows on the next send.
                let _ = running.controls.send(frame).await;
            }
        }
    }
    None
}

/// Tells the browser that the session ends soon (ADR-0031): the text of
/// the native access, written in the terminal (not recorded: it does not
/// come from the target).
async fn warn_browser(running: &Running, warning: ostena_session::Warning, session: &str) {
    tracing::info!(
        event = "ssh.web_warned",
        session = %session,
        remaining_secs = warning.remaining.as_secs(),
        reason = warning.reason.as_str(),
    );
    write_terminal(running, &crate::server::warning_text(warning)).await;
}

/// Shows the message of a supervisor (ADR-0045): a frame the portal shows
/// apart, or the text of the native access in the terminal of a browser
/// that does not know it.
async fn tell_browser(running: &Running, text: &str, version: u8, session: &str) {
    tracing::info!(event = "ssh.web_supervisor_message", session = %session);
    if version >= FrameType::Notice.since()
        && let Some(frame) = NoticeText::new(text)
            .ok()
            .and_then(|text| control(&Payload::Notice(text)))
    {
        // Never waits: a browser that no longer reads loses the message.
        let _ = running.controls.try_send(frame);
    } else {
        write_terminal(running, &crate::server::message_text(text)).await;
    }
}

/// Writes `text` in the terminal of the browser, outside the recording.
async fn write_terminal(running: &Running, text: &str) {
    let Some(outputs) = &running.outputs else {
        return;
    };
    let Ok(parts) = Outgoing::fragments(
        &Payload::TerminalOutput(Opaque::new(text.as_bytes())),
        Direction::ToBrowser,
        0,
        MAX_FRAGMENT,
    ) else {
        return;
    };
    for part in parts {
        if outputs.send(part).await.is_err() {
            return;
        }
    }
}

/// Refuses the negotiation: `Error` then `Close` 7, and the end of the
/// stream.
async fn refuse_hello<W: BrowserSend>(send: &mut W, refusal: Refusal) {
    let (code, detail) = refusal.error();
    let mut sender = Sender::new(Direction::ToBrowser);
    for payload in [
        Payload::Error { code, detail },
        Payload::Close {
            reason: close_reason::REFUSED,
        },
    ] {
        let mut out = Vec::new();
        if let Some(frame) = control(&payload)
            && sender.encode(&frame, &mut out).is_ok()
        {
            let _ = send.write(&out).await;
        }
    }
    send.finish();
}

/// The first terminal size (the default one after [`SIZE_WAIT`]) and the
/// input received before it; `Err` ends the session.
async fn first_size(
    events: &mut mpsc::Receiver<Event>,
    running: &Running,
) -> Result<(TerminalSize, Vec<Vec<u8>>), &'static str> {
    let mut early: Vec<Vec<u8>> = Vec::new();
    let mut early_len = 0usize;
    let deadline = tokio::time::Instant::now() + SIZE_WAIT;
    loop {
        let Ok(event) = tokio::time::timeout_at(deadline, events.recv()).await else {
            return Ok((DEFAULT_SIZE, early));
        };
        match event {
            Some(Event::Size(size)) => return Ok((size, early)),
            Some(Event::Input(data)) => {
                early_len += data.len();
                if early_len > MAX_EARLY_INPUT {
                    return Err(running.refuse(Refusal::Frame(FrameError {
                        code: Code::QueueFull,
                        reason: "entrée avant le shell au-delà de 64 Kio",
                    })));
                }
                early.push(data);
            }
            Some(Event::Ping(token)) => running.pong(token),
            Some(Event::Refused(refusal)) => return Err(running.refuse(refusal)),
            Some(Event::Close | Event::Ended) | None => return Err("fermée"),
        }
    }
}

/// Opens the session channel: `pty-req`, the start of the transcript, then
/// `shell`; the halves of the channel, or the reason of the end.
async fn open_shell(
    target: &TargetSession,
    terminal: &Terminal,
    transcript: &Transcript,
    session: &str,
) -> Result<(ChannelReadHalf, ChannelWriteHalf<client::Msg>), &'static str> {
    let mut channel = target.open_session().await.map_err(|_| "injoignable")?;
    let pty = channel
        .request_pty(true, TERM, terminal.cols, terminal.rows, 0, 0, &[])
        .await
        .is_ok();
    if !pty || !reply(&mut channel).await {
        return Err("coupée");
    }
    if let Err(e) = transcript.start(Some(terminal), None).await {
        return Err(transcript_lost(session, &e));
    }
    if channel.request_shell(true).await.is_err() || !reply(&mut channel).await {
        return Err("coupée");
    }
    Ok(channel.split())
}

/// One event of the browser in a running session; `Some` ends it.
async fn on_event(
    event: Option<Event>,
    running: &mut Running,
    target: &ChannelWriteHalf<client::Msg>,
    transcript: &Transcript,
    (activity, gate): (&ostena_session::Activity, &ostena_session::Gate),
) -> Option<&'static str> {
    match event {
        // Nobody watches a supervised session (ADR-0045, section 7):
        // dropped, never kept for later.
        Some(Event::Input(_)) if !gate.is_open() => None,
        Some(Event::Input(data)) => {
            // Keystrokes are not recorded (ADR-0016); they are the
            // traffic of the idle delay.
            activity.touch();
            running.to_target += data.len() as u64;
            target.data_bytes(data).await.err().map(|_| "fermée")
        }
        Some(Event::Size(size)) => {
            let (cols, rows) = (u32::from(size.cols), u32::from(size.rows));
            transcript.resize(cols, rows);
            target
                .window_change(cols, rows, 0, 0)
                .await
                .err()
                .map(|_| "fermée")
        }
        Some(Event::Ping(token)) => {
            running.pong(token);
            None
        }
        Some(Event::Refused(refusal)) => Some(running.refuse(refusal)),
        Some(Event::Close | Event::Ended) | None => Some("fermée"),
    }
}

/// Ends a running session: closes the target, tells the browser why,
/// records the end and finishes the managed session.
async fn end(
    params: WebTerminal,
    managed: ManagedSession,
    mut running: Running,
    target: Option<TargetSession>,
    reason: &'static str,
) -> WebEnd {
    let (_, _, close) = ends(reason);
    running.close.store(close, Ordering::SeqCst);
    // The writer sends what is queued, then the Close, then ends.
    running.outputs = None;
    let Running {
        controls,
        reader,
        writer,
        from_target,
        to_target,
        ..
    } = running;
    drop(controls);
    reader.abort();
    if let Some(target) = target {
        target.close().await;
    }
    let mut writer = writer;
    if tokio::time::timeout(CLOSE_TIMEOUT, &mut writer)
        .await
        .is_err()
    {
        writer.abort();
    }
    finish(
        &params,
        managed,
        reason,
        to_target,
        from_target.load(Ordering::Relaxed),
    )
    .await
}

/// Records the end in the transcript, logs it and finishes the managed
/// session.
async fn finish(
    params: &WebTerminal,
    managed: ManagedSession,
    reason: &'static str,
    bytes_to_target: u64,
    bytes_from_target: u64,
) -> WebEnd {
    let session = format_uuid(&params.session_id);
    let (end, managed_end, close) = ends(reason);
    let started = Instant::now();
    let ended = tokio::time::timeout(params.transcript.end_timeout(), params.transcript.end(end))
        .await
        .unwrap_or_else(|_| {
            Err(SshError::TranscriptLost(
                "fin du transcript non transmise dans le délai".into(),
            ))
        });
    if let Err(e) = ended
        && reason != "transcript perdu"
    {
        transcript_lost(&session, &e);
    }
    tracing::info!(
        event = "ssh.web_closed",
        session = %session,
        target = %params.label,
        reason,
        bytes_to_target,
        bytes_from_target,
        end_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "terminal web terminé"
    );
    managed.finish(managed_end);
    WebEnd {
        reason,
        end: managed_end,
        close,
        bytes_to_target,
        bytes_from_target,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ends_follow_the_native_access() {
        assert_eq!(
            ends("expirée"),
            (
                EndReason::Expired,
                SessionEnd::Expired,
                close_reason::EXPIRED
            )
        );
        assert_eq!(ends("inactive").0, EndReason::Expired);
        assert_eq!(ends("inactive").1, SessionEnd::Idle);
        assert_eq!(ends("fermée").0, EndReason::Closed);
        assert_eq!(ends("transcript perdu").2, close_reason::ERROR);
        assert_eq!(ends("refusée").2, close_reason::REFUSED);
        assert_eq!(ends("sans certificat").2, close_reason::ERROR);
        assert_eq!(ends("injoignable").2, close_reason::UNREACHABLE);
    }

    #[test]
    fn only_terminal_frames_are_served() {
        assert!(matches!(
            event_of(
                Payload::TerminalInput(Opaque::new(b"x")),
                FrameType::TerminalInput
            ),
            Some(Event::Input(_))
        ));
        assert!(event_of(Payload::Ack { sequence: 1 }, FrameType::Ack).is_none());
        let refused = event_of(
            Payload::FileCancel {
                transfer: 1,
                reason: 0,
            },
            FrameType::FileCancel,
        );
        let Some(Event::Refused(refusal)) = refused else {
            panic!("refusal expected")
        };
        assert_eq!(refusal.error(), (4, 0x43));
    }
}
