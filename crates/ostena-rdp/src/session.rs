//! The active session loop, without image (ADR-0019 section 4): reads the
//! frames of the target, answers what must be answered without waiting for
//! a viewer, and tells why the session ends.
//!
//! - **Fast-path** output (image updates, pointer): counted and dropped.
//! - **Static channels**, for a browser session: `drdynvc` and the graphics
//!   pipeline ([`crate::pipeline`]); the validated EGFX messages go to the
//!   browser, its acknowledgements come back to the target.
//! - **Slow-path** on the I/O channel: error information
//!   (`SUPPORT_ERR_INFO_PDU`) kept as the reason of the end,
//!   deactivation-reactivation driven to its end, redirection refused.
//! - **Message channel**: continuous Auto-Detect answered at once (round
//!   trip, bandwidth start and stop, [MS-RDPBCGR] 2.2.14); an unknown
//!   request is ignored and counted, never fatal (REG-RDP-04).
//! - **Clipboard** (`cliprdr`, when the functions of the right allow it):
//!   the text the target copies goes to the browser, the text of the
//!   browser is offered to the target ([`crate::cliprdr`]).
//! - **Input** frames from the caller are written as they come, and touch
//!   the activity of the session (idle delay).

use std::sync::Arc;
use std::time::{Duration, Instant};

use ironrdp_connector::connection_activation::ConnectionActivationState;
use ironrdp_connector::{ConnectionResult, MonotonicInstant, Sequence as _};
use ironrdp_core::{Decode as _, ReadCursor, WriteBuf, decode, encode_vec};
use ironrdp_pdu::mcs::{
    DisconnectProviderUltimatum, DisconnectReason, McsMessage, SendDataIndicationCtx,
};
use ironrdp_pdu::rdp::autodetect::{
    AutoDetectReqPdu, AutoDetectRequest, AutoDetectResponse, AutoDetectRspPdu,
    BW_RESULTS_CONTINUOUS, BW_START_RELIABLE_UDP, BW_STOP_RELIABLE_UDP,
};
use ironrdp_pdu::rdp::headers::{
    BasicSecurityHeader, BasicSecurityHeaderFlags, IoChannelPdu, ShareDataPdu,
};
use ironrdp_pdu::rdp::server_error_info::ServerSetErrorInfoPdu;
use ironrdp_pdu::rdp::session_info::InfoData;
use ironrdp_pdu::x224::X224;
use ironrdp_pdu::{Action, find_size};
use ostena_session::{Activity, Backlog};
use tokio::sync::{mpsc, watch};

use ostena_frame::{GraphicsAck, GraphicsKind};

use ostena_common::secret::SecretString;

use crate::bitmap::Bitmaps;
use crate::cliprdr::{Clipboard, ClipboardCounters};

use crate::egfx::Egfx;
use crate::error::RdpError;
use crate::pipeline::{GraphicsPipeline, Output, Relayed};
use crate::remote_app::{RemoteApp, RemoteAppClient};
use crate::server::output::{NativeOutput, Verdict};
use crate::transport::{MAX_PDU, Transport};

/// Error information codes that end a session normally ([MS-RDPBCGR]
/// 2.2.5.1.1): disconnection or logoff by an administrator tool, logoff by
/// the user, and the idle and logon limits of the target.
const NORMAL_END_CODES: &[u32] = &[0x0001, 0x0002, 0x0003, 0x0004, 0x000B, 0x000C];

/// How a session loop ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEnd {
    /// The target closed the session normally (logoff, disconnection).
    Closed,
    /// The agent asked to stop.
    Stopped,
    /// The target or the transport failed.
    Failed(RdpError),
}

/// What the loop counted, for the report and the tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Frames received.
    pub frames: u64,
    /// Fast-path frames dropped (no image at M2).
    pub fast_path: u64,
    /// Auto-Detect requests answered or consumed.
    pub autodetect_served: u64,
    /// Auto-Detect requests not understood, ignored.
    pub autodetect_ignored: u64,
    /// Deactivation-reactivation sequences completed.
    pub reactivations: u64,
    /// Input frames written.
    pub inputs: u64,
    /// The last non-zero error information code the target sent
    /// (`SUPPORT_ERR_INFO_PDU`, [MS-RDPBCGR] 2.2.5.1.1), kept even when
    /// the end is normal.
    pub error_info: Option<u32>,
    /// The identifier of the Windows session the target logged the account
    /// on, from its logon notification (Save Session Info PDU,
    /// [MS-RDPBCGR] 2.2.10.1): the session the agent logs off at the end
    /// (ADR-0026).
    pub logon_session: Option<u32>,
    /// What the clipboard counted (transfers, refusals).
    pub clipboard: ClipboardCounters,
    /// The longest the target took to draw after an input.
    pub answers: Answers,
}

/// How long the target takes to draw after an input: tells a slow target
/// from a slow bastion. An input that changes nothing on the screen waits
/// for whatever the target draws next, and counts as well: a long time is
/// a question to the target, not a proof that it was slow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Answers {
    waiting: Option<Instant>,
    longest: Duration,
    slow: u64,
}

/// An answer of the target longer than this is counted as slow.
const SLOW_ANSWER: Duration = Duration::from_secs(1);

impl Answers {
    /// An input was written to the target.
    fn input(&mut self, now: Instant) {
        self.waiting.get_or_insert(now);
    }

    /// The target drew.
    fn drawn(&mut self, now: Instant) {
        if let Some(since) = self.waiting.take() {
            let answer = now.saturating_duration_since(since);
            self.longest = self.longest.max(answer);
            self.slow += u64::from(answer > SLOW_ANSWER);
        }
    }

    /// The longest answer.
    #[must_use]
    pub fn longest(&self) -> Duration {
        self.longest
    }

    /// Answers longer than a second.
    #[must_use]
    pub fn slow(&self) -> u64 {
        self.slow
    }
}

/// Continuous Auto-Detect ([MS-RDPBCGR] 3.2.5.17).
#[derive(Debug, Default)]
pub struct AutoDetect {
    window: Option<(MonotonicInstant, u32)>,
}

impl AutoDetect {
    /// Counts bytes received while a bandwidth window is open.
    pub fn record(&mut self, bytes: usize) {
        if let Some((_, count)) = &mut self.window {
            *count = count.saturating_add(u32::try_from(bytes).unwrap_or(u32::MAX));
        }
    }

    /// The answer to `request`, received at `now`.
    pub fn respond(&mut self, request: &AutoDetectRequest, now: MonotonicInstant) -> Answer {
        match *request {
            AutoDetectRequest::RttRequest {
                sequence_number, ..
            } => Answer::Respond(AutoDetectResponse::RttResponse { sequence_number }),
            AutoDetectRequest::BandwidthMeasureStart {
                request_type: BW_START_RELIABLE_UDP,
                ..
            } => {
                self.window = Some((now, 0));
                Answer::Consumed
            }
            AutoDetectRequest::BandwidthMeasurePayload { .. }
            | AutoDetectRequest::NetworkCharacteristicsResult { .. } => Answer::Consumed,
            AutoDetectRequest::BandwidthMeasureStop {
                sequence_number,
                request_type: BW_STOP_RELIABLE_UDP,
                ..
            } => {
                let (delta, bytes) = self.window.take().map_or((1, 0), |(start, bytes)| {
                    let ms = now.as_millis().saturating_sub(start.as_millis());
                    (u32::try_from(ms).unwrap_or(u32::MAX).max(1), bytes)
                });
                Answer::Respond(AutoDetectResponse::BandwidthMeasureResults {
                    sequence_number,
                    response_type: BW_RESULTS_CONTINUOUS,
                    time_delta_ms: delta,
                    byte_count: bytes,
                })
            }
            _ => Answer::Unknown,
        }
    }
}

/// What [`AutoDetect::respond`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Send this response.
    Respond(AutoDetectResponse),
    /// Taken into account, nothing to send.
    Consumed,
    /// Not understood: ignored and counted.
    Unknown,
}

/// The session loop of one connection.
pub struct SessionLoop {
    transport: Transport,
    result: ConnectionResult,
    demux: Demux,
    browser: Option<BrowserLink>,
    /// What the recording has not handed over yet.
    backlog: Option<Arc<Backlog>>,
}

/// The browser side of a session that relays the graphics pipeline.
#[derive(Debug)]
pub struct BrowserLink {
    /// Validated EGFX messages, towards the browser.
    pub to_browser: mpsc::Sender<Relayed>,
    /// Acknowledgements of the browser.
    pub acks: mpsc::Receiver<GraphicsAck>,
    /// The clipboard, when the functions of the right allow it.
    pub clipboard: Option<ClipboardLink>,
    /// The drive redirection of a native client, when the functions of the
    /// right allow it (ADR-0028 section 4).
    pub drives: Option<DriveLink>,
}

/// The `rdpdr` messages between the session loop and the relay of a native
/// client, which filters them ([`crate::server::drive`]): the loop only
/// reassembles and chunks them.
#[derive(Debug)]
pub struct DriveLink {
    /// Complete messages of the target, towards the relay.
    pub to_client: mpsc::Sender<Vec<u8>>,
    /// Complete messages for the target, filtered by the relay.
    pub from_client: mpsc::Receiver<Vec<u8>>,
}

/// The clipboard texts between the session loop and the browser bridge.
pub struct ClipboardLink {
    /// Text the target copied, towards the browser.
    pub to_browser: mpsc::Sender<SecretString>,
    /// Text the browser copied, for the target.
    pub from_browser: mpsc::Receiver<SecretString>,
}

impl std::fmt::Debug for ClipboardLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardLink").finish_non_exhaustive()
    }
}

/// Clipboard text waiting for the browser; `Debug` shows nothing of it.
struct Copied(SecretString);

impl std::fmt::Debug for Copied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Copied([REDACTED])")
    }
}

/// The demultiplexer of the slow-path frames of a session: what the loop
/// does with each frame, without I/O (also the entry point of the
/// `rdp_session` fuzz target).
#[derive(Debug)]
pub struct Demux {
    io_channel: u16,
    message_channel: Option<u16>,
    user_channel: u16,
    autodetect: AutoDetect,
    counters: Counters,
    origin: Instant,
    responses: Vec<Vec<u8>>,
    graphics: Option<GraphicsPipeline>,
    bitmaps: Option<Bitmaps>,
    native: Option<NativeOutput>,
    relay: Vec<Relayed>,
    copied: Vec<Copied>,
    drive: Vec<Vec<u8>>,
}

impl std::fmt::Debug for SessionLoop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionLoop")
            .field("counters", &self.demux.counters)
            .finish_non_exhaustive()
    }
}

/// What one frame asks of the loop.
enum Step {
    Continue,
    End(SessionEnd),
    Reactivate,
}

impl SessionLoop {
    /// A loop over an established connection.
    pub fn new(transport: Transport, result: ConnectionResult) -> Self {
        let demux = Demux::new(
            result.io_channel_id,
            result.message_channel_id,
            result.user_channel_id,
        );
        Self {
            transport,
            result,
            demux,
            browser: None,
            backlog: None,
        }
    }

    /// The same loop relaying the graphics pipeline to a browser.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] if the target did not join `drdynvc`.
    pub fn with_graphics(mut self, egfx: Egfx, link: BrowserLink) -> Result<Self, RdpError> {
        self.backlog = egfx.backlog();
        self.demux.graphics = Some(GraphicsPipeline::new(
            self.result.user_channel_id,
            &self.result.static_channels,
            egfx,
        )?);
        self.demux.bitmaps = Some(Bitmaps::new(
            self.result.desktop_size.width,
            self.result.desktop_size.height,
        ));
        self.browser = Some(link);
        Ok(self)
    }

    /// The same loop relaying to a native client (ADR-0028 section 4): the
    /// messages of the graphics channel as the target sent them, once
    /// validated (none when the client refused the channel: `graphics`
    /// false), and the fast-path output frames as they came, checked, for
    /// a client keeping `pointer_cache` pointers.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] if the target did not join `drdynvc`.
    pub fn with_native_graphics(
        mut self,
        egfx: Egfx,
        link: BrowserLink,
        graphics: bool,
        pointer_cache: u16,
    ) -> Result<Self, RdpError> {
        self.backlog = egfx.backlog();
        self.demux.graphics = Some(
            GraphicsPipeline::new(
                self.result.user_channel_id,
                &self.result.static_channels,
                egfx,
            )?
            .native(graphics),
        );
        self.demux.native = Some(NativeOutput::new(
            self.result.desktop_size.width,
            self.result.desktop_size.height,
            pointer_cache,
        ));
        self.browser = Some(link);
        Ok(self)
    }

    /// The same loop serving the clipboard on `cliprdr` (after
    /// [`SessionLoop::with_graphics`]); nothing is served when the target
    /// did not join the channel.
    #[must_use]
    pub fn with_clipboard(mut self, clipboard: Clipboard) -> Self {
        let served = self
            .demux
            .graphics
            .as_mut()
            .is_some_and(|p| p.set_clipboard(clipboard));
        if !served {
            tracing::debug!("canal cliprdr non joint par la cible : presse-papiers non servi");
        }
        self
    }

    /// The same loop opening an application instead of the desktop (after
    /// [`SessionLoop::with_graphics`] or
    /// [`SessionLoop::with_native_graphics`], ADR-0048).
    ///
    /// # Errors
    ///
    /// [`RdpError::RemoteApp`] if the target did not join its channel.
    pub fn with_remote_app(mut self, app: RemoteApp) -> Result<Self, RdpError> {
        let size = self.result.desktop_size;
        if let Some(pipeline) = self.demux.graphics.as_mut() {
            pipeline.set_remote_app(RemoteAppClient::new(app, size.width, size.height))?;
        }
        Ok(self)
    }

    /// The same loop passing the `rdpdr` messages of the target to the
    /// relay of a native client and back (after
    /// [`SessionLoop::with_native_graphics`], with a [`DriveLink`] in its
    /// link); nothing is passed when the target did not join the channel.
    #[must_use]
    pub fn with_drives(mut self) -> Self {
        let served = self
            .demux
            .graphics
            .as_mut()
            .is_some_and(GraphicsPipeline::set_drives);
        if !served {
            tracing::debug!("canal rdpdr non joint par la cible : lecteurs non servis");
            if let Some(link) = self.browser.as_mut() {
                link.drives = None;
            }
        }
        self
    }

    /// Runs until the target ends the session, `stop` turns true, or an
    /// error. Input frames from `inputs` are written to the target.
    ///
    /// While the recording is behind ([`Backlog`]) the session is frozen:
    /// nothing more is read from the target, so nothing more is shown, and
    /// nothing of the client reaches the target but its acknowledgements.
    /// The inputs wait, in order, in the bounded queues and the connection
    /// of the client.
    pub async fn run(
        mut self,
        mut inputs: mpsc::Receiver<Vec<u8>>,
        mut stop: watch::Receiver<bool>,
        activity: Option<Activity>,
    ) -> (SessionEnd, Counters) {
        let end = loop {
            match self.drain().await {
                Ok(None) => {}
                Ok(Some(end)) => break end,
                Err(e) => break SessionEnd::Failed(e),
            }
            if *stop.borrow() {
                break SessionEnd::Stopped;
            }
            let (acks, copied, drive) = match self.browser.as_mut() {
                Some(l) => (
                    Some(&mut l.acks),
                    l.clipboard.as_mut().map(|c| &mut c.from_browser),
                    l.drives.as_mut().map(|d| &mut d.from_client),
                ),
                None => (None, None, None),
            };
            // What the last read gave is handled: at most a chunk and the PDU
            // it completes above the threshold.
            let backlog = self.backlog.as_ref().filter(|b| b.full());
            let frozen = backlog.is_some();
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break SessionEnd::Stopped;
                    }
                }
                ack = next_ack(acks) => {
                    if let Err(e) = self.forward_ack(ack).await {
                        break SessionEnd::Failed(e);
                    }
                }
                () = room(backlog), if frozen => {}
                text = next_copied(copied), if !frozen => {
                    if let Err(e) = self.forward_copied(text).await {
                        break SessionEnd::Failed(e);
                    }
                }
                message = next_drive(drive), if !frozen => {
                    if let Err(e) = self.forward_drive(message).await {
                        break SessionEnd::Failed(e);
                    }
                }
                input = inputs.recv(), if !frozen && !inputs.is_closed() => {
                    if let Some(frame) = input {
                        if let Err(e) = self.transport.write_all(&frame).await {
                            break SessionEnd::Failed(e);
                        }
                        self.demux.counters.inputs += 1;
                        self.demux.counters.answers.input(Instant::now());
                        if let Some(a) = &activity {
                            a.touch();
                        }
                    }
                }
                filled = self.transport.fill(), if !frozen => {
                    if let Err(e) = filled {
                        break match (e, self.demux.counters.error_info) {
                            (RdpError::Unreachable(reason), None) => {
                                tracing::debug!(
                                    event = "rdp.session_closed",
                                    %reason,
                                    "connexion RDP fermée"
                                );
                                SessionEnd::Closed
                            }
                            (_, Some(code)) => end_of(code),
                            (e, None) => SessionEnd::Failed(e),
                        };
                    }
                }
            }
        };
        if end == SessionEnd::Stopped {
            self.disconnect().await;
        } else {
            self.transport.close().await;
        }
        if let Some(c) = self
            .demux
            .graphics
            .as_ref()
            .and_then(GraphicsPipeline::clipboard_counters)
        {
            self.demux.counters.clipboard = c;
        }
        (end, self.demux.counters)
    }

    /// Offers the text the browser copied to the target; `None` when the
    /// bridge stopped sending (the clipboard of the browser is closed, the
    /// session goes on).
    async fn forward_copied(&mut self, text: Option<SecretString>) -> Result<(), RdpError> {
        let Some(text) = text else {
            if let Some(link) = self.browser.as_mut() {
                link.clipboard = None;
            }
            return Ok(());
        };
        let Some(pipeline) = self.demux.graphics.as_mut() else {
            return Ok(());
        };
        for frame in pipeline.clipboard_from_browser(text)? {
            self.transport.write_all(&frame).await?;
        }
        Ok(())
    }

    /// Writes an `rdpdr` message the relay filtered; `None` when the relay
    /// stopped sending (the drives are no longer served).
    async fn forward_drive(&mut self, message: Option<Vec<u8>>) -> Result<(), RdpError> {
        let Some(message) = message else {
            if let Some(link) = self.browser.as_mut() {
                link.drives = None;
            }
            return Ok(());
        };
        let Some(pipeline) = self.demux.graphics.as_ref() else {
            return Ok(());
        };
        if let Some(frame) = pipeline.drive_to_target(&message)? {
            self.transport.write_all(&frame).await?;
        }
        Ok(())
    }

    /// Writes the acknowledgement of the browser; `None` when the browser
    /// left (the session stops).
    async fn forward_ack(&mut self, ack: Option<GraphicsAck>) -> Result<(), RdpError> {
        let Some(ack) = ack else {
            self.browser = None;
            return Err(RdpError::Graphics("navigateur parti".into()));
        };
        let Some(pipeline) = self.demux.graphics.as_mut() else {
            return Ok(());
        };
        for frame in pipeline.acknowledge(&ack)? {
            self.transport.write_all(&frame).await?;
        }
        Ok(())
    }

    /// Sends the MCS disconnection and closes the transport.
    async fn disconnect(&mut self) {
        let ultimatum = McsMessage::DisconnectProviderUltimatum(
            DisconnectProviderUltimatum::from_reason(DisconnectReason::UserRequested),
        );
        if let Ok(bytes) = encode_vec(&X224(ultimatum)) {
            let _ = self.transport.write_all(&bytes).await;
        }
        self.transport.close().await;
    }

    /// Handles every complete frame pending.
    async fn drain(&mut self) -> Result<Option<SessionEnd>, RdpError> {
        while let Some(frame) = self.next_frame()? {
            self.flush_relay().await?;
            match self.demux.process(&frame)? {
                Step::Continue => {}
                Step::End(end) => return Ok(Some(end)),
                Step::Reactivate => self.reactivate().await?,
            }
            self.respond().await?;
            self.flush_relay().await?;
        }
        // Those of the fast-path frames read since.
        self.respond().await?;
        self.flush_relay().await?;
        Ok(None)
    }

    /// Writes the answers to the target.
    async fn respond(&mut self) -> Result<(), RdpError> {
        for response in std::mem::take(&mut self.demux.responses) {
            self.transport.write_all(&response).await?;
        }
        Ok(())
    }

    /// Hands the validated graphics to the browser bridge, in order, then
    /// the clipboard texts (dropped when the bridge no longer takes them).
    async fn flush_relay(&mut self) -> Result<(), RdpError> {
        for Copied(text) in std::mem::take(&mut self.demux.copied) {
            if let Some(clip) = self.browser.as_ref().and_then(|l| l.clipboard.as_ref())
                && clip.to_browser.send(text).await.is_err()
            {
                tracing::debug!("presse-papiers du navigateur fermé : texte de la cible ignoré");
            }
        }
        for message in std::mem::take(&mut self.demux.drive) {
            if let Some(drives) = self.browser.as_ref().and_then(|l| l.drives.as_ref())
                && drives.to_client.send(message).await.is_err()
            {
                return Err(RdpError::Channel("relais des lecteurs parti".into()));
            }
        }
        for relayed in std::mem::take(&mut self.demux.relay) {
            self.demux.counters.answers.drawn(relayed.received);
            if let Some(link) = &self.browser
                && link.to_browser.send(relayed).await.is_err()
            {
                return Err(RdpError::Graphics("navigateur parti".into()));
            }
        }
        Ok(())
    }

    /// The next complete slow-path frame; fast-path frames are handled on
    /// the way (bitmap updates queued for the browser, the rest dropped).
    fn next_frame(&mut self) -> Result<Option<Vec<u8>>, RdpError> {
        loop {
            let Some(info) = find_size(self.transport.pending())
                .map_err(|e| RdpError::Protocol(format!("trame : {e}")))?
            else {
                return Ok(None);
            };
            if info.length == 0 || info.length > MAX_PDU {
                return Err(RdpError::Protocol(format!(
                    "taille de trame {} hors bornes",
                    info.length
                )));
            }
            if self.transport.pending().len() < info.length {
                return Ok(None);
            }
            let frame = self.transport.consume(info.length);
            self.demux.counters.frames += 1;
            self.demux.autodetect.record(frame.len());
            if info.action == Action::X224 {
                return Ok(Some(frame));
            }
            self.demux.process_fast_path(&frame)?;
        }
    }

    /// Reads the next PDU matching `hint` (reactivation).
    async fn read_hinted(&mut self, hint: &dyn ironrdp_pdu::PduHint) -> Result<Vec<u8>, RdpError> {
        loop {
            match hint
                .find_size(self.transport.pending())
                .map_err(|e| RdpError::Protocol(format!("trame : {e}")))?
            {
                Some((_, 0)) => return Err(RdpError::Protocol("trame de taille nulle".into())),
                Some((_, n)) if n > MAX_PDU => {
                    return Err(RdpError::Protocol("trame hors bornes".into()));
                }
                Some((matched, n)) if self.transport.pending().len() >= n => {
                    let pdu = self.transport.consume(n);
                    if matched {
                        return Ok(pdu);
                    }
                }
                _ => self.transport.fill().await?,
            }
        }
    }

    /// Drives a deactivation-reactivation sequence to its end.
    async fn reactivate(&mut self) -> Result<(), RdpError> {
        let mut sequence = self.result.activation_factory.create();
        let mut out = WriteBuf::new();
        for _ in 0..64 {
            if let ConnectionActivationState::Finalized {
                desktop_size,
                share_id,
                ..
            } = sequence.connection_activation_state()
            {
                self.result.desktop_size = desktop_size;
                self.result.share_id = share_id;
                self.demux.counters.reactivations += 1;
                return Ok(());
            }
            out.clear();
            let written = if let Some(hint) = sequence.next_pdu_hint() {
                let pdu = self.read_hinted(hint).await?;
                sequence.step(&pdu, Some(self.demux.now()), &mut out)
            } else {
                sequence.step_no_input(&mut out)
            }
            .map_err(|e| RdpError::Protocol(format!("réactivation : {}", e.report())))?;
            if written.size().is_some() {
                self.transport.write_all(out.filled()).await?;
            }
        }
        Err(RdpError::Protocol("réactivation sans fin".into()))
    }
}

impl Demux {
    /// A demultiplexer for the channels of a connection.
    pub fn new(io_channel: u16, message_channel: Option<u16>, user_channel: u16) -> Self {
        Self {
            io_channel,
            message_channel,
            user_channel,
            autodetect: AutoDetect::default(),
            counters: Counters::default(),
            origin: Instant::now(),
            responses: Vec::new(),
            graphics: None,
            bitmaps: None,
            native: None,
            relay: Vec::new(),
            copied: Vec::new(),
            drive: Vec::new(),
        }
    }

    /// The same demultiplexer with a graphics pipeline (fuzzing, tests).
    #[must_use]
    pub fn with_graphics(mut self, pipeline: GraphicsPipeline) -> Self {
        self.graphics = Some(pipeline);
        self
    }

    /// The same demultiplexer relaying the fast-path output to a native
    /// client (fuzzing, tests).
    #[must_use]
    pub fn with_native_output(mut self, width: u16, height: u16, pointer_cache: u16) -> Self {
        self.native = Some(NativeOutput::new(width, height, pointer_cache));
        self
    }

    /// The same demultiplexer relaying the bitmap updates of a desktop of
    /// `width` × `height` (fuzzing, tests).
    #[must_use]
    pub fn with_bitmaps(mut self, width: u16, height: u16) -> Self {
        self.bitmaps = Some(Bitmaps::new(width, height));
        self
    }

    /// A fast-path output frame: bitmap updates relayed for a browser,
    /// everything else counted and dropped.
    fn process_fast_path(&mut self, frame: &[u8]) -> Result<(), RdpError> {
        self.counters.fast_path += 1;
        if let Some(graphics) = self.graphics.as_mut() {
            self.responses.extend(graphics.follow_windows(frame)?);
        }
        if let Some(native) = self.native.as_mut() {
            let mut updates = Vec::new();
            let verdict = native.check(frame, &mut updates)?;
            if let Some(graphics) = self.graphics.as_mut() {
                for update in &updates {
                    graphics.egfx_mut().observe_bitmap(update)?;
                }
            }
            if verdict == Verdict::Relay {
                self.relay.push(Relayed {
                    kind: GraphicsKind::Bitmap,
                    data: frame.to_vec(),
                    end_frames: Vec::new(),
                    received: Instant::now(),
                });
            }
            return Ok(());
        }
        let Some(bitmaps) = self.bitmaps.as_mut() else {
            return Ok(());
        };
        let mut updates = Vec::new();
        bitmaps.feed(frame, &mut updates)?;
        if let Some(graphics) = self.graphics.as_mut() {
            for update in &updates {
                graphics.egfx_mut().observe_bitmap(update)?;
            }
        }
        let received = Instant::now();
        self.relay.extend(updates.into_iter().map(|data| Relayed {
            kind: GraphicsKind::Bitmap,
            data,
            end_frames: Vec::new(),
            received,
        }));
        Ok(())
    }

    /// The messages relayed to the browser since the last call.
    pub fn take_relayed(&mut self) -> Vec<Relayed> {
        std::mem::take(&mut self.relay)
    }

    fn now(&self) -> MonotonicInstant {
        MonotonicInstant::from_millis(
            u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX),
        )
    }

    /// Feeds arbitrary bytes as frames from the target, without I/O:
    /// complete frames are handled, answers are dropped, a reactivation or
    /// an end stops the feed. For the fuzz target and the tests.
    ///
    /// # Errors
    ///
    /// The [`RdpError`] the loop would end the session with.
    pub fn feed(&mut self, mut bytes: &[u8]) -> Result<Option<SessionEnd>, RdpError> {
        while let Some(info) =
            find_size(bytes).map_err(|e| RdpError::Protocol(format!("trame : {e}")))?
        {
            if info.length == 0 || info.length > MAX_PDU || info.length > bytes.len() {
                return Ok(None);
            }
            let (frame, rest) = bytes.split_at(info.length);
            bytes = rest;
            self.counters.frames += 1;
            if info.action != Action::X224 {
                self.process_fast_path(frame)?;
                continue;
            }
            match self.process(frame)? {
                Step::Continue => self.responses.clear(),
                Step::End(end) => return Ok(Some(end)),
                Step::Reactivate => return Ok(None),
            }
        }
        Ok(None)
    }

    /// What was counted.
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// Handles one slow-path frame; answers go to `self.responses`.
    fn process(&mut self, frame: &[u8]) -> Result<Step, RdpError> {
        let data = match ironrdp_pdu::mcs::decode_send_data_indication(frame) {
            Ok(data) => data,
            Err(error) => {
                return match decode::<X224<McsMessage<'_>>>(frame) {
                    Ok(X224(McsMessage::DisconnectProviderUltimatum(_))) => Ok(Step::End(
                        self.counters.error_info.map_or(SessionEnd::Closed, end_of),
                    )),
                    _ => Err(RdpError::Protocol(format!("trame X.224 : {error}"))),
                };
            }
        };
        if data.channel_id == self.io_channel {
            self.process_io(data)
        } else if Some(data.channel_id) == self.message_channel {
            self.process_message(data)?;
            Ok(Step::Continue)
        } else if let Some(pipeline) = self
            .graphics
            .as_mut()
            .filter(|p| p.handles(data.channel_id))
        {
            let mut out = Output::default();
            pipeline.feed(data.channel_id, data.user_data, &mut out)?;
            self.responses.extend(out.to_target);
            self.relay.extend(out.to_browser);
            self.copied.extend(out.clipboard.map(Copied));
            self.drive.extend(out.drive);
            Ok(Step::Continue)
        } else {
            // No other static channel is joined.
            tracing::debug!(
                channel = data.channel_id,
                "données d'un canal non joint ignorées"
            );
            Ok(Step::Continue)
        }
    }

    fn process_io(&mut self, data: SendDataIndicationCtx<'_>) -> Result<Step, RdpError> {
        for part in share_control_parts(data.user_data)? {
            let ctx = SendDataIndicationCtx {
                initiator_id: data.initiator_id,
                channel_id: data.channel_id,
                user_data: part,
            };
            let pdu = ironrdp_pdu::rdp::headers::decode_io_channel(ctx)
                .map_err(|e| RdpError::Protocol(format!("canal d'E/S : {e}")))?;
            match pdu {
                IoChannelPdu::Data(share) => match share.pdu {
                    ShareDataPdu::ServerSetErrorInfo(info) => {
                        let code = error_code(&info);
                        if code != 0 {
                            self.counters.error_info = Some(code);
                        }
                    }
                    ShareDataPdu::SaveSessionInfo(info) => {
                        if let Some(id) = logon_session(&info.info_data) {
                            self.counters.logon_session = Some(id);
                        }
                    }
                    ShareDataPdu::ShutdownDenied => return Ok(Step::End(SessionEnd::Closed)),
                    _ => {}
                },
                IoChannelPdu::DeactivateAll(_) => return Ok(Step::Reactivate),
                IoChannelPdu::ServerRedirection(r) if !r.is_informational() => {
                    return Ok(Step::End(SessionEnd::Failed(RdpError::Redirected)));
                }
                IoChannelPdu::ServerRedirection(_) | IoChannelPdu::MultitransportRequest(_) => {}
            }
        }
        Ok(Step::Continue)
    }

    fn process_message(&mut self, data: SendDataIndicationCtx<'_>) -> Result<(), RdpError> {
        let mut peek = ReadCursor::new(data.user_data);
        let header = BasicSecurityHeader::decode(&mut peek)
            .map_err(|e| RdpError::Protocol(format!("canal de messages : {e}")))?;
        let flags = header.flags.difference(
            BasicSecurityHeaderFlags::RESET_SEQNO | BasicSecurityHeaderFlags::IGNORE_SEQNO,
        );
        if flags != BasicSecurityHeaderFlags::AUTODETECT_REQ {
            // Heartbeat (not announced), multitransport (declined): ignored.
            return Ok(());
        }
        let Ok(request) = decode::<AutoDetectReqPdu>(data.user_data) else {
            self.counters.autodetect_ignored += 1;
            return Ok(());
        };
        let now = self.now();
        match self.autodetect.respond(&request.request, now) {
            Answer::Unknown => {
                self.counters.autodetect_ignored += 1;
                tracing::debug!("demande Auto-Detect inconnue ignorée");
            }
            Answer::Consumed => self.counters.autodetect_served += 1,
            Answer::Respond(response) => {
                self.counters.autodetect_served += 1;
                let Some(channel) = self.message_channel else {
                    return Ok(());
                };
                let mut out = WriteBuf::new();
                ironrdp_pdu::mcs::encode_send_data_request(
                    self.user_channel,
                    channel,
                    &AutoDetectRspPdu::new(response),
                    &mut out,
                )
                .map_err(|e| RdpError::Protocol(format!("réponse Auto-Detect : {e}")))?;
                self.responses.push(out.into_inner());
            }
        }
        Ok(())
    }
}

/// The next acknowledgement of the browser; never ready without a browser.
async fn next_copied(copied: Option<&mut mpsc::Receiver<SecretString>>) -> Option<SecretString> {
    match copied {
        Some(c) => c.recv().await,
        None => std::future::pending().await,
    }
}

/// The next `rdpdr` message of the relay; never ready without drives.
async fn next_drive(drive: Option<&mut mpsc::Receiver<Vec<u8>>>) -> Option<Vec<u8>> {
    match drive {
        Some(d) => d.recv().await,
        None => std::future::pending().await,
    }
}

async fn room(backlog: Option<&Arc<Backlog>>) {
    match backlog {
        Some(b) => b.room().await,
        None => std::future::pending().await,
    }
}

async fn next_ack(acks: Option<&mut mpsc::Receiver<GraphicsAck>>) -> Option<GraphicsAck> {
    match acks {
        Some(a) => a.recv().await,
        None => std::future::pending().await,
    }
}

/// Share Control PDUs may be concatenated in one indication ([MS-RDPBCGR]
/// 2.2.8.1.1.1.1): splits them by their total length, unless the first one
/// is not a Share Control PDU (basic security header).
fn share_control_parts(bytes: &[u8]) -> Result<Vec<&[u8]>, RdpError> {
    let mut parts = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let length = bytes
            .get(offset..offset + 2)
            .map_or(0, |b| usize::from(u16::from_le_bytes([b[0], b[1]])));
        if length == 0 || offset + length > bytes.len() {
            if offset == 0 {
                parts.push(bytes);
                break;
            }
            return Err(RdpError::Protocol(
                "PDU de contrôle concaténées invalides".into(),
            ));
        }
        parts.push(&bytes[offset..offset + length]);
        offset += length;
    }
    Ok(parts)
}

/// The session identifier of a logon notification ([MS-RDPBCGR]
/// 2.2.10.1.1.1 and 2.2.10.1.1.2).
fn logon_session(info: &InfoData) -> Option<u32> {
    match info {
        InfoData::LogonInfoV1(v1) => Some(v1.logon_info.session_id),
        InfoData::LogonInfoV2(v2) => Some(v2.logon_info.session_id),
        InfoData::PlainNotify | InfoData::LogonExtended(_) => None,
    }
}

/// The raw code of an error information PDU.
fn error_code(info: &ServerSetErrorInfoPdu) -> u32 {
    encode_vec(info)
        .ok()
        .and_then(|b| {
            b.get(..4)
                .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        })
        .unwrap_or(u32::MAX)
}

/// The end of a session whose target sent error information `code`.
fn end_of(code: u32) -> SessionEnd {
    if NORMAL_END_CODES.contains(&code) {
        SessionEnd::Closed
    } else {
        SessionEnd::Failed(RdpError::ServerError(code))
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use ironrdp_pdu::mcs::SendDataIndication;
    use ironrdp_pdu::rdp::client_info::CompressionType;
    use ironrdp_pdu::rdp::headers::{
        CompressionFlags, ShareControlHeader, ShareControlPdu, ShareDataHeader, StreamPriority,
    };
    use ironrdp_pdu::rdp::session_info::{
        InfoType, LogonInfo, LogonInfoVersion1, LogonInfoVersion2, SaveSessionInfoPdu,
    };

    use super::*;

    const IO: u16 = 1003;
    const USER: u16 = 1007;

    #[test]
    fn the_longest_answer_runs_from_the_first_input_unanswered() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut answers = Answers::default();
        // Drawn without an input: nothing to answer.
        answers.drawn(at(5));
        assert_eq!(answers.longest(), Duration::ZERO);
        answers.input(at(10));
        answers.input(at(30));
        answers.drawn(at(50));
        assert_eq!(answers.longest(), Duration::from_millis(40));
        answers.drawn(at(500));
        answers.input(at(600));
        answers.drawn(at(610));
        assert_eq!(answers.longest(), Duration::from_millis(40));
        assert_eq!(answers.slow(), 0);
        answers.input(at(700));
        answers.drawn(at(1_701));
        assert_eq!(answers.slow(), 1);
    }

    fn frame(info: SaveSessionInfoPdu) -> Vec<u8> {
        let share = encode_vec(&ShareControlHeader {
            share_control_pdu: ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::SaveSessionInfo(info),
                stream_priority: StreamPriority::Undefined,
                compression_flags: CompressionFlags::empty(),
                compression_type: CompressionType::K8,
            }),
            pdu_source: USER,
            share_id: 0,
        })
        .unwrap();
        encode_vec(&X224(McsMessage::SendDataIndication(SendDataIndication {
            initiator_id: USER,
            channel_id: IO,
            user_data: Cow::Owned(share),
        })))
        .unwrap()
    }

    fn logon(session_id: u32) -> LogonInfo {
        LogonInfo {
            session_id,
            user_name: "admin".into(),
            domain_name: "SRV".into(),
        }
    }

    /// The logon notification names the session to log off at the end.
    #[test]
    fn logon_notification_gives_the_session_id() {
        let mut demux = Demux::new(IO, None, USER);
        let v2 = frame(SaveSessionInfoPdu {
            info_type: InfoType::LogonLong,
            info_data: InfoData::LogonInfoV2(LogonInfoVersion2 {
                logon_info: logon(7),
            }),
        });
        assert_eq!(demux.feed(&v2).unwrap(), None);
        assert_eq!(demux.counters().logon_session, Some(7));
        let v1 = frame(SaveSessionInfoPdu {
            info_type: InfoType::Logon,
            info_data: InfoData::LogonInfoV1(LogonInfoVersion1 {
                logon_info: logon(9),
            }),
        });
        demux.feed(&v1).unwrap();
        assert_eq!(demux.counters().logon_session, Some(9));
        // A plain notification keeps what is known.
        let plain = frame(SaveSessionInfoPdu {
            info_type: InfoType::PlainNotify,
            info_data: InfoData::PlainNotify,
        });
        demux.feed(&plain).unwrap();
        assert_eq!(demux.counters().logon_session, Some(9));
    }
}
