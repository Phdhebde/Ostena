//! The bridge between a browser stream (`ostena-frame`, ADR-0006 and
//! ADR-0020) and an RDP session whose graphics pipeline is relayed
//! (ADR-0019 section 5).
//!
//! - **Negotiation**: the browser's `Hello` gives the versions and what it
//!   decodes ([`DecoderCapabilities`]); version 2 at least, since the
//!   graphics frames exist from it on. The capabilities of the `HelloAck`
//!   stay reserved (0): the browser knows what it decodes, the agent
//!   advertises nothing else to the target.
//! - **Keyboard layout** (frame version 3): the browser gives it right
//!   after the `HelloAck`, before the agent joins the target
//!   ([`Bridge::keyboard_layout`]). A browser of version 2 gives none.
//! - **Towards the browser**: each validated EGFX message in
//!   `GraphicsPdu` frames (kind `Egfx`, fragments of 16 KiB), in the
//!   display class; `Pong` to each `Ping`.
//! - **From the browser**: keys and pointer encoded in fast-path
//!   ([`crate::input`]), sent ahead of everything else (the session loop
//!   writes inputs as they come); acknowledgements of the frames to the
//!   graphics pipeline; `Close` ends the session.
//! - **Clipboard** (ADR-0019 section 11): the `HelloAck` announces the
//!   directions the functions of the right allow ([`ostena_frame::SessionFunctions`]), so
//!   that the portal touches its clipboard only for them. `ClipboardText`
//!   frames carry the text both ways; from the browser, a message is
//!   reassembled up to the size bound, only when `clipboard-to-target` is
//!   granted, and must be UTF-8. A refused text is logged
//!   (`rdp.clipboard_refused`) and answered by `Error` (code
//!   [`CLIPBOARD_REFUSED`], the type in detail); the session goes on.
//!
//! - **Sign-in** (frame version 5, ADR-0049 section 3): in front of a
//!   machine joined to Entra ID, [`Bridge::sign_in`] shows the browser where
//!   the user signs in, and waits for what the provider answered.
//!
//! The bridge measures the latency it adds: from the complete message of
//! the target to the last byte written to the browser stream
//! ([`Latency`]).

use std::time::Duration;

use ostena_common::secret::SecretString;
use ostena_frame::header::{Direction, Flags, FrameType};
use ostena_frame::payload::{NoticeText, Opaque, Payload, SignInText, close_reason};
use ostena_frame::{
    Decoded, DecoderCapabilities, FrameError, Outgoing, Receiver, SUPPORTED_VERSIONS, Sender,
    decode_stream, negotiate,
};
use ostena_session::{EndReason, Gate, Word};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::mpsc;

use crate::cliprdr::{ClipboardPolicy, Direction as ClipDirection};
use crate::error::RdpError;
use crate::input::InputEncoder;
use crate::keyboard::KeyboardLayout;
use crate::pipeline::Relayed;

/// The frame version the graphics need.
pub const MIN_VERSION: u8 = 2;

/// What the agent can relay: the browser decodes, the agent never does.
const RELAYED: DecoderCapabilities = DecoderCapabilities::AVC420
    .union(DecoderCapabilities::AVC444)
    .union(DecoderCapabilities::TILES);

/// Delay for the browser's `Hello`.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// The reason of the `Close` frame for an end decided by the agent.
const fn close_code(reason: EndReason) -> u16 {
    match reason {
        EndReason::Closed => close_reason::CLOSED,
        EndReason::Revoked => close_reason::REVOKED,
        EndReason::Cut => close_reason::CUT,
        EndReason::Expired => close_reason::EXPIRED,
        EndReason::Idle => close_reason::IDLE,
        EndReason::Shutdown => close_reason::SHUTDOWN,
        EndReason::Error => close_reason::ERROR,
    }
}

/// Code of the `Error` frame that refuses a clipboard text (the session
/// goes on); its detail is the type `ClipboardText`. Outside the numbers
/// of the `FRM-E0xx` codes, which close the session.
pub const CLIPBOARD_REFUSED: u16 = 0x0100;

fn frame_error(e: &FrameError) -> RdpError {
    RdpError::Protocol(format!("flux navigateur : {e}"))
}

fn io_error(e: &std::io::Error) -> RdpError {
    RdpError::Unreachable(format!("flux navigateur : {}", e.kind()))
}

/// What the negotiation agreed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Negotiated {
    /// Frame version.
    pub version: u8,
    /// What the browser decodes, among what the agent relays.
    pub decoder: DecoderCapabilities,
}

/// The latencies the bridge added, in microseconds, for the bench and the
/// end-of-session event.
#[derive(Debug, Clone, Default)]
pub struct Latency {
    samples: Vec<u32>,
}

impl Latency {
    /// Most samples kept (a bounded memory per session).
    pub const MAX_SAMPLES: usize = 65_536;

    fn record(&mut self, d: Duration) {
        if self.samples.len() < Self::MAX_SAMPLES {
            self.samples
                .push(u32::try_from(d.as_micros()).unwrap_or(u32::MAX));
        }
    }

    /// Samples recorded.
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Whether nothing was recorded.
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// The `p`-th percentile (0 to 100), in microseconds.
    pub fn percentile(&self, p: u8) -> Option<u32> {
        if self.samples.is_empty() {
            return None;
        }
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        let rank = (sorted.len() - 1) * usize::from(p.min(100)) / 100;
        sorted.get(rank).copied()
    }
}

/// The channels between the bridge and the session loop.
#[derive(Debug)]
pub struct BridgeLink {
    /// Fast-path input frames, towards the target.
    pub inputs: mpsc::Sender<Vec<u8>>,
    /// Validated EGFX messages, from the session loop.
    pub relayed: mpsc::Receiver<Relayed>,
    /// Acknowledgements of the browser, towards the session loop.
    pub acks: mpsc::Sender<ostena_frame::GraphicsAck>,
    /// The clipboard, when the functions of the right allow it.
    pub clipboard: Option<BridgeClipboard>,
}

/// The clipboard texts between the bridge and the session loop.
pub struct BridgeClipboard {
    /// Text the browser copied, towards the session.
    pub to_session: mpsc::Sender<SecretString>,
    /// Text the target copied, from the session.
    pub from_session: mpsc::Receiver<SecretString>,
}

impl std::fmt::Debug for BridgeClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeClipboard").finish_non_exhaustive()
    }
}

/// What ended the bridge, for the journal of the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeCause {
    /// The browser sent a Close frame, with its reason code.
    BrowserClosed(u16),
    /// The stream of the browser ended without a Close frame.
    BrowserLeft,
    /// The session loop ended (the target, the agent or an error there).
    SessionEnded,
    /// An error of the bridge itself (`result` holds it).
    Error,
}

impl BridgeCause {
    /// The name written in the journal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BrowserClosed(_) => "browser_closed",
            Self::BrowserLeft => "browser_left",
            Self::SessionEnded => "session_ended",
            Self::Error => "error",
        }
    }
}

/// How the bridge ended.
#[derive(Debug)]
pub struct BridgeEnd {
    /// Why; `Ok` for a close by the browser or the end of the session.
    pub result: Result<(), RdpError>,
    /// What ended it.
    pub cause: BridgeCause,
    /// The latencies added.
    pub latency: Latency,
    /// Bytes written to the browser.
    pub bytes_to_browser: u64,
    /// Frames relayed (EGFX messages).
    pub relayed: u64,
}

/// One browser stream.
pub struct Bridge<R, W> {
    reader: R,
    writer: W,
    buf: Vec<u8>,
    receiver: Receiver,
    sender: Sender,
    out: Vec<u8>,
    clipboard: ClipboardPolicy,
    /// The clipboard text of the browser being reassembled.
    clip_in: Vec<u8>,
    /// The text in progress went over the bound: dropped at its end.
    clip_over: bool,
    /// What the session manager has to tell the user (ADR-0045).
    words: Option<mpsc::Receiver<Word>>,
    /// Shut while the session waits for a supervisor (ADR-0045, section 7).
    gate: Gate,
}

impl<R, W> std::fmt::Debug for Bridge<R, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge").finish_non_exhaustive()
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Bridge<R, W> {
    /// A bridge over a browser stream, before the `Hello`.
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            buf: Vec::with_capacity(4096),
            receiver: Receiver::new(),
            sender: Sender::new(Direction::ToBrowser),
            out: Vec::with_capacity(32 * 1024),
            clipboard: ClipboardPolicy::DENIED,
            clip_in: Vec::new(),
            clip_over: false,
            words: None,
            gate: Gate::OPEN,
        }
    }

    /// The same bridge, which shows the browser what comes in `words`, and
    /// stops at the end it announces.
    #[must_use]
    pub fn with_words(mut self, words: mpsc::Receiver<Word>) -> Self {
        self.words = Some(words);
        self
    }

    /// The same bridge, which drops what the user does while `gate` is shut:
    /// keys, pointer and clipboard towards the target. What was held down is
    /// let go.
    #[must_use]
    pub fn with_gate(mut self, gate: Gate) -> Self {
        self.gate = gate;
        self
    }

    /// Shows the message of a supervisor; a browser that does not know the
    /// frame is told nothing.
    async fn tell(&mut self, text: &str) -> Result<(), RdpError> {
        match NoticeText::new(text) {
            Ok(text) if self.receiver.version() >= Some(FrameType::Notice.since()) => {
                self.write(&Payload::Notice(text), 0).await
            }
            _ => Ok(()),
        }
    }

    /// The same bridge with the clipboard the functions of the right allow
    /// (announced in the `HelloAck`); refused by default.
    #[must_use]
    pub fn with_clipboard(mut self, policy: ClipboardPolicy) -> Self {
        self.clipboard = policy;
        self
    }

    async fn write(&mut self, payload: &Payload<'_>, channel: u16) -> Result<(), RdpError> {
        let frame = Outgoing::new(payload, Direction::ToBrowser, channel, Flags::NONE)
            .map_err(|e| frame_error(&e))?;
        self.out.clear();
        self.sender
            .encode(&frame, &mut self.out)
            .map_err(|e| frame_error(&e))?;
        self.writer
            .write_all(&self.out)
            .await
            .map_err(|e| io_error(&e))
    }

    /// Ends the stream with an error frame (`code`, the frame type in
    /// detail), then closes it.
    async fn refuse(&mut self, code: u16, detail: u16) {
        let _ = self.write(&Payload::Error { code, detail }, 0).await;
        let _ = self.writer.shutdown().await;
    }

    /// Reads until a complete frame is buffered; its length, or `None` at
    /// the end of the stream.
    async fn next_frame_len(&mut self) -> Result<Option<usize>, RdpError> {
        loop {
            match decode_stream(&self.buf, Direction::ToGateway) {
                Ok(Decoded::Frame(_, used)) => return Ok(Some(used)),
                Ok(Decoded::Incomplete { .. }) => {}
                Err(e) => return Err(frame_error(&e)),
            }
            let mut chunk = [0u8; 4096];
            let n = self
                .reader
                .read(&mut chunk)
                .await
                .map_err(|e| io_error(&e))?;
            if n == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Reads the `Hello`, answers `HelloAck`.
    ///
    /// # Errors
    ///
    /// [`RdpError::Protocol`] for another first frame, no common version, a
    /// version without graphics, or a browser that decodes nothing the
    /// agent relays; [`RdpError::Timeout`] past [`HELLO_TIMEOUT`].
    pub async fn negotiate(&mut self) -> Result<Negotiated, RdpError> {
        let len = tokio::time::timeout(HELLO_TIMEOUT, self.next_frame_len())
            .await
            .map_err(|_| RdpError::Timeout)??
            .ok_or_else(|| RdpError::Unreachable("flux navigateur fermé".into()))?;
        let hello = match decode_stream(&self.buf[..len], Direction::ToGateway) {
            Ok(Decoded::Frame(frame, _)) => {
                self.receiver.accept(&frame).map_err(|e| frame_error(&e))?;
                frame.payload
            }
            _ => return Err(RdpError::Protocol("flux navigateur : trame".into())),
        };
        let Payload::Hello {
            versions,
            capabilities,
        } = hello
        else {
            return Err(RdpError::Protocol("flux navigateur : Hello attendu".into()));
        };
        self.buf.drain(..len);
        let version = match negotiate(SUPPORTED_VERSIONS, versions) {
            Ok(v) if v >= MIN_VERSION => v,
            Ok(_) | Err(_) => {
                self.refuse(9, u16::from(FrameType::Hello as u8)).await;
                return Err(RdpError::Graphics(
                    "navigateur sans les trames graphiques (version 2)".into(),
                ));
            }
        };
        let decoder = DecoderCapabilities::from_bits(capabilities)
            .unwrap_or(DecoderCapabilities::NONE)
            .intersection(RELAYED);
        if decoder == DecoderCapabilities::NONE {
            self.refuse(9, u16::from(FrameType::Hello as u8)).await;
            return Err(RdpError::Graphics(
                "le navigateur ne décode aucun codec graphique".into(),
            ));
        }
        self.receiver.set_version(version);
        self.write(
            &Payload::HelloAck {
                version,
                capabilities: self.clipboard.functions().bits(),
            },
            0,
        )
        .await?;
        self.sender.set_version(version);
        Ok(Negotiated { version, decoder })
    }

    /// The keyboard layout of the user, once `negotiated`: the first frame
    /// of a browser of version 3, a value out of the list being replaced by
    /// none; [`KeyboardLayout::UNSPECIFIED`] at once for version 2.
    ///
    /// # Errors
    ///
    /// [`RdpError::Protocol`] for another frame, [`RdpError::Unreachable`]
    /// when the browser left, [`RdpError::Timeout`] past
    /// [`HELLO_TIMEOUT`].
    pub async fn keyboard_layout(
        &mut self,
        negotiated: &Negotiated,
    ) -> Result<KeyboardLayout, RdpError> {
        if negotiated.version < FrameType::KeyboardLayout.since() {
            return Ok(KeyboardLayout::UNSPECIFIED);
        }
        let left = || RdpError::Unreachable("flux navigateur fermé".into());
        let len = tokio::time::timeout(HELLO_TIMEOUT, self.next_frame_len())
            .await
            .map_err(|_| RdpError::Timeout)??
            .ok_or_else(left)?;
        let layout = match decode_stream(&self.buf[..len], Direction::ToGateway) {
            Ok(Decoded::Frame(frame, _)) => {
                self.receiver.accept(&frame).map_err(|e| frame_error(&e))?;
                match frame.payload {
                    Payload::KeyboardLayout { layout } => KeyboardLayout::from_portal(layout),
                    Payload::Close { .. } => return Err(left()),
                    _ => {
                        return Err(RdpError::Protocol(
                            "flux navigateur : disposition du clavier attendue".into(),
                        ));
                    }
                }
            }
            _ => return Err(RdpError::Protocol("flux navigateur : trame".into())),
        };
        self.buf.drain(..len);
        Ok(layout)
    }

    /// Shows the browser `address`, where the user signs in, and gives what
    /// the provider answered to the page, once `negotiated`. A refusal closes
    /// nothing here: the caller ends the session.
    ///
    /// # Errors
    ///
    /// [`RdpError::Entra`] for a browser of an earlier version, an address
    /// out of bounds, or nothing within `delay`; [`RdpError::Unreachable`]
    /// when the browser left; [`RdpError::Protocol`] for a malformed frame.
    pub async fn sign_in(
        &mut self,
        negotiated: &Negotiated,
        address: &str,
        delay: Duration,
    ) -> Result<SecretString, RdpError> {
        if negotiated.version < FrameType::SignIn.since() {
            return Err(RdpError::Entra(
                "page du portail trop ancienne : rechargez-la".into(),
            ));
        }
        let address = SignInText::address(address)
            .map_err(|_| RdpError::Entra("adresse de connexion trop longue".into()))?;
        self.write(&Payload::SignIn(address), 0).await?;
        tokio::time::timeout(delay, self.signed_in())
            .await
            .map_err(|_| RdpError::Entra("personne ne s'est connecté dans le délai".into()))?
    }

    async fn signed_in(&mut self) -> Result<SecretString, RdpError> {
        let left = || RdpError::Unreachable("flux navigateur fermé".into());
        loop {
            let len = self.next_frame_len().await?.ok_or_else(left)?;
            let (answer, frame) = match decode_stream(&self.buf[..len], Direction::ToGateway) {
                Ok(Decoded::Frame(frame, _)) => {
                    self.receiver.accept(&frame).map_err(|e| frame_error(&e))?;
                    match frame.payload {
                        Payload::SignInAnswer(text) => (
                            Some(SecretString::from(text.as_str().to_owned())),
                            FromBrowser::Ignored,
                        ),
                        ref other => (None, to_owned(other)),
                    }
                }
                _ => return Err(RdpError::Protocol("flux navigateur : trame".into())),
            };
            self.buf[..len].fill(0);
            self.buf.drain(..len);
            if let Some(answer) = answer {
                return Ok(answer);
            }
            match frame {
                FromBrowser::Ping(token) => self.write(&Payload::Pong { token }, 0).await?,
                FromBrowser::Close(_) => return Err(left()),
                // Nothing is typed before there is a screen.
                _ => {}
            }
        }
    }

    /// Writes one EGFX message as graphics frames.
    async fn relay(&mut self, relayed: &Relayed) -> Result<(), RdpError> {
        let payload = Payload::GraphicsPdu {
            kind: relayed.kind,
            data: Opaque::new(&relayed.data),
        };
        let fragments = Outgoing::fragments(
            &payload,
            Direction::ToBrowser,
            0,
            ostena_frame::header::MAX_FRAGMENT,
        )
        .map_err(|e| frame_error(&e))?;
        self.out.clear();
        for fragment in &fragments {
            self.sender
                .encode(fragment, &mut self.out)
                .map_err(|e| frame_error(&e))?;
        }
        self.writer
            .write_all(&self.out)
            .await
            .map_err(|e| io_error(&e))?;
        self.writer.flush().await.map_err(|e| io_error(&e))
    }

    /// Writes the text the target copied as clipboard frames.
    async fn copy_to_browser(&mut self, text: &SecretString) -> Result<(), RdpError> {
        if !self.clipboard.from_target {
            return Ok(());
        }
        // SECRET-EXPOSURE: the text the target copied, framed for the
        // browser of the user; the frame buffer is wiped once written.
        #[expect(clippy::disallowed_methods)]
        let bytes = text.expose_secret().as_bytes();
        let payload = Payload::ClipboardText(Opaque::new(bytes));
        let fragments = Outgoing::fragments(
            &payload,
            Direction::ToBrowser,
            0,
            ostena_frame::header::MAX_FRAGMENT,
        )
        .map_err(|e| frame_error(&e))?;
        self.out.clear();
        for fragment in &fragments {
            self.sender
                .encode(fragment, &mut self.out)
                .map_err(|e| frame_error(&e))?;
        }
        let written = self.writer.write_all(&self.out).await;
        self.out.fill(0);
        written.map_err(|e| io_error(&e))?;
        self.writer.flush().await.map_err(|e| io_error(&e))
    }

    /// Refuses the clipboard text of the browser: logged, answered by
    /// `Error`, the session goes on.
    async fn refuse_clipboard(&mut self, reason: &str) -> Result<(), RdpError> {
        let error = RdpError::ClipboardRefused(reason.to_owned());
        tracing::info!(
            event = error.event(),
            code = error.code(),
            direction = ClipDirection::ToTarget.name(),
            reason,
            "transfert de presse-papiers refusé"
        );
        self.write(
            &Payload::Error {
                code: CLIPBOARD_REFUSED,
                detail: u16::from(FrameType::ClipboardText as u8),
            },
            0,
        )
        .await
    }

    /// One fragment of a clipboard text of the browser.
    async fn clipboard_fragment(
        &mut self,
        data: &mut [u8],
        last: bool,
        link: &BridgeLink,
    ) -> Result<(), RdpError> {
        let bound = usize::try_from(self.clipboard.max_size).unwrap_or(usize::MAX);
        if self.clipboard.to_target && !self.clip_over {
            if self.clip_in.len() + data.len() > bound {
                self.clip_over = true;
                self.clip_in.fill(0);
                self.clip_in.clear();
            } else {
                self.clip_in.extend_from_slice(data);
            }
        }
        data.fill(0);
        if !last {
            return Ok(());
        }
        if !self.clipboard.to_target {
            return self
                .refuse_clipboard("fonction clipboard-to-target absente du droit")
                .await;
        }
        if !self.gate.is_open() {
            self.clip_over = false;
            self.clip_in.fill(0);
            self.clip_in.clear();
            return self.refuse_clipboard("aucun superviseur présent").await;
        }
        if std::mem::take(&mut self.clip_over) {
            return self
                .refuse_clipboard("texte au-delà de la taille maximale")
                .await;
        }
        let bytes = std::mem::take(&mut self.clip_in);
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(e) => {
                let mut bytes = e.into_bytes();
                bytes.fill(0);
                return self.refuse_clipboard("texte non UTF-8").await;
            }
        };
        if text.is_empty() {
            return Ok(());
        }
        if let Some(clip) = &link.clipboard {
            // The session ended or no longer serves the clipboard: dropped.
            let _ = clip.to_session.send(SecretString::from(text)).await;
        }
        Ok(())
    }

    /// Handles the frames buffered from the browser; the reason of its
    /// Close frame once it closed.
    async fn handle_browser(
        &mut self,
        link: &BridgeLink,
        encoder: &mut InputEncoder,
    ) -> Result<Option<u16>, RdpError> {
        loop {
            let (payload, frame_type, used) = match decode_stream(&self.buf, Direction::ToGateway) {
                Ok(Decoded::Frame(frame, used)) => {
                    self.receiver.accept(&frame).map_err(|e| frame_error(&e))?;
                    // Only the clipboard text is fragmented; other
                    // fragments are dropped with the frames ignored.
                    let more = frame.header.flags.more();
                    let payload = match frame.payload {
                        Payload::ClipboardText(data) => FromBrowser::Clipboard {
                            data: data.as_bytes().to_vec(),
                            last: !more,
                        },
                        _ if more => FromBrowser::Ignored,
                        ref p => to_owned(p),
                    };
                    (payload, frame.header.frame_type, used)
                }
                Ok(Decoded::Incomplete { .. }) => return Ok(None),
                Err(e) => return Err(frame_error(&e)),
            };
            self.buf.drain(..used);
            match payload {
                // Dropped, never kept for later.
                FromBrowser::Key(key) if key.pressed && !self.gate.is_open() => {}
                FromBrowser::Key(key) => {
                    if let Some(frame) = encoder.key(&key)? {
                        send_input(link, frame).await?;
                    }
                }
                FromBrowser::Pointer(pointer) if !self.gate.is_open() => {
                    if let Some(frame) = encoder.released(&pointer)? {
                        send_input(link, frame).await?;
                    }
                }
                FromBrowser::Pointer(pointer) => {
                    send_input(link, encoder.pointer(&pointer)?).await?;
                }
                FromBrowser::Ack(ack) => {
                    link.acks
                        .send(ack)
                        .await
                        .map_err(|_| RdpError::Graphics("session terminée".into()))?;
                }
                FromBrowser::Clipboard { mut data, last } => {
                    self.clipboard_fragment(&mut data, last, link).await?;
                }
                FromBrowser::Ping(token) => self.write(&Payload::Pong { token }, 0).await?,
                FromBrowser::Close(reason) => return Ok(Some(reason)),
                FromBrowser::Ignored => {
                    tracing::trace!(frame = ?frame_type, "trame du navigateur ignorée");
                }
            }
        }
    }

    /// Runs the bridge until the browser closes, the session ends or an
    /// error; the stream is closed at the end.
    pub async fn run(mut self, link: BridgeLink, width: u16, height: u16) -> BridgeEnd {
        let mut link = link;
        let mut encoder = InputEncoder::new(width, height);
        let mut latency = Latency::default();
        let mut relayed_count = 0u64;
        let mut bytes = 0u64;
        let (result, cause) = loop {
            match self.handle_browser(&link, &mut encoder).await {
                Ok(Some(reason)) => break (Ok(()), BridgeCause::BrowserClosed(reason)),
                Ok(None) => {}
                Err(e) => break (Err(e), BridgeCause::Error),
            }
            let mut chunk = [0u8; 4096];
            tokio::select! {
                biased;
                read = self.reader.read(&mut chunk) => match read {
                    Ok(0) => break (Ok(()), BridgeCause::BrowserLeft),
                    Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                    Err(e) => break (Err(io_error(&e)), BridgeCause::Error),
                },
                Some(word) = next_word(&mut self.words) => match word {
                    Word::Message(text) => {
                        if let Err(e) = self.tell(&text).await {
                            break (Err(e), BridgeCause::Error);
                        }
                    }
                    Word::Observed(observers) => {
                        let presence = Payload::ObserverPresence { observers, recording: true };
                        if let Err(e) = self.write(&presence, 0).await {
                            break (Err(e), BridgeCause::Error);
                        }
                    }
                    Word::End(reason) => {
                        let _ = self.write(&Payload::Close { reason: close_code(reason) }, 0).await;
                        break (Ok(()), BridgeCause::SessionEnded);
                    }
                },
                Some(text) = next_copied(&mut link.clipboard) => {
                    if let Err(e) = self.copy_to_browser(&text).await {
                        break (Err(e), BridgeCause::Error);
                    }
                }
                relayed = link.relayed.recv() => {
                    let Some(relayed) = relayed else {
                        // The session loop ended.
                        let _ = self.write(&Payload::Close { reason: close_reason::CLOSED }, 0).await;
                        break (Ok(()), BridgeCause::SessionEnded);
                    };
                    if let Err(e) = self.relay(&relayed).await {
                        break (Err(e), BridgeCause::Error);
                    }
                    latency.record(relayed.received.elapsed());
                    relayed_count += 1;
                    bytes += u64::try_from(self.out.len()).unwrap_or(u64::MAX);
                }
            }
        };
        let _ = self.writer.shutdown().await;
        link.relayed.close();
        BridgeEnd {
            result,
            cause,
            latency,
            bytes_to_browser: bytes,
            relayed: relayed_count,
        }
    }
}

async fn next_word(words: &mut Option<mpsc::Receiver<Word>>) -> Option<Word> {
    match words {
        Some(words) => words.recv().await,
        None => std::future::pending().await,
    }
}

async fn next_copied(clipboard: &mut Option<BridgeClipboard>) -> Option<SecretString> {
    match clipboard {
        Some(c) => c.from_session.recv().await,
        None => std::future::pending().await,
    }
}

async fn send_input(link: &BridgeLink, frame: Vec<u8>) -> Result<(), RdpError> {
    link.inputs
        .send(frame)
        .await
        .map_err(|_| RdpError::Graphics("session terminée".into()))
}

/// What the bridge does with a frame of the browser, owned (the buffer is
/// drained before acting).
enum FromBrowser {
    Key(ostena_frame::payload::KeyInput),
    Pointer(ostena_frame::payload::PointerInput),
    Ack(ostena_frame::GraphicsAck),
    Clipboard { data: Vec<u8>, last: bool },
    Ping(u64),
    Close(u16),
    Ignored,
}

fn to_owned(payload: &Payload<'_>) -> FromBrowser {
    match *payload {
        Payload::Key(k) => FromBrowser::Key(k),
        Payload::Pointer(p) => FromBrowser::Pointer(p),
        Payload::GraphicsAck(a) => FromBrowser::Ack(a),
        Payload::Ping { token } => FromBrowser::Ping(token),
        Payload::Close { reason } => FromBrowser::Close(reason),
        _ => FromBrowser::Ignored,
    }
}
