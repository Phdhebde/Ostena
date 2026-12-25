//! The VNC desktop of the portal (ADR-0029, section 9): the bridge between
//! a browser stream (`ostena-frame`, ADR-0006 and ADR-0020) and the
//! session with the target ([`Session`]).
//!
//! - **Negotiation**: the browser's `Hello`, version 2 at least (the
//!   graphics frames). Its decoder capabilities do not matter: the screen
//!   travels as bitmap updates, which every portal of version 2 paints in
//!   WebAssembly. The `HelloAck` announces the directions of the clipboard
//!   the functions of the right allow ([`SessionFunctions`]). Then the size
//!   of the screen of the target (`DisplaySize`) and the whole screen.
//! - **Towards the browser**: after each update of the target, the
//!   rectangles that changed (64 at most, then their bounding box), read
//!   from the decoded screen and cut into tiles of 64 × 64 pixels at most,
//!   as `TS_UPDATE_BITMAP_DATA` messages without compression at 32 bits per
//!   pixel ([MS-RDPBCGR] 2.2.9.1.1.3.1.2) in `GraphicsPdu` frames of kind
//!   `Bitmap`: the format the module of the portal already paints. A screen
//!   resized by the target is announced (`DisplaySize`) and sent whole.
//!   The bell is not relayed.
//! - **From the browser**: keys as X keysyms (`Key` of kind `Keysym`; a
//!   scancode is refused) and the pointer (buttons, wheel as buttons 4 to
//!   7) go to the target at once; the activity of the session is touched.
//!   `Ping` is answered, `Close` ends the session; other frames are
//!   ignored.
//! - **Clipboard**: text only, both ways, as the functions of the right
//!   say, bounded; UTF-8 in the frames, Latin-1 towards the target
//!   (characters outside it become `?`, RFC 6143 § 7.5.6). A refused text
//!   is logged (`vnc.clipboard_refused`) and answered by `Error`
//!   ([`CLIPBOARD_REFUSED`]); the session goes on.
//!
//! The bridge measures the latency it adds ([`Latency`]): from the end of
//! an update of the target to the last byte written to the browser stream.

use std::sync::Mutex as SyncMutex;
use std::time::{Duration, Instant};

use ostena_frame::header::{Direction, Flags, FrameType, MAX_FRAGMENT};
use ostena_frame::payload::{
    GraphicsKind, KeyKind, NoticeText, Opaque, Payload, PointerInput, Size, close_reason,
};
use ostena_frame::{
    Decoded, FrameError, Outgoing, Receiver, SUPPORTED_VERSIONS, Sender, SessionFunctions,
    decode_stream, negotiate,
};
use ostena_session::{EndReason, Gate, Word};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{Mutex, mpsc};

use crate::RfbError;
use crate::framebuffer::{Framebuffer, Rect};
use crate::messages::Event;
use crate::recording::{self, ScreenRecording};
use crate::relay::{Latency, union};
use crate::session::Session;

/// The frame version the graphics need.
pub const MIN_VERSION: u8 = 2;

/// Delay for the browser's `Hello`.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// Code of the `Error` frame that refuses a clipboard text (the session
/// goes on), as for RDP; its detail is the type `ClipboardText`.
pub const CLIPBOARD_REFUSED: u16 = 0x0100;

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

/// Side of the tiles of a bitmap update: 64 × 64 × 4 bytes fit the 16-bit
/// length of a `TS_BITMAP_DATA`.
pub const TILE: u16 = 64;

/// Tiles in one bitmap update: about 1 MiB, well within the 4 MiB the
/// portal joins.
pub const TILES_PER_UPDATE: usize = 64;

/// Rectangles gathered before they collapse into their bounding box.
const MAX_DIRTY: usize = 64;

/// Largest number of wheel notches sent for one wheel event.
const MAX_NOTCHES: i32 = 8;

/// One notch of a wheel, in the units of the frames (as for RDP).
const NOTCH: i32 = 120;

/// `UPDATETYPE_BITMAP`.
const UPDATE_BITMAP: u16 = 0x0001;

/// The clipboard the functions of the right allow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClipboardPolicy {
    /// The text of the browser reaches the target.
    pub to_target: bool,
    /// The text of the target reaches the browser.
    pub from_target: bool,
    /// Largest text either way, in bytes (UTF-8 from the browser, Latin-1
    /// from the target).
    pub max_size: usize,
}

impl ClipboardPolicy {
    /// No clipboard.
    pub const DENIED: Self = Self {
        to_target: false,
        from_target: false,
        max_size: 0,
    };

    /// The functions announced in the `HelloAck`.
    pub fn functions(self) -> SessionFunctions {
        let mut f = SessionFunctions::NONE;
        if self.to_target {
            f = f.union(SessionFunctions::CLIPBOARD_TO_TARGET);
        }
        if self.from_target {
            f = f.union(SessionFunctions::CLIPBOARD_FROM_TARGET);
        }
        f
    }
}

/// Who ended the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The browser sent a Close frame, with its reason code.
    BrowserClosed(u16),
    /// The stream of the browser ended without a Close frame.
    BrowserLeft,
    /// The target closed, or broke the protocol.
    Target,
    /// The browser broke the protocol, or its stream failed.
    Browser,
    /// The recording of the screen was lost (`RFB-E016`).
    Recording,
    /// The session manager ended the session, for this reason.
    Ended(EndReason),
}

impl Cause {
    /// The name written in the journal.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BrowserClosed(_) => "browser_closed",
            Self::BrowserLeft => "browser_left",
            Self::Target => "target",
            Self::Browser => "browser",
            Self::Recording => "recording",
            Self::Ended(_) => "ended",
        }
    }
}

/// The end of a bridge.
#[derive(Debug)]
pub struct BridgeEnd {
    /// Who ended it.
    pub cause: Cause,
    /// `Err` with the error that ended it, if any.
    pub result: Result<(), RfbError>,
    /// Updates sent to the browser.
    pub updates: u64,
    /// Inputs of the browser forwarded to the target.
    pub inputs: u64,
    /// Bytes written to the browser.
    pub bytes_to_browser: u64,
    /// The latencies added.
    pub latency: Latency,
}

fn frame_error(e: &FrameError) -> RfbError {
    RfbError::Browser(format!("trame : {e}"))
}

fn io_error(e: &std::io::Error) -> RfbError {
    RfbError::Browser(format!("flux : {}", e.kind()))
}

/// The writing half of the browser stream and its sequence numbers.
struct Out<W> {
    writer: W,
    sender: Sender,
    buf: Vec<u8>,
    bytes: u64,
}

impl<W: AsyncWrite + Unpin> Out<W> {
    /// Encodes `payload` (fragmented when needed) and writes it.
    async fn write(&mut self, payload: &Payload<'_>) -> Result<(), RfbError> {
        self.buf.clear();
        let fragmented = matches!(
            payload,
            Payload::GraphicsPdu { .. } | Payload::ClipboardText(_)
        );
        if fragmented {
            let fragments = Outgoing::fragments(payload, Direction::ToBrowser, 0, MAX_FRAGMENT)
                .map_err(|e| frame_error(&e))?;
            for fragment in &fragments {
                self.sender
                    .encode(fragment, &mut self.buf)
                    .map_err(|e| frame_error(&e))?;
            }
        } else {
            let frame = Outgoing::new(payload, Direction::ToBrowser, 0, Flags::NONE)
                .map_err(|e| frame_error(&e))?;
            self.sender
                .encode(&frame, &mut self.buf)
                .map_err(|e| frame_error(&e))?;
        }
        let written = self.writer.write_all(&self.buf).await;
        if matches!(payload, Payload::ClipboardText(_)) {
            self.buf.fill(0);
        }
        written.map_err(|e| io_error(&e))?;
        self.writer.flush().await.map_err(|e| io_error(&e))?;
        self.bytes += u64::try_from(self.buf.len()).unwrap_or(u64::MAX);
        Ok(())
    }
}

/// One browser stream, before and after its negotiation.
pub struct Bridge<R, W> {
    reader: R,
    buf: Vec<u8>,
    receiver: Receiver,
    out: Out<W>,
    clipboard: ClipboardPolicy,
    recording: Option<ScreenRecording>,
    /// What the session manager has to tell the user (ADR-0045).
    words: Option<mpsc::Receiver<Word>>,
    /// Shut while the session waits for a supervisor (ADR-0045, section 7).
    gate: Gate,
}

impl<R, W> std::fmt::Debug for Bridge<R, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge")
            .field("clipboard", &self.clipboard)
            .finish_non_exhaustive()
    }
}

/// What the two halves of a running bridge share.
#[derive(Debug, Default)]
struct Screen {
    dirty: Vec<Rect>,
    full: bool,
    resized: bool,
}

impl Screen {
    fn add(&mut self, rect: Rect) {
        if self.full || rect.width == 0 || rect.height == 0 {
            return;
        }
        if self.dirty.len() < MAX_DIRTY {
            self.dirty.push(rect);
            return;
        }
        let bbox = self.dirty.iter().fold(rect, |a, b| union(&a, b));
        self.dirty.clear();
        self.dirty.push(bbox);
    }
}

impl<R: AsyncRead + Unpin + Send, W: AsyncWrite + Unpin + Send> Bridge<R, W> {
    /// A bridge over a browser stream, before the `Hello`; no clipboard.
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(4096),
            receiver: Receiver::new(),
            out: Out {
                writer,
                sender: Sender::new(Direction::ToBrowser),
                buf: Vec::with_capacity(32 * 1024),
                bytes: 0,
            },
            clipboard: ClipboardPolicy::DENIED,
            recording: None,
            words: None,
            gate: Gate::OPEN,
        }
    }

    /// The same bridge with the clipboard the functions of the right allow.
    #[must_use]
    pub fn with_clipboard(mut self, policy: ClipboardPolicy) -> Self {
        self.clipboard = policy;
        self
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

    /// Records the screen of the session ([`crate::recording`]): a picture
    /// after the updates sent to the browser; a lost recording ends the
    /// bridge ([`Cause::Recording`]).
    #[must_use]
    pub fn with_recording(mut self, recording: ScreenRecording) -> Self {
        self.recording = Some(recording);
        self
    }

    /// Reads until a complete frame is buffered; its length, or `None` at
    /// the end of the stream.
    async fn next_frame_len(&mut self) -> Result<Option<usize>, RfbError> {
        loop {
            match decode_stream(&self.buf, Direction::ToGateway) {
                Ok(Decoded::Frame(_, used)) => return Ok(Some(used)),
                Ok(Decoded::Incomplete { .. }) => {}
                Err(e) => return Err(frame_error(&e)),
            }
            if self.buf.len() >= 64 * 1024 {
                return Err(RfbError::Browser("trame trop longue".into()));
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

    /// Reads the `Hello`, answers `HelloAck`; returns the version.
    ///
    /// # Errors
    ///
    /// [`RfbError::Browser`] for another first frame, no common version or
    /// a version without graphics; [`RfbError::Timeout`] past
    /// [`HELLO_TIMEOUT`].
    pub async fn negotiate(&mut self) -> Result<u8, RfbError> {
        let len = tokio::time::timeout(HELLO_TIMEOUT, self.next_frame_len())
            .await
            .map_err(|_| RfbError::Timeout)??
            .ok_or_else(|| RfbError::Browser("flux fermé avant le Hello".into()))?;
        let versions = match decode_stream(&self.buf[..len], Direction::ToGateway) {
            Ok(Decoded::Frame(frame, _)) => {
                self.receiver.accept(&frame).map_err(|e| frame_error(&e))?;
                match frame.payload {
                    Payload::Hello { versions, .. } => versions,
                    _ => return Err(RfbError::Browser("Hello attendu".into())),
                }
            }
            _ => return Err(RfbError::Browser("Hello attendu".into())),
        };
        self.buf.drain(..len);
        let version = match negotiate(SUPPORTED_VERSIONS, versions) {
            Ok(v) if v >= MIN_VERSION => v,
            _ => {
                let _ = self
                    .out
                    .write(&Payload::Error {
                        code: 9,
                        detail: u16::from(FrameType::Hello as u8),
                    })
                    .await;
                let _ = self.out.writer.shutdown().await;
                return Err(RfbError::Browser(
                    "navigateur sans les trames graphiques (version 2)".into(),
                ));
            }
        };
        self.receiver.set_version(version);
        self.out
            .write(&Payload::HelloAck {
                version,
                capabilities: self.clipboard.functions().bits(),
            })
            .await?;
        self.out.sender.set_version(version);
        Ok(version)
    }

    /// Relays between the browser and `session` until one side ends;
    /// `activity` is called at each input of the browser. The stream is
    /// closed at the end.
    pub async fn run<T>(self, session: &Session<T>, activity: impl Fn() + Send + Sync) -> BridgeEnd
    where
        T: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let Self {
            reader,
            buf,
            receiver,
            out,
            clipboard,
            recording,
            words,
            gate,
        } = self;
        let notices = receiver.version() >= Some(FrameType::Notice.since());
        let out = Mutex::new(out);
        let screen = SyncMutex::new(Screen {
            full: true,
            resized: true,
            ..Screen::default()
        });
        let mut inbound = Inbound {
            reader,
            buf,
            receiver,
            clipboard,
            clip_in: Vec::new(),
            clip_over: false,
            inputs: 0,
            gate,
            sent: (0, 0, 0),
        };
        let mut latency = Latency::default();
        let mut updates = 0u64;
        // The first screen goes at once, before any update of the target.
        let first = send_screen(&out, session, &screen).await;
        let (cause, result) = if let Err(e) = first {
            (Cause::Browser, Err(e))
        } else {
            updates += 1;
            let target = Target {
                session,
                out: &out,
                screen: &screen,
                clipboard,
                recording: recording.as_ref(),
            };
            tokio::select! {
                r = inbound.run(session, &out, &activity) => r,
                r = from_target(&target, &mut latency, &mut updates) => r,
                r = tell(&out, words, notices) => r,
                r = recording::ask_for_pictures(session, recording.as_ref()) => (Cause::Target, Err(r)),
            }
        };
        let mut out = out.into_inner();
        if !matches!(cause, Cause::Browser | Cause::BrowserLeft) {
            let reason = match cause {
                Cause::Ended(reason) => close_code(reason),
                _ => close_reason::CLOSED,
            };
            let _ = out.write(&Payload::Close { reason }).await;
        }
        let _ = out.writer.shutdown().await;
        BridgeEnd {
            cause,
            result,
            updates,
            inputs: inbound.inputs,
            bytes_to_browser: out.bytes,
            latency,
        }
    }
}

/// Shows the browser what comes in `words` (`notices`: it knows the
/// frame), until the end announced there.
async fn tell<W: AsyncWrite + Unpin>(
    out: &Mutex<Out<W>>,
    words: Option<mpsc::Receiver<Word>>,
    notices: bool,
) -> (Cause, Result<(), RfbError>) {
    let Some(mut words) = words else {
        return std::future::pending().await;
    };
    loop {
        match words.recv().await {
            Some(Word::Message(text)) => {
                if let Ok(text) = NoticeText::new(&text)
                    && notices
                    && let Err(e) = out.lock().await.write(&Payload::Notice(text)).await
                {
                    return (Cause::Browser, Err(e));
                }
            }
            Some(Word::Observed(observers)) => {
                let presence = Payload::ObserverPresence {
                    observers,
                    recording: true,
                };
                if let Err(e) = out.lock().await.write(&presence).await {
                    return (Cause::Browser, Err(e));
                }
            }
            Some(Word::End(reason)) => return (Cause::Ended(reason), Ok(())),
            None => return std::future::pending().await,
        }
    }
}

/// Lock that ignores a poisoned state (the screen state stays coherent:
/// every change is one assignment).
fn lock(screen: &SyncMutex<Screen>) -> std::sync::MutexGuard<'_, Screen> {
    screen
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sends what changed: the size first when it changed, then the
/// rectangles as bitmap updates. Returns whether anything was sent.
async fn send_screen<T, W>(
    out: &Mutex<Out<W>>,
    session: &Session<T>,
    screen: &SyncMutex<Screen>,
) -> Result<bool, RfbError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let (full, resized, dirty) = {
        let mut s = lock(screen);
        (
            std::mem::take(&mut s.full),
            std::mem::take(&mut s.resized),
            std::mem::take(&mut s.dirty),
        )
    };
    if !full && dirty.is_empty() {
        return Ok(false);
    }
    let (size, updates) = session
        .with_framebuffer(|fb| {
            let whole = Rect {
                x: 0,
                y: 0,
                width: fb.width(),
                height: fb.height(),
            };
            let rects = if full { vec![whole] } else { dirty };
            ((fb.width(), fb.height()), bitmap_updates(fb, &rects))
        })
        .await;
    let mut out = out.lock().await;
    if resized {
        out.write(&Payload::DisplaySize(Size {
            width: size.0,
            height: size.1,
            scale_percent: 100,
        }))
        .await?;
    }
    for update in &updates {
        out.write(&Payload::GraphicsPdu {
            kind: GraphicsKind::Bitmap,
            data: Opaque::new(update),
        })
        .await?;
    }
    Ok(true)
}

/// The rectangles of `fb` as bitmap updates (`TS_UPDATE_BITMAP_DATA`):
/// tiles of [`TILE`] pixels at most, uncompressed, 32 bits per pixel
/// (`B G R 0` per pixel), rows bottom-up, [`TILES_PER_UPDATE`] tiles per
/// update. Rectangles out of the screen are clipped.
pub fn bitmap_updates(fb: &Framebuffer, rects: &[Rect]) -> Vec<Vec<u8>> {
    let mut updates = Vec::new();
    let mut current = Vec::new();
    let mut count: u16 = 0;
    let finish = |current: &mut Vec<u8>, count: &mut u16, updates: &mut Vec<Vec<u8>>| {
        if *count > 0 {
            let mut update = Vec::with_capacity(4 + current.len());
            update.extend_from_slice(&UPDATE_BITMAP.to_le_bytes());
            update.extend_from_slice(&count.to_le_bytes());
            update.append(current);
            updates.push(update);
            *count = 0;
        }
    };
    for rect in rects {
        let Some(rect) = crate::server::clip(rect, fb.width(), fb.height()) else {
            continue;
        };
        let mut y = rect.y;
        while y < rect.y + rect.height {
            let h = TILE.min(rect.y + rect.height - y);
            let mut x = rect.x;
            while x < rect.x + rect.width {
                let w = TILE.min(rect.x + rect.width - x);
                tile(fb, x, y, w, h, &mut current);
                count += 1;
                if usize::from(count) == TILES_PER_UPDATE {
                    finish(&mut current, &mut count, &mut updates);
                }
                x += w;
            }
            y += h;
        }
    }
    finish(&mut current, &mut count, &mut updates);
    updates
}

/// One `TS_BITMAP_DATA` of `w` × `h` at (`x`, `y`).
fn tile(fb: &Framebuffer, x: u16, y: u16, w: u16, h: u16, out: &mut Vec<u8>) {
    let length = u16::try_from(usize::from(w) * usize::from(h) * 4).unwrap_or(u16::MAX);
    for v in [x, y, x + w - 1, y + h - 1, w, h, 32, 0, length] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let pixels = fb.pixels();
    let stride = usize::from(fb.width());
    for row in (0..usize::from(h)).rev() {
        let start = (usize::from(y) + row) * stride + usize::from(x);
        for p in &pixels[start..start + usize::from(w)] {
            out.extend_from_slice(&p.to_le_bytes());
        }
    }
}

/// The RFB button mask of a pointer frame, without the wheel: left,
/// middle and right are bits 0, 1 and 2 in RFB, 0, 2 and 1 in the frame.
pub fn button_mask(buttons: u8) -> u8 {
    (buttons & 1) | ((buttons & 0b100) >> 1) | ((buttons & 0b10) << 1)
}

/// The wheel of a pointer frame as RFB buttons, each a press and release:
/// 4 up (positive vertical), 5 down, 6 left (positive horizontal), 7
/// right; [`MAX_NOTCHES`] each way at most.
pub fn wheel_buttons(pointer: &PointerInput) -> Vec<u8> {
    let notches = |units: i16| -> i32 {
        let units = i32::from(units);
        if units == 0 {
            0
        } else {
            (units.abs() + NOTCH / 2)
                .div_euclid(NOTCH)
                .clamp(1, MAX_NOTCHES)
                * units.signum()
        }
    };
    let mut out = Vec::new();
    for (n, positive, negative) in [
        (notches(pointer.wheel_y), 1u8 << 3, 1u8 << 4),
        (notches(pointer.wheel_x), 1u8 << 5, 1u8 << 6),
    ] {
        let bit = if n > 0 { positive } else { negative };
        for _ in 0..n.unsigned_abs() {
            out.push(bit);
        }
    }
    out
}

/// UTF-8 to Latin-1 (RFC 6143 § 7.5.6): other characters become `?`.
pub fn to_latin1(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect()
}

/// Latin-1 to UTF-8.
pub fn from_latin1(text: &[u8]) -> String {
    text.iter().map(|&b| char::from(b)).collect()
}

/// The reading half of a running bridge.
struct Inbound<R> {
    reader: R,
    buf: Vec<u8>,
    receiver: Receiver,
    clipboard: ClipboardPolicy,
    clip_in: Vec<u8>,
    clip_over: bool,
    inputs: u64,
    gate: Gate,
    /// The buttons and the position last sent to the target.
    sent: (u8, u16, u16),
}

/// What the bridge does with a frame of the browser, owned (the buffer is
/// drained before acting).
enum FromBrowser {
    Key { keysym: u32, pressed: bool },
    Scancode,
    Pointer(PointerInput),
    Clipboard { data: Vec<u8>, last: bool },
    Ping(u64),
    Close(u16),
    Ignored,
}

impl<R: AsyncRead + Unpin> Inbound<R> {
    async fn run<T, W>(
        &mut self,
        session: &Session<T>,
        out: &Mutex<Out<W>>,
        activity: &(impl Fn() + Send + Sync),
    ) -> (Cause, Result<(), RfbError>)
    where
        T: AsyncRead + AsyncWrite + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        loop {
            let (message, used) = match decode_stream(&self.buf, Direction::ToGateway) {
                Ok(Decoded::Frame(frame, used)) => {
                    if let Err(e) = self.receiver.accept(&frame) {
                        return (Cause::Browser, Err(frame_error(&e)));
                    }
                    let more = frame.header.flags.more();
                    let message = match frame.payload {
                        Payload::ClipboardText(data) => FromBrowser::Clipboard {
                            data: data.as_bytes().to_vec(),
                            last: !more,
                        },
                        _ if more => FromBrowser::Ignored,
                        Payload::Key(k) if k.kind == KeyKind::Keysym => FromBrowser::Key {
                            keysym: k.code,
                            pressed: k.pressed,
                        },
                        Payload::Key(_) => FromBrowser::Scancode,
                        Payload::Pointer(p) => FromBrowser::Pointer(p),
                        Payload::Ping { token } => FromBrowser::Ping(token),
                        Payload::Close { reason } => FromBrowser::Close(reason),
                        _ => FromBrowser::Ignored,
                    };
                    (message, used)
                }
                Ok(Decoded::Incomplete { .. }) => {
                    if self.buf.len() >= 64 * 1024 {
                        return (
                            Cause::Browser,
                            Err(RfbError::Browser("trame trop longue".into())),
                        );
                    }
                    let mut chunk = [0u8; 4096];
                    match self.reader.read(&mut chunk).await {
                        Ok(0) => return (Cause::BrowserLeft, Ok(())),
                        Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                        Err(e) => return (Cause::Browser, Err(io_error(&e))),
                    }
                    continue;
                }
                Err(e) => return (Cause::Browser, Err(frame_error(&e))),
            };
            self.buf.drain(..used);
            let result = match message {
                // Dropped, never kept for later.
                FromBrowser::Key { pressed: true, .. } if !self.gate.is_open() => Ok(()),
                FromBrowser::Key { keysym, pressed } => {
                    activity();
                    self.inputs += 1;
                    session.key(pressed, keysym).await
                }
                FromBrowser::Scancode => Err(RfbError::Browser(
                    "touche en scancode : VNC attend des keysyms".into(),
                )),
                FromBrowser::Pointer(p) if !self.gate.is_open() => {
                    // Only what is let go, where the pointer was last sent.
                    let (held, x, y) = self.sent;
                    let still = held & button_mask(p.buttons);
                    self.sent.0 = still;
                    if still == held {
                        Ok(())
                    } else {
                        session.pointer(still, x, y).await
                    }
                }
                FromBrowser::Pointer(p) => {
                    activity();
                    self.inputs += 1;
                    let buttons = button_mask(p.buttons);
                    self.sent = (buttons, p.x, p.y);
                    let mut r = session.pointer(buttons, p.x, p.y).await;
                    for wheel in wheel_buttons(&p) {
                        if r.is_err() {
                            break;
                        }
                        r = session.pointer(buttons | wheel, p.x, p.y).await;
                        if r.is_ok() {
                            r = session.pointer(buttons, p.x, p.y).await;
                        }
                    }
                    r
                }
                FromBrowser::Clipboard { mut data, last } => {
                    self.clipboard_fragment(&mut data, last, session, out).await
                }
                FromBrowser::Ping(token) => out.lock().await.write(&Payload::Pong { token }).await,
                FromBrowser::Close(reason) => return (Cause::BrowserClosed(reason), Ok(())),
                FromBrowser::Ignored => Ok(()),
            };
            if let Err(e) = result {
                let cause = if matches!(e, RfbError::Browser(_)) {
                    Cause::Browser
                } else {
                    Cause::Target
                };
                return (cause, Err(e));
            }
        }
    }

    /// One fragment of a clipboard text of the browser.
    async fn clipboard_fragment<T, W>(
        &mut self,
        data: &mut [u8],
        last: bool,
        session: &Session<T>,
        out: &Mutex<Out<W>>,
    ) -> Result<(), RfbError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        if self.clipboard.to_target && !self.clip_over {
            if self.clip_in.len() + data.len() > self.clipboard.max_size {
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
        let refused = if !self.clipboard.to_target {
            Some("fonction clipboard-to-target absente du droit")
        } else if !self.gate.is_open() {
            self.clip_over = false;
            Some("aucun superviseur présent")
        } else if std::mem::take(&mut self.clip_over) {
            Some("texte au-delà de la taille maximale")
        } else {
            None
        };
        let bytes = std::mem::take(&mut self.clip_in);
        let reason = match (refused, String::from_utf8(bytes)) {
            (None, Ok(text)) => {
                let mut latin1 = to_latin1(&text);
                let mut text = text.into_bytes();
                text.fill(0);
                let sent = if latin1.is_empty() {
                    Ok(())
                } else {
                    session.cut_text(&latin1).await
                };
                latin1.fill(0);
                return sent;
            }
            (Some(reason), Ok(text)) => {
                text.into_bytes().fill(0);
                reason
            }
            (refused, Err(e)) => {
                let mut bytes = e.into_bytes();
                bytes.fill(0);
                refused.unwrap_or("texte non UTF-8")
            }
        };
        tracing::info!(
            event = "vnc.clipboard_refused",
            code = "RFB-E015",
            direction = "to_target",
            reason,
            "presse-papiers du navigateur refusé"
        );
        out.lock()
            .await
            .write(&Payload::Error {
                code: CLIPBOARD_REFUSED,
                detail: u16::from(FrameType::ClipboardText as u8),
            })
            .await
    }
}

/// What the loop of the target works with.
struct Target<'a, T, W> {
    session: &'a Session<T>,
    out: &'a Mutex<Out<W>>,
    screen: &'a SyncMutex<Screen>,
    clipboard: ClipboardPolicy,
    recording: Option<&'a ScreenRecording>,
}

async fn from_target<T, W>(
    target: &Target<'_, T, W>,
    latency: &mut Latency,
    updates: &mut u64,
) -> (Cause, Result<(), RfbError>)
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let Target {
        session,
        out,
        screen,
        clipboard,
        recording,
    } = *target;
    let browser_or_target = |e: RfbError| {
        let cause = if matches!(e, RfbError::Browser(_)) {
            Cause::Browser
        } else {
            Cause::Target
        };
        (cause, Err(e))
    };
    loop {
        // Frozen while the recording is behind: nothing more is shown.
        if let Some(r) = recording {
            r.room().await;
        }
        let event = match session.next_event().await {
            Ok(event) => event,
            Err(e) => return browser_or_target(e),
        };
        match event {
            Event::UpdateBegin | Event::Ignored | Event::Bell => {}
            Event::Region(rect) => {
                if let Some(r) = recording {
                    r.region(&rect);
                }
                lock(screen).add(rect);
            }
            Event::Resized { width, height } => {
                if let Some(r) = recording {
                    r.resized(width, height);
                }
                let mut s = lock(screen);
                s.full = true;
                s.resized = true;
                s.dirty.clear();
            }
            Event::UpdateEnd => {
                let started = Instant::now();
                match send_screen(out, session, screen).await {
                    Ok(true) => {
                        *updates += 1;
                        latency.record(started.elapsed());
                    }
                    Ok(false) => {}
                    Err(e) => return browser_or_target(e),
                }
                // After the browser: off its latency.
                if let Some(r) = recording
                    && !session.with_framebuffer(|fb| r.picture(fb)).await
                {
                    return (
                        Cause::Recording,
                        Err(RfbError::Recording(
                            "file pleine ou flux vers le core fermé".into(),
                        )),
                    );
                }
            }
            Event::CutText(text) => {
                if clipboard.from_target && text.len() <= clipboard.max_size {
                    let mut utf8 = from_latin1(&text).into_bytes();
                    let written = out
                        .lock()
                        .await
                        .write(&Payload::ClipboardText(Opaque::new(&utf8)))
                        .await;
                    utf8.fill(0);
                    if let Err(e) = written {
                        return browser_or_target(e);
                    }
                } else {
                    tracing::info!(
                        event = "vnc.clipboard_refused",
                        code = "RFB-E015",
                        direction = "to_browser",
                        bytes = text.len(),
                        "presse-papiers de la cible refusé : fonction non accordée ou texte trop long"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
