//! The isolated browser in the portal: the bridge between a stream of the
//! portal (`ostena-frame`, ADR-0006) and the protocol of the browser.
//!
//! - **Towards the portal**: each image of the displayed tab, a JPEG whose
//!   size is checked, as a `DisplayUpdate`. The browser makes the next one
//!   once this one is written: a slow link lowers the rate, not the
//!   freshness.
//! - **From the portal**: keys as X keysyms, pointer, size of the window.
//!   They go to the displayed tab at once.
//! - **Tabs**: a page that opens a window is displayed in place of the one
//!   that opened it, which comes back when the window closes.
//! - **Questions of a page** (`alert`, `confirm`): shown as a message of
//!   the portal, answered by Enter or Escape.
//! - **Requests**: [`Control`] decides on each of them.
//! - **Clipboard and files**: as the functions of the right ([`Functions`])
//!   allow, by the frames of the portal and nothing else ([`transfer`]).

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex as SyncMutex, MutexGuard, PoisonError};
use std::time::Duration;

use ostena_frame::header::{Direction, Flags, FrameType, MAX_FRAGMENT, MAX_NOTICE};
use ostena_frame::payload::{
    Codec, KeyKind, NoticeText, Opaque, Payload, PointerInput, Rect, Size, close_reason,
};
use ostena_frame::{
    Decoded, Outgoing, Receiver, SUPPORTED_VERSIONS, Sender, decode_stream, negotiate,
};
use ostena_session::{EndReason, Gate, Word};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{Mutex, mpsc, oneshot};

use super::cdp::{Commands, Events, Message, image};
use super::control::{Control, Outcome, Rules};
use super::files::{self, Told};
use super::keys::{Action, Keyboard, Shortcut};
use super::link::{Cause as BrowserCause, ENDED, Ended};
use super::recording::Recording;
use crate::error::{Code, Denial};
use crate::journal::Journal;

mod transfer;

pub use transfer::Functions;
use transfer::{Deposit, FromPortal, Job, Transfers};

/// Delay for the `Hello` of the portal.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Delay for the browser to display something.
const FIRST_IMAGE_TIMEOUT: Duration = Duration::from_secs(20);
/// Largest frame kept from the portal.
const MAX_FRAME: usize = 64 * 1024;
/// Two presses closer than this, at the same place, are a double click.
const DOUBLE_CLICK: Duration = Duration::from_millis(500);
/// Bounds of the window, in pixels.
const SIDE: (u16, u16) = (200, 4096);
/// Tabs open at once; one more is closed.
const MAX_TABS: usize = 8;
/// Quality of the images.
const QUALITY: u8 = 80;
/// How long after an input of the person a page may copy or print.
const ACTED: Duration = Duration::from_secs(10);
/// How long the browser may take to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// Makes the lists of choices part of the page: a browser without window
/// draws them outside the image otherwise. The caret does not blink: a page
/// where nothing happens makes no image.
const PAGE_STYLE: &str = "(() => { const s = new CSSStyleSheet(); \
    s.replaceSync(':root { caret-animation: manual } \
    select, ::picker(select) { appearance: base-select }'); \
    document.adoptedStyleSheets.push(s) })()";

/// Read-only: a WebSocket does not stop at [`Control`], so that a page finds
/// one that is always refused. The policy that [`Control`] adds to each
/// response leaves no worker nor foreign frame, where this would not run.
const NO_SOCKET: &str = "(() => { \
    class Refused extends EventTarget { \
        constructor(url) { super(); this.url = String(url); this.readyState = 3; \
            this.protocol = this.extensions = ''; this.bufferedAmount = 0; \
            setTimeout(() => { for (const name of ['error', 'close']) { \
                const event = new Event(name); \
                this.dispatchEvent(event); this['on' + name]?.(event); } }); } \
        send() {} close() {} } \
    for (const [name, value] of [['WebSocket', Refused], ['WebSocketStream'], ['WebTransport']]) \
        Object.defineProperty(globalThis, name, { value }) })()";

/// What the browser opens and what the person may do.
#[derive(Debug, Clone)]
pub struct Session {
    /// The rights on the requests.
    pub rules: Rules,
    /// The first page: an allowed origin and a path.
    pub start: String,
    /// Size of the window.
    pub size: (u16, u16),
}

/// Who ended the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The person closed the session.
    PersonClosed,
    /// The stream of the portal ended without a `Close`, or broke its
    /// protocol.
    PortalLost,
    /// The application closed its last tab.
    PageClosed,
    /// The browser stopped, or broke its protocol.
    BrowserStopped,
    /// The browser reached its bound of memory.
    BrowserMemory,
    /// The session manager ended the session.
    Ended(EndReason),
}

impl Cause {
    /// The name written in the journal.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PersonClosed => "person_closed",
            Self::PortalLost => "portal_lost",
            Self::PageClosed => "page_closed",
            Self::BrowserStopped => "browser_stopped",
            Self::BrowserMemory => "browser_memory",
            Self::Ended(_) => "ended",
        }
    }
}

/// The end of a bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeEnd {
    /// Who ended it.
    pub cause: Cause,
    /// Images sent to the portal.
    pub images: u64,
    /// Inputs given to the browser.
    pub inputs: u64,
    /// Bytes written to the portal.
    pub bytes_to_portal: u64,
}

fn wrong(what: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// The writing half of the stream of the portal.
struct Out<W> {
    writer: W,
    sender: Sender,
    buf: Vec<u8>,
    bytes: u64,
}

impl<W: AsyncWrite + Unpin> Out<W> {
    async fn write(&mut self, payload: &Payload<'_>) -> io::Result<()> {
        self.buf.clear();
        if matches!(
            payload,
            Payload::DisplayUpdate { .. } | Payload::ClipboardText(_)
        ) {
            for fragment in &Outgoing::fragments(payload, Direction::ToBrowser, 0, MAX_FRAGMENT)
                .map_err(wrong)?
            {
                self.sender.encode(fragment, &mut self.buf).map_err(wrong)?;
            }
        } else {
            let frame =
                Outgoing::new(payload, Direction::ToBrowser, 0, Flags::NONE).map_err(wrong)?;
            self.sender.encode(&frame, &mut self.buf).map_err(wrong)?;
        }
        self.writer.write_all(&self.buf).await?;
        self.writer.flush().await?;
        self.bytes += u64::try_from(self.buf.len()).unwrap_or(u64::MAX);
        Ok(())
    }

    /// Shows a message to the person, on one line and within its bound.
    async fn say(&mut self, text: &str) -> io::Result<()> {
        let mut line = String::new();
        for c in text.chars() {
            let c = if c.is_control() { ' ' } else { c };
            if line.len() + c.len_utf8() > MAX_NOTICE {
                break;
            }
            line.push(c);
        }
        match NoticeText::new(&line) {
            Ok(text) => self.write(&Payload::Notice(text)).await,
            Err(_) => Ok(()),
        }
    }
}

/// One stream of the portal.
pub struct Bridge<R, W> {
    reader: R,
    buf: Vec<u8>,
    receiver: Receiver,
    out: Out<W>,
    words: Option<mpsc::Receiver<Word>>,
    gate: Gate,
    recording: Option<Arc<Recording>>,
    functions: Functions,
}

impl<R, W> std::fmt::Debug for Bridge<R, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bridge").finish_non_exhaustive()
    }
}

/// A tab: its target and the session that controls it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tab {
    target: String,
    session: String,
    /// It displayed a page: one opened for a file only never does.
    used: bool,
}

/// What waits for an answer of the browser.
#[derive(Debug)]
enum Waiting {
    /// The history of the tab, to move by this many pages.
    History(i64),
    /// The scripts of a tab are in place: it may open the first page. A
    /// page opened before would run without them.
    Scripts,
    /// The result goes to the one who asked ([`Shared::call`]).
    Call(oneshot::Sender<Value>),
}

/// A field of a page that waits for files.
#[derive(Debug)]
struct Chooser {
    /// Number of the request to the portal.
    request: u32,
    /// The page of the field, and the field.
    session: Option<String>,
    node: Value,
}

/// What the two directions share.
#[derive(Debug)]
struct State {
    /// The last one is displayed.
    tabs: Vec<Tab>,
    /// A page asks something: the tab, and whether Escape says no.
    question: Option<(String, bool)>,
    waiting: HashMap<u64, Waiting>,
    /// Size of the window.
    size: (u16, u16),
    /// The last key or click of the person.
    acted: Option<tokio::time::Instant>,
    chooser: Option<Chooser>,
    /// Number of the last request of files.
    requests: u32,
}

impl State {
    /// Whether the person just did something: a page copies or prints
    /// because of it.
    fn acted(&self) -> bool {
        self.acted.is_some_and(|at| at.elapsed() < ACTED)
    }
}

struct Shared<W, C> {
    out: Mutex<Out<W>>,
    recording: Option<Arc<Recording>>,
    commands: Mutex<Commands<C>>,
    state: SyncMutex<State>,
    functions: Functions,
    gate: Gate,
    journal: Arc<dyn Journal>,
    /// Name of the session in the journal.
    session: String,
    /// The files to bring to the portal, one after the other.
    jobs: mpsc::Sender<Job>,
}

impl<W, C> Shared<W, C> {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin> Shared<W, C> {
    /// Waits while the core does not take what is recorded.
    async fn room(&self) {
        if let Some(recording) = &self.recording {
            recording.room().await;
        }
    }

    async fn command(&self, session: Option<&str>, method: &str, params: Value) -> io::Result<u64> {
        self.commands
            .lock()
            .await
            .send(session, method, params)
            .await
    }

    /// Sends one command and waits for its result, null for an error. Not
    /// from the loop that reads the answers.
    async fn call(&self, session: Option<&str>, method: &str, params: Value) -> io::Result<Value> {
        let (answer, answered) = oneshot::channel();
        {
            let mut commands = self.commands.lock().await;
            let id = commands.send(session, method, params).await?;
            self.state().waiting.insert(id, Waiting::Call(answer));
        }
        Ok(tokio::time::timeout(ANSWER_TIMEOUT, answered)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(Value::Null))
    }

    /// The tab displayed.
    fn displayed(&self) -> Option<Tab> {
        self.state().tabs.last().cloned()
    }

    /// Sends one command to the displayed tab, if there is one.
    async fn to_page(&self, method: &str, params: Value) -> io::Result<()> {
        if let Some(tab) = self.displayed() {
            self.command(Some(&tab.session), method, params).await?;
        }
        Ok(())
    }

    async fn show(&self, tab: &Tab) -> io::Result<()> {
        let (width, height) = self.state().size;
        let session = Some(tab.session.as_str());
        for (method, params) in [
            (
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": width, "height": height, "deviceScaleFactor": 1, "mobile": false,
                }),
            ),
            ("Page.bringToFront", json!({})),
            // A page where nothing moves gives no image of its new size to
            // a capture that goes on: another one starts with an image.
            ("Page.stopScreencast", json!({})),
            (
                "Page.startScreencast",
                json!({ "format": "jpeg", "quality": QUALITY, "everyNthFrame": 1 }),
            ),
        ] {
            self.command(session, method, params).await?;
        }
        Ok(())
    }
}

impl<R: AsyncRead + Unpin + Send, W: AsyncWrite + Unpin + Send> Bridge<R, W> {
    /// A bridge over a stream of the portal, before the `Hello`.
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(4096),
            receiver: Receiver::new(),
            out: Out {
                writer,
                sender: Sender::new(Direction::ToBrowser),
                buf: Vec::with_capacity(256 * 1024),
                bytes: 0,
            },
            words: None,
            gate: Gate::OPEN,
            recording: None,
            functions: Functions::default(),
        }
    }

    /// The same bridge, with the clipboard and the files of the right: to
    /// give before [`Bridge::negotiate`], which announces them.
    #[must_use]
    pub fn with_functions(mut self, functions: Functions) -> Self {
        self.functions = functions;
        self
    }

    /// The same bridge, whose images go to `recording`: nothing is shown,
    /// and nothing the person does goes on, while the core does not take it.
    #[must_use]
    pub fn with_recording(mut self, recording: Arc<Recording>) -> Self {
        self.recording = Some(recording);
        self
    }

    /// The same bridge, which shows the person what comes in `words`, and
    /// stops at the end it announces.
    #[must_use]
    pub fn with_words(mut self, words: mpsc::Receiver<Word>) -> Self {
        self.words = Some(words);
        self
    }

    /// The same bridge, which drops what the person does while `gate` is
    /// shut (ADR-0045, section 7).
    #[must_use]
    pub fn with_gate(mut self, gate: Gate) -> Self {
        self.gate = gate;
        self
    }

    /// Reads the `Hello`, answers `HelloAck`.
    ///
    /// # Errors
    ///
    /// Another first frame, a portal too old to show the messages of the
    /// pages, or no `Hello` in 10 s.
    pub async fn negotiate(&mut self) -> io::Result<()> {
        let versions = tokio::time::timeout(HELLO_TIMEOUT, async {
            loop {
                match decode_stream(&self.buf, Direction::ToGateway).map_err(wrong)? {
                    Decoded::Frame(frame, used) => {
                        self.receiver.accept(&frame).map_err(wrong)?;
                        let Payload::Hello { versions, .. } = frame.payload else {
                            return Err(wrong("Hello attendu"));
                        };
                        self.buf.drain(..used);
                        return Ok(versions);
                    }
                    Decoded::Incomplete { .. } => {
                        if self.buf.len() >= MAX_FRAME
                            || self.reader.read_buf(&mut self.buf).await? == 0
                        {
                            return Err(wrong("flux fermé avant le Hello"));
                        }
                    }
                }
            }
        })
        .await??;
        let version = negotiate(SUPPORTED_VERSIONS, versions)
            .ok()
            .filter(|version| *version >= FrameType::Notice.since())
            .ok_or_else(|| wrong("portail trop ancien"))?;
        self.receiver.set_version(version);
        self.out
            .write(&Payload::HelloAck {
                version,
                capabilities: self.functions.announced().bits(),
            })
            .await?;
        self.out.sender.set_version(version);
        Ok(())
    }

    /// Tells the portal why no browser opens, and closes.
    pub async fn refuse(mut self, reason: &str) {
        let _ = self.out.say(reason).await;
        let _ = self
            .out
            .write(&Payload::Close {
                reason: close_reason::ERROR,
            })
            .await;
        let _ = self.out.writer.shutdown().await;
    }

    /// Displays the browser behind `events` and `commands` until one side
    /// ends; `activity` is called at each input. Every request is written
    /// in `journal`. The stream of the portal is closed at the end.
    pub async fn run(
        self,
        (events, commands): (
            impl AsyncRead + Unpin + Send,
            impl AsyncWrite + Unpin + Send,
        ),
        session: Session,
        journal: Arc<dyn Journal>,
        activity: impl Fn() + Send + Sync,
    ) -> BridgeEnd {
        let (jobs, asked) = mpsc::channel(transfer::MAX_JOBS);
        let shared = Shared {
            out: Mutex::new(self.out),
            recording: self.recording,
            commands: Mutex::new(Commands::new(commands)),
            state: SyncMutex::new(State {
                tabs: Vec::new(),
                question: None,
                waiting: HashMap::new(),
                size: (
                    session.size.0.clamp(SIDE.0, SIDE.1),
                    session.size.1.clamp(SIDE.0, SIDE.1),
                ),
                acted: None,
                chooser: None,
                requests: 0,
            }),
            functions: self.functions,
            gate: self.gate.clone(),
            journal: Arc::clone(&journal),
            session: session.rules.session.clone(),
            jobs,
        };
        let mut portal = Portal {
            reader: self.reader,
            buf: self.buf,
            receiver: self.receiver,
            gate: self.gate,
            keyboard: Keyboard::default(),
            buttons: 0,
            pressed: None,
            inputs: 0,
            pasted: Vec::new(),
            deposit: Deposit::default(),
        };
        let read_only = session.rules.read_only;
        let mut browser = Browser {
            events: Events::new(events),
            control: Control::new(session.rules, journal),
            start: Some(session.start),
            read_only,
            shown: None,
            images: 0,
        };
        let cause = tokio::select! {
            cause = portal.run(&shared, &activity) => cause,
            cause = browser.run(&shared) => cause,
            cause = tell(&shared.out, self.words) => cause,
            cause = Transfers::new(asked).run(&shared) => cause,
            never = catch_up(shared.recording.as_deref()) => match never {},
        };
        let mut out = shared.out.into_inner();
        if cause != Cause::PortalLost {
            let reason = match cause {
                Cause::Ended(EndReason::Revoked) => close_reason::REVOKED,
                Cause::Ended(EndReason::Cut) => close_reason::CUT,
                Cause::Ended(EndReason::Expired) => close_reason::EXPIRED,
                Cause::Ended(EndReason::Idle) => close_reason::IDLE,
                Cause::Ended(EndReason::Shutdown) => close_reason::SHUTDOWN,
                Cause::BrowserStopped | Cause::BrowserMemory | Cause::Ended(EndReason::Error) => {
                    close_reason::ERROR
                }
                _ => close_reason::CLOSED,
            };
            let _ = out.write(&Payload::Close { reason }).await;
        }
        let _ = out.writer.shutdown().await;
        BridgeEnd {
            cause,
            images: browser.images,
            inputs: portal.inputs,
            bytes_to_portal: out.bytes,
        }
    }
}

async fn catch_up(recording: Option<&Recording>) -> std::convert::Infallible {
    match recording {
        Some(recording) => recording.catch_up().await,
        None => std::future::pending().await,
    }
}

/// Shows what the session manager says, until the end it announces.
async fn tell<W: AsyncWrite + Unpin>(
    out: &Mutex<Out<W>>,
    words: Option<mpsc::Receiver<Word>>,
) -> Cause {
    if let Some(mut words) = words {
        while let Some(word) = words.recv().await {
            let written = match word {
                Word::Message(text) => out.lock().await.say(&text).await,
                Word::Observed(observers) => {
                    let presence = Payload::ObserverPresence {
                        observers,
                        recording: true,
                    };
                    out.lock().await.write(&presence).await
                }
                Word::End(reason) => return Cause::Ended(reason),
            };
            if written.is_err() {
                return Cause::PortalLost;
            }
        }
    }
    std::future::pending().await
}

/// From the portal to the browser.
struct Portal<R> {
    reader: R,
    buf: Vec<u8>,
    receiver: Receiver,
    gate: Gate,
    keyboard: Keyboard,
    buttons: u8,
    /// The last press: when, where, which button, and its count.
    pressed: Option<(tokio::time::Instant, u16, u16, u8, u8)>,
    inputs: u64,
    /// The text of the clipboard of the person, until it is whole.
    pasted: Vec<u8>,
    deposit: Deposit,
}

/// A frame of the portal, without its buffer.
enum Input {
    Key { keysym: u32, pressed: bool },
    Pointer(PointerInput),
    Resize(Size),
    Ping(u64),
    Transfer(FromPortal),
    Close,
    Ignored,
}

/// The buttons of a pointer frame: its bit, its name and its bit for the
/// browser.
const BUTTONS: [(u8, &str, u8); 3] = [(1, "left", 1), (2, "right", 2), (4, "middle", 4)];

fn buttons_of(frame: u8) -> u8 {
    BUTTONS
        .iter()
        .filter(|(bit, ..)| frame & bit != 0)
        .fold(0, |all, (.., bit)| all | bit)
}

impl<R: AsyncRead + Unpin> Portal<R> {
    async fn run<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
        activity: &(impl Fn() + Send + Sync),
    ) -> Cause {
        loop {
            let input = match self.next().await {
                Ok(Some(input)) => input,
                Ok(None) => return Cause::PortalLost,
                Err(e) => {
                    tracing::warn!(event = "web.portal_failed", "{e}");
                    return Cause::PortalLost;
                }
            };
            if matches!(
                input,
                Input::Key { .. } | Input::Pointer(_) | Input::Transfer(_)
            ) {
                shared.room().await;
            }
            if self.gate.is_open() && matches!(input, Input::Key { .. } | Input::Pointer(_)) {
                shared.state().acted = Some(tokio::time::Instant::now());
            }
            let done = match input {
                Input::Close => return Cause::PersonClosed,
                Input::Ignored => Ok(()),
                Input::Ping(token) => {
                    let pong = Payload::Pong { token };
                    if shared.out.lock().await.write(&pong).await.is_err() {
                        return Cause::PortalLost;
                    }
                    Ok(())
                }
                Input::Resize(size) => resize(shared, size).await,
                Input::Transfer(FromPortal::Text { data, last }) => {
                    activity();
                    transfer::paste(shared, &mut self.pasted, data, last).await
                }
                Input::Transfer(from) => {
                    activity();
                    self.deposit.take(shared, from).await
                }
                // Dropped, never kept for later; what was held is let go.
                Input::Key { pressed: true, .. } if !self.gate.is_open() => Ok(()),
                Input::Key { keysym, pressed } => {
                    activity();
                    self.inputs += 1;
                    self.key(shared, keysym, pressed).await
                }
                Input::Pointer(mut pointer) => {
                    if self.gate.is_open() {
                        activity();
                        self.inputs += 1;
                    } else {
                        pointer.buttons &= self.buttons;
                        (pointer.wheel_x, pointer.wheel_y) = (0, 0);
                    }
                    self.pointer(shared, pointer).await
                }
            };
            if done.is_err() {
                return Cause::BrowserStopped;
            }
        }
    }

    async fn next(&mut self) -> io::Result<Option<Input>> {
        loop {
            match decode_stream(&self.buf, Direction::ToGateway).map_err(wrong)? {
                Decoded::Frame(frame, used) => {
                    self.receiver.accept(&frame).map_err(wrong)?;
                    let input = match frame.payload {
                        Payload::Key(key) if key.kind == KeyKind::Keysym => Input::Key {
                            keysym: key.code,
                            pressed: key.pressed,
                        },
                        Payload::Pointer(pointer) => Input::Pointer(pointer),
                        Payload::ResizeRequest(size) => Input::Resize(size),
                        Payload::Ping { token } => Input::Ping(token),
                        Payload::Close { .. } => Input::Close,
                        payload => FromPortal::of(payload, frame.header.flags.more())
                            .map_or(Input::Ignored, Input::Transfer),
                    };
                    self.buf.drain(..used);
                    return Ok(Some(input));
                }
                Decoded::Incomplete { .. } => {
                    if self.buf.len() >= MAX_FRAME {
                        return Err(wrong("trame trop longue"));
                    }
                    if self.reader.read_buf(&mut self.buf).await? == 0 {
                        return Ok(None);
                    }
                }
            }
        }
    }

    async fn key<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
        keysym: u32,
        pressed: bool,
    ) -> io::Result<()> {
        let action = self.keyboard.key(keysym, pressed);
        let question = shared.state().question.clone();
        if let Some((tab, may_refuse)) = question {
            // The page is stopped: only an answer means something.
            let accept = match &action {
                Action::Page(key) if key["type"] == "keyDown" => match key["key"].as_str() {
                    Some("Enter") => true,
                    Some("Escape") => !may_refuse,
                    _ => return Ok(()),
                },
                _ => return Ok(()),
            };
            shared.state().question = None;
            let answer = json!({ "accept": accept });
            shared
                .command(Some(&tab), "Page.handleJavaScriptDialog", answer)
                .await?;
            return Ok(());
        }
        match action {
            Action::Page(params) => shared.to_page("Input.dispatchKeyEvent", params).await,
            Action::Shortcut(shortcut) => self::shortcut(shared, shortcut).await,
            Action::Nothing => Ok(()),
        }
    }

    async fn pointer<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
        pointer: PointerInput,
    ) -> io::Result<()> {
        let (width, height) = shared.state().size;
        let (x, y) = (pointer.x.min(width - 1), pointer.y.min(height - 1));
        let mut events = Vec::new();
        let event = |kind: &str, button: &str, buttons: u8, count: u8| {
            json!({
                "type": kind, "x": x, "y": y, "button": button, "buttons": buttons_of(buttons),
                "clickCount": count, "modifiers": self.keyboard.modifiers(),
            })
        };
        let mut held = self.buttons;
        if held == pointer.buttons {
            let button = BUTTONS
                .iter()
                .find(|(bit, ..)| held & bit != 0)
                .map_or("none", |(_, name, _)| name);
            events.push(event("mouseMoved", button, held, 0));
        }
        for (bit, name, _) in BUTTONS {
            if (held ^ pointer.buttons) & bit == 0 {
                continue;
            }
            held ^= bit;
            if held & bit == 0 {
                let count = self.pressed.map_or(1, |(.., count)| count);
                events.push(event("mouseReleased", name, held, count));
                continue;
            }
            let count = match self.pressed {
                Some((at, px, py, button, count))
                    if button == bit
                        && at.elapsed() < DOUBLE_CLICK
                        && px.abs_diff(x) < 4
                        && py.abs_diff(y) < 4 =>
                {
                    count % 3 + 1
                }
                _ => 1,
            };
            self.pressed = Some((tokio::time::Instant::now(), x, y, bit, count));
            events.push(event("mousePressed", name, held, count));
        }
        self.buttons = held;
        if (pointer.wheel_x, pointer.wheel_y) != (0, 0) {
            // Units of 120, positive away from the person; pixels, positive
            // towards the end of the page.
            let pixels = |units: i16| -i32::from(units) * 100 / 120;
            let mut wheel = event("mouseWheel", "none", held, 0);
            wheel["deltaX"] = pixels(pointer.wheel_x).into();
            wheel["deltaY"] = pixels(pointer.wheel_y).into();
            events.push(wheel);
        }
        for event in events {
            shared.to_page("Input.dispatchMouseEvent", event).await?;
        }
        Ok(())
    }
}

async fn resize<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    size: Size,
) -> io::Result<()> {
    let size = (
        size.width.clamp(SIDE.0, SIDE.1),
        size.height.clamp(SIDE.0, SIDE.1),
    );
    let changed = std::mem::replace(&mut shared.state().size, size) != size;
    match shared.displayed() {
        Some(tab) if changed => shared.show(&tab).await,
        _ => Ok(()),
    }
}

async fn shortcut<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    shortcut: Shortcut,
) -> io::Result<()> {
    let Some(tab) = shared.displayed() else {
        return Ok(());
    };
    let session = Some(tab.session.as_str());
    match shortcut {
        Shortcut::Reload => {
            shared.command(session, "Page.reload", json!({})).await?;
        }
        Shortcut::Back | Shortcut::Forward => {
            let step = if shortcut == Shortcut::Back { -1 } else { 1 };
            // Under the same lock as the numbering: the answer cannot come
            // before it is waited for.
            let mut commands = shared.commands.lock().await;
            let id = commands
                .send(session, "Page.getNavigationHistory", json!({}))
                .await?;
            shared.state().waiting.insert(id, Waiting::History(step));
        }
        Shortcut::Print => print(shared, tab.session.clone()).await?,
        Shortcut::CloseTab => {
            if shared.state().tabs.len() > 1 {
                let close = json!({ "targetId": tab.target });
                shared.command(None, "Target.closeTarget", close).await?;
            }
        }
    }
    Ok(())
}

/// Prints a page: a PDF, brought as a file.
async fn print<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
    shared: &Shared<W, C>,
    session: String,
) -> io::Result<()> {
    transfer::ask(shared, Job::Print { session }).await
}

/// From the browser to the portal.
struct Browser<E> {
    events: Events<E>,
    control: Control,
    /// The first page, until a tab opens it.
    start: Option<String>,
    read_only: bool,
    /// Size of the last image.
    shown: Option<(u16, u16)>,
    images: u64,
}

/// Why the loop of the browser stops.
enum Stop {
    Portal,
    Browser(String),
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Self::Browser(e.to_string())
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_default()
}

impl<E: AsyncRead + Unpin> Browser<E> {
    async fn run<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
    ) -> Cause {
        let (method, params) = Control::enable();
        let attach = json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true });
        // Nothing is ever saved beside the browser.
        let deny = json!({ "behavior": "deny" });
        for (method, params) in [
            (method, params),
            ("Browser.setDownloadBehavior", deny),
            ("Target.setAutoAttach", attach),
        ] {
            if shared.command(None, method, params).await.is_err() {
                return Cause::BrowserStopped;
            }
        }
        let deadline = tokio::time::Instant::now() + FIRST_IMAGE_TIMEOUT;
        loop {
            let next = if self.images == 0 {
                tokio::time::timeout_at(deadline, self.events.next())
                    .await
                    .unwrap_or_else(|_| Err(wrong("aucune image en 20 s")))
            } else {
                self.events.next().await
            };
            let done = match next {
                Ok(Some(Message::Event { method, params, .. })) if method == ENDED => {
                    let ended: Option<Ended> = serde_json::from_value(params).ok();
                    return match ended {
                        Some(ended) if ended.cause == BrowserCause::Memory => Cause::BrowserMemory,
                        _ => Cause::BrowserStopped,
                    };
                }
                Ok(Some(Message::Event {
                    method,
                    session,
                    params,
                })) => {
                    self.event(shared, &method, session.as_deref(), &params)
                        .await
                }
                Ok(Some(Message::Answer { id, result })) => self.answer(shared, id, result).await,
                Ok(None) => return Cause::BrowserStopped,
                Err(e) => Err(e.into()),
            };
            match done {
                Ok(true) => {}
                Ok(false) => return Cause::PageClosed,
                Err(Stop::Portal) => return Cause::PortalLost,
                Err(Stop::Browser(e)) => {
                    tracing::warn!(event = "web.browser_failed", "{e}");
                    return Cause::BrowserStopped;
                }
            }
        }
    }

    /// `false` once the last tab is closed.
    async fn event<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
        method: &str,
        session: Option<&str>,
        params: &Value,
    ) -> Result<bool, Stop> {
        match method {
            "Fetch.requestPaused" => {
                let (method, params) =
                    match self.control.decide(session.unwrap_or_default(), params) {
                        Outcome::Go(decision) => decision,
                        Outcome::Denied(decision, frame) => {
                            let mut out = shared.out.lock().await;
                            out.say(transfer::NO_DOWNLOAD)
                                .await
                                .map_err(|_| Stop::Portal)?;
                            drop(out);
                            shared.command(session, decision.0, decision.1).await?;
                            transfer::close_unused(shared, &frame).await?;
                            return Ok(true);
                        }
                        Outcome::File(taken) => {
                            let session = session.map(ToOwned::to_owned);
                            transfer::ask(shared, Job::Response { session, taken }).await?;
                            return Ok(true);
                        }
                        Outcome::Assert(asked) => {
                            let given = match self.control.identity() {
                                Some(identity) => {
                                    identity.ask(asked.post, asked.parameters.clone()).await
                                }
                                None => Err(Denial::new(Code::Assertion, "fournisseur absent")),
                            };
                            self.control.answer(&asked, given)
                        }
                    };
                shared.command(session, method, params).await?;
            }
            "Page.frameNavigated" => {
                let frame = &params["frame"];
                if frame["url"] != "about:blank"
                    && let Some(tab) = shared
                        .state()
                        .tabs
                        .iter_mut()
                        .find(|tab| tab.target == text(&frame["id"]))
                {
                    tab.used = true;
                }
            }
            "Page.screencastFrame" => self.image(shared, session, params).await?,
            "Target.attachedToTarget" => self.attached(shared, params).await?,
            "Target.detachedFromTarget" => {
                let gone = text(&params["sessionId"]);
                let next = {
                    let mut state = shared.state();
                    if state.question.as_ref().is_some_and(|(tab, _)| tab == gone) {
                        state.question = None;
                    }
                    let Some(at) = state.tabs.iter().position(|tab| tab.session == gone) else {
                        return Ok(true);
                    };
                    let displayed = at + 1 == state.tabs.len();
                    state.tabs.remove(at);
                    match state.tabs.last() {
                        None => return Ok(false),
                        Some(tab) => displayed.then(|| tab.clone()),
                    }
                };
                if let Some(tab) = next {
                    shared.show(&tab).await?;
                }
            }
            "Page.javascriptDialogOpening" => {
                let Some(session) = session else {
                    return Ok(true);
                };
                let kind = text(&params["type"]);
                if kind == "beforeunload" {
                    let leave = json!({ "accept": true });
                    shared
                        .command(Some(session), "Page.handleJavaScriptDialog", leave)
                        .await?;
                    return Ok(true);
                }
                let may_refuse = kind != "alert";
                shared.state().question = Some((session.to_owned(), may_refuse));
                let how = if may_refuse {
                    "Entrée pour accepter, Échap pour refuser"
                } else {
                    "Entrée pour continuer"
                };
                // The keys first: the text of the page may be cut.
                let said = format!("[{how}] {}", text(&params["message"]));
                let mut out = shared.out.lock().await;
                out.say(&said).await.map_err(|_| Stop::Portal)?;
            }
            "Page.javascriptDialogClosed" => shared.state().question = None,
            "Inspector.targetCrashed" => {
                return Err(Stop::Browser("la page a planté".into()));
            }
            _ => self.passes(shared, method, session, params).await?,
        }
        Ok(true)
    }

    /// What the pages do with files and with the clipboard.
    async fn passes<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
        method: &str,
        session: Option<&str>,
        params: &Value,
    ) -> Result<(), Stop> {
        match method {
            "Page.downloadWillBegin" => {
                let job = Job::Made {
                    session: session.map(ToOwned::to_owned),
                    frame: text(&params["frameId"]).to_owned(),
                    url: text(&params["url"]).to_owned(),
                    name: files::clean_name(text(&params["suggestedFilename"]), "fichier"),
                    allowed: self.control.may_fetch(text(&params["url"])),
                };
                transfer::ask(shared, job).await?;
            }
            "Page.fileChooserOpened" => {
                let request = {
                    let mut state = shared.state();
                    state.requests = state.requests.wrapping_add(1);
                    state.requests
                };
                transfer::choose(
                    shared,
                    Chooser {
                        request,
                        session: session.map(ToOwned::to_owned),
                        node: params["backendNodeId"].clone(),
                    },
                    params["mode"] == "selectMultiple",
                )
                .await
                .map_err(|_| Stop::Portal)?;
            }
            "Runtime.bindingCalled" if params["name"] == files::TELL => {
                let acted = shared.state().acted();
                match files::told(text(&params["payload"])).filter(|_| acted) {
                    Some(Told::Copied(text)) => transfer::copy(shared, text)
                        .await
                        .map_err(|_| Stop::Portal)?,
                    Some(Told::Print) => {
                        if let Some(session) = session {
                            print(shared, session.to_owned()).await?;
                        }
                    }
                    None => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn attached<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
        params: &Value,
    ) -> Result<(), Stop> {
        let info = &params["targetInfo"];
        let tab = Tab {
            target: text(&info["targetId"]).to_owned(),
            session: text(&params["sessionId"]).to_owned(),
            used: false,
        };
        let session = Some(tab.session.as_str());
        if info["type"] != "page" {
            // A frame of another site copies, prints and takes files as its
            // page. Workers and the like: they run, their requests are
            // stopped like the others.
            if info["type"] == "iframe" {
                shared.command(session, "Page.enable", json!({})).await?;
                self.hook(shared, session).await?;
                let script = json!({ "source": files::HOOKS });
                shared
                    .command(session, "Page.addScriptToEvaluateOnNewDocument", script)
                    .await?;
            }
            shared
                .command(session, "Runtime.runIfWaitingForDebugger", json!({}))
                .await?;
            return Ok(());
        }
        let previous = {
            let mut state = shared.state();
            let previous = state.tabs.last().cloned();
            let full = state.tabs.len() >= MAX_TABS;
            if !full {
                state.tabs.push(tab.clone());
            }
            previous
                .filter(|_| !full)
                .or_else(|| full.then(|| tab.clone()))
        };
        match previous {
            Some(refused) if refused == tab => {
                let close = json!({ "targetId": tab.target });
                shared.command(None, "Target.closeTarget", close).await?;
                return Ok(());
            }
            Some(previous) => {
                shared
                    .command(Some(&previous.session), "Page.stopScreencast", json!({}))
                    .await?;
            }
            None => {}
        }
        shared.command(session, "Page.enable", json!({})).await?;
        self.hook(shared, session).await?;
        for source in [PAGE_STYLE, files::HOOKS, NO_SOCKET] {
            if source == NO_SOCKET && !self.read_only {
                continue;
            }
            let script = json!({ "source": source });
            let mut commands = shared.commands.lock().await;
            let id = commands
                .send(session, "Page.addScriptToEvaluateOnNewDocument", script)
                .await?;
            shared.state().waiting.insert(id, Waiting::Scripts);
        }
        shared.show(&tab).await?;
        // Last: a window that a page opens never runs before all of this.
        shared
            .command(session, "Runtime.runIfWaitingForDebugger", json!({}))
            .await?;
        Ok(())
    }

    /// What tells the bridge of the copies, the prints and the choices of
    /// files of a page.
    async fn hook<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &self,
        shared: &Shared<W, C>,
        session: Option<&str>,
    ) -> io::Result<()> {
        for (method, params) in [
            ("Runtime.enable", json!({})),
            ("Runtime.addBinding", json!({ "name": files::TELL })),
            (
                "Page.setInterceptFileChooserDialog",
                json!({ "enabled": true }),
            ),
            (
                "Target.setAutoAttach",
                json!({
                    "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true,
                    "filter": [{ "type": "iframe" }],
                }),
            ),
        ] {
            shared.command(session, method, params).await?;
        }
        Ok(())
    }

    async fn image<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
        session: Option<&str>,
        params: &Value,
    ) -> Result<(), Stop> {
        let displayed = shared
            .displayed()
            .is_some_and(|tab| Some(&*tab.session) == session);
        let (data, width, height) = image(text(&params["data"]), SIDE.1, SIDE.1)
            .ok_or_else(|| Stop::Browser("image invalide".into()))?;
        // The window is first drawn before it has its size.
        let ready = self.images > 0 || (width, height) == shared.state().size;
        if displayed && ready {
            shared.room().await;
            let mut out = shared.out.lock().await;
            if self.shown.replace((width, height)) != Some((width, height)) {
                let size = Payload::DisplaySize(Size {
                    width,
                    height,
                    scale_percent: 100,
                });
                out.write(&size).await.map_err(|_| Stop::Portal)?;
            }
            let update = Payload::DisplayUpdate {
                codec: Codec::Jpeg,
                rect: Rect {
                    x: 0,
                    y: 0,
                    width,
                    height,
                },
                data: Opaque::new(&data),
            };
            out.write(&update).await.map_err(|_| Stop::Portal)?;
            drop(out);
            self.images += 1;
            if let Some(recording) = &shared.recording {
                recording.image(data, (width, height));
            }
        }
        let seen = json!({ "sessionId": params["sessionId"] });
        shared
            .command(session, "Page.screencastFrameAck", seen)
            .await?;
        Ok(())
    }

    async fn answer<W: AsyncWrite + Unpin, C: AsyncWrite + Unpin>(
        &mut self,
        shared: &Shared<W, C>,
        id: u64,
        mut result: Value,
    ) -> Result<bool, Stop> {
        let (waiting, more) = {
            let mut state = shared.state();
            let waiting = state.waiting.remove(&id);
            let more = state
                .waiting
                .values()
                .any(|w| matches!(w, Waiting::Scripts));
            (waiting, more)
        };
        match waiting {
            Some(Waiting::Scripts) => {
                if result.is_null() {
                    return Err(Stop::Browser("préparation des pages refusée".into()));
                }
                if !more && let Some(url) = self.start.take() {
                    shared
                        .to_page("Page.navigate", json!({ "url": url }))
                        .await?;
                }
            }
            Some(Waiting::History(step)) => {
                let entry = result["currentIndex"]
                    .as_i64()
                    .and_then(|at| usize::try_from(at + step).ok())
                    .map(|at| &result["entries"][at])
                    // The empty page before the first one is not part of the
                    // history of the person.
                    .filter(|entry| entry["url"] != "about:blank")
                    .and_then(|entry| entry["id"].as_i64());
                if let Some(entry) = entry {
                    let to = json!({ "entryId": entry });
                    shared.to_page("Page.navigateToHistoryEntry", to).await?;
                }
            }
            // Nobody waits any more after a delay.
            Some(Waiting::Call(asked)) => drop(asked.send(result.take())),
            None => {}
        }
        Ok(true)
    }
}
