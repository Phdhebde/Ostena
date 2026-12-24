//! A browser session kept across the connections (ADR-0041, section 9).
//!
//! The driver of a session speaks to a channel in memory. This layer joins
//! it to the browser stream of the tunnel, and holds the session when that
//! stream is lost (the core gone, or the browser cut without a word): the
//! target stays open, for at most the grace. The core that is active then
//! checks the browser again and attaches a new stream
//! ([`crate::browser::Opening::Attach`]).
//!
//! - Towards the browser, the frames are kept until it acknowledges them:
//!   [`WINDOW`], then what the shared reserve gives, up to [`MOST`]. Beyond,
//!   the driver waits, and the target with it.
//! - From the browser, a strict sequence that goes on over the new stream:
//!   an input reaches the driver once. The browser keeps at most
//!   [`resume::BROWSER_WINDOW`] unacknowledged, for which there is room.
//! - The keys and buttons held down are released when the stream is lost:
//!   a target must not repeat a key nobody holds.
//! - `Ack`, `Ping` and `Resume` stop here: the driver sees the frames it
//!   would see on a single stream, numbered from 0.
//!
//! A stream the other side **finishes** ends the session, as before: the
//! user left, or the core refuses it. Only a stream reset or lost holds it.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ostena_frame::payload::{KeyInput, PointerInput};
use ostena_frame::resume::{self, Acks, Window};
use ostena_frame::{
    Direction, Flags, FrameError, FrameType, HEADER_LEN, Header, Payload, decode_message, encode,
};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

use crate::ids::Uuid;
use crate::recording::Reserve;
use crate::transport::{self, ChannelRecv, ChannelSend, LocalRecv, LocalSend};
use crate::tunnel::Channel;

/// Kept for the browser without asking the reserve, per session.
pub const WINDOW: usize = 256 * 1024;

/// Kept for the browser at most, per session.
pub const MOST: usize = 2 * 1024 * 1024;

/// What the browser sessions of an agent share beyond [`WINDOW`].
pub const RESERVE: usize = 32 * 1024 * 1024;

/// Reset code of a browser stream that may be resumed (core to agent).
pub const DETACHED: u32 = 2;

/// What the reserve gives at once.
const STEP: usize = 64 * 1024;

/// Waiting to be written while a stream is there: a keystroke echoed must
/// not queue behind the whole window.
const UNSENT: usize = 64 * 1024;

/// Bytes written at once.
const BATCH: usize = 32 * 1024;

/// An `Ack` leaves this long after the first frame it covers, at most.
const ACK_DELAY: Duration = Duration::from_millis(200);

/// How long a new stream may take to say where it resumes, and a stream
/// whose writing failed to say how it ended.
const SETTLE: Duration = Duration::from_secs(5);

/// Keys followed; more pressed at once are not released.
const KEYS: usize = 32;

/// The browser sessions of an agent that a new stream can join.
#[derive(Debug)]
pub struct Holds {
    sessions: Mutex<HashMap<Uuid, mpsc::Sender<Channel>>>,
    reserve: Arc<Reserve>,
}

impl Default for Holds {
    fn default() -> Self {
        Self {
            sessions: Mutex::default(),
            reserve: Arc::new(Reserve::new(RESERVE)),
        }
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Holds {
    /// Holds `session`, whose browser stream is `channel`, for `grace` after
    /// each loss: the channel of its driver.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    pub fn hold(self: &Arc<Self>, session: Uuid, channel: Channel, grace: Duration) -> Held {
        let (attach, attached) = mpsc::channel(1);
        locked(&self.sessions).insert(session, attach);
        let (to_browser, from_driver) = transport::local();
        let (to_driver, from_browser) = transport::local();
        let expired = Arc::new(AtomicBool::new(false));
        let shared = Shared::new(self.reserve.clone());
        tokio::spawn(run(
            Run {
                session,
                grace,
                expired: expired.clone(),
            },
            channel,
            attached,
            from_driver,
            to_driver,
            shared,
        ));
        Held {
            channel: Some(Channel::local(to_browser, from_browser)),
            session,
            holds: self.clone(),
            expired,
        }
    }

    /// Registers `session`, whose driver takes the new streams itself: the
    /// lifeline of a web application, which carries no frame.
    pub fn register(self: &Arc<Self>, session: Uuid) -> Attachments {
        let (attach, attached) = mpsc::channel(1);
        locked(&self.sessions).insert(session, attach);
        Attachments {
            attached,
            session,
            holds: self.clone(),
        }
    }

    /// Whether `session` can take a new stream.
    pub fn holds(&self, session: Uuid) -> bool {
        locked(&self.sessions)
            .get(&session)
            .is_some_and(|s| !s.is_closed())
    }

    /// Hands `channel` to `session`, in place of the stream it has or lost.
    /// `false`: the session is over.
    pub async fn attach(&self, session: Uuid, channel: Channel) -> bool {
        let Some(sender) = locked(&self.sessions).get(&session).cloned() else {
            return false;
        };
        sender.send(channel).await.is_ok()
    }

    /// Sessions held.
    pub fn len(&self) -> usize {
        locked(&self.sessions).len()
    }

    /// Whether no session is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The new streams of a session registered; dropping it forgets the session.
#[derive(Debug)]
pub struct Attachments {
    attached: mpsc::Receiver<Channel>,
    session: Uuid,
    holds: Arc<Holds>,
}

impl Attachments {
    /// The next one, in place of the stream the session has or lost.
    pub async fn next(&mut self) -> Channel {
        match self.attached.recv().await {
            Some(channel) => channel,
            // Never: its sender lives as long as this registration.
            None => std::future::pending().await,
        }
    }
}

impl Drop for Attachments {
    fn drop(&mut self) {
        locked(&self.holds.sessions).remove(&self.session);
    }
}

/// A session held, for its driver; dropping it forgets the session.
#[derive(Debug)]
pub struct Held {
    channel: Option<Channel>,
    session: Uuid,
    holds: Arc<Holds>,
    expired: Arc<AtomicBool>,
}

impl Held {
    /// The channel of the driver, once.
    pub fn take(&mut self) -> Option<Channel> {
        self.channel.take()
    }

    /// Whether the session ended because no browser came back in time.
    pub fn expired(&self) -> bool {
        self.expired.load(Ordering::SeqCst)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        locked(&self.holds.sessions).remove(&self.session);
    }
}

/// An input waiting for the driver.
struct Input {
    /// Its number on the stream of the browser.
    number: u64,
    frame: Vec<u8>,
}

/// What the browser holds down.
#[derive(Default)]
struct Pressed {
    keys: Vec<KeyInput>,
    pointer: Option<PointerInput>,
}

impl Pressed {
    fn follow(&mut self, payload: &Payload<'_>) {
        match payload {
            Payload::Key(key) => {
                self.keys
                    .retain(|k| (k.code, k.kind) != (key.code, key.kind));
                if key.pressed && self.keys.len() < KEYS {
                    self.keys.push(*key);
                }
            }
            Payload::Pointer(p) => self.pointer = (p.buttons != 0).then_some(*p),
            _ => {}
        }
    }

    /// The frames that release everything.
    fn release(&mut self, version: u8) -> Vec<Vec<u8>> {
        let keys = self.keys.drain(..).map(|key| {
            Payload::Key(KeyInput {
                pressed: false,
                modifiers: 0,
                ..key
            })
        });
        let pointer = self.pointer.take().map(|p| {
            Payload::Pointer(PointerInput {
                buttons: 0,
                wheel_x: 0,
                wheel_y: 0,
                ..p
            })
        });
        keys.chain(pointer)
            .filter_map(|payload| frame(&payload, Direction::ToGateway, version).ok())
            .collect()
    }
}

fn frame(payload: &Payload<'_>, direction: Direction, version: u8) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::with_capacity(HEADER_LEN + 9);
    encode(payload, direction, version, 0, Flags::NONE, 0, &mut out)?;
    Ok(out)
}

#[derive(Default)]
struct State {
    /// The negotiated version, 0 before the `HelloAck`.
    version: u8,
    /// Towards the browser.
    window: Window,
    /// Taken from the reserve.
    grown: usize,
    /// A stream is there.
    attached: bool,
    /// The driver finished its half.
    done: bool,
    /// Number expected next from the browser.
    next_in: u64,
    /// Number of the next frame given to the driver.
    driver_in: u64,
    inputs: VecDeque<Input>,
    input_bytes: usize,
    /// The browser finished its half.
    ended: bool,
    acks: Acks,
    /// When the pending `Ack` leaves.
    ack_at: Option<Instant>,
    pressed: Pressed,
}

impl State {
    /// The last number received and handed over: what is acknowledged.
    fn consumed(&self) -> Option<u64> {
        self.inputs
            .front()
            .map_or(self.next_in, |i| i.number)
            .checked_sub(1)
    }

    fn count(&mut self, frame_type: FrameType, len: usize) {
        if self.acks.received(frame_type, len) {
            self.ack_at = Some(Instant::now());
        } else if self.acks.pending() {
            self.ack_at
                .get_or_insert_with(|| Instant::now() + ACK_DELAY);
        }
    }

    fn queue(&mut self, number: u64, mut frame: Vec<u8>) {
        resume::renumber(&mut frame, self.driver_in);
        self.driver_in += 1;
        self.input_bytes += frame.len();
        self.inputs.push_back(Input { number, frame });
    }

    /// Queues the `Ack` due, if any.
    fn acknowledge(&mut self) {
        if self.version == 0 || self.ack_at.is_none_or(|at| at > Instant::now()) {
            return;
        }
        self.ack_at = None;
        self.acks.sent();
        if let Some(sequence) = self.consumed()
            && let Ok(ack) = frame(
                &Payload::Ack { sequence },
                Direction::ToBrowser,
                self.version,
            )
        {
            self.window.push(ack);
        }
    }
}

struct Shared {
    state: Mutex<State>,
    reserve: Arc<Reserve>,
    /// Something to write, or an `Ack` to time.
    outgoing: Notify,
    /// Room for the driver.
    room: Notify,
    /// An input for the driver.
    incoming: Notify,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.reserve.give(locked(&self.state).grown);
    }
}

impl Shared {
    fn new(reserve: Arc<Reserve>) -> Self {
        Self {
            state: Mutex::default(),
            reserve,
            outgoing: Notify::new(),
            room: Notify::new(),
            incoming: Notify::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        locked(&self.state)
    }

    /// Gives back to the reserve what the browser caught up with.
    fn shrink(&self, state: &mut State) {
        if state.grown > 0 && state.window.bytes() <= WINDOW / 2 {
            self.reserve.give(std::mem::take(&mut state.grown));
        }
        self.room.notify_one();
    }

    /// One frame of the driver kept for the browser, once there is room.
    async fn keep(&self, header: &Header, bytes: Vec<u8>) {
        loop {
            {
                let mut state = self.state();
                let kept = state.window.bytes() + bytes.len();
                let paced = state.attached && state.window.unsent() > UNSENT;
                if !paced
                    && kept > WINDOW + state.grown
                    && WINDOW + state.grown + STEP <= MOST
                    && self.reserve.take(STEP)
                {
                    state.grown += STEP;
                }
                if !paced && kept <= WINDOW + state.grown {
                    if header.frame_type == FrameType::HelloAck
                        && let Ok(decoded) = decode_message(&bytes, Direction::ToBrowser)
                        && let Payload::HelloAck { version, .. } = decoded.payload
                    {
                        state.version = version;
                        // The first `Ack` follows the `HelloAck`: it tells
                        // the browser that this session can be resumed.
                        state.ack_at = Some(Instant::now());
                    }
                    state.window.push(bytes);
                    if header.frame_type == FrameType::HelloAck {
                        state.acknowledge();
                    }
                    drop(state);
                    self.outgoing.notify_one();
                    return;
                }
            }
            self.room.notified().await;
        }
    }
}

/// Frames cut from a stream by their header.
struct Frames {
    recv: ChannelRecv,
    direction: Direction,
    pending: Vec<u8>,
    buf: Vec<u8>,
}

/// Why a stream gives no more frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// Finished by the other side.
    Finished,
    /// Reset or lost.
    Lost,
    /// Not frames.
    Invalid,
}

impl Frames {
    fn new(recv: ChannelRecv, direction: Direction) -> Self {
        Self {
            recv,
            direction,
            pending: Vec::new(),
            buf: vec![0; 16 * 1024],
        }
    }

    async fn next(&mut self) -> Result<(Header, Vec<u8>), End> {
        loop {
            if self.pending.len() >= HEADER_LEN {
                let header =
                    Header::parse(&self.pending, self.direction).map_err(|_| End::Invalid)?;
                let end = HEADER_LEN + usize::from(header.length);
                if self.pending.len() >= end {
                    let rest = self.pending.split_off(end);
                    return Ok((header, std::mem::replace(&mut self.pending, rest)));
                }
            }
            match self.recv.read(&mut self.buf).await {
                Ok(Some(n)) => self.pending.extend_from_slice(&self.buf[..n]),
                Ok(None) if self.pending.is_empty() => return Err(End::Finished),
                Ok(None) => return Err(End::Invalid),
                Err(_) => return Err(End::Lost),
            }
        }
    }
}

/// How the time of one stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// The session is over.
    Over,
    /// The stream is lost: another one may come.
    Lost,
}

struct Run {
    session: Uuid,
    grace: Duration,
    expired: Arc<AtomicBool>,
}

async fn run(
    run: Run,
    channel: Channel,
    mut attached: mpsc::Receiver<Channel>,
    from_driver: LocalRecv,
    to_driver: LocalSend,
    shared: Shared,
) {
    let collecting = collect(from_driver, &shared);
    let delivering = deliver(to_driver, &shared);
    let streaming = streams(&run, channel, &mut attached, &shared);
    // The streams decide of the end: what the driver wrote last is sent
    // before, and dropping its ends tells it that the browser is gone.
    let work = async { tokio::join!(collecting, delivering) };
    tokio::select! {
        () = streaming => {}
        () = async { work.await; std::future::pending().await } => {}
    }
}

/// One stream after the other, until the session is over.
async fn streams(
    run: &Run,
    mut channel: Channel,
    attached: &mut mpsc::Receiver<Channel>,
    shared: &Shared,
) {
    let mut resumed = false;
    loop {
        let next = {
            let serving = serve(channel, shared, resumed);
            tokio::pin!(serving);
            tokio::select! {
                verdict = &mut serving => match verdict {
                    Verdict::Over => return,
                    Verdict::Lost => None,
                },
                // The browser came back before the loss was seen here.
                Some(next) = attached.recv() => Some(next),
            }
        };
        {
            let mut state = shared.state();
            state.attached = false;
            let version = state.version;
            let number = state.next_in;
            for release in state.pressed.release(version) {
                state.queue(number, release);
            }
            // Nothing left to say, and nobody to hear it; or a browser that
            // had not negotiated yet, which cannot come back.
            if (state.done && state.window.unsent() == 0) || version == 0 {
                return;
            }
        }
        shared.incoming.notify_one();
        shared.room.notify_one();
        channel = if let Some(next) = next {
            next
        } else {
            tracing::warn!(
                event = "agent.browser_detached",
                session = %run.session,
                grace_secs = run.grace.as_secs(),
                "flux du navigateur perdu, session gardée"
            );
            let Ok(next) = tokio::time::timeout(run.grace, attached.recv()).await else {
                run.expired.store(true, Ordering::SeqCst);
                tracing::warn!(
                    event = "agent.browser_lost",
                    session = %run.session,
                    "navigateur non revenu dans la grâce"
                );
                return;
            };
            // The driver ended meanwhile.
            let Some(next) = next else { return };
            next
        };
        resumed = true;
        tracing::info!(event = "agent.browser_resumed", session = %run.session);
    }
}

/// Serves one stream until it ends or the session is over.
async fn serve(channel: Channel, shared: &Shared, resumed: bool) -> Verdict {
    let Channel { mut send, recv, .. } = channel;
    let mut frames = Frames::new(recv, Direction::ToGateway);
    if resumed {
        match tokio::time::timeout(SETTLE, joined(&mut send, &mut frames, shared)).await {
            Ok(Ok(())) => {}
            Ok(Err(verdict)) => return verdict,
            Err(_) => return Verdict::Lost,
        }
    }
    shared.state().attached = true;
    let reading = read(&mut frames, shared);
    let writing = write(&mut send, shared);
    tokio::pin!(reading, writing);
    let mut finished = false;
    loop {
        tokio::select! {
            end = &mut reading, if !finished => match end {
                // The driver ends in its own way, and may still write.
                End::Finished => finished = true,
                End::Lost => return Verdict::Lost,
                End::Invalid => {
                    tracing::warn!(
                        event = "agent.browser_invalid",
                        "trame du navigateur refusée"
                    );
                    return Verdict::Over;
                }
            },
            written = &mut writing => {
                if written || finished {
                    return Verdict::Over;
                }
                // The end of the other half tells a finished session from
                // a lost one.
                return match tokio::time::timeout(SETTLE, &mut reading).await {
                    Ok(End::Finished | End::Invalid) => Verdict::Over,
                    Ok(End::Lost) | Err(_) => Verdict::Lost,
                };
            }
        }
    }
}

/// The `Resume` of both ends, on a stream that takes a session over.
async fn joined(
    send: &mut ChannelSend,
    frames: &mut Frames,
    shared: &Shared,
) -> Result<(), Verdict> {
    let (version, highest) = {
        let state = shared.state();
        (state.version, state.next_in.saturating_sub(1))
    };
    let resume =
        resume::resume_frame(Direction::ToBrowser, version, highest).map_err(|_| Verdict::Over)?;
    send.write_all(&resume).await.map_err(|_| Verdict::Lost)?;
    let (_, first) = frames.next().await.map_err(|end| match end {
        End::Lost => Verdict::Lost,
        End::Finished | End::Invalid => Verdict::Over,
    })?;
    let highest = match resume::read_resume(&first, Direction::ToGateway) {
        Ok((v, highest)) if v == version => highest,
        _ => return Err(Verdict::Over),
    };
    let mut state = shared.state();
    state.window.resume(highest).map_err(|_| Verdict::Over)?;
    shared.shrink(&mut state);
    Ok(())
}

/// Browser → driver: checks the sequence, keeps what is for this layer.
async fn read(frames: &mut Frames, shared: &Shared) -> End {
    loop {
        let (header, bytes) = match frames.next().await {
            Ok(next) => next,
            Err(end) => {
                if end == End::Finished {
                    shared.state().ended = true;
                    shared.incoming.notify_one();
                }
                return end;
            }
        };
        let Ok(frame) = decode_message(&bytes, Direction::ToGateway) else {
            return End::Invalid;
        };
        let mut state = shared.state();
        if header.sequence != state.next_in {
            return End::Invalid;
        }
        state.next_in += 1;
        match frame.payload {
            Payload::Resume { .. } => return End::Invalid,
            Payload::Ack { sequence } => {
                if state.window.acknowledge(sequence).is_err() {
                    return End::Invalid;
                }
                shared.shrink(&mut state);
                state.count(header.frame_type, bytes.len());
            }
            Payload::Ping { token } if state.version != 0 => {
                // A browser that asks and never reads.
                if state.window.bytes() > MOST {
                    return End::Invalid;
                }
                let version = state.version;
                if let Ok(pong) =
                    self::frame(&Payload::Pong { token }, Direction::ToBrowser, version)
                {
                    state.window.push(pong);
                }
                state.count(header.frame_type, bytes.len());
            }
            payload => {
                state.pressed.follow(&payload);
                let number = header.sequence;
                state.queue(number, bytes);
                // The browser holds back before this.
                if state.input_bytes > 2 * resume::BROWSER_WINDOW {
                    return End::Invalid;
                }
                shared.incoming.notify_one();
            }
        }
        drop(state);
        shared.outgoing.notify_one();
    }
}

/// Window → browser. `true` once the driver is done and all of it is
/// written; `false` if the stream does not take it.
async fn write(send: &mut ChannelSend, shared: &Shared) -> bool {
    let mut batch = Vec::with_capacity(BATCH);
    loop {
        batch.clear();
        let (done, ack_at) = {
            let mut state = shared.state();
            state.acknowledge();
            while batch.len() < BATCH {
                let Some(frame) = state.window.pop() else {
                    break;
                };
                batch.extend_from_slice(frame);
            }
            (state.done, state.ack_at)
        };
        if !batch.is_empty() {
            shared.room.notify_one();
            if send.write_all(&batch).await.is_err() {
                return false;
            }
            continue;
        }
        if done {
            let _ = send.finish();
            return true;
        }
        let ack = async {
            match ack_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = shared.outgoing.notified() => {}
            () = ack => {}
        }
    }
}

/// Driver → window.
async fn collect(recv: LocalRecv, shared: &Shared) {
    let mut frames = Frames::new(ChannelRecv::Local(recv), Direction::ToBrowser);
    while let Ok((header, bytes)) = frames.next().await {
        shared.keep(&header, bytes).await;
    }
    shared.state().done = true;
    shared.outgoing.notify_one();
}

/// Inputs → driver, then the end of the browser.
async fn deliver(mut send: LocalSend, shared: &Shared) {
    let mut open = true;
    loop {
        let (next, ended) = {
            let mut state = shared.state();
            let next = state.inputs.pop_front();
            if let Some(input) = &next {
                state.input_bytes -= input.frame.len();
                // Once out of the queue, it counts as handed over.
                let kind = FrameType::from_code(input.frame[1]).unwrap_or(FrameType::Ping);
                state.count(kind, input.frame.len());
            }
            (next, state.ended)
        };
        match next {
            Some(input) => {
                shared.outgoing.notify_one();
                // A driver that reads no more misses nothing.
                open = open && send.send(input.frame).await.is_ok();
            }
            None if ended => return,
            None => shared.incoming.notified().await,
        }
    }
}
