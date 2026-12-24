//! The recording of a VNC screen, agent side (ADR-0029, section 10): the
//! screen the agent decoded, encoded by [`ostena_recorder::h264`] at a low
//! frame rate and written as a Matroska stream of the VNC profile
//! (`ostena_recorder::graphics`).
//!
//! - **Pictures**: at the end of an update of the target, when something
//!   changed and the last picture is [`INTERVAL`] old or more; otherwise
//!   the change waits. So that it does not wait for the next change of the
//!   target, [`ScreenRecording::due`] tells the session to ask the target
//!   for one pixel again (a non-incremental update request), whose answer
//!   ends with an update. A change shorter than [`INTERVAL`] between two
//!   pictures may be missed: the recording shows the screen at most
//!   [`INTERVAL`] late, five pictures per second at most.
//! - **Out of the critical path**: the bridge or the relay sends the
//!   update to the viewer first, then the picture is encoded; the writer
//!   only appends to a buffer handed to an unbounded queue counted in
//!   bytes; a [`Feed`] task moves the pieces to the transcript pump of the
//!   tunnel, which keeps them until the core acknowledges them.
//! - **Fail closed**: a picture the recording cannot take (queue over its
//!   budget, [`Feed`] or pump gone) makes [`ScreenRecording::picture`]
//!   return `false`, and the session ends (`RFB-E016`).
//! - **Back-pressure**: above [`FREEZE`] bytes in the queue, the bridge or
//!   the relay reads nothing more from the target and passes no input on
//!   until the pump took enough ([`ScreenRecording::room`]): the image
//!   stops, then goes on. This is what bounds the memory of a session while
//!   the core is slow, or gone within the grace.
//! - **No input** is recorded.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

pub use ostena_recorder::EndReason;
use ostena_recorder::graphics::{GraphicsWriter, Header, MAX_MESSAGE, Profile};
use ostena_recorder::h264::Encoder;
use ostena_session::Backlog;
use tokio::sync::mpsc;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::RfbError;
use crate::framebuffer::{Framebuffer, Rect};
use crate::session::Session;

/// Shortest time between two pictures.
pub const INTERVAL: Duration = Duration::from_millis(200);

/// Bytes the queue holds at most before the pump takes them (default of
/// [`Options::budget`]): past it, the session is cut.
pub const BUDGET: usize = 16 * 1024 * 1024;

/// Bytes in the queue above which the session freezes ([`Backlog`]): the
/// budget above it is for the picture being recorded.
pub const FREEZE: usize = 1024 * 1024;

/// Bytes of one picture at most (within a block of the format).
pub const PICTURE_BUDGET: usize = MAX_MESSAGE - 512 * 1024;

/// Capacity of the picture buffer kept between two pictures.
const KEEP: usize = 64 * 1024;

/// What starts a recording.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// The access session.
    pub session: [u8; 16],
    /// Start, Unix milliseconds.
    pub started_ms: u64,
    /// See [`BUDGET`].
    pub budget: usize,
    /// See [`FREEZE`].
    pub freeze: usize,
}

/// What a recording counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Pictures recorded.
    pub pictures: u64,
    /// Of them, key pictures.
    pub key_pictures: u64,
    /// Macroblocks stored as `I_PCM`.
    pub pcm: u64,
    /// Largest picture, bytes.
    pub largest_picture: u64,
    /// Bytes handed to the queue.
    pub bytes: u64,
    /// Largest number of bytes in the queue at once.
    pub peak_queued: u64,
}

struct Inner {
    options: Options,
    origin: Instant,
    /// Written once the size of the screen is known.
    writer: Option<GraphicsWriter>,
    encoder: Option<Encoder>,
    picture: Vec<u8>,
    pending: Vec<u8>,
    queue: Option<mpsc::UnboundedSender<Vec<u8>>>,
    queued: Arc<Backlog>,
    last_picture: Option<Instant>,
    last_request: Option<Instant>,
    failed: bool,
    counters: Counters,
}

impl Inner {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The header, once, with the size of the screen.
    fn begin(&mut self, width: u16, height: u16) {
        if self.writer.is_none() {
            self.writer = Some(GraphicsWriter::new(
                &Header {
                    profile: Profile::Vnc,
                    session: self.options.session,
                    started_ms: self.options.started_ms,
                    width,
                    height,
                },
                &mut self.pending,
            ));
        }
    }

    /// A new encoder for a screen of this size: its first picture is a key
    /// picture of the whole screen.
    fn screen(&mut self, width: u16, height: u16) {
        self.begin(width, height);
        self.encoder = Encoder::new(width, height, PICTURE_BUDGET).ok();
    }

    /// Hands the buffer to the queue; `false` if it cannot take it.
    fn flush(&mut self, within_budget: bool) -> bool {
        if self.failed {
            return false;
        }
        if self.pending.is_empty() {
            return true;
        }
        let len = self.pending.len();
        let queued = self.queued.add(len);
        if within_budget && queued > self.options.budget {
            self.queued.sub(len);
            tracing::warn!(
                event = "vnc.recording_lost",
                queued,
                "enregistrement en retard sur la session : session coupée"
            );
            self.failed = true;
            return false;
        }
        let piece = std::mem::take(&mut self.pending);
        let sent = self.queue.as_ref().is_some_and(|q| q.send(piece).is_ok());
        if !sent {
            self.queued.sub(len);
            self.failed = true;
            return false;
        }
        self.counters.bytes += len as u64;
        self.counters.peak_queued = self.counters.peak_queued.max(queued as u64);
        true
    }
}

/// The recording of one screen; clones share it.
#[derive(Clone)]
pub struct ScreenRecording {
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for ScreenRecording {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScreenRecording").finish_non_exhaustive()
    }
}

/// Moves the recorded pieces to the transcript pump.
#[derive(Debug)]
pub struct Feed {
    queue: mpsc::UnboundedReceiver<Vec<u8>>,
    queued: Arc<Backlog>,
}

impl Feed {
    /// Forwards every piece to `to` (the pump); `false` if the pump is
    /// gone before the end.
    pub async fn forward(mut self, to: mpsc::Sender<Vec<u8>>) -> bool {
        while let Some(piece) = self.queue.recv().await {
            let len = piece.len();
            if to.send(piece).await.is_err() {
                return false;
            }
            self.queued.sub(len);
        }
        true
    }
}

impl ScreenRecording {
    /// Starts a recording: the handle and the task that feeds the pump.
    /// The header waits for the size of the screen (the first picture, or
    /// [`ScreenRecording::finish`] before any: a recording of a session
    /// that never reached its target has a screen of 0 × 0).
    pub fn start(options: Options) -> (Self, Feed) {
        let (tx, rx) = mpsc::unbounded_channel();
        let queued = Arc::new(Backlog::new(options.freeze));
        let inner = Inner {
            options,
            origin: Instant::now(),
            writer: None,
            encoder: None,
            picture: Vec::new(),
            pending: Vec::new(),
            queue: Some(tx),
            queued: Arc::clone(&queued),
            last_picture: None,
            last_request: None,
            failed: false,
            counters: Counters::default(),
        };
        (
            Self {
                inner: Arc::new(Mutex::new(inner)),
            },
            Feed { queue: rx, queued },
        )
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A rectangle of the screen changed.
    pub fn region(&self, rect: &Rect) {
        if let Some(encoder) = &mut self.lock().encoder {
            encoder.mark(rect.x, rect.y, rect.width, rect.height);
        }
    }

    /// The screen changed size.
    pub fn resized(&self, width: u16, height: u16) {
        self.lock().screen(width, height);
    }

    /// At the end of an update of the target: a picture of `fb` if
    /// something changed and the last picture is old enough. `false`: the
    /// recording is lost, the session must end.
    pub fn picture(&self, fb: &Framebuffer) -> bool {
        let mut inner = self.lock();
        if inner.failed {
            return false;
        }
        if inner.queue.is_none() {
            return true;
        }
        let size = (fb.width(), fb.height());
        let same_size = inner
            .encoder
            .as_ref()
            .is_some_and(|e| (e.width(), e.height()) == size);
        if !same_size {
            inner.screen(size.0, size.1);
        }
        let ready = inner.last_picture.is_none_or(|t| t.elapsed() >= INTERVAL);
        let pending = inner.encoder.as_ref().is_some_and(Encoder::pending);
        if !pending || !ready {
            return true;
        }
        let t = inner.now_ms();
        let Inner {
            encoder,
            picture,
            writer,
            pending,
            counters,
            ..
        } = &mut *inner;
        let (Some(encoder), Some(writer)) = (encoder, writer) else {
            return true;
        };
        picture.clear();
        match encoder.encode(fb.pixels(), picture) {
            Ok(Some(p)) => {
                writer.screen(t, size, picture, pending);
                counters.pictures += 1;
                counters.key_pictures += u64::from(p.key);
                counters.pcm += p.pcm as u64;
                counters.largest_picture = counters.largest_picture.max(picture.len() as u64);
                if picture.capacity() > KEEP {
                    picture.clear();
                    picture.shrink_to(KEEP);
                }
            }
            Ok(None) => return true,
            Err(_) => {
                inner.failed = true;
                return false;
            }
        }
        inner.last_picture = Some(Instant::now());
        inner.flush(true)
    }

    /// Whether the session should ask the target for an update so that a
    /// waiting change is recorded (at most once per [`INTERVAL`]).
    pub fn due(&self) -> bool {
        let mut inner = self.lock();
        let waiting = !inner.failed
            && !inner.queued.full()
            && inner.queue.is_some()
            && inner.encoder.as_ref().is_some_and(Encoder::pending)
            && inner.last_picture.is_none_or(|t| t.elapsed() >= INTERVAL)
            && inner.last_request.is_none_or(|t| t.elapsed() >= INTERVAL);
        if waiting {
            inner.last_request = Some(Instant::now());
        }
        waiting
    }

    /// Waits while the session is frozen ([`FREEZE`]).
    pub async fn room(&self) {
        let queued = Arc::clone(&self.lock().queued);
        queued.room().await;
    }

    /// Whether the recording is lost.
    pub fn failed(&self) -> bool {
        self.lock().failed
    }

    /// The end; nothing is recorded after it.
    pub fn finish(&self, reason: EndReason) {
        let mut inner = self.lock();
        if inner.queue.is_none() {
            return;
        }
        inner.begin(0, 0);
        let t = inner.now_ms();
        let Inner {
            writer, pending, ..
        } = &mut *inner;
        if let Some(writer) = writer {
            writer.end(t, reason, pending);
        }
        inner.flush(false);
        inner.queue = None;
        inner.encoder = None;
        inner.picture = Vec::new();
    }

    /// What was counted.
    pub fn counters(&self) -> Counters {
        self.lock().counters
    }
}

/// Asks the target for one pixel again when a change waits for its
/// picture ([`ScreenRecording::due`]); never ends but on a write error.
pub(crate) async fn ask_for_pictures<T>(
    session: &Session<T>,
    recording: Option<&ScreenRecording>,
) -> RfbError
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Some(recording) = recording else {
        return std::future::pending().await;
    };
    let pixel = Rect {
        x: 0,
        y: 0,
        width: 1,
        height: 1,
    };
    loop {
        tokio::time::sleep(INTERVAL / 2).await;
        if recording.due()
            && let Err(e) = session.request_update(false, &pixel).await
        {
            return e;
        }
    }
}

#[cfg(test)]
mod tests;
