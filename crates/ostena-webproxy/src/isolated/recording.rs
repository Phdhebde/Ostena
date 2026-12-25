//! The recording of a session of the isolated browser (ADR-0013): what the
//! person saw and the requests of the application, in one Matroska stream
//! ([`ostena_recorder::graphics`], web profile) that the agent sends to the
//! core as it comes.
//!
//! - **Images**: the JPEG that the browser made, as it is: the agent never
//!   decodes what a hostile page drew. One every [`INTERVAL`] at most, and
//!   less often when they are large ([`RATE`]), so that the longest session
//!   fits in the largest recording. An image that comes too early waits, and
//!   the last one is always recorded: what stays on the screen is.
//! - **Requests**: a line of the journal of the web applications
//!   (`web-jsonl-v1`) for each one, relayed or refused, at once.
//! - **Fail closed**: past [`BUDGET`] bytes that the core did not take, or
//!   once the [`Feed`] is gone, the recording is lost and the session ends
//!   ([`Recording::lost`]). Before that, above [`FREEZE`], the session
//!   freezes until the core took enough ([`Recording::room`]): nothing is
//!   shown that is not kept.
//! - **No input** is recorded.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ostena_recorder::EndReason;
use ostena_recorder::graphics::{GraphicsWriter, Header, MAX_MESSAGE, Profile};
use ostena_session::Backlog;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use crate::journal::{Journal, WebEvent};

/// Shortest time between two images.
pub const INTERVAL: Duration = Duration::from_millis(500);
/// Bytes of images in a second, for a page that never stops moving: under
/// 4 GiB in 8 h 10 min (`ostena_recorder::graphics::Limits`).
pub const RATE: u32 = 128 * 1024;
/// Bytes that wait for the core at most: past it, the session is cut.
pub const BUDGET: usize = 16 * 1024 * 1024;
/// Bytes that wait for the core above which the session freezes.
pub const FREEZE: usize = 1024 * 1024;

struct Inner {
    writer: GraphicsWriter,
    /// The last image, when it came too early.
    waiting: Option<(Vec<u8>, (u16, u16))>,
    /// When the next image may be recorded.
    next: Instant,
    queue: Option<mpsc::UnboundedSender<Vec<u8>>>,
    images: u64,
    bytes: u64,
}

/// The recording of one session.
pub struct Recording {
    origin: Instant,
    inner: Mutex<Inner>,
    queued: Arc<Backlog>,
    lost: watch::Sender<bool>,
}

impl std::fmt::Debug for Recording {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recording").finish_non_exhaustive()
    }
}

/// Moves what is recorded to the pump of the tunnel.
#[derive(Debug)]
pub struct Feed {
    queue: mpsc::UnboundedReceiver<Vec<u8>>,
    queued: Arc<Backlog>,
}

impl Feed {
    /// Forwards each piece to `to`, until the end or until the pump is gone.
    pub async fn forward(mut self, to: mpsc::Sender<Vec<u8>>) {
        while let Some(piece) = self.queue.recv().await {
            let len = piece.len();
            if to.send(piece).await.is_err() {
                return;
            }
            self.queued.sub(len);
        }
    }
}

impl Recording {
    /// Starts the recording of `session`, at `started_ms` (Unix
    /// milliseconds), whose window has this size.
    pub fn start(session: [u8; 16], started_ms: u64, (width, height): (u16, u16)) -> (Self, Feed) {
        let (queue, pieces) = mpsc::unbounded_channel();
        let queued = Arc::new(Backlog::new(FREEZE));
        let mut header = Vec::new();
        let writer = GraphicsWriter::new(
            &Header {
                profile: Profile::Web,
                session,
                started_ms,
                width,
                height,
            },
            &mut header,
        );
        let (lost, _) = watch::channel(false);
        let recording = Self {
            origin: Instant::now(),
            inner: Mutex::new(Inner {
                writer,
                waiting: None,
                next: Instant::now(),
                queue: Some(queue),
                images: 0,
                bytes: 0,
            }),
            queued: Arc::clone(&queued),
            lost,
        };
        recording.push(&mut recording.lock(), header, true);
        (
            recording,
            Feed {
                queue: pieces,
                queued,
            },
        )
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn push(&self, inner: &mut Inner, piece: Vec<u8>, within_budget: bool) {
        let Some(queue) = &inner.queue else {
            return;
        };
        let len = piece.len();
        let queued = self.queued.add(len);
        if (within_budget && queued > BUDGET) || queue.send(piece).is_err() {
            self.queued.sub(len);
            // Without its end, the core knows that it is incomplete.
            inner.queue = None;
            tracing::warn!(
                event = "web.recording_lost",
                queued,
                "enregistrement du navigateur isolé non pris par le core : session coupée"
            );
            self.lost.send_replace(true);
            return;
        }
        inner.bytes += len as u64;
    }

    fn write_image(&self, inner: &mut Inner, jpeg: &[u8], size: (u16, u16), within_budget: bool) {
        let mut out = Vec::with_capacity(jpeg.len() + 64);
        inner.writer.image(self.now_ms(), size, jpeg, &mut out);
        let len = u32::try_from(jpeg.len()).unwrap_or(u32::MAX);
        let cost = Duration::from_secs(1).saturating_mul(len) / RATE;
        inner.next = Instant::now() + cost.max(INTERVAL);
        inner.images += 1;
        self.push(inner, out, within_budget);
    }

    /// An image that the person sees, a JPEG of this size.
    pub fn image(&self, jpeg: Vec<u8>, size: (u16, u16)) {
        if jpeg.len() > MAX_MESSAGE {
            // Four times what the largest window makes.
            tracing::warn!(event = "web.recording_lost", "image trop grande");
            self.lock().queue = None;
            self.lost.send_replace(true);
            return;
        }
        let mut inner = self.lock();
        if Instant::now() < inner.next {
            inner.waiting = Some((jpeg, size));
        } else {
            inner.waiting = None;
            self.write_image(&mut inner, &jpeg, size, true);
        }
    }

    /// Records the images that wait, each at its time; never ends.
    pub async fn catch_up(&self) -> std::convert::Infallible {
        loop {
            tokio::time::sleep(INTERVAL / 4).await;
            let mut inner = self.lock();
            if Instant::now() >= inner.next
                && let Some((jpeg, size)) = inner.waiting.take()
            {
                self.write_image(&mut inner, &jpeg, size, true);
            }
        }
    }

    /// Waits while the session is frozen ([`FREEZE`]).
    pub async fn room(&self) {
        self.queued.room().await;
    }

    /// Resolves once the recording is lost.
    pub async fn lost(&self) {
        let mut lost = self.lost.subscribe();
        let _ = lost.wait_for(|lost| *lost).await;
    }

    /// The end, after the image that waits; nothing is recorded after it.
    /// Gives the number of images and of bytes.
    pub fn finish(&self, reason: EndReason) -> (u64, u64) {
        let mut inner = self.lock();
        if let Some((jpeg, size)) = inner.waiting.take() {
            self.write_image(&mut inner, &jpeg, size, false);
        }
        let mut out = Vec::new();
        inner.writer.end(self.now_ms(), reason, &mut out);
        self.push(&mut inner, out, false);
        inner.queue = None;
        (inner.images, inner.bytes)
    }
}

impl Journal for Recording {
    fn record(&self, event: &WebEvent) {
        let line = event.to_json_line();
        let mut inner = self.lock();
        let mut out = Vec::with_capacity(line.len() + 32);
        inner
            .writer
            .request(self.now_ms(), line.as_bytes(), &mut out);
        self.push(&mut inner, out, true);
    }
}

#[cfg(test)]
mod tests {
    use ostena_recorder::graphics::{Content, GraphicsReader, Limits, Message};

    use super::*;
    use crate::journal::Kind;

    const SESSION: [u8; 16] = [0x11; 16];
    const NAME: &str = "11111111-1111-1111-1111-111111111111";

    /// A JPEG up to its frame header, `len` bytes in all.
    fn jpeg(width: u16, height: u16, len: usize) -> Vec<u8> {
        let mut out = vec![0xff, 0xd8, 0xff, 0xc0, 0, 11, 8];
        out.extend(height.to_be_bytes());
        out.extend(width.to_be_bytes());
        out.extend([1, 1, 0x11, 0]);
        out.resize(len.max(out.len()), 0);
        out
    }

    fn request(path: &str) -> WebEvent {
        WebEvent {
            ts_ms: 1,
            session: NAME.into(),
            kind: Kind::Request,
            origin: "https://app.lan.example".into(),
            method: "GET".into(),
            path: path.into(),
            status: 200,
            bytes_in: 0,
            bytes_out: 0,
            duration_ms: 3,
            code: None,
            scope_code: None,
            sha256: None,
        }
    }

    /// Reads what `feed` holds as the core does.
    fn read(mut feed: Feed) -> Vec<Content> {
        let mut reader = GraphicsReader::new(Limits::default());
        while let Ok(piece) = feed.queue.try_recv() {
            reader.feed(&piece);
        }
        let mut all = Vec::new();
        while let Some(unit) = reader.next_unit().unwrap() {
            all.push(unit.content);
        }
        reader.finish().unwrap();
        all
    }

    fn times(all: &[Content]) -> Vec<(u64, usize)> {
        all.iter()
            .filter_map(|content| match content {
                Content::Message {
                    time_ms,
                    message: Message::Image { jpeg, .. },
                    ..
                } => Some((*time_ms, jpeg.len())),
                _ => None,
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_image_is_always_recorded() {
        let (recording, feed) = Recording::start(SESSION, 1_796_000_000_000, (800, 600));
        let recording = Arc::new(recording);
        let late = tokio::spawn({
            let recording = Arc::clone(&recording);
            async move { recording.catch_up().await }
        });
        recording.record(&request("/"));
        recording.image(jpeg(800, 600, 100), (800, 600));
        // Too early, twice: only the last one waits.
        recording.image(jpeg(800, 600, 101), (800, 600));
        recording.image(jpeg(800, 600, 102), (800, 600));
        tokio::time::sleep(Duration::from_secs(2)).await;
        // A large image pushes the next one back.
        recording.image(jpeg(800, 600, 2 * RATE as usize), (800, 600));
        recording.image(jpeg(640, 480, 103), (640, 480));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(recording.lock().waiting.is_some());
        tokio::time::sleep(Duration::from_secs(2)).await;
        recording.image(jpeg(640, 480, 104), (640, 480));
        recording.image(jpeg(640, 480, 105), (640, 480));
        assert_eq!(recording.finish(EndReason::Closed).0, 6);
        recording.record(&request("/after"));
        late.abort();
        let all = read(feed);
        let images = times(&all);
        assert_eq!(
            images.iter().map(|i| i.1).collect::<Vec<_>>(),
            [100, 102, 2 * RATE as usize, 103, 104, 105]
        );
        assert!((500..1000).contains(&images[1].0), "{images:?}");
        assert!((4000..4300).contains(&images[3].0), "{images:?}");
        assert!(matches!(
            &all[1],
            Content::Message { message: Message::Request(line), .. }
                if String::from_utf8_lossy(line).contains("\"path\":\"/\"")
        ));
    }

    #[tokio::test]
    async fn a_core_that_takes_nothing_ends_the_session() {
        let (recording, feed) = Recording::start(SESSION, 0, (800, 600));
        recording.image(jpeg(800, 600, FREEZE + 1), (800, 600));
        let frozen = tokio::time::timeout(Duration::from_millis(20), recording.room()).await;
        assert!(frozen.is_err());
        for _ in 0..2000 {
            recording.record(&request(&"x".repeat(1000)));
        }
        let waiting = tokio::time::timeout(Duration::from_millis(20), recording.lost()).await;
        assert!(waiting.is_err());
        for _ in 0..14_000 {
            recording.record(&request(&"x".repeat(1000)));
        }
        recording.lost().await;
        drop(feed);

        let (recording, feed) = Recording::start(SESSION, 0, (800, 600));
        drop(feed);
        recording.record(&request("/"));
        recording.lost().await;
    }
}
