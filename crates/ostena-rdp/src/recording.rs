//! The recording of a browser session, agent side (ADR-0023): a
//! [`GraphicsObserver`] that writes what the agent relays (EGFX PDUs,
//! bitmap updates) as a Matroska stream (`ostena_recorder::graphics`),
//! H.264 stored as the target sent it, without decoding nor transcoding.
//!
//! **Out of the critical path.** The observer only appends to a buffer and
//! hands it, at the end of each frame (or every [`FLUSH`] bytes), to an
//! unbounded queue counted in bytes; a [`Feed`] task moves the pieces to
//! the transcript pump of the tunnel (`ostena_tunnel::recording`), which
//! keeps them until the core acknowledges them, through a reconnection
//! within the grace (ADR-0016).
//!
//! **Back-pressure.** Above [`FREEZE`] bytes in the queue, the session loop
//! reads nothing more from the target and passes no input on
//! ([`GraphicsObserver::backlog`]) until the pump took enough: the image
//! stops, then goes on. This is what bounds the memory of a session while
//! the core is slow, or gone within the grace.
//!
//! **Fail closed.** A PDU the recording cannot take (queue over its
//! budget, [`Feed`] or pump gone) is refused: [`GraphicsObserver::pdu`]
//! returns `false` and the session ends (`RDP-E020`); nothing is shown
//! that the recording did not take.
//!
//! **No input** is seen nor recorded: the observer is on the graphics path
//! only.

use std::sync::{Arc, Mutex};
use std::time::Instant;

pub use ostena_recorder::EndReason;
use ostena_recorder::graphics::{GraphicsWriter, Header};
use ostena_session::Backlog;
use tokio::sync::mpsc;

use crate::egfx::{GraphicsObserver, H264Sample};

/// Bytes kept by the observer before they are handed to the queue, within a
/// frame.
pub const FLUSH: usize = 64 * 1024;

/// Bytes the queue holds at most before the pump takes them (default of
/// [`Options::budget`]): past it, the session is cut.
pub const BUDGET: usize = 8 * 1024 * 1024;

/// Bytes in the queue above which the session freezes ([`Backlog`]): the
/// budget above it is for what one read of the target still gives.
pub const FREEZE: usize = 1024 * 1024;

/// `RDPGFX_CMDID_STARTFRAME`.
const START_FRAME: u16 = 0x000b;
/// `RDPGFX_CMDID_ENDFRAME`.
const END_FRAME: u16 = 0x000c;

/// What starts a recording.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// The access session.
    pub session: [u8; 16],
    /// Start, Unix milliseconds.
    pub started_ms: u64,
    /// Desktop size.
    pub width: u16,
    /// Desktop size.
    pub height: u16,
    /// See [`BUDGET`].
    pub budget: usize,
    /// See [`FREEZE`].
    pub freeze: usize,
}

/// What a recording counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// EGFX PDUs recorded.
    pub pdus: u64,
    /// Of them, with their H.264 stream on the video track.
    pub spliced: u64,
    /// Bitmap updates recorded.
    pub bitmaps: u64,
    /// Bytes handed to the queue.
    pub bytes: u64,
    /// Largest number of bytes in the queue at once.
    pub peak_queued: u64,
}

struct Inner {
    writer: GraphicsWriter,
    origin: Instant,
    pending: Vec<u8>,
    queue: Option<mpsc::UnboundedSender<Vec<u8>>>,
    queued: Arc<Backlog>,
    budget: usize,
    /// The surface whose H.264 goes to the video track.
    video: Option<u16>,
    /// The H.264 range of the next PDU, from its sample.
    splice: Option<(usize, usize)>,
    in_frame: bool,
    failed: bool,
    counters: Counters,
}

impl Inner {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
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
        if within_budget && queued > self.budget {
            self.queued.sub(len);
            tracing::warn!(
                event = "rdp.recording_lost",
                queued,
                "enregistrement en retard sur la session : session coupée"
            );
            self.failed = true;
            return false;
        }
        let piece = std::mem::replace(&mut self.pending, Vec::with_capacity(FLUSH));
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

/// The recording of one session: the handle that ends it.
#[derive(Clone)]
pub struct Recording {
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for Recording {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recording").finish_non_exhaustive()
    }
}

/// Moves the recorded pieces to the transcript pump.
#[derive(Debug)]
pub struct Feed {
    queue: mpsc::UnboundedReceiver<Vec<u8>>,
    queued: Arc<Backlog>,
}

impl Feed {
    /// Forwards every piece to `to` (the queue of the pump), waiting for
    /// room; returns `false` if the pump is gone, which cuts the session at
    /// the next PDU.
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

struct Observer(Arc<Mutex<Inner>>);

impl Recording {
    /// Starts a recording: the handle, the observer to give the graphics
    /// pipeline ([`crate::driver::Graphics::observer`]) and the task that
    /// feeds the pump. The header is queued at once.
    pub fn start(options: Options) -> (Self, Box<dyn GraphicsObserver>, Feed) {
        let (tx, rx) = mpsc::unbounded_channel();
        let queued = Arc::new(Backlog::new(options.freeze));
        let mut pending = Vec::with_capacity(FLUSH);
        let writer = GraphicsWriter::new(
            &Header {
                profile: ostena_recorder::graphics::Profile::Rdp,
                session: options.session,
                started_ms: options.started_ms,
                width: options.width,
                height: options.height,
            },
            &mut pending,
        );
        let mut inner = Inner {
            writer,
            origin: Instant::now(),
            pending,
            queue: Some(tx),
            queued: Arc::clone(&queued),
            budget: options.budget,
            video: None,
            splice: None,
            in_frame: false,
            failed: false,
            counters: Counters::default(),
        };
        inner.flush(false);
        let inner = Arc::new(Mutex::new(inner));
        (
            Self {
                inner: Arc::clone(&inner),
            },
            Box::new(Observer(inner)),
            Feed { queue: rx, queued },
        )
    }

    /// Ends the recording with `reason`: the end block is queued, then the
    /// queue is closed (the pump finishes the stream). Without it, the
    /// core seals the recording incomplete.
    pub fn finish(&self, reason: EndReason) {
        if let Ok(mut inner) = self.inner.lock() {
            let t = inner.now_ms();
            let Inner {
                writer, pending, ..
            } = &mut *inner;
            writer.end(t, reason, pending);
            inner.flush(false);
            inner.queue = None;
        }
    }

    /// What was counted.
    pub fn counters(&self) -> Counters {
        self.inner.lock().map(|i| i.counters).unwrap_or_default()
    }
}

impl GraphicsObserver for Observer {
    fn backlog(&self) -> Option<Arc<Backlog>> {
        self.0.lock().ok().map(|inner| Arc::clone(&inner.queued))
    }

    fn surface_deleted(&mut self, surface: u16) {
        if let Ok(mut inner) = self.0.lock()
            && inner.video == Some(surface)
        {
            inner.video = None;
        }
    }

    fn h264(&mut self, sample: &H264Sample<'_>) {
        let Ok(mut inner) = self.0.lock() else {
            return;
        };
        if sample.main.is_empty() {
            return;
        }
        let video = *inner.video.get_or_insert(sample.surface);
        if video == sample.surface {
            inner.splice = Some((sample.main_offset, sample.main_offset + sample.main.len()));
        }
    }

    fn pdu(&mut self, pdu: &[u8]) -> bool {
        let Ok(mut inner) = self.0.lock() else {
            return false;
        };
        if inner.failed || inner.queue.is_none() {
            return false;
        }
        let t = inner.now_ms();
        let cmd = pdu.get(..2).map_or(0, |c| u16::from_le_bytes([c[0], c[1]]));
        let splice = inner.splice.take();
        let Inner {
            writer,
            pending,
            counters,
            ..
        } = &mut *inner;
        match splice {
            Some((start, end)) => {
                writer.spliced(t, pdu, start..end, pending);
                counters.spliced += 1;
            }
            None => writer.pdu(t, pdu, pending),
        }
        counters.pdus += 1;
        match cmd {
            START_FRAME => inner.in_frame = true,
            END_FRAME => inner.in_frame = false,
            _ => {}
        }
        if !inner.in_frame || inner.pending.len() >= FLUSH {
            return inner.flush(true);
        }
        true
    }

    fn bitmap(&mut self, update: &[u8]) -> bool {
        let Ok(mut inner) = self.0.lock() else {
            return false;
        };
        if inner.failed || inner.queue.is_none() {
            return false;
        }
        let t = inner.now_ms();
        let Inner {
            writer,
            pending,
            counters,
            ..
        } = &mut *inner;
        writer.bitmap(t, update, pending);
        counters.bitmaps += 1;
        inner.flush(true)
    }
}

#[cfg(test)]
mod tests {
    use ostena_recorder::graphics::{Content, GraphicsReader, Limits, Message};

    use super::*;
    use crate::egfx::AvcCodec;

    fn options(budget: usize) -> Options {
        Options {
            session: [7; 16],
            started_ms: 1_764_000_000_000,
            width: 64,
            height: 32,
            budget,
            freeze: FREEZE,
        }
    }

    fn pdu(cmd: u16, body: &[u8]) -> Vec<u8> {
        let mut p = cmd.to_le_bytes().to_vec();
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&u32::try_from(body.len() + 8).unwrap().to_le_bytes());
        p.extend_from_slice(body);
        p
    }

    fn drain(rx: &mut mpsc::UnboundedReceiver<Vec<u8>>) -> Vec<u8> {
        let mut out = Vec::new();
        while let Ok(piece) = rx.try_recv() {
            out.extend_from_slice(&piece);
        }
        out
    }

    #[test]
    fn frames_are_queued_at_their_end_and_read_back() {
        let (recording, mut observer, mut feed) = Recording::start(options(BUDGET));
        let start = pdu(START_FRAME, &[0; 8]);
        let h264 = [0u8, 0, 1, 0x65, 1, 2, 3];
        let mut wire = pdu(0x0001, &[0; 21]);
        wire.extend_from_slice(&h264);
        let len = u32::try_from(wire.len()).unwrap();
        wire[4..8].copy_from_slice(&len.to_le_bytes());
        let end = pdu(END_FRAME, &[0; 4]);
        let header = drain(&mut feed.queue).len();
        assert!(header > 0, "the header is queued at once");
        assert!(observer.pdu(&start));
        observer.h264(&H264Sample {
            surface: 1,
            frame: Some(0),
            codec: AvcCodec::Avc420,
            rect: (0, 0, 16, 16),
            main: &h264,
            auxiliary: None,
            main_offset: wire.len() - h264.len(),
        });
        assert!(observer.pdu(&wire));
        assert!(drain(&mut feed.queue).is_empty(), "kept within the frame");
        assert!(observer.pdu(&end));
        assert!(observer.bitmap(b"update"));
        recording.finish(EndReason::Closed);
        assert!(!observer.pdu(&start), "nothing after the end");
        let mut file = vec![];
        // The header again, for the reader.
        let (_, _, mut again) = Recording::start(options(BUDGET));
        file.extend(drain(&mut again.queue));
        assert_eq!(file.len(), header);
        file.extend(drain(&mut feed.queue));
        let mut reader = GraphicsReader::new(Limits::default());
        reader.feed(&file);
        let mut messages = vec![];
        while let Some(unit) = reader.next_unit().unwrap() {
            if let Content::Message { message, .. } = unit.content {
                messages.push(message);
            }
        }
        reader.finish().unwrap();
        assert_eq!(
            messages,
            [
                Message::Egfx(start),
                Message::Egfx(wire),
                Message::Egfx(end),
                Message::Bitmap(b"update".to_vec())
            ]
        );
        let counters = recording.counters();
        assert_eq!(
            (counters.pdus, counters.spliced, counters.bitmaps),
            (3, 1, 1)
        );
        assert_eq!(reader.counts().video_bytes, h264.len() as u64);
    }

    #[test]
    fn a_recording_over_its_budget_or_without_pump_refuses() {
        let (_, _, probe) = Recording::start(options(BUDGET));
        let header = probe.queued.bytes();
        let (_recording, mut observer, feed) = Recording::start(options(header + 200));
        assert!(observer.pdu(&pdu(0x0004, &[0; 150])));
        assert!(!observer.pdu(&pdu(0x0004, &[0; 150])), "over the budget");
        assert!(!observer.bitmap(b"x"), "and refused from then on");
        drop(feed);

        let (_recording, mut observer, feed) = Recording::start(options(BUDGET));
        drop(feed);
        assert!(!observer.pdu(&pdu(0x0004, &[0; 8])), "the pump is gone");
    }

    #[tokio::test]
    async fn the_feed_releases_the_budget() {
        let (recording, mut observer, feed) = Recording::start(options(4096));
        let (to, mut pump) = mpsc::channel(2);
        let forward = tokio::spawn(feed.forward(to));
        for _ in 0..64 {
            assert!(observer.pdu(&pdu(0x0004, &[0; 256])));
            while let Ok(piece) = pump.try_recv() {
                drop(piece);
            }
            tokio::task::yield_now().await;
            while let Ok(piece) = pump.try_recv() {
                drop(piece);
            }
        }
        recording.finish(EndReason::Closed);
        drop(observer);
        drop(recording);
        let mut rest = 0;
        while let Some(piece) = pump.recv().await {
            rest += piece.len();
        }
        assert!(rest > 0);
        assert!(forward.await.unwrap());
    }
}
