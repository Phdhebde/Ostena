//! The relay between a native client ([`NativeClient`]) and the session
//! with the target ([`Session`]), ADR-0029 section 8.
//!
//! - **From the client**: keys and pointer go to the target at once (the
//!   activity of the session is touched); the clipboard only when
//!   [`RelayPolicy::clipboard_to_target`]; the pixel format and the
//!   encodings are kept for the updates; nothing else reaches the target.
//!   An update request that can be answered from what already changed asks
//!   the target to send that area again, so that the answer leaves at the
//!   end of that update (the framebuffer is read by one task only).
//! - **From the target**: the decoded rectangles are gathered (64 at most,
//!   then their bounding box); at the end of each update of the target,
//!   when the client asked for one, they leave as raw rectangles in the
//!   format of the client. A resized screen is sent as DesktopSize when
//!   the client announced it, else the session ends (`RFB-E012`). Bell
//!   is relayed; the clipboard only when
//!   [`RelayPolicy::clipboard_to_client`].
//!
//! With a recording that is behind ([`ScreenRecording::room`]), both ways
//! wait: the image stops, then goes on.
//!
//! The relay measures the latency it adds ([`Latency`]): from the end of
//! an update of the target to the last byte of the answer written to the
//! client.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::RfbError;
use crate::framebuffer::Rect;
use crate::messages::Event;
use crate::recording::{self, ScreenRecording};
use crate::server::{
    BELL, ClientMessage, ClientProgress, DESKTOP_SIZE, NativeClient, desktop_size, encode_raw,
    parse_client_message, server_cut_text, update_header,
};
use crate::session::Session;
use crate::wire::PixelFormat;

/// Rectangles gathered before they collapse into their bounding box.
const MAX_DIRTY: usize = 64;

/// Smallest read from the client.
const READ_CHUNK: usize = 4096;

/// What the functions of the grant allow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayPolicy {
    /// The clipboard of the client reaches the target.
    pub clipboard_to_target: bool,
    /// The clipboard of the target reaches the client.
    pub clipboard_to_client: bool,
}

/// The latencies the relay added, in microseconds.
#[derive(Debug, Clone, Default)]
pub struct Latency {
    samples: Vec<u32>,
}

impl Latency {
    /// Most samples kept (a bounded memory per session).
    pub const MAX_SAMPLES: usize = 65_536;

    /// Records one sample.
    pub fn record(&mut self, d: std::time::Duration) {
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

/// Who ended the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The client closed its connection.
    ClientClosed,
    /// The target closed, or broke the protocol.
    Target,
    /// The client broke the protocol.
    Client,
    /// The recording of the screen was lost (`RFB-E016`).
    Recording,
}

impl Cause {
    /// Name in events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientClosed => "client_closed",
            Self::Target => "target",
            Self::Client => "client",
            Self::Recording => "recording",
        }
    }
}

/// The end of a relay.
#[derive(Debug)]
pub struct RelayEnd {
    /// Who ended it.
    pub cause: Cause,
    /// `Err` with the error that ended it, if any.
    pub result: Result<(), RfbError>,
    /// Updates sent to the client.
    pub updates: u64,
    /// Bytes written to the client.
    pub bytes_to_client: u64,
    /// The latencies added.
    pub latency: Latency,
}

#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent states of the client and of the screen"
)]
struct Shared {
    format: PixelFormat,
    desktop_size: bool,
    requested: bool,
    full: bool,
    resized: bool,
    /// The size of the screen of the target, as last announced.
    size: (u16, u16),
    dirty: Vec<Rect>,
}

impl Shared {
    fn add(&mut self, rect: Rect) {
        if self.full {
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

    fn pending(&self) -> bool {
        self.full || self.resized || !self.dirty.is_empty()
    }
}

/// The smallest rectangle holding `a` and `b`.
pub fn union(a: &Rect, b: &Rect) -> Rect {
    let x0 = a.x.min(b.x);
    let y0 = a.y.min(b.y);
    let x1 = a.x.saturating_add(a.width).max(b.x.saturating_add(b.width));
    let y1 =
        a.y.saturating_add(a.height)
            .max(b.y.saturating_add(b.height));
    Rect {
        x: x0,
        y: y0,
        width: x1 - x0,
        height: y1 - y0,
    }
}

fn lock(shared: &Mutex<Shared>) -> std::sync::MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Relays between `client` and `session` until one side ends; `activity`
/// is called at each input of the client. With `recording`, the screen is
/// recorded ([`crate::recording`]) after each update sent to the client; a
/// lost recording ends the relay ([`Cause::Recording`]).
pub async fn relay<C, T>(
    client: NativeClient<C>,
    session: Arc<Session<T>>,
    policy: RelayPolicy,
    recording: Option<ScreenRecording>,
    activity: impl Fn() + Send + Sync,
) -> RelayEnd
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    let shared = Mutex::new(Shared {
        format: PixelFormat::CLIENT,
        desktop_size: false,
        requested: false,
        full: false,
        resized: false,
        size: (session.init().width, session.init().height),
        dirty: Vec::new(),
    });
    let (reader, writer) = tokio::io::split(client.stream);
    let mut out = Outbound {
        writer,
        updates: 0,
        bytes: 0,
        latency: Latency::default(),
    };
    let (cause, result) = tokio::select! {
        r = from_client(reader, (&session, recording.as_ref()), &shared, policy, &activity) => match r {
            Ok(()) => (Cause::ClientClosed, Ok(())),
            Err(e @ RfbError::Client(_)) => (Cause::Client, Err(e)),
            Err(e) => (Cause::Target, Err(e)),
        },
        r = from_target(&mut out, &session, &shared, policy, recording.as_ref()) => match r {
            Err(e @ RfbError::Client(_)) => (Cause::Client, Err(e)),
            Err(e @ RfbError::Recording(_)) => (Cause::Recording, Err(e)),
            Err(e) => (Cause::Target, Err(e)),
            Ok(()) => (Cause::Target, Ok(())),
        },
        e = recording::ask_for_pictures(&session, recording.as_ref()) => (Cause::Target, Err(e)),
    };
    let _ = out.writer.shutdown().await;
    RelayEnd {
        cause,
        result,
        updates: out.updates,
        bytes_to_client: out.bytes,
        latency: out.latency,
    }
}

async fn from_client<R, T>(
    mut reader: R,
    (session, recording): (&Session<T>, Option<&ScreenRecording>),
    shared: &Mutex<Shared>,
    policy: RelayPolicy,
    activity: &(impl Fn() + Send + Sync),
) -> Result<(), RfbError>
where
    R: AsyncRead + Unpin,
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut buf: Vec<u8> = Vec::with_capacity(READ_CHUNK);
    loop {
        let message = loop {
            match parse_client_message(&buf)? {
                ClientProgress::Message(n, message) => {
                    buf.drain(..n);
                    break message;
                }
                ClientProgress::More(n) => {
                    let wanted = buf.len() + n;
                    buf.reserve(n.max(READ_CHUNK));
                    while buf.len() < wanted {
                        let read = match reader.read_buf(&mut buf).await {
                            Ok(read) => read,
                            // A client stopped without a TLS close.
                            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
                            Err(e) => {
                                return Err(RfbError::client(format!("lecture : {}", e.kind())));
                            }
                        };
                        if read == 0 {
                            return Ok(());
                        }
                    }
                }
            }
        };
        // Frozen, the client waits: nothing is done on a screen it does not
        // see, and what it sends stays in its connection, in order.
        if let Some(r) = recording {
            r.room().await;
        }
        match message {
            ClientMessage::SetPixelFormat(format) => lock(shared).format = format,
            ClientMessage::SetEncodings(list) => {
                lock(shared).desktop_size = list.contains(&DESKTOP_SIZE);
            }
            ClientMessage::UpdateRequest { incremental, .. } => {
                let (ask, (width, height)) = {
                    let mut s = lock(shared);
                    let was = s.requested;
                    s.requested = true;
                    if !incremental {
                        s.full = true;
                        s.dirty.clear();
                    }
                    // What already changed is answered at the end of the
                    // next update of the target: ask for it now.
                    let ask = (!was && s.pending()).then(|| {
                        if s.full || s.resized {
                            None
                        } else {
                            s.dirty.iter().copied().reduce(|a, b| union(&a, &b))
                        }
                    });
                    (ask, s.size)
                };
                if let Some(area) = ask {
                    let rect = area.unwrap_or(Rect {
                        x: 0,
                        y: 0,
                        width,
                        height,
                    });
                    session.request_update(false, &rect).await?;
                }
            }
            ClientMessage::Key { down, keysym } => {
                activity();
                session.key(down, keysym).await?;
            }
            ClientMessage::Pointer { buttons, x, y } => {
                activity();
                session.pointer(buttons, x, y).await?;
            }
            ClientMessage::CutText(text) => {
                if policy.clipboard_to_target {
                    session.cut_text(&text).await?;
                } else {
                    tracing::warn!(
                        event = "vnc.clipboard_refused",
                        direction = "to_target",
                        bytes = text.len(),
                        "presse-papiers du client refusé : fonction non accordée"
                    );
                }
            }
        }
    }
}

struct Outbound<W> {
    writer: W,
    updates: u64,
    bytes: u64,
    latency: Latency,
}

impl<W: AsyncWrite + Unpin> Outbound<W> {
    async fn send(&mut self, data: &[u8]) -> Result<(), RfbError> {
        self.writer
            .write_all(data)
            .await
            .map_err(|e| RfbError::client(format!("écriture : {}", e.kind())))?;
        self.writer
            .flush()
            .await
            .map_err(|e| RfbError::client(format!("écriture : {}", e.kind())))?;
        self.bytes += u64::try_from(data.len()).unwrap_or(u64::MAX);
        Ok(())
    }
}

async fn from_target<W, T>(
    out: &mut Outbound<W>,
    session: &Session<T>,
    shared: &Mutex<Shared>,
    policy: RelayPolicy,
    recording: Option<&ScreenRecording>,
) -> Result<(), RfbError>
where
    W: AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    loop {
        // Frozen, nothing more is read from the target, nor shown.
        if let Some(r) = recording {
            r.room().await;
        }
        match session.next_event().await? {
            Event::UpdateBegin | Event::Ignored => {}
            Event::Region(rect) => {
                if let Some(r) = recording {
                    r.region(&rect);
                }
                lock(shared).add(rect);
            }
            Event::Resized { width, height } => {
                if let Some(r) = recording {
                    r.resized(width, height);
                }
                let mut s = lock(shared);
                s.size = (width, height);
                if !s.desktop_size {
                    return Err(RfbError::client(
                        "écran redimensionné, DesktopSize non annoncé par le client",
                    ));
                }
                s.resized = true;
                s.full = true;
                s.dirty.clear();
            }
            Event::UpdateEnd => {
                let started = Instant::now();
                let taken = {
                    let mut s = lock(shared);
                    if s.requested && s.pending() {
                        s.requested = false;
                        let full = std::mem::take(&mut s.full);
                        let resized = std::mem::take(&mut s.resized);
                        Some((full, resized, std::mem::take(&mut s.dirty), s.format))
                    } else {
                        None
                    }
                };
                let Some((full, resized, dirty, format)) = taken else {
                    picture(session, recording).await?;
                    continue;
                };
                let message = session
                    .with_framebuffer(|fb| {
                        let whole = Rect {
                            x: 0,
                            y: 0,
                            width: fb.width(),
                            height: fb.height(),
                        };
                        let rects = if full { vec![whole] } else { dirty };
                        let mut body = Vec::new();
                        let mut count: u16 = 0;
                        if resized {
                            desktop_size(&mut body, fb.width(), fb.height());
                            count += 1;
                        }
                        for rect in rects.iter().take(usize::from(u16::MAX - 1)) {
                            if encode_raw(&mut body, fb, rect, &format) {
                                count += 1;
                            }
                        }
                        let mut message = Vec::with_capacity(4 + body.len());
                        update_header(&mut message, count);
                        message.extend_from_slice(&body);
                        message
                    })
                    .await;
                out.send(&message).await?;
                out.updates += 1;
                out.latency.record(started.elapsed());
                picture(session, recording).await?;
            }
            Event::Bell => out.send(&BELL).await?,
            Event::CutText(text) => {
                if policy.clipboard_to_client {
                    if let Some(message) = server_cut_text(&text) {
                        out.send(&message).await?;
                    }
                } else {
                    tracing::warn!(
                        event = "vnc.clipboard_refused",
                        direction = "to_client",
                        bytes = text.len(),
                        "presse-papiers de la cible refusé : fonction non accordée"
                    );
                }
            }
        }
    }
}

/// A picture of the screen for the recording, at the end of an update.
async fn picture<T>(
    session: &Session<T>,
    recording: Option<&ScreenRecording>,
) -> Result<(), RfbError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    match recording {
        Some(r) if !session.with_framebuffer(|fb| r.picture(fb)).await => Err(RfbError::Recording(
            "file pleine ou flux vers le core fermé".into(),
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn union_holds_both() {
        let a = Rect {
            x: 10,
            y: 10,
            width: 5,
            height: 5,
        };
        let b = Rect {
            x: 0,
            y: 12,
            width: 3,
            height: 10,
        };
        assert_eq!(
            union(&a, &b),
            Rect {
                x: 0,
                y: 10,
                width: 15,
                height: 12
            }
        );
    }

    #[test]
    fn dirty_rectangles_collapse_past_the_bound() {
        let mut s = Shared {
            format: PixelFormat::CLIENT,
            desktop_size: false,
            requested: false,
            full: false,
            resized: false,
            size: (200, 200),
            dirty: Vec::new(),
        };
        for i in 0..200u16 {
            s.add(Rect {
                x: i,
                y: i,
                width: 1,
                height: 1,
            });
            assert!(s.dirty.len() <= MAX_DIRTY);
        }
        let bbox = s
            .dirty
            .iter()
            .copied()
            .reduce(|a, b| union(&a, &b))
            .unwrap();
        assert_eq!(
            bbox,
            Rect {
                x: 0,
                y: 0,
                width: 200,
                height: 200
            }
        );
    }

    #[test]
    fn percentiles() {
        let mut l = Latency::default();
        assert_eq!(l.percentile(99), None);
        for us in 1..=100u64 {
            l.record(std::time::Duration::from_micros(us));
        }
        assert_eq!(l.percentile(0), Some(1));
        assert_eq!(l.percentile(99), Some(99));
        assert_eq!(l.percentile(100), Some(100));
    }
}
