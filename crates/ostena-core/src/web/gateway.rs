//! The browser gateway (ADR-0020, § 4): the WebSocket `/api/v1/gateway`,
//! authenticated by the cookie of the browser session and by the grant the
//! portal obtained from `POST /api/v1/access`, relayed to the agent over a
//! browser stream of the tunnel ([`ostena_tunnel::browser`]).
//!
//! The core is the first to receive what the browser sends: each WebSocket
//! message must be exactly one `ostena-frame` frame towards the gateway,
//! decoded and checked (bounds, consecutive sequence) before it is relayed
//! unchanged. Towards the browser, only the header of each frame is
//! checked. Each session has a bounded queue towards the browser: when it is
//! full, the core stops reading the tunnel stream and the flow control of
//! the stream slows the agent down. A browser that reads nothing for the
//! stall delay is closed (`GTW-E004`, close code 4003).
//!
//! A session whose page gave a ticket goes on over another WebSocket
//! ([`super::resume`]): the core then **resets** the stream of the agent
//! when the connection is lost, and finishes it when the session is over;
//! the agent holds the first one, and ends the second
//! ([`ostena_tunnel::held`]). The first frame of each direction of a
//! resumed WebSocket is a `Resume`, which tells the core where the sequence
//! of the browser goes on.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use ostena_frame::resume::read_resume;
use ostena_frame::{Direction, FrameType, HEADER_LEN, Header, Payload, Receiver, decode_message};
use ostena_tunnel::browser::{self, Answer};
use ostena_tunnel::held::DETACHED;
use ostena_tunnel::{Channel, ChannelRecv, ChannelSend, CoreTunnel, StreamClass, Uuid};
use ostena_ws::{CloseCode, Event, Opcode, Parser};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf};
use tokio::sync::{mpsc, watch};

/// The sub-protocol of the frames, the only one the `101` selects.
pub const FRAME_PROTOCOL: &str = "ostena-frame.v1";

/// Prefix of the sub-protocol that carries the grant (never the URL).
pub const GRANT_PREFIX: &str = "ostena-grant.";

/// Prefix of the sub-protocol that carries the ticket of the page, for the
/// next connection of its session.
pub const TICKET_PREFIX: &str = "ostena-ticket.";

/// Prefix of the sub-protocol that carries the ticket used up now, in place
/// of the grant.
pub const RESUME_PREFIX: &str = "ostena-resume.";

/// Close code of the page that gives a connection up to open another one.
pub const LEAVING: CloseCode = CloseCode(4001);

/// Close code of a resumption refused: the session is over for this page.
pub const REFUSED: CloseCode = CloseCode(4004);

/// Close code of a resumption to be tried again a moment later.
pub const RETRY: CloseCode = CloseCode(4005);

/// Frames waiting for the browser, per session.
pub const TO_BROWSER_QUEUE: usize = 64;

/// A browser that reads nothing for this long is closed (`GTW-E004`).
pub const STALL: Duration = Duration::from_secs(30);

/// Close code of a browser too slow (ADR-0020).
pub const STALLED: CloseCode = CloseCode(4003);

/// How long the browser has to answer the close of the core.
const LINGER: Duration = Duration::from_secs(2);

/// Reads from the browser and from the tunnel.
const READ_BUFFER: usize = 16 * 1024;

/// The gateway sessions of each login session, cut when it is revoked.
#[derive(Debug, Default)]
pub struct Relays(Mutex<HashMap<Uuid, watch::Sender<bool>>>);

impl Relays {
    /// The signal that cuts the gateway sessions of `login_session`.
    pub fn watch(&self, login_session: Uuid) -> watch::Receiver<bool> {
        let Ok(mut map) = self.0.lock() else {
            // A poisoned registry cuts at once rather than never.
            return watch::channel(true).1;
        };
        map.retain(|_, sender| sender.receiver_count() > 0);
        map.entry(login_session)
            .or_insert_with(|| watch::channel(false).0)
            .subscribe()
    }

    /// Cuts the gateway sessions of `login_session`; returns how many.
    pub fn cut(&self, login_session: Uuid) -> usize {
        let sender = self
            .0
            .lock()
            .ok()
            .and_then(|mut m| m.remove(&login_session));
        sender.map_or(0, |s| {
            let _ = s.send(true);
            s.receiver_count()
        })
    }

    /// Gateway sessions open.
    pub fn open(&self) -> usize {
        self.0
            .lock()
            .map_or(0, |m| m.values().map(watch::Sender::receiver_count).sum())
    }
}

/// A gateway session accepted: the agent opened the session.
#[derive(Debug)]
pub struct GatewayStream {
    /// Session identifier given by the core to the agent.
    pub session: Uuid,
    /// The jti of the grant.
    pub jti: Uuid,
    /// The agent that serves it.
    pub agent: Uuid,
    /// The browser stream of the tunnel.
    pub channel: Channel,
    /// The tunnel of the agent, for the streams of a web application.
    pub tunnel: std::sync::Arc<CoreTunnel>,
    /// Turns `true` when the login session is revoked.
    pub cut: watch::Receiver<bool>,
    /// Web (ADR-0030): the label of the public origin, the number of
    /// origins and the first allowed path prefix.
    pub site: Option<(String, usize, Option<String>)>,
    /// How the stream starts and ends.
    pub continuity: Continuity,
}

/// Whether a session can go on over another connection, and whether this
/// one already follows another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Continuity {
    /// The session ends with its connection.
    Single,
    /// The first connection of a session that can be resumed.
    First,
    /// A resumption.
    Resumed,
}

/// How the agent answered a browser stream.
#[derive(Debug)]
pub enum Opening {
    /// Opened: the session and the stream.
    Opened(Uuid, Channel),
    /// Refused by the agent, with its code.
    Refused(String),
}

/// Opens a browser stream to the agent of `tunnel` and asks for `opening`,
/// a grant presented or a session resumed (the stream is identified by
/// `jti` in the tunnel header).
///
/// # Errors
///
/// The tunnel or the stream fails, or the agent does not answer in time.
pub async fn open_stream(
    tunnel: &CoreTunnel,
    jti: Uuid,
    opening: &browser::Opening,
) -> Result<Opening, ostena_tunnel::TunnelError> {
    let mut channel = tunnel.open_channel(jti, StreamClass::Interactive).await?;
    channel
        .send
        .write_all(&opening.encode()?)
        .await
        .map_err(|e| ostena_tunnel::TunnelError::ConnectionLost(e.to_string()))?;
    Ok(match browser::read_answer(&mut channel.recv).await? {
        Answer::Opened { session } => Opening::Opened(session, channel),
        Answer::Refused { code } => Opening::Refused(code),
    })
}

/// How a relay ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relayed {
    /// Why, in French.
    pub reason: &'static str,
    /// The stable code, for an end the core decided.
    pub code: Option<&'static str>,
    /// Bytes of frames received from the browser and relayed.
    pub from_browser: u64,
    /// Bytes of frames relayed to the browser.
    pub to_browser: u64,
}

/// What the writer sends to the browser.
enum Out {
    Frame(Vec<u8>),
    Pong(Vec<u8>),
    Close(CloseCode, &'static str),
}

/// Why one side of the relay ended: reason, code, close code.
type Ending = (&'static str, Option<&'static str>, CloseCode);

/// The sending half of the browser stream: finished if the session is over
/// (`over`), reset if it can go on over another connection, whatever ends
/// the relay, the stop of the core included.
struct ToAgent<'a> {
    send: ChannelSend,
    over: &'a AtomicBool,
}

impl Drop for ToAgent<'_> {
    fn drop(&mut self) {
        if self.over.load(Ordering::SeqCst) {
            let _ = self.send.finish();
        } else {
            let _ = self.send.reset(DETACHED);
        }
    }
}

/// What the two directions share.
struct Learnt {
    /// The version the agent chose (its `HelloAck`, or its `Resume`), 0
    /// before: the frames of the browser carry it once negotiated.
    version: AtomicU8,
    /// Number of the next frame of the browser, on a resumed session.
    next: AtomicU64,
    /// The session is over: it is not to be held.
    over: AtomicBool,
    resumed: bool,
}

/// Answers a resumption that cannot be: the page only sees a WebSocket
/// that opens, then this close code and `reason`.
pub async fn refuse<IO: AsyncRead + AsyncWrite>(io: IO, code: CloseCode, reason: &str) {
    let (mut reader, mut writer) = tokio::io::split(io);
    let mut buf = Vec::new();
    ostena_ws::frame::encode_close(code, reason, &mut buf);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        writer.write_all(&buf).await?;
        writer.flush().await?;
        // Its close in answer: the connection must not be reset before the
        // browser has read ours.
        let mut rest = [0u8; 512];
        while reader.read(&mut rest).await? > 0 {
            if rest[0] & 0x0f == 8 {
                break;
            }
        }
        std::io::Result::Ok(())
    })
    .await;
}

/// Relays the WebSocket `io` and the browser stream `channel` until one
/// side ends, the login session is revoked (`cut`) or the browser stalls
/// for `stall`. `touch` is called on each frame of the user, not on those
/// the page sends by itself. The connection is given back when the close of
/// the core was sent: dropped at once, it could be reset before the browser
/// reads it ([`Leaving::closed`]).
pub async fn relay<IO>(
    io: IO,
    channel: Channel,
    mut cut: watch::Receiver<bool>,
    stall: Duration,
    continuity: Continuity,
    touch: impl Fn() + Send,
) -> (Relayed, Option<Leaving<IO>>)
where
    IO: AsyncRead + AsyncWrite + Send,
{
    let (reader, writer) = tokio::io::split(io);
    let Channel { send, recv, .. } = channel;
    let counts = (AtomicU64::new(0), AtomicU64::new(0));
    let learnt = Learnt {
        version: AtomicU8::new(0),
        next: AtomicU64::new(0),
        over: AtomicBool::new(continuity == Continuity::Single),
        resumed: continuity == Continuity::Resumed,
    };
    let (tx, rx) = mpsc::channel(TO_BROWSER_QUEUE);
    let writing = write_loop(writer, rx, stall);
    tokio::pin!(writing);
    let mut browser = FromBrowser::new(reader);
    // The first end decides. Nothing is relayed after it: both directions
    // are dropped here, and the stream of the agent with them.
    let ending = {
        let send = ToAgent {
            send,
            over: &learnt.over,
        };
        let up = uplink(&mut browser, send, tx.clone(), (&counts.0, &learnt), touch);
        let down = downlink(recv, tx.clone(), (&counts.1, &learnt));
        tokio::pin!(up, down);
        loop {
            tokio::select! {
                stalled = &mut writing => {
                    if stalled {
                        learnt.over.store(true, Ordering::SeqCst);
                    }
                    break Err(stalled);
                }
                end = &mut up => break Ok(end),
                end = &mut down => break Ok(end),
                changed = cut.changed() => {
                    if changed.is_err() || *cut.borrow() {
                        learnt.over.store(true, Ordering::SeqCst);
                        break Ok((
                            "session de connexion révoquée",
                            Some("WEB-E001"),
                            CloseCode::POLICY,
                        ));
                    }
                }
            }
        }
    };
    let (ending, stalled) = match ending {
        Err(stalled) => (None, stalled),
        Ok(end) => {
            // The close waits for its place after the frames already queued,
            // for as long as the browser reads them.
            let close = async {
                let _ = tx.send(Out::Close(end.2, end.0)).await;
            };
            let ((), stalled) = tokio::join!(close, &mut writing);
            (Some(end), stalled)
        }
    };
    let leaving = (ending.is_some() && !stalled).then_some(Leaving(browser));
    let (reason, code, _) = if stalled {
        ("navigateur trop lent", Some("GTW-E004"), STALLED)
    } else {
        ending.unwrap_or(("WebSocket fermée", None, CloseCode::NORMAL))
    };
    let relayed = Relayed {
        reason,
        code,
        from_browser: counts.0.load(Ordering::Relaxed),
        to_browser: counts.1.load(Ordering::Relaxed),
    };
    (relayed, leaving)
}

/// A connection whose relay ended and whose browser has the close of the
/// core on its way. The end of the session does not depend on it: it is
/// recorded first.
pub struct Leaving<IO>(FromBrowser<ReadHalf<IO>>);

impl<IO: AsyncRead + AsyncWrite> Leaving<IO> {
    /// Waits for the close of the browser, for [`LINGER`] at most, then
    /// drops the connection.
    pub async fn closed(mut self) {
        let _ = tokio::time::timeout(LINGER, self.0.closed()).await;
    }
}

/// Writes to the browser until a close is sent; `true` if the browser
/// stalled for `stall` (then closed with 4003 when possible).
async fn write_loop<W: AsyncWrite>(
    writer: W,
    mut rx: mpsc::Receiver<Out>,
    stall: Duration,
) -> bool {
    tokio::pin!(writer);
    let mut buf = Vec::with_capacity(READ_BUFFER);
    while let Some(out) = rx.recv().await {
        buf.clear();
        let last = match &out {
            Out::Frame(frame) => {
                ostena_ws::frame::encode(Opcode::Binary, frame, &mut buf);
                false
            }
            Out::Pong(data) => {
                ostena_ws::frame::encode(Opcode::Pong, data, &mut buf);
                false
            }
            Out::Close(code, reason) => {
                ostena_ws::frame::encode_close(*code, reason, &mut buf);
                true
            }
        };
        let written = async {
            writer.write_all(&buf).await?;
            writer.flush().await
        };
        match tokio::time::timeout(stall, written).await {
            Ok(Ok(())) if !last => {}
            Ok(_) => return false,
            Err(_) => {
                buf.clear();
                ostena_ws::frame::encode_close(STALLED, "GTW-E004", &mut buf);
                let _ = tokio::time::timeout(Duration::from_secs(1), writer.write_all(&buf)).await;
                return true;
            }
        }
    }
    false
}

/// What the browser sends, and how far it was read.
struct FromBrowser<R> {
    reader: R,
    parser: Parser,
    /// A read stops anywhere: the start of a message waits for its end.
    unread: Vec<u8>,
    /// The bytes of `unread` already handled.
    done: usize,
    /// The connection ended.
    ended: bool,
}

impl<R: AsyncRead + Unpin> FromBrowser<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            parser: Parser::default(),
            unread: Vec::with_capacity(READ_BUFFER),
            done: 0,
            ended: false,
        }
    }

    /// Reads more; `false` once the connection ended.
    async fn more(&mut self) -> bool {
        self.unread.drain(..self.done);
        self.done = 0;
        self.unread.reserve(READ_BUFFER);
        self.ended = !matches!(self.reader.read_buf(&mut self.unread).await, Ok(n) if n > 0);
        !self.ended
    }

    /// Waits for the close of the browser, or for the end of its
    /// connection, and drops the rest. A connection dropped with data not
    /// read, or before data on its way, is reset: the browser would lose the
    /// close of the core, and take the end of its session for a lost network.
    async fn closed(&mut self) {
        while !self.ended && !self.parser.closed() {
            match self.parser.parse(&self.unread[self.done..]) {
                Ok((0, _)) => {
                    self.more().await;
                }
                Ok((used, _)) => self.done += used,
                // Not a WebSocket any more: until the connection ends.
                Err(_) => {
                    self.done = self.unread.len();
                    self.more().await;
                }
            }
        }
    }
}

/// Browser → agent: each message decoded as one frame towards the gateway,
/// in sequence, then written to the stream (whose flow control applies).
async fn uplink<R: AsyncRead + Unpin>(
    browser: &mut FromBrowser<R>,
    mut to: ToAgent<'_>,
    tx: mpsc::Sender<Out>,
    (relayed, learnt): (&AtomicU64, &Learnt),
    touch: impl Fn(),
) -> Ending {
    let mut frames = Receiver::default();
    // The `Resume` of the browser, outside of its sequence.
    let mut joined = !learnt.resumed;
    loop {
        // Without a word: the session may go on elsewhere.
        if !browser.more().await {
            return (
                "WebSocket coupée par le navigateur",
                None,
                CloseCode::GOING_AWAY,
            );
        }
        while browser.done < browser.unread.len() {
            let unread = &browser.unread[browser.done..];
            let (used, event) = match browser.parser.parse(unread) {
                Ok(parsed) => parsed,
                Err(e) => {
                    learnt.over.store(true, Ordering::SeqCst);
                    return (
                        "message WebSocket invalide",
                        Some("GTW-E005"),
                        e.close_code(),
                    );
                }
            };
            if used == 0 {
                break;
            }
            browser.done += used;
            match event {
                None | Some(Event::Pong(_)) => {}
                Some(Event::Binary(message)) => {
                    if joined && frames.version().is_none() {
                        let version = learnt.version.load(Ordering::Acquire);
                        if version != 0 {
                            frames.set_version(version);
                            frames.resume_at(if learnt.resumed {
                                learnt.next.load(Ordering::Acquire)
                            } else {
                                frames.next_sequence()
                            });
                        }
                    }
                    let checked = if joined {
                        decode_message(message, Direction::ToGateway).and_then(|frame| {
                            frames.accept(&frame)?;
                            Ok(frame.header.frame_type)
                        })
                    } else {
                        joined = true;
                        read_resume(message, Direction::ToGateway).map(|_| FrameType::Resume)
                    };
                    let Ok(kind) = checked else {
                        learnt.over.store(true, Ordering::SeqCst);
                        return ("trame refusée", Some("GTW-E005"), CloseCode::PROTOCOL);
                    };
                    if !matches!(
                        kind,
                        FrameType::Ping | FrameType::Pong | FrameType::Ack | FrameType::Resume
                    ) {
                        touch();
                    }
                    if to.send.write_all(message).await.is_err() {
                        return ("flux de l'agent perdu", None, CloseCode::GOING_AWAY);
                    }
                    relayed.fetch_add(message.len() as u64, Ordering::Relaxed);
                }
                Some(Event::Ping(data)) => {
                    let _ = tx.try_send(Out::Pong(data.to_vec()));
                }
                Some(Event::Close(why)) => {
                    // The page left, or gives this connection up.
                    // The answer has the same code: 1000 is the end of the
                    // session for the page.
                    let code = if why.is_some_and(|(code, _)| code == LEAVING) {
                        LEAVING
                    } else {
                        learnt.over.store(true, Ordering::SeqCst);
                        CloseCode::NORMAL
                    };
                    return ("WebSocket fermée par le navigateur", None, code);
                }
            }
        }
    }
}

/// Agent → browser: frames cut from the stream by their header (checked),
/// queued for the browser; a full queue stops the reading.
async fn downlink(
    mut recv: ChannelRecv,
    tx: mpsc::Sender<Out>,
    (relayed, learnt): (&AtomicU64, &Learnt),
) -> Ending {
    let refused = || {
        learnt.over.store(true, Ordering::SeqCst);
        (
            "trame de l'agent refusée",
            Some("GTW-E005"),
            CloseCode::INTERNAL,
        )
    };
    let mut joined = !learnt.resumed;
    let mut pending: Vec<u8> = Vec::with_capacity(READ_BUFFER);
    let mut buf = vec![0u8; READ_BUFFER];
    loop {
        while pending.len() >= HEADER_LEN {
            let Ok(header) = Header::parse(&pending, Direction::ToBrowser) else {
                return refused();
            };
            let end = HEADER_LEN + usize::from(header.length);
            if pending.len() < end {
                break;
            }
            let rest = pending.split_off(end);
            let frame = std::mem::replace(&mut pending, rest);
            // Known before the browser can answer it.
            if !joined {
                let Ok((version, highest)) = read_resume(&frame, Direction::ToBrowser) else {
                    return refused();
                };
                learnt
                    .next
                    .store(highest.saturating_add(1), Ordering::Release);
                learnt.version.store(version, Ordering::Release);
                joined = true;
            } else if header.frame_type == FrameType::HelloAck
                && let Ok(decoded) = decode_message(&frame, Direction::ToBrowser)
                && let Payload::HelloAck { version, .. } = decoded.payload
            {
                learnt.version.store(version, Ordering::Release);
            }
            relayed.fetch_add(frame.len() as u64, Ordering::Relaxed);
            if tx.send(Out::Frame(frame)).await.is_err() {
                return ("WebSocket fermée", None, CloseCode::NORMAL);
            }
        }
        match recv.read(&mut buf).await {
            Ok(Some(n)) => pending.extend_from_slice(&buf[..n]),
            Ok(None) if pending.is_empty() => {
                learnt.over.store(true, Ordering::SeqCst);
                return ("session terminée par l'agent", None, CloseCode::NORMAL);
            }
            Ok(None) => {
                return (
                    "trame de l'agent tronquée",
                    Some("GTW-E005"),
                    CloseCode::INTERNAL,
                );
            }
            Err(_) => return ("flux de l'agent perdu", None, CloseCode::GOING_AWAY),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relays_are_cut_by_login_session() {
        let relays = Relays::default();
        let (a, b) = (Uuid::from_bytes([1; 16]), Uuid::from_bytes([2; 16]));
        let first = relays.watch(a);
        let second = relays.watch(a);
        let other = relays.watch(b);
        assert_eq!(relays.open(), 3);
        assert_eq!(relays.cut(a), 2);
        assert!(*first.borrow() && *second.borrow() && !*other.borrow());
        assert_eq!(relays.cut(a), 0);
        drop(other);
        let _again = relays.watch(a);
        // The entry of `b` without receivers is pruned.
        assert_eq!(relays.open(), 1);
    }
}
