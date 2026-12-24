//! Browser streams (ADR-0020, § 4): the core opens one tunnel channel per
//! browser session, towards the agent of the group it chose when it issued
//! the grant.
//!
//! On the channel, after the tunnel header:
//!
//! - core → agent: `[version = 1][grant length, u16 big endian][grant]`,
//!   the grant in text form (ADR-0004) as the browser presented it;
//!   version 2 is the same for a browser that can resume its session
//!   (ADR-0041), and version 3 attaches this stream to a session already
//!   open: `[version = 3][16, u16][session]`, once the core has checked the
//!   browser again;
//! - agent → core: `[status][text length, u8][text]`: status 0 and the
//!   session identifier the core gave (`opened`), or status 1 and the code
//!   of the refusal (`refused`, the stream then ends);
//! - then `ostena-frame` frames back to back, self-delimiting, in both
//!   directions, until one side finishes its half.
//!
//! The core opens the channel with the class [`StreamClass::Interactive`]:
//! the keyboard and mouse inputs of the browser go first towards the
//! agent. The agent sends its half with the class [`StreamClass::Display`],
//! below the interactive streams and the transcripts. Backpressure is the
//! flow control of the stream: a reader that stops reading stops the
//! writer at the other end.
//!
//! The agent verifies the grant and consumes its jti like for any other
//! session, asks the core (`session_request`), then hands the session to a
//! [`BrowserDriver`]; at the end, it reports the session (`session_closed`).

use std::future::Future;
use std::time::Duration;

use ostena_grant::{Protocol, ReplayStore};

use crate::channel::StreamClass;
use crate::error::TunnelError;
use crate::gateway::{Gateway, Session, SessionError};
use crate::ids::Uuid;
use crate::transport::{ChannelRecv, ChannelSend};
use crate::tunnel::Channel;

/// Version of the opening message.
pub const VERSION: u8 = 1;

/// The same, for a session the browser can resume ([`crate::held`]).
pub const VERSION_RESUMABLE: u8 = 2;

/// Attaches the stream to an open session.
pub const VERSION_ATTACH: u8 = 3;

/// The version of the control messages from which an agent knows
/// [`VERSION_RESUMABLE`] and [`VERSION_ATTACH`].
pub const RESUMABLE_SINCE: u16 = 4;

/// Code of an attachment the agent refuses: the session is over.
pub const NOT_HELD: &str = "GTW-E009";

/// Longest grant accepted on a browser stream: the text form of a v3.
pub const MAX_GRANT: usize = ostena_grant::HYBRID_TEXT_LEN;

/// Longest wait for the opening message, then for the answer of the agent
/// (which includes the round trip of `session_request` to the core).
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Status byte of an opened session.
const OPENED: u8 = 0;
/// Status byte of a refusal.
const REFUSED: u8 = 1;

/// What the core asks on a browser stream.
#[derive(Clone, PartialEq, Eq)]
pub enum Opening {
    /// Opens the session of a grant.
    Grant {
        /// The grant, in text form.
        grant: String,
        /// The browser can resume the session.
        resumable: bool,
    },
    /// Attaches the stream to a session already open.
    Attach {
        /// The session.
        session: Uuid,
    },
}

impl std::fmt::Debug for Opening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Grant { resumable, .. } => f
                .debug_struct("Grant")
                .field("resumable", resumable)
                .finish_non_exhaustive(),
            Self::Attach { session } => f.debug_struct("Attach").field("session", session).finish(),
        }
    }
}

impl Opening {
    /// The opening message.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Protocol`] for an empty grant or one over
    /// [`MAX_GRANT`].
    pub fn encode(&self) -> Result<Vec<u8>, TunnelError> {
        let id;
        let (version, body) = match self {
            Self::Grant { grant, resumable } => (
                if *resumable {
                    VERSION_RESUMABLE
                } else {
                    VERSION
                },
                grant.as_bytes(),
            ),
            Self::Attach { session } => {
                id = session.to_bytes();
                (VERSION_ATTACH, &id[..])
            }
        };
        let len = u16::try_from(body.len())
            .ok()
            .filter(|&l| l > 0 && usize::from(l) <= MAX_GRANT)
            .ok_or_else(|| TunnelError::Protocol("grant de taille invalide".into()))?;
        let mut out = Vec::with_capacity(3 + body.len());
        out.push(version);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(body);
        Ok(out)
    }

    /// Decodes a complete opening message.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Version`] for another version,
    /// [`TunnelError::Protocol`] for a bad length or a grant that is not
    /// ASCII.
    pub fn decode(bytes: &[u8]) -> Result<Self, TunnelError> {
        let (&version, rest) = bytes
            .split_first()
            .ok_or_else(|| TunnelError::Protocol("ouverture vide".into()))?;
        if !(VERSION..=VERSION_ATTACH).contains(&version) {
            return Err(TunnelError::Version(u16::from(version)));
        }
        let (len, body) = rest
            .split_first_chunk::<2>()
            .ok_or_else(|| TunnelError::Protocol("ouverture tronquée".into()))?;
        let len = usize::from(u16::from_be_bytes(*len));
        if len == 0 || len > MAX_GRANT || body.len() != len {
            return Err(TunnelError::Protocol("ouverture de taille invalide".into()));
        }
        if version == VERSION_ATTACH {
            return <[u8; 16]>::try_from(body)
                .map(|id| Self::Attach {
                    session: Uuid::from_bytes(id),
                })
                .map_err(|_| TunnelError::Protocol("session de taille invalide".into()));
        }
        if !body.is_ascii() {
            return Err(TunnelError::Protocol("grant non ASCII".into()));
        }
        Ok(Self::Grant {
            grant: String::from_utf8(body.to_vec())
                .map_err(|_| TunnelError::Protocol("grant non ASCII".into()))?,
            resumable: version == VERSION_RESUMABLE,
        })
    }
}

/// The opening message for `grant`, not resumable.
///
/// # Errors
///
/// As [`Opening::encode`].
pub fn encode_open(grant: &str) -> Result<Vec<u8>, TunnelError> {
    Opening::Grant {
        grant: grant.to_owned(),
        resumable: false,
    }
    .encode()
}

/// Reads the opening message within [`OPEN_TIMEOUT`].
///
/// # Errors
///
/// As [`Opening::decode`], or [`TunnelError::Protocol`] for a stream that
/// ends or a message that does not come in time.
pub async fn read_open(recv: &mut ChannelRecv) -> Result<Opening, TunnelError> {
    let read = async {
        let mut head = [0u8; 3];
        recv.read_exact(&mut head).await?;
        let len = usize::from(u16::from_be_bytes([head[1], head[2]]));
        if !(VERSION..=VERSION_ATTACH).contains(&head[0]) || len == 0 || len > MAX_GRANT {
            return Ok(head.to_vec());
        }
        let mut message = vec![0u8; 3 + len];
        message[..3].copy_from_slice(&head);
        recv.read_exact(&mut message[3..]).await?;
        Ok::<_, crate::StreamError>(message)
    };
    match tokio::time::timeout(OPEN_TIMEOUT, read).await {
        Ok(Ok(message)) => Opening::decode(&message),
        Ok(Err(e)) => Err(TunnelError::Protocol(format!("ouverture : {e}"))),
        Err(_) => Err(TunnelError::Protocol("ouverture non reçue à temps".into())),
    }
}

/// The answer of the agent to an opening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Session opened by the core, with this identifier.
    Opened {
        /// Session identifier.
        session: Uuid,
    },
    /// Refused, with this stable code.
    Refused {
        /// Code of the refusal (`GTW-E006`, `GRT-E…`, `TUN-E…`, `ACC-E…`…).
        code: String,
    },
}

impl Answer {
    /// The answer on the wire.
    pub fn encode(&self) -> Vec<u8> {
        let (status, text) = match self {
            Self::Opened { session } => (OPENED, session.to_string()),
            Self::Refused { code } => (REFUSED, code.clone()),
        };
        let text = &text.as_bytes()[..text.len().min(usize::from(u8::MAX))];
        let mut out = Vec::with_capacity(2 + text.len());
        out.push(status);
        out.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(text);
        out
    }

    /// Decodes a complete answer.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Protocol`] for an unknown status, a bad length or a
    /// text that is not a session identifier or a code.
    pub fn decode(bytes: &[u8]) -> Result<Self, TunnelError> {
        let bad = || TunnelError::Protocol("réponse du flux navigateur invalide".into());
        let [status, len, text @ ..] = bytes else {
            return Err(bad());
        };
        if text.len() != usize::from(*len) {
            return Err(bad());
        }
        let text = std::str::from_utf8(text).map_err(|_| bad())?;
        match *status {
            OPENED => Uuid::parse(text)
                .map(|session| Self::Opened { session })
                .ok_or_else(bad),
            REFUSED if is_code(text) => Ok(Self::Refused {
                code: text.to_owned(),
            }),
            _ => Err(bad()),
        }
    }
}

/// A stable code: `ABC-E001`, or `ABCD-P010`.
fn is_code(text: &str) -> bool {
    let Some((prefix, number)) = text.split_once('-') else {
        return false;
    };
    (2..=5).contains(&prefix.len())
        && prefix.bytes().all(|b| b.is_ascii_uppercase())
        && number.len() == 4
        && number.as_bytes()[0].is_ascii_uppercase()
        && number.bytes().skip(1).all(|b| b.is_ascii_digit())
}

/// Reads the answer of the agent within [`OPEN_TIMEOUT`].
///
/// # Errors
///
/// As [`Answer::decode`], or [`TunnelError::Protocol`] for a stream that
/// ends or an answer that does not come in time.
pub async fn read_answer(recv: &mut ChannelRecv) -> Result<Answer, TunnelError> {
    let read = async {
        let mut head = [0u8; 2];
        recv.read_exact(&mut head).await?;
        let mut message = vec![0u8; 2 + usize::from(head[1])];
        message[..2].copy_from_slice(&head);
        recv.read_exact(&mut message[2..]).await?;
        Ok::<_, crate::StreamError>(message)
    };
    match tokio::time::timeout(OPEN_TIMEOUT, read).await {
        Ok(Ok(message)) => Answer::decode(&message),
        Ok(Err(e)) => Err(TunnelError::Protocol(format!("réponse : {e}"))),
        Err(_) => Err(TunnelError::Protocol("réponse non reçue à temps".into())),
    }
}

/// How a browser session ended, for the report to the core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// Why, in French.
    pub reason: String,
    /// Bytes sent to the target.
    pub bytes_to_target: u64,
    /// Bytes received from the target.
    pub bytes_from_target: u64,
    /// RDP: the member of the farm the target redirected the session to
    /// (ADR-0042).
    pub redirected_to: Option<String>,
}

/// What serves browser sessions on the agent: the protocol drivers that
/// turn an `ostena-frame` stream into a session on the target.
pub trait BrowserDriver: Send + Sync + 'static {
    /// Whether this agent serves `protocol` in the browser.
    fn serves(&self, protocol: Protocol) -> bool;

    /// How long a session of `protocol` waits for its browser when the
    /// stream is lost; zero (the default): not at all.
    fn grace(&self, _protocol: Protocol) -> Duration {
        Duration::ZERO
    }

    /// Runs `session` over the browser stream until it ends.
    fn run(&self, session: Session, channel: Channel) -> impl Future<Output = Ended> + Send;
}

/// No protocol served in the browser: every browser session is refused
/// with `GTW-E006` once its grant is consumed.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoDriver;

impl BrowserDriver for NoDriver {
    fn serves(&self, _: Protocol) -> bool {
        false
    }

    fn run(&self, _: Session, _: Channel) -> impl Future<Output = Ended> + Send {
        std::future::ready(Ended {
            reason: "protocole non servi dans le navigateur".into(),
            bytes_to_target: 0,
            bytes_from_target: 0,
            redirected_to: None,
        })
    }
}

/// Serves one browser stream opened by the core: reads the grant, opens the
/// session ([`Gateway::open_browser_session`]), answers, runs `driver`,
/// then reports the end to the core.
pub async fn serve<S: ReplayStore, D: BrowserDriver>(
    gateway: &Gateway,
    channel: Channel,
    store: &S,
    driver: &D,
    now: u64,
) {
    let mut channel = channel;
    let (grant, resumable) = match read_open(&mut channel.recv).await {
        Ok(Opening::Grant { grant, resumable }) => (grant, resumable),
        Ok(Opening::Attach { session }) => return attach(gateway, session, channel).await,
        Err(e) => {
            tracing::warn!(event = "agent.browser_refused", code = e.code(), "{e}");
            let _ = channel.recv.stop(crate::tunnel::CLOSE_ERROR);
            let _ = channel.send.reset(crate::tunnel::CLOSE_ERROR);
            return;
        }
    };
    let session = match gateway
        .open_browser_session(&grant, now, store, |p| driver.serves(p))
        .await
    {
        Ok(session) => session,
        Err(e) => {
            refuse(&mut channel.send, &e).await;
            return;
        }
    };
    let session_id = session.session_id;
    let _ = channel.send.set_priority(StreamClass::Display.priority());
    if let Err(e) = channel
        .send
        .write_all(
            &Answer::Opened {
                session: session_id,
            }
            .encode(),
        )
        .await
    {
        gateway
            .report_closed(session_id, format!("flux navigateur perdu : {e}"), 0, 0)
            .await;
        return;
    }
    tracing::info!(event = "agent.browser_opened", session = %session_id);
    let grace = driver.grace(session.grant.claims.protocol);
    let ended = if resumable && !grace.is_zero() {
        let mut held = gateway.holds().hold(session_id, channel, grace);
        match held.take() {
            Some(channel) => {
                let mut ended = driver.run(session, channel).await;
                if held.expired() {
                    "navigateur non revenu dans la grâce".clone_into(&mut ended.reason);
                }
                ended
            }
            None => return,
        }
    } else {
        driver.run(session, channel).await
    };
    tracing::info!(
        event = "agent.browser_closed",
        session = %session_id,
        bytes_to_target = ended.bytes_to_target,
        bytes_from_target = ended.bytes_from_target,
        "{}",
        ended.reason
    );
    gateway
        .report_closed_on(
            session_id,
            ended.reason,
            ended.bytes_to_target,
            ended.bytes_from_target,
            ended.redirected_to.as_deref(),
        )
        .await;
}

/// Hands the stream to the session it resumes. The core, which this agent
/// trusts for the sessions it opens, has checked the browser again.
async fn attach(gateway: &Gateway, session: Uuid, mut channel: Channel) {
    let _ = channel.send.set_priority(StreamClass::Display.priority());
    let held = gateway.holds().holds(session);
    let answer = if held {
        Answer::Opened { session }
    } else {
        tracing::warn!(event = "agent.browser_refused", session = %session, code = NOT_HELD);
        Answer::Refused {
            code: NOT_HELD.to_owned(),
        }
    };
    let written = channel.send.write_all(&answer.encode()).await.is_ok();
    if held && written {
        // Over meanwhile: the stream dropped ends the browser session.
        gateway.holds().attach(session, channel).await;
    } else {
        let _ = channel.send.finish();
    }
}

async fn refuse(send: &mut ChannelSend, error: &SessionError) {
    let code = error.code();
    tracing::warn!(event = "agent.browser_refused", code = %code, "{error}");
    let _ = send.write_all(&Answer::Refused { code }.encode()).await;
    let _ = send.finish();
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn opening_round_trips_and_is_strict() {
        let grant = "A".repeat(246);
        let open = encode_open(&grant).unwrap();
        assert_eq!(open.len(), 249);
        assert_eq!(
            Opening::decode(&open).unwrap(),
            Opening::Grant {
                grant: grant.clone(),
                resumable: false
            }
        );
        assert!(encode_open("").is_err());
        assert!(encode_open(&"A".repeat(MAX_GRANT + 1)).is_err());
        let mut other = open.clone();
        other[0] = 4;
        assert!(matches!(
            Opening::decode(&other),
            Err(TunnelError::Version(_))
        ));
        other[0] = VERSION_ATTACH;
        assert!(Opening::decode(&other).is_err());
        assert!(Opening::decode(&open[..open.len() - 1]).is_err());
        let mut longer = open.clone();
        longer.push(b'A');
        assert!(Opening::decode(&longer).is_err());
        let mut binary = open;
        binary[10] = 0xff;
        assert!(Opening::decode(&binary).is_err());
        assert!(Opening::decode(&[]).is_err());
        for opening in [
            Opening::Grant {
                grant,
                resumable: true,
            },
            Opening::Attach {
                session: Uuid::from_bytes([9; 16]),
            },
        ] {
            let encoded = opening.encode().unwrap();
            assert_eq!(Opening::decode(&encoded).unwrap(), opening);
        }
    }

    #[test]
    fn answers_round_trip_and_are_strict() {
        let session = Uuid::from_bytes([7; 16]);
        for answer in [
            Answer::Opened { session },
            Answer::Refused {
                code: "GTW-E006".into(),
            },
        ] {
            assert_eq!(Answer::decode(&answer.encode()).unwrap(), answer);
        }
        for bad in [
            &b""[..],
            b"\x00",
            b"\x00\x03abc",
            b"\x01\x08gtw-e006",
            b"\x01\x05GTW-E",
            b"\x02\x08GTW-E006",
            b"\x01\x09GTW-E006",
        ] {
            assert!(Answer::decode(bad).is_err(), "{bad:?}");
        }
        assert!(is_code("CFG-P010") && is_code("ACC-E006") && !is_code("ACC-E06"));
    }

    proptest! {
        #[test]
        fn decoders_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = Opening::decode(&bytes);
            let _ = Answer::decode(&bytes);
        }
    }
}
