//! The agent as the client of an RD Gateway that the customer already has
//! (ADR-0049, section 2): the targets behind it are reached through it.
//!
//! On a connection already in TLS, [`open`] asks for the WebSocket
//! transport with the `Authorization` of the caller, joins the tunnel
//! ([MS-TSGU] section 3.3.5) and opens one channel to one resource;
//! [`Channel::relay`] then carries the bytes of the RDP connection. What
//! the gateway sends is as untrusted as what a client sends: same parsers,
//! same bounds, any packet out of its place ends the connection.
//!
//! The HTTP transport (two connections), RPC over HTTP and the UDP side
//! channel are not offered. The consent message is not announced: nobody
//! is there to accept it, and a gateway that requires it refuses. The
//! caller bounds the time of [`open`].

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ostena_common::secret::SecretString;
use ostena_crypto::rand;
use ostena_ws::{CloseCode, Opcode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::TsgError;
use crate::http::{self, ResponseHead};
use crate::packet::{
    ChannelCreate, HEADER, PROTOCOL_RDP, Packet, TunnelCreate, auth, caps, hresult, redirect,
};
use crate::serve::{Inbound, READ_CHUNK};

/// What the agent asks the gateway for.
pub struct Request<'a> {
    /// Name of the gateway, for the `Host` header.
    pub host: &'a str,
    /// The value of `Authorization`.
    pub authorization: &'a SecretString,
    /// Name of the agent as a computer, shown in the journal of the
    /// gateway.
    pub client_name: &'a str,
    /// The target: its address, or its name.
    pub resource: &'a str,
    /// Port of the target.
    pub port: u16,
}

/// What the policy of the gateway forbids in the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Forbidden {
    /// The clipboard.
    pub clipboard: bool,
    /// The drives.
    pub drives: bool,
}

impl Forbidden {
    fn of(flags: u32) -> Self {
        // One bit forbids everything, whatever the others say.
        let forbids = |flag| flags & (redirect::DISABLE_ALL | flag) != 0;
        Self {
            clipboard: forbids(redirect::DISABLE_CLIPBOARD),
            drives: forbids(redirect::DISABLE_DRIVE),
        }
    }
}

/// The text of a return code of the gateway ([MS-TSGU] section 2.2.6): an
/// `HRESULT`, or its low half alone.
fn refusal(step: &str, code: u32) -> TsgError {
    let why = match code & 0xffff {
        0x59da => "la cible n'est pas autorisée au compte (stratégie RAP)",
        0x59db => "la connexion n'est pas autorisée au compte (stratégie CAP)",
        0x59dd => "la passerelle ne joint pas la cible",
        0x59e6 => "la passerelle a atteint son nombre de connexions",
        0x59e9 => "la passerelle exige l'acceptation de son message",
        _ => "refus",
    };
    TsgError::Refused(format!("{step} : {why} ({code:#010x})"))
}

fn accepted(step: &str, code: u32) -> Result<(), TsgError> {
    if code == hresult::S_OK {
        Ok(())
    } else {
        Err(refusal(step, code))
    }
}

/// Where the opening of the channel is, without I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Handshake,
    Tunnel,
    Authorization,
    Channel,
    Open,
}

/// The opening of a channel: each packet of the gateway gives the next one
/// to send, until the channel is open.
#[derive(Debug)]
pub(crate) struct Opening {
    state: State,
    client_name: String,
    channel: ChannelCreate,
    pub(crate) forbidden: Forbidden,
    /// Idle delay of the gateway, in minutes, if it has one.
    pub(crate) idle_minutes: Option<u32>,
}

impl Opening {
    pub(crate) fn new(client_name: &str, resource: &str, port: u16) -> Self {
        Self {
            state: State::Handshake,
            client_name: client_name.to_owned(),
            channel: ChannelCreate {
                resources: vec![resource.to_owned()],
                alt_resources: Vec::new(),
                port,
                protocol: PROTOCOL_RDP,
            },
            forbidden: Forbidden::default(),
            idle_minutes: None,
        }
    }

    /// The first packet.
    pub(crate) const fn first() -> Packet<'static> {
        Packet::HandshakeRequest {
            ver_major: 1,
            ver_minor: 0,
            client_version: 0,
            // Authenticated by the HTTP request.
            extended_auth: auth::NONE,
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        self.state == State::Open
    }

    /// The answer to `packet`; `None` when there is nothing to send.
    ///
    /// # Errors
    ///
    /// `TSG-E002` for a refusal of the gateway, `TSG-E003` for a packet out
    /// of its place.
    pub(crate) fn on_packet(
        &mut self,
        packet: &Packet<'_>,
    ) -> Result<Option<Packet<'static>>, TsgError> {
        let (state, next) = match (self.state, packet) {
            (_, Packet::Keepalive | Packet::ServiceMessage(_)) => return Ok(None),
            (
                State::Handshake,
                Packet::HandshakeResponse {
                    error, ver_major, ..
                },
            ) => {
                accepted("négociation", *error)?;
                if *ver_major != 1 {
                    return Err(TsgError::packet("version de la passerelle autre que 1"));
                }
                let create = Packet::TunnelCreate(TunnelCreate {
                    caps: caps::IDLE_TIMEOUT,
                    reauth: None,
                    cookie: None,
                });
                (State::Tunnel, Some(create))
            }
            (State::Tunnel, Packet::TunnelResponse { status, .. }) => {
                accepted("tunnel", *status)?;
                let auth = Packet::TunnelAuth {
                    client_name: std::mem::take(&mut self.client_name),
                    soh: None,
                };
                (State::Authorization, Some(auth))
            }
            (
                State::Authorization,
                Packet::TunnelAuthResponse {
                    error,
                    redirect,
                    idle_timeout,
                },
            ) => {
                accepted("autorisation", *error)?;
                self.forbidden = redirect.map(Forbidden::of).unwrap_or_default();
                self.idle_minutes = idle_timeout.filter(|minutes| *minutes != 0);
                let create = Packet::ChannelCreate(self.channel.clone());
                (State::Channel, Some(create))
            }
            (State::Channel, Packet::ChannelResponse { error, .. }) => {
                accepted("canal", *error)?;
                (State::Open, None)
            }
            _ => {
                return Err(TsgError::packet(format!(
                    "paquet {:#x} de la passerelle hors séquence",
                    packet.kind()
                )));
            }
        };
        self.state = state;
        Ok(next)
    }
}

/// Appends a frame to the gateway to `out`, under a new mask.
pub(crate) fn frame(opcode: Opcode, payload: &[u8], out: &mut Vec<u8>) -> Result<(), TsgError> {
    let mut mask = [0u8; 4];
    rand::fill(&mut mask).map_err(|e| TsgError::http(e.to_string()))?;
    ostena_ws::frame::encode_masked(opcode, payload, mask, out);
    Ok(())
}

fn framed(packet: &Packet<'_>) -> Result<Vec<u8>, TsgError> {
    let (mut plain, mut out) = (Vec::new(), Vec::new());
    packet.encode(&mut plain)?;
    frame(Opcode::Binary, &plain, &mut out)?;
    Ok(out)
}

fn io_error(e: &std::io::Error) -> TsgError {
    TsgError::http(format!("liaison avec la passerelle : {}", e.kind()))
}

/// The upgrade request, erased once sent: it holds the authorization.
fn upgrade(request: &Request<'_>, key: &str) -> Result<Zeroizing<Vec<u8>>, TsgError> {
    // SECRET-EXPOSURE: written in the request to the gateway, over TLS.
    #[expect(clippy::disallowed_methods)]
    let authorization = request.authorization.expose_secret();
    let safe = |text: &str| text.bytes().all(|b| (0x20..0x7f).contains(&b));
    if !safe(request.host) || !safe(authorization) {
        return Err(TsgError::http("caractère inattendu dans la requête"));
    }
    let mut id = [0u8; 16];
    rand::fill(&mut id).map_err(|e| TsgError::http(e.to_string()))?;
    let hex = |bytes: &[u8]| {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02X}");
            out
        })
    };
    let lines = [
        http::OUT_DATA,
        " ",
        http::PATH,
        " HTTP/1.1\r\nHost: ",
        request.host,
        "\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nAccept: */*\r\n\
         User-Agent: MS-RDGateway/1.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ",
        key,
        "\r\nRDG-Connection-Id: {",
        &[&id[..4], &id[4..6], &id[6..8], &id[8..10], &id[10..]]
            .map(hex)
            .join("-"),
        "}\r\nAuthorization: ",
        authorization,
        "\r\n\r\n",
    ];
    // In one allocation: no copy of the secret is left behind.
    let mut out = Zeroizing::new(Vec::with_capacity(lines.iter().map(|l| l.len()).sum()));
    for line in lines {
        out.extend_from_slice(line.as_bytes());
    }
    Ok(out)
}

/// Checks the answer to the upgrade (RFC 6455, section 4.1).
fn upgraded(head: &ResponseHead<'_>, key: &str) -> Result<(), TsgError> {
    match head.status {
        101 => {}
        401 | 407 => {
            return Err(TsgError::Refused(
                "la passerelle refuse le compte de l'agent (401)".into(),
            ));
        }
        status => {
            return Err(TsgError::Refused(format!(
                "la passerelle répond {status} au transport WebSocket"
            )));
        }
    }
    let accept = ostena_crypto::websocket::accept_key(key.as_bytes());
    let proven = head
        .headers
        .iter()
        .any(|(n, v)| n.eq_ignore_ascii_case("sec-websocket-accept") && *v == accept.as_bytes());
    if !proven
        || !head.is("upgrade", b"websocket")
        || !head.is("connection", b"upgrade")
        || head.has("sec-websocket-extensions")
        || head.has("sec-websocket-protocol")
    {
        return Err(TsgError::http("réponse WebSocket de la passerelle"));
    }
    Ok(())
}

/// An open channel of the gateway.
pub struct Channel<S> {
    io: S,
    inbound: Inbound,
    /// What the policy of the gateway forbids.
    pub forbidden: Forbidden,
    /// The gateway ends an idle channel after that many minutes.
    pub idle_minutes: Option<u32>,
}

/// Opens a channel to the target of `request` on `io`, a connection to the
/// gateway already in TLS.
///
/// # Errors
///
/// `TSG-E001` (HTTP, WebSocket, lost connection), `TSG-E002` (refusal of
/// the gateway), `TSG-E003` (packet).
pub async fn open<S>(mut io: S, request: &Request<'_>) -> Result<Channel<S>, TsgError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut key = [0u8; 16];
    rand::fill(&mut key).map_err(|e| TsgError::http(e.to_string()))?;
    let key = STANDARD.encode(key);
    io.write_all(&upgrade(request, &key)?)
        .await
        .map_err(|e| io_error(&e))?;
    io.flush().await.map_err(|e| io_error(&e))?;

    let mut inbound = Inbound::of_gateway();
    let mut head = Vec::new();
    loop {
        if let Some(response) = http::parse_response(&head)? {
            upgraded(&response, &key)?;
            inbound.feed(&head[response.len..])?;
            break;
        }
        if io.read_buf(&mut head).await.map_err(|e| io_error(&e))? == 0 {
            return Err(TsgError::http("connexion fermée par la passerelle"));
        }
    }

    let mut opening = Opening::new(request.client_name, request.resource, request.port);
    let mut to_send = framed(&Opening::first())?;
    let mut chunk = vec![0u8; READ_CHUNK];
    while !opening.is_open() {
        io.write_all(&to_send).await.map_err(|e| io_error(&e))?;
        io.flush().await.map_err(|e| io_error(&e))?;
        to_send.clear();
        while let Some(packet) = inbound.next_packet()? {
            if let Some(next) = opening.on_packet(&packet)? {
                to_send.extend(framed(&next)?);
            }
            // What follows is for the relay.
            if opening.is_open() {
                break;
            }
        }
        for pong in inbound.take_pongs() {
            to_send.extend(pong);
        }
        if !to_send.is_empty() || opening.is_open() {
            continue;
        }
        let n = if inbound.ended() {
            0
        } else {
            io.read(&mut chunk).await.map_err(|e| io_error(&e))?
        };
        if n == 0 {
            return Err(TsgError::http("connexion fermée par la passerelle"));
        }
        inbound.feed(&chunk[..n])?;
    }
    Ok(Channel {
        io,
        inbound,
        forbidden: opening.forbidden,
        idle_minutes: opening.idle_minutes,
    })
}

/// How many frames of the reader (pongs, answer to a close) wait for the
/// writer.
const CONTROL_QUEUE: usize = 16;

impl<S: AsyncRead + AsyncWrite + Send> Channel<S> {
    /// Carries the bytes of `inner`, the RDP connection, until one side
    /// ends; both are closed then.
    ///
    /// # Errors
    ///
    /// As [`open`], when the gateway breaks the protocol or the connection.
    pub async fn relay<I>(self, inner: I) -> Result<(), TsgError>
    where
        I: AsyncRead + AsyncWrite + Send,
    {
        let (gateway_read, gateway_write) = tokio::io::split(self.io);
        let (inner_read, inner_write) = tokio::io::split(inner);
        let (control, queued) = mpsc::channel(CONTROL_QUEUE);
        // Two halves that never wait for each other: a target that sends
        // while it is sent to must not stop both directions.
        tokio::select! {
            end = to_target(inner_read, gateway_write, queued) => end,
            end = from_target(gateway_read, self.inbound, inner_write, control) => end,
        }
    }
}

/// The bytes of the RDP connection to the gateway, and the frames queued by
/// the reader.
async fn to_target<R, W>(
    mut inner: R,
    mut gateway: W,
    mut queued: mpsc::Receiver<Vec<u8>>,
) -> Result<(), TsgError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut data = vec![0u8; READ_CHUNK];
    let mut plain = Vec::with_capacity(READ_CHUNK + HEADER + 2);
    let mut out = Vec::with_capacity(READ_CHUNK + 64);
    loop {
        out.clear();
        let ended = tokio::select! {
            read = inner.read(&mut data) => {
                let n = read.unwrap_or(0);
                plain.clear();
                if n == 0 {
                    Packet::CloseChannel(hresult::S_OK).encode(&mut plain)?;
                } else {
                    Packet::Data(&data[..n]).encode(&mut plain)?;
                }
                frame(Opcode::Binary, &plain, &mut out)?;
                n == 0
            }
            Some(control) = queued.recv() => {
                out.extend(control);
                false
            }
        };
        if ended {
            frame(Opcode::Close, &CloseCode::NORMAL.0.to_be_bytes(), &mut out)?;
        }
        gateway.write_all(&out).await.map_err(|e| io_error(&e))?;
        gateway.flush().await.map_err(|e| io_error(&e))?;
        if ended {
            let _ = gateway.shutdown().await;
            return Ok(());
        }
    }
}

/// The bytes of the target to the RDP connection.
async fn from_target<R, W>(
    mut gateway: R,
    mut inbound: Inbound,
    mut inner: W,
    control: mpsc::Sender<Vec<u8>>,
) -> Result<(), TsgError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut chunk = vec![0u8; READ_CHUNK];
    loop {
        while let Some(packet) = inbound.next_packet()? {
            match packet {
                Packet::Data(bytes) => {
                    if inner.write_all(bytes).await.is_err() {
                        // The session ended: the other half says so.
                        return std::future::pending().await;
                    }
                }
                Packet::Keepalive | Packet::ServiceMessage(_) => {}
                // The target or the gateway ended the connection.
                Packet::CloseChannel(_) | Packet::CloseChannelResponse(_) => {
                    let _ = inner.shutdown().await;
                    return Ok(());
                }
                // A new authentication is not announced: the gateway that
                // asks for one ends the session.
                other => {
                    return Err(TsgError::packet(format!(
                        "paquet {:#x} de la passerelle hors séquence",
                        other.kind()
                    )));
                }
            }
        }
        for pong in inbound.take_pongs() {
            // A gateway that floods pings and reads nothing loses them.
            let _ = control.try_send(pong);
        }
        let n = if inbound.ended() {
            0
        } else {
            gateway.read(&mut chunk).await.map_err(|e| io_error(&e))?
        };
        if n == 0 {
            let _ = inner.shutdown().await;
            return Ok(());
        }
        inbound.feed(&chunk[..n])?;
    }
}

#[cfg(test)]
mod tests;
