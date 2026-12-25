//! The RD Gateway on a connection already in TLS: the request, the
//! transport (WebSocket, or the two connections of the HTTP transport
//! paired by `RDG-Connection-Id`), the tunnel, then the relay between the
//! channel and the connection to the RDP server that the [`Backend`]
//! opens (in the agent: the native server, in memory).
//!
//! Bounds and delays:
//!
//! - the request head, the pairing of the two HTTP connections and the
//!   tunnel up to the open channel must fit in `login_grace`
//!   (`TSG-E006`);
//! - once the information notice is sent as the consent message, the user
//!   has [`CONSENT_GRACE`] to accept it, then `login_grace` starts again;
//! - at most `max_parked` connections of the HTTP transport wait for their
//!   other half, which must come from the same address;
//! - data packets towards the client carry at most [`READ_CHUNK`] bytes.
//!
//! Events (`tracing`, ADR-0028 section 6): `tsg.tunnel_opened`,
//! `tsg.tunnel_refused`, `tsg.channel_opened`, `tsg.channel_refused`,
//! `tsg.closed` (bytes, duration, reason).

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ostena_common::secret::SecretString;
use ostena_ws::{CloseCode, Event, Opcode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroize;

use crate::TsgError;
use crate::body::BodyDecoder;
use crate::http::{self, Body, HttpAuth, HttpPolicy, Transport};
use crate::packet::{MAX_PACKET, Packet, PacketReader};
use crate::tunnel::{Credential, NoticeDelivery, Step, Tunnel};

/// Largest read from either side, and largest data packet sent.
pub const READ_CHUNK: usize = 16 * 1024;
/// Largest WebSocket message accepted: two packets.
pub const MAX_WS_MESSAGE: usize = 2 * MAX_PACKET;

/// Delay given to the user, already authenticated, to read the
/// information notice and accept it. A client that refuses it closes the
/// tunnel.
pub const CONSENT_GRACE: Duration = Duration::from_secs(120);

/// Delay given to the RDP server to take the last data of a client that
/// closed.
const LAST_WRITE: Duration = Duration::from_secs(1);

/// The settings of a gateway (`[agent.rd_gateway]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Transports and HTTP authentication admitted.
    pub policy: HttpPolicy,
    /// Delay from the connection to the open channel.
    pub login_grace: Duration,
    /// Most connections of the HTTP transport waiting for their other half.
    pub max_parked: usize,
}

/// A verified grant: what the backend keeps, and what the client is told.
#[derive(Debug)]
pub struct Authorization<A> {
    /// What the backend keeps for the channel.
    pub authorized: A,
    /// Redirection flags announced to the client
    /// ([`crate::packet::redirect`]).
    pub redirect: u32,
    /// Label of the session in the events (its identifier).
    pub label: String,
    /// The information notice of the recorded persons, if any: shown by
    /// the client before the channel ([`Tunnel::authorized`]).
    pub notice: Option<Arc<str>>,
}

/// A boxed future, for the trait methods of [`Backend`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the agent provides: the verification of the grant and the
/// connection to the RDP server.
pub trait Backend: Send + Sync {
    /// What a verified grant gives.
    type Authorized: Send;
    /// The connection to the RDP server.
    type Inner: AsyncRead + AsyncWrite + Unpin + Send;

    /// Verifies the grant of the tunnel.
    ///
    /// # Errors
    ///
    /// `TSG-E004` with the code of the cause.
    fn authorize(
        &self,
        credential: Credential,
        peer: SocketAddr,
    ) -> BoxFuture<'_, Result<Authorization<Self::Authorized>, TsgError>>;

    /// Checks the resource of the channel against the grant (see
    /// [`crate::resource_allowed`]) and opens the connection to the RDP
    /// server.
    ///
    /// # Errors
    ///
    /// `TSG-E005` if the resource is refused or the server cannot be
    /// joined.
    fn open_channel<'a>(
        &'a self,
        authorized: Self::Authorized,
        client_name: &'a str,
        channel: &'a crate::packet::ChannelCreate,
    ) -> BoxFuture<'a, Result<Self::Inner, TsgError>>;
}

/// How a tunnel ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// The label of the session.
    pub label: String,
    /// Bytes of RDP from the client.
    pub bytes_from_client: u64,
    /// Bytes of RDP to the client.
    pub bytes_to_client: u64,
    /// Why it ended.
    pub reason: &'static str,
}

/// What [`serve`] did with a connection.
#[derive(Debug)]
pub enum Served {
    /// A tunnel ran to its end.
    Closed(Summary),
    /// A connection of the HTTP transport waits for its other half.
    Parked,
}

/// One half of the HTTP transport, waiting.
enum Half<S> {
    Out(S),
    In {
        io: S,
        leftover: Vec<u8>,
        body: Body,
        basic: Option<SecretString>,
    },
}

/// The OUT half then the IN half.
type Pair<S> = (Half<S>, Half<S>);

/// The connection to the RDP server, split.
type InnerHalves<I> = (tokio::io::ReadHalf<I>, tokio::io::WriteHalf<I>);

struct Parked<S> {
    ip: IpAddr,
    since: tokio::time::Instant,
    half: Half<S>,
}

/// The connections of the HTTP transport waiting for their other half, by
/// `RDG-Connection-Id`. Shared by the connections of one gateway.
pub struct Pairing<S> {
    parked: Mutex<HashMap<String, Parked<S>>>,
}

impl<S> Default for Pairing<S> {
    fn default() -> Self {
        Self {
            parked: Mutex::new(HashMap::new()),
        }
    }
}

impl<S> Pairing<S> {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Connections waiting.
    pub fn len(&self) -> usize {
        self.parked.lock().map_or(0, |p| p.len())
    }

    /// Whether none waits.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Parks `half`, or gives back the other half if it waits.
    fn offer(
        &self,
        id: String,
        ip: IpAddr,
        half: Half<S>,
        settings: &Settings,
    ) -> Result<Option<Pair<S>>, TsgError> {
        let mut parked = self
            .parked
            .lock()
            .map_err(|_| TsgError::http("table d'appariement inutilisable"))?;
        let now = tokio::time::Instant::now();
        parked.retain(|id, p| {
            let keep = now.duration_since(p.since) < settings.login_grace;
            if !keep {
                tracing::warn!(
                    event = "tsg.tunnel_refused",
                    code = "TSG-E006",
                    connection_id = %id,
                    peer = %p.ip,
                    "connexion HTTP sans son autre moitié dans le délai"
                );
            }
            keep
        });
        if let Some(other) = parked.get(&id) {
            // Checked before the parked half is taken: a stranger who knows
            // the identifier cannot drop it.
            if other.ip != ip {
                return Err(TsgError::http(
                    "les deux connexions HTTP viennent d'adresses différentes",
                ));
            }
            if matches!(
                (&other.half, &half),
                (Half::Out(_), Half::Out(_)) | (Half::In { .. }, Half::In { .. })
            ) {
                return Err(TsgError::http("RDG-Connection-Id déjà utilisé"));
            }
            return match (parked.remove(&id).map(|p| p.half), half) {
                (Some(out @ Half::Out(_)), inn @ Half::In { .. })
                | (Some(inn @ Half::In { .. }), out @ Half::Out(_)) => Ok(Some((out, inn))),
                _ => Err(TsgError::http("appariement incohérent")),
            };
        }
        if parked.len() >= settings.max_parked {
            return Err(TsgError::Refused(
                "trop de connexions HTTP en attente d'appariement".into(),
            ));
        }
        parked.insert(
            id,
            Parked {
                ip,
                since: now,
                half,
            },
        );
        Ok(None)
    }
}

static NEXT_ID: AtomicU32 = AtomicU32::new(1);

fn next_id() -> u32 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Serves one connection of the gateway, in TLS, from `peer`.
///
/// # Errors
///
/// The refusal (`TSG-E00x`), already answered to the client and logged.
#[allow(clippy::too_many_lines, reason = "the request, then each transport")]
pub async fn serve<S, B>(
    mut io: S,
    peer: SocketAddr,
    settings: &Settings,
    backend: &B,
    pairing: &Pairing<S>,
) -> Result<Served, TsgError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    B: Backend,
{
    let deadline = tokio::time::Instant::now() + settings.login_grace;
    let served =
        async {
            let mut buf = Vec::with_capacity(1024);
            let request =
                match tokio::time::timeout_at(deadline, read_request(&mut io, &mut buf, settings))
                    .await
                {
                    Ok(Ok(request)) => request,
                    Ok(Err(e)) => {
                        buf.zeroize();
                        let _ = io.write_all(&http::refusal(&e)).await;
                        return Err(e);
                    }
                    Err(_) => {
                        buf.zeroize();
                        let e = TsgError::Timeout("requête HTTP");
                        let _ = io.write_all(&http::refusal(&e)).await;
                        return Err(e);
                    }
                };
            let (request, leftover) = request;
            buf.zeroize();
            let mut basic = match request.auth {
                HttpAuth::None => None,
                HttpAuth::Basic { user, password } => {
                    tracing::debug!(event = "tsg.basic", user = %user, peer = %peer);
                    Some(password)
                }
            };
            match request.transport {
                Transport::WebSocket(key) => {
                    let accept = ostena_crypto::websocket::accept_key(key.as_bytes());
                    io.write_all(&http::switching_protocols(&accept))
                        .await
                        .map_err(|e| TsgError::http(format!("écriture : {e}")))?;
                    let (r, w) = tokio::io::split(io);
                    let mut reader = ClientReader {
                        io: r,
                        inbound: Inbound::websocket(),
                    };
                    reader.inbound.feed(&leftover)?;
                    let writer = ClientWriter::new(w, true);
                    run(
                        reader,
                        writer,
                        basic,
                        peer,
                        (deadline, settings.login_grace),
                        backend,
                    )
                    .await
                    .map(Served::Closed)
                }
                transport => {
                    let id = request
                        .connection_id
                        .ok_or_else(|| TsgError::http("RDG-Connection-Id absent"))?;
                    let half = if let Transport::In(body) = transport {
                        Half::In {
                            io,
                            leftover,
                            body,
                            basic: basic.take(),
                        }
                    } else {
                        if !leftover.is_empty() {
                            let e = TsgError::http("données après la requête RDG_OUT_DATA");
                            let _ = io.write_all(&http::refusal(&e)).await;
                            return Err(e);
                        }
                        io.write_all(http::OUT_OK)
                            .await
                            .map_err(|e| TsgError::http(format!("écriture : {e}")))?;
                        Half::Out(io)
                    };
                    let Some((out, inn)) = pairing.offer(id, peer.ip(), half, settings)? else {
                        return Ok(Served::Parked);
                    };
                    let (
                        Half::Out(out),
                        Half::In {
                            io: inn,
                            leftover,
                            body,
                            basic: in_basic,
                        },
                    ) = (out, inn)
                    else {
                        return Err(TsgError::http("appariement incohérent"));
                    };
                    let mut reader = ClientReader {
                        io: inn,
                        inbound: Inbound::body(body),
                    };
                    reader.inbound.feed(&leftover)?;
                    let writer = ClientWriter::new(out, false);
                    run(
                        reader,
                        writer,
                        in_basic.or(basic),
                        peer,
                        (deadline, settings.login_grace),
                        backend,
                    )
                    .await
                    .map(Served::Closed)
                }
            }
        }
        .await;
    if let Err(e) = &served {
        tracing::warn!(event = e.event(), code = e.code(), peer = %peer, "{e}");
    }
    served
}

/// Reads and classifies the request head; gives back the bytes read after
/// it.
async fn read_request<S: AsyncRead + Unpin>(
    io: &mut S,
    buf: &mut Vec<u8>,
    settings: &Settings,
) -> Result<(http::Request, Vec<u8>), TsgError> {
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(head) = http::parse_head(buf)? {
            let request = http::classify(&head, settings.policy)?;
            let leftover = buf[head.len..].to_vec();
            chunk.zeroize();
            return Ok((request, leftover));
        }
        let n = io
            .read(&mut chunk)
            .await
            .map_err(|e| TsgError::http(format!("lecture : {e}")))?;
        if n == 0 {
            return Err(TsgError::http(
                "connexion fermée avant la fin de la requête",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

enum Framing {
    Ws(Box<ostena_ws::Parser>),
    Body(BodyDecoder),
}

/// The bytes from the client, into packets, without I/O: WebSocket frames
/// or the body of the IN channel, then [`PacketReader`].
pub struct Inbound {
    framing: Framing,
    raw: Vec<u8>,
    packets: PacketReader,
    pongs: Vec<Vec<u8>>,
    ended: bool,
    /// The other side is the gateway: the pongs are frames of a client.
    of_gateway: bool,
}

impl Inbound {
    /// The WebSocket transport (messages of at most [`MAX_WS_MESSAGE`]).
    pub fn websocket() -> Self {
        Self::with(Framing::Ws(Box::new(ostena_ws::Parser::new(
            MAX_WS_MESSAGE,
        ))))
    }

    /// The frames of a gateway, for the agent that is its client
    /// ([`crate::upstream`]).
    pub(crate) fn of_gateway() -> Self {
        let mut inbound = Self::with(Framing::Ws(Box::new(ostena_ws::Parser::of_server(
            MAX_WS_MESSAGE,
        ))));
        inbound.of_gateway = true;
        inbound
    }

    /// The IN channel of the HTTP transport.
    pub fn body(body: Body) -> Self {
        Self::with(Framing::Body(BodyDecoder::new(body)))
    }

    fn with(framing: Framing) -> Self {
        Self {
            framing,
            raw: Vec::new(),
            packets: PacketReader::new(),
            pongs: Vec::new(),
            ended: false,
            of_gateway: false,
        }
    }

    /// Whether the client ended its side (WebSocket close, end of the
    /// body).
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// The pongs to send, as frames.
    pub fn take_pongs(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.pongs)
    }

    /// The next whole packet.
    ///
    /// # Errors
    ///
    /// `TSG-E003`, see [`PacketReader::next_packet`].
    pub fn next_packet(&mut self) -> Result<Option<Packet<'_>>, TsgError> {
        self.packets.next_packet()
    }

    /// Feeds bytes read from the client.
    ///
    /// # Errors
    ///
    /// `TSG-E001` for a WebSocket or body framing error, `TSG-E003` if
    /// packets pile up.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), TsgError> {
        if self.ended && !bytes.is_empty() {
            return Err(TsgError::http("données après la fin du flux du client"));
        }
        match &mut self.framing {
            Framing::Body(body) => {
                let mut out = Vec::with_capacity(bytes.len());
                let decoded = body.decode(bytes, &mut out);
                let pushed = decoded.and_then(|()| self.packets.push(&out));
                out.zeroize();
                pushed?;
                self.ended = body.done();
            }
            Framing::Ws(parser) => {
                self.raw.extend_from_slice(bytes);
                let mut at = 0;
                let result = loop {
                    match parser.parse(&self.raw[at..]) {
                        Ok((0, _)) => break Ok(()),
                        Ok((n, event)) => {
                            at += n;
                            match event {
                                Some(Event::Binary(m)) => {
                                    if let Err(e) = self.packets.push(m) {
                                        break Err(e);
                                    }
                                }
                                Some(Event::Ping(p)) => {
                                    let mut pong = Vec::with_capacity(p.len() + 6);
                                    if self.of_gateway {
                                        if let Err(e) =
                                            crate::upstream::frame(Opcode::Pong, p, &mut pong)
                                        {
                                            break Err(e);
                                        }
                                    } else {
                                        ostena_ws::frame::encode(Opcode::Pong, p, &mut pong);
                                    }
                                    self.pongs.push(pong);
                                }
                                // Anything after it is refused by the parser.
                                Some(Event::Close(_)) => self.ended = true,
                                Some(Event::Pong(_)) | None => {}
                            }
                        }
                        Err(e) => break Err(TsgError::http(format!("WebSocket : {e}"))),
                    }
                };
                self.raw.drain(..at);
                result?;
            }
        }
        Ok(())
    }

    /// Wipes what may hold the credential: the WebSocket message buffer
    /// and the bytes not yet framed. The packets not yet taken stay.
    pub fn wipe(&mut self) {
        if let Framing::Ws(parser) = &mut self.framing {
            parser.wipe();
        }
        self.raw.zeroize();
    }
}

impl Drop for Inbound {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// The client side of a connection.
struct ClientReader<R> {
    io: R,
    inbound: Inbound,
}

/// The packets to the client.
struct ClientWriter<W> {
    io: W,
    ws: bool,
    /// The packet before its WebSocket frame.
    scratch: Vec<u8>,
}

impl<W: AsyncWrite + Unpin> ClientWriter<W> {
    fn new(io: W, ws: bool) -> Self {
        Self {
            io,
            ws,
            scratch: Vec::new(),
        }
    }

    async fn send(&mut self, packet: &Packet<'_>, buf: &mut Vec<u8>) -> Result<(), TsgError> {
        buf.clear();
        if self.ws {
            self.scratch.clear();
            packet.encode(&mut self.scratch)?;
            ostena_ws::frame::encode(Opcode::Binary, &self.scratch, buf);
        } else {
            packet.encode(buf)?;
        }
        self.raw(buf).await
    }

    async fn raw(&mut self, bytes: &[u8]) -> Result<(), TsgError> {
        self.io
            .write_all(bytes)
            .await
            .map_err(|e| TsgError::http(format!("écriture vers le client : {e}")))?;
        self.io
            .flush()
            .await
            .map_err(|e| TsgError::http(format!("écriture vers le client : {e}")))
    }

    async fn finish(&mut self) {
        if self.ws {
            let mut close = Vec::new();
            ostena_ws::frame::encode_close(CloseCode::NORMAL, "", &mut close);
            let _ = self.io.write_all(&close).await;
        }
        let _ = self.io.shutdown().await;
    }
}

/// The tunnel, then the relay.
#[allow(clippy::too_many_lines)]
async fn run<R, W, B>(
    mut reader: ClientReader<R>,
    mut writer: ClientWriter<W>,
    basic: Option<SecretString>,
    peer: SocketAddr,
    (mut deadline, login_grace): (tokio::time::Instant, Duration),
    backend: &B,
) -> Result<Summary, TsgError>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
    B: Backend,
{
    let mut tunnel = Tunnel::new(basic, next_id(), next_id());
    let mut authorized: Option<B::Authorized> = None;
    let mut label = String::new();
    let mut awaiting_consent = false;
    let mut inner: Option<InnerHalves<B::Inner>> = None;
    let started = Instant::now();
    let mut from_client = 0u64;
    let mut to_client = 0u64;
    let mut out = Vec::with_capacity(READ_CHUNK + 32);
    let mut rbuf = vec![0u8; READ_CHUNK];
    let mut ibuf = vec![0u8; READ_CHUNK];
    // Data of the client that the RDP server has not taken yet. Nothing
    // more is read from the client meanwhile, but the server is still
    // read: it may be writing itself, and take nothing until it is read.
    let mut to_inner = Vec::new();
    let mut taken = 0;
    let outcome: Result<&'static str, TsgError> = 'tunnel: loop {
        // Every whole packet received.
        loop {
            let packet = match reader.inbound.next_packet() {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(e) => break 'tunnel Err(e),
            };
            let step = match tunnel.on_packet(packet) {
                Ok(step) => step,
                Err(e) => break 'tunnel Err(e),
            };
            match step {
                Step::Reply(reply) => {
                    // The user accepted the notice: the tunnel goes on.
                    if std::mem::take(&mut awaiting_consent) {
                        deadline = tokio::time::Instant::now() + login_grace;
                    }
                    if let Err(e) = writer.send(&reply, &mut out).await {
                        break 'tunnel Err(e);
                    }
                }
                Step::Authenticate(credential) => {
                    let door = credential.door;
                    let verified =
                        tokio::time::timeout_at(deadline, backend.authorize(credential, peer))
                            .await
                            .unwrap_or(Err(TsgError::Timeout("vérification du grant")));
                    reader.inbound.wipe();
                    let auth = match verified {
                        Ok(auth) => auth,
                        Err(e) => break 'tunnel Err(e),
                    };
                    let (reply, notice) =
                        match tunnel.authorized(auth.redirect, auth.notice.as_deref()) {
                            Ok(authorized) => authorized,
                            Err(e) => break 'tunnel Err(e),
                        };
                    label = auth.label;
                    authorized = Some(auth.authorized);
                    tracing::info!(
                        event = "tsg.tunnel_opened",
                        session = %label,
                        door = door.as_str(),
                        transport = if writer.ws { "websocket" } else { "http" },
                        notice = notice.as_str(),
                        peer = %peer,
                    );
                    if let Err(e) = writer.send(&reply, &mut out).await {
                        break 'tunnel Err(e);
                    }
                    if notice == NoticeDelivery::Sent {
                        awaiting_consent = true;
                        deadline = tokio::time::Instant::now() + CONSENT_GRACE;
                    }
                }
                Step::OpenChannel(channel) => {
                    let Some(auth) = authorized.take() else {
                        break 'tunnel Err(TsgError::packet("canal sans tunnel authentifié"));
                    };
                    let client_name = tunnel.client_name().unwrap_or_default().to_owned();
                    let opened = tokio::time::timeout_at(
                        deadline,
                        backend.open_channel(auth, &client_name, &channel),
                    )
                    .await
                    .unwrap_or(Err(TsgError::Timeout("ouverture du canal")));
                    let stream = match opened {
                        Ok(stream) => stream,
                        Err(e) => break 'tunnel Err(e),
                    };
                    inner = Some(tokio::io::split(stream));
                    let reply = match tunnel.channel_opened() {
                        Ok(reply) => reply,
                        Err(e) => break 'tunnel Err(e),
                    };
                    tracing::info!(
                        event = "tsg.channel_opened",
                        session = %label,
                        client_name = %client_name,
                        resource = %channel.resources.first().map_or("", String::as_str),
                        port = channel.port,
                        peer = %peer,
                    );
                    if let Err(e) = writer.send(&reply, &mut out).await {
                        break 'tunnel Err(e);
                    }
                }
                Step::Data(data) => {
                    from_client += data.len() as u64;
                    if inner.is_none() {
                        break 'tunnel Err(TsgError::packet("données sans canal"));
                    }
                    to_inner.extend_from_slice(data);
                }
                Step::Nothing => {}
                Step::Close(reply) => {
                    let _ = writer.send(&reply, &mut out).await;
                    break 'tunnel Ok("client_closed");
                }
            }
            if tunnel.is_closed() {
                break 'tunnel Ok("server_closed");
            }
        }
        for pong in reader.inbound.take_pongs() {
            if let Err(e) = writer.raw(&pong).await {
                break 'tunnel Err(e);
            }
        }
        if reader.inbound.ended() {
            break Ok("client_ended");
        }
        let open = tunnel.is_open();
        let (inner_read, inner_write) = match inner.as_mut() {
            Some((r, w)) => (Some(r), Some(w)),
            None => (None, None),
        };
        tokio::select! {
            written = async {
                match inner_write {
                    Some(w) => w.write(&to_inner[taken..]).await,
                    None => std::future::pending().await,
                }
            }, if !to_inner.is_empty() => match written {
                Ok(0) | Err(_) => break Ok("server_closed"),
                Ok(n) => {
                    taken += n;
                    if taken == to_inner.len() {
                        to_inner.clear();
                        taken = 0;
                    }
                }
            },
            read = reader.io.read(&mut rbuf), if to_inner.is_empty() => match read {
                Ok(0) | Err(_) => break Ok("client_ended"),
                Ok(n) => {
                    if let Err(e) = reader.inbound.feed(&rbuf[..n]) {
                        break Err(e);
                    }
                }
            },
            read = async {
                match inner_read {
                    Some(r) => r.read(&mut ibuf).await,
                    None => std::future::pending().await,
                }
            } => match read {
                Ok(0) | Err(_) => {
                    if let Some(close) = tunnel.close() {
                        let _ = writer.send(&close, &mut out).await;
                    }
                    break Ok("server_closed");
                }
                Ok(n) => {
                    to_client += n as u64;
                    if let Err(e) = writer.send(&Packet::Data(&ibuf[..n]), &mut out).await {
                        break Err(e);
                    }
                }
            },
            () = tokio::time::sleep_until(deadline), if !open => {
                break Err(TsgError::Timeout("établissement du tunnel"));
            }
        }
    };
    reader.inbound.wipe();
    let result = match outcome {
        Ok(reason) => {
            tracing::info!(
                event = "tsg.closed",
                session = %label,
                reason,
                bytes_from_client = from_client,
                bytes_to_client = to_client,
                duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                peer = %peer,
            );
            Ok(Summary {
                label,
                bytes_from_client: from_client,
                bytes_to_client: to_client,
                reason,
            })
        }
        Err(e) => {
            if !label.is_empty() {
                tracing::warn!(
                    event = "tsg.closed",
                    session = %label,
                    reason = e.code(),
                    bytes_from_client = from_client,
                    bytes_to_client = to_client,
                    duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    peer = %peer,
                );
            }
            if let Some(refusal) = tunnel.refusal(&e) {
                let _ = writer.send(&refusal, &mut out).await;
            }
            Err(e)
        }
    };
    if let Some((_, mut w)) = inner {
        // What the client sent before it closed.
        let _ = tokio::time::timeout(LAST_WRITE, w.write_all(&to_inner[taken..])).await;
        let _ = w.shutdown().await;
    }
    writer.finish().await;
    result
}

#[cfg(test)]
mod tests;
