//! The HTTPS login API of `ostena login` (ADR-0010 step 1, ADR-0015).
//!
//! HTTP/1.1 on hyper, one request per connection, over TLS 1.3 built by
//! `ostena-crypto::tls` (server certificate signed by the root, no client
//! certificate, ALPN `http/1.1`). Two routes:
//!
//! - `POST /v1/login`: [`LoginRequest`] → [`LoginResponse`];
//! - `POST /v1/logout`: [`LogoutRequest`] → `204`.
//! - `POST /v1/ssh-hosts`: [`SshHostsRequest`] → [`SshHostsResponse`], the
//!   SSH accesses of the session's user (`ostena config ssh`).
//! - `POST /v1/audit/name-hmac`: [`NameHmacRequest`] → [`NameHmacResponse`],
//!   the keyed hash of a login name, for the audit role (`ostena audit
//!   hmac`).
//!
//! The listener bounds connections (in all and per source from `accept`),
//! handshake, headers, body and the whole exchange, and limits attempts per
//! source before any work on the request. A source is an IPv4 address or
//! an IPv6 /64 prefix ([`source_of`]). The noisy refusals
//! (`login.connection_limited`, `login.tls_refused`) are logged at most
//! once a minute, with the count of those left unlogged. The decision belongs to an [`Authenticator`]: in production,
//! the PostgreSQL store (passwords, TOTP, sessions, audit).
//!
//! Every refusal is a JSON [`ErrorResponse`] with a stable code
//! ([`ApiCode`]). A failed authentication is always `AUTH-E001` with the
//! same message, whatever the reason, so as not to tell which accounts
//! exist; the reason goes to the audit chain.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use ostena_common::api::device::{
    DEVICE_AUTHORIZE_PATH, DEVICE_TOKEN_PATH, DeviceAuthorizeRequest, DeviceAuthorizeResponse,
    DeviceTokenRequest,
};
use ostena_common::api::history::{ACCESS_AT_PATH, AccessAtRequest};
use ostena_common::api::login::{
    self, ErrorResponse, LoginRequest, LoginResponse, LogoutRequest, NameHmacRequest,
    NameHmacResponse, SshHostsRequest, SshHostsResponse, UserExportRequest, WireError,
};
use ostena_common::config::CoreLoginConfig;
use ostena_crypto::tls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroize;

use crate::error::CoreError;

/// Stable codes of the login API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApiCode {
    /// Invalid credentials: unknown user, wrong password or code, replayed
    /// code, locked, disabled or not enrolled account. One message for all.
    InvalidCredentials,
    /// Too many attempts from this address.
    RateLimited,
    /// Malformed request (route, method, type, size, JSON, field).
    BadRequest,
    /// Public key refused (not a P-256 point).
    PublicKey,
    /// Unsupported protocol version.
    Protocol,
    /// The core cannot decide now (database unavailable).
    Unavailable,
    /// Device authorization not decided yet: poll again
    /// (`authorization_pending`, RFC 8628).
    DevicePending,
    /// Polled before the interval: wait 5 s more (`slow_down`).
    DeviceSlowDown,
    /// Unknown, expired or already used device code (`expired_token`).
    DeviceExpired,
    /// The user denied the authorization (`access_denied`).
    DeviceDenied,
    /// The export of a person would exceed
    /// [`login::MAX_USER_EXPORT`]: to ask in ranges.
    ExportTooLarge,
    /// No account of the name asked for an export (answered to a user of
    /// the audit role only).
    UnknownPerson,
}

impl ApiCode {
    /// The code, e.g. `AUTH-E001`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "AUTH-E001",
            Self::RateLimited => "AUTH-E002",
            Self::BadRequest => "AUTH-E003",
            Self::PublicKey => "AUTH-E004",
            Self::Protocol => "AUTH-E005",
            Self::Unavailable => "AUTH-E006",
            Self::DevicePending => "AUTH-E007",
            Self::DeviceSlowDown => "AUTH-E008",
            Self::DeviceExpired => "AUTH-E009",
            Self::DeviceDenied => "AUTH-E010",
            Self::ExportTooLarge => "AUTH-E011",
            Self::UnknownPerson => "AUTH-E012",
        }
    }

    fn status(self) -> StatusCode {
        match self {
            Self::InvalidCredentials => StatusCode::UNAUTHORIZED,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::BadRequest
            | Self::PublicKey
            | Self::Protocol
            | Self::DevicePending
            | Self::DeviceSlowDown
            | Self::DeviceExpired => StatusCode::BAD_REQUEST,
            Self::DeviceDenied => StatusCode::FORBIDDEN,
            Self::ExportTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnknownPerson => StatusCode::NOT_FOUND,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// The message of every failed authentication.
pub const INVALID_CREDENTIALS: &str = "identifiants invalides ou compte indisponible";

/// A refusal of the API.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[{}] {message}", code.as_str())]
pub struct ApiError {
    /// Stable code.
    pub code: ApiCode,
    /// Message for the client, in French, without detail on the account.
    pub message: String,
    status: Option<StatusCode>,
}

impl ApiError {
    /// A refusal with its code and message.
    pub fn new(code: ApiCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            status: None,
        }
    }

    /// `AUTH-E001`, with its fixed message.
    pub fn invalid_credentials() -> Self {
        Self::new(ApiCode::InvalidCredentials, INVALID_CREDENTIALS)
    }

    /// `AUTH-E006`.
    pub fn unavailable() -> Self {
        Self::new(
            ApiCode::Unavailable,
            "le core ne peut pas répondre maintenant, réessayez",
        )
    }

    fn with_status(mut self, status: StatusCode) -> Self {
        self.status = Some(status);
        self
    }

    pub(crate) fn status(&self) -> StatusCode {
        self.status.unwrap_or_else(|| self.code.status())
    }
}

/// Decides logins and logouts. The listener has already checked the
/// address limit and parsed the message.
pub trait Authenticator: Send + Sync + 'static {
    /// Authenticates `request` from `peer` and opens a login session.
    fn login(
        &self,
        request: LoginRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<LoginResponse, ApiError>> + Send;

    /// Closes the session of a signed `request` from `peer`.
    fn logout(
        &self,
        request: LogoutRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<(), ApiError>> + Send;

    /// Lists the SSH accesses of the user of a signed `request` from
    /// `peer`.
    fn ssh_hosts(
        &self,
        request: SshHostsRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<SshHostsResponse, ApiError>> + Send;

    /// Starts a device authorization for `request` from `peer` (`ostena
    /// login --device`). Without a portal to confirm it: `AUTH-E006`.
    fn device_authorize(
        &self,
        request: DeviceAuthorizeRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<DeviceAuthorizeResponse, ApiError>> + Send {
        let _ = (request, peer);
        std::future::ready(Err(ApiError::unavailable()))
    }

    /// Polls a device authorization: the login of an approved one.
    fn device_token(
        &self,
        request: DeviceTokenRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<LoginResponse, ApiError>> + Send {
        let _ = (request, peer);
        std::future::ready(Err(ApiError::unavailable()))
    }

    /// The keyed hash of a login name, for a user of the audit role
    /// (`ostena audit hmac`, ADR-0016, amendment of 2026-12-07).
    fn name_hmac(
        &self,
        request: NameHmacRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<NameHmacResponse, ApiError>> + Send {
        let _ = (request, peer);
        std::future::ready(Err(ApiError::unavailable()))
    }

    /// The data the core holds on a person, a JSON document, for a user of
    /// the audit role (`ostena audit user-export`, plan M3, R6).
    fn user_export(
        &self,
        request: UserExportRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<Vec<u8>, ApiError>> + Send {
        let _ = (request, peer);
        std::future::ready(Err(ApiError::unavailable()))
    }

    /// Who had access to what at a past instant, a JSON document, for a
    /// user of the audit role (`ostena audit access-at`, ADR-0040).
    fn access_at(
        &self,
        request: AccessAtRequest,
        peer: SocketAddr,
    ) -> impl Future<Output = Result<Vec<u8>, ApiError>> + Send {
        let _ = (request, peer);
        std::future::ready(Err(ApiError::unavailable()))
    }
}

/// Bounds of the listener (ADR-0015).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Simultaneous connections; beyond, a connection is closed at once.
    pub max_connections: usize,
    /// Simultaneous connections from one source ([`source_of`]).
    pub connections_per_source: usize,
    /// Attempts per source address and minute.
    pub attempts_per_minute: u32,
    /// TLS handshake.
    pub handshake_timeout: Duration,
    /// Reading the request headers.
    pub header_timeout: Duration,
    /// The whole exchange.
    pub exchange_timeout: Duration,
}

impl Limits {
    /// The limits of `config`, with the fixed timeouts.
    pub fn from_config(config: &CoreLoginConfig) -> Self {
        Self {
            max_connections: usize::try_from(config.max_connections).unwrap_or(64),
            attempts_per_minute: config.attempts_per_minute,
            ..Self::default()
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 64,
            connections_per_source: CONNECTIONS_PER_SOURCE,
            attempts_per_minute: 10,
            handshake_timeout: Duration::from_secs(10),
            header_timeout: Duration::from_secs(10),
            exchange_timeout: Duration::from_secs(30),
        }
    }
}

/// Most source addresses followed by the attempt limiter.
pub const MAX_TRACKED_ADDRESSES: usize = 10_000;
/// Simultaneous connections from one source, by default.
pub const CONNECTIONS_PER_SOURCE: usize = 4;
/// Most request headers.
const MAX_HEADERS: usize = 32;
/// Read buffer of a connection (hyper's minimum is 8 KiB).
const MAX_BUFFER: usize = 16 * 1024;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The source an address counts for, in the connection cap and the
/// attempt limiter: an IPv4 address (also mapped in IPv6), or the /64
/// prefix of an IPv6 address, which one host or site usually holds whole.
pub fn source_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
    }
}

/// Open connections per source.
#[derive(Debug, Default)]
pub(crate) struct Sources(Mutex<HashMap<IpAddr, usize>>);

/// A connection counted for its source until dropped.
pub(crate) struct SourceSlot {
    sources: Arc<Sources>,
    source: IpAddr,
}

impl Sources {
    /// Counts a connection from `ip`, or `None` at `limit`.
    pub(crate) fn take(self: &Arc<Self>, ip: IpAddr, limit: usize) -> Option<SourceSlot> {
        let source = source_of(ip);
        let mut map = self.0.lock().ok()?;
        let open = map.entry(source).or_insert(0);
        if *open >= limit {
            return None;
        }
        *open += 1;
        Some(SourceSlot {
            sources: self.clone(),
            source,
        })
    }

    fn open(&self, ip: IpAddr) -> usize {
        self.0
            .lock()
            .map_or(0, |m| m.get(&source_of(ip)).copied().unwrap_or(0))
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        if let Ok(mut map) = self.sources.0.lock()
            && let Some(open) = map.get_mut(&self.source)
        {
            *open = open.saturating_sub(1);
            if *open == 0 {
                map.remove(&self.source);
            }
        }
    }
}

/// At most one log line a minute for a noisy event; the others are
/// counted and reported by the next line.
#[derive(Debug, Default)]
pub struct LogBudget(Mutex<(Option<u64>, u64)>);

impl LogBudget {
    /// An event at `now` (Unix seconds): `Some(n)` to log it, `n` being the
    /// events left unlogged since the previous line; `None` to count it.
    pub fn take(&self, now: u64) -> Option<u64> {
        let mut state = self.0.lock().ok()?;
        // A clock set back does not silence the event for longer.
        if state.0.is_some_and(|last| now.abs_diff(last) < 60) {
            state.1 = state.1.saturating_add(1);
            return None;
        }
        let unlogged = state.1;
        *state = (Some(now), 0);
        Some(unlogged)
    }
}

/// Length of the sliding window of [`Attempts`], in seconds.
const WINDOW_SECONDS: u64 = 60;
/// One bucket per second of the window.
const BUCKETS: usize = 60;

/// Attempts per source, over a sliding window of one minute.
///
/// A source never gets more than `per_minute` attempts admitted in any
/// 60 consecutive seconds (at the one-second resolution of the clock). A
/// window fixed to the minute of the clock would admit twice as many
/// across a minute boundary, two seconds apart.
#[derive(Debug)]
pub struct Attempts {
    per_minute: u16,
    map: Mutex<HashMap<IpAddr, Window>>,
}

/// The attempts of one source admitted in the last [`WINDOW_SECONDS`]:
/// one counter per second, indexed by the second modulo [`BUCKETS`].
#[derive(Debug)]
struct Window {
    /// Latest second seen; the buckets after it are stale.
    last: u64,
    counts: [u16; BUCKETS],
    /// A refusal was returned since the last admitted attempt.
    refusing: bool,
}

impl Window {
    fn new(now: u64) -> Self {
        Self {
            last: now,
            counts: [0; BUCKETS],
            refusing: false,
        }
    }

    /// Moves the window to `now`, emptying the seconds that left it. A clock
    /// that goes back keeps the window where it is: counts are never
    /// forgotten early.
    fn advance(&mut self, now: u64) {
        if now <= self.last {
            return;
        }
        if now - self.last >= WINDOW_SECONDS {
            self.counts = [0; BUCKETS];
        } else {
            for second in self.last + 1..=now {
                self.counts[bucket(second)] = 0;
            }
        }
        self.last = now;
    }

    fn admitted(&self) -> u32 {
        self.counts.iter().map(|&c| u32::from(c)).sum()
    }

    /// Nothing admitted is left in the window at `now`.
    fn is_empty_at(&self, now: u64) -> bool {
        now.saturating_sub(self.last) >= WINDOW_SECONDS || self.admitted() == 0
    }
}

fn bucket(second: u64) -> usize {
    // The remainder is below BUCKETS (60): the cast is exact.
    #[expect(clippy::cast_possible_truncation)]
    let index = (second % BUCKETS as u64) as usize;
    index
}

/// The decision of the limiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Go on.
    Allowed,
    /// Refused; `first` is set for the first refusal since the last
    /// admitted attempt, which is the only one logged.
    Refused {
        /// First refusal of this source since its last admitted attempt.
        first: bool,
    },
}

impl Attempts {
    /// A limiter of `per_minute` attempts (configured from 1 to 600, held to
    /// `u16::MAX`).
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute: u16::try_from(per_minute).unwrap_or(u16::MAX),
            map: Mutex::new(HashMap::new()),
        }
    }

    /// Counts an attempt of `ip` at `now` (Unix seconds), for its source
    /// ([`source_of`]). Only admitted attempts fill the window: a source
    /// that keeps trying while refused is admitted again once its oldest
    /// admitted attempt is a minute old.
    ///
    /// When [`MAX_TRACKED_ADDRESSES`] sources are followed with attempts
    /// still in their window, a new one is refused: the limiter fails closed
    /// rather than forget the counts.
    pub fn admit(&self, ip: IpAddr, now: u64) -> Admission {
        let ip = source_of(ip);
        let Ok(mut map) = self.map.lock() else {
            return Admission::Refused { first: false };
        };
        if !map.contains_key(&ip) && map.len() >= MAX_TRACKED_ADDRESSES {
            map.retain(|_, w| !w.is_empty_at(now));
            if map.len() >= MAX_TRACKED_ADDRESSES {
                return Admission::Refused { first: false };
            }
        }
        let window = map.entry(ip).or_insert_with(|| Window::new(now));
        window.advance(now);
        if window.admitted() < u32::from(self.per_minute) {
            let slot = &mut window.counts[bucket(window.last)];
            *slot = slot.saturating_add(1);
            window.refusing = false;
            Admission::Allowed
        } else {
            let first = !window.refusing;
            window.refusing = true;
            Admission::Refused { first }
        }
    }
}

struct Shared<A> {
    authenticator: Arc<A>,
    attempts: Arc<Attempts>,
    limits: Limits,
    sources: Arc<Sources>,
    connection_logs: LogBudget,
    tls_logs: LogBudget,
}

/// The bound login listener. Dropping it does not stop it: call
/// [`LoginListener::close`].
#[derive(Debug)]
pub struct LoginListener {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl LoginListener {
    /// Binds `addr` and serves the API with `tls` (from
    /// `ostena_crypto::tls::server_config`, ALPN `http/1.1`).
    ///
    /// # Errors
    ///
    /// [`CoreError::Startup`] if the address cannot be bound.
    pub async fn bind<A: Authenticator>(
        addr: SocketAddr,
        tls: Arc<ServerConfig>,
        limits: Limits,
        authenticator: Arc<A>,
    ) -> Result<Self, CoreError> {
        let attempts = Arc::new(Attempts::new(limits.attempts_per_minute));
        Self::bind_sharing(addr, tls, limits, authenticator, attempts).await
    }

    /// As [`LoginListener::bind`], counting the attempts in `attempts`,
    /// shared with the web listener (ADR-0020): one counter per source for
    /// both.
    ///
    /// # Errors
    ///
    /// [`CoreError::Startup`] if the address cannot be bound.
    pub async fn bind_sharing<A: Authenticator>(
        addr: SocketAddr,
        tls: Arc<ServerConfig>,
        limits: Limits,
        authenticator: Arc<A>,
        attempts: Arc<Attempts>,
    ) -> Result<Self, CoreError> {
        let startup =
            |e: std::io::Error| CoreError::Startup(format!("écouteur de connexion {addr} : {e}"));
        let listener = TcpListener::bind(addr).await.map_err(startup)?;
        let addr = listener.local_addr().map_err(startup)?;
        let shared = Arc::new(Shared {
            authenticator,
            attempts,
            limits,
            sources: Arc::default(),
            connection_logs: LogBudget::default(),
            tls_logs: LogBudget::default(),
        });
        let task = tokio::spawn(accept(listener, TlsAcceptor::from(tls), shared));
        tracing::info!(
            event = "login.listener_started",
            listener = %addr,
            "écouteur de connexion démarré"
        );
        Ok(Self { addr, task })
    }

    /// The bound address.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops accepting; exchanges in progress end within their bounds.
    pub fn close(&self) {
        self.task.abort();
    }
}

async fn accept<A: Authenticator>(listener: TcpListener, tls: TlsAcceptor, shared: Arc<Shared<A>>) {
    let slots = Arc::new(Semaphore::new(shared.limits.max_connections));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                tracing::warn!(event = "login.accept_failed", error = %e, "acceptation impossible");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(source) = shared
            .sources
            .take(peer.ip(), shared.limits.connections_per_source)
        else {
            connection_limited(&shared, peer, "source");
            drop(stream);
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            connection_limited(&shared, peer, "total");
            drop(stream);
            continue;
        };
        let tls = tls.clone();
        let shared = shared.clone();
        tokio::spawn(async move {
            serve(stream, peer, tls, shared).await;
            drop(slot);
            drop(source);
        });
    }
}

/// `login.connection_limited`, at most once a minute.
fn connection_limited<A>(shared: &Shared<A>, peer: SocketAddr, limit: &'static str) {
    if let Some(unlogged) = shared.connection_logs.take(unix_now()) {
        tracing::warn!(
            event = "login.connection_limited",
            peer = %peer,
            limit,
            total = shared.limits.max_connections,
            per_source = shared.limits.connections_per_source,
            open_from_source = shared.sources.open(peer.ip()),
            unlogged,
            "connexion refusée : limite de connexions atteinte (au plus une ligne par minute)"
        );
    }
}

/// `login.tls_refused`, at most once a minute.
fn tls_refused<A>(shared: &Shared<A>, peer: SocketAddr, error: &dyn std::fmt::Display) {
    if let Some(unlogged) = shared.tls_logs.take(unix_now()) {
        tracing::info!(
            event = "login.tls_refused",
            peer = %peer,
            error = %error,
            unlogged,
            "poignée de main TLS refusée (au plus une ligne par minute)"
        );
    }
}

async fn serve<A: Authenticator>(
    stream: TcpStream,
    peer: SocketAddr,
    tls: TlsAcceptor,
    shared: Arc<Shared<A>>,
) {
    let _ = stream.set_nodelay(true);
    let limits = shared.limits;
    let stream = match tokio::time::timeout(limits.handshake_timeout, tls.accept(stream)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            tls_refused(&shared, peer, &e);
            return;
        }
        Err(_) => {
            tls_refused(&shared, peer, &"délai dépassé");
            return;
        }
    };
    let service = hyper::service::service_fn(move |request| {
        let shared = shared.clone();
        async move { Ok::<_, Infallible>(route(request, peer, &shared).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .keep_alive(false)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_BUFFER);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    if tokio::time::timeout(limits.exchange_timeout, connection)
        .await
        .is_err()
    {
        tracing::info!(event = "login.exchange_timeout", peer = %peer, "échange interrompu : délai dépassé");
    }
}

fn json_response(status: StatusCode, body: Vec<u8>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn error_response(error: &ApiError) -> Response<Full<Bytes>> {
    let body = ErrorResponse {
        protocol: login::PROTOCOL,
        code: error.code.as_str().to_owned(),
        message: error.message.clone(),
    };
    json_response(
        error.status(),
        serde_json::to_vec(&body).unwrap_or_default(),
    )
}

fn bad_request(message: impl Into<String>, status: StatusCode) -> ApiError {
    ApiError::new(ApiCode::BadRequest, message).with_status(status)
}

fn wire_error(error: &WireError) -> ApiError {
    match error {
        WireError::TooLarge => bad_request(error.to_string(), StatusCode::PAYLOAD_TOO_LARGE),
        WireError::Protocol(_) => ApiError::new(ApiCode::Protocol, error.to_string()),
        WireError::Field("p256_public", _) => ApiError::new(ApiCode::PublicKey, error.to_string()),
        WireError::Json(_) | WireError::Field(..) => {
            bad_request(error.to_string(), StatusCode::BAD_REQUEST)
        }
    }
}

/// Reads the body into a buffer the caller wipes, refusing more than
/// [`login::MAX_BODY`] bytes. The caller reserves [`login::MAX_BODY`]
/// bytes: the buffer never moves, so no copy of the secrets is left behind
/// by a reallocation. hyper's own read buffer is out of reach.
async fn read_body(body: Incoming, out: &mut Vec<u8>) -> Result<(), ApiError> {
    let mut body = body;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| bad_request(e.to_string(), StatusCode::BAD_REQUEST))?;
        if let Ok(data) = frame.into_data() {
            if out.len() + data.len() > login::MAX_BODY {
                return Err(bad_request(
                    WireError::TooLarge.to_string(),
                    StatusCode::PAYLOAD_TOO_LARGE,
                ));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(())
}

async fn route<A: Authenticator>(
    request: Request<Incoming>,
    peer: SocketAddr,
    shared: &Shared<A>,
) -> Response<Full<Bytes>> {
    match handle(request, peer, shared).await {
        Ok(response) => response,
        Err(error) => error_response(&error),
    }
}

/// `200` with `response` as JSON.
/// The JSON answer of `run` for a parsed request, or the parse error.
async fn json_answer<R, T: serde::Serialize, F: Future<Output = Result<T, ApiError>>>(
    parsed: Result<R, WireError>,
    run: impl FnOnce(R) -> F,
) -> Result<Response<Full<Bytes>>, ApiError> {
    match parsed {
        Ok(request) => run(request).await.and_then(|response| ok_json(&response)),
        Err(e) => Err(wire_error(&e)),
    }
}

fn ok_json<T: serde::Serialize>(response: &T) -> Result<Response<Full<Bytes>>, ApiError> {
    serde_json::to_vec(response)
        .map(|b| json_response(StatusCode::OK, b))
        .map_err(|_| ApiError::unavailable())
}

/// `POST /v1/device/token`.
async fn poll<A: Authenticator>(
    request: Request<Incoming>,
    peer: SocketAddr,
    shared: &Shared<A>,
) -> Result<Response<Full<Bytes>>, ApiError> {
    let mut body = Vec::with_capacity(login::MAX_BODY);
    let result = match read_body(request.into_body(), &mut body).await {
        Err(e) => Err(e),
        Ok(()) => match DeviceTokenRequest::parse(&body) {
            Ok(request) => shared
                .authenticator
                .device_token(request, peer)
                .await
                .and_then(|response| ok_json(&response)),
            Err(e) => Err(wire_error(&e)),
        },
    };
    body.zeroize();
    result
}

/// `POST /v1/audit/user-export`: the document, as the core built it.
async fn user_export<A: Authenticator>(
    body: &[u8],
    peer: SocketAddr,
    shared: &Shared<A>,
) -> Result<Response<Full<Bytes>>, ApiError> {
    match UserExportRequest::parse(body) {
        Ok(r) => shared
            .authenticator
            .user_export(r, peer)
            .await
            .map(|document| json_response(StatusCode::OK, document)),
        Err(e) => Err(wire_error(&e)),
    }
}

/// `POST /v1/audit/access-at`: the document, as the core built it.
async fn access_at<A: Authenticator>(
    body: &[u8],
    peer: SocketAddr,
    shared: &Shared<A>,
) -> Result<Response<Full<Bytes>>, ApiError> {
    match AccessAtRequest::parse(body) {
        Ok(r) => shared
            .authenticator
            .access_at(r, peer)
            .await
            .map(|document| json_response(StatusCode::OK, document)),
        Err(e) => Err(wire_error(&e)),
    }
}

/// Whether the body is announced as `application/json`, with or without a
/// parameter.
fn is_json(headers: &hyper::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
}

async fn handle<A: Authenticator>(
    request: Request<Incoming>,
    peer: SocketAddr,
    shared: &Shared<A>,
) -> Result<Response<Full<Bytes>>, ApiError> {
    let path = request.uri().path();
    let is_login = path == login::LOGIN_PATH;
    let is_hosts = path == login::SSH_HOSTS_PATH;
    let is_authorize = path == DEVICE_AUTHORIZE_PATH;
    let is_name_hmac = path == login::NAME_HMAC_PATH;
    let is_user_export = path == login::USER_EXPORT_PATH;
    let is_access_at = path == ACCESS_AT_PATH;
    // A poll carries a random device code of 256 bits, and the core makes
    // it wait its interval: it does not spend the attempts of the address.
    let is_poll = path == DEVICE_TOKEN_PATH;
    if !is_login
        && !is_hosts
        && !is_authorize
        && !is_name_hmac
        && !is_user_export
        && !is_access_at
        && !is_poll
        && path != login::LOGOUT_PATH
    {
        return Err(bad_request("route inconnue", StatusCode::NOT_FOUND));
    }
    if request.method() != Method::POST {
        return Err(bad_request(
            "méthode non permise : POST attendu",
            StatusCode::METHOD_NOT_ALLOWED,
        ));
    }
    if !is_json(request.headers()) {
        return Err(bad_request(
            "type de contenu application/json attendu",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ));
    }
    if is_poll {
        return poll(request, peer, shared).await;
    }
    if let Admission::Refused { first } = shared.attempts.admit(peer.ip(), unix_now()) {
        if first {
            tracing::warn!(
                event = "login.rate_limited",
                peer = %peer,
                limit = shared.limits.attempts_per_minute,
                "tentatives refusées pour cette adresse : limite atteinte sur la dernière minute"
            );
        }
        return Err(ApiError::new(
            ApiCode::RateLimited,
            "trop de tentatives depuis cette adresse, réessayez dans une minute",
        ));
    }
    let mut body = Vec::with_capacity(login::MAX_BODY);
    let read = read_body(request.into_body(), &mut body).await;
    let result = match read {
        Err(e) => Err(e),
        Ok(()) if is_login => {
            json_answer(LoginRequest::parse(&body), |r| {
                shared.authenticator.login(r, peer)
            })
            .await
        }
        Ok(()) if is_authorize => {
            json_answer(DeviceAuthorizeRequest::parse(&body), |r| {
                shared.authenticator.device_authorize(r, peer)
            })
            .await
        }
        Ok(()) if is_name_hmac => {
            json_answer(NameHmacRequest::parse(&body), |r| {
                shared.authenticator.name_hmac(r, peer)
            })
            .await
        }
        Ok(()) if is_user_export => user_export(&body, peer, shared).await,
        Ok(()) if is_access_at => access_at(&body, peer, shared).await,
        Ok(()) if is_hosts => {
            json_answer(SshHostsRequest::parse(&body), |r| {
                shared.authenticator.ssh_hosts(r, peer)
            })
            .await
        }
        Ok(()) => match LogoutRequest::parse(&body) {
            Ok(request) => shared.authenticator.logout(request, peer).await.map(|()| {
                let mut response = Response::new(Full::new(Bytes::new()));
                *response.status_mut() = StatusCode::NO_CONTENT;
                response
                    .headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response
            }),
            Err(e) => Err(wire_error(&e)),
        },
    };
    body.zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable() {
        let all = [
            ApiCode::InvalidCredentials,
            ApiCode::RateLimited,
            ApiCode::BadRequest,
            ApiCode::PublicKey,
            ApiCode::Protocol,
            ApiCode::Unavailable,
            ApiCode::DevicePending,
            ApiCode::DeviceSlowDown,
            ApiCode::DeviceExpired,
            ApiCode::DeviceDenied,
            ApiCode::ExportTooLarge,
            ApiCode::UnknownPerson,
        ];
        let codes: Vec<_> = all.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            codes,
            [
                "AUTH-E001",
                "AUTH-E002",
                "AUTH-E003",
                "AUTH-E004",
                "AUTH-E005",
                "AUTH-E006",
                "AUTH-E007",
                "AUTH-E008",
                "AUTH-E009",
                "AUTH-E010",
                "AUTH-E011",
                "AUTH-E012"
            ]
        );
        assert_eq!(
            ApiError::invalid_credentials().to_string(),
            "[AUTH-E001] identifiants invalides ou compte indisponible"
        );
    }

    #[test]
    fn attempts_per_window() {
        let a = Attempts::new(3);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        for _ in 0..3 {
            assert_eq!(a.admit(ip, 600), Admission::Allowed);
        }
        assert_eq!(a.admit(ip, 610), Admission::Refused { first: true });
        assert_eq!(a.admit(ip, 619), Admission::Refused { first: false });
        assert_eq!(a.admit(other, 619), Admission::Allowed);
        // A minute after the admitted attempts, the source starts afresh.
        assert_eq!(a.admit(ip, 659), Admission::Refused { first: false });
        assert_eq!(a.admit(ip, 660), Admission::Allowed);
        assert_eq!(a.admit(ip, 660), Admission::Allowed);
        assert_eq!(a.admit(ip, 661), Admission::Allowed);
        assert_eq!(a.admit(ip, 662), Admission::Refused { first: true });
    }

    #[test]
    fn attempts_slide_across_minute_boundaries() {
        // Two attempts at the end of a clock minute leave none for the
        // start of the next one: the window slides, it is not reset.
        let a = Attempts::new(2);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(a.admit(ip, 119), Admission::Allowed);
        assert_eq!(a.admit(ip, 119), Admission::Allowed);
        for now in 120..179 {
            assert_eq!(
                a.admit(ip, now),
                Admission::Refused { first: now == 120 },
                "{now}"
            );
        }
        assert_eq!(a.admit(ip, 179), Admission::Allowed);
        assert_eq!(a.admit(ip, 179), Admission::Allowed);
        assert_eq!(a.admit(ip, 180), Admission::Refused { first: true });
        // Spread attempts leave the window one by one.
        let b = Attempts::new(2);
        assert_eq!(b.admit(ip, 100), Admission::Allowed);
        assert_eq!(b.admit(ip, 130), Admission::Allowed);
        assert_eq!(b.admit(ip, 159), Admission::Refused { first: true });
        assert_eq!(b.admit(ip, 160), Admission::Allowed);
        assert_eq!(b.admit(ip, 189), Admission::Refused { first: true });
        assert_eq!(b.admit(ip, 190), Admission::Allowed);
        // A clock that goes back keeps the counts.
        assert_eq!(b.admit(ip, 150), Admission::Refused { first: true });
        // After a long silence the window is empty.
        assert_eq!(b.admit(ip, 10_000), Admission::Allowed);
    }

    proptest::proptest! {
        #[test]
        fn no_minute_admits_more_than_the_limit(
            limit in 1u32..6,
            steps in proptest::collection::vec(0u64..30, 1..200),
        ) {
            let a = Attempts::new(limit);
            let ip: IpAddr = "192.0.2.1".parse().unwrap();
            let mut now = 1_000;
            let mut admitted = Vec::new();
            for step in steps {
                now += step;
                if a.admit(ip, now) == Admission::Allowed {
                    admitted.push(now);
                }
            }
            for (i, &t) in admitted.iter().enumerate() {
                let in_minute = admitted[i..].iter().take_while(|&&u| u < t + 60).count();
                proptest::prop_assert!(in_minute <= limit as usize, "{admitted:?}");
            }
        }
    }

    #[test]
    fn ipv6_sources_are_64_prefixes() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(source_of(a), "2001:db8:1:2::".parse::<IpAddr>().unwrap());
        assert_eq!(source_of(a), source_of(b));
        assert_ne!(source_of(a), source_of(other));
        // IPv4, plain or mapped, is one address.
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(source_of(v4), v4);
        assert_eq!(source_of("::ffff:192.0.2.1".parse().unwrap()), v4);
        assert_ne!(source_of("192.0.2.2".parse().unwrap()), v4);
        // The limiter counts the prefix.
        let limiter = Attempts::new(2);
        assert_eq!(limiter.admit(a, 60), Admission::Allowed);
        assert_eq!(limiter.admit(b, 60), Admission::Allowed);
        assert_eq!(limiter.admit(a, 60), Admission::Refused { first: true });
        assert_eq!(limiter.admit(other, 60), Admission::Allowed);
    }

    #[test]
    fn connections_are_capped_per_source() {
        let sources = Arc::new(Sources::default());
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::2".parse().unwrap();
        let held: Vec<_> = (0..CONNECTIONS_PER_SOURCE)
            .map(|i| sources.take(if i % 2 == 0 { a } else { b }, CONNECTIONS_PER_SOURCE))
            .collect();
        assert!(held.iter().all(Option::is_some));
        assert!(sources.take(a, CONNECTIONS_PER_SOURCE).is_none());
        assert!(
            sources
                .take("2001:db8:0:1::1".parse().unwrap(), CONNECTIONS_PER_SOURCE)
                .is_some()
        );
        assert_eq!(sources.open(a), CONNECTIONS_PER_SOURCE);
        drop(held);
        assert_eq!(sources.open(a), 0);
        assert!(sources.0.lock().unwrap().is_empty());
        assert!(sources.take(b, CONNECTIONS_PER_SOURCE).is_some());
    }

    #[test]
    fn noisy_logs_are_one_line_a_minute() {
        let budget = LogBudget::default();
        assert_eq!(budget.take(120), Some(0));
        for t in 121..=179 {
            assert_eq!(budget.take(t), None);
        }
        // The next minute logs once, with the count left unlogged.
        assert_eq!(budget.take(180), Some(59));
        assert_eq!(budget.take(181), None);
        assert_eq!(budget.take(600), Some(1));
    }

    #[test]
    fn attempts_fail_closed_when_full() {
        let a = Attempts::new(1);
        for i in 0..MAX_TRACKED_ADDRESSES {
            let ip = IpAddr::from(u32::try_from(i).unwrap().to_be_bytes());
            assert_eq!(a.admit(ip, 60), Admission::Allowed);
        }
        let late: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(a.admit(late, 60), Admission::Refused { first: false });
        // A known address is still counted, and the next window purges.
        assert_eq!(
            a.admit(IpAddr::from([0, 0, 0, 1]), 60),
            Admission::Refused { first: true }
        );
        assert_eq!(a.admit(late, 120), Admission::Allowed);
    }
}
