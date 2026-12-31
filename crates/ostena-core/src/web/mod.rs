//! The web listener of the core: the REST API of the portal and the portal
//! itself, embedded in the binary ([`portal`], ADR-0020).
//!
//! HTTP/1.1 on hyper, persistent connections, over TLS 1.3 built by
//! `ostena_crypto::tls::web_server_config` (hybrid groups only in
//! production). The routes are the static table of [`routes::ROUTES`]. For
//! each request, in this order:
//!
//! 1. the route is looked up; an unknown `/api/…` path answers `401`
//!    without a valid session, `404` only with one, so that an anonymous
//!    client cannot discover the routes;
//! 2. the session cookie is checked ([`session::decide`]): absent, unknown,
//!    revoked or expired is `WEB-E001`; idle or seen from another source
//!    also revokes the session;
//! 3. a method that changes state passes the CSRF checks: `Origin` exactly
//!    `core.web.origin` (`WEB-E002`), `Sec-Fetch-Site` `same-origin` when
//!    present and `Content-Type: application/json` (`WEB-E003`);
//! 4. the role (`WEB-E004`), then for a sensitive action an authentication
//!    of less than five minutes (`WEB-E007`);
//! 5. the activity is recorded unless the request is a background one,
//!    the body is read within its bound (`WEB-E006`) and the handler runs.
//!
//! Every response, refusals included, carries the security headers and
//! the CSP of [`SECURITY_HEADERS`], and no `Server` header. API responses
//! are never compressed and never cached. Logins and re-authentications
//! share the attempt limiter of `ostena login` (same counter per source);
//! the lockout is the account's, in the database.

pub mod alerts;
pub mod apps;
pub mod destinations;
pub mod discovery;
mod federation;
pub mod gateway;
pub mod gateways;
pub mod people;
pub mod pg;
pub mod portal;
pub mod requirements;
pub mod resume;
pub mod rights;
pub mod routes;
pub mod security;
pub mod session;
pub mod sso;
pub mod vault;
pub mod webauthn;

use std::collections::HashSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderMap, HeaderName,
    HeaderValue, ORIGIN, SET_COOKIE, WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use ostena_common::api::device::{DeviceDecisionRequest, DeviceLookupRequest};
use ostena_common::api::journal::JournalRequest;
use ostena_common::api::search::SearchRequest;
use ostena_common::api::supervision::{MessageRequest, ReasonRequest};
use ostena_common::api::web::{
    AccessGrant, AccessProtocol, AccessRequest, ErrorBody, LogoutRedirect, NegotiateRequest,
    ReauthenticateRequest, RevokeRequest, SessionRequest, WireError,
};
use ostena_common::config::CoreWebConfig;
use ostena_crypto::tls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroize;

use crate::api::{Admission, ApiCode, ApiError, Attempts, LogBudget, Sources, source_of};
use crate::error::CoreError;
use crate::store::unix_now;
use routes::{Access, Handler, Params, Route};
use session::{SessionEnd, SessionRecord, Verdict, WebBackend};

/// The `OpenAPI` document of the API (ADR-0020), served to sessions.
pub const OPENAPI: &str = include_str!("../../api/openapi.json");

/// The content security policy of every response (ADR-0020, § 3).
pub const CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
    style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self'; \
    manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; \
    require-trusted-types-for 'script'; trusted-types svelte-trusted-html; report-to csp";

/// Every browser feature refused, except the clipboard, full screen, the
/// keyboard map and WebAuthn (ADR-0021), for the portal itself.
pub const PERMISSIONS_POLICY: &str = "accelerometer=(), ambient-light-sensor=(), \
    autoplay=(), battery=(), bluetooth=(), camera=(), display-capture=(), \
    document-domain=(), encrypted-media=(), gamepad=(), geolocation=(), gyroscope=(), \
    hid=(), idle-detection=(), local-fonts=(), magnetometer=(), microphone=(), midi=(), \
    payment=(), picture-in-picture=(), screen-wake-lock=(), serial=(), usb=(), \
    web-share=(), xr-spatial-tracking=(), clipboard-read=(self), clipboard-write=(self), \
    fullscreen=(self), keyboard-map=(self), publickey-credentials-create=(self), \
    publickey-credentials-get=(self)";

/// The headers of every response.
pub const SECURITY_HEADERS: &[(&str, &str)] = &[
    (
        "strict-transport-security",
        "max-age=63072000; includeSubDomains",
    ),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-embedder-policy", "require-corp"),
    ("cross-origin-resource-policy", "same-origin"),
    ("origin-agent-cluster", "?1"),
    ("x-frame-options", "DENY"),
    ("permissions-policy", PERMISSIONS_POLICY),
    ("content-security-policy", CSP),
    ("reporting-endpoints", "csp=\"/api/v1/csp-report\""),
];

/// Stable codes of the web listener (ADR-0020).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WebCode {
    /// Session absent, unknown, expired or revoked.
    NoSession,
    /// `Origin` absent or foreign.
    Origin,
    /// Cross-site request (`Sec-Fetch-Site`, content type).
    CrossSite,
    /// Role missing.
    Role,
    /// Unknown route (with a session only).
    NotFound,
    /// Invalid or too large body.
    Body,
    /// Fresh authentication required.
    Reauthenticate,
    /// No portal in this binary.
    NoPortal,
    /// Second factor due (a session opened by an identity provider).
    SecondFactor,
    /// `Authorization: Negotiate` absent or not base64: answered with
    /// `WWW-Authenticate: Negotiate`, so that the browser sends its ticket.
    Negotiate,
    /// Fresh authentication required from a session of an identity source,
    /// which has no local factor the portal can ask again.
    SourceReauthenticate,
    /// A recording that the portal does not serve: larger than its limit,
    /// or no longer the file that was sealed (ADR-0023).
    Recording,
    /// The replay of another user's session needs a reason (plan M3, R8).
    ReplayReason,
    /// Too many windows of recordings are being read or sent (PT-M3-03).
    ReplayBusy,
}

impl WebCode {
    /// Every code.
    pub const ALL: [Self; 14] = [
        Self::NoSession,
        Self::Origin,
        Self::CrossSite,
        Self::Role,
        Self::NotFound,
        Self::Body,
        Self::Reauthenticate,
        Self::NoPortal,
        Self::SecondFactor,
        Self::Negotiate,
        Self::SourceReauthenticate,
        Self::Recording,
        Self::ReplayReason,
        Self::ReplayBusy,
    ];

    /// The code, e.g. `WEB-E001`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSession => "WEB-E001",
            Self::Origin => "WEB-E002",
            Self::CrossSite => "WEB-E003",
            Self::Role => "WEB-E004",
            Self::NotFound => "WEB-E005",
            Self::Body => "WEB-E006",
            Self::Reauthenticate => "WEB-E007",
            Self::NoPortal => "WEB-E008",
            Self::SecondFactor => "WEB-E009",
            Self::Negotiate => "WEB-E010",
            Self::SourceReauthenticate => "WEB-E011",
            Self::Recording => "WEB-E012",
            Self::ReplayReason => "WEB-E013",
            Self::ReplayBusy => "WEB-E014",
        }
    }

    /// Its HTTP status (`WEB-E006` is 413 for a body too large).
    pub fn status(self) -> StatusCode {
        match self {
            Self::NoSession | Self::Reauthenticate | Self::SecondFactor | Self::Negotiate => {
                StatusCode::UNAUTHORIZED
            }
            Self::Origin | Self::CrossSite | Self::Role | Self::SourceReauthenticate => {
                StatusCode::FORBIDDEN
            }
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Body | Self::ReplayReason => StatusCode::BAD_REQUEST,
            Self::NoPortal | Self::ReplayBusy => StatusCode::SERVICE_UNAVAILABLE,
            Self::Recording => StatusCode::UNPROCESSABLE_ENTITY,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::NoSession => "session absente, expirée ou révoquée",
            Self::Origin => "origine de la requête absente ou étrangère au portail",
            Self::CrossSite => "requête intersite refusée",
            Self::Role => "rôle insuffisant",
            Self::NotFound => "route inconnue",
            Self::Body => "corps de requête invalide",
            Self::Reauthenticate => "authentification de moins de 5 minutes exigée",
            Self::NoPortal => "portail absent de ce binaire",
            Self::SecondFactor => "second facteur exigé avant cette action",
            Self::Negotiate => "ticket Kerberos attendu (Authorization: Negotiate)",
            Self::SourceReauthenticate => {
                "session d'une source d'identité : reconnexion par la source exigée pour cette action"
            }
            Self::Recording => "enregistrement trop grand pour être servi entier, ou altéré",
            Self::ReplayReason => {
                "motif obligatoire (10 à 256 caractères) pour rejouer la session d'un autre utilisateur"
            }
            Self::ReplayBusy => "trop de lectures d'enregistrements en cours, à réessayer",
        }
    }
}

/// A refusal of the web listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebError {
    status: StatusCode,
    code: &'static str,
    message: String,
    field: Option<&'static str>,
}

impl WebError {
    /// A refusal with its status, stable code and message (generic: the
    /// reason, if any, is for the audit chain).
    pub fn refused(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            field: None,
        }
    }

    /// The refusal, about `field` of the request.
    pub(crate) fn about(mut self, field: Option<&'static str>) -> Self {
        self.field = field;
        self
    }

    /// The stable code.
    pub fn code(&self) -> &'static str {
        self.code
    }

    pub(crate) fn body(error: &WireError) -> Self {
        let status = if *error == WireError::TooLarge {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::BAD_REQUEST
        };
        Self {
            status,
            code: WebCode::Body.as_str(),
            message: error.to_string(),
            field: match error {
                WireError::Field(field, _) => Some(field),
                WireError::Json(_) | WireError::TooLarge => None,
            },
        }
    }

    fn response(&self) -> Response<Full<Bytes>> {
        let body = ErrorBody {
            code: self.code.to_owned(),
            message: self.message.clone(),
            field: self.field.map(str::to_owned),
        };
        let mut response = json(self.status, &body);
        if self.code == WebCode::Negotiate.as_str() {
            response
                .headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Negotiate"));
        }
        response
    }
}

impl From<WebCode> for WebError {
    fn from(code: WebCode) -> Self {
        Self {
            status: code.status(),
            code: code.as_str(),
            message: code.message().to_owned(),
            field: None,
        }
    }
}

impl From<ApiError> for WebError {
    fn from(e: ApiError) -> Self {
        Self {
            status: e.status(),
            code: e.code.as_str(),
            message: e.message,
            field: None,
        }
    }
}

/// Settings of the web listener, from `[core.web]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSettings {
    /// The exact origin of the portal.
    pub origin: String,
    /// Longest browser session, seconds.
    pub session_secs: u64,
    /// Inactivity before a session ends, seconds.
    pub idle_secs: u64,
    /// Sessions are bound to their source.
    pub bind_source: bool,
    /// Simultaneous connections.
    pub max_connections: usize,
    /// Simultaneous connections from one source.
    pub connections_per_source: usize,
    /// TLS handshake.
    pub handshake_timeout: Duration,
    /// Reading the headers of a request.
    pub header_timeout: Duration,
    /// Longest connection, requests included.
    pub connection_timeout: Duration,
    /// A browser that reads nothing from its gateway session for this long
    /// is closed (`GTW-E004`).
    pub gateway_stall: Duration,
    /// How often the idle browser sessions are revoked.
    pub sweep_interval: Duration,
    /// The files of the portal: the ones embedded in the binary.
    pub portal: &'static portal::Portal,
    /// The public side of the web applications (`core.web.apps_domain`),
    /// if any (ADR-0030).
    pub apps: Option<crate::access::AppsSite>,
    /// The body of `GET /api/v1/notice`: the information notice of
    /// `[core.notice]`, serialised once.
    pub notice: Bytes,
}

impl WebSettings {
    /// The settings of `config`, with the fixed timeouts.
    pub fn from_config(config: &CoreWebConfig) -> Self {
        Self {
            origin: config.origin.clone(),
            session_secs: u64::from(config.session_max_hours.clamp(1, 8)) * 3600,
            idle_secs: u64::from(config.idle_minutes.clamp(5, 60)) * 60,
            bind_source: config.bind_source,
            max_connections: usize::try_from(config.max_connections).unwrap_or(256),
            connections_per_source: usize::try_from(config.connections_per_source).unwrap_or(16),
            apps: crate::access::AppsSite::of(config),
            ..Self::new(config.origin.clone())
        }
    }

    /// Default settings for `origin`.
    pub fn new(origin: String) -> Self {
        Self {
            origin,
            session_secs: 8 * 3600,
            idle_secs: 15 * 60,
            bind_source: true,
            max_connections: 256,
            connections_per_source: 16,
            handshake_timeout: Duration::from_secs(10),
            header_timeout: Duration::from_secs(10),
            connection_timeout: Duration::from_secs(300),
            gateway_stall: gateway::STALL,
            sweep_interval: Duration::from_secs(30),
            portal: &portal::EMBEDDED,
            apps: None,
            notice: notice_body(&ostena_common::config::Notice::template()),
        }
    }

    /// These settings with `notice` on the login page.
    #[must_use]
    pub fn with_notice(mut self, notice: &ostena_common::config::Notice) -> Self {
        self.notice = notice_body(notice);
        self
    }
}

fn notice_body(notice: &ostena_common::config::Notice) -> Bytes {
    Bytes::from(
        serde_json::to_vec(&ostena_common::api::web::NoticeBody::of(notice)).unwrap_or_default(),
    )
}

/// Most request headers.
const MAX_HEADERS: usize = 48;
/// Read buffer of a connection, which bounds the request head: room for
/// an `Authorization: Negotiate` token of 64 KiB (Windows tickets carry
/// their group list), grown only when a request needs it.
const MAX_BUFFER: usize = 96 * 1024;

struct Shared<B> {
    backend: Arc<B>,
    settings: WebSettings,
    attempts: Arc<Attempts>,
    sources: Arc<Sources>,
    connection_logs: LogBudget,
    tls_logs: LogBudget,
    csrf_logs: LogBudget,
    csp_logs: LogBudget,
    /// The web application sessions open (ADR-0030).
    apps: Arc<apps::AppSessions>,
    /// The readings under cumulated roles already recorded.
    cumulated: CumulatedReadings,
}

/// The login sessions whose reading under a cumulated role is recorded, by
/// role: the pages of the portal read again every few seconds, and one record
/// a turn would bury the others (ADR-0022, amended on 2026-12-27).
#[derive(Debug, Default)]
struct CumulatedReadings(Mutex<HashSet<(ostena_tunnel::Uuid, &'static str)>>);

impl CumulatedReadings {
    /// Past it, everything is forgotten, and recorded once more.
    const MAX: usize = 4_096;

    /// Whether this is the first reading of `session` under `role`.
    fn first(&self, session: ostena_tunnel::Uuid, role: &'static str) -> bool {
        let mut seen = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen.len() >= Self::MAX && !seen.contains(&(session, role)) {
            seen.clear();
        }
        seen.insert((session, role))
    }
}

/// The bound web listener. Dropping it does not stop it: call
/// [`WebListener::close`].
#[derive(Debug)]
pub struct WebListener {
    addr: SocketAddr,
    task: JoinHandle<()>,
    sweeper: JoinHandle<()>,
}

impl WebListener {
    /// Binds `addr` and serves the API with `tls` (from
    /// `ostena_crypto::tls::web_server_config`). `attempts` is the limiter
    /// shared with the login listener of `ostena login`.
    ///
    /// # Errors
    ///
    /// [`CoreError::Startup`] if the address cannot be bound.
    pub async fn bind<B: WebBackend>(
        addr: SocketAddr,
        tls: Arc<ServerConfig>,
        settings: WebSettings,
        backend: Arc<B>,
        attempts: Arc<Attempts>,
    ) -> Result<Self, CoreError> {
        let startup = |e: std::io::Error| CoreError::Startup(format!("écouteur web {addr} : {e}"));
        let listener = TcpListener::bind(addr).await.map_err(startup)?;
        let addr = listener.local_addr().map_err(startup)?;
        let shared = Arc::new(Shared {
            backend,
            settings,
            attempts,
            sources: Arc::default(),
            connection_logs: LogBudget::default(),
            tls_logs: LogBudget::default(),
            csrf_logs: LogBudget::default(),
            csp_logs: LogBudget::default(),
            apps: Arc::default(),
            cumulated: CumulatedReadings::default(),
        });
        let sweeper = tokio::spawn(sweep(shared.clone()));
        let task = tokio::spawn(accept(listener, TlsAcceptor::from(tls), shared));
        tracing::info!(event = "web.listener_started", listener = %addr, "écouteur web démarré");
        Ok(Self {
            addr,
            task,
            sweeper,
        })
    }

    /// The bound address.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops accepting; connections in progress end within their bounds.
    pub fn close(&self) {
        self.task.abort();
        self.sweeper.abort();
    }
}

/// Revokes the idle browser sessions every `sweep_interval`: their gateway
/// sessions are cut by the revocation, without waiting for a request.
async fn sweep<B: WebBackend>(shared: Arc<Shared<B>>) {
    let mut tick = tokio::time::interval(shared.settings.sweep_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tick.tick().await;
        match shared
            .backend
            .sweep(unix_now(), shared.settings.idle_secs)
            .await
        {
            Ok(0) => {}
            Ok(revoked) => tracing::info!(
                event = "web.sessions_swept",
                revoked,
                "sessions du portail inactives révoquées"
            ),
            Err(e) => tracing::warn!(event = "web.sweep_failed", "{e}"),
        }
    }
}

/// The relays of the upgraded connections of one TCP connection: awaited
/// before the connection releases its slot.
type Upgrades = Arc<Mutex<Vec<JoinHandle<()>>>>;

async fn accept<B: WebBackend>(listener: TcpListener, tls: TlsAcceptor, shared: Arc<Shared<B>>) {
    let slots = Arc::new(Semaphore::new(shared.settings.max_connections));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                tracing::warn!(event = "web.accept_failed", error = %e, "acceptation impossible");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let source = shared
            .sources
            .take(peer.ip(), shared.settings.connections_per_source);
        let slot = slots.clone().try_acquire_owned().ok();
        let (Some(source), Some(slot)) = (source, slot) else {
            if let Some(unlogged) = shared.connection_logs.take(unix_now()) {
                tracing::warn!(
                    event = "web.connection_limited",
                    peer = %peer,
                    unlogged,
                    "connexion refusée : limite de connexions atteinte (au plus une ligne par minute)"
                );
            }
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

async fn serve<B: WebBackend>(
    stream: TcpStream,
    peer: SocketAddr,
    tls: TlsAcceptor,
    shared: Arc<Shared<B>>,
) {
    let _ = stream.set_nodelay(true);
    let settings = shared.settings.clone();
    let stream = match tokio::time::timeout(settings.handshake_timeout, tls.accept(stream)).await {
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
    let upgrades = Upgrades::default();
    let relays = upgrades.clone();
    // The server name decides, with `Host`, between the portal and the
    // public hosts of the web applications (ADR-0030).
    let sni: Option<Arc<str>> = stream.get_ref().1.server_name().map(Arc::from);
    let service = hyper::service::service_fn(move |request| {
        let shared = shared.clone();
        let upgrades = upgrades.clone();
        let sni = sni.clone();
        async move {
            Ok::<_, Infallible>(dispatch(request, peer, sni.as_deref(), &shared, &upgrades).await)
        }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(settings.header_timeout)
        .keep_alive(true)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_BUFFER);
    let connection = builder
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    let _ = tokio::time::timeout(settings.connection_timeout, connection).await;
    // A gateway session keeps the connection slot and the source slot.
    let pending = relays.lock().map(|mut r| std::mem::take(&mut *r));
    for relay in pending.unwrap_or_default() {
        let _ = relay.await;
    }
}

fn tls_refused<B>(shared: &Shared<B>, peer: SocketAddr, error: &dyn std::fmt::Display) {
    if let Some(unlogged) = shared.tls_logs.take(unix_now()) {
        tracing::info!(
            event = "web.tls_refused",
            peer = %peer,
            error = %error,
            unlogged,
            "poignée de main TLS refusée (au plus une ligne par minute)"
        );
    }
}

fn json<T: serde::Serialize>(status: StatusCode, body: &T) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(
        serde_json::to_vec(body).unwrap_or_default(),
    )));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

/// Adds the security headers, and `Cache-Control: no-store` unless the
/// handler set another policy. The page that takes an answer to a SAML
/// application has a content policy and a referrer of its own.
fn secure(response: &mut Response<Full<Bytes>>) {
    let headers = response.headers_mut();
    let own = headers.contains_key(CONTENT_SECURITY_POLICY);
    for (name, value) in SECURITY_HEADERS {
        if own && headers.contains_key(*name) {
            continue;
        }
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    if !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// The portal and its API, or a public host of a web application.
async fn dispatch<B: WebBackend>(
    request: Request<Incoming>,
    peer: SocketAddr,
    sni: Option<&str>,
    shared: &Arc<Shared<B>>,
    upgrades: &Upgrades,
) -> Response<apps::AppBody> {
    match apps::destination(request.headers(), sni, shared.settings.apps.as_ref()) {
        apps::Destination::Portal => respond(request, peer, shared, upgrades)
            .await
            .map(|body| body.map_err(|never| match never {}).boxed_unsync()),
        apps::Destination::Misdirected => apps::refusal(apps::AppCode::Misdirected),
        apps::Destination::App(label, index) => {
            let page = apps::navigates(request.method(), request.headers());
            serve_app(request, peer, &label, index, shared, upgrades)
                .await
                .unwrap_or_else(|code| {
                    if page {
                        apps::refusal_page(code, &shared.settings.origin)
                    } else {
                        apps::refusal(code)
                    }
                })
        }
    }
}

/// A request to host `index` of the web application session `label`: its
/// launch, or a request relayed to the agent with the cookie of the host.
async fn serve_app<B: WebBackend>(
    request: Request<Incoming>,
    peer: SocketAddr,
    label: &str,
    index: usize,
    shared: &Arc<Shared<B>>,
    upgrades: &Upgrades,
) -> Result<Response<apps::AppBody>, apps::AppCode> {
    let site = shared
        .settings
        .apps
        .as_ref()
        .ok_or(apps::AppCode::Misdirected)?;
    let bind = shared.settings.bind_source;
    let path = request.uri().path();
    let launching = apps::is_launch(request.method(), path);
    let app = match shared.apps.find(label) {
        Some(app) if index < app.hosts => app,
        Some(_) if !launching => return Err(apps::AppCode::NoSession),
        None if shared.apps.was_refused(label) => return Err(apps::AppCode::Refused),
        None if !launching && !path.starts_with(apps::RESERVED_PREFIX) => {
            // Another core opened it, or its agent was away.
            match resume_app(request.headers(), peer, label, index, shared).await {
                Ok(app) => app,
                Err(apps::AppCode::Resuming) => {
                    return Ok(apps::resuming(request.method(), request.headers()));
                }
                Err(code) => return Err(code),
            }
        }
        None if !launching => return Err(apps::AppCode::Reserved),
        _ => return Err(apps::AppCode::Launch),
    };
    if launching {
        let (response, launched) =
            apps::launch(&app, index, site, request.uri().query(), peer.ip(), bind)?;
        shared
            .backend
            .keep_app_cookie(&app, index, launched.cookie)
            .await;
        shared.backend.web_app_launched(&app, &launched.host, peer);
        return Ok(response);
    }
    if path.starts_with(apps::RESERVED_PREFIX) {
        return Err(apps::AppCode::Reserved);
    }
    if !apps::admitted(&app, index, request.headers(), peer.ip(), bind) {
        return Err(apps::AppCode::NoSession);
    }
    match apps::relay(&app, request, upgrades).await {
        Err(apps::AppCode::Agent) => Err(apps::AppSessions::unanswered(&app).await),
        answered => answered,
    }
}

/// The application of `label`, that this core does not know, from what the
/// core that opened it kept (ADR-0041, section 9): the cookie of the host,
/// then the login session it was opened from, valid as for any request of
/// the portal and from this source, then the access decided again. The
/// requests of a page come together: one of them resumes, the others wait.
async fn resume_app<B: WebBackend>(
    headers: &HeaderMap,
    peer: SocketAddr,
    label: &str,
    index: usize,
    shared: &Arc<Shared<B>>,
) -> Result<Arc<apps::AppSession>, apps::AppCode> {
    use apps::AppCode::{NoSession, Resuming};
    let refused = |r: resume::Refused| if r.again { Resuming } else { NoSession };
    let cookie = session::cookie_secret(headers, apps::COOKIE_NAME).ok_or(NoSession)?;
    let cookie = ostena_crypto::sha256::digest(&cookie[..]);
    let backend = &shared.backend;
    let settings = &shared.settings;
    backend
        .find_app(label, index, cookie)
        .await
        .map_err(refused)?;
    let turn = shared.apps.turn(label);
    let _turn = turn.lock().await;
    if let Some(app) = shared.apps.find(label) {
        return Ok(app);
    }
    // Read again: the turn may have been long, and the session is over since.
    let found = backend
        .find_app(label, index, cookie)
        .await
        .map_err(refused)?;
    if settings.bind_source && source_of(peer.ip()) != found.app.source {
        return Err(NoSession);
    }
    let login = backend
        .find(found.login_cookie)
        .await
        .map_err(|_| Resuming)?
        .ok_or(NoSession)?;
    let valid = session::decide(
        &login,
        unix_now(),
        settings.idle_secs,
        settings.bind_source,
        source_of(peer.ip()),
    ) == Verdict::Valid;
    if !valid || login.second_factor_pending {
        return Err(NoSession);
    }
    let stream = backend
        .resume_app(&login, found.session, peer)
        .await
        .map_err(refused)?;
    let app = shared
        .apps
        .restore(found, &login, &stream)
        .ok_or(NoSession)?;
    watch_app(shared, login, peer, app.clone(), stream);
    Ok(app)
}

/// Watches the application `app` on its lifeline, in a task: its end is
/// recorded, and forgotten unless it can go on over another connection.
fn watch_app<B: WebBackend>(
    shared: &Shared<B>,
    session: SessionRecord,
    peer: SocketAddr,
    app: Arc<apps::AppSession>,
    stream: gateway::GatewayStream,
) {
    let backend = shared.backend.clone();
    let registry = shared.apps.clone();
    tokio::spawn(async move {
        let holds = stream.continuity != gateway::Continuity::Single;
        let (reason, over) = apps::watch_until_end(&app, stream.channel, stream.cut, holds).await;
        registry.close(&app.label);
        if over {
            backend.forget_app(app.session).await;
        }
        let ended = gateway::Relayed {
            reason,
            code: None,
            from_browser: 0,
            to_browser: 0,
        };
        backend
            .gateway_closed(&session, peer, (app.session, app.jti), &ended)
            .await;
    });
}

async fn respond<B: WebBackend>(
    request: Request<Incoming>,
    peer: SocketAddr,
    shared: &Arc<Shared<B>>,
    upgrades: &Upgrades,
) -> Response<Full<Bytes>> {
    let mut response = match handle(request, peer, shared, upgrades).await {
        Ok(response) => response,
        Err(error) => error.response(),
    };
    secure(&mut response);
    response
}

/// Whether the media type of `headers` is one of `types`.
pub(crate) fn content_type_is(headers: &HeaderMap, types: &[&str]) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| types.iter().any(|w| t.trim().eq_ignore_ascii_case(w)))
}

/// The CSRF checks of a method that changes state.
fn csrf<B>(headers: &HeaderMap, shared: &Shared<B>, peer: SocketAddr) -> Result<(), WebCode> {
    let mut origins = headers.get_all(ORIGIN).iter();
    let origin_ok = matches!(
        (origins.next(), origins.next()),
        (Some(o), None) if o.as_bytes() == shared.settings.origin.as_bytes()
    );
    let refusal = if !origin_ok {
        Some(WebCode::Origin)
    } else if headers
        .get("sec-fetch-site")
        .is_some_and(|s| s.as_bytes() != b"same-origin")
        || !content_type_is(headers, &["application/json"])
    {
        Some(WebCode::CrossSite)
    } else {
        None
    };
    let Some(code) = refusal else {
        return Ok(());
    };
    if let Some(unlogged) = shared.csrf_logs.take(unix_now()) {
        let event = if code == WebCode::Origin {
            "web.origin_refused"
        } else {
            "web.csrf_refused"
        };
        tracing::warn!(
            event,
            code = code.as_str(),
            peer = %peer,
            origin = ?headers.get(ORIGIN),
            sec_fetch_site = ?headers.get("sec-fetch-site"),
            unlogged,
            "requête refusée (au plus une ligne par minute)"
        );
    }
    Err(code)
}

/// The session presented by `headers`, decided at `now`; an idle session
/// or one seen from another source is revoked.
async fn authenticate<B: WebBackend>(
    headers: &HeaderMap,
    shared: &Shared<B>,
    peer: SocketAddr,
    now: u64,
) -> Result<SessionRecord, WebError> {
    let Some(digest) = session::presented(headers) else {
        return Err(WebCode::NoSession.into());
    };
    let Some(record) = shared.backend.find(digest).await? else {
        return Err(WebCode::NoSession.into());
    };
    let settings = &shared.settings;
    let verdict = session::decide(
        &record,
        now,
        settings.idle_secs,
        settings.bind_source,
        source_of(peer.ip()),
    );
    let end = match verdict {
        Verdict::Valid => return Ok(record),
        Verdict::Revoked | Verdict::Expired => None,
        Verdict::Idle => Some(SessionEnd::Idle),
        Verdict::SourceChanged => Some(SessionEnd::SourceChanged),
    };
    if let Some(end) = end
        && let Err(e) = shared.backend.end(&record, end, peer).await
    {
        tracing::error!(
            event = "web_session.end_failed",
            login_session = %record.login_session,
            error = %e,
            "session du portail non révoquée"
        );
    }
    Err(WebCode::NoSession.into())
}

/// Reads the body, refusing more than `max` bytes. Bodies that hold secrets
/// get their whole buffer at once, so that no reallocation leaves a copy;
/// the caller wipes it.
async fn read_body(body: Incoming, max: usize, secrets: bool) -> Result<Vec<u8>, WebError> {
    let mut out = if secrets {
        Vec::with_capacity(max)
    } else {
        Vec::new()
    };
    let mut body = body;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| WebError::from(WebCode::Body))?;
        if let Ok(data) = frame.into_data() {
            if out.len() + data.len() > max {
                out.zeroize();
                return Err(WebError::body(&WireError::TooLarge));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

/// A file of the portal, outside the route table: public, `GET` only;
/// `503` `WEB-E008` without a portal in the binary.
fn serve_portal(
    settings: &WebSettings,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<Response<Full<Bytes>>, WebError> {
    if method != Method::GET {
        return Err(WebCode::NotFound.into());
    }
    if !settings.portal.is_present() {
        return Err(WebCode::NoPortal.into());
    }
    settings
        .portal
        .find(path)
        .map(|asset| portal::serve(asset, headers))
        .ok_or_else(|| WebError {
            status: StatusCode::NOT_FOUND,
            code: WebCode::NotFound.as_str(),
            message: "fichier du portail inconnu".into(),
            field: None,
        })
}

async fn handle<B: WebBackend>(
    request: Request<Incoming>,
    peer: SocketAddr,
    shared: &Arc<Shared<B>>,
    upgrades: &Upgrades,
) -> Result<Response<Full<Bytes>>, WebError> {
    let now = unix_now();
    let path = request.uri().path();
    let Some((route, params)) = routes::find(request.method(), path) else {
        if !path.starts_with("/api/") {
            return serve_portal(&shared.settings, request.method(), path, request.headers());
        }
        // An anonymous client cannot tell an unknown route from a known one.
        authenticate(request.headers(), shared, peer, now).await?;
        return Err(WebCode::NotFound.into());
    };
    if route.handler == Handler::Gateway {
        return open_gateway(request, peer, shared, upgrades, now).await;
    }
    let mut session = match route.access {
        Access::Public => None,
        Access::Session | Access::May(_) => {
            Some(authenticate(request.headers(), shared, peer, now).await?)
        }
    };
    if route.csrf && route.method != routes::Verb::Get {
        csrf(request.headers(), shared, peer)?;
    }
    if session.as_ref().is_some_and(|s| s.second_factor_pending)
        && !matches!(
            route.handler,
            Handler::WhoAmI | Handler::Logout | Handler::SecondFactor
        )
    {
        return Err(WebCode::SecondFactor.into());
    }
    if let (Access::May(permissions), Some(s)) = (route.access, &session) {
        // A permission limited to a group only opens what keeps to it
        // (ADR-0057): the other routes never look at the limit.
        let role = permissions
            .iter()
            .find(|&&p| s.may(p) && (s.limit(p).is_none() || route.handler.keeps_to_a_scope()))
            .ok_or(WebCode::Role)?
            .role();
        // The use of a cumulated role is recorded (ADR-0022): every change,
        // and the first reading of a login session under each role.
        if cumulates(&s.roles())
            && (!reads(route) || shared.cumulated.first(s.login_session, role.as_str()))
        {
            let used = format!("{} {}", route.method.method(), route.path);
            shared.backend.role_cumulation_used(s, role, &used, peer);
        }
    }
    if let Some(s) = &mut session {
        if route.fresh
            && now.saturating_sub(s.authenticated_at)
                > route.fresh_secs(s.identity_source.is_none())
        {
            // A session of an identity source has no local factor to ask
            // again: it signs in again at its source (ADR-0020, PR 15).
            return Err(if s.identity_source.is_some() {
                WebCode::SourceReauthenticate
            } else {
                WebCode::Reauthenticate
            }
            .into());
        }
        let background = request
            .headers()
            .get(session::BACKGROUND_HEADER)
            .is_some_and(|v| v.as_bytes() == b"1");
        if !background && now >= s.last_activity_at.saturating_add(session::TOUCH_SECS) {
            shared.backend.touch(s.login_session, now).await?;
            s.last_activity_at = now;
        }
    }
    let secrets = matches!(
        route.handler,
        Handler::Login
            | Handler::Reauthenticate
            | Handler::SecondFactor
            | Handler::Negotiate
            | Handler::Invitation
            | Handler::AcceptInvitation
    );
    let headers = request.headers().clone();
    let query = request.uri().query().map(str::to_owned);
    let mut body = read_body(request.into_body(), route.max_body, secrets).await?;
    let context = Context {
        shared,
        peer,
        now,
        params,
        session,
        headers: &headers,
        query,
    };
    let result = run(route, context, &body).await;
    body.zeroize();
    result
}

struct Context<'a, B> {
    shared: &'a Shared<B>,
    peer: SocketAddr,
    now: u64,
    params: Params,
    session: Option<SessionRecord>,
    headers: &'a HeaderMap,
    /// The query of the request, if any.
    query: Option<String>,
}

impl<B> Context<'_, B> {
    /// The session of a route that requires one (checked before).
    fn session(&self) -> Result<&SessionRecord, WebError> {
        self.session
            .as_ref()
            .ok_or_else(|| WebCode::NoSession.into())
    }

    /// The attempt limiter of the logins, shared with `ostena login`.
    fn admit(&self) -> Result<(), WebError> {
        match self.shared.attempts.admit(self.peer.ip(), self.now) {
            Admission::Allowed => Ok(()),
            Admission::Refused { first } => {
                if first {
                    tracing::warn!(
                        event = "login.rate_limited",
                        channel = "web",
                        peer = %self.peer,
                        "tentatives refusées pour cette source : limite atteinte sur la dernière minute"
                    );
                }
                Err(ApiError::new(
                    ApiCode::RateLimited,
                    "trop de tentatives depuis cette adresse, réessayez dans une minute",
                )
                .into())
            }
        }
    }
}

/// A refusal of the gateway, with its code and generic label.
fn gateway_refused(status: StatusCode, code: &'static str, label: &'static str) -> WebError {
    WebError::refused(status, code, label)
}

/// `GET /api/v1/gateway` (ADR-0020, § 4), checked in this order: `Origin`,
/// the session cookie, the WebSocket handshake and the `ostena-frame.v1`
/// sub-protocol, then the grant (sub-protocol `ostena-grant.<grant>`),
/// checked and marked presented by the store, and the agent answer. A
/// refusal of the agent closes the accepted WebSocket (4004, its code). The
/// `101` selects `ostena-frame.v1` only; the relay runs on the upgraded
/// connection.
async fn open_gateway<B: WebBackend>(
    mut request: Request<Incoming>,
    peer: SocketAddr,
    shared: &Arc<Shared<B>>,
    upgrades: &Upgrades,
    now: u64,
) -> Result<Response<Full<Bytes>>, WebError> {
    let mut origins = request.headers().get_all(ORIGIN).iter();
    let origin_ok = matches!(
        (origins.next(), origins.next()),
        (Some(o), None) if o.as_bytes() == shared.settings.origin.as_bytes()
    );
    if !origin_ok {
        if let Some(unlogged) = shared.csrf_logs.take(now) {
            tracing::warn!(
                event = "web.origin_refused",
                code = WebCode::Origin.as_str(),
                peer = %peer,
                origin = ?request.headers().get(ORIGIN),
                unlogged,
                "WebSocket refusée (au plus une ligne par minute)"
            );
        }
        return Err(WebCode::Origin.into());
    }
    // The page of a session that goes on sees the refusals: a WebSocket
    // refused in HTTP tells a script nothing.
    if resumes(request.headers()) {
        return resume_gateway(request, peer, shared, upgrades, now).await;
    }
    let session = gateway_session(request.headers(), shared, peer, now).await?;
    let (accept, presented) = check_upgrade(&request)?;
    let Presented::Grant { grant, ticket } = presented else {
        return Err(bad_handshake("grant et reprise à la fois"));
    };
    let opened = shared
        .backend
        .open_gateway(&session, &grant, peer, false, ticket)
        .await;
    // The grant itself refused stays an HTTP refusal. Past it, the page
    // must be able to say why its agent opened nothing: the WebSocket is
    // accepted, then closed with the code.
    let stream = match opened {
        Err(e) if e.code == crate::access::GATEWAY_GRANT => return Err(e),
        other => other.map_err(|e| e.code),
    };
    let on_upgrade = hyper::upgrade::on(&mut request);
    let relay = match stream {
        Ok(stream) => tokio::spawn(relay_gateway(
            shared.clone(),
            session,
            peer,
            on_upgrade,
            stream,
        )),
        Err(code) => tokio::spawn(async move {
            if let Ok(io) = on_upgrade.await {
                gateway::refuse(TokioIo::new(io), gateway::REFUSED, code).await;
            }
        }),
    };
    if let Ok(mut relays) = upgrades.lock() {
        relays.push(relay);
    }
    Ok(switching(&accept))
}

/// The login session of a WebSocket of the gateway, with both factors.
async fn gateway_session<B: WebBackend>(
    headers: &HeaderMap,
    shared: &Shared<B>,
    peer: SocketAddr,
    now: u64,
) -> Result<SessionRecord, WebError> {
    let session = authenticate(headers, shared, peer, now).await?;
    if session.second_factor_pending {
        return Err(WebCode::SecondFactor.into());
    }
    Ok(session)
}

/// Relays an accepted WebSocket until its end, and records it.
async fn relay_gateway<B: WebBackend>(
    shared: Arc<Shared<B>>,
    session: SessionRecord,
    peer: SocketAddr,
    on_upgrade: hyper::upgrade::OnUpgrade,
    mut stream: gateway::GatewayStream,
) {
    let opened = (stream.session, stream.jti);
    let (ended, leaving) = if let Ok(io) = on_upgrade.await {
        let stall = shared.settings.gateway_stall;
        relay_touching(&*shared.backend, &session, TokioIo::new(io), stream, stall).await
    } else {
        // The page may not know that its session is open, or has gone on:
        // it can still come back.
        if stream.continuity != gateway::Continuity::Single {
            let _ = stream.channel.send.reset(ostena_tunnel::held::DETACHED);
        }
        let ended = gateway::Relayed {
            reason: "poignée de main WebSocket interrompue",
            code: None,
            from_browser: 0,
            to_browser: 0,
        };
        (ended, None)
    };
    shared
        .backend
        .gateway_closed(&session, peer, opened, &ended)
        .await;
    if let Some(leaving) = leaving {
        leaving.closed().await;
    }
}

/// Whether the handshake presents a ticket in place of a grant.
fn resumes(headers: &HeaderMap) -> bool {
    headers
        .get_all(hyper::header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|p| p.trim().starts_with(gateway::RESUME_PREFIX))
}

/// `GET /api/v1/gateway` of a session that goes on over this connection
/// (ADR-0041, section 9). The `Origin` is checked, by the caller; the
/// WebSocket is then always accepted, and a refusal is its close code:
/// [`gateway::REFUSED`], or [`gateway::RETRY`] when nothing was used up.
async fn resume_gateway<B: WebBackend>(
    mut request: Request<Incoming>,
    peer: SocketAddr,
    shared: &Arc<Shared<B>>,
    upgrades: &Upgrades,
    now: u64,
) -> Result<Response<Full<Bytes>>, WebError> {
    let (accept, presented) = check_upgrade(&request)?;
    let Presented::Resume { ticket, next } = presented else {
        return Err(bad_handshake("reprise sans ticket"));
    };
    let resumed = match gateway_session(request.headers(), shared, peer, now).await {
        Ok(session) => shared
            .backend
            .resume_gateway(&session, ticket, next, peer)
            .await
            .map(|stream| (session, stream))
            .map_err(|refused| (refused.refusal.code, refused.again)),
        // The database away is not a refusal.
        Err(e) => Err((e.code, e.status.is_server_error())),
    };
    let on_upgrade = hyper::upgrade::on(&mut request);
    let task = match resumed {
        Ok((session, stream)) => tokio::spawn(relay_gateway(
            shared.clone(),
            session,
            peer,
            on_upgrade,
            stream,
        )),
        Err((code, again)) => tokio::spawn(async move {
            let close = if again {
                gateway::RETRY
            } else {
                gateway::REFUSED
            };
            if let Ok(io) = on_upgrade.await {
                gateway::refuse(TokioIo::new(io), close, code).await;
            }
        }),
    };
    if let Ok(mut relays) = upgrades.lock() {
        relays.push(task);
    }
    Ok(switching(&accept))
}

/// The `101` of the gateway: it selects `ostena-frame.v1`, never what the
/// other sub-protocols carry.
fn switching(accept: &str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let headers = response.headers_mut();
    headers.insert(
        hyper::header::UPGRADE,
        HeaderValue::from_static("websocket"),
    );
    headers.insert(
        hyper::header::CONNECTION,
        HeaderValue::from_static("Upgrade"),
    );
    headers.insert(
        hyper::header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(gateway::FRAME_PROTOCOL),
    );
    if let Ok(value) = HeaderValue::from_str(accept) {
        headers.insert(hyper::header::SEC_WEBSOCKET_ACCEPT, value);
    }
    response
}

fn bad_handshake(label: &'static str) -> WebError {
    gateway_refused(StatusCode::BAD_REQUEST, "GTW-E002", label)
}

/// What a WebSocket of the gateway presents, besides the cookie. The
/// tickets are kept as digests only.
enum Presented {
    /// The grant of a new session, and the ticket that will resume it.
    Grant {
        grant: String,
        ticket: Option<[u8; 32]>,
    },
    /// The ticket of an open session, and the one that replaces it.
    Resume { ticket: [u8; 32], next: [u8; 32] },
}

/// The WebSocket handshake of the gateway: its `Sec-WebSocket-Accept` and
/// what it presents: exactly one grant (`ostena-grant.`) with at most one
/// ticket (`ostena-ticket.`), or one ticket to use (`ostena-resume.`) with
/// the next one.
fn check_upgrade(request: &Request<Incoming>) -> Result<(String, Presented), WebError> {
    let headers = request
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_bytes()));
    let upgrade = ostena_ws::handshake::check(
        request.method().as_str(),
        request.version() == hyper::Version::HTTP_11,
        headers,
    )
    .map_err(|_| bad_handshake("poignée de main WebSocket invalide"))?;
    if !upgrade.offers(gateway::FRAME_PROTOCOL) {
        return Err(bad_handshake("sous-protocole ostena-frame.v1 absent"));
    }
    // At most one of each, and well formed.
    let ticket = |prefix: &str| {
        let mut found = upgrade.with_prefix(prefix);
        match (found.next(), found.next()) {
            (None, _) => Ok(None),
            (Some(text), None) => resume::ticket_digest(text)
                .map(Some)
                .ok_or_else(|| bad_handshake("ticket de reprise invalide")),
            (Some(_), Some(_)) => Err(bad_handshake("plusieurs tickets de reprise")),
        }
    };
    let used = ticket(gateway::RESUME_PREFIX)?;
    let next = ticket(gateway::TICKET_PREFIX)?;
    let mut grants = upgrade.with_prefix(gateway::GRANT_PREFIX);
    let presented = match (used, next, grants.next(), grants.next()) {
        (None, ticket, Some(grant), None) => Presented::Grant {
            grant: grant.to_owned(),
            ticket,
        },
        (Some(ticket), Some(next), None, _) => Presented::Resume { ticket, next },
        (Some(_), ..) => return Err(bad_handshake("reprise sans ticket suivant")),
        _ => {
            return Err(gateway_refused(
                StatusCode::FORBIDDEN,
                crate::access::GATEWAY_GRANT,
                "grant refusé",
            ));
        }
    };
    Ok((
        ostena_crypto::websocket::accept_key(upgrade.key.as_bytes()),
        presented,
    ))
}

/// Runs the relay; the frames of the browser keep its session active
/// (recorded at most every `TOUCH_SECS`).
async fn relay_touching<B: WebBackend, IO>(
    backend: &B,
    session: &SessionRecord,
    io: IO,
    stream: gateway::GatewayStream,
    stall: Duration,
) -> (gateway::Relayed, Option<gateway::Leaving<IO>>)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send,
{
    let inputs = AtomicBool::new(false);
    let gateway::GatewayStream {
        channel,
        cut,
        continuity,
        ..
    } = stream;
    let relay = gateway::relay(io, channel, cut, stall, continuity, || {
        inputs.store(true, Ordering::Relaxed);
    });
    tokio::pin!(relay);
    let mut tick = tokio::time::interval(Duration::from_secs(session::TOUCH_SECS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            ended = &mut relay => return ended,
            _ = tick.tick() => {
                if inputs.swap(false, Ordering::Relaxed) {
                    let _ = backend.touch(session.login_session, unix_now()).await;
                }
            }
        }
    }
}

fn with_cookie(mut response: Response<Full<Bytes>>, cookie: &str) -> Response<Full<Bytes>> {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().insert(SET_COOKIE, value);
    }
    response
}

/// `POST /api/v1/session`: the two factors, then a new browser session.
async fn login<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let idle = c.shared.settings.idle_secs;
    c.admit()?;
    let mut request = SessionRequest::parse(body).map_err(|e| WebError::body(&e))?;
    webauthn::bind(request.webauthn.as_mut(), c.headers);
    let (cookie, digest) = session::new_cookie()?;
    let record = c
        .shared
        .backend
        .open(
            request,
            digest,
            source_of(c.peer.ip()),
            c.shared.settings.session_secs,
            c.peer,
        )
        .await?;
    let response = json(StatusCode::OK, &record.info(idle));
    Ok(with_cookie(response, &session::set_cookie(&cookie)))
}

#[allow(clippy::too_many_lines, reason = "one arm per handler")]
async fn run<B: WebBackend>(
    route: &Route,
    c: Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let idle = c.shared.settings.idle_secs;
    match route.handler {
        Handler::Portal => serve_portal(&c.shared.settings, &Method::GET, "/", c.headers),
        // For a load balancer (ADR-0041): active or not, and nothing else.
        Handler::Health => Ok(empty(if c.shared.backend.serving() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        })),
        Handler::CspReport => csp_report(&c, body),
        Handler::Login => login(&c, body).await,
        Handler::Negotiate => negotiate(&c, body).await,
        Handler::Invitation => people::invitation(&c, body).await,
        Handler::AcceptInvitation => people::accept(&c, body).await,
        Handler::People(route) => people::respond(route, &c, body).await,
        Handler::Rights(route) => rights::respond(route, &c, body).await,
        Handler::Security(route) => security::respond(route, &c, body).await,
        Handler::Vault(route) => vault::respond(route, &c, body).await,
        Handler::Destinations(route) => destinations::respond(route, &c, body).await,
        Handler::Gateways(route) => gateways::respond(route, &c, body).await,
        Handler::Discovery(route) => discovery::respond(route, &c, body).await,
        Handler::Alerts(route) => alerts::respond(route, &c, body).await,
        Handler::Requirements(route) => requirements::respond(route, &c, body).await,
        Handler::WhoAmI => Ok(json(StatusCode::OK, &c.session()?.info(idle))),
        Handler::Logout => logout(&c).await,
        Handler::Reauthenticate => {
            if c.session()?.identity_source.is_some() {
                return Err(WebCode::SourceReauthenticate.into());
            }
            c.admit()?;
            let mut request = ReauthenticateRequest::parse(body).map_err(|e| WebError::body(&e))?;
            webauthn::bind(request.webauthn.as_mut(), c.headers);
            let (cookie, digest) = session::new_cookie()?;
            let record = c
                .shared
                .backend
                .reauthenticate(c.session()?, request, digest, c.peer)
                .await?;
            let response = json(StatusCode::OK, &record.info(idle));
            Ok(with_cookie(response, &session::set_cookie(&cookie)))
        }
        Handler::OpenApi => {
            let mut response = Response::new(Full::new(Bytes::from_static(OPENAPI.as_bytes())));
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(response)
        }
        Handler::Providers => Ok(json(StatusCode::OK, &c.shared.backend.sso_providers())),
        Handler::Notice => {
            let mut response = Response::new(Full::new(c.shared.settings.notice.clone()));
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(response)
        }
        Handler::OidcStart => sso::start(&c, false).await,
        Handler::SamlStart => sso::start(&c, true).await,
        Handler::SamlAcs => Ok(sso::saml_acs(&c, body).await),
        Handler::SamlLogout => Ok(sso::saml_slo(&c, body).await),
        Handler::SamlLogoutReturn => Ok(sso::saml_slo_return()),
        Handler::OidcCallback => Ok(sso::callback(&c).await),
        Handler::BackchannelLogout => sso::backchannel_logout(&c, body).await,
        Handler::SecondFactor => sso::second_factor(&c, body).await,
        Handler::SsoReauthenticate => sso::reauthenticate(&c).await,
        Handler::WebAuthnChallenge => webauthn::challenge(&c).await,
        Handler::WebAuthnCreation => webauthn::creation(&c).await,
        Handler::WebAuthnRegister => webauthn::register(&c, body).await,
        Handler::WebAuthnList => webauthn::list(&c).await,
        Handler::WebAuthnDisable => webauthn::disable(&c).await,
        Handler::ListLoginSessions => {
            let list = c.shared.backend.login_sessions().await?;
            Ok(json(StatusCode::OK, &list))
        }
        // Answered by `open_gateway` before the body is read.
        Handler::Gateway => Err(WebCode::NotFound.into()),
        Handler::Access => access(&c, body).await,
        Handler::DeviceLookup => device(&c, body, false).await,
        Handler::DeviceDecision => device(&c, body, true).await,
        Handler::Catalog
        | Handler::AccessSessions
        | Handler::AdminInventory
        | Handler::AdminAddResource
        | Handler::AdminAddAccount
        | Handler::AdminAddAccountGroup
        | Handler::AdminDisplayName
        | Handler::AdminAddMember
        | Handler::AdminRemoveMember => portal_view(route.handler, &c, body).await,
        Handler::Recording => recording(&c).await,
        Handler::AuditSessions => audit_sessions(&c).await,
        Handler::Journal => journal(&c, body).await,
        Handler::Search => search(&c, body).await,
        Handler::LiveSessions
        | Handler::CutSession
        | Handler::TellSession
        | Handler::WatchSession
        | Handler::WatchedWindow
        | Handler::UnwatchSession => supervision(route.handler, &c, body).await,
        Handler::FederationAuthorize => federation::authorize(&c).await,
        Handler::FederationSamlRedirect => federation::saml_sso(&c, None).await,
        Handler::FederationSamlPost => federation::saml_sso(&c, Some(body)).await,
        Handler::FederationSamlMetadata { rsa } => federation::saml_metadata(&c, rsa),
        Handler::FederationSamlResponse => federation::saml_response(&c).await,
        Handler::FederationServer(route) => federation::server(route, &c, body).await,
        Handler::FederationRequest | Handler::FederationAnswer | Handler::FederationDecline => {
            federation::requests(route.handler, &c, body).await
        }
        Handler::RevokeLoginSession => revoke_login_session(&c, body).await,
        Handler::AccessRequests
        | Handler::CreateAccessRequest
        | Handler::CancelAccessRequest
        | Handler::Approvals
        | Handler::Approve
        | Handler::Deny
        | Handler::AdminSchedules
        | Handler::AdminAddSchedule
        | Handler::AdminNetworks
        | Handler::AdminAddNetwork => approval_view(route.handler, &c, body).await,
        Handler::EmergencyAccesses
        | Handler::OpenEmergency
        | Handler::EndEmergency
        | Handler::EmergencyReviews
        | Handler::ReviewEmergency => emergency_view(route.handler, &c, body).await,
        Handler::Requestable
        | Handler::Checkouts
        | Handler::CreateCheckout
        | Handler::CancelCheckout
        | Handler::ShowCheckout
        | Handler::CheckoutApprovals
        | Handler::ApproveCheckout
        | Handler::DenyCheckout => vault_view(route.handler, &c, body).await,
        Handler::Reviews
        | Handler::ReviewRights
        | Handler::ReviewConfirm
        | Handler::ReviewWithdraw
        | Handler::AdminReviews
        | Handler::AdminOpenReview
        | Handler::AdminExtendReview
        | Handler::AdminCancelReview
        | Handler::AdminSuspendedRights
        | Handler::AdminRestoreRight => review_view(route.handler, &c, body).await,
    }
}

/// The access requests, their decisions and the access windows
/// (ADR-0031): `201` with the identifier of what was created, `204` for a
/// decision or a withdrawal.
async fn approval_view<B: WebBackend>(
    handler: Handler,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    use ostena_common::api::approval::{
        NetworkItem, NewAccessRequest, RequestDecision, ScheduleItem,
    };
    let bad = |e: WireError| WebError::body(&e);
    let backend = &c.shared.backend;
    let session = c.session()?;
    let id = || c.params.id.ok_or_else(|| WebError::from(WebCode::NotFound));
    match handler {
        Handler::AccessRequests => Ok(json(
            StatusCode::OK,
            &backend.access_requests(session).await?,
        )),
        Handler::CreateAccessRequest => {
            let request = NewAccessRequest::parse(body).map_err(bad)?;
            let created = backend.create_access_request(session, request).await?;
            Ok(json(StatusCode::CREATED, &created))
        }
        Handler::CancelAccessRequest => {
            backend.cancel_access_request(session, id()?).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Handler::Approvals => Ok(json(StatusCode::OK, &backend.approvals(session).await?)),
        Handler::Approve | Handler::Deny => {
            let decision = RequestDecision::parse(body).map_err(bad)?;
            backend
                .decide_access_request(session, id()?, handler == Handler::Approve, decision)
                .await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Handler::AdminSchedules => Ok(json(StatusCode::OK, &backend.schedules().await?)),
        Handler::AdminNetworks => Ok(json(StatusCode::OK, &backend.networks().await?)),
        Handler::AdminAddNetwork => {
            let network = NetworkItem::parse(body).map_err(bad)?;
            let created = backend.add_network(session, network).await?;
            Ok(json(StatusCode::CREATED, &created))
        }
        _ => {
            let schedule = ScheduleItem::parse(body).map_err(bad)?;
            let created = backend.add_schedule(session, schedule).await?;
            Ok(json(StatusCode::CREATED, &created))
        }
    }
}

/// The emergency accesses and their reviews (ADR-0039, section 11): `201`
/// with the identifier of the access opened, `204` for an end or a review.
async fn emergency_view<B: WebBackend>(
    handler: Handler,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    use ostena_common::api::emergency::{EmergencyReview, NewEmergency};
    let bad = |e: WireError| WebError::body(&e);
    let backend = &c.shared.backend;
    let session = c.session()?;
    let id = || c.params.id.ok_or_else(|| WebError::from(WebCode::NotFound));
    match handler {
        Handler::EmergencyAccesses | Handler::EmergencyReviews => {
            let others = handler == Handler::EmergencyReviews;
            let list = backend.emergencies(session, others).await?;
            Ok(json(StatusCode::OK, &list))
        }
        Handler::OpenEmergency => {
            let request = NewEmergency::parse(body).map_err(bad)?;
            let created = backend.open_emergency(session, request).await?;
            Ok(json(StatusCode::CREATED, &created))
        }
        Handler::EndEmergency => {
            backend.end_emergency(session, id()?).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        _ => {
            let review = EmergencyReview::parse(body).map_err(bad)?;
            backend.review_emergency(session, id()?, review).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
    }
}

/// The vault (ADR-0038, section 13): `201` with the identifier of a
/// request, `204` for a decision, `200` with the envelope of a password
/// shown, that nothing on the way may keep (`Cache-Control: no-store` as
/// every answer of the API).
async fn vault_view<B: WebBackend>(
    handler: Handler,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    use ostena_common::api::approval::RequestDecision;
    use ostena_common::api::checkout::{NewCheckout, ShowCheckout};
    let bad = |e: WireError| WebError::body(&e);
    let backend = &c.shared.backend;
    let session = c.session()?;
    let id = || c.params.id.ok_or_else(|| WebError::from(WebCode::NotFound));
    match handler {
        Handler::Requestable => Ok(json(
            StatusCode::OK,
            &backend.requestable(session, c.peer).await?,
        )),
        Handler::Checkouts | Handler::CheckoutApprovals => {
            let others = handler == Handler::CheckoutApprovals;
            let list = backend.checkouts(session, others).await?;
            Ok(json(StatusCode::OK, &list))
        }
        Handler::CreateCheckout => {
            let request = NewCheckout::parse(body).map_err(bad)?;
            let created = backend.create_checkout(session, request, c.peer).await?;
            Ok(json(StatusCode::CREATED, &created))
        }
        Handler::CancelCheckout => {
            backend.cancel_checkout(session, id()?).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Handler::ShowCheckout => {
            let request = ShowCheckout::parse(body).map_err(bad)?;
            let shown = backend
                .show_checkout(session, id()?, request, c.peer)
                .await?;
            Ok(json(StatusCode::OK, &shown))
        }
        _ => {
            let decision = RequestDecision::parse(body).map_err(bad)?;
            let approve = handler == Handler::ApproveCheckout;
            backend
                .decide_checkout(session, id()?, approve, decision)
                .await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
    }
}

/// The review of the rights (ADR-0040, section 10): `201` with the
/// identifier of the campaign opened, `204` for a decision or a change.
async fn review_view<B: WebBackend>(
    handler: Handler,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    use ostena_common::api::review::{
        NewReview, ReviewDecision, ReviewExtension, RightRef, page_query,
    };
    let bad = |e: WireError| WebError::body(&e);
    let backend = &c.shared.backend;
    let session = c.session()?;
    let id = || c.params.id.ok_or_else(|| WebError::from(WebCode::NotFound));
    match handler {
        Handler::Reviews | Handler::AdminReviews => {
            let all = handler == Handler::AdminReviews;
            Ok(json(StatusCode::OK, &backend.reviews(session, all).await?))
        }
        Handler::ReviewRights => {
            let after = page_query(c.query.as_deref())
                .map_err(bad)?
                .and_then(|(user, right)| {
                    ostena_tunnel::Uuid::parse(user).zip(ostena_tunnel::Uuid::parse(right))
                });
            let page = backend.review_rights(session, id()?, after).await?;
            Ok(json(StatusCode::OK, &page))
        }
        Handler::ReviewConfirm | Handler::ReviewWithdraw => {
            let decision = ReviewDecision::parse(body).map_err(bad)?;
            let confirm = handler == Handler::ReviewConfirm;
            backend
                .decide_review(session, id()?, confirm, decision)
                .await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Handler::AdminOpenReview => {
            let review = NewReview::parse(body).map_err(bad)?;
            let created = backend.open_review(session, review).await?;
            Ok(json(StatusCode::CREATED, &created))
        }
        Handler::AdminExtendReview => {
            let extension = ReviewExtension::parse(body).map_err(bad)?;
            backend
                .change_review(session, id()?, Some(extension.days))
                .await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Handler::AdminCancelReview => {
            backend.change_review(session, id()?, None).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Handler::AdminSuspendedRights => {
            Ok(json(StatusCode::OK, &backend.suspended_rights().await?))
        }
        _ => {
            let right = RightRef::parse(body).map_err(bad)?;
            backend.restore_right(session, right).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
    }
}

/// Opens the web application session of `grant` (ADR-0030): the core
/// presents the grant itself on the lifeline stream, registers the session
/// and returns its launch URL; a task watches it until it ends.
/// `POST /api/v1/access`: the grant of an access; for a web application,
/// with its launch URL (ADR-0030).
async fn access<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let request = AccessRequest::parse(body).map_err(|e| WebError::body(&e))?;
    let web = request.protocol == AccessProtocol::Web;
    let mut grant = c
        .shared
        .backend
        .grant_access(c.session()?, request, c.peer)
        .await?;
    // The page presents the grant of an isolated browser itself.
    if web && !grant.isolated {
        grant.launch = Some(open_app(c, &grant).await?);
    }
    Ok(json(StatusCode::OK, &grant))
}

async fn open_app<B: WebBackend>(
    c: &Context<'_, B>,
    grant: &AccessGrant,
) -> Result<String, WebError> {
    let session = c.session()?.clone();
    let no_site = || {
        WebError::refused(
            StatusCode::SERVICE_UNAVAILABLE,
            crate::access::NO_APPS_DOMAIN,
            crate::access::label(crate::access::NO_APPS_DOMAIN),
        )
    };
    let site = c.shared.settings.apps.as_ref().ok_or_else(no_site)?;
    let stream = c
        .shared
        .backend
        .open_gateway(&session, &grant.grant, c.peer, true, None)
        .await?;
    let backend = c.shared.backend.clone();
    let peer = c.peer;
    let opened = (stream.session, stream.jti);
    let registered = stream.site.clone().and_then(|(label, hosts, entry)| {
        c.shared.apps.open(
            apps::NewApp {
                label,
                hosts,
                entry: apps::entry_path(entry.as_deref()),
                session: stream.session,
                jti: stream.jti,
                agent: stream.agent,
                user: session.user,
                login_session: session.login_session,
                peer: peer.ip(),
                ends_at: c
                    .now
                    .saturating_add(u64::from(grant.max_session_secs))
                    .min(session.expires_at),
                tunnel: stream.tunnel.clone(),
            },
            site,
        )
    });
    let Some((app, url)) = registered else {
        let ended = gateway::Relayed {
            reason: "session d'application web non enregistrée",
            code: None,
            from_browser: 0,
            to_browser: 0,
        };
        backend.gateway_closed(&session, peer, opened, &ended).await;
        return Err(no_site());
    };
    if stream.continuity != gateway::Continuity::Single {
        backend.keep_app(&app).await;
    }
    watch_app(c.shared, session, peer, app, stream);
    Ok(url)
}

/// `DELETE /api/v1/login-sessions/{id}` (role `admin`).
async fn revoke_login_session<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let request = RevokeRequest::parse(body).map_err(|e| WebError::body(&e))?;
    let id = c
        .params
        .id
        .ok_or_else(|| WebError::from(WebCode::NotFound))?;
    if c.shared
        .backend
        .revoke(c.session()?, id, &request.reason)
        .await?
    {
        Ok(empty(StatusCode::NO_CONTENT))
    } else {
        Err(WebError {
            status: StatusCode::NOT_FOUND,
            code: WebCode::NotFound.as_str(),
            message: "session de connexion inconnue".into(),
            field: None,
        })
    }
}

/// `POST /api/v1/device/lookup` and, if `decide`, `/api/v1/device/decision`.
async fn device<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
    decide: bool,
) -> Result<Response<Full<Bytes>>, WebError> {
    let backend = &c.shared.backend;
    let info = if decide {
        let request = DeviceDecisionRequest::parse(body).map_err(|e| WebError::body(&e))?;
        backend
            .device_decide(c.session()?, &request, c.peer)
            .await?
    } else {
        let request = DeviceLookupRequest::parse(body).map_err(|e| WebError::body(&e))?;
        backend
            .device_lookup(c.session()?, &request.user_code)
            .await?
    };
    Ok(json(StatusCode::OK, &info))
}

/// `GET /api/v1/access-sessions/{id}/recording` (ADR-0023, § 7).
async fn recording<B: WebBackend>(c: &Context<'_, B>) -> Result<Response<Full<Bytes>>, WebError> {
    let id = c.params.id.ok_or_else(recording_unknown)?;
    let session = c.session()?;
    let query = ostena_common::api::portal::recording_query(c.query.as_deref())
        .map_err(|e| WebError::body(&e))?;
    let file = c
        .shared
        .backend
        .recording(session, id, query.reason, query.from, c.peer)
        .await?;
    // The audit role read the session of another user: a use of the role,
    // recorded if it is cumulated (ADR-0022).
    if file.by_audit && cumulates(&session.roles()) {
        c.shared.backend.role_cumulation_used(
            session,
            ostena_common::api::web::Role::Audit,
            "GET /api/v1/access-sessions/{id}/recording",
            c.peer,
        );
    }
    Ok(window(file))
}

/// The bytes of a recording and, for a window, where the next one starts.
fn window(file: session::RecordingFile) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(file.bytes));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(file.content_type));
    if let Some((offset, index)) = file.next
        && let Ok(next) = HeaderValue::from_str(&format!("{offset}.{index}"))
    {
        response.headers_mut().insert(RECORDING_NEXT, next);
    }
    response
}

/// Header of a window of a recording: where the next one starts, absent
/// after the last (plan M3, PR 14b).
const RECORDING_NEXT: HeaderName = HeaderName::from_static("ostena-recording-next");

/// `GET /api/v1/audit/access-sessions?q=…` (role `audit`, plan M3, R8):
/// the sessions of every user, filtered by user, account or resource (the
/// router records the use of the role if it is cumulated, ADR-0022).
async fn audit_sessions<B: WebBackend>(
    c: &Context<'_, B>,
) -> Result<Response<Full<Bytes>>, WebError> {
    let filter = ostena_common::api::portal::catalog_filter(c.query.as_deref())
        .map_err(|e| WebError::body(&e))?;
    let list = c
        .shared
        .backend
        .audit_sessions(c.session()?, filter)
        .await?;
    Ok(json(StatusCode::OK, &list))
}

/// `POST /api/v1/audit/journal` (role `audit`, ADR-0055).
async fn journal<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let request = JournalRequest::parse(body).map_err(|e| WebError::body(&e))?;
    let answer = c
        .shared
        .backend
        .journal(c.session()?, request, c.peer)
        .await?;
    Ok(json(StatusCode::OK, &answer))
}

/// The search in the history of the sessions (ADR-0046).
async fn search<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let request = SearchRequest::parse(body).map_err(|e| WebError::body(&e))?;
    let answer = c
        .shared
        .backend
        .search(c.session()?, request, c.peer)
        .await?;
    Ok(json(StatusCode::OK, &answer))
}

/// The supervision of the live sessions (role `supervisor`, ADR-0045).
async fn supervision<B: WebBackend>(
    handler: Handler,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let backend = &c.shared.backend;
    if handler == Handler::LiveSessions {
        let filter = ostena_common::api::portal::catalog_filter(c.query.as_deref())
            .map_err(|e| WebError::body(&e))?;
        return Ok(json(
            StatusCode::OK,
            &backend.live_sessions(c.session()?, filter).await?,
        ));
    }
    let id = c.params.id.ok_or_else(access_session_unknown)?;
    if handler == Handler::WatchedWindow {
        let query = ostena_common::api::portal::recording_query(c.query.as_deref())
            .map_err(|e| WebError::body(&e))?;
        let from = query.from.unwrap_or_default();
        return Ok(window(
            backend.watched_window(c.session()?, id, from).await?,
        ));
    }
    if handler == Handler::UnwatchSession {
        backend.unwatch_session(c.session()?, id).await?;
        return Ok(empty(StatusCode::NO_CONTENT));
    }
    if handler == Handler::WatchSession {
        let request = ReasonRequest::parse(body).map_err(|e| WebError::body(&e))?;
        backend
            .watch_session(c.session()?, id, request, c.peer)
            .await?;
        return Ok(empty(StatusCode::NO_CONTENT));
    }
    if handler == Handler::CutSession {
        let request = ReasonRequest::parse(body).map_err(|e| WebError::body(&e))?;
        let answer = backend
            .cut_session(c.session()?, id, request, c.peer)
            .await?;
        return Ok(json(StatusCode::OK, &answer));
    }
    let request = MessageRequest::parse(body).map_err(|e| WebError::body(&e))?;
    backend
        .tell_session(c.session()?, id, request, c.peer)
        .await?;
    Ok(empty(StatusCode::NO_CONTENT))
}

/// A search that is not run (ADR-0046): `503` with its `SCH-E…` code.
pub(crate) fn search_refused(code: &'static str) -> WebError {
    WebError::refused(
        StatusCode::SERVICE_UNAVAILABLE,
        code,
        crate::search::label(code),
    )
}

/// `404` `WEB-E005` for a session unknown or finished.
pub(crate) fn access_session_unknown() -> WebError {
    WebError {
        status: StatusCode::NOT_FOUND,
        code: WebCode::NotFound.as_str(),
        message: "session inconnue ou terminée".into(),
        field: None,
    }
}

/// `404` `WEB-E005` for a recording unknown, hidden from the user, being
/// written, or without its file.
pub(crate) fn recording_unknown() -> WebError {
    WebError {
        status: StatusCode::NOT_FOUND,
        code: WebCode::NotFound.as_str(),
        message: "enregistrement inconnu ou indisponible".into(),
        field: None,
    }
}

/// `404` `WEB-E005` for a user code unknown, expired or already decided.
pub(crate) fn device_unknown() -> WebError {
    WebError {
        status: StatusCode::NOT_FOUND,
        code: WebCode::NotFound.as_str(),
        message: "code de poste inconnu, expiré ou déjà utilisé".into(),
        field: None,
    }
}

/// The views of the portal (ADR-0020, PR 16) and the changes of the
/// inventory.
async fn portal_view<B: WebBackend>(
    handler: Handler,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    match handler {
        Handler::Catalog => {
            let filter = ostena_common::api::portal::catalog_filter(c.query.as_deref())
                .map_err(|e| WebError::body(&e))?;
            let catalog = c
                .shared
                .backend
                .catalog(c.session()?, c.peer, filter)
                .await?;
            Ok(json(StatusCode::OK, &catalog))
        }
        Handler::AccessSessions => {
            let list = c.shared.backend.access_sessions(c.session()?).await?;
            Ok(json(StatusCode::OK, &list))
        }
        Handler::AdminInventory => Ok(json(StatusCode::OK, &c.shared.backend.inventory().await?)),
        _ => change_inventory(handler, c, body).await,
    }
}

/// The changes of the inventory: `201` with the identifier of what was
/// created, `204` for a membership.
async fn change_inventory<B: WebBackend>(
    handler: Handler,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    use ostena_common::api::portal::{
        AccountGroupMember, NewAccountGroup, NewResource, ResourceDisplayName, parse_account,
    };
    use session::InventoryChange;
    let bad = |e: WireError| WebError::body(&e);
    let change = match handler {
        Handler::AdminAddResource => {
            InventoryChange::Resource(Box::new(NewResource::parse(body).map_err(bad)?))
        }
        Handler::AdminDisplayName => {
            InventoryChange::DisplayName(ResourceDisplayName::parse(body).map_err(bad)?)
        }
        Handler::AdminAddAccount => InventoryChange::Account(parse_account(body).map_err(bad)?),
        Handler::AdminAddAccountGroup => {
            InventoryChange::AccountGroup(NewAccountGroup::parse(body).map_err(bad)?)
        }
        Handler::AdminAddMember => {
            InventoryChange::AddMember(AccountGroupMember::parse(body).map_err(bad)?)
        }
        _ => InventoryChange::RemoveMember(AccountGroupMember::parse(body).map_err(bad)?),
    };
    match c
        .shared
        .backend
        .change_inventory(c.session()?, change)
        .await?
    {
        Some(created) => Ok(json(StatusCode::CREATED, &created)),
        None => Ok(empty(StatusCode::NO_CONTENT)),
    }
}

/// `POST /api/v1/session/negotiate`: a Kerberos ticket and a TOTP code.
async fn negotiate<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let idle = c.shared.settings.idle_secs;
    // The token first: without one, the browser is asked for it
    // before anything is counted.
    let token = negotiate_token(c.headers)?;
    c.admit()?;
    let request = NegotiateRequest::parse(body).map_err(|e| WebError::body(&e))?;
    let (cookie, digest) = session::new_cookie()?;
    let (record, answer) = c
        .shared
        .backend
        .negotiate(
            &token,
            request,
            digest,
            source_of(c.peer.ip()),
            c.shared.settings.session_secs,
            c.peer,
        )
        .await?;
    let mut response = json(StatusCode::OK, &record.info(idle));
    if let Some(answer) = answer {
        let value = format!("Negotiate {}", STANDARD.encode(answer));
        if let Ok(value) = HeaderValue::from_str(&value) {
            response.headers_mut().insert(WWW_AUTHENTICATE, value);
        }
    }
    Ok(with_cookie(response, &session::set_cookie(&cookie)))
}

/// The token of the only `Authorization: Negotiate` header, decoded
/// (`WEB-E010` otherwise).
fn negotiate_token(headers: &HeaderMap) -> Result<zeroize::Zeroizing<Vec<u8>>, WebError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return Err(WebCode::Negotiate.into());
    };
    let text = value.as_bytes();
    let max = ostena_kerberos::MAX_TOKEN.div_ceil(3) * 4;
    let Some(encoded) = text.strip_prefix(b"Negotiate ") else {
        return Err(WebCode::Negotiate.into());
    };
    if encoded.is_empty() || encoded.len() > max {
        return Err(WebCode::Negotiate.into());
    }
    STANDARD
        .decode(encoded)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| WebCode::Negotiate.into())
}

/// `DELETE /api/v1/session`: `204`, or `200` with the logout URL of the
/// provider of a federated session, where the portal sends the browser.
async fn logout<B: WebBackend>(c: &Context<'_, B>) -> Result<Response<Full<Bytes>>, WebError> {
    let session = c.session()?;
    c.shared
        .backend
        .end(session, SessionEnd::Logout, c.peer)
        .await?;
    let mut response = match c
        .shared
        .backend
        .logout_url(session, &c.shared.settings.origin)
    {
        Some(logout_url) => json(StatusCode::OK, &LogoutRedirect { logout_url }),
        None => empty(StatusCode::NO_CONTENT),
    };
    response.headers_mut().insert(
        HeaderName::from_static("clear-site-data"),
        HeaderValue::from_static("\"cookies\", \"storage\""),
    );
    Ok(with_cookie(response, &session::clear_cookie()))
}

/// A CSP violation report: logged at most once a minute, never in the
/// audit chain (anyone can send one).
fn csp_report<B>(c: &Context<'_, B>, body: &[u8]) -> Result<Response<Full<Bytes>>, WebError> {
    if !content_type_is(
        c.headers,
        &["application/csp-report", "application/reports+json"],
    ) {
        return Err(WebError {
            status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
            code: WebCode::Body.as_str(),
            message: "type de contenu de rapport CSP attendu".into(),
            field: None,
        });
    }
    if let Some(unlogged) = c.shared.csp_logs.take(c.now) {
        let text = String::from_utf8_lossy(&body[..body.len().min(512)]);
        tracing::warn!(
            event = "web.csp_report",
            peer = %c.peer,
            report = %text.escape_debug(),
            unlogged,
            "violation de la CSP signalée par un navigateur (au plus une ligne par minute)"
        );
    }
    Ok(empty(StatusCode::NO_CONTENT))
}

/// Whether a call of `route` only reads. The search of the journal and the
/// question about a past instant are `POST` that change nothing, and have a
/// record of their own.
fn reads(route: &Route) -> bool {
    route.method == routes::Verb::Get
        || matches!(
            route.handler,
            Handler::Journal | Handler::Security(routes::SecurityRoute::Past)
        )
}

/// Whether `roles` hold incompatible administration roles (ADR-0022): the
/// audit role with a role that widens accesses.
fn cumulates(roles: &[ostena_common::api::web::Role]) -> bool {
    let held: Vec<ostena_policy::roles::AdminRole> = roles
        .iter()
        .filter_map(|r| ostena_policy::roles::AdminRole::parse(r.as_str()))
        .collect();
    ostena_policy::roles::cumulation(&held).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_audit_with_a_widening_role_cumulates() {
        use ostena_common::api::web::Role;
        assert!(!cumulates(&[]));
        assert!(!cumulates(&[Role::Admin, Role::Policy]));
        assert!(!cumulates(&[Role::Audit]));
        assert!(cumulates(&[Role::Admin, Role::Audit]));
        assert!(cumulates(&[Role::Policy, Role::Audit]));
    }

    #[test]
    fn codes_are_stable() {
        let codes: Vec<_> = WebCode::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            codes,
            [
                "WEB-E001", "WEB-E002", "WEB-E003", "WEB-E004", "WEB-E005", "WEB-E006", "WEB-E007",
                "WEB-E008", "WEB-E009", "WEB-E010", "WEB-E011", "WEB-E012", "WEB-E013", "WEB-E014"
            ]
        );
        let statuses: Vec<_> = WebCode::ALL.iter().map(|c| c.status().as_u16()).collect();
        assert_eq!(
            statuses,
            [
                401, 403, 403, 403, 404, 400, 401, 503, 401, 401, 403, 422, 400, 503
            ]
        );
    }

    #[test]
    fn the_policy_has_no_unsafe_source() {
        assert!(!CSP.contains("'unsafe-inline'") && !CSP.contains("'unsafe-eval'"));
        assert!(CSP.contains("default-src 'none'") && CSP.contains("frame-ancestors 'none'"));
        assert!(!CSP.contains("  "));
        assert!(!PERMISSIONS_POLICY.contains("  "));
        for (name, value) in SECURITY_HEADERS {
            assert_eq!(HeaderName::from_static(name).as_str(), *name);
            assert!(HeaderValue::from_str(value).is_ok(), "{name}");
        }
    }

    #[test]
    fn the_openapi_document_is_json() {
        let doc: serde_json::Value = serde_json::from_str(OPENAPI).unwrap();
        assert_eq!(doc["openapi"], "3.1.0");
    }
}
