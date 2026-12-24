//! Inbound SCIM 2.0 (RFC 7643, RFC 7644; ADR-0040, section 9): the identity
//! provider of a federated source announces arrivals, changes and
//! departures; a departure cuts the open sessions.
//!
//! - **Its own HTTPS listener** (`[core.scim]`, absent by default): the
//!   portal and its cookies are not reachable from it, and its address can
//!   be filtered to the provider alone. TLS of the core (TLS 1.3, hybrid
//!   group), HTTP/1.1, one exchange per connection.
//! - **Authentication first**: without a valid token, every request gets the
//!   same `401`, whatever its path; its body is not read.
//! - **Bounds**: connections, requests per minute and per address, body,
//!   depth, operations and members ([`ostena_common::api::scim`]); at most
//!   [`WORKERS`] requests use the database at once, so that a provider
//!   never takes the connections of the logins.
//! - [`clients`]: the tokens; [`store`]: what is applied, and the mass
//!   departure guard.

pub mod clients;
mod schemas;
pub mod store;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, LOCATION, RETRY_AFTER,
    WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use ostena_audit::siem::rfc3339_ms;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::scim::{
    ERROR_SCHEMA, GROUP_SCHEMA, GroupInput, LIST_SCHEMA, MAX_BODY, Query, ScimFault, ScimType,
    USER_SCHEMA, UserChange, UserInput, is_id, parse_group_patch,
};
use ostena_common::config::CoreScimConfig;
use serde_json::{Map, Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;

use self::clients::Client;
use self::store::{GroupView, Page, Provisioner, UserView};
use crate::api::{Admission, Attempts, LogBudget, Sources};
use crate::error::CoreError;
use crate::store::unix_now;

/// Where the resources are.
pub const BASE_PATH: &str = "/scim/v2";
/// Requests that use the database at once.
pub const WORKERS: usize = 2;
const MAX_CONNECTIONS: usize = 32;
const CONNECTIONS_PER_SOURCE: usize = 16;
const MAX_HEADERS: usize = 64;
const MAX_BUFFER: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long before its expiry a token still used is announced in the log.
const EXPIRY_NOTICE: u64 = 14 * 86_400;

/// The stable codes of the SCIM answers, at the start of `detail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimCode {
    /// No valid token, or not from this address.
    Unauthorized,
    /// Message that is not the expected one.
    BadRequest,
    /// Unknown resource or path.
    NotFound,
    /// A name or an identifier already taken.
    Conflict,
    /// An attribute that does not change.
    Mutability,
    /// A value refused.
    Value,
    /// Too many departures in 24 hours.
    Departures,
    /// More people, or changes, than admitted.
    Limit,
    /// Too many requests.
    Rate,
    /// A part of SCIM the core does not have.
    Unsupported,
    /// The database or the audit chain does not answer.
    Unavailable,
}

impl ScimCode {
    /// Every code, in order.
    pub const ALL: [Self; 11] = [
        Self::Unauthorized,
        Self::BadRequest,
        Self::NotFound,
        Self::Conflict,
        Self::Mutability,
        Self::Value,
        Self::Departures,
        Self::Limit,
        Self::Rate,
        Self::Unsupported,
        Self::Unavailable,
    ];

    /// The code, e.g. `SCIM-E001`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "SCIM-E001",
            Self::BadRequest => "SCIM-E002",
            Self::NotFound => "SCIM-E003",
            Self::Conflict => "SCIM-E004",
            Self::Mutability => "SCIM-E005",
            Self::Value => "SCIM-E006",
            Self::Departures => "SCIM-E007",
            Self::Limit => "SCIM-E008",
            Self::Rate => "SCIM-E009",
            Self::Unsupported => "SCIM-E010",
            Self::Unavailable => "SCIM-E011",
        }
    }

    const fn status(self) -> StatusCode {
        match self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::BadRequest | Self::Mutability | Self::Value | Self::Limit => {
                StatusCode::BAD_REQUEST
            }
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict => StatusCode::CONFLICT,
            Self::Departures => StatusCode::FORBIDDEN,
            Self::Rate => StatusCode::TOO_MANY_REQUESTS,
            Self::Unsupported => StatusCode::NOT_IMPLEMENTED,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

/// A refused request, as the provider sees it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{} : {detail}", code.as_str())]
pub struct ScimError {
    /// The stable code.
    pub code: ScimCode,
    /// The HTTP status.
    pub status: StatusCode,
    /// `scimType`, for the faults RFC 7644 names.
    pub kind: Option<ScimType>,
    /// Explanation, in French, without any value of the request.
    pub detail: String,
}

impl ScimError {
    pub(crate) fn new(code: ScimCode, kind: Option<ScimType>, detail: impl Into<String>) -> Self {
        Self {
            code,
            status: code.status(),
            kind,
            detail: detail.into(),
        }
    }

    pub(crate) fn unauthorized() -> Self {
        Self::new(ScimCode::Unauthorized, None, "jeton absent ou refusé")
    }

    fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }
}

/// Why a request failed: refused, or a failure of the core, whose detail
/// stays in the logs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Failure {
    /// Refused.
    #[error(transparent)]
    Refused(#[from] ScimError),
    /// The core failed.
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl From<sqlx::Error> for Failure {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

impl From<ScimFault> for Failure {
    fn from(fault: ScimFault) -> Self {
        let code = match fault.kind {
            ScimType::InvalidValue => ScimCode::Value,
            ScimType::Mutability => ScimCode::Mutability,
            ScimType::TooMany => ScimCode::Limit,
            ScimType::Uniqueness => ScimCode::Conflict,
            ScimType::InvalidFilter | ScimType::InvalidSyntax | ScimType::InvalidPath => {
                ScimCode::BadRequest
            }
        };
        Self::Refused(ScimError::new(code, Some(fault.kind), fault.detail))
    }
}

struct Shared {
    provisioner: Provisioner,
    /// `core.scim.url` and [`BASE_PATH`].
    base: String,
    attempts: Attempts,
    sources: Arc<Sources>,
    workers: Semaphore,
    refusal_logs: LogBudget,
    connection_logs: LogBudget,
    tls_logs: LogBudget,
    /// When the coming expiry of a token was last logged.
    expiry_logged: AtomicU64,
}

/// The bound SCIM listener. Dropping it does not stop it: call
/// [`ScimListener::close`].
#[derive(Debug)]
pub struct ScimListener {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl ScimListener {
    /// Unties the groups the configuration no longer knows, binds
    /// `config.listen` and serves with `tls` (from
    /// `ostena_crypto::tls::server_config`, ALPN `http/1.1`).
    ///
    /// # Errors
    ///
    /// [`CoreError::Startup`] if the address cannot be bound,
    /// [`CoreError::Database`].
    pub async fn bind(
        config: &CoreScimConfig,
        tls: Arc<ServerConfig>,
        provisioner: Provisioner,
    ) -> Result<Self, CoreError> {
        provisioner.reconcile().await?;
        let startup = |e: std::io::Error| {
            CoreError::Startup(format!("écouteur SCIM {} : {e}", config.listen))
        };
        let listener = TcpListener::bind(config.listen).await.map_err(startup)?;
        let addr = listener.local_addr().map_err(startup)?;
        let shared = Arc::new(Shared {
            provisioner,
            base: format!("{}{BASE_PATH}", config.url),
            attempts: Attempts::new(config.requests_per_minute),
            sources: Arc::default(),
            workers: Semaphore::new(WORKERS),
            refusal_logs: LogBudget::default(),
            connection_logs: LogBudget::default(),
            tls_logs: LogBudget::default(),
            expiry_logged: AtomicU64::new(0),
        });
        let task = tokio::spawn(accept(listener, TlsAcceptor::from(tls), shared));
        tracing::info!(event = "scim.listener_started", listener = %addr, "écouteur SCIM démarré");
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

async fn accept(listener: TcpListener, tls: TlsAcceptor, shared: Arc<Shared>) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                tracing::warn!(event = "scim.accept_failed", error = %e, "acceptation impossible");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let source = shared.sources.take(peer.ip(), CONNECTIONS_PER_SOURCE);
        let slot = slots.clone().try_acquire_owned();
        let (Some(source), Ok(slot)) = (source, slot) else {
            if let Some(unlogged) = shared.connection_logs.take(unix_now()) {
                tracing::warn!(event = "scim.connection_limited", peer = %peer, unlogged, "connexion refusée : limite de connexions atteinte (au plus une ligne par minute)");
            }
            continue;
        };
        let (tls, shared) = (tls.clone(), shared.clone());
        tokio::spawn(async move {
            serve(stream, peer, tls, shared).await;
            drop((slot, source));
        });
    }
}

async fn serve(stream: TcpStream, peer: SocketAddr, tls: TlsAcceptor, shared: Arc<Shared>) {
    let _ = stream.set_nodelay(true);
    let refused = |error: &dyn std::fmt::Display| {
        if let Some(unlogged) = shared.tls_logs.take(unix_now()) {
            tracing::info!(event = "scim.tls_refused", peer = %peer, error = %error, unlogged, "poignée de main TLS refusée (au plus une ligne par minute)");
        }
    };
    let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return refused(&e),
        Err(_) => return refused(&"délai dépassé"),
    };
    let service = hyper::service::service_fn(move |request| {
        let shared = shared.clone();
        async move { Ok::<_, Infallible>(answer(request, peer, &shared).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .keep_alive(false)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_BUFFER);
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    if tokio::time::timeout(EXCHANGE_TIMEOUT, connection)
        .await
        .is_err()
    {
        tracing::info!(event = "scim.exchange_timeout", peer = %peer, "échange interrompu : délai dépassé");
    }
}

/// What a request gives: a status, a body, where the new resource is.
struct Answer {
    status: StatusCode,
    body: Option<Value>,
    location: Option<String>,
}

impl Answer {
    fn ok(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body: Some(body),
            location: None,
        }
    }

    fn created(body: Value) -> Self {
        let location = body["meta"]["location"].as_str().map(str::to_owned);
        Self {
            status: StatusCode::CREATED,
            body: Some(body),
            location,
        }
    }

    fn empty() -> Self {
        Self {
            status: StatusCode::NO_CONTENT,
            body: None,
            location: None,
        }
    }
}

fn respond(status: StatusCode, body: Option<&Value>) -> Response<Full<Bytes>> {
    let bytes = body.map_or_else(Vec::new, |b| serde_json::to_vec(b).unwrap_or_default());
    let mut response = Response::new(Full::new(Bytes::from(bytes)));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    if body.is_some() {
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/scim+json"),
        );
    }
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn error_response(error: &ScimError) -> Response<Full<Bytes>> {
    let mut body = json!({
        "schemas": [ERROR_SCHEMA],
        // A text, as RFC 7644 has it (section 3.12).
        "status": error.status.as_u16().to_string(),
        "detail": error.to_string(),
    });
    if let Some(kind) = error.kind {
        body["scimType"] = kind.as_str().into();
    }
    let mut response = respond(error.status, Some(&body));
    let headers = response.headers_mut();
    match error.code {
        ScimCode::Unauthorized => {
            headers.insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        ScimCode::Rate => {
            headers.insert(RETRY_AFTER, HeaderValue::from_static("60"));
        }
        _ => {}
    }
    if error.status == StatusCode::METHOD_NOT_ALLOWED {
        headers.insert(
            ALLOW,
            HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE"),
        );
    }
    response
}

async fn answer(
    request: Request<Incoming>,
    peer: SocketAddr,
    shared: &Shared,
) -> Response<Full<Bytes>> {
    let result = handle(request, peer, shared).await;
    match result {
        Ok(answer) => {
            let mut response = respond(answer.status, answer.body.as_ref());
            if let Some(location) = answer.location.and_then(|l| HeaderValue::try_from(l).ok()) {
                response.headers_mut().insert(LOCATION, location);
            }
            response
        }
        Err(Failure::Refused(error)) => {
            tracing::info!(event = "scim.request_refused", peer = %peer, code = error.code.as_str(), status = error.status.as_u16(), "{error}");
            error_response(&error)
        }
        Err(Failure::Core(error)) => {
            tracing::error!(event = "scim.request_failed", peer = %peer, code = error.code(), "{error}");
            error_response(&ScimError::new(
                ScimCode::Unavailable,
                None,
                "service momentanément indisponible",
            ))
        }
    }
}

/// The client of `request`: its token, looked up each time.
async fn authenticate(
    request: &Request<Incoming>,
    peer: SocketAddr,
    shared: &Shared,
) -> Result<Client, Failure> {
    let now = unix_now();
    let mut values = request.headers().get_all(AUTHORIZATION).iter();
    let token = match (values.next(), values.next()) {
        (Some(value), None) => value
            .to_str()
            .ok()
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token.trim()),
        _ => None,
    };
    let client = match token {
        Some(token) => {
            clients::authenticate(shared.provisioner.pool(), token, peer.ip(), now).await?
        }
        None => None,
    };
    let Some(client) = client else {
        if let Some(unlogged) = shared.refusal_logs.take(now) {
            tracing::warn!(event = "scim.client_refused", peer = %peer, unlogged, "requête SCIM sans jeton valable (au plus une ligne par minute)");
            shared.provisioner.recorder().emit(
                Event::new(
                    EventKind::ScimClientRefused,
                    Outcome::Refused,
                    ActorKind::Peer,
                    peer.to_string(),
                )
                .text(field::CODE, ScimCode::Unauthorized.as_str())
                .u64(field::LOST_COUNT, unlogged),
            );
        }
        return Err(ScimError::unauthorized().into());
    };
    let left = client.expires_at.saturating_sub(now);
    let logged = shared.expiry_logged.load(Ordering::Relaxed);
    if left < EXPIRY_NOTICE && now.saturating_sub(logged) >= 86_400 {
        shared.expiry_logged.store(now, Ordering::Relaxed);
        tracing::warn!(event = "scim.token_expires", client = %client.name, days = left / 86_400, "jeton SCIM bientôt expiré : ostena core scim rotate");
    }
    Ok(client)
}

async fn body_of(request: Request<Incoming>) -> Result<Vec<u8>, Failure> {
    let json = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("application/scim+json")
                || v.eq_ignore_ascii_case("application/json")
        });
    if !json {
        return Err(ScimError::new(
            ScimCode::BadRequest,
            None,
            "Content-Type : application/scim+json attendu",
        )
        .with_status(StatusCode::UNSUPPORTED_MEDIA_TYPE)
        .into());
    }
    let mut body = request.into_body();
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| {
            ScimError::new(ScimCode::BadRequest, None, "corps de requête interrompu")
        })?;
        if let Ok(data) = frame.into_data() {
            if out.len() + data.len() > MAX_BODY {
                return Err(ScimError::new(
                    ScimCode::Limit,
                    None,
                    format!("corps de plus de {MAX_BODY} octets"),
                )
                .with_status(StatusCode::PAYLOAD_TOO_LARGE)
                .into());
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn no_such_path() -> Failure {
    ScimError::new(ScimCode::NotFound, None, "chemin inconnu").into()
}

fn not_allowed() -> Failure {
    ScimError::new(ScimCode::BadRequest, None, "méthode refusée sur ce chemin")
        .with_status(StatusCode::METHOD_NOT_ALLOWED)
        .into()
}

fn unsupported(what: &str) -> Failure {
    ScimError::new(
        ScimCode::Unsupported,
        None,
        format!("{what} : non pris en charge"),
    )
    .into()
}

async fn handle(
    request: Request<Incoming>,
    peer: SocketAddr,
    shared: &Shared,
) -> Result<Answer, Failure> {
    if shared.attempts.admit(peer.ip(), unix_now()) != Admission::Allowed {
        return Err(ScimError::new(ScimCode::Rate, None, "trop de requêtes").into());
    }
    let _worker = shared
        .workers
        .acquire()
        .await
        .map_err(|_| CoreError::Startup("écouteur SCIM arrêté".into()))?;
    let client = authenticate(&request, peer, shared).await?;
    let path = request.uri().path().to_owned();
    let query = Query::parse(request.uri().query().unwrap_or_default())?;
    let method = request.method().clone();
    let path = path
        .strip_prefix(BASE_PATH)
        .and_then(|p| p.strip_prefix('/'))
        .ok_or_else(no_such_path)?;
    let (resource, id) = match path.split_once('/') {
        Some((resource, id)) => (resource, Some(id)),
        None => (path, None),
    };
    match (resource, id) {
        ("Users", None) => users(shared, &client, &method, &query, request).await,
        ("Groups", None) => groups(shared, &client, &method, &query, request).await,
        ("Users" | "Groups", Some(".search")) | (".search", None) => {
            Err(unsupported("recherche par POST"))
        }
        ("Users" | "Groups", Some(id)) if !is_id(id) => Err(no_such_path()),
        ("Users", Some(id)) => user(shared, &client, &method, &query, id, request).await,
        ("Groups", Some(id)) => group(shared, &client, &method, &query, id, request).await,
        ("Bulk", None) => Err(unsupported("Bulk")),
        ("Me", _) => Err(unsupported("Me")),
        _ if method != Method::GET => Err(not_allowed()),
        ("ServiceProviderConfig", None) => {
            Ok(Answer::ok(schemas::service_provider_config(&shared.base)))
        }
        ("ResourceTypes", id) => described(schemas::resource_types(&shared.base), id),
        ("Schemas", id) => described(schemas::schemas(&shared.base), id),
        _ => Err(no_such_path()),
    }
}

/// A list of definitions, or the one of `id`.
fn described(items: Vec<Value>, id: Option<&str>) -> Result<Answer, Failure> {
    match id {
        None => {
            let total = items.len() as u64;
            Ok(Answer::ok(list(total, 1, &items)))
        }
        Some(id) => items
            .into_iter()
            .find(|i| i["id"] == id)
            .map(Answer::ok)
            .ok_or_else(no_such_path),
    }
}

fn list(total: u64, start: u32, items: &[Value]) -> Value {
    json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": items.len(),
        "Resources": items,
    })
}

/// `value` with the top-level attributes `query` asks for: `schemas` and
/// `id` always stay.
fn selected(value: Value, query: &Query) -> Value {
    let Value::Object(map) = value else {
        return value;
    };
    let among = |names: &[String], name: &str| names.iter().any(|n| n.eq_ignore_ascii_case(name));
    let kept: Map<String, Value> = map
        .into_iter()
        .filter(|(name, _)| {
            matches!(name.as_str(), "schemas" | "id")
                || ((query.attributes.is_empty() || among(&query.attributes, name))
                    && !among(&query.excluded, name))
        })
        .collect();
    Value::Object(kept)
}

fn meta(shared: &Shared, kind: &str, id: &str, created: u64) -> Value {
    json!({
        "resourceType": kind,
        "created": rfc3339_ms(created.saturating_mul(1_000)),
        "location": format!("{}/{kind}s/{id}", shared.base),
    })
}

fn user_json(shared: &Shared, user: &UserView) -> Value {
    json!({
        "schemas": [USER_SCHEMA],
        "id": user.id,
        "externalId": user.external_id,
        "userName": user.user_name,
        "displayName": user.display_name,
        "active": user.active,
        "meta": meta(shared, "User", &user.id, user.created),
    })
}

fn group_json(shared: &Shared, group: &GroupView) -> Value {
    let mut out = json!({
        "schemas": [GROUP_SCHEMA],
        "id": group.id,
        "displayName": group.display_name,
        "meta": meta(shared, "Group", &group.id, group.created),
    });
    if let Some(external_id) = &group.external_id {
        out["externalId"] = external_id.as_str().into();
    }
    if let Some(members) = &group.members {
        out["members"] = members.iter().map(|m| json!({ "value": m })).collect();
    }
    out
}

fn page<T>(page: &Page<T>, query: &Query, one: impl Fn(&T) -> Value) -> Answer {
    let items: Vec<Value> = page.items.iter().map(|i| selected(one(i), query)).collect();
    Answer::ok(list(page.total, query.start_index, &items))
}

async fn users(
    shared: &Shared,
    client: &Client,
    method: &Method,
    query: &Query,
    request: Request<Incoming>,
) -> Result<Answer, Failure> {
    let store = &shared.provisioner;
    match *method {
        Method::GET => {
            let found = store.users(client, query).await?;
            Ok(page(&found, query, |u| user_json(shared, u)))
        }
        Method::POST => {
            let input = UserInput::parse(&body_of(request).await?)?;
            let user = store.create_user(client, &input).await?;
            Ok(Answer::created(user_json(shared, &user)))
        }
        _ => Err(not_allowed()),
    }
}

async fn user(
    shared: &Shared,
    client: &Client,
    method: &Method,
    query: &Query,
    id: &str,
    request: Request<Incoming>,
) -> Result<Answer, Failure> {
    let store = &shared.provisioner;
    let user = match *method {
        Method::GET => store.user(client, id).await?,
        Method::PUT => {
            let input = UserInput::parse(&body_of(request).await?)?;
            store.replace_user(client, id, input).await?
        }
        Method::PATCH => {
            let change = UserChange::parse(&body_of(request).await?)?;
            store.change_user(client, id, &change).await?
        }
        Method::DELETE => {
            store.delete_user(client, id).await?;
            return Ok(Answer::empty());
        }
        _ => return Err(not_allowed()),
    };
    Ok(Answer::ok(selected(user_json(shared, &user), query)))
}

async fn groups(
    shared: &Shared,
    client: &Client,
    method: &Method,
    query: &Query,
    request: Request<Incoming>,
) -> Result<Answer, Failure> {
    let store = &shared.provisioner;
    match *method {
        Method::GET => {
            let found = store.groups(client, query).await?;
            Ok(page(&found, query, |g| group_json(shared, g)))
        }
        Method::POST => {
            let input = GroupInput::parse(&body_of(request).await?)?;
            let group = store.create_group(client, &input).await?;
            Ok(Answer::created(group_json(shared, &group)))
        }
        _ => Err(not_allowed()),
    }
}

async fn group(
    shared: &Shared,
    client: &Client,
    method: &Method,
    query: &Query,
    id: &str,
    request: Request<Incoming>,
) -> Result<Answer, Failure> {
    let store = &shared.provisioner;
    let group = match *method {
        Method::GET => store.group(client, id).await?,
        Method::PUT => {
            let input = GroupInput::parse(&body_of(request).await?)?;
            store.replace_group(client, id, input).await?
        }
        Method::PATCH => {
            // Without the members: a large group would be sent back at each
            // change (RFC 7644, section 3.5.2, admits 204).
            let operations = parse_group_patch(&body_of(request).await?)?;
            store.change_group(client, id, &operations).await?;
            return Ok(Answer::empty());
        }
        Method::DELETE => {
            store.delete_group(client, id).await?;
            return Ok(Answer::empty());
        }
        _ => return Err(not_allowed()),
    };
    Ok(Answer::ok(selected(group_json(shared, &group), query)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable() {
        for (i, code) in ScimCode::ALL.iter().enumerate() {
            assert_eq!(code.as_str(), format!("SCIM-E{:03}", i + 1));
        }
    }

    #[test]
    fn attributes_are_selected_without_losing_the_identity() {
        let user = json!({ "schemas": [USER_SCHEMA], "id": "x", "userName": "a", "active": true });
        let query = |text: &str| Query::parse(text).unwrap();
        assert_eq!(
            selected(user.clone(), &query("attributes=USERNAME")),
            json!({ "schemas": [USER_SCHEMA], "id": "x", "userName": "a" })
        );
        assert_eq!(
            selected(user, &query("excludedAttributes=id,active")),
            json!({ "schemas": [USER_SCHEMA], "id": "x", "userName": "a" })
        );
    }

    #[test]
    fn a_core_failure_is_not_told() {
        let failure: Failure = ScimFault {
            kind: ScimType::TooMany,
            detail: "x".into(),
        }
        .into();
        assert!(matches!(failure, Failure::Refused(e) if e.status == StatusCode::BAD_REQUEST));
    }
}
