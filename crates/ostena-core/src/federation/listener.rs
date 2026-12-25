//! The routes that the servers of the applications call (ADR-0047, section
//! 7): discovery, keys, tokens, `/userinfo`. The listener of the portal
//! serves them, or the one of `core.federation.listen`: TLS 1.3 alone,
//! hybrid groups first, P-256 and P-384 as a fallback (an accepted
//! deviation, ADR-0009). That one serves nothing else: no cookie, no page.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderMap, HeaderValue, RETRY_AFTER,
    WWW_AUTHENTICATE,
};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use ostena_authn::provider::{MAX_TOKEN_REQUEST, OauthError};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;

use super::{DISCOVERY_PATH, Federation, KEYS_PATH, TOKEN_PATH, USERINFO_PATH};
use crate::api::{Admission, LogBudget, Sources};
use crate::error::CoreError;
use crate::store::unix_now;

const MAX_CONNECTIONS: usize = 256;
const CONNECTIONS_PER_SOURCE: usize = 32;
const MAX_HEADERS: usize = 64;
const MAX_BUFFER: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

/// One of the four.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerRoute {
    /// The discovery document.
    Discovery,
    /// The keys.
    Keys,
    /// The exchange of a code.
    Token,
    /// What an access token gives.
    UserInfo,
}

impl ServerRoute {
    fn find(path: &str) -> Option<Self> {
        match path {
            DISCOVERY_PATH => Some(Self::Discovery),
            KEYS_PATH => Some(Self::Keys),
            TOKEN_PATH => Some(Self::Token),
            USERINFO_PATH => Some(Self::UserInfo),
            _ => None,
        }
    }

    fn admits(self, method: &Method) -> bool {
        match self {
            Self::Discovery | Self::Keys => method == Method::GET,
            Self::Token => method == Method::POST,
            Self::UserInfo => method == Method::GET || method == Method::POST,
        }
    }
}

fn respond(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn refusal(error: OauthError) -> Response<Full<Bytes>> {
    let (status, challenge) = match error {
        OauthError::InvalidClient => (StatusCode::UNAUTHORIZED, Some("Basic realm=\"ostena\"")),
        OauthError::InvalidToken => (
            StatusCode::UNAUTHORIZED,
            Some("Bearer error=\"invalid_token\""),
        ),
        OauthError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, None),
        _ => (StatusCode::BAD_REQUEST, None),
    };
    let mut response = respond(status, format!(r#"{{"error":"{error}"}}"#));
    if let Some(challenge) = challenge {
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
    }
    response
}

/// The only value of `Authorization`; `Err`: two, or not text.
fn authorization(headers: &HeaderMap) -> Result<Option<&str>, OauthError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(one), None) => one
            .to_str()
            .map(Some)
            .map_err(|_| OauthError::InvalidRequest),
        _ => Err(OauthError::InvalidRequest),
    }
}

impl Federation {
    /// Answers a request of the server of an application, whichever
    /// listener received it.
    pub async fn serve(
        &self,
        route: ServerRoute,
        headers: &HeaderMap,
        body: &[u8],
        peer: SocketAddr,
    ) -> Response<Full<Bytes>> {
        if let Admission::Refused { first } = self.attempts.admit(peer.ip(), unix_now()) {
            if first {
                tracing::warn!(event = "federation.rate_limited", peer = %peer, "demandes d'applications refusées pour cette source : limite atteinte");
            }
            let mut response = refusal(OauthError::Unavailable);
            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("60"));
            return response;
        }
        let answer = match route {
            ServerRoute::Discovery => return respond(StatusCode::OK, self.discovery.clone()),
            ServerRoute::Keys => return respond(StatusCode::OK, self.jwks.clone()),
            ServerRoute::Token => self.exchange(headers, body, peer).await,
            ServerRoute::UserInfo => self.tell_who(headers).await,
        };
        match answer {
            Ok(body) => respond(StatusCode::OK, body),
            Err(error) => {
                tracing::info!(event = "federation.request_refused", peer = %peer, route = ?route, "{error}");
                refusal(error)
            }
        }
    }

    async fn exchange(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        peer: SocketAddr,
    ) -> Result<String, OauthError> {
        if !crate::web::content_type_is(headers, &["application/x-www-form-urlencoded"]) {
            return Err(OauthError::InvalidRequest);
        }
        let body = std::str::from_utf8(body).map_err(|_| OauthError::InvalidRequest)?;
        let tokens = self.token(body, authorization(headers)?, peer).await?;
        Ok(tokens.body().to_string())
    }

    async fn tell_who(&self, headers: &HeaderMap) -> Result<String, OauthError> {
        let token = authorization(headers)?
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token.trim())
            .ok_or(OauthError::InvalidToken)?;
        self.userinfo(token).await.map(|v| v.to_string())
    }
}

struct Shared {
    federation: Arc<Federation>,
    sources: Arc<Sources>,
    connection_logs: LogBudget,
    tls_logs: LogBudget,
}

/// The bound listener. Dropping it does not stop it: call
/// [`FederationListener::close`].
#[derive(Debug)]
pub struct FederationListener {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl FederationListener {
    /// Binds `listen` and serves with `tls` (from
    /// `ostena_crypto::tls::federation_listener_config`).
    ///
    /// # Errors
    ///
    /// [`CoreError::Startup`] if the address cannot be bound.
    pub async fn bind(
        listen: SocketAddr,
        tls: Arc<ServerConfig>,
        federation: Arc<Federation>,
    ) -> Result<Self, CoreError> {
        let startup = |e: std::io::Error| {
            CoreError::Startup(format!("écouteur de fédération {listen} : {e}"))
        };
        let listener = TcpListener::bind(listen).await.map_err(startup)?;
        let addr = listener.local_addr().map_err(startup)?;
        let shared = Arc::new(Shared {
            federation,
            sources: Arc::default(),
            connection_logs: LogBudget::default(),
            tls_logs: LogBudget::default(),
        });
        let task = tokio::spawn(accept(listener, TlsAcceptor::from(tls), shared));
        tracing::warn!(event = "federation.listener_started", listener = %addr, "écouteur de fédération démarré : échange TLS classique admis en repli (écart, ADR-0009)");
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
                tracing::warn!(event = "federation.accept_failed", error = %e, "acceptation impossible");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let source = shared.sources.take(peer.ip(), CONNECTIONS_PER_SOURCE);
        let slot = slots.clone().try_acquire_owned();
        let (Some(source), Ok(slot)) = (source, slot) else {
            if let Some(unlogged) = shared.connection_logs.take(unix_now()) {
                tracing::warn!(event = "federation.connection_limited", peer = %peer, unlogged, "connexion refusée : limite de connexions atteinte (au plus une ligne par minute)");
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
            tracing::info!(event = "federation.tls_refused", peer = %peer, error = %error, unlogged, "poignée de main TLS refusée (au plus une ligne par minute)");
        }
    };
    let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(stream)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return refused(&e),
        Err(_) => return refused(&"délai dépassé"),
    };
    let service = hyper::service::service_fn(move |request| {
        let shared = shared.clone();
        async move { Ok::<_, Infallible>(answer(request, peer, &shared.federation).await) }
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
        tracing::info!(event = "federation.exchange_timeout", peer = %peer, "échange interrompu : délai dépassé");
    }
}

async fn answer(
    request: Request<Incoming>,
    peer: SocketAddr,
    federation: &Federation,
) -> Response<Full<Bytes>> {
    let (head, body) = request.into_parts();
    let Some(route) = ServerRoute::find(head.uri.path()) else {
        return respond(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
    };
    if !route.admits(&head.method) {
        let mut response = refusal(OauthError::InvalidRequest);
        *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static("GET, POST"));
        return response;
    }
    match Limited::new(body, MAX_TOKEN_REQUEST).collect().await {
        Ok(body) => {
            federation
                .serve(route, &head.headers, &body.to_bytes(), peer)
                .await
        }
        Err(_) => refusal(OauthError::InvalidRequest),
    }
}
