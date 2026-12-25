//! One web session: what the agent calls for each browser request
//! (ADR-0030, section 5).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes, Incoming};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, Uri, Version};
use hyper_util::rt::TokioIo;
use ostena_common::secret::SecretString;
use ostena_scope::Host;
use tokio::sync::watch;

use crate::upstream::Pinning;

use crate::body::{Counted, CountingIo, Metered};
use crate::cookie::Jar;
use crate::error::{Code, Denial, SpecError};
use crate::headers::{self, check_provenance, is_safe, rewrite_request, rewrite_response};
use crate::journal::{Journal, Kind, WebEvent, now_ms};
use crate::site::{Mapping, SessionSpec};
use crate::upstream::{BoxError, PooledBody, Upstream, UpstreamBody};

mod assertion;
mod login;

/// The body of the responses given to the browser.
pub type ProxyBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;

/// A web session of the isolated proxy.
pub struct WebSession<P> {
    session_id: String,
    mapping: Mapping,
    upstreams: Vec<Arc<Upstream>>,
    security: Vec<Vec<(HeaderName, HeaderValue)>>,
    read_only: bool,
    paths: Vec<String>,
    upload: bool,
    download: bool,
    max_file_bytes: Option<u64>,
    scope: Arc<P>,
    limits: crate::site::Limits,
    jar: Jar,
    journal: Arc<dyn Journal>,
    auth: crate::auth::AppAuth,
    identity: Option<crate::identity::Identity>,
    /// Why the login played by the bastion failed, when the session is then
    /// closed to the browser ([`login`]).
    login_refused: OnceLock<Denial>,
    /// Whether the requests of the browser may be served: the login form, if
    /// any, was played or given up.
    login_over: watch::Sender<bool>,
    /// The secret of the login form, until [`WebSession::login`] is over.
    form_secret: Mutex<Option<SecretString>>,
    /// Whether the secret left in a login form.
    secret_sent: AtomicBool,
}

/// What the journal needs to know about a request, gathered on the way.
struct Trace {
    started: Instant,
    method: String,
    path: String,
    index: Option<usize>,
    bytes_in: Arc<AtomicU64>,
    /// Set when a body went past the limit on the files.
    over: Arc<AtomicBool>,
}

/// A request sent to the application, until its response begins. If the
/// browser leaves before that, the application may have acted on it: it is
/// written, without a response.
struct Pending<'a, P>(Option<(&'a WebSession<P>, &'a Trace)>);

impl<P> Drop for Pending<'_, P> {
    fn drop(&mut self) {
        if let Some((session, trace)) = self.0.take() {
            let origin = trace.index.and_then(|i| session.mapping.origin(i));
            session.journal.record(&event(
                &session.session_id,
                origin.map(ToString::to_string).unwrap_or_default(),
                trace,
                Kind::Request,
                Code::Upstream.status().as_u16(),
                0,
                Some(&Denial::new(Code::Upstream, "réponse non attendue")),
            ));
        }
    }
}

impl<P> std::fmt::Debug for WebSession<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSession")
            .field("session_id", &self.session_id)
            .field("origins", &self.mapping.origins)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

impl<P: Pinning> WebSession<P> {
    /// A session over `scope`, the scope control of the gateway group,
    /// writing its `web-jsonl-v1` events to `journal`.
    ///
    /// # Errors
    ///
    /// [`SpecError`] if the description is invalid or a TLS configuration
    /// cannot be built.
    pub fn new(
        spec: SessionSpec,
        scope: Arc<P>,
        journal: Arc<dyn Journal>,
    ) -> Result<Self, SpecError> {
        spec.validate()?;
        let upstreams = spec
            .origins
            .iter()
            .map(|o| Upstream::new(o.origin.clone(), &o.trust, o.tls, spec.limits))
            .collect::<Result<Vec<_>, _>>()?;
        let mapping = Mapping::new(
            spec.site,
            spec.origins.into_iter().map(|o| o.origin).collect(),
        );
        let security = (0..mapping.len())
            .map(|i| headers::security_headers(&mapping, i))
            .collect();
        let mut auth = spec.auth;
        let form_secret = Mutex::new(auth.take_form_secret());
        let login_over = watch::Sender::new(auth.form().is_none());
        Ok(Self {
            session_id: spec.session_id,
            mapping,
            upstreams,
            security,
            read_only: spec.read_only,
            paths: spec.paths,
            upload: spec.upload,
            download: spec.download,
            max_file_bytes: spec.max_file_bytes,
            scope,
            limits: spec.limits,
            jar: Jar::default(),
            journal,
            auth,
            identity: spec.identity,
            form_secret,
            login_refused: OnceLock::new(),
            login_over,
            secret_sent: AtomicBool::new(false),
        })
    }

    /// The cookie jar of the session (kept on the bastion).
    pub fn jar(&self) -> &Jar {
        &self.jar
    }

    /// The translation tables of the session.
    pub fn mapping(&self) -> &Mapping {
        &self.mapping
    }

    /// Serves one browser request. Never follows a redirect; every
    /// request, relayed or refused, is journaled (`web-jsonl-v1`), and
    /// every refusal is also logged (`web.request_denied`). With a login
    /// form, waits for the end of [`WebSession::login`] first.
    pub async fn handle<B>(&self, req: Request<B>) -> Response<ProxyBody>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let trace = Trace {
            started: Instant::now(),
            method: req.method().to_string(),
            path: req.uri().path().to_owned(),
            index: self.route(&req).ok(),
            bytes_in: Arc::new(AtomicU64::new(0)),
            over: Arc::default(),
        };
        // The sender lives as long as `self`: no error.
        let _ = self.login_over.subscribe().wait_for(|over| *over).await;
        let answer = match self.login_refused.get() {
            Some(denial) => Err(denial.clone()),
            None => self.forward(req, &trace).await,
        };
        match answer {
            Ok(resp) => resp,
            Err(denial) => {
                let origin = self.origin_name(trace.index);
                warn_denied(&self.session_id, &trace, &origin, &denial);
                let (kind, body) = if self.login_refused.get().is_some() {
                    ("text/html; charset=utf-8", login::explain(denial.code))
                } else if matches!(denial.code, Code::FileTooLarge | Code::Assertion) {
                    // The user can act on it: they are told why.
                    (
                        "text/plain; charset=utf-8",
                        format!("{} {}\n", denial.code, denial.reason),
                    )
                } else {
                    ("text/plain; charset=utf-8", format!("{}\n", denial.code))
                };
                self.journal.record(&self.event(
                    &trace,
                    Kind::Denied,
                    denial.code.status().as_u16(),
                    body.len() as u64,
                    Some(&denial),
                ));
                self.refusal(&denial, trace.index, kind, body)
            }
        }
    }

    fn origin_name(&self, index: Option<usize>) -> String {
        index
            .and_then(|i| self.mapping.origin(i))
            .map(ToString::to_string)
            .unwrap_or_default()
    }

    fn event(
        &self,
        trace: &Trace,
        kind: Kind,
        status: u16,
        bytes_out: u64,
        denial: Option<&Denial>,
    ) -> WebEvent {
        event(
            &self.session_id,
            self.origin_name(trace.index),
            trace,
            kind,
            status,
            bytes_out,
            denial,
        )
    }

    /// The origin index named by `Host`.
    fn route<B>(&self, req: &Request<B>) -> Result<usize, Denial> {
        let mut hosts = req.headers().get_all(header::HOST).iter();
        let host = match (hosts.next(), hosts.next()) {
            (Some(h), None) => h
                .to_str()
                .map_err(|_| Denial::new(Code::UnknownHost, "Host illisible"))?,
            _ => return Err(Denial::new(Code::UnknownHost, "un seul Host attendu")),
        };
        self.mapping
            .site
            .index_of_authority(host, self.mapping.len())
            .ok_or_else(|| Denial::new(Code::UnknownHost, "hôte hors de la session"))
    }

    async fn forward<B>(
        &self,
        mut req: Request<B>,
        trace: &Trace,
    ) -> Result<Response<ProxyBody>, Denial>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        if matches!(*req.method(), Method::CONNECT | Method::TRACE)
            || req.uri().scheme().is_some()
            || req.uri().authority().is_some()
        {
            return Err(Denial::new(
                Code::BadRequest,
                "forme absolue, CONNECT ou TRACE",
            ));
        }
        let index = self.route(&req)?;
        let websocket = self.check_request(&req)?;
        let client_upgrade = websocket.then(|| hyper::upgrade::on(&mut req));

        let (mut parts, body) = req.into_parts();
        let body = self.checked_size(&mut parts.headers, body)?;
        rewrite_request(&mut parts.headers, &self.mapping, index)?;
        self.auth.apply(&mut parts.headers)?;
        let upstream = &self.upstreams[index];
        let host = jar_host(upstream.origin().host());
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", hyper::http::uri::PathAndQuery::as_str)
            .to_owned();
        let now = unix_secs();
        if let Some(cookies) = self.jar.header(&host, parts.uri.path(), now) {
            let value = HeaderValue::from_str(&cookies)
                .map_err(|_| Denial::new(Code::BadRequest, "cookie invalide"))?;
            parts.headers.insert(header::COOKIE, value);
        }
        if websocket {
            to_websocket(&mut parts.headers);
        }
        let cookie_path = parts.uri.path().to_owned();
        parts.uri =
            Uri::try_from(path).map_err(|_| Denial::new(Code::BadRequest, "chemin invalide"))?;
        parts.version = Version::HTTP_11;
        // What [`Self::exchange`] may send twice.
        let again =
            (is_safe(&parts.method) && !websocket && body.is_end_stream()).then(|| parts.clone());
        let method = parts.method.clone();
        let browser = assertion::of_the_browser(&parts.headers);
        let body = self.limited(body.map_err(Into::into).boxed_unsync(), true, trace);
        let body: UpstreamBody = Counted::new(body, trace.bytes_in.clone()).boxed_unsync();
        let upstream_req = Request::from_parts(parts, body);

        let mut pending = Pending(Some((self, trace)));
        let answered = async {
            let (resp, sender) =
                self.exchange(upstream, upstream_req, again)
                    .await
                    .map_err(|denial| match self.max_file_bytes {
                        Some(limit) if trace.over.load(Ordering::Relaxed) => {
                            crate::limit::too_large(limit)
                        }
                        _ => denial,
                    })?;
            self.keep_cookies(&resp, &host, &cookie_path, now);
            Ok(match self.asked(&method, &resp) {
                Some(asked) => {
                    let signed_in = self.sign_in(asked, browser, index).await?;
                    (signed_in.index, signed_in.response, signed_in.sender)
                }
                None => (index, resp, sender),
            })
        }
        .await;
        // From here, what answers the browser writes the request.
        pending.0 = None;
        let (from, mut resp, sender) = answered?;
        let counted = self.check_response(&resp)?;
        let upgraded = websocket && resp.status() == hyper::StatusCode::SWITCHING_PROTOCOLS;
        let upstream_upgrade = upgraded.then(|| hyper::upgrade::on(&mut resp));
        let (mut parts, body) = resp.into_parts();
        rewrite_response(&mut parts.headers, &self.mapping)?;
        self.auth.strip_response(&mut parts.headers);
        self.secure(&mut parts.headers, index);

        if let (Some(client), Some(app)) = (client_upgrade, upstream_upgrade) {
            to_websocket(&mut parts.headers);
            self.journal
                .record(&self.event(trace, Kind::WsOpen, 101, 0, None));
            self.relay(client, app, trace);
            let empty = Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed_unsync();
            return Ok(Response::from_parts(parts, empty));
        }

        let upstream = &self.upstreams[from];
        let ended = body.is_end_stream();
        let mut pooled = PooledBody::new(body, sender, upstream);
        if ended {
            pooled.finish_now();
        }
        let body = self.limited(pooled.boxed_unsync(), counted, trace);
        Ok(self.metered(parts, body, index, trace))
    }

    /// The cookies of `resp`, to a request of `path` on `host`, go to the jar.
    fn keep_cookies(&self, resp: &Response<Incoming>, host: &str, path: &str, now: i64) {
        for value in resp.headers().get_all(header::SET_COOKIE) {
            if let Ok(v) = value.to_str() {
                self.jar.store(host, path, v, now);
            }
        }
    }

    /// The checks before the first byte of a request body, under a limit on
    /// the files. Refused, the body is still read for a while: its sender
    /// gets the answer, and nothing of it goes further.
    fn checked_size<B>(&self, headers: &mut header::HeaderMap, body: B) -> Result<B, Denial>
    where
        B: Body<Data = Bytes> + Send + 'static,
    {
        let Some(limit) = self.max_file_bytes else {
            return Ok(body);
        };
        if let Err(denial) = crate::limit::check_request(headers, &body.size_hint(), limit) {
            tokio::spawn(crate::limit::discard(body));
            return Err(denial);
        }
        // The size of a file is that of its bytes, not of their compressed
        // form.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        Ok(body)
    }

    /// `body`, stopped at the limit on the files when it is `counted`.
    fn limited(&self, body: ProxyBody, counted: bool, trace: &Trace) -> ProxyBody {
        match self.max_file_bytes {
            Some(limit) if counted => {
                crate::limit::Limited::new(body, limit, trace.over.clone()).boxed_unsync()
            }
            _ => body,
        }
    }

    /// The checks of the session on a response: download and size of the
    /// files; whether its body is to be counted. Refused, the response and
    /// its connection are dropped: nothing of the file reaches the browser.
    fn check_response(&self, resp: &Response<Incoming>) -> Result<bool, Denial> {
        if !self.download && crate::rights::is_download(resp.headers()) {
            return Err(Denial::new(
                Code::DownloadDenied,
                "téléchargement non autorisé",
            ));
        }
        self.max_file_bytes.map_or(Ok(false), |limit| {
            crate::limit::check_response(resp.headers(), &resp.body().size_hint(), limit)
        })
    }

    /// Sends `req` and waits for the head of its response; the connection is
    /// returned with it. An application closes an idle connection when it
    /// wants, sometimes as a request leaves on it: `again`, the head of a
    /// safe request without a body, is then sent once more, on a new
    /// connection (RFC 9112, 9.3.1).
    async fn exchange(
        &self,
        upstream: &Arc<Upstream>,
        req: Request<UpstreamBody>,
        again: Option<hyper::http::request::Parts>,
    ) -> Result<(Response<Incoming>, SendRequest<UpstreamBody>), Denial> {
        let late = |_| Denial::new(Code::Upstream, "réponse hors délai");
        let limit = self.limits.response_timeout;
        let (mut sender, reused) = upstream.sender(&*self.scope).await?;
        let mut answer = tokio::time::timeout(limit, sender.send_request(req))
            .await
            .map_err(late)?;
        if let (Err(_), true, Some(parts)) = (&answer, reused, again) {
            sender = upstream.connect(&*self.scope).await?;
            let none = Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed_unsync();
            answer =
                tokio::time::timeout(limit, sender.send_request(Request::from_parts(parts, none)))
                    .await
                    .map_err(late)?;
        }
        let resp = answer
            .map_err(|e| Denial::new(Code::Upstream, format!("{}: {e}", upstream.origin())))?;
        Ok((resp, sender))
    }

    /// The checks of the session on a browser request: read-only, allowed
    /// paths, upload, provenance; whether it opens a WebSocket.
    fn check_request<B>(&self, req: &Request<B>) -> Result<bool, Denial> {
        if self.read_only && !is_safe(req.method()) {
            return Err(Denial::new(Code::ReadOnly, "session en lecture seule"));
        }
        if !crate::rights::path_allowed(req.uri().path(), &self.paths) {
            return Err(Denial::new(
                Code::PathDenied,
                "chemin hors des chemins autorisés",
            ));
        }
        if !self.upload && crate::rights::is_upload(req.headers()) {
            return Err(Denial::new(
                Code::UploadDenied,
                "téléversement non autorisé",
            ));
        }
        check_provenance(req.method(), req.headers(), &self.mapping)?;
        let websocket = is_websocket(req)?;
        if websocket && self.read_only {
            return Err(Denial::new(Code::WebSocket, "WebSocket en lecture seule"));
        }
        Ok(websocket)
    }

    /// The response for the browser, its body streamed and journaled once
    /// it ends; a file stopped at the limit, sent or fetched, is journaled
    /// as refused.
    fn metered(
        &self,
        parts: hyper::http::response::Parts,
        body: ProxyBody,
        index: usize,
        trace: &Trace,
    ) -> Response<ProxyBody> {
        let status = parts.status.as_u16();
        let journal = self.journal.clone();
        let session = self.session_id.clone();
        let origin = self.origin_name(Some(index));
        let limit = self.max_file_bytes;
        let trace = Trace {
            started: trace.started,
            method: trace.method.clone(),
            path: trace.path.clone(),
            index: Some(index),
            bytes_in: trace.bytes_in.clone(),
            over: trace.over.clone(),
        };
        let metered = Metered::new(
            body,
            Box::new(move |bytes_out| {
                let denial = limit
                    .filter(|_| trace.over.load(Ordering::Relaxed))
                    .map(crate::limit::too_large);
                if let Some(denial) = &denial {
                    warn_denied(&session, &trace, &origin, denial);
                }
                let kind = if denial.is_some() {
                    Kind::Denied
                } else {
                    Kind::Request
                };
                journal.record(&event(
                    &session,
                    origin,
                    &trace,
                    kind,
                    status,
                    bytes_out,
                    denial.as_ref(),
                ));
            }),
        );
        Response::from_parts(parts, metered.boxed_unsync())
    }

    /// Copies the bytes of an accepted WebSocket both ways, without reading
    /// its frames, then journals the volumes.
    fn relay(
        &self,
        client: hyper::upgrade::OnUpgrade,
        app: hyper::upgrade::OnUpgrade,
        trace: &Trace,
    ) {
        let journal = self.journal.clone();
        let session = self.session_id.clone();
        let origin = self.origin_name(trace.index);
        let trace = Trace {
            started: trace.started,
            method: trace.method.clone(),
            path: trace.path.clone(),
            index: trace.index,
            bytes_in: Arc::new(AtomicU64::new(0)),
            over: Arc::default(),
        };
        tokio::spawn(async move {
            let received = Arc::new(AtomicU64::new(0));
            if let (Ok(client), Ok(app)) = (client.await, app.await) {
                let mut client = CountingIo::new(TokioIo::new(client), trace.bytes_in.clone());
                let mut app = CountingIo::new(TokioIo::new(app), received.clone());
                if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut app).await {
                    tracing::debug!(event = "web.websocket_error", error = %e);
                }
            }
            let received = received.load(Ordering::Relaxed);
            journal.record(&event(
                &session,
                origin,
                &trace,
                Kind::WsClose,
                101,
                received,
                None,
            ));
        });
    }

    fn secure(&self, headers: &mut hyper::HeaderMap, index: usize) {
        for (name, value) in &self.security[index] {
            if *name == header::CONTENT_SECURITY_POLICY {
                headers.append(name.clone(), value.clone());
            } else {
                headers.insert(name.clone(), value.clone());
            }
        }
    }

    fn refusal(
        &self,
        denial: &Denial,
        index: Option<usize>,
        kind: &'static str,
        body: String,
    ) -> Response<ProxyBody> {
        let body = Full::new(Bytes::from(body))
            .map_err(|never| match never {})
            .boxed_unsync();
        let mut resp = Response::new(body);
        *resp.status_mut() = denial.code.status();
        let h = resp.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        self.secure(h, index.unwrap_or(0));
        resp
    }
}

fn warn_denied(session: &str, trace: &Trace, origin: &str, denial: &Denial) {
    tracing::warn!(
        event = "web.request_denied",
        session,
        code = denial.code.as_str(),
        scope_code = denial.scope_code.unwrap_or(""),
        method = %trace.method,
        path = %trace.path,
        origin,
        reason = %denial.reason,
    );
}

fn event(
    session: &str,
    origin: String,
    trace: &Trace,
    kind: Kind,
    status: u16,
    bytes_out: u64,
    denial: Option<&Denial>,
) -> WebEvent {
    WebEvent {
        ts_ms: now_ms(),
        session: session.to_owned(),
        kind,
        origin,
        method: trace.method.clone(),
        path: trace.path.clone(),
        status,
        bytes_in: trace.bytes_in.load(Ordering::Relaxed),
        bytes_out,
        duration_ms: u64::try_from(trace.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        code: denial.map(|d| d.code.as_str()),
        scope_code: denial.and_then(|d| d.scope_code),
        sha256: None,
    }
}

fn to_websocket(headers: &mut hyper::HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

/// Whether the request asks for a WebSocket. Any other upgrade is refused.
fn is_websocket<B>(req: &Request<B>) -> Result<bool, Denial> {
    let Some(upgrade) = req.headers().get(header::UPGRADE) else {
        return Ok(false);
    };
    let connection_upgrade = req
        .headers()
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    if upgrade.as_bytes().eq_ignore_ascii_case(b"websocket")
        && connection_upgrade
        && *req.method() == Method::GET
        && req.headers().contains_key("sec-websocket-key")
    {
        Ok(true)
    } else {
        Err(Denial::new(
            Code::WebSocket,
            "mise à niveau autre qu'une WebSocket",
        ))
    }
}

/// The host as the cookie jar knows it.
fn jar_host(host: &Host) -> String {
    match host {
        Host::Name(n) => n.as_str().to_owned(),
        Host::Ip(ip) => ip.to_string(),
    }
}

fn unix_secs() -> i64 {
    i64::try_from(now_ms() / 1000).unwrap_or(i64::MAX)
}
