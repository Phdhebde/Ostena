//! One web session: what the agent calls for each browser request
//! (ADR-0030, section 5).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes};
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, Uri, Version};
use hyper_util::rt::TokioIo;
use ostena_scope::{Host, Resolver, Scope};

use crate::body::{Counted, CountingIo, Metered};
use crate::cookie::Jar;
use crate::error::{Code, Denial, SpecError};
use crate::headers::{self, check_provenance, is_safe, rewrite_request, rewrite_response};
use crate::journal::{Journal, Kind, WebEvent, now_ms};
use crate::site::{Mapping, SessionSpec};
use crate::upstream::{BoxError, PooledBody, Upstream, UpstreamBody};

/// The body of the responses given to the browser.
pub type ProxyBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;

/// A web session of the isolated proxy.
pub struct WebSession<R> {
    session_id: String,
    mapping: Mapping,
    upstreams: Vec<Arc<Upstream>>,
    security: Vec<Vec<(HeaderName, HeaderValue)>>,
    read_only: bool,
    paths: Vec<String>,
    upload: bool,
    download: bool,
    scope: Arc<Scope<R>>,
    limits: crate::site::Limits,
    jar: Jar,
    journal: Arc<dyn Journal>,
}

/// What the journal needs to know about a request, gathered on the way.
struct Trace {
    started: Instant,
    method: String,
    path: String,
    index: Option<usize>,
    bytes_in: Arc<AtomicU64>,
}

impl<R> std::fmt::Debug for WebSession<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSession")
            .field("session_id", &self.session_id)
            .field("origins", &self.mapping.origins)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

impl<R: Resolver + Send + Sync + 'static> WebSession<R> {
    /// A session over `scope`, the scope control of the gateway group,
    /// writing its `web-jsonl-v1` events to `journal`.
    ///
    /// # Errors
    ///
    /// [`SpecError`] if the description is invalid or a TLS configuration
    /// cannot be built.
    pub fn new(
        spec: SessionSpec,
        scope: Arc<Scope<R>>,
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
        Ok(Self {
            session_id: spec.session_id,
            mapping,
            upstreams,
            security,
            read_only: spec.read_only,
            paths: spec.paths,
            upload: spec.upload,
            download: spec.download,
            scope,
            limits: spec.limits,
            jar: Jar::default(),
            journal,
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
    /// every refusal is also logged (`web.request_denied`).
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
        };
        match self.forward(req, &trace).await {
            Ok(resp) => resp,
            Err(denial) => {
                tracing::warn!(
                    event = "web.request_denied",
                    session = %self.session_id,
                    code = denial.code.as_str(),
                    scope_code = denial.scope_code.unwrap_or(""),
                    method = %trace.method,
                    path = %trace.path,
                    origin = %self.origin_name(trace.index),
                    reason = %denial.reason,
                );
                let body = format!("{}\n", denial.code);
                self.journal.record(&self.event(
                    &trace,
                    Kind::Denied,
                    denial.code.status().as_u16(),
                    body.len() as u64,
                    Some(&denial),
                ));
                self.refusal(&denial, trace.index, body)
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
        rewrite_request(&mut parts.headers, &self.mapping, index)?;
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
            parts
                .headers
                .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
            parts
                .headers
                .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        }
        let cookie_path = parts.uri.path().to_owned();
        parts.uri =
            Uri::try_from(path).map_err(|_| Denial::new(Code::BadRequest, "chemin invalide"))?;
        parts.version = Version::HTTP_11;
        let body: UpstreamBody = Counted::new(
            body.map_err(Into::into).boxed_unsync(),
            trace.bytes_in.clone(),
        )
        .boxed_unsync();
        let upstream_req = Request::from_parts(parts, body);

        let mut sender = upstream.sender(&self.scope).await?;
        let mut resp = tokio::time::timeout(
            self.limits.response_timeout,
            sender.send_request(upstream_req),
        )
        .await
        .map_err(|_| Denial::new(Code::Upstream, "réponse hors délai"))?
        .map_err(|e| Denial::new(Code::Upstream, format!("{}: {e}", upstream.origin())))?;

        for value in resp.headers().get_all(header::SET_COOKIE) {
            if let Ok(v) = value.to_str() {
                self.jar.store(&host, &cookie_path, v, now);
            }
        }
        if !self.download && crate::rights::is_download(resp.headers()) {
            // The response and its connection are dropped: nothing of the
            // file reaches the browser.
            return Err(Denial::new(
                Code::DownloadDenied,
                "téléchargement non autorisé",
            ));
        }
        let upgraded = websocket && resp.status() == hyper::StatusCode::SWITCHING_PROTOCOLS;
        let upstream_upgrade = upgraded.then(|| hyper::upgrade::on(&mut resp));
        let (mut parts, body) = resp.into_parts();
        rewrite_response(&mut parts.headers, &self.mapping)?;
        self.secure(&mut parts.headers, index);

        if let (Some(client), Some(app)) = (client_upgrade, upstream_upgrade) {
            parts
                .headers
                .insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
            parts
                .headers
                .insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            self.journal
                .record(&self.event(trace, Kind::WsOpen, 101, 0, None));
            self.relay(client, app, trace);
            let empty = Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed_unsync();
            return Ok(Response::from_parts(parts, empty));
        }

        Ok(self.metered(parts, body, sender, index, trace))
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
    /// it ends, its connection given back to the pool.
    fn metered(
        &self,
        parts: hyper::http::response::Parts,
        body: hyper::body::Incoming,
        sender: hyper::client::conn::http1::SendRequest<UpstreamBody>,
        index: usize,
        trace: &Trace,
    ) -> Response<ProxyBody> {
        let upstream = &self.upstreams[index];
        let status = parts.status.as_u16();
        let ended = body.is_end_stream();
        let mut pooled = PooledBody::new(body, sender, upstream);
        if ended {
            pooled.finish_now();
        }
        let journal = self.journal.clone();
        let session = self.session_id.clone();
        let origin = upstream.origin().to_string();
        let trace = Trace {
            started: trace.started,
            method: trace.method.clone(),
            path: trace.path.clone(),
            index: Some(index),
            bytes_in: trace.bytes_in.clone(),
        };
        let metered = Metered::new(
            pooled.boxed_unsync(),
            Box::new(move |bytes_out| {
                journal.record(&event(
                    &session,
                    origin,
                    &trace,
                    Kind::Request,
                    status,
                    bytes_out,
                    None,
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

    fn refusal(&self, denial: &Denial, index: Option<usize>, body: String) -> Response<ProxyBody> {
        let body = Full::new(Bytes::from(body))
            .map_err(|never| match never {})
            .boxed_unsync();
        let mut resp = Response::new(body);
        *resp.status_mut() = denial.code.status();
        let h = resp.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        self.secure(h, index.unwrap_or(0));
        resp
    }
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
    }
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
