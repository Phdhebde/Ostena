//! One web session: what the agent calls for each browser request
//! (ADR-0030, section 5).

use std::sync::Arc;
use std::time::Instant;

use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Bytes};
use hyper::header::{self, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, Uri, Version};
use ostena_scope::{Resolver, Scope};

use crate::error::{Code, Denial, SpecError};
use crate::headers::{self, check_provenance, is_safe, rewrite_request, rewrite_response};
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
    scope: Arc<Scope<R>>,
    limits: crate::site::Limits,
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
    /// A session over `scope`, the scope control of the gateway group.
    ///
    /// # Errors
    ///
    /// [`SpecError`] if the description is invalid or a TLS configuration
    /// cannot be built.
    pub fn new(spec: SessionSpec, scope: Arc<Scope<R>>) -> Result<Self, SpecError> {
        spec.validate()?;
        let upstreams = spec
            .origins
            .iter()
            .map(|o| Upstream::new(o.origin.clone(), &o.trust, spec.limits))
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
            scope,
            limits: spec.limits,
        })
    }

    /// The translation tables of the session.
    pub fn mapping(&self) -> &Mapping {
        &self.mapping
    }

    /// Serves one browser request. Never follows a redirect; every refusal
    /// is answered with its code and logged (`web.request_denied`).
    pub async fn handle<B>(&self, req: Request<B>) -> Response<ProxyBody>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BoxError>,
    {
        let started = Instant::now();
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let index = self.route(&req).ok();
        match self.forward(req).await {
            Ok(resp) => resp,
            Err(denial) => {
                tracing::warn!(
                    event = "web.request_denied",
                    session = %self.session_id,
                    code = denial.code.as_str(),
                    scope_code = denial.scope_code.unwrap_or(""),
                    method = %method,
                    path = %path,
                    origin = %index
                        .and_then(|i| self.mapping.origin(i))
                        .map(ToString::to_string)
                        .unwrap_or_default(),
                    reason = %denial.reason,
                    duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                );
                self.refusal(&denial, index)
            }
        }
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

    async fn forward<B>(&self, req: Request<B>) -> Result<Response<ProxyBody>, Denial>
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
        if self.read_only && !is_safe(req.method()) {
            return Err(Denial::new(Code::ReadOnly, "session en lecture seule"));
        }
        check_provenance(req.method(), req.headers(), &self.mapping)?;
        if req.headers().contains_key(header::UPGRADE) {
            return Err(Denial::new(
                Code::WebSocket,
                "mise à niveau de protocole non prise en charge",
            ));
        }

        let (mut parts, body) = req.into_parts();
        rewrite_request(&mut parts.headers, &self.mapping, index)?;
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", hyper::http::uri::PathAndQuery::as_str);
        parts.uri =
            Uri::try_from(path).map_err(|_| Denial::new(Code::BadRequest, "chemin invalide"))?;
        parts.version = Version::HTTP_11;
        let body: UpstreamBody = body.map_err(Into::into).boxed_unsync();
        let upstream_req = Request::from_parts(parts, body);

        let upstream = &self.upstreams[index];
        let mut sender = upstream.sender(&self.scope).await?;
        let resp = tokio::time::timeout(
            self.limits.response_timeout,
            sender.send_request(upstream_req),
        )
        .await
        .map_err(|_| Denial::new(Code::Upstream, "réponse hors délai"))?
        .map_err(|e| Denial::new(Code::Upstream, format!("{}: {e}", upstream.origin())))?;

        let (mut parts, body) = resp.into_parts();
        let rewrite = rewrite_response(&mut parts.headers, &self.mapping)?;
        if rewrite.cookies > 0 {
            tracing::debug!(
                event = "web.cookies_withheld",
                session = %self.session_id,
                count = rewrite.cookies,
            );
        }
        self.secure(&mut parts.headers, index);
        let ended = body.is_end_stream();
        let mut pooled = PooledBody::new(body, sender, upstream);
        if ended {
            pooled.finish_now();
        }
        Ok(Response::from_parts(parts, pooled.boxed_unsync()))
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

    fn refusal(&self, denial: &Denial, index: Option<usize>) -> Response<ProxyBody> {
        let body = Full::new(Bytes::from(format!("{}\n", denial.code)))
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
