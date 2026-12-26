//! Connections to the applications: scope pinning once per session, TLS of
//! `ostena-crypto::tls::webapp`, HTTP/1.1 and a small idle pool
//! (ADR-0030, sections 5 and 6).

use std::error::Error as StdError;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll};

use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use ostena_crypto::tls::webapp::{
    PresentedKey, WebCheck, WebTls, WebTrust, is_spki_pin_mismatch, webapp_client_config,
};
use ostena_crypto::tls::{ClientConfig, ServerName};
use ostena_scope::{Host, PinnedTarget, Resolver, Scope};
use std::future::Future;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::{Code, Denial, SpecError};
use crate::site::Limits;
use crate::url::AppOrigin;

/// Error of a body.
pub type BoxError = Box<dyn StdError + Send + Sync>;

/// The body type of the requests sent to an application.
pub type UpstreamBody = UnsyncBoxBody<Bytes, BoxError>;

type Sender = SendRequest<UpstreamBody>;

/// The scope control of the gateway group, which pins each origin of a
/// session once: a [`Scope`], or on the agent the effective policy of the
/// gateway (the local ceiling and the policy pushed by the core).
pub trait Pinning: Send + Sync + 'static {
    /// Resolves `host` once and checks every address.
    ///
    /// # Errors
    ///
    /// A [`Denial`] of code [`Code::Scope`].
    fn pin(
        &self,
        host: &str,
        port: u16,
    ) -> impl Future<Output = Result<PinnedTarget, Denial>> + Send;
}

impl<R: Resolver + Send + Sync + 'static> Pinning for Scope<R> {
    async fn pin(&self, host: &str, port: u16) -> Result<PinnedTarget, Denial> {
        Scope::pin(self, host, port).await.map_err(|e| Denial {
            code: Code::Scope,
            reason: e.to_string(),
            scope_code: Some(e.code().as_str()),
        })
    }
}

/// The key that the application at `addrs` presents, for an administrator to
/// compare (ADR-0054), whether `trust` admits it or not: TLS, and no
/// request.
///
/// # Errors
///
/// [`Code::Connect`]: nothing answers. [`Code::Certificate`]: no TLS as
/// Ostena takes it.
pub async fn presented_key(
    addrs: &[SocketAddr],
    name: &str,
    trust: &WebTrust,
    versions: WebTls,
) -> Result<PresentedKey, Denial> {
    let refused = |e: &dyn std::fmt::Display| Denial::new(Code::Certificate, e.to_string());
    let (tls, check) = webapp_client_config(trust, versions).map_err(|e| refused(&e))?;
    let name = ServerName::try_from(name.to_owned()).map_err(|_| refused(&"nom TLS invalide"))?;
    let tcp = crate::egress::reach(addrs).await?;
    let shaken = TlsConnector::from(tls).connect(name, tcp).await;
    match (check.presented(), shaken) {
        (Some(key), _) => Ok(key),
        (None, Err(e)) => Err(refused(&format!("TLS : {e}"))),
        (None, Ok(_)) => Err(refused(&"aucune clé présentée")),
    }
}

/// One allowed origin: its TLS configuration, its pinned addresses once
/// resolved, and its idle connections.
pub(crate) struct Upstream {
    origin: AppOrigin,
    tls: Arc<ClientConfig>,
    check: WebCheck,
    pinned: tokio::sync::Mutex<Option<PinnedTarget>>,
    idle: Mutex<Vec<Sender>>,
    limits: Limits,
}

impl Upstream {
    pub(crate) fn new(
        origin: AppOrigin,
        trust: &WebTrust,
        versions: WebTls,
        limits: Limits,
    ) -> Result<Arc<Self>, SpecError> {
        let (tls, check) = webapp_client_config(trust, versions)
            .map_err(|e| SpecError(format!("{origin} : {e}")))?;
        Ok(Arc::new(Self {
            origin,
            tls,
            check,
            pinned: tokio::sync::Mutex::new(None),
            idle: Mutex::new(Vec::new()),
            limits,
        }))
    }

    pub(crate) fn origin(&self) -> &AppOrigin {
        &self.origin
    }

    /// The pinned addresses: resolved and checked once, then kept for the
    /// whole session, so that the name is never resolved again (DNS
    /// rebinding). A refusal is not kept.
    async fn pin<P: Pinning>(&self, scope: &P) -> Result<PinnedTarget, Denial> {
        let mut pinned = self.pinned.lock().await;
        if let Some(p) = pinned.as_ref() {
            return Ok(p.clone());
        }
        let host = match self.origin.host() {
            Host::Name(n) => n.as_str().to_owned(),
            Host::Ip(ip) => ip.to_string(),
        };
        let p = scope.pin(&host, self.origin.port()).await?;
        *pinned = Some(p.clone());
        Ok(p)
    }

    /// An idle connection ready to send, or a new one; whether it already
    /// served, and may then be closed by the application at any moment.
    pub(crate) async fn sender<P: Pinning>(
        self: &Arc<Self>,
        scope: &P,
    ) -> Result<(Sender, bool), Denial> {
        loop {
            let candidate = self
                .idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop();
            let Some(mut s) = candidate else { break };
            if s.is_closed() {
                continue;
            }
            if tokio::time::timeout(self.limits.connect_timeout, s.ready())
                .await
                .is_ok_and(|r| r.is_ok())
            {
                return Ok((s, true));
            }
        }
        Ok((self.connect(scope).await?, false))
    }

    /// A new connection.
    pub(crate) async fn connect<P: Pinning>(&self, scope: &P) -> Result<Sender, Denial> {
        let pinned = self.pin(scope).await?;
        let tcp = self.tcp(pinned.addrs()).await?;
        let name = match self.origin.host() {
            Host::Name(n) => ServerName::try_from(n.as_str().to_owned()),
            Host::Ip(ip) => Ok(ServerName::from(*ip)),
        }
        .map_err(|_| Denial::new(Code::Certificate, "nom TLS invalide"))?;
        let tls = tokio::time::timeout(
            self.limits.connect_timeout,
            TlsConnector::from(self.tls.clone()).connect(name, tcp),
        )
        .await
        .map_err(|_| Denial::new(Code::Connect, "poignée de main TLS hors délai"))?
        .map_err(|e| self.tls_denial(&e))?;
        let (sender, conn) = http1::Builder::new()
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|e| Denial::new(Code::Upstream, format!("HTTP/1.1 : {e}")))?;
        tokio::spawn(conn.with_upgrades());
        Ok(sender)
    }

    async fn tcp(&self, addrs: &[SocketAddr]) -> Result<TcpStream, Denial> {
        let mut last = String::from("aucune adresse");
        for addr in addrs {
            match tokio::time::timeout(self.limits.connect_timeout, TcpStream::connect(addr)).await
            {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Ok(Err(e)) => last = format!("{addr} : {e}"),
                Err(_) => last = format!("{addr} : hors délai"),
            }
        }
        Err(Denial::new(Code::Connect, last))
    }

    fn tls_denial(&self, e: &std::io::Error) -> Denial {
        let inner = e
            .get_ref()
            .and_then(|i| i.downcast_ref::<ostena_crypto::tls::TlsHandshakeError>());
        let presented = self
            .check
            .presented()
            .map(|p| hex(&p.spki_sha256))
            .unwrap_or_default();
        match inner {
            Some(err) if is_spki_pin_mismatch(err) => Denial::new(
                Code::Certificate,
                format!("clé non épinglée, SPKI présentée {presented}"),
            ),
            Some(err) => Denial::new(Code::Certificate, format!("TLS : {err}")),
            None => Denial::new(Code::Connect, format!("TLS : {e}")),
        }
    }

    /// Gives an idle connection back to the pool.
    fn give_back(&self, sender: Sender) {
        if sender.is_closed() {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() < self.limits.max_idle_per_origin {
            idle.push(sender);
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A response body that gives its connection back to the pool once it has
/// been read to its end. A body dropped earlier takes its connection with
/// it.
pub(crate) struct PooledBody {
    inner: Incoming,
    sender: Option<Sender>,
    upstream: Weak<Upstream>,
}

impl PooledBody {
    pub(crate) fn new(inner: Incoming, sender: Sender, upstream: &Arc<Upstream>) -> Self {
        Self {
            inner,
            sender: Some(sender),
            upstream: Arc::downgrade(upstream),
        }
    }

    /// For a response without body: the connection is free at once.
    pub(crate) fn finish_now(&mut self) {
        self.finish();
    }

    fn finish(&mut self) {
        if let (Some(s), Some(u)) = (self.sender.take(), self.upstream.upgrade()) {
            u.give_back(s);
        }
    }
}

impl Body for PooledBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(None) => self.finish(),
            Poll::Ready(Some(Ok(_))) if self.inner.is_end_stream() => self.finish(),
            Poll::Ready(Some(Err(_))) => self.sender = None,
            _ => {}
        }
        polled.map(|o| o.map(|r| r.map_err(Into::into)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
