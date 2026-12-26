//! Perimeter proxy of the isolated browser, mode 3 (ADR-0013).
//!
//! The browser of a session has no network: everything it opens goes, one
//! stream per connection, through [`Egress::serve`] in the agent. A stream
//! asks `CONNECT host:port`, and nothing else:
//!
//! - `host:port` must be one of the allowed `https` origins of the session;
//! - the name is resolved and checked by the scope control once per
//!   session, then pinned: the browser resolves nothing (no DNS rebinding);
//! - the bytes are then relayed as they are. TLS is not opened here: the
//!   browser checks the certificate of the application.
//!
//! The request is bounded in size and time and parsed strictly: any
//! doubt is a refusal. Fuzzed (`webproxy_connect`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ostena_scope::{Host, PinnedTarget};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};

use crate::error::{Code, Denial};
use crate::upstream::Pinning;
use crate::url::{AppOrigin, parse_authority};

/// Largest request read, headers included.
pub const MAX_REQUEST: usize = 4096;
/// Connections of one session at once: a browser opens 32 of them to a
/// proxy.
pub const MAX_CONNECTIONS: usize = 64;
/// Delay to send the whole request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A connection the proxy refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// What was asked for, once the request could be read.
    pub destination: Option<(Host, u16)>,
    /// Why.
    pub denial: Denial,
}

/// Bytes relayed by a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relayed {
    /// From the browser to the application.
    pub sent: u64,
    /// From the application to the browser.
    pub received: u64,
}

struct Destination {
    origin: AppOrigin,
    pinned: Mutex<Option<PinnedTarget>>,
}

/// The way out of one session.
pub struct Egress<P> {
    scope: Arc<P>,
    destinations: Vec<Destination>,
    connect_timeout: Duration,
    slots: Semaphore,
}

impl<P> std::fmt::Debug for Egress<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Egress")
            .field(
                "origins",
                &self
                    .destinations
                    .iter()
                    .map(|d| d.origin.to_string())
                    .collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

/// The destination of a complete `CONNECT` request, its empty line
/// included.
///
/// # Errors
///
/// [`Code::BadRequest`] for another method or version, a destination
/// without port, or a header that is not `name: value` in printable ASCII.
pub fn parse_connect(request: &[u8]) -> Result<(Host, u16), Denial> {
    let bad = |why: &str| Denial::new(Code::BadRequest, format!("requête CONNECT : {why}"));
    let text = std::str::from_utf8(request).map_err(|_| bad("texte invalide"))?;
    let mut lines = text
        .strip_suffix("\r\n\r\n")
        .ok_or_else(|| bad("incomplète"))?
        .split("\r\n");
    let authority = lines
        .next()
        .and_then(|line| line.strip_prefix("CONNECT "))
        .and_then(|line| line.strip_suffix(" HTTP/1.1"))
        .ok_or_else(|| bad("seule méthode admise"))?;
    for line in lines {
        // No folding, no bare CR or LF, no name glued to a space.
        let (name, value) = line.split_once(':').ok_or_else(|| bad("en-tête"))?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_graphic())
            || !value
                .bytes()
                .all(|b| b == b'\t' || b == b' ' || b.is_ascii_graphic())
        {
            return Err(bad("en-tête"));
        }
    }
    match parse_authority(authority) {
        Some((host, Some(port))) => Ok((host, port)),
        _ => Err(bad("destination")),
    }
}

/// Where a request in clear wanted to go, `GET http://host/path`: refused,
/// and named in the refusal.
fn clear_destination(request: &[u8]) -> Option<(Host, u16)> {
    let line = request.split(|b| *b == b'\r').next()?;
    let (_, rest) = std::str::from_utf8(line).ok()?.split_once(" http://")?;
    let (host, port) = parse_authority(rest.split(['/', '?', ' ']).next()?)?;
    Some((host, port.unwrap_or(80)))
}

impl<P: Pinning> Egress<P> {
    /// The way out towards `origins` only, controlled by `scope`; an
    /// application must accept a connection within `connect_timeout`.
    pub fn new(scope: Arc<P>, origins: Vec<AppOrigin>, connect_timeout: Duration) -> Self {
        Self {
            scope,
            destinations: origins
                .into_iter()
                .map(|origin| Destination {
                    origin,
                    pinned: Mutex::new(None),
                })
                .collect(),
            connect_timeout,
            slots: Semaphore::new(MAX_CONNECTIONS),
        }
    }

    /// Serves one connection of the browser, up to its end. A refusal is
    /// answered to the browser before it is returned.
    ///
    /// # Errors
    ///
    /// [`Refused`], for the audit chain.
    pub async fn serve<S>(&self, mut browser: S) -> Result<Relayed, Refused>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut destination = None;
        // Held up to the end of the connection.
        let slot = self.slots.try_acquire();
        let opened = if slot.is_ok() {
            self.open(&mut browser, &mut destination).await
        } else {
            Err(Denial::new(
                Code::Connect,
                "trop de connexions du navigateur à la fois",
            ))
        };
        let mut target = match opened {
            Ok(target) => target,
            Err(denial) => {
                let answer = format!(
                    "HTTP/1.1 {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    denial.code.status()
                );
                // The browser may already have left.
                let _ = browser.write_all(answer.as_bytes()).await;
                let _ = browser.shutdown().await;
                return Err(Refused {
                    destination,
                    denial,
                });
            }
        };
        // An abrupt end is the end of a connection like another.
        let (sent, received) = tokio::io::copy_bidirectional(&mut browser, &mut target)
            .await
            .unwrap_or_default();
        Ok(Relayed { sent, received })
    }

    async fn open<S>(
        &self,
        browser: &mut S,
        destination: &mut Option<(Host, u16)>,
    ) -> Result<TcpStream, Denial>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let request = tokio::time::timeout(REQUEST_TIMEOUT, read_request(browser))
            .await
            .map_err(|_| Denial::new(Code::BadRequest, "requête CONNECT trop lente"))??;
        let (host, port) =
            parse_connect(&request).inspect_err(|_| *destination = clear_destination(&request))?;
        *destination = Some((host.clone(), port));
        let allowed = self
            .destinations
            .iter()
            .find(|d| d.origin.matches(&host, port))
            .ok_or_else(|| {
                Denial::new(
                    Code::ForeignOrigin,
                    "destination hors des origines permises",
                )
            })?;
        let addrs = self.pin(allowed).await?;
        let target = tokio::time::timeout(self.connect_timeout, reach(&addrs))
            .await
            .map_err(|_| Denial::new(Code::Connect, "application injoignable : délai dépassé"))??;
        // Small records both ways: nothing waits for a full segment.
        let _ = target.set_nodelay(true);
        browser
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .map_err(|_| Denial::new(Code::BadRequest, "navigateur parti"))?;
        Ok(target)
    }

    /// The addresses of `destination`: resolved and checked once. A refusal
    /// is not kept.
    async fn pin(&self, destination: &Destination) -> Result<Vec<SocketAddr>, Denial> {
        let mut pinned = destination.pinned.lock().await;
        if let Some(p) = pinned.as_ref() {
            return Ok(p.addrs().to_vec());
        }
        let origin = &destination.origin;
        let host = match origin.host() {
            Host::Name(n) => n.as_str().to_owned(),
            Host::Ip(ip) => ip.to_string(),
        };
        let p = self.scope.pin(&host, origin.port()).await?;
        Ok(pinned.insert(p).addrs().to_vec())
    }
}

/// The first of the pinned addresses that answers.
pub(crate) async fn reach(addrs: &[SocketAddr]) -> Result<TcpStream, Denial> {
    let mut why = "aucune adresse".to_owned();
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(tcp) => return Ok(tcp),
            Err(e) => why = e.to_string(),
        }
    }
    Err(Denial::new(
        Code::Connect,
        format!("application injoignable : {why}"),
    ))
}

/// The request up to its empty line. What follows it before the answer is
/// refused: a browser waits for the answer.
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, Denial> {
    let bad = |why: &str| Denial::new(Code::BadRequest, format!("requête CONNECT : {why}"));
    let mut request = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| bad("connexion perdue"))?;
        if n == 0 {
            return Err(bad("incomplète"));
        }
        let searched = request.len().saturating_sub(3);
        request.extend_from_slice(&chunk[..n]);
        if let Some(at) = request[searched..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            return if searched + at + 4 == request.len() {
                Ok(request)
            } else {
                Err(bad("données avant la réponse"))
            };
        }
        if request.len() >= MAX_REQUEST {
            return Err(bad("trop longue"));
        }
    }
}
