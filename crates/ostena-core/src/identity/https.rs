//! The HTTPS client of the identity providers (ADR-0021, sources
//! fédérées): one request per connection, HTTP/1.1, towards the endpoints
//! of the configuration only (token endpoint, JWK set).
//!
//! TLS is the profile of the directories (`ostena_crypto::tls::directory`):
//! the CA bundle of the provider only, its server name required. The host
//! is resolved here, and an address of a cloud metadata service is refused
//! before any connection (the floor of ADR-0005). No redirection is
//! followed, no proxy is used, no cookie is kept; the body of an answer is
//! bounded.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use ostena_common::secret::SecretString;
use ostena_crypto::tls::{self, ClientConfig, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// An endpoint of a provider: `https://host[:port]/path`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The URL as configured (for the logs).
    pub url: String,
    host: String,
    port: u16,
    path: String,
}

impl Endpoint {
    /// Reads a `https://` URL of the configuration.
    ///
    /// # Errors
    ///
    /// A message in French.
    pub fn parse(url: &str) -> Result<Self, String> {
        let (host, port, path) = ostena_common::config::parse_https_url(url)?;
        Ok(Self {
            url: url.to_owned(),
            host,
            port,
            path,
        })
    }

    fn host_header(&self) -> String {
        match (self.host.contains(':'), self.port) {
            (true, 443) => format!("[{}]", self.host),
            (true, port) => format!("[{}]:{port}", self.host),
            (false, 443) => self.host.clone(),
            (false, port) => format!("{}:{port}", self.host),
        }
    }
}

/// What a request sends.
pub enum Body<'a> {
    /// `GET`.
    Get,
    /// `POST`, `application/x-www-form-urlencoded`, with an optional
    /// `Authorization` header (a secret).
    Form {
        /// The encoded form.
        form: &'a str,
        /// The `Authorization` value, if any.
        authorization: Option<&'a SecretString>,
    },
}

/// The client of one provider.
#[derive(Clone)]
pub struct Client {
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

fn server_name(host: &str) -> Result<ServerName<'static>, String> {
    match host.parse::<IpAddr>() {
        Ok(ip) => Ok(ServerName::IpAddress(ip.into())),
        Err(_) => ServerName::try_from(host.to_owned()).map_err(|e| e.to_string()),
    }
}

impl Client {
    /// A client trusting `tls` (the directory profile with the CA bundle of
    /// the provider), each request bounded by `timeout`.
    pub fn new(tls: Arc<ClientConfig>, timeout: Duration) -> Self {
        Self { tls, timeout }
    }

    async fn resolve(endpoint: &Endpoint) -> Result<Vec<SocketAddr>, String> {
        let addrs: Vec<SocketAddr> =
            tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
                .await
                .map_err(|e| format!("résolution : {}", e.kind()))?
                .collect();
        if let Some(bad) = addrs.iter().find(|a| {
            ostena_scope::floor_cause(a.ip()) == Some(ostena_scope::FloorCause::CloudMetadata)
        }) {
            return Err(format!(
                "adresse {} : {} (ADR-0005)",
                bad.ip(),
                ostena_scope::FloorCause::CloudMetadata.description()
            ));
        }
        if addrs.is_empty() {
            return Err("aucune adresse".into());
        }
        Ok(addrs)
    }

    /// Sends one request to `endpoint`; the status and the body, of `max`
    /// bytes at most.
    ///
    /// # Errors
    ///
    /// A message in French: resolution, connection, TLS, HTTP, delay, body
    /// too long.
    pub async fn send(
        &self,
        endpoint: &Endpoint,
        body: Body<'_>,
        max: usize,
    ) -> Result<(u16, Vec<u8>), String> {
        tokio::time::timeout(self.timeout, self.exchange(endpoint, body, max))
            .await
            .unwrap_or_else(|_| Err("délai dépassé".into()))
    }

    async fn exchange(
        &self,
        endpoint: &Endpoint,
        body: Body<'_>,
        max: usize,
    ) -> Result<(u16, Vec<u8>), String> {
        let name = server_name(&endpoint.host)?;
        let addrs = Self::resolve(endpoint).await?;
        let tcp = TcpStream::connect(&addrs[..])
            .await
            .map_err(|e| format!("connexion : {}", e.kind()))?;
        let _ = tcp.set_nodelay(true);
        let stream = TlsConnector::from(self.tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| match tls::classify_io(&e) {
                Some(failure) => format!("TLS : {failure:?}"),
                None => format!("TLS : {}", e.kind()),
            })?;
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|e| format!("HTTP : {e}"))?;
        let driver = tokio::spawn(connection);
        let builder = hyper::Request::builder()
            .uri(endpoint.path.as_str())
            .header("host", endpoint.host_header())
            .header("accept", "application/json")
            .header("user-agent", "ostena-core");
        let request = match body {
            Body::Get => builder
                .method(hyper::Method::GET)
                .body(Full::new(Bytes::new())),
            Body::Form {
                form,
                authorization,
            } => {
                let mut builder = builder
                    .method(hyper::Method::POST)
                    .header("content-type", "application/x-www-form-urlencoded");
                if let Some(value) = authorization {
                    // SECRET-EXPOSURE: the client credentials go in the
                    // Authorization header of the token request only.
                    #[expect(clippy::disallowed_methods)]
                    let mut header = hyper::header::HeaderValue::from_str(value.expose_secret())
                        .map_err(|_| "secret client invalide dans un en-tête".to_owned())?;
                    header.set_sensitive(true);
                    builder = builder.header("authorization", header);
                }
                builder.body(Full::new(Bytes::copy_from_slice(form.as_bytes())))
            }
        }
        .map_err(|e| format!("requête : {e}"))?;
        let answer = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| format!("HTTP : {e}"))?;
            let status = response.status().as_u16();
            let mut out = Vec::new();
            let mut incoming = response.into_body();
            while let Some(frame) = incoming.frame().await {
                let frame = frame.map_err(|e| format!("HTTP : {e}"))?;
                if let Ok(data) = frame.into_data() {
                    if out.len() + data.len() > max {
                        return Err(format!("réponse de plus de {max} octets"));
                    }
                    out.extend_from_slice(&data);
                }
            }
            Ok((status, out))
        }
        .await;
        driver.abort();
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        let e = Endpoint::parse("https://idp.test:8443/realms/a/token?x=1").unwrap();
        assert_eq!(e.host_header(), "idp.test:8443");
        assert_eq!(e.path, "/realms/a/token?x=1");
        let e = Endpoint::parse("https://[fd00::1]/k").unwrap();
        assert_eq!(e.host_header(), "[fd00::1]");
        assert!(Endpoint::parse("http://idp.test/").is_err());
    }
}
