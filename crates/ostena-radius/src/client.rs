//! The client: one TLS connection per request, servers tried in order
//! while unreachable, a verdict final.
//!
//! A connection per request keeps no state between logins and costs one
//! TLS handshake (a few milliseconds on the network of the core), against
//! a login budget of seconds.

use std::sync::Arc;
use std::time::Duration;

use ostena_common::secret::SecretString;
use ostena_crypto::tls::radius::RADIUS_ALPN;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::RadiusError;
use crate::packet::{self, HEADER, Packet};

/// The `RadSec` port (RFC 6614 section 2.1).
pub const DEFAULT_PORT: u16 = 2083;

/// What a server answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// `Access-Accept`.
    Accept,
    /// `Access-Reject`.
    Reject,
    /// `Access-Challenge`: the core answers no challenge (`RAD-E005`).
    Challenge,
}

/// One server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadiusServer {
    /// Its host name or address, also the name checked in its certificate
    /// unless [`ClientSettings::server_name`] is set.
    pub host: String,
    /// Its port.
    pub port: u16,
}

/// The settings of a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSettings {
    /// The servers, in order of preference.
    pub servers: Vec<RadiusServer>,
    /// The name checked in every server certificate, if not its host.
    pub server_name: Option<String>,
    /// `NAS-Identifier` of the requests.
    pub nas_identifier: String,
    /// Time allowed to one server, connection and answer.
    pub timeout: Duration,
}

/// The client of one RADIUS source.
pub struct Client {
    tls: TlsConnector,
    settings: ClientSettings,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client with `tls` (from
    /// [`ostena_crypto::tls::radius::radius_client_config`]).
    ///
    /// # Errors
    ///
    /// [`RadiusError::Config`] without a server, with a server name that
    /// is not one, or a configuration without the RADIUS/1.1 protocol.
    pub fn new(tls: Arc<ClientConfig>, settings: ClientSettings) -> Result<Self, RadiusError> {
        if settings.servers.is_empty() {
            return Err(RadiusError::Config("aucun serveur".into()));
        }
        if tls.alpn_protocols != [RADIUS_ALPN.to_vec()] {
            return Err(RadiusError::Config("profil TLS sans radius/1.1".into()));
        }
        for server in &settings.servers {
            let name = settings.server_name.as_deref().unwrap_or(&server.host);
            ServerName::try_from(name.to_owned())
                .map_err(|_| RadiusError::Config(format!("nom de serveur invalide : {name}")))?;
        }
        Ok(Self {
            tls: TlsConnector::from(tls),
            settings,
        })
    }

    /// Its settings.
    pub fn settings(&self) -> &ClientSettings {
        &self.settings
    }

    /// Asks the servers whether `code` is the second factor of `user`.
    ///
    /// # Errors
    ///
    /// [`RadiusError`]: the error of the last server when none answered,
    /// or the first protocol error.
    pub async fn verify(&self, user: &str, code: &SecretString) -> Result<Verdict, RadiusError> {
        let token = u32::from_be_bytes(
            ostena_crypto::rand::array::<4>()
                .map_err(|_| RadiusError::Config("aléa indisponible".into()))?,
        );
        let request = packet::access_request(token, user, code, &self.settings.nas_identifier)?;
        let mut last = RadiusError::Unreachable("aucun serveur".into());
        for server in &self.settings.servers {
            let exchange = self.exchange(server, token, &request);
            match tokio::time::timeout(self.settings.timeout, exchange).await {
                Ok(Ok(verdict)) => return Ok(verdict),
                Ok(Err(e @ (RadiusError::Unreachable(_) | RadiusError::NotRadius11))) => last = e,
                Ok(Err(e)) => return Err(e),
                Err(_) => last = RadiusError::Timeout,
            }
        }
        Err(last)
    }

    async fn exchange(
        &self,
        server: &RadiusServer,
        token: u32,
        request: &ostena_common::secret::SecretBytes,
    ) -> Result<Verdict, RadiusError> {
        let unreachable = |e: std::io::Error| {
            RadiusError::Unreachable(format!("{}:{} : {e}", server.host, server.port))
        };
        let name = self.settings.server_name.as_deref().unwrap_or(&server.host);
        let name = ServerName::try_from(name.to_owned())
            .map_err(|_| RadiusError::Config(format!("nom de serveur invalide : {name}")))?;
        let tcp = TcpStream::connect((server.host.as_str(), server.port))
            .await
            .map_err(unreachable)?;
        let _ = tcp.set_nodelay(true);
        let mut tls = self.tls.connect(name, tcp).await.map_err(unreachable)?;
        if tls.get_ref().1.alpn_protocol() != Some(RADIUS_ALPN) {
            return Err(RadiusError::NotRadius11);
        }
        // SECRET-EXPOSURE: the request (with the code) goes into TLS only.
        #[expect(clippy::disallowed_methods)]
        let bytes = request.expose_secret();
        tls.write_all(bytes).await.map_err(unreachable)?;
        tls.flush().await.map_err(unreachable)?;
        let mut header = [0u8; HEADER];
        tls.read_exact(&mut header)
            .await
            .map_err(|_| RadiusError::Malformed("réponse tronquée"))?;
        let length = packet::frame_length(&header)?;
        let mut answer = vec![0u8; length];
        answer[..HEADER].copy_from_slice(&header);
        tls.read_exact(&mut answer[HEADER..])
            .await
            .map_err(|_| RadiusError::Malformed("réponse tronquée"))?;
        let _ = tls.shutdown().await;
        let answer = Packet::parse(&answer)?;
        if answer.token != token {
            return Err(RadiusError::Malformed("jeton différent de la requête"));
        }
        answer.verdict()
    }
}
