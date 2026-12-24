//! A connection to the relay of the other node.

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use ostena_crypto::tls::{ClientConfig, HandshakeFailure, ServerName, classify_io, received_alert};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::header::{Answer, Destination};

/// What the other node answered, or did not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    /// Its relay answers and its PostgreSQL accepts connections.
    Ready,
    /// Its relay answers, its PostgreSQL does not.
    PostgresqlStopped,
    /// Its relay has too many connections: nothing is known of its
    /// PostgreSQL.
    Busy,
    /// Its relay does not serve this destination.
    Unsupported,
    /// The machine refuses the connection: it runs, its relay does not.
    RelayStopped,
    /// The machine takes the connection, but the exchange fails or stalls:
    /// the certificates, the clocks or the versions disagree.
    Rejected,
    /// Nothing answers: machine stopped, or network cut.
    Unreachable,
}

impl LinkState {
    /// Its name in the logs and in the JSON of the status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::PostgresqlStopped => "postgresql_stopped",
            Self::Busy => "busy",
            Self::Unsupported => "unsupported",
            Self::RelayStopped => "relay_stopped",
            Self::Rejected => "rejected",
            Self::Unreachable => "unreachable",
        }
    }
}

/// Why no connection could be opened.
#[derive(Debug)]
pub(crate) struct LinkError {
    pub(crate) state: LinkState,
    pub(crate) detail: String,
}

impl LinkError {
    fn new(state: LinkState, detail: impl fmt::Display) -> Self {
        Self {
            state,
            detail: detail.to_string(),
        }
    }

    fn from_tls(error: &io::Error) -> Self {
        // Over TCP, an alert is all a refusal by the other node says.
        let detail = match (classify_io(error), received_alert(error)) {
            (None | Some(HandshakeFailure::Other), Some(alert)) => {
                format!("refusé par l'autre nœud (alerte TLS {alert})")
            }
            (Some(HandshakeFailure::UnknownClient), _) => {
                "le certificat présenté n'est pas dans pair.peer_fingerprints".into()
            }
            (Some(failure), _) => format!("{failure:?} ({error})"),
            (None, None) => error.to_string(),
        };
        Self::new(LinkState::Rejected, detail)
    }
}

/// How to reach the other node.
pub(crate) struct Peer {
    pub(crate) address: String,
    pub(crate) name: ServerName<'static>,
    pub(crate) tls: Arc<ClientConfig>,
    pub(crate) connect_timeout: Duration,
    pub(crate) handshake_timeout: Duration,
}

impl Peer {
    /// Opens a connection to `destination`, accepted by the other node.
    pub(crate) async fn open(
        &self,
        destination: Destination,
    ) -> Result<TlsStream<TcpStream>, LinkError> {
        self.ask(destination, &[]).await
    }

    /// Leaves `mark` on the other node ([`crate::mark`]): on its disk once
    /// this returns.
    pub(crate) async fn leave_behind(&self, mark: u64) -> Result<(), LinkError> {
        self.ask(Destination::LeftBehind, &mark.to_be_bytes())
            .await
            .map(|_| ())
    }

    /// Opens a connection to `destination`, whose header `more` follows.
    async fn ask(
        &self,
        destination: Destination,
        more: &[u8],
    ) -> Result<TlsStream<TcpStream>, LinkError> {
        let tcp = tokio::time::timeout(self.connect_timeout, TcpStream::connect(&self.address))
            .await
            .map_err(|_| LinkError::new(LinkState::Unreachable, "aucune réponse dans le délai"))?
            .map_err(|e| match e.kind() {
                io::ErrorKind::ConnectionRefused => LinkError::new(LinkState::RelayStopped, e),
                _ => LinkError::new(LinkState::Unreachable, e),
            })?;
        let opened = tokio::time::timeout(self.handshake_timeout, async {
            // Each write of the replication waits for its answer.
            tcp.set_nodelay(true)
                .map_err(|e| LinkError::new(LinkState::Unreachable, e))?;
            let mut stream = TlsConnector::from(self.tls.clone())
                .connect(self.name.clone(), tcp)
                .await
                .map_err(|e| LinkError::from_tls(&e))?;
            // With TLS 1.3, a refusal of our certificate comes after our
            // side of the handshake: with the answer.
            let answer = async {
                stream.write_u8(destination.to_byte()).await?;
                stream.write_all(more).await?;
                stream.flush().await?;
                stream.read_u8().await
            }
            .await
            .map_err(|e| LinkError::from_tls(&e))?;
            match Answer::from_byte(answer) {
                Some(Answer::Accepted) => Ok(stream),
                Some(Answer::Unavailable) => Err(LinkError::new(
                    LinkState::PostgresqlStopped,
                    match destination {
                        Destination::Replication => {
                            "PostgreSQL de l'autre nœud n'accepte pas de connexion"
                        }
                        Destination::Recordings => {
                            "aucun core passif ne reçoit les enregistrements sur l'autre nœud"
                        }
                        Destination::LeftBehind => "l'autre nœud ne peut pas l'écrire",
                        Destination::Witness | Destination::Health => {
                            "PostgreSQL de cette machine n'accepte pas de connexion"
                        }
                    },
                )),
                Some(Answer::Busy) => Err(LinkError::new(
                    LinkState::Busy,
                    "trop de connexions déjà relayées par l'autre nœud",
                )),
                Some(Answer::Refused) | None => Err(LinkError::new(
                    LinkState::Unsupported,
                    "destination refusée par l'autre nœud",
                )),
            }
        })
        .await;
        opened.unwrap_or_else(|_| {
            // The machine took the connection: it runs.
            Err(LinkError::new(
                LinkState::Rejected,
                "connexion ouverte, mais sans réponse dans le délai",
            ))
        })
    }
}
