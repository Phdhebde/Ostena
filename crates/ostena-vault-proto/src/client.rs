//! A connection to the vault. The client always connects; the vault never
//! does.

use std::time::Duration;

use ostena_common::secret::SecretBytes;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki;
use ostena_crypto::tls::{self, HandshakeFailure, Identity};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::error::LinkError;
use crate::frame::{self, FrameError};
use crate::id::Id;
use crate::message::{
    Answer, Claim, GrantKeys, Message, PROTOCOL, PairRequest, PeerRequest, PublicKey, Role, decode,
    encode, pair_transcript, renew_transcript, sign,
};
use crate::release::refusal;
use crate::token::PairingToken;

/// Time given to each step (connection, handshake, one answer).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// The vault, and how it is known.
#[derive(Debug, Clone)]
pub struct Endpoint {
    /// `host:port`.
    pub address: String,
    /// SHA-256 of its authority.
    pub authority: [u8; 32],
    /// Time given to each step.
    pub timeout: Duration,
}

/// A certificate given by the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// PEM.
    pub certificate: String,
    /// Start of validity (Unix seconds).
    pub not_before: u64,
    /// End of validity (Unix seconds).
    pub not_after: u64,
}

/// What the vault knows of this client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State {
    /// Its identifier.
    pub id: Id,
    /// Its role.
    pub role: Role,
    /// Whether an administrator of the vault validated it.
    pub confirmed: bool,
    /// End of validity of its certificate.
    pub not_after: u64,
    /// The grant keys recorded: version and fingerprint.
    pub grant_keys: Option<(u64, [u8; 32])>,
}

fn unreachable(e: impl std::fmt::Display) -> LinkError {
    LinkError::Unreachable(e.to_string())
}

/// The alerts by which the vault refuses a client certificate.
fn refuses_certificate(alert: u8) -> bool {
    matches!(alert, 42..=46 | 48 | 49)
}

struct Connection {
    stream: TlsStream<TcpStream>,
    vault: [u8; 32],
    nonce: [u8; 32],
    timeout: Duration,
}

impl Connection {
    async fn open(endpoint: &Endpoint, identity: Option<&Identity>) -> Result<Self, LinkError> {
        let config = tls::vault::client_config(endpoint.authority, identity)
            .map_err(|e| LinkError::Store(e.to_string()))?;
        let name = tls::vault::server_name().map_err(unreachable)?;
        let limit = endpoint.timeout;
        let late = |_| unreachable("délai dépassé");
        let tcp = timeout(limit, TcpStream::connect(&endpoint.address))
            .await
            .map_err(late)?
            .map_err(|e| unreachable(format!("{} : {e}", endpoint.address)))?;
        let _ = tcp.set_nodelay(true);
        let stream = timeout(limit, TlsConnector::from(config).connect(name, tcp))
            .await
            .map_err(late)?
            .map_err(|e| match tls::classify_io(&e) {
                Some(HandshakeFailure::UnknownIssuer) => unreachable(
                    "l'autorité présentée n'a pas l'empreinte attendue : mauvaise adresse, \
                     authority_fingerprint erronée, ou serveur qui se fait passer pour le coffre",
                ),
                None if identity.is_none() => unreachable(
                    "connexion refermée : aucun jeton d'appairage n'est en cours de validité, ou \
                     le coffre n'a jamais été descellé",
                ),
                _ => unreachable(format!("TLS : {e}")),
            })?;
        let vault = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(tls::fingerprint)
            .ok_or_else(|| unreachable("aucun certificat"))?;
        let mut connection = Self {
            stream,
            vault,
            nonce: [0; 32],
            timeout: limit,
        };
        match connection.receive().await? {
            Answer::Hello { nonce, .. } => connection.nonce = nonce.0,
            other => return Err(refusal(other)),
        }
        Ok(connection)
    }

    async fn receive(&mut self) -> Result<Answer, LinkError> {
        let message = frame::read(&mut self.stream, self.timeout, self.timeout)
            .await
            .map_err(|e| match &e {
                // In TLS 1.3 the refusal of a client certificate comes
                // after the handshake, as this side sees it.
                FrameError::Io(io) if tls::received_alert(io).is_some_and(refuses_certificate) => {
                    LinkError::UnknownPeer
                }
                _ => unreachable(e),
            })?
            .ok_or_else(|| unreachable("connexion fermée par le coffre"))?;
        decode(&message).map_err(unreachable)
    }

    async fn call<M: Message>(&mut self, request: &M) -> Result<Answer, LinkError> {
        let message = encode(request).map_err(|message| LinkError::Refused {
            code: "VLT-E021".into(),
            message,
        })?;
        let sent = frame::write(&mut self.stream, &message, self.timeout).await;
        match self.receive().await {
            // The reason of the vault, if it gave one before it closed.
            Err(LinkError::Unreachable(_)) if sent.is_err() => {
                Err(sent.err().map_or(LinkError::Sealed, unreachable))
            }
            other => other,
        }
    }
}

/// Checks that the certificate received is for the key that asked.
fn check_issued(issued: Issued, pkcs8_owner: &SigningKey) -> Result<Issued, LinkError> {
    let der = pki::vault::certificate_from_pem(&issued.certificate)
        .map_err(|_| unreachable("certificat illisible"))?;
    if !pki::vault::certifies(&der, &pkcs8_owner.verifying_key()) {
        return Err(unreachable("certificat émis pour une autre clé"));
    }
    Ok(issued)
}

/// Pairs this client: spends `token`, returns its identifier and the
/// certificate of `key`.
///
/// # Errors
///
/// [`LinkError::TokenRefused`], [`LinkError::Sealed`],
/// [`LinkError::Unreachable`] (wrong authority included).
pub async fn pair(
    endpoint: &Endpoint,
    token: &PairingToken,
    claim: Claim,
    key: &SigningKey,
) -> Result<(Id, Issued), LinkError> {
    let mut connection = Connection::open(endpoint, None).await?;
    let public = key.verifying_key();
    let transcript = pair_transcript(
        &connection.nonce,
        &connection.vault,
        &token.id(),
        &claim,
        &public,
    );
    let expected = match &claim {
        Claim::Agent { agent, .. } => Some(*agent),
        Claim::Core { .. } => None,
    };
    let request = PairRequest::Pair {
        protocol: PROTOCOL,
        token_id: crate::message::Bytes(token.id()),
        proof: token.prove(&transcript)?,
        signature: sign(key, &transcript)?,
        claim,
        public_key: PublicKey(public),
    };
    let answer = connection.call(&request).await?;
    paired(answer, expected, key)
}

/// The identifier and the certificate in the answer to a pairing, direct or
/// carried by a core.
///
/// # Errors
///
/// The refusal of the vault, or [`LinkError::Unreachable`] for a
/// certificate of another client.
pub fn paired(
    answer: Answer,
    expected: Option<Id>,
    key: &SigningKey,
) -> Result<(Id, Issued), LinkError> {
    match answer {
        Answer::Paired {
            id,
            certificate,
            not_before,
            not_after,
        } if expected.is_none_or(|e| e == id) => {
            let issued = Issued {
                certificate,
                not_before,
                not_after,
            };
            check_issued(issued, key).map(|issued| (id, issued))
        }
        other => Err(refusal(other)),
    }
}

/// The certificate in the answer to a renewal, direct or carried by a core.
///
/// # Errors
///
/// As [`paired`].
pub fn renewed(answer: Answer, key: &SigningKey) -> Result<Issued, LinkError> {
    match answer {
        Answer::Renewed {
            certificate,
            not_before,
            not_after,
        } => check_issued(
            Issued {
                certificate,
                not_before,
                not_after,
            },
            key,
        ),
        other => Err(refusal(other)),
    }
}

/// The connection of a paired client.
pub struct Session {
    connection: Connection,
    certificate: [u8; 32],
}

impl Session {
    /// Connects with `identity`.
    ///
    /// # Errors
    ///
    /// [`LinkError::UnknownPeer`], [`LinkError::Sealed`],
    /// [`LinkError::Unreachable`].
    pub async fn open(endpoint: &Endpoint, identity: &Identity) -> Result<Self, LinkError> {
        Ok(Self {
            connection: Connection::open(endpoint, Some(identity)).await?,
            certificate: tls::fingerprint(identity.certificate()),
        })
    }

    /// What the vault knows of this client.
    ///
    /// # Errors
    ///
    /// As [`Session::open`].
    pub async fn status(&mut self) -> Result<State, LinkError> {
        match self.connection.call(&PeerRequest::Status {}).await? {
            Answer::State {
                id,
                role,
                confirmed,
                not_after,
                grant_keys,
            } => Ok(State {
                id,
                role,
                confirmed,
                not_after,
                grant_keys: grant_keys.map(|k| (k.version, k.fingerprint.0)),
            }),
            other => Err(refusal(other)),
        }
    }

    /// Asks for a certificate for `key`. The present one stays valid until
    /// the new one is first used.
    ///
    /// # Errors
    ///
    /// As [`Session::open`].
    pub async fn renew(&mut self, key: &SigningKey) -> Result<Issued, LinkError> {
        let public = key.verifying_key();
        let transcript = renew_transcript(
            &self.connection.nonce,
            &self.connection.vault,
            &self.certificate,
            &public,
        );
        let request = PeerRequest::Renew {
            public_key: PublicKey(public),
            signature: sign(key, &transcript)?,
        };
        renewed(self.connection.call(&request).await?, key)
    }

    async fn done(&mut self, request: PeerRequest) -> Result<(), LinkError> {
        match self.connection.call(&request).await? {
            Answer::Done {} => Ok(()),
            other => Err(refusal(other)),
        }
    }

    /// Announces the keys that verify the grants (a core only).
    ///
    /// # Errors
    ///
    /// As [`Session::open`], [`LinkError::Refused`].
    pub async fn announce(&mut self, grant_keys: GrantKeys) -> Result<(), LinkError> {
        self.done(PeerRequest::GrantKeys { grant_keys }).await
    }

    /// Tells which agents the core revoked (a core only).
    ///
    /// # Errors
    ///
    /// As [`Session::open`], [`LinkError::Refused`].
    pub async fn revoke_agents(&mut self, agents: Vec<Id>) -> Result<(), LinkError> {
        self.done(PeerRequest::RevokeAgents { agents }).await
    }

    /// Tells which sessions are over (a core only), by their grants.
    ///
    /// # Errors
    ///
    /// As [`Session::open`], [`LinkError::Refused`].
    pub async fn sessions_ended(&mut self, grants: Vec<Id>) -> Result<(), LinkError> {
        self.done(PeerRequest::SessionsEnded { grants }).await
    }
}

impl Session {
    /// Sends one request and gives the answer of the vault, a refusal
    /// included: [`crate::release::open`] or [`renewed`] reads it.
    ///
    /// # Errors
    ///
    /// As [`Session::open`]: nothing was answered.
    pub async fn ask(&mut self, request: &PeerRequest) -> Result<Answer, LinkError> {
        self.connection.call(request).await
    }

    /// SHA-256 of the certificate of this client.
    pub fn certificate(&self) -> &[u8; 32] {
        &self.certificate
    }
}

/// Draws a key for a certificate, with its PKCS#8 form to store.
///
/// # Errors
///
/// [`LinkError::Crypto`].
pub fn new_key() -> Result<(SigningKey, SecretBytes), LinkError> {
    Ok(SigningKey::generate()?)
}
