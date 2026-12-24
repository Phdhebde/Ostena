//! TLS between the relays of two core nodes (`ostena pair run`, ADR-0041,
//! section 5): the whole database of the bastion goes through it.
//!
//! The frozen profile of the tunnel: TLS 1.3 only, group
//! `SecP256r1MLKEM768`, `TLS_AES_256_GCM_SHA384`, ECDSA P-256 / SHA-256, no
//! resumption, no 0-RTT. Both sides present a certificate, and each accepts
//! only a certificate that
//!
//! 1. leads to the pinned root, in its dates; for the side that connects,
//!    signed by it directly and under the name of the other node
//!    ([`crate::pki::pair_name`]);
//! 2. **and** has a SHA-256 named in the configuration ([`PeerPins`]): a
//!    certificate signed by the root for anything else opens nothing here.
//!
//! With a witness, a relay has two peers: it listens for the pins of both,
//! then tells them apart by the certificate received ([`peer_fingerprint`]),
//! since they may not ask for the same things.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::UnixTime;
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};

use super::{
    CertificateDer, ClientAuth, ClientAuthorizer, ClientConfig, ClientRefusal, Identity,
    RootIssuedServerVerifier, ServerConfig, ServerName, TlsError, TrustAnchor, client_config_with,
    fingerprint, server_config,
};
use crate::pki;

/// Application protocol of the relays.
pub const ALPN: &[u8] = b"ostena-pair/1";

/// SHA-256 of the certificates accepted from the other node: the current
/// one and, during a renewal, the next one.
#[derive(Debug, Clone)]
pub struct PeerPins(Vec<[u8; 32]>);

impl PeerPins {
    /// The pins of the other node; `own` is the certificate of this one.
    ///
    /// # Errors
    ///
    /// [`TlsError::Config`] without any pin, or if this node would accept
    /// its own certificate (a relay connected to itself, or the two nodes
    /// sharing a key).
    pub fn new(pins: Vec<[u8; 32]>, own: &Identity) -> Result<Self, TlsError> {
        if pins.is_empty() {
            return Err(TlsError::Config("aucune empreinte de l'autre nœud".into()));
        }
        if pins.contains(&fingerprint(own.certificate())) {
            return Err(TlsError::Config(
                "l'empreinte attendue de l'autre nœud est celle de ce nœud".into(),
            ));
        }
        Ok(Self(pins))
    }

    /// Whether `certificate` is the SHA-256 of one of them.
    pub fn contains(&self, certificate: &[u8; 32]) -> bool {
        self.0.contains(certificate)
    }
}

impl ClientAuthorizer for PeerPins {
    fn authorize(&self, fingerprint: &[u8; 32]) -> Result<(), ClientRefusal> {
        if self.contains(fingerprint) {
            Ok(())
        } else {
            Err(ClientRefusal::Unknown)
        }
    }
}

#[derive(Debug)]
struct PinnedServerVerifier {
    inner: RootIssuedServerVerifier,
    pins: PeerPins,
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified =
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        if self.pins.contains(&fingerprint(end_entity)) {
            Ok(verified)
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The side that connects.
///
/// # Errors
///
/// [`TlsError::Config`] if rustls refuses the configuration.
pub fn connector_config(
    root: &TrustAnchor,
    identity: &Identity,
    pins: &PeerPins,
) -> Result<Arc<ClientConfig>, TlsError> {
    let verifier = Arc::new(PinnedServerVerifier {
        inner: RootIssuedServerVerifier::new(root)?,
        pins: pins.clone(),
    });
    client_config_with(verifier, Some(identity), &[ALPN])
}

/// The side that listens: a client certificate is mandatory.
///
/// # Errors
///
/// [`TlsError::Config`] if rustls refuses the configuration.
pub fn listener_config(
    root: &TrustAnchor,
    identity: &Identity,
    pins: &PeerPins,
) -> Result<Arc<ServerConfig>, TlsError> {
    server_config(
        identity,
        ClientAuth::Required {
            issuing_cas: vec![root.clone()],
            authorizer: Arc::new(pins.clone()),
        },
        &[ALPN],
    )
}

/// SHA-256 of the certificate that the other side presented, once the
/// handshake is over.
pub fn peer_fingerprint(connection: &rustls::CommonState) -> Option<[u8; 32]> {
    connection
        .peer_certificates()
        .and_then(<[_]>::first)
        .map(fingerprint)
}

/// The name the connecting side asks for, for the pair node `node`.
///
/// # Errors
///
/// [`TlsError::Config`] if `node` is not a valid node name.
pub fn server_name(node: &str) -> Result<ServerName<'static>, TlsError> {
    pki::pair_name(node)
        .ok()
        .and_then(|name| ServerName::try_from(name).ok())
        .ok_or_else(|| TlsError::Config("nom de nœud invalide".into()))
}

#[cfg(test)]
mod tests;
