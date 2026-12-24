//! TLS between the vault and its clients, the core and the agents
//! (ADR-0038, sections 3 and 4). The vault only listens.
//!
//! The frozen profile of the tunnel: TLS 1.3 only, group
//! `SecP256r1MLKEM768`, `TLS_AES_256_GCM_SHA384`, ECDSA P-256 / SHA-256, no
//! resumption, no 0-RTT. Two application protocols, chosen by the client
//! before the handshake goes on:
//!
//! - [`ALPN`]: a client certificate issued by the authority of the vault is
//!   mandatory, then a [`ClientAuthorizer`] (its registry of peers);
//! - [`PAIRING_ALPN`]: no client certificate, for the pairing exchange only.
//!
//! A client pins the SHA-256 of the **authority** of the vault, which the
//! vault sends after its own certificate: nothing else is trusted, not even
//! another certificate signed by the root of the bastion.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::UnixTime;
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};

pub use rustls::server::Acceptor;

use super::{
    CertificateDer, ClientAuth, ClientAuthorizer, ClientConfig, Identity, RootIssuedServerVerifier,
    SIGNATURE_ALGORITHMS, ServerConfig, ServerName, TlsError, TrustAnchor, client_config_with,
    fingerprint, server_config,
};
use crate::pki::vault::VAULT_SERVER_NAME;

/// Application protocol of the paired clients.
pub const ALPN: &[u8] = b"ostena-vault/1";
/// Application protocol of the pairing exchange.
pub const PAIRING_ALPN: &[u8] = b"ostena-vault-pair/1";

/// Accepts a vault whose certificate is signed directly by the authority
/// whose SHA-256 is pinned.
#[derive(Debug)]
struct AuthorityPin([u8; 32]);

impl ServerCertVerifier for AuthorityPin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let [authority] = intermediates else {
            return Err(CertificateError::UnknownIssuer.into());
        };
        if fingerprint(authority) != self.0 {
            return Err(CertificateError::UnknownIssuer.into());
        }
        // Known from here on: the trust anchor of this handshake.
        RootIssuedServerVerifier::new(&TrustAnchor::from_der(authority.clone().into_owned()))
            .map_err(|_| rustls::Error::from(CertificateError::BadEncoding))?
            .verify_server_cert(end_entity, &[], server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::PeerIncompatible::Tls12NotOffered.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &SIGNATURE_ALGORITHMS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SIGNATURE_ALGORITHMS.supported_schemes()
    }
}

/// The side that connects: pins `authority`; presents `identity`, or
/// nothing for the pairing exchange, which sets the protocol.
///
/// # Errors
///
/// [`TlsError::Config`] if rustls refuses the configuration.
pub fn client_config(
    authority: [u8; 32],
    identity: Option<&Identity>,
) -> Result<Arc<ClientConfig>, TlsError> {
    let alpn = if identity.is_some() {
        ALPN
    } else {
        PAIRING_ALPN
    };
    client_config_with(Arc::new(AuthorityPin(authority)), identity, &[alpn])
}

/// The name every client asks for.
///
/// # Errors
///
/// Never: the name is a constant.
pub fn server_name() -> Result<ServerName<'static>, TlsError> {
    ServerName::try_from(VAULT_SERVER_NAME).map_err(|_| TlsError::Config("nom du coffre".into()))
}

/// The two configurations of the listener.
#[derive(Debug, Clone)]
pub struct ListenerConfigs {
    /// For [`ALPN`].
    pub peers: Arc<ServerConfig>,
    /// For [`PAIRING_ALPN`].
    pub pairing: Arc<ServerConfig>,
}

/// The certificate of the authority in the identity of a vault.
pub fn authority_of(identity: &Identity) -> Option<&CertificateDer<'static>> {
    match identity.chain.as_slice() {
        [_, authority] => Some(authority),
        _ => None,
    }
}

/// The vault side: `identity` is the server certificate, then the one of
/// the authority that signed it and the clients.
///
/// # Errors
///
/// [`TlsError::Config`] for another chain, or if rustls refuses it.
pub fn listener_configs(
    identity: &Identity,
    authorizer: Arc<dyn ClientAuthorizer>,
) -> Result<ListenerConfigs, TlsError> {
    let authority = authority_of(identity).ok_or_else(|| {
        TlsError::Config("certificat du coffre sans celui de son autorité".into())
    })?;
    let clients = ClientAuth::Required {
        issuing_cas: vec![TrustAnchor::from_der(authority.clone())],
        authorizer,
    };
    Ok(ListenerConfigs {
        peers: server_config(identity, clients, &[ALPN])?,
        pairing: server_config(identity, ClientAuth::None, &[PAIRING_ALPN])?,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{ClientConnection, ClientRefusal, HandshakeFailure, ServerConnection};
    use super::*;
    use crate::p256::SigningKey;
    use crate::pki::Validity;
    use crate::pki::vault::{VaultAuthority, VaultClient};
    use crate::tls::classify;

    const VALIDITY: Validity = Validity {
        not_before: 1_700_000_000,
        not_after: 2_500_000_000,
    };

    #[derive(Debug)]
    struct Only([u8; 32]);
    impl ClientAuthorizer for Only {
        fn authorize(&self, fingerprint: &[u8; 32]) -> Result<(), ClientRefusal> {
            if *fingerprint == self.0 {
                Ok(())
            } else {
                Err(ClientRefusal::Unknown)
            }
        }
    }

    fn server(authority: &VaultAuthority) -> Identity {
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let cert = authority
            .issue_server(&key.verifying_key(), VALIDITY)
            .unwrap();
        Identity::new(vec![cert, authority.certificate().clone()], pkcs8).unwrap()
    }

    fn client(authority: &VaultAuthority) -> Identity {
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let cert = authority
            .issue_client(&key.verifying_key(), VaultClient::Core, "a", VALIDITY)
            .unwrap();
        Identity::new(vec![cert], pkcs8).unwrap()
    }

    fn authority() -> VaultAuthority {
        VaultAuthority::generate("vault", VALIDITY).unwrap().0
    }

    /// Runs the handshake in memory: the error of the side that refuses.
    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> Result<(), HandshakeFailure> {
        let mut c = ClientConnection::new(client, server_name().unwrap()).unwrap();
        let mut s = ServerConnection::new(server).unwrap();
        for _ in 0..8 {
            let mut wire = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut wire).unwrap();
            }
            let mut input = wire.as_slice();
            while !input.is_empty() {
                s.read_tls(&mut input).unwrap();
                s.process_new_packets().map_err(|e| classify(&e))?;
            }
            let mut wire = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut wire).unwrap();
            }
            let mut input = wire.as_slice();
            while !input.is_empty() {
                c.read_tls(&mut input).unwrap();
                c.process_new_packets().map_err(|e| classify(&e))?;
            }
        }
        assert!(!c.is_handshaking() && !s.is_handshaking());
        Ok(())
    }

    #[test]
    fn only_a_registered_client_of_this_vault_enters() {
        let vault = authority();
        let pin = fingerprint(vault.certificate());
        let known = client(&vault);
        let registry = Arc::new(Only(fingerprint(known.certificate())));
        let configs = listener_configs(&server(&vault), registry).unwrap();
        let peers = |id: Option<&Identity>| {
            handshake(client_config(pin, id).unwrap(), configs.peers.clone())
        };
        assert_eq!(peers(Some(&known)), Ok(()));
        assert_eq!(
            peers(Some(&client(&vault))),
            Err(HandshakeFailure::UnknownClient)
        );
        assert_eq!(
            peers(Some(&client(&authority()))),
            Err(HandshakeFailure::UnknownIssuer)
        );
        // Pairing has its own protocol, and opens nothing else.
        assert_eq!(
            handshake(client_config(pin, None).unwrap(), configs.pairing.clone()),
            Ok(())
        );
        assert_eq!(peers(None), Err(HandshakeFailure::NoApplicationProtocol));
    }

    #[test]
    fn only_the_pinned_authority_is_the_vault() {
        let vault = authority();
        let registry = || Arc::new(Only([0; 32]));
        let configs = listener_configs(&server(&vault), registry()).unwrap();
        let other = fingerprint(authority().certificate());
        assert_eq!(
            handshake(client_config(other, None).unwrap(), configs.pairing),
            Err(HandshakeFailure::UnknownIssuer)
        );
        // The pinned authority shown next to a certificate it did not sign.
        let pin = fingerprint(vault.certificate());
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let forged = authority()
            .issue_server(&key.verifying_key(), VALIDITY)
            .unwrap();
        let chain = vec![forged, vault.certificate().clone()];
        let forged = Identity::new(chain, pkcs8).unwrap();
        let configs = listener_configs(&forged, registry()).unwrap();
        assert_eq!(
            handshake(client_config(pin, None).unwrap(), configs.pairing),
            Err(HandshakeFailure::UnknownIssuer)
        );
        // A client certificate does not pass for the vault.
        let mut stolen = client(&vault);
        stolen.chain.push(vault.certificate().clone());
        let configs = listener_configs(&stolen, registry()).unwrap();
        assert!(handshake(client_config(pin, None).unwrap(), configs.pairing).is_err());
        // The authority is always sent.
        assert!(listener_configs(&client(&vault), registry()).is_err());
    }
}
