//! TLS towards the RADIUS servers of the second factor: `RadSec` (RFC 6614)
//! carrying RADIUS/1.1 (RFC 9765), ADR-0021 « RADIUS ».
//!
//! The frozen profile of the tunnel, never negotiable by a server or the
//! configuration: TLS 1.3 only, `TLS_AES_256_GCM_SHA384`, group
//! `SecP256r1MLKEM768`, ECDSA P-256 / SHA-256 certificates and handshake
//! signatures; no resumption, no 0-RTT. The server is authenticated by the
//! CA bundle of the source only (chain, name in the SAN, `serverAuth`,
//! dates), and the core always presents its certificate (RFC 6614
//! section 2.3: mutual authentication). The only application protocol
//! offered is `radius/1.1`: a server that does not select it is refused
//! by the caller, so the MD5 of classic RADIUS is never used.

use std::sync::Arc;

use rustls::ClientConfig;
use rustls::client::{Resumption, WebPkiServerVerifier};

use super::{Identity, TlsError, TrustAnchor, provider, roots};

/// ALPN name of RADIUS/1.1 (RFC 9765 section 3.1).
pub const RADIUS_ALPN: &[u8] = b"radius/1.1";

/// The client configuration towards the servers of one source, trusting
/// `anchors` only and presenting `identity`.
///
/// # Errors
///
/// [`TlsError::Config`] if the bundle is empty or rustls refuses it.
pub fn radius_client_config(
    anchors: &[TrustAnchor],
    identity: &Identity,
) -> Result<Arc<ClientConfig>, TlsError> {
    if anchors.is_empty() {
        return Err(TlsError::Config(
            "aucune autorité pour le serveur RADIUS".into(),
        ));
    }
    let provider = provider();
    let verifier = WebPkiServerVerifier::builder_with_provider(roots(anchors)?, provider.clone())
        .build()
        .map_err(|e| TlsError::Config(e.to_string()))?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_webpki_verifier(verifier)
        .with_client_auth_cert(identity.chain.clone(), identity.rustls_key())
        .map_err(|e| TlsError::Config(e.to_string()))?;
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    config.enable_sni = true;
    config.alpn_protocols = vec![RADIUS_ALPN.to_vec()];
    Ok(Arc::new(config))
}

/// Test servers.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use std::sync::Arc;

    use rustls::ServerConfig;
    use rustls::server::WebPkiClientVerifier;

    use super::RADIUS_ALPN;
    use crate::tls::target::testing::TargetIdentity;
    use crate::tls::{TlsError, TrustAnchor, provider, roots};

    fn err(e: impl std::fmt::Display) -> TlsError {
        TlsError::Config(e.to_string())
    }

    /// A `RadSec` server on the profile presenting `identity`, requiring a
    /// client certificate from `clients`; `radius11` offers RADIUS/1.1
    /// (without it, the server selects no protocol, like a classic `RadSec`
    /// server).
    ///
    /// # Errors
    ///
    /// [`TlsError::Config`] if rustls refuses the configuration.
    pub fn server_config(
        identity: &TargetIdentity,
        clients: &[TrustAnchor],
        radius11: bool,
    ) -> Result<Arc<ServerConfig>, TlsError> {
        let provider = provider();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(roots(clients)?, provider.clone())
                .build()
                .map_err(err)?;
        // SECRET-EXPOSURE: rustls keeps its own copy of the test key.
        #[expect(clippy::disallowed_methods)]
        let der = identity.key.expose_secret().to_vec();
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(err)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![identity.certificate.clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()),
            )
            .map_err(err)?;
        if radius11 {
            config.alpn_protocols = vec![RADIUS_ALPN.to_vec()];
        }
        Ok(Arc::new(config))
    }
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, ServerConnection};

    use super::testing::server_config;
    use super::*;
    use crate::tls::target::testing::{KeyKind, TargetCa, Usage};

    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<rustls::ServerConfig>,
    ) -> Result<Option<Vec<u8>>, String> {
        let name = ServerName::try_from("radius.test").unwrap();
        let mut c = ClientConnection::new(client, name).unwrap();
        let mut s = ServerConnection::new(server).unwrap();
        for _ in 0..16 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            let mut slice = buf.as_slice();
            while !slice.is_empty() {
                s.read_tls(&mut slice).unwrap();
            }
            s.process_new_packets()
                .map_err(|e| format!("serveur : {e}"))?;
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            let mut slice = buf.as_slice();
            while !slice.is_empty() {
                c.read_tls(&mut slice).unwrap();
            }
            c.process_new_packets()
                .map_err(|e| format!("client : {e}"))?;
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(c.alpn_protocol().map(<[u8]>::to_vec));
            }
        }
        Err("poignée de main inachevée".into())
    }

    fn identity(ca: &TargetCa) -> Identity {
        let core = ca
            .issue(KeyKind::EcdsaP256, &["core.test"], Some(Usage::ClientAuth))
            .unwrap();
        // SECRET-EXPOSURE: a test key, copied into the identity.
        #[expect(clippy::disallowed_methods)]
        let key = ostena_common::secret::SecretBytes::from(core.key.expose_secret().to_vec());
        Identity::new(vec![core.certificate.clone()], key).unwrap()
    }

    #[test]
    fn radius_1_1_is_negotiated_with_mutual_authentication() {
        let ca = TargetCa::new("radius ca").unwrap();
        let server = ca
            .issue(
                KeyKind::EcdsaP256,
                &["radius.test"],
                Some(Usage::ServerAuth),
            )
            .unwrap();
        let clients = TargetCa::new("core clients").unwrap();
        let client = radius_client_config(&[ca.anchor()], &identity(&clients)).unwrap();
        let config = server_config(&server, &[clients.anchor()], true).unwrap();
        assert_eq!(
            handshake(client.clone(), config).unwrap().as_deref(),
            Some(RADIUS_ALPN)
        );
        // A classic `RadSec` server selects nothing: the caller refuses it.
        let classic = server_config(&server, &[clients.anchor()], false).unwrap();
        assert_eq!(handshake(client, classic).unwrap(), None);
        // A client certificate of another authority, another server
        // authority, an RSA server: refused.
        let other = TargetCa::new("other").unwrap();
        let foreign = radius_client_config(&[ca.anchor()], &identity(&other)).unwrap();
        let config = server_config(&server, &[clients.anchor()], true).unwrap();
        assert!(handshake(foreign, config.clone()).is_err());
        let wrong = radius_client_config(&[other.anchor()], &identity(&clients)).unwrap();
        assert!(handshake(wrong, config).is_err());
        let rsa = ca
            .issue(KeyKind::Rsa2048, &["radius.test"], Some(Usage::ServerAuth))
            .unwrap();
        let rsa = server_config(&rsa, &[clients.anchor()], true).unwrap();
        let client = radius_client_config(&[ca.anchor()], &identity(&clients)).unwrap();
        assert!(handshake(client, rsa).is_err());
        assert!(radius_client_config(&[], &identity(&clients)).is_err());
    }
}
