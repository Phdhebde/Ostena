//! TLS towards the mail servers and the webhooks that receive the alerts of
//! the core (ADR-0066, section 5).
//!
//! By default the frozen profile of the tunnel, as towards the syslog
//! collectors ([`super::syslog`]). A destination may instead accept the
//! servers that have neither ML-KEM nor an ECDSA P-256 chain (a mail relay,
//! Microsoft 365), one by one, on the decision of an administrator:
//!
//! - TLS 1.3 only, `TLS13_AES_256_GCM_SHA384`, no resumption, no 0-RTT;
//! - groups: `SecP256r1MLKEM768` when offered, then P-256 and P-384;
//! - signatures: RSA of 2048 to 8192 bits with SHA-256/384/512, ECDSA P-256 /
//!   SHA-256 and P-384 / SHA-384 (the intermediates of public authorities).
//!
//! The chain, the name in the SAN, `serverAuth` and the dates are checked in
//! both. No revocation check, no pinning, no way to skip the verification.

use std::sync::Arc;

use rustls::ClientConfig;
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;

use super::directory::{DirectoryTls, directory_provider};
use super::syslog::syslog_client_config;
use super::target::ALERT_ALGORITHMS;
use super::{TlsError, TrustAnchor, roots};

/// What is accepted of a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlertTls {
    /// The frozen profile (default).
    #[default]
    Frozen,
    /// TLS 1.3 with a classical exchange, and RSA or P-384 certificates.
    Classic,
}

/// The client configuration towards one destination, trusting `anchors`
/// only.
///
/// # Errors
///
/// [`TlsError::Config`] if there is no authority or rustls refuses one.
pub fn alert_client_config(
    anchors: &[TrustAnchor],
    tls: AlertTls,
) -> Result<Arc<ClientConfig>, TlsError> {
    if anchors.is_empty() {
        return Err(TlsError::Config("aucune autorité".into()));
    }
    if tls == AlertTls::Frozen {
        return syslog_client_config(anchors, None);
    }
    let base = directory_provider(DirectoryTls::Tls13);
    let provider = Arc::new(CryptoProvider {
        signature_verification_algorithms: ALERT_ALGORITHMS,
        ..CryptoProvider::clone(&base)
    });
    let verifier = WebPkiServerVerifier::builder_with_provider(roots(anchors)?, provider.clone())
        .build()
        .map_err(|e| TlsError::Config(e.to_string()))?;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_webpki_verifier(verifier)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    config.enable_sni = true;
    Ok(Arc::new(config))
}

/// Those of `anchors` that rustls takes: a bundle of a system may hold a
/// certificate that nobody can use, which must not cost the others.
pub fn usable_anchors(anchors: Vec<TrustAnchor>) -> Vec<TrustAnchor> {
    anchors
        .into_iter()
        .filter(|a| roots(std::slice::from_ref(a)).is_ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use rustls::{ClientConnection, ServerConfig, ServerConnection};

    use super::*;
    use crate::tls::ServerName;
    use crate::tls::target::testing::{KeyKind, TargetCa, Usage, Versions, server_config};

    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
        name: &str,
    ) -> Result<(), rustls::Error> {
        let name = ServerName::try_from(name.to_owned()).unwrap();
        let mut c = ClientConnection::new(client, name)?;
        let mut s = ServerConnection::new(server)?;
        for _ in 0..8 {
            let mut wire = Vec::new();
            c.write_tls(&mut wire).unwrap();
            s.read_tls(&mut &wire[..]).unwrap();
            s.process_new_packets()?;
            wire.clear();
            s.write_tls(&mut wire).unwrap();
            c.read_tls(&mut &wire[..]).unwrap();
            c.process_new_packets()?;
        }
        assert!(!c.is_handshaking() && !s.is_handshaking());
        Ok(())
    }

    #[test]
    fn a_classic_server_needs_the_option() {
        let ca = TargetCa::new("public ca").unwrap();
        for kind in [KeyKind::Rsa2048, KeyKind::EcdsaP256, KeyKind::EcdsaP384] {
            let id = ca
                .issue(kind, &["smtp.test"], Some(Usage::ServerAuth))
                .unwrap();
            let both = server_config(&id, Versions::Both).unwrap();
            let classic = alert_client_config(&[ca.anchor()], AlertTls::Classic).unwrap();
            assert!(handshake(classic.clone(), both.clone(), "smtp.test").is_ok());
            // Another name, TLS 1.2, the frozen profile: refused.
            assert!(handshake(classic.clone(), both.clone(), "other.test").is_err());
            let old = server_config(&id, Versions::Tls12).unwrap();
            assert!(handshake(classic, old, "smtp.test").is_err());
            let frozen = alert_client_config(&[ca.anchor()], AlertTls::Frozen).unwrap();
            assert!(handshake(frozen, both, "smtp.test").is_err());
        }
        assert!(alert_client_config(&[], AlertTls::Classic).is_err());
    }
}
