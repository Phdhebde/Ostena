//! TLS of the native VNC listener of the agent (ADR-0029 section 8): the
//! VeNCrypt X509Plain of the administrator's usual VNC client.
//!
//! The profile is that of the native listeners (ADR-0028 section 7,
//! deviation accepted by the project lead on 2026-12-07), TLS 1.3 only,
//! never negotiable by a client:
//!
//! - protocol: TLS 1.3 only, no resumption, no ticket, no 0-RTT;
//! - cipher suite: `TLS13_AES_256_GCM_SHA384` only;
//! - groups, in the order of the server: `SecP256r1MLKEM768` and
//!   `X25519MLKEM768` when the client offers them, else P-256 and P-384
//!   (the TLS libraries of the VNC clients do not all offer ML-KEM yet);
//! - certificate and handshake signature: ECDSA P-256 / SHA-256, the
//!   certificate of the agent issued by the core CA ([`Identity`]);
//! - no client certificate: the user is authenticated by the grant sent
//!   as the password inside the TLS (ADR-0004).

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::server::NoServerSessionStorage;

use super::{Identity, ServerConfig, TlsError, provider};

/// The provider of the native VNC listener: the fixed suite and signature
/// algorithm, the hybrid groups first, then P-256 and P-384.
pub fn vnc_listener_provider() -> Arc<CryptoProvider> {
    let base = provider();
    Arc::new(CryptoProvider {
        kx_groups: vec![
            aws_lc_rs::kx_group::SECP256R1MLKEM768,
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        ..(*base).clone()
    })
}

/// The server configuration of the native VNC listener: presents
/// `identity`, asks no client certificate, TLS 1.3 only.
///
/// # Errors
///
/// [`TlsError::Config`] if rustls refuses the configuration.
pub fn vnc_listener_config(identity: &Identity) -> Result<Arc<ServerConfig>, TlsError> {
    let mut config = ServerConfig::builder_with_provider(vnc_listener_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(identity.chain.clone(), identity.rustls_key())
        .map_err(|e| TlsError::Config(e.to_string()))?;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.ignore_client_order = true;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use rustls::client::WebPkiServerVerifier;
    use rustls::{CipherSuite, ClientConfig, ClientConnection, NamedGroup, ServerConnection};

    use super::*;
    use crate::pki::testing::TestPki;
    use crate::tls::ServerName;

    fn client(
        pki: &TestPki,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        suites: Option<Vec<rustls::SupportedCipherSuite>>,
        tls12: bool,
    ) -> Arc<ClientConfig> {
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = groups;
        if let Some(s) = suites {
            p.cipher_suites = s;
        }
        let p = Arc::new(p);
        let verifier = WebPkiServerVerifier::builder_with_provider(
            pki.root_anchor().roots().unwrap(),
            p.clone(),
        )
        .build()
        .unwrap();
        let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12 {
            &[&rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13]
        };
        Arc::new(
            ClientConfig::builder_with_provider(p)
                .with_protocol_versions(versions)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
        )
    }

    /// Runs a handshake in memory; the server connection when it completed.
    fn handshake(client: Arc<ClientConfig>, server: Arc<ServerConfig>) -> Option<ServerConnection> {
        let name = ServerName::try_from("agent.test").unwrap();
        let mut c = ClientConnection::new(client, name).unwrap();
        let mut s = ServerConnection::new(server).unwrap();
        for _ in 0..8 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            s.read_tls(&mut buf.as_slice()).ok()?;
            s.process_new_packets().ok()?;
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            c.read_tls(&mut buf.as_slice()).ok()?;
            c.process_new_packets().ok()?;
            if !c.is_handshaking() && !s.is_handshaking() {
                return Some(s);
            }
        }
        None
    }

    fn fixture() -> (TestPki, Arc<ServerConfig>) {
        let pki = TestPki::new("Ostena test").unwrap();
        let identity = pki.server(&["agent.test"]).unwrap();
        let config = vnc_listener_config(&identity).unwrap();
        (pki, config)
    }

    #[test]
    fn hybrid_group_first_classic_groups_in_fallback() {
        let (pki, server) = fixture();
        let both = client(
            &pki,
            vec![
                aws_lc_rs::kx_group::X25519MLKEM768,
                aws_lc_rs::kx_group::SECP256R1,
            ],
            None,
            false,
        );
        // A client that offers a hybrid group sends its key share first.
        let s = handshake(both, server.clone()).unwrap();
        assert_eq!(
            s.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            s.negotiated_cipher_suite().unwrap().suite(),
            CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        for (group, name) in [
            (aws_lc_rs::kx_group::SECP256R1, NamedGroup::secp256r1),
            (aws_lc_rs::kx_group::SECP384R1, NamedGroup::secp384r1),
        ] {
            let s = handshake(client(&pki, vec![group], None, false), server.clone()).unwrap();
            assert_eq!(s.negotiated_key_exchange_group().unwrap().name(), name);
        }
    }

    #[test]
    fn x25519_tls12_and_other_suites_are_refused() {
        let (pki, server) = fixture();
        let x25519 = client(&pki, vec![aws_lc_rs::kx_group::X25519], None, false);
        assert!(handshake(x25519, server.clone()).is_none());
        let aes128 = client(
            &pki,
            vec![aws_lc_rs::kx_group::SECP256R1],
            Some(vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256]),
            false,
        );
        assert!(handshake(aes128, server.clone()).is_none());
        let tls12 = client(&pki, vec![aws_lc_rs::kx_group::SECP256R1], None, true);
        assert!(handshake(tls12, server).is_none());
    }

    #[test]
    fn no_ticket_and_no_early_data() {
        let (_, server) = fixture();
        assert_eq!(server.send_tls13_tickets, 0);
        assert_eq!(server.max_early_data_size, 0);
    }
}
