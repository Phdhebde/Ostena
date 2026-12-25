//! TLS of the native listeners of the Windows agent: the RDP server of the
//! direct door, then the RD Gateway (ADR-0028 section 7; ADR-0009,
//! amendment of 2026-12-07, « Écouteurs natifs de l'agent »).
//!
//! The administration workstations speak through the stock clients
//! (`mstsc`, Windows App, Remmina, `xfreerdp`), which do not all offer
//! ML-KEM, nor TLS 1.3 for RDP. The profile is fixed here, never
//! negotiable by a client or a grant:
//!
//! - TLS 1.3, `TLS_AES_256_GCM_SHA384`;
//! - groups: `SecP256r1MLKEM768` and `X25519MLKEM768` when the client
//!   offers them, else P-256 and P-384 (accepted deviation); rustls follows
//!   the order of the client, which puts its hybrid group first when it has
//!   one;
//! - TLS 1.2 only with `tls12_clients = true` (`CFG-P030`, accepted
//!   deviation, logged at every start): *extended master secret* required,
//!   `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` only;
//! - no resumption, no tickets, no 0-RTT, no client certificate;
//! - certificate: ECDSA P-256, issued by the CA of the core for the names
//!   of the agent ([`Identity`] refuses any other key).
//!
//! CredSSP binds the `subjectPublicKey` of this certificate to the
//! exchange ([MS-CSSP] `pubKeyAuth`): [`listener_public_key`] gives it.

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::server::NoServerSessionStorage;
use rustls::{ServerConfig, SupportedProtocolVersion};

use super::{Identity, TlsError, provider};

/// Which protocol versions a native listener admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NativeVersions {
    /// TLS 1.3 only: the default.
    #[default]
    Tls13,
    /// TLS 1.3, and TLS 1.2 for the workstations without it
    /// (`tls12_clients = true`, `CFG-P030`).
    Tls13AndTls12,
}

/// IANA names of the groups of the native listeners, in the order of the
/// server.
pub const NATIVE_GROUPS: [&str; 4] = [
    "SecP256r1MLKEM768",
    "X25519MLKEM768",
    "secp256r1",
    "secp384r1",
];

/// The provider of the native listeners: the fixed signature algorithm
/// (ECDSA P-256 / SHA-256), the groups of [`NATIVE_GROUPS`], and the
/// AES-256-GCM suites of the versions admitted.
pub fn native_provider(versions: NativeVersions) -> Arc<CryptoProvider> {
    let base = provider();
    let mut cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    if versions == NativeVersions::Tls13AndTls12 {
        cipher_suites.push(aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
    }
    Arc::new(CryptoProvider {
        cipher_suites,
        kx_groups: vec![
            aws_lc_rs::kx_group::SECP256R1MLKEM768,
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        ..(*base).clone()
    })
}

/// The server configuration of a native listener: presents `identity`, no
/// client certificate, no ALPN (RDP does not use it), the versions of
/// `versions`.
///
/// # Errors
///
/// [`TlsError::Config`] if rustls refuses the configuration.
pub fn native_listener_config(
    identity: &Identity,
    versions: NativeVersions,
) -> Result<Arc<ServerConfig>, TlsError> {
    let protocols: &[&'static SupportedProtocolVersion] = match versions {
        NativeVersions::Tls13 => &[&rustls::version::TLS13],
        NativeVersions::Tls13AndTls12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let mut config = ServerConfig::builder_with_provider(native_provider(versions))
        .with_protocol_versions(protocols)
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(identity.chain.clone(), identity.rustls_key())
        .map_err(|e| TlsError::Config(e.to_string()))?;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.require_ems = true;
    Ok(Arc::new(config))
}

/// The listener that the servers of the federated applications call
/// (`core.federation.listen`, ADR-0047 section 7): the groups of
/// [`NATIVE_GROUPS`], the classical ones as a fallback — an accepted
/// deviation —, TLS 1.3 only, ALPN `http/1.1`.
///
/// # Errors
///
/// [`TlsError::Config`] if rustls refuses the configuration.
pub fn federation_listener_config(identity: &Identity) -> Result<Arc<ServerConfig>, TlsError> {
    let config = native_listener_config(identity, NativeVersions::Tls13)?;
    let mut config = Arc::unwrap_or_clone(config);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The `subjectPublicKey` of the listener certificate (the content of its
/// BIT STRING), bound by CredSSP to the exchange; `None` if the
/// certificate cannot be read.
pub fn listener_public_key(identity: &Identity) -> Option<Vec<u8>> {
    super::target::subject_public_key(identity.certificate().as_ref()).map(<[u8]>::to_vec)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use std::io::{Read as _, Write as _};

    use rustls::client::WebPkiServerVerifier;
    use rustls::{ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, ServerConnection};

    use super::*;
    use crate::pki::testing::TestPki;
    use crate::tls::TrustAnchor;

    const NAME: &str = "gw01.corp.example.test";

    fn client(
        anchor: &TrustAnchor,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
        tls12_only: bool,
    ) -> Arc<ClientConfig> {
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = groups;
        let p = Arc::new(p);
        let verifier =
            WebPkiServerVerifier::builder_with_provider(anchor.roots().unwrap(), p.clone())
                .build()
                .unwrap();
        let versions: &[&'static SupportedProtocolVersion] = if tls12_only {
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

    /// Runs the handshake in memory; the version and group negotiated, or
    /// the error of the server.
    fn handshake(
        server: Arc<ServerConfig>,
        client: Arc<ClientConfig>,
    ) -> Result<(ProtocolVersion, NamedGroup), String> {
        let mut c = ClientConnection::new(client, NAME.try_into().unwrap()).unwrap();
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
            s.process_new_packets().map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            let mut slice = buf.as_slice();
            while !slice.is_empty() {
                c.read_tls(&mut slice).unwrap();
            }
            c.process_new_packets().map_err(|e| e.to_string())?;
            if !c.is_handshaking() && !s.is_handshaking() {
                c.writer().write_all(b"ping").unwrap();
                let mut buf = Vec::new();
                c.write_tls(&mut buf).unwrap();
                s.read_tls(&mut buf.as_slice()).unwrap();
                s.process_new_packets().unwrap();
                let mut got = [0u8; 4];
                s.reader().read_exact(&mut got).unwrap();
                assert_eq!(&got, b"ping");
                return Ok((
                    s.protocol_version().unwrap(),
                    s.negotiated_key_exchange_group().unwrap().name(),
                ));
            }
        }
        Err("négociation sans fin".into())
    }

    fn fixture() -> (TestPki, Identity) {
        let pki = TestPki::new("native").unwrap();
        let identity = pki.server(&[NAME]).unwrap();
        (pki, identity)
    }

    #[test]
    fn hybrid_groups_first_when_offered() {
        let (pki, identity) = fixture();
        let server = native_listener_config(&identity, NativeVersions::Tls13).unwrap();
        for (group, name) in [
            (
                aws_lc_rs::kx_group::SECP256R1MLKEM768,
                NamedGroup::secp256r1MLKEM768,
            ),
            (
                aws_lc_rs::kx_group::X25519MLKEM768,
                NamedGroup::X25519MLKEM768,
            ),
        ] {
            let c = client(
                &pki.root_anchor(),
                vec![group, aws_lc_rs::kx_group::SECP256R1],
                false,
            );
            assert_eq!(
                handshake(server.clone(), c).unwrap(),
                (ProtocolVersion::TLSv1_3, name)
            );
        }
    }

    #[test]
    fn classical_p256_and_p384_are_the_fallback() {
        let (pki, identity) = fixture();
        let server = native_listener_config(&identity, NativeVersions::Tls13).unwrap();
        for (group, name) in [
            (aws_lc_rs::kx_group::SECP256R1, NamedGroup::secp256r1),
            (aws_lc_rs::kx_group::SECP384R1, NamedGroup::secp384r1),
        ] {
            let c = client(&pki.root_anchor(), vec![group], false);
            assert_eq!(
                handshake(server.clone(), c).unwrap(),
                (ProtocolVersion::TLSv1_3, name)
            );
        }
    }

    #[test]
    fn the_servers_of_the_applications_get_http_over_tls13() {
        let (pki, identity) = fixture();
        let server = federation_listener_config(&identity).unwrap();
        assert_eq!(server.alpn_protocols, [b"http/1.1".to_vec()]);
        let group = || vec![aws_lc_rs::kx_group::SECP256R1];
        let modern = client(&pki.root_anchor(), group(), false);
        assert_eq!(
            handshake(server.clone(), modern).unwrap(),
            (ProtocolVersion::TLSv1_3, NamedGroup::secp256r1)
        );
        let old = client(&pki.root_anchor(), group(), true);
        assert!(handshake(server, old).is_err());
    }

    #[test]
    fn x25519_alone_is_refused() {
        let (pki, identity) = fixture();
        let server = native_listener_config(&identity, NativeVersions::Tls13).unwrap();
        let c = client(&pki.root_anchor(), vec![aws_lc_rs::kx_group::X25519], false);
        assert!(handshake(server, c).is_err());
    }

    #[test]
    fn tls12_only_with_the_option() {
        let (pki, identity) = fixture();
        let c = client(
            &pki.root_anchor(),
            vec![aws_lc_rs::kx_group::SECP256R1],
            true,
        );
        let strict = native_listener_config(&identity, NativeVersions::Tls13).unwrap();
        assert!(handshake(strict, c.clone()).is_err());
        let open = native_listener_config(&identity, NativeVersions::Tls13AndTls12).unwrap();
        assert!(open.require_ems);
        assert_eq!(
            handshake(open, c).unwrap(),
            (ProtocolVersion::TLSv1_2, NamedGroup::secp256r1)
        );
    }

    #[test]
    fn only_aes_256_gcm_suites() {
        let p = native_provider(NativeVersions::Tls13AndTls12);
        let names: Vec<_> = p
            .cipher_suites
            .iter()
            .map(rustls::SupportedCipherSuite::suite)
            .collect();
        assert_eq!(
            names,
            [
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            ]
        );
        let groups: Vec<String> = p
            .kx_groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect();
        assert_eq!(groups.len(), NATIVE_GROUPS.len());
    }

    #[test]
    fn public_key_of_the_listener() {
        let (_, identity) = fixture();
        let key = listener_public_key(&identity).unwrap();
        // Uncompressed P-256 point.
        assert_eq!(key.len(), 65);
        assert_eq!(key[0], 4);
    }
}
