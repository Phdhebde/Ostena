//! TLS towards the web applications of the isolated proxy (ADR-0030,
//! section 6; proposed extension of ADR-0009 « Annuaires LDAPS »).
//!
//! Network appliances, server controllers and hypervisor consoles offer no
//! ML-KEM and certify their HTTPS service with RSA keys: the frozen tunnel
//! profile cannot apply. This profile is the one of the LDAPS directories
//! (accepted by the project maintainer, 2026-12-07), fixed here, never
//! negotiable by an application:
//!
//! - protocol: **TLS 1.3 only** by default; no resumption, no 0-RTT; ALPN
//!   `http/1.1`. An application may admit TLS 1.2 ([`WebTls::AllowTls12`],
//!   per application, logged by the agent at every session): then
//!   *extended master secret* is required;
//! - cipher suites: `TLS13_AES_256_GCM_SHA384`, and with TLS 1.2 only
//!   `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` and
//!   `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`;
//! - groups, in order of preference: `SecP256r1MLKEM768`, then P-256 and
//!   P-384;
//! - certificate keys and handshake signatures: RSA of 2048 to 8192 bits,
//!   ECDSA P-256 / SHA-256 (the list of the RDP targets).
//!
//! Trust ([`WebTrust`]) is one of:
//!
//! - **pinned**: the SHA-256 of the DER `SubjectPublicKeyInfo` of the
//!   presented certificate must equal the pin, in constant time; chain,
//!   dates and name are not looked at, the handshake signature still is
//!   (proof of possession of the key);
//! - **PKI**: chain to the configured CA bundle only (never the public or
//!   system roots), the name in the SAN, `serverAuth` usage, dates. No
//!   revocation check (known limit, ADR-0030).
//!
//! There is no way to skip the verification.

use std::sync::{Arc, Mutex, PoisonError};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};

use super::target::TARGET_ALGORITHMS;
use super::{TlsError, TrustAnchor, roots};

pub use super::target::anchors_from_pem;

/// How the certificate of a web application is trusted.
#[derive(Debug, Clone)]
pub enum WebTrust {
    /// SHA-256 of the DER `SubjectPublicKeyInfo`, from the inventory.
    SpkiPin([u8; 32]),
    /// The CA bundle of the customer.
    Pki(Vec<TrustAnchor>),
}

/// The protocol versions offered to one web application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WebTls {
    /// TLS 1.3 only (default).
    #[default]
    Tls13,
    /// TLS 1.3, or TLS 1.2 with ECDHE, AES-256-GCM and the extended master
    /// secret (accepted deviation, ADR-0030 section 6, per application).
    AllowTls12,
}

/// What the verifier of one connection saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentedKey {
    /// SHA-256 of the presented `SubjectPublicKeyInfo` (zero if unreadable).
    pub spki_sha256: [u8; 32],
    /// Whether the certificate passed the verification (pin or PKI).
    pub verified: bool,
}

/// Shared with the verifier: the last certificate presented on a
/// connection made with this configuration (for the refusal event).
#[derive(Debug, Clone, Default)]
pub struct WebCheck(Arc<Mutex<Option<PresentedKey>>>);

impl WebCheck {
    /// The last key presented, if a handshake got that far.
    pub fn presented(&self) -> Option<PresentedKey> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record(&self, presented: PresentedKey) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(presented);
    }
}

/// Refusal text of a certificate whose key is not the pinned one.
pub const SPKI_PIN_MISMATCH: &str = "application key does not match the pinned SPKI fingerprint";

struct SpkiPinMismatch;

impl std::fmt::Debug for SpkiPinMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(SPKI_PIN_MISMATCH)
    }
}

impl std::fmt::Display for SpkiPinMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(SPKI_PIN_MISMATCH)
    }
}

impl std::error::Error for SpkiPinMismatch {}

/// Whether a handshake error is the refusal of a non-pinned key.
pub fn is_spki_pin_mismatch(error: &rustls::Error) -> bool {
    matches!(
        error,
        rustls::Error::InvalidCertificate(CertificateError::Other(other))
            if other.0.downcast_ref::<SpkiPinMismatch>().is_some()
    )
}

/// The DER `SubjectPublicKeyInfo` (tag and length included) of a
/// certificate, with a strict DER walk.
pub fn subject_public_key_info(der: &[u8]) -> Option<&[u8]> {
    use crate::pki::der_element;
    let (certificate, _) = der_element(der, 0x30)?;
    let (tbs, _) = der_element(certificate, 0x30)?;
    let mut rest = tbs;
    if rest.first() == Some(&0xa0) {
        rest = der_element(rest, 0xa0)?.1;
    }
    let (_, rest) = der_element(rest, 0x02)?; // serialNumber
    let (_, rest) = der_element(rest, 0x30)?; // signature
    let (_, rest) = der_element(rest, 0x30)?; // issuer
    let (_, rest) = der_element(rest, 0x30)?; // validity
    let (_, rest) = der_element(rest, 0x30)?; // subject
    let (_, after) = der_element(rest, 0x30)?; // subjectPublicKeyInfo
    Some(&rest[..rest.len() - after.len()])
}

/// SHA-256 of the DER `SubjectPublicKeyInfo` of a certificate: the pin of
/// the inventory.
pub fn spki_sha256(certificate: &[u8]) -> Option<[u8; 32]> {
    subject_public_key_info(certificate).map(crate::sha256::digest)
}

#[derive(Debug)]
enum Trust {
    Pinned([u8; 32]),
    Pki(Arc<WebPkiServerVerifier>),
}

#[derive(Debug)]
struct WebVerifier {
    trust: Trust,
    tls: WebTls,
    check: WebCheck,
}

impl ServerCertVerifier for WebVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki = spki_sha256(end_entity.as_ref());
        let verdict = match (&self.trust, spki) {
            (_, None) => Err(CertificateError::BadEncoding.into()),
            (Trust::Pinned(pin), Some(spki)) => {
                if crate::constant_time_eq(pin, &spki) {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(
                        CertificateError::Other(rustls::OtherError(Arc::new(SpkiPinMismatch)))
                            .into(),
                    )
                }
            }
            (Trust::Pki(inner), Some(_)) => {
                inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            }
        };
        self.check.record(PresentedKey {
            spki_sha256: spki.unwrap_or_default(),
            verified: verdict.is_ok(),
        });
        verdict
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // TLS 1.2 is offered only with the option of the application.
        if self.tls != WebTls::AllowTls12 {
            return Err(rustls::Error::General(
                "TLS 1.2 is not offered to this web application".into(),
            ));
        }
        rustls::crypto::verify_tls12_signature(message, cert, dss, &TARGET_ALGORITHMS)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &TARGET_ALGORITHMS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        TARGET_ALGORITHMS.supported_schemes()
    }
}

/// The fixed provider of the web application profile.
pub fn webapp_provider(tls: WebTls) -> Arc<CryptoProvider> {
    let base = aws_lc_rs::default_provider();
    let mut cipher_suites = vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    if tls == WebTls::AllowTls12 {
        cipher_suites.extend([
            aws_lc_rs::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        ]);
    }
    Arc::new(CryptoProvider {
        cipher_suites,
        kx_groups: vec![
            aws_lc_rs::kx_group::SECP256R1MLKEM768,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        signature_verification_algorithms: TARGET_ALGORITHMS,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    })
}

/// The client configuration towards one web application, offering the
/// versions of `tls`, and what its verifier will see.
///
/// # Errors
///
/// [`TlsError::Config`] if the CA bundle is empty or rustls refuses it.
pub fn webapp_client_config(
    trust: &WebTrust,
    tls: WebTls,
) -> Result<(Arc<ClientConfig>, WebCheck), TlsError> {
    let provider = webapp_provider(tls);
    let trust = match trust {
        WebTrust::SpkiPin(pin) => Trust::Pinned(*pin),
        WebTrust::Pki(anchors) => {
            if anchors.is_empty() {
                return Err(TlsError::Config(
                    "aucune autorité pour l'application web".into(),
                ));
            }
            Trust::Pki(
                WebPkiServerVerifier::builder_with_provider(roots(anchors)?, provider.clone())
                    .build()
                    .map_err(|e| TlsError::Config(e.to_string()))?,
            )
        }
    };
    let check = WebCheck::default();
    let verifier = Arc::new(WebVerifier {
        trust,
        tls,
        check: check.clone(),
    });
    let versions: &[&rustls::SupportedProtocolVersion] = match tls {
        WebTls::Tls13 => &[&rustls::version::TLS13],
        WebTls::AllowTls12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| TlsError::Config(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.require_ems = true;
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    config.enable_sni = true;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok((Arc::new(config), check))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, ServerConfig, ServerConnection};

    use super::super::target::testing::{
        KeyKind, TargetCa, Usage, Versions, self_signed, server_config, weak_server_config,
    };
    use super::*;

    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
        name: &str,
    ) -> Result<Option<rustls::NamedGroup>, rustls::Error> {
        let name = ServerName::try_from(name.to_owned()).unwrap();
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
            let server_err = s.process_new_packets().err();
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            let mut slice = buf.as_slice();
            while !slice.is_empty() {
                c.read_tls(&mut slice).unwrap();
            }
            c.process_new_packets()?;
            if let Some(e) = server_err {
                return Err(e);
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(c
                    .negotiated_key_exchange_group()
                    .map(rustls::crypto::SupportedKxGroup::name));
            }
        }
        panic!("handshake did not finish");
    }

    #[test]
    fn spki_pin_accepts_the_key_and_refuses_another() {
        let id = self_signed(KeyKind::Rsa2048, "bmc.example").unwrap();
        let pin = spki_sha256(id.certificate.as_ref()).unwrap();
        let server = server_config(&id, Versions::Tls13).unwrap();
        let (client, check) = webapp_client_config(&WebTrust::SpkiPin(pin), WebTls::Tls13).unwrap();
        // Name not in the certificate: a pin ignores the name.
        handshake(client, server.clone(), "other.example").unwrap();
        assert_eq!(
            check.presented(),
            Some(PresentedKey {
                spki_sha256: pin,
                verified: true
            })
        );

        let (client, check) =
            webapp_client_config(&WebTrust::SpkiPin([7; 32]), WebTls::Tls13).unwrap();
        let err = handshake(client, server, "bmc.example").unwrap_err();
        assert!(is_spki_pin_mismatch(&err), "{err:?}");
        assert_eq!(check.presented().unwrap().spki_sha256, pin);
        assert!(!check.presented().unwrap().verified);
    }

    #[test]
    fn spki_pin_survives_a_new_certificate_on_the_same_key() {
        // The SPKI of the certificate equals the SPKI of the key: two
        // certificates of one CA with different keys have different pins.
        let ca = TargetCa::new("ca").unwrap();
        let a = ca
            .issue(KeyKind::EcdsaP256, &["a.example"], Some(Usage::ServerAuth))
            .unwrap();
        let b = ca
            .issue(KeyKind::EcdsaP256, &["a.example"], Some(Usage::ServerAuth))
            .unwrap();
        assert_ne!(
            spki_sha256(a.certificate.as_ref()),
            spki_sha256(b.certificate.as_ref())
        );
        assert_ne!(
            spki_sha256(a.certificate.as_ref()),
            Some(crate::sha256::digest(a.certificate.as_ref()))
        );
    }

    #[test]
    fn pki_checks_chain_and_name() {
        let ca = TargetCa::new("ca").unwrap();
        let id = ca
            .issue(KeyKind::EcdsaP256, &["sw.example"], Some(Usage::ServerAuth))
            .unwrap();
        let server = server_config(&id, Versions::Tls13).unwrap();
        let trust = WebTrust::Pki(vec![ca.anchor()]);
        let (client, _) = webapp_client_config(&trust, WebTls::Tls13).unwrap();
        let group = handshake(client.clone(), server.clone(), "sw.example").unwrap();
        assert!(group.is_some());
        assert!(handshake(client, server, "other.example").is_err());

        let other = TargetCa::new("other").unwrap();
        let (client, _) =
            webapp_client_config(&WebTrust::Pki(vec![other.anchor()]), WebTls::Tls13).unwrap();
        let server = server_config(&id, Versions::Tls13).unwrap();
        assert!(handshake(client, server, "sw.example").is_err());
        assert!(webapp_client_config(&WebTrust::Pki(vec![]), WebTls::Tls13).is_err());
    }

    #[test]
    fn tls12_only_application_is_refused_without_the_option() {
        let id = self_signed(KeyKind::Rsa2048, "old.example").unwrap();
        let pin = spki_sha256(id.certificate.as_ref()).unwrap();
        let server = server_config(&id, Versions::Tls12).unwrap();
        let (client, _) = webapp_client_config(&WebTrust::SpkiPin(pin), WebTls::Tls13).unwrap();
        assert!(handshake(client, server, "old.example").is_err());
    }

    #[test]
    fn tls12_application_with_the_option() {
        let id = self_signed(KeyKind::Rsa2048, "old.example").unwrap();
        let pin = spki_sha256(id.certificate.as_ref()).unwrap();
        let server = server_config(&id, Versions::Tls12).unwrap();
        let (client, check) =
            webapp_client_config(&WebTrust::SpkiPin(pin), WebTls::AllowTls12).unwrap();
        assert!(client.require_ems);
        handshake(client, server, "old.example").unwrap();
        assert!(check.presented().unwrap().verified);
        // The pin still holds over TLS 1.2.
        let server = server_config(&id, Versions::Tls12).unwrap();
        let (client, _) =
            webapp_client_config(&WebTrust::SpkiPin([9; 32]), WebTls::AllowTls12).unwrap();
        assert!(handshake(client, server, "old.example").is_err());
        // TLS 1.3 is still preferred.
        let server = server_config(&id, Versions::Tls13).unwrap();
        let (client, _) =
            webapp_client_config(&WebTrust::SpkiPin(pin), WebTls::AllowTls12).unwrap();
        handshake(client, server, "old.example").unwrap();
        let p = webapp_provider(WebTls::AllowTls12);
        assert_eq!(p.cipher_suites.len(), 3);
        // AES-128 and ChaCha20 stay refused, over TLS 1.2 too.
        let (client, _) =
            webapp_client_config(&WebTrust::SpkiPin(pin), WebTls::AllowTls12).unwrap();
        assert!(handshake(client, weak_server_config(&id).unwrap(), "old.example").is_err());
    }

    #[test]
    fn weak_suites_and_p384_keys_are_refused() {
        let id = self_signed(KeyKind::Rsa2048, "w.example").unwrap();
        let pin = spki_sha256(id.certificate.as_ref()).unwrap();
        let (client, _) = webapp_client_config(&WebTrust::SpkiPin(pin), WebTls::Tls13).unwrap();
        assert!(handshake(client, weak_server_config(&id).unwrap(), "w.example").is_err());

        let id = self_signed(KeyKind::EcdsaP384, "p.example").unwrap();
        let pin = spki_sha256(id.certificate.as_ref()).unwrap();
        let (client, _) = webapp_client_config(&WebTrust::SpkiPin(pin), WebTls::Tls13).unwrap();
        let server = server_config(&id, Versions::Tls13).unwrap();
        assert!(handshake(client, server, "p.example").is_err());
    }

    #[test]
    fn profile_is_frozen() {
        let p = webapp_provider(WebTls::Tls13);
        assert_eq!(p.cipher_suites.len(), 1);
        assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::secp256r1MLKEM768);
        let (client, _) = webapp_client_config(&WebTrust::SpkiPin([0; 32]), WebTls::Tls13).unwrap();
        assert_eq!(client.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert!(!client.enable_early_data);
    }

    #[test]
    fn spki_of_garbage_is_none() {
        assert_eq!(spki_sha256(b""), None);
        assert_eq!(spki_sha256(&[0x30, 0x03, 0x30, 0x01, 0x00]), None);
    }
}
