//! The `tls-server-end-point` channel binding (RFC 5929, section 4): what
//! ties an authentication played inside TLS to the certificate of the
//! server, so that it cannot be relayed to another one. The agent gives it
//! to the RD Gateway it goes through (ADR-0049, section 2).

use aws_lc_rs::digest::{Algorithm, SHA256, SHA384, SHA512, digest};
use rustls::pki_types::CertificateDer;

use super::TlsError;
use crate::tsp::der::{Reader, tag};

/// `rsassaPss`, whose hash is in its parameters.
const RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
/// The signature algorithms whose hash is SHA-384: `sha384WithRSAEncryption`
/// and `ecdsa-with-SHA384`.
const WITH_SHA384: [&[u8]; 2] = [
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c],
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03],
];
/// Those whose hash is SHA-512.
const WITH_SHA512: [&[u8]; 2] = [
    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d],
    &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04],
];
/// `id-sha384` and `id-sha512`.
const ID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const ID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

/// The binding to the server whose certificate is `certificate`:
/// `tls-server-end-point:`, then the hash of the certificate by the hash of
/// its signature (SHA-256 in place of an older one).
///
/// # Errors
///
/// [`TlsError::Pem`] if the certificate cannot be read.
pub fn server_end_point(certificate: &CertificateDer<'_>) -> Result<Vec<u8>, TlsError> {
    let hash = signature_hash(certificate).ok_or(TlsError::Pem("certificat du serveur"))?;
    let mut binding = b"tls-server-end-point:".to_vec();
    binding.extend_from_slice(digest(hash, certificate).as_ref());
    Ok(binding)
}

fn signature_hash(certificate: &[u8]) -> Option<&'static Algorithm> {
    let mut whole = Reader::new(certificate);
    let mut parts = Reader::new(whole.expect(tag::SEQUENCE, "certificat").ok()?);
    parts.expect(tag::SEQUENCE, "tbsCertificate").ok()?;
    let mut algorithm = Reader::new(parts.expect(tag::SEQUENCE, "algorithme").ok()?);
    let oid = algorithm.expect(tag::OID, "algorithme").ok()?;
    if oid == RSASSA_PSS {
        let parameters = algorithm.expect(tag::SEQUENCE, "paramètres").ok()?;
        // The hash comes first; MGF1 then names the same one.
        let names = |id: &[u8]| parameters.windows(id.len()).any(|w| w == id);
        return Some(match (names(ID_SHA384), names(ID_SHA512)) {
            (true, _) => &SHA384,
            (_, true) => &SHA512,
            _ => &SHA256,
        });
    }
    Some(if WITH_SHA384.contains(&oid) {
        &SHA384
    } else if WITH_SHA512.contains(&oid) {
        &SHA512
    } else {
        &SHA256
    })
}

#[cfg(test)]
mod tests {
    use super::super::target::testing::{KeyKind, self_signed};
    use super::*;

    const PREFIX: usize = "tls-server-end-point:".len();

    #[test]
    fn the_hash_is_the_one_of_the_signature() {
        for (kind, hash) in [
            (KeyKind::Rsa2048, &SHA256),
            (KeyKind::EcdsaP256, &SHA256),
            (KeyKind::EcdsaP384, &SHA384),
        ] {
            let identity = self_signed(kind, "rdgw.corp.test").unwrap();
            let certificate = identity.certificate;
            let binding = server_end_point(&certificate).unwrap();
            assert!(binding.starts_with(b"tls-server-end-point:"));
            assert_eq!(&binding[PREFIX..], digest(hash, &certificate).as_ref());
        }
    }

    /// The outside of a certificate signed by `algorithm` (OID, then
    /// parameters).
    fn signed_by(oid: &[u8], parameters: &[u8]) -> Vec<u8> {
        let element = |tag: u8, content: &[u8]| {
            let mut out = vec![tag, u8::try_from(content.len()).unwrap()];
            out.extend_from_slice(content);
            out
        };
        let algorithm = [element(tag::OID, oid), parameters.to_vec()].concat();
        let parts = [
            element(tag::SEQUENCE, &[]),
            element(tag::SEQUENCE, &algorithm),
            element(tag::BIT_STRING, &[0]),
        ];
        element(tag::SEQUENCE, &parts.concat())
    }

    #[test]
    fn pss_names_its_hash_in_its_parameters() {
        for (id, hash) in [
            (ID_SHA384, &SHA384),
            (ID_SHA512, &SHA512),
            (&ID_SHA384[..8], &SHA256),
        ] {
            let mut parameters = vec![tag::SEQUENCE, u8::try_from(id.len()).unwrap()];
            parameters.extend_from_slice(id);
            let certificate = signed_by(RSASSA_PSS, &parameters);
            assert_eq!(signature_hash(&certificate), Some(hash));
        }
        for oid in WITH_SHA512 {
            assert_eq!(signature_hash(&signed_by(oid, &[])), Some(&SHA512));
        }
    }

    #[test]
    fn what_is_not_a_certificate_is_refused() {
        for bad in [&b""[..], b"\x30\x00", b"\x30\x02\x30\x00", b"x"] {
            assert!(server_end_point(&CertificateDer::from(bad.to_vec())).is_err());
        }
    }
}
