//! Signature of the single-use `.rdp` files (ADR-0028, section 3).
//!
//! The `signature` property of a `.rdp` file carries a detached CMS
//! `SignedData` (RFC 5652) over the signed properties, by the key of the
//! « RDP file publisher » of the core, behind a short header. Its exact
//! form is not described by the open specifications, only by the public
//! documentation of the signing tool of the clients; it is validated in the
//! laboratory against the clients, with our own files:
//!
//! - header, little-endian: `0x00010001`, `0x00000001`, then the length of
//!   the DER `SignedData` that follows; the whole in standard base64;
//! - `SignedData` version 1, one `SignerInfo` (issuer and serial number of
//!   the publisher certificate), SHA-256, signed attributes `contentType`
//!   (`id-data`) and `messageDigest`, no content (detached), the
//!   certificate chain of the publisher.
//!
//! Algorithms are fixed (ADR-0009): ECDSA P-256 / SHA-256 by default;
//! RSA PKCS#1 v1.5 / SHA-256 with a key of 3072 to 4096 bits only as the
//! accepted fallback of 2026-12-07 (`CFG-P033`), for a client that would
//! refuse ECDSA. What is signed (the text of the properties) is written by
//! the core; this module only signs bytes.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeyPair as RsaKeyPair;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256,
};
use base64::Engine as _;
use ostena_common::secret::SecretBytes;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

use crate::tsp::der::{Reader, tag, write};

/// Smallest RSA modulus admitted for the fallback, in bits (ADR-0028).
pub const RSA_MIN_BITS: usize = 3072;
/// Largest RSA modulus admitted, in bits.
pub const RSA_MAX_BITS: usize = 4096;
/// Most certificates in the chain of the publisher.
pub const MAX_CHAIN: usize = 4;

/// Header of the `signature` value, before the DER `SignedData`.
const HEADER: [u32; 2] = [0x0001_0001, 0x0000_0001];

mod oid {
    pub(super) const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    pub(super) const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    pub(super) const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
    pub(super) const MESSAGE_DIGEST: &[u8] =
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
    pub(super) const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    pub(super) const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    pub(super) const RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
}

/// Errors of the publisher, coarse on purpose.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RdpFileError {
    /// The certificate chain is unreadable, empty, too long, or its first
    /// certificate is not the publisher's.
    #[error("certificat de l'éditeur des fichiers .rdp refusé : {0}")]
    Certificate(&'static str),
    /// The key is not of the algorithm chosen, or out of bounds.
    #[error("clé de l'éditeur des fichiers .rdp refusée : {0}")]
    Key(&'static str),
    /// The library failed to sign.
    #[error("échec de la signature du fichier .rdp")]
    Signing,
}

/// The signature algorithm of the files (`[core.rdp_files] signature`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// ECDSA P-256 / SHA-256, the default.
    EcdsaP256,
    /// RSA PKCS#1 v1.5 / SHA-256, 3072 to 4096 bits: the accepted fallback
    /// (`CFG-P033`).
    Rsa,
}

impl Algorithm {
    /// The name written in the audit chain: `ecdsa-p256-sha256` or
    /// `rsa-pkcs1-sha256`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP256 => "ecdsa-p256-sha256",
            Self::Rsa => "rsa-pkcs1-sha256",
        }
    }
}

enum Key {
    Ecdsa(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

/// The publisher of the `.rdp` files: its key and certificate chain. No
/// `Debug`, no `Clone`.
pub struct Publisher {
    key: Key,
    chain: Vec<CertificateDer<'static>>,
    /// DER `IssuerAndSerialNumber` of the publisher certificate.
    signer: Vec<u8>,
    not_after: u64,
}

/// The parts of the publisher certificate the signature needs.
struct Parsed {
    signer: Vec<u8>,
    public_key: Vec<u8>,
    not_after: u64,
}

fn parse_certificate(der: &[u8]) -> Result<Parsed, RdpFileError> {
    let bad = |_| RdpFileError::Certificate("structure X.509 illisible");
    let mut certificate = Reader::new(der);
    let mut certificate = certificate
        .nested(tag::SEQUENCE, "certificat")
        .map_err(bad)?;
    let mut tbs = certificate.nested(tag::SEQUENCE, "tbs").map_err(bad)?;
    if tbs.peek() == Some(tag::context(0)) {
        tbs.any().map_err(bad)?;
    }
    let (_, serial) = tbs.expect_whole(tag::INTEGER, "série").map_err(bad)?;
    tbs.expect(tag::SEQUENCE, "algorithme").map_err(bad)?;
    let (_, issuer) = tbs.expect_whole(tag::SEQUENCE, "émetteur").map_err(bad)?;
    tbs.expect(tag::SEQUENCE, "validité").map_err(bad)?;
    tbs.expect(tag::SEQUENCE, "sujet").map_err(bad)?;
    let mut spki = tbs.nested(tag::SEQUENCE, "clé publique").map_err(bad)?;
    spki.expect(tag::SEQUENCE, "algorithme de la clé")
        .map_err(bad)?;
    let bits = spki.expect(tag::BIT_STRING, "clé").map_err(bad)?;
    let Some((&0, public_key)) = bits.split_first() else {
        return Err(RdpFileError::Certificate("clé publique illisible"));
    };
    let (_, not_after) = crate::pki::certificate_validity(der)
        .ok_or(RdpFileError::Certificate("validité illisible"))?;
    Ok(Parsed {
        signer: write::sequence(&[issuer, serial]),
        public_key: public_key.to_vec(),
        not_after,
    })
}

impl Publisher {
    /// Reads the publisher: a PEM chain (publisher certificate first, then
    /// its authorities, at most [`MAX_CHAIN`]) and a PEM PKCS#8 key of
    /// `algorithm`, which must be the key of the first certificate.
    ///
    /// # Errors
    ///
    /// [`RdpFileError::Certificate`] or [`RdpFileError::Key`].
    pub fn from_pem(
        chain_pem: &[u8],
        key_pem: &SecretBytes,
        algorithm: Algorithm,
    ) -> Result<Self, RdpFileError> {
        let chain = CertificateDer::pem_slice_iter(chain_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| RdpFileError::Certificate("chaîne PEM illisible"))?;
        if chain.is_empty() || chain.len() > MAX_CHAIN {
            return Err(RdpFileError::Certificate(
                "un à quatre certificats attendus, l'éditeur d'abord",
            ));
        }
        // SECRET-EXPOSURE: the PEM document is decoded and parsed by aws-lc-rs.
        #[expect(clippy::disallowed_methods)]
        let pkcs8 = PrivatePkcs8KeyDer::from_pem_slice(key_pem.expose_secret())
            .map_err(|_| RdpFileError::Key("clé privée PKCS#8 PEM illisible"))?;
        let key = match algorithm {
            Algorithm::EcdsaP256 => Key::Ecdsa(
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.secret_pkcs8_der())
                    .map_err(|_| RdpFileError::Key("clé ECDSA P-256 attendue"))?,
            ),
            Algorithm::Rsa => {
                let pair = RsaKeyPair::from_pkcs8(pkcs8.secret_pkcs8_der())
                    .map_err(|_| RdpFileError::Key("clé RSA attendue"))?;
                let bits = pair.public_modulus_len() * 8;
                if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits) {
                    return Err(RdpFileError::Key("module RSA de 3072 à 4096 bits attendu"));
                }
                Key::Rsa(pair)
            }
        };
        let parsed = parse_certificate(&chain[0])?;
        let public = match &key {
            Key::Ecdsa(pair) => pair.public_key().as_ref().to_vec(),
            Key::Rsa(pair) => pair.public_key().as_ref().to_vec(),
        };
        if public != parsed.public_key {
            return Err(RdpFileError::Key(
                "la clé n'est pas celle du premier certificat",
            ));
        }
        Ok(Self {
            key,
            chain,
            signer: parsed.signer,
            not_after: parsed.not_after,
        })
    }

    /// The algorithm of the key.
    pub fn algorithm(&self) -> Algorithm {
        match self.key {
            Key::Ecdsa(_) => Algorithm::EcdsaP256,
            Key::Rsa(_) => Algorithm::Rsa,
        }
    }

    /// The public key of an ECDSA publisher, for the rule « one key, one
    /// use » of the core; none for RSA.
    pub fn p256_public_key(&self) -> Option<crate::p256::VerifyingKey> {
        match &self.key {
            Key::Ecdsa(pair) => pair
                .public_key()
                .as_ref()
                .try_into()
                .ok()
                .and_then(|bytes| crate::p256::VerifyingKey::from_bytes(bytes).ok()),
            Key::Rsa(_) => None,
        }
    }

    /// End of validity of the publisher certificate, Unix seconds.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// The publisher certificate.
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.chain[0]
    }

    fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>, RdpFileError> {
        let rng = SystemRandom::new();
        match &self.key {
            Key::Ecdsa(pair) => pair
                .sign(&rng, message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| RdpFileError::Signing),
            Key::Rsa(pair) => {
                let mut out = vec![0u8; pair.public_modulus_len()];
                pair.sign(&RSA_PKCS1_SHA256, &rng, message, &mut out)
                    .map_err(|_| RdpFileError::Signing)?;
                Ok(out)
            }
        }
    }

    /// The detached DER `SignedData` of `content`.
    ///
    /// # Errors
    ///
    /// [`RdpFileError::Signing`].
    pub fn signed_data(&self, content: &[u8]) -> Result<Vec<u8>, RdpFileError> {
        let digest = crate::sha256::digest(content);
        let sha256 = write::sequence(&[&write::oid(oid::SHA256)]);
        let attributes = [
            write::sequence(&[
                &write::oid(oid::CONTENT_TYPE),
                &write::element(tag::SET, &write::oid(oid::DATA)),
            ]),
            write::sequence(&[
                &write::oid(oid::MESSAGE_DIGEST),
                &write::element(tag::SET, &write::octets(&digest)),
            ]),
        ];
        // DER: the elements of a SET OF in the order of their encodings.
        let mut sorted: Vec<&[u8]> = attributes.iter().map(Vec::as_slice).collect();
        sorted.sort_unstable();
        let content_of_set = sorted.concat();
        // Signed over the SET tag (RFC 5652, 5.4), sent as [0] IMPLICIT.
        let signature = self.sign_raw(&write::element(tag::SET, &content_of_set))?;
        let signature_algorithm = match self.key {
            Key::Ecdsa(_) => write::sequence(&[&write::oid(oid::ECDSA_SHA256)]),
            Key::Rsa(_) => write::sequence(&[
                &write::oid(oid::RSA_SHA256),
                &write::element(tag::NULL, &[]),
            ]),
        };
        let signer_info = write::sequence(&[
            &write::unsigned(&[1]),
            &self.signer,
            &sha256,
            &write::element(tag::context(0), &content_of_set),
            &signature_algorithm,
            &write::octets(&signature),
        ]);
        let certificates: Vec<&[u8]> = self.chain.iter().map(AsRef::as_ref).collect();
        let signed_data = write::sequence(&[
            &write::unsigned(&[1]),
            &write::element(tag::SET, &sha256),
            &write::sequence(&[&write::oid(oid::DATA)]),
            &write::element(tag::context(0), &certificates.concat()),
            &write::element(tag::SET, &signer_info),
        ]);
        Ok(write::sequence(&[
            &write::oid(oid::SIGNED_DATA),
            &write::element(tag::context(0), &signed_data),
        ]))
    }

    /// The value of the `signature` property for the signed text
    /// `content`: the header and the detached `SignedData`, in base64.
    ///
    /// # Errors
    ///
    /// [`RdpFileError::Signing`].
    pub fn sign(&self, content: &[u8]) -> Result<String, RdpFileError> {
        let der = self.signed_data(content)?;
        let len = u32::try_from(der.len()).map_err(|_| RdpFileError::Signing)?;
        let mut blob = Vec::with_capacity(12 + der.len());
        for word in HEADER.iter().chain(std::iter::once(&len)) {
            blob.extend_from_slice(&word.to_le_bytes());
        }
        blob.extend_from_slice(&der);
        Ok(base64::engine::general_purpose::STANDARD.encode(blob))
    }
}

#[cfg(test)]
mod tests;
