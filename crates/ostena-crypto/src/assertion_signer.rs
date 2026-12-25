//! The signature of the assertions Ostena gives to the applications that
//! trust it (ADR-0047): ID tokens, logout tokens and SAML messages.
//!
//! - ECDSA P-256 / SHA-256 by default;
//! - RSASSA-PKCS1-v1_5 / SHA-256 with a key of 3072 to 4096 bits, for the
//!   applications that verify nothing else: an accepted deviation (ADR-0009,
//!   2026-12-25), admitted application by application by the caller.
//!
//! An assertion lives a few minutes: no post-quantum signature here.

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeyPair as RsaKeyPair;
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_common::secret::SecretBytes;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::pem::PemObject as _;

use crate::assertion::{Algorithm, PublicKey};
use crate::{CryptoError, p256, sha256};

/// Smallest RSA modulus that signs, in bits.
pub const RSA_MIN_BITS: usize = 3072;
/// Largest RSA modulus that signs, in bits.
pub const RSA_MAX_BITS: usize = 4096;

enum Key {
    P256(p256::SigningKey),
    Rsa(RsaKeyPair),
}

/// A signing key of the assertions, and its public side.
pub struct AssertionSigner {
    key: Key,
    public: PublicKey,
    kid: String,
}

impl std::fmt::Debug for AssertionSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssertionSigner")
            .field("algorithm", &self.algorithm())
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// The public members of a key as a JSON Web Key, in the order of RFC 7638.
fn jwk_members(key: &PublicKey) -> String {
    match key {
        PublicKey::P256(point) => format!(
            r#""crv":"P-256","kty":"EC","x":"{}","y":"{}""#,
            URL_SAFE_NO_PAD.encode(&point[1..33]),
            URL_SAFE_NO_PAD.encode(&point[33..])
        ),
        PublicKey::Rsa { n, e } => format!(
            r#""e":"{}","kty":"RSA","n":"{}""#,
            URL_SAFE_NO_PAD.encode(e),
            URL_SAFE_NO_PAD.encode(n)
        ),
    }
}

/// The thumbprint of `key` (RFC 7638, SHA-256, base64url).
#[must_use]
pub fn thumbprint(key: &PublicKey) -> String {
    URL_SAFE_NO_PAD.encode(sha256::digest(
        format!("{{{}}}", jwk_members(key)).as_bytes(),
    ))
}

impl AssertionSigner {
    /// A key from its PEM PKCS#8 document: ECDSA P-256, or RSA of
    /// [`RSA_MIN_BITS`] to [`RSA_MAX_BITS`].
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for anything else.
    pub fn from_pem(pem: &SecretBytes) -> Result<Self, CryptoError> {
        if let Ok(key) = crate::pki::signing_key_from_pem(pem) {
            return Self::from_p256(key);
        }
        // SECRET-EXPOSURE: the PEM document is decoded and parsed by
        // aws-lc-rs.
        #[expect(clippy::disallowed_methods)]
        let pkcs8 = PrivatePkcs8KeyDer::from_pem_slice(pem.expose_secret())
            .map_err(|_| CryptoError::InvalidKey)?;
        let pair = RsaKeyPair::from_pkcs8(pkcs8.secret_pkcs8_der())
            .map_err(|_| CryptoError::InvalidKey)?;
        if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&(pair.public_modulus_len() * 8)) {
            return Err(CryptoError::InvalidKey);
        }
        let spki = pair
            .public_key()
            .as_der()
            .map_err(|_| CryptoError::InvalidKey)?;
        let public = PublicKey::from_spki(spki.as_ref())?;
        Ok(Self {
            key: Key::Rsa(pair),
            kid: thumbprint(&public),
            public,
        })
    }

    /// A P-256 key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] if its public point cannot be read.
    pub fn from_p256(key: p256::SigningKey) -> Result<Self, CryptoError> {
        let public = PublicKey::p256_point(&key.verifying_key().to_bytes())?;
        Ok(Self {
            key: Key::P256(key),
            kid: thumbprint(&public),
            public,
        })
    }

    /// The algorithm of the key: `ES256` or `RS256`.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        match self.key {
            Key::P256(_) => Algorithm::Es256,
            Key::Rsa(_) => Algorithm::Rs256,
        }
    }

    /// The public key.
    #[must_use]
    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The public key of a P-256 signer, for the rule « one key, one use ».
    #[must_use]
    pub fn p256_public(&self) -> Option<p256::VerifyingKey> {
        match &self.key {
            Key::P256(key) => Some(key.verifying_key()),
            Key::Rsa(_) => None,
        }
    }

    /// Its identifier: the thumbprint of the public key (RFC 7638).
    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The public key as a JSON Web Key, with its `kid`, `use` and `alg`.
    #[must_use]
    pub fn jwk(&self) -> String {
        format!(
            r#"{{{},"alg":"{}","kid":"{}","use":"sig"}}"#,
            jwk_members(&self.public),
            self.algorithm().jose(),
            self.kid
        )
    }

    /// The signature of `message`: `r ‖ s` for ECDSA, as JWS and XML
    /// signature write it.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Signing`] if the library fails.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match &self.key {
            Key::P256(key) => Ok(key.sign(message)?.to_bytes().to_vec()),
            Key::Rsa(pair) => {
                let mut out = vec![0; pair.public_modulus_len()];
                pair.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), message, &mut out)
                    .map_err(|_| CryptoError::Signing)?;
                Ok(out)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rsa::KeySize;

    use super::*;
    use crate::assertion::{EcdsaFormat, verify};

    fn rsa_pem(size: KeySize) -> SecretBytes {
        let pair = RsaKeyPair::generate(size).unwrap();
        let der: aws_lc_rs::encoding::Pkcs8V1Der<'_> = pair.as_der().unwrap();
        let body = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
        SecretBytes::from(
            format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n")
                .into_bytes(),
        )
    }

    #[test]
    fn each_kind_of_key_signs_what_its_public_key_verifies() {
        let (p256, _) = p256::SigningKey::generate().unwrap();
        for signer in [
            AssertionSigner::from_p256(p256).unwrap(),
            AssertionSigner::from_pem(&rsa_pem(KeySize::Rsa3072)).unwrap(),
        ] {
            let signature = signer.sign(b"message").unwrap();
            let algorithm = signer.algorithm();
            let check = |message: &[u8]| {
                verify(
                    signer.public(),
                    algorithm,
                    EcdsaFormat::Fixed,
                    message,
                    &signature,
                )
            };
            check(b"message").unwrap();
            assert!(check(b"messagf").is_err());
            assert!(signer.jwk().contains(signer.kid()));
            assert_eq!(signer.kid().len(), 43);
            assert_eq!(signer.p256_public().is_some(), !algorithm.is_rsa());
        }
    }

    #[test]
    fn a_short_rsa_key_never_signs() {
        assert!(AssertionSigner::from_pem(&rsa_pem(KeySize::Rsa2048)).is_err());
        assert!(AssertionSigner::from_pem(&SecretBytes::from(b"x".to_vec())).is_err());
    }

    #[test]
    fn the_thumbprint_is_the_one_of_the_rfc() {
        // RFC 7638, section 3.1.
        let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
        let key = PublicKey::rsa(&URL_SAFE_NO_PAD.decode(n).unwrap(), &[1, 0, 1]).unwrap();
        assert_eq!(
            thumbprint(&key),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }
}
