//! The proof-of-possession key of one connection to a Windows machine joined
//! to Entra ID ([MS-RDPBCGR] 5.4.5.4, ADR-0049 section 3): RSA-2048, `RS256`,
//! both imposed by Microsoft — an accepted deviation of ADR-0009, for this
//! use only.
//!
//! The key is drawn in memory for one session and never written: it signs
//! the assertion that shows an access token of a few minutes to one machine.

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{KeyPair as _, RSA_PKCS1_SHA256};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::assertion::PublicKey;
use crate::{CryptoError, sha256};

/// A key of one connection.
pub struct PopKey {
    pair: KeyPair,
    modulus: String,
    exponent: String,
}

impl std::fmt::Debug for PopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PopKey").finish_non_exhaustive()
    }
}

impl PopKey {
    /// Draws a key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] if the library fails.
    pub fn generate() -> Result<Self, CryptoError> {
        let pair = KeyPair::generate(KeySize::Rsa2048).map_err(|_| CryptoError::InvalidKey)?;
        let spki = pair
            .public_key()
            .as_der()
            .map_err(|_| CryptoError::InvalidKey)?;
        let PublicKey::Rsa { n, e } = PublicKey::from_spki(spki.as_ref())? else {
            return Err(CryptoError::InvalidKey);
        };
        Ok(Self {
            modulus: URL_SAFE_NO_PAD.encode(&n),
            exponent: URL_SAFE_NO_PAD.encode(&e),
            pair,
        })
    }

    /// The public key as a JSON Web Key (RFC 7517), members in the order of
    /// RFC 7638.
    #[must_use]
    pub fn jwk(&self) -> String {
        format!(
            r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#,
            self.exponent, self.modulus
        )
    }

    /// Its thumbprint (RFC 7638, SHA-256, base64url).
    #[must_use]
    pub fn thumbprint(&self) -> String {
        URL_SAFE_NO_PAD.encode(sha256::digest(self.jwk().as_bytes()))
    }

    /// The compact JWS (RFC 7515) of `payload`: `RS256`, the thumbprint as
    /// `kid`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Signing`] if the library fails.
    pub fn sign_compact(&self, payload: &[u8]) -> Result<String, CryptoError> {
        let header = format!(r#"{{"alg":"RS256","kid":"{}"}}"#, self.thumbprint());
        let mut out = URL_SAFE_NO_PAD.encode(header);
        out.push('.');
        URL_SAFE_NO_PAD.encode_string(payload, &mut out);
        let mut signature = vec![0; self.pair.public_modulus_len()];
        self.pair
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                out.as_bytes(),
                &mut signature,
            )
            .map_err(|_| CryptoError::Signing)?;
        out.push('.');
        URL_SAFE_NO_PAD.encode_string(&signature, &mut out);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assertion::{Algorithm, EcdsaFormat, verify};

    fn decoded(text: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(text).unwrap()
    }

    #[test]
    fn a_signature_verifies_with_the_published_key() {
        let key = PopKey::generate().unwrap();
        let jws = key.sign_compact(b"{\"ts\":\"1\"}").unwrap();
        let (signed, signature) = jws.rsplit_once('.').unwrap();
        let public = PublicKey::rsa(&decoded(&key.modulus), &decoded(&key.exponent)).unwrap();
        let check = |message: &[u8]| {
            verify(
                &public,
                Algorithm::Rs256,
                EcdsaFormat::Fixed,
                message,
                &decoded(signature),
            )
        };
        check(signed.as_bytes()).unwrap();
        check(b"other").unwrap_err();
        let (header, payload) = signed.split_once('.').unwrap();
        assert_eq!(decoded(payload), b"{\"ts\":\"1\"}");
        let header = String::from_utf8(decoded(header)).unwrap();
        assert!(header.contains(&key.thumbprint()));
    }

    #[test]
    fn keys_are_new_and_hidden() {
        let (a, b) = (PopKey::generate().unwrap(), PopKey::generate().unwrap());
        assert_ne!(a.thumbprint(), b.thumbprint());
        assert_eq!(decoded(&a.modulus).len(), 256);
        assert_eq!(a.exponent, "AQAB");
        assert_eq!(format!("{a:?}"), "PopKey { .. }");
    }
}
