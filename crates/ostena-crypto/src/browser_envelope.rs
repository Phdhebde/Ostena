//! Encryption of one password to the page of a browser (ADR-0038, section
//! 13): ECDH on P-256 with an ephemeral key, HKDF-SHA-256, AES-256-GCM.
//!
//! **Classical only**, unlike [`crate::hybrid::envelope`]: `WebCrypto` has no
//! ML-KEM, and the portal does not carry one of its own. The two networks
//! it crosses are protected by hybrid TLS, and what it holds is changed
//! within the hour. It serves nothing else, and has its own suite number.
//!
//! ```text
//! envelope = suite u16 (0x0002) ‖ ephemeral point (65) ‖ ciphertext ‖ tag (16)
//! key ‖ nonce = HKDF-SHA-256(salt = "", ikm = ECDH x,
//!                            info = LABEL ‖ ephemeral point ‖ recipient point)
//! plaintext = length u16 ‖ password ‖ zeros up to PADDED
//! ```

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{ECDH_P256, PrivateKey, UnparsedPublicKey, agree};
use ostena_common::secret::SecretBytes;
use zeroize::Zeroizing;

use crate::{CryptoError, hkdf, p256};

/// The suite of these envelopes, in the list of [`crate::hybrid`].
pub const SUITE: u16 = 0x0002;
/// Bytes of the public key of the page: an uncompressed point.
pub const PUBLIC_KEY_LEN: usize = p256::PUBLIC_KEY_LEN;
/// Longest secret, in bytes.
pub const MAX_SECRET_LEN: usize = 510;
/// Every plaintext has this length: the one of the password is not told to
/// who carries the envelope.
const PADDED: usize = MAX_SECRET_LEN + 2;
/// Bytes of every envelope.
pub const ENVELOPE_LEN: usize = 2 + PUBLIC_KEY_LEN + PADDED + 16;

const LABEL: &[u8] = b"ostena/browser-envelope/v1\0";

/// The public key of a page, valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageKey([u8; PUBLIC_KEY_LEN]);

/// The key and the nonce, both used once: the ephemeral key is.
fn derive(
    shared: &[u8],
    ephemeral: &[u8],
    recipient: &[u8; PUBLIC_KEY_LEN],
) -> Result<(LessSafeKey, Nonce), CryptoError> {
    let info = [LABEL, ephemeral, recipient].concat();
    let okm = hkdf::derive(&[], &SecretBytes::from(shared.to_vec()), &info, 32 + 12)?;
    // SECRET-EXPOSURE: the derived key is handed to AES-GCM.
    #[expect(clippy::disallowed_methods)]
    let (key, nonce) = okm
        .expose_secret()
        .split_first_chunk::<32>()
        .ok_or(CryptoError::Derivation)?;
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| CryptoError::Derivation)?;
    let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CryptoError::Derivation)?;
    Ok((LessSafeKey::new(key), Nonce::assume_unique_for_key(nonce)))
}

impl PageKey {
    /// Reads an uncompressed point, on the curve.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`].
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, CryptoError> {
        p256::VerifyingKey::from_bytes(bytes)?;
        Ok(Self(*bytes))
    }

    /// The point.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0
    }

    /// Encrypts `secret` to the page; `aad` is authenticated with it.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Encrypt`] for a secret longer than
    /// [`MAX_SECRET_LEN`], [`CryptoError::Random`].
    pub fn seal(&self, secret: &SecretBytes, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut plain = Zeroizing::new([0u8; PADDED]);
        // SECRET-EXPOSURE: copied once into a buffer erased on drop.
        #[expect(clippy::disallowed_methods)]
        let value = secret.expose_secret();
        let length = u16::try_from(value.len()).map_err(|_| CryptoError::Encrypt)?;
        plain[..2].copy_from_slice(&length.to_be_bytes());
        plain
            .get_mut(2..2 + value.len())
            .ok_or(CryptoError::Encrypt)?
            .copy_from_slice(value);

        let ephemeral = PrivateKey::generate(&ECDH_P256).map_err(|_| CryptoError::Random)?;
        let point = ephemeral
            .compute_public_key()
            .map_err(|_| CryptoError::Encrypt)?;
        let (key, nonce) = agree(
            &ephemeral,
            UnparsedPublicKey::new(&ECDH_P256, &self.0),
            CryptoError::Encrypt,
            |shared| derive(shared, point.as_ref(), &self.0),
        )?;
        let tag = key
            .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut plain[..])
            .map_err(|_| CryptoError::Encrypt)?;
        Ok([
            &SUITE.to_be_bytes()[..],
            point.as_ref(),
            &plain[..],
            tag.as_ref(),
        ]
        .concat())
    }
}

/// The page, for the tests: the real one uses `WebCrypto` (`portal/src`).
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::{
        Aad, CryptoError, ECDH_P256, ENVELOPE_LEN, PUBLIC_KEY_LEN, PageKey, PrivateKey, SUITE,
        SecretBytes, UnparsedPublicKey, Zeroizing, agree, derive,
    };

    /// A key made for one display.
    pub struct Page {
        private: PrivateKey,
        /// Its public half.
        pub public: PageKey,
    }

    impl Page {
        /// Draws a key.
        ///
        /// # Errors
        ///
        /// [`CryptoError::Random`].
        pub fn generate() -> Result<Self, CryptoError> {
            let private = PrivateKey::generate(&ECDH_P256).map_err(|_| CryptoError::Random)?;
            let point = private
                .compute_public_key()
                .map_err(|_| CryptoError::Random)?;
            let point: &[u8; PUBLIC_KEY_LEN] = point
                .as_ref()
                .try_into()
                .map_err(|_| CryptoError::InvalidKey)?;
            Ok(Self {
                public: PageKey::from_bytes(point)?,
                private,
            })
        }

        /// Decrypts an envelope.
        ///
        /// # Errors
        ///
        /// [`CryptoError::Decrypt`].
        pub fn open(&self, envelope: &[u8], aad: &[u8]) -> Result<SecretBytes, CryptoError> {
            let rest = envelope
                .strip_prefix(&SUITE.to_be_bytes())
                .filter(|_| envelope.len() == ENVELOPE_LEN)
                .ok_or(CryptoError::Decrypt)?;
            let (point, sealed) = rest.split_at(PUBLIC_KEY_LEN);
            let (key, nonce) = agree(
                &self.private,
                UnparsedPublicKey::new(&ECDH_P256, point),
                CryptoError::Decrypt,
                |shared| derive(shared, point, &self.public.0),
            )?;
            let mut body = Zeroizing::new(sealed.to_vec());
            let plain = key
                .open_in_place(nonce, Aad::from(aad), &mut body)
                .map_err(|_| CryptoError::Decrypt)?;
            let (length, value) = plain.split_first_chunk::<2>().ok_or(CryptoError::Decrypt)?;
            value
                .get(..usize::from(u16::from_be_bytes(*length)))
                .map(|v| SecretBytes::from(v.to_vec()))
                .ok_or(CryptoError::Decrypt)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Page;
    use super::*;

    fn text(secret: &SecretBytes) -> Vec<u8> {
        // SECRET-EXPOSURE: throwaway test value.
        #[expect(clippy::disallowed_methods)]
        let text = secret.expose_secret().to_vec();
        text
    }

    #[test]
    fn only_the_page_opens_and_the_length_is_hidden() {
        let page = Page::generate().unwrap();
        for value in [&b"p"[..], &[b'x'; MAX_SECRET_LEN]] {
            let sealed = page
                .public
                .seal(&SecretBytes::from(value.to_vec()), b"for one")
                .unwrap();
            assert_eq!(sealed.len(), ENVELOPE_LEN);
            assert_eq!(text(&page.open(&sealed, b"for one").unwrap()), value);
            assert!(page.open(&sealed, b"for other").is_err());
            assert!(Page::generate().unwrap().open(&sealed, b"for one").is_err());
            for at in [0, 1, 2, 40, 67, 100, ENVELOPE_LEN - 1] {
                let mut altered = sealed.clone();
                altered[at] ^= 1;
                assert!(page.open(&altered, b"for one").is_err(), "{at}");
            }
        }
        let long = SecretBytes::from(vec![b'x'; MAX_SECRET_LEN + 1]);
        assert!(page.public.seal(&long, b"").is_err());
    }

    #[test]
    fn a_point_off_the_curve_is_refused() {
        let mut point = Page::generate().unwrap().public.to_bytes();
        point[64] ^= 1;
        assert!(PageKey::from_bytes(&point).is_err());
        assert!(PageKey::from_bytes(&[0; PUBLIC_KEY_LEN]).is_err());
    }
}
