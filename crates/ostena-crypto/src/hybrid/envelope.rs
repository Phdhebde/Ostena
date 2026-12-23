//! Hybrid envelope: a small secret encrypted to a recipient that holds an
//! ML-KEM-768 key and a P-256 key.
//!
//! **Construction.** The KEM follows the UG framework of
//! draft-irtf-cfrg-hybrid-kems-12 (§ 5.3: a post-quantum KEM and a nominal
//! group, universal combiner, § 5.1.3), whose combiner hashes everything:
//!
//! ```text
//! ss_PQ, ct_PQ = ML-KEM-768.Encaps(ek_PQ)
//! ss_T         = x coordinate of ECDH(ephemeral, ek_T)   ct_T = ephemeral point
//! input        = ss_PQ ‖ ss_T ‖ ct_PQ ‖ ct_T ‖ ek_PQ ‖ ek_T ‖ label
//! key ‖ nonce  = HKDF-SHA-256(salt = "", IKM = input, info = INFO, L = 32 + 12)
//! label        = "ostena/hybrid-envelope/v1" ‖ envelope header (version, kind, suite)
//! ciphertext   = AES-256-GCM(key, nonce, aad = caller's, secret)
//! ```
//!
//! Every field of `input` has a fixed length, so two different inputs never
//! give the same bytes; `INFO` is constant. The key and the nonce are used
//! once: both derive from a fresh ephemeral key and a fresh encapsulation.
//!
//! The draft leaves the KDF to its instantiations; HKDF-SHA-256 is the one
//! of ADR-0009. The label is private to this project, not one of the
//! registry of the draft: this is no interoperable suite.
//!
//! The length of the secret is not hidden. The envelope does not
//! authenticate its sender: anyone who knows the public key can make one.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{ECDH_P256, PrivateKey, UnparsedPublicKey, agree};
use aws_lc_rs::encoding::{AsBigEndian, EcPrivateKeyBin};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use ostena_common::secret::SecretBytes;

use super::{HEADER_LEN, Kind, two};
use crate::CryptoError;
use crate::p256;

const EK_LEN: usize = 1184;
const DK_LEN: usize = 2400;
const CT_LEN: usize = 1088;
const POINT_LEN: usize = p256::PUBLIC_KEY_LEN;
const SCALAR_LEN: usize = 32;
const SHARED_LEN: usize = 32;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Bytes of the encoded secret vector at the start of a decapsulation key;
/// the encapsulation key follows it (FIPS 203, algorithm 16).
const DK_VECTOR_LEN: usize = 1152;

/// Bytes of an encoded recipient public key.
pub const PUBLIC_KEY_LEN: usize = HEADER_LEN + EK_LEN + POINT_LEN;
/// Bytes of an encoded recipient private key.
pub const PRIVATE_KEY_LEN: usize = HEADER_LEN + DK_LEN + SCALAR_LEN;
/// Bytes added to the secret.
pub const OVERHEAD: usize = HEADER_LEN + CT_LEN + POINT_LEN + TAG_LEN;
/// Largest secret of an envelope: keys and passwords, not files.
pub const MAX_SECRET_LEN: usize = 64 * 1024;

const LABEL: &[u8] = b"ostena/hybrid-envelope/v1";
const INFO: &[u8] = b"ostena/hybrid-envelope/v1 key nonce";

/// Whether 12-bit packed ML-KEM coefficients are all below q = 3329 (the
/// modulus check of FIPS 203, § 7.2). No early exit: also used on the
/// secret vector.
fn reduced(packed: &[u8]) -> bool {
    let mut over = 0u16;
    for b in packed.as_chunks::<3>().0 {
        let first = u16::from(b[0]) | (u16::from(b[1] & 0x0f) << 8);
        let second = u16::from(b[1] >> 4) | (u16::from(b[2]) << 4);
        // The subtraction borrows, setting the high bit, when x > 3328.
        over |= 3328u16.wrapping_sub(first) | 3328u16.wrapping_sub(second);
    }
    over >> 15 == 0
}

/// The public key of a recipient, checked when decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientPublicKey {
    kem: Box<[u8; EK_LEN]>,
    point: [u8; POINT_LEN],
}

impl RecipientPublicKey {
    /// Decodes a public key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for another header or length, a
    /// non-canonical ML-KEM key or a point that is not on the curve.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (kem, point) = Kind::RecipientPublic
            .body(bytes)
            .and_then(two::<EK_LEN, POINT_LEN>)
            .ok_or(CryptoError::InvalidKey)?;
        Self::from_parts(kem, point)
    }

    fn from_parts(kem: &[u8; EK_LEN], point: &[u8; POINT_LEN]) -> Result<Self, CryptoError> {
        if !reduced(&kem[..DK_VECTOR_LEN]) {
            return Err(CryptoError::InvalidKey);
        }
        p256::VerifyingKey::from_bytes(point)?;
        Ok(Self {
            kem: Box::new(*kem),
            point: *point,
        })
    }

    /// The encoding, [`PUBLIC_KEY_LEN`] bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            &Kind::RecipientPublic.header()[..],
            &self.kem[..],
            &self.point,
        ]
        .concat()
    }

    /// Encrypts `secret` to this recipient, bound to `aad`: the envelope
    /// opens only with the same `aad`, which it does not carry.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`], or [`CryptoError::Encrypt`] if the secret is
    /// longer than [`MAX_SECRET_LEN`] or the library fails.
    pub fn seal(&self, secret: &SecretBytes, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        // SECRET-EXPOSURE: copied once into the envelope, encrypted in place.
        #[expect(clippy::disallowed_methods)]
        let plain = secret.expose_secret();
        if plain.len() > MAX_SECRET_LEN {
            return Err(CryptoError::Encrypt);
        }

        let (ct, shared_pq) = EncapsulationKey::new(&ML_KEM_768, &self.kem[..])
            .map_err(|_| CryptoError::Encrypt)?
            .encapsulate()
            .map_err(|_| CryptoError::Encrypt)?;
        let ephemeral = PrivateKey::generate(&ECDH_P256).map_err(|_| CryptoError::Random)?;
        let ephemeral_point = ephemeral
            .compute_public_key()
            .map_err(|_| CryptoError::Encrypt)?;
        let (key, nonce) = agree(
            &ephemeral,
            UnparsedPublicKey::new(&ECDH_P256, &self.point),
            CryptoError::Encrypt,
            |shared_t| {
                combine(
                    shared_pq.as_ref(),
                    shared_t,
                    ct.as_ref(),
                    ephemeral_point.as_ref(),
                    self,
                )
            },
        )?;

        let start = HEADER_LEN + CT_LEN + POINT_LEN;
        // The exact size: the plaintext is never left behind by a growth.
        let mut out = Vec::with_capacity(OVERHEAD + plain.len());
        out.extend_from_slice(&Kind::Envelope.header());
        out.extend_from_slice(ct.as_ref());
        out.extend_from_slice(ephemeral_point.as_ref());
        debug_assert_eq!(out.len(), start);
        out.extend_from_slice(plain);
        let Ok(tag) =
            key.seal_in_place_separate_tag(nonce, Aad::from(aad), out.split_at_mut(start).1)
        else {
            zeroize::Zeroize::zeroize(&mut out);
            return Err(CryptoError::Encrypt);
        };
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }
}

/// The private key of a recipient. No `Debug`, no `Clone`.
pub struct RecipientKey {
    kem: DecapsulationKey,
    ecdh: PrivateKey,
    public: RecipientPublicKey,
}

impl RecipientKey {
    /// Generates a key and returns it with its encoding, to be stored as a
    /// secret.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] if the generation fails.
    pub fn generate() -> Result<(Self, SecretBytes), CryptoError> {
        let kem = DecapsulationKey::generate(&ML_KEM_768)
            .and_then(|k| k.key_bytes())
            .map_err(|_| CryptoError::Random)?;
        let scalar: EcPrivateKeyBin<'_> = PrivateKey::generate(&ECDH_P256)
            .and_then(|k| k.as_be_bytes())
            .map_err(|_| CryptoError::Random)?;
        let mut bytes = Vec::with_capacity(PRIVATE_KEY_LEN);
        bytes.extend_from_slice(&Kind::RecipientPrivate.header());
        bytes.extend_from_slice(kem.as_ref());
        bytes.extend_from_slice(scalar.as_ref());
        let bytes = SecretBytes::from(bytes);
        Ok((Self::from_bytes(&bytes)?, bytes))
    }

    /// Loads a key from its encoding. The public key is recomputed, and a
    /// trial encapsulation checks that the ML-KEM halves belong together: a
    /// damaged key is refused here, not at the first envelope. (The
    /// implicit rejection seed, the last 32 bytes of the ML-KEM key, has
    /// nothing to be checked against.)
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`].
    pub fn from_bytes(bytes: &SecretBytes) -> Result<Self, CryptoError> {
        // SECRET-EXPOSURE: the two private keys are parsed by aws-lc-rs.
        #[expect(clippy::disallowed_methods)]
        let raw = bytes.expose_secret();
        let (dk, scalar) = Kind::RecipientPrivate
            .body(raw)
            .and_then(two::<DK_LEN, SCALAR_LEN>)
            .ok_or(CryptoError::InvalidKey)?;
        let (vector, rest) = dk.split_at(DK_VECTOR_LEN);
        let ek: &[u8; EK_LEN] = rest.first_chunk().ok_or(CryptoError::InvalidKey)?;
        if !reduced(vector) || !p256::is_scalar(scalar) {
            return Err(CryptoError::InvalidKey);
        }
        let ecdh = PrivateKey::from_private_key(&ECDH_P256, scalar)
            .map_err(|_| CryptoError::InvalidKey)?;
        let point = ecdh
            .compute_public_key()
            .map_err(|_| CryptoError::InvalidKey)?;
        let point = point
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError::InvalidKey)?;
        let public = RecipientPublicKey::from_parts(ek, point)?;

        let kem = DecapsulationKey::new(&ML_KEM_768, dk).map_err(|_| CryptoError::InvalidKey)?;
        let (ct, sent) = EncapsulationKey::new(&ML_KEM_768, ek)
            .map_err(|_| CryptoError::InvalidKey)?
            .encapsulate()
            .map_err(|_| CryptoError::InvalidKey)?;
        let received = kem
            .decapsulate(Ciphertext::from(ct.as_ref()))
            .map_err(|_| CryptoError::InvalidKey)?;
        if !crate::constant_time_eq(sent.as_ref(), received.as_ref()) {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self { kem, ecdh, public })
    }

    /// The matching public key.
    #[must_use]
    pub fn public_key(&self) -> &RecipientPublicKey {
        &self.public
    }

    /// Decrypts an envelope sealed to this key with the same `aad`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Decrypt`], whatever the reason.
    pub fn open(&self, envelope: &[u8], aad: &[u8]) -> Result<SecretBytes, CryptoError> {
        let (ct, rest) = Kind::Envelope
            .body(envelope)
            .and_then(<[u8]>::split_first_chunk::<CT_LEN>)
            .ok_or(CryptoError::Decrypt)?;
        let (point, sealed) = rest
            .split_first_chunk::<POINT_LEN>()
            .ok_or(CryptoError::Decrypt)?;
        if sealed.len() < TAG_LEN || sealed.len() > MAX_SECRET_LEN + TAG_LEN {
            return Err(CryptoError::Decrypt);
        }
        // Uncompressed and on the curve, before the private key is used.
        p256::VerifyingKey::from_bytes(point).map_err(|_| CryptoError::Decrypt)?;

        // An altered ciphertext gives an unrelated secret (implicit
        // rejection), then the tag does not verify.
        let shared_pq = self
            .kem
            .decapsulate(Ciphertext::from(&ct[..]))
            .map_err(|_| CryptoError::Decrypt)?;
        let (key, nonce) = agree(
            &self.ecdh,
            UnparsedPublicKey::new(&ECDH_P256, point),
            CryptoError::Decrypt,
            |shared_t| combine(shared_pq.as_ref(), shared_t, ct, point, &self.public),
        )
        .map_err(|_| CryptoError::Decrypt)?;

        let mut body = zeroize::Zeroizing::new(sealed.to_vec());
        let plain = key
            .open_in_place(nonce, Aad::from(aad), &mut body)
            .map_err(|_| CryptoError::Decrypt)?;
        Ok(SecretBytes::from(plain.to_vec()))
    }
}

/// The universal combiner, then the single-use key and nonce (module
/// documentation).
fn combine(
    shared_pq: &[u8],
    shared_t: &[u8],
    ct_pq: &[u8],
    ct_t: &[u8],
    recipient: &RecipientPublicKey,
) -> Result<(LessSafeKey, Nonce), CryptoError> {
    let header = Kind::Envelope.header();
    let parts = [
        (shared_pq, SHARED_LEN),
        (shared_t, SHARED_LEN),
        (ct_pq, CT_LEN),
        (ct_t, POINT_LEN),
        (&recipient.kem[..], EK_LEN),
        (&recipient.point, POINT_LEN),
        (LABEL, LABEL.len()),
        (&header, HEADER_LEN),
    ];
    // The exact size: the shared secrets are never left behind by a growth.
    let mut input = Vec::with_capacity(parts.iter().map(|(_, len)| len).sum());
    let mut exact = true;
    for (part, len) in parts {
        exact &= part.len() == len;
        input.extend_from_slice(part);
    }
    let input = SecretBytes::from(input);
    // The encoding is unambiguous only with fixed lengths.
    if !exact {
        return Err(CryptoError::Derivation);
    }
    let okm = crate::hkdf::derive(&[], &input, INFO, KEY_LEN + NONCE_LEN)?;
    // SECRET-EXPOSURE: the derived key is handed to AES-GCM.
    #[expect(clippy::disallowed_methods)]
    let (key, nonce) =
        two::<KEY_LEN, NONCE_LEN>(okm.expose_secret()).ok_or(CryptoError::Derivation)?;
    let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CryptoError::Derivation)?;
    Ok((LessSafeKey::new(key), Nonce::assume_unique_for_key(*nonce)))
}

#[cfg(test)]
mod tests;
