//! Hybrid signature: ML-DSA-65 (FIPS 204) signs the message, then ECDSA
//! P-256 / SHA-256 signs the pair (message, ML-DSA signature). Valid only if
//! both verify (ADR-0009; [PG-083] § 2.2.3, hybridation by concatenation).
//!
//! What is signed is never the bare message:
//!
//! ```text
//! M'        = "ostena/hybrid-signature/v1" ‖ signature header ‖ key id (32)
//!             ‖ context length u8 ‖ context ‖ message
//! sig_PQ    = ML-DSA-65.Sign(M', ctx = "")
//! sig_T     = ECDSA-P256-SHA256.Sign(M' ‖ sig_PQ)
//! key id    = SHA-256(encoded hybrid verifying key)
//! ```
//!
//! The prefix keeps a component signature from passing for a signature of
//! that algorithm alone. The key id binds both public keys: halves taken
//! from two hybrid keys do not make a third one under which an existing
//! signature verifies. The caller's context separates the uses (audit head,
//! release…). `sig_PQ` has a fixed length, so `M' ‖ sig_PQ` splits one way.
//!
//! aws-lc-rs exposes ML-DSA without the context string of FIPS 204: the
//! domain is in the message.

use aws_lc_rs::signature::{KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, ParsedPublicKey, PqdsaKeyPair};
use ostena_common::secret::SecretBytes;

use super::{HEADER_LEN, Kind, two};
use crate::CryptoError;
use crate::p256;

const PQ_KEY_LEN: usize = 1952;
const PQ_SIGNATURE_LEN: usize = 3309;
const SEED_LEN: usize = 32;
const SCALAR_LEN: usize = 32;

/// Bytes of an encoded verifying key.
pub const PUBLIC_KEY_LEN: usize = HEADER_LEN + PQ_KEY_LEN + p256::PUBLIC_KEY_LEN;
/// Bytes of an encoded signing key.
pub const PRIVATE_KEY_LEN: usize = HEADER_LEN + SEED_LEN + SCALAR_LEN;
/// Bytes of an encoded signature.
pub const SIGNATURE_LEN: usize = HEADER_LEN + PQ_SIGNATURE_LEN + p256::SIGNATURE_LEN;
/// Largest context.
pub const MAX_CONTEXT_LEN: usize = 255;

const LABEL: &[u8] = b"ostena/hybrid-signature/v1";

/// `M'`, with room for the ML-DSA signature; `None` if the context is too
/// long.
fn framed(id: &[u8; 32], context: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    let context_len = u8::try_from(context.len()).ok()?;
    let mut out = Vec::with_capacity(
        LABEL.len() + HEADER_LEN + id.len() + 1 + context.len() + message.len() + PQ_SIGNATURE_LEN,
    );
    out.extend_from_slice(LABEL);
    out.extend_from_slice(&Kind::Signature.header());
    out.extend_from_slice(id);
    out.push(context_len);
    out.extend_from_slice(context);
    out.extend_from_slice(message);
    Some(out)
}

/// A hybrid signing key. No `Debug`, no `Clone`.
pub struct SigningKey {
    pq: PqdsaKeyPair,
    classical: p256::SigningKey,
    public: VerifyingKey,
}

impl SigningKey {
    /// Generates a key and returns it with its encoding, to be stored as a
    /// secret.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] if the system generator fails.
    pub fn generate() -> Result<(Self, SecretBytes), CryptoError> {
        let (classical, _) = p256::SigningKey::generate()?;
        let scalar = classical.scalar()?;
        let mut bytes = SecretBytes::from(vec![0u8; PRIVATE_KEY_LEN]);
        // SECRET-EXPOSURE: the encoding is filled in place, the ML-DSA seed
        // by the system generator.
        #[expect(clippy::disallowed_methods)]
        {
            let out = bytes.expose_secret_mut();
            out[..HEADER_LEN].copy_from_slice(&Kind::Signing.header());
            crate::rand::fill(&mut out[HEADER_LEN..HEADER_LEN + SEED_LEN])?;
            out[HEADER_LEN + SEED_LEN..].copy_from_slice(scalar.expose_secret());
        }
        Ok((Self::from_bytes(&bytes)?, bytes))
    }

    /// Loads a key from its encoding; the public keys are computed.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`].
    pub fn from_bytes(bytes: &SecretBytes) -> Result<Self, CryptoError> {
        // SECRET-EXPOSURE: the two private keys are parsed by aws-lc-rs.
        #[expect(clippy::disallowed_methods)]
        let raw = bytes.expose_secret();
        let (seed, scalar) = Kind::Signing
            .body(raw)
            .and_then(two::<SEED_LEN, SCALAR_LEN>)
            .ok_or(CryptoError::InvalidKey)?;
        let classical = p256::SigningKey::from_scalar(&SecretBytes::from(scalar.to_vec()))?;
        let pq = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .map_err(|_| CryptoError::InvalidKey)?;
        let public = VerifyingKey::from_parts(
            pq.public_key()
                .as_ref()
                .try_into()
                .map_err(|_| CryptoError::InvalidKey)?,
            classical.verifying_key(),
        );
        Ok(Self {
            pq,
            classical,
            public,
        })
    }

    /// The matching public key.
    #[must_use]
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.public
    }

    /// The scalar of the ECDSA half, only to check that no other key of the
    /// machine repeats it.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] if the library cannot give it.
    pub fn classical_scalar(&self) -> Result<SecretBytes, CryptoError> {
        self.classical.scalar()
    }

    /// Signs `message` for the use named by `context`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Signing`] if the context is longer than
    /// [`MAX_CONTEXT_LEN`] or the library fails.
    pub fn sign(&self, context: &[u8], message: &[u8]) -> Result<Signature, CryptoError> {
        let mut signed = framed(&self.public.id, context, message).ok_or(CryptoError::Signing)?;
        let mut pq = Box::new([0u8; PQ_SIGNATURE_LEN]);
        let len = self
            .pq
            .sign(&signed, &mut pq[..])
            .map_err(|_| CryptoError::Signing)?;
        if len != PQ_SIGNATURE_LEN {
            return Err(CryptoError::Signing);
        }
        signed.extend_from_slice(&pq[..]);
        let classical = self.classical.sign(&signed)?;
        Ok(Signature { pq, classical })
    }
}

/// A hybrid public key, checked when decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyingKey {
    pq: Box<[u8; PQ_KEY_LEN]>,
    classical: p256::VerifyingKey,
    id: [u8; 32],
}

impl VerifyingKey {
    /// Decodes a public key. Every ML-DSA-65 key of the right length is
    /// canonical (its coefficients fill their 10 bits).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for another header or length, or a point
    /// that is not on the curve.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (pq, point) = Kind::Verifying
            .body(bytes)
            .and_then(two::<PQ_KEY_LEN, { p256::PUBLIC_KEY_LEN }>)
            .ok_or(CryptoError::InvalidKey)?;
        Ok(Self::from_parts(pq, p256::VerifyingKey::from_bytes(point)?))
    }

    fn from_parts(pq: &[u8; PQ_KEY_LEN], classical: p256::VerifyingKey) -> Self {
        let mut key = Self {
            pq: Box::new(*pq),
            classical,
            id: [0; 32],
        };
        key.id = crate::sha256::digest(&key.to_bytes());
        key
    }

    /// The encoding, [`PUBLIC_KEY_LEN`] bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            &Kind::Verifying.header()[..],
            &self.pq[..],
            &self.classical.to_bytes(),
        ]
        .concat()
    }

    /// The ECDSA half, only to check that no other key repeats it: what it
    /// verifies alone is never a hybrid signature.
    #[must_use]
    pub fn classical(&self) -> &p256::VerifyingKey {
        &self.classical
    }

    /// The identifier of the key: SHA-256 of its encoding.
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// Verifies both halves of `signature` over `message` and `context`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::BadSignature`] if either is invalid; which one is not
    /// told.
    pub fn verify(
        &self,
        context: &[u8],
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), CryptoError> {
        let mut signed = framed(&self.id, context, message).ok_or(CryptoError::BadSignature)?;
        let pq = ParsedPublicKey::new(&ML_DSA_65, &self.pq[..])
            .map_err(|_| CryptoError::BadSignature)?
            .verify_sig(&signed, &signature.pq[..]);
        signed.extend_from_slice(&signature.pq[..]);
        let classical = self.classical.verify(&signed, &signature.classical);
        if pq.is_ok() && classical.is_ok() {
            Ok(())
        } else {
            Err(CryptoError::BadSignature)
        }
    }
}

/// A hybrid signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pq: Box<[u8; PQ_SIGNATURE_LEN]>,
    classical: p256::Signature,
}

impl Signature {
    /// Decodes a signature; its validity is only checked by
    /// [`VerifyingKey::verify`].
    ///
    /// # Errors
    ///
    /// [`CryptoError::BadSignature`] for another header or length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (pq, classical) = Kind::Signature
            .body(bytes)
            .and_then(two::<PQ_SIGNATURE_LEN, { p256::SIGNATURE_LEN }>)
            .ok_or(CryptoError::BadSignature)?;
        Ok(Self {
            pq: Box::new(*pq),
            classical: p256::Signature::from_bytes(classical),
        })
    }

    /// The encoding, [`SIGNATURE_LEN`] bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            &Kind::Signature.header()[..],
            &self.pq[..],
            &self.classical.to_bytes(),
        ]
        .concat()
    }
}

#[cfg(test)]
mod tests;
