//! Hybrid post-quantum primitives of the vault (ADR-0009, « Coffre-fort »):
//! each object combines a classical and a post-quantum algorithm and holds
//! as long as **one** of the two does.
//!
//! - [`envelope`]: encryption of a small secret to a recipient (P-256 ECDH
//!   and ML-KEM-768, then AES-256-GCM);
//! - [`signature`]: ML-DSA-65 then ECDSA P-256, both required.
//!
//! **Encodings.** Every key, envelope and signature starts with the same
//! 8-byte header, integers big-endian, followed by fields of fixed length:
//!
//! ```text
//! header = "OSTH" ‖ version u8 (1) ‖ kind u8 ‖ suite u16
//! ```
//!
//! | kind | object | suite | body |
//! |---|---|---|---|
//! | 1 | recipient public key | 0x0001 | ML-KEM-768 ek (1184) ‖ P-256 point (65) |
//! | 2 | recipient private key | 0x0001 | ML-KEM-768 dk (2400) ‖ P-256 scalar (32) |
//! | 3 | envelope | 0x0001 | ML-KEM-768 ct (1088) ‖ ephemeral point (65) ‖ ciphertext ‖ tag (16) |
//! | 4 | verifying key | 0x0101 | ML-DSA-65 key (1952) ‖ P-256 point (65) |
//! | 5 | signing key | 0x0101 | ML-DSA-65 seed (32) ‖ P-256 scalar (32) |
//! | 6 | signature | 0x0101 | ML-DSA-65 (3309) ‖ ECDSA P-256 `r ‖ s` (64) |
//!
//! Points are uncompressed SEC1. Nothing is negotiated: an unknown version,
//! kind or suite, or another length, is refused. A future suite takes a new
//! number, and the caller chooses which ones it accepts.

pub mod envelope;
pub mod key_file;
pub mod signature;

const MAGIC: [u8; 4] = *b"OSTH";
const VERSION: u8 = 1;
/// Bytes of the header.
const HEADER_LEN: usize = 8;

/// Suite of the envelopes and of their keys: ML-KEM-768 and ECDH P-256,
/// HKDF-SHA-256, AES-256-GCM.
pub const ENVELOPE_SUITE: u16 = 0x0001;
/// Suite of the envelopes for the page of a browser
/// ([`crate::browser_envelope`]), which are classical only. Listed here so
/// that no number is used twice.
pub const BROWSER_SUITE: u16 = crate::browser_envelope::SUITE;
/// Suite of the signatures and of their keys: ML-DSA-65 and ECDSA P-256
/// with SHA-256.
pub const SIGNATURE_SUITE: u16 = 0x0101;
/// Suite of the objects at rest in the vault ([`crate::vault`]), which are
/// symmetric only: HKDF-SHA-256, HMAC-SHA-256, AES-256-GCM. Listed here so
/// that no number is used twice.
pub const AT_REST_SUITE: u16 = 0x0201;

/// What an encoding holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    RecipientPublic = 1,
    RecipientPrivate = 2,
    Envelope = 3,
    Verifying = 4,
    Signing = 5,
    Signature = 6,
}

impl Kind {
    const fn suite(self) -> u16 {
        match self {
            Self::RecipientPublic | Self::RecipientPrivate | Self::Envelope => ENVELOPE_SUITE,
            Self::Verifying | Self::Signing | Self::Signature => SIGNATURE_SUITE,
        }
    }

    const fn header(self) -> [u8; HEADER_LEN] {
        let [a, b, c, d] = MAGIC;
        let [high, low] = self.suite().to_be_bytes();
        [a, b, c, d, VERSION, self as u8, high, low]
    }

    /// The body of `bytes`, if its header is exactly the one of this kind.
    fn body(self, bytes: &[u8]) -> Option<&[u8]> {
        bytes.strip_prefix(&self.header())
    }
}

/// Splits `body` into two fields of exactly `A` and `B` bytes.
fn two<const A: usize, const B: usize>(body: &[u8]) -> Option<(&[u8; A], &[u8; B])> {
    let (a, rest) = body.split_first_chunk()?;
    Some((a, rest.try_into().ok()?))
}

/// Entry point of the cargo-fuzz target `hybrid_decode` and of the stable
/// test that replays its corpus. Not part of the API.
#[doc(hidden)]
pub mod fuzz {
    use ostena_common::secret::SecretBytes;

    use super::envelope::{RecipientKey, RecipientPublicKey};
    use super::signature::{Signature, SigningKey, VerifyingKey};

    /// Associated data of the envelope seed.
    pub const AAD: &[u8] = b"fuzz";
    /// Context and message of the signature seed.
    pub const CONTEXT: &[u8] = b"fuzz-context";
    /// See [`CONTEXT`].
    pub const MESSAGE: &[u8] = b"fuzz message";

    /// Every decoder on untrusted input: no panic, and what is accepted
    /// encodes back to the same bytes. Then the envelope and the signature
    /// against the fixed keys: only the seeds made with them may pass.
    pub fn decode(
        data: &[u8],
        recipient: &RecipientKey,
        verifying: &VerifyingKey,
        seeds: (&[u8], &[u8]),
    ) {
        if let Ok(key) = RecipientPublicKey::from_bytes(data) {
            assert_eq!(key.to_bytes(), data, "canonical public key");
            // An accepted key is usable.
            assert!(key.seal(&SecretBytes::from(vec![1]), AAD).is_ok());
        }
        if let Ok(key) = VerifyingKey::from_bytes(data) {
            assert_eq!(key.to_bytes(), data, "canonical verifying key");
        }
        let secret = SecretBytes::from(data.to_vec());
        let _ = RecipientKey::from_bytes(&secret);
        let _ = SigningKey::from_bytes(&secret);
        if recipient.open(data, AAD).is_ok() {
            assert_eq!(data, seeds.0, "forged envelope");
        }
        if let Ok(signature) = Signature::from_bytes(data) {
            assert_eq!(signature.to_bytes(), data, "canonical signature");
            if verifying.verify(CONTEXT, MESSAGE, &signature).is_ok() {
                assert_eq!(data, seeds.1, "forged signature");
            }
        }
    }
}

#[cfg(test)]
mod tests;
