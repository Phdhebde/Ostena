//! The only crate allowed to call cryptographic primitives.
//!
//! A thin facade over `aws-lc-rs`; `deny.toml` refuses `aws-lc-rs` as a direct
//! dependency of any other crate, and refuses `ring` everywhere. Algorithms are
//! fixed and never negotiated:
//!
//! - [`p256`] — ECDSA P-256 / SHA-256 signatures, with strict verification;
//! - [`assertion`] — verification of the signatures of identity assertions
//!   (OIDC, SAML, WebAuthn): ES256, and RS256/PS256 as an accepted deviation;
//! - [`password`] — PBKDF2-HMAC-SHA256 password digests;
//! - [`totp`] — one-time passwords (RFC 6238);
//! - [`aead`] — AES-256-GCM encryption of small secrets at rest;
//! - [`recording`] — AES-256-GCM encryption of session recordings at
//!   rest, in chunks, under wrapped keys of one recording each;
//! - [`hybrid`] — hybrid post-quantum envelope (P-256, ML-KEM-768) and
//!   signature (ECDSA P-256, ML-DSA-65) of the vault;
//! - [`backup`] — backups encrypted to an offline recovery key (ADR-0043);
//! - [`browser_envelope`] — one password of the vault encrypted to the page
//!   that shows it (ADR-0038, section 13): P-256 only;
//! - [`vault`] — the keys and secrets of the vault at rest (ADR-0038);
//! - [`tls`] and [`pki`] — the tunnel TLS configurations and certificates;
//! - [`sealed`] — sealing of the offline root key, secret sharing;
//! - [`pop`] — the RSA-2048 key of one connection to a machine joined to
//!   Entra ID (ADR-0049, section 3), imposed by Microsoft;
//! - [`rand`] — operating system randomness;
//! - [`hkdf`] — HKDF-SHA-256;
//! - [`hmac`] — HMAC-SHA-256 under a 256-bit key;
//! - [`kerberos`] — `aes256-cts-hmac-sha384-192` (RFC 8009), and the
//!   AES-SHA1 types of RFC 3962 (HMAC-SHA-1, ADR-0009, amendment of
//!   2026-11-30), for the tickets accepted by the core (SPNEGO);
//! - [`legacy_vnc`] — VNC Authentication (DES) and Apple Remote Desktop
//!   (Diffie-Hellman, MD5, AES-128-ECB) towards the VNC targets that offer
//!   nothing better (ADR-0029, proposed deviation of ADR-0009);
//! - [`sha256`] — digests;
//! - [`agent_release`] — the signed file of an agent update (ADR-0063);
//! - [`release`] — signed release manifests (ADR-0017);
//! - [`rdp_file`] — the CMS signature of the single-use `.rdp` files
//!   (ADR-0028): ECDSA P-256, RSA PKCS#1 v1.5 as the accepted fallback;
//! - [`websocket`] — the `Sec-WebSocket-Accept` value; with the TOTP and
//!   the Kerberos AES-SHA1 types, the only SHA-1 (ADR-0009).

#![forbid(unsafe_code)]

pub mod aead;
pub mod agent_release;
pub mod assertion;
pub mod assertion_signer;
pub mod backup;
pub mod browser_envelope;
pub mod hkdf;
pub mod hmac;
pub mod hybrid;
pub mod kerberos;
pub mod legacy_vnc;
pub mod p256;
pub mod password;
pub mod pki;
pub mod pop;
pub mod rand;
pub mod rdp_file;
pub mod recording;
pub mod release;
pub mod release_key;
pub mod sealed;
pub mod sha256;
pub mod tls;
pub mod totp;
pub mod tsp;
pub mod vault;
pub mod websocket;

/// Errors raised by this crate. Deliberately coarse: callers must not be able
/// to tell apart the reasons of a cryptographic failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The operating system random generator failed.
    #[error("échec du générateur d'aléa du système")]
    Random,
    /// A key is malformed or not acceptable.
    #[error("clé invalide")]
    InvalidKey,
    /// A signature does not verify.
    #[error("signature invalide")]
    BadSignature,
    /// A key derivation request is out of bounds.
    #[error("paramètres de dérivation de clé invalides")]
    Derivation,
    /// The library failed to produce a signature.
    #[error("échec de la signature")]
    Signing,
    /// A secret cannot be encrypted (too long, or the library failed).
    #[error("chiffrement impossible")]
    Encrypt,
    /// A ciphertext does not open (wrong key, associated data or content).
    #[error("déchiffrement impossible")]
    Decrypt,
}

/// Compares two byte strings in constant time (for secrets: tokens, MACs).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

#[cfg(test)]
mod tests {
    #[test]
    fn constant_time_eq() {
        assert!(super::constant_time_eq(b"abc", b"abc"));
        assert!(!super::constant_time_eq(b"abc", b"abd"));
        assert!(!super::constant_time_eq(b"abc", b"ab"));
    }
}
