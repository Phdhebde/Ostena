//! Short-lived session grants (ADR-0004).
//!
//! The core authorises a session and signs a compact binary grant with ECDSA P-256,
//! and ML-DSA-65 wherever its size fits; the gateway verifies it, checks it is meant for its group, and consumes its
//! jti once. A grant carries the authorisation, never a secret.
//!
//! - [`format`] — the binary layouts, v2 and v3, and their base64url text form;
//! - [`keys`] — key set by kid (rotation, revocation) and issuer;
//! - [`verify`] — verification policy and verifier;
//! - [`checkout`] — the order to show a password of the vault to a person,
//!   signed by the same key under a domain of its own;
//! - [`replay`] — persistent anti-replay behind the [`ReplayStore`] trait.

#![forbid(unsafe_code)]

pub mod checkout;
mod error;
pub mod format;
mod ids;
pub mod keys;
pub mod replay;
pub mod verify;

#[doc(hidden)]
pub mod fuzz;

pub use checkout::{Checkout, SignedCheckout};
pub use error::GrantError;
pub use format::{
    Claims, Format, GRANT_LEN, Grant, HYBRID_GRANT_LEN, HYBRID_TEXT_LEN, Protocol, Rights,
    SignedGrant, TEXT_LEN,
};
pub use ids::{Binding, GatewayGroupId, Jti, Kid, ResourceId, SubjectId};
pub use keys::{DEFAULT_TTL_SECS, Issuer, KeySet};
pub use replay::{Chain, FileReplayStore, Freshness, MemoryReplayStore, ReplayStore};
pub use verify::{Policy, Verifier};

/// Current time in Unix seconds.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
