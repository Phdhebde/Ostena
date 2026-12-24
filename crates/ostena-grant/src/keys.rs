//! Key set indexed by kid, and the grant issuer.
//!
//! Rotation (ADR-0004): publish the new public key to every gateway, make it
//! active on the core once propagated, then set a retirement date on the old
//! one, no earlier than the maximum TTL plus the clock tolerance. Revocation
//! is immediate and wins over everything else.

use std::collections::HashMap;
use std::sync::Arc;

use ostena_crypto::CryptoError;
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::{SigningKey, VerifyingKey};

use crate::error::GrantError;
use crate::format::{self, Claims, Format, Grant, SignedGrant};
use crate::ids::{Jti, Kid};

/// Default grant lifetime, in seconds.
pub const DEFAULT_TTL_SECS: u32 = 60;

#[derive(Debug, Clone)]
struct Entry<K> {
    key: K,
    retire_at: Option<u64>,
    revoked: bool,
}

impl<K> Entry<K> {
    fn new(key: K) -> Self {
        Self {
            key,
            retire_at: None,
            revoked: false,
        }
    }

    fn usable(&self, kid: Kid, now: u64) -> Result<&K, GrantError> {
        if self.revoked {
            return Err(GrantError::KeyRevoked(kid));
        }
        if self.retire_at.is_some_and(|at| now >= at) {
            return Err(GrantError::KeyRetired(kid));
        }
        Ok(&self.key)
    }
}

/// Public keys accepted to verify grants: P-256 for the format v2, hybrid
/// for the format v3. A key never verifies the other format.
#[derive(Debug, Clone, Default)]
pub struct KeySet {
    compact: HashMap<Kid, Entry<VerifyingKey>>,
    hybrid: HashMap<Kid, Entry<Arc<hybrid::VerifyingKey>>>,
}

impl KeySet {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a P-256 key (or keeps the existing entry) and returns its kid.
    pub fn insert(&mut self, key: VerifyingKey) -> Kid {
        let kid = Kid::of(&key);
        self.compact.entry(kid).or_insert_with(|| Entry::new(key));
        kid
    }

    /// Adds a hybrid key (or keeps the existing entry) and returns its kid.
    pub fn insert_hybrid(&mut self, key: hybrid::VerifyingKey) -> Kid {
        let kid = Kid::of_hybrid(&key);
        self.hybrid
            .entry(kid)
            .or_insert_with(|| Entry::new(Arc::new(key)));
        kid
    }

    /// Refuses grants signed with this key from `at` (Unix seconds) onwards.
    ///
    /// # Errors
    ///
    /// [`GrantError::UnknownKid`] if the key is not in the set.
    pub fn retire_at(&mut self, kid: Kid, at: u64) -> Result<(), GrantError> {
        self.change(kid, |retire_at, _| *retire_at = Some(at))
    }

    /// Refuses grants signed with this key immediately and for good. The key
    /// stays in the set so that refusals carry a distinct code.
    ///
    /// # Errors
    ///
    /// [`GrantError::UnknownKid`] if the key is not in the set.
    pub fn revoke(&mut self, kid: Kid) -> Result<(), GrantError> {
        self.change(kid, |_, revoked| *revoked = true)
    }

    /// The P-256 key to verify what `kid` signed, at time `now`.
    ///
    /// # Errors
    ///
    /// Unknown ([`GrantError::UnknownKid`]), revoked
    /// ([`GrantError::KeyRevoked`]) or retired ([`GrantError::KeyRetired`]).
    pub fn lookup(&self, kid: Kid, now: u64) -> Result<&VerifyingKey, GrantError> {
        let entry = self.compact.get(&kid);
        entry.ok_or(GrantError::UnknownKid(kid))?.usable(kid, now)
    }

    /// The hybrid key to verify what `kid` signed, at time `now`.
    ///
    /// # Errors
    ///
    /// As [`Self::lookup`].
    pub fn lookup_hybrid(&self, kid: Kid, now: u64) -> Result<&hybrid::VerifyingKey, GrantError> {
        let entry = self.hybrid.get(&kid);
        entry
            .ok_or(GrantError::UnknownKid(kid))?
            .usable(kid, now)
            .map(|key| &**key)
    }

    /// Whether the core signs in double signature: the set has a hybrid key
    /// that is not being retired, even revoked. What is signed with P-256
    /// alone is then refused, except where nothing longer fits
    /// ([`crate::Verifier::check_compact`]).
    pub fn requires_hybrid(&self) -> bool {
        self.hybrid.values().any(|e| e.retire_at.is_none())
    }

    fn change(
        &mut self,
        kid: Kid,
        change: impl FnOnce(&mut Option<u64>, &mut bool),
    ) -> Result<(), GrantError> {
        if let Some(e) = self.compact.get_mut(&kid) {
            change(&mut e.retire_at, &mut e.revoked);
        } else if let Some(e) = self.hybrid.get_mut(&kid) {
            change(&mut e.retire_at, &mut e.revoked);
        } else {
            return Err(GrantError::UnknownKid(kid));
        }
        Ok(())
    }
}

/// Signs grants with the active keys (core side): the P-256 key, and the
/// hybrid key if the core has one.
pub struct Issuer {
    key: SigningKey,
    kid: Kid,
    hybrid: Option<(Kid, hybrid::SigningKey)>,
    ttl_secs: u32,
}

impl Issuer {
    /// An issuer with the default lifetime of 60 s.
    pub fn new(key: SigningKey) -> Self {
        let kid = Kid::of(&key.verifying_key());
        Self {
            key,
            kid,
            hybrid: None,
            ttl_secs: DEFAULT_TTL_SECS,
        }
    }

    /// Signs in double signature from now on, except where only the compact
    /// format fits ([`Self::issue_compact_for`]).
    #[must_use]
    pub fn with_hybrid(mut self, key: hybrid::SigningKey) -> Self {
        self.hybrid = Some((Kid::of_hybrid(key.verifying_key()), key));
        self
    }

    /// Changes the lifetime (at least 1 s).
    #[must_use]
    pub fn with_ttl(mut self, ttl_secs: u32) -> Self {
        self.ttl_secs = ttl_secs.max(1);
        self
    }

    /// Identifier of the P-256 key.
    pub fn kid(&self) -> Kid {
        self.kid
    }

    /// P-256 public key to distribute to gateways.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    /// Identifier of the hybrid key and its public key, if there is one.
    pub fn hybrid_key(&self) -> Option<(Kid, &hybrid::VerifyingKey)> {
        let (kid, key) = self.hybrid.as_ref()?;
        Some((*kid, key.verifying_key()))
    }

    /// Issues a grant in the strongest format this issuer has a key for,
    /// valid from `now` for the configured lifetime, with a
    /// fresh random jti.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`] if no jti can be drawn, [`CryptoError::Signing`] if
    /// the signature fails.
    pub fn issue(&self, claims: &Claims, now: u64) -> Result<SignedGrant, CryptoError> {
        self.issue_grant(claims, now).map(|(_, signed)| signed)
    }

    /// As [`Self::issue`], with the content signed: the issuer records the
    /// jti and the expiry of what it hands out.
    ///
    /// # Errors
    ///
    /// As [`Self::issue`].
    pub fn issue_grant(
        &self,
        claims: &Claims,
        now: u64,
    ) -> Result<(Grant, SignedGrant), CryptoError> {
        self.issue_grant_for(claims, now, self.ttl_secs)
    }

    /// As [`Self::issue_grant`], valid `ttl_secs` (at least 1 s) instead of
    /// the configured lifetime.
    ///
    /// # Errors
    ///
    /// As [`Self::issue`].
    pub fn issue_grant_for(
        &self,
        claims: &Claims,
        now: u64,
        ttl_secs: u32,
    ) -> Result<(Grant, SignedGrant), CryptoError> {
        let format = match self.hybrid {
            Some(_) => Format::Hybrid,
            None => Format::Compact,
        };
        self.issue_as(format, claims, now, ttl_secs)
    }

    /// A grant v2, signed with P-256 alone, for the native clients that
    /// carry it in a password field: the direct doors of RDP (ADR-0028) and
    /// VNC (ADR-0029). The lifetime is `ttl_secs`, or the configured one.
    ///
    /// # Errors
    ///
    /// As [`Self::issue`].
    pub fn issue_compact_grant(
        &self,
        claims: &Claims,
        now: u64,
        ttl_secs: Option<u32>,
    ) -> Result<(Grant, SignedGrant), CryptoError> {
        let ttl_secs = ttl_secs.unwrap_or(self.ttl_secs);
        self.issue_as(Format::Compact, claims, now, ttl_secs)
    }

    /// The same authorisation as `grant`, checked by the caller, signed in
    /// double signature: same jti, same times. What the agent shows the
    /// vault for a session opened by a grant v2. `None` without hybrid key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Signing`].
    pub fn countersign(&self, grant: &Grant) -> Result<Option<SignedGrant>, CryptoError> {
        let Some((kid, _)) = self.hybrid else {
            return Ok(None);
        };
        self.sign(Format::Hybrid, &Grant { kid, ..*grant })
            .map(Some)
    }

    fn issue_as(
        &self,
        format: Format,
        claims: &Claims,
        now: u64,
        ttl_secs: u32,
    ) -> Result<(Grant, SignedGrant), CryptoError> {
        let grant = Grant {
            kid: match (format, &self.hybrid) {
                (Format::Hybrid, Some((kid, _))) => *kid,
                _ => self.kid,
            },
            jti: Jti::random()?,
            claims: Claims {
                max_session_secs: claims.max_session_secs.max(1),
                ..*claims
            },
            issued_at: now,
            expires_at: now.saturating_add(u64::from(ttl_secs.max(1))),
        };
        Ok((grant, self.sign(format, &grant)?))
    }

    /// Signs `message` with the P-256 key; it starts with the domain of its
    /// type.
    pub(crate) fn sign_bytes(
        &self,
        message: &[u8],
    ) -> Result<ostena_crypto::p256::Signature, CryptoError> {
        self.key.sign(message)
    }

    /// Signs `message` with the hybrid key, if there is one, for the use
    /// `context`.
    pub(crate) fn sign_hybrid(
        &self,
        context: &[u8],
        message: impl FnOnce(Kid) -> Vec<u8>,
    ) -> Result<Option<(Kid, hybrid::Signature)>, CryptoError> {
        let Some((kid, key)) = &self.hybrid else {
            return Ok(None);
        };
        Ok(Some((*kid, key.sign(context, &message(*kid))?)))
    }

    /// Signs arbitrary grant content (tests and tooling).
    pub(crate) fn sign(&self, format: Format, grant: &Grant) -> Result<SignedGrant, CryptoError> {
        let unsigned = format::encode_unsigned(format, grant);
        let signature = match format {
            Format::Compact => self
                .key
                .sign(&format::signed_message(&unsigned))?
                .to_bytes()
                .to_vec(),
            Format::Hybrid => {
                let (_, key) = self.hybrid.as_ref().ok_or(CryptoError::Signing)?;
                key.sign(format::HYBRID_CONTEXT, &unsigned)?.to_bytes()
            }
        };
        Ok(format::assemble(format, &unsigned, &signature))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> VerifyingKey {
        SigningKey::generate().unwrap().0.verifying_key()
    }

    #[test]
    fn lookup_states() {
        let mut set = KeySet::new();
        let a = set.insert(key());
        let b = set.insert(key());
        let unknown = Kid::of(&key());
        assert!(set.lookup(a, 100).is_ok());
        assert_eq!(
            set.lookup(unknown, 100),
            Err(GrantError::UnknownKid(unknown))
        );

        set.retire_at(a, 200).unwrap();
        assert!(set.lookup(a, 199).is_ok());
        assert_eq!(set.lookup(a, 200), Err(GrantError::KeyRetired(a)));

        set.retire_at(b, 1_000).unwrap();
        set.revoke(b).unwrap();
        assert_eq!(set.lookup(b, 0), Err(GrantError::KeyRevoked(b)));
        assert_eq!(set.revoke(unknown), Err(GrantError::UnknownKid(unknown)));
    }

    #[test]
    fn each_kind_of_key_has_its_own_lookup() {
        let hybrid = hybrid::SigningKey::generate().unwrap().0;
        let mut set = KeySet::new();
        let compact = set.insert(key());
        assert!(!set.requires_hybrid());
        let kid = set.insert_hybrid(hybrid.verifying_key().clone());
        assert!(set.requires_hybrid());
        assert_eq!(set.lookup_hybrid(kid, 100), Ok(hybrid.verifying_key()));
        assert_eq!(set.lookup(kid, 100), Err(GrantError::UnknownKid(kid)));
        assert_eq!(
            set.lookup_hybrid(compact, 100),
            Err(GrantError::UnknownKid(compact))
        );
        // Revoked, it still refuses the compact format; withdrawn, no more.
        set.revoke(kid).unwrap();
        assert_eq!(
            set.lookup_hybrid(kid, 100),
            Err(GrantError::KeyRevoked(kid))
        );
        assert!(set.requires_hybrid());
        set.retire_at(kid, 200).unwrap();
        assert!(!set.requires_hybrid());
    }

    #[test]
    fn reinserting_does_not_clear_revocation() {
        let mut set = KeySet::new();
        let k = key();
        let kid = set.insert(k);
        set.revoke(kid).unwrap();
        set.insert(k);
        assert_eq!(set.lookup(kid, 0), Err(GrantError::KeyRevoked(kid)));
    }
}
