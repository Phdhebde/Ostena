//! Grant verification (gateway side).
//!
//! Order: structure and header, key lookup, **signature**, then the other
//! fields, audience, lifetimes, validity window, and finally consumption of
//! the jti. No field other than the header is trusted before the signature.

use crate::error::GrantError;
use crate::format::{self, Format, Grant, SignedGrant};
use crate::ids::{GatewayGroupId, Kid};
use crate::keys::KeySet;
use crate::replay::{Freshness, ReplayStore};
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::Signature;

/// Verification limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Accepted clock difference with the core, in seconds.
    pub clock_skew_secs: u64,
    /// Longest grant lifetime accepted (`expires_at − issued_at`).
    pub max_ttl_secs: u64,
    /// Longest session length accepted.
    pub max_session_secs: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            clock_skew_secs: 5,
            max_ttl_secs: 300,
            max_session_secs: 12 * 3600,
        }
    }
}

/// Verifies grants for one gateway group.
#[derive(Debug, Clone)]
pub struct Verifier {
    keys: KeySet,
    audience: GatewayGroupId,
    policy: Policy,
}

impl Verifier {
    /// A verifier for the gateway group `audience`.
    pub fn new(keys: KeySet, audience: GatewayGroupId, policy: Policy) -> Self {
        Self {
            keys,
            audience,
            policy,
        }
    }

    /// The key set, for rotation and revocation.
    pub fn keys_mut(&mut self) -> &mut KeySet {
        &mut self.keys
    }

    /// Every check except anti-replay. The core uses it before consuming the
    /// jti in its own store. Once the key set has a hybrid key, a grant v2 is
    /// refused.
    ///
    /// # Errors
    ///
    /// The first failed check, see [`GrantError`].
    pub fn check(&self, bytes: &[u8], now: u64) -> Result<Grant, GrantError> {
        self.check_as(bytes, now, false)
    }

    /// As [`Self::check`], for a door whose client carries the grant in a
    /// password field: a grant v2 is accepted whatever the keys. Only for
    /// the native RDP and VNC doors, and for the core, which finds the
    /// grant in its own register.
    ///
    /// # Errors
    ///
    /// The first failed check, see [`GrantError`].
    pub fn check_compact(&self, bytes: &[u8], now: u64) -> Result<Grant, GrantError> {
        self.check_as(bytes, now, true)
    }

    fn check_as(&self, bytes: &[u8], now: u64, compact: bool) -> Result<Grant, GrantError> {
        let signed = SignedGrant::from_bytes(bytes)?;
        let raw = signed.signed_part();
        let kid = format::parse_header(signed.format(), raw)?;
        self.check_signature(&signed, kid, now, compact)?;

        let grant = format::parse_body(signed.format(), raw)?;
        if grant.claims.audience != self.audience {
            return Err(GrantError::WrongAudience {
                expected: self.audience,
                got: grant.claims.audience,
            });
        }
        if grant.expires_at - grant.issued_at > self.policy.max_ttl_secs {
            return Err(GrantError::OutOfBounds("durée de vie du grant trop longue"));
        }
        if grant.claims.max_session_secs > self.policy.max_session_secs {
            return Err(GrantError::OutOfBounds("durée de session trop longue"));
        }
        if grant.issued_at > now.saturating_add(self.policy.clock_skew_secs) {
            return Err(GrantError::NotYetValid {
                issued_at: grant.issued_at,
                now,
            });
        }
        if now >= grant.expires_at {
            return Err(GrantError::Expired {
                expires_at: grant.expires_at,
                now,
            });
        }
        Ok(grant)
    }

    /// The signature, by a key of the format of the grant.
    fn check_signature(
        &self,
        signed: &SignedGrant,
        kid: Kid,
        now: u64,
        compact: bool,
    ) -> Result<(), GrantError> {
        let raw = signed.signed_part();
        let verified = match signed.format() {
            Format::Compact => {
                if !compact && self.keys.requires_hybrid() {
                    return Err(GrantError::HybridRequired);
                }
                let key = self.keys.lookup(kid, now)?;
                let signature = signed.signature().try_into().map(Signature::from_bytes);
                let signature = signature.map_err(|_| GrantError::BadSignature)?;
                key.verify(&format::signed_message(raw), &signature)
            }
            Format::Hybrid => {
                let key = self.keys.lookup_hybrid(kid, now)?;
                hybrid::Signature::from_bytes(signed.signature())
                    .and_then(|s| key.verify(format::HYBRID_CONTEXT, raw, &s))
            }
        };
        verified.map_err(|_| GrantError::BadSignature)
    }

    /// Full verification, consuming the jti in `store`. Emits the
    /// `grant.accepted` / `grant.rejected` events.
    ///
    /// # Errors
    ///
    /// The first failed check, see [`GrantError`]. A store failure refuses the
    /// grant ([`GrantError::ReplayStore`]).
    pub async fn verify<S: ReplayStore>(
        &self,
        bytes: &[u8],
        now: u64,
        store: &S,
    ) -> Result<Grant, GrantError> {
        consumed(self.check(bytes, now), store).await
    }

    /// As [`Self::verify`], for the doors of [`Self::check_compact`].
    ///
    /// # Errors
    ///
    /// As [`Self::verify`].
    pub async fn verify_compact<S: ReplayStore>(
        &self,
        bytes: &[u8],
        now: u64,
        store: &S,
    ) -> Result<Grant, GrantError> {
        consumed(self.check_compact(bytes, now), store).await
    }
}

/// Consumes the jti of a grant that passed every other check, and logs the
/// outcome.
async fn consumed<S: ReplayStore>(
    checked: Result<Grant, GrantError>,
    store: &S,
) -> Result<Grant, GrantError> {
    let result = match checked {
        Ok(grant) => consume(grant, store).await,
        Err(e) => Err(e),
    };
    match &result {
        Ok(g) => tracing::info!(
            event = "grant.accepted",
            jti = %g.jti,
            kid = %g.kid,
            subject = %g.claims.subject,
            resource = %g.claims.resource,
            protocol = ?g.claims.protocol,
            rights = g.claims.rights.bits(),
        ),
        Err(e) => tracing::warn!(event = "grant.rejected", code = e.code(), "{e}"),
    }
    result
}

async fn consume<S: ReplayStore>(grant: Grant, store: &S) -> Result<Grant, GrantError> {
    match store.consume(grant.jti, grant.expires_at).await {
        Ok(Freshness::Fresh) => Ok(grant),
        Ok(Freshness::Replayed) => Err(GrantError::Replayed("jti déjà consommé")),
        Ok(Freshness::Fenced) => Err(GrantError::Replayed(
            "émis avant la dernière réparation du journal anti-rejeu",
        )),
        Err(e) => Err(GrantError::ReplayStore(e.0)),
    }
}

#[cfg(test)]
mod tests;
