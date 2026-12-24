//! The order of the core to the vault to show **one password to one
//! person** (ADR-0038, section 13).
//!
//! It is no grant: it opens no session, no gateway reads it, and it is
//! signed under a domain of its own. The keys are those of the grants: the
//! administrator of the vault confirmed them, and they rotate together.
//!
//! What it says is signed whole: who asked, who approved, which account,
//! until when, and the only key that the password may be encrypted to.

use ostena_crypto::CryptoError;
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::{PUBLIC_KEY_LEN, Signature};
use ostena_crypto::sha256;

use crate::error::GrantError;
use crate::ids::{Kid, ResourceId, SubjectId};
use crate::keys::{Issuer, KeySet};

/// Never a prefix of the domain of a grant, nor the other way round.
const DOMAIN: &[u8] = b"ostena-checkout-v1\0";
/// The use of the hybrid signature of an order.
const HYBRID_CONTEXT: &[u8] = b"ostena/checkout/v1";
/// Longest life of an order, seconds.
pub const MAX_TTL_SECS: u64 = 60;
/// Most approvers named.
pub const MAX_APPROVERS: usize = 4;

/// What an order says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkout {
    /// The approved request, shown once.
    pub request: [u8; 16],
    /// Who asked, and sees it.
    pub person: SubjectId,
    /// Who approved: at least one, never the person.
    pub approvers: Vec<SubjectId>,
    /// The resource.
    pub resource: ResourceId,
    /// The account on it.
    pub account: String,
    /// The key made by the page of the person, an uncompressed point.
    pub page_key: [u8; PUBLIC_KEY_LEN],
    /// Unix seconds.
    pub issued_at: u64,
    /// Unix seconds.
    pub expires_at: u64,
}

/// An order and its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCheckout {
    /// What it says.
    pub order: Checkout,
    /// The key that signed it.
    pub kid: Kid,
    /// `r ‖ s` by a P-256 key, or a hybrid signature
    /// ([`hybrid::SIGNATURE_LEN`]): the length tells which.
    pub signature: Vec<u8>,
}

impl Checkout {
    /// The bytes signed: every field has a fixed place, the lists their
    /// length first.
    fn message(&self, kid: Kid) -> Vec<u8> {
        let mut out = DOMAIN.to_vec();
        out.extend_from_slice(&kid.to_bytes());
        out.extend_from_slice(&self.request);
        out.extend_from_slice(&self.person.to_bytes());
        out.extend_from_slice(&self.resource.to_bytes());
        out.extend_from_slice(&sha256::digest(self.account.as_bytes()));
        out.extend_from_slice(&self.page_key);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&(self.approvers.len() as u64).to_be_bytes());
        for approver in &self.approvers {
            out.extend_from_slice(&approver.to_bytes());
        }
        out
    }
}

impl Issuer {
    /// Signs `order`, in double signature if this issuer has a hybrid key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Signing`].
    pub fn sign_checkout(&self, order: Checkout) -> Result<SignedCheckout, CryptoError> {
        if let Some((kid, signature)) =
            self.sign_hybrid(HYBRID_CONTEXT, |kid| order.message(kid))?
        {
            return Ok(SignedCheckout {
                order,
                kid,
                signature: signature.to_bytes(),
            });
        }
        let kid = self.kid();
        let signature = self.sign_bytes(&order.message(kid))?;
        Ok(SignedCheckout {
            order,
            kid,
            signature: signature.to_bytes().to_vec(),
        })
    }
}

impl SignedCheckout {
    /// Checks the signature by a key of `keys`: a P-256 signature is refused
    /// as soon as the core signs in double signature.
    fn check_signature(&self, keys: &KeySet, now: u64) -> Result<(), GrantError> {
        let message = self.order.message(self.kid);
        if let Ok(signature) = self.signature.as_slice().try_into() {
            if keys.requires_hybrid() {
                return Err(GrantError::HybridRequired);
            }
            keys.lookup(self.kid, now)?
                .verify(&message, &Signature::from_bytes(signature))
        } else {
            let key = keys.lookup_hybrid(self.kid, now)?;
            hybrid::Signature::from_bytes(&self.signature)
                .and_then(|s| key.verify(HYBRID_CONTEXT, &message, &s))
        }
        .map_err(|_| GrantError::BadSignature)
    }

    /// The order, once its signature by a key of `keys`, its time and its
    /// approvers are checked. That it serves once is for the caller.
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub fn verify(&self, keys: &KeySet, now: u64, skew_secs: u64) -> Result<&Checkout, GrantError> {
        let order = &self.order;
        self.check_signature(keys, now)?;
        if order.expires_at <= order.issued_at || order.expires_at - order.issued_at > MAX_TTL_SECS
        {
            return Err(GrantError::OutOfBounds("durée de vie de l'ordre"));
        }
        if order.issued_at > now.saturating_add(skew_secs) {
            return Err(GrantError::NotYetValid {
                issued_at: order.issued_at,
                now,
            });
        }
        if now >= order.expires_at {
            return Err(GrantError::Expired {
                expires_at: order.expires_at,
                now,
            });
        }
        let mut distinct = order.approvers.clone();
        distinct.sort_unstable_by_key(|a| a.to_bytes());
        distinct.dedup();
        if !(1..=MAX_APPROVERS).contains(&order.approvers.len())
            || distinct.len() != order.approvers.len()
            || distinct.contains(&order.person)
        {
            return Err(GrantError::InvalidField("approbateurs"));
        }
        Ok(order)
    }
}

#[cfg(test)]
mod tests {
    use ostena_crypto::p256::SigningKey;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn order() -> Checkout {
        Checkout {
            request: [1; 16],
            person: SubjectId::from_bytes([2; 16]),
            approvers: vec![SubjectId::from_bytes([3; 16])],
            resource: ResourceId::from_bytes([4; 16]),
            account: "svc".into(),
            page_key: [5; PUBLIC_KEY_LEN],
            issued_at: NOW,
            expires_at: NOW + 60,
        }
    }

    fn setup() -> (Issuer, KeySet) {
        let issuer = Issuer::new(SigningKey::generate().unwrap().0);
        let mut keys = KeySet::new();
        keys.insert(issuer.verifying_key());
        (issuer, keys)
    }

    fn code(signed: &SignedCheckout, keys: &KeySet, now: u64) -> &'static str {
        signed
            .verify(keys, now, 5)
            .map_or_else(|e| e.code(), |_| "ok")
    }

    #[test]
    fn each_field_is_signed() {
        let (issuer, keys) = setup();
        let signed = issuer.sign_checkout(order()).unwrap();
        assert_eq!(code(&signed, &keys, NOW), "ok");
        let changes: [fn(&mut Checkout); 9] = [
            |o| o.request[0] ^= 1,
            |o| o.person = SubjectId::from_bytes([9; 16]),
            |o| o.approvers[0] = SubjectId::from_bytes([9; 16]),
            |o| o.approvers.push(SubjectId::from_bytes([9; 16])),
            |o| o.resource = ResourceId::from_bytes([9; 16]),
            |o| o.account.push('x'),
            |o| o.page_key[1] ^= 1,
            |o| o.issued_at -= 1,
            |o| o.expires_at -= 1,
        ];
        for change in changes {
            let mut other = signed.clone();
            change(&mut other.order);
            assert_eq!(code(&other, &keys, NOW), "GRT-E006");
        }
        // Another core.
        assert_eq!(code(&signed, &setup().1, NOW), "GRT-E005");
    }

    #[test]
    fn it_is_short_and_approved_by_others() {
        let (issuer, keys) = setup();
        let refused = |change: fn(&mut Checkout), now, expected| {
            let mut o = order();
            change(&mut o);
            let signed = issuer.sign_checkout(o).unwrap();
            assert_eq!(code(&signed, &keys, now), expected);
        };
        refused(|_| {}, NOW + 59, "ok");
        refused(|_| {}, NOW + 60, "GRT-E008");
        refused(|_| {}, NOW - 6, "GRT-E007");
        refused(|o| o.expires_at += 1, NOW, "GRT-E009");
        refused(|o| o.expires_at = o.issued_at, NOW, "GRT-E009");
        refused(|o| o.approvers.clear(), NOW, "GRT-E004");
        refused(|o| o.approvers.push(o.approvers[0]), NOW, "GRT-E004");
        refused(|o| o.approvers.push(o.person), NOW, "GRT-E004");
    }

    #[test]
    fn a_core_in_double_signature_signs_no_other_way() {
        let (issuer, mut keys) = setup();
        let compact = issuer.sign_checkout(order()).unwrap();
        let issuer = issuer.with_hybrid(hybrid::SigningKey::generate().unwrap().0);
        let signed = issuer.sign_checkout(order()).unwrap();
        assert_eq!(signed.signature.len(), hybrid::SIGNATURE_LEN);
        // The key is not known yet.
        assert_eq!(code(&signed, &keys, NOW), "GRT-E005");
        assert_eq!(code(&compact, &keys, NOW), "ok");
        keys.insert_hybrid(issuer.hybrid_key().unwrap().1.clone());
        assert_eq!(code(&signed, &keys, NOW), "ok");
        assert_eq!(code(&compact, &keys, NOW), "GRT-E015");
        let mut other = signed.clone();
        other.order.account.push('x');
        assert_eq!(code(&other, &keys, NOW), "GRT-E006");
        let mut cut = signed;
        cut.signature.pop();
        assert_eq!(code(&cut, &keys, NOW), "GRT-E006");
    }

    #[test]
    fn a_grant_never_passes_for_an_order() {
        // Same key: only the domain tells them apart.
        let grant = crate::format::DOMAIN;
        assert!(!grant.starts_with(DOMAIN) && !DOMAIN.starts_with(grant));
    }
}
