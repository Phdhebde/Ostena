//! A password shown to a person (ADR-0038, section 13), and what the core
//! may know of the accounts it keeps at the vault.
//!
//! The page of the person draws a key for one display. The core signs an
//! order that names that key ([`CheckoutOrder`]); the vault encrypts the
//! password to it and the core carries the answer, which it cannot read.
//! The vault believes the core on one thing only: that the order was
//! approved. So it shows nothing that its own administrator did not allow,
//! sheet by sheet, and changes the password soon after.

use ostena_common::secret::SecretBytes;
use ostena_crypto::browser_envelope::{ENVELOPE_LEN, PUBLIC_KEY_LEN, PageKey};
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::{CryptoError, p256};
use serde::{Deserialize, Serialize};

use crate::id::Id;
use crate::message::{Answer, Blob, Bytes};
use crate::release::MAX_ACCOUNT;

/// Most accounts asked about in one message.
pub const MAX_ACCOUNTS: usize = 16;
/// Most approvers of an order.
pub const MAX_APPROVERS: usize = 4;
/// What the page authenticates with the password.
const DOMAIN: &[u8] = b"ostena/vault/checkout/v1\0";

/// The order of the core: `ostena_grant::SignedCheckout` on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckoutOrder {
    /// The approved request; it serves once.
    pub request: Id,
    /// Who asked, and sees the password.
    pub person: Id,
    /// Who approved.
    pub approvers: Vec<Id>,
    /// The resource, as the core names it.
    pub resource: Id,
    /// The account.
    pub account: String,
    /// The key of the page.
    pub page_key: Bytes<PUBLIC_KEY_LEN>,
    /// Unix seconds.
    pub issued_at: u64,
    /// Unix seconds.
    pub expires_at: u64,
    /// The grant key that signed it.
    pub kid: Bytes<8>,
    /// Its signature, by a P-256 or a hybrid key.
    pub signature: Blob,
}

fn check_account(account: &str) -> Result<(), &'static str> {
    if (1..=MAX_ACCOUNT).contains(&account.len()) {
        Ok(())
    } else {
        Err("compte vide ou trop long")
    }
}

impl CheckoutOrder {
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        if !(1..=MAX_APPROVERS).contains(&self.approvers.len()) {
            return Err("de 1 à 4 approbateurs attendus");
        }
        if ![p256::SIGNATURE_LEN, hybrid::SIGNATURE_LEN].contains(&self.signature.0.len()) {
            return Err("signature de longueur inattendue");
        }
        check_account(&self.account)
    }
}

/// An account of the core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRef {
    /// The resource, as the core names it.
    pub resource: Id,
    /// The account.
    pub account: String,
}

/// Where the secret of an account stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountStatus {
    /// No sheet in use covers it: its sessions are refused.
    Absent,
    /// Its sheet does not authenticate.
    Altered,
    /// Its secret can be released.
    Ready,
    /// Its password is being changed.
    Rotating,
    /// Its target refuses the passwords kept: nothing is released until an
    /// administrator of the vault acts.
    Incident,
}

/// What the vault says of one account. Nothing about its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountState {
    /// Where it stands.
    pub status: AccountStatus,
    /// SSH certificates, and no password.
    pub certificate: bool,
    /// The vault changes this password by itself.
    pub rotation: bool,
    /// Since when the password is in use, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_at: Option<u64>,
    /// Changed at this age, in days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every_days: Option<u32>,
    /// Failures in a row of its rotation.
    pub failures: u32,
    /// The password may be shown, and is changed this long after, minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shown_for_mins: Option<u32>,
    /// It was shown, and changes at this time, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotates_at: Option<u64>,
}

impl AccountState {
    /// The state of an account without anything else to say.
    pub fn bare(status: AccountStatus) -> Self {
        Self {
            status,
            certificate: false,
            rotation: false,
            changed_at: None,
            every_days: None,
            failures: 0,
            shown_for_mins: None,
            rotates_at: None,
        }
    }
}

/// What became of an order to change a password (ADR-0059).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeOutcome {
    /// Changed as soon as no session uses it.
    Ordered,
    /// Already ordered, being changed, or just changed: nothing more to do.
    Underway,
    /// The vault does not change this password by itself.
    NoRotation,
    /// No sheet in use covers this account.
    Absent,
    /// Its target refuses the passwords kept, or its sheet does not
    /// authenticate: only an administrator of the vault may act.
    Blocked,
}

pub(crate) fn check_accounts(accounts: &[AccountRef]) -> Result<(), &'static str> {
    if !(1..=MAX_ACCOUNTS).contains(&accounts.len()) {
        return Err("de 1 à 16 comptes admis");
    }
    accounts.iter().try_for_each(|a| check_account(&a.account))
}

pub(crate) fn check_shown(envelope: &Blob) -> Result<(), &'static str> {
    if envelope.0.len() == ENVELOPE_LEN {
        Ok(())
    } else {
        Err("enveloppe de longueur inattendue")
    }
}

/// What a display is bound to: the page computes the same bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Display {
    /// The approved request.
    pub request: Id,
    /// The sheet.
    pub secret: Id,
    /// The version shown.
    pub version: u32,
    /// When it is changed, Unix seconds.
    pub rotates_at: u64,
}

impl Display {
    /// The data authenticated with the password.
    pub fn associated(&self) -> Vec<u8> {
        [
            DOMAIN,
            &self.request.to_bytes(),
            &self.secret.to_bytes(),
            &self.version.to_be_bytes(),
            &self.rotates_at.to_be_bytes(),
        ]
        .concat()
    }

    /// The answer of the vault: `value` encrypted to the page.
    ///
    /// # Errors
    ///
    /// [`CryptoError`].
    pub fn seal(&self, to: &PageKey, value: &SecretBytes) -> Result<Answer, CryptoError> {
        Ok(Answer::Shown {
            secret: self.secret,
            version: self.version,
            rotates_at: self.rotates_at,
            envelope: Blob(to.seal(value, &self.associated())?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{PeerRequest, decode, encode};

    fn order() -> CheckoutOrder {
        CheckoutOrder {
            request: Id::from_bytes([1; 16]),
            person: Id::from_bytes([2; 16]),
            approvers: vec![Id::from_bytes([3; 16]); MAX_APPROVERS],
            resource: Id::from_bytes([4; 16]),
            account: "\"".repeat(MAX_ACCOUNT),
            page_key: Bytes([5; PUBLIC_KEY_LEN]),
            issued_at: u64::MAX,
            expires_at: u64::MAX,
            kid: Bytes([6; 8]),
            signature: Blob(vec![7; hybrid::SIGNATURE_LEN]),
        }
    }

    #[test]
    fn the_largest_messages_fit_and_their_bounds_hold() {
        let request = PeerRequest::Checkout { order: order() };
        assert_eq!(
            decode::<PeerRequest>(&encode(&request).unwrap()).unwrap(),
            request
        );
        for change in [
            |o: &mut CheckoutOrder| o.approvers.clear(),
            |o: &mut CheckoutOrder| o.approvers.push(o.person),
            |o: &mut CheckoutOrder| o.account.clear(),
            |o: &mut CheckoutOrder| o.account.push('x'),
        ] {
            let mut order = order();
            change(&mut order);
            assert!(encode(&PeerRequest::Checkout { order }).is_err());
        }

        let one = AccountRef {
            resource: Id::from_bytes([1; 16]),
            // The longest that the inventory of the core admits.
            account: "\"".repeat(256),
        };
        let ask = |n| PeerRequest::Accounts {
            accounts: vec![one.clone(); n],
        };
        assert!(encode(&ask(MAX_ACCOUNTS)).is_ok());
        assert!(encode(&ask(0)).is_err() && encode(&ask(MAX_ACCOUNTS + 1)).is_err());

        let change = |n| PeerRequest::Change {
            accounts: vec![one.clone(); n],
        };
        assert!(encode(&change(MAX_ACCOUNTS)).is_ok());
        assert!(encode(&change(0)).is_err() && encode(&change(MAX_ACCOUNTS + 1)).is_err());
        let outcomes = |n| Answer::Changes {
            outcomes: vec![ChangeOutcome::NoRotation; n],
        };
        assert!(encode(&outcomes(MAX_ACCOUNTS)).is_ok());
        assert!(encode(&outcomes(0)).is_err() && encode(&outcomes(MAX_ACCOUNTS + 1)).is_err());

        let full = AccountState {
            changed_at: Some(u64::MAX),
            every_days: Some(u32::MAX),
            failures: u32::MAX,
            shown_for_mins: Some(u32::MAX),
            rotates_at: Some(u64::MAX),
            ..AccountState::bare(AccountStatus::Incident)
        };
        let answer = Answer::Accounts {
            states: vec![full; MAX_ACCOUNTS],
        };
        assert_eq!(decode::<Answer>(&encode(&answer).unwrap()).unwrap(), answer);
    }

    #[test]
    fn a_display_opens_for_its_page_and_its_request_only() {
        let page = ostena_crypto::browser_envelope::testing::Page::generate().unwrap();
        let display = Display {
            request: Id::from_bytes([1; 16]),
            secret: Id::from_bytes([2; 16]),
            version: 3,
            rotates_at: 4,
        };
        let value = SecretBytes::from(b"canary".to_vec());
        let answer = display.seal(&page.public, &value).unwrap();
        assert!(encode(&answer).is_ok());
        let Answer::Shown { envelope, .. } = answer else {
            panic!("shown expected");
        };
        assert!(page.open(&envelope.0, &display.associated()).is_ok());
        for other in [
            Display {
                request: Id::from_bytes([9; 16]),
                ..display
            },
            Display {
                secret: Id::from_bytes([9; 16]),
                ..display
            },
            Display {
                version: 4,
                ..display
            },
            Display {
                rotates_at: 5,
                ..display
            },
        ] {
            assert!(page.open(&envelope.0, &other.associated()).is_err());
        }
    }
}
