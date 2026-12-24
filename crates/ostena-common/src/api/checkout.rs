//! Messages of the vault in the portal (`/api/v1/vault`, ADR-0038,
//! section 13): the accounts kept there and where they stand, the requests
//! to see a password, their approvals, and the envelope that only the page
//! that asked can open.
//!
//! Strict JSON, as [`super::approval`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::approval::{MAX_APPROVALS, MAX_LISTED_APPROVALS, RequestApproval, is_reason};
use super::login::{is_account, is_resource, is_username, is_uuid};
use super::web::{MAX_BODY, WireError};
use super::webauthn::is_base64url;
use crate::ticket::{MAX_FORMAT_TEXT, MAX_FORMATS, is_ticket};

/// Most requests in one list.
pub const MAX_LISTED_CHECKOUTS: usize = 100;
/// Most accounts whose password a person may ask for, in one list.
pub const MAX_REQUESTABLE: usize = 64;
/// Most accounts of the vault in one list.
pub const MAX_VAULT_ACCOUNTS: usize = 256;
/// Largest response of a list.
pub const MAX_CHECKOUTS_BODY: usize = 1024 * 1024;
/// The key of the page: 65 bytes.
const PUBLIC_KEY_CHARS: usize = 87;
/// Longest envelope, with room for another suite.
const MAX_ENVELOPE_CHARS: usize = 4096;

const REASON_RULE: &str = "10 à 500 caractères, sans caractère de contrôle";
const TICKET_RULE: &str = "1 à 64 lettres, chiffres et « - _ . : / »";

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8], max: usize) -> Result<T, WireError> {
    if body.len() > max {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

fn check_target(resource: &str, account: &str) -> Result<(), WireError> {
    if !is_resource(resource) {
        return Err(WireError::Field(
            "resource",
            "[a-z0-9][a-z0-9.-], 1 à 63 octets",
        ));
    }
    if !is_account(account) {
        return Err(WireError::Field(
            "account",
            "1 à 256 octets, sans caractère de contrôle ni espace aux extrémités",
        ));
    }
    Ok(())
}

/// Browser → core: `POST /api/v1/vault/checkouts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewCheckout {
    /// The resource.
    pub resource: String,
    /// The account on the resource.
    pub account: String,
    /// Why.
    pub reason: String,
    /// The number of the ticket, where one is asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
}

impl NewCheckout {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, MAX_BODY)?;
        check_target(&r.resource, &r.account)?;
        if !is_reason(&r.reason) {
            return Err(WireError::Field("reason", REASON_RULE));
        }
        if r.ticket.as_deref().is_some_and(|t| !is_ticket(t)) {
            return Err(WireError::Field("ticket", TICKET_RULE));
        }
        Ok(r)
    }
}

/// Where a request to see a password stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckoutState {
    /// It waits for its approvals until `expires_at`.
    Pending,
    /// The password can be shown, once, until `expires_at`.
    Approved,
    /// Refused by an approver.
    Denied,
    /// Given up by the person.
    Cancelled,
    /// Not decided, or not used, in time.
    Expired,
    /// Shown.
    Shown,
}

impl CheckoutState {
    /// Every state.
    pub const ALL: [Self; 6] = [
        Self::Pending,
        Self::Approved,
        Self::Denied,
        Self::Cancelled,
        Self::Expired,
        Self::Shown,
    ];

    /// The name stored and sent.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Shown => "shown",
        }
    }

    /// The state of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == name)
    }
}

/// One request to see a password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckoutItem {
    /// The request (canonical UUID).
    pub id: String,
    /// Who asks (user name).
    pub requester: String,
    /// The resource.
    pub resource: String,
    /// The display name of the resource, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The account on the resource.
    pub account: String,
    /// Why.
    pub reason: String,
    /// The number of its ticket, if one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// Where it stands.
    pub state: CheckoutState,
    /// When it was asked, Unix seconds.
    pub created_at: u64,
    /// Until when it can be decided, then used, Unix seconds.
    pub expires_at: u64,
    /// How many approvals by different people it needs.
    pub approvals_required: u8,
    /// The approvals given that count, oldest first.
    pub approvals: Vec<RequestApproval>,
    /// Who refused it (user name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denied_by: Option<String>,
    /// Why it was refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub denial_reason: Option<String>,
    /// When the password was shown, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shown_at: Option<u64>,
    /// When the vault changes the password shown, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotates_at: Option<u64>,
}

impl CheckoutItem {
    fn check(&self) -> Result<(), WireError> {
        if !is_uuid(&self.id) {
            return Err(WireError::Field("id", "UUID canonique attendu"));
        }
        if !is_username(&self.requester)
            || self.denied_by.as_deref().is_some_and(|u| !is_username(u))
        {
            return Err(WireError::Field("requester", "nom d'utilisateur attendu"));
        }
        check_target(&self.resource, &self.account)?;
        if !is_reason(&self.reason) || self.denial_reason.as_deref().is_some_and(|r| !is_reason(r))
        {
            return Err(WireError::Field("reason", REASON_RULE));
        }
        if self.ticket.as_deref().is_some_and(|t| !is_ticket(t)) {
            return Err(WireError::Field("ticket", TICKET_RULE));
        }
        if !(1..=MAX_APPROVALS).contains(&self.approvals_required)
            || self.approvals.len() > MAX_LISTED_APPROVALS
            || self.approvals.iter().any(|a| {
                !is_username(&a.approver) || a.reason.as_deref().is_some_and(|r| !is_reason(r))
            })
        {
            return Err(WireError::Field(
                "approvals",
                "1 ou 2 approbations demandées, 8 citées au plus",
            ));
        }
        let denied = self.state == CheckoutState::Denied;
        if denied != self.denied_by.is_some()
            || denied != self.denial_reason.is_some()
            || (self.state == CheckoutState::Shown) != self.shown_at.is_some()
            || self.rotates_at.is_some() != self.shown_at.is_some()
            || self.expires_at <= self.created_at
        {
            return Err(WireError::Field("state", "décision et dates cohérentes"));
        }
        Ok(())
    }
}

/// Core → browser: `GET /api/v1/vault/checkouts` (those of the user, most
/// recent first) and `GET /api/v1/vault/checkout-approvals` (those of the
/// others to decide, role `policy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckoutList {
    /// Passwords can be shown on this core (`core.vault.checkout`).
    pub enabled: bool,
    /// At most [`MAX_LISTED_CHECKOUTS`].
    pub checkouts: Vec<CheckoutItem>,
}

impl CheckoutList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_bounded(body, MAX_CHECKOUTS_BODY)?;
        if list.checkouts.len() > MAX_LISTED_CHECKOUTS {
            return Err(WireError::Field("checkouts", "100 demandes au plus"));
        }
        list.checkouts.iter().try_for_each(CheckoutItem::check)?;
        Ok(list)
    }
}

/// An account whose password the user may ask to see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestableAccount {
    /// The resource.
    pub resource: String,
    /// The display name of the resource, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The account on the resource.
    pub account: String,
    /// How many approvals by different people a request needs.
    pub approvals_required: u8,
    /// A request needs the number of a ticket.
    pub ticket_required: bool,
    /// The vault changes the password this long after it was shown, minutes.
    pub shown_for_mins: u32,
}

/// Core → browser: `GET /api/v1/vault/requestable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestableList {
    /// The vault answered; otherwise `accounts` is empty.
    pub available: bool,
    /// At most [`MAX_REQUESTABLE`].
    pub accounts: Vec<RequestableAccount>,
    /// The formats of the ticket numbers: absent when none is configured.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ticket_formats: Vec<String>,
}

impl RequestableList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_bounded(body, MAX_CHECKOUTS_BODY)?;
        if list.accounts.len() > MAX_REQUESTABLE {
            return Err(WireError::Field("accounts", "64 comptes au plus"));
        }
        for a in &list.accounts {
            check_target(&a.resource, &a.account)?;
            if !(1..=MAX_APPROVALS).contains(&a.approvals_required) {
                return Err(WireError::Field("approvals_required", "1 ou 2"));
            }
        }
        if list.ticket_formats.len() > MAX_FORMATS
            || list
                .ticket_formats
                .iter()
                .any(|f| f.is_empty() || f.len() > MAX_FORMAT_TEXT)
        {
            return Err(WireError::Field("ticket_formats", "8 formats au plus"));
        }
        Ok(list)
    }
}

/// Browser → core: `POST /api/v1/vault/checkouts/{id}/show`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShowCheckout {
    /// The key that the page made for this display: an uncompressed P-256
    /// point, base64url. Its private half never leaves the page.
    pub public_key: String,
}

impl ShowCheckout {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, MAX_BODY)?;
        if r.public_key.len() != PUBLIC_KEY_CHARS || !is_base64url(&r.public_key, PUBLIC_KEY_CHARS)
        {
            return Err(WireError::Field(
                "public_key",
                "point P-256 non compressé, base64url sans remplissage",
            ));
        }
        Ok(r)
    }
}

/// Core → browser: the password, encrypted to the page by the vault. The
/// core cannot read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShownPassword {
    /// The sheet of the vault (canonical UUID).
    pub secret: String,
    /// The version shown.
    pub version: u32,
    /// When the vault changes the password, Unix seconds.
    pub rotates_at: u64,
    /// The envelope, base64url.
    pub envelope: String,
}

impl ShownPassword {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, MAX_ENVELOPE_CHARS + 1024)?;
        if !is_uuid(&r.secret) {
            return Err(WireError::Field("secret", "UUID canonique attendu"));
        }
        if !is_base64url(&r.envelope, MAX_ENVELOPE_CHARS) {
            return Err(WireError::Field("envelope", "base64url attendu"));
        }
        Ok(r)
    }
}

/// Where the secret of an account stands at the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultAccountStatus {
    /// No sheet in use covers it: its sessions are refused.
    Absent,
    /// Its sheet does not authenticate.
    Altered,
    /// Its secret serves.
    Ready,
    /// Its password is being changed.
    Rotating,
    /// Its target refuses the passwords kept: an administrator of the vault
    /// must act.
    Incident,
}

/// What the vault says of an account: never anything of its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultAccountState {
    /// Where it stands.
    pub status: VaultAccountStatus,
    /// SSH certificates, and no password.
    pub certificate: bool,
    /// The vault changes this password by itself.
    pub rotation: bool,
    /// Since when the password is in use, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_at: Option<u64>,
    /// Changed at this age, days.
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

/// An account whose secret is at the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultAccount {
    /// The resource.
    pub resource: String,
    /// The display name of the resource, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The account on the resource.
    pub account: String,
    /// What the vault says of it; absent if it did not answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<VaultAccountState>,
}

/// Core → browser: `GET /api/v1/vault/accounts` (role `admin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultAccountList {
    /// This core has a vault (`[core.vault]`).
    pub configured: bool,
    /// Why the vault did not answer (stable code), if it did not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
    /// At most [`MAX_VAULT_ACCOUNTS`], by resource then account.
    pub accounts: Vec<VaultAccount>,
    /// There are more.
    pub truncated: bool,
}

impl VaultAccountList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_bounded(body, MAX_CHECKOUTS_BODY)?;
        if list.accounts.len() > MAX_VAULT_ACCOUNTS {
            return Err(WireError::Field("accounts", "256 comptes au plus"));
        }
        list.accounts
            .iter()
            .try_for_each(|a| check_target(&a.resource, &a.account))?;
        Ok(list)
    }
}

/// What the parsers accept serialises and parses back to the same value
/// (fuzz target `web_messages`).
pub fn fuzz(data: &[u8]) {
    macro_rules! round_trip {
        ($($parse:expr),+ $(,)?) => {$(
            if let Ok(r) = $parse(data) {
                let again = serde_json::to_vec(&r).ok();
                assert_eq!(again.and_then(|b| $parse(&b).ok()), Some(r));
            }
        )+};
    }
    round_trip!(
        NewCheckout::parse,
        ShowCheckout::parse,
        ShownPassword::parse,
        CheckoutList::parse,
        RequestableList::parse,
        VaultAccountList::parse,
    );
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn item(state: CheckoutState) -> CheckoutItem {
        let denied = state == CheckoutState::Denied;
        let shown = state == CheckoutState::Shown;
        CheckoutItem {
            id: "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70".into(),
            requester: "alice".into(),
            resource: "srv-lab01".into(),
            display_name: None,
            account: "root".into(),
            reason: "console hors du bastion, réseau coupé".into(),
            ticket: Some("INC0012345".into()),
            state,
            created_at: 1_800_000_000,
            expires_at: 1_800_003_600,
            approvals_required: 1,
            approvals: vec![],
            denied_by: denied.then(|| "bob".into()),
            denial_reason: denied.then(|| "le portail suffit pour cela".into()),
            shown_at: shown.then_some(1_800_000_100),
            rotates_at: shown.then_some(1_800_001_000),
        }
    }

    fn list(item: CheckoutItem) -> Vec<u8> {
        serde_json::to_vec(&CheckoutList {
            enabled: true,
            checkouts: vec![item],
        })
        .unwrap()
    }

    #[test]
    fn requests_and_keys_are_checked() {
        let ok = r#"{"resource":"srv","account":"root","reason":"console hors ligne"}"#;
        assert_eq!(NewCheckout::parse(ok.as_bytes()).unwrap().ticket, None);
        for bad in [
            ok.replace("console hors ligne", "court"),
            ok.replace("srv", "SRV"),
            ok.replace('}', ",\"ticket\":\"INC 1\"}"),
            ok.replace('}', ",\"minutes\":60}"),
        ] {
            assert!(NewCheckout::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        let key = |k: &str| ShowCheckout::parse(format!(r#"{{"public_key":"{k}"}}"#).as_bytes());
        assert!(key(&"A".repeat(87)).is_ok());
        for bad in ["A".repeat(86), "A".repeat(88), "+".repeat(87)] {
            assert!(key(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn lists_are_coherent_with_their_states() {
        for state in CheckoutState::ALL {
            assert_eq!(CheckoutState::parse(state.as_str()), Some(state));
            let body = list(item(state));
            assert_eq!(
                CheckoutList::parse(&body).unwrap().checkouts[0],
                item(state)
            );
        }
        for bad in [
            CheckoutItem {
                denied_by: None,
                ..item(CheckoutState::Denied)
            },
            CheckoutItem {
                shown_at: None,
                ..item(CheckoutState::Shown)
            },
            CheckoutItem {
                shown_at: Some(1),
                ..item(CheckoutState::Approved)
            },
            CheckoutItem {
                approvals_required: 0,
                ..item(CheckoutState::Pending)
            },
        ] {
            assert!(CheckoutList::parse(&list(bad.clone())).is_err(), "{bad:?}");
        }
    }

    proptest! {
        #[test]
        fn parsers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            fuzz(&data);
        }

        #[test]
        fn requests_round_trip(reason in ".{0,520}", ticket in proptest::option::of("[ -~]{0,70}")) {
            fuzz(&serde_json::to_vec(&NewCheckout {
                resource: "srv".into(),
                account: "root".into(),
                reason,
                ticket,
            }).unwrap());
        }
    }
}
