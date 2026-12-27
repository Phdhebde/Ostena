//! The vault in the administration (ADR-0059): the accounts whose secret it
//! keeps and where they stand, and the order to change their passwords.
//! Nothing here ever says anything of a value.

use serde::{Deserialize, Serialize};

use super::listing::Part;
use super::login::is_uuid;
use super::web::WireError;

/// Longest body read.
const MAX_BODY: usize = 8 * 1024;
/// Most accounts in one order.
pub const MAX_CHANGES: usize = 100;
/// Most displays told with an account.
pub const MAX_SEEN: usize = 20;
/// Most accounts whose state is counted.
pub const MAX_COUNTED: usize = 4_096;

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
    /// The account (canonical UUID).
    pub id: String,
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

impl VaultAccount {
    /// What it says first.
    #[must_use]
    pub fn standing(&self) -> VaultFilter {
        match &self.state {
            None => VaultFilter::All,
            Some(s) => match s.status {
                VaultAccountStatus::Absent
                | VaultAccountStatus::Altered
                | VaultAccountStatus::Incident => VaultFilter::Attention,
                _ if s.failures > 0 => VaultFilter::Attention,
                _ if s.rotates_at.is_some() => VaultFilter::Seen,
                VaultAccountStatus::Ready if !s.rotation && !s.certificate => VaultFilter::Manual,
                VaultAccountStatus::Ready | VaultAccountStatus::Rotating => VaultFilter::All,
            },
        }
    }
}

/// Which accounts of the vault are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VaultFilter {
    /// Every one.
    #[default]
    All,
    /// Those that need someone.
    Attention,
    /// Those a person saw the password of, until it changes.
    Seen,
    /// Those whose password the vault does not change by itself.
    Manual,
}

/// The query of `GET /api/v1/vault/accounts`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VaultQuery {
    /// Which page; the search looks at the destination and at the account.
    pub part: Part,
    /// Which accounts.
    pub filter: VaultFilter,
}

impl VaultQuery {
    /// Reads `state` (`attention`, `seen` or `manual`) and the page.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn parse(query: Option<&str>) -> Result<Self, WireError> {
        let (part, [state]) = Part::parse(query, ["state"])?;
        let filter = match state.as_deref() {
            None | Some("") => VaultFilter::All,
            Some("attention") => VaultFilter::Attention,
            Some("seen") => VaultFilter::Seen,
            Some("manual") => VaultFilter::Manual,
            Some(_) => return Err(WireError::Field("state", "filtre inconnu")),
        };
        Ok(Self { part, filter })
    }
}

/// Core → browser: `GET /api/v1/vault/accounts`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultAccountList {
    /// This core has a vault (`[core.vault]`).
    pub configured: bool,
    /// Why the vault did not answer (stable code), if it did not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
    /// The page, by destination then account.
    pub accounts: Vec<VaultAccount>,
    /// How many there are in all.
    pub total: u64,
    /// Others follow this page.
    pub truncated: bool,
}

/// Core → browser: `GET /api/v1/vault/summary`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSummary {
    /// This core has a vault (`[core.vault]`).
    pub configured: bool,
    /// Why the vault did not answer (stable code), if it did not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
    /// How many accounts the vault keeps.
    pub total: u64,
    /// How many of them are counted below: at most [`MAX_COUNTED`].
    pub counted: u64,
    /// Those that need someone.
    pub attention: u64,
    /// Those being changed.
    pub changing: u64,
    /// Those seen by a person, until they change.
    pub seen: u64,
    /// Those the vault does not change by itself.
    pub manual: u64,
}

/// A password shown to a person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeenPassword {
    /// Who saw it.
    pub person: String,
    /// Who approved.
    pub approvers: Vec<String>,
    /// When, Unix seconds.
    pub shown_at: u64,
    /// When the vault changes it, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotates_at: Option<u64>,
}

/// Core → browser: `GET /api/v1/vault/accounts/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultAccountDetail {
    /// The account.
    pub account: VaultAccount,
    /// Why the vault did not answer (stable code), if it did not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
    /// Who saw its password, the last first, at most [`MAX_SEEN`].
    pub seen: Vec<SeenPassword>,
}

/// Browser → core: `POST /api/v1/vault/accounts/change`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeOrder {
    /// The accounts (canonical UUID), 1 to [`MAX_CHANGES`], each once.
    pub accounts: Vec<String>,
}

impl ChangeOrder {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        if body.len() > MAX_BODY {
            return Err(WireError::TooLarge);
        }
        let order: Self =
            serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))?;
        let accounts = &order.accounts;
        let distinct = accounts
            .iter()
            .enumerate()
            .all(|(i, id)| is_uuid(id) && !accounts[..i].contains(id));
        if !(1..=MAX_CHANGES).contains(&accounts.len()) || !distinct {
            return Err(WireError::Field(
                "accounts",
                "de 1 à 100 comptes, chacun une fois",
            ));
        }
        Ok(order)
    }
}

/// What became of the order on one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeOutcome {
    /// Changed as soon as no session uses it.
    Ordered,
    /// Already ordered, being changed, or just changed.
    Underway,
    /// The vault does not change this password by itself.
    NoRotation,
    /// Its secret is not at the vault.
    Absent,
    /// Only an administrator of the vault may act.
    Blocked,
}

/// One account of a [`ChangeReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeResult {
    /// The account (canonical UUID).
    pub id: String,
    /// What became of the order.
    pub outcome: ChangeOutcome,
}

/// Core → browser: the answer to a [`ChangeOrder`], in its order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeReport {
    /// One each.
    pub results: Vec<ChangeResult>,
}

/// What the parsers accept serialises and parses back to the same value
/// (fuzz target `web_messages`).
///
/// # Panics
///
/// If an order accepted is not read back.
pub fn fuzz(data: &[u8]) {
    if let Ok(order) = ChangeOrder::parse(data) {
        let again = serde_json::to_vec(&order).ok();
        assert_eq!(again.and_then(|b| ChangeOrder::parse(&b).ok()), Some(order));
    }
    let _ = VaultQuery::parse(std::str::from_utf8(data).ok());
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const ID: &str = "00000000-0000-4000-8000-000000000001";

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            fuzz(&data);
        }
    }

    #[test]
    fn an_order_names_each_account_once() {
        let order = |ids: &[&str]| {
            ChangeOrder::parse(
                &serde_json::to_vec(&serde_json::json!({ "accounts": ids })).unwrap(),
            )
        };
        assert!(order(&[ID]).is_ok());
        assert!(order(&[]).is_err() && order(&[ID, ID]).is_err() && order(&["srv"]).is_err());
    }

    #[test]
    fn the_query_names_its_filter() {
        let asked = VaultQuery::parse(Some("state=seen&q=paie&limit=25")).unwrap();
        assert_eq!((asked.filter, asked.part.limit), (VaultFilter::Seen, 25));
        assert!(VaultQuery::parse(Some("state=ready")).is_err());
    }

    #[test]
    fn what_an_account_says_first() {
        use VaultAccountStatus as S;
        let state = |status, f: fn(&mut VaultAccountState)| {
            let mut state = VaultAccountState {
                status,
                certificate: false,
                rotation: true,
                changed_at: None,
                every_days: None,
                failures: 0,
                shown_for_mins: None,
                rotates_at: None,
            };
            f(&mut state);
            VaultAccount {
                id: ID.into(),
                resource: "srv".into(),
                display_name: None,
                account: "root".into(),
                state: Some(state),
            }
            .standing()
        };
        assert_eq!(state(S::Ready, |_| ()), VaultFilter::All);
        assert_eq!(state(S::Incident, |_| ()), VaultFilter::Attention);
        assert_eq!(state(S::Ready, |s| s.failures = 2), VaultFilter::Attention);
        assert_eq!(
            state(S::Ready, |s| s.rotates_at = Some(9)),
            VaultFilter::Seen
        );
        assert_eq!(state(S::Ready, |s| s.rotation = false), VaultFilter::Manual);
        assert_eq!(
            state(S::Ready, |s| (s.rotation, s.certificate) = (false, true)),
            VaultFilter::All
        );
    }
}
