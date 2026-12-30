//! What an administrator may do (ADR-0057): the permissions, one per kind
//! of action, and the part of a role that a person holds.
//!
//! Every permission belongs to one [`Role`]. A role held without
//! `permissions` is held whole; else it is these permissions alone. The
//! people or the machines it bears on may be limited to a group
//! (`scope`), and it may have an end.

use serde::{Deserialize, Serialize};

use super::login::is_uuid;
use super::web::{MAX_BODY, Role, WireError};

/// One kind of action of the administration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Permission {
    /// Read the people and their groups.
    #[serde(rename = "people.view")]
    PeopleView,
    /// Invite a person.
    #[serde(rename = "people.invite")]
    PeopleInvite,
    /// Hand over a new link to a person who cannot sign in any more.
    #[serde(rename = "people.unlock")]
    PeopleUnlock,
    /// Disable and enable an account, end its portal sessions.
    #[serde(rename = "people.disable")]
    PeopleDisable,
    /// Create groups of people, change who is in them.
    #[serde(rename = "groups.change")]
    GroupsChange,
    /// Give and take back the permissions of this list.
    #[serde(rename = "roles.give")]
    RolesGive,
    /// Read the destinations and their accounts.
    #[serde(rename = "machines.view")]
    MachinesView,
    /// Add, change, disable and delete destinations.
    #[serde(rename = "machines.change")]
    MachinesChange,
    /// Change the accounts of the destinations and their groups.
    #[serde(rename = "machines.accounts")]
    MachinesAccounts,
    /// Install and change the gateways.
    #[serde(rename = "gateways.manage")]
    GatewaysManage,
    /// Set how many people answer a request, and what is watched
    /// (ADR-0068).
    #[serde(rename = "requirements.manage")]
    RequirementsManage,
    /// Choose where the alerts go outside the portal, and try them
    /// (ADR-0066).
    #[serde(rename = "alerts.manage")]
    AlertsManage,
    /// Read what the vault keeps, never a secret.
    #[serde(rename = "vault.view")]
    VaultView,
    /// Start the reviews, give suspended accesses back.
    #[serde(rename = "reviews.launch")]
    ReviewsLaunch,
    /// Read who may go where.
    #[serde(rename = "accesses.view")]
    AccessesView,
    /// Give and change accesses, and their windows.
    #[serde(rename = "accesses.give")]
    AccessesGive,
    /// Take accesses back.
    #[serde(rename = "accesses.withdraw")]
    AccessesWithdraw,
    /// Answer the access requests.
    #[serde(rename = "requests.answer")]
    RequestsAnswer,
    /// Let someone see a password of the vault.
    #[serde(rename = "passwords.approve")]
    PasswordsApprove,
    /// Review the emergency accesses.
    #[serde(rename = "emergency.review")]
    EmergencyReview,
    /// Answer the reviews of the accesses.
    #[serde(rename = "reviews.answer")]
    ReviewsAnswer,
    /// Read the journal.
    #[serde(rename = "journal.read")]
    JournalRead,
    /// Replay the sessions of everyone, and search in them.
    #[serde(rename = "sessions.replay")]
    SessionsReplay,
    /// See the sessions in progress.
    #[serde(rename = "sessions.view")]
    SessionsView,
    /// Watch a session in progress.
    #[serde(rename = "sessions.observe")]
    SessionsObserve,
    /// Write to the person of a session in progress.
    #[serde(rename = "sessions.message")]
    SessionsMessage,
    /// Cut a session in progress.
    #[serde(rename = "sessions.cut")]
    SessionsCut,
}

/// What the scope of a permission is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    /// A group of people.
    People,
    /// A group of accounts of the destinations.
    Machines,
}

impl Permission {
    /// Every permission.
    pub const ALL: [Self; 27] = [
        Self::PeopleView,
        Self::PeopleInvite,
        Self::PeopleUnlock,
        Self::PeopleDisable,
        Self::GroupsChange,
        Self::RolesGive,
        Self::MachinesView,
        Self::MachinesChange,
        Self::MachinesAccounts,
        Self::GatewaysManage,
        Self::RequirementsManage,
        Self::AlertsManage,
        Self::VaultView,
        Self::ReviewsLaunch,
        Self::AccessesView,
        Self::AccessesGive,
        Self::AccessesWithdraw,
        Self::RequestsAnswer,
        Self::PasswordsApprove,
        Self::EmergencyReview,
        Self::ReviewsAnswer,
        Self::JournalRead,
        Self::SessionsReplay,
        Self::SessionsView,
        Self::SessionsObserve,
        Self::SessionsMessage,
        Self::SessionsCut,
    ];

    /// The name stored and sent.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PeopleView => "people.view",
            Self::PeopleInvite => "people.invite",
            Self::PeopleUnlock => "people.unlock",
            Self::PeopleDisable => "people.disable",
            Self::GroupsChange => "groups.change",
            Self::RolesGive => "roles.give",
            Self::MachinesView => "machines.view",
            Self::MachinesChange => "machines.change",
            Self::MachinesAccounts => "machines.accounts",
            Self::GatewaysManage => "gateways.manage",
            Self::RequirementsManage => "requirements.manage",
            Self::AlertsManage => "alerts.manage",
            Self::VaultView => "vault.view",
            Self::ReviewsLaunch => "reviews.launch",
            Self::AccessesView => "accesses.view",
            Self::AccessesGive => "accesses.give",
            Self::AccessesWithdraw => "accesses.withdraw",
            Self::RequestsAnswer => "requests.answer",
            Self::PasswordsApprove => "passwords.approve",
            Self::EmergencyReview => "emergency.review",
            Self::ReviewsAnswer => "reviews.answer",
            Self::JournalRead => "journal.read",
            Self::SessionsReplay => "sessions.replay",
            Self::SessionsView => "sessions.view",
            Self::SessionsObserve => "sessions.observe",
            Self::SessionsMessage => "sessions.message",
            Self::SessionsCut => "sessions.cut",
        }
    }

    /// The permission named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == name)
    }

    /// The role it is a part of.
    pub const fn role(self) -> Role {
        match self {
            Self::PeopleView
            | Self::PeopleInvite
            | Self::PeopleUnlock
            | Self::PeopleDisable
            | Self::GroupsChange
            | Self::RolesGive
            | Self::MachinesView
            | Self::MachinesChange
            | Self::MachinesAccounts
            | Self::GatewaysManage
            | Self::RequirementsManage
            | Self::AlertsManage
            | Self::VaultView
            | Self::ReviewsLaunch => Role::Admin,
            Self::AccessesView
            | Self::AccessesGive
            | Self::AccessesWithdraw
            | Self::RequestsAnswer
            | Self::PasswordsApprove
            | Self::EmergencyReview
            | Self::ReviewsAnswer => Role::Policy,
            Self::JournalRead | Self::SessionsReplay => Role::Audit,
            Self::SessionsView
            | Self::SessionsObserve
            | Self::SessionsMessage
            | Self::SessionsCut => Role::Supervisor,
        }
    }

    /// The permission to read that goes with it.
    pub const fn implies(self) -> Option<Self> {
        match self {
            Self::PeopleInvite
            | Self::PeopleUnlock
            | Self::PeopleDisable
            | Self::GroupsChange
            | Self::RolesGive => Some(Self::PeopleView),
            Self::MachinesChange | Self::MachinesAccounts => Some(Self::MachinesView),
            Self::AccessesGive | Self::AccessesWithdraw => Some(Self::AccessesView),
            Self::SessionsObserve | Self::SessionsMessage | Self::SessionsCut => {
                Some(Self::SessionsView)
            }
            _ => None,
        }
    }

    /// What may limit it; `None` if it always bears on everything.
    pub const fn scope(self) -> Option<ScopeKind> {
        match self {
            Self::PeopleView | Self::PeopleInvite | Self::PeopleUnlock | Self::PeopleDisable => {
                Some(ScopeKind::People)
            }
            Self::AccessesView
            | Self::AccessesGive
            | Self::AccessesWithdraw
            | Self::RequestsAnswer
            | Self::SessionsView
            | Self::SessionsObserve
            | Self::SessionsMessage
            | Self::SessionsCut => Some(ScopeKind::Machines),
            _ => None,
        }
    }
}

/// A role, or a part of it, that a person holds or receives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGrant {
    /// The role.
    pub role: Role,
    /// These permissions of the role alone, sorted; absent: all of them,
    /// those to come included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<Permission>>,
    /// End, Unix seconds; absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<u64>,
    /// The group (UUID) it is limited to: of people for the role `admin`,
    /// of accounts for `policy` and `supervisor`; absent: everything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Core → browser: the name to read of that group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_name: Option<String>,
}

impl AdminGrant {
    /// The whole role `role`, on everything, without end.
    pub const fn whole(role: Role) -> Self {
        Self {
            role,
            permissions: None,
            valid_until: None,
            scope: None,
            scope_name: None,
        }
    }

    /// Whether it holds `permission`, whatever its scope and its end.
    pub fn has(&self, permission: Permission) -> bool {
        self.role == permission.role()
            && self
                .permissions
                .as_ref()
                .is_none_or(|p| p.contains(&permission))
    }

    /// The permissions it holds.
    pub fn held(&self) -> impl Iterator<Item = Permission> {
        Permission::ALL.into_iter().filter(|&p| self.has(p))
    }

    /// Checks one grant, and adds the permissions to read that go with the
    /// others.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn checked(mut self) -> Result<Self, WireError> {
        let bad = |what| Err(WireError::Field("administration", what));
        if self.scope_name.is_some() {
            return bad("scope_name ne s'envoie pas");
        }
        if let Some(given) = &mut self.permissions {
            if given.is_empty() {
                return bad("une permission au moins, ou aucune liste");
            }
            if given.iter().any(|p| p.role() != self.role) {
                return bad("une permission n'est pas de ce rôle");
            }
            let implied: Vec<Permission> = given.iter().filter_map(|p| p.implies()).collect();
            given.extend(implied);
            given.sort_unstable();
            given.dedup();
        }
        if let Some(scope) = &self.scope {
            if !is_uuid(scope) {
                return bad("périmètre : identifiant de groupe attendu");
            }
            if self
                .permissions
                .as_ref()
                .is_none_or(|p| p.iter().any(|p| p.scope().is_none()))
            {
                return bad("une de ces permissions vaut toujours partout");
            }
        }
        Ok(self)
    }
}

/// Checks the grants of one person: each role once.
///
/// # Errors
///
/// [`WireError::Field`].
pub fn checked(grants: Vec<AdminGrant>) -> Result<Vec<AdminGrant>, WireError> {
    let mut out: Vec<AdminGrant> = Vec::with_capacity(grants.len().min(Role::ALL.len()));
    for grant in grants {
        if out.iter().any(|g| g.role == grant.role) {
            return Err(WireError::Field("administration", "chaque rôle une fois"));
        }
        out.push(grant.checked()?);
    }
    Ok(out)
}

/// A group that may limit a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeChoice {
    /// UUID of the group.
    pub id: String,
    /// Its name to read.
    pub name: String,
}

/// Core → browser: `GET /api/v1/admin/scopes`, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeChoices {
    /// The groups of people: they limit the role `admin`.
    pub people: Vec<ScopeChoice>,
    /// The groups of accounts: they limit `policy` and `supervisor`.
    pub machines: Vec<ScopeChoice>,
}

/// Browser → core: `POST /api/v1/admin/users/{id}/administration`: all that
/// the person may do from now on, in the place of what they could.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdministrationChange {
    /// What they hold; empty: nothing.
    pub administration: Vec<AdminGrant>,
    /// The person read the advice and goes on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub despite_advice: bool,
}

impl AdministrationChange {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        if body.len() > MAX_BODY {
            return Err(WireError::TooLarge);
        }
        let change: Self =
            serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))?;
        Ok(Self {
            administration: checked(change.administration)?,
            ..change
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: &str = "3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c";

    fn parse(grants: &str) -> Result<Vec<AdminGrant>, WireError> {
        AdministrationChange::parse(format!(r#"{{"administration":[{grants}]}}"#).as_bytes())
            .map(|c| c.administration)
    }

    #[test]
    fn every_permission_has_one_name_and_one_role() {
        for p in Permission::ALL {
            assert_eq!(Permission::parse(p.as_str()), Some(p));
            assert_eq!(
                serde_json::to_string(&p).unwrap(),
                format!("\"{}\"", p.as_str())
            );
            if let Some(read) = p.implies() {
                assert_eq!(read.role(), p.role());
                // A scope never lets out what goes with it.
                assert!(p.scope().is_none() || read.scope() == p.scope(), "{p:?}");
            }
        }
        assert!(Permission::ALL.is_sorted());
        assert_eq!(Permission::parse("roles"), None);
    }

    #[test]
    fn what_goes_with_a_permission_is_added() {
        let held = parse(r#"{"role":"policy","permissions":["accesses.give"]}"#).unwrap();
        assert_eq!(
            held[0].permissions.as_deref(),
            Some(&[Permission::AccessesView, Permission::AccessesGive][..])
        );
        assert!(held[0].has(Permission::AccessesView));
        assert!(!held[0].has(Permission::RequestsAnswer));
        assert!(AdminGrant::whole(Role::Policy).has(Permission::RequestsAnswer));
        assert!(!AdminGrant::whole(Role::Policy).has(Permission::JournalRead));
        assert_eq!(AdminGrant::whole(Role::Audit).held().count(), 2);
    }

    #[test]
    fn a_scope_only_goes_with_what_it_limits() {
        let ok = format!(
            r#"{{"role":"policy","permissions":["accesses.give","requests.answer"],"scope":"{GROUP}"}}"#
        );
        assert!(parse(&ok).is_ok());
        for bad in [
            // The whole role has permissions that bear on everything.
            format!(r#"{{"role":"policy","scope":"{GROUP}"}}"#),
            format!(r#"{{"role":"admin","permissions":["roles.give"],"scope":"{GROUP}"}}"#),
            format!(r#"{{"role":"admin","permissions":["groups.change"],"scope":"{GROUP}"}}"#),
            r#"{"role":"policy","permissions":["accesses.view"],"scope":"web"}"#.to_owned(),
            r#"{"role":"policy","permissions":[]}"#.to_owned(),
            r#"{"role":"policy","permissions":["journal.read"]}"#.to_owned(),
            r#"{"role":"policy"},{"role":"policy"}"#.to_owned(),
            r#"{"role":"policy","scope_name":"x"}"#.to_owned(),
        ] {
            assert!(
                matches!(parse(&bad), Err(WireError::Field("administration", _))),
                "{bad}"
            );
        }
        assert!(matches!(
            parse(r#"{"role":"policy","permissions":["all"]}"#),
            Err(WireError::Json(_))
        ));
    }
}
