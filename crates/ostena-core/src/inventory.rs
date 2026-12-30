//! The minimal inventory (ADR-0014): gateway groups, users, resources,
//! target accounts and rights, administered by `ostena core …`.
//!
//! Every change is one transaction with its audit record: a change that
//! grants (a user, a resource, a right, a policy) is refused if its record
//! cannot be written; a change that only takes away (a user disabled, a
//! right revoked) commits anyway (ADR-0012). The actor is the database
//! user, as for the agent commands.

use std::num::NonZeroU16;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::administration::{AdminGrant, ScopeKind};
use ostena_common::api::portal::{
    MAX_DISPLAY_NAME, RdpMode, ResourceRdp, ResourceVnc, ResourceWeb, VncCredentials, VncLegacy,
    VncSecurity, WebAuth, WebMode, is_display_name, is_sha256_hex,
};
use ostena_common::api::web::Role;
use ostena_common::config::Mode;
use ostena_common::config::scope::PolicySpec;
use ostena_crypto::p256::VerifyingKey;
use ostena_policy::roles::Separation;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::audit::{self, Tx};
use crate::erasure;
use crate::error::CoreError;
use crate::functions::Functions;
use crate::name_mac::NameMac;
use crate::people::administration::limited_by;
use crate::store::{Notice, i64_of, notify_audit, notify_notice, truncate, unix_now, uuid};

mod farms;
mod networks;
mod remote_app;
mod requirements;
mod rules;
mod schedules;
mod session_end;
mod supervision;

pub use farms::{
    FarmMemberRow, FarmRemoval, FarmRow, list_farms, remove_farm_member, set_farm_member,
    set_load_balance_info,
};
pub(crate) use farms::{is_member_of_session, is_pinned, members_of};
pub use networks::{NetworkRow, NewNetwork, create_network, create_network_by, list_networks};
pub use remote_app::set_remote_app;
pub use requirements::{
    Requirement, RequirementRow, RequirementScope, list_requirements, remove_requirement,
    set_requirement,
};
pub(crate) use requirements::{requirement, requirement_of, strictest};
pub use rules::{
    NewRule, RuleEffect, RuleRow, RuleSubject, RuleTarget, add_account_group_member,
    add_account_group_member_by, create_account_group, create_account_group_by, create_rule,
    list_account_groups, list_rules, remove_account_group_member, remove_account_group_member_by,
    revoke_rule,
};
pub(crate) use rules::{put_rule, revoke_by};
pub(crate) use schedules::check_zone;
pub use schedules::{
    NewSchedule, ScheduleRow, create_schedule, create_schedule_by, list_schedules,
    set_resource_time_zone,
};
pub use session_end::set_target_ends_sessions;
pub(crate) use supervision::supervision_required;
pub use supervision::{SupervisionRow, list_supervision, remove_supervision, require_supervision};

/// Longest validity of a right, seconds (366 days).
pub const MAX_RIGHT_SECS: u64 = 366 * 86_400;
/// Bounds of the session length of a right, seconds.
pub const SESSION_SECS: std::ops::RangeInclusive<u32> = 60..=43_200;
/// Most SSH host names of a group (principals of a host certificate).
pub const MAX_HOST_NAMES: usize = 16;

fn invalid(message: impl Into<String>) -> CoreError {
    CoreError::Invalid(message.into())
}

pub(crate) fn admin_event(kind: EventKind, actor: String) -> Event {
    Event::new(kind, Outcome::Success, ActorKind::Admin, actor)
}

/// Who makes a change of the inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admin {
    /// An administration command: the database user is the actor.
    Database,
    /// A user of the portal with the role `admin` (ADR-0020, PR 16): the
    /// actor is `user:<id>`, and the record carries `channel = web`.
    Portal(Uuid),
}

impl Admin {
    /// The actor of the record and of the `created_by` columns.
    pub(crate) async fn actor(self, tx: &mut Tx<'_>) -> Result<String, CoreError> {
        match self {
            Self::Database => audit::admin_actor(tx).await,
            Self::Portal(user) => Ok(format!("user:{user}")),
        }
    }

    /// The record of a change made by `self` as `actor`.
    pub(crate) fn event(self, kind: EventKind, actor: String) -> Event {
        self.event_of(kind, Outcome::Success, actor)
    }

    /// The record of what `self` tried as `actor`, however it went.
    pub(crate) fn event_of(self, kind: EventKind, outcome: Outcome, actor: String) -> Event {
        let event = Event::new(kind, outcome, ActorKind::Admin, actor);
        match self {
            Self::Database => event,
            Self::Portal(_) => event.text(field::CHANNEL, "web"),
        }
    }
}

pub(crate) fn new_id() -> Result<Uuid, CoreError> {
    Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))
}

/// A unique violation (`23505`) becomes a readable refusal.
pub(crate) fn unique(what: &str) -> impl Fn(sqlx::Error) -> CoreError + '_ {
    move |e| match &e {
        sqlx::Error::Database(d) if d.code().as_deref() == Some("23505") => {
            CoreError::Exists(what.to_owned())
        }
        _ => CoreError::from(e),
    }
}

/// Writes a granting record and commits; the record is the last statement.
pub(crate) async fn commit_granting(mut tx: Tx<'_>, event: Event) -> Result<(), CoreError> {
    notify_audit(&mut tx).await?;
    audit::append(&mut tx, event).await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))
}

fn is_name(value: &str, max: usize, extra: &[u8]) -> bool {
    let b = value.as_bytes();
    b.first()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.len() <= max
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(c))
}

/// A user name: `[a-z0-9][a-z0-9._-]{0,63}`.
pub fn is_user_name(value: &str) -> bool {
    is_name(value, 64, b"._-")
}

/// A gateway group name: `[a-z0-9][a-z0-9._-]{0,62}`.
pub fn is_group_name(value: &str) -> bool {
    is_name(value, 63, b"._-")
}

/// A resource name, as in the tunnel messages: `[a-z0-9][a-z0-9.-]{0,62}`.
pub fn is_resource_name(value: &str) -> bool {
    is_name(value, 63, b".-")
}

/// An account on a target, as in the tunnel messages: 1 to 256 bytes, no
/// control character, no leading or trailing space.
pub fn is_account(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && !value.chars().any(char::is_control)
        && !value.starts_with(char::is_whitespace)
        && !value.ends_with(char::is_whitespace)
}

pub(crate) fn check_host_names(names: &[String]) -> Result<(), CoreError> {
    if names.len() > MAX_HOST_NAMES {
        return Err(invalid(format!(
            "au plus {MAX_HOST_NAMES} noms d'hôte SSH par groupe"
        )));
    }
    for name in names {
        let lower = name.bytes().all(|c| !c.is_ascii_uppercase());
        if !lower || ostena_scope::parse_host(name).is_err() || name.contains(',') {
            return Err(invalid(format!(
                "nom d'hôte SSH invalide : {}",
                truncate(name)
            )));
        }
    }
    let mut sorted = names.to_vec();
    sorted.sort();
    sorted.dedup();
    if sorted.len() != names.len() {
        return Err(invalid("nom d'hôte SSH en double"));
    }
    Ok(())
}

// ---------------------------------------------------------------- groups

/// One gateway group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    /// Identifier, the audience of its grants.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// SSH host names (principals of the host certificates).
    pub ssh_host_names: Vec<String>,
    /// Version of the stored scope policy, if any.
    pub policy_version: Option<u64>,
}

/// Creates a gateway group. `id` is the UUID its agents were enrolled
/// with, if any; otherwise a new one.
///
/// # Errors
///
/// [`CoreError::Invalid`] for an invalid or taken name or id,
/// [`CoreError::AuditWrite`] if the record cannot be written.
pub async fn create_group(
    pool: &PgPool,
    id: Option<Uuid>,
    name: &str,
    ssh_host_names: &[String],
) -> Result<Uuid, CoreError> {
    if !is_group_name(name) {
        return Err(invalid("nom de groupe : [a-z0-9][a-z0-9._-]{0,62} attendu"));
    }
    check_host_names(ssh_host_names)?;
    let id = match id {
        Some(id) => id,
        None => new_id()?,
    };
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    sqlx::query!(
        "INSERT INTO gateway_group (id, name, ssh_host_names) VALUES ($1::text::uuid, $2, $3)",
        id.to_string(),
        name,
        ssh_host_names,
    )
    .execute(&mut *tx)
    .await
    .map_err(unique("ce groupe (nom ou identifiant)"))?;
    notify_notice(&mut tx, &Notice::Group(id)).await?;
    let event = admin_event(EventKind::GatewayGroupUpdated, actor)
        .uuid(field::GROUP_ID, id.to_bytes())
        .text(field::NAME, name)
        .text(field::HOST_NAMES, truncate(&ssh_host_names.join(",")));
    commit_granting(tx, event).await?;
    tracing::info!(event = "gateway_group.updated", group = %id, "groupe créé");
    Ok(id)
}

pub(crate) async fn group_id(tx: &mut Tx<'_>, name: &str) -> Result<Uuid, CoreError> {
    let id = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM gateway_group WHERE name = $1 FOR UPDATE"#,
        name
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("groupe {name}")))?;
    uuid(&id)
}

/// Replaces the SSH host names of the group `name`; the running core
/// certifies the host keys of its agents again.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Invalid`],
/// [`CoreError::AuditWrite`].
pub async fn set_group_host_names(
    pool: &PgPool,
    name: &str,
    ssh_host_names: &[String],
) -> Result<(), CoreError> {
    check_host_names(ssh_host_names)?;
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let id = group_id(&mut tx, name).await?;
    sqlx::query!(
        "UPDATE gateway_group SET ssh_host_names = $2, updated_at = now()
         WHERE id = $1::text::uuid",
        id.to_string(),
        ssh_host_names,
    )
    .execute(&mut *tx)
    .await?;
    notify_notice(&mut tx, &Notice::Group(id)).await?;
    let event = admin_event(EventKind::GatewayGroupUpdated, actor)
        .uuid(field::GROUP_ID, id.to_bytes())
        .text(field::NAME, name)
        .text(field::HOST_NAMES, truncate(&ssh_host_names.join(",")));
    commit_granting(tx, event).await
}

/// Checks a scope policy as the agents will: compiled in production mode,
/// no floor exception.
///
/// # Errors
///
/// [`CoreError::Invalid`] with every problem found.
pub fn check_policy(spec: &PolicySpec) -> Result<(), CoreError> {
    if !spec.floor_exceptions.is_empty() {
        return Err(invalid(
            "une politique poussée aux agents ne peut pas lever le plancher (floor_exceptions)",
        ));
    }
    ostena_scope::CompiledPolicy::compile(spec, Mode::Production)
        .map(|_| ())
        .map_err(|e| invalid(format!("politique : {e}")))
}

/// Stores the scope policy of the group `name`, compiled in production
/// mode first, with a new version; the running core pushes it to the
/// agents of the group. Returns the version.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Invalid`] for a policy the agents
/// would refuse, [`CoreError::AuditWrite`].
pub async fn set_group_policy(
    pool: &PgPool,
    name: &str,
    spec: &PolicySpec,
) -> Result<u64, CoreError> {
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let id = group_id(&mut tx, name).await?;
    let mut spec = spec.clone();
    spec.gateway_group = id.to_string();
    check_policy(&spec)?;
    let json = serde_json::to_string(&spec).map_err(|e| invalid(format!("politique : {e}")))?;
    let version = sqlx::query_scalar!(
        r#"UPDATE gateway_group
           SET policy = $2, policy_version = nextval('push_version'), updated_at = now()
           WHERE id = $1::text::uuid RETURNING policy_version AS "version!""#,
        id.to_string(),
        json,
    )
    .fetch_one(&mut *tx)
    .await?;
    let version = u64::try_from(version).unwrap_or(0);
    notify_notice(&mut tx, &Notice::Group(id)).await?;
    let event = admin_event(EventKind::GatewayGroupUpdated, actor)
        .uuid(field::GROUP_ID, id.to_bytes())
        .text(field::NAME, name)
        .u64(field::POLICY_VERSION, version);
    commit_granting(tx, event).await?;
    tracing::info!(event = "gateway_group.updated", group = %id, policy_version = version);
    Ok(version)
}

/// Every group, by name.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_groups(pool: &PgPool) -> Result<Vec<GroupRow>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT id::text AS "id!", name, ssh_host_names, policy_version
           FROM gateway_group ORDER BY name"#
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(GroupRow {
                id: uuid(&r.id)?,
                name: r.name,
                ssh_host_names: r.ssh_host_names,
                policy_version: r.policy_version.and_then(|v| u64::try_from(v).ok()),
            })
        })
        .collect()
}

// ----------------------------------------------------------------- users

/// One user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRow {
    /// Identifier, the principal of their SSH certificates.
    pub id: Uuid,
    /// Login name.
    pub name: String,
    /// Display name.
    pub display_name: String,
    /// `active` or `disabled`.
    pub state: String,
}

/// Creates an active user.
///
/// # Errors
///
/// [`CoreError::Invalid`] for an invalid or taken name,
/// [`CoreError::AuditWrite`].
pub async fn add_user(pool: &PgPool, name: &str, display_name: &str) -> Result<Uuid, CoreError> {
    if !is_user_name(name) {
        return Err(invalid(
            "nom d'utilisateur : [a-z0-9][a-z0-9._-]{0,63} attendu",
        ));
    }
    let chars = display_name.chars().count();
    if !(1..=128).contains(&chars) || display_name.chars().any(char::is_control) {
        return Err(invalid(
            "nom affiché : 1 à 128 caractères, sans caractère de contrôle",
        ));
    }
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    sqlx::query!(
        "INSERT INTO app_user (id, name, display_name) VALUES ($1::text::uuid, $2, $3)",
        id.to_string(),
        name,
        display_name,
    )
    .execute(&mut *tx)
    .await
    .map_err(unique("cet utilisateur"))?;
    let event = admin_event(EventKind::UserCreated, actor)
        .uuid(field::USER_ID, id.to_bytes())
        .text(field::NAME, name)
        .text(field::DISPLAY_NAME, truncate(display_name));
    commit_granting(tx, event).await?;
    tracing::info!(event = "user.created", user = %id);
    Ok(id)
}

/// Every user, by name; the erased accounts have none and are left out.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_users(pool: &PgPool) -> Result<Vec<UserRow>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT id::text AS "id!", name, display_name, state FROM app_user
           WHERE erased_at IS NULL ORDER BY name"#
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(UserRow {
                id: uuid(&r.id)?,
                name: r.name,
                display_name: r.display_name,
                state: r.state,
            })
        })
        .collect()
}

/// Disables the user `name`, revokes their login sessions still valid and
/// deletes their factors (password digest, TOTP secret, `WebAuthn` keys;
/// `user.factors_erased`); the running core tells the agents concerned. Returns how many sessions
/// were revoked. Disabling a disabled user revokes what is left, if
/// anything, and audits only that: `user.disabled` is written once.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn disable_user(pool: &PgPool, name: &str) -> Result<usize, CoreError> {
    disable_user_by(pool, Admin::Database, name, &Disabling::default()).await
}

/// What accompanies the disabling of a user (ADR-0052, section 3).
#[derive(Clone, Copy, Default)]
pub struct Disabling<'a> {
    /// Why, 1 to 256 characters: kept with the account; the audit chain
    /// holds its length and its keyed hash.
    pub reason: Option<&'a str>,
    /// The key of that hash.
    pub mac: Option<&'a NameMac>,
    /// The code of the advice the administrator went against.
    pub advice: Option<&'static str>,
}

/// [`disable_user`], by `admin`, with what `with` says.
///
/// # Errors
///
/// As [`disable_user`].
#[allow(clippy::too_many_lines, reason = "one transaction, read in order")]
pub async fn disable_user_by(
    pool: &PgPool,
    admin: Admin,
    name: &str,
    with: &Disabling<'_>,
) -> Result<usize, CoreError> {
    let mut tx = pool.begin().await?;
    let actor = admin.actor(&mut tx).await?;
    let factors_actor = actor.clone();
    // Lock order (ADR-0014): the user, then their login sessions.
    let user = sqlx::query!(
        r#"SELECT id::text AS "id!", state = 'active' AS "active!"
           FROM app_user WHERE name = $1 AND erased_at IS NULL FOR UPDATE"#,
        name,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("utilisateur {name}")))?;
    let id = uuid(&user.id)?;
    if user.active {
        sqlx::query!(
            "UPDATE app_user SET state = 'disabled', disabled_at = now(), disabled_reason = $2
             WHERE id = $1::text::uuid",
            id.to_string(),
            with.reason,
        )
        .execute(&mut *tx)
        .await?;
    }
    // The factors go with the account (ADR-0033, section 7), also those of
    // an account its source had disabled.
    let factors = erasure::erase_factors(&mut tx, id).await?;
    let sessions = revoke_logins(&mut tx, id, &actor, DISABLED).await?;
    if !user.active && sessions.is_empty() && factors.is_none() {
        // Already disabled, nothing left: nothing changes.
        tx.rollback().await?;
        return Ok(0);
    }
    notify_audit(&mut tx).await?;
    // Protective, last statements before the commit.
    for session in &sessions {
        audit::append_protective(
            &mut tx,
            admin
                .event(EventKind::LoginSessionRevoked, actor.clone())
                .uuid(field::LOGIN_SESSION, session.to_bytes())
                .uuid(field::USER_ID, id.to_bytes())
                .text(field::REASON, DISABLED),
        )
        .await;
    }
    if user.active {
        let mut event = admin
            .event(EventKind::UserDisabled, actor)
            .uuid(field::USER_ID, id.to_bytes())
            .text(field::NAME, name)
            .u64(field::REVOKED_SESSIONS, sessions.len() as u64);
        if let Some(reason) = with.reason {
            event = event.u64(field::LENGTH, reason.chars().count() as u64);
            if let Some(mac) = with.mac {
                event = event
                    .bytes(
                        field::REASON_HMAC,
                        mac.disabling_reason_tag(&id.to_bytes(), reason),
                    )
                    .text(field::KID, mac.kid());
            }
        }
        if let Some(code) = with.advice {
            event = event.text(field::ADVICE, code);
        }
        audit::append_protective(&mut tx, event).await;
    }
    if let Some(factors) = factors {
        audit::append_protective(
            &mut tx,
            erasure::factors_event(
                admin.event(EventKind::UserFactorsErased, factors_actor),
                id,
                &factors,
            ),
        )
        .await;
    }
    tx.commit().await?;
    tracing::warn!(event = "user.disabled", user = %id, revoked_sessions = sessions.len());
    Ok(sessions.len())
}

const DISABLED: &str = "utilisateur désactivé";

/// Revokes the login sessions of `user` still valid, by `by` for `reason`,
/// and tells the running core. Returns them; the caller audits each one.
pub(crate) async fn revoke_logins(
    tx: &mut Tx<'_>,
    user: Uuid,
    by: &str,
    reason: &str,
) -> Result<Vec<Uuid>, CoreError> {
    let sessions = sqlx::query_scalar!(
        r#"UPDATE login_session
           SET revoked_at = now(), revoked_by = $2, revocation_reason = $3
           WHERE user_id = $1::text::uuid AND revoked_at IS NULL AND expires_at > $4
           RETURNING id::text AS "id!""#,
        user.to_string(),
        by,
        reason,
        i64_of(unix_now()),
    )
    .fetch_all(&mut **tx)
    .await?;
    let sessions = sessions
        .iter()
        .map(|s| uuid(s))
        .collect::<Result<Vec<_>, _>>()?;
    for session in &sessions {
        notify_notice(tx, &Notice::LoginRevoked(*session)).await?;
    }
    Ok(sessions)
}

/// Gives the whole role `role` to the user `name` (portal, ADR-0020). Giving
/// a role the user has changes nothing. Returns whether it was given now. A
/// role incompatible with one the user holds is refused under strict
/// `separation` (ADR-0022).
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Policy`] (`POL-E006`),
/// [`CoreError::AuditWrite`], [`CoreError::Database`].
pub async fn grant_role(
    pool: &PgPool,
    name: &str,
    role: Role,
    separation: Separation,
) -> Result<bool, CoreError> {
    let whole = AdminGrant::whole(role);
    grant_role_by(pool, Admin::Database, name, &whole, separation, false).await
}

/// Gives `grant` to the user `name`, by `admin`, in the place of what they
/// held of its role (ADR-0057). With `despite_advice`, an incompatible role
/// is given all the same, marked as accepted and recorded with the code of
/// the advice (ADR-0052, section 1).
///
/// # Errors
///
/// As [`grant_role`].
pub async fn grant_role_by(
    pool: &PgPool,
    admin: Admin,
    name: &str,
    grant: &AdminGrant,
    separation: Separation,
    despite_advice: bool,
) -> Result<bool, CoreError> {
    let mut tx = pool.begin().await?;
    let actor = admin.actor(&mut tx).await?;
    let id = user_id(&mut tx, name).await?;
    let given = RoleGrant {
        admin,
        actor,
        separation,
        despite_advice,
    };
    let Some(event) = given.insert(&mut tx, id, name, grant).await? else {
        tx.rollback().await?;
        return Ok(false);
    };
    commit_granting(tx, event).await?;
    tracing::info!(event = "user.role_granted", user = %id, role = grant.role.as_str());
    Ok(true)
}

/// The group named `name` that may limit `role` (ADR-0057): of people for
/// `admin`, of accounts for the others.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn scope_id(pool: &PgPool, role: Role, name: &str) -> Result<String, CoreError> {
    let people = limited_by(role) == Some(ScopeKind::People);
    sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM user_group WHERE $2 AND name = $1
           UNION ALL SELECT id::text FROM account_group WHERE NOT $2 AND name = $1"#,
        name,
        people,
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("groupe {name}")))
}

/// How roles are given in a transaction of the caller.
pub(crate) struct RoleGrant {
    pub admin: Admin,
    pub actor: String,
    pub separation: Separation,
    pub despite_advice: bool,
}

impl RoleGrant {
    /// Gives `grant` to `id`, named `name`, in the place of what they held
    /// of its role, or accepts the cumulation of a role they had. Returns
    /// the record to write; `None` if nothing changes.
    pub(crate) async fn insert(
        &self,
        tx: &mut Tx<'_>,
        id: Uuid,
        name: &str,
        grant: &AdminGrant,
    ) -> Result<Option<Event>, CoreError> {
        let role = grant.role;
        // Separate administration roles (ADR-0022), `POL-E006`.
        let checked =
            crate::policy::check_role_grant(&mut *tx, id, role.as_str(), self.separation).await;
        let advice = match checked {
            Ok(()) => None,
            Err(CoreError::Policy { code, .. }) if self.despite_advice => Some(code),
            Err(e) => return Err(e),
        };
        let (people, accounts) = match limited_by(role) {
            Some(ScopeKind::People) => (grant.scope.as_deref(), None),
            Some(ScopeKind::Machines) => (None, grant.scope.as_deref()),
            None => (None, None),
        };
        let scope_name = scope_name(tx, people, accounts).await?;
        let permissions: Option<Vec<String>> = grant
            .permissions
            .as_ref()
            .map(|p| p.iter().map(|p| p.as_str().to_owned()).collect());
        let granted = sqlx::query!(
            "INSERT INTO user_role (user_id, role, granted_by, accepted, permissions,
                                    valid_until, user_group_id, account_group_id)
             VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7::text::uuid, $8::text::uuid)
             ON CONFLICT (user_id, role) DO UPDATE
             SET accepted = user_role.accepted OR EXCLUDED.accepted,
                 granted_by = EXCLUDED.granted_by, permissions = EXCLUDED.permissions,
                 valid_until = EXCLUDED.valid_until, user_group_id = EXCLUDED.user_group_id,
                 account_group_id = EXCLUDED.account_group_id
             WHERE (EXCLUDED.accepted AND NOT user_role.accepted)
                OR (EXCLUDED.permissions, EXCLUDED.valid_until, EXCLUDED.user_group_id,
                    EXCLUDED.account_group_id)
                   IS DISTINCT FROM (user_role.permissions, user_role.valid_until,
                                     user_role.user_group_id, user_role.account_group_id)",
            id.to_string(),
            role.as_str(),
            self.actor,
            advice.is_some(),
            permissions.as_deref() as Option<&[String]>,
            grant.valid_until.map(i64_of),
            people,
            accounts,
        )
        .execute(&mut **tx)
        .await?
        .rows_affected()
            == 1;
        if !granted {
            return Ok(None);
        }
        let mut event = self
            .admin
            .event(EventKind::UserRoleGranted, self.actor.clone())
            .uuid(field::USER_ID, id.to_bytes())
            .text(field::NAME, name)
            .text(field::ROLE, role.as_str());
        if let Some(permissions) = permissions {
            event = event.text(field::PERMISSIONS, permissions.join(","));
        }
        if let Some(until) = grant.valid_until {
            event = event.u64(field::VALID_UNTIL, until);
        }
        if let Some(group) = scope_name {
            let named = if people.is_some() {
                field::USER_GROUP
            } else {
                field::ACCOUNT_GROUP
            };
            event = event.text(named, truncate(&group));
        }
        Ok(Some(match advice {
            Some(code) => event.text(field::ADVICE, code),
            None => event,
        }))
    }
}

/// The name of the group of people `people` or of accounts `accounts`, for
/// the record.
async fn scope_name(
    tx: &mut Tx<'_>,
    people: Option<&str>,
    accounts: Option<&str>,
) -> Result<Option<String>, CoreError> {
    if people.is_none() && accounts.is_none() {
        return Ok(None);
    }
    sqlx::query_scalar!(
        r#"SELECT name AS "name!" FROM user_group WHERE id = $1::text::uuid
           UNION ALL SELECT name FROM account_group WHERE id = $2::text::uuid"#,
        people,
        accounts,
    )
    .fetch_optional(&mut **tx)
    .await?
    .map(Some)
    .ok_or_else(|| CoreError::NotFound("groupe du périmètre".into()))
}

/// Takes `role` from the user `name`; the browser sessions open see it at
/// their next request. Returns whether the user had it.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn revoke_role(pool: &PgPool, name: &str, role: Role) -> Result<bool, CoreError> {
    revoke_role_by(pool, Admin::Database, name, role, None).await
}

/// [`revoke_role`], by `admin`, who went against `advice`, if any.
///
/// # Errors
///
/// As [`revoke_role`].
pub async fn revoke_role_by(
    pool: &PgPool,
    admin: Admin,
    name: &str,
    role: Role,
    advice: Option<&'static str>,
) -> Result<bool, CoreError> {
    let mut tx = pool.begin().await?;
    let actor = admin.actor(&mut tx).await?;
    let id = user_id(&mut tx, name).await?;
    let removed = sqlx::query!(
        "DELETE FROM user_role WHERE user_id = $1::text::uuid AND role = $2",
        id.to_string(),
        role.as_str(),
    )
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if !removed {
        tx.rollback().await?;
        return Ok(false);
    }
    notify_audit(&mut tx).await?;
    // Protective, last statement before the commit.
    let event = admin
        .event(EventKind::UserRoleRevoked, actor)
        .uuid(field::USER_ID, id.to_bytes())
        .text(field::NAME, name)
        .text(field::ROLE, role.as_str());
    let event = match advice {
        Some(code) => event.text(field::ADVICE, code),
        None => event,
    };
    audit::append_protective(&mut tx, event).await;
    tx.commit().await?;
    tracing::warn!(event = "user.role_revoked", user = %id, role = role.as_str());
    Ok(true)
}

/// The roles of the user `name`, sorted.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn user_roles(pool: &PgPool, name: &str) -> Result<Vec<Role>, CoreError> {
    let rows = sqlx::query_scalar!(
        "SELECT r.role FROM user_role r JOIN app_user u ON u.id = r.user_id
         WHERE u.name = $1 ORDER BY r.role",
        name,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().filter_map(|r| Role::parse(r)).collect())
}

async fn user_id(tx: &mut Tx<'_>, name: &str) -> Result<Uuid, CoreError> {
    let id = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM app_user
           WHERE name = $1 AND erased_at IS NULL FOR SHARE"#,
        name
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("utilisateur {name}")))?;
    uuid(&id)
}

// ------------------------------------------------------------- resources

/// The pinned host key of a target, from its OpenSSH public key line (the
/// content of `ssh_host_ecdsa_key.pub`): ECDSA P-256 only.
///
/// # Errors
///
/// [`CoreError::Invalid`].
pub fn parse_host_key(line: &str) -> Result<VerifyingKey, CoreError> {
    ostena_ssh::keys::parse_public_line(line.trim()).ok_or_else(|| {
        invalid("clé d'hôte : une ligne « ecdsa-sha2-nistp256 AAAA… » (ssh_host_ecdsa_key.pub) attendue")
    })
}

/// One resource and its accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRow {
    /// Identifier.
    pub id: Uuid,
    /// Name, as users type it.
    pub name: String,
    /// Target host.
    pub host: String,
    /// Target port (SSH).
    pub port: u16,
    /// Name of its gateway group.
    pub group: String,
    /// Its SSH host key is pinned.
    pub host_key_pinned: bool,
    /// Its RDP settings, when it is served by RDP (ADR-0019).
    pub rdp: Option<ResourceRdp>,
    /// The program it opens instead of the desktop (ADR-0048).
    pub remote_app: Option<String>,
    /// The target ends its Windows sessions itself (ADR-0026, section 8).
    pub target_ends_sessions: bool,
    /// Its settings of web application (ADR-0030).
    pub web: Option<ResourceWeb>,
    /// Its VNC settings, when it is served by VNC (ADR-0029).
    pub vnc: Option<ResourceVnc>,
    /// Its accounts, by name.
    pub accounts: Vec<String>,
    /// Those whose password the vault keeps (ADR-0038).
    pub at_vault: Vec<String>,
    /// Those whose password Windows LAPS keeps (ADR-0049).
    pub in_laps: Vec<String>,
    /// Its display name, when it has one.
    pub display_name: Option<String>,
}

/// The RDP settings of a resource (ADR-0019), checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdpSettings {
    /// RDP port.
    pub port: u16,
    /// DNS name of the target.
    pub target_name: Option<String>,
    /// Pinned SHA-256 of the DER certificate of the target.
    pub certificate_sha256: Option<[u8; 32]>,
    /// Authentication mode.
    pub mode: RdpMode,
}

impl RdpSettings {
    /// The settings of `rdp`, checked.
    ///
    /// # Errors
    ///
    /// [`CoreError::Invalid`].
    pub fn of(rdp: &ResourceRdp) -> Result<Self, CoreError> {
        rdp.check()
            .map_err(|e| invalid(format!("réglages RDP : {e}")))?;
        let certificate_sha256 = match &rdp.certificate_sha256 {
            None => None,
            Some(hex) => Some(sha256_of_hex(hex).ok_or_else(|| {
                invalid("empreinte du certificat : SHA-256 en hexadécimal minuscule attendu")
            })?),
        };
        Ok(Self {
            port: rdp.port,
            target_name: rdp.target_name.clone(),
            certificate_sha256,
            mode: rdp.mode,
        })
    }
}

/// The VNC settings of a resource (ADR-0029), checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VncSettings {
    /// VNC port.
    pub port: u16,
    /// VeNCrypt X.509 or the declared legacy types.
    pub security: VncSecurity,
    /// DNS name of the target (VeNCrypt).
    pub target_name: Option<String>,
    /// Pinned SHA-256 of the DER certificate of the target (VeNCrypt).
    pub certificate_sha256: Option<[u8; 32]>,
    /// The legacy types declared, in the order of preference of the
    /// driver.
    pub legacy: Vec<VncLegacy>,
    /// What the agent plays.
    pub credentials: VncCredentials,
}

impl VncSettings {
    /// The settings of `vnc`, checked.
    ///
    /// # Errors
    ///
    /// [`CoreError::Invalid`].
    pub fn of(vnc: &ResourceVnc) -> Result<Self, CoreError> {
        vnc.check()
            .map_err(|e| invalid(format!("réglages VNC : {e}")))?;
        let certificate_sha256 = match &vnc.certificate_sha256 {
            None => None,
            Some(hex) => Some(sha256_of_hex(hex).ok_or_else(|| {
                invalid("empreinte du certificat : SHA-256 en hexadécimal minuscule attendu")
            })?),
        };
        let mut legacy = vnc.legacy.clone();
        legacy.sort_unstable();
        Ok(Self {
            port: vnc.port,
            security: vnc.security,
            target_name: vnc.target_name.clone(),
            certificate_sha256,
            legacy,
            credentials: vnc.credentials,
        })
    }

    /// The settings as the API shows them.
    pub fn view(&self) -> ResourceVnc {
        ResourceVnc {
            port: self.port,
            security: self.security,
            target_name: self.target_name.clone(),
            certificate_sha256: self.certificate_sha256.map(|c| hex_of(&c)),
            legacy: self.legacy.clone(),
            credentials: self.credentials,
        }
    }

    /// The names of the legacy types, as stored.
    pub(crate) fn legacy_names(&self) -> Vec<String> {
        self.legacy.iter().map(|l| l.as_str().to_owned()).collect()
    }

    /// Adds the settings to `event` (`resource.created`); `beside_rdp`: the
    /// certificate of its RDP settings is already there.
    fn fields(&self, mut event: Event, beside_rdp: bool) -> Event {
        event = event
            .u64(field::VNC_PORT, u64::from(self.port))
            .text(field::VNC_SECURITY, self.security.as_str())
            .text(field::VNC_LEGACY, self.legacy_names().join(" "))
            .text(field::VNC_AUTH, self.credentials.as_str());
        if let Some(name) = &self.target_name {
            event = event.text(field::VNC_TARGET_NAME, truncate(name));
        }
        if let Some(fp) = self.certificate_sha256 {
            // A record has each field once.
            let name = if beside_rdp {
                field::VNC_CERTIFICATE_SHA256
            } else {
                field::CERTIFICATE_SHA256
            };
            event = event.bytes(name, fp);
        }
        event
    }

    /// The settings as stored; `None` for a resource not served by VNC, or
    /// columns the constraints would refuse.
    pub(crate) fn stored(
        port: Option<i32>,
        security: Option<&str>,
        target_name: Option<String>,
        certificate_sha256: Option<Vec<u8>>,
        legacy: &[String],
        credentials: Option<&str>,
    ) -> Option<Self> {
        let mut legacy = legacy
            .iter()
            .map(|l| VncLegacy::parse(l))
            .collect::<Option<Vec<_>>>()?;
        legacy.sort_unstable();
        Some(Self {
            port: u16::try_from(port?).ok()?,
            security: VncSecurity::parse(security?)?,
            target_name,
            certificate_sha256: match certificate_sha256 {
                None => None,
                Some(c) => Some(<[u8; 32]>::try_from(c.as_slice()).ok()?),
            },
            legacy,
            credentials: VncCredentials::parse(credentials?)?,
        })
    }
}

/// The settings of a web application (ADR-0030), checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSettings {
    /// The allowed origins, normalised, the first being the entry point.
    pub origins: Vec<String>,
    /// One SPKI pin per origin, or none (PKI).
    pub spki_sha256: Option<Vec<[u8; 32]>>,
    /// Proxy or isolated browser.
    pub mode: WebMode,
    /// TLS 1.2 admitted towards the application.
    pub tls12: bool,
    /// Allowed path prefixes; none: every path.
    pub paths: Vec<String>,
    /// The authentication the agent plays (PR 7b2).
    pub auth: WebAuth,
}

impl WebSettings {
    /// The settings of `web`, checked: each origin parsed strictly
    /// (`https`, host, port, nothing else) and never twice, the pins one per
    /// origin, the paths valid prefixes.
    ///
    /// # Errors
    ///
    /// [`CoreError::Invalid`].
    pub fn of(web: &ResourceWeb) -> Result<Self, CoreError> {
        web.check()
            .map_err(|e| invalid(format!("réglages web : {e}")))?;
        let mut origins: Vec<String> = Vec::with_capacity(web.origins.len());
        for text in &web.origins {
            let origin = ostena_webproxy::AppOrigin::parse(text)
                .map_err(|e| invalid(format!("origine « {} » : {}", truncate(text), e.0)))?;
            let origin = origin.to_string();
            if origins.contains(&origin) {
                return Err(invalid(format!("origine en double : {origin}")));
            }
            origins.push(origin);
        }
        let spki_sha256 = if web.spki_sha256.is_empty() {
            None
        } else {
            Some(
                web.spki_sha256
                    .iter()
                    .map(|p| {
                        sha256_of_hex(p).ok_or_else(|| {
                            invalid("empreinte SPKI : SHA-256 en hexadécimal minuscule attendu")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            )
        };
        ostena_webproxy::rights::check_prefixes(&web.paths).map_err(|e| invalid(e.0))?;
        match &web.auth {
            WebAuth::None {} | WebAuth::Basic {} => {}
            WebAuth::Header { name, .. } => {
                ostena_webproxy::auth::check_header_name(name)
                    .map_err(|e| invalid(format!("authentification web : {e}")))?;
            }
            WebAuth::Form {
                path,
                username_field,
                password_field,
                hidden_fields: _,
            } => {
                ostena_webproxy::auth::check_form(path, username_field, password_field)
                    .map_err(|e| invalid(format!("authentification web : {e}")))?;
            }
        }
        Ok(Self {
            origins,
            spki_sha256,
            mode: web.mode,
            tls12: web.tls12,
            paths: web.paths.clone(),
            auth: web.auth.clone(),
        })
    }

    /// The settings as the API shows them.
    pub fn view(&self) -> ResourceWeb {
        ResourceWeb {
            origins: self.origins.clone(),
            spki_sha256: self
                .spki_sha256
                .iter()
                .flatten()
                .map(|p| hex_of(p))
                .collect(),
            mode: self.mode,
            tls12: self.tls12,
            paths: self.paths.clone(),
            auth: self.auth.clone(),
        }
    }

    /// The settings as stored; `None` for a resource that is not a web
    /// application, or columns the constraints would refuse.
    pub(crate) fn stored(
        origins: Option<Vec<String>>,
        spki_sha256: Option<Vec<Vec<u8>>>,
        mode: Option<&str>,
        tls12: bool,
        paths: Vec<String>,
        (auth, auth_params): (&str, &[String]),
    ) -> Option<Self> {
        let origins = origins?;
        let auth = WebAuth::stored(auth, auth_params)?;
        let mode = WebMode::parse(mode?)?;
        let spki_sha256 = match spki_sha256 {
            None => None,
            Some(pins) => Some(
                pins.iter()
                    .map(|p| <[u8; 32]>::try_from(p.as_slice()).ok())
                    .collect::<Option<Vec<_>>>()?,
            ),
        };
        Some(Self {
            origins,
            spki_sha256,
            mode,
            tls12,
            paths,
            auth,
        })
    }
}

/// 32 bytes from 64 lower-case hexadecimal characters.
fn sha256_of_hex(hex: &str) -> Option<[u8; 32]> {
    if !is_sha256_hex(hex) {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// Lower-case hexadecimal of a SHA-256.
pub(crate) fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// A new resource: its SSH host key, its RDP settings, or both.
#[derive(Debug, Clone, Copy)]
pub struct NewTarget<'a> {
    /// Name, as users type it.
    pub name: &'a str,
    /// Target host.
    pub host: &'a str,
    /// SSH port.
    pub port: u16,
    /// Gateway group.
    pub group: &'a str,
    /// The pinned SSH host key of the target.
    pub ssh_host_key: Option<&'a VerifyingKey>,
    /// The RDP settings of the target.
    pub rdp: Option<&'a RdpSettings>,
    /// The settings of a web application (ADR-0030).
    pub web: Option<&'a WebSettings>,
    /// The VNC settings of the target (ADR-0029).
    pub vnc: Option<&'a VncSettings>,
}

/// Adds a resource reached through the agents of the group `group`, with
/// the pinned SSH host key of the target.
///
/// # Errors
///
/// [`CoreError::Invalid`] for an invalid or taken name, an invalid host or
/// port; [`CoreError::NotFound`] for an unknown group;
/// [`CoreError::AuditWrite`].
pub async fn add_resource(
    pool: &PgPool,
    name: &str,
    host: &str,
    port: u16,
    group: &str,
    ssh_host_key: &VerifyingKey,
) -> Result<Uuid, CoreError> {
    add_resource_by(
        pool,
        Admin::Database,
        &NewTarget {
            name,
            host,
            port,
            group,
            ssh_host_key: Some(ssh_host_key),
            rdp: None,
            web: None,
            vnc: None,
        },
    )
    .await
}

/// Adds the RDP, web and VNC settings of a resource to `event`
/// (`resource.created`, `resource.changed`).
pub(crate) fn settings_fields(
    mut event: Event,
    rdp: Option<&RdpSettings>,
    web: Option<&WebSettings>,
    vnc: Option<&VncSettings>,
) -> Event {
    if let Some(rdp) = rdp {
        event = event
            .u64(field::RDP_PORT, u64::from(rdp.port))
            .text(field::RDP_MODE, rdp.mode.as_str());
        if let Some(name) = &rdp.target_name {
            event = event.text(field::RDP_TARGET_NAME, truncate(name));
        }
        if let Some(fp) = rdp.certificate_sha256 {
            event = event.bytes(field::CERTIFICATE_SHA256, fp);
        }
    }
    if let Some(web) = web {
        event = event
            .text(field::WEB_ORIGINS, truncate(&web.origins.join(" ")))
            .text(field::WEB_MODE, web.mode.as_str())
            .text(
                field::WEB_TRUST,
                if web.spki_sha256.is_some() {
                    "spki_pin"
                } else {
                    "pki"
                },
            )
            .text(field::WEB_PATHS, truncate(&web.paths.join(" ")))
            .u64(field::WEB_TLS12, u64::from(web.tls12))
            .text(field::WEB_AUTH, web.auth.audit_name());
    }
    if let Some(vnc) = vnc {
        event = vnc.fields(event, rdp.is_some_and(|r| r.certificate_sha256.is_some()));
    }
    event
}

/// Adds `target`, made by `by`: with its SSH host key, its RDP settings
/// (ADR-0019), or both.
///
/// # Errors
///
/// As [`add_resource`]; [`CoreError::Invalid`] without SSH host key nor RDP
/// settings.
pub async fn add_resource_by(
    pool: &PgPool,
    by: Admin,
    target: &NewTarget<'_>,
) -> Result<Uuid, CoreError> {
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let (id, event) = insert_resource(&mut tx, by, actor, target).await?;
    commit_granting(tx, event).await?;
    log_created(id, target);
    Ok(id)
}

/// Logs that `target` was created as `id`, once committed.
pub(crate) fn log_created(id: Uuid, target: &NewTarget<'_>) {
    tracing::info!(
        event = "resource.created",
        resource = %id,
        name = target.name,
        rdp = target.rdp.is_some(),
        vnc = target.vnc.is_some(),
        web = target.web.is_some(),
        web_tls12 = target.web.is_some_and(|w| w.tls12)
    );
}

/// Inserts `target` in `tx` for `actor`; the record is the caller's to
/// append (it grants).
///
/// # Errors
///
/// As [`add_resource_by`].
pub(crate) async fn insert_resource(
    tx: &mut Tx<'_>,
    by: Admin,
    actor: String,
    target: &NewTarget<'_>,
) -> Result<(Uuid, Event), CoreError> {
    let NewTarget {
        name,
        host,
        port,
        group,
        ssh_host_key,
        rdp,
        web,
        vnc,
    } = *target;
    if !is_resource_name(name) {
        return Err(invalid(
            "nom de ressource : [a-z0-9][a-z0-9.-]{0,62} attendu",
        ));
    }
    ostena_scope::parse_host(host).map_err(|e| invalid(format!("hôte : {e}")))?;
    if port == 0 || rdp.is_some_and(|r| r.port == 0) || vnc.is_some_and(|v| v.port == 0) {
        return Err(invalid("port nul"));
    }
    if ssh_host_key.is_none() && rdp.is_none() && web.is_none() && vnc.is_none() {
        return Err(invalid(
            "une ressource a une clé d'hôte SSH, des réglages RDP, VNC ou d'application web",
        ));
    }
    let id = new_id()?;
    let group_id = group_id(tx, group).await?;
    let pins: Option<Vec<Vec<u8>>> = web
        .and_then(|w| w.spki_sha256.as_ref())
        .map(|pins| pins.iter().map(|p| p.to_vec()).collect());
    sqlx::query!(
        "INSERT INTO resource (id, name, host, port, ssh_host_p256_public, gateway_group,
                               rdp_port, rdp_target_name, rdp_certificate_sha256, rdp_mode,
                               web_origins, web_spki_sha256, web_mode, web_tls12, web_paths,
                               vnc_port, vnc_security, vnc_target_name,
                               vnc_certificate_sha256, vnc_legacy, vnc_credentials,
                               web_auth, web_auth_params)
         VALUES ($1::text::uuid, $2, $3, $4, $5, $6::text::uuid, $7, $8, $9, $10,
                 $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23)",
        id.to_string(),
        name,
        host,
        i32::from(port),
        ssh_host_key.map(|k| k.to_bytes().to_vec()),
        group_id.to_string(),
        rdp.map(|r| i32::from(r.port)),
        rdp.and_then(|r| r.target_name.as_deref()),
        rdp.and_then(|r| r.certificate_sha256).map(|c| c.to_vec()),
        rdp.map(|r| r.mode.as_str()),
        web.map(|w| w.origins.as_slice()),
        pins.as_deref(),
        web.map(|w| w.mode.as_str()),
        web.is_some_and(|w| w.tls12),
        &web.map(|w| w.paths.clone()).unwrap_or_default(),
        vnc.map(|v| i32::from(v.port)),
        vnc.map(|v| v.security.as_str()),
        vnc.and_then(|v| v.target_name.as_deref()),
        vnc.and_then(|v| v.certificate_sha256).map(|c| c.to_vec()),
        &vnc.map(VncSettings::legacy_names).unwrap_or_default(),
        vnc.map(|v| v.credentials.as_str()),
        web.map_or("none", |w| w.auth.kind()),
        &web.map(|w| w.auth.params()).unwrap_or_default(),
    )
    .execute(&mut **tx)
    .await
    .map_err(unique("cette ressource"))?;
    let mut event = by
        .event(EventKind::ResourceCreated, actor)
        .uuid(field::RESOURCE_ID, id.to_bytes())
        .text(field::NAME, name)
        .text(field::HOST, truncate(host))
        .u64(field::PORT, u64::from(port))
        .uuid(field::GROUP_ID, group_id.to_bytes());
    if let Some(key) = ssh_host_key {
        event = event.bytes(
            field::SSH_HOST_SHA256,
            ostena_crypto::sha256::digest(&key.to_bytes()),
        );
    }
    event = settings_fields(event, rdp, web, vnc);
    Ok((id, event))
}

/// Adds, in `tx`, the resource of an application that trusts Ostena
/// (ADR-0047): no agent opens it, its settings are those of its client.
///
/// # Errors
///
/// As [`add_resource`].
pub(crate) async fn add_federated_resource(
    tx: &mut Tx<'_>,
    actor: &str,
    (name, host, port): (&str, &str, u16),
    group: &str,
) -> Result<Uuid, CoreError> {
    if !is_resource_name(name) {
        return Err(invalid(
            "nom de ressource : [a-z0-9][a-z0-9.-]{0,62} attendu",
        ));
    }
    let id = new_id()?;
    let group_id = group_id(tx, group).await?;
    sqlx::query!(
        "INSERT INTO resource (id, name, host, port, gateway_group)
         VALUES ($1::text::uuid, $2, $3, $4, $5::text::uuid)",
        id.to_string(),
        name,
        host,
        i32::from(port),
        group_id.to_string(),
    )
    .execute(&mut **tx)
    .await
    .map_err(unique("cette ressource"))?;
    let event = Event::new(
        EventKind::ResourceCreated,
        Outcome::Success,
        ActorKind::Admin,
        actor,
    )
    .uuid(field::RESOURCE_ID, id.to_bytes())
    .text(field::NAME, name)
    .text(field::HOST, truncate(host))
    .u64(field::PORT, u64::from(port))
    .uuid(field::GROUP_ID, group_id.to_bytes());
    // Granting: the caller commits after it.
    audit::append(tx, event).await?;
    Ok(id)
}

/// Sets the display name of the resource `resource` (`None` clears it):
/// what the portal shows in place of its name, never what the core decides
/// on. Returns whether it changed.
///
/// # Errors
///
/// [`CoreError::Invalid`] for an invalid name, [`CoreError::NotFound`] for
/// an unknown resource, [`CoreError::AuditWrite`].
pub async fn set_resource_display_name_by(
    pool: &PgPool,
    by: Admin,
    resource: &str,
    display_name: Option<&str>,
) -> Result<bool, CoreError> {
    if display_name.is_some_and(|n| !is_display_name(n)) {
        return Err(invalid(format!(
            "nom affiché : 1 à {MAX_DISPLAY_NAME} caractères visibles, sans espace au bord"
        )));
    }
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let Some(row) = sqlx::query!(
        r#"SELECT id::text AS "id!", display_name FROM resource
           WHERE name = $1 AND disabled_at IS NULL FOR UPDATE"#,
        resource
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Err(CoreError::NotFound(format!("ressource {resource}")));
    };
    if row.display_name.as_deref() == display_name {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query!(
        "UPDATE resource SET display_name = $2 WHERE id = $1::text::uuid",
        row.id,
        display_name,
    )
    .execute(&mut *tx)
    .await?;
    let event = by
        .event(EventKind::ResourceDisplayNameSet, actor)
        .uuid(field::RESOURCE_ID, uuid(&row.id)?.to_bytes())
        .text(field::RESOURCE, resource)
        .text(field::DISPLAY_NAME, truncate(display_name.unwrap_or("-")));
    commit_granting(tx, event).await?;
    tracing::info!(event = "resource.display_name_set", resource);
    Ok(true)
}

/// Adds the account `account` to the resource `resource`.
///
/// # Errors
///
/// [`CoreError::Invalid`], [`CoreError::NotFound`],
/// [`CoreError::AuditWrite`].
pub async fn add_account(pool: &PgPool, resource: &str, account: &str) -> Result<Uuid, CoreError> {
    add_account_by(pool, Admin::Database, resource, account).await
}

/// [`add_account`], made by `by`.
///
/// # Errors
///
/// As [`add_account`].
pub async fn add_account_by(
    pool: &PgPool,
    by: Admin,
    resource: &str,
    account: &str,
) -> Result<Uuid, CoreError> {
    if !is_account(account) {
        return Err(invalid(
            "compte : 1 à 256 octets, sans caractère de contrôle ni espace au bord",
        ));
    }
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let row = sqlx::query!(
        r#"SELECT id::text AS "id!", coalesce(rdp_mode = 'entra', false) AS "entra!"
           FROM resource WHERE name = $1 AND disabled_at IS NULL"#,
        resource
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("ressource {resource}")))?;
    if row.entra && !is_entra_account(account) {
        return Err(invalid(format!(
            "« {resource} » est jointe à Entra ID : compte attendu, nom@domaine"
        )));
    }
    let resource_id = row.id;
    let event = insert_account(&mut tx, by, actor, id, uuid(&resource_id)?, account).await?;
    commit_granting(tx, event).await?;
    Ok(id)
}

/// Inserts the account `account` of `resource` in `tx` as `id`; the record
/// is the caller's to append (it grants).
pub(crate) async fn insert_account(
    tx: &mut Tx<'_>,
    by: Admin,
    actor: String,
    id: Uuid,
    resource: Uuid,
    account: &str,
) -> Result<Event, CoreError> {
    sqlx::query!(
        "INSERT INTO target_account (id, resource_id, name)
         VALUES ($1::text::uuid, $2::text::uuid, $3)",
        id.to_string(),
        resource.to_string(),
        account,
    )
    .execute(&mut **tx)
    .await
    .map_err(unique("ce compte"))?;
    Ok(by
        .event(EventKind::TargetAccountCreated, actor)
        .uuid(field::ACCOUNT_ID, id.to_bytes())
        .uuid(field::RESOURCE_ID, resource.to_bytes())
        .text(field::ACCOUNT, truncate(account)))
}

/// Who keeps the password of a target account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Custody {
    /// The gateways, in a file of their own.
    Local,
    /// The vault (ADR-0038, section 10).
    Vault,
    /// Windows LAPS, where the gateway reads it at each session (ADR-0049).
    Laps,
}

impl Custody {
    /// As stored, and as the audit names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Vault => "vault",
            Self::Laps => "laps",
        }
    }

    /// The value stored.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [Self::Local, Self::Vault, Self::Laps]
            .into_iter()
            .find(|c| c.as_str() == text)
    }
}

/// Whether the password of `account` may come from LAPS for a target with
/// these RDP settings: LAPS keeps the one of a local account of one machine,
/// found by its DNS name, and the password never leaves the gateway.
#[must_use]
pub fn laps_admits(account: &str, mode: RdpMode, target_name: Option<&str>, in_farm: bool) -> bool {
    mode == RdpMode::RestrictedAdmin
        && target_name.is_some()
        && !in_farm
        && !account.contains(['\\', '@'])
}

/// Why `account` cannot open a machine joined to Entra ID with these
/// settings, `None` when it can (ADR-0049, section 3): the user signs in as
/// this account, so no secret is kept, and the agent has no way to log the
/// session off.
#[must_use]
pub fn entra_refusal(
    account: &str,
    custody: Custody,
    in_farm: bool,
    target_ends_sessions: bool,
) -> Option<&'static str> {
    if !is_entra_account(account) {
        Some("compte Entra ID attendu, nom@domaine")
    } else if custody != Custody::Local {
        Some("la personne se connecte elle-même : aucun mot de passe au coffre ni dans LAPS")
    } else if in_farm {
        Some("une ferme demande un domaine")
    } else if !target_ends_sessions {
        Some(
            "Windows doit fermer lui-même les sessions : appliquez la stratégie, puis `ostena core \
             resource session-end <ressource> windows`",
        )
    } else {
        None
    }
}

/// `account` is written as Entra ID names a user, `name@domain`.
pub(crate) fn is_entra_account(account: &str) -> bool {
    account.split_once('@').is_some_and(|(name, domain)| {
        !name.is_empty() && !domain.is_empty() && !domain.contains('@')
    }) && !account.contains(['\\', ' '])
}

/// Has `custody` keep the password of `account` on `resource`: from the next
/// session on. Returns whether it changed. There is no fallback from one to
/// the other.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Invalid`] for LAPS on a resource
/// it cannot serve ([`laps_admits`]; checked again at each session),
/// [`CoreError::AuditWrite`].
pub async fn set_account_custody(
    pool: &PgPool,
    by: Admin,
    resource: &str,
    account: &str,
    custody: Custody,
) -> Result<bool, CoreError> {
    let source = custody.as_str();
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let row = sqlx::query!(
        r#"SELECT a.id::text AS "id!", r.id::text AS "resource!", a.secret_source,
                  r.rdp_mode, r.rdp_target_name
             FROM target_account a JOIN resource r ON r.id = a.resource_id
            WHERE r.name = $1 AND a.name = $2
              AND r.disabled_at IS NULL AND a.disabled_at IS NULL FOR UPDATE OF a"#,
        resource,
        account
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("compte {account} de {resource}")))?;
    if row.secret_source == source {
        tx.rollback().await?;
        return Ok(false);
    }
    if row.rdp_mode.as_deref() == Some(RdpMode::Entra.as_str()) && custody != Custody::Local {
        return Err(invalid(
            "machine jointe à Entra ID : la personne se connecte elle-même, aucun mot de passe \
             n'est gardé",
        ));
    }
    if custody == Custody::Laps {
        let in_farm = !members_of(&mut tx, &row.resource)
            .await
            .map_err(|e| invalid(e.to_string()))?
            .is_empty();
        let name = row.rdp_target_name.as_deref();
        let mode = row.rdp_mode.as_deref().and_then(RdpMode::parse);
        if !mode.is_some_and(|mode| laps_admits(account, mode, name, in_farm)) {
            return Err(invalid(
                "LAPS : compte local sans domaine, sur une ressource RDP en mode Restricted \
                 Admin, avec son nom DNS et hors d'une ferme",
            ));
        }
    }
    sqlx::query!(
        "UPDATE target_account SET secret_source = $2 WHERE id = $1::text::uuid",
        row.id,
        source
    )
    .execute(&mut *tx)
    .await?;
    let event = by
        .event(EventKind::TargetAccountCustodySet, actor)
        .uuid(field::ACCOUNT_ID, uuid(&row.id)?.to_bytes())
        .uuid(field::RESOURCE_ID, uuid(&row.resource)?.to_bytes())
        .text(field::RESOURCE, resource)
        .text(field::ACCOUNT, truncate(account))
        .text(field::CUSTODY, source);
    commit_granting(tx, event).await?;
    tracing::info!(
        event = "target_account.custody_set",
        resource,
        custody = source
    );
    Ok(true)
}

/// Every resource and its accounts, by name.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_resources(pool: &PgPool) -> Result<Vec<ResourceRow>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT r.id::text AS "id!", r.name, r.host, r.port, g.name AS "group!",
                  r.ssh_host_p256_public IS NOT NULL AS "pinned!",
                  r.rdp_port, r.rdp_target_name, r.rdp_certificate_sha256, r.rdp_mode,
                  r.rdp_remote_app, r.rdp_target_ends_sessions, r.web_origins, r.web_spki_sha256, r.web_mode, r.web_tls12, r.web_paths,
                  r.web_auth, r.web_auth_params,
                  r.vnc_port, r.vnc_security, r.vnc_target_name, r.vnc_certificate_sha256,
                  r.vnc_legacy, r.vnc_credentials, r.display_name,
                  coalesce(array_agg(a.name ORDER BY a.name)
                           FILTER (WHERE a.secret_source = 'vault' AND a.disabled_at IS NULL),
                           '{}') AS "at_vault!",
                  coalesce(array_agg(a.name ORDER BY a.name)
                           FILTER (WHERE a.secret_source = 'laps' AND a.disabled_at IS NULL),
                           '{}') AS "in_laps!",
                  coalesce(array_agg(a.name ORDER BY a.name)
                           FILTER (WHERE a.id IS NOT NULL AND a.disabled_at IS NULL),
                           '{}') AS "accounts!"
           FROM resource r JOIN gateway_group g ON g.id = r.gateway_group
           LEFT JOIN target_account a ON a.resource_id = r.id
           WHERE r.disabled_at IS NULL
           GROUP BY r.id, g.name ORDER BY r.name"#
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(ResourceRow {
                id: uuid(&r.id)?,
                name: r.name,
                host: r.host,
                port: u16::try_from(r.port).unwrap_or(0),
                group: r.group,
                host_key_pinned: r.pinned,
                rdp: match (r.rdp_port, r.rdp_mode.as_deref().and_then(RdpMode::parse)) {
                    (Some(port), Some(mode)) => Some(ResourceRdp {
                        port: u16::try_from(port).unwrap_or(0),
                        target_name: r.rdp_target_name,
                        certificate_sha256: r.rdp_certificate_sha256.as_deref().map(hex_of),
                        mode,
                    }),
                    _ => None,
                },
                remote_app: r.rdp_remote_app,
                target_ends_sessions: r.rdp_target_ends_sessions,
                web: WebSettings::stored(
                    r.web_origins,
                    r.web_spki_sha256,
                    r.web_mode.as_deref(),
                    r.web_tls12,
                    r.web_paths,
                    (&r.web_auth, &r.web_auth_params),
                )
                .map(|w| w.view()),
                vnc: VncSettings::stored(
                    r.vnc_port,
                    r.vnc_security.as_deref(),
                    r.vnc_target_name,
                    r.vnc_certificate_sha256,
                    &r.vnc_legacy,
                    r.vnc_credentials.as_deref(),
                )
                .map(|v| v.view()),
                accounts: r.accounts,
                at_vault: r.at_vault,
                in_laps: r.in_laps,
                display_name: r.display_name,
            })
        })
        .collect()
}

// ---------------------------------------------------------------- rights

/// One right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RightRow {
    /// Identifier.
    pub id: Uuid,
    /// User name.
    pub user: String,
    /// Resource name.
    pub resource: String,
    /// Account name.
    pub account: String,
    /// Protocol.
    pub protocol: String,
    /// End of validity, Unix seconds.
    pub valid_until: u64,
    /// Longest session, seconds.
    pub max_session_secs: u32,
    /// Functions beyond the terminal and the commands.
    pub functions: Functions,
    /// Largest file transferred, MiB (`None`: no limit).
    pub max_file_mib: Option<NonZeroU16>,
    /// Revoked.
    pub revoked: bool,
}

/// A limit on the files transferred only goes with a function that
/// transfers files: elsewhere it would promise a control nobody applies.
pub(crate) fn check_file_limit(
    functions: Functions,
    limit: Option<NonZeroU16>,
) -> Result<(), CoreError> {
    let transfers = functions.rights().bits()
        & ostena_grant::Rights::FILE_UPLOAD
            .with(ostena_grant::Rights::FILE_DOWNLOAD)
            .bits();
    if limit.is_some() && transfers == 0 {
        return Err(invalid(
            "taille maximale de fichier sans fonction de transfert (transfer, upload ou download)",
        ));
    }
    Ok(())
}

/// `event` with the limit on the files transferred, if any.
pub(crate) fn with_file_limit(event: Event, limit: Option<NonZeroU16>) -> Event {
    match limit {
        Some(m) => event.u64(field::MAX_FILE_MIB, u64::from(m.get())),
        None => event,
    }
}

/// Grants `user` SSH access to `account@resource` until `valid_until`
/// (Unix seconds, at most 366 days ahead), sessions of at most
/// `max_session_secs` (60 to 43 200), with `functions` beyond the terminal
/// and the commands (none by default: ADR-0010), and files of at most
/// `max_file_mib` when it grants transfers (`None`: no limit).
///
/// # Errors
///
/// [`CoreError::Invalid`] for bounds, [`CoreError::NotFound`] for an
/// unknown user, resource or account, [`CoreError::AuditWrite`].
#[expect(clippy::too_many_arguments, reason = "the columns of a right")]
pub async fn grant_right(
    pool: &PgPool,
    user: &str,
    resource: &str,
    account: &str,
    valid_until: u64,
    max_session_secs: u32,
    functions: Functions,
    max_file_mib: Option<NonZeroU16>,
) -> Result<Uuid, CoreError> {
    let now = unix_now();
    if valid_until <= now || valid_until > now + MAX_RIGHT_SECS {
        return Err(invalid(
            "fin du droit obligatoire, dans le futur et à 366 jours au plus",
        ));
    }
    if !SESSION_SECS.contains(&max_session_secs) {
        return Err(invalid("durée de session : 60 à 43 200 secondes"));
    }
    check_file_limit(functions, max_file_mib)?;
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let user_id = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM app_user WHERE name = $1 AND state = 'active'"#,
        user
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("utilisateur actif {user}")))?;
    let account_id = sqlx::query_scalar!(
        r#"SELECT a.id::text AS "id!" FROM target_account a JOIN resource r ON r.id = a.resource_id
           WHERE r.name = $1 AND a.name = $2 AND r.disabled_at IS NULL AND a.disabled_at IS NULL"#,
        resource,
        account,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("compte {account}@{resource}")))?;
    sqlx::query!(
        "INSERT INTO access_right (id, user_id, account_id, protocol, valid_from, valid_until,
                                   max_session_secs, created_by, functions,
                                   max_file_mib)
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, 'ssh', $4, $5, $6, $7, $8, $9)",
        id.to_string(),
        user_id,
        account_id,
        i64_of(now),
        i64_of(valid_until),
        i32::try_from(max_session_secs).unwrap_or(i32::MAX),
        actor,
        &functions.names(),
        max_file_mib.map(|m| i32::from(m.get())),
    )
    .execute(&mut *tx)
    .await?;
    let event = admin_event(EventKind::RightGranted, actor)
        .uuid(field::RIGHT_ID, id.to_bytes())
        .uuid(field::USER_ID, uuid(&user_id)?.to_bytes())
        .uuid(field::ACCOUNT_ID, uuid(&account_id)?.to_bytes())
        .text(field::PROTOCOL, "ssh")
        .u64(field::VALID_FROM, now)
        .u64(field::VALID_UNTIL, valid_until)
        .u64(field::MAX_SESSION_SECS, u64::from(max_session_secs))
        .text(field::FUNCTIONS, functions.label());
    let event = with_file_limit(event, max_file_mib);
    // The core reloads its access policy (ADR-0022).
    notify_notice(&mut tx, &Notice::Policy).await?;
    commit_granting(tx, event).await?;
    tracing::info!(
        event = "right.granted",
        right = %id,
        user = %user_id,
        account = %account_id,
        functions = %functions.label()
    );
    Ok(id)
}

/// Revokes the right `right`: no new grant under it. Sessions already
/// open end at their maximum length (or with their login session).
/// Revoking a revoked right changes nothing, and is not audited again.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn revoke_right(pool: &PgPool, right: Uuid) -> Result<(), CoreError> {
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let revoked = sqlx::query!(
        "UPDATE access_right SET revoked_at = now(), revoked_by = $2
         WHERE id = $1::text::uuid AND revoked_at IS NULL",
        right.to_string(),
        actor,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if revoked == 0 {
        let known = sqlx::query_scalar!(
            r#"SELECT true AS "known!" FROM access_right WHERE id = $1::text::uuid"#,
            right.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?;
        tx.rollback().await?;
        return match known {
            // Already revoked: nothing changes.
            Some(_) => Ok(()),
            None => Err(CoreError::NotFound(format!("droit {right}"))),
        };
    }
    notify_audit(&mut tx).await?;
    notify_notice(&mut tx, &Notice::Policy).await?;
    // Protective, last statement before the commit.
    audit::append_protective(
        &mut tx,
        admin_event(EventKind::RightRevoked, actor).uuid(field::RIGHT_ID, right.to_bytes()),
    )
    .await;
    tx.commit().await?;
    tracing::warn!(event = "right.revoked", right = %right);
    Ok(())
}

/// Every right, newest first.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_rights(pool: &PgPool) -> Result<Vec<RightRow>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT ar.id::text AS "id!", u.name AS "user!", r.name AS "resource!",
                  a.name AS "account!", ar.protocol, ar.valid_until, ar.max_session_secs,
                  ar.functions, ar.max_file_mib, ar.revoked_at IS NOT NULL AS "revoked!"
           FROM access_right ar JOIN app_user u ON u.id = ar.user_id
           JOIN target_account a ON a.id = ar.account_id JOIN resource r ON r.id = a.resource_id
           ORDER BY ar.created_at DESC, ar.id"#
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(RightRow {
                id: uuid(&r.id)?,
                user: r.user,
                resource: r.resource,
                account: r.account,
                protocol: r.protocol,
                valid_until: u64::try_from(r.valid_until).unwrap_or(0),
                max_session_secs: u32::try_from(r.max_session_secs).unwrap_or(0),
                functions: Functions::from_stored(&r.functions),
                max_file_mib: crate::policy::stored_file_limit(r.max_file_mib)?,
                revoked: r.revoked,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_rules() {
        assert!(is_user_name("alice.martin-2"));
        assert!(!is_user_name("Alice"));
        assert!(!is_user_name("-alice"));
        assert!(!is_user_name(&"a".repeat(65)));
        assert!(is_user_name(&"a".repeat(64)));
        assert!(is_resource_name("srv-lab01.example"));
        assert!(!is_resource_name("srv_lab01"));
        assert!(!is_resource_name(&"a".repeat(64)));
        assert!(is_group_name("dc-paris_1"));
        assert!(is_account("root"));
        assert!(is_account("DOMAIN\\admin user"));
        for bad in ["", " root", "root ", "ro\not", &"a".repeat(257)] {
            assert!(!is_account(bad), "{bad:?}");
        }
    }

    #[test]
    fn web_authentication_is_checked_and_stored() {
        let web = |auth: WebAuth| ResourceWeb {
            origins: vec!["https://10.20.0.7".into()],
            spki_sha256: vec![],
            mode: WebMode::Proxy,
            tls12: false,
            paths: vec![],
            auth,
        };
        let form = WebAuth::Form {
            path: "/login".into(),
            username_field: "user".into(),
            password_field: "pass".into(),
            hidden_fields: true,
        };
        let settings = WebSettings::of(&web(form.clone())).unwrap();
        let (kind, params) = (settings.auth.kind(), settings.auth.params());
        assert_eq!(WebAuth::stored(kind, &params), Some(form));
        for bad in [
            WebAuth::Header {
                name: "Cookie".into(),
                prefix: String::new(),
            },
            WebAuth::Header {
                name: "X-Forwarded-User".into(),
                prefix: String::new(),
            },
            WebAuth::Form {
                path: "//evil/login".into(),
                username_field: "user".into(),
                password_field: "pass".into(),
                hidden_fields: true,
            },
            WebAuth::Form {
                path: "/login".into(),
                username_field: "same".into(),
                password_field: "same".into(),
                hidden_fields: false,
            },
        ] {
            assert!(WebSettings::of(&web(bad.clone())).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn host_names_are_checked() {
        let ok =
            |n: &[&str]| check_host_names(&n.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert!(ok(&[]).is_ok());
        assert!(ok(&["bastion.example", "bastion", "192.0.2.10"]).is_ok());
        for bad in [
            &["Bastion"][..],
            &["a,b"],
            &["bastion", "bastion"],
            &["has space"],
            &[""],
        ] {
            assert_eq!(ok(bad).unwrap_err().code(), "CORE-E012", "{bad:?}");
        }
        let many: Vec<String> = (0..17).map(|i| format!("h{i}")).collect();
        assert!(check_host_names(&many).is_err());
    }

    #[test]
    fn policies_are_compiled_for_production() {
        let lab = PolicySpec {
            gateway_group: "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6".into(),
            allow: vec![ostena_common::config::scope::AllowRuleSpec {
                label: None,
                networks: vec!["10.20.0.0/16".into()],
                ports: vec!["22".into()],
            }],
            ..PolicySpec::default()
        };
        check_policy(&lab).unwrap();
        let spec = PolicySpec {
            allow_short_names: true,
            ..lab.clone()
        };
        assert_eq!(check_policy(&spec).unwrap_err().code(), "CORE-E012");
        let spec = PolicySpec {
            floor_exceptions: vec![ostena_common::config::scope::FloorExceptionSpec {
                network: "10.0.0.0/8".into(),
                reason: "laboratoire".into(),
            }],
            ..PolicySpec::default()
        };
        assert_eq!(check_policy(&spec).unwrap_err().code(), "CORE-E012");
    }
}
