//! Access rules and groups of target accounts (ADR-0022, PR 10c),
//! administered in the database like the rights. Every change raises the
//! version of the policy (trigger of migration 11), which notifies the
//! core; every change is written to the audit chain: a rule that allows
//! and a membership added are granting, a refusal, a revocation and a
//! membership removed are protective.

use std::num::NonZeroU16;

use ostena_audit::{Event, EventKind, field};
use ostena_common::config::EMERGENCY_SECS;
use ostena_policy::{NO_END, Protocol};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::{
    Admin, MAX_RIGHT_SECS, SESSION_SECS, commit_granting, invalid, is_name, new_id, unique,
};
use crate::audit::{self, Tx};
use crate::error::CoreError;
use crate::functions::Functions;
use crate::store::{Notice, i64_of, notify_audit, notify_notice, unix_now, uuid};

/// Who a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSubject<'a> {
    /// One user, by name.
    User(&'a str),
    /// The members of a group of users, by name.
    Group(&'a str),
}

/// What a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleTarget<'a> {
    /// One account on a resource.
    Account {
        /// Resource name.
        resource: &'a str,
        /// Account name.
        account: &'a str,
    },
    /// Every account of a group of accounts, by name.
    Group(&'a str),
}

/// What a rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleEffect {
    /// Allows, with these functions, sessions of at most `max_session_secs`.
    Allow {
        /// Functions beyond the terminal and the commands.
        functions: Functions,
        /// Longest session, 60 to 43 200 seconds.
        max_session_secs: u32,
        /// Largest file transferred, MiB (`None`: no limit).
        max_file_mib: Option<NonZeroU16>,
        /// Longest emergency access under the rule (ADR-0039), 300 to
        /// 14 400 seconds; `None`, the default: it allows none.
        emergency_secs: Option<u32>,
    },
    /// Refuses, whatever the allowing rules.
    Deny,
    /// Takes these functions away (at least one).
    DenyFunctions(Functions),
}

impl RuleEffect {
    /// The name stored, e.g. `deny_functions`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Allow { .. } => "allow",
            Self::Deny => "deny",
            Self::DenyFunctions(_) => "deny_functions",
        }
    }

    fn functions(self) -> Functions {
        match self {
            Self::Allow { functions, .. } | Self::DenyFunctions(functions) => functions,
            Self::Deny => Functions::NONE,
        }
    }
}

/// A rule to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRule<'a> {
    /// Who.
    pub subject: RuleSubject<'a>,
    /// On what.
    pub target: RuleTarget<'a>,
    /// With which protocols (at least one).
    pub protocols: Vec<Protocol>,
    /// What it does.
    pub effect: RuleEffect,
    /// End, Unix seconds: mandatory for an allowing rule (366 days at
    /// most, or [`NO_END`]), optional for a refusal.
    pub valid_until: Option<u64>,
    /// The window of an allowing rule, by name (ADR-0031); a refusal has
    /// none.
    pub schedule: Option<&'a str>,
    /// The network of origin of an allowing rule, by name (ADR-0064): the
    /// rule allows from there only; a refusal has none.
    pub network: Option<&'a str>,
    /// Someone agrees each time (ADR-0052); then no window.
    pub on_request: bool,
}

/// A rule, as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    /// Identifier.
    pub id: Uuid,
    /// `user:name` or `group:name`.
    pub subject: String,
    /// `account@resource` or `group:name`.
    pub target: String,
    /// Protocols.
    pub protocols: Vec<String>,
    /// `allow`, `deny` or `deny_functions`.
    pub effect: String,
    /// Functions granted or taken away.
    pub functions: Functions,
    /// Longest session of an allowing rule.
    pub max_session_secs: Option<u32>,
    /// Largest file transferred, MiB, of an allowing rule that has a limit.
    pub max_file_mib: Option<NonZeroU16>,
    /// Longest emergency access under the rule, if it allows any.
    pub emergency_secs: Option<u32>,
    /// Created by an emergency access.
    pub of_emergency: bool,
    /// End, if any.
    pub valid_until: Option<u64>,
    /// Its window, by name (ADR-0031).
    pub schedule: Option<String>,
    /// Its network of origin, by name (ADR-0064).
    pub network: Option<String>,
    /// Someone agrees each time (ADR-0052).
    pub on_request: bool,
    /// Revoked.
    pub revoked: bool,
}

fn protocols_text(protocols: &[Protocol]) -> String {
    protocols
        .iter()
        .map(|p| p.name())
        .collect::<Vec<_>>()
        .join(",")
}

/// The checks of a rule before it is written: bounds of the window and of
/// the session, functions of a refusal.
fn check_rule(rule: &NewRule<'_>, now: u64) -> Result<(), CoreError> {
    if rule.protocols.is_empty() {
        return Err(invalid("au moins un protocole"));
    }
    if rule.schedule.is_some() && !matches!(rule.effect, RuleEffect::Allow { .. }) {
        return Err(invalid("seule une règle d'autorisation a une fenêtre"));
    }
    if rule.network.is_some() && !matches!(rule.effect, RuleEffect::Allow { .. }) {
        return Err(invalid(
            "seule une règle d'autorisation a un réseau d'origine",
        ));
    }
    if rule.on_request
        && (rule.schedule.is_some() || !matches!(rule.effect, RuleEffect::Allow { .. }))
    {
        return Err(invalid(
            "« sur demande » : une règle d'autorisation, sans fenêtre (la demande choisit l'heure)",
        ));
    }
    match (rule.effect, rule.valid_until) {
        (RuleEffect::Allow { .. }, Some(NO_END)) => {}
        (RuleEffect::Allow { .. }, None) => {
            return Err(invalid("fin d'une règle d'autorisation obligatoire"));
        }
        (RuleEffect::Allow { .. }, Some(until)) if until > now + MAX_RIGHT_SECS => {
            return Err(invalid(
                "fin d'une règle d'autorisation à 366 jours au plus",
            ));
        }
        (_, Some(until)) if until <= now => {
            return Err(invalid("fin de la règle dans le futur"));
        }
        _ => {}
    }
    match rule.effect {
        RuleEffect::Allow {
            max_session_secs, ..
        } if !SESSION_SECS.contains(&max_session_secs) => {
            Err(invalid("durée de session : 60 à 43 200 secondes"))
        }
        RuleEffect::Allow {
            emergency_secs: Some(secs),
            ..
        } if !(EMERGENCY_SECS.0..=EMERGENCY_SECS.1).contains(&secs) => {
            Err(invalid("accès d'urgence : 300 à 14 400 secondes"))
        }
        RuleEffect::Allow {
            functions,
            max_file_mib,
            ..
        } => super::check_file_limit(functions, max_file_mib),
        RuleEffect::DenyFunctions(f) if f == Functions::NONE => Err(invalid(
            "une interdiction de fonctions en nomme au moins une",
        )),
        _ => Ok(()),
    }
}

async fn active_user(tx: &mut Tx<'_>, name: &str) -> Result<Uuid, CoreError> {
    let id = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM app_user WHERE name = $1 AND state = 'active'"#,
        name
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("utilisateur actif {name}")))?;
    uuid(&id)
}

async fn user_group(tx: &mut Tx<'_>, name: &str) -> Result<Uuid, CoreError> {
    let id = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM user_group WHERE name = $1"#,
        name
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("groupe d'utilisateurs {name}")))?;
    uuid(&id)
}

async fn account(tx: &mut Tx<'_>, resource: &str, account: &str) -> Result<Uuid, CoreError> {
    let id = sqlx::query_scalar!(
        r#"SELECT a.id::text AS "id!" FROM target_account a JOIN resource r ON r.id = a.resource_id
           WHERE r.name = $1 AND a.name = $2 AND r.disabled_at IS NULL AND a.disabled_at IS NULL"#,
        resource,
        account,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("compte {account}@{resource}")))?;
    uuid(&id)
}

async fn account_group(tx: &mut Tx<'_>, name: &str) -> Result<Uuid, CoreError> {
    let id = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM account_group WHERE name = $1"#,
        name
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("groupe de comptes {name}")))?;
    uuid(&id)
}

/// Creates the group of accounts `name`; prints its identifier.
///
/// # Errors
///
/// [`CoreError::Invalid`] for a bad or taken name, [`CoreError::AuditWrite`].
pub async fn create_account_group(pool: &PgPool, name: &str) -> Result<Uuid, CoreError> {
    create_account_group_by(pool, Admin::Database, name).await
}

/// [`create_account_group`], made by `by`.
///
/// # Errors
///
/// As [`create_account_group`].
pub async fn create_account_group_by(
    pool: &PgPool,
    by: Admin,
    name: &str,
) -> Result<Uuid, CoreError> {
    if !is_name(name, 63, b"._-") {
        return Err(invalid(
            "nom de groupe de comptes : minuscules, chiffres, « . _ - », 63 au plus",
        ));
    }
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    sqlx::query!(
        "INSERT INTO account_group (id, name, created_by) VALUES ($1::text::uuid, $2, $3)",
        id.to_string(),
        name,
        actor,
    )
    .execute(&mut *tx)
    .await
    .map_err(unique(&format!("le groupe de comptes {name}")))?;
    let event = by
        .event(EventKind::AccountGroupCreated, actor)
        .uuid(field::ACCOUNT_GROUP_ID, id.to_bytes())
        .text(field::ACCOUNT_GROUP, name);
    commit_granting(tx, event).await?;
    tracing::info!(event = "account_group.created", account_group = %id, name);
    Ok(id)
}

/// Adds `account@resource` to the group of accounts `group`. Returns
/// whether it was not already a member.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::AuditWrite`].
pub async fn add_account_group_member(
    pool: &PgPool,
    group: &str,
    resource: &str,
    account_name: &str,
) -> Result<bool, CoreError> {
    add_account_group_member_by(pool, Admin::Database, group, resource, account_name).await
}

/// [`add_account_group_member`], made by `by`.
///
/// # Errors
///
/// As [`add_account_group_member`].
pub async fn add_account_group_member_by(
    pool: &PgPool,
    by: Admin,
    group: &str,
    resource: &str,
    account_name: &str,
) -> Result<bool, CoreError> {
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let group_id = account_group(&mut tx, group).await?;
    let account_id = account(&mut tx, resource, account_name).await?;
    let added = sqlx::query!(
        "INSERT INTO account_group_member (group_id, account_id, added_by)
         VALUES ($1::text::uuid, $2::text::uuid, $3) ON CONFLICT DO NOTHING",
        group_id.to_string(),
        account_id.to_string(),
        actor,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if !added {
        tx.rollback().await?;
        return Ok(false);
    }
    let event = by
        .event(EventKind::AccountGroupMemberAdded, actor)
        .uuid(field::ACCOUNT_GROUP_ID, group_id.to_bytes())
        .text(field::ACCOUNT_GROUP, group)
        .uuid(field::ACCOUNT_ID, account_id.to_bytes());
    commit_granting(tx, event).await?;
    tracing::info!(
        event = "account_group.member_added",
        account_group = group,
        account = %account_id
    );
    Ok(true)
}

/// Removes `account@resource` from the group of accounts `group`. Returns
/// whether it was a member. Sessions already open end at their maximum.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn remove_account_group_member(
    pool: &PgPool,
    group: &str,
    resource: &str,
    account_name: &str,
) -> Result<bool, CoreError> {
    remove_account_group_member_by(pool, Admin::Database, group, resource, account_name).await
}

/// [`remove_account_group_member`], made by `by`.
///
/// # Errors
///
/// As [`remove_account_group_member`].
pub async fn remove_account_group_member_by(
    pool: &PgPool,
    by: Admin,
    group: &str,
    resource: &str,
    account_name: &str,
) -> Result<bool, CoreError> {
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let group_id = account_group(&mut tx, group).await?;
    let account_id = account(&mut tx, resource, account_name).await?;
    let removed = sqlx::query!(
        "DELETE FROM account_group_member
         WHERE group_id = $1::text::uuid AND account_id = $2::text::uuid",
        group_id.to_string(),
        account_id.to_string(),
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
    audit::append_protective(
        &mut tx,
        by.event(EventKind::AccountGroupMemberRemoved, actor)
            .uuid(field::ACCOUNT_GROUP_ID, group_id.to_bytes())
            .text(field::ACCOUNT_GROUP, group)
            .uuid(field::ACCOUNT_ID, account_id.to_bytes()),
    )
    .await;
    tx.commit().await?;
    tracing::warn!(
        event = "account_group.member_removed",
        account_group = group,
        account = %account_id
    );
    Ok(true)
}

/// Every group of accounts and its members (`account@resource`), by name.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_account_groups(pool: &PgPool) -> Result<Vec<(String, Vec<String>)>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT g.name AS "name!",
                  coalesce(array_agg(a.name || '@' || r.name ORDER BY r.name, a.name)
                           FILTER (WHERE a.id IS NOT NULL), '{}') AS "members!"
           FROM account_group g
           LEFT JOIN account_group_member m ON m.group_id = g.id
           LEFT JOIN target_account a ON a.id = m.account_id
           LEFT JOIN resource r ON r.id = a.resource_id
           GROUP BY g.name ORDER BY g.name"#
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|r| (r.name, r.members)).collect())
}

/// The longest session and the largest file of an allowing rule.
fn bounds(effect: RuleEffect) -> (Option<i32>, Option<NonZeroU16>) {
    match effect {
        RuleEffect::Allow {
            max_session_secs,
            max_file_mib,
            ..
        } => (
            Some(i32::try_from(max_session_secs).unwrap_or(i32::MAX)),
            max_file_mib,
        ),
        RuleEffect::Deny | RuleEffect::DenyFunctions(_) => (None, None),
    }
}

/// Creates `rule`; returns its identifier.
///
/// # Errors
///
/// [`CoreError::Invalid`] for bounds, [`CoreError::NotFound`] for an
/// unknown user, group, resource or account, [`CoreError::AuditWrite`].
pub async fn create_rule(pool: &PgPool, rule: &NewRule<'_>) -> Result<Uuid, CoreError> {
    put_rule(pool, Admin::Database, rule, &[], None).await
}

/// [`create_rule`] by `by`, who was told `advice` before (their codes go
/// into the record, ADR-0052), in the place of `replaced`, a rule or a
/// right of ADR-0014, revoked in the same transaction.
///
/// # Errors
///
/// As [`create_rule`]; [`CoreError::NotFound`] when `replaced` is unknown
/// or revoked already.
pub(crate) async fn put_rule(
    pool: &PgPool,
    by: Admin,
    rule: &NewRule<'_>,
    advice: &[&str],
    replaced: Option<Uuid>,
) -> Result<Uuid, CoreError> {
    let now = unix_now();
    check_rule(rule, now)?;
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let revoked = match replaced {
        Some(old) => match revoke(&mut tx, by, &actor, old).await? {
            Some(event) => Some(event),
            None => return Err(CoreError::NotFound(format!("droit en vigueur {old}"))),
        },
        None => None,
    };
    let mut event = insert_rule(&mut tx, by, &actor, id, rule, now).await?;
    if !advice.is_empty() {
        event = event.text(field::ADVICE, advice.join(","));
    }
    notify_audit(&mut tx).await?;
    if matches!(rule.effect, RuleEffect::Allow { .. }) {
        // Granting: without the record, nothing changes.
        audit::append_many(&mut tx, revoked.into_iter().chain([event]).collect()).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
    } else {
        // A refusal only narrows: protective.
        for event in revoked.into_iter().chain([event]) {
            audit::append_protective(&mut tx, event).await;
        }
        tx.commit().await?;
    }
    tracing::info!(event = "access_rule.created", rule = %id, effect = rule.effect.name());
    if let Some(old) = replaced {
        tracing::warn!(event = "access_rule.revoked", rule = %old, replaced_by = %id);
    }
    Ok(id)
}

/// Writes `rule` as `id`; returns its record.
#[allow(clippy::too_many_lines, reason = "one row and its record, in order")]
async fn insert_rule(
    tx: &mut Tx<'_>,
    by: Admin,
    actor: &str,
    id: Uuid,
    rule: &NewRule<'_>,
    now: u64,
) -> Result<Event, CoreError> {
    let mut event = by
        .event(EventKind::AccessRuleCreated, actor.to_owned())
        .uuid(field::RULE_ID, id.to_bytes());
    let (user, user_group_id) = match rule.subject {
        RuleSubject::User(name) => {
            let user = active_user(tx, name).await?;
            event = event.uuid(field::USER_ID, user.to_bytes());
            (Some(user.to_string()), None)
        }
        RuleSubject::Group(name) => {
            let group = user_group(tx, name).await?;
            event = event
                .uuid(field::USER_GROUP_ID, group.to_bytes())
                .text(field::USER_GROUP, name);
            (None, Some(group.to_string()))
        }
    };
    let (account_id, account_group_id) = match rule.target {
        RuleTarget::Account {
            resource,
            account: name,
        } => {
            let target = account(tx, resource, name).await?;
            event = event.uuid(field::ACCOUNT_ID, target.to_bytes());
            (Some(target.to_string()), None)
        }
        RuleTarget::Group(name) => {
            let group = account_group(tx, name).await?;
            event = event
                .uuid(field::ACCOUNT_GROUP_ID, group.to_bytes())
                .text(field::ACCOUNT_GROUP, name);
            (None, Some(group.to_string()))
        }
    };
    let schedule = match rule.schedule {
        Some(name) => {
            let id = super::schedules::schedule_id(tx, name).await?;
            event = event
                .uuid(field::SCHEDULE_ID, id.to_bytes())
                .text(field::SCHEDULE, name);
            Some(id.to_string())
        }
        None => None,
    };
    let network = match rule.network {
        Some(name) => {
            let id = super::networks::network_id(tx, name).await?;
            event = event
                .uuid(field::NETWORK_ID, id.to_bytes())
                .text(field::NETWORK, name);
            Some(id.to_string())
        }
        None => None,
    };
    let protocols: Vec<String> = rule.protocols.iter().map(|p| p.name().to_owned()).collect();
    let (max_session_secs, max_file_mib) = bounds(rule.effect);
    let emergency_secs = match rule.effect {
        RuleEffect::Allow { emergency_secs, .. } => emergency_secs,
        RuleEffect::Deny | RuleEffect::DenyFunctions(_) => None,
    };
    sqlx::query!(
        "INSERT INTO access_rule (id, user_id, user_group_id, account_id, account_group_id,
                                  protocols, effect, functions, max_session_secs, valid_from,
                                  valid_until, created_by, schedule_id, max_file_mib,
                                  emergency_secs, on_request, network_id)
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4::text::uuid,
                 $5::text::uuid, $6, $7, $8, $9, $10, $11, $12, $13::text::uuid, $14, $15,
                 $16, $17::text::uuid)",
        id.to_string(),
        user,
        user_group_id,
        account_id,
        account_group_id,
        &protocols,
        rule.effect.name(),
        &rule.effect.functions().names(),
        max_session_secs,
        i64_of(now),
        rule.valid_until.map(i64_of),
        actor,
        schedule,
        max_file_mib.map(|m| i32::from(m.get())),
        emergency_secs.and_then(|s| i32::try_from(s).ok()),
        rule.on_request,
        network,
    )
    .execute(&mut **tx)
    .await?;
    event = event
        .text(field::PROTOCOLS, protocols_text(&rule.protocols))
        .text(field::EFFECT, rule.effect.name())
        .text(field::FUNCTIONS, rule.effect.functions().label())
        .u64(field::VALID_FROM, now);
    if let Some(secs) = max_session_secs {
        event = event.u64(field::MAX_SESSION_SECS, u64::try_from(secs).unwrap_or(0));
    }
    event = super::with_file_limit(event, max_file_mib);
    if let Some(secs) = emergency_secs {
        event = event.u64(field::EMERGENCY_SECS, u64::from(secs));
    }
    if let Some(until) = rule.valid_until {
        event = event.u64(field::VALID_UNTIL, until);
    }
    if rule.on_request {
        event = event.bool(field::ON_REQUEST, true);
    }
    Ok(event)
}

/// Revokes the rule or the right `id` as `actor`; returns its record, or
/// `None` when it is unknown or revoked already.
async fn revoke(
    tx: &mut Tx<'_>,
    by: Admin,
    actor: &str,
    id: Uuid,
) -> Result<Option<Event>, CoreError> {
    let rules = sqlx::query!(
        "UPDATE access_rule SET revoked_at = now(), revoked_by = $2
         WHERE id = $1::text::uuid AND revoked_at IS NULL",
        id.to_string(),
        actor,
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if rules == 1 {
        let event = by.event(EventKind::AccessRuleRevoked, actor.to_owned());
        return Ok(Some(event.uuid(field::RULE_ID, id.to_bytes())));
    }
    let rights = sqlx::query!(
        "UPDATE access_right SET revoked_at = now(), revoked_by = $2
         WHERE id = $1::text::uuid AND revoked_at IS NULL",
        id.to_string(),
        actor,
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if rights == 1 {
        notify_notice(tx, &Notice::Policy).await?;
        let event = by.event(EventKind::RightRevoked, actor.to_owned());
        return Ok(Some(event.uuid(field::RIGHT_ID, id.to_bytes())));
    }
    Ok(None)
}

/// Revokes the rule `rule`: no new grant under it. Sessions already open
/// end at their maximum length (or with their login session).
///
/// # Errors
///
/// [`CoreError::NotFound`] for an unknown rule, [`CoreError::Database`].
pub async fn revoke_rule(pool: &PgPool, rule: Uuid) -> Result<(), CoreError> {
    revoke_by(pool, Admin::Database, rule).await
}

/// Revokes the rule or the right `id` as `by`; nothing if it already is.
///
/// # Errors
///
/// As [`revoke_rule`].
pub(crate) async fn revoke_by(pool: &PgPool, by: Admin, id: Uuid) -> Result<(), CoreError> {
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let Some(event) = revoke(&mut tx, by, &actor, id).await? else {
        let known = sqlx::query_scalar!(
            r#"SELECT (EXISTS (SELECT 1 FROM access_rule WHERE id = $1::text::uuid)
                       OR EXISTS (SELECT 1 FROM access_right WHERE id = $1::text::uuid)) AS "known!""#,
            id.to_string(),
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.rollback().await?;
        return if known {
            Ok(())
        } else {
            Err(CoreError::NotFound(format!("règle {id}")))
        };
    };
    notify_audit(&mut tx).await?;
    // Protective, last statement before the commit.
    audit::append_protective(&mut tx, event).await;
    tx.commit().await?;
    tracing::warn!(event = "access_rule.revoked", rule = %id);
    Ok(())
}

/// Every rule, newest first.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_rules(pool: &PgPool) -> Result<Vec<RuleRow>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT ar.id::text AS "id!",
                  coalesce('user:' || u.name, 'group:' || ug.name) AS "subject!",
                  coalesce(a.name || '@' || r.name, 'group:' || ag.name) AS "target!",
                  ar.protocols, ar.effect, ar.functions, ar.max_session_secs, ar.valid_until,
                  s.name AS "schedule?", n.name AS "network?", ar.on_request, ar.max_file_mib,
                  ar.revoked_at IS NOT NULL AS "revoked!",
                  ar.emergency_secs, ar.emergency_id IS NOT NULL AS "of_emergency!"
           FROM access_rule ar
           LEFT JOIN access_schedule s ON s.id = ar.schedule_id
           LEFT JOIN source_network n ON n.id = ar.network_id
           LEFT JOIN app_user u ON u.id = ar.user_id
           LEFT JOIN user_group ug ON ug.id = ar.user_group_id
           LEFT JOIN target_account a ON a.id = ar.account_id
           LEFT JOIN resource r ON r.id = a.resource_id
           LEFT JOIN account_group ag ON ag.id = ar.account_group_id
           ORDER BY ar.created_at DESC, ar.id"#
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(RuleRow {
                id: uuid(&r.id)?,
                subject: r.subject,
                target: r.target,
                protocols: r.protocols,
                effect: r.effect,
                functions: Functions::from_stored(&r.functions),
                max_session_secs: r.max_session_secs.and_then(|s| u32::try_from(s).ok()),
                max_file_mib: crate::policy::stored_file_limit(r.max_file_mib)?,
                emergency_secs: r.emergency_secs.and_then(|s| u32::try_from(s).ok()),
                of_emergency: r.of_emergency,
                valid_until: r.valid_until.and_then(|u| u64::try_from(u).ok()),
                schedule: r.schedule,
                network: r.network,
                on_request: r.on_request,
                revoked: r.revoked,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::functions::Function;

    fn rule(effect: RuleEffect, valid_until: Option<u64>) -> NewRule<'static> {
        NewRule {
            subject: RuleSubject::Group("ops"),
            target: RuleTarget::Group("linux"),
            protocols: vec![Protocol::Ssh],
            effect,
            valid_until,
            schedule: None,
            network: None,
            on_request: false,
        }
    }

    #[test]
    fn rules_are_checked_before_they_are_written() {
        let now = 1_000_000;
        let allow = RuleEffect::Allow {
            functions: Functions::NONE,
            max_session_secs: 3600,
            max_file_mib: None,
            emergency_secs: None,
        };
        assert!(check_rule(&rule(allow, Some(now + 86_400)), now).is_ok());
        // An allowing rule ends, within 366 days.
        assert!(check_rule(&rule(allow, None), now).is_err());
        assert!(check_rule(&rule(allow, Some(now + MAX_RIGHT_SECS + 1)), now).is_err());
        assert!(check_rule(&rule(allow, Some(now)), now).is_err());
        // Or has the reserved end.
        assert!(check_rule(&rule(allow, Some(NO_END)), now).is_ok());
        assert!(check_rule(&rule(allow, Some(NO_END - 1)), now).is_err());
        // On request: allows, without window.
        let mut asked = rule(allow, Some(now + 86_400));
        asked.on_request = true;
        assert!(check_rule(&asked, now).is_ok());
        asked.schedule = Some("nuit");
        assert!(check_rule(&asked, now).is_err());
        let mut refusal = rule(RuleEffect::Deny, None);
        refusal.on_request = true;
        assert!(check_rule(&refusal, now).is_err());
        // From a network: allows, with or without an approval.
        let mut there = rule(allow, Some(now + 86_400));
        there.network = Some("siege");
        assert!(check_rule(&there, now).is_ok());
        there.on_request = true;
        assert!(check_rule(&there, now).is_ok());
        let mut refusal = rule(RuleEffect::Deny, None);
        refusal.network = Some("siege");
        assert!(check_rule(&refusal, now).is_err());
        let long = RuleEffect::Allow {
            functions: Functions::NONE,
            max_session_secs: 43_201,
            max_file_mib: None,
            emergency_secs: None,
        };
        assert!(check_rule(&rule(long, Some(now + 60)), now).is_err());
        for (secs, ok) in [(299, false), (300, true), (14_400, true), (14_401, false)] {
            let emergency = RuleEffect::Allow {
                functions: Functions::NONE,
                max_session_secs: 3600,
                max_file_mib: None,
                emergency_secs: Some(secs),
            };
            let checked = check_rule(&rule(emergency, Some(now + 86_400)), now);
            assert_eq!(checked.is_ok(), ok, "{secs}");
        }
        // A refusal may last forever, but not end in the past.
        assert!(check_rule(&rule(RuleEffect::Deny, None), now).is_ok());
        assert!(check_rule(&rule(RuleEffect::Deny, Some(now - 1)), now).is_err());
        assert!(check_rule(&rule(RuleEffect::DenyFunctions(Functions::NONE), None), now).is_err());
        let transfer = Functions::NONE.with(Function::Transfer);
        assert!(check_rule(&rule(RuleEffect::DenyFunctions(transfer), None), now).is_ok());
        let mut none = rule(RuleEffect::Deny, None);
        none.protocols.clear();
        assert!(check_rule(&none, now).is_err());
    }
}
