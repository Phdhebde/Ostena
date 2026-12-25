//! What the access requests require (ADR-0039): one or two approvals by
//! different people, and a ticket number, for everything, for a resource or
//! for a group of accounts. The strictest requirement that applies wins.
//!
//! A setting apart from the rules: a request may be made without any rule,
//! and the decision point never reads it. Every change is written to the
//! audit chain as granting: it may ask for less than before.

use ostena_audit::{Event, EventKind, field};
use ostena_common::api::approval::MAX_APPROVALS;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::{Admin, commit_granting, invalid, new_id};
use crate::audit::Tx;
use crate::error::CoreError;
use crate::store::uuid;

/// What a requirement applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequirementScope<'a> {
    /// Every request.
    Everything,
    /// The accounts of a resource.
    Resource(&'a str),
    /// The accounts of a group.
    AccountGroup(&'a str),
}

/// What a request requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requirement {
    /// Approvals by different people, 1 or 2.
    pub approvals: u8,
    /// Whether a ticket number must be given.
    pub ticket: bool,
}

impl Requirement {
    /// Without any setting: one approval, no ticket.
    pub const DEFAULT: Self = Self {
        approvals: 1,
        ticket: false,
    };
}

/// A requirement, as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequirementRow {
    /// The resource, if it applies to one.
    pub resource: Option<String>,
    /// The group of accounts, if it applies to one.
    pub account_group: Option<String>,
    /// What it requires.
    pub requirement: Requirement,
    /// Who set it last.
    pub set_by: String,
}

/// The identifiers of a scope: resource, group of accounts.
pub(super) struct Target {
    pub(super) resource: Option<Uuid>,
    pub(super) group: Option<Uuid>,
}

pub(super) async fn target(
    tx: &mut Tx<'_>,
    scope: RequirementScope<'_>,
) -> Result<Target, CoreError> {
    let (resource, group) = match scope {
        RequirementScope::Everything => (None, None),
        RequirementScope::Resource(name) => {
            let id = sqlx::query_scalar!(
                r#"SELECT id::text AS "id!" FROM resource WHERE name = $1"#,
                name
            )
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("ressource {name}")))?;
            (Some(uuid(&id)?), None)
        }
        RequirementScope::AccountGroup(name) => {
            let id = sqlx::query_scalar!(
                r#"SELECT id::text AS "id!" FROM account_group WHERE name = $1"#,
                name
            )
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(|| CoreError::NotFound(format!("groupe de comptes {name}")))?;
            (None, Some(uuid(&id)?))
        }
    };
    Ok(Target { resource, group })
}

/// `event` with its scope: no resource nor group means everything.
pub(super) fn with_scope(event: Event, scope: RequirementScope<'_>, target: &Target) -> Event {
    let event = match scope {
        RequirementScope::Everything => event,
        RequirementScope::Resource(name) => event.text(field::RESOURCE, name),
        RequirementScope::AccountGroup(name) => event.text(field::ACCOUNT_GROUP, name),
    };
    let event = match target.resource {
        Some(id) => event.uuid(field::RESOURCE_ID, id.to_bytes()),
        None => event,
    };
    match target.group {
        Some(id) => event.uuid(field::ACCOUNT_GROUP_ID, id.to_bytes()),
        None => event,
    }
}

fn with_requirement(event: Event, requirement: Requirement) -> Event {
    event
        .u64(field::APPROVALS_REQUIRED, u64::from(requirement.approvals))
        .bool(field::TICKET_REQUIRED, requirement.ticket)
}

/// Sets what the requests of `scope` require, in place of what was set for
/// that same scope. The pending requests keep at least what they were
/// created with.
///
/// # Errors
///
/// [`CoreError::Invalid`] for approvals out of 1 to 2, or for a requirement
/// that asks for nothing ([`remove_requirement`]), [`CoreError::NotFound`],
/// [`CoreError::AuditWrite`].
pub async fn set_requirement(
    pool: &PgPool,
    scope: RequirementScope<'_>,
    requirement: Requirement,
) -> Result<(), CoreError> {
    if !(1..=MAX_APPROVALS).contains(&requirement.approvals) {
        return Err(invalid("approbations : 1 ou 2"));
    }
    if requirement == Requirement::DEFAULT {
        return Err(invalid(
            "une approbation sans ticket est le comportement par défaut : retirez l'exigence",
        ));
    }
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = Admin::Database.actor(&mut tx).await?;
    let on = target(&mut tx, scope).await?;
    // One change of the requirements at a time: the uniqueness has three
    // indexes, `ON CONFLICT` names one.
    sqlx::query!("LOCK TABLE approval_requirement IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let approvals = i16::from(requirement.approvals);
    let (resource, group) = (
        on.resource.map(|r| r.to_string()),
        on.group.map(|g| g.to_string()),
    );
    let changed = sqlx::query!(
        "UPDATE approval_requirement
         SET approvals = $3, ticket_required = $4, set_by = $5, set_at = now()
         WHERE resource_id IS NOT DISTINCT FROM $1::text::uuid
           AND account_group_id IS NOT DISTINCT FROM $2::text::uuid",
        resource,
        group,
        approvals,
        requirement.ticket,
        actor,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed == 0 {
        sqlx::query!(
            "INSERT INTO approval_requirement (id, resource_id, account_group_id, approvals,
                                               ticket_required, set_by)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6)",
            id.to_string(),
            resource,
            group,
            approvals,
            requirement.ticket,
            actor,
        )
        .execute(&mut *tx)
        .await?;
    }
    let event = Admin::Database.event(EventKind::ApprovalRequirementSet, actor);
    commit_granting(
        tx,
        with_requirement(with_scope(event, scope, &on), requirement),
    )
    .await?;
    tracing::info!(
        event = "approval_requirement.set",
        scope = ?scope,
        approvals = requirement.approvals,
        ticket = requirement.ticket,
    );
    Ok(())
}

/// Removes what was set for `scope`; the other requirements still apply.
/// Returns whether there was one.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::AuditWrite`].
pub async fn remove_requirement(
    pool: &PgPool,
    scope: RequirementScope<'_>,
) -> Result<bool, CoreError> {
    let mut tx = pool.begin().await?;
    let actor = Admin::Database.actor(&mut tx).await?;
    let on = target(&mut tx, scope).await?;
    let Some(removed) = sqlx::query!(
        "DELETE FROM approval_requirement
         WHERE resource_id IS NOT DISTINCT FROM $1::text::uuid
           AND account_group_id IS NOT DISTINCT FROM $2::text::uuid
         RETURNING approvals, ticket_required",
        on.resource.map(|r| r.to_string()),
        on.group.map(|g| g.to_string()),
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(false);
    };
    let event = Admin::Database.event(EventKind::ApprovalRequirementRemoved, actor);
    let was = requirement(removed.approvals, removed.ticket_required);
    commit_granting(tx, with_requirement(with_scope(event, scope, &on), was)).await?;
    tracing::warn!(event = "approval_requirement.removed", scope = ?scope);
    Ok(true)
}

/// A stored requirement; a number out of bounds (which the `CHECK`
/// constraint forbids) asks for the most.
pub(crate) fn requirement(approvals: i16, ticket: bool) -> Requirement {
    Requirement {
        approvals: u8::try_from(approvals)
            .ok()
            .filter(|n| (1..=MAX_APPROVALS).contains(n))
            .unwrap_or(MAX_APPROVALS),
        ticket,
    }
}

/// The requirements set: everything, then the resources, then the groups.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_requirements(pool: &PgPool) -> Result<Vec<RequirementRow>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT r.name AS "resource?", g.name AS "account_group?", q.approvals,
                  q.ticket_required, q.set_by
           FROM approval_requirement q
           LEFT JOIN resource r ON r.id = q.resource_id
           LEFT JOIN account_group g ON g.id = q.account_group_id
           ORDER BY g.name NULLS FIRST, r.name NULLS FIRST"#
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| RequirementRow {
            resource: r.resource,
            account_group: r.account_group,
            requirement: requirement(r.approvals, r.ticket_required),
            set_by: r.set_by,
        })
        .collect())
}

/// What a request for `account` requires now: the most approvals, and a
/// ticket as soon as one requirement that applies asks for it.
pub(crate) async fn requirement_of(
    tx: &mut Tx<'_>,
    account: Uuid,
) -> Result<Requirement, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT q.approvals, q.ticket_required FROM approval_requirement q
           WHERE (q.resource_id IS NULL AND q.account_group_id IS NULL)
              OR q.resource_id = (SELECT resource_id FROM target_account
                                  WHERE id = $1::text::uuid)
              OR q.account_group_id IN (SELECT group_id FROM account_group_member
                                        WHERE account_id = $1::text::uuid)"#,
        account.to_string(),
    )
    .fetch_all(&mut **tx)
    .await?;
    Ok(strictest(
        rows.iter()
            .map(|r| requirement(r.approvals, r.ticket_required)),
    ))
}

/// What the requirements that apply to an account ask for together: the
/// most approvals, and a ticket as soon as one asks for it.
pub(crate) fn strictest(applying: impl Iterator<Item = Requirement>) -> Requirement {
    applying.fold(Requirement::DEFAULT, |all, one| Requirement {
        approvals: all.approvals.max(one.approvals),
        ticket: all.ticket || one.ticket,
    })
}
