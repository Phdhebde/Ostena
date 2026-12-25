//! Which sessions need a supervisor who watches them (ADR-0045, section 7):
//! everything, a resource or a group of accounts.
//!
//! A setting apart from the rules, like [`super::requirements`]: the
//! decision point never reads it. Every change is written to the audit
//! chain as granting.

use ostena_audit::EventKind;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::requirements::{RequirementScope, target, with_scope};
use super::{Admin, commit_granting, new_id};
use crate::audit::Tx;
use crate::error::CoreError;

/// Where a supervisor is required, as listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisionRow {
    /// The resource, if it applies to one.
    pub resource: Option<String>,
    /// The group of accounts, if it applies to one.
    pub account_group: Option<String>,
    /// Who set it.
    pub set_by: String,
}

/// Requires a supervisor for the sessions of `scope`, from the next one on:
/// those in progress go on as they are. Returns whether it was not required
/// yet.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::AuditWrite`].
pub async fn require_supervision(
    pool: &PgPool,
    scope: RequirementScope<'_>,
) -> Result<bool, CoreError> {
    let id = new_id()?;
    let mut tx = pool.begin().await?;
    let actor = Admin::Database.actor(&mut tx).await?;
    let on = target(&mut tx, scope).await?;
    let added = sqlx::query!(
        "INSERT INTO supervision_requirement (id, resource_id, account_group_id, set_by)
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4)
         ON CONFLICT DO NOTHING",
        id.to_string(),
        on.resource.map(|r| r.to_string()),
        on.group.map(|g| g.to_string()),
        actor,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if added == 0 {
        return Ok(false);
    }
    let event = Admin::Database.event(EventKind::SupervisionRequirementSet, actor);
    commit_granting(tx, with_scope(event, scope, &on)).await?;
    tracing::info!(event = "supervision_requirement.set", scope = ?scope);
    Ok(true)
}

/// Removes what was set for `scope`; the other settings still apply, and
/// the sessions in progress still need their supervisor. Returns whether
/// there was one.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::AuditWrite`].
pub async fn remove_supervision(
    pool: &PgPool,
    scope: RequirementScope<'_>,
) -> Result<bool, CoreError> {
    let mut tx = pool.begin().await?;
    let actor = Admin::Database.actor(&mut tx).await?;
    let on = target(&mut tx, scope).await?;
    let removed = sqlx::query!(
        "DELETE FROM supervision_requirement
         WHERE resource_id IS NOT DISTINCT FROM $1::text::uuid
           AND account_group_id IS NOT DISTINCT FROM $2::text::uuid",
        on.resource.map(|r| r.to_string()),
        on.group.map(|g| g.to_string()),
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if removed == 0 {
        return Ok(false);
    }
    let event = Admin::Database.event(EventKind::SupervisionRequirementRemoved, actor);
    commit_granting(tx, with_scope(event, scope, &on)).await?;
    tracing::warn!(event = "supervision_requirement.removed", scope = ?scope);
    Ok(true)
}

/// Where a supervisor is required: everything, then the resources, then the
/// groups.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_supervision(pool: &PgPool) -> Result<Vec<SupervisionRow>, CoreError> {
    Ok(sqlx::query_as!(
        SupervisionRow,
        r#"SELECT r.name AS "resource?", g.name AS "account_group?", q.set_by
           FROM supervision_requirement q
           LEFT JOIN resource r ON r.id = q.resource_id
           LEFT JOIN account_group g ON g.id = q.account_group_id
           ORDER BY g.name NULLS FIRST, r.name NULLS FIRST"#
    )
    .fetch_all(pool)
    .await?)
}

/// Whether the sessions of `account` need a supervisor now.
pub(crate) async fn supervision_required(
    tx: &mut Tx<'_>,
    account: Uuid,
) -> Result<bool, CoreError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM supervision_requirement q
               WHERE (q.resource_id IS NULL AND q.account_group_id IS NULL)
                  OR q.resource_id = (SELECT resource_id FROM target_account
                                      WHERE id = $1::text::uuid)
                  OR q.account_group_id IN (SELECT group_id FROM account_group_member
                                            WHERE account_id = $1::text::uuid)) AS "is!""#,
        account.to_string(),
    )
    .fetch_one(&mut **tx)
    .await?)
}
