//! What the requests require and which sessions are watched, as the portal
//! sets them (ADR-0068): the two settings of [`crate::inventory`] for one
//! scope, together.

use ostena_common::api::listing::Part;
use ostena_common::api::requirements::{
    RequiredOn, RequirementChange, RequirementItem, RequirementList,
};
use sqlx::PgPool;

use crate::error::CoreError;
use crate::inventory::{self, Admin, Requirement, RequirementScope};

/// What applies: to everything, then by name.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(pool: &PgPool, part: &Part) -> Result<RequirementList, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT r.id::text AS resource_id, COALESCE(r.display_name, r.name) AS resource,
                  g.id::text AS group_id, g.name AS "group_name?",
                  q.approvals AS "approvals!", q.ticket AS "ticket!",
                  q.supervised AS "supervised!", count(*) OVER () AS "total!"
             FROM (SELECT resource_id, account_group_id, max(approvals) AS approvals,
                          bool_or(ticket) AS ticket, bool_or(supervised) AS supervised
                     FROM (SELECT resource_id, account_group_id, approvals,
                                  ticket_required AS ticket, false AS supervised
                             FROM approval_requirement
                           UNION ALL
                           SELECT resource_id, account_group_id, 1::smallint, false, true
                             FROM supervision_requirement) every
                    GROUP BY resource_id, account_group_id) q
             LEFT JOIN resource r ON r.id = q.resource_id
             LEFT JOIN account_group g ON g.id = q.account_group_id
            WHERE plain_text(concat_ws(' ', r.name, r.display_name, g.name)) LIKE ALL ($1)
            ORDER BY (r.id IS NULL AND g.id IS NULL) DESC,
                     lower(COALESCE(r.display_name, r.name, g.name)), r.id, g.id
            LIMIT $2 OFFSET $3"#,
        &part.patterns(),
        i64::from(part.limit),
        i64::from(part.offset),
    )
    .fetch_all(pool)
    .await?;
    let on = |id: Option<String>, name: Option<String>| {
        id.zip(name)
            .map(|(id, display_name)| RequiredOn { id, display_name })
    };
    Ok(RequirementList {
        total: (rows.first()).map_or(0, |r| u32::try_from(r.total).unwrap_or(u32::MAX)),
        requirements: rows
            .into_iter()
            .map(|r| {
                let required = inventory::requirement(r.approvals, r.ticket);
                RequirementItem {
                    resource: on(r.resource_id, r.resource),
                    account_group: on(r.group_id, r.group_name),
                    approvals: required.approvals,
                    ticket: required.ticket,
                    supervised: r.supervised,
                }
            })
            .collect(),
    })
}

/// Whether `asked` is what `scope` requires already.
async fn stands(
    pool: &PgPool,
    scope: RequirementScope<'_>,
    asked: Requirement,
) -> Result<bool, CoreError> {
    let (resource, group) = match scope {
        RequirementScope::Everything => (None, None),
        RequirementScope::Resource(name) => (Some(name), None),
        RequirementScope::AccountGroup(name) => (None, Some(name)),
    };
    let rows = inventory::list_requirements(pool).await?;
    Ok(rows.iter().any(|r| {
        r.resource.as_deref() == resource
            && r.account_group.as_deref() == group
            && r.requirement == asked
    }))
}

/// Sets what applies to the scope of `change`, in place of what did. Each
/// of the two settings is written and audited if it changes; asked again
/// after a failure between them, the change ends as asked.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::AuditWrite`],
/// [`CoreError::Database`].
pub async fn set(pool: &PgPool, by: Admin, change: &RequirementChange) -> Result<(), CoreError> {
    // The settings are kept by name: a name never changes.
    let row = sqlx::query!(
        r#"SELECT (SELECT name FROM resource WHERE id = $1::text::uuid) AS resource,
                  (SELECT name FROM account_group WHERE id = $2::text::uuid) AS account_group"#,
        change.resource,
        change.account_group,
    )
    .fetch_one(pool)
    .await?;
    let unknown = |what: &str, id: &str| CoreError::NotFound(format!("{what} {id}"));
    let scope = match (&change.resource, &change.account_group) {
        (Some(id), _) => RequirementScope::Resource(
            (row.resource.as_deref()).ok_or_else(|| unknown("ressource", id))?,
        ),
        (None, Some(id)) => RequirementScope::AccountGroup(
            (row.account_group.as_deref()).ok_or_else(|| unknown("groupe de comptes", id))?,
        ),
        (None, None) => RequirementScope::Everything,
    };
    let asked = Requirement {
        approvals: change.approvals,
        ticket: change.ticket,
    };
    if asked == Requirement::DEFAULT {
        inventory::remove_requirement(pool, by, scope).await?;
    } else if !stands(pool, scope, asked).await? {
        inventory::set_requirement(pool, by, scope, asked).await?;
    }
    if change.supervised {
        inventory::require_supervision(pool, by, scope).await?;
    } else {
        inventory::remove_supervision(pool, by, scope).await?;
    }
    Ok(())
}
