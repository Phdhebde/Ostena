//! Who ends the Windows sessions of an RDP resource (ADR-0026, section 8).

use ostena_audit::{EventKind, field};
use sqlx::PgPool;

use super::{Admin, commit_granting, invalid};
use crate::error::CoreError;
use crate::store::uuid;

/// Whether the target of the RDP resource `resource` ends its Windows
/// sessions itself, by its own policy (`true`), or the agent does (`false`,
/// the default). Returns whether it changed.
///
/// # Errors
///
/// [`CoreError::Invalid`] for a resource not served by RDP or with a farm,
/// [`CoreError::NotFound`], [`CoreError::AuditWrite`].
pub async fn set_target_ends_sessions(
    pool: &PgPool,
    resource: &str,
    by_target: bool,
) -> Result<bool, CoreError> {
    let by = Admin::Database;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    // Locked: no access decision meanwhile.
    let row = sqlx::query!(
        r#"SELECT id::text AS "id!", rdp_port, rdp_target_ends_sessions,
                  coalesce(rdp_mode = 'entra', false) AS "entra!",
                  EXISTS (SELECT 1 FROM rdp_farm_member m WHERE m.resource_id = r.id) AS "farm!"
           FROM resource r WHERE name = $1 AND disabled_at IS NULL FOR UPDATE"#,
        resource
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("ressource {resource}")))?;
    if by_target && row.rdp_port.is_none() {
        return Err(invalid(format!("« {resource} » n'est pas servie par RDP")));
    }
    if by_target && row.farm {
        return Err(invalid(format!(
            "« {resource} » est une ferme : l'agent y ferme lui-même les sessions"
        )));
    }
    if !by_target && row.entra {
        return Err(invalid(format!(
            "« {resource} » est jointe à Entra ID : l'agent ne peut pas y fermer les sessions"
        )));
    }
    if row.rdp_target_ends_sessions == by_target {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query!(
        "UPDATE resource SET rdp_target_ends_sessions = $2 WHERE id = $1::text::uuid",
        row.id,
        by_target,
    )
    .execute(&mut *tx)
    .await?;
    let event = by
        .event(EventKind::ResourceSessionEndSet, actor)
        .uuid(field::RESOURCE_ID, uuid(&row.id)?.to_bytes())
        .text(field::RESOURCE, resource)
        .bool(field::TARGET_ENDS_SESSIONS, by_target);
    commit_granting(tx, event).await?;
    tracing::info!(event = "resource.session_end_set", resource, by_target);
    Ok(true)
}
