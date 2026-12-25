//! The application an RDP resource opens instead of the desktop (ADR-0048).

use ostena_audit::{EventKind, field};
use ostena_tunnel::control::RdpRemoteAppParams;
use sqlx::PgPool;

use super::{Admin, commit_granting, invalid};
use crate::error::CoreError;
use crate::store::{truncate, uuid};

/// Sets the application that the RDP resource `resource` opens; `None`:
/// the whole desktop again. Returns whether it changed.
///
/// # Errors
///
/// [`CoreError::Invalid`] for a program or arguments out of bounds, or a
/// resource not served by RDP, [`CoreError::NotFound`],
/// [`CoreError::AuditWrite`].
pub async fn set_remote_app(
    pool: &PgPool,
    resource: &str,
    app: Option<&RdpRemoteAppParams>,
) -> Result<bool, CoreError> {
    if app.is_some_and(|a| !a.is_valid()) {
        return Err(invalid(
            "application : 1 à 260 caractères pour le programme, 2048 au plus pour ses \
             arguments, sans caractère de contrôle",
        ));
    }
    let by = Admin::Database;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    // Locked: no access decision meanwhile.
    let row = sqlx::query!(
        r#"SELECT id::text AS "id!", rdp_port, rdp_remote_app, rdp_remote_app_arguments
           FROM resource WHERE name = $1 AND disabled_at IS NULL FOR UPDATE"#,
        resource
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("ressource {resource}")))?;
    if row.rdp_port.is_none() {
        return Err(invalid(format!("« {resource} » n'est pas servie par RDP")));
    }
    let program = app.map(|a| a.program.as_str());
    let arguments = app.and_then(|a| a.arguments.as_deref());
    if (
        row.rdp_remote_app.as_deref(),
        row.rdp_remote_app_arguments.as_deref(),
    ) == (program, arguments)
    {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query!(
        "UPDATE resource SET rdp_remote_app = $2, rdp_remote_app_arguments = $3
         WHERE id = $1::text::uuid",
        row.id,
        program,
        arguments,
    )
    .execute(&mut *tx)
    .await?;
    let mut event = by
        .event(EventKind::ResourceRemoteAppSet, actor)
        .uuid(field::RESOURCE_ID, uuid(&row.id)?.to_bytes())
        .text(field::RESOURCE, resource);
    if let Some(program) = program {
        event = event.text(field::REMOTE_APP, truncate(program));
    }
    commit_granting(tx, event).await?;
    tracing::info!(event = "resource.remote_app_set", resource);
    Ok(true)
}
