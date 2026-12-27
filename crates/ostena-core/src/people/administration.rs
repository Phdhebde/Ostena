//! What a person may administer (ADR-0057): roles held whole or in part,
//! on everything or on a group, with an end or not.
//!
//! Every question about what someone may do reads the views
//! `admin_permission` and `user_administration`, which leave out what is
//! over. [`expire`] then deletes it, with its record.

use ostena_audit::{EventKind, field};
use ostena_common::api::administration::{
    AdminGrant, AdministrationChange, Permission, ScopeChoice, ScopeChoices, ScopeKind,
};
use ostena_common::api::web::Role;
use ostena_policy::roles::Separation;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::{Account, LAST_ADMIN, PeopleError, account, is_last_admin};
use crate::audit;
use crate::error::CoreError;
use crate::inventory::{Admin, RoleGrant, admin_event};
use crate::store::{i64_of, notify_audit, uuid};

/// What `user_administration.held` says; nothing for nobody's.
///
/// # Errors
///
/// [`CoreError::Database`] if this core does not know a permission stored.
pub fn held(json: Option<&str>) -> Result<Vec<AdminGrant>, CoreError> {
    json.map_or_else(
        || Ok(Vec::new()),
        |j| {
            serde_json::from_str(j)
                .map_err(|e| CoreError::Database(format!("droits d'administration : {e}")))
        },
    )
}

/// The groups that may limit a grant, by name.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn scopes(pool: &PgPool) -> Result<ScopeChoices, CoreError> {
    let mut choices = ScopeChoices {
        people: Vec::new(),
        machines: Vec::new(),
    };
    let rows = sqlx::query!(
        r#"SELECT id::text AS "id!", coalesce(display_name, name) AS "name!", true AS "people!"
             FROM user_group
           UNION ALL
           SELECT id::text, name, false FROM account_group
           ORDER BY 2, 1"#
    )
    .fetch_all(pool)
    .await?;
    for r in rows {
        let kind = if r.people {
            &mut choices.people
        } else {
            &mut choices.machines
        };
        kind.push(ScopeChoice {
            id: r.id,
            name: r.name,
        });
    }
    Ok(choices)
}

/// What limits `role`, if something may.
pub(crate) const fn limited_by(role: Role) -> Option<ScopeKind> {
    match role {
        Role::Admin => Some(ScopeKind::People),
        Role::Policy | Role::Supervisor => Some(ScopeKind::Machines),
        Role::Audit => None,
    }
}

/// Whether the person `user` administers something.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn administers(pool: &PgPool, user: Uuid) -> Result<bool, CoreError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM admin_permission
                          WHERE user_id = $1::text::uuid) AS "any!""#,
        user.to_string(),
    )
    .fetch_one(pool)
    .await?)
}

/// Whether the person `user` is in the group `group`.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn is_member(pool: &PgPool, group: &str, user: Uuid) -> Result<bool, CoreError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM user_group_member
                          WHERE group_id = $1::text::uuid
                            AND user_id = $2::text::uuid) AS "in!""#,
        group,
        user.to_string(),
    )
    .fetch_one(pool)
    .await?)
}

/// `ADV-E001` if `next` leaves nobody to give the permissions back.
async fn last_admin_advice(
    pool: &PgPool,
    account: &Account,
    next: &[AdminGrant],
) -> Result<Option<&'static str>, CoreError> {
    let stays = next
        .iter()
        .any(|g| g.has(Permission::RolesGive) && g.valid_until.is_none());
    Ok((!stays && is_last_admin(pool, account.id).await?).then_some(LAST_ADMIN))
}

/// Says all that the person `id` may administer from `now` on, in the place
/// of what they could. The browser sessions open see it at their next
/// request.
///
/// # Errors
///
/// [`PeopleError::Advice`] without `despite_advice` (`POL-E006`,
/// `ADV-E001`), [`PeopleError::Core`] ([`CoreError::Invalid`] for an end
/// in the past, [`CoreError::NotFound`] for a group unknown).
pub async fn change(
    pool: &PgPool,
    admin: Admin,
    id: Uuid,
    change: &AdministrationChange,
    separation: Separation,
    now: u64,
) -> Result<(), PeopleError> {
    check_ends(&change.administration, now)?;
    let account = account(pool, id).await?;
    let advice = last_admin_advice(pool, &account, &change.administration).await?;
    if let Some(code) = advice.filter(|_| !change.despite_advice) {
        return Err(PeopleError::Advice(code));
    }
    let mut tx = pool.begin().await?;
    let actor = admin.actor(&mut tx).await?;
    // One change at a time for a person.
    sqlx::query!(
        "SELECT 1 AS one FROM app_user WHERE id = $1::text::uuid FOR NO KEY UPDATE",
        id.to_string(),
    )
    .fetch_optional(&mut *tx)
    .await?;
    let kept: Vec<String> = change
        .administration
        .iter()
        .map(|g| g.role.as_str().to_owned())
        .collect();
    let removed = sqlx::query_scalar!(
        "DELETE FROM user_role WHERE user_id = $1::text::uuid AND role <> ALL($2) RETURNING role",
        id.to_string(),
        &kept,
    )
    .fetch_all(&mut *tx)
    .await?;
    let taken = removed.iter().map(|role| {
        let event = admin
            .event(EventKind::UserRoleRevoked, actor.clone())
            .uuid(field::USER_ID, id.to_bytes())
            .text(field::NAME, account.name.as_str())
            .text(field::ROLE, role.as_str());
        match advice {
            Some(code) => event.text(field::ADVICE, code),
            None => event,
        }
    });
    let taken: Vec<_> = taken.collect();
    let give = RoleGrant {
        admin,
        actor: actor.clone(),
        separation,
        despite_advice: change.despite_advice,
    };
    let mut given = Vec::new();
    for grant in &change.administration {
        given.extend(give.insert(&mut tx, id, &account.name, grant).await?);
    }
    if taken.is_empty() && given.is_empty() {
        tx.rollback().await?;
        return Ok(());
    }
    notify_audit(&mut tx).await?;
    if given.is_empty() {
        // Only taken away: protective, last statements before the commit.
        for event in taken {
            audit::append_protective(&mut tx, event).await;
        }
        tx.commit().await?;
    } else {
        audit::append_many(&mut tx, taken.into_iter().chain(given).collect()).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
    }
    tracing::info!(event = "user.administration_changed", user = %id);
    Ok(())
}

/// Checks that the ends of `grants` are after `now`.
///
/// # Errors
///
/// [`CoreError::Invalid`].
pub(crate) fn check_ends(grants: &[AdminGrant], now: u64) -> Result<(), CoreError> {
    if grants
        .iter()
        .any(|g| g.valid_until.is_some_and(|end| end <= now))
    {
        return Err(CoreError::Invalid(
            "fin des droits d'administration : dans le futur, ou aucune".into(),
        ));
    }
    Ok(())
}

/// Deletes the parts of roles over at `now`, each with its protective
/// record; returns how many.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn expire(pool: &PgPool, now: u64) -> Result<usize, CoreError> {
    let mut tx = pool.begin().await?;
    let over = sqlx::query!(
        r#"DELETE FROM user_role r USING app_user u
            WHERE u.id = r.user_id AND r.valid_until <= $1
        RETURNING r.user_id::text AS "user!", u.name, r.role, r.valid_until AS "until!""#,
        i64_of(now),
    )
    .fetch_all(&mut *tx)
    .await?;
    if over.is_empty() {
        tx.rollback().await?;
        return Ok(0);
    }
    notify_audit(&mut tx).await?;
    for r in &over {
        let event = admin_event(EventKind::UserRoleRevoked, audit::CORE_ACTOR.to_owned())
            .uuid(field::USER_ID, uuid(&r.user)?.to_bytes())
            .text(field::NAME, r.name.as_str())
            .text(field::ROLE, r.role.as_str())
            .u64(field::VALID_UNTIL, u64::try_from(r.until).unwrap_or(0));
        audit::append_protective(&mut tx, event).await;
        tracing::info!(event = "user.role_expired", user = %r.user, role = %r.role);
    }
    tx.commit().await?;
    Ok(over.len())
}
