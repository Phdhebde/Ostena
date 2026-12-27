//! The groups of people (ADR-0052, section 4). A group created here has a
//! free name and its members are chosen by hand; one created by the rules
//! of a source follows that source and is only read.

use ostena_audit::{EventKind, field};
use ostena_common::api::listing::Part;
use ostena_common::api::people::{
    PersonState, UserGroupDetail, UserGroupItem, UserGroupList, UserGroupMember, UserGroupsQuery,
};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::{PeopleCode, PeopleError, refused};
use crate::audit::{self, Tx};
use crate::error::CoreError;
use crate::inventory::{self, Admin};
use crate::store::{i64_of, notify_audit, uuid};

/// Longest part of a name taken from the name to read: a number may follow.
const MAX_STEM: usize = 48;
/// Most groups whose names start alike.
const MAX_ALIKE: usize = 200;

/// The name for the commands and the rules, from the name to read:
/// `[a-z0-9][a-z0-9-]*`, the usual accents taken off.
pub(crate) fn name_of(display_name: &str) -> String {
    let mut out = String::new();
    for c in display_name.chars().flat_map(char::to_lowercase) {
        let plain = match c {
            'a'..='z' | '0'..='9' => c,
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => 'a',
            'ç' => 'c',
            'è' | 'é' | 'ê' | 'ë' => 'e',
            'ì' | 'í' | 'î' | 'ï' => 'i',
            'ñ' => 'n',
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' => 'o',
            'ù' | 'ú' | 'û' | 'ü' => 'u',
            'ý' | 'ÿ' => 'y',
            _ => '-',
        };
        if plain != '-' || !(out.is_empty() || out.ends_with('-')) {
            out.push(plain);
        }
        if out.len() >= MAX_STEM {
            break;
        }
    }
    let name = out.trim_end_matches('-');
    if name.is_empty() {
        "groupe".to_owned()
    } else {
        name.to_owned()
    }
}

/// The groups that `query` asks for, or the only one of UUID `only`, and
/// how many match in all (zero past the last one).
async fn read(
    pool: &PgPool,
    query: &UserGroupsQuery,
    only: Option<Uuid>,
    now: u64,
) -> Result<(Vec<UserGroupItem>, u64), CoreError> {
    let rows = sqlx::query!(
        r#"WITH part AS (
               SELECT g.id, g.name, COALESCE(g.display_name, g.name) AS display_name,
                      g.created_by, count(*) OVER () AS total
                 FROM user_group g
                WHERE ($2::text IS NULL OR g.id = $2::text::uuid)
                  AND (NOT $5 OR g.created_by IS NOT NULL)
                  AND plain_text(concat_ws(' ', g.name, g.display_name)) LIKE ALL ($4)
                ORDER BY lower(COALESCE(g.display_name, g.name)), g.name LIMIT $3 OFFSET $6)
           SELECT g.id::text AS "id!", g.name, g.display_name AS "display_name!",
                  g.created_by IS NOT NULL AS "local!", g.total AS "total!",
                  (SELECT count(*) FROM user_group_member m JOIN app_user u ON u.id = m.user_id
                   WHERE m.group_id = g.id AND u.state = 'active') AS "members!",
                  (SELECT count(*) FROM access_rule r
                   WHERE r.user_group_id = g.id AND r.effect = 'allow'
                     AND r.revoked_at IS NULL AND r.valid_until > $1) AS "accesses!"
           FROM part g ORDER BY lower(g.display_name), g.name"#,
        i64_of(now),
        only.map(|id| id.to_string()),
        i64::from(query.part.limit),
        &query.part.patterns(),
        query.local,
        i64::from(query.part.offset),
    )
    .fetch_all(pool)
    .await?;
    let count = |n: i64| u32::try_from(n).unwrap_or(u32::MAX);
    let total = rows
        .first()
        .and_then(|r| u64::try_from(r.total).ok())
        .unwrap_or(0);
    let groups = rows
        .into_iter()
        .map(|r| UserGroupItem {
            id: r.id,
            name: r.name,
            display_name: r.display_name,
            local: r.local,
            members: count(r.members),
            accesses: count(r.accesses),
        })
        .collect();
    Ok((groups, total))
}

/// The groups that `query` asks for.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(
    pool: &PgPool,
    query: &UserGroupsQuery,
    now: u64,
) -> Result<UserGroupList, CoreError> {
    let (groups, total) = read(pool, query, None, now).await?;
    Ok(UserGroupList {
        truncated: query.part.goes_on(groups.len(), total),
        groups,
        total,
    })
}

/// The group `id` and the page `part` of its members.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn page(
    pool: &PgPool,
    id: Uuid,
    part: &Part,
    now: u64,
) -> Result<UserGroupDetail, CoreError> {
    let group = read(pool, &UserGroupsQuery::default(), Some(id), now)
        .await?
        .0
        .pop()
        .ok_or_else(|| CoreError::NotFound(format!("groupe {id}")))?;
    let rows = sqlx::query!(
        r#"SELECT u.id::text AS "id!", u.name, u.display_name,
                  u.state = 'active' AS "active!", m.source, count(*) OVER () AS "total!"
           FROM user_group_member m JOIN app_user u ON u.id = m.user_id
           WHERE m.group_id = $1::text::uuid AND u.erased_at IS NULL
             AND plain_text(concat_ws(' ', u.name, u.display_name)) LIKE ALL ($3)
           ORDER BY lower(u.display_name), u.name LIMIT $2 OFFSET $4"#,
        id.to_string(),
        i64::from(part.limit),
        &part.patterns(),
        i64::from(part.offset),
    )
    .fetch_all(pool)
    .await?;
    let total = rows
        .first()
        .and_then(|r| u64::try_from(r.total).ok())
        .unwrap_or(0);
    let members: Vec<_> = rows
        .into_iter()
        .map(|r| UserGroupMember {
            id: r.id,
            name: r.name,
            display_name: r.display_name,
            state: if r.active {
                PersonState::Active
            } else {
                PersonState::Disabled
            },
            source: (r.source != "local").then_some(r.source),
        })
        .collect();
    Ok(UserGroupDetail {
        group,
        truncated: part.goes_on(members.len(), total),
        members,
        total,
    })
}

/// Creates the group `display_name` (checked by the parser), empty.
/// Returns its UUID.
///
/// # Errors
///
/// [`PeopleError::Core`]: [`CoreError::Exists`] if a group already reads
/// the same.
pub async fn create(pool: &PgPool, admin: Admin, display_name: &str) -> Result<Uuid, PeopleError> {
    let id = inventory::new_id()?;
    let stem = name_of(display_name);
    let mut tx = pool.begin().await?;
    let actor = admin.actor(&mut tx).await?;
    // Two groups created at once: the unique name refuses the second.
    let taken = sqlx::query!(
        r#"SELECT name, lower(COALESCE(display_name, name)) = lower($2) AS "same!"
           FROM user_group
           WHERE starts_with(name, $1) OR lower(COALESCE(display_name, name)) = lower($2)"#,
        stem,
        display_name,
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(CoreError::from)?;
    if taken.iter().any(|g| g.same) {
        return Err(CoreError::Exists("ce groupe".into()).into());
    }
    let free = |name: &String| !taken.iter().any(|g| g.name == *name);
    let name = std::iter::once(stem.clone())
        .chain((2..=MAX_ALIKE).map(|n| format!("{stem}-{n}")))
        .find(free)
        .ok_or_else(|| CoreError::Exists("ce groupe".into()))?;
    sqlx::query!(
        "INSERT INTO user_group (id, name, display_name, created_by)
         VALUES ($1::text::uuid, $2, $3, $4)",
        id.to_string(),
        name,
        display_name,
        actor,
    )
    .execute(&mut *tx)
    .await
    .map_err(inventory::unique("ce groupe"))?;
    let event = admin
        .event(EventKind::UserGroupCreated, actor)
        .text(field::USER_GROUP, name.as_str())
        .text(field::DISPLAY_NAME, display_name);
    inventory::commit_granting(tx, event).await?;
    tracing::info!(event = "user_group.created", group = %id);
    Ok(id)
}

/// The name of the group `id`, whose members are chosen here.
async fn local_group(tx: &mut Tx<'_>, id: Uuid) -> Result<String, PeopleError> {
    let group = sqlx::query!(
        r#"SELECT name, created_by IS NOT NULL AS "local!" FROM user_group
           WHERE id = $1::text::uuid"#,
        id.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("groupe {id}")))?;
    if group.local {
        Ok(group.name)
    } else {
        refused(PeopleCode::SourceGroup)
    }
}

/// Puts `user` into the group `group`, in the transaction of the caller.
/// Returns the record to write; `None` if the person was there.
pub(super) async fn join(
    tx: &mut Tx<'_>,
    admin: Admin,
    actor: &str,
    group: Uuid,
    user: Uuid,
) -> Result<Option<ostena_audit::Event>, PeopleError> {
    let name = local_group(tx, group).await?;
    let added = sqlx::query!(
        "INSERT INTO user_group_member (group_id, user_id, source)
         VALUES ($1::text::uuid, $2::text::uuid, 'local') ON CONFLICT DO NOTHING",
        group.to_string(),
        user.to_string(),
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    Ok((added == 1).then(|| {
        admin
            .event(EventKind::UserGroupMemberAdded, actor.to_owned())
            .uuid(field::USER_ID, user.to_bytes())
            .text(field::USER_GROUP, name)
    }))
}

/// Puts the person `user` into the group `group`. Nothing changes if they
/// are there.
///
/// # Errors
///
/// [`PeopleError::Refused`] (`PPL-E005`), [`PeopleError::Core`].
pub async fn add_member(
    pool: &PgPool,
    admin: Admin,
    group: Uuid,
    user: Uuid,
) -> Result<(), PeopleError> {
    let mut tx = pool.begin().await?;
    let actor = admin.actor(&mut tx).await?;
    // The row is locked: an erasure waits, or is seen.
    let known = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM app_user
           WHERE id = $1::text::uuid AND erased_at IS NULL FOR SHARE"#,
        user.to_string(),
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("utilisateur {user}")))?;
    let user = uuid(&known)?;
    let Some(event) = join(&mut tx, admin, &actor, group, user).await? else {
        return Ok(());
    };
    inventory::commit_granting(tx, event).await?;
    tracing::info!(event = "user_group.member_added", group = %group, user = %user);
    Ok(())
}

/// Takes the person `user` out of the group `group`. Nothing changes if
/// they are not there.
///
/// # Errors
///
/// [`PeopleError::Refused`] (`PPL-E005`) for a membership a source gave,
/// [`PeopleError::Core`].
pub async fn remove_member(
    pool: &PgPool,
    admin: Admin,
    group: Uuid,
    user: Uuid,
) -> Result<(), PeopleError> {
    let mut tx = pool.begin().await?;
    let actor = admin.actor(&mut tx).await?;
    let member = sqlx::query!(
        r#"SELECT g.name, m.source = 'local' AS "local?"
           FROM user_group g
           LEFT JOIN user_group_member m ON m.group_id = g.id AND m.user_id = $2::text::uuid
           WHERE g.id = $1::text::uuid"#,
        group.to_string(),
        user.to_string(),
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("groupe {group}")))?;
    let removed = sqlx::query!(
        "DELETE FROM user_group_member
         WHERE group_id = $1::text::uuid AND user_id = $2::text::uuid AND source = 'local'",
        group.to_string(),
        user.to_string(),
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if removed == 0 {
        return if member.local == Some(false) {
            refused(PeopleCode::SourceGroup)
        } else {
            Ok(())
        };
    }
    notify_audit(&mut tx).await?;
    // Protective, last statement before the commit.
    audit::append_protective(
        &mut tx,
        admin
            .event(EventKind::UserGroupMemberRemoved, actor)
            .uuid(field::USER_ID, user.to_bytes())
            .text(field::USER_GROUP, member.name),
    )
    .await;
    tx.commit().await?;
    tracing::warn!(event = "user_group.member_removed", group = %group, user = %user);
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_name_to_read_gives_a_name_to_type() {
        for (display, name) in [
            ("Équipe systèmes", "equipe-systemes"),
            ("  Prestataires / été 2027 ", "prestataires-ete-2027"),
            ("réseau", "reseau"),
            ("管理者", "groupe"),
            ("--", "groupe"),
        ] {
            assert_eq!(name_of(display), name, "{display}");
        }
    }

    proptest! {
        #[test]
        fn a_name_is_always_valid(display in "\\PC{0,80}") {
            let name = name_of(&display);
            prop_assert!(inventory::is_group_name(&format!("{name}-{MAX_ALIKE}")), "{name}");
        }
    }
}
