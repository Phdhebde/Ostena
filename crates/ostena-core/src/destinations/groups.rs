//! The groups of accounts, as the portal lists them (ADR-0058).

use ostena_common::api::destinations::{
    AccountGroup, AccountGroupDetail, AccountGroupList, GroupedAccount,
};
use ostena_common::api::listing::Part;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::error::CoreError;

fn count(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// The groups that `part` searches, or the only one of UUID `only`, and how
/// many match in all (zero past the last one).
async fn read(
    pool: &PgPool,
    part: &Part,
    only: Option<Uuid>,
) -> Result<(Vec<AccountGroup>, u64), CoreError> {
    let rows = sqlx::query!(
        r#"SELECT g.id::text AS "id!", g.name, count(*) OVER () AS "total!",
                  (SELECT count(*) FROM account_group_member m
                    WHERE m.group_id = g.id) AS "members!"
             FROM account_group g
            WHERE ($1::text IS NULL OR g.id = $1::text::uuid)
              AND plain_text(g.name) LIKE ALL ($2)
            ORDER BY g.name LIMIT $3 OFFSET $4"#,
        only.map(|id| id.to_string()),
        &part.patterns(),
        i64::from(part.limit),
        i64::from(part.offset),
    )
    .fetch_all(pool)
    .await?;
    let total = rows.first().map_or(0, |r| count(r.total));
    let groups = rows
        .into_iter()
        .map(|r| AccountGroup {
            id: r.id,
            name: r.name,
            members: u32::try_from(r.members).unwrap_or(u32::MAX),
        })
        .collect();
    Ok((groups, total))
}

/// The groups that `part` searches, by name.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(pool: &PgPool, part: &Part) -> Result<AccountGroupList, CoreError> {
    let (groups, total) = read(pool, part, None).await?;
    Ok(AccountGroupList {
        truncated: part.goes_on(groups.len(), total),
        groups,
        total,
    })
}

/// The group `id` and the page `part` of its accounts, by destination.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn page(pool: &PgPool, id: Uuid, part: &Part) -> Result<AccountGroupDetail, CoreError> {
    let group = read(pool, &Part::default(), Some(id))
        .await?
        .0
        .pop()
        .ok_or_else(|| CoreError::NotFound(format!("groupe de comptes {id}")))?;
    let rows = sqlx::query!(
        r#"SELECT r.name AS resource, r.display_name, a.name AS account,
                  count(*) OVER () AS "total!"
             FROM account_group_member m JOIN target_account a ON a.id = m.account_id
             JOIN resource r ON r.id = a.resource_id
            WHERE m.group_id = $1::text::uuid
              AND plain_text(concat_ws(' ', r.name, r.display_name, a.name)) LIKE ALL ($2)
            ORDER BY lower(COALESCE(r.display_name, r.name)), r.name, a.name LIMIT $3 OFFSET $4"#,
        id.to_string(),
        &part.patterns(),
        i64::from(part.limit),
        i64::from(part.offset),
    )
    .fetch_all(pool)
    .await?;
    let total = rows.first().map_or(0, |r| count(r.total));
    let members: Vec<_> = rows
        .into_iter()
        .map(|r| GroupedAccount {
            resource: r.resource,
            display_name: r.display_name,
            account: r.account,
        })
        .collect();
    Ok(AccountGroupDetail {
        group,
        truncated: part.goes_on(members.len(), total),
        members,
        total,
    })
}
