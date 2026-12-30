//! What the pages of the rights read (ADR-0058): the list and its map, a
//! page at a time, and what a right may be made of. The filters are those of
//! `listed_rights` (migration 65), the same for the list and for the map.

use std::collections::HashMap;

use ostena_common::api::listing::Part;
use ostena_common::api::portal::Protocol;
use ostena_common::api::rights::{
    AccountChoice, AccountGroupChoice, ChoiceSide, ChoicesQuery, MAP_ROWS, MAX_IN_PLACE, MapLink,
    MapNode, MapNodeKind, NamedChoice, RightChoices, RightEffect, RightItem, RightList,
    RightSubject, RightSubjectKind, RightTarget, RightTargetKind, RightsBetween, RightsMap,
    RightsQuery, SOON_DAYS,
};
use ostena_policy::NO_END;
use sqlx::PgPool;

use super::is_privileged;
use crate::error::CoreError;
use crate::store::i64_of;

const DAY: u64 = 86_400;

fn protocols(names: &[String]) -> Vec<Protocol> {
    Protocol::ALL
        .into_iter()
        .filter(|p| names.iter().any(|n| n == p.as_str()))
        .collect()
}

/// The end as the portal reads it: none for a refusal without one, and for
/// the reserved instant.
fn end(valid_until: Option<i64>) -> Option<u64> {
    valid_until
        .and_then(|u| u64::try_from(u).ok())
        .filter(|&u| u < NO_END)
}

fn count(n: i64) -> u64 {
    u64::try_from(n).unwrap_or(0)
}

/// Which rights: what [`RightsQuery`] asks, with several ends of each side.
#[derive(Default)]
struct Asked<'a> {
    part: Part,
    filter: &'static str,
    only: Option<&'a [String]>,
    from: Option<&'a [String]>,
    to: Option<&'a [String]>,
    /// The group of accounts that limits who asks (ADR-0057).
    within: Option<&'a str>,
}

impl<'a> Asked<'a> {
    fn of(query: &'a RightsQuery, within: Option<&'a str>) -> Self {
        let one = |id: &'a Option<String>| id.as_ref().map(std::slice::from_ref);
        Self {
            part: query.part.clone(),
            filter: query.filter.as_str(),
            only: one(&query.id),
            from: one(&query.from),
            to: one(&query.to),
            within,
        }
    }
}

/// The last instant at which a right ends soon.
fn soon(now: u64) -> i64 {
    i64_of(now + u64::from(SOON_DAYS) * DAY)
}

/// A page of the rights asked for, by subject then destination, and how
/// many there are in all (zero past the last one).
async fn read(
    pool: &PgPool,
    asked: &Asked<'_>,
    now: u64,
) -> Result<(Vec<RightItem>, u64), CoreError> {
    let rows = sqlx::query!(
        r#"WITH part AS (
               SELECT h.*, count(*) OVER () AS total
                 FROM listed_rights($1, $2, $3, $4, $5::text[]::uuid[], $6::text[]::uuid[],
                                  $7::text[]::uuid[], $8::text::uuid) h
                ORDER BY lower(h.subject_name), h.subject,
                         lower(COALESCE(h.target_name, h.target)), h.account, h.id
                LIMIT $9 OFFSET $10)
           SELECT p.id::text AS "id!", p.user_id IS NOT NULL AS "person!",
                  COALESCE(p.user_id, p.user_group_id)::text AS "subject_id!",
                  p.subject AS "subject!", p.subject_name AS "subject_name!",
                  COALESCE(p.account_id, p.account_group_id)::text AS "target_id!",
                  p.target AS "target!", p.target_name, p.account,
                  p.protocols AS "protocols!", p.effect AS "effect!", p.functions AS "functions!",
                  p.schedule, p.network, p.on_request AS "on_request!", p.valid_until, p.max_session_secs,
                  (SELECT max(v.last_used_day) FROM right_activity v
                    WHERE v.rule_id = p.id OR v.right_id = p.id) AS last_used_day,
                  p.total AS "total!"
             FROM part p
            ORDER BY lower(p.subject_name), p.subject, lower(COALESCE(p.target_name, p.target)),
                     p.account, p.id"#,
        i64_of(now),
        soon(now),
        &asked.part.patterns(),
        asked.filter,
        asked.only as Option<&[String]>,
        asked.from as Option<&[String]>,
        asked.to as Option<&[String]>,
        asked.within,
        i64::from(asked.part.limit),
        i64::from(asked.part.offset),
    )
    .fetch_all(pool)
    .await?;
    let total = rows.first().map_or(0, |r| count(r.total));
    let rights = rows
        .into_iter()
        .map(|r| RightItem {
            id: r.id,
            subject: RightSubject {
                kind: if r.person {
                    RightSubjectKind::User
                } else {
                    RightSubjectKind::Group
                },
                id: r.subject_id,
                name: r.subject,
                display_name: r.subject_name,
            },
            target: RightTarget {
                kind: if r.account.is_some() {
                    RightTargetKind::Account
                } else {
                    RightTargetKind::Group
                },
                id: r.target_id,
                name: r.target,
                display_name: r.target_name,
                account: r.account,
            },
            protocols: protocols(&r.protocols),
            effect: match r.effect.as_str() {
                "allow" => RightEffect::Allow,
                "deny_functions" => RightEffect::DenyFunctions,
                _ => RightEffect::Deny,
            },
            functions: r.functions,
            schedule: r.schedule,
            network: r.network,
            on_request: r.on_request,
            valid_until: end(r.valid_until),
            max_session_secs: r.max_session_secs.and_then(|s| u32::try_from(s).ok()),
            last_used_at: r
                .last_used_day
                .and_then(|d| u64::try_from(d).ok())
                .map(|d| d * DAY),
        })
        .collect();
    Ok((rights, total))
}

/// The rights `ids` in force, on the group of accounts `within` and its
/// accounts alone, if given.
pub(super) async fn by_id(
    pool: &PgPool,
    ids: &[String],
    within: Option<&str>,
    now: u64,
) -> Result<Vec<RightItem>, CoreError> {
    let asked = Asked {
        part: Part {
            limit: u32::try_from(ids.len()).unwrap_or(u32::MAX),
            ..Part::default()
        },
        only: Some(ids),
        within,
        ..Asked::default()
    };
    Ok(read(pool, &asked, now).await?.0)
}

/// The rights that `query` asks for, by subject then destination; on the
/// group of accounts `within` and its accounts alone, if given (ADR-0057).
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(
    pool: &PgPool,
    query: &RightsQuery,
    within: Option<&str>,
    now: u64,
) -> Result<RightList, CoreError> {
    let mut asked = Asked::of(query, within);
    let (rights, mut total) = read(pool, &asked, now).await?;
    let truncated = query.part.goes_on(rights.len(), total);
    if rights.is_empty() && query.part.offset > 0 {
        // Past the last one: the total is on the rows.
        asked.part.offset = 0;
        asked.part.limit = 1;
        total = read(pool, &asked, now).await?.1;
    }
    Ok(RightList {
        rights,
        total,
        truncated,
    })
}

/// The rights in place from one of `between.from` to one of `between.to`,
/// at most [`MAX_IN_PLACE`].
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn in_place(
    pool: &PgPool,
    between: &RightsBetween,
    within: Option<&str>,
    now: u64,
) -> Result<RightList, CoreError> {
    let asked = Asked {
        part: Part {
            limit: u32::try_from(MAX_IN_PLACE).unwrap_or(u32::MAX),
            ..Part::default()
        },
        from: Some(&between.from),
        to: Some(&between.to),
        within,
        ..Asked::default()
    };
    let (rights, total) = read(pool, &asked, now).await?;
    Ok(RightList {
        truncated: asked.part.goes_on(rights.len(), total),
        rights,
        total,
    })
}

/// One side of the map while it is gathered: the rows that keep their
/// place, by what names them, and the last one for the others.
struct Side {
    nodes: Vec<MapNode>,
    places: HashMap<(bool, Option<String>), u32>,
    others: u32,
}

impl Side {
    /// `found`, those with the most rights first: the first ones keep a row
    /// of their own.
    fn of(found: Vec<((bool, Option<String>), MapNode)>) -> Self {
        let kept = if found.len() > MAP_ROWS {
            MAP_ROWS - 1
        } else {
            found.len()
        };
        let mut side = Self {
            nodes: Vec::with_capacity(MAP_ROWS),
            places: HashMap::new(),
            others: u32::try_from(kept).unwrap_or(u32::MAX),
        };
        let mut others = MapNode {
            kind: MapNodeKind::Others,
            id: None,
            name: String::new(),
            count: 0,
            rights: 0,
        };
        for (place, (key, node)) in (0..).zip(found) {
            if place < side.others {
                side.places.insert(key, place);
                side.nodes.push(node);
            } else {
                others.count += 1;
                others.rights += node.rights;
            }
        }
        if others.count > 0 {
            side.nodes.push(others);
        }
        side
    }

    fn place(&self, key: &(bool, Option<String>)) -> u32 {
        self.places.get(key).copied().unwrap_or(self.others)
    }
}

/// The rights that `query` asks for, gathered: the groups of people and
/// whoever holds rights of their own, the groups of accounts and the
/// accounts behind each group of gateways.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn map(
    pool: &PgPool,
    query: &RightsQuery,
    within: Option<&str>,
    now: u64,
) -> Result<RightsMap, CoreError> {
    let asked = Asked::of(query, within);
    // A row for each pair, for each side alone and for the whole.
    let rows = sqlx::query!(
        r#"SELECT grouping(h.user_group_id) = 0 AS "of_from!", grouping(h.account_group_id) = 0 AS "of_to!",
                  h.user_group_id::text AS from_id, min(h.subject_name) AS from_name,
                  h.account_group_id::text AS group_id, h.gateway_id::text AS gateway_id,
                  min(COALESCE(h.gateway, h.target)) AS to_name,
                  count(*) AS "rights!", count(DISTINCT h.user_id) AS "people!",
                  count(DISTINCT h.account_id) AS "accounts!"
             FROM listed_rights($1, $2, $3, $4, $5::text[]::uuid[], $6::text[]::uuid[],
                              $7::text[]::uuid[], $8::text::uuid) h
            GROUP BY GROUPING SETS ((h.user_group_id, h.account_group_id, h.gateway_id),
                                    (h.user_group_id), (h.account_group_id, h.gateway_id), ())
            ORDER BY count(*) DESC, 4, 7"#,
        i64_of(now),
        soon(now),
        &asked.part.patterns(),
        asked.filter,
        asked.only as Option<&[String]>,
        asked.from as Option<&[String]>,
        asked.to as Option<&[String]>,
        asked.within,
    )
    .fetch_all(pool)
    .await?;
    let (mut from, mut to, mut pairs, mut total) = (Vec::new(), Vec::new(), Vec::new(), 0);
    for r in rows {
        let rights = count(r.rights);
        let one_by_one = r.group_id.is_none();
        let left = (r.from_id.is_none(), r.from_id);
        let right = (one_by_one, r.group_id.or(r.gateway_id));
        match (r.of_from, r.of_to) {
            (true, true) => pairs.push((left, right, rights)),
            (true, false) => {
                let person = left.0;
                let node = MapNode {
                    kind: if person {
                        MapNodeKind::People
                    } else {
                        MapNodeKind::UserGroup
                    },
                    id: left.1.clone(),
                    name: r.from_name.filter(|_| !person).unwrap_or_default(),
                    count: if person { count(r.people) } else { 1 },
                    rights,
                };
                from.push((left, node));
            }
            (false, true) => {
                let node = MapNode {
                    kind: if one_by_one {
                        MapNodeKind::Gateway
                    } else {
                        MapNodeKind::AccountGroup
                    },
                    id: right.1.clone(),
                    name: r.to_name.unwrap_or_default(),
                    count: if one_by_one { count(r.accounts) } else { 1 },
                    rights,
                };
                to.push((right, node));
            }
            (false, false) => total = rights,
        }
    }
    let (from, to) = (Side::of(from), Side::of(to));
    let mut links: HashMap<(u32, u32), u64> = HashMap::new();
    for (left, right, rights) in &pairs {
        *links
            .entry((from.place(left), to.place(right)))
            .or_default() += rights;
    }
    let mut links: Vec<MapLink> = links
        .into_iter()
        .map(|((from, to), rights)| MapLink { from, to, rights })
        .collect();
    links.sort_by_key(|l| (l.from, l.to));
    Ok(RightsMap {
        from: from.nodes,
        to: to.nodes,
        links,
        total,
    })
}

/// Cuts `list` after `limit`; says so in `truncated`.
fn cut<T>(mut list: Vec<T>, limit: u32, truncated: &mut bool) -> Vec<T> {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    *truncated |= list.len() > limit;
    list.truncate(limit);
    list
}

/// What a right may be made of, as `query` searches it: the active people,
/// the groups, the accounts of the destinations and the windows; of the
/// accounts, the group `within` and its members alone, if given.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn choices(
    pool: &PgPool,
    query: &ChoicesQuery,
    within: Option<&str>,
) -> Result<RightChoices, CoreError> {
    let limit = query.part.limit;
    // One more, to know whether there are.
    let part = Part {
        limit: limit + 1,
        ..query.part.clone()
    };
    let id = query.id.as_deref();
    let mut truncated = false;
    let (mut people, mut groups) = (Vec::new(), Vec::new());
    if query.side != ChoiceSide::Where {
        people = people_choices(pool, &part, id).await?;
        groups = group_choices(pool, &part, id).await?;
    }
    let (mut accounts_found, mut account_groups) = (Vec::new(), Vec::new());
    if query.side != ChoiceSide::Who {
        accounts_found = accounts(pool, None, within, &part, id).await?;
        account_groups = account_group_choices(pool, &part, within, id).await?;
    }
    let (mut schedules, mut networks) = (Vec::new(), Vec::new());
    if query.side == ChoiceSide::Both {
        schedules = sqlx::query_scalar!(
            "SELECT name FROM access_schedule ORDER BY name LIMIT $1",
            i64::from(part.limit),
        )
        .fetch_all(pool)
        .await?;
        networks = sqlx::query_scalar!(
            "SELECT name FROM source_network ORDER BY name LIMIT $1",
            i64::from(part.limit),
        )
        .fetch_all(pool)
        .await?;
    }
    Ok(RightChoices {
        people: cut(people, limit, &mut truncated),
        groups: cut(groups, limit, &mut truncated),
        accounts: cut(accounts_found, limit, &mut truncated),
        account_groups: cut(account_groups, limit, &mut truncated),
        schedules: cut(schedules, limit, &mut truncated),
        networks: cut(networks, limit, &mut truncated),
        truncated,
    })
}

async fn people_choices(
    pool: &PgPool,
    part: &Part,
    id: Option<&str>,
) -> Result<Vec<NamedChoice>, CoreError> {
    Ok(sqlx::query_as!(
        NamedChoice,
        r#"SELECT id::text AS "id!", name, display_name FROM app_user
           WHERE state = 'active' AND ($4::text IS NULL OR id = $4::text::uuid)
             AND plain_text(concat_ws(' ', name, display_name)) LIKE ALL ($1)
           ORDER BY lower(display_name), name LIMIT $2 OFFSET $3"#,
        &part.patterns(),
        i64::from(part.limit),
        i64::from(part.offset),
        id,
    )
    .fetch_all(pool)
    .await?)
}

async fn group_choices(
    pool: &PgPool,
    part: &Part,
    id: Option<&str>,
) -> Result<Vec<NamedChoice>, CoreError> {
    Ok(sqlx::query_as!(
        NamedChoice,
        r#"SELECT id::text AS "id!", name, COALESCE(display_name, name) AS "display_name!"
           FROM user_group
           WHERE ($4::text IS NULL OR id = $4::text::uuid)
             AND plain_text(concat_ws(' ', name, display_name)) LIKE ALL ($1)
           ORDER BY lower(COALESCE(display_name, name)), name LIMIT $2 OFFSET $3"#,
        &part.patterns(),
        i64::from(part.limit),
        i64::from(part.offset),
        id,
    )
    .fetch_all(pool)
    .await?)
}

async fn account_group_choices(
    pool: &PgPool,
    part: &Part,
    within: Option<&str>,
    id: Option<&str>,
) -> Result<Vec<AccountGroupChoice>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT g.id::text AS "id!", g.name,
                  ARRAY(SELECT DISTINCT a.name FROM account_group_member m
                         JOIN target_account a ON a.id = m.account_id
                         WHERE m.group_id = g.id) AS "accounts!"
           FROM account_group g
           WHERE ($4::text IS NULL OR g.id = $4::text::uuid)
             AND ($5::text IS NULL OR g.id = $5::text::uuid)
             AND plain_text(g.name) LIKE ALL ($1)
           ORDER BY g.name LIMIT $2 OFFSET $3"#,
        &part.patterns(),
        i64::from(part.limit),
        i64::from(part.offset),
        within,
        id,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|g| AccountGroupChoice {
            id: g.id,
            name: g.name,
            privileged: g.accounts.iter().any(|a| is_privileged(a)),
        })
        .collect())
}

/// The accounts in service that `part` searches, of `resource`, in the
/// group `within` and of UUID `id` if given, by destination.
pub(super) async fn accounts(
    pool: &PgPool,
    resource: Option<&str>,
    within: Option<&str>,
    part: &Part,
    id: Option<&str>,
) -> Result<Vec<AccountChoice>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT a.id::text AS "id!", r.name AS resource, r.display_name, a.name AS account,
                  r.ssh_host_p256_public IS NOT NULL
                  OR num_nonnulls(r.rdp_port, r.vnc_port, r.web_mode, f.id) = 0 AS "ssh!",
                  r.rdp_port IS NOT NULL AS "rdp!", r.vnc_port IS NOT NULL AS "vnc!",
                  num_nonnulls(r.web_mode, f.id) > 0 AS "web!"
           FROM target_account a JOIN resource r ON r.id = a.resource_id
           LEFT JOIN federation_client f ON f.resource_id = r.id AND f.removed_at IS NULL
           WHERE a.disabled_at IS NULL AND r.disabled_at IS NULL
             AND ($1::text IS NULL OR r.name = $1)
             AND ($3::text IS NULL OR EXISTS (SELECT 1 FROM account_group_member w
                                               WHERE w.group_id = $3::text::uuid
                                                 AND w.account_id = a.id))
             AND ($5::text IS NULL OR a.id = $5::text::uuid)
             AND plain_text(concat_ws(' ', r.name, r.display_name, a.name)) LIKE ALL ($4)
           ORDER BY r.name = $7 DESC NULLS LAST, lower(COALESCE(r.display_name, r.name)), r.name,
                    a.name
           LIMIT $2 OFFSET $6"#,
        resource,
        i64::from(part.limit),
        within,
        &part.patterns(),
        id,
        i64::from(part.offset),
        // The destination of that very name comes first.
        part.search,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| AccountChoice {
            id: r.id,
            resource: r.resource,
            display_name: r.display_name,
            privileged: is_privileged(&r.account),
            account: r.account,
            protocols: [
                (Protocol::Ssh, r.ssh),
                (Protocol::Rdp, r.rdp),
                (Protocol::Vnc, r.vnc),
                (Protocol::Web, r.web),
            ]
            .into_iter()
            .filter_map(|(p, answers)| answers.then_some(p))
            .collect(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reserved_end_reads_as_none() {
        assert_eq!(end(Some(i64_of(NO_END))), None);
        assert_eq!(end(None), None);
        assert_eq!(end(Some(1_900_000_000)), Some(1_900_000_000));
    }

    #[test]
    fn the_last_row_of_a_side_gathers_the_others() {
        let found = |n: u64| {
            (0..n)
                .map(|i| {
                    let id = Some(i.to_string());
                    let node = MapNode {
                        kind: MapNodeKind::UserGroup,
                        id: id.clone(),
                        name: i.to_string(),
                        count: 1,
                        rights: 10,
                    };
                    ((false, id), node)
                })
                .collect::<Vec<_>>()
        };
        let all = Side::of(found(8));
        assert_eq!(all.nodes.len(), 8);
        assert_eq!(all.place(&(false, Some("7".into()))), 7);
        let many = Side::of(found(12));
        assert_eq!(many.nodes.len(), MAP_ROWS);
        let last = &many.nodes[7];
        assert_eq!(
            (last.kind, last.count, last.rights),
            (MapNodeKind::Others, 5, 50)
        );
        assert_eq!(many.place(&(false, Some("11".into()))), 7);
        assert_eq!(many.place(&(false, Some("0".into()))), 0);
    }
}
