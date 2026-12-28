//! How the bastion stands, counted for the security page (ADR-0060), and who
//! had access to what at a past instant, answered by [`crate::history`].
//!
//! Only numbers here, that name nobody: what the page makes of them is its
//! own. Each one is what the list it leads to shows.

use std::collections::{BTreeMap, HashMap};

use ostena_common::api::history::{AccessAt, AccessQuestion, RuleAt};
use ostena_common::api::people::INACTIVE_DAYS;
use ostena_common::api::security::{
    AccessCounts, AdministratorCounts, EmergencyCounts, JournalSeal, LOOKED_BACK_DAYS, MAX_PAST,
    PastAccess, PastChoice, PastChoices, PastChoicesQuery, PastEntry, PastQuestion, PastSide,
    PeopleCounts, ReviewCounts, SecurityState, SessionCounts, VaultCounts,
};
use ostena_common::api::vault::VaultSummary;
use sqlx::PgPool;

use crate::error::CoreError;
use crate::store::i64_of;

const DAY: u64 = 86_400;
/// How long a record may wait for its signature.
const SIGNED_WITHIN: u64 = 3_600;

fn count(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn instant(value: Option<i64>) -> Option<u64> {
    value.and_then(|v| u64::try_from(v).ok())
}

/// How things stand at `now`; `vault` is what the vault says of its accounts.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn state(
    pool: &PgPool,
    vault: &VaultSummary,
    now: u64,
) -> Result<SecurityState, CoreError> {
    let past = i64_of(now.saturating_sub(u64::from(LOOKED_BACK_DAYS) * DAY));
    let people = sqlx::query!(
        r#"SELECT count(*) AS "active!",
                  count(*) FILTER (WHERE GREATEST(
                      extract(epoch FROM u.created_at)::bigint,
                      (SELECT max(l.started_at) FROM login_session l
                        WHERE l.user_id = u.id)) < $1) AS "inactive!",
                  count(*) FILTER (WHERE EXISTS (
                      SELECT 1 FROM admin_permission p WHERE p.user_id = u.id)) AS "administer!",
                  count(*) FILTER (WHERE EXISTS (
                      SELECT 1 FROM admin_permission p
                       WHERE p.user_id = u.id AND p.permission = 'roles.give')) AS "full!"
             FROM app_user u WHERE u.state = 'active' AND u.erased_at IS NULL"#,
        i64_of(now.saturating_sub(u64::from(INACTIVE_DAYS) * DAY)),
    )
    .fetch_one(pool)
    .await?;
    // The same function as the lists (ADR-0058): the numbers are theirs.
    let accesses = sqlx::query!(
        r#"SELECT (SELECT count(*) FROM listed_rights($1, $1, '{}', 'all',
                                                    NULL, NULL, NULL, NULL)
                    WHERE effect = 'allow') AS "total!",
                  (SELECT count(*) FROM listed_rights($1, $1, '{}', 'unused',
                                                    NULL, NULL, NULL, NULL)) AS "unused!",
                  (SELECT count(*) FROM listed_rights($1, $1, '{}', 'powerful',
                                                    NULL, NULL, NULL, NULL)) AS "powerful!""#,
        i64_of(now),
    )
    .fetch_one(pool)
    .await?;
    let followed = sqlx::query!(
        r#"SELECT (SELECT count(*) FROM review_item i JOIN review_campaign c ON c.id = i.campaign_id
                    WHERE c.state IN ('open', 'expiring') AND i.decision IS NULL) AS "waiting!",
                  (SELECT max(closed_at) FROM review_campaign
                    WHERE state = 'closed') AS last_closed_at,
                  (SELECT count(*) FROM emergency_access WHERE opened_at >= $1) AS "opened!",
                  (SELECT count(*) FROM emergency_access
                    WHERE reviewed_at IS NULL) AS "unreviewed!""#,
        past,
    )
    .fetch_one(pool)
    .await?;
    let sessions = sqlx::query!(
        r#"SELECT count(*) AS "ended!", count(*) FILTER (WHERE t.state = 'sealed') AS "recorded!"
             FROM access_session s
             JOIN access_grant g ON g.jti = s.jti AND g.channel <> 'federation'
             LEFT JOIN session_transcript t ON t.session_id = s.id
            WHERE s.closed_at >= $1"#,
        past,
    )
    .fetch_one(pool)
    .await?;
    Ok(SecurityState {
        at: now,
        administrators: AdministratorCounts {
            full: count(people.full),
            total: count(people.administer),
        },
        people: PeopleCounts {
            active: count(people.active),
            inactive: count(people.inactive),
        },
        accesses: AccessCounts {
            total: count(accesses.total),
            unused: count(accesses.unused),
            powerful: count(accesses.powerful),
        },
        reviews: ReviewCounts {
            waiting: count(followed.waiting),
            last_closed_at: instant(followed.last_closed_at),
        },
        emergencies: EmergencyCounts {
            opened: count(followed.opened),
            waiting: count(followed.unreviewed),
        },
        sessions: SessionCounts {
            ended: count(sessions.ended),
            recorded: count(sessions.recorded),
        },
        vault: VaultCounts {
            configured: vault.configured,
            answered: vault.configured && vault.unavailable.is_none(),
            total: vault.total,
            attention: vault.attention,
        },
        journal: seal(pool, past, now).await?,
    })
}

/// What the core knows of the seal of its journal.
async fn seal(pool: &PgPool, past: i64, now: u64) -> Result<JournalSeal, CoreError> {
    let row = sqlx::query!(
        r#"WITH head AS (SELECT record_seq, signed_at FROM audit_head
                          ORDER BY head_no DESC LIMIT 1)
           SELECT (SELECT extract(epoch FROM signed_at)::bigint FROM head) AS signed_at,
                  (SELECT extract(epoch FROM recorded_at)::bigint FROM audit_record
                    WHERE event = 'audit.head_timestamped'
                    ORDER BY seq DESC LIMIT 1) AS timestamped_at,
                  (SELECT count(*) FROM (
                      SELECT 1 FROM audit_record
                       WHERE seq > COALESCE((SELECT record_seq FROM head), 0)
                         AND recorded_at < to_timestamp($1::bigint)
                       LIMIT 1000) late) AS "unsigned!",
                  (SELECT count(*) FROM audit_record
                    WHERE event IN ('audit.events_lost', 'audit.break_acknowledged')
                      AND recorded_at >= to_timestamp($2::bigint)) AS "incidents!""#,
        i64_of(now.saturating_sub(SIGNED_WITHIN)),
        past,
    )
    .fetch_one(pool)
    .await?;
    Ok(JournalSeal {
        signed_at: instant(row.signed_at),
        timestamped_at: instant(row.timestamped_at),
        unsigned: count(row.unsigned),
        incidents: count(row.incidents),
    })
}

/// The people or the destinations that a question may be about: the disabled
/// ones too, that had accesses once.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn choices(pool: &PgPool, query: &PastChoicesQuery) -> Result<PastChoices, CoreError> {
    let patterns = query.part.patterns();
    // One more, to know whether there are.
    let (limit, offset) = (
        i64::from(query.part.limit) + 1,
        i64::from(query.part.offset),
    );
    let mut choices =
        match query.side {
            PastSide::People => sqlx::query_as!(
                PastChoice,
                r#"SELECT id::text AS "id!", name, display_name, state <> 'active' AS "disabled!"
                     FROM app_user
                    WHERE erased_at IS NULL
                      AND plain_text(concat_ws(' ', name, display_name)) LIKE ALL ($1)
                    ORDER BY lower(display_name), name LIMIT $2 OFFSET $3"#,
                &patterns,
                limit,
                offset,
            )
            .fetch_all(pool)
            .await?,
            PastSide::Places => sqlx::query_as!(
                PastChoice,
                r#"SELECT id::text AS "id!", name, COALESCE(display_name, name) AS "display_name!",
                          disabled_at IS NOT NULL AS "disabled!"
                     FROM resource
                    WHERE plain_text(concat_ws(' ', name, display_name)) LIKE ALL ($1)
                    ORDER BY lower(COALESCE(display_name, name)), name LIMIT $2 OFFSET $3"#,
                &patterns,
                limit,
                offset,
            )
            .fetch_all(pool)
            .await?,
        };
    let truncated = i64::try_from(choices.len()).unwrap_or(i64::MAX) == limit;
    if truncated {
        choices.pop();
    }
    Ok(PastChoices { choices, truncated })
}

/// The question to [`crate::history`], by name; `None` if one of them is not
/// known (any more).
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn question(
    pool: &PgPool,
    asked: &PastQuestion,
) -> Result<Option<AccessQuestion>, CoreError> {
    let names = sqlx::query!(
        r#"SELECT (SELECT name FROM app_user
                    WHERE id = $1::text::uuid AND erased_at IS NULL) AS person,
                  (SELECT name FROM resource WHERE id = $2::text::uuid) AS place"#,
        asked.person,
        asked.place,
    )
    .fetch_one(pool)
    .await?;
    if names.person.is_some() != asked.person.is_some()
        || names.place.is_some() != asked.place.is_some()
    {
        return Ok(None);
    }
    Ok(Some(AccessQuestion {
        at: asked.at,
        user: names.person,
        resource: names.place,
        account: None,
        refused: false,
    }))
}

/// The names to read of what an answer holds.
struct Names {
    people: HashMap<String, String>,
    places: HashMap<String, String>,
    groups: HashMap<String, String>,
}

/// The group of people that a rule was given to.
fn group_of(rule: &RuleAt) -> Option<&str> {
    rule.subject.strip_prefix("group:")
}

async fn names(pool: &PgPool, content: &AccessAt) -> Result<Names, CoreError> {
    let distinct = |mut all: Vec<String>| {
        all.sort_unstable();
        all.dedup();
        all
    };
    let entries = &content.entries;
    let people = distinct(entries.iter().map(|e| e.user.clone()).collect());
    let places = distinct(entries.iter().map(|e| e.resource.clone()).collect());
    let groups = content.rules.values().filter_map(group_of);
    let groups = distinct(groups.map(str::to_owned).collect());
    let rows = sqlx::query!(
        r#"SELECT 'person' AS "kind!", name AS "name!", display_name AS "display_name!"
             FROM app_user WHERE name = ANY ($1) AND erased_at IS NULL
           UNION ALL
           SELECT 'place', name, display_name FROM resource
            WHERE name = ANY ($2) AND display_name IS NOT NULL
           UNION ALL
           SELECT 'group', name, display_name FROM user_group
            WHERE name = ANY ($3) AND display_name IS NOT NULL"#,
        &people,
        &places,
        &groups,
    )
    .fetch_all(pool)
    .await?;
    let mut names = Names {
        people: HashMap::new(),
        places: HashMap::new(),
        groups: HashMap::new(),
    };
    for row in rows {
        let of = match row.kind.as_str() {
            "person" => &mut names.people,
            "place" => &mut names.places,
            _ => &mut names.groups,
        };
        of.insert(row.name, row.display_name);
    }
    Ok(names)
}

/// What the page shows of an answer: one line per person, account and rule,
/// whatever the protocols.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn told(pool: &PgPool, content: &AccessAt) -> Result<PastAccess, CoreError> {
    let names = names(pool, content).await?;
    let mut lines: BTreeMap<_, PastEntry> = BTreeMap::new();
    for e in &content.entries {
        let key = (&e.resource, &e.account, &e.user, &e.rule);
        let line = lines.entry(key).or_insert_with(|| {
            let rule = e.rule.as_ref().and_then(|id| content.rules.get(id));
            let group = rule.and_then(group_of);
            PastEntry {
                person: e.user.clone(),
                person_name: (names.people.get(&e.user)).unwrap_or(&e.user).clone(),
                place: e.resource.clone(),
                place_name: names.places.get(&e.resource).cloned(),
                account: e.account.clone(),
                protocols: Vec::new(),
                group: group.map(|g| names.groups.get(g).map_or(g, String::as_str).to_owned()),
                until: instant(rule.and_then(|r| r.valid_until)),
                taken_back_at: instant(rule.and_then(|r| r.revoked_at)),
                approvers: rule
                    .and_then(|r| r.request.as_ref())
                    .map(|r| r.approvers.clone())
                    .unwrap_or_default(),
                emergency: rule.is_some_and(|r| r.emergency.is_some()),
            }
        });
        line.protocols.push(e.protocol.clone());
    }
    let truncated = content.truncated || lines.len() > MAX_PAST;
    Ok(PastAccess {
        known_since: content.known_since,
        known: content.known,
        erased_since: content.erased_since,
        person: content.user.as_ref().map(|p| p.state),
        place: content.resource.as_ref().map(|r| r.state),
        entries: lines.into_values().take(MAX_PAST).collect(),
        truncated,
    })
}
