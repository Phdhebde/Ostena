//! What the portal and the commands show of the reviews.

use ostena_common::api::review::{
    DormantRight, MAX_LISTED_CAMPAIGNS, MAX_LISTED_SUSPENDED, MAX_RIGHTS, ReviewItem, ReviewState,
    ReviewedRight, ReviewedRights, SuspendedRight, SuspendedRights, SuspensionOrigin,
};
use ostena_tunnel::Uuid;
use sqlx::{PgConnection, PgPool};

use super::{DAY, Held, ReviewCode, ReviewError, columns, refused};
use crate::error::CoreError;
use crate::store::{i64_of, uuid};

fn count(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// Every campaign, the latest first.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn all(pool: &PgPool) -> Result<Vec<ReviewItem>, CoreError> {
    list(pool, None, None).await
}

/// The open campaigns `reviewer` decides on, with what is left to them:
/// their own rights are not counted in `undecided`.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn of_reviewer(
    pool: &PgPool,
    reviewer: Uuid,
    now: u64,
) -> Result<Vec<ReviewItem>, CoreError> {
    list(pool, Some(reviewer), Some(now)).await
}

async fn list(
    pool: &PgPool,
    reviewer: Option<Uuid>,
    now: Option<u64>,
) -> Result<Vec<ReviewItem>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT c.id::text AS "id!", c.schedule, ag.name AS "account_group?",
                  ug.name AS "user_group?", c.state, c.opened_at, c.deadline_at, c.postponed,
                  c.closed_at, c.self_review, c.keep_unanswered,
                  ARRAY(SELECT u.name FROM review_reviewer w JOIN app_user u ON u.id = w.user_id
                         WHERE w.campaign_id = c.id ORDER BY u.name) AS "reviewers!",
                  n.rights AS "rights!", n.undecided AS "undecided!", n.confirmed AS "confirmed!",
                  n.withdrawn AS "withdrawn!", n.expired AS "expired!",
                  n.kept AS "kept!"
           FROM review_campaign c
           LEFT JOIN account_group ag ON ag.id = c.account_group_id
           LEFT JOIN user_group ug ON ug.id = c.user_group_id
           CROSS JOIN LATERAL (
               SELECT count(*) AS rights,
                      count(*) FILTER (WHERE i.decision IS NULL
                                         AND (c.self_review OR i.user_id IS DISTINCT FROM
                                              $1::text::uuid)) AS undecided,
                      count(*) FILTER (WHERE i.decision = 'confirmed') AS confirmed,
                      count(*) FILTER (WHERE i.decision = 'withdrawn') AS withdrawn,
                      count(*) FILTER (WHERE i.decision = 'expired') AS expired,
                      count(*) FILTER (WHERE i.decision = 'kept') AS kept
                 FROM review_item i WHERE i.campaign_id = c.id) n
           WHERE $1::text IS NULL
              OR (c.state = 'open' AND c.deadline_at > $2
                  AND (NOT c.named_reviewers
                       OR EXISTS (SELECT 1 FROM review_reviewer w
                                   WHERE w.campaign_id = c.id AND w.user_id = $1::text::uuid)))
           ORDER BY c.opened_at DESC, c.id LIMIT $3"#,
        reviewer.map(|r| r.to_string()),
        now.map(i64_of),
        i64_of(MAX_LISTED_CAMPAIGNS as u64),
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(ReviewItem {
                state: ReviewState::parse(&r.state).ok_or_else(|| {
                    CoreError::Database(format!("état de campagne inconnu : {}", r.state))
                })?,
                id: r.id,
                schedule: r.schedule,
                account_group: r.account_group,
                user_group: r.user_group,
                opened_at: count(r.opened_at),
                deadline_at: count(r.deadline_at),
                postponed: r.postponed,
                self_review: r.self_review,
                keep_unanswered: r.keep_unanswered,
                closed_at: r.closed_at.map(count),
                reviewers: r.reviewers,
                rights: count(r.rights),
                undecided: count(r.undecided),
                confirmed: count(r.confirmed),
                withdrawn: count(r.withdrawn),
                expired: count(r.expired),
                kept: count(r.kept),
            })
        })
        .collect()
}

/// `rights`, described, in the same order; one whose rule is gone is left
/// out.
async fn describe(
    conn: &mut PgConnection,
    rights: &[Held],
) -> Result<Vec<ReviewedRight>, CoreError> {
    let (users, sources) = columns(rights);
    let rows = sqlx::query!(
        r#"SELECT u.id::text AS "user_id!", u.name AS "user!", u.display_name AS "display_name!",
                  w.s AS "source!", ug.name AS "user_group?",
                  COALESCE(a.name || '@' || t.name, ag.name) AS "target!",
                  ag.id IS NOT NULL AS "target_group!",
                  COALESCE(r.protocols, ARRAY[d.protocol]) AS "protocols!",
                  COALESCE(r.functions, d.functions) AS "functions!",
                  p.name AS "schedule?", o.name AS "network?",
                  COALESCE(r.valid_until, d.valid_until) AS "valid_until!",
                  v.last_used_day AS "last_used_day?",
                  f.user_id IS NOT NULL AS "dormant!"
           FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS w (u, s, n)
           JOIN app_user u ON u.id = w.u::uuid
           LEFT JOIN access_right d ON d.id = w.s::uuid
           LEFT JOIN access_rule r ON r.id = w.s::uuid
           LEFT JOIN user_group ug ON ug.id = r.user_group_id
           LEFT JOIN account_group ag ON ag.id = r.account_group_id
           LEFT JOIN target_account a ON a.id = COALESCE(r.account_id, d.account_id)
           LEFT JOIN resource t ON t.id = a.resource_id
           LEFT JOIN access_schedule p ON p.id = r.schedule_id
           LEFT JOIN source_network o ON o.id = r.network_id
           LEFT JOIN right_activity v ON v.user_id = u.id AND v.source = w.s::uuid
           LEFT JOIN dormant_right f ON f.user_id = u.id AND f.source = w.s::uuid
           WHERE d.id IS NOT NULL OR r.id IS NOT NULL
           ORDER BY w.n"#,
        &users,
        &sources,
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ReviewedRight {
            user_id: r.user_id,
            user: r.user,
            display_name: r.display_name,
            right: r.source,
            user_group: r.user_group,
            target: r.target,
            target_group: r.target_group,
            protocols: r.protocols,
            functions: r.functions,
            schedule: r.schedule,
            network: r.network,
            valid_until: count(r.valid_until),
            last_used_at: r
                .last_used_day
                .and_then(|d| u64::try_from(d).ok())
                .map(|d| d * DAY),
            dormant: r.dormant,
        })
        .collect())
}

/// One page of the rights of the campaign `id` that `reviewer` may still
/// decide on, after `after`; their own left out, unless the campaign has
/// no other reviewer.
///
/// # Errors
///
/// [`ReviewError::Refused`] (`RVW-E001`: unknown, over, or not theirs);
/// [`ReviewError::Core`].
pub async fn reviewed_rights(
    pool: &PgPool,
    reviewer: Uuid,
    id: Uuid,
    after: Option<Held>,
    now: u64,
) -> Result<ReviewedRights, ReviewError> {
    let mut conn = pool.acquire().await.map_err(CoreError::from)?;
    let theirs = sqlx::query_scalar!(
        r#"SELECT c.self_review FROM review_campaign c
           WHERE c.id = $1::text::uuid AND c.state = 'open' AND c.deadline_at > $3
             AND (NOT c.named_reviewers
                  OR EXISTS (SELECT 1 FROM review_reviewer w
                              WHERE w.campaign_id = c.id AND w.user_id = $2::text::uuid))"#,
        id.to_string(),
        reviewer.to_string(),
        i64_of(now),
    )
    .fetch_optional(&mut *conn)
    .await?;
    let Some(self_review) = theirs else {
        return refused(ReviewCode::UnknownCampaign);
    };
    // Before every UUID that is not nil.
    let after = after.unwrap_or(Held {
        user: Uuid::from_bytes([0; 16]),
        source: Uuid::from_bytes([0; 16]),
    });
    let page = i64_of(MAX_RIGHTS as u64);
    let rights = sqlx::query!(
        r#"SELECT user_id::text AS "user!", source::text AS "source!" FROM review_item
           WHERE campaign_id = $1::text::uuid AND decision IS NULL
             AND ($6 OR user_id <> $2::text::uuid)
             AND (user_id, source) > ($3::text::uuid, $4::text::uuid)
           ORDER BY user_id, source LIMIT $5"#,
        id.to_string(),
        reviewer.to_string(),
        after.user.to_string(),
        after.source.to_string(),
        page,
        self_review,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| {
        Ok(Held {
            user: uuid(&r.user)?,
            source: uuid(&r.source)?,
        })
    })
    .collect::<Result<Vec<_>, CoreError>>()?;
    let next = (rights.len() == MAX_RIGHTS)
        .then(|| rights.last())
        .flatten()
        .map(|r| format!("{}.{}", r.user, r.source));
    Ok(ReviewedRights {
        rights: describe(&mut conn, &rights).await?,
        next,
    })
}

/// A right of a campaign, and what was decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The right, as it is now.
    pub right: ReviewedRight,
    /// `confirmed`, `withdrawn`, `expired`, `gone`, `covered`,
    /// `spared` or `kept`;
    /// `None`: not decided.
    pub decision: Option<String>,
    /// The reviewer, by name; `None`: the core, or nobody yet.
    pub decided_by: Option<String>,
    /// When, Unix seconds.
    pub decided_at: Option<u64>,
}

/// One page of the campaign `id`, whatever its state, after `after`: the
/// report of the review, for `ostena core review show`. Empty: the end.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn lines(pool: &PgPool, id: Uuid, after: Option<Held>) -> Result<Vec<Line>, CoreError> {
    let mut conn = pool.acquire().await?;
    let after = after.unwrap_or(Held {
        user: Uuid::from_bytes([0; 16]),
        source: Uuid::from_bytes([0; 16]),
    });
    let rows = sqlx::query!(
        r#"SELECT i.user_id::text AS "user!", i.source::text AS "source!", i.decision,
                  u.name AS "decided_by?", i.decided_at
           FROM review_item i LEFT JOIN app_user u ON u.id = i.decided_by
           WHERE i.campaign_id = $1::text::uuid
             AND (i.user_id, i.source) > ($2::text::uuid, $3::text::uuid)
           ORDER BY i.user_id, i.source LIMIT 1000"#,
        id.to_string(),
        after.user.to_string(),
        after.source.to_string(),
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut held = Vec::with_capacity(rows.len());
    for r in &rows {
        held.push(Held {
            user: uuid(&r.user)?,
            source: uuid(&r.source)?,
        });
    }
    // The rule of a line exists as long as the line does.
    Ok(describe(&mut conn, &held)
        .await?
        .into_iter()
        .zip(rows)
        .map(|(right, r)| Line {
            right,
            decision: r.decision,
            decided_by: r.decided_by,
            decided_at: r.decided_at.map(count),
        })
        .collect())
}

/// The suspended rights, then those flagged as unused, which are suspended
/// `suspend_after_days` after their flag, if ever.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn suspended_rights(
    pool: &PgPool,
    suspend_after_days: Option<u32>,
) -> Result<SuspendedRights, CoreError> {
    let mut conn = pool.acquire().await?;
    let most = i64_of(MAX_LISTED_SUSPENDED as u64);
    let rows = sqlx::query!(
        r#"SELECT user_id::text AS "user!", source::text AS "source!", origin,
                  campaign_id::text AS campaign, suspended_at, count(*) OVER () AS "total!"
           FROM right_suspension ORDER BY suspended_at DESC, user_id, source LIMIT $1"#,
        most,
    )
    .fetch_all(&mut *conn)
    .await?;
    let suspended_total = rows.first().map_or(0, |r| count(r.total));
    let mut held = Vec::with_capacity(rows.len());
    for r in &rows {
        held.push(Held {
            user: uuid(&r.user)?,
            source: uuid(&r.source)?,
        });
    }
    let mut described = describe(&mut conn, &held).await?.into_iter().peekable();
    let mut suspended = Vec::with_capacity(rows.len());
    for r in rows {
        let Some(right) = described.next_if(|d| d.user_id == r.user && d.right == r.source) else {
            continue;
        };
        suspended.push(SuspendedRight {
            right,
            origin: SuspensionOrigin::parse(&r.origin).ok_or_else(|| {
                CoreError::Database(format!("origine de suspension inconnue : {}", r.origin))
            })?,
            review: r.campaign,
            suspended_at: count(r.suspended_at),
        });
    }
    let rows = sqlx::query!(
        r#"SELECT user_id::text AS "user!", source::text AS "source!", flagged_at,
                  count(*) OVER () AS "total!"
           FROM dormant_right ORDER BY flagged_at, user_id, source LIMIT $1"#,
        most,
    )
    .fetch_all(&mut *conn)
    .await?;
    let dormant_total = rows.first().map_or(0, |r| count(r.total));
    let mut held = Vec::with_capacity(rows.len());
    for r in &rows {
        held.push(Held {
            user: uuid(&r.user)?,
            source: uuid(&r.source)?,
        });
    }
    let mut described = describe(&mut conn, &held).await?.into_iter().peekable();
    let mut dormant = Vec::with_capacity(rows.len());
    for r in rows {
        let Some(right) = described.next_if(|d| d.user_id == r.user && d.right == r.source) else {
            continue;
        };
        let flagged_at = count(r.flagged_at);
        dormant.push(DormantRight {
            right,
            flagged_at,
            suspended_from: suspend_after_days.map(|d| flagged_at + u64::from(d) * DAY),
        });
    }
    Ok(SuspendedRights {
        suspended,
        suspended_total,
        dormant,
        dormant_total,
    })
}
