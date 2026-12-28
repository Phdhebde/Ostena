//! The deadline of the campaigns: announced, put off once when too few
//! people answered, then applied. A campaign entirely decided ends before
//! it.

use std::collections::BTreeSet;
use std::sync::Arc;

use ostena_audit::{EventKind, field};
use ostena_common::api::review::SuspensionOrigin;
use ostena_common::config::CoreRightsReviewConfig;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::periods::{self, Answers};
use super::{
    BATCH, DAY, Held, columns, core_event, dormant, last_administrators, seal, suspend,
    suspended_event,
};
use crate::audit::{Recorder, Tx};
use crate::error::CoreError;
use crate::store::{i64_of, uuid};

/// One pass at `now`: announces the deadlines that come near, puts off or
/// applies those passed.
///
/// # Errors
///
/// [`CoreError`]: the campaign in hand is taken up again at the next pass.
pub async fn pass(
    pool: &PgPool,
    recorder: &Arc<Recorder>,
    settings: &CoreRightsReviewConfig,
    now: u64,
) -> Result<(), CoreError> {
    let current = sqlx::query!(
        r#"SELECT id::text AS "id!", state, deadline_at FROM review_campaign
           WHERE state IN ('open', 'expiring') ORDER BY deadline_at, id"#
    )
    .fetch_all(pool)
    .await?;
    for campaign in current {
        let id = uuid(&campaign.id)?;
        if campaign.state == "open" {
            let applies = if campaign.deadline_at > i64_of(now) {
                announce(pool, recorder, id, now).await?;
                answered(pool, id).await?
            } else {
                start(pool, settings, id, now).await?
            };
            if !applies {
                continue;
            }
        }
        while expire(pool, id, now).await? {}
        close(pool, id, now).await?;
    }
    Ok(())
}

/// Whether the campaign `id`, still open, is entirely decided: it then
/// takes no more decision, and ends before its deadline.
async fn answered(pool: &PgPool, id: Uuid) -> Result<bool, CoreError> {
    let ended = sqlx::query!(
        "UPDATE review_campaign c SET state = 'expiring'
         WHERE c.id = $1::text::uuid AND c.state = 'open'
           AND NOT EXISTS (SELECT 1 FROM review_item i
                            WHERE i.campaign_id = c.id AND i.decision IS NULL)",
        id.to_string(),
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok(ended > 0)
}

/// How many rights of the campaign `id` nobody decided on.
async fn undecided(tx: &mut Tx<'_>, id: Uuid) -> Result<u64, CoreError> {
    let n = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM review_item
           WHERE campaign_id = $1::text::uuid AND decision IS NULL"#,
        id.to_string(),
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Announces the deadline of `id` if it is time to
/// (`recertification.reminder`, at best, and the journal).
async fn announce(pool: &PgPool, recorder: &Recorder, id: Uuid, now: u64) -> Result<(), CoreError> {
    let mut tx = pool.begin().await?;
    let Some(row) = sqlx::query!(
        "SELECT opened_at, deadline_at, notice, keep_unanswered FROM review_campaign
         WHERE id = $1::text::uuid AND state = 'open' FOR UPDATE",
        id.to_string(),
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(());
    };
    let deadline = u64::try_from(row.deadline_at).unwrap_or(0);
    let due = periods::notice(u64::try_from(row.opened_at).unwrap_or(0), deadline, now);
    if due <= row.notice {
        return Ok(());
    }
    sqlx::query!(
        "UPDATE review_campaign SET notice = $2 WHERE id = $1::text::uuid",
        id.to_string(),
        due,
    )
    .execute(&mut *tx)
    .await?;
    let left = undecided(&mut tx, id).await?;
    tx.commit().await?;
    if left == 0 {
        return Ok(());
    }
    recorder.emit(
        core_event(EventKind::ReviewReminder)
            .uuid(field::CAMPAIGN_ID, id.to_bytes())
            .u64(field::DEADLINE_AT, deadline)
            .u64(field::UNDECIDED, left),
    );
    tracing::warn!(
        event = "recertification.reminder",
        campaign = %id,
        deadline_at = deadline,
        undecided = left,
        keep_unanswered = row.keep_unanswered,
        "droits à confirmer avant l'échéance de la campagne ; sans réponse, ils seront {}",
        if row.keep_unanswered {
            "gardés et comptés"
        } else {
            "suspendus"
        }
    );
    Ok(())
}

/// What each unanswered line has become since the opening.
#[derive(Default)]
struct Unanswered {
    /// The person no longer has the right.
    gone: Vec<Held>,
    /// Confirmed meanwhile in another campaign.
    covered: Vec<Held>,
    /// To suspend.
    expiring: Vec<Held>,
}

async fn unanswered(
    tx: &mut Tx<'_>,
    id: Uuid,
    opened_at: i64,
    now: u64,
) -> Result<Unanswered, CoreError> {
    let lines = sqlx::query!(
        r#"SELECT i.user_id::text AS "user!", i.source::text AS "source!",
                  NOT EXISTS (SELECT 1 FROM held_right h
                               WHERE h.user_id = i.user_id AND h.source = i.source
                                 AND h.valid_until > $2) AS "gone!",
                  EXISTS (SELECT 1 FROM review_item o
                           WHERE o.user_id = i.user_id AND o.source = i.source
                             AND o.campaign_id <> i.campaign_id AND o.decision = 'confirmed'
                             AND o.decided_at >= $3) AS "covered!"
           FROM review_item i
           WHERE i.campaign_id = $1::text::uuid AND i.decision IS NULL"#,
        id.to_string(),
        i64_of(now),
        opened_at,
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut found = Unanswered::default();
    for l in lines {
        let held = Held {
            user: uuid(&l.user)?,
            source: uuid(&l.source)?,
        };
        if l.gone {
            found.gone.push(held);
        } else if l.covered {
            found.covered.push(held);
        } else {
            found.expiring.push(held);
        }
    }
    Ok(found)
}

/// Whether the deadline of `id`, passed, applies: `false` if it was put
/// off, or if someone else handled the campaign. When it does, the campaign
/// takes no more decision, and the lines that must not expire are set:
/// `gone`, `covered`, `spared`, or `kept` if the campaign suspends nothing.
async fn start(
    pool: &PgPool,
    settings: &CoreRightsReviewConfig,
    id: Uuid,
    now: u64,
) -> Result<bool, CoreError> {
    let mut tx = pool.begin().await?;
    let Some(row) = sqlx::query!(
        "SELECT opened_at, deadline_at, postponed, notice, keep_unanswered FROM review_campaign
         WHERE id = $1::text::uuid AND state = 'open' AND deadline_at <= $2 FOR UPDATE",
        id.to_string(),
        i64_of(now),
    )
    .fetch_optional(&mut *tx)
    .await?
    else {
        return Ok(false);
    };
    let Unanswered {
        gone,
        covered,
        expiring,
    } = unanswered(&mut tx, id, row.opened_at, now).await?;
    let counts = sqlx::query!(
        r#"SELECT count(*) AS "all!", count(decided_by) AS "decided!" FROM review_item
           WHERE campaign_id = $1::text::uuid"#,
        id.to_string(),
    )
    .fetch_one(&mut *tx)
    .await?;
    let answers = Answers {
        rights: u64::try_from(counts.all).unwrap_or(0),
        decided: u64::try_from(counts.decided).unwrap_or(0),
        unanswered: expiring.len() as u64,
    };
    // Nothing is cut: no reason to wait for more answers.
    if !row.keep_unanswered
        && !row.postponed
        && periods::must_postpone(answers, settings.postpone_percent, row.notice)
    {
        postpone(tx, settings, id, row.opened_at, answers.unanswered, now).await?;
        return Ok(false);
    }
    sqlx::query!(
        "UPDATE review_campaign SET state = 'expiring' WHERE id = $1::text::uuid",
        id.to_string(),
    )
    .execute(&mut *tx)
    .await?;
    let (spared, kept) = if row.keep_unanswered {
        (Vec::new(), expiring)
    } else {
        let administrators: BTreeSet<Uuid> = last_administrators(&mut tx, &expiring, now)
            .await?
            .into_iter()
            .collect();
        let spared: Vec<Held> = expiring
            .into_iter()
            .filter(|h| administrators.contains(&h.user))
            .collect();
        (spared, Vec::new())
    };
    if !spared.is_empty() {
        tracing::warn!(
            event = "recertification.spared",
            campaign = %id,
            rights = spared.len(),
            "les seuls administrateurs qui ont encore un droit le gardent, faute de confirmation"
        );
    }
    for (decision, rights) in [
        ("gone", gone),
        ("covered", covered),
        ("spared", spared),
        ("kept", kept),
    ] {
        let (users, sources) = columns(&rights);
        sqlx::query!(
            "UPDATE review_item i SET decision = $4, decided_at = $5
             FROM unnest($2::text[], $3::text[]) AS w (u, s)
             WHERE i.campaign_id = $1::text::uuid AND i.user_id = w.u::uuid
               AND i.source = w.s::uuid",
            id.to_string(),
            &users,
            &sources,
            decision,
            i64_of(now),
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Puts the deadline of the campaign of `tx` off, once
/// (`recertification.postponed`, granting).
async fn postpone(
    mut tx: Tx<'_>,
    settings: &CoreRightsReviewConfig,
    id: Uuid,
    opened_at: i64,
    unanswered: u64,
    now: u64,
) -> Result<(), CoreError> {
    let deadline = now + u64::from(settings.grace_days) * DAY;
    let opened = u64::try_from(opened_at).unwrap_or(0);
    sqlx::query!(
        "UPDATE review_campaign SET deadline_at = $2, postponed = true, notice = $3
         WHERE id = $1::text::uuid",
        id.to_string(),
        i64_of(deadline),
        // This record is the announcement of what is already due.
        periods::notice(opened, deadline, now),
    )
    .execute(&mut *tx)
    .await?;
    let event = core_event(EventKind::ReviewPostponed)
        .uuid(field::CAMPAIGN_ID, id.to_bytes())
        .u64(field::DEADLINE_AT, deadline)
        .u64(field::UNDECIDED, unanswered);
    seal(tx, vec![event]).await?;
    tracing::error!(
        event = "recertification.postponed",
        campaign = %id,
        deadline_at = deadline,
        undecided = unanswered,
        "campagne trop peu répondue : échéance repoussée une seule fois ; ensuite, les droits non \
         confirmés seront suspendus"
    );
    Ok(())
}

/// One batch of unanswered rights of `id`, suspended with their records.
/// Returns whether others may be left.
async fn expire(pool: &PgPool, id: Uuid, now: u64) -> Result<bool, CoreError> {
    let origin = SuspensionOrigin::Expiry;
    let mut tx = pool.begin().await?;
    let rights = sqlx::query!(
        r#"UPDATE review_item i SET decision = 'expired', decided_at = $2
           FROM (SELECT user_id, source FROM review_item
                  WHERE campaign_id = $1::text::uuid AND decision IS NULL
                  ORDER BY user_id, source LIMIT $3 FOR UPDATE) w
           WHERE i.campaign_id = $1::text::uuid AND i.user_id = w.user_id
             AND i.source = w.source
           RETURNING i.user_id::text AS "user!", i.source::text AS "source!""#,
        id.to_string(),
        i64_of(now),
        i64_of(BATCH as u64),
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| {
        Ok(Held {
            user: uuid(&r.user)?,
            source: uuid(&r.source)?,
        })
    })
    .collect::<Result<Vec<_>, CoreError>>()?;
    if rights.is_empty() {
        return Ok(false);
    }
    let taken = suspend(&mut tx, &rights, origin, Some(id), now).await?;
    dormant::unflag(&mut tx, &rights).await?;
    let events = taken
        .into_iter()
        .map(|right| {
            suspended_event(
                core_event(EventKind::RightSuspended),
                right,
                origin,
                Some(id),
            )
        })
        .collect();
    let full = rights.len() == BATCH;
    seal(tx, events).await?;
    Ok(full)
}

/// Closes `id`, entirely decided (`recertification.closed`, granting).
async fn close(pool: &PgPool, id: Uuid, now: u64) -> Result<(), CoreError> {
    let mut tx = pool.begin().await?;
    let changed = sqlx::query!(
        "UPDATE review_campaign SET state = 'closed', closed_at = $2
         WHERE id = $1::text::uuid AND state = 'expiring'",
        id.to_string(),
        i64_of(now),
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed == 0 {
        return Ok(());
    }
    let n = sqlx::query!(
        r#"SELECT count(*) AS "all!",
                  count(*) FILTER (WHERE decision = 'confirmed') AS "confirmed!",
                  count(*) FILTER (WHERE decision = 'withdrawn') AS "withdrawn!",
                  count(*) FILTER (WHERE decision = 'expired') AS "expired!",
                  count(*) FILTER (WHERE decision = 'spared') AS "spared!",
                  count(*) FILTER (WHERE decision = 'kept') AS "kept!"
           FROM review_item WHERE campaign_id = $1::text::uuid"#,
        id.to_string(),
    )
    .fetch_one(&mut *tx)
    .await?;
    let count = |v: i64| u64::try_from(v).unwrap_or(0);
    let event = core_event(EventKind::ReviewClosed)
        .uuid(field::CAMPAIGN_ID, id.to_bytes())
        .u64(field::REVIEWED_RIGHTS, count(n.all))
        .u64(field::CONFIRMED, count(n.confirmed))
        .u64(field::WITHDRAWN, count(n.withdrawn))
        .u64(field::EXPIRED, count(n.expired))
        .u64(field::SPARED, count(n.spared))
        .u64(field::KEPT, count(n.kept));
    seal(tx, vec![event]).await?;
    tracing::info!(
        event = "recertification.closed",
        campaign = %id,
        rights = n.all,
        confirmed = n.confirmed,
        withdrawn = n.withdrawn,
        expired = n.expired,
        spared = n.spared,
        kept = n.kept,
        "campagne de revue des droits terminée"
    );
    Ok(())
}
