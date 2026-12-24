//! The rights nobody uses, and the way back of a suspended right.
//!
//! The last use of a right is the last session opened under it, kept by
//! day (`right_activity`, written by the database from the sessions
//! themselves) for as long as the right lasts: longer than the sessions.
//! A right confirmed by a campaign or given back by an administrator counts
//! as used that day.
//!
//! A right is flagged once unused for `dormant_after_days`; the flag goes
//! as soon as it is used again. If the operator chose `suspend_after_days`,
//! a right flagged for that long is suspended: a few a day, the oldest
//! first, never the last rights of the administrators.

use std::collections::HashSet;
use std::sync::Arc;

use ostena_audit::{EventKind, field};
use ostena_common::api::review::SuspensionOrigin;
use ostena_common::config::CoreRightsReviewConfig;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::{
    BATCH, DAY, Held, ReviewCode, ReviewError, columns, core_event, last_administrators, periods,
    refused, seal, suspend, suspended_event,
};
use crate::audit::{Recorder, Tx};
use crate::error::CoreError;
use crate::inventory::Admin;
use crate::store::{i64_of, uuid};

/// The day of `now`, as `right_activity` stores it.
fn day_of(now: u64) -> i32 {
    i32::try_from(now / DAY).unwrap_or(i32::MAX)
}

/// Marks `rights` as wanted today, and takes their flag away.
pub(crate) async fn keep(tx: &mut Tx<'_>, rights: &[Held], now: u64) -> Result<(), CoreError> {
    let (users, sources) = columns(rights);
    sqlx::query!(
        "INSERT INTO right_activity AS a (user_id, right_id, rule_id, kept_day)
         SELECT w.u::uuid, d.id, r.id, $3
           FROM unnest($1::text[], $2::text[]) AS w (u, s)
           LEFT JOIN access_right d ON d.id = w.s::uuid
           LEFT JOIN access_rule r ON r.id = w.s::uuid
          WHERE d.id IS NOT NULL OR r.id IS NOT NULL
         ON CONFLICT (user_id, source) DO UPDATE SET kept_day = EXCLUDED.kept_day",
        &users,
        &sources,
        day_of(now),
    )
    .execute(&mut **tx)
    .await?;
    unflag(tx, rights).await
}

/// Takes the flag of `rights` away.
pub(crate) async fn unflag(tx: &mut Tx<'_>, rights: &[Held]) -> Result<(), CoreError> {
    let (users, sources) = columns(rights);
    sqlx::query!(
        "DELETE FROM dormant_right
         WHERE (user_id, source) IN (SELECT u::uuid, s::uuid
                                       FROM unnest($1::text[], $2::text[]) AS w (u, s))",
        &users,
        &sources,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// What a pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pass {
    /// Rights flagged.
    pub flagged: u64,
    /// Rights suspended.
    pub suspended: u64,
}

/// One pass at `now`: forgets the rights that ended, moves the flags, then
/// suspends what the operator asked for.
///
/// # Errors
///
/// [`CoreError`].
pub async fn pass(
    pool: &PgPool,
    recorder: &Arc<Recorder>,
    settings: &CoreRightsReviewConfig,
    now: u64,
) -> Result<Pass, CoreError> {
    forget_ended(pool, now).await?;
    let flagged = flag(pool, settings.dormant_after_days, now).await?;
    if flagged > 0 {
        recorder.emit(
            core_event(EventKind::RightsDormant)
                .u64(field::REVIEWED_RIGHTS, flagged)
                .u64(
                    field::RETENTION_DAYS,
                    u64::from(settings.dormant_after_days),
                ),
        );
        tracing::warn!(
            event = "right.dormant",
            rights = flagged,
            days = settings.dormant_after_days,
            "droits inutilisés signalés (ostena core suspended-right list)"
        );
    }
    let suspended = match settings.suspend_after_days {
        Some(days) => suspend_flagged(pool, days, now).await?,
        None => 0,
    };
    Ok(Pass { flagged, suspended })
}

/// Deletes what is kept about the rights revoked or past their end: a
/// suspension has then nothing left to suspend. Its period goes to the
/// history (migration 35).
async fn forget_ended(pool: &PgPool, now: u64) -> Result<(), CoreError> {
    let mut tx = pool.begin().await?;
    let ended = sqlx::query!(
        r#"SELECT s.user_id::text AS "user!", s.source::text AS "source!"
           FROM right_suspension s
           LEFT JOIN access_right d ON d.id = s.right_id
           LEFT JOIN access_rule r ON r.id = s.rule_id
           WHERE COALESCE(d.revoked_at, r.revoked_at) IS NOT NULL
              OR COALESCE(d.valid_until, r.valid_until) <= $1"#,
        i64_of(now),
    )
    .fetch_all(&mut *tx)
    .await?;
    // No statement for nothing: it would raise the version of the policy.
    if !ended.is_empty() {
        let (users, sources): (Vec<_>, Vec<_>) =
            ended.into_iter().map(|r| (r.user, r.source)).unzip();
        sqlx::query!(
            "DELETE FROM right_suspension
             WHERE (user_id, source) IN (SELECT u::uuid, s::uuid
                                           FROM unnest($1::text[], $2::text[]) AS w (u, s))",
            &users,
            &sources,
        )
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query!(
        "DELETE FROM right_activity a USING access_right d
         WHERE d.id = a.right_id AND (d.revoked_at IS NOT NULL OR d.valid_until <= $1)",
        i64_of(now),
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        "DELETE FROM right_activity a USING access_rule r
         WHERE r.id = a.rule_id AND (r.revoked_at IS NOT NULL OR r.valid_until <= $1)",
        i64_of(now),
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Flags the rights in force unused for `days`, and unflags the others.
/// Returns how many were flagged. A rule that allows emergency accesses is
/// never flagged: it is there for the day it serves (ADR-0039), and the
/// campaigns still review it.
async fn flag(pool: &PgPool, days: u32, now: u64) -> Result<u64, CoreError> {
    let today = day_of(now);
    let days = i32::try_from(days).unwrap_or(i32::MAX);
    let mut tx = pool.begin().await?;
    // Used, kept, suspended, ended, left with a group, or of someone
    // disabled.
    sqlx::query!(
        "DELETE FROM dormant_right f
         WHERE NOT EXISTS (
                   SELECT 1 FROM held_right h JOIN app_user u ON u.id = h.user_id
                    WHERE h.user_id = f.user_id AND h.source = f.source
                      AND h.valid_until > $1 AND u.state = 'active')
            OR EXISTS (SELECT 1 FROM right_suspension s
                        WHERE s.user_id = f.user_id AND s.source = f.source)
            OR EXISTS (SELECT 1 FROM right_activity a
                        WHERE a.user_id = f.user_id AND a.source = f.source
                          AND GREATEST(a.last_used_day, a.kept_day) >= $2 - $3::integer)",
        i64_of(now),
        today,
        days,
    )
    .execute(&mut *tx)
    .await?;
    let flagged = sqlx::query!(
        "INSERT INTO dormant_right (user_id, right_id, rule_id, flagged_at)
         SELECT h.user_id, h.right_id, h.rule_id, $1
           FROM held_right h
           JOIN app_user u ON u.id = h.user_id AND u.state = 'active'
           CROSS JOIN right_activity_start k
           LEFT JOIN right_activity a ON a.user_id = h.user_id AND a.source = h.source
          WHERE h.valid_from <= $1 AND h.valid_until > $1
            AND GREATEST(h.held_since / 86400, k.known_day, a.last_used_day, a.kept_day)
                < $2 - $3::integer
            AND NOT EXISTS (SELECT 1 FROM right_suspension s
                             WHERE s.user_id = h.user_id AND s.source = h.source)
            AND NOT EXISTS (SELECT 1 FROM access_rule e
                             WHERE e.id = h.rule_id AND e.emergency_secs IS NOT NULL)
         ON CONFLICT DO NOTHING",
        i64_of(now),
        today,
        days,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(flagged)
}

/// Suspends the rights flagged for `days`, within the allowance of the day.
/// Returns how many.
async fn suspend_flagged(pool: &PgPool, days: u32, now: u64) -> Result<u64, CoreError> {
    let origin = SuspensionOrigin::Dormant;
    let mut suspended = 0;
    loop {
        let mut tx = pool.begin().await?;
        let counts = sqlx::query!(
            r#"SELECT (SELECT count(*) FROM held_right h
                        JOIN app_user u ON u.id = h.user_id AND u.state = 'active'
                        WHERE h.valid_from <= $1 AND h.valid_until > $1) AS "held!",
                      (SELECT count(*) FROM right_suspension
                        WHERE origin = 'dormant' AND suspended_at > $2) AS "done!""#,
            i64_of(now),
            i64_of(now.saturating_sub(DAY)),
        )
        .fetch_one(&mut *tx)
        .await?;
        let count = |v: i64| u64::try_from(v).unwrap_or(0);
        let left = periods::dormant_allowance(count(counts.held), count(counts.done));
        let due = sqlx::query!(
            r#"SELECT user_id::text AS "user!", source::text AS "source!" FROM dormant_right
               WHERE flagged_at <= $1
               ORDER BY flagged_at, user_id, source LIMIT $2"#,
            i64_of(now.saturating_sub(u64::from(days) * DAY)),
            i64_of(left).min(i64_of(BATCH as u64)),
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
        let spared: HashSet<Uuid> = last_administrators(&mut tx, &due, now)
            .await?
            .into_iter()
            .collect();
        let (kept, due): (Vec<Held>, Vec<Held>) =
            due.into_iter().partition(|h| spared.contains(&h.user));
        // Flagged again later: they do not hold the others back.
        if !kept.is_empty() {
            keep(&mut tx, &kept, now).await?;
            tracing::warn!(
                event = "right.dormant_spared",
                rights = kept.len(),
                "droits inutilisés non suspendus : ce sont les derniers des administrateurs"
            );
        }
        let taken = suspend(&mut tx, &due, origin, None, now).await?;
        unflag(&mut tx, &due).await?;
        let n = taken.len() as u64;
        let events = taken
            .into_iter()
            .map(|right| {
                suspended_event(core_event(EventKind::RightSuspended), right, origin, None)
            })
            .collect();
        seal(tx, events).await?;
        suspended += n;
        if n > 0 {
            tracing::warn!(
                event = "right.suspended",
                origin = "dormant",
                rights = n,
                "droits inutilisés suspendus"
            );
        }
        if kept.len() + due.len() != BATCH {
            return Ok(suspended);
        }
    }
}

/// Rights given back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restored {
    /// How many.
    pub rights: u64,
}

/// Gives `right` back to its holder as `admin`: `right.restored` is
/// granting. From the portal, never one's own.
///
/// # Errors
///
/// [`ReviewError::Refused`] (`RVW-E002`, `-E004`); [`ReviewError::Core`].
pub async fn restore(
    pool: &PgPool,
    admin: Admin,
    right: Held,
    now: u64,
) -> Result<(), ReviewError> {
    if matches!(admin, Admin::Portal(user) if user == right.user) {
        return refused(ReviewCode::OwnRight);
    }
    let mut tx = pool.begin().await?;
    let given = give_back(&mut tx, admin, None, Some(right), now).await?;
    if given.is_empty() {
        return refused(ReviewCode::UnknownRight);
    }
    seal(tx, given).await?;
    tracing::warn!(event = "right.restored", user = %right.user, right = %right.source, "droit rétabli");
    Ok(())
}

/// Gives back every right the deadline of the campaign `id` suspended, as
/// `admin`: the way back when it cut too much. What a reviewer withdrew
/// stays withdrawn.
///
/// # Errors
///
/// [`ReviewError::Refused`] (`RVW-E002`: none left); [`ReviewError::Core`].
pub async fn restore_campaign(
    pool: &PgPool,
    admin: Admin,
    id: Uuid,
    now: u64,
) -> Result<Restored, ReviewError> {
    let mut rights = 0;
    loop {
        let mut tx = pool.begin().await?;
        let given = give_back(&mut tx, admin, Some(id), None, now).await?;
        if given.is_empty() {
            break;
        }
        rights += given.len() as u64;
        seal(tx, given).await?;
    }
    if rights == 0 {
        return refused(ReviewCode::UnknownRight);
    }
    tracing::warn!(event = "right.restored", campaign = %id, rights, "droits rétablis");
    Ok(Restored { rights })
}

/// Deletes one batch of suspensions, of the deadline of `campaign` or on
/// `right`; returns their records.
async fn give_back(
    tx: &mut Tx<'_>,
    admin: Admin,
    campaign: Option<Uuid>,
    right: Option<Held>,
    now: u64,
) -> Result<Vec<ostena_audit::Event>, CoreError> {
    let found = sqlx::query!(
        r#"SELECT user_id::text AS "user!", source::text AS "source!", origin,
                  rule_id IS NOT NULL AS "rule!"
           FROM right_suspension
           WHERE (campaign_id = $1::text::uuid AND origin = 'expiry')
              OR (user_id = $2::text::uuid AND source = $3::text::uuid)
           ORDER BY user_id, source LIMIT $4"#,
        campaign.map(|c| c.to_string()),
        right.map(|r| r.user.to_string()),
        right.map(|r| r.source.to_string()),
        i64_of(BATCH as u64),
    )
    .fetch_all(&mut **tx)
    .await?;
    if found.is_empty() {
        return Ok(Vec::new());
    }
    let actor = admin.actor(tx).await?;
    let mut rights = Vec::with_capacity(found.len());
    let mut events = Vec::with_capacity(found.len());
    for r in found {
        let held = Held {
            user: uuid(&r.user)?,
            source: uuid(&r.source)?,
        };
        let event = admin.event(EventKind::RightRestored, actor.clone());
        let mut event = held.on(event, r.rule).text(field::ORIGIN, r.origin);
        if let Some(c) = campaign {
            event = event.uuid(field::CAMPAIGN_ID, c.to_bytes());
        }
        rights.push(held);
        events.push(event);
    }
    let (users, sources) = columns(&rights);
    let deleted = sqlx::query!(
        "DELETE FROM right_suspension
         WHERE (user_id, source) IN (SELECT u::uuid, s::uuid
                                       FROM unnest($1::text[], $2::text[]) AS w (u, s))",
        &users,
        &sources,
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if deleted != rights.len() as u64 {
        // Another administrator restored some of them meanwhile.
        return Err(CoreError::Database(
            "droits rétablis en même temps par quelqu'un d'autre : recommencez".into(),
        ));
    }
    keep(tx, &rights, now).await?;
    Ok(events)
}
