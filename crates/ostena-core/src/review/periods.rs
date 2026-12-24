//! The dates of the reviews: when a periodic campaign opens, when a
//! deadline is announced or put off. Pure arithmetic on Unix seconds and
//! UTC days, and the opening of the periodic campaigns.

use ostena_common::config::PeriodicCampaignConfig;
use sqlx::PgPool;

use super::campaigns::{self, Opened, Opener, Scope};
use super::{DAY, ReviewCode, ReviewError};
use crate::error::CoreError;
use crate::store::i64_of;

/// The latest opening of a campaign that starts on the day `first` then
/// every `every` days (days since 1970-01-01), at `now`, if it comes after
/// `handled`: the openings missed meanwhile are not caught up one by one.
pub fn due(first: u64, every: u64, handled: u64, now: u64) -> Option<u64> {
    let passed = (now / DAY).checked_sub(first)?;
    let day = first + passed - passed % every.max(1);
    let opening = day * DAY;
    (opening > handled).then_some(opening)
}

/// The announcements of a deadline that should have been made at `now`: 1
/// past half of the campaign, 2 in its last week, 3 on its last day; 0
/// before.
pub fn notice(opened: u64, deadline: u64, now: u64) -> i16 {
    let left = deadline.saturating_sub(now);
    let half = opened + deadline.saturating_sub(opened) / 2;
    match left {
        _ if left <= DAY => 3,
        _ if left <= 7 * DAY => 2,
        _ if now >= half => 1,
        _ => 0,
    }
}

/// How a campaign was answered, at its deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answers {
    /// Rights to confirm.
    pub rights: u64,
    /// Those a reviewer decided on.
    pub decided: u64,
    /// Those that would be suspended.
    pub unanswered: u64,
}

/// Unanswered rights that never put a deadline off by themselves: a share
/// of a small campaign means nothing.
pub const POSTPONE_FLOOR: u64 = 5;

/// Whether the deadline must be put off rather than suspend: nobody
/// answered, too many rights are left, or its last week was never announced
/// (the core was stopped).
pub fn must_postpone(answers: Answers, percent: u32, announced: i16) -> bool {
    let share = answers.rights.saturating_mul(u64::from(percent)) / 100;
    answers.unanswered > 0
        && (answers.decided == 0 || announced < 2 || answers.unanswered > share.max(POSTPONE_FLOOR))
}

/// Rights unused for long that one day may suspend, at least.
pub const DORMANT_FLOOR: u64 = 5;

/// How many unused rights may still be suspended, out of `held` rights in
/// force, `done` being those of the last 24 hours: one in twenty a day.
pub fn dormant_allowance(held: u64, done: u64) -> u64 {
    (held / 20).max(DORMANT_FLOOR).saturating_sub(done)
}

/// What became of a periodic campaign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Due {
    /// Not its day.
    No,
    /// Opened.
    Opened(Opened),
    /// It could not be; tried again later, unless there was nothing to
    /// review.
    Refused(ReviewCode),
}

/// Opens `periodic` at `now` if its day came. A campaign seen for the first
/// time has no past: only today counts.
pub(crate) async fn open_due(
    pool: &PgPool,
    periodic: &PeriodicCampaignConfig,
    now: u64,
) -> Result<Due, CoreError> {
    let Some(first) = periodic.first_day() else {
        // Refused at the start (CFG-V012).
        return Ok(Due::No);
    };
    sqlx::query!(
        "INSERT INTO review_schedule (name, handled_at) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        periodic.name,
        i64_of((now / DAY * DAY).saturating_sub(1).max(1)),
    )
    .execute(pool)
    .await?;
    let handled = sqlx::query_scalar!(
        "SELECT handled_at FROM review_schedule WHERE name = $1",
        periodic.name,
    )
    .fetch_one(pool)
    .await?;
    let handled = u64::try_from(handled).unwrap_or(0);
    let Some(opening) = due(first, u64::from(periodic.every_days), handled, now) else {
        return Ok(Due::No);
    };
    let scope = match (&periodic.account_group, &periodic.user_group) {
        (Some(g), _) => Scope::AccountGroup(g),
        (None, Some(g)) => Scope::UserGroup(g),
        (None, None) => Scope::Everything,
    };
    let result = campaigns::open(
        pool,
        Opener::Schedule {
            name: &periodic.name,
            opening,
        },
        scope,
        periodic.duration_days,
        &periodic.reviewers,
        now,
    )
    .await;
    match result {
        Ok(opened) => Ok(Due::Opened(opened)),
        Err(ReviewError::Refused(code)) => {
            if code == ReviewCode::NothingToReview {
                sqlx::query!(
                    "UPDATE review_schedule SET handled_at = $2 WHERE name = $1",
                    periodic.name,
                    i64_of(opening),
                )
                .execute(pool)
                .await?;
            }
            Ok(Due::Refused(code))
        }
        Err(ReviewError::Core(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_yearly_campaign() {
        let day = |n: u64| n * DAY;
        assert_eq!(due(100, 365, 0, day(99) + DAY - 1), None);
        assert_eq!(due(100, 365, 0, day(100)), Some(day(100)));
        assert_eq!(due(100, 365, day(100), day(464) + 5), None);
        assert_eq!(due(100, 365, day(100), day(465)), Some(day(465)));
        // Two missed: the latest only.
        assert_eq!(due(100, 365, day(100), day(900)), Some(day(830)));
    }

    #[test]
    fn a_month_is_announced_three_times() {
        let (opened, deadline) = (1_000_000, 1_000_000 + 30 * DAY);
        let at = |days: u64| notice(opened, deadline, opened + days * DAY);
        assert_eq!((at(0), at(14), at(15), at(22), at(23)), (0, 0, 1, 1, 2));
        assert_eq!((at(28), at(29), at(30), at(300)), (2, 3, 3, 3));
        // The shortest campaign is in its last week from the start.
        assert_eq!(notice(opened, opened + 7 * DAY, opened), 2);
    }

    #[test]
    fn when_a_deadline_is_put_off() {
        let postponed = |rights, decided, unanswered| {
            must_postpone(
                Answers {
                    rights,
                    decided,
                    unanswered,
                },
                20,
                3,
            )
        };
        // Nobody answered, however few the rights.
        assert!(postponed(1, 0, 1));
        assert!(!postponed(100, 80, 20));
        assert!(postponed(100, 79, 21));
        // Five are never too many.
        assert!(!postponed(6, 1, 5));
        assert!(postponed(7, 1, 6));
        assert!(!postponed(100, 0, 0));
        let answers = Answers {
            rights: 100,
            decided: 99,
            unanswered: 1,
        };
        assert!(must_postpone(answers, 20, 1), "never announced");
        assert!(!must_postpone(answers, 0, 2));
    }

    #[test]
    fn unused_rights_go_a_few_a_day() {
        assert_eq!(dormant_allowance(0, 0), 5);
        assert_eq!(dormant_allowance(1_000, 0), 50);
        assert_eq!(dormant_allowance(1_000, 49), 1);
        assert_eq!(dormant_allowance(1_000, 60), 0);
    }

    proptest! {
        /// The opening found is on a day of the campaign, not in the
        /// future, the latest one, and never found twice.
        #[test]
        fn the_latest_opening_once(
            first in 0u64..40_000,
            every in 30u64..=366,
            handled in 0u64..40_000 * DAY,
            now in 0u64..60_000 * DAY,
        ) {
            if let Some(opening) = due(first, every, handled, now) {
                prop_assert!(opening <= now && opening > handled);
                prop_assert_eq!(opening % DAY, 0);
                prop_assert_eq!((opening / DAY - first) % every, 0);
                prop_assert!(opening + every * DAY > now);
                prop_assert_eq!(due(first, every, opening, now), None);
            } else {
                // No day of the campaign in `handled..=now`.
                let from = (handled / DAY + 1).max(first);
                let next = first + (from - first).div_ceil(every) * every;
                prop_assert!(next * DAY > now);
            }
        }

        /// However long the core is stopped, a campaign followed day by day
        /// opens once for each of its days it was up on.
        #[test]
        fn followed_every_day_none_is_missed(
            first in 0u64..1_000, every in 30u64..=366, days in 0u64..2_000,
        ) {
            let mut handled = 0;
            let mut opened = 0;
            for day in 1..=days {
                if let Some(opening) = due(first, every, handled, day * DAY + 5) {
                    prop_assert_eq!(opening, day * DAY);
                    handled = opening;
                    opened += 1;
                }
            }
            let expected = (1..=days).filter(|d| *d >= first && (d - first).is_multiple_of(every)).count();
            prop_assert_eq!(opened, expected);
        }

        /// The announcements only go up as time passes, and all are made
        /// before the deadline.
        #[test]
        fn announcements_only_go_up(
            opened in 1u64..1 << 40, length in 7 * DAY..=120 * DAY, a in 0u64..200 * DAY, b in 0u64..200 * DAY,
        ) {
            let deadline = opened + length;
            let (a, b) = (opened + a.min(b), opened + a.max(b));
            prop_assert!(notice(opened, deadline, a) <= notice(opened, deadline, b));
            prop_assert_eq!(notice(opened, deadline, deadline - DAY), 3);
            prop_assert!(notice(opened, deadline, deadline - 7 * DAY) >= 2);
        }

        /// A campaign nobody answered never suspends at its first deadline.
        #[test]
        fn unanswered_is_always_put_off(
            rights in 1u64..200_000, percent in 0u32..=100, announced in 0i16..=3,
        ) {
            let answers = Answers { rights, decided: 0, unanswered: rights };
            prop_assert!(must_postpone(answers, percent, announced));
        }
    }
}
