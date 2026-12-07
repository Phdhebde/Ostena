//! Properties of the recurring windows (ADR-0031) in real time zones:
//! changes of offset, ranges across midnight, 29 February.

#![allow(
    clippy::unwrap_used,
    reason = "test generators and oracle outside #[test] functions"
)]

use ostena_policy::schedule::{open_until, parse_slot, slot_text, time_zone};
use ostena_policy::{Slot, Weekday, Weekdays};
use proptest::prelude::*;

/// Zones with changes of offset of one hour (both hemispheres), half an
/// hour (Lord Howe), at midnight (Havana, Santiago), and without (Kolkata).
const ZONES: [&str; 8] = [
    "Europe/Paris",
    "America/New_York",
    "Australia/Sydney",
    "Australia/Lord_Howe",
    "America/Havana",
    "America/Santiago",
    "Asia/Kolkata",
    "UTC",
];

/// 2000-01-01 to 2040-01-01.
const FROM: u64 = 946_684_800;
const TO: u64 = 2_208_988_800;

fn slot() -> impl Strategy<Value = Slot> {
    (1u8..128, 0u16..1_440, 1u16..=1_440)
        .prop_filter("start other than end", |(_, s, e)| s != e)
        .prop_map(|(days, start, end)| Slot {
            days: Weekdays::from_bits(days).unwrap(),
            start,
            end,
        })
}

/// Whether `slots` are open at `t` in UTC, by arithmetic.
fn open_utc(slots: &[Slot], t: u64) -> bool {
    let day = t / 86_400;
    let minute = u16::try_from(t % 86_400 / 60).unwrap();
    let weekday = |d: u64| Weekday::ALL[usize::try_from((d + 3) % 7).unwrap()];
    slots.iter().any(|s| {
        if s.end > s.start {
            s.days.contains(weekday(day)) && s.start <= minute && minute < s.end
        } else {
            (s.days.contains(weekday(day)) && minute >= s.start)
                || (s.days.contains(weekday(day - 1)) && minute < s.end)
        }
    })
}

/// Unix seconds of 00:00 UTC on `day` of `month` of `year`.
fn days_from_civil(year: i64, month: i64, day: i64) -> u64 {
    // Howard Hinnant's algorithm, public domain.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    u64::try_from((era * 146_097 + doe - 719_468) * 86_400).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// In UTC, the window is read by arithmetic, 29 February included.
    #[test]
    fn utc_equals_arithmetic(slots in prop::collection::vec(slot(), 1..4), t in FROM..TO) {
        let tz = time_zone("UTC").unwrap();
        prop_assert_eq!(open_until(&tz, &slots, t, u64::MAX).is_some(), open_utc(&slots, t));
    }

    /// Around 29 February of a leap year, and 28 February to 1 March of a
    /// common one.
    #[test]
    fn end_of_february(
        slots in prop::collection::vec(slot(), 1..4),
        leap in prop::sample::select(vec![2000i64, 2024, 2028, 2032, 2036]),
        common in prop::sample::select(vec![2023i64, 2025, 2026, 2100]),
        secs in 0u64..3 * 86_400,
    ) {
        let tz = time_zone("UTC").unwrap();
        for year in [leap, common] {
            let t = days_from_civil(year, 2, 28) + secs;
            prop_assert_eq!(open_until(&tz, &slots, t, u64::MAX).is_some(), open_utc(&slots, t));
        }
    }

    /// A week later, a window is open at the same UTC instant: no offset.
    #[test]
    fn weekly_in_utc(slots in prop::collection::vec(slot(), 1..4), t in FROM..TO) {
        let tz = time_zone("UTC").unwrap();
        prop_assert_eq!(
            open_until(&tz, &slots, t, u64::MAX).is_some(),
            open_until(&tz, &slots, t + 7 * 86_400, u64::MAX).is_some()
        );
    }

    /// In any zone: once open, the window stays open until the end given,
    /// and is closed then.
    #[test]
    fn open_until_its_end(
        zone in prop::sample::select(ZONES.to_vec()),
        slots in prop::collection::vec(slot(), 1..4),
        t in FROM..TO,
    ) {
        let tz = time_zone(zone).unwrap();
        if let Some(until) = open_until(&tz, &slots, t, u64::MAX) {
            prop_assert!(until > t);
            let step = ((until - t) / 17).max(1);
            let mut probe = t;
            while probe < until {
                prop_assert!(open_until(&tz, &slots, probe, u64::MAX).is_some(), "{} {}", zone, probe);
                probe += step;
            }
            prop_assert!(open_until(&tz, &slots, until - 1, u64::MAX).is_some());
            // Unless the search stopped after its longest chain of
            // occurrences (days of ranges that follow each other).
            if until - t < 5 * 86_400 {
                prop_assert!(open_until(&tz, &slots, until, u64::MAX).is_none(), "{} {}", zone, until);
            }
        }
    }

    /// The horizon bounds the end, never opens a closed window.
    #[test]
    fn the_horizon_only_bounds(
        zone in prop::sample::select(ZONES.to_vec()),
        slots in prop::collection::vec(slot(), 1..4),
        t in FROM..TO,
        ahead in 1u64..86_400,
    ) {
        let tz = time_zone(zone).unwrap();
        let far = open_until(&tz, &slots, t, u64::MAX);
        let near = open_until(&tz, &slots, t, t + ahead);
        prop_assert_eq!(near, far.map(|u| u.min(t + ahead)));
    }

    /// One range, one day, in a zone that changes its offset: an occurrence
    /// lasts its local length, give or take the change (one hour at most
    /// in these zones), never more.
    #[test]
    fn a_change_of_offset_moves_the_length_by_one_hour_at_most(
        zone in prop::sample::select(ZONES.to_vec()),
        day in 0usize..7,
        start in 0u16..1_440,
        end in 1u16..=1_440,
        t in FROM..TO,
    ) {
        prop_assume!(start != end);
        let slot = Slot { days: Weekdays::NONE.with(Weekday::ALL[day]), start, end };
        let tz = time_zone(zone).unwrap();
        if let Some(until) = open_until(&tz, &[slot], t, u64::MAX) {
            let local = if end > start { end - start } else { end + 1_440 - start };
            prop_assert!(until - t <= u64::from(local) * 60 + 3_600, "{} {} {}", zone, t, until);
        }
    }

    /// A slot reads back as it is listed.
    #[test]
    fn slot_text_reads_back(slot in slot()) {
        prop_assert_eq!(parse_slot(&slot_text(&slot)), Ok(slot));
    }
}
