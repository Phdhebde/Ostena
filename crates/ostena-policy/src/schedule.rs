//! Recurring access windows (ADR-0031): days of the week × time ranges, in
//! an IANA time zone.
//!
//! A slot names days and a range `[start, end)` of local times, in minutes
//! after midnight. A range whose end is not after its start crosses
//! midnight: it ends the next day. Each day of the slot gives one
//! *occurrence*, an interval of real time:
//!
//! - **the instant of a local time `c`** is the first instant at which the
//!   local clock reads `c` or later. It is the usual instant when `c`
//!   exists once; the first one when it exists twice (fall back: the
//!   repeated hour opens or closes at its first pass, never twice); the end
//!   of the gap when it does not exist (spring forward: a slot that starts
//!   in the skipped hour opens when the clock jumps, a slot inside it never
//!   opens that day);
//! - **an occurrence** is `[instant(start), instant(end))`, the end being
//!   read the next day for a range that crosses midnight; an empty or
//!   reversed one (a slot inside a gap) is never open.
//!
//! The window is open at `t` when an occurrence contains `t`. Dates do not
//! matter beyond their day of the week: 29 February is a day like any
//! other. The time zone database is embedded ([`TimeZoneDatabase::bundled`]):
//! the same on every core, offline, whatever the system has.
//!
//! An evaluation neither allocates nor takes a lock.

use std::sync::OnceLock;

use jiff::Timestamp;
use jiff::civil::{Date, DateTime};
use jiff::tz::{AmbiguousOffset, TimeZone, TimeZoneDatabase};

use crate::model::{Slot, Weekday, Weekdays};

/// Minutes in a day: the end of a slot that runs until midnight.
pub const DAY_MINUTES: u16 = 1_440;
/// Most slots in one schedule.
pub const MAX_SLOTS: usize = 64;
/// Longest time zone name accepted (the IANA ones are shorter than 40).
pub const MAX_ZONE_NAME: usize = 64;
/// Occurrences chained when looking for the end of an open window: the end
/// found after that many is kept, which can only shorten a session.
const MAX_CHAINED: usize = 16;

/// The embedded IANA time zone database, opened once.
fn database() -> &'static TimeZoneDatabase {
    static DATABASE: OnceLock<TimeZoneDatabase> = OnceLock::new();
    DATABASE.get_or_init(TimeZoneDatabase::bundled)
}

/// The time zone `name` of the embedded database (`UTC`, `Europe/Paris`…),
/// if it knows it.
pub fn time_zone(name: &str) -> Option<TimeZone> {
    if name.is_empty() || name.len() > MAX_ZONE_NAME {
        return None;
    }
    database().get(name).ok()
}

/// Whether the embedded database knows the time zone `name`: what the
/// administration commands check before writing one.
pub fn is_time_zone(name: &str) -> bool {
    time_zone(name).is_some()
}

/// Whether `slot` is well formed: at least one day, a start before
/// midnight, an end after midnight at the earliest and at the latest the
/// next one, and an end other than the start (`00:00-24:00` is the whole
/// day).
pub const fn is_valid_slot(slot: &Slot) -> bool {
    !slot.days.is_empty()
        && slot.start < DAY_MINUTES
        && slot.end >= 1
        && slot.end <= DAY_MINUTES
        && slot.start != slot.end
}

/// `hh:mm`, `24:00` for the end of the day.
fn minute_text(minute: u16) -> String {
    format!("{:02}:{:02}", minute / 60, minute % 60)
}

fn parse_minute(text: &str) -> Option<u16> {
    let (h, m) = text.split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let (h, m): (u16, u16) = (h.parse().ok()?, m.parse().ok()?);
    (m < 60 && h * 60 + m <= DAY_MINUTES).then_some(h * 60 + m)
}

/// A slot as typed and listed: days, `/`, then the range, e.g.
/// `mon-fri/08:00-18:00`, `sat,sun/09:00-12:00`, `fri/22:00-06:00` (across
/// midnight), `*/00:00-24:00` (every day, all day). Days are `mon` to
/// `sun`, separated by commas, a dash naming a run (`fri-mon` wraps over
/// the week end), `*` every day.
///
/// # Errors
///
/// A readable message when `text` is not a valid slot.
pub fn parse_slot(text: &str) -> Result<Slot, String> {
    let bad =
        || format!("plage « {text} » : attendu jours/hh:mm-hh:mm, par exemple mon-fri/08:00-18:00");
    let (days_text, range) = text.split_once('/').ok_or_else(bad)?;
    let mut days = Weekdays::NONE;
    if days_text == "*" {
        days = Weekdays::ALL;
    } else {
        for part in days_text.split(',') {
            let (first, last) = part.split_once('-').unwrap_or((part, part));
            let (Some(first), Some(last)) = (Weekday::parse(first), Weekday::parse(last)) else {
                return Err(bad());
            };
            let mut day = first as usize;
            loop {
                days = days.with(Weekday::ALL[day % 7]);
                if day % 7 == last as usize {
                    break;
                }
                day += 1;
            }
        }
    }
    let (start, end) = range.split_once('-').ok_or_else(bad)?;
    let slot = Slot {
        days,
        start: parse_minute(start).ok_or_else(bad)?,
        end: parse_minute(end).ok_or_else(bad)?,
    };
    if is_valid_slot(&slot) {
        Ok(slot)
    } else {
        Err(bad())
    }
}

/// `slot` as [`parse_slot`] reads it: days listed one by one (or `*`).
pub fn slot_text(slot: &Slot) -> String {
    let days = if slot.days == Weekdays::ALL {
        "*".to_owned()
    } else {
        slot.days
            .iter()
            .map(Weekday::name)
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "{days}/{}-{}",
        minute_text(slot.start),
        minute_text(slot.end)
    )
}

/// The first instant, in Unix seconds, at which the local clock of `tz`
/// reads `minute` minutes after the start of `date`, or later; `None` out
/// of the range of dates.
fn instant(tz: &TimeZone, date: Date, minute: u16) -> Option<i64> {
    let (date, minute) = if minute >= DAY_MINUTES {
        (date.tomorrow().ok()?, minute - DAY_MINUTES)
    } else {
        (date, minute)
    };
    let hour = i8::try_from(minute / 60).ok()?;
    let min = i8::try_from(minute % 60).ok()?;
    let local: DateTime = date.at(hour, min, 0, 0);
    let ts = match tz.to_ambiguous_timestamp(local).offset() {
        AmbiguousOffset::Unambiguous { offset } => offset.to_timestamp(local).ok()?,
        // Repeated hour: its first pass.
        AmbiguousOffset::Fold { before, .. } => before.to_timestamp(local).ok()?,
        // Skipped hour: the instant the clock jumps over it. Read with the
        // offset after the gap, the local time falls before the jump; the
        // next transition is the jump.
        AmbiguousOffset::Gap { after, .. } => {
            let before_jump = after.to_timestamp(local).ok()?;
            tz.following(before_jump).next()?.timestamp()
        }
    };
    Some(ts.as_second())
}

/// The latest end among the occurrences of `slots` that contain `t`; `None`
/// when none does.
fn latest_end(tz: &TimeZone, slots: &[Slot], t: i64) -> Option<i64> {
    let ts = Timestamp::from_second(t).ok()?;
    let today = tz.to_datetime(ts).date();
    // An occurrence of the day before may still run (a range across
    // midnight); one of the next day may already run when the clock went
    // back across midnight. Two days before cannot: its end is at most the
    // first instant of today, which is not after `t`.
    let days = [today.yesterday().ok(), Some(today), today.tomorrow().ok()];
    let mut latest: Option<i64> = None;
    for day in days.into_iter().flatten() {
        let weekday = Weekdays::of_monday_offset(day.weekday().to_monday_zero_offset());
        for slot in slots.iter().filter(|s| s.days.contains(weekday)) {
            let Some(start) = instant(tz, day, slot.start) else {
                continue;
            };
            if t < start {
                continue;
            }
            let end_minute = if slot.end <= slot.start {
                slot.end + DAY_MINUTES
            } else {
                slot.end
            };
            let Some(end) = instant(tz, day, end_minute) else {
                continue;
            };
            if t < end && latest.is_none_or(|l| end > l) {
                latest = Some(end);
            }
        }
    }
    latest
}

/// Whether the window of `slots` in `tz` is open at `t` (Unix seconds),
/// and if so until when: the end of the occurrences that follow each other
/// from `t` on without a break, at most `horizon` (`horizon > t`). `None`:
/// closed at `t`, or `t` out of the range of dates.
pub fn open_until(tz: &TimeZone, slots: &[Slot], t: u64, horizon: u64) -> Option<u64> {
    let start = i64::try_from(t).ok()?;
    let horizon_i = i64::try_from(horizon).unwrap_or(i64::MAX);
    let mut until = latest_end(tz, slots, start)?;
    for _ in 1..MAX_CHAINED {
        if until >= horizon_i {
            break;
        }
        match latest_end(tz, slots, until) {
            Some(next) => until = next,
            None => break,
        }
    }
    let until = u64::try_from(until).ok()?;
    Some(until.min(horizon))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::*;

    fn ts(s: &str) -> u64 {
        u64::try_from(s.parse::<Timestamp>().unwrap().as_second()).unwrap()
    }

    fn slot(days: &[Weekday], start: (u16, u16), end: (u16, u16)) -> Slot {
        Slot {
            days: days.iter().copied().collect(),
            start: start.0 * 60 + start.1,
            end: end.0 * 60 + end.1,
        }
    }

    const FAR: u64 = u64::MAX;

    #[test]
    fn slots_as_typed() {
        let office = parse_slot("mon-fri/08:00-18:00").unwrap();
        assert_eq!(office, slot(&Weekday::WORKING_DAYS, (8, 0), (18, 0)));
        assert_eq!(slot_text(&office), "mon,tue,wed,thu,fri/08:00-18:00");
        assert_eq!(parse_slot(&slot_text(&office)).unwrap(), office);
        let weekend = parse_slot("fri-mon/22:00-06:00").unwrap();
        assert_eq!(
            weekend,
            slot(
                &[
                    Weekday::Friday,
                    Weekday::Saturday,
                    Weekday::Sunday,
                    Weekday::Monday
                ],
                (22, 0),
                (6, 0)
            )
        );
        assert_eq!(
            slot_text(&parse_slot("*/00:00-24:00").unwrap()),
            "*/00:00-24:00"
        );
        for bad in [
            "",
            "mon",
            "mon/8:00-18:00",
            "mon/08:00",
            "xyz/08:00-18:00",
            "mon/08:00-08:00",
            "mon/24:00-06:00",
            "mon/08:00-24:01",
            "mon/08:60-09:00",
            "/08:00-09:00",
            "mon,/08:00-09:00",
        ] {
            assert!(parse_slot(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn known_and_unknown_zones() {
        assert!(is_time_zone("UTC"));
        assert!(is_time_zone("Europe/Paris"));
        assert!(is_time_zone("America/New_York"));
        assert!(!is_time_zone("Europe/Atlantis"));
        assert!(!is_time_zone(""));
        assert!(!is_time_zone(&"A".repeat(65)));
    }

    #[test]
    fn slots_are_checked() {
        use Weekday::Monday;
        assert!(is_valid_slot(&slot(&[Monday], (8, 0), (18, 0))));
        assert!(is_valid_slot(&slot(&[Monday], (0, 0), (24, 0))));
        assert!(is_valid_slot(&slot(&[Monday], (22, 0), (6, 0))));
        assert!(!is_valid_slot(&slot(&[], (8, 0), (18, 0))));
        assert!(!is_valid_slot(&slot(&[Monday], (8, 0), (8, 0))));
        assert!(!is_valid_slot(&slot(&[Monday], (24, 0), (6, 0))));
        assert!(!is_valid_slot(&slot(&[Monday], (8, 0), (24, 1))));
        assert!(!is_valid_slot(&slot(&[Monday], (8, 0), (0, 0))));
    }

    #[test]
    fn office_hours_in_paris() {
        let tz = time_zone("Europe/Paris").unwrap();
        let slots = [slot(&Weekday::WORKING_DAYS, (8, 0), (18, 0))];
        // Monday 7 December 2026, CET (+01).
        assert_eq!(
            open_until(&tz, &slots, ts("2026-12-07T06:59:59Z"), FAR),
            None
        );
        assert_eq!(
            open_until(&tz, &slots, ts("2026-12-07T07:00:00Z"), FAR),
            Some(ts("2026-12-07T17:00:00Z"))
        );
        assert_eq!(
            open_until(&tz, &slots, ts("2026-12-07T17:00:00Z"), FAR),
            None
        );
        // Saturday.
        assert_eq!(
            open_until(&tz, &slots, ts("2026-12-12T10:00:00Z"), FAR),
            None
        );
        // The horizon bounds the answer.
        assert_eq!(
            open_until(
                &tz,
                &slots,
                ts("2026-12-07T08:00:00Z"),
                ts("2026-12-07T09:00:00Z")
            ),
            Some(ts("2026-12-07T09:00:00Z"))
        );
    }

    #[test]
    fn a_range_across_midnight_ends_the_next_day() {
        let tz = time_zone("UTC").unwrap();
        let slots = [slot(&[Weekday::Friday], (22, 0), (6, 0))];
        // Friday 11 December 2026.
        assert_eq!(
            open_until(&tz, &slots, ts("2026-12-11T21:59:59Z"), FAR),
            None
        );
        assert_eq!(
            open_until(&tz, &slots, ts("2026-12-11T22:00:00Z"), FAR),
            Some(ts("2026-12-12T06:00:00Z"))
        );
        assert_eq!(
            open_until(&tz, &slots, ts("2026-12-12T05:59:59Z"), FAR),
            Some(ts("2026-12-12T06:00:00Z"))
        );
        assert_eq!(
            open_until(&tz, &slots, ts("2026-12-12T06:00:00Z"), FAR),
            None
        );
        // Saturday night is not Friday night.
        assert_eq!(
            open_until(&tz, &slots, ts("2026-12-12T23:00:00Z"), FAR),
            None
        );
    }

    #[test]
    fn slots_that_follow_each_other_make_one_window() {
        let tz = time_zone("UTC").unwrap();
        let slots = [
            slot(&[Weekday::Monday], (20, 0), (24, 0)),
            slot(&[Weekday::Tuesday], (0, 0), (2, 0)),
            slot(&[Weekday::Tuesday], (1, 0), (3, 30)),
        ];
        // Monday 7 December 2026.
        assert_eq!(
            open_until(&tz, &slots, ts("2026-12-07T21:00:00Z"), FAR),
            Some(ts("2026-12-08T03:30:00Z"))
        );
    }

    #[test]
    fn spring_forward_opens_at_the_jump() {
        // Paris, Sunday 29 March 2026: 02:00 CET becomes 03:00 CEST
        // (01:00Z).
        let tz = time_zone("Europe/Paris").unwrap();
        let starts_in_gap = [slot(&[Weekday::Sunday], (2, 30), (4, 0))];
        assert_eq!(
            open_until(&tz, &starts_in_gap, ts("2026-03-29T00:59:59Z"), FAR),
            None
        );
        assert_eq!(
            open_until(&tz, &starts_in_gap, ts("2026-03-29T01:00:00Z"), FAR),
            Some(ts("2026-03-29T02:00:00Z"))
        );
        // A slot inside the skipped hour never opens that day.
        let inside_gap = [slot(&[Weekday::Sunday], (2, 0), (2, 45))];
        for t in (ts("2026-03-28T23:00:00Z")..ts("2026-03-29T03:00:00Z")).step_by(300) {
            assert_eq!(open_until(&tz, &inside_gap, t, FAR), None, "{t}");
        }
        // It does the Sunday after.
        assert!(open_until(&tz, &inside_gap, ts("2026-04-05T00:10:00Z"), FAR).is_some());
        // A slot that ends in the gap closes at the jump.
        let ends_in_gap = [slot(&[Weekday::Sunday], (1, 0), (2, 30))];
        assert_eq!(
            open_until(&tz, &ends_in_gap, ts("2026-03-29T00:30:00Z"), FAR),
            Some(ts("2026-03-29T01:00:00Z"))
        );
    }

    #[test]
    fn the_repeated_hour_counts_once() {
        // Paris, Sunday 25 October 2026: 03:00 CEST becomes 02:00 CET
        // (01:00Z); 02:00 to 03:00 local happens twice.
        let tz = time_zone("Europe/Paris").unwrap();
        let ends_in_fold = [slot(&[Weekday::Sunday], (1, 0), (2, 30))];
        // 01:00 CEST = 23:00Z the day before; closes at the first 02:30
        // (00:30Z), and does not open again at the second one.
        assert_eq!(
            open_until(&tz, &ends_in_fold, ts("2026-10-24T23:00:00Z"), FAR),
            Some(ts("2026-10-25T00:30:00Z"))
        );
        for t in (ts("2026-10-25T00:30:00Z")..ts("2026-10-25T03:00:00Z")).step_by(60) {
            assert_eq!(open_until(&tz, &ends_in_fold, t, FAR), None, "{t}");
        }
        // A slot that starts in the fold opens at its first pass and lasts
        // one hour more in real time.
        let starts_in_fold = [slot(&[Weekday::Sunday], (2, 30), (4, 0))];
        assert_eq!(
            open_until(&tz, &starts_in_fold, ts("2026-10-25T00:30:00Z"), FAR),
            Some(ts("2026-10-25T03:00:00Z"))
        );
        assert_eq!(
            open_until(&tz, &starts_in_fold, ts("2026-10-25T00:29:59Z"), FAR),
            None
        );
    }

    #[test]
    fn lord_howe_moves_by_half_an_hour() {
        // Australia/Lord_Howe, Sunday 4 October 2026: 02:00 +10:30 becomes
        // 02:30 +11 (15:30Z the day before).
        let tz = time_zone("Australia/Lord_Howe").unwrap();
        let slots = [slot(&[Weekday::Sunday], (2, 10), (3, 0))];
        assert_eq!(
            open_until(&tz, &slots, ts("2026-10-03T15:30:00Z"), FAR),
            Some(ts("2026-10-03T16:00:00Z"))
        );
        assert_eq!(
            open_until(&tz, &slots, ts("2026-10-03T15:29:59Z"), FAR),
            None
        );
    }

    #[test]
    fn the_29th_of_february_is_a_day_like_any_other() {
        let tz = time_zone("Europe/Paris").unwrap();
        // 29 February 2028 is a Tuesday.
        let slots = [slot(&[Weekday::Tuesday], (23, 0), (1, 0))];
        assert_eq!(
            open_until(&tz, &slots, ts("2028-02-29T22:30:00Z"), FAR),
            Some(ts("2028-03-01T00:00:00Z"))
        );
        // 28 February 2027 is a Sunday, 1 March 2027 a Monday.
        assert_eq!(
            open_until(&tz, &slots, ts("2027-02-28T22:30:00Z"), FAR),
            None
        );
        assert_eq!(
            open_until(&tz, &slots, ts("2027-03-01T22:30:00Z"), FAR),
            None
        );
        assert!(open_until(&tz, &slots, ts("2027-03-02T22:30:00Z"), FAR).is_some());
    }

    #[test]
    fn out_of_range_instants_are_closed() {
        let tz = time_zone("UTC").unwrap();
        let slots = [slot(&Weekday::ALL, (0, 0), (24, 0))];
        assert_eq!(open_until(&tz, &slots, u64::MAX, u64::MAX), None);
        assert_eq!(open_until(&tz, &slots, 1 << 40, u64::MAX), None);
        assert!(open_until(&tz, &slots, 0, u64::MAX).is_some());
    }
}
