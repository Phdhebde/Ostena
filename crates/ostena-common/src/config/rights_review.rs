//! `[core.rights_review]`: the review of the rights (ADR-0040, section 10).
//! Bounds: `CFG-V012`.

use serde::Deserialize;

use super::core::CoreConfig;
use super::validation::{Code, Violation};
use crate::api::login::is_username;
use crate::api::portal::is_group;
use crate::api::review::{MAX_CAMPAIGN_DAYS, MAX_REVIEWERS, MIN_CAMPAIGN_DAYS};

/// Most periodic campaigns.
pub const MAX_PERIODIC_CAMPAIGNS: usize = 10;

/// `[core.rights_review]`: absent, the values below.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreRightsReviewConfig {
    /// A right is flagged once unused for this long, 7 to 365 days.
    #[serde(default = "default_dormant_after_days")]
    pub dormant_after_days: u32,
    /// A flagged right is suspended after this many more days, 7 to 365.
    /// Absent: never.
    #[serde(default)]
    pub suspend_after_days: Option<u32>,
    /// By how much a deadline is put off, once, when too few rights were
    /// answered, 1 to 30 days.
    #[serde(default = "default_grace_days")]
    pub grace_days: u32,
    /// The share of unanswered rights beyond which it is, 0 to 100 %.
    #[serde(default = "default_postpone_percent")]
    pub postpone_percent: u32,
    /// The campaigns the core opens by itself.
    #[serde(default)]
    pub campaign: Vec<PeriodicCampaignConfig>,
}

/// `[[core.rights_review.campaign]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeriodicCampaignConfig {
    /// Its name: `[a-z0-9][a-z0-9-]{0,31}`.
    pub name: String,
    /// The day it first opens, `YYYY-MM-DD` (UTC).
    pub first: String,
    /// Days between two openings, 30 to 366.
    pub every_days: u32,
    /// Days to answer, 7 to 90, fewer than `every_days`.
    pub duration_days: u32,
    /// Only the rights on this group of accounts.
    #[serde(default)]
    pub account_group: Option<String>,
    /// Only the rights of the members of this group of users.
    #[serde(default)]
    pub user_group: Option<String>,
    /// The users who decide; none: every holder of the role `policy`.
    #[serde(default)]
    pub reviewers: Vec<String>,
}

const fn default_dormant_after_days() -> u32 {
    90
}

const fn default_grace_days() -> u32 {
    7
}

const fn default_postpone_percent() -> u32 {
    20
}

impl Default for CoreRightsReviewConfig {
    fn default() -> Self {
        Self {
            dormant_after_days: default_dormant_after_days(),
            suspend_after_days: None,
            grace_days: default_grace_days(),
            postpone_percent: default_postpone_percent(),
            campaign: Vec::new(),
        }
    }
}

impl PeriodicCampaignConfig {
    /// `first`, in days since 1970-01-01; `None` if it is not a date from
    /// 1970 to 9999.
    pub fn first_day(&self) -> Option<u64> {
        parse_day(&self.first)
    }
}

/// `YYYY-MM-DD` in days since 1970-01-01, from 1970 to 9999.
pub fn parse_day(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let number = |range: std::ops::Range<usize>| {
        b[range].iter().try_fold(0u64, |n, c| {
            c.is_ascii_digit().then(|| n * 10 + u64::from(c - b'0'))
        })
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    let lengths = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let index = usize::try_from(month.checked_sub(1)?).ok()?;
    if year < 1970 || day == 0 || day > *lengths.get(index)? {
        return None;
    }
    // The leap days before 1 January of `year`.
    let leaps = |y: u64| y / 4 - y / 100 + y / 400;
    Some(
        (year - 1970) * 365 + leaps(year - 1) - leaps(1969)
            + lengths[..index].iter().sum::<u64>()
            + day
            - 1,
    )
}

fn is_name(s: &str) -> bool {
    s.len() <= 32
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Bounds of `[core.rights_review]` (`CFG-V012`).
pub(crate) fn consistency(core: &CoreConfig, out: &mut Vec<Violation>) {
    let review = &core.rights_review;
    let mut refuse = |message: String| out.push(Violation::new(Code::CoreBounds, message));
    for (field, value, min, max) in [
        ("dormant_after_days", review.dormant_after_days, 7, 365),
        (
            "suspend_after_days",
            review.suspend_after_days.unwrap_or(7),
            7,
            365,
        ),
        ("grace_days", review.grace_days, 1, 30),
        ("postpone_percent", review.postpone_percent, 0, 100),
    ] {
        if !(min..=max).contains(&value) {
            refuse(format!(
                "core.rights_review.{field} = {value} : attendu de {min} à {max}."
            ));
        }
    }
    if review.campaign.len() > MAX_PERIODIC_CAMPAIGNS {
        refuse(format!(
            "core.rights_review.campaign : {} campagnes, {MAX_PERIODIC_CAMPAIGNS} au plus.",
            review.campaign.len()
        ));
    }
    for (i, c) in review.campaign.iter().enumerate() {
        let name = c.name.escape_debug();
        if !is_name(&c.name) || review.campaign[..i].iter().any(|o| o.name == c.name) {
            refuse(format!(
                "core.rights_review.campaign : « {name} » : nom [a-z0-9][a-z0-9-]{{0,31}}, \
                 unique, attendu."
            ));
        }
        if c.first_day().is_none() {
            refuse(format!(
                "core.rights_review.campaign « {name} » : first = « {} » : date AAAA-MM-JJ \
                 attendue.",
                c.first.escape_debug()
            ));
        }
        if !(30..=366).contains(&c.every_days) {
            refuse(format!(
                "core.rights_review.campaign « {name} » : every_days = {} : attendu de 30 à 366.",
                c.every_days
            ));
        }
        if !(MIN_CAMPAIGN_DAYS..=MAX_CAMPAIGN_DAYS).contains(&c.duration_days)
            || c.duration_days >= c.every_days
        {
            refuse(format!(
                "core.rights_review.campaign « {name} » : duration_days = {} : attendu de \
                 {MIN_CAMPAIGN_DAYS} à {MAX_CAMPAIGN_DAYS}, et moins que every_days.",
                c.duration_days
            ));
        }
        let groups = [&c.account_group, &c.user_group];
        if groups.iter().all(|g| g.is_some()) || groups.into_iter().flatten().any(|g| !is_group(g))
        {
            refuse(format!(
                "core.rights_review.campaign « {name} » : account_group ou user_group, pas les \
                 deux, un nom de groupe."
            ));
        }
        if c.reviewers.len() > MAX_REVIEWERS || !c.reviewers.iter().all(|r| is_username(r)) {
            refuse(format!(
                "core.rights_review.campaign « {name} » : reviewers : {MAX_REVIEWERS} noms \
                 d'utilisateur au plus."
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_since_1970() {
        for (text, day) in [
            ("1970-01-01", 0),
            ("1970-12-31", 364),
            ("1972-02-29", 789),
            ("2000-02-29", 11_016),
            ("2000-03-01", 11_017),
            ("2026-12-24", 20_811),
            ("2100-03-01", 47_541),
        ] {
            assert_eq!(parse_day(text), Some(day), "{text}");
        }
        for text in [
            "1969-12-31",
            "2027-02-29",
            "2100-02-29",
            "2027-13-01",
            "2027-00-01",
            "2027-04-31",
            "2027-04-00",
            "2027-4-01",
            "2027/04/01",
            "+027-04-01",
            "",
        ] {
            assert_eq!(parse_day(text), None, "{text}");
        }
    }

    /// Every day follows the one before, over four centuries.
    #[test]
    fn every_day_follows_the_one_before() {
        let mut expected = 0;
        for year in 1970..2371 {
            for month in 1..=12 {
                for day in 1..=31 {
                    if let Some(n) = parse_day(&format!("{year:04}-{month:02}-{day:02}")) {
                        assert_eq!(n, expected);
                        expected += 1;
                    }
                }
            }
        }
        assert_eq!(expected, 401 * 365 + 97);
    }
}
