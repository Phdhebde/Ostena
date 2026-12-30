//! Messages of the review of the rights (`/api/v1/reviews`,
//! `/api/v1/admin/reviews`, `/api/v1/admin/suspended-rights`; ADR-0040,
//! section 10): the campaigns, the rights to confirm or withdraw, and the
//! rights suspended or unused for long.
//!
//! Strict JSON, as [`super::web`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::login::{is_username, is_uuid};
use super::portal::is_group;
use super::web::{MAX_BODY, WireError};

/// Fewest days to answer a campaign.
pub const MIN_CAMPAIGN_DAYS: u32 = 7;
/// Most days to answer a campaign.
pub const MAX_CAMPAIGN_DAYS: u32 = 90;
/// Most named reviewers of a campaign.
pub const MAX_REVIEWERS: usize = 20;
/// Most rights decided by one call, and listed by one page.
pub const MAX_RIGHTS: usize = 200;
/// Most campaigns in one list.
pub const MAX_LISTED_CAMPAIGNS: usize = 100;
/// Most suspended rights, and most unused ones, in one list.
pub const MAX_LISTED_SUSPENDED: usize = 500;
/// Largest list of campaigns or of rights.
pub const MAX_REVIEW_BODY: usize = 1024 * 1024;
/// Largest decision: [`MAX_RIGHTS`] references.
pub const MAX_DECISION_BODY: usize = 32 * 1024;

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8], max: usize) -> Result<T, WireError> {
    if body.len() > max {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

/// Browser → core: `POST /api/v1/admin/reviews`, a campaign to open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewReview {
    /// Only the rights on this group of accounts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_group: Option<String>,
    /// Only the rights of the members of this group of users. Neither:
    /// every right.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_group: Option<String>,
    /// Days to answer, [`MIN_CAMPAIGN_DAYS`] to [`MAX_CAMPAIGN_DAYS`].
    pub duration_days: u32,
    /// The users who decide; none: every holder of the role `policy`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviewers: Vec<String>,
    /// Keeps, at the deadline, the rights nobody answered about, instead of
    /// suspending them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_unanswered: bool,
    /// Goes on although the only reviewer reviews their own rights
    /// (`RVW-E005`, ADR-0052).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub despite_advice: bool,
}

impl NewReview {
    /// Checks the fields.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn check(&self) -> Result<(), WireError> {
        if self.account_group.is_some() && self.user_group.is_some() {
            return Err(WireError::Field(
                "user_group",
                "un groupe de comptes ou un groupe d'utilisateurs, pas les deux",
            ));
        }
        let groups = [
            ("account_group", &self.account_group),
            ("user_group", &self.user_group),
        ];
        for (field, group) in groups {
            if group.as_deref().is_some_and(|g| !is_group(g)) {
                return Err(WireError::Field(
                    field,
                    "[a-z0-9][a-z0-9._-], 1 à 63 octets",
                ));
            }
        }
        if !(MIN_CAMPAIGN_DAYS..=MAX_CAMPAIGN_DAYS).contains(&self.duration_days) {
            return Err(WireError::Field("duration_days", "7 à 90 jours"));
        }
        let distinct = |i: usize, r: &String| !self.reviewers[..i].contains(r);
        if self.reviewers.len() > MAX_REVIEWERS
            || !self
                .reviewers
                .iter()
                .enumerate()
                .all(|(i, r)| is_username(r) && distinct(i, r))
        {
            return Err(WireError::Field(
                "reviewers",
                "20 noms d'utilisateur au plus, une fois chacun",
            ));
        }
        Ok(())
    }

    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, MAX_BODY)?;
        r.check()?;
        Ok(r)
    }
}

/// Browser → core: `POST /api/v1/admin/reviews/{id}/extend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewExtension {
    /// Days added to the deadline, 1 to [`MAX_CAMPAIGN_DAYS`].
    pub days: u32,
}

impl ReviewExtension {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, MAX_BODY)?;
        if !(1..=MAX_CAMPAIGN_DAYS).contains(&r.days) {
            return Err(WireError::Field("days", "1 à 90 jours"));
        }
        Ok(r)
    }
}

/// One right of one person: the unit of the review.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightRef {
    /// The person (canonical UUID).
    pub user_id: String,
    /// The rule or the right (canonical UUID).
    pub right: String,
}

impl RightRef {
    fn check(&self) -> Result<(), WireError> {
        for (field, id) in [("user_id", &self.user_id), ("right", &self.right)] {
            if !is_uuid(id) {
                return Err(WireError::Field(field, "UUID canonique"));
            }
        }
        Ok(())
    }

    /// Parses and checks a request body
    /// (`POST /api/v1/admin/suspended-rights/restore`).
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, MAX_BODY)?;
        r.check()?;
        Ok(r)
    }
}

/// Browser → core: `POST /api/v1/reviews/{id}/confirm` and `…/withdraw`.
/// All of them are decided, or none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewDecision {
    /// The rights decided, 1 to [`MAX_RIGHTS`].
    pub rights: Vec<RightRef>,
}

impl ReviewDecision {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, MAX_DECISION_BODY)?;
        if !(1..=MAX_RIGHTS).contains(&r.rights.len()) {
            return Err(WireError::Field("rights", "1 à 200 droits"));
        }
        let mut seen = std::collections::HashSet::with_capacity(r.rights.len());
        for right in &r.rights {
            right.check()?;
            if !seen.insert(right) {
                return Err(WireError::Field("rights", "chaque droit une fois"));
            }
        }
        Ok(r)
    }
}

/// Where a campaign stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReviewState {
    /// The reviewers decide.
    Open,
    /// Past its deadline: the unanswered rights are being suspended.
    Expiring,
    /// Over.
    Closed,
    /// Stopped by an administrator: nothing unanswered was suspended.
    Cancelled,
}

impl ReviewState {
    /// The name stored and sent.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Expiring => "expiring",
            Self::Closed => "closed",
            Self::Cancelled => "cancelled",
        }
    }

    /// The state of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Open, Self::Expiring, Self::Closed, Self::Cancelled]
            .into_iter()
            .find(|s| s.as_str() == name)
    }
}

/// A campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewItem {
    /// The campaign (canonical UUID).
    pub id: String,
    /// The periodic campaign of the configuration that opened it.
    pub schedule: Option<String>,
    /// Its scope: a group of accounts.
    pub account_group: Option<String>,
    /// Its scope: a group of users.
    pub user_group: Option<String>,
    /// Where it stands.
    pub state: ReviewState,
    /// The instant whose accesses are reviewed, Unix seconds.
    pub opened_at: u64,
    /// Its deadline, Unix seconds: what is not confirmed then is suspended,
    /// unless `keep_unanswered`.
    pub deadline_at: u64,
    /// Whether the deadline was put off for want of answers.
    pub postponed: bool,
    /// The only reviewer also decides on their own rights (ADR-0052).
    /// Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub self_review: bool,
    /// At the deadline, the rights nobody answered about are kept. Absent
    /// when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keep_unanswered: bool,
    /// The end, Unix seconds.
    pub closed_at: Option<u64>,
    /// The named reviewers; empty: every holder of the role `policy`.
    pub reviewers: Vec<String>,
    /// Rights to confirm.
    pub rights: u64,
    /// Not decided yet.
    pub undecided: u64,
    /// Confirmed by a reviewer.
    pub confirmed: u64,
    /// Withdrawn by a reviewer.
    pub withdrawn: u64,
    /// Not confirmed at the deadline: suspended.
    pub expired: u64,
    /// Not answered at the deadline, and kept as chosen at the opening.
    pub kept: u64,
}

/// Core → browser: `GET /api/v1/reviews` (those the caller may decide) and
/// `GET /api/v1/admin/reviews` (all), the latest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewList {
    /// The campaigns, at most [`MAX_LISTED_CAMPAIGNS`].
    pub reviews: Vec<ReviewItem>,
}

/// A right, for whoever decides on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewedRight {
    /// The person (canonical UUID).
    pub user_id: String,
    /// Their name.
    pub user: String,
    /// Their display name.
    pub display_name: String,
    /// The rule or the right (canonical UUID).
    pub right: String,
    /// The group of users that gives it to them; `null`: given to them.
    pub user_group: Option<String>,
    /// The account, `account@resource`, or the group of accounts.
    pub target: String,
    /// Whether `target` is a group of accounts.
    pub target_group: bool,
    /// The protocols.
    pub protocols: Vec<String>,
    /// The functions granted.
    pub functions: Vec<String>,
    /// The access window, if any.
    pub schedule: Option<String>,
    /// The network of origin, if any (ADR-0064).
    pub network: Option<String>,
    /// The end of the right, Unix seconds.
    pub valid_until: u64,
    /// The day of its last use (its start, Unix seconds), if any is known.
    pub last_used_at: Option<u64>,
    /// Flagged: unused for long.
    pub dormant: bool,
}

/// Core → browser: `GET /api/v1/reviews/{id}/rights`, one page of the
/// rights still to decide, the caller's own left out unless the campaign is
/// `self_review`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewedRights {
    /// At most [`MAX_RIGHTS`], in a stable order.
    pub rights: Vec<ReviewedRight>,
    /// The `after` of the next page; `null`: this is the last one.
    pub next: Option<String>,
}

/// Why a right is suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SuspensionOrigin {
    /// Withdrawn by a reviewer.
    Review,
    /// Not confirmed at the deadline of a campaign.
    Expiry,
    /// Unused for long.
    Dormant,
}

impl SuspensionOrigin {
    /// The name stored and sent.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Expiry => "expiry",
            Self::Dormant => "dormant",
        }
    }

    /// The origin of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Review, Self::Expiry, Self::Dormant]
            .into_iter()
            .find(|o| o.as_str() == name)
    }
}

/// A suspended right.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuspendedRight {
    /// The right.
    pub right: ReviewedRight,
    /// Why.
    pub origin: SuspensionOrigin,
    /// The campaign, for the first two origins, as long as it is kept.
    pub review: Option<String>,
    /// When, Unix seconds.
    pub suspended_at: u64,
}

/// A right flagged as unused, still in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DormantRight {
    /// The right.
    pub right: ReviewedRight,
    /// When it was flagged, Unix seconds.
    pub flagged_at: u64,
    /// When it will be suspended at the earliest, if the core does that.
    pub suspended_from: Option<u64>,
}

/// Core → browser: `GET /api/v1/admin/suspended-rights`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuspendedRights {
    /// The latest first, at most [`MAX_LISTED_SUSPENDED`].
    pub suspended: Vec<SuspendedRight>,
    /// How many there are.
    pub suspended_total: u64,
    /// The rights flagged, the oldest first, at most
    /// [`MAX_LISTED_SUSPENDED`].
    pub dormant: Vec<DormantRight>,
    /// How many there are.
    pub dormant_total: u64,
}

/// A page cursor: `<user>.<right>`, two canonical UUIDs.
pub fn parse_cursor(s: &str) -> Option<(&str, &str)> {
    s.split_once('.')
        .filter(|(user, right)| is_uuid(user) && is_uuid(right))
}

/// The query of `GET /api/v1/reviews/{id}/rights`: nothing, or
/// `after=<cursor>` ([`parse_cursor`]), the user then the right.
///
/// # Errors
///
/// [`WireError::Field`].
pub fn page_query(query: Option<&str>) -> Result<Option<(&str, &str)>, WireError> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(None);
    };
    query
        .strip_prefix("after=")
        .and_then(parse_cursor)
        .map(Some)
        .ok_or(WireError::Field(
            "after",
            "position rendue par la page précédente",
        ))
}

/// Fuzzing entry point: whatever is accepted is written back the same.
///
/// # Panics
///
/// If a message accepted is not read back.
pub fn fuzz(data: &[u8]) {
    macro_rules! round_trip {
        ($($t:ty),+) => {$(
            if let Ok(r) = <$t>::parse(data) {
                let again = serde_json::to_vec(&r).ok();
                assert_eq!(again.and_then(|b| <$t>::parse(&b).ok()), Some(r));
            }
        )+};
    }
    round_trip!(NewReview, ReviewExtension, RightRef, ReviewDecision);
    if let Some((user, right)) = std::str::from_utf8(data).ok().and_then(parse_cursor) {
        assert_eq!(format!("{user}.{right}").as_bytes(), data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "11111111-1111-4111-8111-111111111111";
    const OTHER: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn a_campaign_is_bounded() {
        let ok = NewReview::parse(br#"{"duration_days":7}"#).unwrap();
        assert_eq!((ok.reviewers.len(), ok.account_group), (0, None));
        NewReview::parse(br#"{"user_group":"ops","duration_days":90,"reviewers":["ana"]}"#)
            .unwrap();
        assert!(!ok.keep_unanswered);
        assert!(
            NewReview::parse(br#"{"duration_days":7,"keep_unanswered":true}"#)
                .unwrap()
                .keep_unanswered
        );
        for body in [
            "{}",
            r#"{"duration_days":6}"#,
            r#"{"duration_days":91}"#,
            r#"{"duration_days":-7}"#,
            r#"{"duration_days":7,"account_group":"a","user_group":"b"}"#,
            r#"{"duration_days":7,"account_group":"A b"}"#,
            r#"{"duration_days":7,"reviewers":["ana","ana"]}"#,
            r#"{"duration_days":7,"reviewers":["a b"]}"#,
            r#"{"duration_days":7,"x":1}"#,
            r#"{"duration_days":7,"duration_days":8}"#,
        ] {
            assert!(NewReview::parse(body.as_bytes()).is_err(), "{body}");
        }
        let many: Vec<String> = (0..21).map(|i| format!("\"u{i}\"")).collect();
        let body = format!(r#"{{"duration_days":7,"reviewers":[{}]}}"#, many.join(","));
        assert!(NewReview::parse(body.as_bytes()).is_err());
    }

    #[test]
    fn a_decision_is_bounded() {
        let right = |user: &str, id: &str| format!(r#"{{"user_id":"{user}","right":"{id}"}}"#);
        let body = |rights: &[String]| format!(r#"{{"rights":[{}]}}"#, rights.join(","));
        let two = body(&[right(ID, OTHER), right(OTHER, ID)]);
        assert_eq!(
            ReviewDecision::parse(two.as_bytes()).unwrap().rights.len(),
            2
        );
        let full: Vec<String> = (0..201)
            .map(|i| right(&format!("11111111-1111-4111-8111-{i:012}"), ID))
            .collect();
        assert!(ReviewDecision::parse(body(&full[..200]).as_bytes()).is_ok());
        for bad in [
            body(&full),
            body(&[]),
            body(&[right(ID, OTHER), right(ID, OTHER)]),
            body(&[right("x", OTHER)]),
        ] {
            assert!(ReviewDecision::parse(bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn extension_and_cursor() {
        assert!(ReviewExtension::parse(br#"{"days":1}"#).is_ok());
        assert!(ReviewExtension::parse(br#"{"days":0}"#).is_err());
        assert!(ReviewExtension::parse(br#"{"days":91}"#).is_err());
        assert_eq!(parse_cursor(&format!("{ID}.{OTHER}")), Some((ID, OTHER)));
        assert_eq!(parse_cursor(ID), None);
        assert_eq!(parse_cursor(&format!("{ID}.")), None);
        assert_eq!(page_query(None), Ok(None));
        assert_eq!(page_query(Some("")), Ok(None));
        let query = format!("after={ID}.{OTHER}");
        assert_eq!(page_query(Some(&query)), Ok(Some((ID, OTHER))));
        for bad in ["after=", "x=1", &format!("{query}&x=1")] {
            assert!(page_query(Some(bad)).is_err(), "{bad}");
        }
    }
}
