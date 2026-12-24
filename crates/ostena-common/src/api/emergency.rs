//! Messages of the emergency accesses (`/api/v1`, ADR-0039, section 11): a
//! person opens at once an access that a rule covers, for a reason; someone
//! else with the role `policy` reviews it afterwards.
//!
//! Strict JSON, as [`super::approval`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::approval::is_reason;
use super::login::{is_account, is_resource, is_username, is_uuid};
use super::portal::Protocol;
use super::web::{MAX_BODY, WireError};
use crate::ticket::is_ticket;

/// Most accesses in one list.
pub const MAX_LISTED_EMERGENCIES: usize = 100;
/// Largest response of a list: [`MAX_LISTED_EMERGENCIES`] accesses with
/// their names and texts at their longest.
pub const MAX_EMERGENCIES_BODY: usize = 1024 * 1024;

const REASON_RULE: &str = "10 à 500 caractères, sans caractère de contrôle";
const TICKET_RULE: &str = "1 à 64 lettres, chiffres et « - _ . : / »";

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8], max: usize) -> Result<T, WireError> {
    if body.len() > max {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

fn check_target(resource: &str, account: &str) -> Result<(), WireError> {
    if !is_resource(resource) {
        return Err(WireError::Field(
            "resource",
            "[a-z0-9][a-z0-9.-], 1 à 63 octets",
        ));
    }
    if !is_account(account) {
        return Err(WireError::Field(
            "account",
            "1 à 256 octets, sans caractère de contrôle ni espace aux extrémités",
        ));
    }
    Ok(())
}

/// Browser → core: `POST /api/v1/emergency-accesses`. The length and the
/// functions are those of the rule: nothing else to choose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewEmergency {
    /// The resource.
    pub resource: String,
    /// The account on the resource.
    pub account: String,
    /// The protocol.
    pub protocol: Protocol,
    /// Why.
    pub reason: String,
    /// The number of the ticket, if there is one already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
}

impl NewEmergency {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, MAX_BODY)?;
        check_target(&r.resource, &r.account)?;
        if !is_reason(&r.reason) {
            return Err(WireError::Field("reason", REASON_RULE));
        }
        if r.ticket.as_deref().is_some_and(|t| !is_ticket(t)) {
            return Err(WireError::Field("ticket", TICKET_RULE));
        }
        Ok(r)
    }
}

/// What the ticket system answered at the opening: it never prevents an
/// emergency access, the reviewer sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketCheck {
    /// No ticket was given.
    None,
    /// A ticket, and no ticket system configured.
    Unchecked,
    /// The ticket system knows it for this access.
    Valid,
    /// The ticket system does not.
    Refused,
    /// The ticket system did not answer in time, or not as expected.
    Unavailable,
}

impl TicketCheck {
    /// Every value.
    pub const ALL: [Self; 5] = [
        Self::None,
        Self::Unchecked,
        Self::Valid,
        Self::Refused,
        Self::Unavailable,
    ];

    /// The name stored and sent.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Unchecked => "unchecked",
            Self::Valid => "valid",
            Self::Refused => "refused",
            Self::Unavailable => "unavailable",
        }
    }

    /// The value of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == name)
    }
}

/// What a review says of an emergency access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// It was needed, and used for what its reason says.
    Justified,
    /// It was not.
    NotJustified,
}

impl Verdict {
    /// The name stored and sent.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Justified => "justified",
            Self::NotJustified => "not_justified",
        }
    }

    /// The verdict of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Justified, Self::NotJustified]
            .into_iter()
            .find(|v| v.as_str() == name)
    }
}

/// Browser → core: `POST /api/v1/emergency-reviews/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyReview {
    /// Justified or not.
    pub verdict: Verdict,
    /// What was checked, always given.
    pub note: String,
}

impl EmergencyReview {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, MAX_BODY)?;
        if !is_reason(&r.note) {
            return Err(WireError::Field("note", REASON_RULE));
        }
        Ok(r)
    }
}

/// Where an emergency access stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmergencyState {
    /// It can be used until `until`.
    Active,
    /// Ended, its review to be made.
    ToReview,
    /// Reviewed.
    Reviewed,
}

/// The review of an emergency access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyReviewed {
    /// Who (user name).
    pub by: String,
    /// When, Unix seconds.
    pub at: u64,
    /// Justified or not.
    pub verdict: Verdict,
    /// What was checked.
    pub note: String,
}

/// One emergency access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyItem {
    /// The access (canonical UUID).
    pub id: String,
    /// Who opened it (user name).
    pub user: String,
    /// The resource.
    pub resource: String,
    /// The display name of the resource, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The account on the resource.
    pub account: String,
    /// The protocol.
    pub protocol: Protocol,
    /// Why.
    pub reason: String,
    /// The number of its ticket, if one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// What the ticket system said of it.
    pub ticket_check: TicketCheck,
    /// Where it stands.
    pub state: EmergencyState,
    /// When it was opened, Unix seconds.
    pub opened_at: u64,
    /// When it ends, or ended, Unix seconds.
    pub until: u64,
    /// Who ended it before its time (user name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_by: Option<String>,
    /// Sessions opened under it.
    pub sessions: u32,
    /// When its review is due, Unix seconds.
    pub review_due_at: u64,
    /// The review is late.
    pub overdue: bool,
    /// Its review, once made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<EmergencyReviewed>,
}

impl EmergencyItem {
    fn check(&self) -> Result<(), WireError> {
        if !is_uuid(&self.id) {
            return Err(WireError::Field("id", "UUID canonique attendu"));
        }
        if !is_username(&self.user)
            || self.ended_by.as_deref().is_some_and(|u| !is_username(u))
            || self.review.as_ref().is_some_and(|r| !is_username(&r.by))
        {
            return Err(WireError::Field("user", "nom d'utilisateur attendu"));
        }
        check_target(&self.resource, &self.account)?;
        if !is_reason(&self.reason) || self.review.as_ref().is_some_and(|r| !is_reason(&r.note)) {
            return Err(WireError::Field("reason", REASON_RULE));
        }
        if self.ticket.as_deref().is_some_and(|t| !is_ticket(t)) {
            return Err(WireError::Field("ticket", TICKET_RULE));
        }
        if (self.state == EmergencyState::Reviewed) != self.review.is_some()
            || (self.ticket.is_some() && self.ticket_check == TicketCheck::None)
            || (self.overdue && self.state != EmergencyState::ToReview)
            || self.until < self.opened_at
            || self.review_due_at <= self.opened_at
        {
            return Err(WireError::Field(
                "state",
                "revue, ticket et dates cohérents avec l'état",
            ));
        }
        Ok(())
    }
}

/// Core → browser: `GET /api/v1/emergency-accesses` (those of the user)
/// and `GET /api/v1/emergency-reviews` (those of the others, role
/// `policy`: to review first, then most recent first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyList {
    /// At most [`MAX_LISTED_EMERGENCIES`].
    pub accesses: Vec<EmergencyItem>,
}

impl EmergencyList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_bounded(body, MAX_EMERGENCIES_BODY)?;
        if list.accesses.len() > MAX_LISTED_EMERGENCIES {
            return Err(WireError::Field("accesses", "100 accès au plus"));
        }
        list.accesses.iter().try_for_each(EmergencyItem::check)?;
        Ok(list)
    }
}

/// What the parsers accept serialises and parses back to the same value
/// (fuzz target `web_messages`).
pub fn fuzz(data: &[u8]) {
    macro_rules! round_trip {
        ($parse:expr) => {
            if let Ok(r) = $parse(data) {
                let again = serde_json::to_vec(&r).ok();
                assert_eq!(again.and_then(|b| $parse(&b).ok()), Some(r));
            }
        };
    }
    round_trip!(NewEmergency::parse);
    round_trip!(EmergencyReview::parse);
    round_trip!(EmergencyList::parse);
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn item(state: EmergencyState) -> EmergencyItem {
        EmergencyItem {
            id: "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70".into(),
            user: "alice".into(),
            resource: "srv-lab01".into(),
            display_name: None,
            account: "root".into(),
            protocol: Protocol::Ssh,
            reason: "panne du stockage, service arrêté".into(),
            ticket: Some("INC0012345".into()),
            ticket_check: TicketCheck::Unavailable,
            state,
            opened_at: 1_800_000_000,
            until: 1_800_003_600,
            ended_by: None,
            sessions: 1,
            review_due_at: 1_800_262_800,
            overdue: false,
            review: (state == EmergencyState::Reviewed).then(|| EmergencyReviewed {
                by: "bob".into(),
                at: 1_800_010_000,
                verdict: Verdict::Justified,
                note: "enregistrement relu, panne confirmée".into(),
            }),
        }
    }

    #[test]
    fn openings_and_reviews_are_checked() {
        let ok =
            r#"{"resource":"srv","account":"root","protocol":"ssh","reason":"panne du stockage"}"#;
        assert_eq!(NewEmergency::parse(ok.as_bytes()).unwrap().ticket, None);
        for bad in [
            ok.replace("panne du stockage", "panne"),
            ok.replace("srv", "SRV"),
            ok.replace("\"root\"", "\" root\""),
            ok.replace("\"ssh\"", "\"telnet\""),
            ok.replace('}', ",\"ticket\":\"INC 1\"}"),
            // The person does not choose how long.
            ok.replace('}', ",\"duration_secs\":14400}"),
        ] {
            assert!(NewEmergency::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        let ok = r#"{"verdict":"not_justified","note":"aucune panne ce jour-là"}"#;
        assert_eq!(
            EmergencyReview::parse(ok.as_bytes()).unwrap().verdict,
            Verdict::NotJustified
        );
        for bad in [
            r#"{"verdict":"justified"}"#,
            r#"{"verdict":"justified","note":"ok"}"#,
            r#"{"verdict":"closed","note":"aucune panne ce jour-là"}"#,
        ] {
            assert!(EmergencyReview::parse(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn lists_are_coherent_with_their_states() {
        for state in [
            EmergencyState::Active,
            EmergencyState::ToReview,
            EmergencyState::Reviewed,
        ] {
            let list = EmergencyList {
                accesses: vec![item(state)],
            };
            let body = serde_json::to_vec(&list).unwrap();
            assert_eq!(EmergencyList::parse(&body).unwrap(), list);
        }
        for c in TicketCheck::ALL {
            assert_eq!(TicketCheck::parse(c.as_str()), Some(c));
        }
        for bad in [
            EmergencyItem {
                review: None,
                ..item(EmergencyState::Reviewed)
            },
            EmergencyItem {
                state: EmergencyState::Active,
                ..item(EmergencyState::Reviewed)
            },
            EmergencyItem {
                overdue: true,
                ..item(EmergencyState::Active)
            },
            EmergencyItem {
                ticket_check: TicketCheck::None,
                ..item(EmergencyState::Active)
            },
            EmergencyItem {
                until: 1,
                ..item(EmergencyState::Active)
            },
        ] {
            let body = serde_json::to_vec(&EmergencyList {
                accesses: vec![bad.clone()],
            })
            .unwrap();
            assert!(EmergencyList::parse(&body).is_err(), "{bad:?}");
        }
    }

    proptest! {
        #[test]
        fn parsers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            fuzz(&data);
        }

        #[test]
        fn openings_round_trip(reason in ".{0,520}", ticket in proptest::option::of("[ -~]{0,70}")) {
            let body = serde_json::to_vec(&NewEmergency {
                resource: "srv".into(),
                account: "root".into(),
                protocol: Protocol::Rdp,
                reason,
                ticket,
            }).unwrap();
            fuzz(&body);
        }
    }
}
