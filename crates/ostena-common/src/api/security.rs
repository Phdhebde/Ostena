//! The security page of the portal (ADR-0060), for who may read the journal:
//! how things stand, and who had access to what at a past instant.
//!
//! The core gives numbers, never a verdict: what is worth a look is the page's
//! to say, and the reader's to judge. The numbers name nobody.

use serde::{Deserialize, Serialize};

use super::history::StateAt;
use super::listing::Part;
use super::login::is_uuid;
use super::web::{WireError, parse_json};

/// The sessions, emergencies and losses counted go back this far, days.
pub const LOOKED_BACK_DAYS: u32 = 30;
/// Most accesses in a [`PastAccess`]; `total` tells how many there were.
pub const MAX_PAST: usize = 500;

/// Core → browser: `GET /api/v1/security`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityState {
    /// When it was read, Unix seconds.
    pub at: u64,
    /// Who administers.
    pub administrators: AdministratorCounts,
    /// The people.
    pub people: PeopleCounts,
    /// The accesses in place.
    pub accesses: AccessCounts,
    /// Their reviews.
    pub reviews: ReviewCounts,
    /// The emergency accesses.
    pub emergencies: EmergencyCounts,
    /// The sessions that ended, and their recordings.
    pub sessions: SessionCounts,
    /// The passwords that the vault keeps.
    pub vault: VaultCounts,
    /// The journal.
    pub journal: JournalSeal,
}

/// The active people who administer something.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdministratorCounts {
    /// Those who may give administration rights: to themselves too.
    pub full: u64,
    /// All of them.
    pub total: u64,
}

/// The people who may log in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeopleCounts {
    /// Active ones.
    pub active: u64,
    /// Those of them who have not logged in for
    /// [`INACTIVE_DAYS`](super::people::INACTIVE_DAYS).
    pub inactive: u64,
}

/// The accesses in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessCounts {
    /// Those that allow.
    pub total: u64,
    /// Never used.
    pub unused: u64,
    /// To a very privileged account, without an approval each time.
    pub powerful: u64,
}

/// The reviews of the accesses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewCounts {
    /// Accesses that wait for an answer.
    pub waiting: u64,
    /// When the last review was finished, Unix seconds; absent: never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_closed_at: Option<u64>,
}

/// The emergency accesses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyCounts {
    /// Opened in the last [`LOOKED_BACK_DAYS`].
    pub opened: u64,
    /// Not reviewed yet, however old.
    pub waiting: u64,
}

/// The sessions that ended in the last [`LOOKED_BACK_DAYS`], but the direct
/// ones of the federation, which Ostena does not carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCounts {
    /// How many.
    pub ended: u64,
    /// With a whole recording, sealed.
    pub recorded: u64,
}

/// The passwords that the vault keeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultCounts {
    /// This core has a vault.
    pub configured: bool,
    /// The vault answered.
    pub answered: bool,
    /// Accounts it keeps.
    pub total: u64,
    /// Those that need someone.
    pub attention: u64,
}

/// What the core knows of the seal of its journal. Only `ostena-verify`, away
/// from the core, proves that it is whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalSeal {
    /// The last signature, Unix seconds; absent: none yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<u64>,
    /// The last time-stamp of an outside authority, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamped_at: Option<u64>,
    /// Records written for more than an hour and not signed.
    pub unsigned: u64,
    /// Breaks acknowledged and losses told in the last [`LOOKED_BACK_DAYS`].
    pub incidents: u64,
}

/// What a search is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PastSide {
    /// The people, the disabled ones included.
    #[default]
    People,
    /// The destinations, the disabled ones included.
    Places,
}

/// The query of `GET /api/v1/security/choices`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PastChoicesQuery {
    /// The page.
    pub part: Part,
    /// Which list.
    pub side: PastSide,
}

impl PastChoicesQuery {
    /// Reads `of` (`people` or `places`) and the page.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn parse(query: Option<&str>) -> Result<Self, WireError> {
        let (part, [of]) = Part::parse(query, ["of"])?;
        let side = match of.as_deref() {
            Some("people") => PastSide::People,
            Some("places") => PastSide::Places,
            _ => return Err(WireError::Field("of", "people ou places attendu")),
        };
        Ok(Self { part, side })
    }
}

/// A person or a destination to ask about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PastChoice {
    /// UUID.
    pub id: String,
    /// Login name, or name of the destination.
    pub name: String,
    /// Name to read.
    pub display_name: String,
    /// Disabled today.
    pub disabled: bool,
}

/// Core → browser: `GET /api/v1/security/choices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PastChoices {
    /// The page, by name to read.
    pub choices: Vec<PastChoice>,
    /// Others answer to the search.
    pub truncated: bool,
}

/// Browser → core: `POST /api/v1/security/access-at`. A question about one
/// person, one destination, or both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PastQuestion {
    /// The instant, Unix seconds.
    pub at: u64,
    /// The person (UUID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    /// The destination (UUID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<String>,
}

impl PastQuestion {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let question: Self = parse_json(body)?;
        if question.at > i64::MAX as u64 / 1000 {
            return Err(WireError::Field("at", "instant Unix en secondes"));
        }
        let ids = [&question.person, &question.place];
        if ids.iter().all(|id| id.is_none()) {
            return Err(WireError::Field(
                "person",
                "une personne ou une destination",
            ));
        }
        if ids.into_iter().flatten().any(|id| !is_uuid(id)) {
            return Err(WireError::Field("person", "UUID canonique attendu"));
        }
        Ok(question)
    }
}

/// One access that was open at the instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PastEntry {
    /// Login name of the person, today.
    pub person: String,
    /// Their name to read, today.
    pub person_name: String,
    /// Name of the destination.
    pub place: String,
    /// Its name to read, today.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place_name: Option<String>,
    /// The account.
    pub account: String,
    /// `ssh`, `rdp`, `vnc`, `web`: at least one.
    pub protocols: Vec<String>,
    /// The group of people it came from; absent: given to the person.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Its end as it was planned, Unix seconds; absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    /// When it was taken back since, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_back_at: Option<u64>,
    /// Who approved the request it came from.
    pub approvers: Vec<String>,
    /// It was an emergency access.
    pub emergency: bool,
}

/// Core → browser: the answer to a [`PastQuestion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PastAccess {
    /// Since when the core knows its history, Unix seconds.
    pub known_since: u64,
    /// `false`: the instant is before; the core does not know, and nothing
    /// below means anything.
    pub known: bool,
    /// An account was erased since, Unix seconds: people may be missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erased_since: Option<u64>,
    /// The person at the instant, if asked about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<StateAt>,
    /// The destination at the instant, if asked about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<StateAt>,
    /// The accesses open, at most [`MAX_PAST`].
    pub entries: Vec<PastEntry>,
    /// Others are not given.
    pub truncated: bool,
}

/// What the parsers accept serialises and parses back to the same value
/// (fuzz target `web_messages`).
///
/// # Panics
///
/// If a question accepted is not read back.
pub fn fuzz(data: &[u8]) {
    if let Ok(question) = PastQuestion::parse(data) {
        let again = serde_json::to_vec(&question).ok();
        assert_eq!(
            again.and_then(|b| PastQuestion::parse(&b).ok()),
            Some(question)
        );
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = PastChoicesQuery::parse(Some(text));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use proptest::prelude::*;

    use super::*;

    const ID: &str = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";

    #[test]
    fn a_question_is_about_someone_or_somewhere() {
        let parse = |s: String| PastQuestion::parse(s.as_bytes());
        assert!(parse(format!(r#"{{"at":1,"person":"{ID}"}}"#)).is_ok());
        assert!(parse(format!(r#"{{"at":1,"place":"{ID}"}}"#)).is_ok());
        assert!(parse(format!(r#"{{"at":1,"place":"{ID}","person":"{ID}"}}"#)).is_ok());
        for bad in [
            r#"{"at":1}"#.to_owned(),
            format!(r#"{{"person":"{ID}"}}"#),
            r#"{"at":1,"person":"alice"}"#.to_owned(),
            format!(r#"{{"at":1,"person":"{ID}","refused":true}}"#),
            format!(r#"{{"at":18446744073709551615,"person":"{ID}"}}"#),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_search_says_what_it_is_about() {
        let query = PastChoicesQuery::parse(Some("of=places&q=paie&limit=40")).unwrap();
        assert_eq!(query.side, PastSide::Places);
        assert_eq!(query.part.search.as_deref(), Some("paie"));
        for bad in [
            None,
            Some("q=paie"),
            Some("of=groups"),
            Some("of=people&id=1"),
        ] {
            assert!(PastChoicesQuery::parse(bad).is_err(), "{bad:?}");
        }
    }

    proptest! {
        #[test]
        fn nothing_panics(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            fuzz(&data);
        }
    }
}
