//! Messages of the journal (`/api/v1/audit/journal`; ADR-0055): what was
//! done on this core, by whom, on what, as its audit chain says it.
//!
//! Strict JSON, as [`super::web`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::web::{MAX_BODY, WireError};

/// Most entries of an answer.
pub const MAX_ENTRIES: usize = 100;
/// Longest text looked for, in characters.
pub const MAX_JOURNAL_QUERY: usize = 128;
/// Most filters of a request.
pub const MAX_FILTERS: usize = 16;
/// Longest value of a filter, in characters.
pub const MAX_FILTER_VALUE: usize = 256;
/// Most values of a facet in an answer.
pub const MAX_FACET_VALUES: usize = 12;

/// What an event is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalTopic {
    /// The people, their groups, their roles and their directories.
    People,
    /// Who may open what: rights, requests, reviews, emergencies.
    Rights,
    /// The destinations and their accounts.
    Destinations,
    /// The gateways.
    Gateways,
    /// The vault and the passwords shown.
    Vault,
    /// The core itself: its keys, its settings, its retention.
    System,
    /// Who signed in, or could not.
    Logins,
    /// The sessions opened, refused, ended.
    Sessions,
    /// Who read what others did.
    Reads,
}

impl JournalTopic {
    /// Every topic.
    pub const ALL: [Self; 9] = [
        Self::People,
        Self::Rights,
        Self::Destinations,
        Self::Gateways,
        Self::Vault,
        Self::System,
        Self::Logins,
        Self::Sessions,
        Self::Reads,
    ];

    /// The name on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::People => "people",
            Self::Rights => "rights",
            Self::Destinations => "destinations",
            Self::Gateways => "gateways",
            Self::Vault => "vault",
            Self::System => "system",
            Self::Logins => "logins",
            Self::Sessions => "sessions",
            Self::Reads => "reads",
        }
    }
}

/// What the journal is filtered and counted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalFacet {
    /// What the event is about ([`JournalTopic`]).
    Topic,
    /// The event, `login.refused`.
    Event,
    /// How it ended ([`JournalOutcome`]).
    Outcome,
    /// Who did it: their identifier, or their name without one.
    Actor,
    /// The destination it names.
    Target,
    /// The address it came from, without its port.
    Source,
}

impl JournalFacet {
    /// Every facet.
    pub const ALL: [Self; 6] = [
        Self::Topic,
        Self::Event,
        Self::Outcome,
        Self::Actor,
        Self::Target,
        Self::Source,
    ];

    /// The name on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Topic => "topic",
            Self::Event => "event",
            Self::Outcome => "outcome",
            Self::Actor => "actor",
            Self::Target => "target",
            Self::Source => "source",
        }
    }
}

/// One filter. Those kept on the same facet add up, facets narrow each
/// other, and what is excluded always is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalFilter {
    /// On what.
    pub on: JournalFacet,
    /// The exact value, as an entry or a facet gives it.
    pub value: String,
    /// Excludes the value instead of keeping it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub not: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // The signature of serde.
const fn is_false(b: &bool) -> bool {
    !*b
}

/// `POST /api/v1/audit/journal`: a `POST`, so that what is looked for stays
/// out of the addresses and of the logs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRequest {
    /// Only what passes these filters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<JournalFilter>,
    /// Only what names this text, case ignored: a person, a destination, a
    /// group, a reason, a code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    /// From this instant on, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<u64>,
    /// Before this instant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
    /// Only the records before this one: [`JournalAnswer::next`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<u64>,
    /// Only the records after this one: [`JournalAnswer::tip`], to follow
    /// what happens. The readings of the journal are never among them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<u64>,
    /// Also what the core and the gateways do by themselves again and again,
    /// and the readings of the journal.
    #[serde(default, skip_serializing_if = "is_false")]
    pub background: bool,
    /// Counts too ([`JournalAnswer::summary`]).
    #[serde(default, skip_serializing_if = "is_false")]
    pub summary: bool,
}

impl JournalRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        if body.len() > MAX_BODY {
            return Err(WireError::TooLarge);
        }
        let mut r: Self =
            serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))?;
        if let Some(query) = r.query.take() {
            let query = query.trim();
            if query.chars().count() > MAX_JOURNAL_QUERY || query.chars().any(char::is_control) {
                return Err(WireError::Field(
                    "query",
                    "128 caractères au plus, sans caractère de contrôle",
                ));
            }
            r.query = (!query.is_empty()).then(|| query.to_owned());
        }
        let bad = |f: &JournalFilter| {
            f.value.is_empty()
                || f.value.chars().count() > MAX_FILTER_VALUE
                || f.value.chars().any(char::is_control)
        };
        if r.filters.len() > MAX_FILTERS || r.filters.iter().any(bad) {
            return Err(WireError::Field(
                "filters",
                "16 filtres au plus, de 1 à 256 caractères sans caractère de contrôle",
            ));
        }
        // PostgreSQL holds these as signed integers.
        for (name, value) in [
            ("from", r.from),
            ("until", r.until),
            ("before", r.before),
            ("after", r.after),
        ] {
            if value.is_some_and(|v| i64::try_from(v).is_err()) {
                return Err(WireError::Field(name, "hors limites"));
            }
        }
        Ok(r)
    }
}

/// How an operation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JournalOutcome {
    /// Done.
    Success,
    /// Refused.
    Refused,
    /// Not done: an error.
    Failure,
}

impl JournalOutcome {
    /// The name on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Refused => "refused",
            Self::Failure => "failure",
        }
    }
}

/// What kind of actor did it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JournalActorKind {
    /// The core itself.
    Core,
    /// An administrator, from the portal or from the command line.
    Admin,
    /// A gateway.
    Agent,
    /// Someone not signed in, by their address.
    Peer,
    /// A user, for themselves.
    User,
}

/// Who did it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalActor {
    /// Their kind.
    pub kind: JournalActorKind,
    /// Their name now, or their address; absent if it was erased.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Their identifier: a person of the portal, a gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// One thing a record says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalField {
    /// Its name in the chain (ADR-0012).
    pub name: String,
    /// Its value, or the name now of what an identifier designates; absent
    /// if it named someone whose name was erased.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The identifier, when `value` is a name found from it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// One record of the chain, to read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEntry {
    /// Its place in the chain.
    pub seq: u64,
    /// When, Unix seconds.
    pub at: u64,
    /// The event, `user.created`.
    pub event: String,
    /// What it is about.
    pub topic: JournalTopic,
    /// How it ended.
    pub outcome: JournalOutcome,
    /// Who did it.
    pub actor: JournalActor,
    /// The destination it names, if it names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// The address it came from, without its port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The rest.
    pub fields: Vec<JournalField>,
}

/// The entries of a while, for the chart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalBucket {
    /// Its start, Unix seconds.
    pub at: u64,
    /// Entries that succeeded.
    pub success: u32,
    /// Entries refused.
    pub refused: u32,
    /// Entries that failed.
    pub failure: u32,
}

/// A value of a facet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalCount {
    /// What to filter by.
    pub value: String,
    /// Its name, when `value` is an identifier that has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Entries.
    pub count: u32,
}

/// A facet, counted under the filters of the others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalCounts {
    /// The facet.
    pub on: JournalFacet,
    /// The most frequent values first, at most [`MAX_FACET_VALUES`].
    pub values: Vec<JournalCount>,
    /// How many other values there are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub others: Option<u32>,
}

/// The counts of what a request describes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalSummary {
    /// Entries.
    pub total: u32,
    /// Whether the whole period was counted; if not, only from
    /// [`JournalAnswer::reached`] on.
    pub complete: bool,
    /// Start of the first bucket, Unix seconds.
    pub start: u64,
    /// End of the period counted.
    pub end: u64,
    /// Length of a bucket, in seconds.
    pub width: u64,
    /// The buckets that hold something, in order.
    pub buckets: Vec<JournalBucket>,
    /// One per facet.
    pub facets: Vec<JournalCounts>,
}

/// Core → browser: the records, the last first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalAnswer {
    /// At most [`MAX_ENTRIES`]; perhaps none while `next` is there, when a
    /// text is looked for far back.
    pub entries: Vec<JournalEntry>,
    /// Where to go on ([`JournalRequest::before`]); absent at the end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<u64>,
    /// How far back this answer looked, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reached: Option<u64>,
    /// The last record of the chain when this answer was made, to follow
    /// from there ([`JournalRequest::after`]).
    pub tip: u64,
    /// The counts, when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<JournalSummary>,
}

/// Exercises the parser of the browser with arbitrary bytes (fuzz target
/// `web_messages`): what is accepted encodes back to the same value.
///
/// # Panics
///
/// If a message accepted is not read back.
pub fn fuzz(data: &[u8]) {
    if let Ok(m) = JournalRequest::parse(data) {
        let again = serde_json::to_vec(&m).ok();
        // Written again, it may be longer than what is accepted.
        if again.as_ref().is_some_and(|b| b.len() <= MAX_BODY) {
            assert_eq!(again.and_then(|b| JournalRequest::parse(&b).ok()), Some(m));
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            fuzz(&data);
        }
    }

    #[test]
    fn a_request_is_checked() {
        let parsed = JournalRequest::parse(
            br#"{"filters":[{"on":"topic","value":"rights"}],"query":" alice ","before":12}"#,
        );
        assert_eq!(
            parsed.unwrap(),
            JournalRequest {
                filters: vec![JournalFilter {
                    on: JournalFacet::Topic,
                    value: "rights".into(),
                    not: false,
                }],
                query: Some("alice".into()),
                before: Some(12),
                ..JournalRequest::default()
            }
        );
        // Nothing to look for is not a filter.
        let blank = JournalRequest::parse(br#"{"query":"  "}"#).unwrap();
        assert_eq!(blank, JournalRequest::default());
        let long = format!(r#"{{"query":"{}"}}"#, "é".repeat(MAX_JOURNAL_QUERY + 1));
        let many = r#"{"on":"event","value":"a"},"#.repeat(MAX_FILTERS + 1);
        let many = format!(r#"{{"filters":[{}]}}"#, many.trim_end_matches(','));
        for refused in [
            r#"{"topic":"rights"}"#,
            r#"{"filters":[{"on":"everything","value":"a"}]}"#,
            r#"{"filters":[{"on":"actor","value":""}]}"#,
            r#"{"filters":[{"on":"actor","value":"a\n"}]}"#,
            &many,
            r#"{"query":"a\u0000"}"#,
            r#"{"before":18446744073709551615}"#,
            r#"{"page":2}"#,
            &long,
        ] {
            assert!(
                JournalRequest::parse(refused.as_bytes()).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn names_are_those_of_the_wire() {
        for topic in JournalTopic::ALL {
            let name = serde_json::to_string(&topic).unwrap();
            assert_eq!(name, format!("\"{}\"", topic.as_str()));
        }
        for facet in JournalFacet::ALL {
            let name = serde_json::to_string(&facet).unwrap();
            assert_eq!(name, format!("\"{}\"", facet.as_str()));
        }
    }
}
