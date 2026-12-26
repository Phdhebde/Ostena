//! Messages of the journal (`/api/v1/audit/journal`; ADR-0055): what was
//! done on this core, by whom, on what, as its audit chain says it.
//!
//! Strict JSON, as [`super::web`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::web::{MAX_BODY, WireError};

/// Most entries of an answer.
pub const MAX_ENTRIES: usize = 50;
/// Longest text looked for, in characters.
pub const MAX_JOURNAL_QUERY: usize = 128;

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

    /// The topics of a change of the administration: what is shown when no
    /// topic is asked for.
    pub const CHANGES: [Self; 6] = [
        Self::People,
        Self::Rights,
        Self::Destinations,
        Self::Gateways,
        Self::Vault,
        Self::System,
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

/// `POST /api/v1/audit/journal`: a `POST`, so that what is looked for stays
/// out of the addresses and of the logs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRequest {
    /// Only this topic; absent, every change of the administration
    /// ([`JournalTopic::CHANGES`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<JournalTopic>,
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
        // PostgreSQL holds these as signed integers.
        for (name, value) in [("from", r.from), ("until", r.until), ("before", r.before)] {
            if value.is_some_and(|v| i64::try_from(v).is_err()) {
                return Err(WireError::Field(name, "hors limites"));
            }
        }
        Ok(r)
    }
}

/// How an operation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JournalOutcome {
    /// Done.
    Success,
    /// Refused.
    Refused,
    /// Not done: an error.
    Failure,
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
    /// The rest.
    pub fields: Vec<JournalField>,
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
        let parsed = JournalRequest::parse(br#"{"topic":"rights","query":" alice ","before":12}"#);
        assert_eq!(
            parsed.unwrap(),
            JournalRequest {
                topic: Some(JournalTopic::Rights),
                query: Some("alice".into()),
                before: Some(12),
                ..JournalRequest::default()
            }
        );
        // Nothing to look for is not a filter.
        let blank = JournalRequest::parse(br#"{"query":"  "}"#).unwrap();
        assert_eq!(blank, JournalRequest::default());
        let long = format!(r#"{{"query":"{}"}}"#, "é".repeat(MAX_JOURNAL_QUERY + 1));
        for refused in [
            r#"{"topic":"everything"}"#,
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
    fn a_topic_has_the_name_of_the_wire() {
        for topic in JournalTopic::ALL {
            let name = serde_json::to_string(&topic).unwrap();
            assert_eq!(name, format!("\"{}\"", topic.as_str()));
        }
    }
}
