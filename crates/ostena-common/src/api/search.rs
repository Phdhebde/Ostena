//! Messages of the search in the history of the sessions (`/api/v1/search`,
//! ADR-0046).
//!
//! Strict JSON, as [`super::approval`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::portal::{AccessSessionItem, AccessSessionList, MAX_CATALOG_FILTER, checked_reason};
use super::web::{MAX_BODY, WireError};

/// Longest query, in characters.
pub const MAX_QUERY_CHARS: usize = 256;
/// Most results in [`SearchAnswer`].
pub const MAX_HITS: usize = 50;
/// Most lines of an excerpt, and most characters of a line.
pub const MAX_EXCERPT_LINES: usize = 3;
/// See [`MAX_EXCERPT_LINES`].
pub const MAX_EXCERPT_CHARS: usize = 300;
/// Largest response of [`SearchAnswer`].
pub const MAX_ANSWER_BODY: usize = 1024 * 1024;

/// Browser → core: `POST /api/v1/search`. A `POST`, so that what is searched
/// for stays out of the addresses and of the logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchRequest {
    /// The words, all to be found; between double quotes, a text as it is.
    pub query: String,
    /// The sessions of every user (role `audit`), not only one's own.
    #[serde(default)]
    pub everyone: bool,
    /// Why, for the audit chain: needed with `everyone`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Only the sessions whose resource, display name or `account@resource`
    /// contains it (case ignored), or whose user does, with `everyone`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Shown from this instant on, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<u64>,
    /// Shown before this instant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<u64>,
}

impl SearchRequest {
    /// Parses and checks a request body; the words are judged by the search
    /// itself.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let mut request: Self = parse_bounded(body, MAX_BODY)?;
        let plain = |s: &str, max| s.chars().count() <= max && !s.chars().any(char::is_control);
        if request.query.trim().is_empty() || !plain(&request.query, MAX_QUERY_CHARS) {
            return Err(WireError::Field(
                "query",
                "1 à 256 caractères, sans caractère de contrôle",
            ));
        }
        if let Some(reason) = &request.reason {
            request.reason = checked_reason(reason)?;
        }
        if let Some(filter) = &request.filter {
            if !plain(filter, MAX_CATALOG_FILTER) {
                return Err(WireError::Field(
                    "filter",
                    "64 caractères au plus, sans caractère de contrôle",
                ));
            }
            if filter.is_empty() {
                request.filter = None;
            }
        }
        // PostgreSQL holds these instants as signed integers.
        let far = |t: Option<u64>| t.is_some_and(|t| i64::try_from(t).is_err());
        if far(request.from) || far(request.until) {
            return Err(WireError::Field("from", "instant hors limites"));
        }
        Ok(request)
    }
}

/// Some lines that a session showed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchHit {
    /// The session, with its user when it is not one's own search.
    pub session: AccessSessionItem,
    /// When the line that matches was shown, Unix seconds.
    pub at: u64,
    /// The same from the start of the recording, in milliseconds: where the
    /// replay opens.
    pub offset_ms: u64,
    /// That line and its neighbours.
    pub lines: Vec<String>,
    /// Which of them matches, from 0.
    pub line: usize,
}

/// Core → browser: what was found, most recent first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchAnswer {
    /// At most [`MAX_HITS`].
    pub hits: Vec<SearchHit>,
    /// There may be more: narrow the search.
    pub more: bool,
    /// Finished recordings not indexed yet, which were not searched.
    pub pending: u64,
}

impl SearchAnswer {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let answer: Self = parse_bounded(body, MAX_ANSWER_BODY)?;
        if answer.hits.len() > MAX_HITS {
            return Err(WireError::Field("hits", "50 résultats au plus"));
        }
        for hit in &answer.hits {
            if hit.line >= hit.lines.len() || hit.lines.len() > MAX_EXCERPT_LINES {
                return Err(WireError::Field("lines", "1 à 3 lignes"));
            }
            let shown = |l: &String| {
                l.chars().count() <= MAX_EXCERPT_CHARS && !l.chars().any(char::is_control)
            };
            if !hit.lines.iter().all(shown) {
                return Err(WireError::Field(
                    "lines",
                    "300 caractères au plus, sans caractère de contrôle",
                ));
            }
        }
        AccessSessionList {
            sessions: answer.hits.iter().map(|h| h.session.clone()).collect(),
        }
        .check()?;
        Ok(answer)
    }
}

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8], max: usize) -> Result<T, WireError> {
    if body.len() > max {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

/// Fuzz entry point (`web_messages`): what is accepted must serialise and
/// parse back to the same value.
///
/// # Panics
///
/// When an accepted message does not round-trip: a finding.
pub fn fuzz(data: &[u8]) {
    if let Ok(r) = SearchRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| SearchRequest::parse(&b).ok()), Some(r));
    }
    if let Ok(r) = SearchAnswer::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| SearchAnswer::parse(&b).ok()), Some(r));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_strict() {
        let request = SearchRequest::parse(
            br#"{"query":"iptables -F","everyone":true,"reason":"  incident 4212  ","filter":""}"#,
        )
        .unwrap();
        assert_eq!(request.reason.as_deref(), Some("incident 4212"));
        assert_eq!(request.filter, None);
        assert!(!SearchRequest::parse(br#"{"query":"a"}"#).unwrap().everyone);
        for refused in [
            "{}".to_owned(),
            r#"{"query":"  "}"#.to_owned(),
            r#"{"query":"a\u001bb"}"#.to_owned(),
            r#"{"query":"a","reason":"court"}"#.to_owned(),
            r#"{"query":"a","other":1}"#.to_owned(),
            r#"{"query":"a","from":-1}"#.to_owned(),
            r#"{"query":"a","until":18446744073709551615}"#.to_owned(),
            format!(r#"{{"query":"{}"}}"#, "a".repeat(257)),
            format!(r#"{{"query":"a","filter":"{}"}}"#, "a".repeat(65)),
        ] {
            assert!(
                SearchRequest::parse(refused.as_bytes()).is_err(),
                "{refused}"
            );
        }
    }
}
