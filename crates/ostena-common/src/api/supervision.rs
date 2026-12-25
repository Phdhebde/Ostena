//! Messages of the supervision of the live sessions (`/api/v1/supervision`,
//! ADR-0045): the role `supervisor` sees the sessions in progress of every
//! user, writes to their user and cuts them.
//!
//! Strict JSON, as [`super::approval`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::login::{is_account, is_resource, is_username, is_uuid};
use super::portal::{Protocol, SessionChannel, is_display_name};
use super::web::{MAX_BODY, WireError};
use crate::config::notice::is_disguising;

/// Most sessions in [`LiveSessionList`].
pub const MAX_LIVE_SESSIONS: usize = 500;
/// Largest response of [`LiveSessionList`].
pub const MAX_LIVE_SESSIONS_BODY: usize = 1024 * 1024;
/// Longest message to a user, or reason of a cut, in characters.
pub const MAX_TEXT_CHARS: usize = 200;
/// Longest message to a user, or reason of a cut, in bytes: a field of the
/// audit chain holds it whole.
pub const MAX_TEXT_BYTES: usize = 256;

const TEXT_RULE: &str = "1 à 200 caractères (256 octets au plus), sur une ligne, sans caractère de contrôle ou invisible";

/// Whether `text` can be shown to the user of a session, in a terminal
/// included: one line of 1 to [`MAX_TEXT_CHARS`] characters and at most
/// [`MAX_TEXT_BYTES`] bytes, not blank, no control character (a terminal
/// would run an escape sequence) nor any bidirectional or invisible mark.
pub fn is_message(text: &str) -> bool {
    text.len() <= MAX_TEXT_BYTES
        && text.chars().count() <= MAX_TEXT_CHARS
        && !text.trim().is_empty()
        && !text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || is_disguising(c))
}

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8], max: usize) -> Result<T, WireError> {
    if body.len() > max {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

/// Browser → core: `POST /api/v1/supervision/sessions/{id}/cut` and
/// `POST /api/v1/supervision/sessions/{id}/watch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasonRequest {
    /// Why, for the audit chain ([`is_message`]); not shown to the user.
    pub reason: String,
}

impl ReasonRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_bounded(body, MAX_BODY)?;
        if !is_message(&request.reason) {
            return Err(WireError::Field("reason", TEXT_RULE));
        }
        Ok(request)
    }
}

/// Core → browser: the cut is written, whether its agent is connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CutAnswer {
    /// The order is on its way to the agent; `false`: the agent is not
    /// connected, the order goes when it is.
    pub delivered: bool,
}

impl CutAnswer {
    /// Parses a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        parse_bounded(body, MAX_BODY)
    }
}

/// Browser → core: `POST /api/v1/supervision/sessions/{id}/message`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageRequest {
    /// The text shown to the user ([`is_message`]).
    pub text: String,
}

impl MessageRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_bounded(body, MAX_BODY)?;
        if !is_message(&request.text) {
            return Err(WireError::Field("text", TEXT_RULE));
        }
        Ok(request)
    }
}

/// Whether a session of `protocol` opened through `channel` can show a
/// message to its user: the native RDP and VNC clients and the web
/// applications have nowhere to show it, but for those of the isolated
/// browser (`isolated`), displayed by the page.
pub const fn shows_messages(protocol: Protocol, channel: SessionChannel, isolated: bool) -> bool {
    match protocol {
        Protocol::Ssh => true,
        Protocol::Rdp | Protocol::Vnc => matches!(channel, SessionChannel::Web),
        Protocol::Web => isolated,
    }
}

/// One session in progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(clippy::struct_excessive_bools, reason = "flags of the JSON document")]
pub struct LiveSession {
    /// The session (canonical UUID).
    pub id: String,
    /// Its user.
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
    /// Native client or portal.
    pub channel: SessionChannel,
    /// Opening, Unix seconds.
    pub opened_at: u64,
    /// When it ends at the latest, Unix seconds, if the core knows it.
    pub ends_at: Option<u64>,
    /// Opened under an emergency access, without approver (ADR-0039).
    /// Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub emergency: bool,
    /// Web in an isolated browser: it can be watched. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub isolated: bool,
    /// Whether its user can be shown a message ([`shows_messages`]).
    pub messages: bool,
    /// Already cut by a supervisor, its end not reported yet.
    pub cut: bool,
    /// Its user can do nothing without a supervisor who watches (section
    /// 7). Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supervised: bool,
    /// Supervised, and nobody watches now. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub waiting: bool,
}

/// Core → browser: `GET /api/v1/supervision/sessions`, the sessions in
/// progress of every user: those that wait for a supervisor, the others that
/// need one, then the rest, most recent first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveSessionList {
    /// At most [`MAX_LIVE_SESSIONS`].
    pub sessions: Vec<LiveSession>,
    /// There are more: narrow the filter.
    pub truncated: bool,
}

impl LiveSessionList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_bounded(body, MAX_LIVE_SESSIONS_BODY)?;
        if list.sessions.len() > MAX_LIVE_SESSIONS {
            return Err(WireError::Field("sessions", "500 sessions au plus"));
        }
        for s in &list.sessions {
            if !is_uuid(&s.id) {
                return Err(WireError::Field("id", "UUID canonique attendu"));
            }
            if !is_username(&s.user) {
                return Err(WireError::Field("user", "identifiant invalide"));
            }
            if !is_resource(&s.resource) || !is_account(&s.account) {
                return Err(WireError::Field("resource", "ressource ou compte invalide"));
            }
            if s.display_name
                .as_deref()
                .is_some_and(|n| !is_display_name(n))
            {
                return Err(WireError::Field("display_name", "nom affiché invalide"));
            }
        }
        Ok(list)
    }
}

/// Fuzz entry point (`web_messages`): what is accepted must serialise and
/// parse back to the same value.
///
/// # Panics
///
/// When an accepted message does not round-trip: a finding.
pub fn fuzz(data: &[u8]) {
    if let Ok(r) = ReasonRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| ReasonRequest::parse(&b).ok()), Some(r));
    }
    if let Ok(r) = MessageRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| MessageRequest::parse(&b).ok()), Some(r));
    }
    if let Ok(r) = LiveSessionList::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| LiveSessionList::parse(&b).ok()), Some(r));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_one_visible_line_that_the_audit_chain_holds_whole() {
        assert!(is_message("Merci d'enregistrer : coupure à 18 h."));
        assert!(is_message(&"a".repeat(MAX_TEXT_CHARS)));
        assert!(is_message(&"é".repeat(MAX_TEXT_BYTES / 2)));
        for refused in [
            String::new(),
            "   ".into(),
            "a\nb".into(),
            "a\u{1b}[2Jb".into(),
            "a\u{9b}2Jb".into(),
            "a\u{202E}b".into(),
            "a\u{200B}b".into(),
            "a\u{2028}b".into(),
            "a".repeat(MAX_TEXT_CHARS + 1),
            "é".repeat(MAX_TEXT_BYTES / 2 + 1),
        ] {
            assert!(!is_message(&refused), "{refused:?}");
        }
    }

    #[test]
    fn requests_are_strict() {
        assert!(ReasonRequest::parse(br#"{"reason":"commande inattendue"}"#).is_ok());
        assert!(ReasonRequest::parse(br#"{"reason":""}"#).is_err());
        assert!(ReasonRequest::parse(br#"{"reason":"a","force":true}"#).is_err());
        assert!(ReasonRequest::parse(b"{}").is_err());
        assert!(MessageRequest::parse(br#"{"text":"bonjour"}"#).is_ok());
        assert!(MessageRequest::parse(br#"{"text":"a\nb"}"#).is_err());
        assert!(MessageRequest::parse(&vec![b' '; MAX_BODY + 1]).is_err());
    }

    #[test]
    fn only_the_terminals_and_the_portal_show_messages() {
        use SessionChannel::{Cli, Web};
        assert!(shows_messages(Protocol::Ssh, Cli, false));
        assert!(shows_messages(Protocol::Ssh, Web, false));
        assert!(shows_messages(Protocol::Rdp, Web, false));
        assert!(shows_messages(Protocol::Vnc, Web, false));
        assert!(!shows_messages(Protocol::Rdp, Cli, false));
        assert!(!shows_messages(Protocol::Vnc, Cli, false));
        assert!(!shows_messages(Protocol::Web, Web, false));
        assert!(shows_messages(Protocol::Web, Web, true));
    }
}
