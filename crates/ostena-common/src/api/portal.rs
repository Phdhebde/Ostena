//! Messages of the views of the portal (`/api/v1`, ADR-0020, PR 16): the
//! catalogue of the accesses of the user and their sessions.
//!
//! Strict JSON, as [`super::web`]: unknown or duplicate fields, a body over
//! its bound or a field out of bounds are refused. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The core builds the responses, the portal and the
//! tests parse them; the parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::login::{is_account, is_resource, is_username, is_uuid};
use super::web::WireError;
use crate::config::identity::parse_https_url;

/// Most entries of a catalogue: beyond, the core sets `truncated` and the
/// user narrows the list with a filter.
pub const MAX_CATALOG_ITEMS: usize = 500;
/// Longest filter of a catalogue, in characters.
pub const MAX_CATALOG_FILTER: usize = 64;
/// Shortest reason to replay the recording of another user's session,
/// in characters, spaces at both ends not counted.
pub const MIN_REPLAY_REASON: usize = 10;
/// Longest reason to replay the recording of another user's session, in
/// characters.
pub const MAX_REPLAY_REASON: usize = 256;
/// Largest response of a catalogue: [`MAX_CATALOG_ITEMS`] entries of names
/// at their longest.
pub const MAX_CATALOG_BODY: usize = 512 * 1024;
/// Most sessions in the list of a user.
pub const MAX_ACCESS_SESSIONS: usize = 100;
/// Largest response of the list of sessions.
pub const MAX_ACCESS_SESSIONS_BODY: usize = 64 * 1024;

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8], max: usize) -> Result<T, WireError> {
    if body.len() > max {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

/// The protocols of an access, as the access rules name them (ADR-0022).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// SSH.
    Ssh,
    /// RDP.
    Rdp,
    /// VNC (RFB).
    Vnc,
    /// Proxied web application.
    Web,
}

impl Protocol {
    /// Every protocol, in the order of the catalogue.
    pub const ALL: [Self; 4] = [Self::Ssh, Self::Rdp, Self::Vnc, Self::Web];

    /// The name stored and sent, e.g. `ssh`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::Web => "web",
        }
    }

    /// The protocol of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == name)
    }
}

/// One protocol of a catalogue entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(clippy::struct_excessive_bools, reason = "flags of the JSON document")]
pub struct CatalogAccess {
    /// The protocol.
    pub protocol: Protocol,
    /// The portal can open it in the browser now (`POST /api/v1/access`, or
    /// the `start_url` of the item for its protocol `web`); otherwise only a native client can.
    pub browser: bool,
    /// Longest session now, seconds.
    pub max_session_secs: u32,
    /// End of the authorisation, Unix seconds.
    pub valid_until: u64,
    /// A rule allows it, out of its window now (`POL-E007`, ADR-0031):
    /// `max_session_secs` is 0, nothing opens, and the user may ask for an
    /// approval (`POST /api/v1/access-requests`). Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub window_closed: bool,
    /// A rule allows it, but not from the network of the caller
    /// (`POL-E008`, ADR-0064): `max_session_secs` is 0 and nothing opens.
    /// Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub elsewhere: bool,
    /// Out of its window, the user may open it at once as an emergency
    /// access, for this long at most (`POST /api/v1/emergency-accesses`,
    /// ADR-0039). Absent: not under this rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emergency_secs: Option<u32>,
    /// Web: opened in an isolated browser of the agent, displayed in the
    /// portal as a desktop (ADR-0013). Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub isolated: bool,
    /// RDP: a machine joined to Entra ID (ADR-0049, section 3). The user
    /// signs in at each session, in the portal only. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub entra: bool,
}

/// One account of a resource in the catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogItem {
    /// The resource.
    pub resource: String,
    /// The account on the resource.
    pub account: String,
    /// Its protocols, in the order of [`Protocol::ALL`], never empty.
    pub accesses: Vec<CatalogAccess>,
    /// The display name of the resource, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// A supervisor must watch its sessions (ADR-0045, section 7): in the
    /// portal only, except under an emergency access. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supervised: bool,
    /// The application trusts Ostena (ADR-0047): the portal opens this
    /// address, `https`, and the application sends the browser back for an
    /// assertion. Absent for the others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_url: Option<String>,
}

/// Core → browser: `GET /api/v1/catalog`, the accounts the user may open
/// now, as the access decision point decides them (ADR-0022), sorted by
/// resource then account. Listing is not an access: nothing is audited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    /// At most [`MAX_CATALOG_ITEMS`].
    pub items: Vec<CatalogItem>,
    /// More entries match: the list stops at [`MAX_CATALOG_ITEMS`].
    pub truncated: bool,
    /// The version of the access policy that decided.
    pub policy_version: u64,
}

impl Catalog {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let catalog: Self = parse_bounded(body, MAX_CATALOG_BODY)?;
        if catalog.items.len() > MAX_CATALOG_ITEMS {
            return Err(WireError::Field("items", "500 entrées au plus"));
        }
        for item in &catalog.items {
            if !is_resource(&item.resource) || !is_account(&item.account) {
                return Err(WireError::Field("items", "ressource ou compte invalide"));
            }
            check_display_name(item.display_name.as_deref())?;
            if item
                .start_url
                .as_deref()
                .is_some_and(|u| u.len() > 1024 || parse_https_url(u).is_err())
            {
                return Err(WireError::Field("start_url", "adresse https:// attendue"));
            }
            if item.accesses.is_empty()
                || item
                    .accesses
                    .windows(2)
                    .any(|w| w[0].protocol >= w[1].protocol)
            {
                return Err(WireError::Field(
                    "accesses",
                    "protocoles non vides, triés, sans doublon",
                ));
            }
            if item.accesses.iter().any(|a| {
                (a.max_session_secs == 0) != (a.window_closed || a.elsewhere)
                    || (a.window_closed && a.elsewhere)
                    || a.valid_until == 0
            }) {
                return Err(WireError::Field(
                    "accesses",
                    "échéance non nulle ; durée nulle si et seulement si hors fenêtre ou hors réseau",
                ));
            }
            if item
                .accesses
                .iter()
                .any(|a| a.emergency_secs.is_some_and(|s| s == 0 || !a.window_closed))
            {
                return Err(WireError::Field(
                    "accesses",
                    "accès d'urgence hors fenêtre seulement, de durée non nulle",
                ));
            }
        }
        Ok(catalog)
    }
}

/// The filter of `GET /api/v1/catalog?q=…`: 1 to [`MAX_CATALOG_FILTER`]
/// characters, no control character, matched without case against the
/// resource and the account. `None` for an absent or empty `q`.
///
/// # Errors
///
/// [`WireError::Field`] for another parameter, a repeated `q`, a bad
/// percent-encoding or a filter out of bounds.
pub fn catalog_filter(query: Option<&str>) -> Result<Option<String>, WireError> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(None);
    };
    let mut found = None;
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name != "q" || found.is_some() {
            return Err(WireError::Field("q", "seul le paramètre q, une fois"));
        }
        found = Some(percent_decode(value).ok_or(WireError::Field("q", "encodage invalide"))?);
    }
    let filter = found.unwrap_or_default();
    if filter.is_empty() {
        return Ok(None);
    }
    if filter.chars().count() > MAX_CATALOG_FILTER || filter.chars().any(char::is_control) {
        return Err(WireError::Field(
            "q",
            "64 caractères au plus, sans caractère de contrôle",
        ));
    }
    Ok(Some(filter))
}

/// The reason of `GET /api/v1/access-sessions/{id}/recording?reason=…`,
/// mandatory to replay the session of another user (plan M3, R8):
/// trimmed, [`MIN_REPLAY_REASON`] to [`MAX_REPLAY_REASON`] characters, no
/// control character. `None` for an absent or empty `reason`.
///
/// # Errors
///
/// [`WireError::Field`] for another parameter, a repeated `reason`, a bad
/// percent-encoding or a reason out of bounds.
pub fn replay_reason(query: Option<&str>) -> Result<Option<String>, WireError> {
    let parsed = recording_query(query)?;
    if parsed.from.is_some() {
        return Err(WireError::Field(
            "reason",
            "seul le paramètre reason, une fois",
        ));
    }
    Ok(parsed.reason)
}

/// The query of `GET /api/v1/access-sessions/{id}/recording`: the reason of
/// the replay of another user's session ([`replay_reason`]), and the
/// position of a window (`from=<offset>.<chunk>`, plan M3, PR 14b), each at
/// most once.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecordingQuery {
    /// The reason, trimmed; `None` if absent or empty.
    pub reason: Option<String>,
    /// The position of the window asked for: offset in the stored file and
    /// number of its chunk; `None` for the whole file.
    pub from: Option<(u64, u64)>,
}

/// Parses the query of the recording route.
///
/// # Errors
///
/// [`WireError::Field`]: another parameter, a repeated one, a reason out
/// of bounds, a malformed position.
pub fn recording_query(query: Option<&str>) -> Result<RecordingQuery, WireError> {
    let mut parsed = RecordingQuery::default();
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(parsed);
    };
    let mut reason_seen = false;
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        match name {
            "reason" if !reason_seen => {
                reason_seen = true;
                let raw =
                    percent_decode(value).ok_or(WireError::Field("reason", "encodage invalide"))?;
                parsed.reason = checked_reason(&raw)?;
            }
            "from" if parsed.from.is_none() => {
                parsed.from = Some(window_position(value).ok_or(WireError::Field(
                    "from",
                    "position <octet>.<morceau> attendue",
                ))?);
            }
            "reason" | "from" => {
                return Err(WireError::Field("reason", "chaque paramètre une fois"));
            }
            _ => {
                return Err(WireError::Field(
                    "reason",
                    "seuls les paramètres reason et from",
                ));
            }
        }
    }
    Ok(parsed)
}

/// `<offset>.<chunk>`, decimal, without sign nor leading zero.
fn window_position(value: &str) -> Option<(u64, u64)> {
    let (offset, index) = value.split_once('.')?;
    let number = |s: &str| -> Option<u64> {
        if s.is_empty()
            || s.len() > 20
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return None;
        }
        s.parse().ok()
    };
    Some((number(offset)?, number(index)?))
}

pub(super) fn checked_reason(raw: &str) -> Result<Option<String>, WireError> {
    let reason = raw.trim();
    if reason.is_empty() {
        return Ok(None);
    }
    let length = reason.chars().count();
    if !(MIN_REPLAY_REASON..=MAX_REPLAY_REASON).contains(&length)
        || reason.chars().any(char::is_control)
    {
        return Err(WireError::Field(
            "reason",
            "motif de 10 à 256 caractères, sans caractère de contrôle",
        ));
    }
    Ok(Some(reason.to_owned()))
}

/// `application/x-www-form-urlencoded` value: `+` is a space, `%XX` a
/// byte; the result must be UTF-8.
pub(super) fn percent_decode(value: &str) -> Option<String> {
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'+' => out.push(b' '),
            b'%' => {
                let hi = char::from(bytes.next()?).to_digit(16)?;
                let lo = char::from(bytes.next()?).to_digit(16)?;
                out.push(u8::try_from(hi * 16 + lo).ok()?);
            }
            _ => out.push(b),
        }
    }
    String::from_utf8(out).ok()
}

/// How a client reached the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionChannel {
    /// A native client (`ssh`, `mstsc`), through the native listeners.
    Cli,
    /// The portal, in the browser.
    Web,
    /// An application that trusts Ostena, opened by the browser itself
    /// (ADR-0047).
    Federation,
}

/// Why a session ended, as the agent reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionEnd {
    /// Closed by the user or the target.
    Closed,
    /// Its maximum length was reached.
    Expired,
    /// Closed after the idle delay.
    Idle,
    /// Its login session or its authorisation was revoked.
    Revoked,
    /// Cut by a supervisor (ADR-0045).
    Cut,
    /// The agent stopped.
    Shutdown,
    /// The relay, the target or the recording failed.
    Error,
    /// Another reason.
    Other,
}

impl SessionEnd {
    /// The end of a reason reported by an agent: the words of its SSH
    /// server and browser terminal (`fermée`, `expirée`, `inactive`,
    /// `révoquée`, `arrêt`, `coupée`, `refusée`, `injoignable`), or the names
    /// of `ostena-session` (`closed`, `expired`…); anything else is
    /// [`Self::Other`].
    pub fn of_reason(reason: &str) -> Self {
        // The desktops write `coupée (expired)`.
        let reason = reason
            .strip_prefix("coupée (")
            .and_then(|r| r.strip_suffix(')'))
            .unwrap_or(reason);
        match reason {
            "closed" | "renewed" | "fermée" | "session fermée" => Self::Closed,
            "expired" | "expirée" | "durée maximale atteinte" => Self::Expired,
            "idle" | "inactive" | "inactivité" => Self::Idle,
            "revoked" | "révoquée" | "session révoquée" => Self::Revoked,
            "cut" | "coupée par un superviseur" => Self::Cut,
            "shutdown" | "arrêt" | "arrêt de l'agent" => Self::Shutdown,
            "error" | "coupée" | "refusée" | "injoignable" => Self::Error,
            _ => Self::Other,
        }
    }
}

/// The state of the recording of a session (ADR-0016).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Recording {
    /// Being written.
    Recording,
    /// Sealed: its digest is in the audit chain.
    Sealed,
    /// Ended without its seal (cut, or the core stopped).
    Incomplete,
}

impl Recording {
    /// The state of a transcript row.
    pub fn parse(state: &str) -> Option<Self> {
        match state {
            "recording" => Some(Self::Recording),
            "sealed" => Some(Self::Sealed),
            "incomplete" => Some(Self::Incomplete),
            _ => None,
        }
    }
}

/// One session of the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessSessionItem {
    /// The session (canonical UUID).
    pub id: String,
    /// The resource.
    pub resource: String,
    /// The account on the resource.
    pub account: String,
    /// The protocol.
    pub protocol: Protocol,
    /// Native client or portal.
    pub channel: SessionChannel,
    /// Opening, Unix seconds.
    pub opened_at: u64,
    /// End, Unix seconds; `null` while open.
    pub closed_at: Option<u64>,
    /// Why it ended; `null` while open.
    pub end: Option<SessionEnd>,
    /// Its recording, if there is one.
    pub recording: Option<Recording>,
    /// The user of the session: only in the list of the audit role
    /// (`GET /api/v1/audit/access-sessions`), absent from the user's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The display name of the resource, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Opened under an emergency access, without approver (ADR-0039).
    /// Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub emergency: bool,
    /// Web in an isolated browser (ADR-0013): its recording holds its images
    /// too. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub isolated: bool,
}

/// Core → browser: `GET /api/v1/access-sessions`, the sessions of the
/// user, most recent first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessSessionList {
    /// At most [`MAX_ACCESS_SESSIONS`].
    pub sessions: Vec<AccessSessionItem>,
}

impl AccessSessionList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_bounded(body, MAX_ACCESS_SESSIONS_BODY)?;
        list.check()?;
        Ok(list)
    }

    /// Checks each session.
    pub(super) fn check(&self) -> Result<(), WireError> {
        if self.sessions.len() > MAX_ACCESS_SESSIONS {
            return Err(WireError::Field("sessions", "100 sessions au plus"));
        }
        for s in &self.sessions {
            if !is_uuid(&s.id) {
                return Err(WireError::Field("id", "UUID canonique attendu"));
            }
            if !is_resource(&s.resource) || !is_account(&s.account) {
                return Err(WireError::Field("resource", "ressource ou compte invalide"));
            }
            if s.user.as_deref().is_some_and(|u| !is_username(u)) {
                return Err(WireError::Field("user", "identifiant invalide"));
            }
            check_display_name(s.display_name.as_deref())?;
            if s.closed_at.is_some() != s.end.is_some()
                || s.closed_at.is_some_and(|c| c < s.opened_at)
            {
                return Err(WireError::Field(
                    "closed_at",
                    "fin et raison ensemble, après l'ouverture",
                ));
            }
        }
        Ok(())
    }
}

// ------------------------------------------------- inventory administration

/// Most resources, and most groups of accounts, in [`InventoryView`].
pub const MAX_INVENTORY_ITEMS: usize = 500;
/// Largest response of [`InventoryView`].
pub const MAX_INVENTORY_BODY: usize = 4 * 1024 * 1024;
/// Longest OpenSSH public key line of a target.
pub const MAX_HOST_KEY_LINE: usize = 1024;

/// A gateway group or a group of accounts: `[a-z0-9][a-z0-9._-]{0,62}`.
pub fn is_group(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c))
}

/// Longest display name of a resource, in characters.
pub const MAX_DISPLAY_NAME: usize = 64;

/// A display name of a resource: 1 to [`MAX_DISPLAY_NAME`] characters, no
/// control character, no space at its ends, and none of the invisible
/// characters that change the order or the look of a text (a name shown to
/// choose a target must read as it is written).
pub fn is_display_name(s: &str) -> bool {
    let invisible = |c: char| {
        matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    (1..=MAX_DISPLAY_NAME).contains(&s.chars().count())
        && s.trim() == s
        && !s.chars().any(|c| c.is_control() || invisible(c))
}

fn check_display_name(name: Option<&str>) -> Result<(), WireError> {
    if name.is_some_and(|n| !is_display_name(n)) {
        return Err(WireError::Field(
            "display_name",
            "1 à 64 caractères visibles, sans espace au bord",
        ));
    }
    Ok(())
}

/// A host of a target, as the inventory stores it: 1 to 253 bytes, no
/// space nor control character (the scope control parses it again).
pub fn is_host(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// How the agent authenticates on an RDP target (ADR-0019): it delegates
/// the password of the account, uses Restricted Admin, or has the user sign
/// in to Entra ID (ADR-0049, section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpMode {
    /// CredSSP with the password of the account, delegated to the target.
    Delegation,
    /// Restricted Admin: no password reaches the target.
    RestrictedAdmin,
    /// A machine joined to Entra ID: the user signs in at each session, in
    /// the portal only.
    Entra,
}

impl RdpMode {
    /// The name stored and sent, e.g. `restricted_admin`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delegation => "delegation",
            Self::RestrictedAdmin => "restricted_admin",
            Self::Entra => "entra",
        }
    }

    /// The mode of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Delegation, Self::RestrictedAdmin, Self::Entra]
            .into_iter()
            .find(|m| m.as_str() == name)
    }
}

/// A DNS name of an RDP target: 1 to 253 bytes of letters, digits, dots
/// and hyphens, neither starting nor ending with a dot or a hyphen.
pub fn is_dns_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 253
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.last().is_some_and(u8::is_ascii_alphanumeric)
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b".-".contains(c))
}

/// A SHA-256 in lower-case hexadecimal (64 characters).
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// The RDP settings of a resource (ADR-0019): its port, its DNS name
/// (Kerberos, TLS name, management channel of ADR-0026), the pinned SHA-256
/// of its certificate (absent when the agents validate by PKI) and the
/// authentication mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRdp {
    /// The RDP port, 1 to 65 535 (3389 usually).
    pub port: u16,
    /// The DNS name of the target.
    #[serde(default)]
    pub target_name: Option<String>,
    /// SHA-256 of the DER certificate of the target, lower-case hex.
    #[serde(default)]
    pub certificate_sha256: Option<String>,
    /// The authentication mode.
    pub mode: RdpMode,
}

impl ResourceRdp {
    /// Checks the fields.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn check(&self) -> Result<(), WireError> {
        if self.port == 0 {
            return Err(WireError::Field("rdp.port", "1 à 65535"));
        }
        if self.target_name.as_deref().is_some_and(|n| !is_dns_name(n)) {
            return Err(WireError::Field("rdp.target_name", "nom DNS attendu"));
        }
        if self.mode == RdpMode::Entra && self.target_name.is_none() {
            return Err(WireError::Field(
                "rdp.target_name",
                "obligatoire en mode entra : le nom de la machine dans Entra ID",
            ));
        }
        if self
            .certificate_sha256
            .as_deref()
            .is_some_and(|f| !is_sha256_hex(f))
        {
            return Err(WireError::Field(
                "rdp.certificate_sha256",
                "SHA-256 en hexadécimal minuscule (64 caractères)",
            ));
        }
        Ok(())
    }
}

/// How a VNC target is secured (ADR-0029, section 3): decided by the
/// inventory, never by the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VncSecurity {
    /// VeNCrypt with an X.509 subtype only, TLS 1.3, the certificate of the
    /// target pinned or validated by the PKI of the agent; no fallback.
    Vencrypt,
    /// The legacy types declared in [`ResourceVnc::legacy`] only (an
    /// accepted deviation, logged at every session).
    Legacy,
}

impl VncSecurity {
    /// The name stored, `vencrypt` or `legacy`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vencrypt => "vencrypt",
            Self::Legacy => "legacy",
        }
    }

    /// The security of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Vencrypt, Self::Legacy]
            .into_iter()
            .find(|m| m.as_str() == name)
    }
}

/// A legacy security type declared for a VNC target (ADR-0029, sections 3
/// and 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VncLegacy {
    /// Apple Remote Desktop (an account).
    Ard,
    /// VNC Authentication, DES (a password).
    VncAuth,
    /// No authentication.
    None,
    /// VeNCrypt Plain without TLS, an account in clear (refused in
    /// production by the driver of the agent).
    Plain,
}

impl VncLegacy {
    /// Every legacy type, in the order of preference of the driver.
    pub const ALL: [Self; 4] = [Self::Ard, Self::VncAuth, Self::None, Self::Plain];

    /// The name stored, e.g. `vnc_auth`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ard => "ard",
            Self::VncAuth => "vnc_auth",
            Self::None => "none",
            Self::Plain => "plain",
        }
    }

    /// The type of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == name)
    }
}

/// What the agent plays towards a VNC target: nothing, the password of
/// the account (VNC Authentication, X509Vnc) or the account and its
/// password (ARD, X509Plain, Plain). The secret stays on the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VncCredentials {
    /// None, X509None.
    None,
    /// The password of the account only.
    Password,
    /// The account name and its password.
    Account,
}

impl VncCredentials {
    /// The name stored, e.g. `password`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Password => "password",
            Self::Account => "account",
        }
    }

    /// The credentials of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::None, Self::Password, Self::Account]
            .into_iter()
            .find(|m| m.as_str() == name)
    }
}

/// The VNC settings of a resource (ADR-0029): its port, how it is secured,
/// its DNS name (checked in its certificate, sent as SNI), the pinned
/// SHA-256 of its certificate (VeNCrypt; absent: PKI of the agent), the
/// legacy types declared (legacy security only) and what the agent plays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceVnc {
    /// The VNC port, 1 to 65 535 (5900 usually).
    pub port: u16,
    /// VeNCrypt X.509 or the declared legacy types.
    pub security: VncSecurity,
    /// The DNS name of the target (VeNCrypt).
    #[serde(default)]
    pub target_name: Option<String>,
    /// SHA-256 of the DER certificate of the target, lower-case hex
    /// (VeNCrypt).
    #[serde(default)]
    pub certificate_sha256: Option<String>,
    /// The legacy types declared, at least one with the legacy security,
    /// none with VeNCrypt.
    #[serde(default)]
    pub legacy: Vec<VncLegacy>,
    /// What the agent plays.
    pub credentials: VncCredentials,
}

impl ResourceVnc {
    /// Checks the fields: a legacy security declares at least one legacy
    /// type and neither name nor pin; VeNCrypt declares none; every type
    /// declared can be played with the credentials.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn check(&self) -> Result<(), WireError> {
        if self.port == 0 {
            return Err(WireError::Field("vnc.port", "1 à 65535"));
        }
        if self.target_name.as_deref().is_some_and(|n| !is_dns_name(n)) {
            return Err(WireError::Field("vnc.target_name", "nom DNS attendu"));
        }
        if self
            .certificate_sha256
            .as_deref()
            .is_some_and(|f| !is_sha256_hex(f))
        {
            return Err(WireError::Field(
                "vnc.certificate_sha256",
                "SHA-256 en hexadécimal minuscule (64 caractères)",
            ));
        }
        let mut sorted = self.legacy.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != self.legacy.len() {
            return Err(WireError::Field(
                "vnc.legacy",
                "type hérité déclaré deux fois",
            ));
        }
        match self.security {
            VncSecurity::Vencrypt if !self.legacy.is_empty() => Err(WireError::Field(
                "vnc.legacy",
                "aucun type hérité avec VeNCrypt (pas de repli)",
            )),
            VncSecurity::Vencrypt => Ok(()),
            VncSecurity::Legacy if self.legacy.is_empty() => Err(WireError::Field(
                "vnc.legacy",
                "au moins un type hérité déclaré (ard, vnc_auth, none, plain)",
            )),
            VncSecurity::Legacy
                if self.target_name.is_some() || self.certificate_sha256.is_some() =>
            {
                Err(WireError::Field(
                    "vnc.certificate_sha256",
                    "nom et empreinte réservés à VeNCrypt",
                ))
            }
            VncSecurity::Legacy => {
                let playable = |l: &VncLegacy| match l {
                    VncLegacy::None => self.credentials == VncCredentials::None,
                    VncLegacy::VncAuth => self.credentials == VncCredentials::Password,
                    VncLegacy::Ard | VncLegacy::Plain => {
                        self.credentials == VncCredentials::Account
                    }
                };
                if self.legacy.iter().all(playable) {
                    Ok(())
                } else {
                    Err(WireError::Field(
                        "vnc.credentials",
                        "none pour none, password pour vnc_auth, account pour ard et plain",
                    ))
                }
            }
        }
    }
}

/// How a web application is served (ADR-0030, section 1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebMode {
    /// Mode 1: the isolated proxy; the console runs in the browser of the
    /// administrator, under an origin of its own.
    #[default]
    Proxy,
    /// Mode 3: the isolated browser of a Debian agent (ADR-0013); the
    /// person receives images.
    Isolated,
}

impl WebMode {
    /// The name stored, `proxy` or `isolated`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Isolated => "isolated",
        }
    }

    /// The mode of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Proxy, Self::Isolated]
            .into_iter()
            .find(|m| m.as_str() == name)
    }
}

/// How the agent authenticates to a web application on behalf of the user
/// (ADR-0030, PR 7b2), with the account of the access and its secret, kept
/// on the agent. The browser never sees the secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WebAuth {
    /// No authentication played: the user logs in by hand, if at all.
    None {},
    /// `Authorization: Basic` (RFC 7617) on every request: the account and
    /// its secret.
    Basic {},
    /// A header on every request: its name and `prefix` followed by the
    /// secret (e.g. `Authorization` and `Bearer `).
    Header {
        /// The header name.
        name: String,
        /// Written before the secret, possibly empty.
        #[serde(default)]
        prefix: String,
    },
    /// A login form posted once at the start of the session
    /// (`application/x-www-form-urlencoded`) to `path` of the entry
    /// origin; the cookies it sets stay in the jar of the agent.
    Form {
        /// The path the form is posted to, starting with `/`.
        path: String,
        /// The field of the account name.
        username_field: String,
        /// The field of the secret.
        password_field: String,
        /// The login page is read first, and its hidden fields (name and
        /// value drawn at every display: anti-forgery token) and its submit
        /// button are sent with the form (ADR-0030, amendment of
        /// 2026-12-23). The page and the destination are both `path`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        hidden_fields: bool,
    },
}

/// Written before the path in the stored parameters of a form whose page is
/// read ([`WebAuth::params`]). A path starts with `/`: no confusion.
const HIDDEN_FIELDS: &str = "hidden-fields:";

impl Default for WebAuth {
    fn default() -> Self {
        Self::None {}
    }
}

/// Longest name of a header or of a form field of [`WebAuth`].
pub const MAX_WEB_AUTH_NAME: usize = 64;

impl WebAuth {
    /// The name stored: `none`, `basic`, `header` or `form`.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::None {} => "none",
            Self::Basic {} => "basic",
            Self::Header { .. } => "header",
            Self::Form { .. } => "form",
        }
    }

    /// The name in the audit chain: [`Self::kind`], or `form_hidden_fields`
    /// for a form whose page is read.
    pub const fn audit_name(&self) -> &'static str {
        match self {
            Self::Form {
                hidden_fields: true,
                ..
            } => "form_hidden_fields",
            other => other.kind(),
        }
    }

    /// The parameters stored with the kind, in order.
    pub fn params(&self) -> Vec<String> {
        match self {
            Self::None {} | Self::Basic {} => Vec::new(),
            Self::Header { name, prefix } => vec![name.clone(), prefix.clone()],
            Self::Form {
                path,
                username_field,
                password_field,
                hidden_fields,
            } => vec![
                format!("{}{path}", if *hidden_fields { HIDDEN_FIELDS } else { "" }),
                username_field.clone(),
                password_field.clone(),
            ],
        }
    }

    /// The authentication stored as `kind` and `params`.
    pub fn stored(kind: &str, params: &[String]) -> Option<Self> {
        match (kind, params) {
            ("none", []) => Some(Self::None {}),
            ("basic", []) => Some(Self::Basic {}),
            ("header", [name, prefix]) => Some(Self::Header {
                name: name.clone(),
                prefix: prefix.clone(),
            }),
            ("form", [path, user, password]) => {
                let read = path.strip_prefix(HIDDEN_FIELDS);
                Some(Self::Form {
                    path: read.unwrap_or(path).to_owned(),
                    username_field: user.clone(),
                    password_field: password.clone(),
                    hidden_fields: read.is_some(),
                })
            }
            _ => None,
        }
    }

    /// Checks the shape of the fields; the core and the agent check the
    /// header names and the paths again, strictly (`ostena-webproxy`).
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn check(&self) -> Result<(), WireError> {
        let name_ok = |n: &str, extra: &[u8]| {
            !n.is_empty()
                && n.len() <= MAX_WEB_AUTH_NAME
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || extra.contains(&b))
        };
        match self {
            Self::None {} | Self::Basic {} => Ok(()),
            Self::Header { name, prefix } => {
                if !name_ok(name, b"") {
                    return Err(WireError::Field(
                        "web.auth.name",
                        "nom d'en-tête [A-Za-z0-9-], 1 à 64 octets",
                    ));
                }
                if prefix.len() > MAX_WEB_AUTH_NAME
                    || prefix.bytes().any(|b| !(b == b' ' || b.is_ascii_graphic()))
                {
                    return Err(WireError::Field(
                        "web.auth.prefix",
                        "64 caractères ASCII imprimables au plus",
                    ));
                }
                Ok(())
            }
            Self::Form {
                path,
                username_field,
                password_field,
                hidden_fields: _,
            } => {
                if !path.starts_with('/')
                    || path.len() > 256
                    || path.bytes().any(|b| !b.is_ascii_graphic())
                {
                    return Err(WireError::Field(
                        "web.auth.path",
                        "chemin commençant par /, 256 octets au plus",
                    ));
                }
                if !name_ok(username_field, b"_.[]")
                    || !name_ok(password_field, b"_.[]")
                    || username_field == password_field
                {
                    return Err(WireError::Field(
                        "web.auth.fields",
                        "deux champs distincts [A-Za-z0-9_.[]-], 1 à 64 octets",
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Most origins of a web application (ADR-0030, section 5).
pub const MAX_WEB_ORIGINS: usize = 16;
/// Most allowed paths of a web application.
pub const MAX_WEB_PATHS: usize = 32;

/// The settings of a web application (ADR-0030): its allowed origins
/// (`https://host[:port]`, the first being the entry point), the pinned
/// SHA-256 of the `SubjectPublicKeyInfo` of each (none: the agents
/// validate by PKI), the mode, TLS 1.2 admitted for this application (an
/// accepted deviation, logged at every session) and the allowed paths
/// (none: every path).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceWeb {
    /// 1 to 16 origins `https://host[:port]`, lower case.
    pub origins: Vec<String>,
    /// One SPKI pin per origin, lower-case hex, or none (PKI).
    #[serde(default)]
    pub spki_sha256: Vec<String>,
    /// Proxy (default) or isolated browser.
    #[serde(default)]
    pub mode: WebMode,
    /// TLS 1.2 admitted towards this application.
    #[serde(default)]
    pub tls12: bool,
    /// Allowed path prefixes, each starting with `/`; none: every path.
    #[serde(default)]
    pub paths: Vec<String>,
    /// How the agent authenticates to the application (none by default).
    #[serde(default)]
    pub auth: WebAuth,
}

impl ResourceWeb {
    /// Checks the fields; the core parses the origins and the paths again,
    /// strictly.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn check(&self) -> Result<(), WireError> {
        if self.origins.is_empty()
            || self.origins.len() > MAX_WEB_ORIGINS
            || self.origins.iter().any(|o| {
                !o.starts_with("https://")
                    || o.len() > 270
                    || o.bytes().any(|b| !b.is_ascii_graphic())
            })
        {
            return Err(WireError::Field(
                "web.origins",
                "1 à 16 origines https://hôte[:port]",
            ));
        }
        if !self.spki_sha256.is_empty()
            && (self.spki_sha256.len() != self.origins.len()
                || !self.spki_sha256.iter().all(|p| is_sha256_hex(p)))
        {
            return Err(WireError::Field(
                "web.spki_sha256",
                "aucune empreinte, ou une SHA-256 en hexadécimal minuscule par origine",
            ));
        }
        if self.paths.len() > MAX_WEB_PATHS
            || self.paths.iter().any(|p| {
                !p.starts_with('/') || p.len() > 256 || p.bytes().any(|b| !b.is_ascii_graphic())
            })
        {
            return Err(WireError::Field(
                "web.paths",
                "32 chemins au plus, chacun commençant par /",
            ));
        }
        if self.mode == WebMode::Isolated && self.auth != (WebAuth::None {}) {
            return Err(WireError::Field(
                "web.auth",
                "none avec le navigateur isolé : aucun secret n'y entre",
            ));
        }
        self.auth.check()
    }
}

/// One account, by its resource and its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRef {
    /// The resource.
    pub resource: String,
    /// The account on the resource.
    pub account: String,
}

impl AccountRef {
    fn check(&self) -> Result<(), WireError> {
        if !is_resource(&self.resource) {
            return Err(WireError::Field(
                "resource",
                "[a-z0-9][a-z0-9.-], 1 à 63 octets",
            ));
        }
        if !is_account(&self.account) {
            return Err(WireError::Field(
                "account",
                "1 à 256 octets, sans caractère de contrôle ni espace aux extrémités",
            ));
        }
        Ok(())
    }
}

/// One resource of the inventory and its accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceItem {
    /// Its name.
    pub name: String,
    /// The host of the target.
    pub host: String,
    /// The port of the target.
    pub port: u16,
    /// Its gateway group.
    pub group: String,
    /// The SSH host key of the target is pinned.
    pub host_key_pinned: bool,
    /// Its RDP settings, when it is served by RDP.
    #[serde(default)]
    pub rdp: Option<ResourceRdp>,
    /// Its settings of web application (ADR-0030).
    #[serde(default)]
    pub web: Option<ResourceWeb>,
    /// Its VNC settings, when it is served by VNC (ADR-0029).
    #[serde(default)]
    pub vnc: Option<ResourceVnc>,
    /// Its accounts, by name.
    pub accounts: Vec<String>,
    /// Its display name, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// One group of accounts and its members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountGroupItem {
    /// Its name.
    pub name: String,
    /// Its accounts.
    pub members: Vec<AccountRef>,
}

/// Core → browser: `GET /api/v1/admin/inventory`, the minimal inventory
/// (role `admin`): the gateway groups, the resources and their accounts,
/// the groups of accounts, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryView {
    /// The names of the gateway groups.
    pub gateway_groups: Vec<String>,
    /// At most [`MAX_INVENTORY_ITEMS`].
    pub resources: Vec<ResourceItem>,
    /// At most [`MAX_INVENTORY_ITEMS`].
    pub account_groups: Vec<AccountGroupItem>,
    /// A list stops at [`MAX_INVENTORY_ITEMS`]: the commands of the core
    /// list everything.
    pub truncated: bool,
}

impl InventoryView {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let view: Self = parse_bounded(body, MAX_INVENTORY_BODY)?;
        if view.resources.len() > MAX_INVENTORY_ITEMS
            || view.account_groups.len() > MAX_INVENTORY_ITEMS
            || view.gateway_groups.len() > MAX_INVENTORY_ITEMS
        {
            return Err(WireError::Field("resources", "500 éléments au plus"));
        }
        if !view.gateway_groups.iter().all(|g| is_group(g)) {
            return Err(WireError::Field("gateway_groups", "nom de groupe attendu"));
        }
        for r in &view.resources {
            if !is_resource(&r.name)
                || !is_host(&r.host)
                || r.port == 0
                || !is_group(&r.group)
                || !r.accounts.iter().all(|a| is_account(a))
                || r.rdp.as_ref().is_some_and(|rdp| rdp.check().is_err())
                || r.web.as_ref().is_some_and(|web| web.check().is_err())
                || r.vnc.as_ref().is_some_and(|vnc| vnc.check().is_err())
            {
                return Err(WireError::Field("resources", "ressource invalide"));
            }
        }
        for g in &view.account_groups {
            if !is_group(&g.name) {
                return Err(WireError::Field("account_groups", "nom de groupe attendu"));
            }
            for m in &g.members {
                m.check()?;
            }
        }
        Ok(view)
    }
}

/// Browser → core: `POST /api/v1/admin/resources`, a resource reached
/// through the agents of `group`: with the pinned SSH host key of the
/// target, its RDP settings, or both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewResource {
    /// `[a-z0-9][a-z0-9.-]{0,62}`.
    pub name: String,
    /// The host of the target.
    pub host: String,
    /// The SSH port of the target, 1 to 65 535.
    pub port: u16,
    /// The gateway group.
    pub group: String,
    /// The OpenSSH public key line of the target
    /// (`ecdsa-sha2-nistp256 AAAA…`, the content of `ssh_host_ecdsa_key.pub`);
    /// absent for a target without SSH.
    #[serde(default)]
    pub ssh_host_key: Option<String>,
    /// Its RDP settings (ADR-0019), for a target served by RDP.
    #[serde(default)]
    pub rdp: Option<ResourceRdp>,
    /// Its settings of web application (ADR-0030).
    #[serde(default)]
    pub web: Option<ResourceWeb>,
    /// Its VNC settings (ADR-0029), for a target served by VNC.
    #[serde(default)]
    pub vnc: Option<ResourceVnc>,
}

impl NewResource {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, super::web::MAX_BODY)?;
        if !is_resource(&r.name) {
            return Err(WireError::Field(
                "name",
                "[a-z0-9][a-z0-9.-], 1 à 63 octets",
            ));
        }
        if !is_host(&r.host) {
            return Err(WireError::Field("host", "1 à 253 octets, sans espace"));
        }
        if r.port == 0 {
            return Err(WireError::Field("port", "1 à 65535"));
        }
        if !is_group(&r.group) {
            return Err(WireError::Field("group", "nom de groupe attendu"));
        }
        // The line comes from a file, often pasted with its line ending.
        if r.ssh_host_key.as_deref().map(str::trim).is_some_and(|k| {
            k.is_empty() || k.len() > MAX_HOST_KEY_LINE || k.chars().any(char::is_control)
        }) {
            return Err(WireError::Field(
                "ssh_host_key",
                "une ligne de clé publique OpenSSH, 1024 octets au plus",
            ));
        }
        if let Some(rdp) = &r.rdp {
            rdp.check()?;
        }
        if let Some(web) = &r.web {
            web.check()?;
        }
        if let Some(vnc) = &r.vnc {
            vnc.check()?;
        }
        if r.ssh_host_key.is_none() && r.rdp.is_none() && r.web.is_none() && r.vnc.is_none() {
            return Err(WireError::Field(
                "ssh_host_key",
                "clé d'hôte SSH, réglages RDP, VNC ou d'application web",
            ));
        }
        Ok(r)
    }
}

/// Browser → core: `POST /api/v1/admin/resource-display-names`, the display
/// name of a resource, set or cleared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceDisplayName {
    /// The resource.
    pub resource: String,
    /// Its display name; `null` clears it.
    pub display_name: Option<String>,
}

impl ResourceDisplayName {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, super::web::MAX_BODY)?;
        if !is_resource(&r.resource) {
            return Err(WireError::Field(
                "resource",
                "[a-z0-9][a-z0-9.-], 1 à 63 octets",
            ));
        }
        check_display_name(r.display_name.as_deref())?;
        Ok(r)
    }
}

/// Browser → core: `POST /api/v1/admin/accounts`, an account of a
/// resource.
pub type NewAccount = AccountRef;

/// Parses and checks a body naming an account (`POST /api/v1/admin/accounts`).
///
/// # Errors
///
/// [`WireError`].
pub fn parse_account(body: &[u8]) -> Result<AccountRef, WireError> {
    let a: AccountRef = parse_bounded(body, super::web::MAX_BODY)?;
    a.check()?;
    Ok(a)
}

/// Browser → core: `POST /api/v1/admin/account-groups`, a group of
/// accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAccountGroup {
    /// `[a-z0-9][a-z0-9._-]{0,62}`.
    pub name: String,
}

impl NewAccountGroup {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let g: Self = parse_bounded(body, super::web::MAX_BODY)?;
        if !is_group(&g.name) {
            return Err(WireError::Field(
                "name",
                "[a-z0-9][a-z0-9._-], 1 à 63 octets",
            ));
        }
        Ok(g)
    }
}

/// Browser → core: `POST` and `DELETE /api/v1/admin/account-group-members`,
/// an account added to, or removed from, a group of accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountGroupMember {
    /// The group of accounts.
    pub group: String,
    /// The resource.
    pub resource: String,
    /// The account on the resource.
    pub account: String,
}

impl AccountGroupMember {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let m: Self = parse_bounded(body, super::web::MAX_BODY)?;
        if !is_group(&m.group) {
            return Err(WireError::Field("group", "nom de groupe attendu"));
        }
        AccountRef {
            resource: m.resource.clone(),
            account: m.account.clone(),
        }
        .check()?;
        Ok(m)
    }
}

/// Core → browser: what a creation made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Created {
    /// Its identifier (canonical UUID).
    pub id: String,
}

impl Created {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let c: Self = parse_bounded(body, super::web::MAX_BODY)?;
        if !is_uuid(&c.id) {
            return Err(WireError::Field("id", "UUID canonique attendu"));
        }
        Ok(c)
    }
}

/// Fuzz entry point (part of `web_messages`): what is accepted must
/// serialise and parse back to the same value.
///
/// # Panics
///
/// When an accepted message does not round-trip: a finding.
pub fn fuzz(data: &[u8]) {
    if let Ok(r) = Catalog::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| Catalog::parse(&b).ok()), Some(r));
    }
    if let Ok(r) = AccessSessionList::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(
            again.and_then(|b| AccessSessionList::parse(&b).ok()),
            Some(r)
        );
    }
    macro_rules! round_trip {
        ($parse:expr) => {
            if let Ok(r) = $parse(data) {
                let again = serde_json::to_vec(&r).ok();
                assert_eq!(again.and_then(|b| $parse(&b).ok()), Some(r));
            }
        };
    }
    round_trip!(InventoryView::parse);
    round_trip!(NewResource::parse);
    round_trip!(parse_account);
    round_trip!(NewAccountGroup::parse);
    round_trip!(AccountGroupMember::parse);
    round_trip!(Created::parse);
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(Some(filter)) = catalog_filter(Some(text))
    {
        assert!(filter.chars().count() <= MAX_CATALOG_FILTER);
    }
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(query) = recording_query(Some(text))
        && let Some((offset, index)) = query.from
    {
        assert_eq!(
            recording_query(Some(&format!("from={offset}.{index}"))).map(|q| q.from),
            Ok(Some((offset, index)))
        );
    }
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(Some(reason)) = replay_reason(Some(text))
    {
        let length = reason.chars().count();
        assert!((MIN_REPLAY_REASON..=MAX_REPLAY_REASON).contains(&length));
        assert_eq!(reason.trim(), reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";

    fn access(protocol: Protocol) -> CatalogAccess {
        CatalogAccess {
            protocol,
            browser: protocol == Protocol::Ssh,
            max_session_secs: 3_600,
            valid_until: 1_800_000_000,
            window_closed: false,
            elsewhere: false,
            emergency_secs: None,
            isolated: false,
            entra: false,
        }
    }

    #[test]
    fn web_auth_is_checked() {
        let ok = ResourceWeb {
            origins: vec!["https://bmc.example".into()],
            spki_sha256: vec![],
            mode: WebMode::Proxy,
            tls12: false,
            paths: vec![],
            auth: WebAuth::Basic {},
        };
        assert!(ok.check().is_ok());
        for bad in [
            ResourceWeb {
                auth: WebAuth::Header {
                    name: "X Key".into(),
                    prefix: String::new(),
                },
                ..ok.clone()
            },
            ResourceWeb {
                auth: WebAuth::Header {
                    name: "X-Key".into(),
                    prefix: "a\u{7}".into(),
                },
                ..ok.clone()
            },
            ResourceWeb {
                auth: WebAuth::Form {
                    path: "login".into(),
                    username_field: "u".into(),
                    password_field: "p".into(),
                    hidden_fields: false,
                },
                ..ok.clone()
            },
            ResourceWeb {
                auth: WebAuth::Form {
                    path: "/login".into(),
                    username_field: "u".into(),
                    password_field: "u".into(),
                    hidden_fields: false,
                },
                ..ok.clone()
            },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
        let parsed: ResourceWeb = serde_json::from_str(
            r#"{"origins":["https://sw.example"],"auth":{"kind":"header","name":"Authorization","prefix":"Bearer "}}"#,
        )
        .unwrap();
        assert_eq!(parsed.auth.kind(), "header");
        assert_eq!(
            WebAuth::stored(parsed.auth.kind(), &parsed.auth.params()),
            Some(parsed.auth.clone())
        );
        for auth in [
            WebAuth::None {},
            WebAuth::Basic {},
            WebAuth::Form {
                path: "/login".into(),
                username_field: "user".into(),
                password_field: "pass".into(),
                hidden_fields: false,
            },
            WebAuth::Form {
                path: "/login".into(),
                username_field: "user".into(),
                password_field: "pass".into(),
                hidden_fields: true,
            },
        ] {
            assert_eq!(WebAuth::stored(auth.kind(), &auth.params()), Some(auth));
        }
        assert!(
            serde_json::from_str::<WebAuth>(r#"{"kind":"basic","other":1}"#).is_err(),
            "unknown field"
        );
        assert!(serde_json::from_str::<WebAuth>(r#"{"kind":"ntlm"}"#).is_err());
        // Off unless asked for, and then said on the wire: an agent that
        // does not know the field refuses the session.
        let form = r#"{"kind":"form","path":"/l","username_field":"u","password_field":"p""#;
        for (more, read) in [("", false), (r#","hidden_fields":true"#, true)] {
            let json = format!("{form}{more}}}");
            let auth: WebAuth = serde_json::from_str(&json).unwrap();
            assert!(matches!(auth, WebAuth::Form { hidden_fields, .. } if hidden_fields == read));
            assert_eq!(serde_json::to_string(&auth).unwrap(), json);
            assert_eq!(
                auth.audit_name(),
                if read { "form_hidden_fields" } else { "form" }
            );
        }
    }

    #[test]
    fn web_settings_are_checked() {
        let ok = ResourceWeb {
            origins: vec![
                "https://bmc.example".into(),
                "https://bmc.example:8443".into(),
            ],
            spki_sha256: vec!["a".repeat(64), "b".repeat(64)],
            mode: WebMode::Proxy,
            tls12: true,
            paths: vec!["/ui".into()],
            auth: WebAuth::Basic {},
        };
        assert!(ok.check().is_ok());
        let parsed: ResourceWeb =
            serde_json::from_str(r#"{"origins":["https://sw.example"]}"#).unwrap();
        assert_eq!(parsed.mode, WebMode::Proxy);
        assert!(!parsed.tls12 && parsed.paths.is_empty() && parsed.spki_sha256.is_empty());
        for bad in [
            ResourceWeb {
                origins: vec![],
                ..ok.clone()
            },
            ResourceWeb {
                origins: vec!["http://x".into(), "https://y".into()],
                ..ok.clone()
            },
            ResourceWeb {
                origins: vec!["https://a b".into(), "https://y".into()],
                ..ok.clone()
            },
            ResourceWeb {
                origins: vec!["https://x".into(); 17],
                spki_sha256: vec![],
                ..ok.clone()
            },
            ResourceWeb {
                spki_sha256: vec!["a".repeat(64)],
                ..ok.clone()
            },
            ResourceWeb {
                spki_sha256: vec!["A".repeat(64), "b".repeat(64)],
                ..ok.clone()
            },
            ResourceWeb {
                paths: vec!["ui".into()],
                ..ok.clone()
            },
            ResourceWeb {
                paths: vec!["/a".into(); 33],
                ..ok.clone()
            },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
        assert_eq!(WebMode::parse("isolated"), Some(WebMode::Isolated));

        assert_eq!(WebMode::parse("Proxy"), None);
        let r = NewResource::parse(
            br#"{"name":"bmc","host":"bmc.example","port":443,"group":"lab",
                "web":{"origins":["https://bmc.example"]}}"#,
        )
        .unwrap();
        assert!(r.web.is_some() && r.ssh_host_key.is_none());
    }

    #[test]
    fn catalog_is_checked() {
        let catalog = Catalog {
            items: vec![CatalogItem {
                resource: "srv-lab01".into(),
                account: "root".into(),
                accesses: vec![access(Protocol::Ssh), access(Protocol::Rdp)],
                display_name: Some("Serveur du laboratoire".into()),
                supervised: false,
                start_url: None,
            }],
            truncated: false,
            policy_version: 7,
        };
        let body = serde_json::to_vec(&catalog).unwrap();
        assert_eq!(Catalog::parse(&body).unwrap(), catalog);

        let mut unsorted = catalog.clone();
        unsorted.items[0].accesses.reverse();
        assert!(Catalog::parse(&serde_json::to_vec(&unsorted).unwrap()).is_err());
        for bad in ["", " a", "a\u{202e}b", "a\nb", &"é".repeat(65)] {
            let mut named = catalog.clone();
            named.items[0].display_name = Some(bad.to_owned());
            assert!(
                Catalog::parse(&serde_json::to_vec(&named).unwrap()).is_err(),
                "{bad:?}"
            );
        }
        let mut twice = catalog.clone();
        twice.items[0].accesses = vec![access(Protocol::Ssh), access(Protocol::Ssh)];
        assert!(Catalog::parse(&serde_json::to_vec(&twice).unwrap()).is_err());
        let mut empty = catalog.clone();
        empty.items[0].accesses.clear();
        assert!(Catalog::parse(&serde_json::to_vec(&empty).unwrap()).is_err());
        // Out of its window: no length, and said so.
        let mut closed = catalog.clone();
        closed.items[0].accesses[1].max_session_secs = 0;
        assert!(Catalog::parse(&serde_json::to_vec(&closed).unwrap()).is_err());
        closed.items[0].accesses[1].window_closed = true;
        let body = serde_json::to_vec(&closed).unwrap();
        assert_eq!(Catalog::parse(&body).unwrap(), closed);
        closed.items[0].accesses[1].max_session_secs = 60;
        assert!(Catalog::parse(&serde_json::to_vec(&closed).unwrap()).is_err());
        // From another network: the same, and never both.
        let mut elsewhere = catalog.clone();
        elsewhere.items[0].accesses[1].elsewhere = true;
        assert!(Catalog::parse(&serde_json::to_vec(&elsewhere).unwrap()).is_err());
        elsewhere.items[0].accesses[1].max_session_secs = 0;
        let body = serde_json::to_vec(&elsewhere).unwrap();
        assert_eq!(Catalog::parse(&body).unwrap(), elsewhere);
        elsewhere.items[0].accesses[1].window_closed = true;
        assert!(Catalog::parse(&serde_json::to_vec(&elsewhere).unwrap()).is_err());
        let mut bad = catalog;
        bad.items[0].resource = "Srv".into();
        assert!(Catalog::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
        assert!(
            Catalog::parse(br#"{"items":[],"truncated":false,"policy_version":1,"x":1}"#).is_err()
        );
        assert!(Catalog::parse(br#"{"items":[],"truncated":false,"policy_version":1}"#).is_ok());
    }

    #[test]
    fn the_filter_is_one_bounded_q() {
        assert_eq!(catalog_filter(None), Ok(None));
        assert_eq!(catalog_filter(Some("")), Ok(None));
        assert_eq!(catalog_filter(Some("q=")), Ok(None));
        assert_eq!(catalog_filter(Some("q=srv")), Ok(Some("srv".into())));
        assert_eq!(
            catalog_filter(Some("q=srv+lab%C3%A9")),
            Ok(Some("srv labé".into()))
        );
        for bad in [
            "x=1",
            "q=a&q=b",
            "q=a&x=1",
            "q=%zz",
            "q=%c3",
            "q=%0a",
            &format!("q={}", "a".repeat(65)),
        ] {
            assert!(catalog_filter(Some(bad)).is_err(), "{bad}");
        }
        assert!(catalog_filter(Some(&format!("q={}", "é".repeat(64)))).is_ok());
    }

    #[test]
    fn the_replay_reason_is_one_bounded_parameter() {
        assert_eq!(replay_reason(None), Ok(None));
        assert_eq!(replay_reason(Some("")), Ok(None));
        assert_eq!(replay_reason(Some("reason=")), Ok(None));
        assert_eq!(replay_reason(Some("reason=+++")), Ok(None));
        assert_eq!(
            replay_reason(Some("reason=+incident+INC-4211+%C3%A9t%C3%A9+")),
            Ok(Some("incident INC-4211 été".into()))
        );
        for bad in [
            "x=1",
            "reason=incident+42&reason=incident+43",
            "reason=incident+42&x=1",
            "reason=%zz",
            "reason=incident%0a42",
            "reason=court",
            &format!("reason={}", "a".repeat(257)),
        ] {
            assert!(replay_reason(Some(bad)).is_err(), "{bad}");
        }
        assert!(replay_reason(Some(&format!("reason={}", "é".repeat(256)))).is_ok());
    }

    #[test]
    fn the_recording_query_has_a_reason_and_a_window() {
        assert_eq!(recording_query(None), Ok(RecordingQuery::default()));
        assert_eq!(
            recording_query(Some("from=0.0")),
            Ok(RecordingQuery {
                reason: None,
                from: Some((0, 0))
            })
        );
        assert_eq!(
            recording_query(Some("reason=incident+INC-4211&from=4194332.64")),
            Ok(RecordingQuery {
                reason: Some("incident INC-4211".into()),
                from: Some((4_194_332, 64))
            })
        );
        assert_eq!(
            recording_query(Some("from=18446744073709551615.1")).map(|q| q.from),
            Ok(Some((u64::MAX, 1)))
        );
        for bad in [
            "from=1",
            "from=.1",
            "from=1.",
            "from=01.1",
            "from=-1.0",
            "from=1.2.3",
            "from=18446744073709551616.0",
            "from=1.0&from=2.0",
            "from=+1.0",
            "x=1",
            "reason=court&from=0.0",
        ] {
            assert!(recording_query(Some(bad)).is_err(), "{bad}");
        }
        // The reason alone, as before.
        assert!(replay_reason(Some("from=0.0")).is_err());
    }

    proptest::proptest! {
        #[test]
        fn replay_reasons_round_trip(reason in "[a-zA-Z0-9éà][a-zA-Z0-9éà ,.-]{8,250}[a-zA-Z0-9éà]") {
            let encoded: String = reason
                .bytes()
                .map(|b| match b {
                    b' ' => "+".to_owned(),
                    b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' => char::from(b).to_string(),
                    _ => format!("%{b:02X}"),
                })
                .collect();
            let parsed = replay_reason(Some(&format!("reason={encoded}")));
            proptest::prop_assert_eq!(parsed, Ok(Some(reason)));
        }
    }

    #[test]
    fn administration_messages_are_checked() {
        assert!(NewResource::parse(br#"{"name":"srv-lab02","host":"10.20.0.6","port":22,"group":"lab","ssh_host_key":"ecdsa-sha2-nistp256 AAAA"}"#).is_ok());
        // Pasted from the file with its line ending; two lines stay refused.
        for (key, ok) in [
            ("k\\n", true),
            (" k\\r\\n", true),
            ("\\n", false),
            ("k\\nk", false),
        ] {
            let body = format!(
                r#"{{"name":"srv","host":"h","port":22,"group":"lab","ssh_host_key":"{key}"}}"#
            );
            assert_eq!(NewResource::parse(body.as_bytes()).is_ok(), ok, "{key}");
        }
        // A Windows target without SSH, pinned or validated by PKI.
        let fp = "ab".repeat(32);
        let rdp = format!(
            r#"{{"name":"win01","host":"10.20.0.7","port":22,"group":"lab","rdp":{{"port":3389,"target_name":"win01.corp.example","certificate_sha256":"{fp}","mode":"restricted_admin"}}}}"#
        );
        let parsed = NewResource::parse(rdp.as_bytes()).unwrap();
        assert_eq!(parsed.rdp.unwrap().mode, RdpMode::RestrictedAdmin);
        let rdp = br#"{"name":"w","host":"h","port":22,"group":"lab","rdp":{"port":3389,"mode":"delegation"}}"#;
        assert!(NewResource::parse(rdp).is_ok());
        for bad in [
            // Neither SSH nor RDP.
            r#"{"name":"w","host":"h","port":22,"group":"lab"}"#.to_owned(),
            r#"{"name":"w","host":"h","port":22,"group":"lab","rdp":{"port":0,"mode":"delegation"}}"#.to_owned(),
            r#"{"name":"w","host":"h","port":22,"group":"lab","rdp":{"port":3389,"mode":"none"}}"#.to_owned(),
            r#"{"name":"w","host":"h","port":22,"group":"lab","rdp":{"port":3389,"mode":"delegation","target_name":"-w"}}"#.to_owned(),
            format!(r#"{{"name":"w","host":"h","port":22,"group":"lab","rdp":{{"port":3389,"mode":"delegation","certificate_sha256":"{}"}}}}"#, "AB".repeat(32)),
        ] {
            assert!(NewResource::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        for m in [
            RdpMode::Delegation,
            RdpMode::RestrictedAdmin,
            RdpMode::Entra,
        ] {
            assert_eq!(RdpMode::parse(m.as_str()), Some(m));
        }
        for bad in [
            br#"{"name":"Srv","host":"h","port":22,"group":"lab","ssh_host_key":"k"}"#.as_slice(),
            br#"{"name":"srv","host":"a b","port":22,"group":"lab","ssh_host_key":"k"}"#,
            br#"{"name":"srv","host":"h","port":0,"group":"lab","ssh_host_key":"k"}"#,
            br#"{"name":"srv","host":"h","port":70000,"group":"lab","ssh_host_key":"k"}"#,
            br#"{"name":"srv","host":"h","port":22,"group":"Lab","ssh_host_key":"k"}"#,
            br#"{"name":"srv","host":"h","port":22,"group":"lab","ssh_host_key":""}"#,
            br#"{"name":"srv","host":"h","port":22,"group":"lab","ssh_host_key":"k","x":1}"#,
        ] {
            assert!(
                NewResource::parse(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(parse_account(br#"{"resource":"srv","account":"root"}"#).is_ok());
        assert!(parse_account(br#"{"resource":"srv","account":" root"}"#).is_err());
        assert!(NewAccountGroup::parse(br#"{"name":"web_admins"}"#).is_ok());
        assert!(NewAccountGroup::parse(br#"{"name":"-x"}"#).is_err());
        assert!(
            AccountGroupMember::parse(br#"{"group":"g","resource":"srv","account":"root"}"#)
                .is_ok()
        );
        assert!(
            AccountGroupMember::parse(br#"{"group":"g","resource":"SRV","account":"root"}"#)
                .is_err()
        );
        assert!(Created::parse(format!(r#"{{"id":"{ID}"}}"#).as_bytes()).is_ok());
        assert!(Created::parse(br#"{"id":"x"}"#).is_err());
    }

    #[test]
    fn the_inventory_is_checked() {
        let view = InventoryView {
            gateway_groups: vec!["lab".into()],
            resources: vec![ResourceItem {
                name: "srv-lab01".into(),
                host: "10.20.0.5".into(),
                port: 22,
                group: "lab".into(),
                host_key_pinned: true,
                rdp: Some(ResourceRdp {
                    port: 3389,
                    target_name: Some("srv-lab01.corp.example".into()),
                    certificate_sha256: None,
                    mode: RdpMode::Delegation,
                }),
                web: Some(ResourceWeb {
                    origins: vec!["https://10.20.0.5".into(), "https://10.20.0.5:8443".into()],
                    spki_sha256: vec![],
                    mode: WebMode::Proxy,
                    tls12: false,
                    paths: vec!["/ui".into()],
                    auth: WebAuth::None {},
                }),
                vnc: Some(ResourceVnc {
                    port: 5900,
                    security: VncSecurity::Vencrypt,
                    target_name: Some("srv-lab01.corp.example".into()),
                    certificate_sha256: None,
                    legacy: vec![],
                    credentials: VncCredentials::Password,
                }),
                accounts: vec!["root".into()],
                display_name: None,
            }],
            account_groups: vec![AccountGroupItem {
                name: "linux".into(),
                members: vec![AccountRef {
                    resource: "srv-lab01".into(),
                    account: "root".into(),
                }],
            }],
            truncated: false,
        };
        let body = serde_json::to_vec(&view).unwrap();
        assert_eq!(InventoryView::parse(&body).unwrap(), view);
        let mut bad = view;
        bad.resources[0].port = 0;
        assert!(InventoryView::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
    }

    #[test]
    fn vnc_settings_are_checked() {
        use VncCredentials as C;
        use VncLegacy as L;
        use VncSecurity as S;
        let vnc = |security, legacy: Vec<VncLegacy>, credentials| ResourceVnc {
            port: 5900,
            security,
            target_name: None,
            certificate_sha256: None,
            legacy,
            credentials,
        };
        for ok in [
            vnc(S::Vencrypt, vec![], C::None),
            vnc(S::Vencrypt, vec![], C::Password),
            vnc(S::Vencrypt, vec![], C::Account),
            vnc(S::Legacy, vec![L::VncAuth], C::Password),
            vnc(S::Legacy, vec![L::Ard, L::Plain], C::Account),
            vnc(S::Legacy, vec![L::None], C::None),
            ResourceVnc {
                target_name: Some("kvm01.corp.example".into()),
                certificate_sha256: Some("ab".repeat(32)),
                ..vnc(S::Vencrypt, vec![], C::Password)
            },
        ] {
            assert_eq!(ok.check(), Ok(()), "{ok:?}");
        }
        for bad in [
            ResourceVnc {
                port: 0,
                ..vnc(S::Vencrypt, vec![], C::None)
            },
            // VeNCrypt never falls back to a legacy type.
            vnc(S::Vencrypt, vec![L::VncAuth], C::Password),
            vnc(S::Legacy, vec![], C::Password),
            vnc(S::Legacy, vec![L::VncAuth, L::VncAuth], C::Password),
            // Each type declared can be played with the credentials.
            vnc(S::Legacy, vec![L::VncAuth], C::Account),
            vnc(S::Legacy, vec![L::Ard, L::None], C::Account),
            vnc(S::Legacy, vec![L::None], C::Password),
            ResourceVnc {
                certificate_sha256: Some("ab".repeat(32)),
                ..vnc(S::Legacy, vec![L::VncAuth], C::Password)
            },
            ResourceVnc {
                certificate_sha256: Some("AB".repeat(32)),
                ..vnc(S::Vencrypt, vec![], C::None)
            },
            ResourceVnc {
                target_name: Some("-kvm".into()),
                ..vnc(S::Vencrypt, vec![], C::None)
            },
        ] {
            assert!(bad.check().is_err(), "{bad:?}");
        }
        let body = br#"{"name":"kvm01","host":"10.20.0.9","port":22,"group":"lab","vnc":{"port":5900,"security":"legacy","legacy":["vnc_auth"],"credentials":"password"}}"#;
        let parsed = NewResource::parse(body).unwrap();
        assert_eq!(parsed.vnc.unwrap().legacy, vec![L::VncAuth]);
        assert!(NewResource::parse(br#"{"name":"kvm01","host":"10.20.0.9","port":22,"group":"lab","vnc":{"port":5900,"security":"legacy","legacy":["des"],"credentials":"password"}}"#).is_err());
        for l in VncLegacy::ALL {
            assert_eq!(VncLegacy::parse(l.as_str()), Some(l));
        }
        for s in [S::Vencrypt, S::Legacy] {
            assert_eq!(VncSecurity::parse(s.as_str()), Some(s));
        }
        for c in [C::None, C::Password, C::Account] {
            assert_eq!(VncCredentials::parse(c.as_str()), Some(c));
        }
    }

    #[test]
    fn an_emergency_access_is_offered_out_of_the_window_only() {
        let parse = |access: CatalogAccess| {
            Catalog::parse(
                &serde_json::to_vec(&Catalog {
                    items: vec![CatalogItem {
                        resource: "srv".into(),
                        account: "root".into(),
                        accesses: vec![access],
                        display_name: None,
                        supervised: false,
                        start_url: None,
                    }],
                    truncated: false,
                    policy_version: 1,
                })
                .unwrap(),
            )
        };
        let closed = CatalogAccess {
            max_session_secs: 0,
            window_closed: true,
            emergency_secs: Some(3_600),
            ..access(Protocol::Ssh)
        };
        assert!(parse(closed).is_ok());
        assert!(
            parse(CatalogAccess {
                emergency_secs: Some(0),
                ..closed
            })
            .is_err()
        );
        assert!(
            parse(CatalogAccess {
                emergency_secs: Some(3_600),
                ..access(Protocol::Ssh)
            })
            .is_err()
        );
    }

    #[test]
    fn sessions_are_checked() {
        let open = AccessSessionItem {
            id: ID.into(),
            resource: "srv-lab01".into(),
            account: "root".into(),
            protocol: Protocol::Ssh,
            channel: SessionChannel::Web,
            opened_at: 100,
            closed_at: None,
            end: None,
            recording: Some(Recording::Recording),
            user: None,
            display_name: None,
            emergency: false,
            isolated: false,
        };
        let closed = AccessSessionItem {
            closed_at: Some(160),
            end: Some(SessionEnd::Revoked),
            recording: Some(Recording::Sealed),
            ..open.clone()
        };
        let list = AccessSessionList {
            sessions: vec![closed.clone(), open.clone()],
        };
        let body = serde_json::to_vec(&list).unwrap();
        assert!(!String::from_utf8_lossy(&body).contains("\"user\""));
        assert_eq!(AccessSessionList::parse(&body).unwrap(), list);
        // The list of the audit role names the user of each session.
        let audited = AccessSessionList {
            sessions: vec![AccessSessionItem {
                user: Some("alice".into()),
                ..closed.clone()
            }],
        };
        let body = serde_json::to_vec(&audited).unwrap();
        assert_eq!(AccessSessionList::parse(&body).unwrap(), audited);
        for bad in [
            AccessSessionItem {
                user: Some("bad name\n".into()),
                ..closed.clone()
            },
            AccessSessionItem {
                end: None,
                ..closed.clone()
            },
            AccessSessionItem {
                closed_at: Some(99),
                ..closed.clone()
            },
            AccessSessionItem {
                id: "x".into(),
                ..open.clone()
            },
        ] {
            let body = serde_json::to_vec(&AccessSessionList {
                sessions: vec![bad],
            })
            .unwrap();
            assert!(AccessSessionList::parse(&body).is_err());
        }
        assert_eq!(SessionEnd::of_reason("idle"), SessionEnd::Idle);
        assert_eq!(SessionEnd::of_reason("fermée"), SessionEnd::Closed);
        assert_eq!(SessionEnd::of_reason("révoquée"), SessionEnd::Revoked);
        assert_eq!(SessionEnd::of_reason("inactive"), SessionEnd::Idle);
        assert_eq!(SessionEnd::of_reason("fin normale"), SessionEnd::Other);
        assert_eq!(
            SessionEnd::of_reason("coupée par un superviseur"),
            SessionEnd::Cut
        );
        assert_eq!(SessionEnd::of_reason("coupée (cut)"), SessionEnd::Cut);
        assert_eq!(
            SessionEnd::of_reason("coupée (expired)"),
            SessionEnd::Expired
        );
        assert_eq!(
            SessionEnd::of_reason("durée maximale atteinte"),
            SessionEnd::Expired
        );
        assert_eq!(Recording::parse("sealed"), Some(Recording::Sealed));
        assert_eq!(Recording::parse("x"), None);
        for p in Protocol::ALL {
            assert_eq!(Protocol::parse(p.as_str()), Some(p));
        }
    }
}
