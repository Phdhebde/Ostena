//! Messages of the access requests and of the access windows (`/api/v1`,
//! ADR-0031, §§ 1 and 8): a user asks for an access out of its window or
//! out of any right, a second account with the role `policy` approves or
//! denies it; the windows are listed and created by the role `policy`.
//!
//! Strict JSON, as [`super::web`]: unknown or duplicate fields, a body over
//! its bound or a field out of bounds are refused. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::login::{is_account, is_resource, is_username, is_uuid};
use super::portal::{Protocol, is_group};
use super::web::{MAX_BODY, WireError};
use crate::ticket::{MAX_FORMAT_TEXT, MAX_FORMATS, is_ticket};

/// Shortest reason of a request or of a decision, in characters, white
/// space at either end not counted.
pub const MIN_REASON_CHARS: usize = 10;
/// Longest reason, in characters.
pub const MAX_REASON_CHARS: usize = 500;
/// Shortest access asked, seconds (15 min).
pub const MIN_DURATION_SECS: u32 = 900;
/// Longest access asked, seconds (12 h, the longest session of a rule).
pub const MAX_DURATION_SECS: u32 = 43_200;
/// How far ahead a range may start, seconds (7 days).
pub const MAX_AHEAD_SECS: u64 = 7 * 86_400;
/// Most requests in one list.
pub const MAX_LISTED_REQUESTS: usize = 100;
/// Largest response of a list of requests: [`MAX_LISTED_REQUESTS`]
/// requests with their names and reasons at their longest.
pub const MAX_REQUESTS_BODY: usize = 1024 * 1024;
/// The most approvals a request may need (ADR-0039).
pub const MAX_APPROVALS: u8 = 2;
/// Most approvals listed with a request: beyond [`MAX_APPROVALS`], those of
/// approvers who lost their role meanwhile.
pub const MAX_LISTED_APPROVALS: usize = 8;

/// The functions a request may ask for with `protocol`, as the rules name
/// them: those its accesses can carry (ADR-0022).
pub const fn functions_of(protocol: Protocol) -> &'static [&'static str] {
    match protocol {
        Protocol::Ssh => &[
            "transfer",
            "port-forwarding",
            "agent-forwarding",
            "x11-forwarding",
        ],
        Protocol::Rdp => &[
            "clipboard-to-target",
            "clipboard-from-target",
            "drive-redirection",
            "transfer",
            "upload",
            "download",
        ],
        Protocol::Vnc => &["clipboard-to-target", "clipboard-from-target"],
        // The clipboard: that of an isolated browser (ADR-0013). An
        // application behind the proxy has none that a right could stop.
        Protocol::Web => &[
            "upload",
            "download",
            "write",
            "clipboard-to-target",
            "clipboard-from-target",
        ],
    }
}

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8], max: usize) -> Result<T, WireError> {
    if body.len() > max {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

/// A reason: [`MIN_REASON_CHARS`] to [`MAX_REASON_CHARS`] characters once
/// trimmed, no control character but the line feed.
pub fn is_reason(s: &str) -> bool {
    let trimmed = s.trim();
    (MIN_REASON_CHARS..=MAX_REASON_CHARS).contains(&trimmed.chars().count())
        && s.chars().count() <= MAX_REASON_CHARS
        && !s.chars().any(|c| c.is_control() && c != '\n')
}

/// Each function once.
fn are_distinct(functions: &[String]) -> bool {
    functions
        .iter()
        .enumerate()
        .all(|(i, f)| !functions[..i].contains(f))
}

/// Whether the functions asked mean something with `protocol`. With RDP, a
/// file goes through a drive of the workstation and a drive only serves
/// files (ADR-0022): one without the other would be approved for nothing.
fn check_functions(protocol: Protocol, functions: &[String]) -> Result<(), WireError> {
    let known = functions_of(protocol);
    if !are_distinct(functions) || !functions.iter().all(|f| known.contains(&f.as_str())) {
        return Err(WireError::Field("functions", function_rule(protocol)));
    }
    let has = |names: &[&str]| functions.iter().any(|f| names.contains(&f.as_str()));
    if protocol == Protocol::Rdp
        && has(&["drive-redirection"]) != has(&["transfer", "upload", "download"])
    {
        return Err(WireError::Field(
            "functions",
            "en RDP, drive-redirection va avec transfer, upload ou download",
        ));
    }
    Ok(())
}

const fn function_rule(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Ssh => {
            "transfer, port-forwarding, agent-forwarding, x11-forwarding, une fois chacune"
        }
        Protocol::Rdp => {
            "clipboard-to-target, clipboard-from-target, drive-redirection, transfer, upload, \
             download, une fois chacune"
        }
        Protocol::Vnc => "clipboard-to-target, clipboard-from-target, une fois chacune",
        Protocol::Web => {
            "upload, download, write, clipboard-to-target, clipboard-from-target, une fois chacune"
        }
    }
}

const REASON_RULE: &str = "10 à 500 caractères, sans caractère de contrôle";

const TICKET_RULE: &str = "1 à 64 lettres, chiffres et « - _ . : / »";

/// Browser → core: `POST /api/v1/access-requests`, an access asked for an
/// account, a protocol and a range, with its reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAccessRequest {
    /// The resource.
    pub resource: String,
    /// The account on the resource.
    pub account: String,
    /// The protocol.
    pub protocol: Protocol,
    /// Functions beyond the terminal, the commands, the desktop and the
    /// reading of a web application, among [`functions_of`] the protocol;
    /// none by default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<String>,
    /// Start of the range, Unix seconds, at most [`MAX_AHEAD_SECS`] ahead;
    /// absent, the range starts at the approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<u64>,
    /// Length of the range, [`MIN_DURATION_SECS`] to
    /// [`MAX_DURATION_SECS`].
    pub duration_secs: u32,
    /// Why.
    pub reason: String,
    /// The number of the ticket, under a format of the core (ADR-0039);
    /// required by some accesses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
}

impl NewAccessRequest {
    /// Parses and checks a request body. The start against the clock is
    /// checked by the core.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body, MAX_BODY)?;
        if !is_resource(&r.resource) {
            return Err(WireError::Field(
                "resource",
                "[a-z0-9][a-z0-9.-], 1 à 63 octets",
            ));
        }
        if !is_account(&r.account) {
            return Err(WireError::Field(
                "account",
                "1 à 256 octets, sans caractère de contrôle ni espace aux extrémités",
            ));
        }
        check_functions(r.protocol, &r.functions)?;
        if r.starts_at == Some(0) {
            return Err(WireError::Field("starts_at", "instant Unix non nul"));
        }
        if !(MIN_DURATION_SECS..=MAX_DURATION_SECS).contains(&r.duration_secs) {
            return Err(WireError::Field("duration_secs", "900 à 43 200 secondes"));
        }
        if !is_reason(&r.reason) {
            return Err(WireError::Field("reason", REASON_RULE));
        }
        if r.ticket.as_deref().is_some_and(|t| !is_ticket(t)) {
            return Err(WireError::Field("ticket", TICKET_RULE));
        }
        Ok(r)
    }
}

/// Why the request was admitted: what the decision point would have
/// answered at its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestBasis {
    /// A rule allows it, out of its window (`POL-E007`).
    OutsideWindow,
    /// No rule allows it (`POL-E001`).
    NoRule,
}

impl RequestBasis {
    /// The name stored and sent.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutsideWindow => "outside_window",
            Self::NoRule => "no_rule",
        }
    }

    /// The basis of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::OutsideWindow, Self::NoRule]
            .into_iter()
            .find(|b| b.as_str() == name)
    }
}

/// Where a request stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestState {
    /// Waiting for a decision.
    Pending,
    /// Approved: an allowing rule covers its range.
    Approved,
    /// Denied, with a reason.
    Denied,
    /// Not decided in time, or its range passed.
    Expired,
    /// Withdrawn by the requester.
    Cancelled,
}

impl RequestState {
    /// Every state.
    pub const ALL: [Self; 5] = [
        Self::Pending,
        Self::Approved,
        Self::Denied,
        Self::Expired,
        Self::Cancelled,
    ];

    /// The name stored and sent.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    /// The state of `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == name)
    }
}

/// One approval of a request (ADR-0039).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestApproval {
    /// Who (user name).
    pub approver: String,
    /// When, Unix seconds.
    pub approved_at: u64,
    /// Their word, if they left one.
    pub reason: Option<String>,
}

/// One access request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequestItem {
    /// The request (canonical UUID).
    pub id: String,
    /// Who asked (user name).
    pub requester: String,
    /// The resource.
    pub resource: String,
    /// The display name of the resource, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The account on the resource.
    pub account: String,
    /// The protocol.
    pub protocol: Protocol,
    /// Functions asked.
    pub functions: Vec<String>,
    /// Start asked, Unix seconds; `null`: at the approval.
    pub starts_at: Option<u64>,
    /// Length asked, seconds.
    pub duration_secs: u32,
    /// Why.
    pub reason: String,
    /// Out of its window, or out of any rule.
    pub basis: RequestBasis,
    /// Where it stands.
    pub state: RequestState,
    /// When it was asked, Unix seconds.
    pub created_at: u64,
    /// When it expires if nobody decides, Unix seconds.
    pub expires_at: u64,
    /// Who approved or denied it (user name).
    pub decided_by: Option<String>,
    /// When, Unix seconds.
    pub decided_at: Option<u64>,
    /// The reason of the decision (always given for a denial).
    pub decision_reason: Option<String>,
    /// Range of the rule an approval created, Unix seconds.
    pub valid_from: Option<u64>,
    /// Its end.
    pub valid_until: Option<u64>,
    /// How many approvals by different people it needs, 1 to
    /// [`MAX_APPROVALS`].
    pub approvals_required: u8,
    /// The approvals given, oldest first. While it is pending, only those
    /// that still count: the approver is active and holds the role
    /// `policy`.
    pub approvals: Vec<RequestApproval>,
    /// The number of its ticket, if one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
}

impl AccessRequestItem {
    fn check(&self) -> Result<(), WireError> {
        if !is_uuid(&self.id) {
            return Err(WireError::Field("id", "UUID canonique attendu"));
        }
        if !is_username(&self.requester)
            || self.decided_by.as_deref().is_some_and(|d| !is_username(d))
        {
            return Err(WireError::Field("requester", "nom d'utilisateur attendu"));
        }
        if !is_resource(&self.resource) || !is_account(&self.account) {
            return Err(WireError::Field("resource", "ressource ou compte invalide"));
        }
        // Not against the protocol: a request kept from an earlier version
        // may name one that means nothing with it.
        if !are_distinct(&self.functions)
            || !self.functions.iter().all(|f| {
                Protocol::ALL
                    .iter()
                    .any(|p| functions_of(*p).contains(&f.as_str()))
            })
        {
            return Err(WireError::Field("functions", "fonctions connues, une fois"));
        }
        if !(1..=MAX_APPROVALS).contains(&self.approvals_required)
            || self.approvals.len() > MAX_LISTED_APPROVALS
            || self.approvals.iter().any(|a| {
                !is_username(&a.approver) || a.reason.as_deref().is_some_and(|r| !is_reason(r))
            })
        {
            return Err(WireError::Field(
                "approvals",
                "1 ou 2 approbations demandées, 8 citées au plus",
            ));
        }
        if self.ticket.as_deref().is_some_and(|t| !is_ticket(t)) {
            return Err(WireError::Field("ticket", TICKET_RULE));
        }
        if !(MIN_DURATION_SECS..=MAX_DURATION_SECS).contains(&self.duration_secs) {
            return Err(WireError::Field("duration_secs", "900 à 43 200 secondes"));
        }
        if !is_reason(&self.reason)
            || self
                .decision_reason
                .as_deref()
                .is_some_and(|r| !is_reason(r))
        {
            return Err(WireError::Field("reason", REASON_RULE));
        }
        let decided = matches!(self.state, RequestState::Approved | RequestState::Denied);
        if decided != self.decided_by.is_some()
            || decided != self.decided_at.is_some()
            || (self.state == RequestState::Denied && self.decision_reason.is_none())
            || (self.state == RequestState::Approved)
                != (self.valid_from.is_some() && self.valid_until.is_some())
            || self
                .valid_from
                .zip(self.valid_until)
                .is_some_and(|(f, u)| u <= f)
            || self.expires_at <= self.created_at
        {
            return Err(WireError::Field(
                "state",
                "décision et plage cohérentes avec l'état",
            ));
        }
        Ok(())
    }
}

/// Core → browser: `GET /api/v1/access-requests` (the requests of the
/// user) and `GET /api/v1/approvals` (the pending requests of the others,
/// role `policy`), most recent first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequestList {
    /// At most [`MAX_LISTED_REQUESTS`].
    pub requests: Vec<AccessRequestItem>,
    /// The formats of the ticket numbers (ADR-0039), with the requests of
    /// the user: absent when no request takes a ticket.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ticket_formats: Vec<String>,
}

impl AccessRequestList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_bounded(body, MAX_REQUESTS_BODY)?;
        if list.requests.len() > MAX_LISTED_REQUESTS {
            return Err(WireError::Field("requests", "100 demandes au plus"));
        }
        for r in &list.requests {
            r.check()?;
        }
        if list.ticket_formats.len() > MAX_FORMATS
            || list
                .ticket_formats
                .iter()
                .any(|f| f.is_empty() || f.len() > MAX_FORMAT_TEXT)
        {
            return Err(WireError::Field("ticket_formats", "8 formats au plus"));
        }
        Ok(list)
    }
}

/// Browser → core: `POST /api/v1/approvals/{id}/approve` or `…/deny`, the
/// reason of the decision, mandatory for a denial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestDecision {
    /// Why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl RequestDecision {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let d: Self = parse_bounded(body, MAX_BODY)?;
        if d.reason.as_deref().is_some_and(|r| !is_reason(r)) {
            return Err(WireError::Field("reason", REASON_RULE));
        }
        Ok(d)
    }
}

// ------------------------------------------------------------ the windows

/// Most windows in one list.
pub const MAX_LISTED_SCHEDULES: usize = 500;
/// Largest response of the list of windows.
pub const MAX_SCHEDULES_BODY: usize = 2 * 1024 * 1024;
/// Most ranges of a window.
pub const MAX_SLOTS: usize = 64;
/// Longest range as written (`mon,tue,wed,thu,fri,sat,sun/00:00-24:00`).
pub const MAX_SLOT_TEXT: usize = 48;

/// A range as written (`mon-fri/08:00-18:00`): 1 to [`MAX_SLOT_TEXT`]
/// bytes of printable ASCII; the core parses it.
fn is_slot_text(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SLOT_TEXT && s.bytes().all(|b| b.is_ascii_graphic())
}

/// An IANA zone name as stored: 1 to 64 bytes of letters, digits and
/// `_ + / -`; the core checks it against its embedded database.
pub fn is_zone_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'/' | b'-'))
}

/// A window (ADR-0031, § 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleItem {
    /// Its name.
    pub name: String,
    /// IANA time zone.
    pub time_zone: String,
    /// The zone of the resource of the account, when it has one, replaces
    /// `time_zone`.
    pub target_zone: bool,
    /// The ranges, as written (`mon-fri/08:00-18:00`), 1 to [`MAX_SLOTS`].
    pub slots: Vec<String>,
}

impl ScheduleItem {
    fn check(&self) -> Result<(), WireError> {
        if !is_group(&self.name) {
            return Err(WireError::Field(
                "name",
                "[a-z0-9][a-z0-9._-], 1 à 63 octets",
            ));
        }
        if !is_zone_name(&self.time_zone) {
            return Err(WireError::Field("time_zone", "nom de fuseau IANA attendu"));
        }
        if self.slots.is_empty()
            || self.slots.len() > MAX_SLOTS
            || !self.slots.iter().all(|s| is_slot_text(s))
        {
            return Err(WireError::Field(
                "slots",
                "1 à 64 plages, chacune jours/HH:MM-HH:MM",
            ));
        }
        Ok(())
    }

    /// Parses and checks a request body (`POST /api/v1/admin/schedules`);
    /// the ranges and the zone are checked again by the core.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let s: Self = parse_bounded(body, MAX_BODY)?;
        s.check()?;
        Ok(s)
    }
}

/// Core → browser: `GET /api/v1/admin/schedules`, the windows by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleList {
    /// At most [`MAX_LISTED_SCHEDULES`].
    pub schedules: Vec<ScheduleItem>,
}

impl ScheduleList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_bounded(body, MAX_SCHEDULES_BODY)?;
        if list.schedules.len() > MAX_LISTED_SCHEDULES {
            return Err(WireError::Field("schedules", "500 fenêtres au plus"));
        }
        for s in &list.schedules {
            s.check()?;
        }
        Ok(list)
    }
}

/// Most networks of origin in one list.
pub const MAX_LISTED_NETWORKS: usize = 500;
/// Most prefixes of a network.
pub const MAX_PREFIXES: usize = 32;
/// Longest prefix as written, IPv6 with its length.
pub const MAX_PREFIX_TEXT: usize = 43;

/// A prefix as written (`10.2.0.0/16`): printable ASCII; the core parses it.
fn is_prefix_text(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PREFIX_TEXT
        && s.contains('/')
        && s.bytes().all(|b| b.is_ascii_graphic())
}

/// A network of origin (ADR-0064): a right may be used from there only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkItem {
    /// Its name.
    pub name: String,
    /// The prefixes, 1 to [`MAX_PREFIXES`].
    pub prefixes: Vec<String>,
}

impl NetworkItem {
    fn check(&self) -> Result<(), WireError> {
        if !is_group(&self.name) {
            return Err(WireError::Field(
                "name",
                "[a-z0-9][a-z0-9._-], 1 à 63 octets",
            ));
        }
        if self.prefixes.is_empty()
            || self.prefixes.len() > MAX_PREFIXES
            || !self.prefixes.iter().all(|p| is_prefix_text(p))
        {
            return Err(WireError::Field(
                "prefixes",
                "1 à 32 préfixes, comme 10.2.0.0/16",
            ));
        }
        Ok(())
    }

    /// Parses and checks a request body (`POST /api/v1/admin/networks`);
    /// the prefixes are checked again by the core.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let n: Self = parse_bounded(body, MAX_BODY)?;
        n.check()?;
        Ok(n)
    }
}

/// Core → browser: `GET /api/v1/admin/networks`, the networks by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkList {
    /// At most [`MAX_LISTED_NETWORKS`].
    pub networks: Vec<NetworkItem>,
}

impl NetworkList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_bounded(body, MAX_SCHEDULES_BODY)?;
        if list.networks.len() > MAX_LISTED_NETWORKS {
            return Err(WireError::Field("networks", "500 réseaux au plus"));
        }
        for n in &list.networks {
            n.check()?;
        }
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
    round_trip!(NewAccessRequest::parse);
    round_trip!(AccessRequestList::parse);
    round_trip!(RequestDecision::parse);
    round_trip!(ScheduleItem::parse);
    round_trip!(ScheduleList::parse);
    round_trip!(NetworkItem::parse);
    round_trip!(NetworkList::parse);
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const ID: &str = "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70";

    fn item(state: RequestState) -> AccessRequestItem {
        let decided = matches!(state, RequestState::Approved | RequestState::Denied);
        AccessRequestItem {
            id: ID.into(),
            requester: "alice".into(),
            resource: "srv-lab01".into(),
            display_name: None,
            account: "root".into(),
            protocol: Protocol::Ssh,
            functions: vec!["transfer".into()],
            starts_at: None,
            duration_secs: 3_600,
            reason: "incident 4242 : redémarrage".into(),
            basis: RequestBasis::OutsideWindow,
            state,
            created_at: 1_800_000_000,
            expires_at: 1_800_003_600,
            decided_by: decided.then(|| "bob".into()),
            decided_at: decided.then_some(1_800_000_100),
            decision_reason: (state == RequestState::Denied)
                .then(|| "pas d'incident ouvert".into()),
            valid_from: (state == RequestState::Approved).then_some(1_800_000_100),
            valid_until: (state == RequestState::Approved).then_some(1_800_003_700),
            approvals_required: 2,
            approvals: vec![RequestApproval {
                approver: "carol".into(),
                approved_at: 1_800_000_050,
                reason: Some("vu avec l'astreinte".into()),
            }],
            ticket: Some("INC0012345".into()),
        }
    }

    #[test]
    fn new_requests_are_checked() {
        let ok = br#"{"resource":"srv-lab01","account":"root","protocol":"ssh","duration_secs":3600,"reason":"incident 4242 : redemarrage"}"#;
        let parsed = NewAccessRequest::parse(ok).unwrap();
        assert_eq!(parsed.starts_at, None);
        assert_eq!(parsed.functions, Vec::<String>::new());
        let reason = "x".repeat(500);
        let long = format!(
            r#"{{"resource":"srv","account":"root","protocol":"ssh","functions":["transfer","x11-forwarding"],"starts_at":1800000000,"duration_secs":43200,"reason":"{reason}"}}"#
        );
        assert!(NewAccessRequest::parse(long.as_bytes()).is_ok());
        for bad in [
            r#"{"resource":"srv","account":"root","protocol":"ssh","duration_secs":899,"reason":"incident 4242"}"#.to_owned(),
            r#"{"resource":"srv","account":"root","protocol":"ssh","duration_secs":43201,"reason":"incident 4242"}"#.to_owned(),
            r#"{"resource":"srv","account":"root","protocol":"ssh","duration_secs":900,"reason":"   court   "}"#.to_owned(),
            format!(r#"{{"resource":"srv","account":"root","protocol":"ssh","duration_secs":900,"reason":"{}"}}"#, "x".repeat(501)),
            r#"{"resource":"srv","account":"root","protocol":"ssh","duration_secs":900,"reason":"incident\t4242"}"#.to_owned(),
            r#"{"resource":"srv","account":"root","protocol":"ssh","duration_secs":900,"reason":"incident 4242","functions":["clipboard"]}"#.to_owned(),
            r#"{"resource":"srv","account":"root","protocol":"ssh","duration_secs":900,"reason":"incident 4242","functions":["transfer","transfer"]}"#.to_owned(),
            r#"{"resource":"srv","account":"root","protocol":"ssh","duration_secs":900,"reason":"incident 4242","starts_at":0}"#.to_owned(),
            r#"{"resource":"SRV","account":"root","protocol":"ssh","duration_secs":900,"reason":"incident 4242"}"#.to_owned(),
            r#"{"resource":"srv","account":" root","protocol":"ssh","duration_secs":900,"reason":"incident 4242"}"#.to_owned(),
            r#"{"resource":"srv","account":"root","protocol":"telnet","duration_secs":900,"reason":"incident 4242"}"#.to_owned(),
            r#"{"resource":"srv","account":"root","protocol":"ssh","duration_secs":900,"reason":"incident 4242","x":1}"#.to_owned(),
        ] {
            assert!(NewAccessRequest::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        // A line feed is admitted in a reason.
        assert!(is_reason("ligne une\nligne deux"));
    }

    #[test]
    fn functions_follow_the_protocol() {
        let parse = |protocol: &str, functions: &str| {
            NewAccessRequest::parse(
                format!(
                    r#"{{"resource":"srv","account":"root","protocol":"{protocol}","functions":[{functions}],"duration_secs":900,"reason":"incident 4242"}}"#
                )
                .as_bytes(),
            )
        };
        for (protocol, functions) in [
            (
                "ssh",
                r#""transfer","port-forwarding","agent-forwarding","x11-forwarding""#,
            ),
            ("rdp", r#""clipboard-to-target""#),
            (
                "rdp",
                r#""clipboard-from-target","drive-redirection","transfer""#,
            ),
            ("rdp", r#""drive-redirection","upload""#),
            ("vnc", r#""clipboard-to-target","clipboard-from-target""#),
            ("web", r#""upload","download","write""#),
            ("web", r#""clipboard-to-target","clipboard-from-target""#),
        ] {
            assert!(parse(protocol, functions).is_ok(), "{protocol} {functions}");
        }
        for (protocol, functions) in [
            ("ssh", r#""clipboard-to-target""#),
            ("ssh", r#""upload""#),
            ("ssh", r#""drive-redirection","transfer""#),
            ("rdp", r#""x11-forwarding""#),
            ("rdp", r#""write""#),
            // A drive serves files, and files go through a drive.
            ("rdp", r#""drive-redirection""#),
            ("rdp", r#""transfer""#),
            ("vnc", r#""drive-redirection","transfer""#),
            ("web", r#""clipboard""#),
            ("web", r#""write","write""#),
            // Both ways are named, and what no agent serves is refused.
            ("rdp", r#""clipboard""#),
            ("rdp", r#""printer-redirection""#),
        ] {
            assert!(
                parse(protocol, functions).is_err(),
                "{protocol} {functions}"
            );
        }
    }

    #[test]
    fn tickets_are_bounded() {
        let parse = |ticket: &str| {
            NewAccessRequest::parse(
                format!(
                    r#"{{"resource":"srv","account":"root","protocol":"ssh","duration_secs":900,"reason":"incident 4242","ticket":{ticket}}}"#
                )
                .as_bytes(),
            )
        };
        assert_eq!(
            parse(r#""CHG-42""#).unwrap().ticket.as_deref(),
            Some("CHG-42")
        );
        assert_eq!(parse("null").unwrap().ticket, None);
        for bad in [
            r#""""#.to_owned(),
            r#""CHG 42""#.to_owned(),
            r#""CHG<42>""#.to_owned(),
            r#""CHG\n42""#.to_owned(),
            format!(r#""{}""#, "1".repeat(65)),
            "42".to_owned(),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn lists_are_coherent_with_their_states() {
        for state in RequestState::ALL {
            assert_eq!(RequestState::parse(state.as_str()), Some(state));
            let list = AccessRequestList {
                requests: vec![item(state)],
                ticket_formats: vec!["INC#{7}".into()],
            };
            let body = serde_json::to_vec(&list).unwrap();
            assert_eq!(AccessRequestList::parse(&body).unwrap(), list, "{state:?}");
        }
        for basis in [RequestBasis::OutsideWindow, RequestBasis::NoRule] {
            assert_eq!(RequestBasis::parse(basis.as_str()), Some(basis));
        }
        let incoherent = [
            AccessRequestItem {
                decided_by: None,
                ..item(RequestState::Approved)
            },
            AccessRequestItem {
                decision_reason: None,
                ..item(RequestState::Denied)
            },
            AccessRequestItem {
                valid_until: None,
                ..item(RequestState::Approved)
            },
            AccessRequestItem {
                valid_from: Some(1),
                valid_until: Some(1),
                ..item(RequestState::Approved)
            },
            AccessRequestItem {
                decided_by: Some("bob".into()),
                ..item(RequestState::Pending)
            },
            AccessRequestItem {
                expires_at: 1_800_000_000,
                ..item(RequestState::Pending)
            },
            AccessRequestItem {
                id: "x".into(),
                ..item(RequestState::Pending)
            },
            AccessRequestItem {
                approvals_required: 0,
                ..item(RequestState::Pending)
            },
            AccessRequestItem {
                approvals_required: 3,
                ..item(RequestState::Pending)
            },
            AccessRequestItem {
                ticket: Some("INC 1".into()),
                ..item(RequestState::Pending)
            },
        ];
        for bad in incoherent {
            let body = serde_json::to_vec(&AccessRequestList {
                requests: vec![bad.clone()],
                ticket_formats: vec![],
            })
            .unwrap();
            assert!(AccessRequestList::parse(&body).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn decisions_and_windows_are_checked() {
        assert_eq!(RequestDecision::parse(b"{}").unwrap().reason, None);
        assert!(RequestDecision::parse(br#"{"reason":"incident 4242 confirme"}"#).is_ok());
        assert!(RequestDecision::parse(br#"{"reason":"court"}"#).is_err());
        assert!(RequestDecision::parse(br#"{"reason":null,"x":1}"#).is_err());
        let ok = br#"{"name":"ouvre","time_zone":"Europe/Paris","target_zone":true,"slots":["mon-fri/08:00-18:00"]}"#;
        assert!(ScheduleItem::parse(ok).is_ok());
        for bad in [
            br#"{"name":"Ouvre","time_zone":"Europe/Paris","target_zone":true,"slots":["mon-fri/08:00-18:00"]}"#.as_slice(),
            br#"{"name":"ouvre","time_zone":"Europe Paris","target_zone":true,"slots":["mon-fri/08:00-18:00"]}"#,
            br#"{"name":"ouvre","time_zone":"Europe/Paris","target_zone":true,"slots":[]}"#,
            br#"{"name":"ouvre","time_zone":"Europe/Paris","target_zone":true,"slots":["mon fri"]}"#,
            br#"{"name":"ouvre","time_zone":"Europe/Paris","slots":["mon-fri/08:00-18:00"]}"#,
        ] {
            assert!(ScheduleItem::parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn networks_are_checked() {
        let item = |name: &str, prefixes: Vec<String>| {
            NetworkItem::parse(
                &serde_json::to_vec(&NetworkItem {
                    name: name.into(),
                    prefixes,
                })
                .unwrap(),
            )
        };
        assert!(item("siege", vec!["10.2.0.0/16".into(), "2001:db8::/32".into()]).is_ok());
        assert!(item("siege", vec!["10.2.0.0/16".into(); MAX_PREFIXES]).is_ok());
        assert!(item("siege", vec!["10.2.0.0/16".into(); MAX_PREFIXES + 1]).is_err());
        assert!(item("siege", vec![]).is_err());
        assert!(item("Siège", vec!["10.2.0.0/16".into()]).is_err());
        assert!(item("siege", vec!["10.2.0.0".into()]).is_err());
        assert!(item("siege", vec!["10.2.0.0 /16".into()]).is_err());
        assert!(item("siege", vec![format!("{}/16", "1".repeat(41))]).is_err());
        assert!(NetworkList::parse(br#"{"networks":[]}"#).is_ok());
        assert!(NetworkList::parse(br#"{"networks":[{"name":"siege","prefixes":[]}]}"#).is_err());
    }

    proptest! {
        #[test]
        fn reasons_are_bounded(s in "\\PC{0,600}") {
            if is_reason(&s) {
                let n = s.trim().chars().count();
                prop_assert!((MIN_REASON_CHARS..=MAX_REASON_CHARS).contains(&n));
            }
        }

        #[test]
        fn the_parsers_never_panic_and_round_trip(data in prop::collection::vec(any::<u8>(), 0..512)) {
            fuzz(&data);
        }

        #[test]
        fn a_well_formed_request_round_trips(
            duration in MIN_DURATION_SECS..=MAX_DURATION_SECS,
            start in prop::option::of(1u64..u64::MAX),
            reason in "[a-zA-Z0-9 ]{10,200}",
        ) {
            prop_assume!(is_reason(&reason));
            let r = NewAccessRequest {
                resource: "srv".into(),
                account: "root".into(),
                protocol: Protocol::Ssh,
                functions: vec![],
                starts_at: start,
                duration_secs: duration,
                reason,
                ticket: None,
            };
            let body = serde_json::to_vec(&r).unwrap();
            prop_assert_eq!(NewAccessRequest::parse(&body).unwrap(), r);
        }
    }
}
