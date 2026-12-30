//! Messages of the administration of the rights (`/api/v1/admin/rights`;
//! ADR-0052, section 5): who may go where, a right to give or to change,
//! and the question "may this person go there?".
//!
//! Strict JSON, as [`super::web`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::listing::Part;
use super::login::{is_resource, is_uuid};
use super::portal::{Protocol, is_group};
use super::web::{MAX_BODY, WireError};

/// Most ends of each side in a question about the rights in place.
pub const MAX_ENDS: usize = 500;
/// Most rights in place told at once.
pub const MAX_IN_PLACE: usize = 2_000;
/// Rows of each side of the map; the last one gathers the others.
pub const MAP_ROWS: usize = 8;
/// Days before its end from which a right ends soon.
pub const SOON_DAYS: u32 = 14;
/// Largest answer of these routes.
pub const MAX_RIGHTS_BODY: usize = 4 * 1024 * 1024;
/// Most functions in a right.
pub const MAX_FUNCTIONS: usize = 10;
/// Sessions of a right, in seconds: the shortest and the longest maximum.
pub const SESSION_BOUNDS: (u32, u32) = (60, 43_200);

/// The functions of a right, as they are stored and sent.
pub const FUNCTIONS: [&str; MAX_FUNCTIONS] = [
    "transfer",
    "port-forwarding",
    "agent-forwarding",
    "x11-forwarding",
    "upload",
    "download",
    "write",
    "clipboard-to-target",
    "clipboard-from-target",
    "drive-redirection",
];

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, WireError> {
    if body.len() > MAX_BODY {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

fn distinct<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(i, x)| !items[..i].contains(x))
}

/// What a right does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RightEffect {
    /// Allows.
    Allow,
    /// Refuses, whatever the rights that allow.
    Deny,
    /// Takes the functions away from the rights that allow.
    DenyFunctions,
}

/// One entity, or a group of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RightSubjectKind {
    /// A person.
    User,
    /// A group of people.
    Group,
}

/// Who a right is given to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightSubject {
    /// A person or a group.
    pub kind: RightSubjectKind,
    /// UUID.
    pub id: String,
    /// Login name, or name of the group.
    pub name: String,
    /// Name to read.
    pub display_name: String,
}

/// One account, or a group of accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RightTargetKind {
    /// An account of a destination.
    Account,
    /// A group of accounts.
    Group,
}

/// Where a right leads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightTarget {
    /// One account or a group of accounts.
    pub kind: RightTargetKind,
    /// UUID of the account or of the group.
    pub id: String,
    /// Name of the destination, or of the group.
    pub name: String,
    /// Name to read of the destination, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The account on the destination; absent for a group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// One right.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightItem {
    /// UUID.
    pub id: String,
    /// Who.
    pub subject: RightSubject,
    /// Where.
    pub target: RightTarget,
    /// With which protocols.
    pub protocols: Vec<Protocol>,
    /// What it does.
    pub effect: RightEffect,
    /// Functions granted or taken away.
    pub functions: Vec<String>,
    /// Its access window, by name; absent: at any time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    /// Its network of origin, by name (ADR-0064); absent: from anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Someone agrees each time.
    pub on_request: bool,
    /// Its end, Unix seconds; absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<u64>,
    /// Longest session, seconds; absent for a refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_session_secs: Option<u32>,
    /// The start of the last day it was used, Unix seconds; absent: never,
    /// as far as is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<u64>,
}

/// Which rights a list holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RightsFilter {
    /// Every one.
    #[default]
    All,
    /// Those that end within [`SOON_DAYS`].
    Soon,
    /// Those given to one person, not to a group.
    Single,
    /// Those that allow, and never served as far as is known.
    Unused,
    /// Those that open a very privileged account without an approval each
    /// time (`ADV-E002`).
    Powerful,
}

impl RightsFilter {
    /// The name in a query; `all` is never written there.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Soon => "soon",
            Self::Single => "single",
            Self::Unused => "unused",
            Self::Powerful => "powerful",
        }
    }
}

fn an_id(field: &'static str, value: Option<String>) -> Result<Option<String>, WireError> {
    match value {
        Some(id) if !is_uuid(&id) => Err(WireError::Field(field, "UUID canonique attendu")),
        value => Ok(value),
    }
}

/// The query of `GET /api/v1/admin/rights` and of its map.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RightsQuery {
    /// Which page; the search looks at who, where, the account and the
    /// gateways.
    pub part: Part,
    /// Which rights.
    pub filter: RightsFilter,
    /// Only this one (UUID).
    pub id: Option<String>,
    /// Only those of this person or group (UUID).
    pub from: Option<String>,
    /// Only those that lead to this account, this group of accounts, or
    /// behind this group of gateways (UUID).
    pub to: Option<String>,
}

impl RightsQuery {
    /// Reads `state` (`soon`, `single` or `unused`), `id`, `from`, `to` and
    /// the page.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn parse(query: Option<&str>) -> Result<Self, WireError> {
        let (part, [state, id, from, to]) = Part::parse(query, ["state", "id", "from", "to"])?;
        let filter = match state.as_deref() {
            None => RightsFilter::All,
            Some("soon") => RightsFilter::Soon,
            Some("single") => RightsFilter::Single,
            Some("unused") => RightsFilter::Unused,
            Some("powerful") => RightsFilter::Powerful,
            Some(_) => {
                return Err(WireError::Field(
                    "state",
                    "soon, single, unused ou powerful attendu",
                ));
            }
        };
        Ok(Self {
            part,
            filter,
            id: an_id("id", id)?,
            from: an_id("from", from)?,
            to: an_id("to", to)?,
        })
    }
}

/// `GET /api/v1/admin/rights`: those neither revoked nor over, without the
/// passing ones that an approval or an emergency gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightList {
    /// A page of them, by subject then destination.
    pub rights: Vec<RightItem>,
    /// How many match, on every page.
    pub total: u64,
    /// There are more.
    pub truncated: bool,
}

/// What a row of the map stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapNodeKind {
    /// The people who hold rights of their own, all of them.
    People,
    /// A group of people.
    UserGroup,
    /// The accounts behind a group of gateways, given one by one.
    Gateway,
    /// A group of accounts.
    AccountGroup,
    /// Whatever has no row of its own.
    Others,
}

/// A row of the map: many people, or many accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapNode {
    /// What it stands for.
    pub kind: MapNodeKind,
    /// Its UUID; absent for `people` and `others`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Its name to read; empty for `people` and `others`.
    pub name: String,
    /// How many it holds: people, accounts, or rows without a place.
    pub count: u64,
    /// How many rights start or end there.
    pub rights: u64,
}

/// The rights from a row to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapLink {
    /// Place in [`RightsMap::from`].
    pub from: u32,
    /// Place in [`RightsMap::to`].
    pub to: u32,
    /// How many.
    pub rights: u64,
}

/// `GET /api/v1/admin/rights/map`: the same rights as the list, gathered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightsMap {
    /// Who, at most [`MAP_ROWS`], those who hold the most first.
    pub from: Vec<MapNode>,
    /// Where, at most [`MAP_ROWS`].
    pub to: Vec<MapNode>,
    /// What links them.
    pub links: Vec<MapLink>,
    /// How many rights in all.
    pub total: u64,
}

/// `POST /api/v1/admin/rights/in-place`: are there rights from these to
/// those already?
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightsBetween {
    /// People and groups (UUID), at most [`MAX_ENDS`].
    pub from: Vec<String>,
    /// Accounts and groups of accounts (UUID), at most [`MAX_ENDS`].
    pub to: Vec<String>,
}

impl RightsBetween {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let b: Self = parse_bounded(body)?;
        for (field, ids) in [("from", &b.from), ("to", &b.to)] {
            if !(1..=MAX_ENDS).contains(&ids.len()) || !ids.iter().all(|id| is_uuid(id)) {
                return Err(WireError::Field(field, "1 à 500 UUID canoniques"));
            }
        }
        Ok(b)
    }
}

/// Which lists of choices are asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChoiceSide {
    /// All of them.
    #[default]
    Both,
    /// The people and their groups.
    Who,
    /// The accounts and their groups.
    Where,
}

/// The query of `GET /api/v1/admin/rights/choices`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChoicesQuery {
    /// The page of each list.
    pub part: Part,
    /// Which lists; the others come empty.
    pub side: ChoiceSide,
    /// Only the choice of this UUID.
    pub id: Option<String>,
}

impl ChoicesQuery {
    /// Reads `of` (`who` or `where`), `id` and the page.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn parse(query: Option<&str>) -> Result<Self, WireError> {
        let (part, [of, id]) = Part::parse(query, ["of", "id"])?;
        let side = match of.as_deref() {
            None => ChoiceSide::Both,
            Some("who") => ChoiceSide::Who,
            Some("where") => ChoiceSide::Where,
            Some(_) => return Err(WireError::Field("of", "who ou where attendu")),
        };
        Ok(Self {
            part,
            side,
            id: an_id("id", id)?,
        })
    }
}

/// A person or a group to choose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedChoice {
    /// UUID.
    pub id: String,
    /// Its name.
    pub name: String,
    /// Name to read.
    pub display_name: String,
}

/// An account to choose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountChoice {
    /// UUID.
    pub id: String,
    /// The destination.
    pub resource: String,
    /// Name to read of the destination, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The account on it.
    pub account: String,
    /// The protocols the destination answers.
    pub protocols: Vec<Protocol>,
    /// Very privileged: an approval each time is advised (`ADV-E002`).
    pub privileged: bool,
}

/// A group of accounts to choose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountGroupChoice {
    /// UUID.
    pub id: String,
    /// Its name.
    pub name: String,
    /// It holds a very privileged account (`ADV-E002`).
    pub privileged: bool,
}

/// `GET /api/v1/admin/rights/choices`: what a right may be made of, a page
/// of each list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightChoices {
    /// The active people.
    pub people: Vec<NamedChoice>,
    /// The groups of people.
    pub groups: Vec<NamedChoice>,
    /// The accounts of the destinations.
    pub accounts: Vec<AccountChoice>,
    /// The groups of accounts.
    pub account_groups: Vec<AccountGroupChoice>,
    /// The access windows, by name.
    pub schedules: Vec<String>,
    /// The networks of origin, by name (ADR-0064).
    pub networks: Vec<String>,
    /// One of the lists goes on.
    pub truncated: bool,
}

// The reference is the signature serde asks for.
#[expect(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

/// `POST /api/v1/admin/rights`: a right to give, or to put in the place of
/// another one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewRight {
    /// The person (UUID); or `user_group`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The group of people (UUID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_group: Option<String>,
    /// The account (UUID); or `account_group`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The group of accounts (UUID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_group: Option<String>,
    /// The protocols, each once.
    pub protocols: Vec<Protocol>,
    /// `allow` or `deny`.
    pub effect: RightEffect,
    /// The functions granted, among [`FUNCTIONS`], each once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<String>,
    /// The access window, by name. Not with `on_request`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    /// The network of origin, by name (ADR-0064): from there only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Someone agrees each time.
    #[serde(default, skip_serializing_if = "is_false")]
    pub on_request: bool,
    /// The end, Unix seconds, at most 366 days ahead; absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<u64>,
    /// Longest session, seconds. Absent: that of the right replaced, or
    /// eight hours.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_session_secs: Option<u32>,
    /// The right this one takes the place of (UUID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<String>,
}

/// One of two identifiers, a UUID.
fn check_either(
    field: &'static str,
    one: Option<&String>,
    other: Option<&String>,
) -> Result<(), WireError> {
    match (one, other) {
        (Some(id), None) | (None, Some(id)) if is_uuid(id) => Ok(()),
        _ => Err(WireError::Field(
            field,
            "un seul UUID canonique, de l'élément ou de son groupe",
        )),
    }
}

impl NewRight {
    fn check(&self) -> Result<(), WireError> {
        check_either("user", self.user.as_ref(), self.user_group.as_ref())?;
        check_either(
            "account",
            self.account.as_ref(),
            self.account_group.as_ref(),
        )?;
        if self.protocols.is_empty() || !distinct(&self.protocols) {
            return Err(WireError::Field(
                "protocols",
                "au moins un, chacun une fois",
            ));
        }
        if !distinct(&self.functions)
            || !self
                .functions
                .iter()
                .all(|f| FUNCTIONS.contains(&f.as_str()))
        {
            return Err(WireError::Field(
                "functions",
                "fonction inconnue ou répétée",
            ));
        }
        if self.schedule.as_deref().is_some_and(|s| !is_group(s)) {
            return Err(WireError::Field("schedule", "nom d'une fenêtre d'accès"));
        }
        if self.network.as_deref().is_some_and(|n| !is_group(n)) {
            return Err(WireError::Field("network", "nom d'un réseau d'origine"));
        }
        if self.on_request && self.schedule.is_some() {
            return Err(WireError::Field(
                "schedule",
                "un accès sur demande n'a pas d'heures : la demande les choisit",
            ));
        }
        if self
            .max_session_secs
            .is_some_and(|s| !(SESSION_BOUNDS.0..=SESSION_BOUNDS.1).contains(&s))
        {
            return Err(WireError::Field("max_session_secs", "60 à 43 200 secondes"));
        }
        match self.effect {
            RightEffect::Allow => {}
            RightEffect::Deny => {
                if !self.functions.is_empty()
                    || self.schedule.is_some()
                    || self.network.is_some()
                    || self.on_request
                    || self.max_session_secs.is_some()
                {
                    return Err(WireError::Field(
                        "effect",
                        "une interdiction n'a ni fonction, ni heures, ni réseau, ni durée",
                    ));
                }
            }
            RightEffect::DenyFunctions => {
                return Err(WireError::Field("effect", "allow ou deny attendu"));
            }
        }
        if self.replaces.as_deref().is_some_and(|id| !is_uuid(id)) {
            return Err(WireError::Field("replaces", "UUID canonique"));
        }
        Ok(())
    }

    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body)?;
        r.check()?;
        Ok(r)
    }
}

/// `POST /api/v1/admin/rights/check`: may this person go there?
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessQuestion {
    /// The person (UUID).
    pub user: String,
    /// The destination, by name.
    pub resource: String,
    /// When, Unix seconds; absent: now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
}

impl AccessQuestion {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let q: Self = parse_bounded(body)?;
        if !is_uuid(&q.user) {
            return Err(WireError::Field("user", "UUID canonique"));
        }
        if !is_resource(&q.resource) {
            return Err(WireError::Field("resource", "nom d'une destination"));
        }
        Ok(q)
    }
}

/// The answer of the decision point about one access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessVerdict {
    /// It opens.
    Allowed,
    /// It opens once someone agrees.
    OnRequest,
    /// Not at this time; someone may agree to it.
    OutsideWindow,
    /// A right forbids it.
    Denied,
    /// The right was suspended for this person by a review or for want of
    /// use.
    Suspended,
    /// No right leads there.
    None,
}

/// One way into the destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckedAccess {
    /// The account.
    pub account: String,
    /// The protocol.
    pub protocol: Protocol,
    /// The answer.
    pub verdict: AccessVerdict,
    /// The right that decides, if one does and it is still in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<RightItem>,
}

/// The answer to an [`AccessQuestion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessAnswer {
    /// The person may log in.
    pub active: bool,
    /// A gateway that reaches the destination is connected now.
    pub gateway: bool,
    /// Each account and protocol of the destination.
    pub accesses: Vec<CheckedAccess>,
}

/// Exercises the parsers of the browser with arbitrary bytes (fuzz target
/// `web_messages`): what is accepted encodes back to the same value.
///
/// # Panics
///
/// If a message accepted is not read back.
pub fn fuzz(data: &[u8]) {
    if let Ok(m) = NewRight::parse(data) {
        let again = serde_json::to_vec(&m).ok();
        assert_eq!(again.and_then(|b| NewRight::parse(&b).ok()), Some(m));
    }
    if let Ok(m) = AccessQuestion::parse(data) {
        let again = serde_json::to_vec(&m).ok();
        assert_eq!(again.and_then(|b| AccessQuestion::parse(&b).ok()), Some(m));
    }
    if let Ok(m) = RightsBetween::parse(data) {
        let again = serde_json::to_vec(&m).ok();
        assert_eq!(again.and_then(|b| RightsBetween::parse(&b).ok()), Some(m));
    }
    if let Ok(query) = std::str::from_utf8(data) {
        let _ = RightsQuery::parse(Some(query));
        let _ = ChoicesQuery::parse(Some(query));
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const ID: &str = "00000000-0000-4000-8000-000000000001";

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            fuzz(&data);
        }
    }

    #[test]
    fn the_queries_are_strict() {
        assert_eq!(RightsQuery::parse(None), Ok(RightsQuery::default()));
        let asked = RightsQuery::parse(Some(&format!("state=soon&from={ID}&limit=5"))).unwrap();
        assert_eq!(asked.filter, RightsFilter::Soon);
        assert_eq!(
            (asked.from.as_deref(), asked.to, asked.part.limit),
            (Some(ID), None, 5)
        );
        for bad in ["state=all", "from=x", "to=", "id=1", "of=who"] {
            assert!(RightsQuery::parse(Some(bad)).is_err(), "{bad}");
        }
        assert!(ChoicesQuery::parse(Some("of=who")).is_ok_and(|q| q.side == ChoiceSide::Who));
        for bad in ["of=what", "id=x", "state=soon"] {
            assert!(ChoicesQuery::parse(Some(bad)).is_err(), "{bad}");
        }
        let between = |from: &str| {
            RightsBetween::parse(format!(r#"{{"from":[{from}],"to":["{ID}"]}}"#).as_bytes())
        };
        assert!(between(&format!("\"{ID}\"")).is_ok());
        assert!(between("").is_err());
        assert!(between("\"x\"").is_err());
        let many = vec![format!("\"{ID}\""); MAX_ENDS + 1].join(",");
        assert!(between(&many).is_err());
    }

    #[test]
    fn a_right_is_checked_field_by_field() {
        let whole = format!(
            r#"{{"user":"{ID}","account_group":"{ID}","protocols":["ssh","rdp"],"effect":"allow","functions":["transfer"],"schedule":"jours-ouvres","valid_until":1900000000,"max_session_secs":3600,"replaces":"{ID}"}}"#
        );
        assert!(NewRight::parse(whole.as_bytes()).is_ok());
        let allow = |rest: &str| {
            NewRight::parse(
                format!(
                    r#"{{"user":"{ID}","account":"{ID}","protocols":["ssh"],"effect":"allow"{rest}}}"#
                )
                .as_bytes(),
            )
        };
        assert!(allow("").is_ok_and(|r| r.valid_until.is_none() && !r.on_request));
        assert!(allow(r#","on_request":true"#).is_ok());
        for (rest, field) in [
            (r#","on_request":true,"schedule":"nuit""#, "schedule"),
            (r#","schedule":"La nuit""#, "schedule"),
            (r#","functions":["shell"]"#, "functions"),
            (r#","functions":["write","write"]"#, "functions"),
            (r#","max_session_secs":59"#, "max_session_secs"),
            (r#","replaces":"x""#, "replaces"),
        ] {
            assert!(
                matches!(allow(rest), Err(WireError::Field(f, _)) if f == field),
                "{rest}"
            );
        }
        for (body, field) in [
            (
                r#""account":"ID","protocols":["ssh"],"effect":"allow""#,
                "user",
            ),
            (
                r#""user":"ID","user_group":"ID","account":"ID","protocols":["ssh"],"effect":"allow""#,
                "user",
            ),
            (
                r#""user":"ID","protocols":["ssh"],"effect":"allow""#,
                "account",
            ),
            (
                r#""user":"ID","account":"ID","protocols":[],"effect":"deny""#,
                "protocols",
            ),
            (
                r#""user":"ID","account":"ID","protocols":["ssh","ssh"],"effect":"deny""#,
                "protocols",
            ),
            (
                r#""user":"ID","account":"ID","protocols":["ssh"],"effect":"deny","on_request":true"#,
                "effect",
            ),
            (
                r#""user":"ID","account":"ID","protocols":["ssh"],"effect":"deny_functions""#,
                "effect",
            ),
        ] {
            let body = format!("{{{}}}", body.replace("ID", ID));
            assert!(
                matches!(NewRight::parse(body.as_bytes()), Err(WireError::Field(f, _)) if f == field),
                "{body}"
            );
        }
    }

    #[test]
    fn a_question_names_a_person_and_a_destination() {
        let ask = |s: String| AccessQuestion::parse(s.as_bytes());
        assert!(ask(format!(r#"{{"user":"{ID}","resource":"db-1.paris"}}"#)).is_ok());
        assert!(ask(format!(r#"{{"user":"{ID}","resource":"DB 1"}}"#)).is_err());
        assert!(ask(r#"{"user":"lea","resource":"db-1"}"#.to_owned()).is_err());
    }
}
