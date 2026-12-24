//! Messages of inbound SCIM 2.0 (RFC 7643, RFC 7644; ADR-0040, section 9):
//! what an identity provider sends to the core. Pure and bounded parsers,
//! fuzzed alone (`scim_messages`).
//!
//! - **Bodies**: JSON of [`MAX_BODY`] bytes, [`MAX_DEPTH`] levels and
//!   [`MAX_NODES`] values at most. Attribute names are compared without
//!   case (RFC 7643, section 2.1); an attribute given twice is refused, so
//!   that two readers never keep a different one. An attribute the core
//!   does not keep is ignored; the value of `password` is skipped without
//!   ever being stored.
//! - **`PATCH`**: the operations identity providers document, with or
//!   without a path, `op` in any case, booleans also written `"True"`,
//!   members removed by a filtered path or by a value.
//! - **Filters**: `attribute eq "value"`, nothing else.

use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess};
use serde::de::{SeqAccess, Visitor};

/// Largest body, bytes.
pub const MAX_BODY: usize = 1024 * 1024;
/// Deepest nesting of a body.
pub const MAX_DEPTH: usize = 12;
/// Most values in a body.
pub const MAX_NODES: usize = 60_000;
/// Most operations in a `PATCH`.
pub const MAX_OPERATIONS: usize = 100;
/// Most members named by one request.
pub const MAX_MEMBERS: usize = 10_000;
/// Longest query string, bytes.
pub const MAX_QUERY: usize = 2_048;
/// Longest filter or attribute path, bytes.
pub const MAX_FILTER: usize = 512;
/// Longest `userName`, bytes.
pub const MAX_USER_NAME: usize = 256;
/// Longest `externalId`, bytes (the column of the core).
pub const MAX_EXTERNAL_ID: usize = 128;
/// Longest `displayName`, bytes; the core keeps 128 characters of the name
/// of a person.
pub const MAX_DISPLAY_NAME: usize = 256;
/// Resources of a page when `count` is absent, and at most.
pub const DEFAULT_COUNT: u32 = 100;
/// Most resources of a page.
pub const MAX_COUNT: u32 = 200;

/// Schema of a user.
pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
/// Schema of a group.
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
/// Schema of a `PATCH`.
pub const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/// Schema of a list.
pub const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/// Schema of an error.
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// `scimType` of an error (RFC 7644, table 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimType {
    /// Filter outside the subset.
    InvalidFilter,
    /// More results or changes than the core accepts at once.
    TooMany,
    /// A value already used.
    Uniqueness,
    /// An attribute that does not change.
    Mutability,
    /// Body that is not the expected message.
    InvalidSyntax,
    /// Path of a `PATCH` outside the subset.
    InvalidPath,
    /// Value missing or refused.
    InvalidValue,
}

impl ScimType {
    /// The value of `scimType`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidFilter => "invalidFilter",
            Self::TooMany => "tooMany",
            Self::Uniqueness => "uniqueness",
            Self::Mutability => "mutability",
            Self::InvalidSyntax => "invalidSyntax",
            Self::InvalidPath => "invalidPath",
            Self::InvalidValue => "invalidValue",
        }
    }
}

/// A refused message: never holds a value of the message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct ScimFault {
    /// The kind of fault.
    pub kind: ScimType,
    /// Explanation, in French.
    pub detail: String,
}

fn fault(kind: ScimType, detail: impl Into<String>) -> ScimFault {
    ScimFault {
        kind,
        detail: detail.into(),
    }
}

fn syntax(detail: impl Into<String>) -> ScimFault {
    fault(ScimType::InvalidSyntax, detail)
}

fn value(detail: impl Into<String>) -> ScimFault {
    fault(ScimType::InvalidValue, detail)
}

// ----------------------------------------------------------------- JSON

/// A JSON value, bounded and without duplicate names.
#[derive(Debug, Clone, PartialEq)]
enum Node {
    Null,
    Bool(bool),
    /// No attribute kept by the core is a number.
    Number,
    Text(String),
    List(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl Node {
    fn get(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Object(entries) => entries
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
                .filter(|v| **v != Self::Null),
            _ => None,
        }
    }

    fn text(&self) -> Option<&str> {
        match self {
            Self::Text(t) => Some(t),
            _ => None,
        }
    }
}

struct Seed<'a> {
    depth: usize,
    left: &'a mut usize,
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        if self.depth == 0 {
            return Err(D::Error::custom("imbrication trop profonde"));
        }
        *self.left = self
            .left
            .checked_sub(1)
            .ok_or_else(|| D::Error::custom("trop de valeurs"))?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = Node;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("une valeur JSON")
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Null)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Node, E> {
        Ok(Node::Bool(v))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Node, E> {
        Ok(Node::Number)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Node, E> {
        Ok(Node::Number)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Node, E> {
        Ok(Node::Number)
    }

    fn visit_str<E>(self, v: &str) -> Result<Node, E> {
        Ok(Node::Text(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Node, E> {
        Ok(Node::Text(v))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let mut out = Vec::new();
        while let Some(item) = seq.next_element_seed(Seed {
            depth: self.depth - 1,
            left: self.left,
        })? {
            out.push(item);
        }
        Ok(Node::List(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut out: Vec<(String, Node)> = Vec::new();
        while let Some(name) = map.next_key::<String>()? {
            if out.len() >= 64 {
                return Err(A::Error::custom("trop d'attributs dans un objet"));
            }
            if out.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
                return Err(A::Error::custom("attribut donné deux fois"));
            }
            let item = if name.eq_ignore_ascii_case("password") {
                map.next_value::<IgnoredAny>()?;
                Node::Null
            } else {
                map.next_value_seed(Seed {
                    depth: self.depth - 1,
                    left: self.left,
                })?
            };
            out.push((name, item));
        }
        Ok(Node::Object(out))
    }
}

/// The body, an object that names `schema` in its `schemas`.
fn parse_body(body: &[u8], schema: &str) -> Result<Node, ScimFault> {
    if body.len() > MAX_BODY {
        return Err(fault(ScimType::TooMany, "corps trop long"));
    }
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let mut left = MAX_NODES;
    let node = Seed {
        depth: MAX_DEPTH,
        left: &mut left,
    }
    .deserialize(&mut deserializer)
    .and_then(|node| deserializer.end().map(|()| node))
    // The message of serde_json may quote the body: only its position.
    .map_err(|e| {
        syntax(format!(
            "corps JSON refusé, ligne {}, colonne {} (objet attendu, {MAX_DEPTH} niveaux et \
             {MAX_NODES} valeurs au plus, aucun attribut en double)",
            e.line(),
            e.column()
        ))
    })?;
    if !matches!(node, Node::Object(_)) {
        return Err(syntax("objet JSON attendu"));
    }
    let named = match node.get("schemas") {
        Some(Node::List(items)) => items
            .iter()
            .filter_map(Node::text)
            .any(|s| s.eq_ignore_ascii_case(schema)),
        _ => false,
    };
    if named {
        Ok(node)
    } else {
        Err(syntax(format!("schemas : {schema} attendu")))
    }
}

// --------------------------------------------------------------- values

fn bounded(name: &str, text: &str, max: usize) -> Result<String, ScimFault> {
    if text.trim().is_empty() || text.len() > max || text.chars().any(char::is_control) {
        return Err(value(format!(
            "{name} : de 1 à {max} octets sans caractère de contrôle attendu"
        )));
    }
    Ok(text.to_owned())
}

fn text_of(name: &str, node: &Node, max: usize) -> Result<String, ScimFault> {
    node.text()
        .ok_or_else(|| value(format!("{name} : texte attendu")))
        .and_then(|t| bounded(name, t, max))
}

fn optional(node: &Node, name: &str, max: usize) -> Result<Option<String>, ScimFault> {
    node.get(name).map(|n| text_of(name, n, max)).transpose()
}

/// A boolean, also written as a text in any case, as some providers do.
fn active_of(node: &Node) -> Result<bool, ScimFault> {
    match node {
        Node::Bool(b) => Ok(*b),
        Node::Text(t) if t.eq_ignore_ascii_case("true") => Ok(true),
        Node::Text(t) if t.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(value("active : booléen attendu")),
    }
}

/// Whether `s` is a UUID in its canonical form, lower case: the
/// identifiers the core gives.
pub fn is_id(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

fn member_id(text: &str) -> Result<String, ScimFault> {
    let id = text.to_ascii_lowercase();
    if is_id(&id) {
        Ok(id)
    } else {
        Err(value(
            "members : identifiant d'un utilisateur donné par le core attendu",
        ))
    }
}

/// The identifiers of `members`: a list of `{"value": …}`, or one.
fn members_of(node: &Node) -> Result<Vec<String>, ScimFault> {
    let one = |n: &Node| {
        n.get("value")
            .and_then(Node::text)
            .ok_or_else(|| value("members : objet avec « value » attendu"))
            .and_then(member_id)
    };
    match node {
        Node::List(items) if items.len() > MAX_MEMBERS => Err(fault(
            ScimType::TooMany,
            format!("members : {MAX_MEMBERS} au plus par requête"),
        )),
        Node::List(items) => items.iter().map(one).collect(),
        Node::Object(_) => one(node).map(|id| vec![id]),
        _ => Err(value("members : liste attendue")),
    }
}

// ------------------------------------------------------------ resources

/// A user, as `POST` and `PUT` give it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInput {
    /// `userName`.
    pub user_name: String,
    /// `externalId`.
    pub external_id: Option<String>,
    /// `displayName`, or `name.formatted`, or the given and family names.
    pub display_name: Option<String>,
    /// `active`.
    pub active: Option<bool>,
}

impl UserInput {
    /// Parses the body of a `POST` or a `PUT` of a user.
    ///
    /// # Errors
    ///
    /// [`ScimFault`].
    pub fn parse(body: &[u8]) -> Result<Self, ScimFault> {
        let node = parse_body(body, USER_SCHEMA)?;
        let user_name = optional(&node, "userName", MAX_USER_NAME)?
            .ok_or_else(|| value("userName : obligatoire"))?;
        Ok(Self {
            user_name,
            external_id: optional(&node, "externalId", MAX_EXTERNAL_ID)?,
            display_name: display_name(&node),
            active: node.get("active").map(active_of).transpose()?,
        })
    }
}

/// The name to display: an unusable one counts as absent, it decides
/// nothing.
fn display_name(node: &Node) -> Option<String> {
    let text = |n: Option<&Node>| {
        n.and_then(Node::text)
            .and_then(|t| bounded("", t.trim(), MAX_DISPLAY_NAME).ok())
    };
    text(node.get("displayName")).or_else(|| {
        let name = node.get("name")?;
        text(name.get("formatted")).or_else(|| {
            let parts: Vec<String> = [name.get("givenName"), name.get("familyName")]
                .into_iter()
                .filter_map(text)
                .collect();
            (!parts.is_empty()).then(|| parts.join(" "))
        })
    })
}

/// A group, as `POST` and `PUT` give it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInput {
    /// `displayName`.
    pub display_name: String,
    /// `externalId`.
    pub external_id: Option<String>,
    /// The identifiers of `members`; `None` if absent.
    pub members: Option<Vec<String>>,
}

impl GroupInput {
    /// Parses the body of a `POST` or a `PUT` of a group.
    ///
    /// # Errors
    ///
    /// [`ScimFault`].
    pub fn parse(body: &[u8]) -> Result<Self, ScimFault> {
        let node = parse_body(body, GROUP_SCHEMA)?;
        Ok(Self {
            display_name: optional(&node, "displayName", MAX_DISPLAY_NAME)?
                .ok_or_else(|| value("displayName : obligatoire"))?,
            external_id: optional(&node, "externalId", MAX_EXTERNAL_ID)?,
            members: node.get("members").map(members_of).transpose()?,
        })
    }
}

// ---------------------------------------------------------------- PATCH

/// What a `PATCH` changes of a user, its operations applied in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserChange {
    /// New `userName`.
    pub user_name: Option<String>,
    /// `externalId` given again.
    pub external_id: Option<String>,
    /// New `displayName`; `Some(None)` when removed.
    pub display_name: Option<Option<String>>,
    /// New `active`.
    pub active: Option<bool>,
}

/// One change of a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupOperation {
    /// New `displayName`.
    DisplayName(String),
    /// New `externalId`; `None` when removed.
    ExternalId(Option<String>),
    /// Members added.
    Add(Vec<String>),
    /// Members removed.
    Remove(Vec<String>),
    /// Every member replaced by these (none: all removed).
    Replace(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Add,
    Remove,
    Replace,
}

/// An attribute path of a `PATCH`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Path {
    /// `attribute`, `attribute.sub`: an attribute of the resource.
    Attribute { name: String, whole: bool },
    /// `attribute[sub eq "value"]`, `attribute[…].sub`.
    Filtered {
        name: String,
        by: String,
        value: String,
        whole: bool,
    },
    /// An attribute of a schema extension: none is kept.
    Extension,
}

fn is_name(s: &str) -> bool {
    s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '$')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'$'))
}

/// `text` without the URN of `schema` before it, if any.
fn unqualified<'a>(text: &'a str, schema: &str) -> &'a str {
    match text.split_at_checked(schema.len()) {
        Some((urn, rest)) if urn.eq_ignore_ascii_case(schema) => {
            rest.strip_prefix(':').unwrap_or(text)
        }
        _ => text,
    }
}

fn starts_with_urn(text: &str) -> bool {
    text.split_at_checked(4)
        .is_some_and(|(p, _)| p.eq_ignore_ascii_case("urn:"))
}

fn parse_path(text: &str, schema: &str) -> Result<Path, ScimFault> {
    let refused = || {
        fault(
            ScimType::InvalidPath,
            "path : attribut, attribut.sous-attribut ou attribut[sous-attribut eq \"valeur\"] attendu",
        )
    };
    if text.len() > MAX_FILTER || text.chars().any(char::is_control) {
        return Err(refused());
    }
    let text = unqualified(text.trim(), schema);
    if starts_with_urn(text) {
        return Ok(Path::Extension);
    }
    let Some((name, rest)) = text.split_once('[') else {
        let (name, sub) = match text.split_once('.') {
            Some((name, sub)) => (name, Some(sub)),
            None => (text, None),
        };
        if !is_name(name) || sub.is_some_and(|s| !is_name(s)) {
            return Err(refused());
        }
        return Ok(Path::Attribute {
            name: name.to_owned(),
            whole: sub.is_none(),
        });
    };
    let (inner, after) = rest.rsplit_once(']').ok_or_else(refused)?;
    let whole = match after.strip_prefix('.') {
        Some(sub) if is_name(sub) => false,
        None if after.is_empty() => true,
        _ => return Err(refused()),
    };
    let (by, value) = equality(inner).ok_or_else(refused)?;
    if !is_name(name) || !is_name(by) {
        return Err(refused());
    }
    Ok(Path::Filtered {
        name: name.to_owned(),
        by: by.to_owned(),
        value,
        whole,
    })
}

/// `attribute eq "value"`, whole.
fn equality(text: &str) -> Option<(&str, String)> {
    let (name, rest) = text.trim().split_once(' ')?;
    let (op, rest) = rest.trim_start().split_once(' ')?;
    if !op.eq_ignore_ascii_case("eq") {
        return None;
    }
    let value: String = serde_json::from_str(rest.trim()).ok()?;
    Some((name, value))
}

/// An operation, its path, its value.
type Operation = (Op, Option<String>, Option<Node>);

/// The operations of a `PATCH`.
fn operations(body: &[u8]) -> Result<Vec<Operation>, ScimFault> {
    let node = parse_body(body, PATCH_SCHEMA)?;
    let Some(Node::List(items)) = node.get("Operations") else {
        return Err(syntax("Operations : liste attendue"));
    };
    if items.is_empty() || items.len() > MAX_OPERATIONS {
        return Err(syntax(format!(
            "Operations : de 1 à {MAX_OPERATIONS} opérations attendues"
        )));
    }
    items
        .iter()
        .map(|item| {
            let op = match item.get("op").and_then(Node::text) {
                Some(t) if t.eq_ignore_ascii_case("add") => Op::Add,
                Some(t) if t.eq_ignore_ascii_case("remove") => Op::Remove,
                Some(t) if t.eq_ignore_ascii_case("replace") => Op::Replace,
                _ => return Err(syntax("op : add, remove ou replace attendu")),
            };
            let path = match item.get("path") {
                None => None,
                Some(Node::Text(t)) => Some(t.clone()),
                Some(_) => return Err(fault(ScimType::InvalidPath, "path : texte attendu")),
            };
            let given = item.get("value").cloned();
            if given.is_none() && op != Op::Remove {
                return Err(value("value : obligatoire pour add et replace"));
            }
            if path.is_none() && op == Op::Remove {
                return Err(fault(
                    ScimType::InvalidPath,
                    "path : obligatoire pour remove",
                ));
            }
            Ok((op, path, given))
        })
        .collect()
}

/// The attributes of the value of an operation without a path.
fn attributes(given: Option<Node>) -> Result<Vec<(String, Node)>, ScimFault> {
    match given {
        Some(Node::Object(entries)) => Ok(entries
            .into_iter()
            .filter(|(_, v)| *v != Node::Null)
            .collect()),
        _ => Err(value("value : objet attendu sans path")),
    }
}

impl UserChange {
    /// Parses the body of a `PATCH` of a user.
    ///
    /// # Errors
    ///
    /// [`ScimFault`].
    pub fn parse(body: &[u8]) -> Result<Self, ScimFault> {
        let mut out = Self::default();
        for (op, path, given) in operations(body)? {
            let Some(path) = path else {
                for (name, node) in attributes(given)? {
                    out.set(unqualified(&name, USER_SCHEMA), Some(&node))?;
                }
                continue;
            };
            match parse_path(&path, USER_SCHEMA)? {
                Path::Attribute { name, whole: true } => {
                    out.set(&name, given.as_ref().filter(|_| op != Op::Remove))?;
                }
                // `name.givenName`, `emails[type eq "work"].value`, an
                // extension: not kept.
                Path::Attribute { .. } | Path::Filtered { .. } | Path::Extension => {}
            }
        }
        Ok(out)
    }

    /// Sets `name`, or removes it without a value.
    fn set(&mut self, name: &str, given: Option<&Node>) -> Result<(), ScimFault> {
        let required = |name: &str| {
            given.ok_or_else(|| fault(ScimType::Mutability, format!("{name} : ne se supprime pas")))
        };
        if name.eq_ignore_ascii_case("userName") {
            let node = required("userName")?;
            self.user_name = Some(text_of("userName", node, MAX_USER_NAME)?);
        } else if name.eq_ignore_ascii_case("externalId") {
            let node = required("externalId")?;
            self.external_id = Some(text_of("externalId", node, MAX_EXTERNAL_ID)?);
        } else if name.eq_ignore_ascii_case("active") {
            self.active = Some(active_of(required("active")?)?);
        } else if name.eq_ignore_ascii_case("displayName") {
            self.display_name = Some(
                given
                    .map(|n| text_of("displayName", n, MAX_DISPLAY_NAME))
                    .transpose()?,
            );
        }
        Ok(())
    }
}

/// Parses the body of a `PATCH` of a group: its changes, in order.
///
/// # Errors
///
/// [`ScimFault`].
pub fn parse_group_patch(body: &[u8]) -> Result<Vec<GroupOperation>, ScimFault> {
    let mut out = Vec::new();
    for (op, path, given) in operations(body)? {
        let Some(path) = path else {
            for (name, node) in attributes(given)? {
                group_set(unqualified(&name, GROUP_SCHEMA), op, Some(&node), &mut out)?;
            }
            continue;
        };
        match parse_path(&path, GROUP_SCHEMA)? {
            Path::Attribute { name, whole: true } => {
                group_set(&name, op, given.as_ref(), &mut out)?;
            }
            Path::Filtered {
                name,
                by,
                value: id,
                whole: true,
            } if name.eq_ignore_ascii_case("members") && by.eq_ignore_ascii_case("value") => {
                if op != Op::Remove {
                    return Err(fault(
                        ScimType::InvalidPath,
                        "members[…] : remove seulement",
                    ));
                }
                out.push(GroupOperation::Remove(vec![member_id(&id)?]));
            }
            Path::Attribute { name, .. } | Path::Filtered { name, .. }
                if name.eq_ignore_ascii_case("members") =>
            {
                return Err(fault(
                    ScimType::InvalidPath,
                    "members : members ou members[value eq \"…\"] attendu",
                ));
            }
            Path::Attribute { .. } | Path::Filtered { .. } | Path::Extension => {}
        }
    }
    Ok(out)
}

fn group_set(
    name: &str,
    op: Op,
    given: Option<&Node>,
    out: &mut Vec<GroupOperation>,
) -> Result<(), ScimFault> {
    if name.eq_ignore_ascii_case("members") {
        out.push(match (op, given) {
            (Op::Add, Some(node)) => GroupOperation::Add(members_of(node)?),
            (Op::Replace, Some(node)) => GroupOperation::Replace(members_of(node)?),
            // The members to remove in the value: outside the RFC, sent by
            // a common provider. Never read as "remove everyone".
            (Op::Remove, Some(node)) => GroupOperation::Remove(members_of(node)?),
            (_, None) => GroupOperation::Replace(Vec::new()),
        });
    } else if name.eq_ignore_ascii_case("displayName") {
        let node = given
            .filter(|_| op != Op::Remove)
            .ok_or_else(|| fault(ScimType::Mutability, "displayName : ne se supprime pas"))?;
        out.push(GroupOperation::DisplayName(text_of(
            "displayName",
            node,
            MAX_DISPLAY_NAME,
        )?));
    } else if name.eq_ignore_ascii_case("externalId") {
        out.push(GroupOperation::ExternalId(
            given
                .filter(|_| op != Op::Remove)
                .map(|n| text_of("externalId", n, MAX_EXTERNAL_ID))
                .transpose()?,
        ));
    }
    Ok(())
}

// --------------------------------------------------------------- queries

/// The attributes a filter may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterBy {
    /// `userName`.
    UserName,
    /// `externalId`.
    ExternalId,
    /// `displayName`.
    DisplayName,
}

/// `attribute eq "value"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// The attribute.
    pub by: FilterBy,
    /// Its value.
    pub value: String,
}

impl Filter {
    /// Parses a filter, decoded.
    ///
    /// # Errors
    ///
    /// [`ScimFault`] (`invalidFilter`).
    pub fn parse(text: &str) -> Result<Self, ScimFault> {
        let refused = || {
            fault(
                ScimType::InvalidFilter,
                "filtre : userName, externalId ou displayName, puis eq \"valeur\" ; rien d'autre",
            )
        };
        if text.len() > MAX_FILTER {
            return Err(refused());
        }
        let (name, value) = equality(text).ok_or_else(refused)?;
        let name = unqualified(unqualified(name, USER_SCHEMA), GROUP_SCHEMA);
        let by = if name.eq_ignore_ascii_case("userName") {
            FilterBy::UserName
        } else if name.eq_ignore_ascii_case("externalId") {
            FilterBy::ExternalId
        } else if name.eq_ignore_ascii_case("displayName") {
            FilterBy::DisplayName
        } else {
            return Err(refused());
        };
        // PostgreSQL has no text with a NUL.
        if value.contains('\0') {
            return Err(refused());
        }
        Ok(Self { by, value })
    }
}

/// The query string of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// `filter`.
    pub filter: Option<Filter>,
    /// `startIndex`, from 1.
    pub start_index: u32,
    /// `count`, at most [`MAX_COUNT`].
    pub count: u32,
    /// `attributes`: only these, with `id` and `schemas`.
    pub attributes: Vec<String>,
    /// `excludedAttributes`.
    pub excluded: Vec<String>,
}

impl Default for Query {
    fn default() -> Self {
        Self {
            filter: None,
            start_index: 1,
            count: DEFAULT_COUNT,
            attributes: Vec::new(),
            excluded: Vec::new(),
        }
    }
}

impl Query {
    /// Parses the query string `text` (after `?`, still encoded). A
    /// parameter the core does not know is ignored (RFC 7644, section
    /// 3.4.2); a known one given twice is refused.
    ///
    /// # Errors
    ///
    /// [`ScimFault`].
    pub fn parse(text: &str) -> Result<Self, ScimFault> {
        if text.len() > MAX_QUERY {
            return Err(value(format!("requête de plus de {MAX_QUERY} octets")));
        }
        let mut out = Self::default();
        let mut seen: Vec<&str> = Vec::new();
        for pair in text.split('&').filter(|p| !p.is_empty()) {
            let (name, raw) = pair.split_once('=').unwrap_or((pair, ""));
            let Some(known) = [
                "filter",
                "startIndex",
                "count",
                "attributes",
                "excludedAttributes",
            ]
            .into_iter()
            .find(|k| k.eq_ignore_ascii_case(name)) else {
                continue;
            };
            if seen.contains(&known) {
                return Err(value(format!("{known} : donné deux fois")));
            }
            seen.push(known);
            let text = decoded(raw).ok_or_else(|| value(format!("{known} : encodage invalide")))?;
            match known {
                "filter" => out.filter = Some(Filter::parse(&text)?),
                "startIndex" => out.start_index = integer(known, &text)?.max(1),
                "count" => out.count = integer(known, &text)?.min(MAX_COUNT),
                "attributes" => out.attributes = names(&text),
                _ => out.excluded = names(&text),
            }
        }
        Ok(out)
    }
}

/// An integer; a negative one counts as 0 (RFC 7644, section 3.4.2.4).
fn integer(name: &str, text: &str) -> Result<u32, ScimFault> {
    text.parse::<i64>()
        .map(|n| u32::try_from(n.clamp(0, i64::from(i32::MAX))).unwrap_or(0))
        .map_err(|_| value(format!("{name} : entier attendu")))
}

/// The top-level attributes of a list of names.
fn names(text: &str) -> Vec<String> {
    text.split(',')
        .map(|n| unqualified(unqualified(n.trim(), USER_SCHEMA), GROUP_SCHEMA))
        .filter(|n| !starts_with_urn(n))
        .filter_map(|n| n.split('.').next())
        .filter(|n| is_name(n))
        .map(str::to_owned)
        .collect()
}

/// A decoded value of a query string (`%XX`, `+` for a space).
fn decoded(raw: &str) -> Option<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'+' => b' ',
            b'%' => {
                let digit = |b: Option<u8>| char::from(b?).to_digit(16);
                let high = digit(bytes.next())?;
                let low = digit(bytes.next())?;
                u8::try_from(high * 16 + low).ok()?
            }
            _ => b,
        });
    }
    String::from_utf8(out).ok()
}

/// Fuzz entry point (`scim_messages`): the first byte chooses the parser;
/// what is accepted must respect its bounds, and a filter must parse back
/// to itself.
///
/// # Panics
///
/// If one of these properties is broken.
#[doc(hidden)]
pub fn fuzz(data: &[u8]) {
    let Some((&choice, data)) = data.split_first() else {
        return;
    };
    let within = |ids: &[String]| {
        assert!(ids.len() <= MAX_MEMBERS && ids.iter().all(|m| is_id(m)));
    };
    match choice % 6 {
        0 => {
            if let Ok(user) = UserInput::parse(data) {
                assert!(user.user_name.len() <= MAX_USER_NAME);
            }
        }
        1 => {
            if let Ok(group) = GroupInput::parse(data) {
                within(&group.members.unwrap_or_default());
            }
        }
        2 => {
            if let Ok(change) = UserChange::parse(data) {
                assert!(change.user_name.is_none_or(|n| n.len() <= MAX_USER_NAME));
            }
        }
        3 => {
            for operation in parse_group_patch(data).unwrap_or_default() {
                match operation {
                    GroupOperation::Add(m)
                    | GroupOperation::Remove(m)
                    | GroupOperation::Replace(m) => within(&m),
                    GroupOperation::DisplayName(_) | GroupOperation::ExternalId(_) => {}
                }
            }
        }
        4 => {
            if let Ok(text) = std::str::from_utf8(data)
                && let Ok(query) = Query::parse(text)
            {
                assert!(query.count <= MAX_COUNT && query.start_index >= 1);
            }
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(data)
                && let Ok(filter) = Filter::parse(text)
            {
                let name = match filter.by {
                    FilterBy::UserName => "userName",
                    FilterBy::ExternalId => "externalId",
                    FilterBy::DisplayName => "displayName",
                };
                let again = format!("{name} eq {}", serde_json::Value::from(&*filter.value));
                // Escapes may be longer than what was read.
                if again.len() <= MAX_FILTER {
                    assert_eq!(Filter::parse(&again).as_ref(), Ok(&filter));
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "scim_tests.rs"]
mod tests;
