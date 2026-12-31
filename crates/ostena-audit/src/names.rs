//! The names behind the chain (ADR-0036): a record never holds a text that
//! identifies a person, only a **reference** to it.
//!
//! # References
//!
//! A reference is a commitment: `HMAC-SHA-256(salt, "ostena/audit-name/v1\0"
//! ‖ subject ‖ text)`, under a salt of 32 random bytes drawn for that text
//! ([`Opening`]). The salt and the text stay out of the chain, in a table
//! that can be changed. So:
//!
//! - with the opening, anyone checks, without any key, that this text is the
//!   one the core recorded: the table, or a directory given to an auditor
//!   ([`Directory`]), cannot name someone else;
//! - without it, the reference says nothing, not even to who guesses the
//!   text: destroying the opening erases the name from every record, export
//!   and backup of the chain at once, and changes no hash.
//!
//! The same text about the same person keeps its reference as long as its
//! opening exists: events still correlate. The person themselves is in the
//! chain by their UUID (`user_id`, or the actor).
//!
//! # In a record
//!
//! A personal field is a 32-byte value where a record written before
//! ADR-0036 has a text; an actor is `ref:` and 64 hexadecimal digits. The
//! port of an address is a field of its own (`client_port`), so that one
//! address keeps one reference. [`class`] says which fields are personal:
//! all that are not known to be harmless. [`crate::ChainTip::append`]
//! refuses an event that still holds a personal text.

use std::collections::{BTreeSet, HashMap};
use std::io::{BufRead, Read, Write};
use std::net::SocketAddr;

use ostena_crypto::hmac::HmacKey;

use crate::AuditError;
use crate::event::{Event, EventKind, field};
use crate::ids::{ChainId, from_hex, to_hex};
use crate::record::{ActorKind, Digest, Field, MAX_ACTOR_LEN, MAX_TEXT_LEN, Record, Value};

/// Domain separation of the references.
const DOMAIN: &[u8] = b"ostena/audit-name/v1\0";
/// What an actor that is a reference starts with.
pub const ACTOR_PREFIX: &str = "ref:";
/// First line of a [`Directory`], before the identifier of the chain.
pub const DIRECTORY_HEADER: &str = "ostena-audit-names-v1";
/// Longest line of a directory: salt, subject, text.
const MAX_LINE: usize = 64 + 1 + 36 + 1 + MAX_TEXT_LEN;

/// What a text of a record says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Nothing about a person: a word of the product, an identifier, a
    /// machine or an object of the inventory. In clear in the chain.
    Plain,
    /// It names a person, or may (a free text). By reference.
    Personal,
    /// The address someone acts from, with or without its port. By
    /// reference, without its port.
    Address,
}

/// The fields whose text is harmless in every event. The others are
/// personal: a new field is hidden until someone decided here that it need
/// not be (and `every_field_has_a_class` asks for the decision).
const PLAIN: &[&str] = &[
    // Words of the product: codes, modes, roles, formats, versions.
    field::ADVICE,
    field::AGENT_VERSION,
    field::AUTH_METHOD,
    field::CHANGED_SETTINGS,
    field::CHANNEL,
    field::CODE,
    field::CUSTODY,
    field::DOOR,
    field::EFFECT,
    field::ENCTYPE,
    field::FEDERATION_CHANGE,
    field::FACTORS,
    field::FINGERPRINT,
    field::FORMAT,
    field::FUNCTIONS,
    field::HMAC,
    field::KID,
    field::METHOD,
    field::MIGRATIONS,
    field::OPTION,
    field::ORIGIN,
    field::PATH,
    field::PERMISSIONS,
    field::POLICY,
    field::PROTOCOL,
    field::PROTOCOLS,
    field::PURPOSE,
    field::RDP_FILE_MODE,
    field::RDP_MODE,
    field::RECORDING_KID,
    field::RELEASE,
    field::ROLE,
    field::ROLES,
    field::ROUTE,
    field::SECOND_FACTOR,
    field::SERIAL,
    field::SIGNATURE_ALGORITHM,
    field::TICKET_CHECK,
    field::TOPIC,
    field::TOPICS,
    field::TIME_ZONE,
    field::TRANSFER,
    field::VERDICT,
    field::VERSION,
    field::VNC_AUTH,
    field::VNC_LEGACY,
    field::VNC_SECURITY,
    field::WEB_AUTH,
    field::WEB_MODE,
    field::WEB_TRUST,
    // Identifiers of people, resolved by the database of the core only.
    field::APPROVERS,
    field::EARLIER_APPROVERS,
    // Machines, networks and objects of the inventory.
    field::ACCOUNT_GROUP,
    field::ADDRESSES,
    field::DESTINATION,
    field::DESTINATIONS,
    field::FARM_MEMBER,
    field::HOST,
    field::HOST_NAMES,
    field::IDENTITY_SOURCE,
    field::LOAD_BALANCE_INFO,
    field::NETWORK,
    field::NODE,
    field::PREFIXES,
    field::RDP_TARGET_NAME,
    field::REDIRECTED_TO,
    field::REDIRECT_URIS,
    field::REMOTE_APP,
    field::REQUEST,
    field::RESOURCE,
    field::SCHEDULE,
    field::SCIM_CLIENT,
    field::SCIM_GROUP,
    field::SERVER,
    field::SLOTS,
    field::USER_GROUP,
    field::VNC_TARGET_NAME,
    field::WEB_HOST,
    field::WEB_ORIGINS,
    field::WEB_PATHS,
];

/// The fields that hold the address of someone.
const ADDRESSES: &[&str] = &[field::CLIENT_ADDR, field::PEER_ADDR, field::SOURCE];

/// The events where a personal field names a thing, or takes its value from
/// a closed list of the product.
const HARMLESS: &[(EventKind, &str)] = &[
    (EventKind::GatewayGroupUpdated, field::NAME),
    (EventKind::ResourceCreated, field::NAME),
    (EventKind::ResourceCreated, field::DISPLAY_NAME),
    (EventKind::ResourceDisplayNameSet, field::DISPLAY_NAME),
    (EventKind::ResourceChanged, field::DISPLAY_NAME),
    (EventKind::AgentRenamed, field::DISPLAY_NAME),
    (EventKind::CorePairKeysExported, field::NAME),
    (EventKind::CorePairSolo, field::NAME),
    (EventKind::CorePairRestored, field::NAME),
    (EventKind::CorePairSolo, field::REASON),
    (EventKind::CorePairRestored, field::REASON),
    (EventKind::CoreNodeActivated, field::REASON),
    // The address the core itself listens on.
    (EventKind::CoreStarted, field::PEER_ADDR),
    (EventKind::ConfigWaiver, field::REASON),
    (EventKind::AccessSessionClosed, field::REASON),
    (EventKind::GatewayClosed, field::REASON),
    (EventKind::TranscriptSealed, field::REASON),
    (EventKind::VaultEntryErased, field::REASON),
    (EventKind::VaultPeerRefused, field::REASON),
    (EventKind::VaultRotationOrdered, field::REASON),
    (EventKind::SecretRotationPrepared, field::REASON),
    (EventKind::SecretRotationFailed, field::REASON),
];

/// What the text of `field` says in a record of `event`.
pub fn class(event: &str, field: &str) -> Class {
    if PLAIN.contains(&field)
        || HARMLESS
            .iter()
            .any(|(kind, name)| *name == field && kind.name() == event)
    {
        Class::Plain
    } else if ADDRESSES.contains(&field) {
        Class::Address
    } else {
        Class::Personal
    }
}

/// The field that holds the port of the address in `field`.
fn port_field(field: &str) -> Option<&'static str> {
    match field {
        field::CLIENT_ADDR => Some(field::CLIENT_PORT),
        field::PEER_ADDR => Some(field::PEER_PORT),
        _ => None,
    }
}

/// `text` without its port, and its port, if it is exactly `ip:port`.
fn split(text: &str) -> Option<(String, u16)> {
    let address = text.parse::<SocketAddr>().ok()?;
    let ip = address.ip().to_string();
    // Not an address with a scope, which the two halves would lose.
    (join(&ip, address.port().into()).as_deref() == Some(text)).then(|| (ip, address.port()))
}

/// The address that [`split`] gave as `ip` and `port`.
fn join(ip: &str, port: u64) -> Option<String> {
    let ip = ip.parse().ok()?;
    Some(SocketAddr::new(ip, u16::try_from(port).ok()?).to_string())
}

/// Whether an actor of this kind is written by reference: an administrator
/// (an account of the system) or a peer (an address). A user and an agent
/// are identifiers, the core is itself.
fn hides_actor(kind: ActorKind) -> bool {
    matches!(kind, ActorKind::Admin | ActorKind::Peer)
}

/// The user that an actor is: by their UUID, or, for an administrator who
/// acts from the portal, `user:` and their UUID.
pub(crate) fn user_of(kind: ActorKind, actor: &str) -> Option<[u8; 16]> {
    match kind {
        ActorKind::User => parse_uuid(actor),
        ActorKind::Admin => parse_uuid(actor.strip_prefix("user:")?),
        _ => None,
    }
}

/// The reference that an actor is, if it is one.
pub fn actor_reference(actor: &str) -> Option<Digest> {
    let mut digest = Digest::default();
    from_hex(actor.strip_prefix(ACTOR_PREFIX)?, &mut digest).then_some(digest)
}

fn actor_text(reference: &Digest) -> String {
    format!("{ACTOR_PREFIX}{}", to_hex(reference))
}

/// The UUID of `text`, in its canonical form.
fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let mut out = [0; 16];
    (text.len() == 36
        && text
            .bytes()
            .enumerate()
            .all(|(i, b)| (b == b'-') == matches!(i, 8 | 13 | 18 | 23))
        && from_hex(&text.replace('-', ""), &mut out))
    .then_some(out)
}

/// A text about a person, before it has a reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Personal {
    /// The person it is about, or who wrote it, when the event says so: the
    /// text goes with their account.
    pub subject: Option<[u8; 16]>,
    /// The text.
    pub text: String,
}

/// What opens a reference: its salt, its person and its text.
#[derive(Clone, PartialEq, Eq)]
pub struct Opening {
    salt: [u8; 32],
    personal: Personal,
}

/// Never the text nor the salt.
impl std::fmt::Debug for Opening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opening").finish_non_exhaustive()
    }
}

impl Opening {
    /// A new opening of `personal`, under a random salt.
    ///
    /// # Errors
    ///
    /// [`AuditError::Crypto`]; [`AuditError::MalformedRecord`] for a text
    /// that no record could hold.
    pub fn draw(personal: Personal) -> Result<Self, AuditError> {
        let salt = ostena_crypto::rand::array().map_err(AuditError::Crypto)?;
        Self::new(salt, personal)
    }

    /// The opening of `personal` under `salt`.
    ///
    /// # Errors
    ///
    /// [`AuditError::MalformedRecord`] for a text that no record could hold.
    pub fn new(salt: [u8; 32], personal: Personal) -> Result<Self, AuditError> {
        if personal.text.len() > MAX_TEXT_LEN || personal.text.chars().any(char::is_control) {
            return Err(AuditError::MalformedRecord("texte personnel"));
        }
        Ok(Self { salt, personal })
    }

    /// The salt.
    pub fn salt(&self) -> &[u8; 32] {
        &self.salt
    }

    /// The text and its person.
    pub fn personal(&self) -> &Personal {
        &self.personal
    }

    /// The reference it opens.
    ///
    /// # Errors
    ///
    /// [`AuditError::Crypto`] for a salt that cannot be a key.
    pub fn reference(&self) -> Result<Digest, AuditError> {
        let key = HmacKey::new(&self.salt.to_vec().into()).map_err(AuditError::Crypto)?;
        // A marker first: no subject is never the all-zero one.
        let subject = self.personal.subject;
        Ok(key.tag(&[
            DOMAIN,
            &[u8::from(subject.is_some())],
            &subject.unwrap_or_default(),
            self.personal.text.as_bytes(),
        ]))
    }
}

/// Where a personal text is in an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Actor,
    Field(usize),
}

impl Event {
    fn uuid_of(&self, name: &str) -> Option<[u8; 16]> {
        self.fields.iter().find_map(|f| match &f.value {
            Value::Uuid(id) if f.name == name => Some(*id),
            _ => None,
        })
    }

    /// The personal texts of the event, an address without its port.
    fn personal(&self) -> Vec<(Slot, Personal, Option<u16>)> {
        let user = self.uuid_of(field::USER_ID);
        let author = user_of(self.actor_kind, &self.actor);
        let mut out = Vec::new();
        if hides_actor(self.actor_kind)
            && !self.actor.is_empty()
            && author.is_none()
            && actor_reference(&self.actor).is_none()
        {
            let subject = match self.actor_kind {
                // Whoever knocks at the account.
                ActorKind::Peer => user,
                _ => None,
            };
            let text = self.actor.clone();
            out.push((Slot::Actor, Personal { subject, text }, None));
        }
        for (i, f) in self.fields.iter().enumerate() {
            let Value::Text(text) = &f.value else {
                continue;
            };
            let (subject, text, port) = match class(self.kind.name(), &f.name) {
                Class::Plain => continue,
                Class::Personal => (user.or(author), text.clone(), None),
                // The address of who acts, not of who it is done to.
                Class::Address => {
                    let subject = author.or(user);
                    match port_field(&f.name).and_then(|_| split(text)) {
                        Some((ip, port)) => (subject, ip, Some(port)),
                        None => (subject, text.clone(), None),
                    }
                }
            };
            out.push((Slot::Field(i), Personal { subject, text }, port));
        }
        out
    }

    /// The personal texts that need a reference, each once.
    pub fn personal_texts(&self) -> BTreeSet<Personal> {
        self.personal().into_iter().map(|(_, p, _)| p).collect()
    }

    /// Whether the event still holds a personal text.
    pub fn is_clear(&self) -> bool {
        !self.personal().is_empty()
    }

    /// The event with a reference, given by `reference`, in place of each
    /// personal text.
    ///
    /// # Errors
    ///
    /// [`AuditError::MalformedRecord`] if `reference` misses one.
    pub fn with_references(
        mut self,
        reference: impl Fn(&Personal) -> Option<Digest>,
    ) -> Result<Self, AuditError> {
        for (slot, personal, port) in self.personal() {
            let digest = reference(&personal).ok_or(AuditError::MalformedRecord(
                "texte personnel sans référence",
            ))?;
            match slot {
                Slot::Actor => self.actor = actor_text(&digest),
                Slot::Field(i) => {
                    let name = port.and_then(|_| port_field(&self.fields[i].name));
                    self.fields[i].value = Value::Bytes(digest.to_vec());
                    if let (Some(name), Some(port)) = (name, port) {
                        self = self.u64(name, port.into());
                    }
                }
            }
        }
        Ok(self)
    }
}

/// The reference that `field` of a record of `event` is, if it is one.
pub fn field_reference(event: &str, field: &Field) -> Option<Digest> {
    match &field.value {
        Value::Bytes(b) if class(event, &field.name) != Class::Plain && is_text_field(field) => {
            b.as_slice().try_into().ok()
        }
        _ => None,
    }
}

/// The personal fields: those that hold a text when they are in clear. The
/// other binary fields (hashes, keys) are not references.
fn is_text_field(f: &Field) -> bool {
    PERSONAL.contains(&f.name.as_str()) || ADDRESSES.contains(&f.name.as_str())
}

/// The personal fields that are not addresses.
pub const PERSONAL: &[&str] = &[
    field::ACCOUNT,
    field::DIRECTORY_DN,
    field::DISPLAY_NAME,
    field::LOOKED_FOR,
    field::MESSAGE,
    field::NAME,
    field::PRINCIPAL,
    field::REASON,
];

/// One name of a record and its text, or `None` when nothing opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The field; `None` for the actor.
    pub field: Option<String>,
    /// The reference.
    pub reference: Digest,
    /// The text, an address with its port.
    pub text: Option<String>,
}

/// The references of `record`, in its order, opened by `text`.
pub fn named(record: &Record, text: &dyn Fn(&Digest) -> Option<String>) -> Vec<Named> {
    let actor = hides_actor(record.actor_kind)
        .then(|| actor_reference(&record.actor))
        .flatten()
        .map(|reference| Named {
            field: None,
            text: text(&reference),
            reference,
        });
    let fields = record.fields.iter().filter_map(|f| {
        let reference = field_reference(&record.event, f)?;
        let port = port_field(&f.name).and_then(|name| match record.field(name) {
            Some(Value::U64(port)) => Some(*port),
            _ => None,
        });
        let text = text(&reference).map(|t| match port.and_then(|p| join(&t, p)) {
            Some(address) => address,
            None => t,
        });
        Some(Named {
            field: Some(f.name.clone()),
            reference,
            text,
        })
    });
    actor.into_iter().chain(fields).collect()
}

/// `record` with the texts that `text` opens in place of their references,
/// as its event was before [`Event::with_references`]. What nothing opens
/// stays a reference. For reading only: the result has another hash.
pub fn resolved(record: &Record, text: &dyn Fn(&Digest) -> Option<String>) -> Record {
    let mut out = record.clone();
    for n in named(record, text) {
        let Some(text) = n.text else { continue };
        match n.field {
            None => out.actor = text,
            Some(name) => {
                if let Some(port) = port_field(&name)
                    && split(&text).is_some()
                {
                    out.fields.retain(|f| f.name != port);
                }
                if let Some(f) = out.fields.iter_mut().find(|f| f.name == name) {
                    f.value = Value::Text(text);
                }
            }
        }
    }
    out
}

/// The openings of an export, read from the file given with it: one line
/// each, `<salt> <person or -> <text>`, after `ostena-audit-names-v1
/// <chain>`. Each line proves itself against the chain; a line, or the whole
/// file, can be destroyed without touching the export nor its proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    chain: ChainId,
    names: HashMap<Digest, Opening>,
}

impl Directory {
    /// Reads a directory.
    ///
    /// # Errors
    ///
    /// [`AuditError::Io`], or [`AuditError::MalformedNames`] with the line.
    pub fn read(mut from: impl BufRead) -> Result<Self, AuditError> {
        let mut line = Vec::new();
        let mut number = 0u64;
        let bad = |number: u64, why: &'static str| AuditError::MalformedNames { line: number, why };
        let mut next = |number: &mut u64| -> Result<Option<String>, AuditError> {
            *number += 1;
            line.clear();
            let read = Read::take(&mut from, MAX_LINE as u64 + 1)
                .read_until(b'\n', &mut line)
                .map_err(|e| AuditError::Io(e.to_string()))?;
            if read == 0 {
                return Ok(None);
            }
            if line.pop() != Some(b'\n') {
                return Err(bad(*number, "ligne trop longue ou tronquée"));
            }
            String::from_utf8(line.clone())
                .map(Some)
                .map_err(|_| bad(*number, "UTF-8"))
        };
        let chain = next(&mut number)?
            .as_deref()
            .and_then(|l| l.strip_prefix(DIRECTORY_HEADER))
            .and_then(|l| l.strip_prefix(' '))
            .and_then(parse_uuid)
            .map(ChainId::from_bytes)
            .ok_or_else(|| bad(1, "en-tête"))?;
        let mut names = HashMap::new();
        while let Some(line) = next(&mut number)? {
            let opening = parse_line(&line).ok_or_else(|| bad(number, "entrée"))?;
            names.insert(opening.reference()?, opening);
        }
        Ok(Self { chain, names })
    }

    /// Writes it, in no particular order.
    ///
    /// # Errors
    ///
    /// Those of `out`.
    pub fn write(&self, out: &mut impl Write) -> std::io::Result<()> {
        write_header(out, self.chain)?;
        self.names.values().try_for_each(|o| write_opening(out, o))
    }

    /// The chain whose names it holds.
    pub fn chain(&self) -> ChainId {
        self.chain
    }

    /// How many references it opens.
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether it opens none.
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The text of `reference`.
    pub fn text(&self, reference: &Digest) -> Option<String> {
        self.names.get(reference).map(|o| o.personal.text.clone())
    }
}

fn parse_line(line: &str) -> Option<Opening> {
    let mut parts = line.splitn(3, ' ');
    let mut salt = [0; 32];
    if !from_hex(parts.next()?, &mut salt) {
        return None;
    }
    let subject = match parts.next()? {
        "-" => None,
        id => Some(parse_uuid(id)?),
    };
    let text = parts.next()?.to_owned();
    Opening::new(salt, Personal { subject, text }).ok()
}

/// Writes the first line of a [`Directory`].
///
/// # Errors
///
/// Those of `out`.
pub fn write_header(out: &mut impl Write, chain: ChainId) -> std::io::Result<()> {
    writeln!(out, "{DIRECTORY_HEADER} {chain}")
}

/// Writes one line of a [`Directory`].
///
/// # Errors
///
/// Those of `out`.
pub fn write_opening(out: &mut impl Write, opening: &Opening) -> std::io::Result<()> {
    let Opening { salt, personal } = opening;
    // The identifiers of the chain and of a person have the same text form.
    let subject = personal
        .subject
        .map_or_else(|| "-".to_owned(), |id| ChainId::from_bytes(id).to_string());
    writeln!(out, "{} {subject} {}", to_hex(salt), personal.text)
}

/// References drawn in memory, for the tests of the writers of a chain.
#[derive(Debug, Default)]
pub struct Memory(HashMap<Personal, Opening>);

impl Memory {
    /// `event` with its references, the new ones drawn.
    ///
    /// # Errors
    ///
    /// As [`Opening::draw`].
    pub fn hide(&mut self, event: Event) -> Result<Event, AuditError> {
        for personal in event.personal_texts() {
            if !self.0.contains_key(&personal) {
                self.0.insert(personal.clone(), Opening::draw(personal)?);
            }
        }
        event.with_references(|p| self.0.get(p)?.reference().ok())
    }

    /// Their directory.
    ///
    /// # Errors
    ///
    /// Those of `out`.
    pub fn write(&self, out: &mut impl Write, chain: ChainId) -> std::io::Result<()> {
        write_header(out, chain)?;
        self.0.values().try_for_each(|o| write_opening(out, o))
    }
}

const _: () = assert!(ACTOR_PREFIX.len() + 64 <= MAX_ACTOR_LEN);

#[cfg(test)]
mod tests;
