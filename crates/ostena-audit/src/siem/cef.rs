//! The events of the chain in the `ArcSight` Common Event Format, CEF
//! version 0 (ADR-0012, amendment of 2026-12-23), for the collectors that
//! do not read OCSF. Same transport, same order, same proof
//! ([`super::check`]) as [`super::ocsf`].
//!
//! `CEF:0|Ostena|Ostena|<version>|<event>|<name>|<severity>|<extension>`
//!
//! Escaping, per the CEF implementation standard: `\` and `|` in the
//! header; `\`, `=`, and line ends (`\n`, `\r`) in the values of the
//! extension. Every other control character, and the Unicode line and
//! paragraph separators, become U+FFFD: a message is one line whatever the
//! names it carries, and no text can start a field or a message.
//!
//! What the record holds goes to the keys of the CEF dictionary when one
//! means the same thing, to labelled custom strings and numbers for what a
//! SIEM correlates on, and otherwise to a key `Ostena<Field>`: no field of
//! the record is left out. A text longer than its key admits is cut, and
//! ends with `…`.

use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};

use super::{HEAD_EVENT, hex, levels_of, outcome_name, user_type, uuid_text};
use crate::event::field;
use crate::head::{HEAD_V2_LEN, Head, TEXT_V2_PREFIX};
use crate::names::{Named, actor_reference};
use crate::record::{ActorKind, Outcome, Record, Value};

/// What precedes the product version, the only part of an event that
/// depends on the binary that sent it.
pub(super) const PREFIX: &str = "CEF:0|Ostena|Ostena|";

/// The longest text of a key whose length the dictionary does not give,
/// and of the custom strings.
const MAX_CUSTOM: usize = 4000;

/// Longest part of the text form of a head in one custom string.
const HEAD_SPLIT: usize = 3600;
const _: () = assert!(HEAD_SPLIT <= MAX_CUSTOM);
const _: () = assert!(TEXT_V2_PREFIX.len() + 2 * HEAD_V2_LEN <= HEAD_SPLIT + MAX_CUSTOM);

/// What comes between the two parts.
const HEAD_JOIN: &str = " cs3Label=SignedHeadEnd cs3=";

/// The text form of the head held by a CEF event, its two parts joined.
pub(super) fn head_text(event: &str) -> Option<String> {
    let event = &event[event.find("ostena-audit-head-v")?..];
    let start = event.split(' ').next()?;
    let end = event[start.len()..]
        .strip_prefix(HEAD_JOIN)
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default();
    Some(format!("{start}{end}"))
}

/// The CEF severity (0 to 10) of the OCSF one: Low, Medium, High, Very-High.
fn severity(event: &str, outcome: Outcome) -> u8 {
    match levels_of(event, outcome).0 {
        ..=2 => 1,
        3 => 5,
        4 => 8,
        _ => 10,
    }
}

/// `c` in one line, whatever it is.
const fn printable(c: char) -> char {
    if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
        char::REPLACEMENT_CHARACTER
    } else {
        c
    }
}

/// A field of the header.
fn header(out: &mut String, text: &str) {
    for c in text.chars() {
        if matches!(c, '\\' | '|') {
            out.push('\\');
        }
        out.push(printable(c));
    }
}

/// The extension being written.
struct Extension<'a> {
    out: &'a mut String,
    first: bool,
}

impl Extension<'_> {
    /// A pair whose value is at most `max` characters before escaping.
    fn text(&mut self, key: &str, value: &str, max: usize) {
        if !std::mem::take(&mut self.first) {
            self.out.push(' ');
        }
        self.out.push_str(key);
        self.out.push('=');
        let long = value.chars().nth(max).is_some();
        let kept = if long { max - 1 } else { max };
        for c in value.chars().take(kept) {
            match c {
                '\\' => self.out.push_str("\\\\"),
                '=' => self.out.push_str("\\="),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                c => self.out.push(printable(c)),
            }
        }
        if long {
            self.out.push('…');
        }
    }

    fn number(&mut self, key: &str, value: u64) {
        self.text(key, &value.to_string(), 20);
    }

    /// A custom string or number (`cs1`, `cn1`…) and its label.
    fn custom(&mut self, key: &str, label: &str, value: &str) {
        self.text(&format!("{key}Label"), label, 1023);
        self.text(key, value, MAX_CUSTOM);
    }

    /// The address of a client: `src` and `spt`, the IPv6 custom address
    /// (`src` is IPv4 in CEF 0), or a name (`shost`) for what is not an
    /// address, such as a pseudonym.
    fn source(&mut self, text: &str) {
        let (ip, port) = match text.parse::<SocketAddr>() {
            Ok(a) => (Some(a.ip()), Some(a.port())),
            Err(_) => (text.parse::<IpAddr>().ok(), None),
        };
        match ip {
            Some(ip @ IpAddr::V4(_)) => self.text("src", &ip.to_string(), 15),
            Some(ip @ IpAddr::V6(_)) => {
                self.custom("c6a2", "Source IPv6 Address", &ip.to_string());
            }
            None => self.text("shost", text, 1023),
        }
        if let Some(port) = port {
            self.number("spt", port.into());
        }
    }
}

fn is_address(name: &str) -> bool {
    matches!(name, field::CLIENT_ADDR | field::PEER_ADDR)
}

/// What a CEF event says before its own fields.
struct Common<'a> {
    event: &'a str,
    outcome: Outcome,
    time_ms: u64,
    sequence: u64,
    chain: &'a str,
}

/// The header and the first pairs.
fn start<'a>(out: &'a mut String, c: &Common<'_>, version: &str) -> Extension<'a> {
    out.push_str(PREFIX);
    header(out, version);
    out.push('|');
    header(out, c.event);
    out.push('|');
    header(out, &c.event.replace(['.', '_'], " "));
    let _ = write!(out, "|{}|", severity(c.event, c.outcome));
    let mut x = Extension { out, first: true };
    x.number("rt", c.time_ms);
    x.number("externalId", c.sequence);
    x.text("cat", "audit", 1023);
    x.text("outcome", outcome_name(c.outcome), 63);
    x.custom("cs1", "ChainId", c.chain);
    x
}

/// The CEF event of `record`, one line, written by the product at
/// `version`. `externalId` is the number of the record in the chain `cs1`:
/// together they are unique among the records, so that a collector can drop
/// a record sent twice and see a gap. A head has the number of the record it
/// covers, and its own event (`audit.head`).
pub fn cef(record: &Record, version: &str) -> String {
    let chain = record.chain_id.to_string();
    let mut out = String::with_capacity(512 + record.fields.len() * 64);
    let mut x = start(
        &mut out,
        &Common {
            event: &record.event,
            outcome: record.outcome,
            time_ms: record.time_ms,
            sequence: record.seq,
            chain: &chain,
        },
        version,
    );
    // Who acted. A user or an agent is an identifier, a peer an address.
    x.text("OstenaActorType", user_type(record.actor_kind).1, 63);
    let mut source = false;
    match record.actor_kind {
        _ if actor_reference(&record.actor).is_some() => {
            x.text("OstenaActor", &record.actor, 1023);
        }
        ActorKind::User | ActorKind::Agent => x.text("suid", &record.actor, 1023),
        ActorKind::Admin => x.text("suser", &record.actor, 1023),
        ActorKind::Core => x.text("sproc", &record.actor, 1023),
        ActorKind::Peer => {
            x.source(&record.actor);
            source = true;
        }
    }
    for f in &record.fields {
        let uuid;
        let (name, value) = (f.name.as_str(), &f.value);
        let text = match value {
            Value::Text(t) => Some(t.as_str()),
            Value::Uuid(u) => {
                uuid = uuid_text(u);
                Some(uuid.as_str())
            }
            _ => None,
        };
        match (name, value, text) {
            (n, Value::Text(t), _) if is_address(n) && !source => {
                source = true;
                x.source(t);
            }
            (field::ACCOUNT, _, Some(t)) => x.text("duser", t, 1023),
            (field::ACCOUNT_ID, _, Some(t)) => x.text("duid", t, 1023),
            (field::HOST, _, Some(t)) => {
                x.text("dhost", t, 1023);
                if let Ok(IpAddr::V4(ip)) = t.parse() {
                    x.text("dst", &ip.to_string(), 15);
                }
            }
            (field::PORT, Value::U64(n), _) => x.number("dpt", *n),
            (field::PROTOCOL, _, Some(t)) => x.text("app", t, 31),
            (field::REASON, _, Some(t)) => x.text("reason", t, 1023),
            (field::SHA256, Value::Bytes(b), _) => x.text("fileHash", &hex(b), 255),
            (field::CODE, _, Some(t)) => x.custom("cs3", "Code", t),
            (field::ACCESS_SESSION, _, Some(t)) => x.custom("cs4", "AccessSession", t),
            (field::LOGIN_SESSION, _, Some(t)) => x.custom("cs5", "LoginSession", t),
            (field::RESOURCE, _, Some(t)) => x.custom("cs6", "Resource", t),
            (field::BYTES_TO_TARGET, Value::U64(n), _) => {
                x.custom("cn1", "BytesToTarget", &n.to_string());
            }
            (field::BYTES_FROM_TARGET, Value::U64(n), _) => {
                x.custom("cn2", "BytesFromTarget", &n.to_string());
            }
            (_, _, Some(t)) => x.text(&own_key(name), t, MAX_CUSTOM),
            (_, Value::U64(n), _) => x.number(&own_key(name), *n),
            (_, Value::Bool(b), _) => x.text(&own_key(name), &b.to_string(), 5),
            // Whole: a digest or a key, at most a record (8 KiB).
            (_, Value::Bytes(b), _) => x.text(&own_key(name), &hex(b), usize::MAX),
            (_, Value::Text(_) | Value::Uuid(_), None) => {}
        }
    }
    out
}

/// What starts the names added to an event: no value holds it, `=` is
/// escaped there.
pub(super) const NAMES: &str = " OstenaNames=";

/// The CEF event `event` with the names `added`, under the keys a record
/// written before ADR-0036 has for them (the event has none of these: it
/// has the references under keys of its own).
pub(super) fn with_names(mut event: String, added: &[Named]) -> String {
    if added.is_empty() {
        return event;
    }
    event.push_str(NAMES);
    let _ = write!(event, "{}", added.len());
    let mut x = Extension {
        out: &mut event,
        first: false,
    };
    let mut source = false;
    for n in added {
        let text = n.text.as_deref().unwrap_or_default();
        match n.field.as_deref() {
            // An administrator; a peer is an address.
            None if text.parse::<IpAddr>().is_err() => x.text("suser", text, 1023),
            None => {
                x.source(text);
                source = true;
            }
            Some(name) if is_address(name) && !source => {
                x.source(text);
                source = true;
            }
            Some(field::ACCOUNT) => x.text("duser", text, 1023),
            Some(field::REASON) => x.text("reason", text, 1023),
            Some(name) => x.text(&format!("{}Text", own_key(name)), text, MAX_CUSTOM),
        }
    }
    event
}

/// The CEF event of a signed head: event [`HEAD_EVENT`], `externalId` the
/// record it covers, its text form in `cs2`, verified with the public key
/// of the audit alone. A head v2 is longer than a custom string may be: its
/// text goes on in `cs3`.
pub fn head_cef(head: &Head, version: &str) -> String {
    let chain = head.chain_id().to_string();
    let mut out = String::with_capacity(1024);
    let mut x = start(
        &mut out,
        &Common {
            event: HEAD_EVENT,
            outcome: Outcome::Success,
            time_ms: head.time_ms(),
            sequence: head.record_seq(),
            chain: &chain,
        },
        version,
    );
    x.text("OstenaActorType", user_type(ActorKind::Core).1, 63);
    x.text("sproc", "core", 1023);
    let text = head.to_text();
    let (start, end) = text.split_at(text.len().min(HEAD_SPLIT));
    x.custom("cs2", "SignedHead", start);
    if !end.is_empty() {
        x.custom("cs3", "SignedHeadEnd", end);
    }
    x.custom("cn3", "HeadNumber", &head.head_no().to_string());
    out
}

/// `user_id` as `OstenaUserId`: letters and digits only, as the standard
/// asks of the keys it does not define. Names of fields are the product's.
pub(super) fn own_key(name: &str) -> String {
    let mut key = String::from("Ostena");
    let mut upper = true;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            key.push(if upper { c.to_ascii_uppercase() } else { c });
            upper = false;
        } else {
            upper = true;
        }
    }
    key
}

#[cfg(test)]
mod tests;
