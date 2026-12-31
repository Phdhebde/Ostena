//! What an alert says (ADR-0066, section 3): from the records of the audit
//! chain to a mail, a Teams card or JSON. Pure.

use std::collections::HashMap;
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ostena_audit::{EventKind, Record, Value, field};
use ostena_common::api::alerts::{AlertLanguage, AlertTopic, MailSettings};
use ostena_common::logging::utc_text;
use serde::Serialize;
use serde_json::json;

/// Most lines of a message: beyond, their number.
pub(super) const MAX_LINES: usize = 25;
/// Version of the JSON of the webhooks.
const VERSION: u8 = 1;

/// The events of a topic.
pub(super) const fn events_of(topic: AlertTopic) -> &'static [EventKind] {
    match topic {
        AlertTopic::Requests => &[EventKind::AccessRequestCreated, EventKind::CheckoutCreated],
        AlertTopic::Emergencies => &[
            EventKind::EmergencyOpened,
            EventKind::EmergencyReviewOverdue,
        ],
        AlertTopic::Gateways => &[EventKind::AgentSilent, EventKind::AgentAnswers],
        AlertTopic::Expiring => &[EventKind::RightsEndingSoon],
        AlertTopic::Accounts => &[EventKind::LoginLocked],
        AlertTopic::Health => &[
            EventKind::AuditEventsLost,
            EventKind::AuditForwardFailed,
            EventKind::AuditTimestampFailed,
            EventKind::IdentitySourceUnavailable,
        ],
    }
}

/// The page of the portal where one answers.
const fn page_of(topic: AlertTopic) -> &'static str {
    match topic {
        AlertTopic::Requests => "approvals",
        AlertTopic::Emergencies => "emergencies",
        AlertTopic::Gateways => "gateways",
        AlertTopic::Expiring => "rights",
        AlertTopic::Accounts => "people",
        AlertTopic::Health => "security",
    }
}

/// The names of the people and the machines of some records, by identifier.
pub(super) type Known = HashMap<[u8; 16], String>;

/// One thing to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Line {
    pub topic: AlertTopic,
    /// The name of the event; `alert.tested` for a trial.
    pub event: String,
    pub seq: u64,
    /// Unix seconds.
    pub time: u64,
    pub text: String,
}

/// What a message is made of.
#[derive(Debug, Clone)]
pub(super) struct Message {
    pub lines: Vec<Line>,
    /// How many more there were.
    pub more: usize,
    pub language: AlertLanguage,
    /// The origin of the portal.
    pub origin: String,
}

fn text<'a>(record: &'a Record, name: &str) -> Option<&'a str> {
    match record.field(name) {
        Some(Value::Text(t)) => Some(t),
        _ => None,
    }
}

fn number(record: &Record, name: &str) -> Option<u64> {
    match record.field(name) {
        Some(Value::U64(n)) => Some(*n),
        _ => None,
    }
}

/// The identifiers `record` names: its person and its gateway.
pub(super) fn identifiers(record: &Record) -> impl Iterator<Item = [u8; 16]> + '_ {
    [field::USER_ID, field::AGENT_ID]
        .into_iter()
        .filter_map(|name| match record.field(name) {
            Some(Value::Uuid(id)) => Some(*id),
            _ => None,
        })
}

/// What `record` says; with the names of `known`, or without any name.
pub(super) fn line(
    record: &Record,
    known: Option<&Known>,
    language: AlertLanguage,
) -> Option<Line> {
    let (topic, kind) = AlertTopic::ALL.into_iter().find_map(|topic| {
        let kind = events_of(topic).iter().find(|k| k.name() == record.event)?;
        Some((topic, *kind))
    })?;
    let fr = language == AlertLanguage::Fr;
    let say = |french: &str, english: &str| if fr { french } else { english }.to_owned();
    let mut text_of = match kind {
        EventKind::AccessRequestCreated => say(
            "Une demande d'accès attend une réponse",
            "An access request is waiting for an answer",
        ),
        EventKind::CheckoutCreated => say(
            "Une demande de mot de passe attend une réponse",
            "A password request is waiting for an answer",
        ),
        EventKind::EmergencyOpened => say(
            "Un accès d'urgence vient d'être ouvert",
            "An emergency access has just been opened",
        ),
        EventKind::EmergencyReviewOverdue => say(
            "La revue d'un accès d'urgence est en retard",
            "The review of an emergency access is overdue",
        ),
        EventKind::AgentSilent => say(
            "Une passerelle ne répond plus",
            "A gateway no longer answers",
        ),
        EventKind::AgentAnswers => say(
            "Une passerelle répond de nouveau",
            "A gateway answers again",
        ),
        EventKind::RightsEndingSoon => {
            let n = number(record, field::COUNT).unwrap_or(0);
            match (fr, n) {
                (true, 0 | 1) => "Un accès se termine dans moins de sept jours".to_owned(),
                (true, n) => format!("{n} accès se terminent dans moins de sept jours"),
                (false, 0 | 1) => "One access ends in less than seven days".to_owned(),
                (false, n) => format!("{n} accesses end in less than seven days"),
            }
        }
        EventKind::LoginLocked => say(
            "Un compte est verrouillé après trop d'échecs de connexion",
            "An account is locked after too many failed sign-ins",
        ),
        EventKind::AuditEventsLost => say(
            "Des événements du journal ont été perdus",
            "Events of the journal have been lost",
        ),
        EventKind::AuditForwardFailed => say(
            "Le journal n'arrive plus à un collecteur",
            "The journal no longer reaches a collector",
        ),
        EventKind::AuditTimestampFailed => say(
            "Le journal n'est plus horodaté",
            "The journal is no longer time-stamped",
        ),
        EventKind::IdentitySourceUnavailable => say(
            "Un annuaire ne répond plus",
            "A directory no longer answers",
        ),
        _ => return None,
    };
    if let Some(known) = known {
        let who: Vec<&str> = identifiers(record)
            .filter_map(|id| known.get(&id).map(String::as_str))
            .collect();
        let whither =
            text(record, field::RESOURCE).map(|resource| match text(record, field::ACCOUNT) {
                Some(account) => format!("{account}@{resource}"),
                None => resource.to_owned(),
            });
        let source =
            text(record, field::IDENTITY_SOURCE).or_else(|| text(record, field::DESTINATION));
        let said: Vec<&str> = who
            .into_iter()
            .chain(whither.as_deref())
            .chain(source)
            .collect();
        if !said.is_empty() {
            let _ = write!(
                text_of,
                "{} {}",
                if fr { " :" } else { ":" },
                said.join(", ")
            );
        }
    }
    // A name may hold anything but a line of its own.
    text_of.retain(|c| !c.is_control());
    Some(Line {
        topic,
        event: record.event.clone(),
        seq: record.seq,
        time: record.time_ms / 1000,
        text: text_of,
    })
}

impl Message {
    /// `lines`, the first [`MAX_LINES`] of them.
    pub(super) fn new(mut lines: Vec<Line>, language: AlertLanguage, origin: String) -> Self {
        let more = lines.len().saturating_sub(MAX_LINES);
        lines.truncate(MAX_LINES);
        Self {
            lines,
            more,
            language,
            origin,
        }
    }

    /// The message of a trial, at `now`.
    pub(super) fn trial(language: AlertLanguage, origin: String, now: u64) -> Self {
        let text = match language {
            AlertLanguage::Fr => "Essai : les alertes d'Ostena arrivent bien ici",
            AlertLanguage::En => "Trial: the alerts of Ostena do arrive here",
        };
        let line = Line {
            topic: AlertTopic::Health,
            event: EventKind::AlertTested.name().to_owned(),
            seq: 0,
            time: now,
            text: text.to_owned(),
        };
        Self::new(vec![line], language, origin)
    }

    fn fr(&self) -> bool {
        self.language == AlertLanguage::Fr
    }

    /// The page to open: that of the topic when there is only one.
    fn link(&self) -> String {
        let mut topics = self.lines.iter().map(|l| l.topic);
        let first = topics.next();
        match first {
            Some(topic) if self.trial_only() || topics.any(|t| t != topic) => {
                format!("{}/", self.origin)
            }
            Some(topic) => format!("{}/#{}", self.origin, page_of(topic)),
            None => format!("{}/", self.origin),
        }
    }

    fn trial_only(&self) -> bool {
        self.lines
            .iter()
            .all(|l| l.event == EventKind::AlertTested.name())
    }

    /// One line that says it all, or how many there are.
    pub(super) fn title(&self) -> String {
        match (&self.lines[..], self.fr()) {
            ([line], true) => format!("Ostena : {}", lower(&line.text)),
            ([line], false) => format!("Ostena: {}", lower(&line.text)),
            (lines, true) => format!("Ostena : {} alertes", lines.len() + self.more),
            (lines, false) => format!("Ostena: {} alerts", lines.len() + self.more),
        }
    }

    fn rest(&self) -> Option<String> {
        (self.more > 0).then(|| {
            if self.fr() {
                format!("Et {} de plus.", self.more)
            } else {
                format!("And {} more.", self.more)
            }
        })
    }

    /// The mail, headers included, that `mail` sends; `id` names it.
    pub(super) fn mail(&self, mail: &MailSettings, id: &str, host: &str, now: u64) -> Vec<u8> {
        let mut body = String::new();
        for line in &self.lines {
            let _ = write!(body, "{}\r\n", told(line));
        }
        if let Some(rest) = self.rest() {
            let _ = write!(body, "{rest}\r\n");
        }
        let foot = if self.fr() {
            "Ouvrir Ostena :"
        } else {
            "Open Ostena:"
        };
        let _ = write!(body, "\r\n{foot} {}\r\n", self.link());
        let mut out = String::new();
        let _ = write!(
            out,
            "From: Ostena <{}>\r\nTo: {}\r\nSubject: {}\r\nDate: {}\r\n\
             Message-ID: <{id}@{host}>\r\nAuto-Submitted: auto-generated\r\n\
             MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n",
            mail.sender,
            mail.recipients.join(",\r\n "),
            encoded_words(&self.title()),
            mail_date(now),
        );
        let coded = STANDARD.encode(body);
        let mut rest = coded.as_str();
        while !rest.is_empty() {
            let (line, after) = rest.split_at(rest.len().min(76));
            out.push_str(line);
            out.push_str("\r\n");
            rest = after;
        }
        out.into_bytes()
    }

    /// The card of a Teams channel (Workflows webhook).
    pub(super) fn card(&self) -> Vec<u8> {
        let mut body = vec![json!({
            "type": "TextBlock", "text": plain(&self.title()),
            "weight": "Bolder", "size": "Medium", "wrap": true
        })];
        body.extend(
            self.lines
                .iter()
                .map(|line| json!({"type": "TextBlock", "text": plain(&told(line)), "wrap": true})),
        );
        body.extend(
            self.rest()
                .map(|rest| json!({"type": "TextBlock", "text": rest, "wrap": true})),
        );
        let open = if self.fr() {
            "Ouvrir Ostena"
        } else {
            "Open Ostena"
        };
        json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": null,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.2",
                    "body": body,
                    "actions": [{"type": "Action.OpenUrl", "title": open, "url": self.link()}]
                }
            }]
        })
        .to_string()
        .into_bytes()
    }

    /// The JSON of a webhook; `id` names the message.
    pub(super) fn json(&self, id: &str, now: u64) -> Vec<u8> {
        #[derive(Serialize)]
        struct Alert<'a> {
            topic: AlertTopic,
            event: &'a str,
            seq: u64,
            time: u64,
            text: &'a str,
        }
        let alerts: Vec<Alert<'_>> = self
            .lines
            .iter()
            .map(|l| Alert {
                topic: l.topic,
                event: &l.event,
                seq: l.seq,
                time: l.time,
                text: &l.text,
            })
            .collect();
        json!({
            "version": VERSION, "id": id, "time": now, "title": self.title(),
            "alerts": alerts, "more": self.more, "link": self.link()
        })
        .to_string()
        .into_bytes()
    }
}

/// What a line says, and when.
fn told(line: &Line) -> String {
    format!("{} ({})", line.text, utc_text(line.time))
}

/// `text` with its first letter small, after « Ostena : ».
fn lower(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_lowercase().chain(chars).collect())
        .unwrap_or_default()
}

/// `text` without what the cards read as Markdown: a name makes no link.
fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(
            c,
            '[' | ']' | '*' | '_' | '`' | '#' | '~' | '\\' | '<' | '>'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `text` as encoded words (RFC 2047), of 75 characters at most each.
fn encoded_words(text: &str) -> String {
    let mut words: Vec<String> = vec![String::new()];
    for c in text.chars() {
        // 45 bytes are 60 characters of base64, and 12 around them.
        if words.last().is_some_and(|w| w.len() + c.len_utf8() > 45) {
            words.push(String::new());
        }
        if let Some(word) = words.last_mut() {
            word.push(c);
        }
    }
    words
        .iter()
        .map(|w| format!("=?utf-8?B?{}?=", STANDARD.encode(w)))
        .collect::<Vec<_>>()
        .join("\r\n ")
}

/// The date of a mail (RFC 5322), from `utc_text`.
fn mail_date(now: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let told = utc_text(now);
    let mut parts = told.split(['-', ' ']);
    let year = parts.next().unwrap_or_default();
    let month = parts
        .next()
        .and_then(|m| m.parse::<usize>().ok())
        .unwrap_or(1);
    let day = parts.next().unwrap_or_default();
    let time = parts.next().unwrap_or_default();
    let weekday = usize::try_from(now / 86_400 % 7).unwrap_or(0);
    format!(
        "{}, {day} {} {year} {time} +0000",
        DAYS.get(weekday).unwrap_or(&"Thu"),
        MONTHS.get(month.wrapping_sub(1)).unwrap_or(&"Jan"),
    )
}

#[cfg(test)]
mod tests {
    use ostena_audit::{ActorKind, ChainId, ChainTip, Event, Outcome};
    use ostena_common::api::alerts::MailSecurity;

    use super::*;

    fn record(event: Event) -> Record {
        let mut tip = ChainTip::empty(ChainId::from_bytes([1; 16]));
        let appended = tip.append_clear(event, 1_798_657_440_000).unwrap();
        Record::decode(&appended.body).unwrap()
    }

    fn request() -> Record {
        record(
            Event::new(
                EventKind::AccessRequestCreated,
                Outcome::Success,
                ActorKind::User,
                "u",
            )
            .uuid(field::USER_ID, [2; 16])
            .text(field::RESOURCE, "srv-db01")
            .text(field::ACCOUNT, "root"),
        )
    }

    #[test]
    fn names_only_when_asked() {
        let known = Known::from([([2; 16], "Alice\r\nBcc: x [y](z)".to_owned())]);
        let without = line(&request(), None, AlertLanguage::Fr).unwrap();
        assert_eq!(without.text, "Une demande d'accès attend une réponse");
        let with = line(&request(), Some(&known), AlertLanguage::En).unwrap();
        assert_eq!(
            with.text,
            "An access request is waiting for an answer: AliceBcc: x [y](z), root@srv-db01"
        );
        let message = Message::new(vec![with], AlertLanguage::En, "https://o.test".into());
        let card = String::from_utf8(message.card()).unwrap();
        assert!(card.contains(r"\\[y\\](z)"), "{card}");
        assert!(card.contains("https://o.test/#approvals"));
        let json: serde_json::Value = serde_json::from_slice(&message.json("m1", 5)).unwrap();
        assert_eq!(json["alerts"][0]["event"], "access_request.created");
        assert_eq!(json["alerts"][0]["topic"], "requests");
    }

    #[test]
    fn a_mail() {
        let mail = MailSettings {
            security: MailSecurity::Tls,
            sender: "ostena@a.test".into(),
            recipients: vec!["x@a.test".into(), "y@a.test".into()],
            login: None,
        };
        let one = line(&request(), None, AlertLanguage::Fr).unwrap();
        let lines = vec![one; MAX_LINES + 2];
        let message = Message::new(lines, AlertLanguage::Fr, "https://o.test".into());
        let sent = String::from_utf8(message.mail(&mail, "m1", "o.test", 1_798_657_440)).unwrap();
        let (head, body) = sent.split_once("\r\n\r\n").unwrap();
        assert!(head.contains("To: x@a.test,\r\n y@a.test\r\n"));
        assert!(head.contains("Date: Wed, 30 Dec 2026 19:04:00 +0000\r\n"));
        assert!(sent.is_ascii() && sent.split("\r\n").all(|l| l.len() <= 78));
        assert!(!sent.replace("\r\n", "").contains(['\r', '\n']));
        let read = STANDARD.decode(body.replace("\r\n", "")).unwrap();
        let read = String::from_utf8(read).unwrap();
        assert!(read.contains("Et 2 de plus."));
        assert!(read.ends_with("Ouvrir Ostena : https://o.test/#approvals\r\n"));
        assert_eq!(message.title(), "Ostena : 27 alertes");
    }

    #[test]
    fn a_subject_is_cut_between_letters() {
        let words = encoded_words(&"é".repeat(60));
        let mut read = String::new();
        for word in words.split("\r\n ") {
            assert!(word.len() <= 75);
            let coded = word
                .strip_prefix("=?utf-8?B?")
                .and_then(|w| w.strip_suffix("?="))
                .unwrap();
            read += std::str::from_utf8(&STANDARD.decode(coded).unwrap()).unwrap();
        }
        assert_eq!(read, "é".repeat(60));
    }

    #[test]
    fn every_event_has_its_words() {
        for topic in AlertTopic::ALL {
            for kind in events_of(topic) {
                let event = Event::new(*kind, Outcome::Success, ActorKind::Core, "core")
                    .u64(field::COUNT, 3);
                for language in [AlertLanguage::Fr, AlertLanguage::En] {
                    let line = line(&record(event.clone()), None, language).unwrap();
                    assert_eq!((line.topic, line.text.is_empty()), (topic, false));
                }
            }
        }
    }
}
