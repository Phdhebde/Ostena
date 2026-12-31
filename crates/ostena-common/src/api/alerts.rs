//! Messages of the alerts outside the portal (`/api/v1/admin/alerts`;
//! ADR-0066): where they go (a mail server, a Teams channel, a webhook),
//! about what, and how the last ones went.
//!
//! Strict JSON, as [`super::web`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::login::{is_uuid, secret_from_string, secret_len, secret_to_string};
use super::portal::is_display_name;
use super::web::{MAX_BODY, WireError};
use crate::secret::SecretString;

/// Most destinations.
pub const MAX_DESTINATIONS: usize = 32;
/// Most recipients of a mail destination.
pub const MAX_RECIPIENTS: usize = 20;
/// Longest address of a destination.
pub const MAX_ADDRESS: usize = 2048;
/// Longest password or secret.
const MAX_SECRET: usize = 512;
/// Longest list of authorities, PEM.
pub const MAX_AUTHORITY: usize = 32 * 1024;

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, WireError> {
    if body.len() > MAX_BODY {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

/// What a destination is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertKind {
    /// A mail server (SMTP).
    Email,
    /// The webhook of a Teams channel (Workflows).
    Teams,
    /// Any tool that takes a `POST` of JSON.
    Webhook,
}

impl AlertKind {
    /// The name stored and sent.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Teams => "teams",
            Self::Webhook => "webhook",
        }
    }

    /// The kind named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Email, Self::Teams, Self::Webhook]
            .into_iter()
            .find(|k| k.as_str() == name)
    }
}

/// What an alert is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertTopic {
    /// A request waits for an answer.
    Requests,
    /// An emergency access was opened, or its review is late.
    Emergencies,
    /// A gateway no longer answers, or answers again.
    Gateways,
    /// Accesses end soon.
    Expiring,
    /// An account was locked after too many failures.
    Accounts,
    /// The journal, its export or a directory fails.
    Health,
}

impl AlertTopic {
    /// Every topic.
    pub const ALL: [Self; 6] = [
        Self::Requests,
        Self::Emergencies,
        Self::Gateways,
        Self::Expiring,
        Self::Accounts,
        Self::Health,
    ];

    /// The name stored and sent.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requests => "requests",
            Self::Emergencies => "emergencies",
            Self::Gateways => "gateways",
            Self::Expiring => "expiring",
            Self::Accounts => "accounts",
            Self::Health => "health",
        }
    }

    /// The topic named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.as_str() == name)
    }
}

/// The language of the messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertLanguage {
    /// French.
    Fr,
    /// English.
    En,
}

/// How a mail server is reached; never in clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MailSecurity {
    /// TLS from the first byte (port 465).
    Tls,
    /// `STARTTLS`, required (ports 587 and 25).
    Starttls,
}

/// What a mail destination has besides its server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailSettings {
    /// How the server is reached.
    pub security: MailSecurity,
    /// The address the mails come from.
    pub sender: String,
    /// Whom they go to, 1 to [`MAX_RECIPIENTS`].
    pub recipients: Vec<String>,
    /// The name of the core at the server, if it asks for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
}

/// What an administrator chooses, for every kind of destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertSettings {
    /// The name to read.
    pub name: String,
    /// About what; none twice.
    pub topics: Vec<AlertTopic>,
    /// Whether the messages say who and where.
    pub with_names: bool,
    /// The language of the messages.
    pub language: AlertLanguage,
    /// Whether a server without post-quantum key exchange, or with an RSA
    /// certificate, is accepted (ADR-0066, section 5).
    pub classic_tls: bool,
    /// Whether it receives anything.
    pub enabled: bool,
    /// For a mail destination only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail: Option<MailSettings>,
}

/// An address of a mailbox: ASCII, `local@domain`, nothing that could end a
/// line or a command.
pub fn is_mailbox(s: &str) -> bool {
    let Some((local, domain)) = s.rsplit_once('@') else {
        return false;
    };
    (1..=64).contains(&local.len())
        && (1..=253).contains(&domain.len())
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b))
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && !domain.starts_with(['.', '-'])
}

/// `host:port` or `[ipv6]:port` of a mail server.
pub fn parse_server(address: &str) -> Option<(&str, u16)> {
    let (host, port) = address.rsplit_once(':')?;
    let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
    let (host, ok) = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => (v6, v6.parse::<std::net::Ipv6Addr>().is_ok()),
        None => (
            host,
            (1..=253).contains(&host.len())
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')),
        ),
    };
    ok.then_some((host, port))
}

impl AlertSettings {
    fn check(&self) -> Result<(), WireError> {
        if !is_display_name(&self.name) {
            return Err(WireError::Field("name", "1 à 128 caractères"));
        }
        let mut topics = self.topics.clone();
        topics.sort_unstable();
        topics.dedup();
        if topics.len() != self.topics.len() || topics.is_empty() {
            return Err(WireError::Field(
                "topics",
                "au moins un sujet, sans doublon",
            ));
        }
        let Some(mail) = &self.mail else {
            return Ok(());
        };
        if !is_mailbox(&mail.sender) {
            return Err(WireError::Field("sender", "adresse électronique"));
        }
        if mail.recipients.is_empty()
            || mail.recipients.len() > MAX_RECIPIENTS
            || !mail.recipients.iter().all(|r| is_mailbox(r))
        {
            return Err(WireError::Field(
                "recipients",
                "1 à 20 adresses électroniques",
            ));
        }
        let bad = |l: &String| l.is_empty() || l.len() > 256 || l.chars().any(char::is_control);
        if mail.login.as_ref().is_some_and(bad) {
            return Err(WireError::Field("login", "1 à 256 octets"));
        }
        Ok(())
    }
}

/// Browser → core: a destination to create (`POST /api/v1/admin/alerts`).
///
/// No `Debug`: the address of a Teams channel is a secret, as a password.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAlertDestination {
    /// What it is; never changed after.
    pub kind: AlertKind,
    /// The rest.
    pub destination: AlertDestinationChange,
}

/// Browser → core: a destination as it is to be
/// (`POST /api/v1/admin/alerts/{id}`).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertDestinationChange {
    /// What the administrator chooses.
    pub settings: AlertSettings,
    /// `host:port` of a mail server, the `https://` URL of the others; kept
    /// when absent.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_secret",
        serialize_with = "to_string_if_any"
    )]
    pub address: Option<SecretString>,
    /// The password of the login, or the 64 hexadecimal digits of the key
    /// that signs what a webhook receives; kept when absent, erased when
    /// empty.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "some_secret",
        serialize_with = "to_string_if_any"
    )]
    pub secret: Option<SecretString>,
    /// The authorities of the server, PEM; those of the system when empty,
    /// kept when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
}

fn some_secret<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<SecretString>, D::Error> {
    secret_from_string(d).map(Some)
}

// The signature serde asks for.
#[expect(clippy::ref_option)]
fn to_string_if_any<S: serde::Serializer>(
    secret: &Option<SecretString>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match secret {
        Some(secret) => secret_to_string(secret, s),
        None => s.serialize_none(),
    }
}

impl AlertDestinationChange {
    fn check(&self) -> Result<(), WireError> {
        self.settings.check()?;
        if let Some(address) = &self.address
            && !(1..=MAX_ADDRESS).contains(&secret_len(address))
        {
            return Err(WireError::Field("address", "1 à 2048 octets"));
        }
        if self
            .secret
            .as_ref()
            .is_some_and(|s| secret_len(s) > MAX_SECRET)
        {
            return Err(WireError::Field("secret", "512 octets au plus"));
        }
        if self
            .authority
            .as_ref()
            .is_some_and(|a| a.len() > MAX_AUTHORITY)
        {
            return Err(WireError::Field("authority", "32 Kio au plus"));
        }
        Ok(())
    }

    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let change: Self = parse_bounded(body)?;
        change.check()?;
        Ok(change)
    }
}

impl NewAlertDestination {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let new: Self = parse_bounded(body)?;
        new.destination.check()?;
        if new.destination.address.is_none() {
            return Err(WireError::Field("address", "adresse attendue"));
        }
        if (new.kind == AlertKind::Email) != new.destination.settings.mail.is_some() {
            return Err(WireError::Field(
                "mail",
                "réglages du courriel, pour un courriel seulement",
            ));
        }
        Ok(new)
    }
}

/// A destination, as listed: no secret, not even a part of one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertDestinationItem {
    /// Identifier.
    pub id: String,
    /// What it is.
    pub kind: AlertKind,
    /// The server and its port, without the path.
    pub server: String,
    /// What the administrator chose.
    pub settings: AlertSettings,
    /// Whether a password or a key is kept for it.
    pub has_secret: bool,
    /// Whether it has authorities of its own.
    pub has_authority: bool,
    /// When a message last left for it, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<u64>,
    /// Since when nothing leaves any more, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_since: Option<u64>,
    /// Why, for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Core → browser: `GET /api/v1/admin/alerts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertDestinationList {
    /// By name, [`MAX_DESTINATIONS`] at most.
    pub destinations: Vec<AlertDestinationItem>,
    /// Whether this core has the authorities of its system, for those that
    /// have none of their own.
    pub system_authorities: bool,
}

impl AlertDestinationList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_bounded(body)?;
        if list.destinations.len() > MAX_DESTINATIONS {
            return Err(WireError::Field("destinations", "32 au plus"));
        }
        for d in &list.destinations {
            if !is_uuid(&d.id) {
                return Err(WireError::Field("id", "UUID en minuscules attendu"));
            }
            d.settings.check()?;
        }
        Ok(list)
    }
}

/// Core → browser: how the message of `POST /api/v1/admin/alerts/{id}/test`
/// went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertTest {
    /// Whether the other side took it.
    pub sent: bool,
    /// Why not, for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl AlertTest {
    /// Parses a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        parse_bounded(body)
    }
}

/// What the parsers accept serialises and parses back to the same value
/// (fuzz target `web_messages`).
pub(crate) fn fuzz(data: &[u8]) {
    if let Ok(r) = AlertDestinationList::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(
            again.and_then(|b| AlertDestinationList::parse(&b).ok()),
            Some(r)
        );
    }
    if let Ok(r) = NewAlertDestination::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        let back = again.and_then(|b| NewAlertDestination::parse(&b).ok());
        assert!(back.is_some_and(|b| b.destination.settings == r.destination.settings));
    }
    if let Ok(r) = AlertDestinationChange::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        let back = again.and_then(|b| AlertDestinationChange::parse(&b).ok());
        assert!(back.is_some_and(|b| b.settings == r.settings));
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const NEW: &str = r#"{"kind":"email","destination":{"settings":{"name":"Équipe","topics":["requests","health"],
        "with_names":false,"language":"fr","classic_tls":false,"enabled":true,
        "mail":{"security":"starttls","sender":"ostena@exemple.test","recipients":["a@b.test"]}},
        "address":"smtp.exemple.test:587","secret":"mot de passe"}}"#;

    #[test]
    fn a_new_destination() {
        let new = NewAlertDestination::parse(NEW.as_bytes()).unwrap();
        assert_eq!(new.kind, AlertKind::Email);
        assert!(new.destination.secret.is_some() && new.destination.authority.is_none());
        for (from, to) in [
            ("\"email\"", "\"teams\""),
            ("[\"requests\",\"health\"]", "[]"),
            ("[\"requests\",\"health\"]", "[\"health\",\"health\"]"),
            ("a@b.test", "a@b.test>\\r\\nRCPT TO:<x@y.test"),
            ("a@b.test", "a b@b.test"),
            ("ostena@exemple.test", "ostena"),
            (",\"secret\"", ",\"autre\":1,\"secret\""),
            ("\"address\":\"smtp.exemple.test:587\",", ""),
        ] {
            let changed = NEW.replace(from, to);
            assert_ne!(changed, NEW, "{from}");
            assert!(
                NewAlertDestination::parse(changed.as_bytes()).is_err(),
                "{to}"
            );
        }
    }

    #[test]
    fn servers() {
        assert_eq!(parse_server("smtp.a.test:587"), Some(("smtp.a.test", 587)));
        assert_eq!(parse_server("[fd00::1]:25"), Some(("fd00::1", 25)));
        for bad in [
            "smtp.a.test",
            ":25",
            "a:0",
            "a:70000",
            "[a]:25",
            "fd00::1:25",
            "a/b:25",
        ] {
            assert_eq!(parse_server(bad), None, "{bad}");
        }
    }

    proptest! {
        #[test]
        fn never_panics(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            fuzz(&data);
        }

        #[test]
        fn a_mailbox_ends_no_line(s in ".{0,40}@.{0,40}") {
            if is_mailbox(&s) {
                prop_assert!(s.is_ascii() && !s.contains(['\r', '\n', ' ', '<', '>', ',']));
            }
        }
    }
}
