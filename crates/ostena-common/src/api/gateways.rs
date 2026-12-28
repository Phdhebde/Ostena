//! Messages of the administration of the gateways
//! (`/api/v1/admin/gateways`; ADR-0053): the groups, their machines, the
//! networks they may reach, and what a new machine needs to join.
//!
//! Strict JSON, as [`super::web`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::portal::{is_display_name, is_group};
use super::web::{MAX_BODY, WireError};

/// Most allowed or refused lines in the scope of a group.
pub const MAX_SCOPE_RULES: usize = 128;
/// Most networks, and most ports, of a line.
pub const MAX_RULE_ITEMS: usize = 128;
/// Most characters in the name of a line.
pub const MAX_LABEL: usize = 128;
/// Most characters in a network, a port or a host name.
const MAX_ITEM: usize = 253;
/// Most SSH names of a group.
pub const MAX_SSH_NAMES: usize = 16;
/// How long an enrolment token may last, minutes.
pub const TOKEN_MINUTES: std::ops::RangeInclusive<u32> = 1..=60;

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, WireError> {
    if body.len() > MAX_BODY {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

/// Networks a group may reach, and on which ports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowedNetworks {
    /// Name of the line, for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// CIDR networks or addresses.
    pub networks: Vec<String>,
    /// Ports (`22`) or ranges (`8000-8100`).
    pub ports: Vec<String>,
}

/// Networks a group never reaches, even inside those it may.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusedNetworks {
    /// Name of the line, for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// CIDR networks or addresses.
    pub networks: Vec<String>,
}

/// How a machine is linked to Ostena now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LinkTransport {
    /// QUIC, over UDP.
    Quic,
    /// The TLS fallback, over TCP.
    Tcp,
}

/// The link of a connected machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayLink {
    /// What carries it.
    pub transport: LinkTransport,
    /// Round trip, milliseconds, rounded up.
    pub rtt_ms: u32,
    /// Streams of sessions open through it.
    pub channels: u32,
}

/// One machine of a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayMachine {
    /// UUID.
    pub id: String,
    /// Name to read, if someone gave it one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// When it joined, Unix seconds.
    pub enrolled_at: u64,
    /// Version it last announced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Address it last connected from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// When it was last connected, Unix seconds; absent: never seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<u64>,
    /// Its link; absent: not connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<GatewayLink>,
}

/// One group of gateways.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayGroup {
    /// UUID.
    pub id: String,
    /// Its name.
    pub name: String,
    /// Names people give to their SSH client to reach it directly.
    pub ssh_names: Vec<String>,
    /// Version of its scope; absent: none yet, it reaches nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_version: Option<u64>,
    /// What it may reach.
    pub allow: Vec<AllowedNetworks>,
    /// What it never reaches.
    pub deny: Vec<RefusedNetworks>,
    /// Whether its own machines can be destinations (ADR-0062).
    pub own_host: bool,
    /// Destinations it serves.
    pub destinations: u32,
    /// Its machines, without the revoked ones, oldest first.
    pub machines: Vec<GatewayMachine>,
}

/// `GET /api/v1/admin/gateways`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayList {
    /// Version of the core, that the machines should have too.
    pub version: String,
    /// Every group, by name.
    pub groups: Vec<GatewayGroup>,
}

/// `GET /api/v1/admin/gateways/setup`: what the command of a new machine
/// is made of. Nothing here is secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewaySetup {
    /// Version of the core.
    pub version: String,
    /// Certificate of the root, PEM.
    pub root_certificate: String,
    /// Its SHA-256, lowercase hexadecimal.
    pub root_fingerprint: String,
    /// DNS names of the certificate of the core: a machine only accepts
    /// one of them.
    pub names: Vec<String>,
    /// Port of the link.
    pub core_port: u16,
    /// Port of the enrolment.
    pub enrollment_port: u16,
}

fn check_label(label: Option<&str>, field: &'static str) -> Result<(), WireError> {
    match label {
        Some(l)
            if l.trim().is_empty()
                || l.chars().count() > MAX_LABEL
                || l.chars().any(char::is_control) =>
        {
            Err(WireError::Field(field, "nom : 1 à 128 caractères"))
        }
        _ => Ok(()),
    }
}

fn check_items(items: &[String], field: &'static str) -> Result<(), WireError> {
    if (1..=MAX_RULE_ITEMS).contains(&items.len())
        && items
            .iter()
            .all(|i| !i.is_empty() && i.len() <= MAX_ITEM && i.is_ascii())
    {
        Ok(())
    } else {
        Err(WireError::Field(field, "1 à 128 éléments par ligne"))
    }
}

fn check_scope(allow: &[AllowedNetworks], deny: &[RefusedNetworks]) -> Result<(), WireError> {
    if allow.len() > MAX_SCOPE_RULES {
        return Err(WireError::Field("allow", "128 lignes au plus"));
    }
    if deny.len() > MAX_SCOPE_RULES {
        return Err(WireError::Field("deny", "128 lignes au plus"));
    }
    for rule in allow {
        check_label(rule.label.as_deref(), "allow")?;
        check_items(&rule.networks, "allow")?;
        check_items(&rule.ports, "ports")?;
    }
    for rule in deny {
        check_label(rule.label.as_deref(), "deny")?;
        check_items(&rule.networks, "deny")?;
    }
    Ok(())
}

fn check_identity(name: &str, ssh_names: &[String]) -> Result<(), WireError> {
    if !is_group(name) {
        return Err(WireError::Field(
            "name",
            "minuscules, chiffres, point, tiret et souligné ; 63 caractères au plus",
        ));
    }
    if ssh_names.len() > MAX_SSH_NAMES
        || ssh_names.iter().any(|n| n.is_empty() || n.len() > MAX_ITEM)
    {
        return Err(WireError::Field("ssh_names", "16 noms au plus"));
    }
    Ok(())
}

/// `POST /api/v1/admin/gateways`: a new group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewGatewayGroup {
    /// Its name.
    pub name: String,
    /// Names for the SSH clients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_names: Vec<String>,
    /// What it may reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<AllowedNetworks>,
    /// Whether its own machines can be destinations; absent: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_host: bool,
}

/// `POST /api/v1/admin/gateways/{id}/names`: its name and SSH names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayGroupChange {
    /// Its name.
    pub name: String,
    /// Names for the SSH clients.
    pub ssh_names: Vec<String>,
}

/// `POST /api/v1/admin/gateways/{id}/scope`: what it may reach, whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayScope {
    /// The version this one was written from; absent: there was none. The
    /// change is refused if someone changed it meanwhile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_version: Option<u64>,
    /// What it may reach.
    pub allow: Vec<AllowedNetworks>,
    /// What it never reaches.
    pub deny: Vec<RefusedNetworks>,
    /// Whether its own machines can be destinations; absent: no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_host: bool,
}

/// `POST /api/v1/admin/gateways/{id}/tokens`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenRequest {
    /// How long it lasts, within [`TOKEN_MINUTES`].
    pub minutes: u32,
}

/// A token to enrol one machine, shown once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentSecret {
    /// The token.
    pub token: String,
    /// Its end, Unix seconds.
    pub expires_at: u64,
}

impl std::fmt::Debug for EnrollmentSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentSecret")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// `POST /api/v1/admin/gateway-machines/{id}/name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineName {
    /// The name to read; absent: none any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

impl NewGatewayGroup {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body)?;
        check_identity(&r.name, &r.ssh_names)?;
        check_scope(&r.allow, &[])?;
        Ok(r)
    }
}

impl GatewayGroupChange {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body)?;
        check_identity(&r.name, &r.ssh_names)?;
        Ok(r)
    }
}

impl GatewayScope {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body)?;
        check_scope(&r.allow, &r.deny)?;
        Ok(r)
    }
}

impl TokenRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body)?;
        if !TOKEN_MINUTES.contains(&r.minutes) {
            return Err(WireError::Field("minutes", "1 à 60 minutes"));
        }
        Ok(r)
    }
}

impl MachineName {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body)?;
        if r.display_name
            .as_deref()
            .is_some_and(|n| !is_display_name(n))
        {
            return Err(WireError::Field(
                "display_name",
                "nom affiché : 1 à 64 caractères, sans espace au bord",
            ));
        }
        Ok(r)
    }
}

/// Exercises the parsers of the browser with arbitrary bytes (fuzz target
/// `web_messages`): what is accepted encodes back to the same value.
///
/// # Panics
///
/// If a message accepted is not read back.
pub fn fuzz(data: &[u8]) {
    macro_rules! back {
        ($($message:ty),*) => {$(
            if let Ok(m) = <$message>::parse(data) {
                let again = serde_json::to_vec(&m).ok();
                assert_eq!(again.and_then(|b| <$message>::parse(&b).ok()), Some(m));
            }
        )*};
    }
    back!(
        NewGatewayGroup,
        GatewayGroupChange,
        GatewayScope,
        TokenRequest,
        MachineName
    );
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            fuzz(&data);
        }
    }

    fn field<T: std::fmt::Debug>(r: Result<T, WireError>) -> &'static str {
        match r {
            Err(WireError::Field(f, _)) => f,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_group_is_checked_field_by_field() {
        let new = |s: &str| NewGatewayGroup::parse(s.as_bytes());
        assert!(new(r#"{"name":"paris"}"#).is_ok());
        assert!(
            new(r#"{"name":"paris","ssh_names":["gw.example"],"allow":[{"label":"Serveurs","networks":["10.0.0.0/24"],"ports":["22"]}]}"#)
                .is_ok()
        );
        assert_eq!(field(new(r#"{"name":"Paris 1"}"#)), "name");
        assert_eq!(field(new(r#"{"name":"p","ssh_names":[""]}"#)), "ssh_names");
        assert_eq!(
            field(new(
                r#"{"name":"p","allow":[{"networks":[],"ports":["22"]}]}"#
            )),
            "allow"
        );
        assert_eq!(
            field(new(
                r#"{"name":"p","allow":[{"networks":["::/0"],"ports":[]}]}"#
            )),
            "ports"
        );
        let change = |s: &str| GatewayGroupChange::parse(s.as_bytes());
        assert!(change(r#"{"name":"lyon","ssh_names":[]}"#).is_ok());
        assert!(change(r#"{"name":"lyon"}"#).is_err());
    }

    #[test]
    fn a_scope_a_token_and_a_name_are_checked() {
        let scope = |s: &str| GatewayScope::parse(s.as_bytes());
        assert!(scope(r#"{"allow":[],"deny":[]}"#).is_ok());
        assert_eq!(
            field(scope(
                r#"{"from_version":3,"allow":[],"deny":[{"label":" ","networks":["10.0.0.1"]}]}"#
            )),
            "deny"
        );
        for (minutes, ok) in [(0, false), (1, true), (60, true), (61, false)] {
            let body = format!(r#"{{"minutes":{minutes}}}"#);
            assert_eq!(TokenRequest::parse(body.as_bytes()).is_ok(), ok);
        }
        assert!(MachineName::parse(b"{}").is_ok());
        assert_eq!(
            field(MachineName::parse(br#"{"display_name":" a"}"#)),
            "display_name"
        );
    }

    #[test]
    fn the_debug_of_a_token_hides_it() {
        let s = EnrollmentSecret {
            token: "ost1-secret".into(),
            expires_at: 1,
        };
        assert!(!format!("{s:?}").contains("secret\"") && !format!("{s:?}").contains("ost1"));
    }
}
