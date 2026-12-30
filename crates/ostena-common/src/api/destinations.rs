//! Messages of the administration of the destinations
//! (`/api/v1/admin/destinations`; ADR-0054): what a destination is, whole,
//! its changes, and the test of what its gateways see of it.
//!
//! Strict JSON, as [`super::web`]. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are fuzzed (`web_messages`).

use serde::{Deserialize, Serialize};

use super::listing::Part;
use super::login::{is_account, is_resource};
use super::portal::{
    MAX_HOST_KEY_LINE, Protocol, RdpMode, ResourceRdp, ResourceVnc, ResourceWeb, is_display_name,
    is_dns_name, is_group, is_host, is_sha256_hex,
};
use super::web::{MAX_BODY, WireError};

/// Most names in [`DestinationNames`].
pub const MAX_NAMES: usize = 500;
/// Most accounts given with a new destination.
pub const MAX_NEW_ACCOUNTS: usize = 32;
/// Longest program and longest arguments of an application, characters.
pub const MAX_PROGRAM: usize = 260;
/// See [`MAX_PROGRAM`].
pub const MAX_ARGUMENTS: usize = 2048;

fn parse_bounded<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, WireError> {
    if body.len() > MAX_BODY {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

/// The application an RDP destination opens instead of the desktop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteApplication {
    /// `||alias` of a published application, or a path on the target.
    pub program: String,
    /// Its arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
}

/// What a destination is, whole: a change replaces all of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationSettings {
    /// The name people read, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The host of the target.
    pub host: String,
    /// Its SSH port, 1 to 65 535 (22 usually, unused without SSH).
    pub port: u16,
    /// The gateway group that reaches it.
    pub group: String,
    /// SSH: the OpenSSH public key line of the target
    /// (`ecdsa-sha2-nistp256 AAAA…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_key: Option<String>,
    /// RDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp: Option<ResourceRdp>,
    /// VNC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vnc: Option<ResourceVnc>,
    /// Web application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<ResourceWeb>,
    /// RDP: the application opened instead of the desktop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_app: Option<RemoteApplication>,
    /// RDP: Windows ends its sessions itself, by its own policy
    /// (ADR-0026, section 8).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub target_ends_sessions: bool,
    /// IANA time zone of the target, for the time windows that follow it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
}

/// Who keeps the password of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountCustody {
    /// The gateways, in a file of their own.
    Local,
    /// The vault.
    Vault,
    /// Windows LAPS.
    Laps,
}

/// One account of a destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationAccount {
    /// Its name on the target.
    pub name: String,
    /// Who keeps its password.
    pub custody: AccountCustody,
    /// Nobody opens it any more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

/// One destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    /// UUID.
    pub id: String,
    /// The name typed after `@`; it never changes.
    pub name: String,
    /// When it was disabled, Unix seconds; absent: it serves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at: Option<u64>,
    /// What it is.
    pub settings: DestinationSettings,
    /// Its accounts, by name.
    pub accounts: Vec<DestinationAccount>,
    /// Hosts of the RDS farm behind it, see [`Farm`].
    #[serde(default, skip_serializing_if = "is_zero")]
    pub farm_hosts: u32,
    /// An application that trusts Ostena (ADR-0047): declared by the
    /// commands, only its name to read changes here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub federated: bool,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "the signature serde asks"
)]
fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Which destinations a list holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DestinationsFilter {
    /// Every one, the disabled ones included.
    #[default]
    All,
    /// Those that serve.
    On,
    /// The disabled ones.
    Off,
    /// Those that serve, without an account in service.
    Bare,
    /// Those that serve, with an account whose password is in the vault.
    Vault,
}

impl DestinationsFilter {
    /// The name in a query; `all` is never written there.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::On => "on",
            Self::Off => "off",
            Self::Bare => "bare",
            Self::Vault => "vault",
        }
    }
}

/// The query of `GET /api/v1/admin/destinations`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DestinationsQuery {
    /// Which page; the search looks at the names, the host, the origins
    /// and the gateways.
    pub part: Part,
    /// Which destinations.
    pub filter: DestinationsFilter,
}

impl DestinationsQuery {
    /// Reads `state` (`on`, `off`, `bare` or `vault`) and the page.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn parse(query: Option<&str>) -> Result<Self, WireError> {
        let (part, [state]) = Part::parse(query, ["state"])?;
        let filter = match state.as_deref() {
            None => DestinationsFilter::All,
            Some("on") => DestinationsFilter::On,
            Some("off") => DestinationsFilter::Off,
            Some("bare") => DestinationsFilter::Bare,
            Some("vault") => DestinationsFilter::Vault,
            Some(_) => return Err(WireError::Field("state", "on, off, bare ou vault attendu")),
        };
        Ok(Self { part, filter })
    }
}

/// A group of accounts that holds accounts of a destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountMembership {
    /// UUID of the group.
    pub id: String,
    /// Its name.
    pub name: String,
    /// The accounts of the destination in it.
    pub accounts: Vec<String>,
}

/// `GET /api/v1/admin/destinations/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationDetail {
    /// The destination.
    pub destination: Destination,
    /// The names of the gateway groups.
    pub groups: Vec<String>,
    /// The groups of accounts its accounts belong to, by name.
    pub memberships: Vec<AccountMembership>,
}

/// `POST /api/v1/admin/destinations/known`: which of these names are taken?
/// The answer has the same shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationNames {
    /// At most [`MAX_NAMES`].
    pub names: Vec<String>,
}

impl DestinationNames {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let n: Self = parse_bounded(body)?;
        if n.names.len() > MAX_NAMES || !n.names.iter().all(|n| is_resource(n)) {
            return Err(WireError::Field("names", "500 noms de destination au plus"));
        }
        Ok(n)
    }
}

/// A group of accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountGroup {
    /// UUID.
    pub id: String,
    /// Its name.
    pub name: String,
    /// How many accounts it holds.
    pub members: u32,
}

/// `GET /api/v1/admin/account-groups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountGroupList {
    /// A page of them, by name.
    pub groups: Vec<AccountGroup>,
    /// How many match, on every page.
    pub total: u64,
    /// More of them match, after these.
    pub truncated: bool,
}

/// An account of a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupedAccount {
    /// The destination.
    pub resource: String,
    /// Its name to read, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The account on it.
    pub account: String,
}

/// `GET /api/v1/admin/account-groups/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountGroupDetail {
    /// The group.
    pub group: AccountGroup,
    /// A page of its accounts, by destination.
    pub members: Vec<GroupedAccount>,
    /// How many match, on every page.
    pub total: u64,
    /// More of them match, after these.
    pub truncated: bool,
}

/// `GET /api/v1/admin/destinations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationList {
    /// The names of the gateway groups.
    pub groups: Vec<String>,
    /// A page of them, by name.
    pub destinations: Vec<Destination>,
    /// How many match, on every page.
    pub total: u64,
    /// More of them match, after these.
    pub truncated: bool,
}

/// `POST /api/v1/admin/destinations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewDestination {
    /// `[a-z0-9][a-z0-9.-]{0,62}`.
    pub name: String,
    /// What it is.
    pub settings: DestinationSettings,
    /// Its first accounts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<String>,
}

/// `POST /api/v1/admin/destinations/{id}/accounts/state`: an account of a
/// destination, disabled or enabled again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountState {
    /// The account.
    pub account: String,
    /// Whether it opens sessions.
    pub enabled: bool,
}

/// `POST /api/v1/admin/destinations/{id}/accounts/custody`: who keeps the
/// password of an account from the next session on (ADR-0055).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyChange {
    /// The account.
    pub account: String,
    /// Its new keeper.
    pub custody: AccountCustody,
}

/// `POST /api/v1/admin/destinations/test`: what the gateways of a group see
/// of a target, whether or not it is a destination yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationTest {
    /// The gateway group.
    pub group: String,
    /// The protocol to try.
    pub protocol: Protocol,
    /// The host of the target.
    pub host: String,
    /// The port of this protocol.
    pub port: u16,
    /// The name its certificate must bear, when it is not `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
    /// What it must present: an OpenSSH public key line for SSH, a SHA-256
    /// in lower-case hexadecimal for the others. Absent: whatever it
    /// presents is told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    /// SSH, with `expected`: an account that the key of the gateways must
    /// open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Web: TLS 1.2 admitted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls12: bool,
    /// VNC: VeNCrypt expected, not a legacy security type.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vencrypt: bool,
}

/// Where a test stopped, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestStep {
    /// The gateway is too old to test anything.
    Outdated,
    /// The gateway did not answer in time.
    Silent,
    /// The gateway tries too many targets already.
    Busy,
    /// The gateway does not serve this protocol.
    Served,
    /// The name of the target does not resolve.
    Name,
    /// The networks of the gateway do not admit it.
    Scope,
    /// Nothing answers at this address and port.
    Connect,
    /// Something answers, that does not speak the protocol.
    Protocol,
    /// The target is not the expected one, or nothing vouches for it.
    Identity,
    /// The account refuses the key of the gateway.
    Account,
    /// Every step went through.
    Done,
}

impl TestStep {
    /// The name sent, e.g. `connect`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outdated => "outdated",
            Self::Silent => "silent",
            Self::Busy => "busy",
            Self::Served => "served",
            Self::Name => "name",
            Self::Scope => "scope",
            Self::Connect => "connect",
            Self::Protocol => "protocol",
            Self::Identity => "identity",
            Self::Account => "account",
            Self::Done => "done",
        }
    }
}

/// What one gateway saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineTest {
    /// UUID of the machine.
    pub id: String,
    /// Its name to read, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Where it stopped.
    pub step: TestStep,
    /// What it saw, in its own words.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// What the target presented, in the form of
    /// [`DestinationTest::expected`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presented: Option<String>,
    /// SSH: the fingerprint of `presented`, `SHA256:…`, as `ssh-keygen -l`
    /// shows it on the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// SSH: the public key line of the gateway, that the accounts of the
    /// target must admit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_key: Option<String>,
}

/// The answer to [`DestinationTest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestReport {
    /// The connected machines of the group; none: nobody could try.
    pub machines: Vec<MachineTest>,
}

fn check_name(name: &str) -> Result<(), WireError> {
    if is_resource(name) {
        Ok(())
    } else {
        Err(WireError::Field(
            "name",
            "[a-z0-9][a-z0-9.-], 1 à 63 octets",
        ))
    }
}

fn check_target(host: &str, port: u16, group: &str) -> Result<(), WireError> {
    if !is_host(host) {
        return Err(WireError::Field("host", "1 à 253 octets, sans espace"));
    }
    if port == 0 {
        return Err(WireError::Field("port", "1 à 65535"));
    }
    if !is_group(group) {
        return Err(WireError::Field("group", "nom de groupe attendu"));
    }
    Ok(())
}

/// A line read from a file is often pasted with its line ending.
fn check_key_line(field: &'static str, line: &str) -> Result<(), WireError> {
    let line = line.trim();
    if line.is_empty() || line.len() > MAX_HOST_KEY_LINE || line.chars().any(char::is_control) {
        return Err(WireError::Field(
            field,
            "une ligne de clé publique OpenSSH, 1024 octets au plus",
        ));
    }
    Ok(())
}

impl DestinationSettings {
    fn check(&self) -> Result<(), WireError> {
        if self
            .display_name
            .as_deref()
            .is_some_and(|n| !is_display_name(n))
        {
            return Err(WireError::Field(
                "display_name",
                "1 à 64 caractères visibles, sans espace au bord",
            ));
        }
        check_target(&self.host, self.port, &self.group)?;
        if let Some(line) = &self.ssh_host_key {
            check_key_line("ssh_host_key", line)?;
        }
        if let Some(rdp) = &self.rdp {
            rdp.check()?;
        }
        if let Some(vnc) = &self.vnc {
            vnc.check()?;
        }
        if let Some(web) = &self.web {
            web.check()?;
        }
        self.check_rdp_options()?;
        if self
            .time_zone
            .as_deref()
            .is_some_and(|z| z.is_empty() || z.len() > 64 || !z.is_ascii())
        {
            return Err(WireError::Field("time_zone", "un nom comme Europe/Paris"));
        }
        Ok(())
    }

    fn check_rdp_options(&self) -> Result<(), WireError> {
        let entra = self.rdp.as_ref().is_some_and(|r| r.mode == RdpMode::Entra);
        if self.rdp.is_none() && self.remote_app.is_some() {
            return Err(WireError::Field("remote_app", "seulement avec RDP"));
        }
        if self.rdp.is_none() && self.target_ends_sessions {
            return Err(WireError::Field(
                "target_ends_sessions",
                "seulement avec RDP",
            ));
        }
        if entra && !self.target_ends_sessions {
            return Err(WireError::Field(
                "target_ends_sessions",
                "obligatoire avec Entra ID : la passerelle ne peut pas fermer la session",
            ));
        }
        let fits = |text: &str, max: usize| {
            !text.trim().is_empty()
                && text.encode_utf16().count() <= max
                && !text.chars().any(char::is_control)
        };
        if self.remote_app.as_ref().is_some_and(|app| {
            !fits(&app.program, MAX_PROGRAM)
                || app
                    .arguments
                    .as_deref()
                    .is_some_and(|a| !fits(a, MAX_ARGUMENTS))
        }) {
            return Err(WireError::Field(
                "remote_app",
                "programme : 1 à 260 caractères ; arguments : 2048 au plus",
            ));
        }
        Ok(())
    }

    /// Whether it says how to open anything.
    #[must_use]
    pub fn serves(&self) -> bool {
        self.ssh_host_key.is_some()
            || self.rdp.is_some()
            || self.vnc.is_some()
            || self.web.is_some()
    }

    /// Parses and checks a request body: the change of a destination.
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

impl NewDestination {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body)?;
        check_name(&r.name)?;
        r.settings.check()?;
        if !r.settings.serves() {
            return Err(WireError::Field(
                "ssh_host_key",
                "clé d'hôte SSH, réglages RDP, VNC ou d'application web",
            ));
        }
        if r.accounts.len() > MAX_NEW_ACCOUNTS
            || r.accounts
                .iter()
                .enumerate()
                .any(|(i, a)| !is_account(a) || r.accounts[..i].contains(a))
        {
            return Err(WireError::Field(
                "accounts",
                "32 comptes au plus, chacun une fois, 1 à 256 octets",
            ));
        }
        Ok(r)
    }
}

impl AccountState {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body)?;
        if !is_account(&r.account) {
            return Err(WireError::Field("account", "1 à 256 octets"));
        }
        Ok(r)
    }
}

impl CustodyChange {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body)?;
        if !is_account(&r.account) {
            return Err(WireError::Field("account", "1 à 256 octets"));
        }
        Ok(r)
    }
}

impl DestinationTest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let r: Self = parse_bounded(body)?;
        check_target(&r.host, r.port, &r.group)?;
        if r.tls_name.as_deref().is_some_and(|n| !is_dns_name(n)) {
            return Err(WireError::Field("tls_name", "nom DNS attendu"));
        }
        match (r.protocol, &r.expected) {
            (Protocol::Ssh, Some(line)) => check_key_line("expected", line)?,
            (_, Some(hex)) if !is_sha256_hex(hex) => {
                return Err(WireError::Field(
                    "expected",
                    "SHA-256 en hexadécimal minuscule (64 caractères)",
                ));
            }
            _ => {}
        }
        if let Some(account) = &r.account
            && (r.protocol != Protocol::Ssh || r.expected.is_none() || !is_account(account))
        {
            return Err(WireError::Field(
                "account",
                "seulement en SSH, avec la clé de la cible",
            ));
        }
        Ok(r)
    }
}

/// A host of an RDS farm (ADR-0042).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FarmMember {
    /// Its DNS name.
    pub name: String,
    /// The SHA-256 of its certificate, lower-case hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
}

/// `GET /api/v1/admin/destinations/{id}/farm`: the hosts that a Connection
/// Broker may send the sessions of a destination to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Farm {
    /// Its hosts, by name.
    pub members: Vec<FarmMember>,
    /// What tells a broker the collection asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balance_info: Option<String>,
}

/// `POST /api/v1/admin/destinations/{id}/farm/members`: a host to declare.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FarmMemberChange {
    /// Its DNS name.
    pub name: String,
    /// The SHA-256 of its certificate, lower-case hex; required when the
    /// certificate of the destination is pinned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    /// It is declared already, and its certificate changes.
    pub replace: bool,
}

impl FarmMemberChange {
    /// Reads a body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let change: Self = parse_bounded(body)?;
        check_member(&change.name)?;
        if (change.certificate_sha256.as_deref()).is_some_and(|hex| !is_sha256_hex(hex)) {
            return Err(WireError::Field(
                "farm.certificate_sha256",
                "SHA-256 en hexadécimal minuscule attendu",
            ));
        }
        Ok(change)
    }
}

/// `POST /api/v1/admin/destinations/{id}/farm/members/delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FarmMemberName {
    /// The DNS name of the host.
    pub name: String,
}

impl FarmMemberName {
    /// Reads a body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let member: Self = parse_bounded(body)?;
        check_member(&member.name)?;
        Ok(member)
    }
}

/// `POST /api/v1/admin/destinations/{id}/farm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FarmInfo {
    /// What tells a broker the collection asked for: 1 to 238 printable
    /// ASCII characters; empty: nothing.
    pub load_balance_info: String,
}

impl FarmInfo {
    /// Reads a body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let farm: Self = parse_bounded(body)?;
        let info = farm.load_balance_info.as_bytes();
        if info.len() > 238 || !info.iter().all(|b| (0x20..=0x7E).contains(b)) {
            return Err(WireError::Field(
                "farm.load_balance_info",
                "238 caractères ASCII imprimables au plus attendus",
            ));
        }
        Ok(farm)
    }
}

/// The name of a host of a farm; the core then checks it as the scope does.
fn check_member(name: &str) -> Result<(), WireError> {
    if is_dns_name(name) {
        Ok(())
    } else {
        Err(WireError::Field("farm.name", "nom DNS attendu"))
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
                // Written whole, it may be longer than what is accepted.
                if again.as_ref().is_some_and(|b| b.len() <= MAX_BODY) {
                    assert_eq!(again.and_then(|b| <$message>::parse(&b).ok()), Some(m));
                }
            }
        )*};
    }
    back!(
        NewDestination,
        DestinationSettings,
        AccountState,
        CustodyChange,
        DestinationTest,
        DestinationNames,
        FarmMemberChange,
        FarmMemberName,
        FarmInfo
    );
    let _ = DestinationsQuery::parse(std::str::from_utf8(data).ok());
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

    #[test]
    fn a_query_names_its_filter() {
        let all = DestinationsQuery::parse(None).unwrap();
        assert_eq!(all, DestinationsQuery::default());
        let bare = DestinationsQuery::parse(Some("state=bare&q=web&limit=50")).unwrap();
        assert_eq!(bare.filter, DestinationsFilter::Bare);
        assert_eq!((bare.part.limit, bare.part.offset), (50, 0));
        assert_eq!(field(DestinationsQuery::parse(Some("state=x"))), "state");
        for filter in [
            DestinationsFilter::On,
            DestinationsFilter::Off,
            DestinationsFilter::Vault,
        ] {
            let query = format!("state={}", filter.as_str());
            assert_eq!(
                DestinationsQuery::parse(Some(&query)).unwrap().filter,
                filter
            );
        }
    }

    #[test]
    fn names_are_bounded() {
        let known = |n: usize| {
            let names = vec!["srv".to_owned(); n];
            DestinationNames::parse(&serde_json::to_vec(&DestinationNames { names }).unwrap())
        };
        assert!(known(MAX_NAMES).is_ok());
        assert_eq!(field(known(MAX_NAMES + 1)), "names");
        assert_eq!(
            field(DestinationNames::parse(br#"{"names":["a b"]}"#)),
            "names"
        );
    }

    const KEY: &str = "ecdsa-sha2-nistp256 AAAA";

    fn field<T: std::fmt::Debug>(r: Result<T, WireError>) -> &'static str {
        match r {
            Err(WireError::Field(f, _)) => f,
            other => panic!("{other:?}"),
        }
    }

    fn settings(more: &str) -> String {
        format!(r#"{{"host":"10.0.0.1","port":22,"group":"paris"{more}}}"#)
    }

    #[test]
    fn a_new_destination_is_checked_field_by_field() {
        let new = |name: &str, more: &str, accounts: &str| {
            NewDestination::parse(
                format!(
                    r#"{{"name":"{name}","settings":{},"accounts":[{accounts}]}}"#,
                    settings(more)
                )
                .as_bytes(),
            )
        };
        let ssh = format!(r#","ssh_host_key":"{KEY}\n""#);
        assert!(new("srv", &ssh, r#""root""#).is_ok());
        assert_eq!(field(new("Srv", &ssh, "")), "name");
        assert_eq!(field(new("srv", "", "")), "ssh_host_key");
        assert_eq!(field(new("srv", &ssh, r#""root","root""#)), "accounts");
        assert_eq!(
            field(new("srv", r#","ssh_host_key":" ""#, "")),
            "ssh_host_key"
        );
    }

    #[test]
    fn the_options_of_rdp_go_with_rdp() {
        let change = |more: &str| DestinationSettings::parse(settings(more).as_bytes());
        assert!(change("").is_ok());
        assert_eq!(
            field(change(r#","remote_app":{"program":"||calc"}"#)),
            "remote_app"
        );
        assert_eq!(
            field(change(r#","target_ends_sessions":true"#)),
            "target_ends_sessions"
        );
        let rdp = r#","rdp":{"port":3389,"mode":"restricted_admin"}"#;
        assert!(
            change(&format!(
                r#"{rdp},"remote_app":{{"program":"||calc"}},"target_ends_sessions":true"#
            ))
            .is_ok()
        );
        assert_eq!(
            field(change(&format!(r#"{rdp},"remote_app":{{"program":" "}}"#))),
            "remote_app"
        );
        let entra = r#","rdp":{"port":3389,"mode":"entra","target_name":"pc.example"}"#;
        assert_eq!(field(change(entra)), "target_ends_sessions");
        assert_eq!(field(change(r#","time_zone":"""#)), "time_zone");
        assert_eq!(field(change(r#","display_name":" x""#)), "display_name");
    }

    #[test]
    fn a_test_asks_for_what_its_protocol_knows() {
        let test = |protocol: &str, more: &str| {
            DestinationTest::parse(
                format!(r#"{{"group":"paris","protocol":"{protocol}","host":"h","port":1{more}}}"#)
                    .as_bytes(),
            )
        };
        let hex = format!(r#","expected":"{}""#, "ab".repeat(32));
        let key = format!(r#","expected":"{KEY}""#);
        assert!(test("ssh", "").is_ok());
        assert!(test("ssh", &format!(r#"{key},"account":"root""#)).is_ok());
        assert!(test("rdp", &format!(r#"{hex},"tls_name":"srv.example""#)).is_ok());
        assert_eq!(field(test("web", &key)), "expected");
        assert_eq!(field(test("ssh", r#","account":"root""#)), "account");
        assert_eq!(field(test("vnc", r#","account":"root""#)), "account");
        assert_eq!(field(test("rdp", r#","tls_name":"-x""#)), "tls_name");
    }

    #[test]
    fn a_state_names_an_account() {
        assert!(AccountState::parse(br#"{"account":"root","enabled":false}"#).is_ok());
        assert_eq!(
            field(AccountState::parse(br#"{"account":"","enabled":true}"#)),
            "account"
        );
    }
}
