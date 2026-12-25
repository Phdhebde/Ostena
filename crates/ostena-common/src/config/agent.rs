//! `[agent]` section: the gateway agent (ADR-0007).

use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::identity::{DirectoryTlsVersion, parse_https_url};
use super::scope::{InfrastructureRole, PolicySpec};
use super::validation::{Code, Host, Violation, parse_host_port};
use crate::secret::SecretBytes;

/// Default bounded wait for sessions to end on shutdown, in seconds.
pub const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 30;
/// Default upper bound of runtime worker threads.
pub const DEFAULT_MAX_WORKER_THREADS: usize = 4;

/// Default port of the core enrolment listener.
pub const DEFAULT_ENROLLMENT_PORT: u16 = 8444;

/// Most addresses of the core.
pub const MAX_CORE_ADDRESSES: usize = 4;

const fn default_grace() -> u64 {
    DEFAULT_SHUTDOWN_GRACE_SECS
}

/// Gateway agent settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Gateway group (UUID), also the grant audience.
    pub gateway_group: String,
    /// Core address, `host:port`; or [`Self::core_addresses`], never both.
    #[serde(default)]
    pub core_address: Option<String>,
    /// Addresses of a pair of core nodes (ADR-0041), `host:port`, 1 to
    /// [`MAX_CORE_ADDRESSES`]: the agent finds the active one by itself.
    /// Their hosts are Ostena components, refused as targets.
    #[serde(default)]
    pub core_addresses: Option<Vec<String>>,
    /// Transport of the tunnel to the core (ADR-0008): `auto` (default,
    /// QUIC, and TLS 1.3 over TCP on the same port if QUIC does not answer
    /// within 1 s), `quic` or `tcp`.
    #[serde(default)]
    pub transport: TunnelTransport,
    /// Core enrolment address, `host:port`; default: the host of
    /// `core_address` on port 8444 (ADR-0008).
    #[serde(default)]
    pub enrollment_address: Option<String>,
    /// Enrolment addresses of a pair, one per core address; default: each
    /// host of `core_addresses` on port 8444.
    #[serde(default)]
    pub enrollment_addresses: Option<Vec<String>>,
    /// Agent certificate for mTLS (public).
    pub tls_certificate: PathBuf,
    /// Agent private key for mTLS, loaded into a `Secret`.
    pub tls_private_key: PathBuf,
    /// CA that signs the core certificate. Required in production: the
    /// system roots are never trusted for the core.
    #[serde(default)]
    pub tls_core_ca: Option<PathBuf>,
    /// Anti-replay journal.
    pub replay_journal: PathBuf,
    /// Bounded wait for sessions to end on shutdown, 1 to 300 s.
    #[serde(default = "default_grace")]
    pub shutdown_grace_secs: u64,
    /// Runtime worker threads, 1 to 64; default min(4, cores).
    #[serde(default)]
    pub worker_threads: Option<usize>,
    /// Local control plane: a socket path (Linux, default
    /// `/run/ostena/agent.sock`) or a pipe name (Windows, default
    /// `\\.\pipe\ostena-agent`).
    #[serde(default)]
    pub control_endpoint: Option<String>,
    /// Scope policy of the gateway group.
    #[serde(default)]
    pub scope: PolicySpec,
    /// Ostena components, refused as targets (`SCP-E016`); names are resolved
    /// at startup and refreshed.
    #[serde(default)]
    pub infrastructure: Vec<InfrastructureEndpoint>,
    /// Native SSH server of the agent (ADR-0010); absent: no SSH server.
    #[serde(default)]
    pub ssh: Option<AgentSshConfig>,
    /// Quotas and delays of the sessions, every protocol (ADR-0018).
    #[serde(default)]
    pub sessions: AgentSessionsConfig,
    /// RDP sessions opened by the agent (ADR-0019); absent: no RDP.
    #[serde(default)]
    pub rdp: Option<AgentRdpConfig>,
    /// Web applications served by the isolated proxy of the agent
    /// (ADR-0030); absent: no web application.
    #[serde(default)]
    pub web: Option<AgentWebConfig>,
    /// Native RDP server of the agent, direct door `account#target`
    /// (ADR-0028); absent: no listener (the default, never written by
    /// `ostena agent setup`).
    #[serde(default)]
    pub rdp_native: Option<AgentRdpNativeConfig>,
    /// VNC sessions opened by the agent (ADR-0029); absent: no VNC.
    #[serde(default)]
    pub vnc: Option<AgentVncConfig>,
    /// Native VNC listener of the agent (ADR-0029, section 8); absent: no
    /// listener (the default, never written by `ostena agent setup`).
    #[serde(default)]
    pub vnc_native: Option<AgentVncNativeConfig>,
    /// RD Gateway of the Windows agent (ADR-0028, door 3); absent: no
    /// listener (the default, never written by `ostena agent setup`).
    #[serde(default)]
    pub rd_gateway: Option<AgentRdGatewayConfig>,
    /// The vault this agent is enrolled with (ADR-0038); absent: no vault.
    #[serde(default)]
    pub vault: Option<super::vault::VaultLinkConfig>,
}

/// `[agent.web]`: the isolated proxy of the web applications (ADR-0030).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWebConfig {
    /// CA bundle (PEM) of the customer PKI, for the applications whose
    /// certificate is not pinned in the inventory; absent: only pinned
    /// applications can be opened. Never the public or system roots.
    #[serde(default)]
    pub ca_bundle: Option<PathBuf>,
    /// Directory of the secrets of the resource accounts that the agent
    /// presents to the applications (`basic`, `header`, `form`), one file
    /// per account, protected like those of `[agent.rdp]`; absent: only
    /// the applications without authentication are opened.
    #[serde(default)]
    pub accounts_dir: Option<PathBuf>,
    /// How the secrets are protected at rest: `platform` (default) or
    /// `plain` (`CFG-P028`, refused in production).
    #[serde(default)]
    pub secret_storage: SecretStorage,
    /// Isolated browser (ADR-0013), Debian agent only; absent: the
    /// applications that ask for it are refused.
    #[serde(default)]
    pub isolated: Option<AgentIsolatedConfig>,
}

/// Default directory of the isolated browser service.
pub const DEFAULT_WEBISO_DIR: &str = "/run/ostena-webiso";
/// Default directory of the perimeter proxies of the isolated browsers.
pub const DEFAULT_EGRESS_DIR: &str = "/run/ostena-egress";

fn default_webiso_dir() -> PathBuf {
    PathBuf::from(DEFAULT_WEBISO_DIR)
}
fn default_egress_dir() -> PathBuf {
    PathBuf::from(DEFAULT_EGRESS_DIR)
}

/// `[agent.web.isolated]`: the service `ostena-webiso` of this machine
/// (`[webiso]`, ADR-0013).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIsolatedConfig {
    /// Its directory (`webiso.socket_dir`).
    #[serde(default = "default_webiso_dir")]
    pub service_dir: PathBuf,
    /// Directory of this agent alone, which the browsers may go through
    /// (0711): the socket of the perimeter proxy of each session.
    #[serde(default = "default_egress_dir")]
    pub egress_dir: PathBuf,
}

/// Default bound of the native RDP connections not yet authenticated.
pub const DEFAULT_RDP_NATIVE_MAX_UNAUTHENTICATED: u32 = 16;
/// Default bound of the native RDP connections not yet authenticated from
/// one source address.
pub const DEFAULT_RDP_NATIVE_MAX_UNAUTHENTICATED_PER_SOURCE: u32 = 4;
/// Default delay to authenticate on the native RDP listener, in seconds.
pub const DEFAULT_RDP_NATIVE_LOGIN_GRACE_SECS: u64 = 30;

const fn default_rdp_native_max_unauthenticated() -> u32 {
    DEFAULT_RDP_NATIVE_MAX_UNAUTHENTICATED
}
const fn default_rdp_native_max_unauthenticated_per_source() -> u32 {
    DEFAULT_RDP_NATIVE_MAX_UNAUTHENTICATED_PER_SOURCE
}
const fn default_rdp_native_login_grace() -> u64 {
    DEFAULT_RDP_NATIVE_LOGIN_GRACE_SECS
}

/// `[agent.rdp_native]`: the native RDP server of the Windows agent, direct
/// door `account#target` with the grant as password (ADR-0028). Its
/// presence is an accepted deviation (NTLM on the client side, `CFG-P031`),
/// logged at every start.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRdpNativeConfig {
    /// Addresses to listen on, `ip:port`, on the interface of the
    /// administration zone (at least one). An unspecified address
    /// (`0.0.0.0`, `::`) is refused in production (`CFG-P029`).
    pub listen: Vec<String>,
    /// DNS names of the listener certificate, issued by the CA of the core
    /// (at least one).
    pub names: Vec<String>,
    /// Connections not yet authenticated, 1 to 256.
    #[serde(default = "default_rdp_native_max_unauthenticated")]
    pub max_unauthenticated: u32,
    /// Connections not yet authenticated from one source address, 1 to 256
    /// (within `max_unauthenticated` anyway).
    #[serde(default = "default_rdp_native_max_unauthenticated_per_source")]
    pub max_unauthenticated_per_source: u32,
    /// Delay to authenticate (TLS and CredSSP), 5 to 120 s.
    #[serde(default = "default_rdp_native_login_grace")]
    pub login_grace_secs: u64,
    /// TLS 1.2 admitted for the workstations without TLS 1.3 (`CFG-P030`,
    /// accepted deviation, logged at every start).
    #[serde(default)]
    pub tls12_clients: bool,
}

/// Default bound of the connections of the HTTP transport of the RD
/// Gateway waiting for their other half.
pub const DEFAULT_RD_GATEWAY_MAX_PARKED: u32 = 16;

const fn default_true() -> bool {
    true
}
const fn default_rd_gateway_max_parked() -> u32 {
    DEFAULT_RD_GATEWAY_MAX_PARKED
}

/// `[agent.rd_gateway]`: the RD Gateway of the Windows agent ([MS-TSGU],
/// ADR-0028, door 3). The grant of the portal comes as the PAA cookie of a
/// `.rdp` file (`gatewayaccesstoken`), or as the HTTP Basic password with
/// `basic = true`; the channel goes to the native RDP server of the agent,
/// in memory, never to the host the client names.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRdGatewayConfig {
    /// Addresses to listen on, `ip:port`, on the interface of the
    /// administration zone (at least one). An unspecified address
    /// (`0.0.0.0`, `::`) is refused in production (`CFG-P029`).
    pub listen: Vec<String>,
    /// DNS names of the listener certificate, issued by the listener
    /// authority of the core (at least one); shared with the other native
    /// listeners. The first one is the `gatewayhostname` of the `.rdp`
    /// files when the core names no other.
    pub names: Vec<String>,
    /// The WebSocket transport (true by default).
    #[serde(default = "default_true")]
    pub websocket: bool,
    /// The grant as the HTTP Basic password (false by default: the PAA
    /// cookie of the `.rdp` file only).
    #[serde(default)]
    pub basic: bool,
    /// Connections not yet authenticated, 1 to 256.
    #[serde(default = "default_rdp_native_max_unauthenticated")]
    pub max_unauthenticated: u32,
    /// Connections not yet authenticated from one source address, 1 to 256
    /// (within `max_unauthenticated` anyway).
    #[serde(default = "default_rdp_native_max_unauthenticated_per_source")]
    pub max_unauthenticated_per_source: u32,
    /// Delay from the connection to the open channel, then for the TLS of
    /// the inner connection, 5 to 120 s.
    #[serde(default = "default_rdp_native_login_grace")]
    pub login_grace_secs: u64,
    /// Connections of the HTTP transport waiting for their other half, 1 to
    /// 256.
    #[serde(default = "default_rd_gateway_max_parked")]
    pub max_parked: u32,
    /// TLS 1.2 admitted for the workstations without TLS 1.3 (`CFG-P030`,
    /// accepted deviation, logged at every start).
    #[serde(default)]
    pub tls12_clients: bool,
}

/// Default delay to establish a VNC session, in seconds.
pub const DEFAULT_VNC_CONNECT_TIMEOUT_SECS: u64 = 10;

const fn default_vnc_connect_timeout() -> u64 {
    DEFAULT_VNC_CONNECT_TIMEOUT_SECS
}

/// `[agent.vnc]`: the VNC driver of the agent (ADR-0029), Debian and
/// Windows agents alike.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentVncConfig {
    /// Directory of the secrets of the resource accounts, one file per
    /// account, protected like those of `[agent.rdp]`; absent: only the
    /// targets that ask for no secret (`credentials = none`) are joined.
    #[serde(default)]
    pub accounts_dir: Option<PathBuf>,
    /// How the secrets are protected at rest: `platform` (default) or
    /// `plain` (`CFG-P028`, refused in production).
    #[serde(default)]
    pub secret_storage: SecretStorage,
    /// CA bundle (PEM) of the customer PKI, for the VeNCrypt targets whose
    /// certificate is not pinned in the inventory; absent: only pinned
    /// VeNCrypt targets are joined. Never the public or system roots.
    #[serde(default)]
    pub pki_ca_bundle: Option<PathBuf>,
    /// Delay to establish a session, 2 to 60 s.
    #[serde(default = "default_vnc_connect_timeout")]
    pub connect_timeout_secs: u64,
}

/// `[agent.vnc_native]`: the native VNC listener of the agent (ADR-0029,
/// section 8): RFB 3.7 or 3.8, VeNCrypt X509Plain only, the grant as the
/// password. Its sessions are recorded like those of the portal
/// (ADR-0029, section 10).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentVncNativeConfig {
    /// Addresses to listen on, `ip:port`, on the interface of the
    /// administration zone (at least one). An unspecified address
    /// (`0.0.0.0`, `::`) is refused in production (`CFG-P029`).
    pub listen: Vec<String>,
    /// DNS names of the listener certificate, issued by the listener
    /// authority of the core (at least one); shared with the native RDP
    /// listener when both are configured.
    pub names: Vec<String>,
    /// Connections not yet authenticated, 1 to 256.
    #[serde(default = "default_rdp_native_max_unauthenticated")]
    pub max_unauthenticated: u32,
    /// Connections not yet authenticated from one source address, 1 to 256
    /// (within `max_unauthenticated` anyway).
    #[serde(default = "default_rdp_native_max_unauthenticated_per_source")]
    pub max_unauthenticated_per_source: u32,
    /// Delay to authenticate (RFB, TLS and the grant), 5 to 120 s.
    #[serde(default = "default_rdp_native_login_grace")]
    pub login_grace_secs: u64,
}

/// Default delay to establish an RDP session, in seconds.
pub const DEFAULT_RDP_CONNECT_TIMEOUT_SECS: u64 = 15;

const fn default_rdp_connect_timeout() -> u64 {
    DEFAULT_RDP_CONNECT_TIMEOUT_SECS
}

/// `[agent.rdp]`: the RDP driver of the agent (ADR-0019). The bounds that
/// apply to every RDP session (certificate validation, delegation, NTLM,
/// Windows sessions of the account) stay in the root `[rdp]` section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRdpConfig {
    /// Directory of the secrets of the resource accounts, one file per
    /// account (`ostena agent rdp-secret`), protected like the agent key
    /// (`CFG-P008`).
    pub accounts_dir: PathBuf,
    /// How the secrets are protected at rest: `platform` (default: DPAPI
    /// with the machine scope on Windows, systemd credential bound to the
    /// TPM on Linux) or `plain` (`CFG-P028`, refused in production).
    #[serde(default)]
    pub secret_storage: SecretStorage,
    /// Name of the agent as a workstation (NTLM, Kerberos), 1 to 15
    /// characters `[A-Za-z0-9-]`; default: `OSTENA`.
    #[serde(default)]
    pub workstation: Option<String>,
    /// Delay to establish a session, Windows sessions of the account
    /// included (ADR-0026), 5 to 60 s.
    #[serde(default = "default_rdp_connect_timeout")]
    pub connect_timeout_secs: u64,
    /// The Kerberos realms of the target accounts and their KDCs,
    /// configured, never discovered (ADR-0019 section 2).
    #[serde(default)]
    pub kerberos: Vec<RdpKerberosRealm>,
    /// Where the passwords of Windows LAPS are read (ADR-0049); absent: the
    /// accounts the core declares there are refused.
    #[serde(default)]
    pub laps: Option<AgentLapsConfig>,
    /// The RD Gateways of the customer in front of some targets (ADR-0049,
    /// section 2); the first one that covers the address of a target is
    /// used, and a target that none covers is joined directly.
    #[serde(default)]
    pub gateways: Vec<AgentUpstreamGateway>,
    /// The application that opens the machines joined to Entra ID
    /// (ADR-0049, section 3); absent: those targets are refused, and the
    /// agent never joins Microsoft.
    #[serde(default)]
    pub entra: Option<AgentEntraConfig>,
}

/// Default authority of Entra ID; the national clouds have their own.
pub const DEFAULT_ENTRA_AUTHORITY: &str = "https://login.microsoftonline.com";
/// Default time of a request to Entra ID, in seconds.
pub const DEFAULT_ENTRA_TIMEOUT_SECS: u64 = 10;

fn default_entra_authority() -> String {
    DEFAULT_ENTRA_AUTHORITY.to_owned()
}
const fn default_entra_timeout() -> u64 {
    DEFAULT_ENTRA_TIMEOUT_SECS
}

/// `[agent.rdp.entra]`: the application registered in the tenant of the
/// customer (ADR-0049, section 3). A public client: it has no secret.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentEntraConfig {
    /// Identifier of the tenant, a GUID (never `common`).
    pub tenant: String,
    /// Identifier of the application, a GUID.
    pub client_id: String,
    /// The page of the portal the browser comes back to, as registered:
    /// `https://bastion.example/signin.html`.
    pub redirect_uri: String,
    /// Where Entra ID is joined, `https://name` without a path.
    #[serde(default = "default_entra_authority")]
    pub authority: String,
    /// The authorities that certify it, PEM.
    pub ca_bundle: PathBuf,
    /// Lowest TLS version towards it: `"1.3"` or `"1.2"` (`CFG-P021`).
    #[serde(default)]
    pub tls_min_version: DirectoryTlsVersion,
    /// Longest time of a request, 1 to 30 s.
    #[serde(default = "default_entra_timeout")]
    pub timeout_secs: u64,
}

/// One RD Gateway of the customer, `[[agent.rdp.gateways]]` (ADR-0049,
/// section 2): joined over WebSocket, with Kerberos only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentUpstreamGateway {
    /// `name:port` (port 443 usually). The name is the one its certificate
    /// proves and the one of its Kerberos service; the scope control pins
    /// it at each session.
    pub server: String,
    /// The account of the agent on the gateway, `user@realm` or
    /// `DOMAIN\user`, of a realm of `[[agent.rdp.kerberos]]`; its password
    /// is deposited like the one of a resource account (`ostena agent
    /// rdp-secret`), and it never opens a session.
    pub account: String,
    /// The networks behind the gateway, CIDR or single addresses, compared
    /// with the address of the target that the scope control pinned.
    pub networks: Vec<String>,
    /// The authorities that certify the gateway, PEM.
    pub ca_bundle: PathBuf,
    /// Lowest TLS version towards it: `"1.3"` or `"1.2"` (`CFG-P021`).
    #[serde(default)]
    pub tls_min_version: DirectoryTlsVersion,
    /// How the target is named to the gateway.
    #[serde(default)]
    pub target_by: UpstreamTargetBy,
}

/// How a target is named to an RD Gateway of the customer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamTargetBy {
    /// The address that the scope control pinned (default).
    #[default]
    Address,
    /// Its DNS name, which the gateway resolves itself: for the policies
    /// that name computers of the directory.
    Name,
}

/// Default time of a reading of LAPS, in seconds.
pub const DEFAULT_LAPS_TIMEOUT_SECS: u64 = 5;

const fn default_laps_timeout() -> u64 {
    DEFAULT_LAPS_TIMEOUT_SECS
}

/// `[agent.rdp.laps]`: the directory that keeps the passwords of Windows
/// LAPS (ADR-0049, section 1), over LDAPS only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentLapsConfig {
    /// The domain controllers, `name:port` (port 636 usually), in order of
    /// preference; their certificate proves the name, and the scope control
    /// pins each one at every reading.
    pub servers: Vec<String>,
    /// Base DN of the computers.
    pub base_dn: String,
    /// The account that reads, `user@domain` or a DN; its password is
    /// deposited like the one of a resource account (`ostena agent
    /// rdp-secret`), and it never opens a session.
    pub bind: String,
    /// The authorities that certify the domain controllers, PEM.
    pub ca_bundle: PathBuf,
    /// Lowest TLS version towards them: `"1.3"` or `"1.2"` (`CFG-P021`).
    #[serde(default)]
    pub tls_min_version: DirectoryTlsVersion,
    /// Longest time of a reading, 1 to 30 s.
    #[serde(default = "default_laps_timeout")]
    pub timeout_secs: u64,
}

/// How the secrets of the resource accounts are protected at rest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretStorage {
    /// DPAPI (machine scope) on Windows, systemd credential on Linux.
    #[default]
    Platform,
    /// In clear in a private file (`CFG-P028` in production).
    Plain,
}

/// One Kerberos realm of `[[agent.rdp.kerberos]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpKerberosRealm {
    /// The realm, e.g. `CORP.EXAMPLE.TEST` (compared without case; an
    /// account `CORP\user` matches the realm whose first label is `CORP`).
    pub realm: String,
    /// Its KDCs, `host:port` (port 88 usually), in order of preference; each
    /// pinned by the scope control at every session.
    pub kdcs: Vec<String>,
}

/// Default workstation name of the agent.
pub const DEFAULT_RDP_WORKSTATION: &str = "OSTENA";

impl AgentRdpConfig {
    /// The workstation name, default applied.
    pub fn workstation(&self) -> &str {
        self.workstation
            .as_deref()
            .unwrap_or(DEFAULT_RDP_WORKSTATION)
    }

    /// Whether `account` (`user@realm`, `DOMAIN\user`) is of a declared
    /// realm: itself, or its first label.
    fn has_realm_of(&self, account: &str) -> bool {
        let down_level = || {
            account
                .split_once('\\')
                .map(|(domain, user)| (user, domain))
        };
        let Some((user, domain)) = account.rsplit_once('@').or_else(down_level) else {
            return false;
        };
        let same = |realm: &str| {
            realm.eq_ignore_ascii_case(domain)
                || realm
                    .split_once('.')
                    .is_some_and(|(first, _)| first.eq_ignore_ascii_case(domain))
        };
        !user.is_empty()
            && !domain.is_empty()
            && !account.chars().any(char::is_control)
            && self.kerberos.iter().any(|k| same(&k.realm))
    }
}

/// Default bound of the sessions of an agent, every protocol.
pub const DEFAULT_MAX_SESSIONS: u32 = 64;
/// Default bound of the sessions of one user at once (ADR-0018).
pub const DEFAULT_MAX_SESSIONS_PER_USER: u32 = 8;
/// Default bound of the sessions towards one resource at once (ADR-0018).
pub const DEFAULT_MAX_SESSIONS_PER_TARGET: u32 = 8;
/// Default idle delay of a session, in seconds (ADR-0018).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 900;
/// Default warning before the end of a session, in seconds (ADR-0031).
pub const DEFAULT_END_WARNING_SECS: u64 = 15;
/// Longest warning before the end of a session, in seconds (ADR-0031): a
/// revocation leaves at most 25 s of it.
pub const MAX_END_WARNING_SECS: u64 = 300;

const fn default_max_sessions_per_user() -> u32 {
    DEFAULT_MAX_SESSIONS_PER_USER
}
const fn default_max_sessions_per_target() -> u32 {
    DEFAULT_MAX_SESSIONS_PER_TARGET
}
const fn default_idle_timeout() -> u64 {
    DEFAULT_IDLE_TIMEOUT_SECS
}
const fn default_end_warning() -> u64 {
    DEFAULT_END_WARNING_SECS
}

/// Most sessions of one agent at once (NF-05). Each takes up to three
/// streams of the tunnel from the core, which bounds them
/// (`ostena_tunnel::Limits::max_sessions`).
pub const MAX_AGENT_SESSIONS: u32 = 5_000;

/// `[agent.sessions]`: the quotas and delays of the session manager of the
/// agent, common to every protocol (SSH, RDP, web; ADR-0018).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSessionsConfig {
    /// Sessions of the agent at once, every protocol, 1 to 5 000; default
    /// `agent.ssh.max_sessions` if set (jalon M1), else 64.
    #[serde(default)]
    pub max_sessions: Option<u32>,
    /// Sessions of one user at once, 1 to 256.
    #[serde(default = "default_max_sessions_per_user")]
    pub max_sessions_per_user: u32,
    /// Sessions towards one resource at once, 1 to 256.
    #[serde(default = "default_max_sessions_per_target")]
    pub max_sessions_per_target: u32,
    /// A session without activity of the user for this long is cut, 60 to
    /// 86 400 s; 0: never (`CFG-P017` in production).
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_secs: u64,
    /// How long before the end of a session the user is warned, 0 to
    /// 300 s; 0: never (ADR-0031). After a revocation, the session is cut
    /// that long after the notice of the core, at most 25 s.
    #[serde(default = "default_end_warning")]
    pub end_warning_secs: u64,
    /// How long a native desktop session (RDP, VNC) goes on while the link
    /// to the core is lost, its recording buffered until it is resumed, 0 to
    /// 300 s; 0 cuts it at once (ADR-0041). For SSH:
    /// `agent.ssh.reconnect_grace_secs`.
    #[serde(default = "default_ssh_reconnect_grace")]
    pub desktop_grace_secs: u64,
}

impl Default for AgentSessionsConfig {
    fn default() -> Self {
        Self {
            max_sessions: None,
            max_sessions_per_user: DEFAULT_MAX_SESSIONS_PER_USER,
            max_sessions_per_target: DEFAULT_MAX_SESSIONS_PER_TARGET,
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
            end_warning_secs: DEFAULT_END_WARNING_SECS,
            desktop_grace_secs: DEFAULT_SSH_RECONNECT_GRACE_SECS,
        }
    }
}

/// The bounds of the session manager, defaults applied (the agent builds
/// its `ostena_session::Limits` from them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionBounds {
    /// Sessions of the agent at once.
    pub max_sessions: u32,
    /// Sessions of one user at once.
    pub max_sessions_per_user: u32,
    /// Sessions towards one resource at once.
    pub max_sessions_per_target: u32,
    /// Idle delay; `None`: never (development only).
    pub idle_timeout_secs: Option<u64>,
    /// Warning before the end of a session; 0: never.
    pub end_warning_secs: u64,
}

/// Transport of the tunnel to the core (ADR-0008). TCP is a performance
/// downgrade, not a security one: TLS and its algorithms are the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelTransport {
    /// QUIC first, TLS 1.3 over TCP in parallel after 1 s without answer.
    #[default]
    Auto,
    /// QUIC only.
    Quic,
    /// TLS 1.3 over TCP only (UDP blocked on the path).
    Tcp,
}

/// Default bound of the SSH connections not yet authenticated.
pub const DEFAULT_SSH_MAX_UNAUTHENTICATED: u32 = 16;
/// Default bound of the SSH connections not yet authenticated from one
/// source address.
pub const DEFAULT_SSH_MAX_UNAUTHENTICATED_PER_SOURCE: u32 = 4;
/// Default delay to authenticate, in seconds.
pub const DEFAULT_SSH_LOGIN_GRACE_SECS: u64 = 30;
/// Default delay to reach a target, in seconds.
pub const DEFAULT_SSH_TARGET_CONNECT_TIMEOUT_SECS: u64 = 5;
/// Default grace of the SSH sessions while the link to the core is lost
/// (ADR-0016).
pub const DEFAULT_SSH_RECONNECT_GRACE_SECS: u64 = 60;
/// Longest grace of the SSH sessions while the link to the core is lost.
pub const MAX_SSH_RECONNECT_GRACE_SECS: u64 = 300;
/// Default file names of the SSH identity, in the state directory (the
/// directory of `agent.replay_journal`).
pub const DEFAULT_SSH_HOST_KEY: &str = "ssh_host_key";
/// See [`DEFAULT_SSH_HOST_KEY`].
pub const DEFAULT_SSH_TARGET_KEY: &str = "ssh_target_key";
/// See [`DEFAULT_SSH_HOST_KEY`].
pub const DEFAULT_SSH_HOST_CERTIFICATE: &str = "ssh_host_certificate";

const fn default_ssh_max_unauthenticated() -> u32 {
    DEFAULT_SSH_MAX_UNAUTHENTICATED
}
const fn default_ssh_max_unauthenticated_per_source() -> u32 {
    DEFAULT_SSH_MAX_UNAUTHENTICATED_PER_SOURCE
}
const fn default_ssh_login_grace() -> u64 {
    DEFAULT_SSH_LOGIN_GRACE_SECS
}
const fn default_ssh_connect_timeout() -> u64 {
    DEFAULT_SSH_TARGET_CONNECT_TIMEOUT_SECS
}
const fn default_ssh_reconnect_grace() -> u64 {
    DEFAULT_SSH_RECONNECT_GRACE_SECS
}

/// `[agent.ssh]`: the native SSH server of the agent and its driver to the
/// targets (ADR-0010).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSshConfig {
    /// Addresses to listen on, `host:port` (at least one).
    pub listen: Vec<String>,
    /// Host key of the server (private); default: `ssh_host_key` in the
    /// state directory.
    #[serde(default)]
    pub host_key: Option<PathBuf>,
    /// Key of the agent on the targets (private); default: `ssh_target_key`
    /// in the state directory. Never the host key.
    #[serde(default)]
    pub target_key: Option<PathBuf>,
    /// Host certificate issued by the core; default:
    /// `ssh_host_certificate` in the state directory.
    #[serde(default)]
    pub host_certificate: Option<PathBuf>,
    /// Obsolete (jalon M1): the bound of the agent sessions when
    /// `[agent.sessions] max_sessions` is not set, 1 to 256.
    #[serde(default)]
    pub max_sessions: Option<u32>,
    /// Connections not yet authenticated, 1 to 256.
    #[serde(default = "default_ssh_max_unauthenticated")]
    pub max_unauthenticated: u32,
    /// Connections not yet authenticated from one source address, 1 to 256
    /// (within `max_unauthenticated` anyway).
    #[serde(default = "default_ssh_max_unauthenticated_per_source")]
    pub max_unauthenticated_per_source: u32,
    /// Delay to authenticate, 5 to 120 s.
    #[serde(default = "default_ssh_login_grace")]
    pub login_grace_secs: u64,
    /// Delay to reach a target, 1 to 30 s.
    #[serde(default = "default_ssh_connect_timeout")]
    pub target_connect_timeout_secs: u64,
    /// How long a session goes on while the link to the core is lost, its
    /// transcript buffered until it is resumed, 0 to 300 s; 0 cuts the
    /// sessions at once (ADR-0016).
    #[serde(default = "default_ssh_reconnect_grace")]
    pub reconnect_grace_secs: u64,
}

/// The paths of the SSH identity, defaults applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPaths {
    /// Host key.
    pub host_key: PathBuf,
    /// Key on the targets.
    pub target_key: PathBuf,
    /// Host certificate.
    pub host_certificate: PathBuf,
}

/// Addresses of an Ostena component: names, IP addresses or CIDR networks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InfrastructureEndpoint {
    /// Component.
    pub role: InfrastructureRole,
    /// Names, addresses or networks.
    pub addresses: Vec<String>,
}

impl AgentConfig {
    /// Worker threads to start.
    pub fn worker_threads(&self) -> usize {
        self.worker_threads.unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZero::get)
                .min(DEFAULT_MAX_WORKER_THREADS)
        })
    }

    /// The scope policy, with the gateway group filled in.
    pub fn scope_policy(&self) -> PolicySpec {
        PolicySpec {
            gateway_group: self.gateway_group.clone(),
            ..self.scope.clone()
        }
    }

    /// The addresses of the core, whichever way they are written.
    pub fn cores(&self) -> &[String] {
        listed(self.core_address.as_ref(), self.core_addresses.as_deref())
    }

    /// The enrolment addresses, in the order of [`Self::cores`]: those
    /// written, or each host on [`DEFAULT_ENROLLMENT_PORT`].
    pub fn enrollments(&self) -> Vec<String> {
        let written = listed(
            self.enrollment_address.as_ref(),
            self.enrollment_addresses.as_deref(),
        );
        if !written.is_empty() {
            return written.to_vec();
        }
        let default = |core: &String| format!("{}:{DEFAULT_ENROLLMENT_PORT}", host_part(core));
        self.cores().iter().map(default).collect()
    }

    /// The Ostena components to refuse as targets: those declared, and
    /// every host of `core_addresses`. With a list, one node forgotten in
    /// `[[agent.infrastructure]]` would be reachable through the agent.
    pub fn components(&self) -> Vec<InfrastructureEndpoint> {
        let mut components = self.infrastructure.clone();
        if let Some(cores) = &self.core_addresses {
            let host = |core: &String| host_part(core).trim_matches(['[', ']']).to_owned();
            components.push(InfrastructureEndpoint {
                role: InfrastructureRole::Core,
                addresses: cores.iter().map(host).collect(),
            });
        }
        components
    }

    /// Reads the private key into a secret.
    ///
    /// # Errors
    ///
    /// The file cannot be read.
    pub fn read_private_key(&self) -> std::io::Result<SecretBytes> {
        std::fs::read(&self.tls_private_key).map(SecretBytes::from)
    }

    /// The bounds of the session manager, defaults applied.
    pub fn session_bounds(&self) -> SessionBounds {
        let sessions = &self.sessions;
        SessionBounds {
            max_sessions: sessions
                .max_sessions
                .or_else(|| self.ssh.as_ref().and_then(|s| s.max_sessions))
                .unwrap_or(DEFAULT_MAX_SESSIONS),
            max_sessions_per_user: sessions.max_sessions_per_user,
            max_sessions_per_target: sessions.max_sessions_per_target,
            idle_timeout_secs: (sessions.idle_timeout_secs != 0)
                .then_some(sessions.idle_timeout_secs),
            end_warning_secs: sessions.end_warning_secs,
        }
    }

    /// The state directory: the directory of the replay journal.
    pub fn state_dir(&self) -> &Path {
        self.replay_journal
            .parent()
            .unwrap_or(self.replay_journal.as_path())
    }

    /// The SSH identity paths, defaults in [`AgentConfig::state_dir`];
    /// `None` without `[agent.ssh]`.
    pub fn ssh_paths(&self) -> Option<SshPaths> {
        let ssh = self.ssh.as_ref()?;
        let dir = self.state_dir();
        let or = |path: &Option<PathBuf>, name| path.clone().unwrap_or_else(|| dir.join(name));
        Some(SshPaths {
            host_key: or(&ssh.host_key, DEFAULT_SSH_HOST_KEY),
            target_key: or(&ssh.target_key, DEFAULT_SSH_TARGET_KEY),
            host_certificate: or(&ssh.host_certificate, DEFAULT_SSH_HOST_CERTIFICATE),
        })
    }
}

/// Rules of `[agent.ssh]` (`CFG-V015`, `CFG-V008` for relative paths).
fn ssh_consistency(agent: &AgentConfig, out: &mut Vec<Violation>) {
    let (Some(ssh), Some(paths)) = (&agent.ssh, agent.ssh_paths()) else {
        return;
    };
    if ssh.listen.is_empty() {
        out.push(Violation::new(
            Code::AgentSsh,
            "agent.ssh.listen est vide : au moins une adresse hôte:port est requise.",
        ));
    }
    for (i, address) in ssh.listen.iter().enumerate() {
        if parse_host_port(address).is_none() {
            out.push(Violation::new(
                Code::AgentSsh,
                format!(
                    "agent.ssh.listen[{i}] = « {address} » : attendu hôte:port, ipv4:port ou \
                     [ipv6]:port."
                ),
            ));
        }
    }
    let optional = ssh
        .max_sessions
        .map(|v| ("max_sessions", u64::from(v), 1..=256));
    let bounds: [(&str, u64, std::ops::RangeInclusive<u64>); 5] = [
        (
            "reconnect_grace_secs",
            ssh.reconnect_grace_secs,
            0..=MAX_SSH_RECONNECT_GRACE_SECS,
        ),
        (
            "max_unauthenticated",
            u64::from(ssh.max_unauthenticated),
            1..=256,
        ),
        (
            "max_unauthenticated_per_source",
            u64::from(ssh.max_unauthenticated_per_source),
            1..=256,
        ),
        ("login_grace_secs", ssh.login_grace_secs, 5..=120),
        (
            "target_connect_timeout_secs",
            ssh.target_connect_timeout_secs,
            1..=30,
        ),
    ];
    for (field, value, range) in bounds.into_iter().chain(optional) {
        if !range.contains(&value) {
            out.push(Violation::new(
                Code::AgentSsh,
                format!(
                    "agent.ssh.{field} = {value} : attendu de {} à {}.",
                    range.start(),
                    range.end()
                ),
            ));
        }
    }
    for (field, path) in [
        ("agent.ssh.host_key", &ssh.host_key),
        ("agent.ssh.target_key", &ssh.target_key),
        ("agent.ssh.host_certificate", &ssh.host_certificate),
    ] {
        if let Some(path) = path {
            path_rule(out, field, path);
        }
    }
    if paths.host_key == paths.target_key {
        out.push(Violation::new(
            Code::AgentSsh,
            "agent.ssh.host_key et agent.ssh.target_key désignent le même fichier : la clé \
             d'hôte de l'agent ne doit jamais servir à se connecter aux cibles.",
        ));
    }
}

/// Rules of `[agent.sessions]` (`CFG-V018`).
fn sessions_consistency(sessions: &AgentSessionsConfig, out: &mut Vec<Violation>) {
    let bounds = [
        (
            "max_sessions",
            sessions.max_sessions.map(u64::from),
            1..=u64::from(MAX_AGENT_SESSIONS),
        ),
        (
            "max_sessions_per_user",
            Some(u64::from(sessions.max_sessions_per_user)),
            1..=256,
        ),
        (
            "max_sessions_per_target",
            Some(u64::from(sessions.max_sessions_per_target)),
            1..=256,
        ),
        (
            "end_warning_secs",
            Some(sessions.end_warning_secs),
            0..=MAX_END_WARNING_SECS,
        ),
        (
            "desktop_grace_secs",
            Some(sessions.desktop_grace_secs),
            0..=MAX_SSH_RECONNECT_GRACE_SECS,
        ),
    ];
    for (field, value, range) in bounds {
        if let Some(value) = value
            && !range.contains(&value)
        {
            out.push(Violation::new(
                Code::AgentSessions,
                format!(
                    "agent.sessions.{field} = {value} : attendu de {} à {}.",
                    range.start(),
                    range.end()
                ),
            ));
        }
    }
    let idle = sessions.idle_timeout_secs;
    if idle != 0 && !(60..=86_400).contains(&idle) {
        out.push(Violation::new(
            Code::AgentSessions,
            format!(
                "agent.sessions.idle_timeout_secs = {idle} : attendu 0 (jamais) ou de 60 à 86 400."
            ),
        ));
    }
}

/// `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, hexadecimal.
fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// Name, IP address or `address/prefix`: a syntax check only, the scope
/// crate validates the networks strictly when compiling the policy.
fn is_address_like(s: &str) -> bool {
    let (addr, prefix) = s.split_once('/').map_or((s, None), |(a, p)| (a, Some(p)));
    let prefix_ok = prefix
        .is_none_or(|p| !p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()));
    let addr_ok = if addr.contains(':') {
        addr.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        !addr.is_empty()
            && addr.len() <= 253
            && addr
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    };
    prefix_ok && addr_ok
}

/// One address or several, as a list.
fn listed<'a>(one: Option<&'a String>, several: Option<&'a [String]>) -> &'a [String] {
    several.unwrap_or_else(|| one.map_or(&[], std::slice::from_ref))
}

/// The host of `host:port`, brackets kept.
fn host_part(address: &str) -> &str {
    address.rsplit_once(':').map_or(address, |(host, _)| host)
}

pub(crate) fn path_rule(out: &mut Vec<Violation>, field: &str, path: &Path) {
    if path.as_os_str().is_empty() {
        out.push(Violation::new(
            Code::EmptyPath,
            format!("{field} est un chemin vide."),
        ));
    } else if !path.has_root() {
        out.push(Violation::new(
            Code::RelativePath,
            format!(
                "{field} = « {} » doit être un chemin absolu.",
                path.display()
            ),
        ));
    }
}

/// Consistency rules of the agent section (`CFG-V006` to `CFG-V010`,
/// `CFG-V015`).
pub(crate) fn consistency(agent: &AgentConfig, out: &mut Vec<Violation>) {
    if !is_uuid(&agent.gateway_group) {
        out.push(Violation::new(
            Code::AgentGatewayGroup,
            format!(
                "agent.gateway_group = « {} » n'est pas un UUID.",
                agent.gateway_group
            ),
        ));
    }
    core_addresses_consistency(agent, out);
    path_rule(out, "agent.tls_certificate", &agent.tls_certificate);
    path_rule(out, "agent.tls_private_key", &agent.tls_private_key);
    if let Some(ca) = &agent.tls_core_ca {
        path_rule(out, "agent.tls_core_ca", ca);
    }
    path_rule(out, "agent.replay_journal", &agent.replay_journal);
    if let Some(vault) = &agent.vault {
        super::vault::link_consistency("agent.vault", vault, out);
        let declared = |e: &InfrastructureEndpoint| e.role == InfrastructureRole::Vault;
        if !agent.infrastructure.iter().any(declared) {
            out.push(Violation::new(
                Code::Vault,
                "[agent.vault] sans [[agent.infrastructure]] de rôle « vault » : une session \
                 pourrait viser le coffre lui-même.",
            ));
        }
    }
    if !(1..=300).contains(&agent.shutdown_grace_secs) {
        out.push(Violation::new(
            Code::AgentBounds,
            format!(
                "agent.shutdown_grace_secs = {} : attendu de 1 à 300.",
                agent.shutdown_grace_secs
            ),
        ));
    }
    if let Some(n) = agent.worker_threads
        && !(1..=64).contains(&n)
    {
        out.push(Violation::new(
            Code::AgentBounds,
            format!("agent.worker_threads = {n} : attendu de 1 à 64."),
        ));
    }
    if let Some(endpoint) = &agent.control_endpoint {
        let pipe = endpoint
            .strip_prefix(r"\\.\pipe\")
            .is_some_and(|name| !name.is_empty() && !name.contains('\\'));
        // sun_path holds 108 bytes, terminator included.
        let socket = endpoint.starts_with('/') && endpoint.len() < 108;
        if !(pipe || socket) {
            out.push(Violation::new(
                Code::ControlEndpoint,
                format!(
                    "agent.control_endpoint = « {endpoint} » : chemin de socket absolu ou nom de pipe \
                     \\\\.\\pipe\\… attendu."
                ),
            ));
        }
    }
    if !agent.scope.infrastructure.is_empty() {
        out.push(Violation::new(
            Code::AgentInfrastructure,
            "agent.scope.infrastructure : déclarez les composants Ostena dans [[agent.infrastructure]] \
             (les noms y sont résolus et rafraîchis).",
        ));
    }
    if !agent.scope.gateway_group.is_empty() && agent.scope.gateway_group != agent.gateway_group {
        out.push(Violation::new(
            Code::AgentInfrastructure,
            "agent.scope.gateway_group diffère de agent.gateway_group : retirez-le, il est repris \
             automatiquement.",
        ));
    }
    ssh_consistency(agent, out);
    sessions_consistency(&agent.sessions, out);
    agent.rdp.iter().for_each(|rdp| rdp_consistency(rdp, out));
    agent.web.iter().for_each(|web| web_consistency(web, out));
    (agent.rdp_native.iter()).for_each(|native| rdp_native_consistency(agent, native, out));
    agent.vnc.iter().for_each(|vnc| vnc_consistency(vnc, out));
    (agent.vnc_native.iter()).for_each(|native| vnc_native_consistency(agent, native, out));
    (agent.rd_gateway.iter()).for_each(|gateway| rd_gateway_consistency(agent, gateway, out));
    infrastructure_consistency(&agent.infrastructure, out);
}

/// The core has 1 to [`MAX_CORE_ADDRESSES`] addresses, and each one its
/// enrolment address (`CFG-V007`).
fn core_addresses_consistency(agent: &AgentConfig, out: &mut Vec<Violation>) {
    let mut refuse = |text: String| out.push(Violation::new(Code::AgentCoreAddress, text));
    let fields = [
        ("core_address", &agent.core_address, &agent.core_addresses),
        (
            "enrollment_address",
            &agent.enrollment_address,
            &agent.enrollment_addresses,
        ),
    ];
    for (name, one, several) in fields {
        if one.is_some() && several.is_some() {
            refuse(format!("agent.{name} et agent.{name}es : l'un ou l'autre."));
            continue;
        }
        let addresses = listed(one.as_ref(), several.as_deref());
        if several.is_some() && !(1..=MAX_CORE_ADDRESSES).contains(&addresses.len()) {
            refuse(format!(
                "agent.{name}es : 1 à {MAX_CORE_ADDRESSES} adresses attendues, {} données.",
                addresses.len()
            ));
        }
        for (i, address) in addresses.iter().enumerate() {
            let field = if several.is_some() {
                format!("{name}es[{i}]")
            } else {
                name.to_owned()
            };
            if parse_host_port(address).is_none() {
                refuse(format!(
                    "agent.{field} = « {address} » : attendu hôte:port, ipv4:port ou [ipv6]:port."
                ));
            } else if addresses[..i]
                .iter()
                .any(|a| a.eq_ignore_ascii_case(address))
            {
                refuse(format!("agent.{field} = « {address} » : donnée deux fois."));
            }
        }
    }
    if agent.cores().is_empty() && agent.core_addresses.is_none() {
        refuse("agent.core_address ou agent.core_addresses attendu.".into());
    }
    let written = listed(
        agent.enrollment_address.as_ref(),
        agent.enrollment_addresses.as_deref(),
    );
    if !written.is_empty() && written.len() != agent.cores().len() {
        refuse(format!(
            "agent.enrollment_addresses : une adresse par adresse du core attendue ({} pour {}), \
             sinon l'enrôlement échouerait quand l'autre nœud est actif.",
            written.len(),
            agent.cores().len()
        ));
    }
}

/// Every `[[agent.infrastructure]]` names at least one well-formed address
/// (`CFG-V010`).
fn infrastructure_consistency(infrastructure: &[InfrastructureEndpoint], out: &mut Vec<Violation>) {
    for (i, endpoint) in infrastructure.iter().enumerate() {
        if endpoint.addresses.is_empty() {
            out.push(Violation::new(
                Code::AgentInfrastructure,
                format!("agent.infrastructure[{i}].addresses est vide."),
            ));
        }
        for (j, a) in endpoint.addresses.iter().enumerate() {
            if !is_address_like(a) {
                out.push(Violation::new(
                    Code::AgentInfrastructure,
                    format!("agent.infrastructure[{i}].addresses[{j}] = « {a} » : nom, adresse IP ou réseau CIDR attendu."),
                ));
            }
        }
    }
}

/// Rules of `[agent.web]` (`CFG-V008` for a relative path, `CFG-V031`).
fn web_consistency(web: &AgentWebConfig, out: &mut Vec<Violation>) {
    if let Some(bundle) = &web.ca_bundle {
        path_rule(out, "agent.web.ca_bundle", bundle);
    }
    if let Some(dir) = &web.accounts_dir {
        path_rule(out, "agent.web.accounts_dir", dir);
    }
    if let Some(isolated) = &web.isolated {
        super::webiso::agent_consistency(isolated, out);
    }
}

/// Rules of `[agent.rdp]` (`CFG-V022`, `CFG-V008` for a relative path).
fn rdp_consistency(rdp: &AgentRdpConfig, out: &mut Vec<Violation>) {
    path_rule(out, "agent.rdp.accounts_dir", &rdp.accounts_dir);
    if !(5..=60).contains(&rdp.connect_timeout_secs) {
        out.push(Violation::new(
            Code::AgentRdp,
            format!(
                "agent.rdp.connect_timeout_secs = {} : attendu de 5 à 60.",
                rdp.connect_timeout_secs
            ),
        ));
    }
    if let Some(name) = &rdp.workstation
        && (name.is_empty()
            || name.len() > 15
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    {
        out.push(Violation::new(
            Code::AgentRdp,
            format!(
                "agent.rdp.workstation = « {name} » : 1 à 15 caractères [A-Za-z0-9-] attendus \
                 (nom NetBIOS)."
            ),
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for (i, realm) in rdp.kerberos.iter().enumerate() {
        let valid = !realm.realm.is_empty()
            && realm.realm.len() <= 253
            && realm
                .realm
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && !realm.realm.starts_with('.')
            && !realm.realm.ends_with('.');
        if !valid {
            out.push(Violation::new(
                Code::AgentRdp,
                format!(
                    "agent.rdp.kerberos[{i}].realm = « {} » : nom de domaine attendu \
                     (CORP.EXAMPLE.TEST).",
                    realm.realm
                ),
            ));
        }
        if !seen.insert(realm.realm.to_ascii_uppercase()) {
            out.push(Violation::new(
                Code::AgentRdp,
                format!(
                    "agent.rdp.kerberos[{i}].realm = « {} » : royaume déclaré deux fois.",
                    realm.realm
                ),
            ));
        }
        if realm.kdcs.is_empty() || realm.kdcs.len() > 8 {
            out.push(Violation::new(
                Code::AgentRdp,
                format!("agent.rdp.kerberos[{i}].kdcs : 1 à 8 KDC attendus (hôte:port)."),
            ));
        }
        for (j, kdc) in realm.kdcs.iter().enumerate() {
            if parse_host_port(kdc).is_none() {
                out.push(Violation::new(
                    Code::AgentRdp,
                    format!(
                        "agent.rdp.kerberos[{i}].kdcs[{j}] = « {kdc} » : attendu hôte:port, \
                         ipv4:port ou [ipv6]:port."
                    ),
                ));
            }
        }
    }
    upstream_gateways_consistency(rdp, out);
    if let Some(entra) = &rdp.entra {
        entra_consistency(entra, out);
    }
}

/// `text` is a GUID in its usual form.
fn is_guid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Rules of `[agent.rdp.entra]` (`CFG-V022`, `CFG-V008`).
fn entra_consistency(entra: &AgentEntraConfig, out: &mut Vec<Violation>) {
    path_rule(out, "agent.rdp.entra.ca_bundle", &entra.ca_bundle);
    let mut bad = |text: String| {
        out.push(Violation::new(
            Code::AgentRdp,
            format!("agent.rdp.entra.{text}"),
        ));
    };
    for (field, value) in [("tenant", &entra.tenant), ("client_id", &entra.client_id)] {
        if !is_guid(value) {
            bad(format!(
                "{field} = « {value} » : identifiant attendu (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)."
            ));
        }
    }
    match parse_https_url(&entra.redirect_uri) {
        Ok((_, _, path)) if path.ends_with("/signin.html") => {}
        Ok(_) => bad("redirect_uri : page /signin.html du portail attendue.".into()),
        Err(e) => bad(format!("redirect_uri : {e}.")),
    }
    match parse_https_url(&entra.authority) {
        Ok(_) if entra.authority.matches('/').count() == 2 && !entra.authority.contains('?') => {}
        Ok(_) => bad("authority : https://nom attendu, sans chemin ni « / » final.".into()),
        Err(e) => bad(format!("authority : {e}.")),
    }
    if !(1..=30).contains(&entra.timeout_secs) {
        bad(format!(
            "timeout_secs = {} : attendu de 1 à 30.",
            entra.timeout_secs
        ));
    }
}

/// Rules of `[agent.rdp.laps]` (`CFG-V022`, `CFG-V008`). `ntlm`: NTLM is
/// admitted, the only mechanism a local account has.
pub(crate) fn laps_consistency(laps: &AgentLapsConfig, ntlm: bool, out: &mut Vec<Violation>) {
    path_rule(out, "agent.rdp.laps.ca_bundle", &laps.ca_bundle);
    let mut bad = |text: String| {
        out.push(Violation::new(
            Code::AgentRdp,
            format!("agent.rdp.laps.{text}"),
        ));
    };
    if laps.servers.is_empty() || laps.servers.len() > 8 {
        bad("servers : 1 à 8 contrôleurs de domaine attendus (nom:port).".into());
    }
    for (i, server) in laps.servers.iter().enumerate() {
        if parse_host_port(server).is_none() {
            bad(format!("servers[{i}] = « {server} » : attendu nom:port."));
        }
    }
    for (field, value) in [("base_dn", &laps.base_dn), ("bind", &laps.bind)] {
        if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
            bad(format!(
                "{field} : 1 à 256 octets attendus, sans caractère de contrôle."
            ));
        }
    }
    if !(1..=30).contains(&laps.timeout_secs) {
        bad(format!(
            "timeout_secs = {} : attendu de 1 à 30.",
            laps.timeout_secs
        ));
    }
    if !ntlm {
        bad(
            "servers : un compte local ne s'authentifie qu'en NTLM ; déclarez \
             [rdp] ntlm_fallback = true (Restricted Admin seulement, ADR-0009)."
                .into(),
        );
    }
}

/// Rules of `[[agent.rdp.gateways]]` (`CFG-V022`, `CFG-V008`).
fn upstream_gateways_consistency(rdp: &AgentRdpConfig, out: &mut Vec<Violation>) {
    if rdp.gateways.len() > 16 {
        out.push(Violation::new(
            Code::AgentRdp,
            "agent.rdp.gateways : 16 passerelles au plus.",
        ));
    }
    for (i, gateway) in rdp.gateways.iter().enumerate() {
        let field = format!("agent.rdp.gateways[{i}]");
        path_rule(out, &format!("{field}.ca_bundle"), &gateway.ca_bundle);
        let mut bad =
            |text: String| out.push(Violation::new(Code::AgentRdp, format!("{field}.{text}")));
        if !matches!(parse_host_port(&gateway.server), Some((Host::Name(_), _))) {
            bad(format!(
                "server = « {} » : attendu nom:port (Kerberos demande un nom).",
                gateway.server
            ));
        }
        if gateway.account.len() > 256 || !rdp.has_realm_of(&gateway.account) {
            bad(format!(
                "account = « {} » : compte du domaine attendu (compte@DOMAINE ou DOMAINE\\compte), \
                 d'un domaine déclaré dans [[agent.rdp.kerberos]] : NTLM n'est pas admis.",
                gateway.account
            ));
        }
        if gateway.networks.is_empty() || gateway.networks.len() > 64 {
            bad("networks : 1 à 64 réseaux attendus.".into());
        }
        for (j, network) in gateway.networks.iter().enumerate() {
            let address = network.split_once('/').map_or(&**network, |(a, _)| a);
            if !is_address_like(network) || address.parse::<std::net::IpAddr>().is_err() {
                bad(format!(
                    "networks[{j}] = « {network} » : adresse IP ou réseau CIDR attendu."
                ));
            }
        }
    }
}

/// Rules of `[agent.rdp_native]` (`CFG-V024`).
fn rdp_native_consistency(
    agent: &AgentConfig,
    native: &AgentRdpNativeConfig,
    out: &mut Vec<Violation>,
) {
    if agent.rdp.is_none() {
        out.push(Violation::new(
            Code::AgentRdpNative,
            "agent.rdp_native exige [agent.rdp] : la session vers la cible est ouverte par le \
             driver RDP de l'agent.",
        ));
    }
    native_listener_rules(
        "rdp_native",
        (&native.listen, &native.names),
        [
            (
                "max_unauthenticated",
                u64::from(native.max_unauthenticated),
                1..=256,
            ),
            (
                "max_unauthenticated_per_source",
                u64::from(native.max_unauthenticated_per_source),
                1..=256,
            ),
            ("login_grace_secs", native.login_grace_secs, 5..=120),
        ],
        Code::AgentRdpNative,
        out,
    );
}

/// The rules shared by the native listeners (`listen`, `names` and the
/// bounds of `section`), each violation under `code`.
fn native_listener_rules(
    section: &str,
    (listen, names): (&[String], &[String]),
    bounds: [(&str, u64, std::ops::RangeInclusive<u64>); 3],
    code: Code,
    out: &mut Vec<Violation>,
) {
    let mut refuse = |message: String| out.push(Violation::new(code, message));
    if listen.is_empty() {
        refuse(format!(
            "agent.{section}.listen est vide : au moins une adresse ip:port est requise."
        ));
    }
    for (i, address) in listen.iter().enumerate() {
        if address.parse::<std::net::SocketAddr>().is_err() || address.ends_with(":0") {
            refuse(format!(
                "agent.{section}.listen[{i}] = « {address} » : attendu ipv4:port ou [ipv6]:port \
                 (une adresse explicite de la zone d'administration, pas un nom)."
            ));
        }
    }
    if names.is_empty() {
        refuse(format!(
            "agent.{section}.names est vide : au moins un nom DNS du certificat de l'écoute est \
             requis."
        ));
    }
    for (i, name) in names.iter().enumerate() {
        if parse_host_port(&format!("{name}:1")).is_none()
            || name.parse::<std::net::IpAddr>().is_ok()
        {
            refuse(format!(
                "agent.{section}.names[{i}] = « {name} » : nom DNS attendu."
            ));
        }
    }
    for (field, value, range) in bounds {
        if !range.contains(&value) {
            refuse(format!(
                "agent.{section}.{field} = {value} : attendu de {} à {}.",
                range.start(),
                range.end()
            ));
        }
    }
}

/// Rules of `[agent.vnc]` (`CFG-V025`, `CFG-V008` for a relative path).
fn vnc_consistency(vnc: &AgentVncConfig, out: &mut Vec<Violation>) {
    if let Some(dir) = &vnc.accounts_dir {
        path_rule(out, "agent.vnc.accounts_dir", dir);
    }
    if let Some(bundle) = &vnc.pki_ca_bundle {
        path_rule(out, "agent.vnc.pki_ca_bundle", bundle);
    }
    if !(2..=60).contains(&vnc.connect_timeout_secs) {
        out.push(Violation::new(
            Code::AgentVnc,
            format!(
                "agent.vnc.connect_timeout_secs = {} : attendu de 2 à 60.",
                vnc.connect_timeout_secs
            ),
        ));
    }
}

/// Rules of `[agent.vnc_native]` (`CFG-V026`): those of every native
/// listener, `[agent.vnc]` required, no address shared with the native
/// RDP listener.
fn vnc_native_consistency(
    agent: &AgentConfig,
    native: &AgentVncNativeConfig,
    out: &mut Vec<Violation>,
) {
    if agent.vnc.is_none() {
        out.push(Violation::new(
            Code::AgentVncNative,
            "agent.vnc_native exige [agent.vnc] : la session vers la cible est ouverte par le \
             driver VNC de l'agent.",
        ));
    }
    native_listener_rules(
        "vnc_native",
        (&native.listen, &native.names),
        [
            (
                "max_unauthenticated",
                u64::from(native.max_unauthenticated),
                1..=256,
            ),
            (
                "max_unauthenticated_per_source",
                u64::from(native.max_unauthenticated_per_source),
                1..=256,
            ),
            ("login_grace_secs", native.login_grace_secs, 5..=120),
        ],
        Code::AgentVncNative,
        out,
    );
    let rdp: Vec<std::net::SocketAddr> = agent
        .rdp_native
        .iter()
        .flat_map(|n| n.listen.iter())
        .filter_map(|a| a.parse().ok())
        .collect();
    for (i, address) in native.listen.iter().enumerate() {
        if address
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|a| rdp.contains(&a))
        {
            out.push(Violation::new(
                Code::AgentVncNative,
                format!(
                    "agent.vnc_native.listen[{i}] = « {address} » : déjà l'adresse de \
                     agent.rdp_native.listen."
                ),
            ));
        }
    }
}

/// Rules of `[agent.rd_gateway]` (`CFG-V027`): those of every native
/// listener, `[agent.rdp]` required (the inner connection goes to the
/// native RDP server, whose session is the driver's), a transport at
/// least, no address shared with another native listener.
fn rd_gateway_consistency(
    agent: &AgentConfig,
    gateway: &AgentRdGatewayConfig,
    out: &mut Vec<Violation>,
) {
    if agent.rdp.is_none() {
        out.push(Violation::new(
            Code::AgentRdGateway,
            "agent.rd_gateway exige [agent.rdp] : la session vers la cible est ouverte par le \
             driver RDP de l'agent.",
        ));
    }
    native_listener_rules(
        "rd_gateway",
        (&gateway.listen, &gateway.names),
        [
            (
                "max_unauthenticated",
                u64::from(gateway.max_unauthenticated),
                1..=256,
            ),
            (
                "max_unauthenticated_per_source",
                u64::from(gateway.max_unauthenticated_per_source),
                1..=256,
            ),
            ("login_grace_secs", gateway.login_grace_secs, 5..=120),
        ],
        Code::AgentRdGateway,
        out,
    );
    if !(1..=256).contains(&gateway.max_parked) {
        out.push(Violation::new(
            Code::AgentRdGateway,
            format!(
                "agent.rd_gateway.max_parked = {} : attendu de 1 à 256.",
                gateway.max_parked
            ),
        ));
    }
    let others: Vec<std::net::SocketAddr> = (agent.rdp_native.iter().flat_map(|n| n.listen.iter()))
        .chain(agent.vnc_native.iter().flat_map(|n| n.listen.iter()))
        .filter_map(|a| a.parse().ok())
        .collect();
    for (i, address) in gateway.listen.iter().enumerate() {
        if address
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|a| others.contains(&a))
        {
            out.push(Violation::new(
                Code::AgentRdGateway,
                format!(
                    "agent.rd_gateway.listen[{i}] = « {address} » : déjà l'adresse d'une autre \
                     écoute native (agent.rdp_native ou agent.vnc_native)."
                ),
            ));
        }
    }
}

/// Weakenings of the agent tolerated in production, logged at every start:
/// the direct door of the native RDP server (`CFG-P031`) and TLS 1.2 on its
/// listener (`CFG-P030`), accepted deviations of 2026-12-07 (ADR-0009,
/// ADR-0028).
pub(crate) fn tolerated(agent: &AgentConfig, out: &mut Vec<Violation>) {
    if agent
        .rdp
        .as_ref()
        .and_then(|r| r.laps.as_ref())
        .is_some_and(|l| l.tls_min_version == DirectoryTlsVersion::Tls12)
    {
        out.push(Violation::new(
            Code::DirectoryTls12,
            "agent.rdp.laps.tls_min_version = « 1.2 » : TLS 1.2 admis vers les contrôleurs de \
             domaine (ECDHE, AES-256-GCM, extended master secret), écart accepté (ADR-0009).",
        ));
    }
    for (i, gateway) in agent.rdp.iter().flat_map(|r| &r.gateways).enumerate() {
        if gateway.tls_min_version == DirectoryTlsVersion::Tls12 {
            out.push(Violation::new(
                Code::DirectoryTls12,
                format!(
                    "agent.rdp.gateways[{i}].tls_min_version = « 1.2 » : TLS 1.2 admis vers la \
                     passerelle « {} » (ECDHE, AES-256-GCM, extended master secret), profil des \
                     annuaires (ADR-0009, ADR-0049).",
                    gateway.server
                ),
            ));
        }
    }
    if let Some(entra) = agent.rdp.as_ref().and_then(|r| r.entra.as_ref())
        && entra.tls_min_version == DirectoryTlsVersion::Tls12
    {
        out.push(Violation::new(
            Code::DirectoryTls12,
            format!(
                "agent.rdp.entra.tls_min_version = « 1.2 » : TLS 1.2 admis vers « {} » (ECDHE, \
                 AES-256-GCM, extended master secret), profil des annuaires (ADR-0009, ADR-0049).",
                entra.authority
            ),
        ));
    }
    if let Some(native) = &agent.rdp_native {
        out.push(Violation::new(
            Code::RdpNativeDirect,
            "agent.rdp_native : porte directe compte#cible ouverte ; NTLM côté client (MD4, \
             HMAC-MD5, RC4) prouve la connaissance du grant à usage unique, écart accepté \
             (ADR-0009, ADR-0028) ; chaque authentification est journalisée (rdp.native_ntlm).",
        ));
        if native.tls12_clients {
            out.push(Violation::new(
                Code::NativeTls12,
                "agent.rdp_native.tls12_clients = true : TLS 1.2 admis sur l'écoute RDP native \
                 (ECDHE, AES-256-GCM, extended master secret), écart accepté (ADR-0009) ; chaque \
                 connexion en TLS 1.2 est journalisée.",
            ));
        }
    }
    if agent.rd_gateway.as_ref().is_some_and(|g| g.tls12_clients) {
        out.push(Violation::new(
            Code::NativeTls12,
            "agent.rd_gateway.tls12_clients = true : TLS 1.2 admis sur l'écoute de la RD Gateway \
             et sur la connexion intérieure (ECDHE, AES-256-GCM, extended master secret), écart \
             accepté (ADR-0009) ; chaque connexion en TLS 1.2 est journalisée.",
        ));
    }
}

/// Production refusals of the agent section that do not need the file
/// system (`CFG-P007`, `CFG-P017`, `CFG-P028`, `CFG-P029`).
pub(crate) fn weakenings(agent: &AgentConfig, out: &mut Vec<Violation>) {
    if agent.tls_core_ca.is_none() {
        out.push(Violation::new(
            Code::CoreCaMissing,
            "agent.tls_core_ca absent : le certificat du core doit être validé par une CA dédiée, \
             jamais par les racines du système.",
        ));
    }
    if agent.sessions.idle_timeout_secs == 0 {
        out.push(Violation::new(
            Code::IdleTimeoutDisabled,
            "agent.sessions.idle_timeout_secs = 0 : une session laissée ouverte sans activité \
             n'est jamais coupée ; choisissez un délai de 60 à 86 400 s en production.",
        ));
    }
    if agent
        .vnc
        .as_ref()
        .is_some_and(|v| v.secret_storage == SecretStorage::Plain)
    {
        out.push(Violation::new(
            Code::RdpSecretsInClear,
            "agent.vnc.secret_storage = \"plain\" : les mots de passe des comptes de ressource \
             sont en clair sur le disque de l'agent ; en production, ils sont chiffrés (DPAPI \
             sous Windows, credential systemd lié au TPM sous Linux).",
        ));
    }
    if agent
        .web
        .as_ref()
        .is_some_and(|w| w.secret_storage == SecretStorage::Plain)
    {
        out.push(Violation::new(
            Code::RdpSecretsInClear,
            "agent.web.secret_storage = \"plain\" : les secrets des comptes de ressource \
             sont en clair sur le disque de l'agent ; en production, ils sont chiffrés (DPAPI \
             sous Windows, credential systemd lié au TPM sous Linux).",
        ));
    }
    unspecified_listen(agent, out);
    if agent
        .rdp
        .as_ref()
        .is_some_and(|r| r.secret_storage == SecretStorage::Plain)
    {
        out.push(Violation::new(
            Code::RdpSecretsInClear,
            "agent.rdp.secret_storage = \"plain\" : les mots de passe des comptes de ressource \
             sont en clair sur le disque de l'agent ; en production, ils sont chiffrés (DPAPI \
             sous Windows, credential systemd lié au TPM sous Linux).",
        ));
    }
}

/// A native listener on an unspecified address (`CFG-P029`): RDP, VNC and
/// the RD Gateway.
fn unspecified_listen(agent: &AgentConfig, out: &mut Vec<Violation>) {
    let listeners = [
        ("rdp_native", agent.rdp_native.as_ref().map(|n| &n.listen)),
        ("vnc_native", agent.vnc_native.as_ref().map(|n| &n.listen)),
        ("rd_gateway", agent.rd_gateway.as_ref().map(|n| &n.listen)),
    ];
    for (section, listen) in listeners {
        for (i, address) in listen.into_iter().flatten().enumerate() {
            if address
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|a| a.ip().is_unspecified())
            {
                out.push(Violation::new(
                    Code::NativeListenUnspecified,
                    format!(
                        "agent.{section}.listen[{i}] = « {address} » : une adresse non spécifiée \
                         expose aussi l'écoute côté cibles ; nommez l'adresse de l'interface \
                         tournée vers les postes d'administration."
                    ),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuids() {
        assert!(is_uuid("2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6"));
        assert!(is_uuid("2F6C9A4E-1B2C-4D5E-8F90-A1B2C3D4E5F6"));
        for bad in [
            "",
            "2f6c9a4e1b2c4d5e8f90a1b2c3d4e5f6",
            "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5fg",
            "{2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6}",
        ] {
            assert!(!is_uuid(bad), "{bad}");
        }
    }

    #[test]
    fn address_like() {
        for ok in [
            "core.corp.example",
            "10.0.0.5",
            "10.0.0.0/24",
            "2001:db8::5",
            "2001:db8::/64",
        ] {
            assert!(is_address_like(ok), "{ok}");
        }
        for bad in ["", "a b", "core_1.example", "http://core", "bücher.example"] {
            assert!(!is_address_like(bad), "{bad}");
        }
    }
}
