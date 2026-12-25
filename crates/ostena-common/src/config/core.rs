//! `[core]` section: the core (ADR-0011).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::agent::path_rule;
use super::identity::MIN_IDP_INITIATED_JUSTIFICATION;
use super::validation::{Code, Violation};

/// Default validity of an agent certificate, in days.
pub const DEFAULT_AGENT_CERTIFICATE_DAYS: u32 = 30;
/// Default validity of the SSH host certificate of an agent, in days.
pub const DEFAULT_HOST_CERTIFICATE_DAYS: u32 = 30;
/// Default directory of the PostgreSQL Unix socket (Debian).
pub const DEFAULT_SOCKET_DIR: &str = "/var/run/postgresql";
/// Default size of the connection pool.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 8;

/// Core keys in plain files are tolerated until this instant (exclusive,
/// 2027-05-01T00:00:00Z): a dated waiver for M1, refused afterwards
/// (`CFG-P012`, ADR-0011).
pub const KEY_FILE_WAIVER_END: u64 = 1_809_129_600;
/// The last day of the waiver, for messages.
pub const KEY_FILE_WAIVER_LAST_DAY: &str = "2027-04-30";

const fn default_certificate_days() -> u32 {
    DEFAULT_AGENT_CERTIFICATE_DAYS
}

const fn default_host_certificate_days() -> u32 {
    DEFAULT_HOST_CERTIFICATE_DAYS
}

/// Core settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreConfig {
    /// Address of the tunnel listener (QUIC), e.g. `0.0.0.0:8443`.
    pub tunnel_listen: SocketAddr,
    /// Address of the enrolment listener (QUIC, bound only while a token is
    /// valid); default: the address of `tunnel_listen` on port 8444.
    #[serde(default)]
    pub enrollment_listen: Option<SocketAddr>,
    /// The offline root (`root.pem`), which signs the server certificate
    /// and the issuing CA.
    pub tls_root_ca: PathBuf,
    /// Server certificate presented to the agents (`server.pem`).
    pub tls_certificate: PathBuf,
    /// Its private key.
    pub tls_private_key: KeySource,
    /// Issuing CA certificate (`issuing.pem`), agent certificates only.
    pub issuing_certificate: PathBuf,
    /// Its private key.
    pub issuing_private_key: KeySource,
    /// The P-256 key that signs the session grants (ADR-0004, ADR-0014).
    pub grant_signing_key: KeySource,
    /// The hybrid key, ECDSA P-256 and ML-DSA-65, that signs them in double
    /// signature wherever a grant does not travel in a password field
    /// (ADR-0004, format v3). Absent: P-256 alone.
    #[serde(default)]
    pub grant_hybrid_key: Option<KeySource>,
    /// Validity of agent certificates, 1 to 90 days.
    #[serde(default = "default_certificate_days")]
    pub agent_certificate_days: u32,
    /// Runtime worker threads, 1 to 64; default min(4, cores).
    #[serde(default)]
    pub worker_threads: Option<usize>,
    /// The PostgreSQL database.
    #[serde(default)]
    pub database: DatabaseConfig,
    /// The audit chain (ADR-0012): its head signing key and cadence.
    pub audit: CoreAuditConfig,
    /// Native SSH access (ADR-0014): the SSH certificate authorities.
    /// Without it, SSH accesses are refused (`ACC-E007`).
    #[serde(default)]
    pub ssh: Option<CoreSshConfig>,
    /// The native RDP server of the Windows agents (ADR-0028): the listener
    /// authority that certifies their listeners. Absent, no listener
    /// certificate is issued and the native listeners do not open.
    #[serde(default)]
    pub rdp_native: Option<CoreRdpNativeConfig>,
    /// The single-use signed `.rdp` files of the portal (ADR-0028,
    /// section 3): absent, the portal issues none (`ACC-E011`).
    #[serde(default)]
    pub rdp_files: Option<CoreRdpFilesConfig>,
    /// `ostena login` (ADR-0010, step 1): absent, the login listener is not
    /// started.
    #[serde(default)]
    pub login: Option<CoreLoginConfig>,
    /// The web portal and its REST API (ADR-0020): absent, the web listener
    /// is not started.
    #[serde(default)]
    pub web: Option<CoreWebConfig>,
    /// Identity sources besides the local accounts (ADR-0021): absent,
    /// only local accounts exist.
    #[serde(default)]
    pub identity: Option<super::identity::CoreIdentityConfig>,
    /// The separate administration roles (ADR-0022).
    #[serde(default)]
    pub admin: CoreAdminConfig,
    /// The information notice of the persons whose sessions are recorded
    /// (login page of the portal, native SSH banner): absent, the template
    /// of the repository, with its blanks (`CFG-W001`).
    #[serde(default)]
    pub notice: Option<super::notice::CoreNoticeConfig>,
    /// Retention periods (ADR-0033): absent, the core refuses to start in
    /// production (`CFG-P034`); in development the short periods of
    /// [`CoreRetentionConfig::DEVELOPMENT`] apply.
    #[serde(default)]
    pub retention: Option<CoreRetentionConfig>,
    /// The access requests and their approval (ADR-0031, § 8).
    #[serde(default)]
    pub approval: CoreApprovalConfig,
    /// The vault this core is paired with (ADR-0038): absent, no vault.
    #[serde(default)]
    pub vault: Option<super::vault::CoreVaultConfig>,
    /// Inbound SCIM 2.0 (ADR-0040, section 9): absent, nothing listens.
    #[serde(default)]
    pub scim: Option<super::scim::CoreScimConfig>,
    /// Ostena as the identity provider of web applications (ADR-0047):
    /// absent, it is not one.
    #[serde(default)]
    pub federation: Option<super::federation::CoreFederationConfig>,
    /// The review of the rights (ADR-0040, section 10).
    #[serde(default)]
    pub rights_review: super::rights_review::CoreRightsReviewConfig,
    /// The search in the history of the sessions (ADR-0046).
    #[serde(default)]
    pub search: CoreSearchConfig,
}

/// `[core.search]`: the index of what the sessions showed, by keyed hashes
/// (ADR-0046). It needs `core.ssh.recording_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreSearchConfig {
    /// Whether the recordings are indexed, and can be searched.
    #[serde(default = "enabled")]
    pub enabled: bool,
}

const fn enabled() -> bool {
    true
}

impl Default for CoreSearchConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// Default life of an access request not decided, seconds (1 h).
pub const DEFAULT_REQUEST_TTL_SECS: u64 = 3_600;

const fn default_request_ttl_secs() -> u64 {
    DEFAULT_REQUEST_TTL_SECS
}

/// `[core.approval]`: the access requests (ADR-0031, § 8).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreApprovalConfig {
    /// A request not decided expires after this long, 300 to 86 400
    /// seconds.
    #[serde(default = "default_request_ttl_secs")]
    pub request_ttl_secs: u64,
    /// The formats of the ticket numbers (ADR-0039, [`crate::ticket`]): a
    /// number must follow one of them. Empty, no request takes a ticket, and
    /// none can be required.
    #[serde(default)]
    pub ticket_formats: Vec<String>,
    /// The emergency accesses (ADR-0039, section 11): absent, none.
    #[serde(default)]
    pub emergency: Option<super::emergency::CoreEmergencyConfig>,
    /// The ticket system asked about the tickets (ADR-0039, section 12):
    /// absent, nothing is sent.
    #[serde(default)]
    pub ticket_webhook: Option<super::emergency::TicketWebhookConfig>,
}

impl Default for CoreApprovalConfig {
    fn default() -> Self {
        Self {
            request_ttl_secs: DEFAULT_REQUEST_TTL_SECS,
            ticket_formats: Vec::new(),
            emergency: None,
            ticket_webhook: None,
        }
    }
}

/// `[core.retention]`: how long the core keeps what it records about the
/// sessions (ADR-0033). Every field is required: a period is a choice of
/// the data controller, never a default of the product.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreRetentionConfig {
    /// Sealed transcripts and recordings, from their seal, in days
    /// ([`RECORDINGS_DAYS`]); then removed from the write-once storage and
    /// sealed by `recording.purged`.
    pub recordings_days: u32,
    /// The audit chain, in days ([`AUDIT_DAYS`]): at least the two other
    /// periods, the chain being the proof of the sessions and the seals.
    /// Applied by epochs (ADR-0034): a closed epoch whose last record is
    /// older can be retired by the owner of the database.
    pub audit_days: u32,
    /// Operational rows of the sessions (access sessions, grants, login
    /// and portal sessions), from their end, in days ([`SESSIONS_DAYS`]).
    pub sessions_days: u32,
    /// The disabled accounts, from their disabling, in days
    /// ([`ACCOUNTS_DAYS`]): then erased, their row reduced to its UUID as
    /// long as something kept refers to it.
    pub accounts_days: u32,
}

/// Bounds of `core.retention.recordings_days`.
pub const RECORDINGS_DAYS: (u32, u32) = (1, 1095);
/// Bounds of `core.retention.audit_days`.
pub const AUDIT_DAYS: (u32, u32) = (30, 3650);
/// Bounds of `core.retention.sessions_days`.
pub const SESSIONS_DAYS: (u32, u32) = (1, 1095);
/// Bounds of `core.retention.accounts_days`.
pub const ACCOUNTS_DAYS: (u32, u32) = (1, 3650);

impl CoreRetentionConfig {
    /// Development only, without `[core.retention]` (`CFG-P034`): short
    /// periods, so that a test installation keeps little.
    pub const DEVELOPMENT: Self = Self {
        recordings_days: 7,
        audit_days: 30,
        sessions_days: 7,
        accounts_days: 7,
    };

    /// The warning of accounts erased before the audit chain is retired
    /// (`CFG-W002`): until then, its records say what was done, no longer by
    /// whom. Never a refusal.
    pub fn accounts_warning(&self) -> Option<Violation> {
        (self.accounts_days < self.audit_days).then(|| {
            Violation::new(
                Code::AccountsBeforeAudit,
                format!(
                    "core.retention.accounts_days = {} est plus court que audit_days = {} : les \
                     enregistrements d'audit d'un compte effacé restent, sans son nom, \
                     jusqu'au retrait de leur époque (ADR-0033, ADR-0036).",
                    self.accounts_days, self.audit_days
                ),
            )
        })
    }
}

/// Shortest justification of `core.admin.allow_role_cumulation`, in
/// characters, leading and trailing white space not counted.
pub const MIN_ROLE_CUMULATION_JUSTIFICATION: usize = 20;

/// `[core.admin]`: the separate administration roles (ADR-0022).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreAdminConfig {
    /// One account may hold the audit role together with a role that
    /// widens accesses (`admin`, `policy`). A weakening: in production it
    /// needs [`Self::role_cumulation_justification`] (`CFG-P023`), and it is
    /// logged at every start and at every use.
    #[serde(default)]
    pub allow_role_cumulation: bool,
    /// Why the separation cannot be kept: at least
    /// [`MIN_ROLE_CUMULATION_JUSTIFICATION`] characters.
    #[serde(default)]
    pub role_cumulation_justification: Option<String>,
}

impl CoreAdminConfig {
    /// The justification, trimmed, if it is long enough.
    pub fn justification(&self) -> Option<&str> {
        self.role_cumulation_justification
            .as_deref()
            .map(str::trim)
            .filter(|j| j.chars().count() >= MIN_ROLE_CUMULATION_JUSTIFICATION)
    }
}

/// Default validity of a listener certificate, in days (ADR-0028).
const fn default_listener_certificate_days() -> u32 {
    30
}

/// `[core.rdp_native]`: the listener authority of the core (ADR-0028),
/// certified by the root at the ceremony (`ostena ca listener sign`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreRdpNativeConfig {
    /// The listener authority certificate (`listener.pem`).
    pub listener_certificate: PathBuf,
    /// Its private key.
    pub listener_private_key: KeySource,
    /// Validity of a listener certificate, 1 to 90 days; the agent asks
    /// again after two thirds.
    #[serde(default = "default_listener_certificate_days")]
    pub listener_certificate_days: u32,
}

/// Default life of the grant of a `.rdp` file, seconds (ADR-0028).
pub const DEFAULT_RDP_FILE_TTL_SECS: u32 = 60;
/// Default port of the direct door of the native RDP listeners.
pub const DEFAULT_RDP_DIRECT_PORT: u16 = 3389;

const fn default_rdp_file_ttl_secs() -> u32 {
    DEFAULT_RDP_FILE_TTL_SECS
}

const fn default_rdp_direct_port() -> u16 {
    DEFAULT_RDP_DIRECT_PORT
}

/// Default port of the RD Gateway of the agents.
pub const DEFAULT_RDP_GATEWAY_PORT: u16 = 443;

const fn default_rdp_gateway_port() -> u16 {
    DEFAULT_RDP_GATEWAY_PORT
}

/// The door the `.rdp` files name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RdpFileModeSetting {
    /// The direct door `account#resource` (`[agent.rdp_native]`), the
    /// grant pasted as password: the default.
    #[default]
    Direct,
    /// The RD Gateway of the agents (`[agent.rd_gateway]`), the grant in
    /// the file (`gatewayaccesstoken`): nothing to paste, no NTLM.
    Gateway,
}

/// The signature algorithm of the `.rdp` files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RdpFileSignatureSetting {
    /// ECDSA P-256 / SHA-256 (ADR-0009), the default.
    #[default]
    Ecdsa,
    /// RSA PKCS#1 v1.5 / SHA-256, 3072 to 4096 bits: the accepted fallback
    /// for a client that refuses ECDSA, logged at every start (`CFG-P033`).
    Rsa,
}

/// `[core.rdp_files]`: the single-use signed `.rdp` files (ADR-0028,
/// section 3).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreRdpFilesConfig {
    /// Life of the grant a file carries, 30 to 300 s (the bound of the
    /// verifier of the agents).
    #[serde(default = "default_rdp_file_ttl_secs")]
    pub ttl_secs: u32,
    /// Sign the files; `false` in development only (`CFG-P032`).
    #[serde(default = "default_true")]
    pub sign: bool,
    /// The algorithm of the publisher key: `ecdsa` (default) or `rsa`
    /// (`CFG-P033`).
    #[serde(default)]
    pub signature: RdpFileSignatureSetting,
    /// The publisher certificate chain (PEM, publisher first), required
    /// with `sign`: `ostena ca rdp-publisher sign`, or the PKI the
    /// workstations already trust.
    #[serde(default)]
    pub publisher_certificate: Option<PathBuf>,
    /// Its private key (PKCS#8), required with `sign`.
    #[serde(default)]
    pub publisher_private_key: Option<KeySource>,
    /// Port of the direct door of the native RDP listeners of the agents
    /// (`[agent.rdp_native] listen`), written in the files.
    #[serde(default = "default_rdp_direct_port")]
    pub direct_port: u16,
    /// The door the files name: `direct` (default) or `gateway`.
    #[serde(default)]
    pub mode: RdpFileModeSetting,
    /// Port of the RD Gateway of the agents (`[agent.rd_gateway] listen`),
    /// written in the files of the `gateway` mode.
    #[serde(default = "default_rdp_gateway_port")]
    pub gateway_port: u16,
}

/// `[core.ssh]`: the SSH certificate authorities of the core (ADR-0014).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreSshConfig {
    /// The P-256 key of the authority of the user certificates
    /// (`ostena login`).
    pub user_ca_key: KeySource,
    /// The P-256 key of the authority of the agent host certificates.
    pub host_ca_key: KeySource,
    /// Validity of an agent host certificate, 1 to 90 days; it is renewed
    /// after two thirds.
    #[serde(default = "default_host_certificate_days")]
    pub host_certificate_days: u32,
    /// Directory of the session transcripts (ADR-0016), absolute: one
    /// asciicast file per session, created by the core, read-only once
    /// sealed. Every SSH session is recorded there.
    pub transcripts_dir: PathBuf,
    /// The 256-bit key of the keyed hash of the commands (HMAC-SHA-256,
    /// `access.ssh_exec`, ADR-0016): exactly 32 random bytes
    /// (`ostena ca key new-mac`). One use, like every key of the core.
    pub command_mac_key: KeySource,
    /// The master key of the recordings (ADR-0035): 32 random bytes
    /// (`ostena ca key new-mac`), distinct from every other key, which
    /// wraps the key of each recording. Without it, recordings are
    /// written in clear: refused in production (`CFG-P035`).
    #[serde(default)]
    pub recording_key: Option<KeySource>,
    /// Former master keys, kept to read the recordings they wrapped after
    /// a rotation; never used to write.
    #[serde(default)]
    pub recording_previous_keys: Vec<KeySource>,
}

/// Default port of the SSH server of the agents, written into the
/// `ssh_config` fragment of `ostena login`.
pub const DEFAULT_LOGIN_SSH_PORT: u16 = 2222;
/// Default longest login session, in hours.
pub const DEFAULT_SESSION_MAX_HOURS: u32 = 8;
/// Default consecutive failures before an account is locked.
pub const DEFAULT_MAX_FAILURES: u32 = 5;
/// Default lockout, in minutes.
pub const DEFAULT_LOCKOUT_MINUTES: u32 = 15;
/// Default login attempts per source address and minute.
pub const DEFAULT_ATTEMPTS_PER_MINUTE: u32 = 10;
/// Default simultaneous connections to the login listener.
pub const DEFAULT_LOGIN_MAX_CONNECTIONS: u32 = 64;
/// Default issuer shown by authenticator applications.
pub const DEFAULT_TOTP_ISSUER: &str = "Ostena";

const fn default_login_ssh_port() -> u16 {
    DEFAULT_LOGIN_SSH_PORT
}

const fn default_session_max_hours() -> u32 {
    DEFAULT_SESSION_MAX_HOURS
}

const fn default_max_failures() -> u32 {
    DEFAULT_MAX_FAILURES
}

const fn default_lockout_minutes() -> u32 {
    DEFAULT_LOCKOUT_MINUTES
}

const fn default_attempts_per_minute() -> u32 {
    DEFAULT_ATTEMPTS_PER_MINUTE
}

const fn default_login_max_connections() -> u32 {
    DEFAULT_LOGIN_MAX_CONNECTIONS
}

fn default_totp_issuer() -> String {
    DEFAULT_TOTP_ISSUER.into()
}

/// HMAC of new TOTP enrolments (ADR-0009, amendment of 2026-11-25).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TotpAlgorithmSetting {
    /// HMAC-SHA-1, the default: the deviation recorded in ADR-0009, for the
    /// authenticator applications.
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
}

/// `[core.login]`: the HTTPS login API of `ostena login` (ADR-0010, step 1;
/// ADR-0015).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreLoginConfig {
    /// Address of the login listener (HTTPS over TCP), e.g. `0.0.0.0:8445`.
    pub listen: SocketAddr,
    /// The AES-256-GCM key that encrypts the TOTP secrets in the database.
    /// Its own key, distinct from every other key of the core.
    pub totp_key: KeySource,
    /// HMAC of new TOTP enrolments.
    #[serde(default)]
    pub totp_algorithm: TotpAlgorithmSetting,
    /// Issuer shown by authenticator applications, 1 to 64 bytes, no `:`.
    #[serde(default = "default_totp_issuer")]
    pub totp_issuer: String,
    /// Longest login session, 1 to 8 hours.
    #[serde(default = "default_session_max_hours")]
    pub session_max_hours: u32,
    /// Consecutive failures before the account is locked, 3 to 20.
    #[serde(default = "default_max_failures")]
    pub max_failures: u32,
    /// Lockout, 1 to 1440 minutes.
    #[serde(default = "default_lockout_minutes")]
    pub lockout_minutes: u32,
    /// Attempts per source address and minute, 1 to 600.
    #[serde(default = "default_attempts_per_minute")]
    pub attempts_per_minute: u32,
    /// Simultaneous connections, 1 to 1024.
    #[serde(default = "default_login_max_connections")]
    pub max_connections: u32,
    /// Host names or patterns of the bastion (the agents' SSH servers), for
    /// the `ssh_config` fragment and the `@cert-authority` line: 1 to 16,
    /// letters, digits, `.`, `-`, `*` and `?`.
    pub ssh_hosts: Vec<String>,
    /// Port of the agents' SSH servers.
    #[serde(default = "default_login_ssh_port")]
    pub ssh_port: u16,
}

/// Default idle time before a browser session ends, in minutes.
pub const DEFAULT_WEB_IDLE_MINUTES: u32 = 15;
/// Default simultaneous connections to the web listener.
pub const DEFAULT_WEB_MAX_CONNECTIONS: u32 = 256;
/// Default simultaneous connections to the web listener from one source.
pub const DEFAULT_WEB_CONNECTIONS_PER_SOURCE: u32 = 16;

const fn default_web_idle_minutes() -> u32 {
    DEFAULT_WEB_IDLE_MINUTES
}

const fn default_web_max_connections() -> u32 {
    DEFAULT_WEB_MAX_CONNECTIONS
}

const fn default_web_connections_per_source() -> u32 {
    DEFAULT_WEB_CONNECTIONS_PER_SOURCE
}

const fn default_true() -> bool {
    true
}

/// `[core.web]`: the web portal and its REST API (ADR-0020). It shares the
/// credentials, the lockout and the attempt limiter of `[core.login]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreWebConfig {
    /// Address of the web listener (HTTPS over TCP), e.g. `0.0.0.0:443`.
    pub listen: SocketAddr,
    /// The exact origin of the portal, as the browsers send it in `Origin`:
    /// `https://<host>` or `https://<host>:<port>`, lower case, no path.
    pub origin: String,
    /// Longest browser session, 1 to 8 hours.
    #[serde(default = "default_session_max_hours")]
    pub session_max_hours: u32,
    /// Inactivity before a browser session ends, 5 to 60 minutes.
    #[serde(default = "default_web_idle_minutes")]
    pub idle_minutes: u32,
    /// A session is bound to the source that opened it (IPv4 address or
    /// IPv6 /64); `false` is a weakening refused in production (`CFG-P018`).
    #[serde(default = "default_true")]
    pub bind_source: bool,
    /// Also accept the classical `secp256r1` group, for browsers without a
    /// hybrid group: a weakening refused in production (`CFG-P019`).
    #[serde(default)]
    pub tls_classic_fallback: bool,
    /// Simultaneous connections, 1 to 4096.
    #[serde(default = "default_web_max_connections")]
    pub max_connections: u32,
    /// Simultaneous connections from one source, 1 to 256.
    #[serde(default = "default_web_connections_per_source")]
    pub connections_per_source: u32,
    /// Also admit the WebAuthn authenticators that only offer RS256
    /// (COSE −257, such as some platform authenticators on a TPM): an
    /// accepted deviation, logged at every start (`CFG-P025`, ADR-0009).
    /// ES256 stays the preferred algorithm; EdDSA is refused.
    #[serde(default)]
    pub webauthn_rs256: bool,
    /// Domain of the web applications of the isolated proxy (ADR-0030):
    /// each session is served at `https://<token>.<apps_domain>`. A lower
    /// case DNS name of two labels at least, neither parent nor child of
    /// the host of `origin`; the server certificate of the core must also
    /// name `*.<apps_domain>`. Absent: no web application.
    #[serde(default)]
    pub apps_domain: Option<String>,
}

/// Whether `domain` may be the domain of the web applications next to the
/// portal `origin` (ADR-0030, section 3): a lower-case DNS name of two
/// labels at least, not an IPv4 address, neither the host of `origin`, nor
/// one of its parents or children.
pub fn is_apps_domain(domain: &str, origin: &str) -> bool {
    let host = origin
        .strip_prefix("https://")
        .map(|r| r.rsplit_once(':').map_or(r, |(h, _)| h))
        .unwrap_or_default();
    is_dns_host(domain)
        && domain.contains('.')
        && domain.parse::<std::net::Ipv4Addr>().is_err()
        && domain.bytes().any(|b| b.is_ascii_alphabetic())
        && domain != host
        && !host.ends_with(&format!(".{domain}"))
        && !domain.ends_with(&format!(".{host}"))
}

/// Whether `origin` is `https://<host>[:<port>]`: a lower-case DNS name or
/// IPv4 address (or a bracketed IPv6 address), an optional port from 1 to
/// 65535, nothing else.
pub fn is_web_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("https://") else {
        return false;
    };
    let (host_ok, port) = if let Some(v6) = rest.strip_prefix('[') {
        let Some((addr, after)) = v6.split_once(']') else {
            return false;
        };
        let port = match after {
            "" => None,
            _ => match after.strip_prefix(':') {
                Some(p) => Some(p),
                None => return false,
            },
        };
        let ok = addr.parse::<std::net::Ipv6Addr>().is_ok() && addr == addr.to_ascii_lowercase();
        (ok, port)
    } else {
        let (host, port) = match rest.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        };
        (is_dns_host(host), port)
    };
    let port_ok = port.is_none_or(|p| {
        !p.starts_with('0')
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|n| n > 0)
    });
    host_ok && port_ok
}

/// A lower-case DNS name or IPv4 address: labels of letters, digits and
/// `-`, 1 to 63 bytes each, 253 in all.
fn is_dns_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Default interval between two heads while the chain moves, seconds.
pub const DEFAULT_HEAD_INTERVAL_SECS: u32 = 60;
/// Default heartbeat: a head at least this often, even without change.
pub const DEFAULT_HEARTBEAT_SECS: u32 = 300;
/// Default number of records after which a head is signed at once.
pub const DEFAULT_HEAD_MAX_RECORDS: u32 = 1000;

const fn default_head_interval() -> u32 {
    DEFAULT_HEAD_INTERVAL_SECS
}

const fn default_heartbeat() -> u32 {
    DEFAULT_HEARTBEAT_SECS
}

const fn default_head_max_records() -> u32 {
    DEFAULT_HEAD_MAX_RECORDS
}

/// Default length of an epoch of the audit chain, days (ADR-0034).
pub const DEFAULT_EPOCH_DAYS: u32 = 30;
/// Bounds of `core.audit.epoch_days`.
pub const EPOCH_DAYS: (u32, u32) = (1, 365);

const fn default_epoch_days() -> u32 {
    DEFAULT_EPOCH_DAYS
}

/// `[core.audit]`: the audit chain of the core (ADR-0012).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreAuditConfig {
    /// The P-256 key that signs the heads of the chain.
    pub signing_key: KeySource,
    /// Interval between two heads while the chain moves, 1 to 3600 s.
    #[serde(default = "default_head_interval")]
    pub head_interval_secs: u32,
    /// A head at least this often, even without change: from
    /// `head_interval_secs` to 86400 s. Written in every head, it bounds
    /// how stale an export may look before the verifier warns.
    #[serde(default = "default_heartbeat")]
    pub heartbeat_secs: u32,
    /// A head as soon as this many records are not covered, 1 to 100000.
    #[serde(default = "default_head_max_records")]
    pub head_max_records: u32,
    /// Length of an epoch of the chain, 1 to 365 days (ADR-0034): the core
    /// closes the current epoch once its first record is this old. Its
    /// records are kept from `core.retention.audit_days` to `audit_days`
    /// plus this length before their epoch can be retired.
    #[serde(default = "default_epoch_days")]
    pub epoch_days: u32,
    /// Write-once storage of the sealed files (transcripts, recordings):
    /// append only while written, immutable once sealed (ADR-0012,
    /// « Stockage en ajout seul »).
    #[serde(default)]
    pub worm: WormSetting,
    /// RFC 3161 time-stamps of the heads by an authority of the site
    /// (ADR-0012); none without this section.
    pub timestamping: Option<TimestampingConfig>,
    /// HMAC key (32 bytes) of the pseudonyms of the SIEM export: with it,
    /// every `[[audit.outputs]]` receives a keyed pseudonym of the names,
    /// addresses, accounts and reasons besides their references (plan M3,
    /// R8). The chain itself is unchanged.
    #[serde(default)]
    pub siem_pseudonym_key: Option<KeySource>,
    /// Whether every `[[audit.outputs]]` receives the names, addresses,
    /// accounts and reasons in clear besides their references (ADR-0036).
    /// By default it receives the references only: a collector keeps what
    /// it was sent after the erasure of an account. Not with
    /// `siem_pseudonym_key`.
    #[serde(default)]
    pub siem_names: bool,
}

/// Default interval between two time-stamps, seconds.
pub const DEFAULT_TIMESTAMP_INTERVAL_SECS: u32 = 600;
/// Default timeout of a time-stamp request, seconds.
pub const DEFAULT_TIMESTAMP_TIMEOUT_SECS: u32 = 10;

const fn default_timestamp_interval() -> u32 {
    DEFAULT_TIMESTAMP_INTERVAL_SECS
}

const fn default_timestamp_timeout() -> u32 {
    DEFAULT_TIMESTAMP_TIMEOUT_SECS
}

/// `[core.audit.timestamping]`: the time-stamping authority (RFC 3161
/// over HTTP, section 3.4 of the RFC). The tokens are signed: their
/// integrity does not rest on the transport, which carries only a hash.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampingConfig {
    /// `http://host[:port]/path` of the authority.
    pub url: String,
    /// PEM file of the trusted certificates of the authority (its root or
    /// intermediate), absolute.
    pub ca: PathBuf,
    /// A time-stamp of the last head at most this often, if it changed:
    /// 60 to 86400 s.
    #[serde(default = "default_timestamp_interval")]
    pub interval_secs: u32,
    /// Timeout of one request, 1 to 60 s.
    #[serde(default = "default_timestamp_timeout")]
    pub timeout_secs: u32,
}

/// Host, port and path of an `http://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTarget {
    /// Host name, IPv4 address, or IPv6 address without brackets.
    pub host: String,
    /// Port, 80 by default.
    pub port: u16,
    /// Path and query, `/` at least.
    pub path: String,
}

impl TimestampingConfig {
    /// The parsed `url`; `None` if it is not a plain `http://` URL with a
    /// host (no user information, no fragment, no control character).
    pub fn target(&self) -> Option<HttpTarget> {
        let rest = self.url.strip_prefix("http://")?;
        if rest.chars().any(|c| c.is_control() || c.is_whitespace()) || rest.contains(['@', '#']) {
            return None;
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6.split_once(']')?;
            host.parse::<std::net::Ipv6Addr>().ok()?;
            (host, after.strip_prefix(':'))
        } else {
            match authority.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (authority, None),
            }
        };
        let host_ok = !host.is_empty()
            && host.len() <= 253
            && (host.contains(':')
                || host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'));
        if !host_ok {
            return None;
        }
        let port = match port {
            None => 80,
            Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0)?,
        };
        Some(HttpTarget {
            host: host.to_owned(),
            port,
            path: path.to_owned(),
        })
    }
}

/// `core.audit.worm`: the write-once storage of the sealed files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WormSetting {
    /// Every sealed file is append only, then immutable; the core refuses
    /// to start if its directory does not allow it.
    #[default]
    Required,
    /// Read-only rights only (`CFG-P024`, refused in production).
    Disabled,
}

/// Where a private key of the core is read.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum KeySource {
    /// A systemd credential (`LoadCredentialEncrypted=`), read from
    /// `$CREDENTIALS_DIRECTORY/<name>`.
    Credential(String),
    /// A plain PKCS#8 file (`CFG-P012`: tolerated until 2027-04-30).
    File(PathBuf),
}

/// PostgreSQL settings. Production goes through the local Unix socket with
/// `peer` authentication only: no password, no network.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    /// Directory of the Unix socket.
    pub socket_dir: PathBuf,
    /// Server port (it names the socket file, `.s.PGSQL.<port>`).
    pub port: u16,
    /// Database name.
    pub name: String,
    /// Login role of the service and of the administration commands; with
    /// `peer`, the service account name. It only connects: its sessions
    /// take the privileges of `ostena_app` (`SET ROLE`), never those of the
    /// schema owner (ADR-0011).
    pub user: String,
    /// Login role of `ostena core migrate`; with `peer`, the name of the
    /// administration account. Its sessions take the role `ostena_owner`,
    /// owner of the schema (ADR-0011).
    pub migration_user: String,
    /// Connection pool size, 1 to 64.
    pub max_connections: u32,
    /// Connection timeout, 1 to 60 s.
    pub connect_timeout_secs: u64,
    /// TCP instead of the socket: development only (`CFG-P014`).
    pub tcp: Option<DatabaseTcp>,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            socket_dir: PathBuf::from(DEFAULT_SOCKET_DIR),
            port: 5432,
            name: "ostena".into(),
            user: "ostena".into(),
            migration_user: "ostena_admin".into(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            connect_timeout_secs: 5,
            tcp: None,
        }
    }
}

/// The group roles of the core database (ADR-0011): the owner of the
/// schema and the role of the service. Their names are fixed (the
/// migrations grant to them); `user` and `migration_user` cannot take them.
pub const GROUP_ROLES: [&str; 2] = [OWNER_ROLE, APP_ROLE];

/// Owner of the schema: DDL, taken by `ostena core migrate` only.
pub const OWNER_ROLE: &str = "ostena_owner";

/// Role of the service and of the administration commands: the DML each
/// table needs, insertion only on the audit chain.
pub const APP_ROLE: &str = "ostena_app";

/// A TCP connection to PostgreSQL, in clear text: development only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseTcp {
    /// Host name or IP address.
    pub host: String,
    /// File holding the password (SCRAM), if the server asks for one.
    #[serde(default)]
    pub password_file: Option<PathBuf>,
}

impl CoreConfig {
    /// The retention periods in effect: `[core.retention]`, or the short
    /// development periods (refused in production, `CFG-P034`).
    pub fn retention(&self) -> CoreRetentionConfig {
        self.retention.unwrap_or(CoreRetentionConfig::DEVELOPMENT)
    }

    /// The enrolment address: `enrollment_listen`, or the address of
    /// `tunnel_listen` on port 8444.
    pub fn enrollment_listen(&self) -> SocketAddr {
        self.enrollment_listen.unwrap_or_else(|| {
            SocketAddr::new(
                self.tunnel_listen.ip(),
                super::agent::DEFAULT_ENROLLMENT_PORT,
            )
        })
    }

    /// Worker threads to start.
    pub fn worker_threads(&self) -> usize {
        self.worker_threads.unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZero::get)
                .min(super::agent::DEFAULT_MAX_WORKER_THREADS)
        })
    }

    /// The private keys, with their field names.
    pub fn keys(&self) -> Vec<(&'static str, &KeySource)> {
        let mut keys = vec![
            ("core.tls_private_key", &self.tls_private_key),
            ("core.issuing_private_key", &self.issuing_private_key),
            ("core.audit.signing_key", &self.audit.signing_key),
            ("core.grant_signing_key", &self.grant_signing_key),
        ];
        if let Some(key) = &self.grant_hybrid_key {
            keys.push(("core.grant_hybrid_key", key));
        }
        if let Some(key) = &self.audit.siem_pseudonym_key {
            keys.push(("core.audit.siem_pseudonym_key", key));
        }
        if let Some(ssh) = &self.ssh {
            keys.push(("core.ssh.user_ca_key", &ssh.user_ca_key));
            keys.push(("core.ssh.host_ca_key", &ssh.host_ca_key));
            keys.push(("core.ssh.command_mac_key", &ssh.command_mac_key));
            if let Some(key) = &ssh.recording_key {
                keys.push(("core.ssh.recording_key", key));
            }
            for key in &ssh.recording_previous_keys {
                keys.push(("core.ssh.recording_previous_keys", key));
            }
        }
        if let Some(login) = &self.login {
            keys.push(("core.login.totp_key", &login.totp_key));
        }
        if let Some(rdp) = &self.rdp_native {
            keys.push((
                "core.rdp_native.listener_private_key",
                &rdp.listener_private_key,
            ));
        }
        if let Some(key) = self
            .rdp_files
            .as_ref()
            .and_then(|f| f.publisher_private_key.as_ref())
        {
            keys.push(("core.rdp_files.publisher_private_key", key));
        }
        if let Some(key) = self
            .identity
            .as_ref()
            .and_then(|i| i.saml_signing_key.as_ref())
        {
            keys.push(("core.identity.saml_signing_key", key));
        }
        if let Some(federation) = &self.federation {
            keys.push(("core.federation.signing_key", &federation.signing_key));
            if let Some(key) = &federation.rsa_key {
                keys.push(("core.federation.rsa_key", key));
            }
            for key in &federation.published_keys {
                keys.push(("core.federation.published_keys", key));
            }
        }
        if let Some(webhook) = &self.approval.ticket_webhook {
            if let Some(key) = &webhook.hmac_key {
                keys.push(("core.approval.ticket_webhook.hmac_key", key));
            }
            if let Some(key) = &webhook.private_key {
                keys.push(("core.approval.ticket_webhook.private_key", key));
            }
        }
        keys
    }
}

/// A PostgreSQL identifier we accept unquoted: lower case, digits and `_`,
/// not starting with a digit, at most 63 bytes.
pub(crate) fn is_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A systemd credential name: no path separator, not empty.
fn is_credential_name(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains(['/', '\\', '\0'])
}

fn bounds(out: &mut Vec<Violation>, field: &str, value: u64, min: u64, max: u64) {
    if !(min..=max).contains(&value) {
        out.push(Violation::new(
            Code::CoreBounds,
            format!("{field} = {value} : attendu de {min} à {max}."),
        ));
    }
}

/// Bounds of `[core.approval]` (`CFG-V012`, ADR-0031, ADR-0039).
fn approval_bounds(core: &CoreConfig, out: &mut Vec<Violation>) {
    super::emergency::consistency(core, out);
    let approval = &core.approval;
    bounds(
        out,
        "core.approval.request_ttl_secs",
        approval.request_ttl_secs,
        300,
        86_400,
    );
    if approval.ticket_formats.len() > crate::ticket::MAX_FORMATS {
        out.push(Violation::new(
            Code::CoreBounds,
            format!(
                "core.approval.ticket_formats : {} formats, {} au plus.",
                approval.ticket_formats.len(),
                crate::ticket::MAX_FORMATS
            ),
        ));
    }
    if let Err((format, e)) = crate::ticket::parse_all(&approval.ticket_formats) {
        out.push(Violation::new(
            Code::CoreBounds,
            format!(
                "core.approval.ticket_formats : « {} » : {e}.",
                format.escape_debug()
            ),
        ));
    }
}

/// Bounds of `[core.audit]` (`CFG-V012`).
fn audit_bounds(audit: &CoreAuditConfig, out: &mut Vec<Violation>) {
    bounds(
        out,
        "core.audit.head_interval_secs",
        u64::from(audit.head_interval_secs),
        1,
        3600,
    );
    bounds(
        out,
        "core.audit.heartbeat_secs",
        u64::from(audit.heartbeat_secs),
        u64::from(audit.head_interval_secs),
        86_400,
    );
    bounds(
        out,
        "core.audit.head_max_records",
        u64::from(audit.head_max_records),
        1,
        100_000,
    );
    bounds(
        out,
        "core.audit.epoch_days",
        u64::from(audit.epoch_days),
        u64::from(EPOCH_DAYS.0),
        u64::from(EPOCH_DAYS.1),
    );
    if audit.siem_names && audit.siem_pseudonym_key.is_some() {
        out.push(Violation::new(
            Code::CoreBounds,
            "core.audit.siem_names = true avec siem_pseudonym_key : les collecteurs reçoivent \
             les noms en clair ou leurs pseudonymes, pas les deux ; retirez l'un des réglages.",
        ));
    }
    if let Some(ts) = &audit.timestamping {
        if ts.target().is_none() {
            out.push(Violation::new(
                Code::CoreBounds,
                format!(
                    "core.audit.timestamping.url = « {} » : URL http://hôte[:port]/chemin \
                     attendue (RFC 3161 sur HTTP ; le jeton est signé).",
                    ts.url
                ),
            ));
        }
        path_rule(out, "core.audit.timestamping.ca", &ts.ca);
        bounds(
            out,
            "core.audit.timestamping.interval_secs",
            u64::from(ts.interval_secs),
            60,
            86_400,
        );
        bounds(
            out,
            "core.audit.timestamping.timeout_secs",
            u64::from(ts.timeout_secs),
            1,
            60,
        );
    }
}

fn login_violation(out: &mut Vec<Violation>, message: String) {
    out.push(Violation::new(Code::CoreLogin, message));
}

fn login_bounds(out: &mut Vec<Violation>, field: &str, value: u32, min: u32, max: u32) {
    if !(min..=max).contains(&value) {
        login_violation(
            out,
            format!("{field} = {value} : attendu de {min} à {max}."),
        );
    }
}

/// Bounds of `[core.retention]` (`CFG-V012`): each period, and the audit
/// chain kept at least as long as what it proves.
fn retention_bounds(retention: Option<&CoreRetentionConfig>, out: &mut Vec<Violation>) {
    let Some(retention) = retention else {
        return;
    };
    for (field, value, (min, max)) in [
        (
            "core.retention.recordings_days",
            retention.recordings_days,
            RECORDINGS_DAYS,
        ),
        (
            "core.retention.audit_days",
            retention.audit_days,
            AUDIT_DAYS,
        ),
        (
            "core.retention.sessions_days",
            retention.sessions_days,
            SESSIONS_DAYS,
        ),
        (
            "core.retention.accounts_days",
            retention.accounts_days,
            ACCOUNTS_DAYS,
        ),
    ] {
        bounds(out, field, u64::from(value), u64::from(min), u64::from(max));
    }
    let longest = retention.recordings_days.max(retention.sessions_days);
    if retention.audit_days < longest {
        out.push(Violation::new(
            Code::CoreBounds,
            format!(
                "core.retention.audit_days = {} : au moins recordings_days et sessions_days \
                 ({longest}) ; la chaîne d'audit prouve les sessions et scelle les \
                 enregistrements.",
                retention.audit_days
            ),
        ));
    }
}

/// Rules of `[core.login]` (`CFG-V017`).
fn login_rules(core: &CoreConfig, login: &CoreLoginConfig, out: &mut Vec<Violation>) {
    if core.ssh.is_none() {
        login_violation(
            out,
            "[core.login] exige [core.ssh] : l'autorité des certificats utilisateur signe le \
             certificat de la session."
                .into(),
        );
    }
    if login.listen == core.tunnel_listen || login.listen == core.enrollment_listen() {
        login_violation(
            out,
            "core.login.listen doit différer de core.tunnel_listen et de \
             core.enrollment_listen."
                .into(),
        );
    }
    login_bounds(
        out,
        "core.login.session_max_hours",
        login.session_max_hours,
        1,
        8,
    );
    login_bounds(out, "core.login.max_failures", login.max_failures, 3, 20);
    login_bounds(
        out,
        "core.login.lockout_minutes",
        login.lockout_minutes,
        1,
        1440,
    );
    login_bounds(
        out,
        "core.login.attempts_per_minute",
        login.attempts_per_minute,
        1,
        600,
    );
    login_bounds(
        out,
        "core.login.max_connections",
        login.max_connections,
        1,
        1024,
    );
    let issuer = &login.totp_issuer;
    if issuer.is_empty()
        || issuer.len() > 64
        || issuer.contains(':')
        || issuer.chars().any(char::is_control)
    {
        login_violation(
            out,
            format!(
                "core.login.totp_issuer = « {} » : de 1 à 64 octets, sans « : » ni caractère de contrôle.",
                issuer.escape_debug()
            ),
        );
    }
    if login.ssh_hosts.is_empty() || login.ssh_hosts.len() > 16 {
        login_violation(
            out,
            "core.login.ssh_hosts : de 1 à 16 noms attendus.".into(),
        );
    }
    for host in &login.ssh_hosts {
        if !crate::api::login::is_host_pattern(host) {
            login_violation(
                out,
                format!(
                    "core.login.ssh_hosts : « {} » n'est pas un nom d'hôte ou un motif valide \
                     (lettres, chiffres, « . », « - », « * », « ? »).",
                    host.escape_debug()
                ),
            );
        }
    }
    if login.ssh_port == 0 {
        login_violation(out, "core.login.ssh_port = 0 : port attendu.".into());
    }
}

fn web_violation(out: &mut Vec<Violation>, message: String) {
    out.push(Violation::new(Code::CoreWeb, message));
}

/// Rules of `[core.web]` (`CFG-V019`).
fn web_rules(core: &CoreConfig, web: &CoreWebConfig, out: &mut Vec<Violation>) {
    match &core.login {
        None => web_violation(
            out,
            "[core.web] exige [core.login] : la connexion au portail utilise les mêmes \
             identifiants, le même verrouillage et la même clé des secrets TOTP."
                .into(),
        ),
        Some(login) if login.listen == web.listen => web_violation(
            out,
            "core.web.listen doit différer de core.login.listen.".into(),
        ),
        Some(_) => {}
    }
    if web.listen == core.tunnel_listen || web.listen == core.enrollment_listen() {
        web_violation(
            out,
            "core.web.listen doit différer de core.tunnel_listen et de \
             core.enrollment_listen."
                .into(),
        );
    }
    if !is_web_origin(&web.origin) {
        web_violation(
            out,
            format!(
                "core.web.origin = « {} » : origine exacte attendue, https://<hôte> ou \
                 https://<hôte>:<port>, en minuscules, sans chemin ni barre finale.",
                web.origin.escape_debug()
            ),
        );
    }
    if let Some(domain) = &web.apps_domain
        && !is_apps_domain(domain, &web.origin)
    {
        web_violation(
            out,
            format!(
                "core.web.apps_domain = « {} » : nom DNS en minuscules d'au moins deux \
                 étiquettes, ni l'hôte de core.web.origin, ni l'un de ses parents ou enfants \
                 (ADR-0030).",
                domain.escape_debug()
            ),
        );
    }
    for (field, value, min, max) in [
        ("core.web.session_max_hours", web.session_max_hours, 1, 8),
        ("core.web.idle_minutes", web.idle_minutes, 5, 60),
        ("core.web.max_connections", web.max_connections, 1, 4096),
        (
            "core.web.connections_per_source",
            web.connections_per_source,
            1,
            256,
        ),
    ] {
        if !(min..=max).contains(&value) {
            web_violation(
                out,
                format!("{field} = {value} : attendu de {min} à {max}."),
            );
        }
    }
}

/// The private keys of the core: their sources (`CFG-V008`, `CFG-V014`), one use each
/// (`CFG-V016`), and the SSH section bounds (`CFG-V012`).
fn key_rules(core: &CoreConfig, out: &mut Vec<Violation>) {
    for (field, key) in core.keys() {
        match key {
            KeySource::File(path) => path_rule(out, field, path),
            KeySource::Credential(name) if !is_credential_name(name) => {
                out.push(Violation::new(
                    Code::CoreKeySource,
                    format!(
                        "{field} = {{ credential = « {name} » }} : nom de credential systemd \
                         sans séparateur attendu."
                    ),
                ));
            }
            KeySource::Credential(_) => {}
        }
    }
    // One key, one use: the same source named twice (CFG-V016).
    let keys = core.keys();
    for (i, (field, key)) in keys.iter().enumerate() {
        if let Some((other, _)) = keys[..i].iter().find(|(_, k)| k == key) {
            out.push(Violation::new(
                Code::CoreKeyReused,
                format!("{field} : même source que {other} ; chaque clé du core a un seul usage."),
            ));
        }
    }
    if let Some(ssh) = &core.ssh {
        path_rule(out, "core.ssh.transcripts_dir", &ssh.transcripts_dir);
        bounds(
            out,
            "core.ssh.host_certificate_days",
            u64::from(ssh.host_certificate_days),
            1,
            90,
        );
    }
}

/// Consistency rules of the core section (`CFG-V008`, `CFG-V012` to
/// `CFG-V014`, `CFG-V016`).
/// Rules of `[core.rdp_native]` (ADR-0028).
fn rdp_native_rules(rdp: &CoreRdpNativeConfig, out: &mut Vec<Violation>) {
    path_rule(
        out,
        "core.rdp_native.listener_certificate",
        &rdp.listener_certificate,
    );
    if !(1..=90).contains(&rdp.listener_certificate_days) {
        out.push(Violation::new(
            Code::CoreBounds,
            format!(
                "core.rdp_native.listener_certificate_days = {} : attendu de 1 à 90.",
                rdp.listener_certificate_days
            ),
        ));
    }
}

/// Rules of `[core.rdp_files]` (ADR-0028): the life of the grant, and the
/// publisher with `sign`.
fn rdp_files_rules(files: &CoreRdpFilesConfig, out: &mut Vec<Violation>) {
    bounds(
        out,
        "core.rdp_files.ttl_secs",
        u64::from(files.ttl_secs),
        30,
        300,
    );
    if files.direct_port == 0 {
        out.push(Violation::new(
            Code::CoreBounds,
            "core.rdp_files.direct_port = 0 : port de la porte directe attendu.",
        ));
    }
    if files.gateway_port == 0 {
        out.push(Violation::new(
            Code::CoreBounds,
            "core.rdp_files.gateway_port = 0 : port de la RD Gateway attendu.",
        ));
    }
    match (&files.publisher_certificate, &files.publisher_private_key) {
        (Some(certificate), Some(_)) => {
            path_rule(out, "core.rdp_files.publisher_certificate", certificate);
        }
        (None, None) if !files.sign => {}
        _ => out.push(Violation::new(
            Code::CoreBounds,
            "core.rdp_files : publisher_certificate et publisher_private_key vont ensemble, \
             et sont requis avec sign = true.",
        )),
    }
}

/// The certificate paths of the core and `[core.rdp_native]`.
fn certificate_rules(core: &CoreConfig, out: &mut Vec<Violation>) {
    path_rule(out, "core.tls_root_ca", &core.tls_root_ca);
    path_rule(out, "core.tls_certificate", &core.tls_certificate);
    path_rule(out, "core.issuing_certificate", &core.issuing_certificate);
    if let Some(rdp) = &core.rdp_native {
        rdp_native_rules(rdp, out);
    }
    if let Some(files) = &core.rdp_files {
        rdp_files_rules(files, out);
    }
}

pub(crate) fn consistency(core: &CoreConfig, out: &mut Vec<Violation>) {
    certificate_rules(core, out);
    key_rules(core, out);
    if core.enrollment_listen() == core.tunnel_listen {
        out.push(Violation::new(
            Code::CoreBounds,
            "core.enrollment_listen doit différer de core.tunnel_listen.",
        ));
    }
    bounds(
        out,
        "core.agent_certificate_days",
        u64::from(core.agent_certificate_days),
        1,
        90,
    );
    if let Some(n) = core.worker_threads {
        bounds(
            out,
            "core.worker_threads",
            u64::try_from(n).unwrap_or(u64::MAX),
            1,
            64,
        );
    }
    audit_bounds(&core.audit, out);
    retention_bounds(core.retention.as_ref(), out);
    approval_bounds(core, out);
    if let Some(login) = &core.login {
        login_rules(core, login, out);
    }
    if let Some(web) = &core.web {
        web_rules(core, web, out);
    }
    if let Some(identity) = &core.identity {
        super::identity::rules(identity, core.web.is_some(), out);
    }
    super::scim::consistency(core, out);
    super::rights_review::consistency(core, out);
    let db = &core.database;
    path_rule(out, "core.database.socket_dir", &db.socket_dir);
    for (field, value) in [
        ("core.database.name", &db.name),
        ("core.database.user", &db.user),
        ("core.database.migration_user", &db.migration_user),
    ] {
        if !is_identifier(value) {
            out.push(Violation::new(
                Code::DatabaseIdentifier,
                format!(
                    "{field} = « {value} » : minuscules, chiffres et « _ » attendus \
                     (63 octets au plus, sans chiffre en tête)."
                ),
            ));
        }
    }
    // The group roles of the schema (ADR-0011): never a login role.
    for (field, value) in [
        ("core.database.user", &db.user),
        ("core.database.migration_user", &db.migration_user),
    ] {
        if GROUP_ROLES.contains(&value.as_str()) {
            out.push(Violation::new(
                Code::DatabaseIdentifier,
                format!(
                    "{field} = « {value} » : rôle de groupe réservé au schéma, pas un compte de \
                     connexion."
                ),
            ));
        }
    }
    bounds(
        out,
        "core.database.max_connections",
        u64::from(db.max_connections),
        1,
        64,
    );
    bounds(
        out,
        "core.database.connect_timeout_secs",
        db.connect_timeout_secs,
        1,
        60,
    );
    if db.port == 0 {
        out.push(Violation::new(
            Code::CoreBounds,
            "core.database.port = 0 : port attendu.",
        ));
    }
    if let Some(tcp) = &db.tcp {
        if tcp.host.is_empty() {
            out.push(Violation::new(
                Code::DatabaseIdentifier,
                "core.database.tcp.host est vide.",
            ));
        }
        if let Some(file) = &tcp.password_file {
            path_rule(out, "core.database.tcp.password_file", file);
        }
    }
}

/// Production refusals of the core section that do not need the file
/// system: `CFG-P014`, `CFG-P018`, `CFG-P019`, `CFG-P026`, and `CFG-P012`
/// once the waiver has ended (`now`, Unix seconds).
pub(crate) fn weakenings(core: &CoreConfig, now: u64, out: &mut Vec<Violation>) {
    if core.admin.allow_role_cumulation && core.admin.justification().is_none() {
        out.push(Violation::new(
            Code::RoleCumulation,
            format!(
                "core.admin.allow_role_cumulation = true sans \
                 core.admin.role_cumulation_justification d'au moins \
                 {MIN_ROLE_CUMULATION_JUSTIFICATION} caractères : un même compte pourrait \
                 cumuler le rôle d'audit et un rôle qui élargit les accès (ADR-0022)."
            ),
        ));
    }
    for source in core.identity.iter().flat_map(|i| &i.saml) {
        if source.allow_idp_initiated && source.justification().is_none() {
            out.push(Violation::new(
                Code::IdpInitiated,
                format!(
                    "core.identity.saml « {} » : allow_idp_initiated = true sans \
                     idp_initiated_justification d'au moins {MIN_IDP_INITIATED_JUSTIFICATION} \
                     caractères : une réponse qui ne répond à aucune demande du core serait \
                     acceptée (pas de lien avec le navigateur, rejeu d'une assertion volée \
                     jusqu'à son échéance).",
                    source.name
                ),
            ));
        }
    }
    if core.database.tcp.is_some() {
        out.push(Violation::new(
            Code::DatabaseOverTcp,
            "core.database.tcp : en production, le core joint PostgreSQL par le socket Unix \
             local avec l'authentification peer uniquement (ni réseau, ni mot de passe).",
        ));
    }
    if now >= KEY_FILE_WAIVER_END {
        key_files(core, out);
    }
    if core.retention.is_none() {
        let d = CoreRetentionConfig::DEVELOPMENT;
        out.push(Violation::new(
            Code::RetentionUnset,
            format!(
                "[core.retention] absente : aucune durée de conservation choisie pour les \
                 enregistrements, les sessions, les comptes désactivés et la chaîne d'audit \
                 (ADR-0033) ; en développement, valeurs courtes : recordings_days = {}, \
                 sessions_days = {}, accounts_days = {}, audit_days = {}. Valeurs suggérées : \
                 180 jours pour les enregistrements, 365 pour le reste.",
                d.recordings_days, d.sessions_days, d.accounts_days, d.audit_days
            ),
        ));
    }
    if let Some(ssh) = &core.ssh
        && ssh.recording_key.is_none()
    {
        out.push(Violation::new(
            Code::RecordingsInClear,
            "core.ssh.recording_key absente : les transcripts et enregistrements sont écrits en \
             clair sur le disque du core, lisibles par toute copie du fichier, et la purge ne \
             peut pas les effacer de façon cryptographique (ADR-0035).",
        ));
    }
    if core.rdp_files.as_ref().is_some_and(|f| !f.sign) {
        out.push(Violation::new(
            Code::RdpFilesUnsigned,
            "core.rdp_files.sign = false : les fichiers .rdp du portail ne sont pas signés ; \
             le poste ne peut pas distinguer un fichier piégé d'un fichier du bastion \
             (ADR-0028).",
        ));
    }
    if core.audit.worm == WormSetting::Disabled {
        out.push(Violation::new(
            Code::WormDisabled,
            "core.audit.worm = « disabled » : les transcripts et enregistrements scellés ne sont \
             plus en ajout seul puis immuables ; le compte du service ou une erreur peut les \
             tronquer, les réécrire ou les supprimer (la chaîne d'audit le révèle, sans l'empêcher).",
        ));
    }
    if let Some(web) = &core.web {
        if !web.bind_source {
            out.push(Violation::new(
                Code::WebSourceNotBound,
                "core.web.bind_source = false : une session du portail n'est plus liée à la \
                 source qui l'a ouverte ; un cookie volé servirait depuis un autre poste.",
            ));
        }
        if web.tls_classic_fallback {
            out.push(Violation::new(
                Code::WebTlsClassic,
                "core.web.tls_classic_fallback = true : un navigateur sans groupe hybride \
                 négocie un échange de clés classique (secp256r1), sans protection \
                 post-quantique (ADR-0009).",
            ));
        }
    }
}

/// Weakenings tolerated in production and logged at every start:
/// `CFG-P012` until 2027-04-30, `CFG-P015` (TOTP HMAC-SHA-1) and
/// `CFG-P021` (TLS 1.2 towards a directory), accepted deviations of
/// ADR-0009, without end, `CFG-P027` (SHA-1 Kerberos types of a realm),
/// and `CFG-P023` (cumulation of administration roles) with its
/// justification (ADR-0022).
pub(crate) fn tolerated(core: &CoreConfig, now: u64, out: &mut Vec<Violation>) {
    if core.admin.allow_role_cumulation
        && let Some(justification) = core.admin.justification()
    {
        out.push(Violation::new(
            Code::RoleCumulation,
            format!(
                "core.admin.allow_role_cumulation = true : un même compte peut cumuler le rôle \
                 d'audit et un rôle qui élargit les accès (ADR-0022) ; justification : « {} »",
                justification.chars().take(200).collect::<String>()
            ),
        ));
    }
    if now < KEY_FILE_WAIVER_END {
        key_files(core, out);
    }
    if core
        .login
        .as_ref()
        .is_some_and(|l| l.totp_algorithm == TotpAlgorithmSetting::Sha1)
    {
        out.push(Violation::new(
            Code::TotpSha1,
            "core.login.totp_algorithm = « sha1 » : les nouveaux enrôlements TOTP utilisent \
             HMAC-SHA-1, écart accepté (ADR-0009) pour les applications d'authentification ; \
             « sha256 » le supprime.",
        ));
    }
    if core
        .rdp_files
        .as_ref()
        .is_some_and(|f| f.sign && f.signature == RdpFileSignatureSetting::Rsa)
    {
        out.push(Violation::new(
            Code::RdpFilesRsa,
            "core.rdp_files.signature = « rsa » : les fichiers .rdp sont signés en RSA PKCS#1 \
             v1.5 / SHA-256 (3072 à 4096 bits), repli accepté (ADR-0009, ADR-0028) pour un \
             client qui refuse ECDSA ; « ecdsa » le supprime.",
        ));
    }
    provider_waivers(core, out);
    for realm in core.identity.iter().flat_map(|i| &i.kerberos) {
        if !realm.require_sha2 {
            out.push(Violation::new(
                Code::KerberosSha1,
                format!(
                    "core.identity.kerberos « {} » ({}) : tickets aes256-cts-hmac-sha1-96 et \
                     aes128-cts-hmac-sha1-96 admis (Active Directory, HMAC-SHA-1), écart \
                     accepté (ADR-0009) ; chaque connexion en porte le type dans l'audit ; \
                     require_sha2 = true le supprime. RC4 et DES restent refusés.",
                    realm.realm, realm.service_principal
                ),
            ));
        }
    }
    for source in core.identity.iter().flat_map(|i| &i.ldap) {
        if source.tls_min_version == super::identity::DirectoryTlsVersion::Tls12 {
            out.push(Violation::new(
                Code::DirectoryTls12,
                format!(
                    "core.identity.ldap « {} » : tls_min_version = « 1.2 » : TLS 1.2 admis vers \
                     les annuaires de cette source (ECDHE, AES-256-GCM, extended master \
                     secret), écart accepté (ADR-0009) ; chaque connexion en TLS 1.2 est \
                     journalisée.",
                    source.name
                ),
            ));
        }
    }
}

/// The tolerated weakenings of the identity providers: TLS 1.2 towards
/// their endpoints (`CFG-P021`), RSA assertions of the providers and of the
/// WebAuthn authenticators (`CFG-P025`) and the justified flow initiated by
/// a SAML provider (`CFG-P026`).
fn provider_waivers(core: &CoreConfig, out: &mut Vec<Violation>) {
    if core.web.as_ref().is_some_and(|w| w.webauthn_rs256) {
        out.push(Violation::new(
            Code::IdentityRsaAssertions,
            "core.web.webauthn_rs256 = true : authentificateurs WebAuthn RS256 admis à côté \
             d'ES256, écart accepté (ADR-0009, « Assertions des fournisseurs d'identité et des \
             authentificateurs ») ; chaque authentificateur RSA enregistré est journalisé."
                .to_owned(),
        ));
    }
    for source in core.identity.iter().flat_map(|i| &i.saml) {
        if !source.algorithms.iter().all(|a| a == "ES256") {
            out.push(Violation::new(
                Code::IdentityRsaAssertions,
                format!(
                    "core.identity.saml « {} » : algorithms admet RS256 : signatures XML en RSA \
                     vérifiées pour ce fournisseur seul, écart accepté (ADR-0009, « Assertions \
                     des fournisseurs d'identité ») ; chaque connexion signée en RSA est \
                     journalisée.",
                    source.name
                ),
            ));
        }
        if source.allow_idp_initiated
            && let Some(justification) = source.justification()
        {
            out.push(Violation::new(
                Code::IdpInitiated,
                format!(
                    "core.identity.saml « {} » : allow_idp_initiated = true : réponses non \
                     sollicitées acceptées, chaque assertion une seule fois ; justification : \
                     « {} »",
                    source.name,
                    justification.chars().take(200).collect::<String>()
                ),
            ));
        }
    }
    for source in core.identity.iter().flat_map(|i| &i.oidc) {
        if source.tls_min_version == super::identity::DirectoryTlsVersion::Tls12 {
            out.push(Violation::new(
                Code::DirectoryTls12,
                format!(
                    "core.identity.oidc « {} » : tls_min_version = « 1.2 » : TLS 1.2 admis vers \
                     les points d'accès de ce fournisseur (ECDHE, AES-256-GCM, extended master \
                     secret), écart accepté (ADR-0009).",
                    source.name
                ),
            ));
        }
        let rsa: Vec<&str> = source
            .algorithms
            .iter()
            .map(String::as_str)
            .filter(|a| *a != "ES256")
            .collect();
        if !rsa.is_empty() {
            out.push(Violation::new(
                Code::IdentityRsaAssertions,
                format!(
                    "core.identity.oidc « {} » : algorithms admet {} : jetons signés en RSA \
                     vérifiés pour ce fournisseur seul, écart accepté (ADR-0009, « Assertions des \
                     fournisseurs d'identité ») ; chaque connexion signée en RSA est journalisée.",
                    source.name,
                    rsa.join(", ")
                ),
            ));
        }
    }
}

fn key_files(core: &CoreConfig, out: &mut Vec<Violation>) {
    for (field, key) in core.keys() {
        if let KeySource::File(path) = key {
            out.push(Violation::new(
                Code::CoreKeyInFile,
                format!(
                    "{field} = {{ file = « {} » }} : clé en clair dans un fichier au lieu d'un \
                     credential systemd chiffré ; dérogation jusqu'au {KEY_FILE_WAIVER_LAST_DAY} \
                     inclus, refusée ensuite.",
                    path.display()
                ),
            ));
        }
    }
}

/// Paths of the key files, for the permission rule (`CFG-P011`).
pub(crate) fn key_paths(core: &CoreConfig) -> impl Iterator<Item = (&'static str, &Path)> {
    core.keys()
        .into_iter()
        .filter_map(|(field, key)| match key {
            KeySource::File(path) => Some((field, path.as_path())),
            KeySource::Credential(_) => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers() {
        for ok in ["ostena", "ostena_core", "o2", "_x"] {
            assert!(is_identifier(ok), "{ok}");
        }
        let long = "a".repeat(64);
        for bad in ["", "Ostena", "2db", "a-b", "a b", "a\"b", long.as_str()] {
            assert!(!is_identifier(bad), "{bad}");
        }
    }

    #[test]
    fn credential_names() {
        assert!(is_credential_name("issuing.key"));
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert!(!is_credential_name(bad), "{bad:?}");
        }
    }
}
