//! Configuration: one strict TOML file, safe defaults, two validation levels.
//!
//! - Parsing rejects unknown fields everywhere (`deny_unknown_fields`).
//! - Every default is the safest value; the default mode is production.
//! - [`Config::validate`] checks consistency and applies in every mode.
//! - [`Config::weakenings`] lists options that lower security. In production
//!   they are refused ([`Config::validate_for_production`]); in development
//!   they are only logged ([`LoadedConfig::log_weakenings`]).
//! - [`load`] also checks the file permissions (`CFG-P006`).
//!
//! All violations are reported at once, each with a stable [`Code`]. The file
//! never holds secrets: they are referenced by path and loaded into a
//! [`Secret`](crate::secret::Secret) where they are used. See ADR-0003.

pub mod agent;
pub mod core;
pub mod emergency;
pub mod federation;
pub mod identity;
pub mod metrics;
pub mod notice;
pub mod pair;
mod permissions;
pub mod rights_review;
pub mod scim;
pub mod scope;
mod validation;
pub mod vault;
pub mod webiso;

use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

pub use self::core::{
    APP_ROLE, CoreAdminConfig, CoreApprovalConfig, CoreAuditConfig, CoreConfig, CoreLoginConfig,
    CoreRdpFilesConfig, CoreRetentionConfig, CoreSshConfig, CoreWebConfig, DatabaseConfig,
    DatabaseTcp, GROUP_ROLES, HttpTarget, KeySource, OWNER_ROLE, RdpFileModeSetting,
    RdpFileSignatureSetting, TimestampingConfig, TotpAlgorithmSetting, WormSetting, is_apps_domain,
    is_web_origin,
};
pub use agent::{
    AgentConfig, AgentEntraConfig, AgentIsolatedConfig, AgentLapsConfig, AgentRdGatewayConfig,
    AgentRdpConfig, AgentSessionsConfig, AgentSshConfig, AgentUpstreamGateway, AgentVncConfig,
    AgentVncNativeConfig, AgentWebConfig, InfrastructureEndpoint, RdpKerberosRealm, SecretStorage,
    SessionBounds, SshPaths, TunnelTransport, UpstreamTargetBy,
};
pub use emergency::{CoreEmergencyConfig, EMERGENCY_SECS, TicketWebhookConfig};
pub use federation::CoreFederationConfig;
pub use identity::{
    ASSERTION_ALGORITHMS, ClaimGroupRule, CoreIdentityConfig, DirectoryKind, DirectoryTlsVersion,
    GroupRule, KerberosRealmConfig, LOCAL_SOURCE, LdapSourceConfig, LdapsServer,
    MIN_IDP_INITIATED_JUSTIFICATION, OidcSourceConfig, RadiusSourceConfig, RadsecServer,
    SAML_ALGORITHMS, SamlSourceConfig, parse_https_url,
};
pub use metrics::MetricsConfig;
pub use notice::{CoreNoticeConfig, Notice};
pub use pair::{
    PAIR_ACCOUNT, PairConfig, PairWitness, REPLICATION_ROLE, REPLICATION_SLOT, WitnessConfig,
    shared_keys,
};
pub use permissions::{DefaultPermissions, PermissionChecker};
pub use rights_review::{CoreRightsReviewConfig, PeriodicCampaignConfig};
pub use scim::CoreScimConfig;
pub use validation::{
    Code, GRANT_SIGNATURE_ALGORITHM, KNOWN_SIGNATURE_ALGORITHMS, Violation, Violations,
};
pub use vault::{
    CoreVaultConfig, VAULT_APP_ROLE, VAULT_OWNER_ROLE, VaultConfig, VaultDatabaseConfig,
    VaultLimitsConfig, VaultLinkConfig, VaultPath, VaultRotationConfig,
};
pub use webiso::{WEBISO_ACCOUNT, WebisoConfig};

/// The whole configuration file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Production (default) or development.
    pub mode: Mode,
    /// Native and proxied SSH sessions.
    pub ssh: SshConfig,
    /// RDP sessions.
    pub rdp: RdpConfig,
    /// Session grants.
    pub grant: GrantConfig,
    /// Technical logs.
    pub logging: LoggingConfig,
    /// Audit export.
    pub audit: AuditConfig,
    /// Gateway agent (only on gateway hosts).
    pub agent: Option<AgentConfig>,
    /// The core (only on the core host).
    pub core: Option<CoreConfig>,
    /// The vault (only on its own host).
    pub vault: Option<VaultConfig>,
    /// The relay to the other core node (only on the nodes of a pair).
    pub pair: Option<PairConfig>,
    /// The witness of a pair (only on its own machine).
    pub witness: Option<WitnessConfig>,
    /// The isolated browser (only in its own file, beside an agent).
    pub webiso: Option<WebisoConfig>,
    /// The metrics of the core, the agent or the vault.
    pub metrics: Option<MetricsConfig>,
}

/// Run mode. Production refuses every weakening option.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Weakening options are refused at startup.
    #[default]
    Production,
    /// Weakening options are accepted and logged.
    Development,
}

/// SSH settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SshConfig {
    /// How target host keys are checked.
    pub host_key_verification: HostKeyVerification,
}

/// Target host key verification. There is no way to disable it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostKeyVerification {
    /// The key must already be known.
    #[default]
    Strict,
    /// An unknown key is trusted on first use (`CFG-P001` in production).
    AcceptNew,
}

/// RDP settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RdpConfig {
    /// How target certificates are validated.
    pub certificate_validation: CertificateValidation,
    /// CA bundle used when `certificate_validation = "pki"`.
    pub pki_ca_bundle: Option<PathBuf>,
    /// The gateway injects a stored password into the session.
    pub password_delegation: bool,
    /// Falling back to NTLM is allowed when Kerberos fails.
    pub ntlm_fallback: bool,
    /// What the agent does with the Windows sessions of the target account
    /// (ADR-0026): `logoff` (default), or `keep` (`CFG-P022` in production).
    pub disconnected_sessions: DisconnectedSessions,
    /// Largest clipboard transfer of a session, in bytes of UTF-8 text
    /// (ADR-0019 section 11): 1 to [`RDP_CLIPBOARD_MAX_SIZE`], 64 KiB by
    /// default. The directions come from the functions of the right.
    pub clipboard_max_size: u32,
}

/// Default of `rdp.clipboard_max_size`.
pub const RDP_CLIPBOARD_DEFAULT_SIZE: u32 = 64 * 1024;
/// Highest `rdp.clipboard_max_size`: the text travels in UTF-16 in one
/// static channel message, reassembled up to 1 MiB.
pub const RDP_CLIPBOARD_MAX_SIZE: u32 = 256 * 1024;

impl Default for RdpConfig {
    fn default() -> Self {
        Self {
            certificate_validation: CertificateValidation::default(),
            pki_ca_bundle: None,
            password_delegation: false,
            ntlm_fallback: false,
            disconnected_sessions: DisconnectedSessions::default(),
            clipboard_max_size: RDP_CLIPBOARD_DEFAULT_SIZE,
        }
    }
}

/// The Windows sessions of the target account, before and after an RDP
/// session (ADR-0026).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisconnectedSessions {
    /// The agent logs its session off at the end, and logs off the
    /// disconnected sessions of the account before a new session, or
    /// refuses the session when it cannot.
    #[default]
    Logoff,
    /// Sessions are left disconnected, and a new connection may attach to
    /// one (`CFG-P022` in production).
    Keep,
}

/// Target RDP certificate validation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertificateValidation {
    /// Each target certificate is pinned in the inventory.
    #[default]
    Pinned,
    /// Certificates are validated against `pki_ca_bundle`.
    Pki,
    /// No validation (`CFG-P002` in production).
    #[serde(rename = "none")]
    Disabled,
}

/// Grant settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GrantConfig {
    /// Signature algorithm. Only `ecdsa-p256-sha256` is accepted in production.
    pub signature_algorithm: String,
}

impl Default for GrantConfig {
    fn default() -> Self {
        Self {
            signature_algorithm: GRANT_SIGNATURE_ALGORITHM.to_owned(),
        }
    }
}

/// Technical log settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// Minimum level written.
    pub level: LogLevel,
    /// Destinations, all receiving the same JSON lines.
    pub outputs: Vec<Output>,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::default(),
            outputs: vec![Output::Stdout {}],
        }
    }
}

/// Audit export settings. The sealed local chain does not depend on them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    /// Export destinations (none by default).
    pub outputs: Vec<Output>,
}

/// Log level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[expect(missing_docs, reason = "standard level names")]
pub enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

/// A log or audit destination.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Output {
    /// Standard output (journald under systemd).
    // A struct variant, not a unit one: serde ignores unknown fields on unit
    // variants of internally tagged enums, even with deny_unknown_fields.
    Stdout {},
    /// A local file, opened in append mode.
    File {
        /// File path.
        path: PathBuf,
    },
    /// A syslog collector over the network.
    Syslog {
        /// `host:port`, `ipv4:port` or `[ipv6]:port`.
        address: String,
        /// Transport, TLS by default.
        #[serde(default)]
        transport: Transport,
        /// TLS settings of the collector (RFC 5425): required for an audit
        /// export of the core over TLS.
        #[serde(default)]
        tls: Option<SyslogTls>,
        /// Format of the audit events, OCSF by default (ADR-0012).
        #[serde(default)]
        format: SyslogFormat,
    },
    /// The local syslog Unix socket.
    SyslogUnix {
        /// Socket path, usually `/dev/log`.
        path: PathBuf,
    },
}

/// How the core authenticates a syslog collector over TLS, and is
/// authenticated by it (RFC 5425 section 5; ADR-0012).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogTls {
    /// CA bundle (PEM) of the collector certificate: the only trust.
    pub ca: PathBuf,
    /// Name checked in the collector certificate, the host of `address` by
    /// default.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Certificate chain (PEM) presented by the core, with `private_key`
    /// (mutual authentication).
    #[serde(default)]
    pub certificate: Option<PathBuf>,
    /// Its ECDSA P-256 private key: a systemd credential only.
    #[serde(default)]
    pub private_key: Option<KeySource>,
}

/// Format of the audit events sent to a syslog collector.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SyslogFormat {
    /// OCSF, in JSON.
    #[default]
    Ocsf,
    /// `ArcSight` Common Event Format, version 0.
    Cef,
}

/// Network transport of a syslog destination.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Transport {
    /// RFC 5425, encrypted.
    #[default]
    Tls,
    /// RFC 6587, clear text.
    Tcp,
    /// RFC 5426, clear text.
    Udp,
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tls => "tls",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

/// Errors returned while loading the configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file cannot be read.
    #[error("[{}] impossible de lire le fichier de configuration {} : {source}", Code::Read, path.display())]
    Read {
        /// File path.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The file is not valid TOML or does not match the expected structure.
    #[error("[{}] fichier de configuration invalide : {message}", Code::Parse)]
    Parse {
        /// Parser message, with line and column.
        message: String,
    },
    /// The configuration breaks one or more rules.
    #[error("{0}")]
    Invalid(Violations),
}

impl ConfigError {
    /// Stable codes of every problem carried by this error.
    pub fn codes(&self) -> Vec<Code> {
        match self {
            Self::Read { .. } => vec![Code::Read],
            Self::Parse { .. } => vec![Code::Parse],
            Self::Invalid(v) => v.codes(),
        }
    }
}

impl Config {
    /// Parses a TOML document. Does not validate.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Parse`] on invalid TOML, unknown fields or bad values.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        toml::from_str(text).map_err(|e| ConfigError::Parse {
            message: e.to_string(),
        })
    }

    /// Consistency rules (`CFG-V…`), applied in every mode.
    ///
    /// # Errors
    ///
    /// Every rule broken, at once.
    pub fn validate(&self) -> Result<(), Violations> {
        Violations::into_result(validation::consistency(self))
    }

    /// Options that lower security (`CFG-P…`), refused in production.
    ///
    /// The rules on files (`CFG-P006`, `CFG-P008`, `CFG-P009`, `CFG-P011`)
    /// depend on the file system and are checked by [`load`].
    pub fn weakenings(&self) -> Vec<Violation> {
        self.weakenings_at(unix_now())
    }

    /// [`Config::weakenings`] at `now` (Unix seconds).
    pub fn weakenings_at(&self, now: u64) -> Vec<Violation> {
        validation::weakenings(self, now)
    }

    /// Weakenings tolerated in production, logged at every start:
    /// `CFG-P012` until 2027-04-30, `CFG-P015` (TOTP HMAC-SHA-1) and
    /// `CFG-P021` (TLS 1.2 towards a directory) always.
    pub fn tolerated(&self) -> Vec<Violation> {
        self.tolerated_at(unix_now())
    }

    /// [`Config::tolerated`] at `now` (Unix seconds).
    pub fn tolerated_at(&self, now: u64) -> Vec<Violation> {
        validation::tolerated(self, now)
    }

    /// Consistency rules plus refusal of every weakening option.
    ///
    /// # Errors
    ///
    /// Every rule broken, at once.
    pub fn validate_for_production(&self) -> Result<(), Violations> {
        let mut all = validation::consistency(self);
        all.extend(validation::weakenings(self, unix_now()));
        Violations::into_result(all)
    }
}

/// The wall clock, Unix seconds (0 before 1970).
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A configuration ready for startup.
#[derive(Debug)]
pub struct LoadedConfig {
    /// Validated configuration.
    pub config: Config,
    /// File it was read from.
    pub path: PathBuf,
    /// Weakening options accepted because the mode is development.
    pub weakenings: Vec<Violation>,
    /// Weakenings tolerated in production until a date.
    pub tolerated: Vec<Violation>,
}

impl LoadedConfig {
    /// Logs one `config.weakening` warning per accepted weakening option.
    /// Call it once logging is initialised.
    pub fn log_weakenings(&self) {
        for w in &self.weakenings {
            tracing::warn!(
                event = "config.weakening",
                code = w.code.as_str(),
                "{}",
                w.message
            );
        }
        for w in &self.tolerated {
            tracing::warn!(
                event = "config.waiver",
                code = w.code.as_str(),
                "{}",
                w.message
            );
        }
    }
}

/// Reads, parses and validates the configuration file for startup, with the
/// default permission checks (Unix permissions; refused on Windows).
///
/// In production every weakening option, including `CFG-P006` (file or
/// directory writable by another account), is refused. In development they
/// are returned in [`LoadedConfig::weakenings`].
///
/// # Errors
///
/// [`ConfigError`] with every problem found.
pub fn load(path: &Path) -> Result<LoadedConfig, ConfigError> {
    load_with(path, &DefaultPermissions)
}

/// [`load`] with a platform permission checker (`ostena-platform` on Windows).
///
/// # Errors
///
/// [`ConfigError`] with every problem found.
pub fn load_with(
    path: &Path,
    checker: &dyn PermissionChecker,
) -> Result<LoadedConfig, ConfigError> {
    load_checked(path, checker, ServiceFiles::Checked)
}

/// [`load_with`] for the commands of the core database, `ostena core db
/// init` and `ostena core migrate`, which run under the PostgreSQL
/// superuser and the migration account (ADR-0011) and read none of the
/// files of the service: its keys (`CFG-P011`) and its transcript directory
/// (`CFG-P016`), private to the service account, are not checked; every
/// other rule is, the configuration file (`CFG-P006`) included.
///
/// # Errors
///
/// [`ConfigError`] with every problem found.
pub fn load_for_database(
    path: &Path,
    checker: &dyn PermissionChecker,
) -> Result<LoadedConfig, ConfigError> {
    load_checked(path, checker, ServiceFiles::Ignored)
}

/// [`load_with`] for the relay between two core nodes (`ostena pair run`)
/// and the commands of its PostgreSQL, which run under accounts of their
/// own and read none of the files of the core service: as
/// [`load_for_database`].
///
/// # Errors
///
/// [`ConfigError`] with every problem found.
pub fn load_for_pair(
    path: &Path,
    checker: &dyn PermissionChecker,
) -> Result<LoadedConfig, ConfigError> {
    load_checked(path, checker, ServiceFiles::Ignored)
}

/// Whether the rules on the files of the core service apply.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ServiceFiles {
    Checked,
    Ignored,
}

fn load_checked(
    path: &Path,
    checker: &dyn PermissionChecker,
    service_files: ServiceFiles,
) -> Result<LoadedConfig, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let config = Config::from_toml_str(&text)?;

    let mut weakenings = config.weakenings();
    weakenings.extend(file_rules(&config, path, checker, service_files));
    let mut errors = validation::consistency(&config);
    if config.mode == Mode::Production {
        errors.append(&mut weakenings);
    }
    let tolerated = config.tolerated();
    Violations::into_result(errors).map_err(ConfigError::Invalid)?;

    Ok(LoadedConfig {
        config,
        path: path.to_path_buf(),
        weakenings,
        tolerated,
    })
}

/// Reads, parses and checks the consistency of the configuration for
/// `ostena agent enroll`, which creates the agent key and certificate: the
/// rules on those files (`CFG-P008`) and the other weakening rules do not
/// apply yet; `agent install` and the service startup check them.
///
/// # Errors
///
/// [`ConfigError`] with every consistency problem found.
pub fn load_for_enrollment(path: &Path) -> Result<Config, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let config = Config::from_toml_str(&text)?;
    Violations::into_result(validation::consistency(&config)).map_err(ConfigError::Invalid)?;
    Ok(config)
}

/// `CFG-P008` for the secrets of the resource accounts: the directory
/// writable by the service and the administrators only, every `*.cred`
/// file in it private.
fn rdp_secret_rules(dir: &Path, checker: &dyn PermissionChecker, out: &mut Vec<Violation>) {
    if let Err(reason) = checker.not_writable_by_others(dir) {
        out.push(Violation::new(
            Code::PrivateKeyExposed,
            format!("agent.rdp.accounts_dir {} : {reason}", dir.display()),
        ));
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for path in entries.flatten().map(|e| e.path()) {
        if path.extension().is_some_and(|e| e == "cred")
            && let Err(reason) = checker.private(&path)
        {
            out.push(Violation::new(
                Code::PrivateKeyExposed,
                format!("agent.rdp.accounts_dir {} : {reason}", path.display()),
            ));
        }
    }
}

/// Rules that need the file system: `CFG-P006`, for an agent `CFG-P008` and
/// `CFG-P009`, for the core `CFG-P011` and `CFG-P016`.
fn file_rules(
    config: &Config,
    path: &Path,
    checker: &dyn PermissionChecker,
    service_files: ServiceFiles,
) -> Vec<Violation> {
    let mut out = Vec::new();
    if let Err(reason) = checker.not_writable_by_others(path) {
        out.push(Violation::new(
            Code::ConfigFileWritableByOthers,
            format!("{} : {reason}", path.display()),
        ));
    }
    if let Some(agent) = &config.agent {
        if let Err(reason) = checker.private(&agent.tls_private_key) {
            out.push(Violation::new(
                Code::PrivateKeyExposed,
                format!(
                    "agent.tls_private_key {} : {reason}",
                    agent.tls_private_key.display()
                ),
            ));
        }
        // The SSH keys are created by the agent with private rights at its
        // first start (ADR-0010): checked once they exist; before, their
        // directory is, as `private` checks the directory of a key.
        if let Some(paths) = agent.ssh_paths() {
            for (field, key) in [
                ("agent.ssh.host_key", &paths.host_key),
                ("agent.ssh.target_key", &paths.target_key),
            ] {
                let verdict = if key.exists() {
                    checker.private(key)
                } else {
                    let dir = key.parent().filter(|d| !d.as_os_str().is_empty());
                    checker.not_writable_by_others(dir.unwrap_or(key))
                };
                if let Err(reason) = verdict {
                    out.push(Violation::new(
                        Code::PrivateKeyExposed,
                        format!("{field} {} : {reason}", key.display()),
                    ));
                }
            }
        }
        // The secrets of the resource accounts (ADR-0019): their directory
        // and every file in it, as the agent key.
        if let Some(rdp) = &agent.rdp {
            rdp_secret_rules(&rdp.accounts_dir, checker, &mut out);
        }
        // The journal may not exist yet: its directory must.
        let dir = agent
            .replay_journal
            .parent()
            .unwrap_or(&agent.replay_journal);
        if let Err(reason) = checker.not_writable_by_others(dir) {
            out.push(Violation::new(
                Code::ReplayJournalExposed,
                format!(
                    "agent.replay_journal {} : {reason}",
                    agent.replay_journal.display()
                ),
            ));
        }
    }
    if let Some(core) = config
        .core
        .as_ref()
        .filter(|_| service_files == ServiceFiles::Checked)
    {
        for (field, key) in core::key_paths(core) {
            if let Err(reason) = checker.private(key) {
                out.push(Violation::new(
                    Code::CoreKeyExposed,
                    format!("{field} {} : {reason}", key.display()),
                ));
            }
        }
        // The password and keytab files of the identity sources (ADR-0021).
        if let Some(identity) = &core.identity {
            for (field, file) in identity::secret_paths(identity) {
                if let Err(reason) = checker.private(file) {
                    out.push(Violation::new(
                        Code::IdentitySecretExposed,
                        format!("{field} {} : {reason}", file.display()),
                    ));
                }
            }
        }
        // The transcripts (ADR-0016): the directory is private (0700, owner
        // root or service); before the core creates it, its parent must
        // not be writable by others.
        if let Some(ssh) = &core.ssh {
            let dir = &ssh.transcripts_dir;
            let verdict = if dir.exists() {
                checker.private(dir)
            } else {
                checker.not_writable_by_others(dir.parent().unwrap_or(dir))
            };
            if let Err(reason) = verdict {
                out.push(Violation::new(
                    Code::TranscriptsExposed,
                    format!("core.ssh.transcripts_dir {} : {reason}", dir.display()),
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
