//! `[vault]`: the vault (ADR-0038), a role of its own on a machine of its
//! own. Rules: `CFG-V028` (consistency), `CFG-V013` (database names),
//! `CFG-P014` (database over TCP) and `CFG-P037` (another role in the same
//! configuration). `[core.vault]` and `[agent.vault]` name the vault that a
//! core and an agent are paired with.
//!
//! `[vault.rotation]` turns the rotation of the passwords on, and
//! `[vault.scope]` says which targets the vault may join for it.
//!
//! The later section of the vault (`[vault.unseal]`) is added with the
//! function that reads it: until then it is an unknown field, refused.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::agent::path_rule;
use super::core::{DatabaseTcp, is_identifier};
use super::identity::DirectoryTlsVersion;
use super::pair::parse_fingerprint;
use super::scope::{InfrastructureRole, PolicySpec};
use super::validation::{Code, Violation, parse_host_port};

/// Owner of the schema of the vault: taken by `ostena vault migrate` only.
pub const VAULT_OWNER_ROLE: &str = "ostena_vault_owner";
/// Role of the service of the vault: the DML each table needs.
pub const VAULT_APP_ROLE: &str = "ostena_vault_app";

/// The vault section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VaultConfig {
    /// Unix socket of the administration commands, in a directory reserved
    /// to the service account (0700).
    pub control_socket: PathBuf,
    /// Address and port of the network listener, for the core and the
    /// agents: one address of this machine, never all of them. Absent: the
    /// vault has no network face.
    pub listen: Option<SocketAddr>,
    /// Directory of the service account (0700) for the server certificate
    /// of the listener and its key.
    pub state_dir: PathBuf,
    /// The PostgreSQL database of the vault, never the one of the core.
    pub database: VaultDatabaseConfig,
    /// How many secrets may leave: `VLT-E006` beyond.
    pub limits: VaultLimitsConfig,
    /// The rotation of the passwords (ADR-0038, section 12); absent: the
    /// vault joins no target and changes nothing.
    pub rotation: Option<VaultRotationConfig>,
    /// Which targets the vault may join for a rotation. Empty: none.
    pub scope: PolicySpec,
}

/// How the vault changes the passwords it keeps.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VaultRotationConfig {
    /// The authorities that certify the domain controllers, PEM; needed to
    /// rotate accounts of Active Directory.
    pub directory_ca: Option<PathBuf>,
    /// Lowest TLS version towards them: `"1.3"` or `"1.2"` (`CFG-P021`, as
    /// for a directory of the core).
    pub directory_tls_min_version: DirectoryTlsVersion,
    /// How long a former password is kept, in days, 1 to 3650.
    pub keep_days: u32,
    /// Wait after a first failure, 1 to 3600 s; longer after each other.
    pub retry_secs: u32,
    /// Longest time of one operation on a target, 2 to 60 s.
    pub timeout_secs: u32,
}

impl Default for VaultRotationConfig {
    fn default() -> Self {
        Self {
            directory_ca: None,
            directory_tls_min_version: DirectoryTlsVersion::default(),
            keep_days: 30,
            retry_secs: 60,
            timeout_secs: 10,
        }
    }
}

/// Releases of secrets over the last minute and the last hour: what a
/// compromised gateway, or a compromised core, can take before someone
/// looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VaultLimitsConfig {
    /// For one agent, over a minute.
    pub agent_per_minute: u32,
    /// For one agent, over an hour.
    pub agent_per_hour: u32,
    /// For all of them, over a minute.
    pub total_per_minute: u32,
    /// For all of them, over an hour.
    pub total_per_hour: u32,
    /// Passwords shown to people, over an hour (ADR-0038, section 13).
    pub shown_per_hour: u32,
}

impl Default for VaultLimitsConfig {
    fn default() -> Self {
        Self {
            agent_per_minute: 60,
            agent_per_hour: 600,
            total_per_minute: 300,
            total_per_hour: 3000,
            shown_per_hour: 20,
        }
    }
}

/// Highest value of a limit.
const MAX_RELEASES: u32 = 100_000;

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            control_socket: PathBuf::from("/run/ostena-vault/control.sock"),
            listen: None,
            state_dir: PathBuf::from("/var/lib/ostena-vault"),
            database: VaultDatabaseConfig::default(),
            limits: VaultLimitsConfig::default(),
            rotation: None,
            scope: PolicySpec::default(),
        }
    }
}

/// PostgreSQL settings of the vault: as those of the core (ADR-0011), with
/// names of its own.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VaultDatabaseConfig {
    /// Directory of the Unix socket.
    pub socket_dir: PathBuf,
    /// Server port (it names the socket file, `.s.PGSQL.<port>`).
    pub port: u16,
    /// Database name.
    pub name: String,
    /// Login role of the service; with `peer`, the service account.
    pub user: String,
    /// Login role of `ostena vault migrate`; with `peer`, the
    /// administration account.
    pub migration_user: String,
    /// Connection pool size, 2 to 32.
    pub max_connections: u32,
    /// Connection timeout, 1 to 60 s.
    pub connect_timeout_secs: u64,
    /// TCP instead of the socket: development only (`CFG-P014`).
    pub tcp: Option<DatabaseTcp>,
}

impl Default for VaultDatabaseConfig {
    fn default() -> Self {
        Self {
            socket_dir: PathBuf::from("/var/run/postgresql"),
            port: 5432,
            name: "ostena_vault".into(),
            user: "ostena_vault".into(),
            migration_user: "ostena_vault_admin".into(),
            max_connections: 4,
            connect_timeout_secs: 5,
            tcp: None,
        }
    }
}

/// How an agent reaches its vault (ADR-0038, section 6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultPath {
    /// It connects to the vault.
    #[default]
    Direct,
    /// The core carries its requests: an isolated zone, whose agents
    /// connect to the core only.
    Core,
}

/// The vault a core or an agent is paired with.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultLinkConfig {
    /// Address of its listener, `host:port`; none with `via = "core"`.
    #[serde(default)]
    pub address: String,
    /// The path to it; an agent only.
    #[serde(default)]
    pub via: VaultPath,
    /// SHA-256 of its authority, 64 hexadecimal digits (`ostena vault
    /// status`): nothing else tells the vault from an impostor.
    pub authority_fingerprint: String,
}

impl VaultLinkConfig {
    /// The pinned SHA-256; `None` for a value that `CFG-V028` refuses.
    pub fn authority(&self) -> Option<[u8; 32]> {
        parse_fingerprint(&self.authority_fingerprint)
    }
}

/// `[core.vault]`: the vault of the core.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreVaultConfig {
    /// Address of its listener, `host:port`.
    pub address: String,
    /// SHA-256 of its authority, as [`VaultLinkConfig`].
    pub authority_fingerprint: String,
    /// Directory of the service account (0700) for the certificate and the
    /// key of the core at the vault: rewritten by each renewal, so not a
    /// systemd credential.
    #[serde(default = "default_core_state_dir")]
    pub state_dir: PathBuf,
    /// Let people ask, in the portal, to see a password (ADR-0038, section
    /// 13). The vault must allow it too, sheet by sheet.
    #[serde(default)]
    pub checkout: bool,
}

fn default_core_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/ostena-core/vault")
}

impl CoreVaultConfig {
    /// Where the vault is and how it is known.
    pub fn link(&self) -> VaultLinkConfig {
        VaultLinkConfig {
            address: self.address.clone(),
            via: VaultPath::Direct,
            authority_fingerprint: self.authority_fingerprint.clone(),
        }
    }
}

/// Rules common to `[core.vault]` and `[agent.vault]`.
pub(crate) fn link_consistency(section: &str, link: &VaultLinkConfig, out: &mut Vec<Violation>) {
    if link.via == VaultPath::Core {
        if !link.address.is_empty() {
            out.push(Violation::new(
                Code::Vault,
                format!(
                    "{section}.address avec via = \"core\" : l'agent ne se connecte pas au coffre, \
                     retirez l'adresse."
                ),
            ));
        }
    } else if parse_host_port(&link.address).is_none() {
        out.push(Violation::new(
            Code::Vault,
            format!(
                "{section}.address = « {} » : hôte:port attendu.",
                link.address.escape_debug()
            ),
        ));
    }
    if link.authority().is_none() {
        out.push(Violation::new(
            Code::Vault,
            format!(
                "{section}.authority_fingerprint : empreinte SHA-256 de 64 chiffres hexadécimaux \
                 attendue (ostena vault status, sur le coffre)."
            ),
        ));
    }
}

/// Consistency rules of `[core.vault]`.
pub(crate) fn core_consistency(vault: &CoreVaultConfig, out: &mut Vec<Violation>) {
    link_consistency("core.vault", &vault.link(), out);
    path_rule(out, "core.vault.state_dir", &vault.state_dir);
}

/// Each limit within bounds, an hour not below a minute, all agents not
/// below one.
fn limits_consistency(limits: &VaultLimitsConfig, out: &mut Vec<Violation>) {
    for (field, value) in [
        ("agent_per_minute", limits.agent_per_minute),
        ("agent_per_hour", limits.agent_per_hour),
        ("total_per_minute", limits.total_per_minute),
        ("total_per_hour", limits.total_per_hour),
        ("shown_per_hour", limits.shown_per_hour),
    ] {
        if !(1..=MAX_RELEASES).contains(&value) {
            out.push(Violation::new(
                Code::Vault,
                format!("vault.limits.{field} = {value} : attendu de 1 à {MAX_RELEASES}."),
            ));
        }
    }
    if limits.agent_per_minute > limits.agent_per_hour
        || limits.total_per_minute > limits.total_per_hour
        || limits.agent_per_minute > limits.total_per_minute
        || limits.agent_per_hour > limits.total_per_hour
    {
        out.push(Violation::new(
            Code::Vault,
            "vault.limits : un plafond par heure ne peut être inférieur à celui par minute, ni \
             celui de tous les agents à celui d'un seul.",
        ));
    }
}

/// Bounds of the rotation; the addresses of the bastion must be declared,
/// so that the vault never joins them.
fn rotation_consistency(vault: &VaultConfig, out: &mut Vec<Violation>) {
    let Some(rotation) = &vault.rotation else {
        if vault.scope != PolicySpec::default() {
            out.push(Violation::new(
                Code::Vault,
                "[vault.scope] sans [vault.rotation] : le coffre ne joint de cible que pour une \
                 rotation.",
            ));
        }
        return;
    };
    if let Some(ca) = &rotation.directory_ca {
        path_rule(out, "vault.rotation.directory_ca", ca);
    }
    for (field, value, min, max) in [
        ("keep_days", rotation.keep_days, 1, 3650),
        ("retry_secs", rotation.retry_secs, 1, 3600),
        ("timeout_secs", rotation.timeout_secs, 2, 60),
    ] {
        if !(min..=max).contains(&value) {
            out.push(Violation::new(
                Code::Vault,
                format!("vault.rotation.{field} = {value} : attendu de {min} à {max}."),
            ));
        }
    }
    let core = vault
        .scope
        .infrastructure
        .iter()
        .any(|i| i.role == InfrastructureRole::Core && !i.networks.is_empty());
    if !core {
        out.push(Violation::new(
            Code::Vault,
            "[vault.rotation] sans [[vault.scope.infrastructure]] de rôle « core » : déclarez les \
             adresses du bastion, le coffre ne doit jamais les joindre.",
        ));
    }
}

/// `CFG-P021`, accepted deviation (ADR-0009), logged at every start.
pub(crate) fn tolerated(vault: &VaultConfig, out: &mut Vec<Violation>) {
    if vault
        .rotation
        .as_ref()
        .is_some_and(|r| r.directory_tls_min_version == DirectoryTlsVersion::Tls12)
    {
        out.push(Violation::new(
            Code::DirectoryTls12,
            "vault.rotation.directory_tls_min_version = « 1.2 » : TLS 1.2 admis vers les \
             contrôleurs de domaine (ECDHE, AES-256-GCM, extended master secret), écart accepté \
             (ADR-0009).",
        ));
    }
}

/// Consistency rules of `[vault]`.
pub(crate) fn consistency(vault: &VaultConfig, out: &mut Vec<Violation>) {
    path_rule(out, "vault.control_socket", &vault.control_socket);
    if vault
        .control_socket
        .parent()
        .is_none_or(|dir| dir == Path::new("/"))
    {
        out.push(Violation::new(
            Code::Vault,
            "vault.control_socket : un dossier réservé au service est attendu, pas la racine.",
        ));
    }
    path_rule(out, "vault.state_dir", &vault.state_dir);
    if let Some(listen) = vault.listen
        && (listen.ip().is_unspecified() || listen.port() == 0)
    {
        out.push(Violation::new(
            Code::Vault,
            format!(
                "vault.listen = {listen} : une adresse précise de cette machine et un port non nul \
                 sont attendus, jamais toutes les interfaces."
            ),
        ));
    }
    limits_consistency(&vault.limits, out);
    rotation_consistency(vault, out);
    let db = &vault.database;
    path_rule(out, "vault.database.socket_dir", &db.socket_dir);
    for (field, value) in [
        ("vault.database.name", &db.name),
        ("vault.database.user", &db.user),
        ("vault.database.migration_user", &db.migration_user),
    ] {
        if !is_identifier(value) {
            out.push(Violation::new(
                Code::DatabaseIdentifier,
                format!(
                    "{field} = « {value} » : minuscules, chiffres et « _ » attendus \
                     (63 octets au plus, sans chiffre en tête)."
                ),
            ));
        } else if [VAULT_OWNER_ROLE, VAULT_APP_ROLE].contains(&value.as_str()) {
            out.push(Violation::new(
                Code::DatabaseIdentifier,
                format!("{field} = « {value} » : nom d'un rôle de groupe, réservé au schéma."),
            ));
        }
    }
    for (field, value, min, max) in [
        ("max_connections", u64::from(db.max_connections), 2, 32),
        ("connect_timeout_secs", db.connect_timeout_secs, 1, 60),
        ("port", u64::from(db.port), 1, 65_535),
    ] {
        if !(min..=max).contains(&value) {
            out.push(Violation::new(
                Code::Vault,
                format!("vault.database.{field} = {value} : attendu de {min} à {max}."),
            ));
        }
    }
    if let Some(tcp) = &db.tcp {
        if tcp.host.trim().is_empty() {
            out.push(Violation::new(
                Code::DatabaseIdentifier,
                "vault.database.tcp.host est vide.",
            ));
        }
        if let Some(file) = &tcp.password_file {
            path_rule(out, "vault.database.tcp.password_file", file);
        }
    }
}

/// Production refusals of `[vault]`; `other_role`: the same file also
/// describes a core or an agent.
pub(crate) fn weakenings(vault: &VaultConfig, other_role: bool, out: &mut Vec<Violation>) {
    if other_role {
        out.push(Violation::new(
            Code::VaultWithAnotherRole,
            "[vault] avec [core] ou [agent] : le coffre vit sur une machine à part, jamais sur \
             celle du bastion ni d'une passerelle (ADR-0038).",
        ));
    }
    if vault.database.tcp.is_some() {
        out.push(Violation::new(
            Code::DatabaseOverTcp,
            "vault.database.tcp : PostgreSQL joint par TCP, en clair ; seuls le socket Unix \
             local et l'authentification peer sont acceptés en production.",
        ));
    }
}
