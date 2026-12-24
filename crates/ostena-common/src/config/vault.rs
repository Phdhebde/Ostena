//! `[vault]`: the vault (ADR-0038), a role of its own on a machine of its
//! own. Rules: `CFG-V028` (consistency), `CFG-V013` (database names),
//! `CFG-P014` (database over TCP) and `CFG-P037` (another role in the same
//! configuration). `[core.vault]` and `[agent.vault]` name the vault that a
//! core and an agent are paired with.
//!
//! The later sections of the vault (`[vault.unseal]`, `[vault.limits]`,
//! `[vault.rotation]`, `[vault.scope]`) are added with the functions that
//! read them: until then they are unknown fields, refused.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::agent::path_rule;
use super::core::{DatabaseTcp, is_identifier};
use super::pair::parse_fingerprint;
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
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            control_socket: PathBuf::from("/run/ostena-vault/control.sock"),
            listen: None,
            state_dir: PathBuf::from("/var/lib/ostena-vault"),
            database: VaultDatabaseConfig::default(),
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

/// The vault a core or an agent is paired with.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultLinkConfig {
    /// Address of its listener, `host:port`.
    pub address: String,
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
}

fn default_core_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/ostena-core/vault")
}

impl CoreVaultConfig {
    /// Where the vault is and how it is known.
    pub fn link(&self) -> VaultLinkConfig {
        VaultLinkConfig {
            address: self.address.clone(),
            authority_fingerprint: self.authority_fingerprint.clone(),
        }
    }
}

/// Rules common to `[core.vault]` and `[agent.vault]`.
pub(crate) fn link_consistency(section: &str, link: &VaultLinkConfig, out: &mut Vec<Violation>) {
    if parse_host_port(&link.address).is_none() {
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
