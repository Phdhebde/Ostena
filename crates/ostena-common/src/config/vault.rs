//! `[vault]`: the vault (ADR-0038), a role of its own on a machine of its
//! own. Rules: `CFG-V028` (consistency), `CFG-V013` (database names),
//! `CFG-P014` (database over TCP) and `CFG-P037` (another role in the same
//! configuration).
//!
//! The later sections of the vault (`[vault.unseal]`, `[vault.limits]`,
//! `[vault.rotation]`, `[vault.scope]`, the network listener) are added with
//! the functions that read them: until then they are unknown fields, refused.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::agent::path_rule;
use super::core::{DatabaseTcp, is_identifier};
use super::validation::{Code, Violation};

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
    /// The PostgreSQL database of the vault, never the one of the core.
    pub database: VaultDatabaseConfig,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            control_socket: PathBuf::from("/run/ostena-vault/control.sock"),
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
