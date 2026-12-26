//! The PostgreSQL database of the vault: connection, roles, migrations.
//!
//! The rules are those of the core (ADR-0011), with names of its own:
//! production reaches the server through the local Unix socket with `peer`
//! only; [`OWNER_ROLE`] owns the schema and only `ostena vault migrate`
//! takes it; the service takes [`APP_ROLE`], which holds the DML that the
//! migrations grant table by table. A login role is a member of its group
//! role without inheriting it: each connection starts with `SET ROLE`.

use std::time::Duration;

use ostena_common::config::{Mode, VaultDatabaseConfig};
pub use ostena_common::config::{VAULT_APP_ROLE as APP_ROLE, VAULT_OWNER_ROLE as OWNER_ROLE};
use ostena_common::secret::SecretBytes;
use sqlx::migrate::Migrator;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{AssertSqlSafe, PgConnection, PgPool};

use crate::error::VaultError;

/// The connection pool (the CLI does not name sqlx).
pub type Pool = PgPool;

/// Lowest supported server version (`server_version_num`).
const MIN_SERVER_VERSION: i32 = 160_000;

/// Variables that sqlx reads and that no setting can clear afterwards.
const UNCLEARABLE_VARIABLES: [&str; 2] = ["PGPASSWORD", "PGOPTIONS"];

/// Advisory lock taken while the roles are created.
const ROLES_LOCK: i64 = 0x6f73_7476_524f_4c45;
/// Advisory lock held by the running service: one per database.
const SERVICE_LOCK: i64 = 0x6f73_7476_5255_4e31;

/// The migrations of this binary.
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Which login role connects, and which group role its sessions take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// `user`, then [`APP_ROLE`]: the service.
    App,
    /// `migration_user`, then [`OWNER_ROLE`]: `ostena vault migrate`.
    Owner,
    /// `user` as it is: the setup of the roles.
    Login,
}

/// Connection options built from `config` only, whatever the environment.
fn options(config: &VaultDatabaseConfig) -> Result<PgConnectOptions, VaultError> {
    let set: Vec<&str> = UNCLEARABLE_VARIABLES
        .into_iter()
        .filter(|name| std::env::var_os(name).is_some())
        .collect();
    if !set.is_empty() {
        return Err(VaultError::Startup(format!(
            "variable(s) d'environnement {} définie(s) : elles atteindraient le serveur \
             PostgreSQL sans passer par la configuration",
            set.join(", ")
        )));
    }
    let base = PgConnectOptions::new_without_pgpass()
        .port(config.port)
        .username(&config.user)
        .database(&config.name)
        .application_name("ostena-vault")
        .ssl_mode(PgSslMode::Disable);
    let Some(tcp) = &config.tcp else {
        let dir = config.socket_dir.to_string_lossy();
        return Ok(base.host(&dir).socket(&config.socket_dir));
    };
    let options = base.host(&tcp.host);
    let Some(path) = &tcp.password_file else {
        return Ok(options);
    };
    let failed = |e: String| VaultError::Database(format!("{} : {e}", path.display()));
    let password = std::fs::read(path)
        .map(SecretBytes::from)
        .map_err(|e| failed(e.to_string()))?;
    // SECRET-EXPOSURE: handed to sqlx for SCRAM (development only, CFG-P014).
    #[expect(clippy::disallowed_methods)]
    let text = std::str::from_utf8(password.expose_secret())
        .map_err(|_| failed("mot de passe non UTF-8".into()))?
        .trim_end_matches(['\r', '\n']);
    Ok(options.password(text))
}

/// Connects as `role`, then checks the version of the server, the role of
/// the sessions and, in production, that the server used `peer`.
///
/// # Errors
///
/// [`VaultError::Database`], [`VaultError::Server`], [`VaultError::Roles`]
/// or [`VaultError::Startup`] (environment).
pub async fn connect(
    config: &VaultDatabaseConfig,
    mode: Mode,
    role: Role,
) -> Result<Pool, VaultError> {
    let (login, group) = match role {
        Role::App => (&config.user, Some(APP_ROLE)),
        Role::Owner => (&config.migration_user, Some(OWNER_ROLE)),
        Role::Login => (&config.user, None),
    };
    let mut pool = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(Duration::from_secs(config.connect_timeout_secs));
    if let Some(group) = group {
        pool = pool.after_connect(move |conn, _| {
            Box::pin(async move {
                // A fixed name, never from the configuration.
                sqlx::raw_sql(AssertSqlSafe(format!("SET ROLE {group}")))
                    .execute(conn)
                    .await
                    .map(|_| ())
            })
        });
    }
    let pool = pool
        .connect_with(options(config)?.username(login))
        .await
        .map_err(|e| match (group, code(&e).as_deref()) {
            (Some(group), Some("22023" | "42704" | "42501")) => {
                VaultError::Roles(format!("{login} ne peut pas prendre le rôle {group} ({e})"))
            }
            _ => e.into(),
        })?;
    let (version, user, current): (i32, Option<String>, String) = sqlx::query_as(
        "SELECT current_setting('server_version_num')::int, system_user, current_user::text",
    )
    .fetch_one(&pool)
    .await?;
    check_server(version, user.as_deref(), mode)?;
    let expected = group.unwrap_or(login);
    if current != expected {
        return Err(VaultError::Roles(format!(
            "session sous le rôle {current} au lieu de {expected}"
        )));
    }
    Ok(pool)
}

fn code(e: &sqlx::Error) -> Option<String> {
    e.as_database_error()?
        .code()
        .map(std::borrow::Cow::into_owned)
}

/// Whether `e` is a unique violation.
pub(crate) fn is_duplicate(e: &sqlx::Error) -> bool {
    code(e).as_deref() == Some("23505")
}

/// PostgreSQL 16 or later; in production, `peer` (`system_user` is
/// `peer:<account>`).
fn check_server(version: i32, system_user: Option<&str>, mode: Mode) -> Result<(), VaultError> {
    if version < MIN_SERVER_VERSION {
        return Err(VaultError::Server(format!(
            "version {version}, PostgreSQL 16 ou ultérieur requis"
        )));
    }
    let method = system_user
        .and_then(|u| u.split_once(':'))
        .map_or("trust", |(method, _)| method);
    if method == "peer" {
        return Ok(());
    }
    if mode == Mode::Production {
        return Err(VaultError::Server(format!(
            "authentification « {method} » : seule l'authentification peer sur le socket Unix \
             est acceptée en production (pg_hba.conf : local … peer)"
        )));
    }
    tracing::warn!(
        event = "vault.database_not_peer",
        authentication = method,
        "authentification PostgreSQL autre que peer, acceptée en développement seulement"
    );
    Ok(())
}

// ---------------------------------------------------------------- migrations

/// The migrations of this binary not applied to the database yet.
///
/// # Errors
///
/// [`VaultError::Schema`] for a migration unknown to this binary, changed
/// or failed; [`VaultError::Database`].
pub async fn pending(pool: &Pool) -> Result<Vec<i64>, VaultError> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    let applied: Vec<(i64, Vec<u8>, bool)> = if exists {
        sqlx::query_as("SELECT version, checksum, success FROM _sqlx_migrations")
            .fetch_all(pool)
            .await?
    } else {
        Vec::new()
    };
    let forward = || {
        MIGRATOR
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
    };
    for (version, checksum, success) in &applied {
        let known = forward()
            .find(|m| m.version == *version)
            .is_some_and(|m| m.checksum.as_ref() == checksum.as_slice());
        if !success || !known {
            return Err(VaultError::Schema(format!(
                "migration {version} en échec, modifiée, ou inconnue de ce binaire"
            )));
        }
    }
    Ok(forward()
        .map(|m| m.version)
        .filter(|v| !applied.iter().any(|(a, _, _)| a == v))
        .collect())
}

/// Applies the pending migrations, as [`OWNER_ROLE`]; returns them.
///
/// # Errors
///
/// As [`pending`], or [`VaultError::Schema`] if one fails.
pub async fn migrate(pool: &Pool) -> Result<Vec<i64>, VaultError> {
    let before = pending(pool).await?;
    let mut conn = pool.acquire().await?;
    if let Err(error) = MIGRATOR.run(&mut *conn).await {
        // sqlx leaves the session holding the advisory lock of the
        // migrations: closed, otherwise the next run would wait forever.
        // PostgreSQL ends a session a moment after its connection is closed:
        // the lock is given back first, so that it is free when this returns.
        if let Err(unlock) = sqlx::query("SELECT pg_advisory_unlock_all()")
            .execute(&mut *conn)
            .await
        {
            tracing::debug!(error = %unlock, "releasing the lock of a failed migration");
        }
        if let Err(close) = conn.close().await {
            tracing::debug!(error = %close, "closing the connection of a failed migration");
        }
        return Err(VaultError::Schema(format!("migration en échec : {error}")));
    }
    Ok(before)
}

/// Refuses a schema that is not the one of this binary.
///
/// # Errors
///
/// As [`pending`], and [`VaultError::Schema`] if some are pending.
pub async fn require_up_to_date(pool: &Pool) -> Result<(), VaultError> {
    let pending = pending(pool).await?;
    if pending.is_empty() {
        return Ok(());
    }
    Err(VaultError::Schema(format!(
        "migrations {pending:?} non appliquées ; lancez ostena vault migrate sous le compte \
         d'administration"
    )))
}

// ---------------------------------------------------------------- roles

fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

async fn exec(conn: &mut PgConnection, sql: String) -> Result<(), VaultError> {
    sqlx::raw_sql(AssertSqlSafe(sql))
        .execute(&mut *conn)
        .await
        .map(|_| ())
        .map_err(|e| VaultError::Roles(e.to_string()))
}

/// Creates what is missing of the two group roles, the two login roles
/// named by `target`, their memberships and the database, owned by
/// [`OWNER_ROLE`] and closed to everybody else. Idempotent. `admin` is
/// connected to another database, as a role allowed to do so. Returns what
/// changed, for the operator.
///
/// # Errors
///
/// [`VaultError::Roles`].
pub async fn init(admin: &Pool, target: &VaultDatabaseConfig) -> Result<Vec<String>, VaultError> {
    let mut changes = Vec::new();
    let logins = [
        (APP_ROLE, target.user.as_str()),
        (OWNER_ROLE, target.migration_user.as_str()),
    ];
    let mut tx = admin.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ROLES_LOCK)
        .execute(&mut *tx)
        .await?;
    let roles = logins.map(|(group, _)| (group, false));
    let users = logins.map(|(_, login)| (login, true));
    for (name, can_login) in roles.into_iter().chain(users) {
        let existing: Option<bool> =
            sqlx::query_scalar("SELECT rolcanlogin FROM pg_roles WHERE rolname = $1")
                .bind(name)
                .fetch_optional(&mut *tx)
                .await?;
        match existing {
            None => {
                let login = if can_login { "LOGIN" } else { "NOLOGIN" };
                exec(&mut tx, format!("CREATE ROLE {} {login}", quote(name))).await?;
                changes.push(format!("rôle {name} créé ({login})"));
            }
            Some(found) if found != can_login => {
                return Err(VaultError::Roles(format!(
                    "{name} existe avec un droit de connexion inattendu (LOGIN = {found})"
                )));
            }
            Some(_) => {}
        }
    }
    for (group, login) in logins {
        let grant = format!(
            "GRANT {group} TO {} WITH INHERIT FALSE, SET TRUE",
            quote(login)
        );
        exec(&mut tx, grant).await?;
    }
    tx.commit().await?;

    // CREATE DATABASE cannot run in a transaction; one connection, so that
    // SET ROLE applies to the statements after it.
    let mut conn = admin.acquire().await?.detach();
    let owner: Option<String> = sqlx::query_scalar(
        "SELECT pg_get_userbyid(datdba)::text FROM pg_database WHERE datname = $1",
    )
    .bind(&target.name)
    .fetch_optional(&mut conn)
    .await?;
    let db = quote(&target.name);
    match owner.as_deref() {
        None => {
            exec(
                &mut conn,
                format!("CREATE DATABASE {db} OWNER {OWNER_ROLE}"),
            )
            .await?;
            changes.push(format!(
                "base {} créée, propriété de {OWNER_ROLE}",
                target.name
            ));
        }
        Some(OWNER_ROLE) => {}
        // Never taken over: it may be the database of something else.
        Some(other) => {
            return Err(VaultError::Roles(format!(
                "la base {} existe et appartient à {other}",
                target.name
            )));
        }
    }
    exec(&mut conn, format!("SET ROLE {OWNER_ROLE}")).await?;
    exec(
        &mut conn,
        format!("REVOKE ALL ON DATABASE {db} FROM PUBLIC"),
    )
    .await?;
    let grant = format!(
        "GRANT CONNECT ON DATABASE {db} TO {}, {}",
        quote(&target.user),
        quote(&target.migration_user)
    );
    exec(&mut conn, grant).await?;
    let _ = sqlx::Connection::close(conn).await;
    Ok(changes)
}

/// What weakens the separation of the roles: the service could change the
/// schema or take the role of its owner.
///
/// # Errors
///
/// [`VaultError::Database`].
pub async fn weaknesses(
    pool: &Pool,
    config: &VaultDatabaseConfig,
) -> Result<Vec<String>, VaultError> {
    let (superuser, createrole, owner): (bool, bool, bool) = sqlx::query_as(
        "SELECT rolsuper, rolcreaterole, pg_has_role(oid, $2, 'MEMBER')
           FROM pg_roles WHERE rolname = $1",
    )
    .bind(&config.user)
    .bind(OWNER_ROLE)
    .fetch_one(pool)
    .await?;
    let user = &config.user;
    Ok([
        (
            *user == config.migration_user,
            format!("{user} sert au service et aux migrations"),
        ),
        (superuser, format!("{user} est superutilisateur")),
        (
            owner && !superuser,
            format!("{user} est membre de {OWNER_ROLE}"),
        ),
        (
            createrole && !superuser,
            format!("{user} peut créer des rôles"),
        ),
    ]
    .into_iter()
    .filter_map(|(weak, reason)| weak.then_some(reason))
    .collect())
}

/// Logs each weakness and, in production, refuses them.
///
/// # Errors
///
/// [`VaultError::Roles`] in production, [`VaultError::Database`].
pub async fn enforce(
    pool: &Pool,
    config: &VaultDatabaseConfig,
    mode: Mode,
) -> Result<(), VaultError> {
    let weak = weaknesses(pool, config).await?;
    for reason in &weak {
        tracing::warn!(
            event = "vault.database_role_weak",
            reason = %reason,
            refused = mode == Mode::Production,
            "séparation des rôles de la base affaiblie"
        );
    }
    if mode == Mode::Production && !weak.is_empty() {
        return Err(VaultError::Roles(format!(
            "séparation affaiblie, refusée en production : {}",
            weak.join(" ; ")
        )));
    }
    Ok(())
}

/// Holds the database for one running service: two of them would each keep
/// their own keys in memory, and a rotation by one would blind the other.
/// Released when the connection is dropped.
///
/// # Errors
///
/// [`VaultError::Startup`] if another service holds it.
pub async fn hold(pool: &Pool) -> Result<PgConnection, VaultError> {
    let mut conn = pool.acquire().await?.detach();
    let held: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(SERVICE_LOCK)
        .fetch_one(&mut conn)
        .await?;
    if held {
        Ok(conn)
    } else {
        Err(VaultError::Startup(
            "un autre service du coffre utilise déjà cette base".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_needs_peer_and_version_16() {
        let check = |version, user, mode| check_server(version, user, mode).map_err(|e| e.code());
        assert_eq!(check(160_004, Some("peer:x"), Mode::Production), Ok(()));
        for (version, user) in [
            (150_000, Some("peer:x")),
            (160_000, None),
            (160_000, Some("scram-sha-256:x")),
        ] {
            assert_eq!(check(version, user, Mode::Production), Err("VLT-E014"));
        }
        assert_eq!(check(160_000, None, Mode::Development), Ok(()));
        assert_eq!(
            check(150_000, Some("peer:x"), Mode::Development),
            Err("VLT-E014")
        );
    }

    #[test]
    fn migrations_are_numbered_and_reversible_after_the_first() {
        let up: Vec<i64> = MIGRATOR
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
            .map(|m| m.version)
            .collect();
        let expected: Vec<i64> = (1..).take(up.len()).collect();
        assert_eq!(up, expected);
        for version in up.into_iter().skip(1) {
            assert!(
                MIGRATOR
                    .iter()
                    .any(|m| m.version == version && m.migration_type.is_down_migration()),
                "migration {version} sans .down.sql"
            );
        }
    }
}
