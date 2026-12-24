//! Test databases (feature `testing`), as `ostena_core::testing`: the
//! server comes from `OSTENA_TEST_DB_SOCKET` or `OSTENA_TEST_DB_TCP` (with
//! `OSTENA_TEST_DB_PASSWORD_FILE`) and `OSTENA_TEST_DB_USER`, a role with
//! `CREATEDB` and `CREATEROLE` that plays both login roles. Without them the
//! tests are skipped, unless `OSTENA_REQUIRE_DB=1` (CI). Never in a release
//! binary: `cargo xtask check-release` refuses the feature and [`MARKER`].

#![allow(
    clippy::print_stderr,
    clippy::unwrap_used,
    clippy::panic,
    clippy::missing_panics_doc,
    reason = "test helpers"
)]

use std::fmt::Write as _;
use std::path::PathBuf;

use ostena_common::config::{DatabaseTcp, Mode, VaultDatabaseConfig};

use crate::db::{self, Role};

/// Text present in any binary that links this module.
pub const MARKER: &str = "ostena-testing-core: never in a release build";

/// A database created for one test, dropped at the end.
#[derive(Debug)]
pub struct TestDb {
    /// Its connection settings.
    pub config: VaultDatabaseConfig,
    /// Production with the socket (peer), development over TCP.
    pub mode: Mode,
    admin: VaultDatabaseConfig,
}

/// A lock on the journal: an act is done, its record waits.
#[derive(Debug)]
pub struct JournalLock {
    pool: db::Pool,
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
}

impl JournalLock {
    /// Waits, 20 s at most, for a record to be waiting.
    pub async fn wait_for_a_record(&self) {
        for _ in 0..2000 {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_locks
                  WHERE relation = 'audit_record'::regclass AND NOT granted",
            )
            .fetch_one(&self.pool)
            .await
            .unwrap();
            if waiting > 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no record is waiting");
    }

    /// Lets the records go on.
    pub async fn release(self) {
        self.tx.rollback().await.unwrap();
        self.pool.close().await;
    }
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn server() -> Option<(VaultDatabaseConfig, Mode)> {
    let user = var("OSTENA_TEST_DB_USER")?;
    let base = VaultDatabaseConfig {
        name: "postgres".into(),
        migration_user: user.clone(),
        user,
        ..VaultDatabaseConfig::default()
    };
    if let Some(dir) = var("OSTENA_TEST_DB_SOCKET") {
        let socket_dir = PathBuf::from(dir);
        return Some((VaultDatabaseConfig { socket_dir, ..base }, Mode::Production));
    }
    let address = var("OSTENA_TEST_DB_TCP")?;
    let (host, port) = address.rsplit_once(':')?;
    let config = VaultDatabaseConfig {
        port: port.parse().ok()?,
        tcp: Some(DatabaseTcp {
            host: host.into(),
            password_file: var("OSTENA_TEST_DB_PASSWORD_FILE").map(PathBuf::from),
        }),
        ..base
    };
    Some((config, Mode::Development))
}

impl TestDb {
    /// A fresh database with the schema, or `None` (test skipped) without a
    /// server.
    pub async fn create(test: &str) -> Option<Self> {
        tracing::debug!(marker = MARKER);
        let Some((admin, mode)) = server() else {
            assert!(
                var("OSTENA_REQUIRE_DB").as_deref() != Some("1"),
                "aucun serveur PostgreSQL de test alors que OSTENA_REQUIRE_DB=1"
            );
            eprintln!("{test} : sauté (OSTENA_TEST_DB_SOCKET ou OSTENA_TEST_DB_TCP absent)");
            return None;
        };
        let suffix: [u8; 6] = ostena_crypto::rand::array().unwrap();
        let mut name = String::from("ostena_vault_test_");
        for byte in suffix {
            write!(name, "{byte:02x}").unwrap();
        }
        let config = VaultDatabaseConfig {
            name,
            ..admin.clone()
        };
        let pool = db::connect(&admin, mode, Role::Login).await.unwrap();
        db::init(&pool, &config).await.unwrap();
        pool.close().await;
        let db = Self {
            config,
            mode,
            admin,
        };
        let owner = db.owner_pool().await;
        db::migrate(&owner).await.unwrap();
        owner.close().await;
        Some(db)
    }

    /// A pool as the service.
    pub async fn pool(&self) -> db::Pool {
        db::connect(&self.config, self.mode, Role::App)
            .await
            .unwrap()
    }

    /// A pool as the owner of the schema.
    pub async fn owner_pool(&self) -> db::Pool {
        db::connect(&self.config, self.mode, Role::Owner)
            .await
            .unwrap()
    }

    /// Runs statements as the owner of the schema: what a database
    /// administrator could do behind the vault.
    pub async fn execute(&self, sql: &str) {
        let pool = self.owner_pool().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    /// A number read in the database, `sql` run as the owner of the schema.
    pub async fn number(&self, sql: &str) -> i64 {
        let pool = self.owner_pool().await;
        let n = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        n
    }

    /// A text read in the database, `sql` run as the owner of the schema.
    pub async fn text(&self, sql: &str) -> Option<String> {
        let pool = self.owner_pool().await;
        let text = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        text
    }

    /// `record` as the auditor reads it, with the names of the journal in
    /// place of their references (ADR-0036).
    pub async fn named(&self, record: &ostena_audit::Record) -> ostena_audit::Record {
        let pool = self.owner_pool().await;
        let lines: Vec<String> = sqlx::query_scalar(
            "SELECT encode(salt, 'hex') || ' ' || coalesce(subject::text, '-') || ' ' || text
               FROM audit_name",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        pool.close().await;
        let mut text = Vec::new();
        ostena_audit::names::write_header(&mut text, record.chain_id).unwrap();
        for line in lines {
            text.extend_from_slice(line.as_bytes());
            text.push(b'\n');
        }
        let names = ostena_audit::names::Directory::read(&text[..]).unwrap();
        ostena_audit::names::resolved(record, &|reference| names.text(reference))
    }

    /// Makes every new record of the journal wait, until
    /// [`JournalLock::release`].
    pub async fn lock_journal(&self) -> JournalLock {
        let pool = self.owner_pool().await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::raw_sql("LOCK TABLE audit_record IN SHARE MODE")
            .execute(&mut *tx)
            .await
            .unwrap();
        JournalLock { pool, tx }
    }

    /// Drops this database, and only this one.
    pub async fn drop_database(self) {
        let pool = db::connect(&self.admin, self.mode, Role::Login)
            .await
            .unwrap();
        let mut conn = pool.acquire().await.unwrap().detach();
        // The login role ends its own sessions, which the owner of the
        // database may not do; the drop then waits for them to be gone.
        for sql in [
            format!(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                 WHERE datname = '{}' AND usename = session_user",
                self.config.name
            ),
            format!("SET ROLE {}", db::OWNER_ROLE),
            format!("DROP DATABASE IF EXISTS {}", self.config.name),
        ] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&mut conn)
                .await
                .unwrap();
        }
        let _ = sqlx::Connection::close(conn).await;
        pool.close().await;
    }
}

/// Runs `body` on a small multi-thread runtime.
pub fn block_on<F: Future>(body: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(body)
}
