//! Test databases (feature `testing`). Never in a release binary: `cargo
//! xtask check-release` refuses the feature and [`MARKER`].
//!
//! The PostgreSQL server comes from the environment:
//!
//! - `OSTENA_TEST_DB_SOCKET=/var/run/postgresql`: the Unix socket, `peer`
//!   authentication, production mode (CI);
//! - or `OSTENA_TEST_DB_TCP=127.0.0.1:55432` with `OSTENA_TEST_DB_PASSWORD_FILE`:
//!   TCP, development mode (a local container);
//! - `OSTENA_TEST_DB_USER`: the role (it must be allowed to create
//!   databases and roles: `createuser --createdb --createrole`).
//!
//! The test role plays both login roles (service and migrations): it is
//! made a member of `ostena_owner` and `ostena_app` as `ostena core db init`
//! would (ADR-0011). [`TestDb::pool`] runs as `ostena_app`, like the
//! service, so every test checks that the privileges granted by the
//! migrations are enough; [`TestDb::owner_pool`] runs as `ostena_owner`.
//!
//! Each test gets a database of its own, owned by `ostena_owner`, dropped at
//! the end. Without these
//! variables the tests are skipped with a message, unless
//! `OSTENA_REQUIRE_DB=1` (CI).

#![allow(
    clippy::print_stderr,
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "test helpers"
)]

use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use ostena_common::config::{DatabaseConfig, DatabaseTcp, Mode};

use crate::db::{self, Role};
use crate::roles::{self, Logins};

/// A port of 127.0.0.1 free over TCP and over UDP: a core listens on both.
/// Below the ephemeral range, so that no outgoing connection and no port
/// asked with 0 takes it before the core does, and never twice in a process.
#[must_use]
pub fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let rank = std::process::id()
            .wrapping_mul(97)
            .wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let port = 20_000 + u16::try_from(rank % 12_000).unwrap();
        let address = (Ipv4Addr::LOCALHOST, port);
        if TcpListener::bind(address).is_ok() && UdpSocket::bind(address).is_ok() {
            return port;
        }
    }
}

/// Text present in any binary that links this module (the same as the test
/// core of ostena-tunnel, so that one check covers both).
pub const MARKER: &str = "ostena-testing-core: never in a release build";

/// A database created for one test.
#[derive(Debug)]
pub struct TestDb {
    /// Its connection settings.
    pub config: DatabaseConfig,
    /// Production with the socket (peer), development over TCP.
    pub mode: Mode,
    admin: DatabaseConfig,
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The server configuration from the environment, on database `name`.
pub fn server(name: &str) -> Option<(DatabaseConfig, Mode)> {
    let user = var("OSTENA_TEST_DB_USER");
    let base = |user: String| DatabaseConfig {
        name: name.into(),
        migration_user: user.clone(),
        user,
        max_connections: 4,
        ..DatabaseConfig::default()
    };
    if let (Some(dir), Some(user)) = (var("OSTENA_TEST_DB_SOCKET"), user.clone()) {
        return Some((
            DatabaseConfig {
                socket_dir: PathBuf::from(dir),
                ..base(user)
            },
            Mode::Production,
        ));
    }
    if let (Some(address), Some(user)) = (var("OSTENA_TEST_DB_TCP"), user) {
        let (host, port) = address.rsplit_once(':')?;
        return Some((
            DatabaseConfig {
                port: port.parse().ok()?,
                tcp: Some(DatabaseTcp {
                    host: host.into(),
                    password_file: var("OSTENA_TEST_DB_PASSWORD_FILE").map(PathBuf::from),
                }),
                ..base(user)
            },
            Mode::Development,
        ));
    }
    None
}

impl TestDb {
    /// A fresh, empty database, or `None` (test skipped) without a server.
    pub async fn create(test: &str) -> Option<Self> {
        tracing::debug!(marker = MARKER);
        let Some((admin, mode)) = server("postgres") else {
            assert!(
                var("OSTENA_REQUIRE_DB").as_deref() != Some("1"),
                "aucun serveur PostgreSQL de test alors que OSTENA_REQUIRE_DB=1"
            );
            eprintln!("{test} : sauté (OSTENA_TEST_DB_SOCKET ou OSTENA_TEST_DB_TCP absent)");
            return None;
        };
        let suffix: [u8; 6] = ostena_crypto::rand::array().unwrap();
        let name = suffix
            .iter()
            .fold(String::from("ostena_test_"), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
        let pool = db::connect(&admin, mode, Role::Login).await.unwrap();
        let logins = Logins {
            service: &admin.user,
            migration: &admin.migration_user,
        };
        roles::init_cluster(&pool, logins).await.unwrap();
        // The name is ours: a fixed prefix and random hexadecimal digits.
        roles::init_database(&pool, &name, logins).await.unwrap();
        pool.close().await;
        let config = DatabaseConfig {
            name,
            ..admin.clone()
        };
        Some(Self {
            config,
            mode,
            admin,
        })
    }

    /// A pool on the test database, as the service: `ostena_app`.
    pub async fn pool(&self) -> db::Pool {
        db::connect(&self.config, self.mode, Role::App)
            .await
            .unwrap()
    }

    /// A pool on the test database as the owner of the schema,
    /// `ostena_owner`, as `ostena core migrate` connects.
    pub async fn owner_pool(&self) -> db::Pool {
        db::connect(&self.config, self.mode, Role::Owner)
            .await
            .unwrap()
    }

    /// A pool on the test database as the test role itself, without `SET
    /// ROLE` (what only a login role sees, such as the waits of its
    /// sessions in `pg_stat_activity`).
    pub async fn login_pool(&self) -> db::Pool {
        db::connect(&self.config, self.mode, Role::Login)
            .await
            .unwrap()
    }

    /// Applies every migration, as the owner of the schema.
    pub async fn migrate(&self) {
        let pool = self.owner_pool().await;
        crate::schema::migrate(&pool).await.unwrap();
        pool.close().await;
    }

    /// Runs SQL statements on the test database as its owner: what a
    /// database administrator could do behind the core.
    pub async fn execute(&self, sql: &str) {
        let pool = self.owner_pool().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    /// A number read in the test database as its owner.
    pub async fn number(&self, sql: &str) -> i64 {
        let pool = self.owner_pool().await;
        let n = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        n
    }

    /// Drops the database (connections closed first).
    pub async fn drop_database(self) {
        let pool = db::connect(&self.admin, self.mode, Role::Login)
            .await
            .unwrap();
        // As its owner: one connection, SET ROLE then DROP (which cannot
        // run in a transaction), never handed back to the pool.
        let mut conn = pool.acquire().await.unwrap().detach();
        let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("SET ROLE {}", db::OWNER_ROLE)))
            .execute(&mut conn)
            .await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.config.name
        )))
        .execute(&mut conn)
        .await;
        let _ = sqlx::Connection::close(conn).await;
        pool.close().await;
    }
}

/// Gives an open login session its browser cookie, as the login of the
/// portal does: `cookie_sha256` is what the core keeps of the cookie.
///
/// # Panics
///
/// If the database refuses the row.
pub async fn add_browser_cookie(
    conn: &mut sqlx::PgConnection,
    login_session: &str,
    cookie_sha256: &[u8],
    now: u64,
) {
    #[expect(clippy::expect_used, reason = "test helper")]
    sqlx::query(
        "INSERT INTO web_session (login_session_id, cookie_sha256, source,
                                  authenticated_at, last_activity_at)
         VALUES ($1::text::uuid, $2, '127.0.0.1', $3, $3)",
    )
    .bind(login_session)
    .bind(cookie_sha256)
    .bind(i64::try_from(now).expect("date"))
    .execute(conn)
    .await
    .expect("session du navigateur");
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

/// A test key of the keyed hash of the unknown login names (ADR-0016,
/// amendment of 2026-12-07): fixed bytes, so that a test recomputes a tag.
///
/// # Panics
///
/// Never: the bytes are a valid key.
pub fn name_mac() -> crate::name_mac::NameMac {
    let bytes: Vec<u8> = (101..=132).collect();
    #[expect(clippy::unwrap_used, reason = "32 distinct bytes: a valid key")]
    let key = ostena_crypto::hmac::HmacKey::new(&ostena_common::secret::SecretBytes::from(bytes))
        .unwrap();
    crate::name_mac::NameMac::new(key)
}

/// The records of `bodies`, with the names of the people in place of their
/// references (ADR-0036): what an auditor reads with the directory of names.
pub async fn read_records(pool: &sqlx::PgPool, bodies: &[Vec<u8>]) -> Vec<ostena_audit::Record> {
    let records: Vec<_> = bodies
        .iter()
        .map(|b| ostena_audit::Record::decode(b).unwrap())
        .collect();
    let mut conn = pool.acquire().await.unwrap();
    let texts = crate::audit_names::Texts::of(&mut conn, &records)
        .await
        .unwrap();
    records.iter().map(|r| texts.resolve(r)).collect()
}

/// Whether a record of the audit chain holds `needle` anywhere in its body.
///
/// # Panics
///
/// If the database cannot be read.
pub async fn chain_contains(pool: &sqlx::PgPool, needle: &[u8]) -> bool {
    #[expect(clippy::expect_used, reason = "test helper")]
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE position($1 IN body) > 0")
            .bind(needle)
            .fetch_one(pool)
            .await
            .expect("lecture de la chaîne d'audit");
    count > 0
}

/// The `login.refused` records without a user, in order: their length,
/// keyed hash and key identifier, and whether they carry a `name` field.
///
/// # Panics
///
/// If the database cannot be read or a record decoded.
pub async fn unknown_refusals(
    pool: &sqlx::PgPool,
) -> Vec<(u64, Option<Vec<u8>>, Option<String>, bool)> {
    use ostena_audit::Value;
    #[expect(clippy::expect_used, reason = "test helper")]
    let bodies: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT body FROM audit_record WHERE event = 'login.refused' ORDER BY seq",
    )
    .fetch_all(pool)
    .await
    .expect("lecture de la chaîne d'audit");
    bodies
        .iter()
        .filter_map(|b| {
            #[expect(clippy::expect_used, reason = "test helper")]
            let record = ostena_audit::Record::decode(b).expect("enregistrement lisible");
            if record.field("user_id").is_some() {
                return None;
            }
            let length = match record.field("length") {
                Some(Value::U64(n)) => *n,
                _ => u64::MAX,
            };
            let tag = match record.field("name_hmac") {
                Some(Value::Bytes(b)) => Some(b.clone()),
                _ => None,
            };
            let kid = match record.field("kid") {
                Some(Value::Text(t)) => Some(t.clone()),
                _ => None,
            };
            Some((length, tag, kid, record.field("name").is_some()))
        })
        .collect()
}
