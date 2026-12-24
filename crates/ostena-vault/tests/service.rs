//! The running service through its socket, across a restart; the roles of
//! its database.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{TestDb, block_on, refused, scope, secret};
use ostena_common::config::{Mode, VaultConfig};
use ostena_common::secret::SecretBytes;
use ostena_vault::control::{Answer, CallError, Request, call};
use ostena_vault::db::{self, Role};
use ostena_vault::vault::Purpose;
use ostena_vault::{VaultError, service};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

struct Running {
    config: VaultConfig,
    stop: Arc<Notify>,
    task: JoinHandle<Result<(), VaultError>>,
}

impl Running {
    async fn start(db: &TestDb, socket: PathBuf) -> Self {
        let config = VaultConfig {
            control_socket: socket,
            database: db.config.clone(),
            ..VaultConfig::default()
        };
        let (stop, ready) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let task = tokio::spawn({
            let (config, stop, ready) = (config.clone(), Arc::clone(&stop), Arc::clone(&ready));
            async move {
                service::run(
                    &config,
                    Mode::Development,
                    None,
                    || ready.notify_one(),
                    async move { stop.notified().await },
                )
                .await
            }
        });
        tokio::time::timeout(Duration::from_secs(20), ready.notified())
            .await
            .unwrap();
        Self { config, stop, task }
    }

    async fn call(&self, request: Request, text: &str) -> Result<Answer, CallError> {
        call(
            &self.config.control_socket,
            &self.config.database.user,
            &request,
            &secret(text),
        )
        .await
    }

    async fn stop(self) {
        self.stop.notify_one();
        self.task.await.unwrap().unwrap();
        assert!(!self.config.control_socket.exists());
    }
}

fn socket(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ostena-vault-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("control.sock")
}

fn shares(answer: &Answer) -> Vec<String> {
    let lines: &SecretBytes = &answer.secret;
    // SECRET-EXPOSURE: throwaway shares of a test vault.
    #[expect(clippy::disallowed_methods)]
    let text = String::from_utf8(lines.expose_secret().to_vec()).unwrap();
    text.lines().map(str::to_owned).collect()
}

#[test]
fn the_service_starts_sealed_after_each_restart() {
    block_on(async {
        let Some(db) = TestDb::create("the_service_starts_sealed").await else {
            return;
        };
        let path = socket("restart");
        let first = Running::start(&db, path.clone()).await;
        let init = Request::Init {
            shares: 5,
            threshold: 3,
            restart: false,
        };
        let parts = shares(&first.call(init, "").await.unwrap());
        assert_eq!(parts.len(), 5);
        let share = Request::Share {
            purpose: Purpose::Unseal {},
        };
        for (i, part) in parts[1..4].iter().enumerate() {
            let answer = first.call(share.clone(), part).await.unwrap();
            let expected = if i < 2 { "waiting" } else { "unsealed" };
            assert_eq!(answer.value["result"], expected);
        }
        let create = Request::SecretCreate { scope: scope("a") };
        let answer = first.call(create, "canary-Zq81").await.unwrap();
        let id = serde_json::from_value(answer.value["id"].clone()).unwrap();
        let shown = first.call(Request::SecretShow { id }, "").await.unwrap();
        assert!(!shown.value.to_string().contains("canary"));
        assert!(shares(&shown).is_empty(), "no secret part");

        // A second service on the same database is refused.
        let other = VaultConfig {
            control_socket: socket("second"),
            database: db.config.clone(),
            ..VaultConfig::default()
        };
        refused(
            service::run(&other, Mode::Development, None, || {}, async {}).await,
            "VLT-E026",
        );
        first.stop().await;

        let second = Running::start(&db, path).await;
        let status = second.call(Request::Status {}, "").await.unwrap();
        assert_eq!(status.value["state"], "sealed");
        let e = second.call(Request::SecretShow { id }, "").await.err();
        assert!(e.unwrap().to_string().starts_with("[VLT-E001]"));
        for part in &parts[..3] {
            second.call(share.clone(), part).await.unwrap();
        }
        let list = Request::SecretList { after: None };
        let list = second.call(list, "").await.unwrap();
        assert_eq!(list.value[0]["sheet"]["account"], "a");
        let checked = second.call(Request::SecretCheck {}, "").await.unwrap();
        assert_eq!(checked.value["versions"], 1);

        // The journal, read through the socket.
        let status = second.call(Request::JournalStatus {}, "").await.unwrap();
        assert_eq!(status.value["covered_seq"], status.value["last_seq"]);
        let export = Request::JournalExport {
            from_head: None,
            names: true,
        };
        let start = second.call(export, "").await.unwrap().value;
        let page = Request::JournalPage {
            after: serde_json::from_value(start["after"].clone()).unwrap(),
            through: serde_json::from_value(start["through"].clone()).unwrap(),
        };
        let page = second.call(page, "").await.unwrap();
        assert!(page.value.as_array().unwrap().len() > 10);
        // And its names (ADR-0036), each line proved by its reference.
        let names = |after| Request::JournalNames {
            first_seq: start["first_seq"].as_u64().unwrap(),
            last_seq: start["through"]["seq"].as_u64().unwrap(),
            after,
        };
        let lines = second.call(names(None), "").await.unwrap().value;
        let lines = lines.as_array().unwrap();
        assert!(
            lines
                .iter()
                .any(|l| l["line"].as_str().unwrap().ends_with(" - a"))
        );
        let at = lines.last().unwrap()["at"].as_str().unwrap().to_owned();
        let end = second.call(names(Some(at)), "").await.unwrap();
        assert_eq!(end.value, serde_json::json!([]));
        let e = second
            .call(names(Some("é".into())), "")
            .await
            .err()
            .unwrap();
        assert!(e.to_string().starts_with("[VLT-E021]"), "{e}");
        let none = Request::JournalExport {
            from_head: Some(9999),
            names: false,
        };
        let e = second.call(none, "").await.err().unwrap();
        assert!(e.to_string().starts_with("[VLT-E021]"), "{e}");

        let sealed = second.call(Request::Seal {}, "").await.unwrap();
        assert_eq!(sealed.value["was_open"], true);
        second.stop().await;
        db.drop_database().await;
    });
}

/// The production mode is no longer refused for want of a journal
/// (`VLT-E024`, retired): only for what is wrong here, the test account
/// that plays both roles, a server over TCP, or an active swap.
#[test]
fn production_is_judged_on_its_merits() {
    block_on(async {
        let Some(db) = TestDb::create("production_on_its_merits").await else {
            return;
        };
        let config = VaultConfig {
            control_socket: socket("production"),
            database: db.config.clone(),
            ..VaultConfig::default()
        };
        let e = service::run(&config, Mode::Production, None, || {}, async {})
            .await
            .unwrap_err();
        assert!(
            ["VLT-E014", "VLT-E016", "VLT-E026"].contains(&e.code()),
            "{e}"
        );
        db.drop_database().await;
    });
}

/// Every privilege of the service, table by table: one more, or a table
/// forgotten by a migration, fails.
const EXPECTED: &[(&str, &[&str])] = &[
    ("_sqlx_migrations", &["SELECT"]),
    ("audit_head", &["INSERT", "SELECT"]),
    ("audit_name", &["INSERT", "SELECT"]),
    ("audit_name.last_seq", &["UPDATE"]),
    ("audit_record", &["INSERT", "SELECT"]),
    ("audit_signing_key", &["INSERT", "SELECT"]),
    ("audit_signing_key.kid", &["UPDATE"]),
    // For one change, that a trigger enforces (ADR-0044).
    ("audit_signing_key.public", &["UPDATE"]),
    ("audit_signing_key.sealed", &["UPDATE"]),
    ("authority", &["INSERT", "SELECT"]),
    ("authority.kid", &["UPDATE"]),
    ("authority.sealed", &["UPDATE"]),
    ("master_key", &["DELETE", "INSERT", "SELECT"]),
    ("master_key.state", &["UPDATE"]),
    ("peer", &["INSERT", "SELECT"]),
    ("peer.body", &["UPDATE"]),
    ("peer.kid", &["UPDATE"]),
    ("peer.revoked_at", &["UPDATE"]),
    ("peer.tag", &["UPDATE"]),
    ("released_grant", &["DELETE", "INSERT", "SELECT"]),
    ("rotation", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    ("sealed_master_key", &["INSERT", "SELECT"]),
    ("secret", &["INSERT", "SELECT"]),
    ("secret.kid", &["UPDATE"]),
    ("secret.sheet", &["UPDATE"]),
    ("secret.tag", &["UPDATE"]),
    ("secret_account", &["DELETE", "INSERT", "SELECT"]),
    ("secret_use", &["DELETE", "INSERT", "SELECT"]),
    ("secret_version", &["DELETE", "INSERT", "SELECT"]),
    ("secret_version.kid", &["UPDATE"]),
    ("secret_version.sealed", &["UPDATE"]),
    ("shown_secret", &["DELETE", "INSERT", "SELECT"]),
    ("ssh_authority", &["DELETE", "INSERT", "SELECT"]),
    ("ssh_authority.kid", &["UPDATE"]),
    ("ssh_authority.sealed", &["UPDATE"]),
    (
        "ssh_confirmation",
        &["DELETE", "INSERT", "SELECT", "UPDATE"],
    ),
    ("ssh_replacement", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    ("unseal_set", &["DELETE", "INSERT", "SELECT"]),
    ("unseal_set.state", &["UPDATE"]),
    ("vault", &["INSERT", "SELECT"]),
    ("vault.created_at", &["UPDATE"]),
    ("vault.first_unsealed_at", &["UPDATE"]),
    ("vault.id", &["UPDATE"]),
];

#[test]
fn the_service_role_holds_these_privileges_only() {
    block_on(async {
        let Some(db) = TestDb::create("these_privileges_only").await else {
            return;
        };
        let pool = db.pool().await;
        let actual: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname || ' ' || a.privilege_type
               FROM pg_class c, aclexplode(c.relacl) a
              WHERE c.relnamespace = 'public'::regnamespace AND a.grantee = $1::regrole
             UNION ALL
             SELECT c.relname || '.' || t.attname || ' ' || a.privilege_type
               FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid, aclexplode(t.attacl) a
              WHERE c.relnamespace = 'public'::regnamespace AND a.grantee = $1::regrole",
        )
        .bind(db::APP_ROLE)
        .fetch_all(&pool)
        .await
        .unwrap();
        let expected = EXPECTED
            .iter()
            .flat_map(|(object, all)| all.iter().map(move |p| format!("{object} {p}")));
        let sorted = |list: Vec<String>| {
            let mut list = list;
            list.sort_unstable();
            list
        };
        assert_eq!(sorted(actual), sorted(expected.collect()));

        // Nothing for everybody, and every object is the owner's.
        let others: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_class c LEFT JOIN aclexplode(c.relacl) a ON true
              WHERE c.relnamespace = 'public'::regnamespace
                AND (a.grantee = 0 OR c.relowner <> $1::regrole)",
        )
        .bind(db::OWNER_ROLE)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(others, 0);
        for forbidden in [
            "DELETE FROM secret",
            // It destroys former versions (ADR-0038, section 12), one by one.
            "TRUNCATE secret_version",
            "UPDATE secret_version SET version = 9",
            "DROP TABLE secret",
            "DELETE FROM audit_record",
            "UPDATE audit_head SET record_seq = 1",
            "TRUNCATE audit_head",
            "CREATE TABLE x ()",
        ] {
            assert!(
                sqlx::query(forbidden).execute(&pool).await.is_err(),
                "{forbidden}"
            );
        }
        // The public half of the key of the journal: from P-256 to hybrid,
        // once, and nothing else.
        db.execute(
            "INSERT INTO master_key (kid, state) VALUES ('\\x0102030405060708', 'active');
             INSERT INTO audit_signing_key (public, kid, sealed)
             VALUES (decode(repeat('04', 65), 'hex'), '\\x0102030405060708', '\\x00')",
        )
        .await;
        let replace = async |byte: &str, len: i32| {
            sqlx::query("UPDATE audit_signing_key SET public = decode(repeat($1, $2), 'hex')")
                .bind(byte)
                .bind(len)
                .execute(&pool)
                .await
                .is_ok()
        };
        assert!(!replace("05", 65).await);
        assert!(replace("06", 2025).await);
        assert!(!replace("07", 2025).await);
        assert!(!replace("04", 65).await);
        pool.close().await;
        db.drop_database().await;
    });
}

/// The test account plays both roles: production refuses it.
#[test]
fn weak_roles_are_refused_in_production() {
    block_on(async {
        let Some(db) = TestDb::create("weak_roles").await else {
            return;
        };
        let pool = db.pool().await;
        refused(
            db::enforce(&pool, &db.config, Mode::Production).await,
            "VLT-E016",
        );
        db::enforce(&pool, &db.config, Mode::Development)
            .await
            .unwrap();
        pool.close().await;
        // The setup is idempotent, and never takes over another database.
        let mut admin = db.config.clone();
        admin.name = "postgres".into();
        let admin = db::connect(&admin, db.mode, Role::Login).await.unwrap();
        assert_eq!(
            db::init(&admin, &db.config).await.unwrap(),
            Vec::<String>::new()
        );
        let mut other = db.config.clone();
        other.name = "postgres".into();
        refused(db::init(&admin, &other).await, "VLT-E016");
        admin.close().await;
        db.drop_database().await;
    });
}

#[test]
fn a_schema_not_up_to_date_is_refused() {
    block_on(async {
        let Some(db) = TestDb::create("not_up_to_date").await else {
            return;
        };
        let pool = db.pool().await;
        db::require_up_to_date(&pool).await.unwrap();
        db.execute("UPDATE _sqlx_migrations SET checksum = 'x'")
            .await;
        refused(db::require_up_to_date(&pool).await, "VLT-E015");
        db.execute("DELETE FROM _sqlx_migrations").await;
        refused(db::require_up_to_date(&pool).await, "VLT-E015");
        pool.close().await;
        db.drop_database().await;
    });
}
