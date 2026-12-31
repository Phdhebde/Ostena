//! Reversible migrations (ADR-0011): for every migration N that has a down
//! migration, N-1 -> N -> N-1 -> N on a database holding rows, without
//! losing any of them and with the schema of N-1 back exactly (see
//! `common/mod.rs` for the environment).

#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use common::{TestDb, block_on};
use ostena_core::schema::{self, MIGRATOR};
use ostena_core::{audit, store};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

/// The schema as text: columns, constraints, indexes, triggers (and whether
/// they are enabled), functions, views, sequences, owners and privileges.
async fn schema_of(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        r#"WITH rel AS (SELECT oid, relname FROM pg_class
                        WHERE relnamespace = 'public'::regnamespace)
        SELECT 'column ' || table_name || '.' || column_name || ' ' || data_type || ' '
               || is_nullable || ' ' || coalesce(column_default, '')
          FROM information_schema.columns WHERE table_schema = 'public'
        UNION ALL
        SELECT 'constraint ' || conrelid::regclass || ' ' || conname || ' '
               || pg_get_constraintdef(oid)
          FROM pg_constraint WHERE connamespace = 'public'::regnamespace
        UNION ALL
        SELECT 'index ' || indexdef FROM pg_indexes WHERE schemaname = 'public'
        UNION ALL
        SELECT 'trigger ' || tgrelid::regclass || ' ' || tgname || ' ' || tgenabled::text
          FROM pg_trigger WHERE NOT tgisinternal
        UNION ALL
        SELECT 'function ' || oid::regprocedure || ' ' || md5(prosrc) || ' '
               || pg_get_userbyid(proowner) || ' '
               || coalesce(proacl, acldefault('f', proowner))::text
          FROM pg_proc WHERE pronamespace = 'public'::regnamespace
        UNION ALL
        SELECT 'relation ' || relname || ' ' || relkind::text || ' ' || pg_get_userbyid(relowner)
               || ' '
               || coalesce(relacl, acldefault(CASE relkind WHEN 'S' THEN 's' ELSE 'r' END::"char", relowner))::text
          FROM pg_class WHERE oid IN (SELECT oid FROM rel)
        UNION ALL
        SELECT 'column privileges ' || rel.relname || '.' || attname || ' ' || attacl::text
          FROM pg_attribute JOIN rel ON rel.oid = attrelid WHERE cardinality(attacl) > 0
        UNION ALL
        SELECT 'view ' || viewname || ' ' || definition FROM pg_views WHERE schemaname = 'public'
        ORDER BY 1"#,
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The rows of every table but sqlx's own, and the sequences, as text.
async fn rows_of(pool: &PgPool) -> Vec<String> {
    let tables: Vec<(String, bool)> = sqlx::query_as(
        "SELECT relname::text, relkind = 'S' FROM pg_class
          WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'S')
            AND relname <> '_sqlx_migrations'
          ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut out = Vec::new();
    for (table, sequence) in tables {
        // Names read from the catalog of the schema, quoted.
        let sql = if sequence {
            format!("SELECT last_value || ' ' || is_called FROM \"{table}\"")
        } else {
            format!(
                "SELECT count(*) || ' ' || md5(coalesce(string_agg(t::text, '|' ORDER BY \
                 t::text), '')) FROM \"{table}\" t"
            )
        };
        let line: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(pool)
            .await
            .unwrap();
        out.push(format!("{table} {line}"));
    }
    out
}

/// [`rows_of`], without the start of the history of the rights: migration 35
/// starts a new one each time it goes up (see
/// `a_history_of_the_rights_starts_with_its_migration`).
async fn rows_but_the_start(pool: &PgPool) -> Vec<String> {
    let mut rows = rows_of(pool).await;
    rows.retain(|r| !r.starts_with("access_history_start "));
    rows
}

/// The rows of the tables and columns of `schema` (from [`schema_of`]),
/// and its sequences, as text: the tables and columns that migration N
/// adds go with its down migration, and so do their values.
async fn rows_known(pool: &PgPool, schema: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for line in rows_of(pool).await {
        let table = line.split(' ').next().unwrap_or_default().to_owned();
        if !schema
            .iter()
            .any(|s| s.starts_with(&format!("relation {table} ")))
        {
            continue;
        }
        let prefix = format!("column {table}.");
        let columns: Vec<String> = schema
            .iter()
            .filter_map(|s| s.strip_prefix(&prefix))
            .filter_map(|rest| rest.split(' ').next())
            .map(|c| format!("t.\"{c}\""))
            .collect();
        if columns.is_empty() {
            // A sequence.
            out.push(line);
            continue;
        }
        // Names read from the catalog of the schema, quoted.
        let row = format!("ROW({})::text", columns.join(", "));
        let sql = format!(
            "SELECT count(*) || ' ' || md5(coalesce(string_agg({row}, '|' ORDER BY {row}), '')) \
             FROM \"{table}\" t"
        );
        let hashed: String = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(pool)
            .await
            .unwrap();
        out.push(format!("{table} {hashed}"));
    }
    out
}

/// Rows in the tables of M1, written as the owner (before migration 6 the
/// service role has no privilege yet).
async fn seed(pool: &PgPool, n: u8) {
    audit::ensure_genesis(pool).await.unwrap();
    store::issue_token(
        pool,
        Uuid::from_bytes([n; 16]),
        std::time::Duration::from_secs(600),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO app_user (id, name, display_name) VALUES ($1::text::uuid, $2, 'Utilisateur')",
    )
    .bind(Uuid::from_bytes([n.wrapping_add(1); 16]).to_string())
    .bind(format!("user{n}"))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("SELECT nextval('push_version')")
        .execute(pool)
        .await
        .unwrap();
}

#[test]
fn every_reversible_migration_goes_down_and_up_without_loss() {
    block_on(async {
        let floor = schema::revert_floor();
        let latest = schema::latest_version();
        for version in floor + 1..=latest {
            // Numbers may be reserved by changes not merged yet: a gap is
            // no migration.
            if !MIGRATOR.iter().any(|m| m.version == version) {
                continue;
            }
            let Some(db) = TestDb::create(&format!("migration_round_trip_{version}")).await else {
                return;
            };
            let owner = db.owner_pool().await;
            MIGRATOR.run_to(version - 1, &owner).await.unwrap();
            seed(&owner, 1).await;
            let before = schema_of(&owner).await;

            MIGRATOR.run_to(version, &owner).await.unwrap();
            let upgraded = schema_of(&owner).await;
            assert_ne!(upgraded, before, "migration {version} ne change rien");
            // Rows written once upgraded, by the service when it can.
            if version == latest {
                let app = db.pool().await;
                seed(&app, 2).await;
                app.close().await;
            } else {
                seed(&owner, 2).await;
            }
            let rows = rows_but_the_start(&owner).await;
            let known = rows_known(&owner, &before).await;

            // N -> N-1: the schema of N-1 exactly, every row kept with the
            // columns N-1 knows.
            assert_eq!(
                schema::revert(&owner, version - 1).await.unwrap(),
                [version]
            );
            assert_eq!(schema_of(&owner).await, before, "retour de {version}");
            assert_eq!(
                rows_known(&owner, &before).await,
                known,
                "lignes après retour de {version}"
            );
            // Nothing left to revert down to the same version.
            assert_eq!(
                schema::revert(&owner, version - 1).await.unwrap(),
                Vec::<i64>::new()
            );

            // N-1 -> N again: the same schema as the first time.
            MIGRATOR.run_to(version, &owner).await.unwrap();
            assert_eq!(
                schema_of(&owner).await,
                upgraded,
                "nouvelle montée à {version}"
            );
            assert_eq!(rows_but_the_start(&owner).await, rows);
            owner.close().await;
            db.drop_database().await;
        }
    });
}

#[test]
fn reverting_below_the_m1_schema_is_refused() {
    block_on(async {
        let Some(db) = TestDb::create("reverting_below_the_m1_schema_is_refused").await else {
            return;
        };
        db.migrate().await;
        let owner = db.owner_pool().await;
        let floor = schema::revert_floor();
        let e = schema::revert(&owner, floor - 1).await.unwrap_err();
        assert_eq!(e.code(), "CORE-E004", "{e}");
        // Nothing was undone.
        assert_eq!(
            schema::state(&owner).await.unwrap(),
            schema::SchemaState::UpToDate
        );
        // The service role cannot revert either.
        let app = db.pool().await;
        assert_eq!(
            schema::revert(&app, floor).await.unwrap_err().code(),
            "CORE-E013"
        );
        // Back at the M1 schema, the service role has no privilege left and
        // is told to migrate.
        schema::revert(&owner, floor).await.unwrap();
        let e = schema::require_up_to_date(&app).await.unwrap_err();
        assert_eq!(e.code(), "CORE-E005", "{e}");
        app.close().await;
        owner.close().await;
        db.drop_database().await;
    });
}

#[test]
fn reverting_the_portal_removes_only_the_browser_sessions() {
    block_on(async {
        let Some(db) =
            TestDb::create("reverting_the_portal_removes_only_the_browser_sessions").await
        else {
            return;
        };
        let owner = db.owner_pool().await;
        // Up to the portal only: the later migrations are not under test.
        MIGRATOR.run_to(7, &owner).await.unwrap();
        for sql in [
            "INSERT INTO app_user (id, name, display_name)
             VALUES ('11111111-1111-1111-1111-111111111111', 'alice', 'Alice')",
            "INSERT INTO login_session (id, user_id, certificate_sha256, started_at, expires_at)
             VALUES ('22222222-2222-2222-2222-222222222222',
                     '11111111-1111-1111-1111-111111111111', decode(repeat('ab', 32), 'hex'),
                     1000, 2000)",
            "INSERT INTO login_session (id, user_id, channel, started_at, expires_at)
             VALUES ('33333333-3333-3333-3333-333333333333',
                     '11111111-1111-1111-1111-111111111111', 'web', 1000, 2000)",
            "INSERT INTO web_session (login_session_id, cookie_sha256, source,
                                      authenticated_at, last_activity_at)
             VALUES ('33333333-3333-3333-3333-333333333333', decode(repeat('cd', 32), 'hex'),
                     '127.0.0.1', 1000, 1000)",
            "INSERT INTO user_role (user_id, role, granted_by)
             VALUES ('11111111-1111-1111-1111-111111111111', 'admin', 'peer:root')",
        ] {
            sqlx::query(sql).execute(&owner).await.unwrap();
        }
        // Migration 7 (the portal) goes, after the later ones: its tables and
        // the login sessions of channel web; the session of `ostena login`
        // stays.
        let reverted = schema::revert(&owner, 6).await.unwrap();
        assert_eq!(reverted.last(), Some(&7), "{reverted:?}");
        let left: Vec<String> = sqlx::query_scalar("SELECT id::text FROM login_session")
            .fetch_all(&owner)
            .await
            .unwrap();
        assert_eq!(left, ["22222222-2222-2222-2222-222222222222"]);
        owner.close().await;
        db.drop_database().await;
    });
}

#[test]
fn reverting_identity_sources_keeps_directory_users_disabled() {
    block_on(async {
        let Some(db) =
            TestDb::create("reverting_identity_sources_keeps_directory_users_disabled").await
        else {
            return;
        };
        db.migrate().await;
        let owner = db.owner_pool().await;
        for sql in [
            "INSERT INTO app_user (id, name, display_name)
             VALUES ('11111111-1111-1111-1111-111111111111', 'jdupont', 'Local')",
            "INSERT INTO app_user (id, name, display_name, source, external_id, directory_dn)
             VALUES ('22222222-2222-2222-2222-222222222222', 'corp/jdupont', 'Jean Dupont',
                     'corp', '0101', 'CN=Jean Dupont,DC=corp')",
            "INSERT INTO user_group (id, name)
             VALUES ('33333333-3333-3333-3333-333333333333', 'admins')",
            "INSERT INTO user_group_member (group_id, user_id, source)
             VALUES ('33333333-3333-3333-3333-333333333333',
                     '22222222-2222-2222-2222-222222222222', 'corp')",
        ] {
            sqlx::query(sql).execute(&owner).await.unwrap();
        }
        // A name outside the prefix of its source is refused.
        assert!(
            sqlx::query(
                "INSERT INTO app_user (id, name, display_name, source, external_id, directory_dn)
                 VALUES ('44444444-4444-4444-4444-444444444444', 'lab/jdupont', 'J',
                         'corp', '0202', 'CN=J')"
            )
            .execute(&owner)
            .await
            .is_err()
        );
        // Migration 9 goes (after the later ones): the directory user stays,
        // disabled, as a local account; the local account is untouched.
        let reverted = schema::revert(&owner, 8).await.unwrap();
        assert_eq!(reverted.last(), Some(&9), "{reverted:?}");
        let users: Vec<(String, String)> =
            sqlx::query_as("SELECT name, state FROM app_user ORDER BY name")
                .fetch_all(&owner)
                .await
                .unwrap();
        assert_eq!(
            users,
            [
                ("corp.jdupont".into(), "disabled".into()),
                ("jdupont".into(), "active".into()),
            ]
        );
        owner.close().await;
        db.drop_database().await;
    });
}

/// Migration 31: an erased account stays erased through a return to
/// migration 30; the accounts their directory had disabled get three days.
#[test]
fn erased_accounts_survive_a_return_to_migration_30() {
    block_on(async {
        let Some(db) = TestDb::create("erased_accounts_survive_a_return_to_migration_30").await
        else {
            return;
        };
        let owner = db.owner_pool().await;
        MIGRATOR.run_to(31, &owner).await.unwrap();
        for sql in [
            "INSERT INTO app_user (id, name, display_name, state, disabled_at, erased_at)
             VALUES ('11111111-1111-1111-1111-111111111111',
                     '11111111-1111-1111-1111-111111111111', 'compte effacé', 'disabled',
                     to_timestamp(1000), 1000)",
            "INSERT INTO app_user (id, name, display_name, source, external_id, state,
                                   disabled_at, directory_disabled)
             VALUES ('22222222-2222-2222-2222-222222222222', 'corp/jdupont', 'Jean Dupont',
                     'corp', '0101', 'disabled', now(), true)",
        ] {
            sqlx::query(sql).execute(&owner).await.unwrap();
        }
        // A row that keeps anything of the person is not an erased one.
        assert!(
            sqlx::query("UPDATE app_user SET erased_at = 1 WHERE source = 'corp'")
                .execute(&owner)
                .await
                .is_err()
        );
        schema::revert(&owner, 30).await.unwrap();
        MIGRATOR.run_to(31, &owner).await.unwrap();
        let rows: Vec<(Option<i64>, bool)> = sqlx::query_as(
            "SELECT erased_at, source_gone_at > extract(epoch FROM now()) + 2 * 86400 IS TRUE
             FROM app_user ORDER BY id",
        )
        .fetch_all(&owner)
        .await
        .unwrap();
        assert_eq!(rows, [(Some(1000), false), (None, true)]);
        owner.close().await;
        db.drop_database().await;
    });
}

/// Migration 32: schema 31 knows no limit on the files transferred; the
/// rights and rules that have one are revoked, never widened.
#[test]
fn reverting_the_file_limit_revokes_what_it_limited() {
    block_on(async {
        let Some(db) = TestDb::create("reverting_the_file_limit_revokes_what_it_limited").await
        else {
            return;
        };
        let owner = db.owner_pool().await;
        MIGRATOR.run_to(32, &owner).await.unwrap();
        for sql in [
            "INSERT INTO app_user (id, name, display_name)
             VALUES ('11111111-1111-1111-1111-111111111111', 'alice', 'Alice')",
            "INSERT INTO gateway_group (id, name)
             VALUES ('22222222-2222-2222-2222-222222222222', 'lab')",
            "INSERT INTO resource (id, name, host, port, gateway_group, ssh_host_p256_public)
             VALUES ('33333333-3333-3333-3333-333333333333', 'srv', '10.0.0.1', 22,
                     '22222222-2222-2222-2222-222222222222', decode(repeat('04', 65), 'hex'))",
            "INSERT INTO target_account (id, resource_id, name)
             VALUES ('44444444-4444-4444-4444-444444444444',
                     '33333333-3333-3333-3333-333333333333', 'root')",
            "INSERT INTO access_right (id, user_id, account_id, protocol, valid_from, valid_until,
                                       max_session_secs, created_by, functions, max_file_mib)
             SELECT gen_random_uuid(), '11111111-1111-1111-1111-111111111111',
                    '44444444-4444-4444-4444-444444444444', 'ssh', 1000, 2000, 600, 't',
                    '{transfer}', m FROM (VALUES (10), (NULL)) AS v(m)",
            "INSERT INTO access_rule (id, user_id, account_id, protocols, effect, functions,
                                      max_session_secs, valid_from, valid_until, created_by,
                                      max_file_mib)
             SELECT gen_random_uuid(), '11111111-1111-1111-1111-111111111111',
                    '44444444-4444-4444-4444-444444444444', '{ssh}', 'allow', '{transfer}', 600,
                    1000, 2000, 't', m FROM (VALUES (10), (NULL)) AS v(m)",
        ] {
            sqlx::query(sql).execute(&owner).await.expect(sql);
        }
        // Out of bounds, or on a refusal: not stored.
        for sql in [
            "UPDATE access_right SET max_file_mib = 0",
            "UPDATE access_rule SET max_file_mib = 65536",
            "UPDATE access_rule SET effect = 'deny', functions = '{}', max_session_secs = NULL
             WHERE max_file_mib IS NOT NULL",
        ] {
            assert!(sqlx::query(sql).execute(&owner).await.is_err(), "{sql}");
        }
        schema::revert(&owner, 31).await.unwrap();
        for table in ["access_right", "access_rule"] {
            let (kept, revoked): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT count(*) FILTER (WHERE revoked_at IS NULL),
                        count(*) FILTER (WHERE revoked_by = 'migration 0032 (retour)')
                 FROM {table}"
            )))
            .fetch_one(&owner)
            .await
            .unwrap();
            assert_eq!((kept, revoked), (1, 1), "{table}");
        }
        owner.close().await;
        db.drop_database().await;
    });
}

/// Migration 33: schema 32 grants no function to a desktop; they are taken
/// away, and what a rule refuses besides stays refused.
#[test]
fn reverting_the_functions_of_the_desktops_takes_them_away() {
    block_on(async {
        let Some(db) =
            TestDb::create("reverting_the_functions_of_the_desktops_takes_them_away").await
        else {
            return;
        };
        let owner = db.owner_pool().await;
        MIGRATOR.run_to(33, &owner).await.unwrap();
        for sql in [
            "INSERT INTO app_user (id, name, display_name)
             VALUES ('11111111-1111-1111-1111-111111111111', 'alice', 'Alice')",
            "INSERT INTO gateway_group (id, name)
             VALUES ('22222222-2222-2222-2222-222222222222', 'lab')",
            "INSERT INTO resource (id, name, host, port, gateway_group, ssh_host_p256_public)
             VALUES ('33333333-3333-3333-3333-333333333333', 'srv', '10.0.0.1', 22,
                     '22222222-2222-2222-2222-222222222222', decode(repeat('04', 65), 'hex'))",
            "INSERT INTO target_account (id, resource_id, name)
             VALUES ('44444444-4444-4444-4444-444444444444',
                     '33333333-3333-3333-3333-333333333333', 'root')",
            "INSERT INTO access_right (id, user_id, account_id, protocol, valid_from, valid_until,
                                       max_session_secs, created_by, functions)
             VALUES (gen_random_uuid(), '11111111-1111-1111-1111-111111111111',
                     '44444444-4444-4444-4444-444444444444', 'ssh', 1000, 2000, 600, 't',
                     '{transfer,clipboard-to-target}')",
            "INSERT INTO access_rule (id, user_id, account_id, protocols, effect, functions,
                                      max_session_secs, valid_from, valid_until, created_by)
             SELECT gen_random_uuid(), '11111111-1111-1111-1111-111111111111',
                    '44444444-4444-4444-4444-444444444444', '{ssh}', e, f::text[], s, 1000, 2000,
                    't'
             FROM (VALUES ('allow', '{drive-redirection,transfer}', 600),
                          ('deny_functions', '{clipboard-from-target}', NULL),
                          ('deny_functions', '{clipboard-from-target,transfer}', NULL))
                  AS v(e, f, s)",
        ] {
            sqlx::query(sql).execute(&owner).await.expect(sql);
        }
        assert!(
            sqlx::query("UPDATE access_right SET functions = '{clipboard}'")
                .execute(&owner)
                .await
                .is_err(),
            "stored as its two ways only"
        );
        schema::revert(&owner, 32).await.unwrap();
        let kept: Vec<(String, Vec<String>)> = sqlx::query_as(
            "SELECT 'right', functions FROM access_right
             UNION ALL SELECT effect, functions FROM access_rule ORDER BY 1",
        )
        .fetch_all(&owner)
        .await
        .unwrap();
        let transfer = vec!["transfer".to_owned()];
        assert_eq!(
            kept,
            [
                ("allow".to_owned(), transfer.clone()),
                ("deny_functions".to_owned(), transfer.clone()),
                ("right".to_owned(), transfer),
            ]
        );
        // The rules in force are protected again.
        assert!(
            sqlx::query("DELETE FROM access_rule")
                .execute(&owner)
                .await
                .is_err()
        );
        MIGRATOR.run_to(33, &owner).await.unwrap();
        owner.close().await;
        db.drop_database().await;
    });
}

/// Migration 34: back in schema 33, one approval is enough for any request;
/// no pending request that needed more is left to approve, and the functions
/// of the desktops leave the requests.
#[test]
fn reverting_the_multiple_approvals_leaves_no_request_with_less() {
    block_on(async {
        let Some(db) = TestDb::create("reverting_the_multiple_approvals_leaves_no_request").await
        else {
            return;
        };
        let owner = db.owner_pool().await;
        MIGRATOR.run_to(33, &owner).await.unwrap();
        let request = |n: u8, more: &str, values: &str| {
            format!(
                "INSERT INTO access_request (id, requester_id, account_id, protocol,
                         duration_secs, reason, basis, created_at, expires_at{more})
                 VALUES ('a000000{n}-0000-4000-8000-000000000000',
                         '11111111-1111-1111-1111-111111111111',
                         '44444444-4444-4444-4444-444444444444', 'rdp', 900,
                         'incident sur le serveur', 'no_rule', 1000, 4000000000{values})"
            )
        };
        let approved = request(
            1,
            ", state, decided_by, decided_at, decision_reason",
            ", 'approved', '11111111-1111-1111-1111-111111111112', 1100, 'vu avec l''astreinte'",
        );
        for sql in [
            "INSERT INTO app_user (id, name, display_name)
             VALUES ('11111111-1111-1111-1111-111111111111', 'alice', 'Alice'),
                    ('11111111-1111-1111-1111-111111111112', 'bob', 'Bob')",
            "INSERT INTO gateway_group (id, name)
             VALUES ('22222222-2222-2222-2222-222222222222', 'lab')",
            "INSERT INTO resource (id, name, host, port, gateway_group)
             VALUES ('33333333-3333-3333-3333-333333333333', 'win', '10.0.0.1', 22,
                     '22222222-2222-2222-2222-222222222222')",
            "INSERT INTO target_account (id, resource_id, name)
             VALUES ('44444444-4444-4444-4444-444444444444',
                     '33333333-3333-3333-3333-333333333333', 'adm')",
            &approved,
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&owner)
                .await
                .expect(sql);
        }
        MIGRATOR.run_to(34, &owner).await.unwrap();
        // The approval of before is one of the approvals now.
        let kept: Vec<(String, i64)> = sqlx::query_as(
            "SELECT u.name, a.approved_at FROM access_request_approval a
             JOIN app_user u ON u.id = a.approver_id WHERE a.reason = 'vu avec l''astreinte'",
        )
        .fetch_all(&owner)
        .await
        .unwrap();
        assert_eq!(kept, [("bob".to_owned(), 1100)]);

        for sql in [
            request(2, "", ""),
            request(3, ", approvals_required", ", 2"),
            request(4, ", ticket", ", 'INC-42'"),
            request(5, ", functions", ", '{clipboard-to-target}'"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .execute(&owner)
                .await
                .expect(&sql);
        }
        let states = async || -> Vec<(String, Vec<String>)> {
            sqlx::query_as("SELECT state, functions FROM access_request ORDER BY id")
                .fetch_all(&owner)
                .await
                .unwrap()
        };
        schema::revert(&owner, 33).await.unwrap();
        let state = |s: &str| (s.to_owned(), Vec::<String>::new());
        assert_eq!(
            states().await,
            [
                state("approved"),
                // As in schema 33: one approval, as when it was made.
                state("pending"),
                state("cancelled"),
                state("cancelled"),
                state("cancelled"),
            ]
        );
        // A requirement set after that request: withdrawn too.
        MIGRATOR.run_to(34, &owner).await.unwrap();
        sqlx::query(
            "INSERT INTO approval_requirement (id, approvals, ticket_required, set_by)
             VALUES (gen_random_uuid(), 2, false, 't')",
        )
        .execute(&owner)
        .await
        .unwrap();
        schema::revert(&owner, 33).await.unwrap();
        assert_eq!(states().await[1], state("cancelled"));
        MIGRATOR.run_to(34, &owner).await.unwrap();
        owner.close().await;
        db.drop_database().await;
    });
}

/// Migration 36: a farm belongs to an RDP resource, its names are normalised
/// and its load balancing information printable; a return to schema 35 loses
/// the farms and nothing else.
#[test]
fn reverting_the_farms_keeps_their_resources() {
    block_on(async {
        let Some(db) = TestDb::create("reverting_the_farms_keeps_their_resources").await else {
            return;
        };
        let owner = db.owner_pool().await;
        MIGRATOR.run_to(36, &owner).await.unwrap();
        for sql in [
            "INSERT INTO gateway_group (id, name)
             VALUES ('22222222-2222-2222-2222-222222222222', 'lab')",
            "INSERT INTO resource (id, name, host, port, gateway_group, rdp_port, rdp_mode)
             VALUES ('33333333-3333-3333-3333-333333333333', 'farm', '10.0.0.1', 22,
                     '22222222-2222-2222-2222-222222222222', 3389, 'restricted_admin')",
            "INSERT INTO resource (id, name, host, port, gateway_group, ssh_host_p256_public)
             VALUES ('44444444-4444-4444-4444-444444444444', 'srv', '10.0.0.2', 22,
                     '22222222-2222-2222-2222-222222222222', decode(repeat('04', 65), 'hex'))",
            "INSERT INTO rdp_farm_member (resource_id, name, certificate_sha256)
             VALUES ('33333333-3333-3333-3333-333333333333', 'rdsh1.corp.example',
                     decode(repeat('ab', 32), 'hex'))",
            "UPDATE resource SET rdp_load_balance_info = 'tsv://MS Terminal Services Plugin.1.A'
             WHERE name = 'farm'",
            "UPDATE resource SET rdp_load_balance_info = repeat('~', 238) WHERE name = 'farm'",
        ] {
            sqlx::query(sql).execute(&owner).await.expect(sql);
        }
        let member = |name: &str, certificate: &str| {
            format!(
                "INSERT INTO rdp_farm_member (resource_id, name, certificate_sha256)
                 VALUES ('33333333-3333-3333-3333-333333333333', {name}, {certificate})"
            )
        };
        for sql in [
            member("'rdsh1.corp.example'", "NULL"),
            member("'RDSH2.corp.example'", "NULL"),
            member("'rdsh2.corp.example.'", "NULL"),
            member("'rdsh2 corp'", "NULL"),
            member("''", "NULL"),
            member("repeat('a', 254)", "NULL"),
            member("'rdsh2.corp.example'", "'\\xab'"),
            "UPDATE resource SET rdp_load_balance_info = 'x' WHERE name = 'srv'".into(),
            "UPDATE resource SET rdp_load_balance_info = '' WHERE name = 'farm'".into(),
            "UPDATE resource SET rdp_load_balance_info = repeat('x', 239)
             WHERE name = 'farm'"
                .into(),
            "UPDATE resource SET rdp_load_balance_info = E'a\\r\\n' WHERE name = 'farm'".into(),
            "UPDATE resource SET rdp_load_balance_info = 'é' WHERE name = 'farm'".into(),
        ] {
            let sql: String = sql;
            let refused = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                .execute(&owner)
                .await;
            assert!(refused.is_err(), "{sql}");
        }
        assert_eq!(schema::revert(&owner, 35).await.unwrap(), [36]);
        let kept: Vec<String> = sqlx::query_scalar("SELECT name FROM resource ORDER BY name")
            .fetch_all(&owner)
            .await
            .unwrap();
        assert_eq!(kept, ["farm", "srv"]);
        MIGRATOR.run_to(36, &owner).await.unwrap();
        let members: i64 = sqlx::query_scalar("SELECT count(*) FROM rdp_farm_member")
            .fetch_one(&owner)
            .await
            .unwrap();
        assert_eq!(members, 0);
        owner.close().await;
        db.drop_database().await;
    });
}

/// Migration 40: an account is local until said otherwise; the former
/// schema would send the gateways back to a local password, so an account
/// at the vault holds the return.
#[test]
fn an_account_at_the_vault_holds_the_return_to_schema_39() {
    block_on(async {
        let Some(db) = TestDb::create("an_account_at_the_vault_holds_the_return").await else {
            return;
        };
        let owner = db.owner_pool().await;
        MIGRATOR.run_to(39, &owner).await.unwrap();
        for sql in [
            "INSERT INTO gateway_group (id, name)
             VALUES ('22222222-2222-2222-2222-222222222222', 'lab')",
            "INSERT INTO resource (id, name, host, port, gateway_group, ssh_host_p256_public)
             VALUES ('44444444-4444-4444-4444-444444444444', 'srv', '10.0.0.2', 22,
                     '22222222-2222-2222-2222-222222222222', decode(repeat('04', 65), 'hex'))",
            "INSERT INTO target_account (id, resource_id, name)
             VALUES ('55555555-5555-5555-5555-555555555555',
                     '44444444-4444-4444-4444-444444444444', 'svc')",
        ] {
            sqlx::query(sql).execute(&owner).await.expect(sql);
        }
        MIGRATOR.run_to(40, &owner).await.unwrap();
        let set = |source: &str| {
            sqlx::query("UPDATE target_account SET secret_source = $1").bind(source.to_owned())
        };
        let source: String = sqlx::query_scalar("SELECT secret_source FROM target_account")
            .fetch_one(&owner)
            .await
            .unwrap();
        assert_eq!(source, "local");
        assert!(set("elsewhere").execute(&owner).await.is_err());
        set("vault").execute(&owner).await.unwrap();
        assert!(schema::revert(&owner, 39).await.is_err());
        // The refusal leaves no lock behind: another session of the same
        // pool would wait for it forever.
        let locks: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
              WHERE l.locktype = 'advisory' AND d.datname = current_database()",
        )
        .fetch_one(&owner)
        .await
        .unwrap();
        assert_eq!(locks, 0);
        set("local").execute(&owner).await.unwrap();
        assert_eq!(schema::revert(&owner, 39).await.unwrap(), [40]);
        owner.close().await;
        db.drop_database().await;
    });
}

/// What the core knows of the past starts with migration 35, and starts
/// again after a return to migration 34: what happened in between is not
/// known, and the core must not answer as if it were.
#[test]
fn a_history_of_the_rights_starts_with_its_migration() {
    block_on(async {
        let Some(db) = TestDb::create("a_history_of_the_rights_starts_with_its_migration").await
        else {
            return;
        };
        let owner = db.owner_pool().await;
        MIGRATOR.run_to(34, &owner).await.unwrap();
        for sql in [
            "INSERT INTO app_user (id, name, display_name)
             VALUES ('00000000-0000-4000-8000-000000000001', 'alice', 'Alice')",
            "INSERT INTO user_role (user_id, role, granted_at, granted_by)
             VALUES ('00000000-0000-4000-8000-000000000001', 'audit', now() - interval '9 days', 't'),
                    ('00000000-0000-4000-8000-000000000001', 'policy', now(), 't')",
        ] {
            sqlx::query(sql).execute(&owner).await.expect(sql);
        }
        let start = async || -> (bool, i64) {
            sqlx::query_as(
                "SELECT known_since > now() - interval '1 minute',
                        (extract(epoch FROM known_since) * 1000000)::bigint
                 FROM access_history_start",
            )
            .fetch_one(&owner)
            .await
            .unwrap()
        };
        let past = async || -> Vec<(String, Option<String>, bool)> {
            sqlx::query_as(
                "SELECT kind, value, started_at < now() - interval '8 days' FROM access_history
                 ORDER BY id",
            )
            .fetch_all(&owner)
            .await
            .unwrap()
        };
        let revoke = async |role: &str| {
            sqlx::query("DELETE FROM user_role WHERE role = $1")
                .bind(role)
                .execute(&owner)
                .await
                .unwrap();
        };
        MIGRATOR.run_to(35, &owner).await.unwrap();
        let (recent, first) = start().await;
        assert!(recent);
        // The date a role was granted before the migration is kept.
        revoke("audit").await;
        assert_eq!(
            past().await,
            [("user_role".to_owned(), Some("audit".to_owned()), true)]
        );
        schema::revert(&owner, 34).await.unwrap();
        revoke("policy").await;
        MIGRATOR.run_to(35, &owner).await.unwrap();
        let (_, second) = start().await;
        assert!(second > first);
        assert_eq!(past().await, []);
        owner.close().await;
        db.drop_database().await;
    });
}

/// Going back below migration 39 must not give back what was suspended:
/// each suspension becomes a refusal of the same access, for the same
/// person only.
#[test]
fn a_suspended_right_stays_refused_after_a_rollback() {
    block_on(async {
        let Some(db) = TestDb::create("a_suspended_right_stays_refused_after_a_rollback").await
        else {
            return;
        };
        let owner = db.owner_pool().await;
        MIGRATOR.run_to(39, &owner).await.unwrap();
        sqlx::raw_sql(
            "INSERT INTO app_user (id, name, display_name)
             VALUES ('00000000-0000-4000-8000-000000000001', 'alice', 'Alice'),
                    ('00000000-0000-4000-8000-000000000002', 'bob', 'Bob');
             INSERT INTO user_group (id, name)
             VALUES ('00000000-0000-4000-8000-000000000003', 'ops');
             INSERT INTO account_group (id, name, created_by)
             VALUES ('00000000-0000-4000-8000-000000000004', 'servers', 't');
             INSERT INTO access_rule (id, user_group_id, account_group_id, protocols, effect,
                                      functions, max_session_secs, valid_from, valid_until,
                                      created_by)
             SELECT id::uuid, '00000000-0000-4000-8000-000000000003',
                    '00000000-0000-4000-8000-000000000004', '{ssh,rdp}', 'allow', '{}', 3600, since,
                    until, 't'
               FROM (VALUES ('00000000-0000-4000-8000-000000000005', 3990000000, 4000000000),
                            ('00000000-0000-4000-8000-000000000006', 1, 1000)) AS r (id, since, until);
             INSERT INTO right_suspension (user_id, rule_id, origin, suspended_at)
             SELECT '00000000-0000-4000-8000-000000000001', id, 'expiry', 500 FROM access_rule",
        )
        .execute(&owner)
        .await
        .unwrap();
        schema::revert(&owner, 38).await.unwrap();
        let denied: Vec<(String, String, Vec<String>, i64, i64)> = sqlx::query_as(
            "SELECT user_id::text, account_group_id::text, protocols, valid_from, valid_until
             FROM access_rule WHERE effect = 'deny' AND created_by = 'migration:39'",
        )
        .fetch_all(&owner)
        .await
        .unwrap();
        // One that had ended needs none.
        assert_eq!(
            denied,
            [(
                "00000000-0000-4000-8000-000000000001".to_owned(),
                "00000000-0000-4000-8000-000000000004".to_owned(),
                vec!["ssh".to_owned(), "rdp".to_owned()],
                500,
                4_000_000_000
            )]
        );
        MIGRATOR.run_to(39, &owner).await.unwrap();
        owner.close().await;
        db.drop_database().await;
    });
}

/// A return to schema 59 opens nothing that schema 60 kept closed: a rule
/// on request is revoked, a rule without end ends, and what someone decided
/// on their own right stays written.
#[test]
fn reverting_the_rights_on_request_never_widens_them() {
    block_on(async {
        let Some(db) = TestDb::create("reverting_the_rights_on_request_never_widens").await else {
            return;
        };
        db.migrate().await;
        let owner = db.owner_pool().await;
        sqlx::raw_sql(
            "INSERT INTO app_user (id, name, display_name)
             VALUES ('00000000-0000-4000-8000-000000000001', 'alice', 'Alice');
             INSERT INTO account_group (id, name, created_by)
             VALUES ('00000000-0000-4000-8000-000000000004', 'servers', 't');
             INSERT INTO access_rule (id, user_id, account_group_id, protocols, effect, functions,
                                      max_session_secs, valid_from, valid_until, created_by,
                                      on_request)
             SELECT id::uuid, '00000000-0000-4000-8000-000000000001',
                    '00000000-0000-4000-8000-000000000004', '{ssh}', 'allow', '{}', 3600, 1000,
                    until, 't', asked
               FROM (VALUES ('00000000-0000-4000-8000-000000000005', 253402300799, false),
                            ('00000000-0000-4000-8000-000000000006', 2000, true)) AS r (id, until,
                                                                                        asked);
             INSERT INTO review_campaign (id, opened_at, opened_by, deadline_at, named_reviewers,
                                          self_review)
             VALUES ('00000000-0000-4000-8000-000000000007', 1000, 't', 700000, false, true);
             INSERT INTO review_item (campaign_id, user_id, rule_id)
             VALUES ('00000000-0000-4000-8000-000000000007',
                     '00000000-0000-4000-8000-000000000001',
                     '00000000-0000-4000-8000-000000000005');
             UPDATE review_campaign SET state = 'open';
             UPDATE review_item SET decision = 'confirmed', decided_at = 1500, decided_by = user_id",
        )
        .execute(&owner)
        .await
        .unwrap();
        schema::revert(&owner, 59).await.unwrap();
        let rules: Vec<(i64, bool)> = sqlx::query_as(
            "SELECT valid_until, revoked_at IS NOT NULL FROM access_rule ORDER BY id",
        )
        .fetch_all(&owner)
        .await
        .unwrap();
        assert_eq!(rules, [(1000 + 31_622_400, false), (2000, true)]);
        let own: i64 =
            sqlx::query_scalar("SELECT count(*) FROM review_item WHERE decided_by = user_id")
                .fetch_one(&owner)
                .await
                .unwrap();
        assert_eq!(own, 1);
        MIGRATOR.run(&owner).await.unwrap();
        owner.close().await;
        db.drop_database().await;
    });
}
