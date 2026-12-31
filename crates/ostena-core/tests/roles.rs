//! The separate roles of the database (ADR-0011): what the service role
//! `ostena_app` may do, and above all what it may not (see `common/mod.rs`
//! for the environment).

#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use common::{TestDb, block_on};
use ostena_common::config::{DatabaseConfig, Mode};
use ostena_core::db::{self, APP_ROLE, OWNER_ROLE, Role};
use ostena_core::roles::{self, Logins};
use ostena_core::{audit, schema};
use sqlx::PgPool;

/// The audit chain (ADR-0012).
const AUDIT_TABLES: [&str; 2] = ["audit_record", "audit_head"];

/// Every privilege of `ostena_app` on the objects of the schema, table by
/// table: a privilege granted beyond this list fails the test, as does a
/// table forgotten by a migration. Column privileges are `table.column`.
const EXPECTED: &[(&str, &[&str])] = &[
    ("_sqlx_migrations", &["SELECT"]),
    ("access_grant", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    // The history of the rights is written by its triggers only (ADR-0040).
    ("access_history", &["SELECT"]),
    ("access_history_start", &["SELECT"]),
    ("access_history_start.known_since", &["UPDATE"]),
    ("access_request", &["DELETE", "INSERT", "SELECT"]),
    ("access_request.approvals_required", &["UPDATE"]),
    ("access_request.decided_at", &["UPDATE"]),
    ("access_request.decided_by", &["UPDATE"]),
    ("access_request.decision_reason", &["UPDATE"]),
    ("access_request.ended_at", &["UPDATE"]),
    ("access_request.reason", &["UPDATE"]),
    ("access_request.state", &["UPDATE"]),
    ("access_request.ticket", &["UPDATE"]),
    ("access_request_approval", &["INSERT", "SELECT"]),
    ("access_request_approval.reason", &["UPDATE"]),
    ("access_rule", &["DELETE", "INSERT", "SELECT"]),
    ("access_rule.revoked_at", &["UPDATE"]),
    ("access_rule.revoked_by", &["UPDATE"]),
    ("access_schedule", &["INSERT", "SELECT"]),
    ("source_network", &["INSERT", "SELECT"]),
    ("access_schedule_slot", &["INSERT", "SELECT"]),
    ("account_group", &["INSERT", "SELECT"]),
    ("account_group_member", &["DELETE", "INSERT", "SELECT"]),
    ("access_right", &["DELETE", "INSERT", "SELECT"]),
    ("access_right.revoked_at", &["UPDATE"]),
    ("access_right.revoked_by", &["UPDATE"]),
    ("access_session", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    ("admin_permission", &["SELECT"]),
    ("agent", &["INSERT", "SELECT", "UPDATE"]),
    ("agent_certificate", &["INSERT", "SELECT", "UPDATE"]),
    ("agent_release", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    (
        "agent_release_chunk",
        &["DELETE", "INSERT", "SELECT", "UPDATE"],
    ),
    ("agent_update", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    (
        "alert_destination",
        &["DELETE", "INSERT", "SELECT", "UPDATE"],
    ),
    ("alert_expiry", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    ("agent_ssh", &["INSERT", "SELECT", "UPDATE"]),
    ("approval_requirement", &["DELETE", "INSERT", "SELECT"]),
    ("approval_requirement.approvals", &["UPDATE"]),
    ("approval_requirement.set_at", &["UPDATE"]),
    ("approval_requirement.set_by", &["UPDATE"]),
    ("approval_requirement.ticket_required", &["UPDATE"]),
    ("app_user", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    ("audit_head", &["INSERT", "SELECT"]),
    ("supervision_requirement", &["DELETE", "INSERT", "SELECT"]),
    // The review of the rights (ADR-0040): neither a list, nor a decision
    // made, nor the date of a use can be changed.
    ("dormant_right", &["DELETE", "INSERT", "SELECT"]),
    ("held_right", &["SELECT"]),
    // What the pages of the rights list (ADR-0058).
    ("listed_right", &["SELECT"]),
    ("review_campaign", &["DELETE", "INSERT", "SELECT"]),
    ("review_campaign.closed_at", &["UPDATE"]),
    ("review_campaign.deadline_at", &["UPDATE"]),
    ("review_campaign.notice", &["UPDATE"]),
    ("review_campaign.postponed", &["UPDATE"]),
    ("review_campaign.state", &["UPDATE"]),
    ("review_item", &["DELETE", "INSERT", "SELECT"]),
    ("review_item.decided_at", &["UPDATE"]),
    ("review_item.decided_by", &["UPDATE"]),
    ("review_item.decision", &["UPDATE"]),
    ("review_reviewer", &["DELETE", "INSERT", "SELECT"]),
    ("review_schedule", &["INSERT", "SELECT"]),
    ("review_schedule.handled_at", &["UPDATE"]),
    ("right_activity", &["DELETE", "SELECT"]),
    ("right_activity.kept_day", &["INSERT", "UPDATE"]),
    ("right_activity.right_id", &["INSERT"]),
    ("right_activity.rule_id", &["INSERT"]),
    ("right_activity.user_id", &["INSERT"]),
    ("right_activity_start", &["SELECT"]),
    ("right_suspension", &["DELETE", "INSERT", "SELECT"]),
    ("audit_name", &["DELETE", "INSERT", "SELECT"]),
    ("audit_name.last_seq", &["UPDATE"]),
    ("audit_record", &["INSERT", "SELECT"]),
    // The active node (ADR-0041); « solo » is declared by the superuser.
    ("core_activation", &["INSERT", "SELECT", "UPDATE"]),
    ("pair_mode", &["SELECT"]),
    // Emergency accesses (ADR-0039): neither who, what, when nor under which
    // rule; the texts go with an erased account (trigger).
    ("emergency_access", &["DELETE", "INSERT", "SELECT"]),
    ("emergency_access.ended_at", &["UPDATE"]),
    ("emergency_access.ended_by", &["UPDATE"]),
    ("emergency_access.next_notice_at", &["UPDATE"]),
    ("emergency_access.notices", &["UPDATE"]),
    ("emergency_access.reason", &["UPDATE"]),
    ("emergency_access.review_note", &["UPDATE"]),
    ("emergency_access.reviewed_at", &["UPDATE"]),
    ("emergency_access.reviewed_by", &["UPDATE"]),
    ("emergency_access.ticket", &["UPDATE"]),
    ("emergency_access.verdict", &["UPDATE"]),
    // Passwords of the vault shown (ADR-0038): neither who, what nor when;
    // the texts go with an erased account (trigger).
    ("password_checkout", &["DELETE", "INSERT", "SELECT"]),
    ("password_checkout.approvals_required", &["UPDATE"]),
    ("password_checkout.denial_reason", &["UPDATE"]),
    ("password_checkout.denied_by", &["UPDATE"]),
    ("password_checkout.ended_at", &["UPDATE"]),
    ("password_checkout.expires_at", &["UPDATE"]),
    ("password_checkout.ordered_at", &["UPDATE"]),
    ("password_checkout.reason", &["UPDATE"]),
    ("password_checkout.rotates_at", &["UPDATE"]),
    ("password_checkout.sheet_id", &["UPDATE"]),
    ("password_checkout.sheet_version", &["UPDATE"]),
    ("password_checkout.state", &["UPDATE"]),
    ("password_checkout.ticket", &["UPDATE"]),
    ("password_checkout_approval", &["INSERT", "SELECT"]),
    ("password_checkout_approval.reason", &["UPDATE"]),
    (
        "device_authorization",
        &["DELETE", "INSERT", "SELECT", "UPDATE"],
    ),
    ("enrollment_token", &["INSERT", "SELECT", "UPDATE"]),
    ("federated_flow", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    ("federated_replay", &["DELETE", "INSERT", "SELECT"]),
    ("federation_assertion", &["DELETE", "INSERT", "SELECT"]),
    ("federation_certificate", &["INSERT", "SELECT"]),
    // An application never changes its addresses: declared again (ADR-0047).
    ("federation_client", &["INSERT", "SELECT"]),
    ("federation_client.key_p256", &["UPDATE"]),
    ("federation_client.removed_at", &["UPDATE"]),
    ("federation_client.request_key", &["UPDATE"]),
    ("federation_client.secret_sha256", &["UPDATE"]),
    ("federation_code", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    ("federation_request", &["DELETE", "INSERT", "SELECT"]),
    ("federation_response", &["DELETE", "INSERT", "SELECT"]),
    (
        "federation_session",
        &["DELETE", "INSERT", "SELECT", "UPDATE"],
    ),
    ("gateway_group", &["INSERT", "SELECT", "UPDATE"]),
    ("gateway_ticket", &["INSERT", "SELECT", "UPDATE"]),
    ("grant_key", &["INSERT", "SELECT", "UPDATE"]),
    ("grant_hybrid_key", &["INSERT", "SELECT", "UPDATE"]),
    ("grant_key_set", &["INSERT", "SELECT", "UPDATE"]),
    ("login_session", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    ("retention_hold", &["DELETE", "INSERT", "SELECT"]),
    ("policy_version", &["SELECT", "UPDATE"]),
    ("push_version", &["USAGE"]),
    // The hosts of a farm (ADR-0042); their name never changes.
    ("rdp_farm_member", &["DELETE", "INSERT", "SELECT"]),
    ("rdp_farm_member.certificate_sha256", &["UPDATE"]),
    // SCIM (ADR-0040, section 9): no right to rename a client, to move it to
    // another source, nor to change a digest.
    ("scim_client", &["INSERT", "SELECT"]),
    ("scim_client.extra_departures", &["UPDATE"]),
    ("scim_client.extra_until", &["UPDATE"]),
    ("scim_client.revoked_at", &["UPDATE"]),
    ("scim_client.revoked_by", &["UPDATE"]),
    ("scim_token", &["DELETE", "INSERT", "SELECT"]),
    ("scim_token.expires_at", &["UPDATE"]),
    ("scim_user", &["DELETE", "INSERT", "SELECT"]),
    ("scim_user.user_name", &["UPDATE"]),
    ("scim_user.departed_at", &["UPDATE"]),
    ("scim_user.deleted_at", &["UPDATE"]),
    ("scim_group", &["DELETE", "INSERT", "SELECT"]),
    ("scim_group.display_name", &["UPDATE"]),
    ("scim_group.external_id", &["UPDATE"]),
    // A destination is changed, and deleted when it never served (ADR-0054).
    ("resource", &["DELETE", "INSERT", "SELECT"]),
    ("resource.gateway_group", &["UPDATE"]),
    ("resource.host", &["UPDATE"]),
    ("resource.port", &["UPDATE"]),
    ("resource.rdp_certificate_sha256", &["UPDATE"]),
    ("resource.rdp_mode", &["UPDATE"]),
    ("resource.rdp_port", &["UPDATE"]),
    ("resource.rdp_target_name", &["UPDATE"]),
    ("resource.ssh_host_p256_public", &["UPDATE"]),
    ("resource.vnc_certificate_sha256", &["UPDATE"]),
    ("resource.vnc_credentials", &["UPDATE"]),
    ("resource.vnc_legacy", &["UPDATE"]),
    ("resource.vnc_port", &["UPDATE"]),
    ("resource.vnc_security", &["UPDATE"]),
    ("resource.vnc_target_name", &["UPDATE"]),
    ("resource.web_auth", &["UPDATE"]),
    ("resource.web_auth_params", &["UPDATE"]),
    ("resource.web_mode", &["UPDATE"]),
    ("resource.web_origins", &["UPDATE"]),
    ("resource.web_paths", &["UPDATE"]),
    ("resource.web_spki_sha256", &["UPDATE"]),
    ("resource.web_tls12", &["UPDATE"]),
    ("resource.disabled_at", &["UPDATE"]),
    ("resource.rdp_load_balance_info", &["UPDATE"]),
    ("resource.rdp_remote_app", &["UPDATE"]),
    ("resource.rdp_remote_app_arguments", &["UPDATE"]),
    ("resource.rdp_target_ends_sessions", &["UPDATE"]),
    ("resource.time_zone", &["UPDATE"]),
    ("resource.display_name", &["UPDATE"]),
    ("recording_peer", &["INSERT", "SELECT", "UPDATE"]),
    ("search_passage", &["DELETE", "INSERT", "SELECT"]),
    ("search_period", &["SELECT"]),
    ("search_period.wrapped_key", &["UPDATE"]),
    ("search_period.key_kid", &["UPDATE"]),
    (
        "session_transcript",
        &["DELETE", "INSERT", "SELECT", "UPDATE"],
    ),
    ("transcript_segment", &["INSERT", "SELECT", "UPDATE"]),
    ("target_account", &["DELETE", "INSERT", "SELECT"]),
    ("target_account.disabled_at", &["UPDATE"]),
    ("target_account.secret_source", &["UPDATE"]),
    ("user_administration", &["SELECT"]),
    ("user_credential", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    ("user_group", &["INSERT", "SELECT"]),
    ("user_group_member", &["DELETE", "INSERT", "SELECT"]),
    // A link serves once, or is replaced (ADR-0052).
    ("user_invitation", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    ("user_role", &["DELETE", "INSERT", "SELECT"]),
    ("user_role.accepted", &["UPDATE"]),
    ("user_role.account_group_id", &["UPDATE"]),
    ("user_role.granted_by", &["UPDATE"]),
    ("user_role.permissions", &["UPDATE"]),
    ("user_role.user_group_id", &["UPDATE"]),
    ("user_role.valid_until", &["UPDATE"]),
    // Portal sessions that go on over another core (ADR-0041, section 9):
    // digests only.
    ("web_app_cookie", &["INSERT", "SELECT", "UPDATE"]),
    ("web_app_session", &["DELETE", "INSERT", "SELECT"]),
    ("web_session", &["DELETE", "INSERT", "SELECT", "UPDATE"]),
    (
        "webauthn_credential",
        &["DELETE", "INSERT", "SELECT", "UPDATE"],
    ),
];

/// The privileges of `grantee` (a role name, or `PUBLIC`) on the objects of
/// the schema, as `object privilege` lines.
async fn privileges(pool: &PgPool, grantee: &str) -> Vec<String> {
    sqlx::query_scalar(
        "WITH g AS (SELECT CASE WHEN $1 = 'PUBLIC' THEN 0::oid
                                ELSE (SELECT oid FROM pg_roles WHERE rolname = $1) END AS oid)
         SELECT c.relname || ' ' || a.privilege_type
           FROM pg_class c, aclexplode(c.relacl) a, g
          WHERE c.relnamespace = 'public'::regnamespace AND a.grantee = g.oid
         UNION ALL
         SELECT c.relname || '.' || att.attname || ' ' || a.privilege_type
           FROM pg_attribute att JOIN pg_class c ON c.oid = att.attrelid,
                aclexplode(att.attacl) a, g
          WHERE c.relnamespace = 'public'::regnamespace AND a.grantee = g.oid
         ORDER BY 1",
    )
    .bind(grantee)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn migrated(test: &str) -> Option<TestDb> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    Some(db)
}

#[test]
fn the_service_role_cannot_change_or_remove_audit_records() {
    block_on(async {
        let Some(db) = migrated("the_service_role_cannot_change_or_remove_audit_records").await
        else {
            return;
        };
        let app = db.pool().await;
        // A chain to change: genesis and one record, written as the service.
        audit::ensure_genesis(&app).await.unwrap();
        audit::record_migration(&app, &[6], 6, false).await.unwrap();

        // In the catalog: none of these rights, on the table or a column,
        // directly or through a role, and not the owner.
        let granted: Vec<String> = sqlx::query_scalar(
            "SELECT t || ' ' || p
               FROM unnest($1::text[]) t,
                    unnest(ARRAY['UPDATE', 'DELETE', 'TRUNCATE', 'TRIGGER', 'REFERENCES']) p
              WHERE has_table_privilege($2, t, p)
                 OR (p IN ('UPDATE', 'REFERENCES') AND has_any_column_privilege($2, t, p))
                 OR pg_has_role($2, (SELECT tableowner FROM pg_tables WHERE tablename = t), 'USAGE')",
        )
        .bind(&AUDIT_TABLES[..])
        .bind(APP_ROLE)
        .fetch_all(&app)
        .await
        .unwrap();
        assert_eq!(granted, Vec::<String>::new());

        // In practice: refused by the privileges, before the append-only
        // triggers (whose message says « en ajout seul ») are even reached.
        for sql in [
            "UPDATE audit_record SET event = 'x.y' WHERE seq = 1",
            "UPDATE audit_record SET event = 'x.y' WHERE false",
            "DELETE FROM audit_record WHERE seq = 2",
            "DELETE FROM audit_record WHERE false",
            "TRUNCATE audit_record CASCADE",
            "UPDATE audit_head SET record_seq = 1",
            "DELETE FROM audit_head",
            "TRUNCATE audit_head",
            "ALTER TABLE audit_record DISABLE TRIGGER USER",
            "ALTER TABLE audit_head DISABLE TRIGGER audit_head_append_only",
            "DROP TRIGGER audit_record_append_only ON audit_record",
            "DROP TABLE audit_head",
            "CREATE TABLE audit_shadow (seq bigint)",
            "CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN RETURN NEW; END; $$",
        ] {
            let e = sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&app)
                .await
                .unwrap_err();
            let d = e.as_database_error().unwrap();
            assert_eq!(d.code().as_deref(), Some("42501"), "{sql}: {e}");
            assert!(!e.to_string().contains("ajout seul"), "{sql}: {e}");
        }
        let records: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_record")
            .fetch_one(&app)
            .await
            .unwrap();
        assert_eq!(records, 2);
        app.close().await;
        db.drop_database().await;
    });
}

#[test]
fn the_service_role_has_exactly_the_listed_privileges() {
    block_on(async {
        let Some(db) = migrated("the_service_role_has_exactly_the_listed_privileges").await else {
            return;
        };
        let owner = db.owner_pool().await;
        let mut expected: Vec<String> = EXPECTED
            .iter()
            .flat_map(|(object, rights)| rights.iter().map(move |r| format!("{object} {r}")))
            .collect();
        expected.sort();
        assert_eq!(privileges(&owner, APP_ROLE).await, expected);
        // Nothing for PUBLIC.
        assert_eq!(privileges(&owner, "PUBLIC").await, Vec::<String>::new());
        // Everything belongs to the owner role: tables, sequence, functions,
        // and the database.
        let others: Vec<String> = sqlx::query_scalar(
            "SELECT relname::text FROM pg_class
              WHERE relnamespace = 'public'::regnamespace AND relowner <> $1::regrole
             UNION ALL
             SELECT proname::text FROM pg_proc
              WHERE pronamespace = 'public'::regnamespace AND proowner <> $1::regrole
             UNION ALL
             SELECT datname::text FROM pg_database
              WHERE datname = current_database() AND datdba <> $1::regrole",
        )
        .bind(OWNER_ROLE)
        .fetch_all(&owner)
        .await
        .unwrap();
        assert_eq!(others, Vec::<String>::new());
        roles::check_service(&owner).await.unwrap();

        // One right too many on the audit chain: the core refuses to start.
        db.execute("GRANT DELETE ON audit_head TO ostena_app").await;
        let e = roles::check_service(&owner).await.unwrap_err();
        assert_eq!(e.code(), "CORE-E013");
        assert!(e.to_string().contains("audit_head DELETE"), "{e}");
        owner.close().await;
        db.drop_database().await;
    });
}

#[test]
fn production_refuses_weak_login_roles() {
    block_on(async {
        let Some(db) = migrated("production_refuses_weak_login_roles").await else {
            return;
        };
        let login = db.login_pool().await;
        let user = db.config.user.clone();
        // The test account plays both login roles: refused in production,
        // tolerated (and logged) in development.
        let single = Logins {
            service: &user,
            migration: &user,
        };
        let e = roles::enforce(&login, single, Mode::Production)
            .await
            .unwrap_err();
        assert_eq!(e.code(), "CORE-E014");
        assert!(
            e.to_string().contains("sert au service et aux migrations"),
            "{e}"
        );
        roles::enforce(&login, single, Mode::Development)
            .await
            .unwrap();

        // A service account of its own, member of ostena_app only, not a
        // superuser: accepted in production.
        let suffix: [u8; 4] = ostena_crypto::rand::array().unwrap();
        let service = suffix
            .iter()
            .fold(String::from("ostena_test_svc_"), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
        let logins = Logins {
            service: &service,
            migration: &user,
        };
        roles::init_cluster(&login, logins).await.unwrap();
        roles::enforce(&login, logins, Mode::Production)
            .await
            .unwrap();
        // Made a member of the owner role: refused again.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT {OWNER_ROLE} TO {service}"
        )))
        .execute(&login)
        .await
        .unwrap();
        let e = roles::enforce(&login, logins, Mode::Production)
            .await
            .unwrap_err();
        assert!(e.to_string().contains(OWNER_ROLE), "{e}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE {service}")))
            .execute(&login)
            .await
            .unwrap();
        login.close().await;
        db.drop_database().await;
    });
}

#[test]
fn login_roles_only_take_their_group_role() {
    block_on(async {
        let Some(db) = migrated("login_roles_only_take_their_group_role").await else {
            return;
        };
        // Without SET ROLE, a login role holds nothing (INHERIT FALSE)…
        let login = db.login_pool().await;
        let inherited: Vec<bool> = sqlx::query_scalar(
            "SELECT inherit_option FROM pg_auth_members
              WHERE member = (SELECT oid FROM pg_roles WHERE rolname = session_user)
                AND roleid IN ($1::regrole, $2::regrole)",
        )
        .bind(OWNER_ROLE)
        .bind(APP_ROLE)
        .fetch_all(&login)
        .await
        .unwrap();
        assert!(inherited.iter().all(|i| !i), "{inherited:?}");
        login.close().await;
        // …and the group roles cannot log in.
        let owner = db.owner_pool().await;
        let can_login: Vec<bool> =
            sqlx::query_scalar("SELECT rolcanlogin FROM pg_roles WHERE rolname IN ($1, $2)")
                .bind(OWNER_ROLE)
                .bind(APP_ROLE)
                .fetch_all(&owner)
                .await
                .unwrap();
        assert_eq!(can_login, [false, false]);
        // The test role plays both login roles: reported as a weakness.
        let user = db.config.user.clone();
        let weak = roles::weaknesses(
            &owner,
            Logins {
                service: &user,
                migration: &user,
            },
        )
        .await
        .unwrap();
        assert!(
            weak[0].contains("sert au service et aux migrations"),
            "{weak:?}"
        );
        // Setting up the roles again changes nothing.
        let changes = roles::init_cluster(
            &db.login_pool().await,
            Logins {
                service: &user,
                migration: &user,
            },
        )
        .await
        .unwrap();
        assert_eq!(changes, Vec::<String>::new());
        assert_eq!(
            schema::state(&owner).await.unwrap(),
            schema::SchemaState::UpToDate
        );
        owner.close().await;
        db.drop_database().await;
    });
}

#[test]
fn db_init_takes_over_an_m1_database() {
    block_on(async {
        let Some(db) = TestDb::create("db_init_takes_over_an_m1_database").await else {
            return;
        };
        let login = db.login_pool().await;
        let superuser: bool =
            sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = session_user")
                .fetch_one(&login)
                .await
                .unwrap();
        if !superuser {
            // REASSIGN OWNED needs the privileges of both roles.
            eprintln!(
                "db_init_takes_over_an_m1_database : sauté (rôle de test non superutilisateur)"
            );
            login.close().await;
            db.drop_database().await;
            return;
        }
        // An M1 database: owned by the service account, which applied the
        // M1 migrations itself and wrote rows.
        let user = db.config.user.clone();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER DATABASE {} OWNER TO \"{user}\"",
            db.config.name
        )))
        .execute(&login)
        .await
        .unwrap();
        schema::MIGRATOR
            .run_to(schema::revert_floor(), &login)
            .await
            .unwrap();
        audit::ensure_genesis(&login).await.unwrap();
        let logins = Logins {
            service: &user,
            migration: &user,
        };

        // ostena core db init: the database, then the objects.
        let cluster = DatabaseConfig {
            name: "postgres".into(),
            ..db.config.clone()
        };
        let postgres = db::connect(&cluster, db.mode, Role::Login).await.unwrap();
        let changes = roles::init_database(&postgres, &db.config.name, logins)
            .await
            .unwrap();
        assert!(changes[0].contains("propriété passée"), "{changes:?}");
        postgres.close().await;
        let changes = roles::adopt_m1_objects(&login, &user).await.unwrap();
        assert!(changes[0].contains("installation M1"), "{changes:?}");
        assert_eq!(
            roles::adopt_m1_objects(&login, &user).await.unwrap(),
            Vec::<String>::new()
        );
        login.close().await;

        // ostena core migrate, then the service starts on the M1 rows.
        db.migrate().await;
        let app = db.pool().await;
        roles::check_service(&app).await.unwrap();
        schema::require_up_to_date(&app).await.unwrap();
        let records: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_record")
            .fetch_one(&app)
            .await
            .unwrap();
        assert_eq!(records, 1);
        audit::record_migration(&app, &[6], 6, false).await.unwrap();
        app.close().await;
        db.drop_database().await;
    });
}
