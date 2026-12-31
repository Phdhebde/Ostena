//! Who had access to what at a past instant (ADR-0040), against PostgreSQL
//! (see `common/mod.rs` for the environment).
//!
//! - The history is written by the database: the service reads it, and can
//!   neither write, change nor delete it, nor choose the dates of what is
//!   still in place.
//! - `POST /v1/audit/access-at`: the audit role only, and each reading is
//!   recorded.
//! - The purge, the erasure of an account and the export of a person cover
//!   it; an instant before the history is unknown, never empty.
//! - **Consistency**: random changes over simulated months, then at many
//!   instants the answers are compared with the state rebuilt, by this test
//!   alone, from the exported audit chain.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{TestDb, block_on};
use ostena_audit::{ExportReader, Frame, Record, Value, field};
use ostena_common::api::approval::NewAccessRequest;
use ostena_common::api::history::{
    AccessAt, AccessAtRequest, AccessQuestion, EntryAt, StateAt, access_at_message,
};
use ostena_common::api::login::{LoginRequest, LoginResponse};
use ostena_common::api::portal::{Protocol as WireProtocol, RdpMode, WebAuth, WebMode};
use ostena_common::api::web::Role;
use ostena_common::config::{CoreLoginConfig, CoreRetentionConfig};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_common::ticket::TicketFormat;
use ostena_core::api::{ApiCode, Authenticator};
use ostena_core::approval::{Approval, ApprovalCode, ApprovalError, Approvals};
use ostena_core::audit::{self, ManualClock, Recorder};
use ostena_core::authn::PgAuthenticator;
use ostena_core::credential::{self, TotpKey};
use ostena_core::functions::Functions;
use ostena_core::history::{self, Built};
use ostena_core::identity::federated::{Asserted, provision};
use ostena_core::inventory::{
    self, Admin, NewNetwork, NewRule, NewSchedule, NewTarget, RdpSettings, Requirement,
    RequirementScope, RuleEffect, RuleSubject, RuleTarget, WebSettings,
};
use ostena_core::policy::Policies;
use ostena_core::retention::Retention;
use ostena_core::review;
use ostena_core::ssh_ca::SshAuthorities;
use ostena_core::testing::read_records;
use ostena_core::{erasure, user_export};
use ostena_crypto::p256::SigningKey;
use ostena_crypto::totp::{TotpAlgorithm, step_at};
use ostena_policy::roles::Separation;
use ostena_policy::schedule::parse_slot;
use ostena_policy::{
    AccountGroupId, AccountId, CompiledPolicy, Decision, Effect, NetworkId, Origin, Prefix,
    Protocol, Protocols, Request, Rule, RuleId, Schedule, ScheduleId, Snapshot, SourceNetwork,
    Subject, Target, UserGroupId, UserId,
};
use ostena_tunnel::Uuid;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};
use sqlx::PgPool;

const DAY: u64 = 86_400;
const PASSWORD: &str = "correct horse battery";

fn now() -> u64 {
    ostena_grant::unix_now()
}

fn secret(text: &str) -> SecretString {
    SecretString::from(text.to_owned())
}

fn who(user: &str, at: u64) -> AccessQuestion {
    AccessQuestion {
        at,
        user: Some(user.into()),
        resource: None,
        account: None,
        refused: true,
    }
}

fn on(resource: &str, at: u64) -> AccessQuestion {
    AccessQuestion {
        at,
        user: None,
        resource: Some(resource.into()),
        account: None,
        refused: true,
    }
}

async fn answer(pool: &PgPool, question: &AccessQuestion) -> AccessAt {
    match history::build(pool, question, now()).await.unwrap() {
        Built::Done(answer) => answer.content,
        other => panic!("{question:?}: {other:?}"),
    }
}

/// The tables whose dates the tests move.
const DATED: [&str; 12] = [
    "app_user",
    "user_group_member",
    "account_group_member",
    "user_role",
    "approval_requirement",
    "resource",
    "target_account",
    "access_right",
    "access_rule",
    "right_suspension",
    "access_history",
    "access_history_start",
];

/// Runs `sql` as the owner of the schema, triggers off: the only way to
/// move the dates of the past, for the tests.
async fn behind(owner: &PgPool, sql: &str) {
    let triggers = |what: &str| {
        DATED
            .map(|t| format!("ALTER TABLE {t} {what} TRIGGER USER;"))
            .concat()
    };
    let mut tx = owner.begin().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "{}{sql};{}",
        triggers("DISABLE"),
        triggers("ENABLE")
    )))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `alice` and `bob`, `srv` with the accounts `root` and `app`, the group of
/// accounts `servers`.
async fn small(pool: &PgPool) {
    audit::ensure_genesis(pool).await.unwrap();
    inventory::create_group(pool, None, "lab", &[])
        .await
        .unwrap();
    for user in ["alice", "bob"] {
        inventory::add_user(pool, user, user).await.unwrap();
    }
    let key = SigningKey::generate().unwrap().0.verifying_key();
    inventory::add_resource(pool, "srv", "srv.lab", 22, "lab", &key)
        .await
        .unwrap();
    for account in ["root", "app"] {
        inventory::add_account(pool, "srv", account).await.unwrap();
    }
    inventory::create_account_group(pool, "servers")
        .await
        .unwrap();
}

fn allow<'a>(subject: RuleSubject<'a>, target: RuleTarget<'a>, until: u64) -> NewRule<'a> {
    NewRule {
        subject,
        target,
        protocols: vec![Protocol::Ssh],
        effect: RuleEffect::Allow {
            functions: Functions::NONE,
            max_session_secs: 3600,
            max_file_mib: None,
            emergency_secs: None,
        },
        valid_until: Some(until),
        schedule: None,
        network: None,
        on_request: false,
    }
}

/// The service appends to the history by what it changes, and rewrites
/// nothing: neither the periods, nor the dates of what is in place.
#[test]
fn the_service_does_not_rewrite_the_past() {
    block_on(async {
        let Some(db) = TestDb::create("the_service_does_not_rewrite_the_past").await else {
            return;
        };
        db.migrate().await;
        let pool = db.pool().await;
        small(&pool).await;
        inventory::grant_role(&pool, "alice", Role::Policy, Separation::Strict)
            .await
            .unwrap();
        inventory::revoke_role(&pool, "alice", Role::Policy)
            .await
            .unwrap();
        let right = inventory::grant_right(
            &pool,
            "bob",
            "srv",
            "root",
            now() + DAY,
            3600,
            Functions::NONE,
            None,
        )
        .await
        .unwrap();
        inventory::revoke_right(&pool, right).await.unwrap();
        let rule = inventory::create_rule(
            &pool,
            &allow(
                RuleSubject::User("bob"),
                RuleTarget::Group("servers"),
                now() + DAY,
            ),
        )
        .await
        .unwrap();
        inventory::revoke_rule(&pool, rule).await.unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM access_history").await, 1);
        for sql in [
            "INSERT INTO access_history (kind, subject, value, started_at, ended_at)
             VALUES ('user_role', gen_random_uuid(), 'audit', now(), now())",
            "UPDATE access_history SET ended_at = now() + interval '1 day'",
            "DELETE FROM access_history",
            "TRUNCATE access_history",
            "ALTER TABLE user_role DISABLE TRIGGER ALL",
            "DELETE FROM access_history_start",
            "INSERT INTO access_history_start (known_since) VALUES (now())",
            "UPDATE access_history_start SET last_erasure = NULL",
            // Neither back, nor less than a day ago.
            "UPDATE access_history_start SET known_since = now() - interval '10 days'",
            "UPDATE access_history_start SET known_since = now() - interval '23 hours'",
            // What is in place: neither its start, nor its end.
            "UPDATE app_user SET created_at = now() - interval '1 year'",
            "UPDATE access_right SET revoked_at = NULL",
            "UPDATE access_right SET revoked_at = now() + interval '1 day'",
            "UPDATE access_right SET valid_from = 1",
            "UPDATE access_right SET created_at = now() - interval '1 year'",
            "UPDATE access_rule SET revoked_at = NULL",
            "UPDATE access_rule SET revoked_at = now() + interval '1 day'",
            "UPDATE resource SET created_at = now() - interval '1 year'",
            "UPDATE user_role SET granted_at = now() - interval '1 year'",
            "UPDATE right_suspension SET created_at = now() - interval '1 year'",
        ] {
            let refused = sqlx::query(sql).execute(&pool).await;
            let code = match &refused {
                Err(e) => e
                    .as_database_error()
                    .and_then(sqlx::error::DatabaseError::code),
                Ok(_) => None,
            };
            assert_eq!(code.as_deref(), Some("42501"), "{sql}: {refused:?}");
        }
        // A date written with a row is replaced by the real one.
        for sql in [
            "INSERT INTO user_role (user_id, role, granted_at, granted_by)
             SELECT id, 'audit', now() - interval '1 year', 't' FROM app_user WHERE name = 'bob'",
            "UPDATE app_user SET state = 'disabled', disabled_at = now() - interval '1 year'
             WHERE name = 'bob'",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        assert_eq!(
            count(
                &pool,
                "SELECT (SELECT count(*) FROM user_role WHERE granted_at < now() - interval '1 day')
                      + (SELECT count(*) FROM app_user WHERE disabled_at < now() - interval '1 day')"
            )
            .await,
            0
        );
        pool.close().await;
        db.drop_database().await;
    });
}

fn settings() -> CoreLoginConfig {
    toml::from_str(
        "listen = \"127.0.0.1:0\"\ntotp_key = { credential = \"totp.key\" }\n\
         ssh_hosts = [\"bastion.lab\"]\nmax_failures = 3\nlockout_minutes = 15\n",
    )
    .unwrap()
}

fn signed(response: &LoginResponse, key: &SigningKey, question: AccessQuestion) -> AccessAtRequest {
    let issued_at = now();
    AccessAtRequest {
        protocol: 1,
        login_session: response.login_session.clone(),
        certificate: response.certificate.clone(),
        issued_at,
        signature: URL_SAFE_NO_PAD.encode(
            key.sign(&access_at_message(
                &response.login_session,
                issued_at,
                &question,
            ))
            .unwrap()
            .to_bytes(),
        ),
        question,
    }
}

#[test]
fn the_audit_role_asks_who_had_access() {
    block_on(async {
        let Some(db) = TestDb::create("the_audit_role_asks_who_had_access").await else {
            return;
        };
        db.migrate().await;
        let pool = db.pool().await;
        let owner = db.owner_pool().await;
        small(&pool).await;
        let bytes: [u8; 32] = ostena_crypto::rand::array().unwrap();
        let key = Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes.to_vec()), &[]).unwrap());
        credential::set_password(&pool, "alice", secret(PASSWORD))
            .await
            .unwrap();
        let totp = credential::enroll_totp(&pool, &key, "alice", TotpAlgorithm::Sha1)
            .await
            .unwrap();
        credential::confirm_totp(&pool, &key, "alice", &totp.code(step_at(now())))
            .await
            .unwrap();
        // bob had a right, now revoked; everything happened days ago.
        let right = inventory::grant_right(
            &pool,
            "bob",
            "srv",
            "root",
            now() + DAY,
            3600,
            Functions::NONE,
            None,
        )
        .await
        .unwrap();
        inventory::revoke_right(&pool, right).await.unwrap();
        behind(
            &owner,
            "UPDATE app_user SET created_at = now() - interval '20 days';
             UPDATE resource SET created_at = now() - interval '20 days';
             UPDATE target_account SET created_at = now() - interval '20 days';
             UPDATE access_right SET created_at = now() - interval '10 days',
                    valid_from = extract(epoch FROM now())::bigint - 864000,
                    revoked_at = now() - interval '2 days';
             UPDATE access_history_start SET known_since = now() - interval '30 days'",
        )
        .await;
        let recorder = Arc::new(Recorder::new());
        tokio::spawn(audit::run_writer(pool.clone(), recorder.clone()));
        let ssh = Arc::new(
            SshAuthorities::new(
                SigningKey::generate().unwrap().0,
                SigningKey::generate().unwrap().0,
                30,
            )
            .unwrap(),
        );
        let auth = PgAuthenticator::new(
            pool.clone(),
            recorder.clone(),
            ssh,
            key.clone(),
            &settings(),
        )
        .with_refusal_floor(Duration::ZERO);
        let session = SigningKey::generate().unwrap().0;
        let peer = "192.0.2.7:50123".parse().unwrap();
        let response = auth
            .login(
                LoginRequest {
                    protocol: 1,
                    username: "alice".into(),
                    password: secret(PASSWORD),
                    totp: totp.code(step_at(now()) + 1),
                    p256_public: URL_SAFE_NO_PAD.encode(session.verifying_key().to_bytes()),
                    ttl_secs: None,
                },
                peer,
            )
            .await
            .unwrap();
        let readings =
            "SELECT count(*) FROM audit_record WHERE event = 'access_history.read'".to_owned();
        let past = AccessQuestion {
            account: Some("root".into()),
            refused: false,
            ..on("srv", now() - 5 * DAY)
        };
        // Any other role, or none: refused, and nothing is recorded.
        for role in [None, Some(Role::Policy), Some(Role::Admin)] {
            if let Some(role) = role {
                inventory::grant_role(&pool, "alice", role, Separation::Strict)
                    .await
                    .unwrap();
            }
            let e = auth
                .access_at(signed(&response, &session, past.clone()), peer)
                .await
                .unwrap_err();
            assert_eq!(e.code, ApiCode::InvalidCredentials);
            if let Some(role) = role {
                inventory::revoke_role(&pool, "alice", role).await.unwrap();
            }
        }
        inventory::grant_role(&pool, "alice", Role::Audit, Separation::Strict)
            .await
            .unwrap();
        // Another question than the one signed.
        let mut forged = signed(&response, &session, past.clone());
        forged.question.at -= 1;
        assert!(auth.access_at(forged, peer).await.is_err());
        for (question, code) in [
            (on("nowhere", now() - DAY), ApiCode::UnknownPerson),
            (who("nobody", now() - DAY), ApiCode::UnknownPerson),
            (
                AccessQuestion {
                    account: Some("nobody".into()),
                    ..on("srv", now() - DAY)
                },
                ApiCode::UnknownPerson,
            ),
            (on("srv", now() + DAY), ApiCode::BadRequest),
        ] {
            let e = auth
                .access_at(signed(&response, &session, question), peer)
                .await
                .unwrap_err();
            assert_eq!(e.code, code, "{e}");
        }
        assert_eq!(count(&pool, &readings).await, 0);

        let document = auth
            .access_at(signed(&response, &session, past.clone()), peer)
            .await
            .unwrap();
        let read: AccessAt = serde_json::from_slice(&document).unwrap();
        assert!(read.known);
        assert_eq!((read.total, read.truncated), (1, false));
        assert_eq!(read.entries[0].user, "bob");
        assert_eq!(read.entries[0].account, "root");
        assert!(read.entries[0].allowed);
        assert_eq!(read.entries[0].rule, Some(right.to_string()));
        let named = &read.rules[&right.to_string()];
        assert_eq!(
            (named.kind.as_str(), named.effect.as_str()),
            ("right", "allow")
        );
        assert_eq!(named.target, "root@srv");
        assert!(named.revoked_at.is_some());
        // Recorded, with what was asked and what was served.
        assert!(recorder.flush(Duration::from_secs(5)).await);
        assert_eq!(count(&pool, &readings).await, 1);
        let digest = ostena_crypto::sha256::digest(&document);
        let body: Vec<u8> =
            sqlx::query_scalar("SELECT body FROM audit_record WHERE event = 'access_history.read'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let record = read_records(&pool, &[body]).await.remove(0);
        let of = |name: &str| value(&record, name).cloned();
        assert_eq!(of(field::SHA256), Some(Value::Bytes(digest.to_vec())));
        assert_eq!(of(field::AT), Some(Value::U64(past.at)));
        assert_eq!(of(field::RESULTS), Some(Value::U64(1)));
        assert_eq!(of(field::RESOURCE), Some(Value::Text("srv".into())));
        assert_eq!(of(field::ACCOUNT), Some(Value::Text("root".into())));
        assert_eq!(of(field::ROLE), Some(Value::Text("audit".into())));

        // After the revocation, and before anything existed: nobody.
        for at in [now() - DAY, now() - 25 * DAY] {
            let read = answer(&pool, &on("srv", at)).await;
            assert!(read.known);
            assert_eq!(read.entries, []);
        }
        assert_eq!(
            answer(&pool, &who("bob", now() - 25 * DAY))
                .await
                .user
                .unwrap()
                .state,
            StateAt::Absent
        );
        // Before the history: unknown, whatever the question.
        for question in [on("srv", now() - 31 * DAY), who("bob", now() - 31 * DAY)] {
            let read = answer(&pool, &question).await;
            assert!(!read.known);
            assert!(read.known_since > question.at);
            assert_eq!(
                (read.user, read.resource, read.entries),
                (None, None, vec![])
            );
        }
        owner.close().await;
        pool.close().await;
        db.drop_database().await;
    });
}

/// The purge takes the history past `sessions_days` and says so; the
/// erasure of an account takes its history, and the answers say people may
/// be missing; the export of a person holds what they were.
#[test]
fn the_history_follows_the_retention_and_the_people() {
    block_on(async {
        let Some(db) = TestDb::create("the_history_follows_the_retention_and_the_people").await
        else {
            return;
        };
        db.migrate().await;
        let pool = db.pool().await;
        let owner = db.owner_pool().await;
        small(&pool).await;
        let recorder = Arc::new(Recorder::new());
        tokio::spawn(audit::run_writer(pool.clone(), recorder.clone()));
        let carol = |groups: &[&str]| Asserted {
            external_id: "c-1".into(),
            login: "carol".into(),
            display_name: "Carol".into(),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            admitted: true,
        };
        provision(&pool, &recorder, "idp", &carol(&["ops"]))
            .await
            .unwrap()
            .unwrap();
        let rule = inventory::create_rule(
            &pool,
            &allow(
                RuleSubject::Group("ops"),
                RuleTarget::Account {
                    resource: "srv",
                    account: "root",
                },
                now() + 100 * DAY,
            ),
        )
        .await
        .unwrap();
        provision(&pool, &recorder, "idp", &carol(&[]))
            .await
            .unwrap()
            .unwrap();
        // bob was a member of nothing, and had a role a long time ago.
        inventory::grant_role(&pool, "bob", Role::Admin, Separation::Strict)
            .await
            .unwrap();
        inventory::revoke_role(&pool, "bob", Role::Admin)
            .await
            .unwrap();
        behind(
            &owner,
            "UPDATE app_user SET created_at = now() - interval '200 days';
             UPDATE resource SET created_at = now() - interval '200 days';
             UPDATE target_account SET created_at = now() - interval '200 days';
             UPDATE access_rule SET created_at = now() - interval '200 days',
                    valid_from = extract(epoch FROM now())::bigint - 200 * 86400;
             UPDATE access_history SET started_at = now() - interval '150 days',
                    ended_at = now() - interval '40 days' WHERE kind = 'user_group_member';
             UPDATE access_history SET started_at = now() - interval '150 days',
                    ended_at = now() - interval '100 days' WHERE kind = 'user_role';
             UPDATE access_history_start SET known_since = now() - interval '190 days'",
        )
        .await;
        // The group of then, whose member left since.
        let read = answer(&pool, &on("srv", now() - 50 * DAY)).await;
        assert_eq!(read.entries.len(), 1);
        assert_eq!(read.entries[0].user, "idp/carol");
        assert_eq!(read.entries[0].rule, Some(rule.to_string()));
        assert_eq!(read.rules[&rule.to_string()].subject, "group:ops");
        assert_eq!(
            answer(&pool, &who("idp/carol", now() - 50 * DAY))
                .await
                .user
                .unwrap()
                .groups,
            ["ops"]
        );
        assert_eq!(
            answer(&pool, &on("srv", now() - 30 * DAY)).await.entries,
            []
        );
        assert_eq!(
            answer(&pool, &who("bob", now() - 120 * DAY))
                .await
                .user
                .unwrap()
                .roles,
            ["admin"]
        );
        // The export of a person: what they were, and the rules of then.
        let user_export::Built::Done(export) =
            user_export::build(&pool, "idp/carol", None, 1 << 20)
                .await
                .unwrap()
        else {
            panic!("no export");
        };
        let doc: serde_json::Value = serde_json::from_slice(&export.document).unwrap();
        assert_eq!(doc["user_groups"], serde_json::json!([]));
        assert_eq!(doc["past"][0]["kind"], "user_group_member");
        assert_eq!(doc["past"][0]["name"], "ops");
        assert_eq!(doc["rules"][0]["id"], rule.to_string());

        // The purge: what ended before the limit goes, and the start moves.
        let retention = Retention::new(
            pool.clone(),
            recorder.clone(),
            None,
            CoreRetentionConfig {
                recordings_days: 30,
                audit_days: 365,
                sessions_days: 60,
                accounts_days: 365,
            },
            Vec::new(),
            Arc::new(ManualClock::new(now() * 1000)),
        );
        let purged = retention.purge().await.unwrap();
        assert_eq!(purged.history, 1);
        assert_eq!(retention.purge().await.unwrap().history, 0);
        let read = answer(&pool, &who("bob", now() - 120 * DAY)).await;
        assert!(!read.known);
        assert!(read.known_since.abs_diff(now() - 60 * DAY) <= 60);
        let read = answer(&pool, &on("srv", now() - 50 * DAY)).await;
        assert_eq!(read.entries.len(), 1);
        assert_eq!(read.erased_since, None);
        let body: Vec<u8> =
            sqlx::query_scalar("SELECT body FROM audit_record WHERE event = 'retention.purged'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            value(&Record::decode(&body).unwrap(), field::PURGED_HISTORY),
            Some(&Value::U64(1))
        );

        // A clock ahead of the database does not take the last day.
        let ahead = Retention::new(
            pool.clone(),
            recorder.clone(),
            None,
            CoreRetentionConfig {
                recordings_days: 30,
                audit_days: 365,
                sessions_days: 60,
                accounts_days: 36_500,
            },
            Vec::new(),
            Arc::new(ManualClock::new((now() + 400 * DAY) * 1000)),
        );
        inventory::grant_role(&pool, "bob", Role::Audit, Separation::Strict)
            .await
            .unwrap();
        inventory::revoke_role(&pool, "bob", Role::Audit)
            .await
            .unwrap();
        behind(
            &owner,
            "UPDATE access_history SET started_at = now() - interval '50 days'
             WHERE kind = 'user_role';
             UPDATE app_user SET source_gone_at = extract(epoch FROM now())::bigint - 864000
             WHERE name = 'idp/carol'",
        )
        .await;
        // The erasure takes the history of the person.
        behind(
            &owner,
            "UPDATE app_user SET state = 'disabled', disabled_at = now() WHERE name = 'idp/carol'",
        )
        .await;
        erasure::erase_user(
            &pool,
            "idp/carol",
            "demande de la personne",
            None,
            365,
            &[],
            now(),
        )
        .await
        .unwrap();
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM access_history WHERE kind = 'user_group_member'"
            )
            .await,
            0
        );
        let read = answer(&pool, &on("srv", now() - 50 * DAY)).await;
        assert_eq!(read.entries, []);
        assert!(read.erased_since.is_some());
        ahead.purge().await.unwrap();
        assert_eq!(count(&pool, "SELECT count(*) FROM access_history").await, 1);
        owner.close().await;
        pool.close().await;
        db.drop_database().await;
    });
}

// --- Consistency with the audit chain -----------------------------------

/// What the random scenario does.
#[derive(Debug, Clone)]
enum Op {
    AddLocal(usize),
    /// A login through the identity provider: groups as a bit set.
    Provision {
        who: usize,
        groups: u8,
        admitted: bool,
    },
    Disable(usize),
    Erase(usize),
    Role {
        who: usize,
        given: bool,
    },
    AddResource(usize),
    Member {
        group: usize,
        account: usize,
        given: bool,
    },
    Right {
        who: usize,
        account: usize,
        hours: u64,
        transfer: Option<u16>,
    },
    Rule {
        subject: usize,
        target: usize,
        effect: u8,
        rdp: bool,
        hours: u64,
        schedule: Option<usize>,
    },
    Revoke(usize),
    Zone {
        resource: usize,
        zone: usize,
    },
    Require {
        scope: usize,
        approvals: u8,
        ticket: bool,
    },
    Unrequire(usize),
    Request {
        who: usize,
        account: usize,
        minutes: u32,
    },
    /// A campaign opened, one of its rights withdrawn, the campaign
    /// stopped.
    Withdraw(usize),
    /// One of the suspended rights given back.
    Restore(usize),
}

const LOCAL: [&str; 3] = ["ada", "blaise", "carl"];
const FEDERATED: [&str; 3] = ["dana", "emil", "fern"];
const GROUPS: [&str; 2] = ["ops", "dba"];
const RESOURCES: [&str; 3] = ["ssh-only", "with-rdp", "with-web"];
const ACCOUNTS: [&str; 2] = ["root", "app"];
const ACCOUNT_GROUPS: [&str; 2] = ["servers", "critical"];
const ZONES: [Option<&str>; 4] = [
    None,
    Some("Europe/Paris"),
    Some("America/New_York"),
    Some("Pacific/Auckland"),
];
/// Name, zone, whether the zone of the target replaces it, ranges.
/// A network that some rules name.
const NETWORK: &str = "siege";
const SCHEDULES: [(&str, &str, bool, &[&str]); 2] = [
    (
        "office",
        "Europe/Paris",
        false,
        &["mon,tue,wed,thu,fri/08:00-18:00"],
    ),
    (
        "local-days",
        "UTC",
        true,
        &["mon,wed,fri,sat/07:00-19:00", "sun/00:00-12:00"],
    ),
];

fn user_name(i: usize) -> String {
    match LOCAL.get(i) {
        Some(name) => (*name).to_owned(),
        None => format!("idp/{}", FEDERATED[i - LOCAL.len()]),
    }
}

fn account_of(i: usize) -> (&'static str, &'static str) {
    (RESOURCES[i / 2], ACCOUNTS[i % 2])
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => (0..3usize).prop_map(Op::AddLocal),
        6 => (0..3usize, 0..4u8, prop::bool::weighted(0.8))
            .prop_map(|(who, groups, admitted)| Op::Provision { who, groups, admitted }),
        1 => (0..3usize).prop_map(Op::Disable),
        1 => (0..3usize).prop_map(Op::Erase),
        2 => (0..6usize, any::<bool>()).prop_map(|(who, given)| Op::Role { who, given }),
        1 => (0..3usize).prop_map(Op::AddResource),
        4 => (0..2usize, 0..6usize, any::<bool>())
            .prop_map(|(group, account, given)| Op::Member { group, account, given }),
        2 => (0..6usize, 0..6usize, 1..2000u64, prop::option::of(1..500u16))
            .prop_map(|(who, account, hours, transfer)| {
                Op::Right { who, account, hours, transfer }
            }),
        5 => (0..8usize, 0..8usize, 0..8u8, any::<bool>(), 1..3000u64, prop::option::of(0..2usize))
            .prop_map(|(subject, target, effect, rdp, hours, schedule)| Op::Rule {
                subject, target, effect, rdp, hours, schedule,
            }),
        2 => any::<prop::sample::Index>().prop_map(|i| Op::Revoke(i.index(64))),
        2 => (0..3usize, 0..4usize).prop_map(|(resource, zone)| Op::Zone { resource, zone }),
        2 => (0..6usize, 1..3u8, any::<bool>())
            .prop_map(|(scope, approvals, ticket)| Op::Require { scope, approvals, ticket }),
        1 => (0..6usize).prop_map(Op::Unrequire),
        3 => (0..6usize, 0..6usize, 5..480u32)
            .prop_map(|(who, account, minutes)| Op::Request { who, account, minutes }),
        4 => any::<prop::sample::Index>().prop_map(|i| Op::Withdraw(i.index(64))),
        2 => any::<prop::sample::Index>().prop_map(|i| Op::Restore(i.index(64))),
    ]
}

/// The first changes of every scenario: something to change afterwards.
fn first() -> Vec<Op> {
    let provision = |who, groups| Op::Provision {
        who,
        groups,
        admitted: true,
    };
    let member = |group, account| Op::Member {
        group,
        account,
        given: true,
    };
    vec![
        Op::AddResource(0),
        Op::AddLocal(0),
        provision(0, 1),
        Op::AddResource(1),
        provision(1, 3),
        member(0, 0),
        Op::Rule {
            subject: 6,
            target: 6,
            effect: 0,
            rdp: true,
            hours: 4000,
            schedule: Some(1),
        },
        member(1, 2),
        Op::Rule {
            subject: 7,
            target: 7,
            effect: 0,
            rdp: true,
            hours: 4000,
            schedule: None,
        },
        // Two refusals: of everything, then of functions.
        Op::Rule {
            subject: 3,
            target: 1,
            effect: 5,
            rdp: true,
            hours: 900,
            schedule: None,
        },
        Op::Rule {
            subject: 4,
            target: 7,
            effect: 6,
            rdp: false,
            hours: 1100,
            schedule: None,
        },
        Op::AddResource(2),
        Op::Withdraw(0),
        Op::Restore(0),
        Op::Withdraw(1),
    ]
}

/// The last changes of every scenario: each kind of period ends, and an
/// account is erased.
fn last() -> Vec<Op> {
    let provision = |admitted| Op::Provision {
        who: 0,
        groups: 1,
        admitted,
    };
    let role = |given| Op::Role { who: 3, given };
    let require = |approvals| Op::Require {
        scope: 0,
        approvals,
        ticket: true,
    };
    vec![
        role(true),
        // So that dana has an access to lose with their account.
        Op::Right {
            who: 3,
            account: 0,
            hours: 2000,
            transfer: None,
        },
        require(1),
        provision(false),
        Op::Disable(0),
        role(false),
        require(2),
        provision(true),
        Op::Unrequire(0),
        Op::Member {
            group: 0,
            account: 0,
            given: true,
        },
        Op::Member {
            group: 0,
            account: 0,
            given: false,
        },
        Op::Erase(0),
    ]
}

struct World {
    pool: PgPool,
    owner: PgPool,
    recorder: Arc<Recorder>,
    policies: Arc<Policies>,
    approvals: Approvals,
    bosses: [Uuid; 2],
    /// Rights (`true`) and rules, to revoke.
    made: Vec<(bool, Uuid)>,
}

fn scope(i: usize) -> RequirementScope<'static> {
    match i {
        0 => RequirementScope::Everything,
        1..=3 => RequirementScope::Resource(RESOURCES[i - 1]),
        _ => RequirementScope::AccountGroup(ACCOUNT_GROUPS[i - 4]),
    }
}

impl World {
    /// Does `op` at the simulated second `at`; refusals of the core are
    /// part of the scenario.
    async fn run(&mut self, op: &Op, at: u64) {
        let pool = &self.pool;
        match op {
            Op::AddLocal(i) => {
                let _ = inventory::add_user(pool, LOCAL[*i], LOCAL[*i]).await;
            }
            Op::Provision {
                who,
                groups,
                admitted,
            } => {
                let asserted = Asserted {
                    external_id: format!("id-{who}"),
                    login: FEDERATED[*who].into(),
                    display_name: FEDERATED[*who].into(),
                    groups: (0..2)
                        .filter(|g| groups & 1 << g != 0)
                        .map(|g| GROUPS[g].to_owned())
                        .collect(),
                    admitted: *admitted,
                };
                let _ = provision(pool, &self.recorder, "idp", &asserted)
                    .await
                    .unwrap();
            }
            Op::Disable(i) => {
                let _ = inventory::disable_user(pool, LOCAL[*i]).await;
            }
            Op::Erase(i) => {
                let _ = erasure::erase_user(
                    pool,
                    LOCAL[*i],
                    "départ de la personne",
                    None,
                    365,
                    &[],
                    now(),
                )
                .await;
            }
            Op::Role { who, given: true } => {
                let _ =
                    inventory::grant_role(pool, &user_name(*who), Role::Admin, Separation::Strict)
                        .await;
            }
            Op::Role { who, given: false } => {
                let _ = inventory::revoke_role(pool, &user_name(*who), Role::Admin).await;
            }
            Op::AddResource(i) => {
                let key = SigningKey::generate().unwrap().0.verifying_key();
                let rdp = RdpSettings {
                    port: 3389,
                    target_name: Some("rdp.lab".into()),
                    certificate_sha256: Some([7; 32]),
                    mode: RdpMode::RestrictedAdmin,
                };
                let web = WebSettings {
                    origins: vec!["https://app.lab".into()],
                    spki_sha256: None,
                    mode: WebMode::Isolated,
                    tls12: false,
                    paths: Vec::new(),
                    auth: WebAuth::None {},
                };
                let added = inventory::add_resource_by(
                    pool,
                    Admin::Database,
                    &NewTarget {
                        name: RESOURCES[*i],
                        host: "target.lab",
                        port: 22,
                        group: "lab",
                        ssh_host_key: Some(&key),
                        rdp: (*i == 1).then_some(&rdp),
                        web: (*i == 2).then_some(&web),
                        vnc: None,
                    },
                )
                .await;
                if added.is_ok() {
                    for account in ACCOUNTS {
                        inventory::add_account(pool, RESOURCES[*i], account)
                            .await
                            .unwrap();
                    }
                }
            }
            Op::Member {
                group,
                account,
                given,
            } => {
                let (resource, account) = account_of(*account);
                let group = ACCOUNT_GROUPS[*group];
                let _ = if *given {
                    inventory::add_account_group_member(pool, group, resource, account).await
                } else {
                    inventory::remove_account_group_member(pool, group, resource, account).await
                };
            }
            Op::Right {
                who,
                account,
                hours,
                transfer,
            } => {
                let (resource, account) = account_of(*account);
                let functions = match transfer {
                    Some(_) => Functions::parse(&["transfer"]).unwrap(),
                    None => Functions::NONE,
                };
                if let Ok(id) = inventory::grant_right(
                    pool,
                    &user_name(*who),
                    resource,
                    account,
                    now() + hours * 3600,
                    7200,
                    functions,
                    transfer.and_then(NonZeroU16::new),
                )
                .await
                {
                    self.made.push((true, id));
                }
            }
            Op::Rule {
                subject,
                target,
                effect,
                rdp,
                hours,
                schedule,
            } => {
                let user = user_name((*subject).min(5));
                let (resource, account) = account_of((*target).min(5));
                // Someone agrees each time: the rule has no window then.
                let on_request = *effect == 4 && schedule.is_none();
                let effect = match effect {
                    0..=4 => RuleEffect::Allow {
                        functions: Functions::parse(&["transfer", "clipboard", "port-forwarding"])
                            .unwrap(),
                        max_session_secs: 600 * (1 + u32::from(*effect)),
                        max_file_mib: NonZeroU16::new(u16::from(*effect)),
                        emergency_secs: None,
                    },
                    5 => RuleEffect::Deny,
                    _ => RuleEffect::DenyFunctions(Functions::parse(&["transfer"]).unwrap()),
                };
                let allows = matches!(effect, RuleEffect::Allow { .. });
                let created = inventory::create_rule(
                    pool,
                    &NewRule {
                        subject: match subject {
                            6 | 7 => RuleSubject::Group(GROUPS[subject - 6]),
                            _ => RuleSubject::User(&user),
                        },
                        target: match target {
                            6 | 7 => RuleTarget::Group(ACCOUNT_GROUPS[target - 6]),
                            _ => RuleTarget::Account { resource, account },
                        },
                        protocols: if *rdp {
                            vec![Protocol::Ssh, Protocol::Rdp, Protocol::Web]
                        } else {
                            vec![Protocol::Ssh]
                        },
                        effect,
                        // A refusal may have no end.
                        valid_until: (allows || hours % 2 == 0).then(|| now() + hours * 3600),
                        schedule: schedule.filter(|_| allows).map(|s| SCHEDULES[s].0),
                        // Some of them, from one network only.
                        network: (allows && hours % 5 == 0).then_some(NETWORK),
                        on_request,
                    },
                )
                .await;
                if let Ok(id) = created {
                    self.made.push((false, id));
                }
            }
            Op::Revoke(i) => {
                if !self.made.is_empty() {
                    let (right, id) = self.made[i % self.made.len()];
                    let _ = if right {
                        inventory::revoke_right(pool, id).await
                    } else {
                        inventory::revoke_rule(pool, id).await
                    };
                }
            }
            Op::Zone { resource, zone } => {
                let _ = inventory::set_resource_time_zone(pool, RESOURCES[*resource], ZONES[*zone])
                    .await;
            }
            Op::Require {
                scope: s,
                approvals,
                ticket,
            } => {
                let _ = inventory::set_requirement(
                    pool,
                    Admin::Database,
                    scope(*s),
                    Requirement {
                        approvals: *approvals,
                        ticket: *ticket,
                    },
                )
                .await;
            }
            Op::Unrequire(s) => {
                let _ = inventory::remove_requirement(pool, Admin::Database, scope(*s)).await;
            }
            Op::Request {
                who,
                account,
                minutes,
            } => self.request(*who, *account, *minutes, at).await,
            Op::Withdraw(i) => self.withdraw(*i, at).await,
            Op::Restore(i) => {
                let suspended: Vec<(String, String)> = sqlx::query_as(
                    "SELECT user_id::text, source::text FROM right_suspension
                     ORDER BY user_id, source",
                )
                .fetch_all(pool)
                .await
                .unwrap();
                if !suspended.is_empty() {
                    let (user, source) = &suspended[i % suspended.len()];
                    let right = review::Held {
                        user: Uuid::parse(user).unwrap(),
                        source: Uuid::parse(source).unwrap(),
                    };
                    review::restore(pool, Admin::Database, right, at)
                        .await
                        .unwrap();
                }
            }
        }
    }

    /// Withdraws one right of a campaign opened at `at`.
    async fn withdraw(&self, i: usize, at: u64) {
        use review::{Opener, ReviewCode, ReviewError, Scope};
        let opener = Opener::Admin(Admin::Database);
        let result = review::open(&self.pool, opener, Scope::Everything, 7, &[], at).await;
        let campaign = match result {
            Ok(campaign) => campaign,
            Err(ReviewError::Refused(ReviewCode::NothingToReview)) => return,
            Err(e) => panic!("{e}"),
        };
        let rights = review::campaigns::rights_at(&self.pool, Scope::Everything, at)
            .await
            .unwrap();
        assert_eq!(rights.len(), campaign.rights);
        let right = [rights[i % rights.len()]];
        review::withdraw(&self.pool, self.bosses[0], campaign.id, &right, at)
            .await
            .unwrap();
        review::cancel(&self.pool, Admin::Database, campaign.id, at)
            .await
            .unwrap();
    }

    /// A request approved at once, by as many people as required.
    async fn request(&mut self, who: usize, account: usize, minutes: u32, at: u64) {
        // The version in place was read at the instant of an earlier change.
        self.policies.reload(&self.pool, at).await.unwrap();
        let requester: Option<String> =
            sqlx::query_scalar("SELECT id::text FROM app_user WHERE name = $1")
                .bind(user_name(who))
                .fetch_optional(&self.pool)
                .await
                .unwrap();
        let Some(requester) = requester else { return };
        let (resource, account) = account_of(account);
        let request = NewAccessRequest {
            resource: resource.into(),
            account: account.into(),
            protocol: WireProtocol::Ssh,
            functions: Vec::new(),
            starts_at: None,
            duration_secs: minutes * 60,
            reason: "incident sur le serveur".into(),
            ticket: Some("INC-42".into()),
        };
        let Ok(id) = self
            .approvals
            .create(Uuid::parse(&requester).unwrap(), &request, at)
            .await
        else {
            return;
        };
        for boss in self.bosses {
            match self.approvals.approve(boss, id, None, at).await {
                Ok(Approval::Granted(rule)) => {
                    self.made.push((false, rule));
                    break;
                }
                Ok(Approval::Added { .. }) => {}
                // Asked by an account disabled: nobody can approve it.
                Err(ApprovalError::Refused(ApprovalCode::NotPending)) => break,
                Err(e) => panic!("approval refused: {e}"),
            }
        }
    }

    /// Moves what was just written to the simulated second `at`: every
    /// date of the last five days, and the ranges that start then.
    async fn date(&self, at: u64) {
        let dates = [
            ("app_user", "created_at"),
            ("app_user", "disabled_at"),
            ("user_group_member", "added_at"),
            ("account_group_member", "added_at"),
            ("user_role", "granted_at"),
            ("approval_requirement", "set_at"),
            ("resource", "created_at"),
            ("target_account", "created_at"),
            ("access_right", "created_at"),
            ("access_right", "revoked_at"),
            ("access_rule", "created_at"),
            ("access_rule", "revoked_at"),
            ("right_suspension", "created_at"),
            ("access_history", "started_at"),
            ("access_history", "ended_at"),
            ("access_history_start", "last_erasure"),
        ];
        let mut sql = String::new();
        for (table, column) in dates {
            let _ = write!(
                sql,
                "UPDATE {table} SET {column} = to_timestamp({at})
                 WHERE {column} > now() - interval '5 days';\n"
            );
        }
        for table in ["access_right", "access_rule"] {
            let _ = write!(
 sql,
                "UPDATE {table} SET valid_until = valid_until - valid_from + {at}, valid_from = {at}
                 WHERE valid_from > {};\n",
                now() - 5 * DAY
            );
        }
        behind(&self.owner, sql.trim_end().trim_end_matches(';')).await;
    }
}

fn value<'a>(record: &'a Record, name: &str) -> Option<&'a Value> {
    record
        .fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| &f.value)
}

fn text<'a>(record: &'a Record, name: &str) -> Option<&'a str> {
    match value(record, name) {
        Some(Value::Text(t)) => Some(t),
        None => None,
        other => panic!("{} {name}: {other:?}", record.event),
    }
}

fn number(record: &Record, name: &str) -> Option<u64> {
    match value(record, name) {
        Some(Value::U64(n)) => Some(*n),
        None => None,
        other => panic!("{} {name}: {other:?}", record.event),
    }
}

fn id(record: &Record, name: &str) -> Option<u128> {
    match value(record, name) {
        Some(Value::Uuid(u)) => Some(u128::from_be_bytes(*u)),
        None => None,
        other => panic!("{} {name}: {other:?}", record.event),
    }
}

fn flag(record: &Record, name: &str) -> bool {
    matches!(value(record, name), Some(Value::Bool(true)))
}

struct Resource {
    name: String,
    ssh: bool,
    rdp: bool,
    web: Option<bool>,
    zone: Option<String>,
}

/// The state of the core, from the records of its chain alone.
#[derive(Default)]
struct Chain {
    /// Name, disabled.
    users: BTreeMap<u128, (String, bool)>,
    erased: BTreeSet<u128>,
    roles: BTreeSet<(u128, String)>,
    /// By name: the records of the memberships give it.
    user_groups: BTreeSet<(String, u128)>,
    resources: BTreeMap<u128, Resource>,
    /// Resource, name.
    accounts: BTreeMap<u128, (u128, String)>,
    account_groups: BTreeSet<(u128, u128)>,
    rules: BTreeMap<u128, Rule>,
    schedules: BTreeMap<u128, Schedule>,
    networks: BTreeMap<u128, SourceNetwork>,
    /// By resource, group of accounts.
    requirements: BTreeMap<(Option<u128>, Option<u128>), (u8, bool)>,
    /// Rule or right, user.
    suspended: BTreeSet<(u128, u128)>,
}

/// The identifier this test gives to the group of users `name`.
fn group_id(name: &str) -> UserGroupId {
    UserGroupId(1 + GROUPS.iter().position(|g| *g == name).unwrap() as u128)
}

fn functions_of(record: &Record) -> ostena_policy::Functions {
    let label = text(record, field::FUNCTIONS).unwrap();
    let names: Vec<&str> = label.split(',').filter(|n| *n != "-").collect();
    ostena_policy::Functions::parse(&names).unwrap()
}

/// The range of the rule of `record`, made at the simulated second `at`.
/// The commands date the start at the real time: moved as
/// [`World::date`] does.
fn range(record: &Record, at: u64) -> (u64, u64) {
    let from = number(record, field::VALID_FROM).unwrap();
    let until = number(record, field::VALID_UNTIL);
    if from > now() - 5 * DAY {
        (at, until.map_or(u64::MAX, |u| u - from + at))
    } else {
        (from, until.unwrap_or(u64::MAX))
    }
}

impl Chain {
    fn apply(&mut self, r: &Record, at: u64) {
        let user = id(r, field::USER_ID);
        let allow = |r: &Record| Effect::Allow {
            functions: functions_of(r),
            max_session_secs: u32::try_from(number(r, field::MAX_SESSION_SECS).unwrap()).unwrap(),
            max_file_mib: number(r, field::MAX_FILE_MIB)
                .and_then(|m| NonZeroU16::new(u16::try_from(m).unwrap())),
        };
        let one = |r: &Record| {
            Protocols::NONE.with(Protocol::parse(text(r, field::PROTOCOL).unwrap()).unwrap())
        };
        match r.event.as_str() {
            "user.created" | "identity.user_provisioned" => {
                // The chain no longer tells the name of an erased person
                // (ADR-0036): checked in `play`.
                let name = match value(r, field::NAME) {
                    Some(Value::Bytes(_)) => String::new(),
                    _ => text(r, field::NAME).unwrap().to_owned(),
                };
                self.users.insert(user.unwrap(), (name, false));
            }
            "user.disabled" => self.users.get_mut(&user.unwrap()).unwrap().1 = true,
            "identity.user_reenabled" => self.users.get_mut(&user.unwrap()).unwrap().1 = false,
            "user.erased" => {
                let user = user.unwrap();
                self.erased.insert(user);
                self.users.remove(&user);
            }
            "user.role_granted" => {
                self.roles
                    .insert((user.unwrap(), text(r, field::ROLE).unwrap().to_owned()));
            }
            "user.role_revoked" => {
                self.roles
                    .remove(&(user.unwrap(), text(r, field::ROLE).unwrap().to_owned()));
            }
            "user_group.member_added" => {
                self.user_groups.insert((
                    text(r, field::USER_GROUP).unwrap().to_owned(),
                    user.unwrap(),
                ));
            }
            "user_group.member_removed" => {
                self.user_groups.remove(&(
                    text(r, field::USER_GROUP).unwrap().to_owned(),
                    user.unwrap(),
                ));
            }
            "resource.created" => {
                self.resources.insert(
                    id(r, field::RESOURCE_ID).unwrap(),
                    Resource {
                        name: text(r, field::NAME).unwrap().to_owned(),
                        ssh: value(r, field::SSH_HOST_SHA256).is_some(),
                        rdp: number(r, field::RDP_PORT).is_some(),
                        web: text(r, field::WEB_MODE)
                            .map(|m| m == "proxy" || text(r, field::WEB_AUTH) == Some("none")),
                        zone: None,
                    },
                );
            }
            "resource.time_zone_set" => {
                self.resources
                    .get_mut(&id(r, field::RESOURCE_ID).unwrap())
                    .unwrap()
                    .zone = text(r, field::TIME_ZONE)
                    .filter(|z| *z != "-")
                    .map(str::to_owned);
            }
            "target_account.created" => {
                self.accounts.insert(
                    id(r, field::ACCOUNT_ID).unwrap(),
                    (
                        id(r, field::RESOURCE_ID).unwrap(),
                        text(r, field::ACCOUNT).unwrap().to_owned(),
                    ),
                );
            }
            "account_group.member_added" => {
                self.account_groups.insert((
                    id(r, field::ACCOUNT_GROUP_ID).unwrap(),
                    id(r, field::ACCOUNT_ID).unwrap(),
                ));
            }
            "account_group.member_removed" => {
                self.account_groups.remove(&(
                    id(r, field::ACCOUNT_GROUP_ID).unwrap(),
                    id(r, field::ACCOUNT_ID).unwrap(),
                ));
            }
            "right.granted" | "access_request.approved" => {
                let rule = id(r, field::RIGHT_ID)
                    .or_else(|| id(r, field::RULE_ID))
                    .unwrap();
                let (valid_from, valid_until) = range(r, at);
                self.rules.insert(
                    rule,
                    Rule {
                        id: RuleId(rule),
                        subject: Subject::User(UserId(user.unwrap())),
                        target: Target::Account(AccountId(id(r, field::ACCOUNT_ID).unwrap())),
                        protocols: one(r),
                        effect: allow(r),
                        valid_from,
                        valid_until,
                        schedule: None,
                        network: id(r, field::NETWORK_ID).map(NetworkId),
                    },
                );
            }
            "access_rule.created" => {
                let rule = id(r, field::RULE_ID).unwrap();
                let (valid_from, valid_until) = range(r, at);
                self.rules.insert(
                    rule,
                    Rule {
                        id: RuleId(rule),
                        subject: match user {
                            Some(u) => Subject::User(UserId(u)),
                            None => Subject::Group(group_id(text(r, field::USER_GROUP).unwrap())),
                        },
                        target: match id(r, field::ACCOUNT_ID) {
                            Some(a) => Target::Account(AccountId(a)),
                            None => Target::AccountGroup(AccountGroupId(
                                id(r, field::ACCOUNT_GROUP_ID).unwrap(),
                            )),
                        },
                        protocols: text(r, field::PROTOCOLS)
                            .unwrap()
                            .split(',')
                            .map(|p| Protocol::parse(p).unwrap())
                            .collect(),
                        effect: match text(r, field::EFFECT).unwrap() {
                            "allow" => allow(r),
                            "deny" => Effect::Deny,
                            "deny_functions" => Effect::DenyFunctions(functions_of(r)),
                            other => panic!("{other}"),
                        },
                        valid_from,
                        valid_until,
                        schedule: if flag(r, field::ON_REQUEST) {
                            Some(ScheduleId::ON_REQUEST)
                        } else {
                            id(r, field::SCHEDULE_ID).map(ScheduleId)
                        },
                        network: id(r, field::NETWORK_ID).map(NetworkId),
                    },
                );
            }
            "right.revoked" => {
                self.rules.remove(&id(r, field::RIGHT_ID).unwrap());
            }
            "access_rule.revoked" => {
                self.rules.remove(&id(r, field::RULE_ID).unwrap());
            }
            "right.suspended" | "right.restored" => {
                let right = id(r, field::RIGHT_ID)
                    .or_else(|| id(r, field::RULE_ID))
                    .unwrap();
                let suspension = (right, user.unwrap());
                let changed = if r.event == "right.suspended" {
                    self.suspended.insert(suspension)
                } else {
                    self.suspended.remove(&suspension)
                };
                assert!(changed, "{}: {suspension:?}", r.event);
            }
            "source_network.created" => {
                let network = id(r, field::NETWORK_ID).unwrap();
                self.networks.insert(
                    network,
                    SourceNetwork {
                        id: NetworkId(network),
                        prefixes: text(r, field::PREFIXES)
                            .unwrap()
                            .split(' ')
                            .map(|p| Prefix::parse(p).unwrap())
                            .collect(),
                    },
                );
            }
            "access_schedule.created" => {
                let schedule = id(r, field::SCHEDULE_ID).unwrap();
                self.schedules.insert(
                    schedule,
                    Schedule {
                        id: ScheduleId(schedule),
                        time_zone: text(r, field::TIME_ZONE).unwrap().to_owned(),
                        target_zone: flag(r, field::TARGET_ZONE),
                        slots: text(r, field::SLOTS)
                            .unwrap()
                            .split(' ')
                            .map(|s| parse_slot(s).unwrap())
                            .collect(),
                    },
                );
            }
            "approval_requirement.set" => {
                self.requirements.insert(
                    (id(r, field::RESOURCE_ID), id(r, field::ACCOUNT_GROUP_ID)),
                    (
                        u8::try_from(number(r, field::APPROVALS_REQUIRED).unwrap()).unwrap(),
                        flag(r, field::TICKET_REQUIRED),
                    ),
                );
            }
            "approval_requirement.removed" => {
                self.requirements
                    .remove(&(id(r, field::RESOURCE_ID), id(r, field::ACCOUNT_GROUP_ID)));
            }
            _ => {}
        }
    }

    /// Every access a rule names at `at`, decided one by one.
    fn entries(&self, at: u64) -> Vec<EntryAt> {
        let snapshot = Snapshot {
            version: 0,
            user_groups: self
                .user_groups
                .iter()
                .map(|(g, u)| (group_id(g), UserId(*u)))
                .collect(),
            account_groups: self
                .account_groups
                .iter()
                .map(|(g, a)| (AccountGroupId(*g), AccountId(*a)))
                .collect(),
            rules: self.rules.values().copied().collect(),
            schedules: self.schedules.values().cloned().collect(),
            networks: self.networks.values().cloned().collect(),
            account_zones: self
                .accounts
                .iter()
                .filter_map(|(a, (r, _))| Some((AccountId(*a), self.resources[r].zone.clone()?)))
                .collect(),
            suspended: self
                .suspended
                .iter()
                .map(|(rule, user)| (RuleId(*rule), UserId(*user)))
                .collect(),
        };
        let policy = CompiledPolicy::compile(&snapshot).unwrap();
        let uuid = |id: u128| Uuid::from_bytes(id.to_be_bytes()).to_string();
        let mut out = Vec::new();
        for (user, (name, disabled)) in &self.users {
            for (account, (resource, account_name)) in &self.accounts {
                let Resource {
                    name: resource_name,
                    ssh,
                    rdp,
                    web,
                    ..
                } = &self.resources[resource];
                let applying = self.requirements.iter().filter(|((r, g), _)| match (r, g) {
                    (Some(r), _) => r == resource,
                    (None, Some(g)) => self.account_groups.contains(&(*g, *account)),
                    (None, None) => true,
                });
                let (approvals, ticket) =
                    applying.fold((1, false), |(n, t), (_, (a, k))| (n.max(*a), t || *k));
                for protocol in [Protocol::Ssh, Protocol::Rdp, Protocol::Web] {
                    let decision = policy.decide(&Request {
                        user: UserId(*user),
                        account: AccountId(*account),
                        protocol,
                        wanted: ostena_policy::Functions::NONE,
                        wanted_file_mib: 0,
                        origin: Origin::Any,
                        now: at,
                    });
                    let (allowed, code, rule) = match decision {
                        Decision::Allow(a) => (Some(a), None, a.rule),
                        Decision::Deny(d) => match d.rule {
                            Some(rule) => (None, Some(d.code.as_str()), rule),
                            None => continue,
                        },
                    };
                    let served = match protocol {
                        Protocol::Ssh => (!ssh).then_some("INV-E004"),
                        Protocol::Rdp => (!rdp).then_some("INV-E006"),
                        _ => match web {
                            None => Some("INV-E007"),
                            Some(false) => Some("INV-E008"),
                            Some(true) => None,
                        },
                    };
                    let code = disabled.then_some("ACC-E005").or(served).or(code);
                    let allowed = allowed.filter(|_| code.is_none());
                    out.push(EntryAt {
                        user_id: uuid(*user),
                        user: name.clone(),
                        resource: resource_name.clone(),
                        account: account_name.clone(),
                        protocol: protocol.name().into(),
                        allowed: allowed.is_some(),
                        code: code.map(str::to_owned),
                        rule: Some(uuid(rule.0)),
                        functions: allowed.map_or_else(Vec::new, |a| {
                            a.functions.iter().map(|f| f.name().to_owned()).collect()
                        }),
                        max_session_secs: allowed.map(|a| a.max_session_secs),
                        max_file_mib: allowed.and_then(|a| a.max_file_mib).map(NonZeroU16::get),
                        window_until: allowed.and_then(|a| a.window_until),
                        restricted_by: allowed.and_then(|a| a.restricted_by).map(|r| uuid(r.0)),
                        approvals_required: approvals,
                        ticket_required: ticket,
                    });
                }
            }
        }
        out
    }
}

fn sorted(mut entries: Vec<EntryAt>) -> Vec<EntryAt> {
    let key = |e: &EntryAt| {
        (
            e.resource.clone(),
            e.account.clone(),
            e.user.clone(),
            e.protocol.clone(),
        )
    };
    entries.sort_by_key(key);
    entries
}

/// Fails with the first accesses that differ, not with the whole answers.
fn same(database: &[EntryAt], chain: &[EntryAt], what: &str) -> Result<(), TestCaseError> {
    let only = |these: &[EntryAt], those: &[EntryAt]| -> Vec<EntryAt> {
        let missing = these.iter().filter(|e| !those.contains(e));
        missing.take(2).cloned().collect()
    };
    prop_assert!(
        database == chain,
        "{}: database only {:?}, chain only {:?}",
        what,
        only(database, chain),
        only(chain, database)
    );
    Ok(())
}

/// What the scenarios covered, so that none is empty by accident.
#[derive(Debug, Default)]
struct Covered {
    questions: usize,
    allowed: usize,
    refused: BTreeMap<String, usize>,
    windows: usize,
    approvals: usize,
    restricted: usize,
    erased: usize,
    periods: BTreeSet<String>,
}

/// Plays `ops`, one every `gaps` simulated seconds, then compares.
async fn play(ops: &[(Op, u64)], covered: &mut Covered) -> Result<(), TestCaseError> {
    let db = TestDb::create("consistency").await.unwrap();
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let recorder = Arc::new(Recorder::new());
    tokio::spawn(audit::run_writer(pool.clone(), recorder.clone()));
    // Around the two changes of the clocks, some of the time.
    let start = now() - 220 * DAY;
    inventory::create_group(&pool, None, "lab", &[])
        .await
        .unwrap();
    for group in ACCOUNT_GROUPS {
        inventory::create_account_group(&pool, group).await.unwrap();
    }
    for (name, time_zone, target_zone, slots) in SCHEDULES {
        inventory::create_schedule(
            &pool,
            &NewSchedule {
                name,
                time_zone,
                target_zone,
                slots: slots.iter().map(|s| parse_slot(s).unwrap()).collect(),
            },
        )
        .await
        .unwrap();
    }
    inventory::create_network(
        &pool,
        &NewNetwork {
            name: NETWORK,
            prefixes: vec![Prefix::parse("10.2.0.0/16").unwrap()],
        },
    )
    .await
    .unwrap();
    let mut bosses = Vec::new();
    for boss in ["boss1", "boss2"] {
        bosses.push(inventory::add_user(&pool, boss, boss).await.unwrap());
        inventory::grant_role(&pool, boss, Role::Policy, Separation::Strict)
            .await
            .unwrap();
    }
    let policies = Policies::new();
    let mut world = World {
        owner: db.owner_pool().await,
        approvals: Approvals::new(
            pool.clone(),
            recorder.clone(),
            policies.clone(),
            None,
            86_400,
        )
        .with_ticket_formats(vec![TicketFormat::parse("INC-#{1,8}").unwrap()]),
        pool: pool.clone(),
        recorder: recorder.clone(),
        policies,
        bosses: [bosses[0], bosses[1]],
        made: Vec::new(),
    };
    world.date(start).await;
    behind(
        &world.owner,
        &format!("UPDATE access_history_start SET known_since = to_timestamp({start})"),
    )
    .await;
    // The last record of each change, and its simulated second.
    let mut dated: Vec<(u64, u64)> = Vec::new();
    let last_record = async || {
        assert!(recorder.flush(Duration::from_secs(10)).await);
        u64::try_from(count(&pool, "SELECT max(seq) FROM audit_record").await).unwrap()
    };
    dated.push((last_record().await, start));
    let mut at = start;
    for (op, gap) in ops {
        at += gap;
        world.run(op, at).await;
        world.date(at).await;
        dated.push((last_record().await, at));
    }

    // The chain, as an auditor exports it.
    let (container, _) = audit::export(&pool, Vec::new(), None).await.unwrap();
    let mut records = Vec::new();
    for frame in ExportReader::new(container.as_slice()).unwrap() {
        if let Frame::Record(body) = frame.unwrap() {
            let record = read_records(&pool, &[body]).await.remove(0);
            let at = dated.iter().find(|(seq, _)| record.seq <= *seq).unwrap().1;
            records.push((at, record));
        }
    }
    let kinds: Vec<String> = sqlx::query_scalar("SELECT DISTINCT kind FROM access_history")
        .fetch_all(&pool)
        .await
        .unwrap();
    covered.periods.extend(kinds);
    let mut end = Chain::default();
    for (at, r) in &records {
        end.apply(r, *at);
    }
    for (at, r) in &records {
        if let (Some(user), Some(name)) = (id(r, field::USER_ID), value(r, field::NAME)) {
            let named = matches!(name, Value::Text(_));
            prop_assert_eq!(named, !end.erased.contains(&user), "{} at {}", r.event, at);
        }
    }

    let mut instants = BTreeSet::new();
    for pair in dated.windows(2) {
        let (a, b) = (pair[0].1, pair[1].1);
        instants.extend([a, b - 1, a.midpoint(b), a + 40_000]);
    }
    instants.insert(at);
    instants.insert(at + 30 * DAY);
    for t in instants {
        let mut chain = Chain::default();
        for (_, r) in records.iter().take_while(|(at, _)| *at <= t) {
            chain.apply(r, dated_of(&dated, r.seq));
        }
        // The history of who was erased since is gone: the answer says so.
        let erased = !end.erased.is_subset(&chain.erased);
        chain.users.retain(|u, _| !end.erased.contains(u));
        covered.erased += usize::from(erased);
        let expected = sorted(chain.entries(t));
        let mut asked = Vec::new();
        for (id, resource) in &end.resources {
            let name = &resource.name;
            let read = answer(&pool, &on(name, t)).await;
            prop_assert!(read.known);
            prop_assert_eq!(read.erased_since.is_some(), erased, "at {}", t);
            let then = chain.resources.get(id);
            let state = &read.resource.as_ref().unwrap();
            prop_assert_eq!(
                state.state,
                if then.is_some() {
                    StateAt::Active
                } else {
                    StateAt::Absent
                }
            );
            if let Some(then) = then {
                prop_assert_eq!(&state.time_zone, &then.zone, "{} at {}", name, t);
            }
            asked.extend(read.entries.clone());
            covered.questions += 1;
            for (id, rule) in &read.rules {
                let request = rule.request.as_ref();
                covered.approvals += usize::from(request.is_some());
                prop_assert!(
                    request.is_none_or(|q| !q.approvers.is_empty()),
                    "{} without approver",
                    id
                );
            }
        }
        same(&sorted(asked), &expected, &format!("resources at {t}"))?;
        let mut asked = Vec::new();
        for (id, (name, _)) in &end.users {
            let read = answer(&pool, &who(name, t)).await;
            let person = read.user.unwrap();
            prop_assert_eq!(
                person.state,
                match chain.users.get(id) {
                    None => StateAt::Absent,
                    Some((_, true)) => StateAt::Disabled,
                    Some((_, false)) => StateAt::Active,
                },
                "{} at {}",
                name,
                t
            );
            let groups: Vec<String> = chain
                .user_groups
                .iter()
                .filter(|(_, u)| u == id)
                .map(|(g, _)| g.clone())
                .collect();
            prop_assert_eq!(person.groups, groups, "groups of {} at {}", name, t);
            let roles: Vec<String> = chain
                .roles
                .iter()
                .filter(|(u, _)| u == id)
                .map(|(_, r)| r.clone())
                .collect();
            prop_assert_eq!(person.roles, roles, "roles of {} at {}", name, t);
            asked.extend(read.entries);
            covered.questions += 1;
        }
        same(&sorted(asked), &expected, &format!("people at {t}"))?;
        for e in &expected {
            match &e.code {
                None => covered.allowed += 1,
                Some(code) => *covered.refused.entry(code.clone()).or_default() += 1,
            }
            covered.windows += usize::from(e.window_until.is_some());
            covered.restricted += usize::from(e.restricted_by.is_some());
        }
    }
    world.owner.close().await;
    pool.close().await;
    db.drop_database().await;
    Ok(())
}

fn dated_of(dated: &[(u64, u64)], seq: u64) -> u64 {
    dated.iter().find(|(last, _)| seq <= *last).unwrap().1
}

/// The answers of the database are those of the audit chain, at every
/// instant of random scenarios.
#[test]
fn the_history_tells_what_the_audit_chain_tells() {
    if ostena_core::testing::server("postgres").is_none() {
        return;
    }
    let cases = std::env::var("OSTENA_HISTORY_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(3);
    // The same scenarios at each run: the clock is the only difference.
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases,
            max_shrink_iters: 10,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::deterministic_rng(RngAlgorithm::ChaCha),
    );
    let covered = std::cell::RefCell::new(Covered::default());
    let gap = || 2..500_000u64;
    let strategy = (
        prop::collection::vec(gap(), first().len()),
        prop::collection::vec((op(), gap()), 18..32),
        prop::collection::vec(gap(), last().len()),
    );
    let result = runner.run(&strategy, |(gaps, random, ends)| {
        let ops: Vec<(Op, u64)> = first()
            .into_iter()
            .zip(gaps)
            .chain(random)
            .chain(last().into_iter().zip(ends))
            .collect();
        block_on(play(&ops, &mut covered.borrow_mut()))
    });
    if let Err(e) = result {
        panic!("{e}");
    }
    let covered = covered.into_inner();
    println!("{covered:?}");
    assert!(covered.questions > 500, "{covered:?}");
    assert!(covered.allowed > 100, "{covered:?}");
    assert!(
        covered.windows > 0
            && covered.approvals > 0
            && covered.restricted > 0
            && covered.erased > 0,
        "{covered:?}"
    );
    for code in ["ACC-E005", "INV-E006", "POL-E001", "POL-E002", "POL-E007"] {
        assert!(covered.refused.contains_key(code), "{code}: {covered:?}");
    }
    for kind in [
        "user_group_member",
        "account_group_member",
        "user_role",
        "user_disabled",
        "resource_time_zone",
        "approval_requirement",
        "right_suspended",
    ] {
        assert!(covered.periods.contains(kind), "{kind}: {covered:?}");
    }
}

/// Cost of an answer on a large core (ADR-0040, section 6): `cargo test -p
/// ostena-core --release --test access_history -- --ignored --nocapture`.
#[test]
#[ignore = "measure, on demand"]
fn cost_of_an_answer_on_a_large_core() {
    block_on(async {
        let Some(db) = TestDb::create("cost_of_an_answer_on_a_large_core").await else {
            return;
        };
        db.migrate().await;
        let pool = db.pool().await;
        let owner = db.owner_pool().await;
        audit::ensure_genesis(&pool).await.unwrap();
        inventory::create_group(&pool, None, "lab", &[])
            .await
            .unwrap();
        // 10 000 people in 200 groups, 100 000 accounts on 10 000 resources
        // in 500 groups, 10 000 rules (half between groups), and 200 000
        // memberships that ended.
        behind(
            &owner,
            "INSERT INTO app_user (id, name, display_name, created_at)
                 SELECT md5('u' || i)::uuid, 'user' || i, 'u', now() - interval '300 days'
                 FROM generate_series(0, 9999) i;
             INSERT INTO resource (id, name, host, port, gateway_group, ssh_host_p256_public,
                                   created_at)
                 SELECT md5('r' || i)::uuid, 'res' || i, 'h', 22, g.id,
                        decode('04' || repeat('11', 64), 'hex'), now() - interval '300 days'
                 FROM generate_series(0, 9999) i, gateway_group g;
             INSERT INTO target_account (id, resource_id, name, created_at)
                 SELECT md5('a' || i)::uuid, md5('r' || i / 10)::uuid, 'acc' || i,
                        now() - interval '300 days'
                 FROM generate_series(0, 99999) i;
             INSERT INTO user_group (id, name)
                 SELECT md5('ug' || i)::uuid, 'ug' || i FROM generate_series(0, 199) i;
             INSERT INTO account_group (id, name, created_by)
                 SELECT md5('ag' || i)::uuid, 'ag' || i, 't' FROM generate_series(0, 499) i;
             INSERT INTO user_group_member (group_id, user_id, source, added_at)
                 SELECT md5('ug' || i % 200)::uuid, md5('u' || i)::uuid, 'idp',
                        now() - interval '200 days'
                 FROM generate_series(0, 9999) i;
             INSERT INTO account_group_member (group_id, account_id, added_by, added_at)
                 SELECT md5('ag' || i % 500)::uuid, md5('a' || i)::uuid, 't',
                        now() - interval '200 days'
                 FROM generate_series(0, 99999) i;
             INSERT INTO access_history (kind, subject, object, value, started_at, ended_at)
                 SELECT 'user_group_member', md5('u' || i % 10000)::uuid,
                        md5('ug' || i * 7 % 200)::uuid, 'idp',
                        now() - interval '1 day' * (100 + i % 100),
                        now() - interval '1 day' * (50 + i % 50)
                 FROM generate_series(0, 199999) i;
             INSERT INTO access_rule (id, user_id, user_group_id, account_id, account_group_id,
                                      protocols, effect, max_session_secs, valid_from,
                                      valid_until, created_by, created_at)
                 SELECT md5('x' || i)::uuid,
                        CASE WHEN i % 2 = 1 THEN md5('u' || i)::uuid END,
                        CASE WHEN i % 2 = 0 THEN md5('ug' || i % 200)::uuid END,
                        CASE WHEN i % 2 = 1 THEN md5('a' || i * 10)::uuid END,
                        CASE WHEN i % 2 = 0 THEN md5('ag' || i % 500)::uuid END,
                        '{ssh}', 'allow', 3600,
                        extract(epoch FROM now())::bigint - 200 * 86400,
                        extract(epoch FROM now())::bigint + 100 * 86400, 't',
                        now() - interval '200 days'
                 FROM generate_series(0, 9999) i;
             UPDATE access_history_start SET known_since = now() - interval '250 days'",
        )
        .await;
        owner.close().await;
        let at = now() - 80 * DAY;
        let one = AccessQuestion {
            account: Some("acc500".into()),
            ..on("res50", at)
        };
        // Peak resident memory of this process, before and after.
        let peak = || {
            std::fs::read_to_string("/proc/self/status")
                .unwrap_or_default()
                .lines()
                .find(|l| l.starts_with("VmHWM"))
                .map(str::to_owned)
        };
        println!("{:?}", peak());
        for question in [who("user50", at), on("res50", at), one] {
            for _ in 0..3 {
                let start = std::time::Instant::now();
                let Built::Done(read) = history::build(&pool, &question, now()).await.unwrap()
                else {
                    panic!("no answer");
                };
                println!(
                    "{:?} {:?}: {} accesses, {} bytes, {:?}",
                    question.user,
                    question.resource,
                    read.content.total,
                    read.document.len(),
                    start.elapsed()
                );
            }
        }
        println!("{:?}", peak());
        pool.close().await;
        db.drop_database().await;
    });
}
