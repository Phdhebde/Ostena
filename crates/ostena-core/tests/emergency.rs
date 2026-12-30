//! Emergency accesses (ADR-0039, section 11) against PostgreSQL, the time
//! given by the test (see `common/mod.rs` for the environment): opened under
//! a rule that allows it and never beyond it, limited, alerted, ended,
//! reviewed by someone else, reminded until they are; what the database
//! refuses whatever the core does; what is kept, exported and erased.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;
mod ticket_stub;

use std::collections::BTreeMap;
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration;

use common::{TestDb, block_on};
use ostena_audit::{Record, Value, field};
use ostena_common::api::emergency::{EmergencyState, NewEmergency, TicketCheck, Verdict};
use ostena_common::api::history::AccessQuestion;
use ostena_common::api::portal::Protocol as WireProtocol;
use ostena_common::api::web::Role;
use ostena_common::config::{CoreEmergencyConfig, CoreRetentionConfig, CoreRightsReviewConfig};
use ostena_core::audit::{self, ManualClock, Recorder};
use ostena_core::emergency::{Emergencies, EmergencyCode, EmergencyError, Opened, Whose, list};
use ostena_core::functions::{Function, Functions};
use ostena_core::inventory::{self, NewRule, NewSchedule, RuleEffect, RuleSubject, RuleTarget};
use ostena_core::policy::{self, Policies};
use ostena_core::retention::Retention;
use ostena_core::testing::chain_contains;
use ostena_core::{access, erasure, history, review, schema, user_export};
use ostena_crypto::p256::SigningKey;
use ostena_policy::roles::Separation;
use ostena_policy::schedule::parse_slot;
use ostena_policy::{AccountId, Decision, Protocol, Request, UserId};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use ticket_stub::{Behaviour, Stub};

const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
const REASON: &str = "base de paie arrêtée, astreinte seule";
const NOTE: &str = "vérifié avec l'enregistrement et l'incident";

const SETTINGS: CoreEmergencyConfig = CoreEmergencyConfig {
    max_secs: 3_600,
    per_person_per_day: 2,
    total_per_day: 3,
    review_hours: 72,
};

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn hhmm(minute: i64) -> String {
    let m = minute.rem_euclid(1_440);
    format!("{:02}:{:02}", m / 60, m % 60)
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    recorder: Arc<Recorder>,
    policies: Arc<Policies>,
    emergencies: Arc<Emergencies>,
    people: BTreeMap<&'static str, Uuid>,
    /// Of `alice` on `backup`, 30 minutes of emergency.
    direct: Uuid,
    /// Of the group `ops` on the group `servers`, two hours of emergency.
    ops: Uuid,
}

/// `alice` and `bob` are in `ops`; `carol` in no group; `polly` and `percy`
/// hold the role `policy`, `percy` is in `ops` too. Every rule is under a
/// window closed now, but the one of `open`. `plain`: no emergency access;
/// `secret`: one, and a refusal.
async fn fixture(test: &str) -> Option<Fixture> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let recorder = Arc::new(Recorder::new());
    tokio::spawn(audit::run_writer(pool.clone(), recorder.clone()));
    inventory::create_group(&pool, None, "lab", &[])
        .await
        .unwrap();
    let mut people = BTreeMap::new();
    for name in ["alice", "bob", "carol", "polly", "percy"] {
        people.insert(name, inventory::add_user(&pool, name, name).await.unwrap());
    }
    for name in ["polly", "percy"] {
        inventory::grant_role(&pool, name, Role::Policy, Separation::Strict)
            .await
            .unwrap();
    }
    let key = SigningKey::generate().unwrap().0.verifying_key();
    inventory::add_resource(&pool, "srv", "10.20.0.5", 22, "lab", &key)
        .await
        .unwrap();
    for account in ["backup", "root", "secret", "open", "plain"] {
        inventory::add_account(&pool, "srv", account).await.unwrap();
    }
    inventory::create_account_group(&pool, "servers")
        .await
        .unwrap();
    inventory::add_account_group_member(&pool, "servers", "srv", "root")
        .await
        .unwrap();
    db.execute(
        "INSERT INTO user_group (id, name) VALUES (gen_random_uuid(), 'ops');
         INSERT INTO user_group_member (group_id, user_id, source)
             SELECT g.id, u.id, 'corp' FROM user_group g, app_user u
              WHERE u.name IN ('alice', 'bob', 'percy')",
    )
    .await;
    let minute = i64::try_from(now() % DAY / 60).unwrap();
    let slot = format!("*/{}-{}", hhmm(minute + 600), hhmm(minute + 660));
    inventory::create_schedule(
        &pool,
        &NewSchedule {
            name: "later",
            time_zone: "UTC",
            target_zone: false,
            slots: vec![parse_slot(&slot).unwrap()],
        },
    )
    .await
    .unwrap();
    let on = |account| RuleTarget::Account {
        resource: "srv",
        account,
    };
    let alice = RuleSubject::User("alice");
    let direct = rule(&pool, alice, on("backup"), Some(1_800), Some("later")).await;
    let ops = rule(
        &pool,
        RuleSubject::Group("ops"),
        RuleTarget::Group("servers"),
        Some(7_200),
        Some("later"),
    )
    .await;
    rule(&pool, alice, on("plain"), None, Some("later")).await;
    rule(&pool, alice, on("open"), Some(1_800), None).await;
    rule(&pool, alice, on("secret"), Some(1_800), Some("later")).await;
    inventory::create_rule(
        &pool,
        &NewRule {
            subject: alice,
            target: on("secret"),
            protocols: vec![Protocol::Ssh],
            effect: RuleEffect::Deny,
            valid_until: None,
            schedule: None,
            network: None,
            on_request: false,
        },
    )
    .await
    .unwrap();
    let policies = Policies::new();
    policies.reload(&pool, now()).await.unwrap();
    let emergencies = Arc::new(Emergencies::new(
        pool.clone(),
        recorder.clone(),
        policies.clone(),
        None,
        Some(SETTINGS),
    ));
    Some(Fixture {
        db,
        pool,
        recorder,
        policies,
        emergencies,
        people,
        direct,
        ops,
    })
}

/// A rule of 300 days on SSH, with `transfer` up to 10 MiB, two hours a
/// session.
async fn rule(
    pool: &PgPool,
    subject: RuleSubject<'_>,
    target: RuleTarget<'_>,
    emergency_secs: Option<u32>,
    schedule: Option<&str>,
) -> Uuid {
    inventory::create_rule(
        pool,
        &NewRule {
            subject,
            target,
            protocols: vec![Protocol::Ssh],
            effect: RuleEffect::Allow {
                functions: Functions::NONE.with(Function::Transfer),
                max_session_secs: 7_200,
                max_file_mib: NonZeroU16::new(10),
                emergency_secs,
            },
            valid_until: Some(now() + 300 * DAY),
            schedule,
            network: None,
            on_request: false,
        },
    )
    .await
    .unwrap()
}

fn ask(account: &str) -> NewEmergency {
    NewEmergency {
        resource: "srv".into(),
        account: account.into(),
        protocol: WireProtocol::Ssh,
        reason: REASON.into(),
        ticket: None,
    }
}

fn code<T: std::fmt::Debug>(result: Result<T, EmergencyError>) -> EmergencyCode {
    match result {
        Err(EmergencyError::Refused(code)) => code,
        other => panic!("refusal expected: {other:?}"),
    }
}

impl Fixture {
    async fn open(&self, who: &str, account: &str, at: u64) -> Result<Opened, EmergencyError> {
        self.emergencies
            .open(self.people[who], &ask(account), at)
            .await
    }

    async fn review(
        &self,
        who: &str,
        id: Uuid,
        verdict: Verdict,
        at: u64,
    ) -> Result<(), EmergencyError> {
        self.emergencies
            .review(self.people[who], id, verdict, NOTE, at)
            .await
    }

    async fn decide(&self, who: &str, account: &str, at: u64) -> Decision {
        self.policies.reload(&self.pool, at).await.unwrap();
        let id: String = sqlx::query_scalar("SELECT id::text FROM target_account WHERE name = $1")
            .bind(account)
            .fetch_one(&self.pool)
            .await
            .unwrap();
        self.policies.decide(&Request {
            user: UserId(policy::id128(self.people[who])),
            account: AccountId(policy::id128(Uuid::parse(&id).unwrap())),
            protocol: Protocol::Ssh,
            wanted: ostena_policy::Functions::NONE,
            wanted_file_mib: 0,
            origin: ostena_policy::Origin::Any,
            now: at,
        })
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn records(&self, event: &str) -> Vec<Record> {
        assert!(self.recorder.flush(Duration::from_secs(10)).await);
        let bodies: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT body FROM audit_record WHERE event = $1 ORDER BY seq")
                .bind(event)
                .fetch_all(&self.pool)
                .await
                .unwrap();
        bodies.iter().map(|b| Record::decode(b).unwrap()).collect()
    }

    /// The statement `sql`, as the service: whether the database takes it.
    async fn allows(&self, sql: &str) -> bool {
        sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&self.pool)
            .await
            .is_ok()
    }

    /// A session of `who` on `srv/account` under the rule `under`, closed
    /// after ten minutes.
    async fn session(&self, n: u8, who: &str, account: &str, under: Uuid, at: u64) -> Uuid {
        let id = Uuid::from_bytes([n; 16]);
        self.db
            .execute(&format!(
                "INSERT INTO agent (id, gateway_group)
                     SELECT '{agent}', id FROM gateway_group ON CONFLICT DO NOTHING;
                 INSERT INTO login_session (id, user_id, certificate_sha256, started_at,
                                            expires_at)
                     VALUES ('{id}', '{user}', decode(repeat('{n:02x}', 32), 'hex'), {at},
                             {at} + 28800);
                 INSERT INTO access_grant (jti, login_session_id, rule_id, agent_id,
                         gateway_group, resource_id, account, protocol, max_session_secs,
                         issued_at, expires_at)
                     SELECT decode(repeat('{n:02x}', 16), 'hex'), '{id}', '{under}', '{agent}',
                            r.gateway_group, r.id, '{account}', 'ssh', 3600, {at}, {at} + 60
                       FROM resource r WHERE r.name = 'srv';
                 INSERT INTO access_session (id, jti, agent_id, opened_at, deadline_at, closed_at)
                     VALUES ('{id}', decode(repeat('{n:02x}', 16), 'hex'), '{agent}', {at},
                             {at} + 3600, {at} + 600)",
                agent = Uuid::from_bytes([0xa9; 16]),
                user = self.people[who],
            ))
            .await;
        id
    }

    fn retention(&self, at: u64) -> Retention {
        Retention::new(
            self.pool.clone(),
            self.recorder.clone(),
            None,
            CoreRetentionConfig {
                recordings_days: 30,
                audit_days: 3_650,
                sessions_days: 30,
                accounts_days: 3_650,
            },
            vec![],
            Arc::new(ManualClock::new(at * 1_000)),
        )
    }

    async fn export(&self, name: &str) -> serde_json::Value {
        let built = user_export::build(&self.pool, name, None, 50 << 20).await;
        let user_export::Built::Done(export) = built.unwrap() else {
            panic!("{name}");
        };
        let mut document: serde_json::Value = serde_json::from_slice(&export.document).unwrap();
        document["events"].take();
        document
    }

    async fn erase(&self, name: &str) -> Result<Uuid, ostena_core::CoreError> {
        erasure::erase_user(
            &self.pool,
            name,
            "départ de la personne",
            None,
            365,
            &[],
            now(),
        )
        .await
    }

    async fn end(self) {
        self.pool.close().await;
        self.db.drop_database().await;
    }
}

#[test]
fn an_emergency_opens_at_once_and_is_reviewed_by_someone_else() {
    block_on(async {
        let Some(f) = fixture("an_emergency_opens_at_once_and_is_reviewed").await else {
            return;
        };
        let mut alerts = f.recorder.follow_alerts();
        let t = now();
        assert!(!f.decide("alice", "backup", t).await.is_allowed());
        // Nobody can be asked to watch in an emergency (ADR-0045).
        inventory::require_supervision(
            &f.pool,
            inventory::Admin::Database,
            inventory::RequirementScope::Everything,
        )
        .await
        .unwrap();
        let opened = f.open("alice", "backup", t).await.unwrap();
        let allowed = access::check(&f.pool, "alice", "srv", "backup", t).await;
        assert!(!allowed.unwrap().supervised);
        // For what the rule says, whatever the configuration allows more.
        assert_eq!(opened.valid_until, t + 1_800);
        match f.decide("alice", "backup", t).await {
            Decision::Allow(a) => {
                assert_eq!(policy::uuid_of(a.rule.0), opened.rule);
                assert_eq!(a.valid_until, t + 1_800);
                assert_eq!(a.max_session_secs, 1_800);
                assert_eq!(a.functions, ostena_policy::Functions::TRANSFER);
                assert_eq!(a.max_file_mib, NonZeroU16::new(10));
            }
            other @ Decision::Deny(_) => panic!("{other:?}"),
        }
        assert!(!f.decide("bob", "backup", t).await.is_allowed());
        assert!(!f.decide("alice", "backup", t + 1_800).await.is_allowed());
        // Recorded, and announced to the export at once.
        let record = f.records("emergency.opened").await.remove(0);
        assert!(alerts.has_changed().unwrap());
        assert_eq!(*alerts.borrow_and_update(), record.seq);
        assert_eq!(
            record.field(field::RULE_ID),
            Some(&Value::Uuid(opened.rule.to_bytes()))
        );
        assert_eq!(
            record.field(field::REVIEW_DUE_AT),
            Some(&Value::U64(t + 1_800 + 72 * HOUR))
        );
        assert!(!chain_contains(&f.pool, REASON.as_bytes()).await);

        // Its review: after its end, by someone else with the role.
        let end = t + 1_800;
        let refused = [
            ("polly", end - 1, EmergencyCode::StillActive),
            ("bob", end, EmergencyCode::NotReviewer),
            ("alice", end, EmergencyCode::NotReviewer),
        ];
        for (who, at, expected) in refused {
            let result = f.review(who, opened.id, Verdict::Justified, at).await;
            assert_eq!(code(result), expected, "{who}");
        }
        f.review("polly", opened.id, Verdict::NotJustified, end)
            .await
            .unwrap();
        assert_eq!(
            code(f.review("percy", opened.id, Verdict::Justified, end).await),
            EmergencyCode::AlreadyReviewed
        );
        let reviewed = f.records("emergency.reviewed").await.remove(0);
        assert_eq!(reviewed.outcome, ostena_audit::Outcome::Failure);
        assert!(!chain_contains(&f.pool, NOTE.as_bytes()).await);
        let mine = f.emergencies.of_user(f.people["alice"], end).await.unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].state, EmergencyState::Reviewed);
        let review = mine[0].review.as_ref().unwrap();
        assert_eq!((review.by.as_str(), review.note.as_str()), ("polly", NOTE));

        // Percy holds the role and opens one: they do not review it, see it
        // among theirs only, and end it before its time.
        let own = f.open("percy", "root", t).await.unwrap();
        assert_eq!(own.valid_until, t + 3_600, "bounded by the configuration");
        let to_review = f.emergencies.of_others(f.people["percy"], t).await.unwrap();
        assert!(to_review.iter().all(|e| e.user != "percy"));
        assert_eq!(
            code(f.emergencies.end(f.people["bob"], own.id, t).await),
            EmergencyCode::Unknown,
            "an access of someone else is not told of"
        );
        f.emergencies
            .end(f.people["percy"], own.id, t + 60)
            .await
            .unwrap();
        assert_eq!(
            code(f.emergencies.end(f.people["percy"], own.id, t + 61).await),
            EmergencyCode::Ended
        );
        assert!(!f.decide("percy", "root", t + 60).await.is_allowed());
        assert_eq!(
            code(f.review("percy", own.id, Verdict::Justified, t + 60).await),
            EmergencyCode::SelfReview
        );
        f.review("polly", own.id, Verdict::Justified, t + 60)
            .await
            .unwrap();
        assert_eq!(f.records("emergency.ended").await.len(), 1);
        f.end().await;
    });
}

#[test]
fn an_emergency_never_goes_beyond_the_rule() {
    block_on(async {
        let Some(f) = fixture("an_emergency_never_goes_beyond_the_rule").await else {
            return;
        };
        let t = now();
        for (who, account, expected) in [
            ("alice", "plain", EmergencyCode::NotOffered),
            ("alice", "secret", EmergencyCode::Forbidden),
            ("alice", "open", EmergencyCode::AlreadyAllowed),
            ("alice", "nobody", EmergencyCode::UnknownAccount),
            ("bob", "backup", EmergencyCode::NotOffered),
            ("carol", "root", EmergencyCode::NotOffered),
        ] {
            assert_eq!(
                code(f.open(who, account, t).await),
                expected,
                "{who} {account}"
            );
        }
        assert_eq!(f.records("emergency.refused").await.len(), 6);
        let mut other = ask("backup");
        other.protocol = WireProtocol::Rdp;
        assert_eq!(
            code(f.emergencies.open(f.people["alice"], &other, t).await),
            EmergencyCode::NotOffered
        );
        // A number no format admits: none is configured.
        let mut ticket = ask("backup");
        ticket.ticket = Some("INC-42".into());
        assert_eq!(
            code(f.emergencies.open(f.people["alice"], &ticket, t).await),
            EmergencyCode::BadTicket
        );
        let offered = f.emergencies.offered(f.people["alice"], t).await.unwrap();
        let mut lengths: Vec<u32> = offered.values().copied().collect();
        lengths.sort_unstable();
        // backup, open, secret, and root bounded by the configuration.
        assert_eq!(lengths, [1_800, 1_800, 1_800, 3_600]);
        assert!(
            f.emergencies
                .offered(f.people["carol"], t)
                .await
                .unwrap()
                .is_empty()
        );

        // What takes the rule away takes the emergency access away.
        f.open("alice", "backup", t).await.unwrap();
        f.open("bob", "root", t).await.unwrap();
        assert!(f.decide("alice", "backup", t).await.is_allowed());
        assert!(f.decide("bob", "root", t).await.is_allowed());
        inventory::revoke_rule(&f.pool, f.direct).await.unwrap();
        assert!(!f.decide("alice", "backup", t).await.is_allowed());
        assert!(f.decide("bob", "root", t).await.is_allowed());
        f.db.execute(
            "DELETE FROM user_group_member
              WHERE user_id = (SELECT id FROM app_user WHERE name = 'bob')",
        )
        .await;
        assert!(!f.decide("bob", "root", t).await.is_allowed());

        // Nor to another network than the one of the rule (ADR-0064).
        inventory::create_network(
            &f.pool,
            &inventory::NewNetwork {
                name: "siege",
                prefixes: vec![ostena_policy::Prefix::parse("10.2.0.0/16").unwrap()],
            },
        )
        .await
        .unwrap();
        inventory::create_rule(
            &f.pool,
            &NewRule {
                subject: RuleSubject::User("carol"),
                target: RuleTarget::Account {
                    resource: "srv",
                    account: "root",
                },
                protocols: vec![Protocol::Ssh],
                effect: RuleEffect::Allow {
                    functions: Functions::NONE,
                    max_session_secs: 7_200,
                    max_file_mib: None,
                    emergency_secs: Some(1_800),
                },
                valid_until: Some(t + DAY),
                schedule: Some("later"),
                network: Some("siege"),
                on_request: false,
            },
        )
        .await
        .unwrap();
        f.policies.reload(&f.pool, t).await.unwrap();
        f.open("carol", "root", t).await.unwrap();
        let opened = f
            .count(
                "SELECT count(*) FROM access_rule r JOIN source_network n ON n.id = r.network_id
                  WHERE r.emergency_id IS NOT NULL AND n.name = 'siege'",
            )
            .await;
        assert_eq!(opened, 1);
        f.end().await;
    });
}

#[test]
fn a_new_refusal_or_a_suspension_ends_an_emergency() {
    block_on(async {
        let Some(f) = fixture("a_new_refusal_or_a_suspension_ends_an_emergency").await else {
            return;
        };
        let t = now();
        f.open("alice", "root", t).await.unwrap();
        f.open("bob", "root", t).await.unwrap();
        f.db.execute(&format!(
            "INSERT INTO right_suspension (user_id, rule_id, suspended_at, origin)
             VALUES ('{}', '{}', {t}, 'dormant')",
            f.people["bob"], f.ops
        ))
        .await;
        assert!(!f.decide("bob", "root", t).await.is_allowed());
        assert!(f.decide("alice", "root", t).await.is_allowed());
        inventory::create_rule(
            &f.pool,
            &NewRule {
                subject: RuleSubject::Group("ops"),
                target: RuleTarget::Group("servers"),
                protocols: vec![Protocol::Ssh],
                effect: RuleEffect::Deny,
                valid_until: None,
                schedule: None,
                network: None,
                on_request: false,
            },
        )
        .await
        .unwrap();
        assert!(!f.decide("alice", "root", now()).await.is_allowed());
        f.end().await;
    });
}

#[test]
fn the_openings_are_limited() {
    block_on(async {
        let Some(f) = fixture("the_openings_are_limited").await else {
            return;
        };
        let t = now();
        // Together: the limits hold whatever the order.
        let tries = (0..6).map(|i| {
            let (emergencies, who) = (f.emergencies.clone(), ["alice", "bob"][i % 2]);
            let who = f.people[who];
            tokio::spawn(async move { emergencies.open(who, &ask("root"), t).await })
        });
        let mut opened = 0;
        for handle in tries.collect::<Vec<_>>() {
            match handle.await.unwrap() {
                Ok(_) => opened += 1,
                Err(EmergencyError::Refused(c)) => assert_eq!(c, EmergencyCode::AlreadyAllowed),
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(opened, 2, "one each: the others are already allowed");
        f.open("alice", "backup", t).await.unwrap();
        // Three in all.
        assert_eq!(
            code(f.open("percy", "root", t).await),
            EmergencyCode::TotalLimit
        );
        // Two for alice, even with a larger total.
        let wider = Emergencies::new(
            f.pool.clone(),
            f.recorder.clone(),
            f.policies.clone(),
            None,
            Some(CoreEmergencyConfig {
                total_per_day: 100,
                ..SETTINGS
            }),
        );
        let later = t + 3 * HOUR;
        assert_eq!(
            code(wider.open(f.people["alice"], &ask("root"), later).await),
            EmergencyCode::PersonLimit
        );
        wider
            .open(f.people["percy"], &ask("root"), later)
            .await
            .unwrap();
        // A day later it counts again.
        f.open("alice", "root", t + DAY).await.unwrap();
        f.end().await;
    });
}

#[test]
fn a_review_nobody_makes_is_announced_until_it_is_made() {
    block_on(async {
        let Some(f) = fixture("a_review_nobody_makes_is_announced").await else {
            return;
        };
        let t = now();
        let opened = f.open("alice", "backup", t).await.unwrap();
        let due = opened.valid_until + 72 * HOUR;
        let half = opened.valid_until + 36 * HOUR;
        assert_eq!(f.emergencies.remind(half - 1).await.unwrap(), 0);
        assert_eq!(f.emergencies.remind(half).await.unwrap(), 1);
        assert_eq!(f.emergencies.remind(half + HOUR).await.unwrap(), 0);
        assert_eq!(f.records("emergency.review_reminder").await.len(), 1);

        // Late: said every day, critical, and never closed.
        let mut alerts = f.recorder.follow_alerts();
        alerts.borrow_and_update();
        for day in 0..3 {
            assert_eq!(f.emergencies.remind(due + day * DAY).await.unwrap(), 1);
            assert_eq!(
                f.emergencies.remind(due + day * DAY + HOUR).await.unwrap(),
                0
            );
        }
        assert!(alerts.has_changed().unwrap());
        let late = f.records("emergency.review_overdue").await;
        assert_eq!(late.len(), 3);
        assert_eq!(late[2].field(field::NOTICES), Some(&Value::U64(4)));
        let listed = list(&f.pool, Whose::Everybody, due).await.unwrap();
        assert_eq!(listed[0].state, EmergencyState::ToReview);
        assert!(listed[0].overdue);
        // Alice opens no other one until then; the others do.
        assert_eq!(
            code(f.open("alice", "root", due + HOUR).await),
            EmergencyCode::ReviewLate
        );
        f.open("bob", "root", due + HOUR).await.unwrap();
        // Without the feature any more, the review is still made.
        let off = Emergencies::new(
            f.pool.clone(),
            f.recorder.clone(),
            f.policies.clone(),
            None,
            None,
        );
        assert_eq!(
            code(off.open(f.people["bob"], &ask("root"), due + 9 * DAY).await),
            EmergencyCode::NotOffered
        );
        off.review(
            f.people["polly"],
            opened.id,
            Verdict::Justified,
            NOTE,
            due + 3 * DAY,
        )
        .await
        .unwrap();
        f.open("alice", "root", due + 3 * DAY).await.unwrap();
        assert_eq!(f.records("emergency.review_overdue").await.len(), 3);
        f.end().await;
    });
}

/// The guards of migration 41: what the service cannot do, whatever its
/// code says.
#[test]
fn the_database_holds_the_openings_and_the_reviews() {
    block_on(async {
        let Some(f) = fixture("the_database_holds_the_openings_and_the_reviews").await else {
            return;
        };
        let t = now();
        let insert = |who: &str, account: &str, source: Uuid, until: u64| {
            format!(
                "INSERT INTO emergency_access (id, user_id, account_id, protocol, source_rule_id,
                     reason, ticket_check, opened_at, valid_until, review_due_at, next_notice_at)
                 SELECT gen_random_uuid(), '{}', a.id, 'ssh', '{source}', '{REASON}', 'none', {t},
                        {until}, {until} + 3600, {until} + 1800
                   FROM target_account a WHERE a.name = '{account}'",
                f.people[who]
            )
        };
        assert!(
            f.allows(&insert("alice", "backup", f.direct, t + 600))
                .await
        );
        for refused in [
            insert("bob", "backup", f.direct, t + 600),
            insert("alice", "root", f.direct, t + 600),
            insert("alice", "backup", f.direct, t + 1_801),
        ] {
            assert!(!f.allows(&refused).await, "{refused}");
        }
        let id = "(SELECT id FROM emergency_access)";
        let derived = |functions: &str, until: u64, secs: u32| {
            format!(
                "INSERT INTO access_rule (id, user_id, account_id, protocols, effect, functions,
                     max_session_secs, valid_from, valid_until, created_by, emergency_id,
                     max_file_mib)
                 SELECT gen_random_uuid(), user_id, account_id, '{{ssh}}', 'allow',
                        '{{{functions}}}', {secs}, {t}, {until}, 'test', id, 10
                   FROM emergency_access"
            )
        };
        for (functions, until, secs) in [
            ("port-forwarding", t + 600, 600),
            ("transfer", t + 601, 600),
            ("transfer", t + 600, 7_201),
        ] {
            assert!(
                !f.allows(&derived(functions, until, secs)).await,
                "{functions}"
            );
        }
        assert!(f.allows(&derived("transfer", t + 600, 600)).await);
        // Its review: never by the person, nor without the role, nor twice;
        // no deletion before it, no text rewritten.
        let review = |by: &str| {
            format!(
                "UPDATE emergency_access SET reviewed_by = '{}', reviewed_at = {t} + 600,
                        verdict = 'justified', review_note = '{NOTE_SQL}'",
                f.people[by]
            )
        };
        for refused in [
            review("alice"),
            review("bob"),
            format!("DELETE FROM emergency_access WHERE id = {id}"),
            "UPDATE emergency_access SET reason = 'un autre motif, plus tard'".into(),
            "UPDATE emergency_access SET reason = 'motif effacé avec le compte'".into(),
            "UPDATE emergency_access SET valid_until = valid_until + 60".into(),
            "UPDATE emergency_access SET review_due_at = review_due_at + 60".into(),
        ] {
            assert!(!f.allows(&refused).await, "{refused}");
        }
        assert!(f.allows(&review("polly")).await);
        assert!(!f.allows(&review("percy")).await);
        assert!(
            !f.allows("UPDATE emergency_access SET verdict = 'not_justified'")
                .await
        );
        f.end().await;
    });
}

const NOTE_SQL: &str = "vérifié avec les journaux";

#[test]
fn what_is_kept_exported_and_erased() {
    block_on(async {
        let Some(f) = fixture("what_is_kept_exported_and_erased").await else {
            return;
        };
        let t = now();
        let opened = f.open("alice", "backup", t).await.unwrap();
        f.session(1, "alice", "backup", opened.rule, t).await;
        let listed = f.emergencies.of_user(f.people["alice"], t).await.unwrap();
        assert_eq!(listed[0].sessions, 1);
        assert_eq!(listed[0].ticket_check, TicketCheck::None);
        // A use of the rule it was opened under (ADR-0040).
        assert_eq!(
            f.count(&format!(
                "SELECT count(*) FROM right_activity WHERE rule_id = '{}'",
                f.direct
            ))
            .await,
            1
        );
        // The history tells the emergency access behind the rule.
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let question = AccessQuestion {
            at: now(),
            user: Some("alice".into()),
            resource: None,
            account: None,
            refused: false,
        };
        let history::Built::Done(answer) = history::build(&f.pool, &question, now()).await.unwrap()
        else {
            panic!("answer expected");
        };
        let rule = &answer.content.rules[&opened.rule.to_string()];
        assert_eq!(rule.emergency, Some(opened.id.to_string()));

        // Not reviewed: neither the purge nor an erasure touches it.
        let old = t + 400 * DAY;
        f.retention(old).purge().await.unwrap();
        assert_eq!(f.count("SELECT count(*) FROM access_session").await, 1);
        assert_eq!(f.count("SELECT count(*) FROM emergency_access").await, 1);
        inventory::disable_user(&f.pool, "alice").await.unwrap();
        let held = f.erase("alice").await.unwrap_err();
        assert!(held.to_string().contains("urgence"), "{held}");
        // Nor does the schema go back.
        let owner = f.db.owner_pool().await;
        assert!(schema::revert(&owner, 40).await.is_err());
        // The connection keeps the lock of the migrations.
        owner.close().await;
        // The later migrations went back, one by one: applied again.
        f.db.migrate().await;

        // Reviewed.
        f.review("polly", opened.id, Verdict::Justified, t + 1_800)
            .await
            .unwrap();
        let alice = f.export("alice").await;
        let mine = &alice["emergency_accesses"][0];
        assert_eq!(mine["reason"], REASON);
        assert_eq!(mine["review_note"], NOTE);
        assert!(!alice.to_string().contains(&f.people["polly"].to_string()));
        assert!(!alice.to_string().contains("polly"));
        let polly = f.export("polly").await;
        assert_eq!(polly["emergency_reviews"][0]["review_note"], NOTE);
        assert!(!polly.to_string().contains(&f.people["alice"].to_string()));

        // Erased: no text left, the row stays with the session.
        f.erase("alice").await.unwrap();
        let texts: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT reason, review_note FROM emergency_access")
                .fetch_all(&f.pool)
                .await
                .unwrap();
        let erased = "motif effacé avec le compte".to_owned();
        assert_eq!(texts, [(erased.clone(), Some(erased))]);

        // Another one, reviewed: purged once past the period.
        let bob = f.open("bob", "root", t).await.unwrap();
        f.review("polly", bob.id, Verdict::Justified, t + HOUR)
            .await
            .unwrap();
        // The database deletes no rule before its real end: put both in the
        // past, behind the core.
        f.db.execute(
            "ALTER TABLE access_rule DISABLE TRIGGER USER;
             ALTER TABLE emergency_access DISABLE TRIGGER USER;
             UPDATE emergency_access SET opened_at = opened_at - 40 * 86400,
                 valid_until = valid_until - 40 * 86400, reviewed_at = reviewed_at - 40 * 86400,
                 review_due_at = review_due_at - 40 * 86400;
             UPDATE access_rule SET valid_from = valid_from - 40 * 86400,
                 valid_until = valid_until - 40 * 86400 WHERE emergency_id IS NOT NULL;
             UPDATE access_session SET opened_at = opened_at - 40 * 86400,
                 deadline_at = deadline_at - 40 * 86400, closed_at = closed_at - 40 * 86400;
             ALTER TABLE access_history_start DISABLE TRIGGER USER;
             UPDATE access_history_start SET known_since = now() - interval '35 days';
             ALTER TABLE access_history_start ENABLE TRIGGER USER;
             ALTER TABLE access_rule ENABLE TRIGGER USER;
             ALTER TABLE emergency_access ENABLE TRIGGER USER",
        )
        .await;
        let purged = f.retention(now()).purge().await.unwrap();
        // The one of alice waits for its grant, issued today.
        assert_eq!((purged.emergencies, purged.sessions), (1, 1));
        assert_eq!(f.count("SELECT count(*) FROM emergency_access").await, 1);
        assert_eq!(
            f.records("retention.purged")
                .await
                .last()
                .unwrap()
                .field(field::PURGED_EMERGENCIES),
            Some(&Value::U64(1))
        );
        // Everything reviewed: the schema goes back.
        let owner = f.db.owner_pool().await;
        assert_eq!(
            schema::revert(&owner, 40).await.unwrap(),
            [
                70, 69, 68, 67, 66, 65, 64, 63, 62, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50,
                49, 48, 47, 46, 45, 44, 43, 42, 41
            ]
        );
        owner.close().await;
        f.end().await;
    });
}

/// A rule kept for the day it serves is not taken for an unused one.
#[test]
fn an_emergency_rule_is_never_dormant() {
    block_on(async {
        let Some(f) = fixture("an_emergency_rule_is_never_dormant").await else {
            return;
        };
        let settings = CoreRightsReviewConfig {
            dormant_after_days: 30,
            ..CoreRightsReviewConfig::default()
        };
        review::dormant::pass(&f.pool, &f.recorder, &settings, now() + 60 * DAY)
            .await
            .unwrap();
        // `plain` for alice only: the other rules allow an emergency access.
        assert_eq!(f.count("SELECT count(*) FROM dormant_right").await, 1);
        f.end().await;
    });
}

/// The ticket system never holds an emergency back, whatever it says or
/// does not say: its answer is shown to the reviewer (ADR-0039, section 12).
#[test]
fn an_emergency_does_not_wait_for_the_ticket_system() {
    block_on(async {
        let Some(f) = fixture("an_emergency_does_not_wait_for_the_ticket_system").await else {
            return;
        };
        let stub = Stub::local().await;
        let mut patient = ticket_stub::config(stub.url());
        patient.timeout_ms = 10_000;
        let webhook = Arc::new(stub.webhook_with(&patient, &stub.ca));
        let formats = ostena_common::ticket::parse_all(&["INC-#{6}".into()]).unwrap();
        let build = |webhook| {
            Emergencies::new(
                f.pool.clone(),
                f.recorder.clone(),
                f.policies.clone(),
                None,
                Some(CoreEmergencyConfig {
                    per_person_per_day: 10,
                    total_per_day: 10,
                    ..SETTINGS
                }),
            )
            .with_tickets(formats.clone(), webhook)
        };
        let with = |account: &str| {
            let mut r = ask(account);
            r.ticket = Some("INC-004242".into());
            r
        };
        let t = now();
        let checked = build(Some(webhook));
        for (who, account, how, expected) in [
            ("alice", "root", Behaviour::Says(true), TicketCheck::Valid),
            (
                "alice",
                "backup",
                Behaviour::Says(false),
                TicketCheck::Refused,
            ),
            ("bob", "root", Behaviour::Silent, TicketCheck::Unavailable),
        ] {
            stub.set(how);
            let started = std::time::Instant::now();
            checked
                .open(f.people[who], &with(account), t)
                .await
                .unwrap();
            assert!(started.elapsed() < Duration::from_secs(4), "{expected:?}");
            let mine = checked.of_user(f.people[who], t).await.unwrap();
            let one = mine.iter().find(|e| e.account == account).unwrap();
            assert_eq!(one.ticket_check, expected);
            assert_eq!(one.ticket.as_deref(), Some("INC-004242"));
        }
        // Not asked for what would not open.
        let asked = stub.questions().len();
        let refused = checked.open(f.people["carol"], &with("root"), t).await;
        assert_eq!(code(refused), EmergencyCode::NotOffered);
        assert_eq!(stub.questions().len(), asked);
        // None configured: said as such.
        let unchecked = build(None);
        unchecked
            .open(f.people["percy"], &with("root"), t)
            .await
            .unwrap();
        let mine = unchecked.of_user(f.people["percy"], t).await.unwrap();
        assert_eq!(mine[0].ticket_check, TicketCheck::Unchecked);
        assert!(!chain_contains(&f.pool, b"INC-004242").await);
        f.end().await;
    });
}

/// The attacks of several hands at once (test grid of M4, D10): the person
/// reviews themselves with the role, and two reviewers, or one twice, reach
/// the same review.
#[test]
fn a_review_is_never_ones_own_and_is_made_once() {
    block_on(async {
        let Some(f) = fixture("a_review_is_made_once").await else {
            return;
        };
        let t = now();
        let opened = f.open("percy", "root", t).await.unwrap();
        let end = opened.valid_until;
        let own = f.review("percy", opened.id, Verdict::Justified, end).await;
        assert_eq!(code(own), EmergencyCode::SelfReview);
        let (first, second, own) = tokio::join!(
            f.review("polly", opened.id, Verdict::NotJustified, end),
            f.review("polly", opened.id, Verdict::Justified, end),
            f.review("percy", opened.id, Verdict::Justified, end),
        );
        assert_eq!(code(own), EmergencyCode::SelfReview);
        let (done, late) = if first.is_ok() {
            (first, second)
        } else {
            (second, first)
        };
        done.unwrap();
        assert_eq!(code(late), EmergencyCode::AlreadyReviewed);
        assert_eq!(f.records("emergency.reviewed").await.len(), 1);
        f.end().await;
    });
}
