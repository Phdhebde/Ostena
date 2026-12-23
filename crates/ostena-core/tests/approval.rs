//! Access requests and their approval (ADR-0031, § 8) against PostgreSQL
//! (see `common/mod.rs` for the environment): a request out of the window
//! or out of any rule, never against a refusal; an approval by a second
//! account with the role `policy`, never the requester, that creates a rule
//! the decision point allows; denial, withdrawal, expiry, and their audit
//! records.

#![allow(clippy::unwrap_used, clippy::panic, reason = "test")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{TestDb, block_on};
use ostena_common::api::approval::{NewAccessRequest, RequestBasis, RequestState};
use ostena_common::api::portal::Protocol as WireProtocol;
use ostena_common::api::web::Role;
use ostena_core::approval::{ApprovalCode, ApprovalError, Approvals};
use ostena_core::audit::{self, Recorder};
use ostena_core::functions::Functions;
use ostena_core::inventory::{self, NewRule, NewSchedule, RuleEffect, RuleSubject, RuleTarget};
use ostena_core::policy::{self, Policies};
use ostena_crypto::p256::SigningKey;
use ostena_policy::roles::Separation;
use ostena_policy::schedule::parse_slot;
use ostena_policy::{AccountId, Decision, Protocol, Request, UserId};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `hh:mm` of the UTC minute `minute` of the day, modulo one day.
fn hhmm(minute: i64) -> String {
    let m = minute.rem_euclid(1_440);
    format!("{:02}:{:02}", m / 60, m % 60)
}

struct Fixture {
    _db: TestDb,
    pool: PgPool,
    policies: Arc<Policies>,
    approvals: Approvals,
    alice: Uuid,
    bob: Uuid,
    carol: Uuid,
}

/// `alice` (no role), `bob` (policy), `carol` (no role); `srv-lab01` with
/// the accounts `backup` (a rule for alice under a window closed now),
/// `root` (no rule), `secret` (a refusal for alice) and `open` (a rule for
/// alice, open now).
async fn fixture(test: &str, ttl_secs: u64) -> Option<Fixture> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let recorder = Arc::new(Recorder::new());
    tokio::spawn(audit::run_writer(pool.clone(), recorder.clone()));
    inventory::create_group(&pool, None, "lab", &[])
        .await
        .unwrap();
    let alice = inventory::add_user(&pool, "alice", "Alice").await.unwrap();
    let bob = inventory::add_user(&pool, "bob", "Bob").await.unwrap();
    let carol = inventory::add_user(&pool, "carol", "Carol").await.unwrap();
    inventory::grant_role(&pool, "bob", Role::Policy, Separation::Strict)
        .await
        .unwrap();
    let key = SigningKey::generate().unwrap().0.verifying_key();
    inventory::add_resource(&pool, "srv-lab01", "10.20.0.5", 22, "lab", &key)
        .await
        .unwrap();
    for account in ["backup", "root", "secret", "open"] {
        inventory::add_account(&pool, "srv-lab01", account)
            .await
            .unwrap();
    }
    let minute = i64::try_from(now() % 86_400 / 60).unwrap();
    let later = parse_slot(&format!("*/{}-{}", hhmm(minute + 60), hhmm(minute + 120))).unwrap();
    inventory::create_schedule(
        &pool,
        &NewSchedule {
            name: "later",
            time_zone: "UTC",
            target_zone: false,
            slots: vec![later],
        },
    )
    .await
    .unwrap();
    let rule = |account, effect, schedule| NewRule {
        subject: RuleSubject::User("alice"),
        target: RuleTarget::Account {
            resource: "srv-lab01",
            account,
        },
        protocols: vec![Protocol::Ssh],
        effect,
        valid_until: Some(now() + 86_400),
        schedule,
    };
    let allow = RuleEffect::Allow {
        functions: Functions::NONE,
        max_session_secs: 3_600,
        max_file_mib: None,
    };
    for r in [
        rule("backup", allow, Some("later")),
        rule("secret", RuleEffect::Deny, None),
        rule("open", allow, None),
    ] {
        inventory::create_rule(&pool, &r).await.unwrap();
    }
    let policies = Policies::new();
    policies.reload(&pool, now()).await.unwrap();
    let approvals = Approvals::new(pool.clone(), recorder, policies.clone(), None, ttl_secs);
    Some(Fixture {
        _db: db,
        pool,
        policies,
        approvals,
        alice,
        bob,
        carol,
    })
}

fn ask(account: &str) -> NewAccessRequest {
    NewAccessRequest {
        resource: "srv-lab01".into(),
        account: account.into(),
        protocol: WireProtocol::Ssh,
        functions: vec![],
        starts_at: None,
        duration_secs: 900,
        reason: "incident 4242 : redémarrage".into(),
    }
}

fn code<T: std::fmt::Debug>(result: Result<T, ApprovalError>) -> ApprovalCode {
    match result {
        Err(ApprovalError::Refused(code)) => code,
        other => panic!("refusal expected: {other:?}"),
    }
}

/// Waits until the chain holds `n` records of `event` (written at best by
/// the writer task).
async fn records(pool: &PgPool, event: &str, n: i64) {
    for _ in 0..100 {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event = $1")
            .bind(event)
            .fetch_one(pool)
            .await
            .unwrap();
        if count >= n {
            assert_eq!(count, n, "{event}");
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{n} records {event} expected");
}

impl Fixture {
    fn decide(&self, user: Uuid, account: Uuid, at: u64) -> Decision {
        self.policies.decide(&Request {
            user: UserId(policy::id128(user)),
            account: AccountId(policy::id128(account)),
            protocol: Protocol::Ssh,
            wanted: ostena_policy::Functions::NONE,
            wanted_file_mib: 0,
            now: at,
        })
    }

    async fn account(&self, name: &str) -> Uuid {
        let id: String = sqlx::query_scalar("SELECT id::text FROM target_account WHERE name = $1")
            .bind(name)
            .fetch_one(&self.pool)
            .await
            .unwrap();
        Uuid::parse(&id).unwrap()
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario, from the request to the decisions"
)]
fn a_request_out_of_its_window_is_approved_by_a_second_account() {
    block_on(async {
        let Some(f) = fixture("a_request_out_of_its_window_is_approved", 3_600).await else {
            return;
        };
        let t = now();
        // Out of the window: admitted.
        let id = f
            .approvals
            .create(f.alice, &ask("backup"), t)
            .await
            .unwrap();
        let mine = f.approvals.of_requester(f.alice).await.unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].basis, RequestBasis::OutsideWindow);
        assert_eq!(mine[0].state, RequestState::Pending);
        assert_eq!(mine[0].expires_at, t + 3_600);
        // A second one for the same account: refused while pending.
        assert_eq!(
            code(f.approvals.create(f.alice, &ask("backup"), t).await),
            ApprovalCode::AlreadyPending
        );
        // Out of any rule: admitted. Against a refusal, or already allowed:
        // refused. An unknown account: refused.
        let root = f.approvals.create(f.alice, &ask("root"), t).await.unwrap();
        assert_eq!(
            code(f.approvals.create(f.alice, &ask("secret"), t).await),
            ApprovalCode::Forbidden
        );
        assert_eq!(
            code(f.approvals.create(f.alice, &ask("open"), t).await),
            ApprovalCode::AlreadyAllowed
        );
        assert_eq!(
            code(f.approvals.create(f.alice, &ask("nobody"), t).await),
            ApprovalCode::UnknownAccount
        );
        // A start in the past, or more than 7 days ahead.
        for start in [t - 3_600, t + 8 * 86_400] {
            let mut r = ask("root");
            r.starts_at = Some(start);
            assert_eq!(
                code(f.approvals.create(f.carol, &r, t).await),
                ApprovalCode::BadRange
            );
        }
        records(&f.pool, "access_request.created", 2).await;

        // The pending list of bob: both; alice and carol hold no role.
        assert_eq!(f.approvals.pending_for(f.bob, t).await.unwrap().len(), 2);
        assert_eq!(
            code(f.approvals.approve(f.carol, id, None, t).await),
            ApprovalCode::NotApprover
        );
        // Never the requester: bob's own request is not his to decide.
        let own = f.approvals.create(f.bob, &ask("root"), t).await.unwrap();
        assert_eq!(
            code(f.approvals.approve(f.bob, own, None, t).await),
            ApprovalCode::SelfDecision
        );
        assert_eq!(f.approvals.pending_for(f.bob, t).await.unwrap().len(), 2);
        // ... nor by the database.
        let direct = sqlx::query(
            "UPDATE access_request SET state = 'denied', decided_by = requester_id,
                    decided_at = 1, decision_reason = 'moi-même, pour voir'
             WHERE id = $1::text::uuid",
        )
        .bind(own.to_string())
        .execute(&f.pool)
        .await;
        assert!(direct.is_err());

        // Approved by bob: a rule for alice on backup for the range.
        let backup = f.account("backup").await;
        assert!(!f.decide(f.alice, backup, t).is_allowed());
        let rule = f
            .approvals
            .approve(f.bob, id, Some("astreinte confirmée"), t)
            .await
            .unwrap();
        f.policies.reload(&f.pool, t).await.unwrap();
        match f.decide(f.alice, backup, t) {
            Decision::Allow(a) => {
                assert_eq!(policy::uuid_of(a.rule.0), rule);
                assert_eq!(a.valid_until, t + 900);
                assert!(a.max_session_secs <= 900);
            }
            other @ Decision::Deny(_) => panic!("{other:?}"),
        }
        // Not after the range: the session would end then.
        assert!(!f.decide(f.alice, backup, t + 900).is_allowed());
        records(&f.pool, "access_request.approved", 1).await;
        let mine = f.approvals.of_requester(f.alice).await.unwrap();
        let approved = mine.iter().find(|r| r.id == id.to_string()).unwrap();
        assert_eq!(approved.state, RequestState::Approved);
        assert_eq!(approved.decided_by.as_deref(), Some("bob"));
        assert_eq!(approved.valid_from, Some(t));
        assert_eq!(approved.valid_until, Some(t + 900));
        // Decided once.
        assert_eq!(
            code(f.approvals.approve(f.bob, id, None, t).await),
            ApprovalCode::NotPending
        );

        // Denied, with a reason only.
        assert_eq!(
            code(f.approvals.deny(f.bob, root, None, t).await),
            ApprovalCode::ReasonRequired
        );
        f.approvals
            .deny(f.bob, root, Some("aucun incident ouvert"), t)
            .await
            .unwrap();
        records(&f.pool, "access_request.denied", 1).await;
        let root_id = f.account("root").await;
        assert!(!f.decide(f.alice, root_id, t).is_allowed());
    });
}

#[test]
fn an_approval_never_lifts_a_refusal() {
    block_on(async {
        let Some(f) = fixture("an_approval_never_lifts_a_refusal", 3_600).await else {
            return;
        };
        let t = now();
        let id = f.approvals.create(f.alice, &ask("root"), t).await.unwrap();
        // A refusal written after the request: the approval is refused.
        inventory::create_rule(
            &f.pool,
            &NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account {
                    resource: "srv-lab01",
                    account: "root",
                },
                protocols: vec![Protocol::Ssh],
                effect: RuleEffect::Deny,
                valid_until: None,
                schedule: None,
            },
        )
        .await
        .unwrap();
        // The refusal applies from the second it was written, not from the one
        // of the request.
        let t = now();
        assert_eq!(
            code(f.approvals.approve(f.bob, id, None, t).await),
            ApprovalCode::Forbidden
        );
        let root = f.account("root").await;
        f.policies.reload(&f.pool, t).await.unwrap();
        assert!(!f.decide(f.alice, root, t).is_allowed());
    });
}

#[test]
fn requests_are_withdrawn_and_expire() {
    block_on(async {
        let Some(f) = fixture("requests_are_withdrawn_and_expire", 300).await else {
            return;
        };
        let t = now();
        let id = f.approvals.create(f.alice, &ask("root"), t).await.unwrap();
        // Only by the requester.
        assert_eq!(
            code(f.approvals.cancel(f.carol, id, t).await),
            ApprovalCode::UnknownRequest
        );
        f.approvals.cancel(f.alice, id, t).await.unwrap();
        assert_eq!(
            code(f.approvals.cancel(f.alice, id, t).await),
            ApprovalCode::NotPending
        );
        records(&f.pool, "access_request.cancelled", 1).await;

        // Expires after the life of a request; then neither decided nor
        // listed as pending.
        let late = f
            .approvals
            .create(f.alice, &ask("backup"), t)
            .await
            .unwrap();
        assert_eq!(f.approvals.expire_due(t + 299).await.unwrap(), 0);
        assert_eq!(
            f.approvals.pending_for(f.bob, t + 300).await.unwrap(),
            vec![]
        );
        assert_eq!(
            code(f.approvals.approve(f.bob, late, None, t + 300).await),
            ApprovalCode::NotPending
        );
        // The refused approval above rolls its transaction back in the
        // background, and a sweep skips a locked row: as the core does, sweep
        // again until the row is free.
        let mut expired = 0;
        for _ in 0..100 {
            expired = f.approvals.expire_due(t + 300).await.unwrap();
            if expired > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(expired, 1);
        records(&f.pool, "access_request.expired", 1).await;
        let mine = f.approvals.of_requester(f.alice).await.unwrap();
        let states: Vec<_> = mine.iter().map(|r| r.state).collect();
        assert!(states.contains(&RequestState::Expired));
        assert!(states.contains(&RequestState::Cancelled));

        // A range set ahead: the request expires at its end at the latest,
        // and its rule starts at the start asked.
        let mut ahead = ask("root");
        ahead.starts_at = Some(t + 600);
        let id = f.approvals.create(f.alice, &ahead, t).await.unwrap();
        f.approvals.approve(f.bob, id, None, t).await.unwrap();
        f.policies.reload(&f.pool, t).await.unwrap();
        let root = f.account("root").await;
        assert!(!f.decide(f.alice, root, t).is_allowed());
        assert!(f.decide(f.alice, root, t + 600).is_allowed());
        assert!(!f.decide(f.alice, root, t + 1_500).is_allowed());
    });
}

#[test]
fn a_user_has_twenty_pending_requests_at_most() {
    block_on(async {
        let Some(f) = fixture("a_user_has_twenty_pending_requests_at_most", 3_600).await else {
            return;
        };
        let t = now();
        for i in 0..20 {
            let name = format!("acct{i}");
            inventory::add_account(&f.pool, "srv-lab01", &name)
                .await
                .unwrap();
            f.approvals.create(f.carol, &ask(&name), t).await.unwrap();
        }
        assert_eq!(
            code(f.approvals.create(f.carol, &ask("root"), t).await),
            ApprovalCode::TooMany
        );
    });
}

#[test]
fn an_approval_keeps_the_limit_on_files_of_the_closed_rule() {
    block_on(async {
        let Some(f) = fixture("an_approval_keeps_the_limit_on_files", 3_600).await else {
            return;
        };
        let t = now();
        let limit = std::num::NonZeroU16::new(20);
        inventory::create_rule(
            &f.pool,
            &NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account {
                    resource: "srv-lab01",
                    account: "root",
                },
                protocols: vec![Protocol::Ssh],
                effect: RuleEffect::Allow {
                    functions: Functions::parse(&["transfer"]).unwrap(),
                    max_session_secs: 3_600,
                    max_file_mib: limit,
                },
                valid_until: Some(t + 86_400),
                schedule: Some("later"),
            },
        )
        .await
        .unwrap();
        f.policies.reload(&f.pool, t).await.unwrap();
        let mut request = ask("root");
        request.functions = vec!["transfer".into()];
        let id = f.approvals.create(f.alice, &request, t).await.unwrap();
        f.approvals.approve(f.bob, id, None, t).await.unwrap();
        f.policies.reload(&f.pool, t).await.unwrap();
        let root = f.account("root").await;
        match f.decide(f.alice, root, t) {
            Decision::Allow(a) => assert_eq!(a.max_file_mib, limit),
            other @ Decision::Deny(_) => panic!("{other:?}"),
        }
        let rules = inventory::list_rules(&f.pool).await.unwrap();
        assert_eq!(rules.iter().filter(|r| r.max_file_mib == limit).count(), 2);
    });
}
