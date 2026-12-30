//! Access requests and their approval (ADR-0031, § 8) against PostgreSQL
//! (see `common/mod.rs` for the environment): a request out of the window
//! or out of any rule, never against a refusal; an approval by a second
//! account with the role `policy`, never the requester, that creates a rule
//! the decision point allows; denial, withdrawal, expiry, and their audit
//! records. Two approvals by different people, ticket numbers and what an
//! access requires (ADR-0039).

#![allow(clippy::unwrap_used, clippy::panic, reason = "test")]

mod common;
mod ticket_stub;

use std::sync::Arc;
use std::time::Duration;

use common::{TestDb, block_on};
use ostena_common::api::approval::{NewAccessRequest, RequestBasis, RequestState};
use ostena_common::api::portal::Protocol as WireProtocol;
use ostena_common::api::web::Role;
use ostena_core::approval::{Approval, ApprovalCode, ApprovalError, Approvals};
use ostena_core::audit::{self, Recorder};
use ostena_core::functions::Functions;
use ostena_core::inventory::{
    self, NewRule, NewSchedule, Requirement, RequirementScope, RuleEffect, RuleSubject, RuleTarget,
};
use ostena_core::policy::{self, Policies};
use ostena_crypto::p256::SigningKey;
use ostena_policy::roles::Separation;
use ostena_policy::schedule::parse_slot;
use ostena_policy::{AccountId, Decision, Protocol, Request, UserId};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use ticket_stub::{Behaviour, Stub};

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

/// As [`hhmm`], for the end of a slot: midnight is written `24:00`.
fn slot_end(minute: i64) -> String {
    match hhmm(minute).as_str() {
        "00:00" => "24:00".into(),
        other => other.into(),
    }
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
    let later = parse_slot(&format!(
        "*/{}-{}",
        hhmm(minute + 60),
        slot_end(minute + 120)
    ))
    .unwrap();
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
        network: None,
        on_request: false,
    };
    let allow = RuleEffect::Allow {
        functions: Functions::NONE,
        max_session_secs: 3_600,
        max_file_mib: None,
        emergency_secs: None,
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
        ticket: None,
    }
}

fn code<T: std::fmt::Debug>(result: Result<T, ApprovalError>) -> ApprovalCode {
    match result {
        Err(ApprovalError::Refused(code)) => code,
        other => panic!("refusal expected: {other:?}"),
    }
}

/// The rule created by the last approval.
fn granted(result: Result<Approval, ApprovalError>) -> Uuid {
    match result {
        Ok(Approval::Granted(rule)) => rule,
        other => panic!("rule expected: {other:?}"),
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

const TWO: Requirement = Requirement {
    approvals: 2,
    ticket: false,
};

impl Fixture {
    /// Another account with the role `policy`.
    async fn approver(&self, name: &str) -> Uuid {
        let id = inventory::add_user(&self.pool, name, name).await.unwrap();
        self.grant_policy(name).await;
        id
    }

    async fn grant_policy(&self, name: &str) {
        inventory::grant_role(&self.pool, name, Role::Policy, Separation::Strict)
            .await
            .unwrap();
    }

    async fn require(&self, scope: RequirementScope<'_>, requirement: Requirement) {
        inventory::set_requirement(&self.pool, inventory::Admin::Database, scope, requirement)
            .await
            .unwrap();
    }

    /// The number of rules created by approvals.
    async fn rules(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM access_rule WHERE request_id IS NOT NULL")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    fn decide(&self, user: Uuid, account: Uuid, at: u64) -> Decision {
        self.policies.decide(&Request {
            user: UserId(policy::id128(user)),
            account: AccountId(policy::id128(account)),
            protocol: Protocol::Ssh,
            wanted: ostena_policy::Functions::NONE,
            wanted_file_mib: 0,
            origin: ostena_policy::Origin::Any,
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
        let rule = granted(
            f.approvals
                .approve(f.bob, id, Some("astreinte confirmée"), t)
                .await,
        );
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
                network: None,
                on_request: false,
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
fn an_approval_keeps_the_limits_of_the_closed_rule() {
    block_on(async {
        let Some(f) = fixture("an_approval_keeps_the_limit_on_files", 3_600).await else {
            return;
        };
        let t = now();
        let limit = std::num::NonZeroU16::new(20);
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
                    emergency_secs: None,
                },
                valid_until: Some(t + 86_400),
                schedule: Some("later"),
                network: Some("siege"),
                on_request: false,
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
        // Nor does it open from another network than the rule (ADR-0064).
        let siege = |r: &&inventory::RuleRow| r.network.as_deref() == Some("siege");
        assert_eq!(rules.iter().filter(siege).count(), 2);
        let from = |address: &str| {
            f.policies.decide(&Request {
                user: UserId(policy::id128(f.alice)),
                account: AccountId(policy::id128(root)),
                protocol: Protocol::Ssh,
                wanted: ostena_policy::Functions::NONE,
                wanted_file_mib: 0,
                origin: ostena_policy::Origin::Address(address.parse().unwrap()),
                now: t,
            })
        };
        assert!(matches!(from("10.2.3.4"), Decision::Allow(_)));
        let Decision::Deny(refused) = from("10.3.3.4") else {
            panic!("allowed from elsewhere");
        };
        assert_eq!(refused.code.as_str(), "POL-E008");
    });
}

#[test]
fn two_different_people_approve() {
    block_on(async {
        let Some(f) = fixture("two_different_people_approve", 3_600).await else {
            return;
        };
        let dave = f.approver("dave").await;
        f.require(RequirementScope::Resource("srv-lab01"), TWO)
            .await;
        let t = now();
        let id = f.approvals.create(f.alice, &ask("root"), t).await.unwrap();
        let mine = f.approvals.of_requester(f.alice).await.unwrap();
        assert_eq!(
            (mine[0].approvals_required, mine[0].approvals.len()),
            (2, 0)
        );

        // The first approval grants nothing.
        assert_eq!(
            f.approvals
                .approve(f.bob, id, Some("vu avec l'astreinte"), t)
                .await
                .unwrap(),
            Approval::Added {
                given: 1,
                required: 2
            }
        );
        assert_eq!(f.rules().await, 0);
        let root = f.account("root").await;
        f.policies.reload(&f.pool, t).await.unwrap();
        assert!(!f.decide(f.alice, root, t).is_allowed());
        records(&f.pool, "access_request.approval_added", 1).await;
        records(&f.pool, "access_request.approved", 0).await;
        let mine = f.approvals.of_requester(f.alice).await.unwrap();
        assert_eq!(mine[0].state, RequestState::Pending);
        assert_eq!(mine[0].decided_by, None);
        assert_eq!(mine[0].approvals[0].approver, "bob");
        assert_eq!(
            mine[0].approvals[0].reason.as_deref(),
            Some("vu avec l'astreinte")
        );
        // It no longer waits for bob, but for dave.
        assert_eq!(f.approvals.pending_for(f.bob, t).await.unwrap(), vec![]);
        assert_eq!(f.approvals.pending_for(dave, t).await.unwrap().len(), 1);

        // Neither bob again, nor alice with the role, nor carol without it.
        assert_eq!(
            code(f.approvals.approve(f.bob, id, None, t).await),
            ApprovalCode::AlreadyApproved
        );
        f.grant_policy("alice").await;
        assert_eq!(
            code(f.approvals.approve(f.alice, id, None, t).await),
            ApprovalCode::SelfDecision
        );
        assert_eq!(
            code(f.approvals.approve(f.carol, id, None, t).await),
            ApprovalCode::NotApprover
        );
        assert_eq!(f.rules().await, 0);

        // The second person: the rule, in the same transaction.
        let rule = granted(f.approvals.approve(dave, id, None, t + 5).await);
        f.policies.reload(&f.pool, t + 5).await.unwrap();
        match f.decide(f.alice, root, t + 5) {
            Decision::Allow(a) => {
                assert_eq!(policy::uuid_of(a.rule.0), rule);
                // From the last approval.
                assert_eq!(a.valid_until, t + 5 + 900);
            }
            other @ Decision::Deny(_) => panic!("{other:?}"),
        }
        let mine = f.approvals.of_requester(f.alice).await.unwrap();
        assert_eq!(mine[0].state, RequestState::Approved);
        assert_eq!(mine[0].decided_by.as_deref(), Some("dave"));
        let names: Vec<_> = mine[0].approvals.iter().map(|a| &a.approver).collect();
        assert_eq!(names, ["bob", "dave"]);
        records(&f.pool, "access_request.approved", 1).await;
        // The last record names the earlier approver.
        assert!(
            ostena_core::testing::chain_contains(&f.pool, b"earlier_approvers").await
                && ostena_core::testing::chain_contains(&f.pool, f.bob.to_string().as_bytes())
                    .await
        );
        assert_eq!(
            code(f.approvals.approve(dave, id, None, t + 6).await),
            ApprovalCode::NotPending
        );
    });
}

#[test]
fn one_denial_ends_a_request_already_approved_once() {
    block_on(async {
        let Some(f) = fixture("one_denial_ends_a_request", 3_600).await else {
            return;
        };
        let dave = f.approver("dave").await;
        f.require(RequirementScope::Everything, TWO).await;
        let t = now();
        // By the other approver, then by the one who changes their mind.
        for (account, denier) in [("root", dave), ("backup", f.bob)] {
            let id = f.approvals.create(f.alice, &ask(account), t).await.unwrap();
            f.approvals.approve(f.bob, id, None, t).await.unwrap();
            f.approvals
                .deny(denier, id, Some("aucun incident ouvert"), t)
                .await
                .unwrap();
            assert_eq!(
                code(f.approvals.approve(dave, id, None, t).await),
                ApprovalCode::NotPending
            );
        }
        assert_eq!(f.rules().await, 0);
        // An approval does not keep a request from expiring.
        let id = f.approvals.create(f.alice, &ask("root"), t).await.unwrap();
        f.approvals.approve(f.bob, id, None, t).await.unwrap();
        assert_eq!(
            code(f.approvals.approve(dave, id, None, t + 3_600).await),
            ApprovalCode::NotPending
        );
    });
}

#[test]
fn an_approver_who_lost_the_role_or_the_account_no_longer_counts() {
    block_on(async {
        let Some(f) = fixture("an_approver_who_lost_the_role", 3_600).await else {
            return;
        };
        let dave = f.approver("dave").await;
        let erin = f.approver("erin").await;
        f.require(RequirementScope::Resource("srv-lab01"), TWO)
            .await;
        let t = now();
        let added = Approval::Added {
            given: 1,
            required: 2,
        };
        let id = f.approvals.create(f.alice, &ask("root"), t).await.unwrap();
        assert_eq!(
            f.approvals.approve(f.bob, id, None, t).await.unwrap(),
            added
        );
        inventory::revoke_role(&f.pool, "bob", Role::Policy)
            .await
            .unwrap();
        let mine = f.approvals.of_requester(f.alice).await.unwrap();
        assert_eq!(mine[0].approvals, vec![]);
        // dave is the first that counts; then disabled, no more.
        assert_eq!(f.approvals.approve(dave, id, None, t).await.unwrap(), added);
        inventory::disable_user(&f.pool, "dave").await.unwrap();
        assert_eq!(
            code(f.approvals.approve(dave, id, None, t).await),
            ApprovalCode::NotApprover
        );
        assert_eq!(f.approvals.approve(erin, id, None, t).await.unwrap(), added);
        assert_eq!(f.rules().await, 0);
        // The database does not let the request through either.
        let direct = sqlx::query(
            "UPDATE access_request SET state = 'approved', decided_by = $2::text::uuid,
                    decided_at = 1 WHERE id = $1::text::uuid",
        )
        .bind(id.to_string())
        .bind(erin.to_string())
        .execute(&f.pool)
        .await;
        assert!(direct.is_err());
        let frank = f.approver("frank").await;
        granted(f.approvals.approve(frank, id, None, t).await);
        assert_eq!(f.rules().await, 1);
    });
}

#[test]
fn simultaneous_approvals_count_once_each() {
    block_on(async {
        let Some(f) = fixture("simultaneous_approvals_count_once_each", 3_600).await else {
            return;
        };
        let dave = f.approver("dave").await;
        let erin = f.approver("erin").await;
        f.require(RequirementScope::Resource("srv-lab01"), TWO)
            .await;
        let t = now();
        for account in ["root", "backup"] {
            // The same person twice: one counts.
            let id = f.approvals.create(f.alice, &ask(account), t).await.unwrap();
            let twice = tokio::join!(
                f.approvals.approve(f.bob, id, None, t),
                f.approvals.approve(f.bob, id, None, t)
            );
            let results = [twice.0, twice.1];
            assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
            for r in results {
                match r {
                    Ok(a) => assert_eq!(
                        a,
                        Approval::Added {
                            given: 1,
                            required: 2
                        }
                    ),
                    e @ Err(_) => assert_eq!(code(e), ApprovalCode::AlreadyApproved),
                }
            }
            f.approvals.cancel(f.alice, id, t).await.unwrap();

            // Three people at once: one adds, one grants, one is late.
            let id = f.approvals.create(f.alice, &ask(account), t).await.unwrap();
            let before = f.rules().await;
            let all = tokio::join!(
                f.approvals.approve(f.bob, id, None, t),
                f.approvals.approve(dave, id, None, t),
                f.approvals.approve(erin, id, None, t)
            );
            let (mut added, mut created, mut late) = (0, 0, 0);
            for r in [all.0, all.1, all.2] {
                match r {
                    Ok(Approval::Added { given: 1, .. }) => added += 1,
                    Ok(Approval::Granted(_)) => created += 1,
                    r => {
                        assert_eq!(code(r), ApprovalCode::NotPending);
                        late += 1;
                    }
                }
            }
            assert_eq!((added, created, late), (1, 1, 1));
            assert_eq!(f.rules().await, before + 1);
        }
    });
}

#[test]
#[expect(clippy::too_many_lines, reason = "one scenario, step by step")]
fn the_strictest_requirement_wins_and_only_goes_up() {
    block_on(async {
        let Some(f) = fixture("the_strictest_requirement_wins", 3_600).await else {
            return;
        };
        let dave = f.approver("dave").await;
        let t = now();
        // Nothing set: one approval, as before.
        let before = f.approvals.create(f.alice, &ask("root"), t).await.unwrap();
        let required = async |id: Uuid| -> i16 {
            sqlx::query_scalar(
                "SELECT approvals_required FROM access_request WHERE id = $1::text::uuid",
            )
            .bind(id.to_string())
            .fetch_one(&f.pool)
            .await
            .unwrap()
        };
        assert_eq!(required(before).await, 1);

        // A setting on a group of accounts of which `root` is a member.
        inventory::create_account_group(&f.pool, "sensibles")
            .await
            .unwrap();
        inventory::add_account_group_member(&f.pool, "sensibles", "srv-lab01", "root")
            .await
            .unwrap();
        f.require(RequirementScope::AccountGroup("sensibles"), TWO)
            .await;
        // The request made before: raised at the first approval.
        assert_eq!(
            f.approvals.approve(f.bob, before, None, t).await.unwrap(),
            Approval::Added {
                given: 1,
                required: 2
            }
        );
        assert_eq!(required(before).await, 2);
        // The setting removed: the request keeps what it reached.
        assert!(
            inventory::remove_requirement(
                &f.pool,
                inventory::Admin::Database,
                RequirementScope::AccountGroup("sensibles")
            )
            .await
            .unwrap()
        );
        assert!(
            sqlx::query("UPDATE access_request SET approvals_required = 1")
                .execute(&f.pool)
                .await
                .is_err()
        );
        assert_eq!(f.approvals.pending_for(dave, t).await.unwrap().len(), 1);
        granted(f.approvals.approve(dave, before, None, t).await);

        let version = async || {
            let mut conn = f.pool.acquire().await.unwrap();
            policy::stored_version(&mut conn).await.unwrap()
        };
        let before_settings = version().await;
        // Several settings: the most approvals of one, the ticket of another.
        let ticket = Requirement {
            approvals: 1,
            ticket: true,
        };
        f.require(RequirementScope::Everything, ticket).await;
        f.require(RequirementScope::Resource("srv-lab01"), TWO)
            .await;
        assert_eq!(
            code(f.approvals.create(f.carol, &ask("root"), t).await),
            ApprovalCode::NoTicketFormat
        );
        // Replaced, not added.
        f.require(RequirementScope::Everything, TWO).await;
        assert_eq!(
            inventory::list_requirements(&f.pool)
                .await
                .unwrap()
                .iter()
                .map(|r| (r.resource.as_deref(), r.requirement))
                .collect::<Vec<_>>(),
            [(None, TWO), (Some("srv-lab01"), TWO)]
        );
        // Refused: nothing asked for, too many, unknown names.
        for bad in [
            Requirement::DEFAULT,
            Requirement {
                approvals: 0,
                ticket: true,
            },
            Requirement {
                approvals: 3,
                ticket: false,
            },
        ] {
            assert!(
                inventory::set_requirement(
                    &f.pool,
                    inventory::Admin::Database,
                    RequirementScope::Everything,
                    bad
                )
                .await
                .is_err()
            );
        }
        for scope in [
            RequirementScope::Resource("inconnue"),
            RequirementScope::AccountGroup("inconnu"),
        ] {
            assert!(
                inventory::set_requirement(&f.pool, inventory::Admin::Database, scope, TWO)
                    .await
                    .is_err()
            );
        }
        assert!(
            !inventory::remove_requirement(
                &f.pool,
                inventory::Admin::Database,
                RequirementScope::AccountGroup("sensibles")
            )
            .await
            .unwrap()
        );
        records(&f.pool, "approval_requirement.set", 4).await;
        records(&f.pool, "approval_requirement.removed", 1).await;
        // The policy never reads them: its version did not move.
        assert_eq!(version().await, before_settings);
    });
}

#[test]
fn a_ticket_follows_a_format_and_stays_out_of_the_chain() {
    block_on(async {
        let Some(mut f) = fixture("a_ticket_follows_a_format", 3_600).await else {
            return;
        };
        let t = now();
        let mut with = ask("root");
        with.ticket = Some("INC0012345".into());
        // Without a format, no ticket is taken.
        assert_eq!(
            code(f.approvals.create(f.alice, &with, t).await),
            ApprovalCode::BadTicket
        );
        f.approvals = f.approvals.with_ticket_formats(
            ostena_common::ticket::parse_all(&["INC#{7}".into(), "CHG-#{1,8}".into()]).unwrap(),
        );
        // Optional: checked when given.
        let plain = f.approvals.create(f.alice, &ask("root"), t).await.unwrap();
        for bad in ["INC001234", "inc0012345", "REQ-1", "INC00123456"] {
            let mut r = ask("backup");
            r.ticket = Some(bad.into());
            assert_eq!(
                code(f.approvals.create(f.alice, &r, t).await),
                ApprovalCode::BadTicket,
                "{bad}"
            );
        }
        // Required meanwhile: neither a new request without one, nor the
        // approval of one that has none.
        f.require(
            RequirementScope::Resource("srv-lab01"),
            Requirement {
                approvals: 1,
                ticket: true,
            },
        )
        .await;
        assert_eq!(
            code(f.approvals.create(f.alice, &ask("backup"), t).await),
            ApprovalCode::TicketRequired
        );
        assert_eq!(
            code(f.approvals.approve(f.bob, plain, None, t).await),
            ApprovalCode::TicketRequired
        );
        f.approvals.cancel(f.alice, plain, t).await.unwrap();

        // Shown to the approver, never in clear in the chain.
        let id = f.approvals.create(f.alice, &with, t).await.unwrap();
        let waiting = f.approvals.pending_for(f.bob, t).await.unwrap();
        assert_eq!(waiting[0].ticket.as_deref(), Some("INC0012345"));
        granted(f.approvals.approve(f.bob, id, None, t).await);
        records(&f.pool, "access_request.created", 2).await;
        assert!(ostena_core::testing::chain_contains(&f.pool, b"ticket_length").await);
        assert!(!ostena_core::testing::chain_contains(&f.pool, b"INC0012345").await);
        // It never changes.
        for sql in [
            "UPDATE access_request SET ticket = 'INC0000000'",
            "UPDATE access_request SET ticket = NULL",
        ] {
            assert!(sqlx::query(sql).execute(&f.pool).await.is_err(), "{sql}");
        }
    });
}

#[test]
fn a_request_for_a_desktop_or_an_application_names_its_functions() {
    block_on(async {
        let Some(f) = fixture("a_request_for_a_desktop_names_its_functions", 3_600).await else {
            return;
        };
        let t = now();
        let root = f.account("root").await;
        for (wire, protocol, names) in [
            (
                WireProtocol::Rdp,
                Protocol::Rdp,
                &["clipboard-to-target", "drive-redirection", "transfer"][..],
            ),
            (
                WireProtocol::Vnc,
                Protocol::Vnc,
                &["clipboard-to-target", "clipboard-from-target"],
            ),
            (WireProtocol::Web, Protocol::Web, &["download", "write"]),
        ] {
            let mut r = ask("root");
            r.protocol = wire;
            r.functions = names.iter().map(|n| (*n).to_owned()).collect();
            let id = f.approvals.create(f.alice, &r, t).await.unwrap();
            granted(f.approvals.approve(f.bob, id, None, t).await);
            f.policies.reload(&f.pool, t).await.unwrap();
            let wanted = policy::functions(Functions::parse(names).unwrap());
            let decision = f.policies.decide(&Request {
                user: UserId(policy::id128(f.alice)),
                account: AccountId(policy::id128(root)),
                protocol,
                wanted,
                wanted_file_mib: 0,
                origin: ostena_policy::Origin::Any,
                now: t,
            });
            match decision {
                // What was asked, and nothing more.
                Decision::Allow(a) => {
                    assert!(a.missing.is_empty(), "{names:?}");
                    assert_eq!(a.functions, wanted, "{names:?}");
                }
                other @ Decision::Deny(_) => panic!("{other:?}"),
            }
        }
    });
}

/// The ticket system is asked at the request, then at each approval
/// (ADR-0039, section 12). Closed: without its « valid », neither.
#[test]
fn the_ticket_system_is_asked_at_the_request_and_at_the_approval() {
    block_on(async {
        let Some(mut f) = fixture("the_ticket_system_is_asked", 3_600).await else {
            return;
        };
        let stub = Stub::local().await;
        let recorder = Arc::new(Recorder::new());
        tokio::spawn(audit::run_writer(f.pool.clone(), recorder.clone()));
        f.approvals = Approvals::new(f.pool.clone(), recorder, f.policies.clone(), None, 3_600)
            .with_ticket_formats(ostena_common::ticket::parse_all(&["INC-#{6}".into()]).unwrap())
            .with_ticket_webhook(Some(Arc::new(stub.webhook())));
        let t = now();
        let with = |ticket: &str| {
            let mut r = ask("root");
            r.ticket = Some(ticket.into());
            r
        };
        stub.set(Behaviour::Says(false));
        assert_eq!(
            code(f.approvals.create(f.alice, &with("INC-000001"), t).await),
            ApprovalCode::TicketRefused
        );
        stub.set(Behaviour::Raw(String::new()));
        assert_eq!(
            code(f.approvals.create(f.alice, &with("INC-000001"), t).await),
            ApprovalCode::TicketUnavailable
        );
        assert_eq!(f.approvals.of_requester(f.alice).await.unwrap(), []);
        // Not asked for what would be refused anyway, nor without a ticket.
        let asked = stub.questions().len();
        let mut secret = with("INC-000001");
        secret.account = "secret".into();
        assert_eq!(
            code(f.approvals.create(f.alice, &secret, t).await),
            ApprovalCode::Forbidden
        );
        f.approvals
            .create(f.alice, &ask("backup"), t)
            .await
            .unwrap();
        assert_eq!(stub.questions().len(), asked);

        stub.set(Behaviour::Says(true));
        let id = f
            .approvals
            .create(f.alice, &with("INC-000001"), t)
            .await
            .unwrap();
        // Closed since: the approval grants nothing, the request waits.
        stub.set(Behaviour::Says(false));
        assert_eq!(
            code(f.approvals.approve(f.bob, id, None, t).await),
            ApprovalCode::TicketRefused
        );
        assert_eq!(f.rules().await, 0);
        // Only whoever may approve it has it asked.
        let asked = stub.questions().len();
        assert_eq!(
            code(f.approvals.approve(f.alice, id, None, t).await),
            ApprovalCode::NotApprover
        );
        assert_eq!(stub.questions().len(), asked);
        // A denial asks nothing: it only refuses.
        stub.set(Behaviour::Says(true));
        granted(f.approvals.approve(f.bob, id, None, t).await);
        let last = stub.questions().pop().unwrap();
        let body: serde_json::Value = serde_json::from_slice(&last.body).unwrap();
        assert_eq!(
            (&body["purpose"], &body["resource"], &body["account"]),
            (&"approval".into(), &"srv-lab01".into(), &"root".into())
        );
        records(&f.pool, "access_request.ticket_refused", 3).await;
    });
}

/// A request withdrawn while its last approval arrives (test grid of M4,
/// D10): one of the two wins, and a withdrawn request never has a rule.
#[test]
fn a_withdrawal_and_an_approval_do_not_both_win() {
    block_on(async {
        let Some(f) = fixture("a_withdrawal_and_an_approval", 3_600).await else {
            return;
        };
        let mut rules = 0;
        for _ in 0..8 {
            let t = now();
            let id = f.approvals.create(f.alice, &ask("root"), t).await.unwrap();
            let (approved, withdrawn) = tokio::join!(
                f.approvals.approve(f.bob, id, None, t),
                f.approvals.cancel(f.alice, id, t),
            );
            if withdrawn.is_ok() {
                assert_eq!(code(approved), ApprovalCode::NotPending);
            } else {
                let rule = granted(approved);
                assert_eq!(code(withdrawn), ApprovalCode::NotPending);
                rules += 1;
                inventory::revoke_rule(&f.pool, rule).await.unwrap();
                f.policies.reload(&f.pool, t).await.unwrap();
            }
            assert_eq!(f.rules().await, rules);
        }
    });
}
