//! The review of the rights (ADR-0040, section 10) against PostgreSQL, as
//! the service role (see `common/mod.rs` for the environment). The time is
//! given by the tests: a campaign is played from its opening to its end.
//!
//! - The list of a campaign is who had access at its opening, whatever
//!   changes afterwards; nobody decides on their own rights.
//! - At the deadline, what nobody confirmed is suspended for that person
//!   only, put off once when too few people answered, and never for the
//!   last administrators.
//! - A decision and the deadline never both win.
//! - The rights unused for long are flagged, then suspended a few a day.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{TestDb, block_on};
use ostena_common::api::approval::NewAccessRequest;
use ostena_common::api::portal::Protocol as WireProtocol;
use ostena_common::api::review::{ReviewState, SuspensionOrigin};
use ostena_common::api::scim::{GroupInput, GroupOperation, UserChange, UserInput};
use ostena_common::api::web::Role;
use ostena_common::config::{
    CoreConfig, CoreRetentionConfig, CoreRightsReviewConfig, PeriodicCampaignConfig,
};
use ostena_core::approval::{Approval, Approvals};
use ostena_core::audit::{self, ManualClock, Recorder};
use ostena_core::deadlines;
use ostena_core::functions::Functions;
use ostena_core::identity::federated::{Asserted, provision};
use ostena_core::inventory::{self, Admin, NewRule, RuleEffect, RuleSubject, RuleTarget};
use ostena_core::policy::{self, Policies};
use ostena_core::retention::Retention;
use ostena_core::review::{
    self, Choices, Held, Opened, Opener, ReviewCode, ReviewError, Reviews, Scope, campaigns,
    deadline, dormant,
};
use ostena_core::scim::clients::{self, Client};
use ostena_core::scim::store::Provisioner;
use ostena_core::{erasure, user_export};
use ostena_crypto::p256::SigningKey;
use ostena_policy::roles::Separation;
use ostena_policy::{AccountId, Decision, Protocol, Request, UserId};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

const DAY: u64 = 86_400;
const DATABASE: Opener<'static> = Opener::Admin(Admin::Database);
const DESPITE: Choices = Choices {
    despite_advice: true,
    keep_unanswered: false,
};

fn now() -> u64 {
    ostena_grant::unix_now()
}

/// The next second, once it has begun: the history answers for the start of
/// a second, so that what was done before counts, and nothing done after.
async fn next_second() -> u64 {
    let next = now() + 1;
    while now() < next {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    next
}

fn settings() -> CoreRightsReviewConfig {
    CoreRightsReviewConfig::default()
}

fn code<T: std::fmt::Debug>(result: Result<T, ReviewError>) -> ReviewCode {
    match result {
        Err(ReviewError::Refused(code)) => code,
        other => panic!("refusal expected: {other:?}"),
    }
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    recorder: Arc<Recorder>,
    people: BTreeMap<&'static str, Uuid>,
    /// Of the groups of users `ops`, on `servers`.
    ops: Uuid,
    /// Of `dan`, on `srv/db`.
    direct: Uuid,
    /// Every right above is in force from here on.
    start: u64,
}

const PEOPLE: [&str; 7] = ["root", "polly", "percy", "alice", "bob", "carol", "dan"];

/// `root` (role `admin`), `polly` and `percy` (role `policy`); `srv` with
/// the accounts `root` and `app` (group `servers`) and `db`. The group of
/// users `ops` (`alice`, `bob`, `carol`, `percy`) has `servers`; `dan` has
/// `db`, by a right of ADR-0014.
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
    for name in PEOPLE {
        people.insert(name, inventory::add_user(&pool, name, name).await.unwrap());
    }
    for (name, role) in [
        ("root", Role::Admin),
        ("polly", Role::Policy),
        ("percy", Role::Policy),
    ] {
        inventory::grant_role(&pool, name, role, Separation::Strict)
            .await
            .unwrap();
    }
    let key = SigningKey::generate().unwrap().0.verifying_key();
    inventory::add_resource(&pool, "srv", "srv.lab", 22, "lab", &key)
        .await
        .unwrap();
    for account in ["root", "app", "db"] {
        inventory::add_account(&pool, "srv", account).await.unwrap();
    }
    inventory::create_account_group(&pool, "servers")
        .await
        .unwrap();
    for account in ["root", "app"] {
        inventory::add_account_group_member(&pool, "servers", "srv", account)
            .await
            .unwrap();
    }
    db.execute(
        "INSERT INTO user_group (id, name) VALUES (gen_random_uuid(), 'ops');
         INSERT INTO user_group_member (group_id, user_id, source)
             SELECT g.id, u.id, 'corp' FROM user_group g, app_user u
              WHERE u.name IN ('alice', 'bob', 'carol', 'percy')",
    )
    .await;
    let ops = allow(
        &pool,
        RuleSubject::Group("ops"),
        RuleTarget::Group("servers"),
    )
    .await;
    let direct = inventory::grant_right(
        &pool,
        "dan",
        "srv",
        "db",
        now() + 300 * DAY,
        3600,
        Functions::NONE,
        None,
    )
    .await
    .unwrap();
    let start = next_second().await;
    Some(Fixture {
        db,
        pool,
        recorder,
        people,
        ops,
        direct,
        start,
    })
}

/// A rule of 300 days.
async fn allow(pool: &PgPool, subject: RuleSubject<'_>, target: RuleTarget<'_>) -> Uuid {
    inventory::create_rule(
        pool,
        &NewRule {
            subject,
            target,
            protocols: vec![Protocol::Ssh],
            effect: RuleEffect::Allow {
                functions: Functions::NONE,
                max_session_secs: 3600,
                max_file_mib: None,
                emergency_secs: None,
            },
            valid_until: Some(now() + 300 * DAY),
            schedule: None,
            network: None,
            on_request: false,
        },
    )
    .await
    .unwrap()
}

impl Fixture {
    fn held(&self, name: &str, source: Uuid) -> Held {
        Held {
            user: self.people[name],
            source,
        }
    }

    async fn open(&self, scope: Scope<'_>, days: u32) -> Opened {
        review::open(&self.pool, DATABASE, scope, days, &[], self.start)
            .await
            .unwrap()
    }

    async fn pass(&self, settings: &CoreRightsReviewConfig, at: u64) {
        deadline::pass(&self.pool, &self.recorder, settings, at)
            .await
            .unwrap();
        assert!(self.recorder.flush(Duration::from_secs(10)).await);
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn records(&self, event: &str) -> i64 {
        self.count(&format!(
            "SELECT count(*) FROM audit_record WHERE event = '{event}'"
        ))
        .await
    }

    /// The decision of each line of the campaign, by person.
    async fn decisions(&self, campaign: Uuid) -> BTreeMap<String, Option<String>> {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT u.name, i.decision FROM review_item i JOIN app_user u ON u.id = i.user_id
             WHERE i.campaign_id = $1::text::uuid",
        )
        .bind(campaign.to_string())
        .fetch_all(&self.pool)
        .await
        .unwrap()
        .into_iter()
        .collect()
    }

    /// Who is suspended, and why.
    async fn suspended(&self) -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT u.name, s.origin FROM right_suspension s JOIN app_user u ON u.id = s.user_id
             ORDER BY 1, 2",
        )
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    async fn state(&self, campaign: Uuid) -> ReviewState {
        let id = campaign.to_string();
        let all = review::all(&self.pool).await.unwrap();
        all.iter().find(|c| c.id == id).unwrap().state
    }

    /// What the decision point says to `name` for `srv/account`.
    async fn decide(&self, name: &str, account: &str) -> Decision {
        let policies = Policies::new();
        policies.reload(&self.pool, now()).await.unwrap();
        policies.decide(&Request {
            user: UserId(policy::id128(self.people[name])),
            account: AccountId(policy::id128(self.account(account).await)),
            protocol: Protocol::Ssh,
            wanted: ostena_policy::Functions::NONE,
            wanted_file_mib: 0,
            origin: ostena_policy::Origin::Any,
            now: now(),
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

    /// A session of `name` on `srv/root` under the rule `source`, opened at
    /// `at`; `n` tells them apart.
    async fn session(&self, n: u8, name: &str, source: Uuid, at: u64) -> Uuid {
        let id = Uuid::from_bytes([n; 16]);
        let column = if source == self.direct {
            "right_id"
        } else {
            "rule_id"
        };
        self.db
            .execute(&format!(
                "INSERT INTO agent (id, gateway_group)
                     SELECT '{agent}', id FROM gateway_group ON CONFLICT DO NOTHING;
                 INSERT INTO login_session (id, user_id, certificate_sha256, started_at,
                                            expires_at)
                     VALUES ('{id}', '{user}', decode(repeat('{n:02x}', 32), 'hex'), {at},
                             {at} + 28800);
                 INSERT INTO access_grant (jti, login_session_id, {column}, agent_id,
                         gateway_group, resource_id, account, protocol, max_session_secs,
                         issued_at, expires_at)
                     SELECT decode(repeat('{n:02x}', 16), 'hex'), '{id}', '{source}', '{agent}',
                            r.gateway_group, r.id, 'root', 'ssh', 3600, {at}, {at} + 60
                       FROM resource r WHERE r.name = 'srv';
                 INSERT INTO access_session (id, jti, agent_id, opened_at, deadline_at)
                     VALUES ('{id}', decode(repeat('{n:02x}', 16), 'hex'), '{agent}', {at},
                             {at} + 3600)",
                agent = Uuid::from_bytes([0xa9; 16]),
                user = self.people[name],
            ))
            .await;
        id
    }

    async fn end(self) {
        self.pool.close().await;
        self.db.drop_database().await;
    }
}

fn named(names: &[(&str, &str)]) -> BTreeMap<String, Option<String>> {
    names
        .iter()
        .map(|(n, d)| ((*n).to_owned(), Some((*d).to_owned())))
        .collect()
}

fn pairs(names: &[(&str, &str)]) -> Vec<(String, String)> {
    names
        .iter()
        .map(|(n, d)| ((*n).to_owned(), (*d).to_owned()))
        .collect()
}

#[test]
fn a_campaign_from_its_opening_to_its_deadline() {
    block_on(async {
        let Some(f) = fixture("a_campaign_from_its_opening_to_its_deadline").await else {
            return;
        };
        let (polly, percy) = (f.people["polly"], f.people["percy"]);
        let opened = f.open(Scope::Everything, 30).await;
        assert_eq!((opened.rights, opened.deadline_at), (5, f.start + 30 * DAY));
        assert_eq!(
            code(review::open(&f.pool, DATABASE, Scope::Everything, 7, &[], f.start).await),
            ReviewCode::ScopeOpen
        );

        // What changes afterwards does not change the list.
        let later = allow(
            &f.pool,
            RuleSubject::User("carol"),
            RuleTarget::Account {
                resource: "srv",
                account: "db",
            },
        )
        .await;
        let list = campaigns::rights_at(&f.pool, Scope::Everything, f.start)
            .await
            .unwrap();
        let mut expected = ["alice", "bob", "carol", "percy"]
            .map(|n| f.held(n, f.ops))
            .to_vec();
        expected.push(f.held("dan", f.direct));
        expected.sort();
        assert_eq!(list, expected);

        // Each reviewer sees the others' rights, never their own.
        let page = review::reviewed_rights(&f.pool, percy, opened.id, None, f.start)
            .await
            .unwrap();
        let names: Vec<&str> = page.rights.iter().map(|r| r.user.as_str()).collect();
        assert_eq!(names.len(), 4);
        assert!(!names.contains(&"percy") && page.next.is_none());
        let mine = review::of_reviewer(&f.pool, percy, f.start).await.unwrap();
        assert_eq!((mine.len(), mine[0].undecided), (1, 4));

        // Who decides, and on what.
        let confirm = async |who: Uuid, right: Held| {
            review::confirm(&f.pool, who, opened.id, &[right], f.start + 5).await
        };
        assert_eq!(
            code(confirm(percy, f.held("percy", f.ops)).await),
            ReviewCode::OwnRight
        );
        for who in ["alice", "root"] {
            assert_eq!(
                code(confirm(f.people[who], f.held("bob", f.ops)).await),
                ReviewCode::NotReviewer
            );
        }
        assert_eq!(
            code(confirm(polly, f.held("carol", later)).await),
            ReviewCode::UnknownRight
        );
        let unknown = Uuid::from_bytes([7; 16]);
        assert_eq!(
            code(review::confirm(&f.pool, polly, unknown, &[f.held("bob", f.ops)], f.start).await),
            ReviewCode::UnknownCampaign
        );
        // All or nothing: their own right among others stops everything.
        let several = [f.held("bob", f.ops), f.held("percy", f.ops)];
        assert_eq!(
            code(review::withdraw(&f.pool, percy, opened.id, &several, f.start).await),
            ReviewCode::OwnRight
        );
        assert_eq!(f.suspended().await, []);

        confirm(polly, f.held("percy", f.ops)).await.unwrap();
        confirm(polly, f.held("bob", f.ops)).await.unwrap();
        confirm(percy, f.held("dan", f.direct)).await.unwrap();
        review::withdraw(
            &f.pool,
            percy,
            opened.id,
            &[f.held("alice", f.ops)],
            f.start,
        )
        .await
        .unwrap();
        assert_eq!(
            code(confirm(polly, f.held("alice", f.ops)).await),
            ReviewCode::AlreadyDecided
        );
        assert_eq!(f.records("right.confirmed").await, 3);
        assert_eq!(f.records("right.suspended").await, 1);

        // Withdrawn for this person at once, not for the group.
        match f.decide("alice", "app").await {
            Decision::Deny(d) => {
                assert_eq!(d.code.as_str(), "POL-E001");
                assert_eq!(d.rule.map(|r| policy::uuid_of(r.0)), Some(f.ops));
            }
            other @ Decision::Allow(_) => panic!("{other:?}"),
        }
        assert!(matches!(f.decide("bob", "app").await, Decision::Allow(_)));

        // Announced three times, once each.
        for (day, reminders) in [(1, 0), (15, 1), (16, 1), (23, 2), (25, 2), (29, 3)] {
            f.pass(&settings(), f.start + day * DAY).await;
            assert_eq!(
                f.records("recertification.reminder").await,
                reminders,
                "{day}"
            );
        }
        assert_eq!(f.state(opened.id).await, ReviewState::Open);

        // Past the deadline, no decision, even before the core applies it.
        let end = f.start + 30 * DAY;
        assert_eq!(
            code(review::confirm(&f.pool, polly, opened.id, &[f.held("carol", f.ops)], end).await),
            ReviewCode::NotOpen
        );
        f.pass(&settings(), end).await;
        assert_eq!(f.state(opened.id).await, ReviewState::Closed);
        assert_eq!(
            f.decisions(opened.id).await,
            named(&[
                ("alice", "withdrawn"),
                ("bob", "confirmed"),
                ("carol", "expired"),
                ("dan", "confirmed"),
                ("percy", "confirmed"),
            ])
        );
        assert_eq!(
            f.suspended().await,
            pairs(&[("alice", "review"), ("carol", "expiry")])
        );
        assert_eq!(f.records("recertification.closed").await, 1);
        // The report names who decided, or nobody.
        let lines = review::lines(&f.pool, opened.id, None).await.unwrap();
        let by: BTreeMap<&str, Option<&str>> = lines
            .iter()
            .map(|l| (l.right.user.as_str(), l.decided_by.as_deref()))
            .collect();
        assert_eq!(by.len(), 5);
        assert_eq!(
            (by["bob"], by["alice"], by["carol"]),
            (Some("polly"), Some("percy"), None)
        );
        let end_of_page = lines.last().unwrap();
        let after = Held {
            user: Uuid::parse(&end_of_page.right.user_id).unwrap(),
            source: Uuid::parse(&end_of_page.right.right).unwrap(),
        };
        let rest = review::lines(&f.pool, opened.id, Some(after))
            .await
            .unwrap();
        assert_eq!(rest, []);
        // The right obtained since is untouched.
        assert!(matches!(f.decide("carol", "db").await, Decision::Allow(_)));
        assert!(matches!(f.decide("carol", "root").await, Decision::Deny(_)));

        // The way back: what the deadline took, then the rest one by one.
        let restored = review::restore_campaign(&f.pool, Admin::Database, opened.id, end)
            .await
            .unwrap();
        assert_eq!(restored.rights, 1);
        assert!(matches!(
            f.decide("carol", "root").await,
            Decision::Allow(_)
        ));
        assert_eq!(f.suspended().await, pairs(&[("alice", "review")]));
        assert_eq!(
            code(review::restore_campaign(&f.pool, Admin::Database, opened.id, end).await),
            ReviewCode::UnknownRight
        );
        let alice = f.held("alice", f.ops);
        assert_eq!(
            code(review::restore(&f.pool, Admin::Portal(alice.user), alice, end).await),
            ReviewCode::OwnRight
        );
        let root = Admin::Portal(f.people["root"]);
        review::restore(&f.pool, root, alice, end).await.unwrap();
        assert!(matches!(f.decide("alice", "app").await, Decision::Allow(_)));
        assert_eq!(f.records("right.restored").await, 2);
        f.end().await;
    });
}

/// The list is what the answer to « who had access » says at that instant,
/// access by access.
#[test]
fn the_list_is_the_answer_of_the_history() {
    use ostena_common::api::history::AccessQuestion;
    use ostena_core::history::{self, Built};
    block_on(async {
        let Some(f) = fixture("the_list_is_the_answer_of_the_history").await else {
            return;
        };
        let opened = f.open(Scope::AccountGroup("servers"), 7).await;
        let question = AccessQuestion {
            at: f.start,
            user: None,
            resource: Some("srv".into()),
            account: None,
            refused: false,
        };
        let Built::Done(answer) = history::build(&f.pool, &question, now() + 5).await.unwrap()
        else {
            panic!("no answer");
        };
        let mut told: Vec<(String, Option<String>)> = answer
            .content
            .entries
            .iter()
            .filter(|e| e.account != "db")
            .map(|e| (e.user_id.clone(), e.rule.clone()))
            .collect();
        told.sort();
        told.dedup();
        let listed: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT user_id::text, source::text FROM review_item
             WHERE campaign_id = $1::text::uuid ORDER BY 1, 2",
        )
        .bind(opened.id.to_string())
        .fetch_all(&f.pool)
        .await
        .unwrap();
        assert_eq!(told, listed);
        assert_eq!(listed.len(), 4);
        f.end().await;
    });
}

#[test]
fn a_campaign_nobody_answered_is_put_off_once() {
    block_on(async {
        let Some(f) = fixture("a_campaign_nobody_answered_is_put_off_once").await else {
            return;
        };
        let opened = f.open(Scope::UserGroup("ops"), 10).await;
        assert_eq!(opened.rights, 4);
        for day in 1..10 {
            f.pass(&settings(), f.start + day * DAY).await;
        }
        let first = f.start + 10 * DAY;
        f.pass(&settings(), first).await;
        assert_eq!(f.suspended().await, []);
        assert_eq!(f.records("recertification.postponed").await, 1);
        let item = &review::all(&f.pool).await.unwrap()[0];
        assert!(item.postponed);
        assert_eq!(item.deadline_at, first + 7 * DAY);
        // Announced again before the second deadline, which applies.
        let reminders = f.records("recertification.reminder").await;
        for day in 1..7 {
            f.pass(&settings(), first + day * DAY).await;
        }
        assert_eq!(f.records("recertification.reminder").await, reminders + 1);
        assert_eq!(f.suspended().await, []);
        f.pass(&settings(), first + 7 * DAY).await;
        assert_eq!(f.suspended().await.len(), 4);
        assert_eq!(f.records("recertification.postponed").await, 1);
        assert_eq!(f.records("right.suspended").await, 4);
        // Nothing left to do: the next pass writes nothing.
        let seq = f.count("SELECT max(seq) FROM audit_record").await;
        f.pass(&settings(), first + 8 * DAY).await;
        assert_eq!(f.count("SELECT max(seq) FROM audit_record").await, seq);
        f.end().await;
    });
}

/// The core stopped during the whole campaign: its deadline was never
/// announced, so it does not apply when it starts again.
#[test]
fn a_core_that_comes_back_late_does_not_cut_at_once() {
    block_on(async {
        let Some(f) = fixture("a_core_that_comes_back_late_does_not_cut_at_once").await else {
            return;
        };
        let opened = f.open(Scope::Everything, 30).await;
        for name in ["alice", "bob", "percy"] {
            let right = [f.held(name, f.ops)];
            review::confirm(&f.pool, f.people["polly"], opened.id, &right, f.start)
                .await
                .unwrap();
        }
        let back = f.start + 200 * DAY;
        f.pass(&settings(), back).await;
        assert_eq!(f.suspended().await, []);
        assert_eq!(f.records("recertification.postponed").await, 1);
        f.pass(&settings(), back + 7 * DAY).await;
        assert_eq!(f.suspended().await.len(), 2);
        f.end().await;
    });
}

#[test]
fn an_administrator_puts_off_or_stops_a_campaign() {
    block_on(async {
        let Some(f) = fixture("an_administrator_puts_off_or_stops_a_campaign").await else {
            return;
        };
        let root = Admin::Portal(f.people["root"]);
        let opened = f.open(Scope::Everything, 10).await;
        assert_eq!(
            code(review::extend(&f.pool, root, opened.id, 81, f.start).await),
            ReviewCode::TooFar
        );
        let deadline = review::extend(&f.pool, root, opened.id, 20, f.start)
            .await
            .unwrap();
        assert_eq!(deadline, f.start + 30 * DAY);
        f.pass(&settings(), f.start + 10 * DAY).await;
        assert_eq!(f.state(opened.id).await, ReviewState::Open);
        let polly = f.people["polly"];
        review::withdraw(&f.pool, polly, opened.id, &[f.held("bob", f.ops)], f.start)
            .await
            .unwrap();
        review::cancel(&f.pool, root, opened.id, f.start + 11 * DAY)
            .await
            .unwrap();
        f.pass(&settings(), f.start + 60 * DAY).await;
        // What was withdrawn stays so; nothing else goes.
        assert_eq!(f.suspended().await, pairs(&[("bob", "review")]));
        for result in [
            code(review::cancel(&f.pool, root, opened.id, now()).await),
            code(review::extend(&f.pool, root, opened.id, 1, f.start).await),
            code(
                review::confirm(
                    &f.pool,
                    polly,
                    opened.id,
                    &[f.held("alice", f.ops)],
                    f.start,
                )
                .await,
            ),
        ] {
            assert_eq!(result, ReviewCode::NotOpen);
        }
        assert_eq!(f.records("recertification.extended").await, 1);
        assert_eq!(f.records("recertification.cancelled").await, 1);
        f.end().await;
    });
}

/// Nobody could decide, or a named reviewer is not one.
#[test]
fn a_campaign_needs_someone_to_answer_it() {
    block_on(async {
        let Some(f) = fixture("a_campaign_needs_someone_to_answer_it").await else {
            return;
        };
        let open = async |scope: Scope<'_>, names: &[&str]| {
            let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
            review::open(&f.pool, DATABASE, scope, 7, &names, f.start).await
        };
        for names in [&["polly", "alice"][..], &["nobody"]] {
            assert_eq!(
                code(open(Scope::Everything, names).await),
                ReviewCode::BadReviewer
            );
        }
        // Percy alone would have to decide on their own right.
        assert_eq!(
            code(open(Scope::Everything, &["percy"]).await),
            ReviewCode::NoReviewer
        );
        assert_eq!(
            code(open(Scope::UserGroup("none"), &[]).await),
            ReviewCode::UnknownGroup
        );
        inventory::create_account_group(&f.pool, "empty")
            .await
            .unwrap();
        assert_eq!(
            code(open(Scope::AccountGroup("empty"), &[]).await),
            ReviewCode::NothingToReview
        );
        // Nobody at all: no advice to pass over.
        assert_eq!(
            code(
                review::open_chosen(
                    &f.pool,
                    Admin::Database,
                    Scope::Everything,
                    7,
                    (&["bob".to_owned()], DESPITE),
                    f.start
                )
                .await
            ),
            ReviewCode::BadReviewer
        );
        // Named: the other holders of the role do not decide.
        let opened = open(Scope::Everything, &["polly"]).await.unwrap();
        let percy = f.people["percy"];
        assert_eq!(
            code(
                review::confirm(&f.pool, percy, opened.id, &[f.held("bob", f.ops)], f.start).await
            ),
            ReviewCode::NotReviewer
        );
        assert_eq!(
            code(review::reviewed_rights(&f.pool, percy, opened.id, None, f.start).await),
            ReviewCode::UnknownCampaign
        );
        assert_eq!(
            review::of_reviewer(&f.pool, percy, f.start).await.unwrap(),
            []
        );
        // The role withdrawn, a named reviewer decides no more.
        inventory::revoke_role(&f.pool, "polly", Role::Policy)
            .await
            .unwrap();
        let polly = f.people["polly"];
        assert_eq!(
            code(
                review::confirm(&f.pool, polly, opened.id, &[f.held("bob", f.ops)], f.start).await
            ),
            ReviewCode::NotReviewer
        );
        assert_eq!(f.records("recertification.opened").await, 1);
        f.end().await;
    });
}

/// Percy opens although nobody else reviews their rights: told, written in
/// the audit, and done (ADR-0052).
#[test]
fn the_only_reviewer_goes_on_despite_the_advice() {
    block_on(async {
        let Some(f) = fixture("the_only_reviewer_goes_on_despite_the_advice").await else {
            return;
        };
        let opened = review::open_chosen(
            &f.pool,
            Admin::Database,
            Scope::Everything,
            7,
            (&["percy".to_owned()], DESPITE),
            f.start,
        )
        .await
        .unwrap();
        let percy = f.people["percy"];
        let own = f.held("percy", f.ops);
        let theirs = review::of_reviewer(&f.pool, percy, f.start).await.unwrap();
        assert!(theirs[0].self_review);
        assert_eq!(theirs[0].undecided, theirs[0].rights);
        let page = review::reviewed_rights(&f.pool, percy, opened.id, None, f.start)
            .await
            .unwrap();
        assert!(page.rights.iter().any(|r| r.user == "percy"));
        review::confirm(
            &f.pool,
            percy,
            opened.id,
            &[own, f.held("bob", f.ops)],
            f.start,
        )
        .await
        .unwrap();
        // The advice is in the record of the opening, and of their own
        // right only.
        let bodies: Vec<Vec<u8>> = sqlx::query_scalar("SELECT body FROM audit_record ORDER BY seq")
            .fetch_all(&f.pool)
            .await
            .unwrap();
        let advised: Vec<String> = bodies
            .iter()
            .filter_map(|b| ostena_audit::Record::decode(b).ok())
            .filter(|r| r.field("advice").is_some())
            .map(|r| r.event)
            .collect();
        assert_eq!(advised, ["recertification.opened", "right.confirmed"]);

        // Without the advice, the database itself still refuses.
        review::cancel(&f.pool, Admin::Database, opened.id, f.start)
            .await
            .unwrap();
        let opened = review::open(&f.pool, DATABASE, Scope::Everything, 7, &[], f.start)
            .await
            .unwrap();
        assert_eq!(
            code(review::confirm(&f.pool, percy, opened.id, &[own], f.start).await),
            ReviewCode::OwnRight
        );
        f.end().await;
    });
}

/// An administrator chose to keep what nobody answers about: the deadline
/// cuts nobody, says how many are left, and comes once.
#[test]
fn an_unanswered_right_is_kept_when_chosen() {
    block_on(async {
        let Some(f) = fixture("an_unanswered_right_is_kept_when_chosen").await else {
            return;
        };
        let choices = Choices {
            keep_unanswered: true,
            ..Choices::default()
        };
        let opened = review::open_chosen(
            &f.pool,
            Admin::Database,
            Scope::Everything,
            7,
            (&[], choices),
            f.start,
        )
        .await
        .unwrap();
        let polly = f.people["polly"];
        let percy = f.held("percy", f.ops);
        review::withdraw(&f.pool, polly, opened.id, &[percy], f.start)
            .await
            .unwrap();
        let taken = f.suspended().await;
        assert_eq!(taken.len(), 1);

        f.pass(&settings(), f.start + 7 * DAY).await;
        let item = &review::all(&f.pool).await.unwrap()[0];
        assert_eq!(item.state, ReviewState::Closed);
        assert!(item.keep_unanswered && !item.postponed);
        assert_eq!((item.withdrawn, item.expired, item.undecided), (1, 0, 0));
        assert_eq!(item.kept, item.rights - 1);
        assert_eq!(f.suspended().await, taken);
        assert_eq!(
            f.decisions(opened.id).await["alice"].as_deref(),
            Some("kept")
        );
        // The service cannot change the choice of an open review.
        let changed = sqlx::query("UPDATE review_campaign SET keep_unanswered = false")
            .execute(&f.pool)
            .await;
        assert!(changed.is_err());
        f.end().await;
    });
}

#[test]
fn the_last_administrators_keep_their_rights() {
    block_on(async {
        let Some(f) = fixture("the_last_administrators_keep_their_rights").await else {
            return;
        };
        let target = || RuleTarget::Account {
            resource: "srv",
            account: "root",
        };
        let own = allow(&f.pool, RuleSubject::User("root"), target()).await;
        let start = next_second().await;
        let open = async |at: u64| {
            review::open(&f.pool, DATABASE, Scope::Everything, 7, &[], at)
                .await
                .unwrap()
        };
        // Twice unanswered: everyone is cut but the only administrator.
        let opened = open(start).await;
        f.pass(&settings(), start + 7 * DAY).await;
        f.pass(&settings(), start + 14 * DAY).await;
        assert_eq!(
            f.decisions(opened.id).await["root"].as_deref(),
            Some("spared")
        );
        assert_eq!(f.suspended().await.len(), 5);
        assert!(matches!(f.decide("root", "root").await, Decision::Allow(_)));
        // Unused for long: neither.
        let unused = CoreRightsReviewConfig {
            dormant_after_days: 7,
            suspend_after_days: Some(7),
            ..settings()
        };
        for day in [30, 38, 39] {
            dormant::pass(&f.pool, &f.recorder, &unused, start + day * DAY)
                .await
                .unwrap();
        }
        assert_eq!(f.suspended().await.len(), 5);
        // Another administrator with a right: root is one like the others.
        inventory::add_user(&f.pool, "ruth", "Ruth").await.unwrap();
        inventory::grant_role(&f.pool, "ruth", Role::Admin, Separation::Strict)
            .await
            .unwrap();
        let hers = allow(&f.pool, RuleSubject::User("ruth"), target()).await;
        let start = next_second().await;
        let opened = open(start).await;
        let ruth: String = sqlx::query_scalar("SELECT id::text FROM app_user WHERE name = 'ruth'")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        let right = Held {
            user: Uuid::parse(&ruth).unwrap(),
            source: hers,
        };
        review::confirm(&f.pool, f.people["polly"], opened.id, &[right], start)
            .await
            .unwrap();
        f.pass(&settings(), start + 7 * DAY).await;
        assert_eq!(
            f.decisions(opened.id).await["root"].as_deref(),
            Some("expired")
        );
        assert!(matches!(f.decide("root", "root").await, Decision::Deny(_)));
        // The administration command gives it back, whoever is cut.
        review::restore(&f.pool, Admin::Database, f.held("root", own), start)
            .await
            .unwrap();
        f.end().await;
    });
}

/// A decision and the deadline at the same instant: one of them, whole.
#[test]
fn a_decision_and_the_deadline_never_both_win() {
    block_on(async {
        let Some(f) = fixture("a_decision_and_the_deadline_never_both_win").await else {
            return;
        };
        // Enough people for several batches of the deadline.
        f.db.execute(
            "INSERT INTO app_user (id, name, display_name)
                 SELECT md5('u' || i)::uuid, 'user' || i, 'u' FROM generate_series(1, 1200) i;
             INSERT INTO user_group_member (group_id, user_id, source)
                 SELECT g.id, md5('u' || i)::uuid, 'corp'
                   FROM user_group g, generate_series(1, 1200) i",
        )
        .await;
        let start = next_second().await;
        let opened = review::open(&f.pool, DATABASE, Scope::Everything, 7, &[], start)
            .await
            .unwrap();
        let polly = f.people["polly"];
        // Not the first deadline, put off for want of answers.
        let end = start + 14 * DAY;
        f.pass(&settings(), start + 7 * DAY).await;
        let rights = campaigns::rights_at(&f.pool, Scope::Everything, start)
            .await
            .unwrap();
        let (mut confirmed, mut refused) = (0u32, 0u32);
        // The deadline falls once a few answers are in, however slow the
        // machine is.
        let underway = tokio::sync::Notify::new();
        let pass = async {
            underway.notified().await;
            f.pass(&settings(), end).await;
        };
        let answers = async {
            for right in &rights {
                match review::confirm(&f.pool, polly, opened.id, &[*right], end - 1).await {
                    Ok(()) => {
                        confirmed += 1;
                        if confirmed == 20 {
                            underway.notify_one();
                        }
                    }
                    Err(ReviewError::Refused(ReviewCode::NotOpen | ReviewCode::AlreadyDecided)) => {
                        refused += 1;
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        };
        tokio::join!(pass, answers);
        println!("{confirmed} confirmed, {refused} too late");
        assert!(confirmed > 0 && refused > 0, "{confirmed} {refused}");
        assert_eq!(f.state(opened.id).await, ReviewState::Closed);
        assert_eq!(
            f.count(
                "SELECT count(*) FROM review_item i LEFT JOIN right_suspension s
                        ON s.user_id = i.user_id AND s.source = i.source
                 WHERE i.decision IS NULL
                    OR (i.decision = 'expired') <> (s.user_id IS NOT NULL)"
            )
            .await,
            0
        );
        assert_eq!(f.records("right.confirmed").await, i64::from(confirmed));
        assert_eq!(f.records("right.suspended").await, i64::from(refused));

        // Two reviewers on the same right: the second is told so.
        let start = next_second().await;
        let opened = review::open(&f.pool, DATABASE, Scope::Everything, 7, &[], start)
            .await
            .unwrap();
        let right = [f.held("dan", f.direct)];
        let right = if f.suspended().await.iter().any(|(n, _)| n == "dan") {
            [Held {
                ..campaigns::rights_at(&f.pool, Scope::Everything, start)
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|h| h.user != f.people["percy"])
                    .unwrap()
            }]
        } else {
            right
        };
        let (a, b) = tokio::join!(
            review::confirm(&f.pool, polly, opened.id, &right, start),
            review::withdraw(&f.pool, f.people["percy"], opened.id, &right, start),
        );
        assert!(a.is_ok() != b.is_ok(), "{a:?} {b:?}");
        let suspended = f
            .count(&format!(
                "SELECT count(*) FROM right_suspension WHERE user_id = '{}' AND source = '{}'",
                right[0].user, right[0].source
            ))
            .await;
        assert_eq!(suspended == 1, b.is_ok());
        for result in [a, b] {
            if result.is_err() {
                assert_eq!(code(result), ReviewCode::AlreadyDecided);
            }
        }
        f.end().await;
    });
}

/// The directory, the identity provider and SCIM go on during a campaign.
#[test]
fn people_come_and_go_during_a_campaign() {
    block_on(async {
        let Some(f) = fixture("people_come_and_go_during_a_campaign").await else {
            return;
        };
        let asserted = |who: &str, groups: &[&str]| Asserted {
            external_id: format!("id-{who}"),
            login: who.into(),
            display_name: who.into(),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            admitted: true,
        };
        for who in ["erin", "frank"] {
            let _ = provision(&f.pool, &f.recorder, "idp", &asserted(who, &["ops"]))
                .await
                .unwrap();
        }
        // SCIM, on another source.
        let config: CoreConfig = toml::from_str(
            "tunnel_listen = \"127.0.0.1:1\"\nenrollment_listen = \"127.0.0.1:2\"\n\
             tls_root_ca = \"/unused\"\ntls_certificate = \"/unused\"\n\
             tls_private_key = { credential = \"s\" }\nissuing_certificate = \"/unused\"\n\
             issuing_private_key = { credential = \"i\" }\n\
             grant_signing_key = { credential = \"g\" }\n\
             [audit]\nsigning_key = { credential = \"a\" }\n\
             [scim]\nlisten = \"127.0.0.1:0\"\nurl = \"https://scim.example\"\n\
             [[identity.oidc]]\nname = \"entra\"\nissuer = \"https://i.example\"\n\
             client_id = \"o\"\nclient_secret = { credential = \"e\" }\n\
             authorization_endpoint = \"https://i.example/a\"\n\
             token_endpoint = \"https://i.example/t\"\njwks_uri = \"https://i.example/k\"\n\
             ca_bundle = \"/unused\"\ngroups_claim = \"groups\"\n\
             [[identity.oidc.groups]]\nclaim = \"grp-ops\"\ngroup = \"ops\"\n",
        )
        .map_err(|e| e.message().to_owned())
        .unwrap();
        let scim = Provisioner::new(&config, f.pool.clone(), f.recorder.clone()).unwrap();
        clients::create(&f.pool, "entra", "entra", &["entra"], &[], 30)
            .await
            .unwrap();
        let id: String = sqlx::query_scalar("SELECT id::text FROM scim_client")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        let client = Client {
            id: Uuid::parse(&id).unwrap(),
            name: "entra".into(),
            source: "entra".into(),
            expires_at: now() + DAY,
        };
        let person = |name: &str| UserInput {
            user_name: name.into(),
            external_id: Some(format!("ext-{name}")),
            display_name: None,
            active: Some(true),
        };
        let gina = scim.create_user(&client, &person("gina")).await.unwrap();
        let hugo = scim.create_user(&client, &person("hugo")).await.unwrap();
        let members = GroupInput {
            display_name: "grp-ops".into(),
            external_id: None,
            members: Some(vec![gina.id.clone(), hugo.id.clone()]),
        };
        let group = scim.create_group(&client, &members).await.unwrap();

        let start = next_second().await;
        let opened = review::open(&f.pool, DATABASE, Scope::UserGroup("ops"), 7, &[], start)
            .await
            .unwrap();
        assert_eq!(opened.rights, 8);
        let _ = provision(&f.pool, &f.recorder, "idp", &asserted("erin", &[]))
            .await
            .unwrap();
        let removed = [GroupOperation::Remove(vec![gina.id.clone()])];
        scim.change_group(&client, &group.id, &removed)
            .await
            .unwrap();
        let away = UserChange {
            active: Some(false),
            ..UserChange::default()
        };
        scim.change_user(&client, &hugo.id, &away).await.unwrap();
        let _ = provision(&f.pool, &f.recorder, "idp", &asserted("newcomer", &["ops"]))
            .await
            .unwrap();
        let polly = f.people["polly"];
        for name in ["alice", "bob", "carol", "percy"] {
            review::confirm(&f.pool, polly, opened.id, &[f.held(name, f.ops)], start)
                .await
                .unwrap();
        }
        f.pass(&settings(), start + 7 * DAY).await;
        let decisions = f.decisions(opened.id).await;
        assert_eq!(decisions.len(), 8);
        assert!(!decisions.contains_key("idp/newcomer"));
        for (name, decision) in [
            // Left the group: nothing to suspend.
            ("idp/erin", "gone"),
            ("entra/gina", "gone"),
            // Still there, and not confirmed.
            ("idp/frank", "expired"),
            // Disabled: if they come back, someone will have to say so.
            ("entra/hugo", "expired"),
        ] {
            assert_eq!(
                decisions.get(name).cloned().flatten().as_deref(),
                Some(decision),
                "{name}: {decisions:?}"
            );
        }
        let suspended = pairs(&[("entra/hugo", "expiry"), ("idp/frank", "expiry")]);
        assert_eq!(f.suspended().await, suspended);
        // Leaving the group and coming back does not wash the suspension.
        for groups in [&[][..], &["ops"]] {
            let _ = provision(&f.pool, &f.recorder, "idp", &asserted("frank", groups))
                .await
                .unwrap();
        }
        assert_eq!(f.suspended().await, suspended);
        f.end().await;
    });
}

/// An open session ends when its right goes, by the way of ADR-0031; the
/// person can still ask for an access, and what is approved is no right to
/// review.
#[test]
fn a_withdrawal_ends_the_session_and_leaves_the_requests() {
    block_on(async {
        let Some(f) = fixture("a_withdrawal_ends_the_session_and_leaves_the_requests").await else {
            return;
        };
        let alice = f.session(1, "alice", f.ops, now()).await;
        let bob = f.session(2, "bob", f.ops, now()).await;
        let policies = Policies::new();
        policies.reload(&f.pool, now()).await.unwrap();
        let changed = async || {
            deadlines::reevaluate(&f.pool, &policies, now(), |_| true)
                .await
                .unwrap()
                .len()
        };
        assert_eq!(changed().await, 0);
        let opened = f.open(Scope::Everything, 7).await;
        let polly = f.people["polly"];
        review::withdraw(
            &f.pool,
            polly,
            opened.id,
            &[f.held("alice", f.ops)],
            f.start,
        )
        .await
        .unwrap();
        // The version of the policy went up: the core reads it again.
        policies.reload(&f.pool, now()).await.unwrap();
        assert_eq!(changed().await, 1);
        let refused: Vec<String> =
            sqlx::query_scalar("SELECT id::text FROM access_session WHERE deadline_refused")
                .fetch_all(&f.pool)
                .await
                .unwrap();
        assert_eq!(refused, [alice.to_string()]);
        assert_ne!(alice, bob);

        let approvals = Approvals::new(
            f.pool.clone(),
            f.recorder.clone(),
            policies.clone(),
            None,
            3600,
        );
        let request = NewAccessRequest {
            resource: "srv".into(),
            account: "app".into(),
            protocol: WireProtocol::Ssh,
            functions: vec![],
            starts_at: None,
            duration_secs: 900,
            reason: "incident 4242 : redémarrage".into(),
            ticket: None,
        };
        let id = approvals
            .create(f.people["alice"], &request, now())
            .await
            .unwrap();
        let Approval::Granted(_) = approvals.approve(polly, id, None, now()).await.unwrap() else {
            panic!("one approval is enough");
        };
        assert!(matches!(f.decide("alice", "app").await, Decision::Allow(_)));
        assert!(matches!(f.decide("alice", "root").await, Decision::Deny(_)));
        let rights = campaigns::rights_at(&f.pool, Scope::Everything, next_second().await)
            .await
            .unwrap();
        assert_eq!(rights.len(), 4);
        assert!(rights.iter().all(|h| h.user != f.people["alice"]));
        f.end().await;
    });
}

#[test]
fn unused_rights_are_flagged_then_suspended_if_asked() {
    block_on(async {
        let Some(f) = fixture("unused_rights_are_flagged_then_suspended_if_asked").await else {
            return;
        };
        let start = f.start;
        let pass = async |settings: &CoreRightsReviewConfig, at: u64| {
            let done = dormant::pass(&f.pool, &f.recorder, settings, at)
                .await
                .unwrap();
            (done.flagged, done.suspended)
        };
        // Bob uses their right on day 60, dan theirs on day 95.
        assert_eq!(pass(&settings(), start + 90 * DAY).await, (0, 0));
        f.session(1, "bob", f.ops, start + 60 * DAY).await;
        assert_eq!(pass(&settings(), start + 91 * DAY).await, (4, 0));
        assert_eq!(pass(&settings(), start + 92 * DAY).await, (0, 0));
        f.session(2, "dan", f.direct, start + 95 * DAY).await;
        assert_eq!(pass(&settings(), start + 96 * DAY).await, (0, 0));
        assert_eq!(f.count("SELECT count(*) FROM dormant_right").await, 3);
        assert!(f.recorder.flush(Duration::from_secs(10)).await);
        assert_eq!(f.records("right.dormant").await, 1);
        let listed = review::suspended_rights(&f.pool, Some(30)).await.unwrap();
        assert_eq!((listed.suspended_total, listed.dormant_total), (0, 3));
        assert_eq!(
            listed.dormant[0].suspended_from,
            Some(start + (91 + 30) * DAY)
        );
        // Never suspended unless the operator asks.
        assert_eq!(pass(&settings(), start + 150 * DAY).await, (0, 0));
        let strict = CoreRightsReviewConfig {
            suspend_after_days: Some(30),
            ..settings()
        };
        // A reviewer confirms carol's meanwhile: it counts as a use.
        let at = start + 120 * DAY;
        let opened = review::open(&f.pool, DATABASE, Scope::UserGroup("ops"), 7, &[], at)
            .await
            .unwrap();
        review::confirm(
            &f.pool,
            f.people["polly"],
            opened.id,
            &[f.held("carol", f.ops)],
            at,
        )
        .await
        .unwrap();
        // Bob's own use on day 60 is 91 days old on day 151.
        assert_eq!(pass(&strict, start + 120 * DAY).await, (0, 0));
        assert_eq!(pass(&strict, start + 122 * DAY).await, (0, 2));
        assert_eq!(
            f.suspended().await,
            pairs(&[("alice", "dormant"), ("percy", "dormant")])
        );
        assert_eq!(f.records("right.suspended").await, 2);
        // Given back, it starts again from that day.
        let back = start + 123 * DAY;
        let alice = f.held("alice", f.ops);
        review::restore(&f.pool, Admin::Database, alice, back)
            .await
            .unwrap();
        assert_eq!(pass(&strict, back + DAY).await, (0, 0));
        // Bob's flag comes, and goes with the rule.
        assert_eq!(pass(&strict, start + 151 * DAY).await, (1, 0));
        inventory::revoke_rule(&f.pool, f.ops).await.unwrap();
        assert_eq!(pass(&strict, start + 152 * DAY).await, (0, 0));
        assert_eq!(f.suspended().await, []);
        assert_eq!(f.count("SELECT count(*) FROM dormant_right").await, 0);
        // Only the right of dan has something left to remember.
        assert_eq!(f.count("SELECT count(*) FROM right_activity").await, 1);
        f.end().await;
    });
}

#[test]
fn unused_rights_go_a_few_a_day() {
    block_on(async {
        let Some(f) = fixture("unused_rights_go_a_few_a_day").await else {
            return;
        };
        f.db.execute(
            "INSERT INTO app_user (id, name, display_name)
                 SELECT md5('u' || i)::uuid, 'user' || i, 'u' FROM generate_series(1, 195) i;
             INSERT INTO user_group_member (group_id, user_id, source)
                 SELECT g.id, md5('u' || i)::uuid, 'corp'
                   FROM user_group g, generate_series(1, 195) i",
        )
        .await;
        let strict = CoreRightsReviewConfig {
            dormant_after_days: 7,
            suspend_after_days: Some(7),
            ..settings()
        };
        let at = |day: u64, hour: u64| f.start + day * DAY + hour * 3600;
        let mut suspended = Vec::new();
        for (day, hour) in [(10, 0), (17, 0), (17, 1), (17, 23), (18, 1), (19, 2)] {
            let pass = dormant::pass(&f.pool, &f.recorder, &strict, at(day, hour))
                .await
                .unwrap();
            suspended.push(pass.suspended);
        }
        // One in twenty of 200 rights.
        assert_eq!(suspended, [0, 10, 0, 0, 10, 10]);
        f.end().await;
    });
}

#[test]
fn a_periodic_campaign_opens_on_its_days() {
    block_on(async {
        let Some(f) = fixture("a_periodic_campaign_opens_on_its_days").await else {
            return;
        };
        let periodic =
            |name: &str, group: Option<&str>, reviewers: &[&str]| PeriodicCampaignConfig {
                name: name.into(),
                first: "2020-01-01".into(),
                every_days: 30,
                duration_days: 7,
                account_group: None,
                user_group: group.map(str::to_owned),
                reviewers: reviewers.iter().map(|r| (*r).to_owned()).collect(),
            };
        inventory::revoke_right(&f.pool, f.direct).await.unwrap();
        let settings = CoreRightsReviewConfig {
            campaign: vec![
                // One of the reviewers left the company since.
                periodic("mensuelle", Some("ops"), &["polly", "gone"]),
                // Percy cannot decide on their own right.
                periodic("seul", None, &["percy"]),
            ],
            ..settings()
        };
        // 2020-01-01 is day 18262.
        let today = f.start / DAY;
        let opening = 18_262 + (today - 18_262).div_ceil(30) * 30;
        let first = (opening * DAY).max(f.start);
        let begin = first.min(f.start + DAY).max(f.start);
        let clock = Arc::new(ManualClock::new(begin * 1000));
        let reviews = Reviews::new(f.pool.clone(), f.recorder.clone(), settings, clock.clone());
        let mut openings = Vec::new();
        let polly = f.people["polly"];
        for day in 0..95 {
            reviews.pass().await;
            let at = begin + day * DAY;
            for campaign in review::of_reviewer(&f.pool, polly, at).await.unwrap() {
                let id = Uuid::parse(&campaign.id).unwrap();
                let rights = ["alice", "bob", "carol", "percy"].map(|n| f.held(n, f.ops));
                review::confirm(&f.pool, polly, id, &rights, at)
                    .await
                    .unwrap();
            }
            let n = f.records("recertification.opened").await;
            if openings.last().is_none_or(|(_, last)| *last != n) {
                openings.push((begin / DAY + day, n));
            }
            clock.advance(Duration::from_secs(DAY));
        }
        assert!(f.recorder.flush(Duration::from_secs(10)).await);
        let days: Vec<u64> = openings
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(d, _)| *d)
            .collect();
        assert!(days.len() >= 3, "{openings:?}");
        assert!(
            days.iter().all(|d| (d - 18_262).is_multiple_of(30)),
            "{openings:?}"
        );
        // The other one never opened: tried again every hour.
        assert!(f.records("recertification.open_refused").await > 0);
        let all = review::all(&f.pool).await.unwrap();
        assert!(
            all.iter()
                .all(|c| c.schedule.as_deref() == Some("mensuelle"))
        );
        assert_eq!(all[0].reviewers, ["polly"]);
        f.end().await;
    });
}

/// The end of the data: retention, erasure, export.
#[test]
fn what_is_kept_of_the_reviews() {
    block_on(async {
        let Some(f) = fixture("what_is_kept_of_the_reviews").await else {
            return;
        };
        let polly = f.people["polly"];
        let opened = f.open(Scope::Everything, 7).await;
        review::confirm(&f.pool, polly, opened.id, &[f.held("bob", f.ops)], f.start)
            .await
            .unwrap();
        review::withdraw(
            &f.pool,
            polly,
            opened.id,
            &[f.held("alice", f.ops)],
            f.start,
        )
        .await
        .unwrap();
        let export = async |name: &str| -> serde_json::Value {
            let built = user_export::build(&f.pool, name, None, 50 << 20).await;
            let user_export::Built::Done(export) = built.unwrap() else {
                panic!("{name}");
            };
            let mut document: serde_json::Value = serde_json::from_slice(&export.document).unwrap();
            // The records name every actor by identifier, as for any event.
            document["events"].take();
            document
        };
        let alice = export("alice").await;
        assert_eq!(alice["rights_reviews"][0]["decision"], "withdrawn");
        assert_eq!(alice["rights_use"][0]["suspended_for"], "review");
        assert!(
            !alice.to_string().contains(&polly.to_string()),
            "who decided: {alice}"
        );
        let reviewer = export("polly").await;
        assert_eq!(reviewer["rights_reviewed"][0]["confirmed"], 1);
        assert_eq!(reviewer["rights_reviewed"][0]["withdrawn"], 1);
        assert!(
            !reviewer
                .to_string()
                .contains(&f.people["alice"].to_string())
        );

        // Erased during a campaign: their lines go, the campaign goes on.
        for name in ["alice", "polly"] {
            inventory::disable_user(&f.pool, name).await.unwrap();
            erasure::erase_user(
                &f.pool,
                name,
                "départ de la personne",
                None,
                365,
                &[],
                now(),
            )
            .await
            .unwrap();
        }
        let user = f.people["alice"];
        for table in [
            "review_item",
            "right_suspension",
            "right_activity",
            "dormant_right",
        ] {
            let left = format!("SELECT count(*) FROM {table} WHERE user_id = '{user}'");
            assert_eq!(f.count(&left).await, 0, "{table}");
        }
        assert_eq!(
            f.count("SELECT count(*) FROM access_history WHERE kind = 'right_suspended'")
                .await,
            0
        );
        f.pass(&settings(), f.start + 7 * DAY).await;
        assert_eq!(f.state(opened.id).await, ReviewState::Closed);
        assert_eq!(
            f.decisions(opened.id).await["bob"].as_deref(),
            Some("confirmed")
        );

        let purge = async |day: u64| {
            Retention::new(
                f.pool.clone(),
                f.recorder.clone(),
                None,
                CoreRetentionConfig {
                    recordings_days: 30,
                    audit_days: 3650,
                    sessions_days: 30,
                    accounts_days: 365,
                },
                vec![],
                Arc::new(ManualClock::new((f.start + day * DAY) * 1000)),
            )
            .purge()
            .await
            .unwrap()
            .reviews
        };
        assert_eq!(purge(36).await, 0);
        assert_eq!(purge(38).await, 1);
        assert_eq!(f.count("SELECT count(*) FROM review_item").await, 0);
        // The suspensions stay: they are the state of the rights.
        assert_eq!(f.suspended().await.len(), 3);
        assert_eq!(
            f.count("SELECT count(*) FROM right_suspension WHERE campaign_id IS NOT NULL")
                .await,
            0
        );
        f.end().await;
    });
}

/// What the service cannot do, whatever its code says.
#[test]
fn the_database_guards_the_lists_and_the_decisions() {
    block_on(async {
        let Some(f) = fixture("the_database_guards_the_lists_and_the_decisions").await else {
            return;
        };
        let opened = f.open(Scope::Everything, 7).await;
        review::confirm(
            &f.pool,
            f.people["polly"],
            opened.id,
            &[f.held("bob", f.ops)],
            f.start,
        )
        .await
        .unwrap();
        f.session(1, "alice", f.ops, now()).await;
        let (c, alice, percy) = (opened.id, f.people["alice"], f.people["percy"]);
        for (sql, expected) in [
            // The list: neither longer, nor shorter.
            (
                format!(
                    "INSERT INTO review_item (campaign_id, user_id, rule_id)
                     SELECT '{c}', id, '{}' FROM app_user WHERE name = 'root'",
                    f.ops
                ),
                "42501",
            ),
            (
                format!("DELETE FROM review_item WHERE user_id = '{alice}'"),
                "42501",
            ),
            (
                format!("INSERT INTO review_reviewer VALUES ('{c}', '{alice}')"),
                "42501",
            ),
            ("DELETE FROM review_campaign".into(), "42501"),
            // A decision: once, before the deadline, and by someone else.
            (
                format!(
                    "UPDATE review_item SET decision = 'withdrawn', decided_by = '{percy}'
                     WHERE decision = 'confirmed'"
                ),
                "42501",
            ),
            (
                format!(
                    "UPDATE review_item SET decision = 'expired', decided_at = 1
                     WHERE user_id = '{alice}'"
                ),
                "42501",
            ),
            (
                format!(
                    "UPDATE review_item SET decision = 'confirmed', decided_at = 1,
                            decided_by = '{alice}' WHERE user_id = '{alice}'"
                ),
                "42501",
            ),
            // A campaign: forward only.
            (
                "UPDATE review_campaign SET deadline_at = deadline_at - 1".into(),
                "42501",
            ),
            (
                "UPDATE review_campaign SET state = 'closed', closed_at = 1".into(),
                "42501",
            ),
            ("UPDATE review_campaign SET opened_at = 1".into(), "42501"),
            // A use.
            (
                "UPDATE right_activity SET last_used_day = 1".into(),
                "42501",
            ),
            (
                format!(
                    "INSERT INTO right_activity (user_id, rule_id, last_used_day)
                     VALUES ('{alice}', '{}', 30000)",
                    f.ops
                ),
                "42501",
            ),
            (
                "UPDATE right_activity_start SET known_day = 1".into(),
                "42501",
            ),
            (
                "UPDATE right_suspension SET origin = 'review'".into(),
                "42501",
            ),
        ] {
            let refused = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                .execute(&f.pool)
                .await;
            let found = refused
                .as_ref()
                .err()
                .and_then(|e| e.as_database_error())
                .and_then(sqlx::error::DatabaseError::code);
            assert_eq!(found.as_deref(), Some(expected), "{sql}: {refused:?}");
        }
        let used: i32 = sqlx::query_scalar("SELECT max(last_used_day) FROM right_activity")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(u64::try_from(used).unwrap(), now() / DAY);
        // A suspension written with a false date gets the real one.
        sqlx::query(
            "INSERT INTO right_suspension (user_id, rule_id, origin, suspended_at, created_at)
             VALUES ($1::text::uuid, $2::text::uuid, 'review', 1, now() - interval '1 year')",
        )
        .bind(alice.to_string())
        .bind(f.ops.to_string())
        .execute(&f.pool)
        .await
        .unwrap();
        let past = "SELECT count(*) FROM right_suspension
                    WHERE created_at < now() - interval '1 day'";
        assert_eq!(f.count(past).await, 0);
        f.end().await;
    });
}

/// 10 000 people under three rules: 30 000 rights opened, listed, answered
/// by pages, expired. Seven times more is refused.
#[test]
fn ten_thousand_people() {
    block_on(async {
        let Some(f) = fixture("ten_thousand_people").await else {
            return;
        };
        f.db.execute(
            "INSERT INTO app_user (id, name, display_name)
                 SELECT md5('u' || i)::uuid, 'user' || i, 'u' FROM generate_series(1, 10000) i;
             INSERT INTO user_group (id, name) VALUES (gen_random_uuid(), 'all');
             INSERT INTO user_group_member (group_id, user_id, source)
                 SELECT g.id, md5('u' || i)::uuid, 'corp'
                   FROM user_group g, generate_series(1, 10000) i WHERE g.name = 'all';
             ANALYZE",
        )
        .await;
        let rules = async |n: usize| {
            for _ in 0..n {
                allow(
                    &f.pool,
                    RuleSubject::Group("all"),
                    RuleTarget::Group("servers"),
                )
                .await;
            }
        };
        rules(3).await;
        let start = next_second().await;
        let clock = Instant::now();
        let opened = review::open(&f.pool, DATABASE, Scope::UserGroup("all"), 7, &[], start)
            .await
            .unwrap();
        println!("opened: {} rights in {:?}", opened.rights, clock.elapsed());
        assert_eq!(opened.rights, 30_000);
        assert!(clock.elapsed() < Duration::from_secs(30));

        // Every right is seen once, page after page.
        let polly = f.people["polly"];
        let clock = Instant::now();
        let (mut after, mut seen, mut pages) = (None, 0, 0);
        loop {
            let page = review::reviewed_rights(&f.pool, polly, opened.id, after, start)
                .await
                .unwrap();
            seen += page.rights.len();
            pages += 1;
            let rights: Vec<Held> = page
                .rights
                .iter()
                .map(|r| Held {
                    user: Uuid::parse(&r.user_id).unwrap(),
                    source: Uuid::parse(&r.right).unwrap(),
                })
                .collect();
            if pages % 4 == 0 {
                review::confirm(&f.pool, polly, opened.id, &rights, start)
                    .await
                    .unwrap();
            }
            after = rights.last().copied();
            if page.next.is_none() {
                break;
            }
        }
        println!(
            "{seen} rights in {pages} pages, one in four confirmed: {:?}",
            clock.elapsed()
        );
        assert_eq!(seen, 30_000);

        let clock = Instant::now();
        f.pass(&settings(), start + 7 * DAY).await;
        assert_eq!(f.suspended().await, []);
        f.pass(&settings(), start + 14 * DAY).await;
        println!("two deadlines: {:?}", clock.elapsed());
        let item = &review::all(&f.pool).await.unwrap()[0];
        assert_eq!(item.state, ReviewState::Closed);
        assert_eq!(item.confirmed + item.expired, 30_000);
        assert!(item.confirmed > 0 && item.expired > 20_000);
        assert_eq!(
            f.records("right.suspended").await,
            i64::try_from(item.expired).unwrap()
        );

        let clock = Instant::now();
        let policies = Policies::new();
        policies.reload(&f.pool, now()).await.unwrap();
        println!(
            "policy with {} suspensions: {:?}",
            item.expired,
            clock.elapsed()
        );
        let listed = review::suspended_rights(&f.pool, None).await.unwrap();
        assert_eq!(listed.suspended_total, item.expired);
        assert!(listed.suspended.len() < 30_000);
        assert_eq!(listed.suspended[0].origin, SuspensionOrigin::Expiry);

        rules(21).await;
        assert_eq!(
            code(
                review::open(
                    &f.pool,
                    DATABASE,
                    Scope::UserGroup("all"),
                    7,
                    &[],
                    now() + 1
                )
                .await
            ),
            ReviewCode::TooMany
        );
        f.end().await;
    });
}
