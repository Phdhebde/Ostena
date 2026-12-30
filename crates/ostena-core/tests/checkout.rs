//! Passwords of the vault shown to a person (ADR-0038, section 13) against
//! PostgreSQL, the time given by the test (see `common/mod.rs` for the
//! environment). The vault is a stand-in that checks the order as the real
//! one does, with the messages of its protocol: who may ask, who approves,
//! what is signed, shown once, and that the core reads nothing.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{TestDb, block_on};
use ostena_audit::{Record, Value, field};
use ostena_common::api::checkout::{CheckoutState, NewCheckout};
use ostena_common::api::vault::{
    ChangeOrder, ChangeOutcome as Outcome, VaultAccountStatus, VaultFilter, VaultQuery,
};
use ostena_common::api::web::Role;
use ostena_common::secret::SecretBytes;
use ostena_core::audit::{self, Recorder};
use ostena_core::checkout::{
    CheckoutCode, CheckoutError, Checkouts, Door, Settings, Shown, USABLE_SECS,
};
use ostena_core::erasure;
use ostena_core::functions::Functions;
use ostena_core::inventory::{
    self, NewRule, Requirement, RequirementScope, RuleEffect, RuleSubject, RuleTarget,
};
use ostena_core::policy::Policies;
use ostena_crypto::browser_envelope::PageKey;
use ostena_crypto::browser_envelope::testing::Page;
use ostena_crypto::p256::SigningKey;
use ostena_grant::{Checkout as Order, Issuer, KeySet, Kid, ResourceId, SignedCheckout, SubjectId};
use ostena_policy::roles::Separation;
use ostena_policy::{Origin, Protocol};
use ostena_tunnel::Uuid;
use ostena_vault_proto::checkout::{AccountState, AccountStatus, ChangeOutcome, Display};
use ostena_vault_proto::message::{Answer, PeerRequest};
use ostena_vault_proto::{Id, LinkError};
use sqlx::PgPool;

const REASON: &str = "console du boîtier, hors du bastion";
const PASSWORD: &str = "mot-de-passe-du-coffre";
const SHEET: Id = Id::from_bytes([0x5e; 16]);

fn now() -> u64 {
    ostena_grant::unix_now()
}

/// What the stand-in does next.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mood {
    Serves,
    Refuses(&'static str),
    Silent,
}

struct Vault {
    keys: KeySet,
    mood: Mutex<Mood>,
    orders: Mutex<Vec<Order>>,
    /// How many accounts each order of change named.
    changes: Mutex<Vec<usize>>,
}

impl Vault {
    fn answer(&self, request: &PeerRequest) -> Result<Answer, LinkError> {
        match *self.mood.lock().unwrap() {
            Mood::Serves => {}
            Mood::Silent => return Err(LinkError::Unreachable("coupé".into())),
            Mood::Refuses(code) => {
                return Ok(Answer::Refused {
                    code: code.into(),
                    message: "refus d'essai".into(),
                });
            }
        }
        // As on the wire: what the protocol refuses does not pass.
        let bytes = ostena_vault_proto::message::encode(request).unwrap();
        match ostena_vault_proto::message::decode(&bytes).unwrap() {
            PeerRequest::Accounts { accounts } => Ok(Answer::Accounts {
                states: accounts
                    .iter()
                    .map(|a| match a.account.as_str() {
                        "lost" => AccountState {
                            failures: 3,
                            rotation: true,
                            ..AccountState::bare(AccountStatus::Incident)
                        },
                        "hidden" => AccountState::bare(AccountStatus::Ready),
                        _ => AccountState {
                            rotation: true,
                            shown_for_mins: Some(15),
                            ..AccountState::bare(AccountStatus::Ready)
                        },
                    })
                    .collect(),
            }),
            PeerRequest::Change { accounts } => {
                self.changes.lock().unwrap().push(accounts.len());
                Ok(Answer::Changes {
                    outcomes: accounts
                        .iter()
                        .map(|a| match a.account.as_str() {
                            "lost" => ChangeOutcome::Blocked,
                            "hidden" => ChangeOutcome::NoRotation,
                            _ => ChangeOutcome::Ordered,
                        })
                        .collect(),
                })
            }
            PeerRequest::Checkout { order } => {
                let signed = SignedCheckout {
                    order: Order {
                        request: order.request.to_bytes(),
                        person: SubjectId::from_bytes(order.person.to_bytes()),
                        approvers: order
                            .approvers
                            .iter()
                            .map(|a| SubjectId::from_bytes(a.to_bytes()))
                            .collect(),
                        resource: ResourceId::from_bytes(order.resource.to_bytes()),
                        account: order.account.clone(),
                        page_key: order.page_key.0,
                        issued_at: order.issued_at,
                        expires_at: order.expires_at,
                    },
                    kid: Kid::from_bytes(order.kid.0),
                    signature: order.signature.0,
                };
                let checked = signed
                    .verify(&self.keys, order.issued_at, 5)
                    .unwrap()
                    .clone();
                self.orders.lock().unwrap().push(checked);
                let display = Display {
                    request: order.request,
                    secret: SHEET,
                    version: 3,
                    rotates_at: order.issued_at + 900,
                };
                let page = PageKey::from_bytes(&order.page_key.0).unwrap();
                Ok(display
                    .seal(&page, &SecretBytes::from(PASSWORD.as_bytes().to_vec()))
                    .unwrap())
            }
            other => panic!("unexpected: {other:?}"),
        }
    }
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    recorder: Arc<Recorder>,
    policies: Arc<Policies>,
    vault: Arc<Vault>,
    checkouts: Checkouts,
    people: BTreeMap<&'static str, Uuid>,
}

/// `alice` may use every account of `srv` by VNC but `closed`; `bob` none;
/// `polly` and `percy` hold the role `policy`, `percy` may use `root` too.
/// `local` is not at the vault, `denied` is refused to `alice` by SSH.
async fn fixture(test: &str, enabled: bool) -> Option<Fixture> {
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
    for name in ["alice", "bob", "polly", "percy"] {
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
    for account in ["closed", "denied", "hidden", "local", "lost", "root"] {
        inventory::add_account(&pool, "srv", account).await.unwrap();
        if account != "closed" {
            allow(&pool, "alice", account).await;
        }
    }
    allow(&pool, "percy", "root").await;
    inventory::create_rule(
        &pool,
        &NewRule {
            subject: RuleSubject::User("alice"),
            target: RuleTarget::Account {
                resource: "srv",
                account: "denied",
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
    db.execute("UPDATE target_account SET secret_source = 'vault' WHERE name <> 'local'")
        .await;
    let policies = Policies::new();
    policies.reload(&pool, now()).await.unwrap();
    let issuer = Arc::new(Issuer::new(SigningKey::generate().unwrap().0));
    let mut keys = KeySet::new();
    keys.insert(issuer.verifying_key());
    let vault = Arc::new(Vault {
        keys,
        mood: Mutex::new(Mood::Serves),
        orders: Mutex::default(),
        changes: Mutex::default(),
    });
    let door: Door = {
        let vault = vault.clone();
        Arc::new(move |request| {
            let vault = vault.clone();
            Box::pin(async move { vault.answer(&request) })
        })
    };
    let checkouts = Checkouts::new(
        pool.clone(),
        recorder.clone(),
        policies.clone(),
        None,
        issuer,
        door,
        Settings {
            enabled,
            ttl_secs: 3_600,
            keep_secs: 86_400,
            tickets: ostena_common::ticket::parse_all(&["INC#{4}".to_owned()]).unwrap(),
            webhook: None,
        },
    );
    Some(Fixture {
        db,
        pool,
        recorder,
        policies,
        vault,
        checkouts,
        people,
    })
}

async fn allow(pool: &PgPool, who: &str, account: &str) -> Uuid {
    inventory::create_rule(
        pool,
        &NewRule {
            subject: RuleSubject::User(who),
            target: RuleTarget::Account {
                resource: "srv",
                account,
            },
            protocols: vec![Protocol::Vnc],
            effect: RuleEffect::Allow {
                functions: Functions::NONE,
                max_session_secs: 3_600,
                max_file_mib: None,
                emergency_secs: None,
            },
            valid_until: Some(now() + 30 * 86_400),
            schedule: None,
            network: None,
            on_request: false,
        },
    )
    .await
    .unwrap()
}

fn code<T: std::fmt::Debug>(result: Result<T, CheckoutError>) -> CheckoutCode {
    match result {
        Err(CheckoutError::Refused(code)) => code,
        other => panic!("refusal expected: {other:?}"),
    }
}

impl Fixture {
    async fn ask(&self, who: &str, account: &str, at: u64) -> Result<Uuid, CheckoutError> {
        self.ask_with(who, account, None, at).await
    }

    async fn ask_with(
        &self,
        who: &str,
        account: &str,
        ticket: Option<&str>,
        at: u64,
    ) -> Result<Uuid, CheckoutError> {
        let request = NewCheckout {
            resource: "srv".into(),
            account: account.into(),
            reason: REASON.into(),
            ticket: ticket.map(str::to_owned),
        };
        self.checkouts
            .create(self.people[who], &request, Origin::Any, at)
            .await
    }

    async fn approve(&self, who: &str, id: Uuid, at: u64) -> Result<bool, CheckoutError> {
        self.checkouts.approve(self.people[who], id, None, at).await
    }

    async fn show(&self, who: &str, id: Uuid, at: u64) -> Result<(Page, Shown), CheckoutError> {
        let page = Page::generate().unwrap();
        let key = page.public.to_bytes();
        let shown = self
            .checkouts
            .show(self.people[who], id, key, Origin::Any, at)
            .await?;
        Ok((page, shown))
    }

    async fn state(&self, who: &str, id: Uuid, at: u64) -> CheckoutState {
        let list = self.checkouts.of_person(self.people[who], at).await;
        let list = list.unwrap();
        list.iter().find(|i| i.id == id.to_string()).unwrap().state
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

    /// Whether the database takes the statement `sql`.
    async fn allows(&self, sql: &str) -> bool {
        sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&self.pool)
            .await
            .is_ok()
    }

    async fn end(self) {
        self.pool.close().await;
        self.db.drop_database().await;
    }

    fn mood(&self, mood: Mood) {
        *self.vault.mood.lock().unwrap() = mood;
    }
}

#[test]
fn a_password_is_approved_by_someone_else_and_shown_once() {
    block_on(async {
        let Some(f) = fixture("checkout_shown", true).await else {
            return;
        };
        let t = now();
        let id = f.ask("alice", "root", t).await.unwrap();
        assert_eq!(
            code(f.ask("alice", "root", t).await),
            CheckoutCode::AlreadyOpen
        );
        assert_eq!(
            code(f.show("alice", id, t).await.map(|_| ())),
            CheckoutCode::NotUsable
        );
        // Not by whoever holds no role, nor twice for one request.
        assert_eq!(
            code(f.approve("alice", id, t).await),
            CheckoutCode::NotApprover
        );
        assert_eq!(
            code(f.approve("bob", id, t).await),
            CheckoutCode::NotApprover
        );
        let waiting = f.checkouts.pending_for(f.people["polly"], t).await.unwrap();
        assert_eq!((waiting.len(), waiting[0].requester.as_str()), (1, "alice"));
        assert!(f.approve("polly", id, t).await.unwrap());
        assert_eq!(
            code(f.approve("percy", id, t).await),
            CheckoutCode::NotPending
        );
        assert_eq!(f.state("alice", id, t).await, CheckoutState::Approved);

        // Nobody else shows it, not even who approved.
        for who in ["bob", "polly"] {
            assert_eq!(
                code(f.show(who, id, t).await.map(|_| ())),
                CheckoutCode::UnknownRequest
            );
        }
        let bad = f
            .checkouts
            .show(f.people["alice"], id, [4; 65], Origin::Any, t)
            .await;
        assert_eq!(code(bad), CheckoutCode::BadKey);

        // A vault that does not answer, or refuses, spends nothing here.
        f.mood(Mood::Silent);
        assert_eq!(
            code(f.show("alice", id, t).await.map(|_| ())),
            CheckoutCode::VaultUnavailable
        );
        f.mood(Mood::Refuses("VLT-E035"));
        let refusal = f.show("alice", id, t).await.map(|_| ());
        assert!(
            matches!(&refusal, Err(CheckoutError::Vault { code, .. }) if code == "VLT-E035"),
            "{refusal:?}"
        );
        f.mood(Mood::Serves);

        let (page, shown) = f.show("alice", id, t).await.unwrap();
        let display = Display {
            request: Id::from_bytes(id.to_bytes()),
            secret: SHEET,
            version: 3,
            rotates_at: t + 900,
        };
        let opened = page.open(&shown.envelope, &display.associated()).unwrap();
        // SECRET-EXPOSURE: the test compares the password the page opened with the one kept.
        #[expect(clippy::disallowed_methods)]
        let read = opened.expose_secret().to_vec();
        assert_eq!(read, PASSWORD.as_bytes());
        // Another page, as the core would be, opens nothing.
        let other = Page::generate().unwrap();
        assert!(other.open(&shown.envelope, &display.associated()).is_err());

        let orders = f.vault.orders.lock().unwrap().clone();
        assert_eq!(orders.len(), 1);
        assert_eq!(orders[0].person.to_bytes(), f.people["alice"].to_bytes());
        assert_eq!(
            orders[0].approvers[0].to_bytes(),
            f.people["polly"].to_bytes()
        );
        assert_eq!(orders[0].account, "root");

        assert_eq!(f.state("alice", id, t).await, CheckoutState::Shown);
        assert_eq!(
            code(f.show("alice", id, t).await.map(|_| ())),
            CheckoutCode::NotUsable
        );

        // Both sides of the vault are in the chain, the password nowhere.
        assert_eq!(f.records("checkout.created").await.len(), 1);
        assert_eq!(f.records("checkout.approved").await.len(), 1);
        assert_eq!(f.records("checkout.ordered").await.len(), 3);
        let done = f.records("checkout.shown").await;
        assert_eq!(done.len(), 1);
        assert_eq!(
            done[0].field(field::VALID_UNTIL),
            Some(&Value::U64(t + 900))
        );
        let codes = f.records("checkout.refused").await.len();
        assert!(codes >= 6, "{codes}");
        for event in ["checkout.shown", "checkout.ordered", "checkout.created"] {
            for record in f.records(event).await {
                let text = format!("{record:?}");
                assert!(!text.contains(PASSWORD) && !text.contains(REASON), "{text}");
            }
        }
        f.end().await;
    });
}

#[test]
fn who_may_ask_is_who_may_use_the_account() {
    block_on(async {
        let Some(f) = fixture("checkout_ask", true).await else {
            return;
        };
        let t = now();
        for (who, account, expected) in [
            ("bob", "root", CheckoutCode::NotAllowed),
            ("alice", "closed", CheckoutCode::NotAllowed),
            ("alice", "denied", CheckoutCode::Forbidden),
            ("alice", "local", CheckoutCode::NotAtVault),
            ("alice", "nobody", CheckoutCode::UnknownAccount),
        ] {
            assert_eq!(code(f.ask(who, account, t).await), expected, "{account}");
        }
        assert_eq!(
            code(f.ask_with("alice", "root", Some("CHG1"), t).await),
            CheckoutCode::BadTicket
        );

        // Only from a network (ADR-0064): neither offered, nor asked for,
        // nor shown from elsewhere.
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
                subject: RuleSubject::User("bob"),
                target: RuleTarget::Account {
                    resource: "srv",
                    account: "root",
                },
                protocols: vec![Protocol::Vnc],
                effect: RuleEffect::Allow {
                    functions: Functions::NONE,
                    max_session_secs: 3_600,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(t + 86_400),
                schedule: None,
                network: Some("siege"),
                on_request: false,
            },
        )
        .await
        .unwrap();
        f.policies.reload(&f.pool, t).await.unwrap();
        let bob = f.people["bob"];
        let there = Origin::Address("10.2.0.7".parse().unwrap());
        let elsewhere = Origin::Address("10.3.0.7".parse().unwrap());
        for (origin, count) in [(there, 1), (elsewhere, 0), (Origin::Unknown, 0)] {
            let offered = f.checkouts.requestable(bob, origin, t).await.unwrap();
            assert_eq!(offered.accounts.len(), count, "{origin:?}");
        }
        let request = NewCheckout {
            resource: "srv".into(),
            account: "root".into(),
            reason: REASON.into(),
            ticket: None,
        };
        assert_eq!(
            code(f.checkouts.create(bob, &request, elsewhere, t).await),
            CheckoutCode::Elsewhere
        );
        let id = f.checkouts.create(bob, &request, there, t).await.unwrap();
        assert!(f.approve("polly", id, t).await.unwrap());
        let key = Page::generate().unwrap().public.to_bytes();
        let shown = f.checkouts.show(bob, id, key, elsewhere, t).await;
        assert_eq!(code(shown.map(|_| ())), CheckoutCode::Elsewhere);
        f.checkouts.show(bob, id, key, there, t).await.unwrap();
        f.vault.orders.lock().unwrap().clear();

        // Offered: what they may use and the vault lets be shown.
        let offered = f
            .checkouts
            .requestable(f.people["alice"], Origin::Any, t)
            .await
            .unwrap();
        let names: Vec<&str> = offered
            .accounts
            .iter()
            .map(|a| a.account.as_str())
            .collect();
        assert!(
            names.contains(&"root") && !names.contains(&"hidden"),
            "{names:?}"
        );
        assert!(!names.contains(&"local") && !names.contains(&"closed"));
        assert_eq!(offered.ticket_formats, ["INC#{4}"]);
        let none = f
            .checkouts
            .requestable(f.people["bob"], elsewhere, t)
            .await
            .unwrap();
        assert!(none.available && none.accounts.is_empty());

        let every = VaultQuery::default();
        // The administrator sees them all, with what the vault says.
        let all = f.checkouts.accounts(&every).await.unwrap();
        assert_eq!((all.accounts.len(), all.total), (5, 5));
        let lost = all.accounts.iter().find(|a| a.account == "lost").unwrap();
        assert_eq!(
            lost.state.as_ref().unwrap().status,
            VaultAccountStatus::Incident
        );
        f.mood(Mood::Silent);
        let blind = f.checkouts.accounts(&every).await.unwrap();
        assert_eq!(blind.unavailable.as_deref(), Some("CKO-E021"));
        assert!(blind.accounts.len() == 5 && blind.accounts.iter().all(|a| a.state.is_none()));
        f.mood(Mood::Serves);

        // The right goes after the approval: nothing is shown.
        let id = f.ask("percy", "root", t).await.unwrap();
        assert_eq!(
            code(f.approve("percy", id, t).await),
            CheckoutCode::SelfDecision
        );
        assert!(f.approve("polly", id, t).await.unwrap());
        f.db.execute(&format!(
            "UPDATE access_rule SET revoked_at = now(), revoked_by = 'essai'
              WHERE user_id = '{}'",
            f.people["percy"]
        ))
        .await;
        assert_eq!(
            code(f.show("percy", id, t).await.map(|_| ())),
            CheckoutCode::NotAllowed
        );
        assert!(f.vault.orders.lock().unwrap().is_empty());
        f.end().await;
    });
}

#[test]
fn requirements_ends_and_the_database_hold() {
    block_on(async {
        let Some(f) = fixture("checkout_ends", true).await else {
            return;
        };
        let t = now();
        // Two people and a ticket, as for the access requests (ADR-0039).
        f.db.execute(
            "INSERT INTO approval_requirement (id, resource_id, approvals, ticket_required,
                                               set_by)
                 SELECT gen_random_uuid(), id, 2, true, 'essai' FROM resource",
        )
        .await;
        assert_eq!(
            code(f.ask("alice", "root", t).await),
            CheckoutCode::TicketRequired
        );
        let id = f
            .ask_with("alice", "root", Some("INC1234"), t)
            .await
            .unwrap();
        assert!(!f.approve("polly", id, t).await.unwrap());
        assert_eq!(
            code(f.approve("polly", id, t).await),
            CheckoutCode::AlreadyApproved
        );
        assert!(
            !f.allows(&format!(
                "UPDATE password_checkout SET state = 'approved' WHERE id = '{id}'"
            ))
            .await
        );
        assert!(
            !f.allows(&format!(
                "INSERT INTO password_checkout_approval VALUES ('{id}', '{a}', '{a}', 1, NULL)",
                a = f.people["alice"]
            ))
            .await
        );
        assert!(f.approve("percy", id, t).await.unwrap());

        // An approver who loses the role no longer counts.
        f.db.execute(&format!(
            "DELETE FROM user_role WHERE user_id = '{}'",
            f.people["percy"]
        ))
        .await;
        assert_eq!(
            code(f.show("alice", id, t).await.map(|_| ())),
            CheckoutCode::ApprovalsMissing
        );
        assert!(
            !f.allows(&format!(
                "UPDATE password_checkout SET ordered_at = 5 WHERE id = '{id}'"
            ))
            .await
        );
        f.checkouts.cancel(f.people["alice"], id, t).await.unwrap();
        f.db.execute("DELETE FROM approval_requirement").await;

        // Known by a person, it would open sessions nobody watches
        // (ADR-0045): neither asked, nor shown once approved.
        let asked = f.ask("alice", "root", t).await.unwrap();
        assert!(f.approve("polly", asked, t).await.unwrap());
        inventory::require_supervision(
            &f.pool,
            inventory::Admin::Database,
            RequirementScope::Everything,
        )
        .await
        .unwrap();
        assert_eq!(
            code(f.show("alice", asked, t).await.map(|_| ())),
            CheckoutCode::Supervised
        );
        f.checkouts
            .cancel(f.people["alice"], asked, t)
            .await
            .unwrap();
        assert_eq!(
            code(f.ask("alice", "root", t).await),
            CheckoutCode::Supervised
        );
        inventory::remove_supervision(
            &f.pool,
            inventory::Admin::Database,
            RequirementScope::Everything,
        )
        .await
        .unwrap();

        // Refused with a reason; what is ended stays so.
        let denied = f.ask("alice", "root", t).await.unwrap();
        let polly = f.people["polly"];
        assert_eq!(
            code(f.checkouts.deny(polly, denied, None, t).await),
            CheckoutCode::ReasonRequired
        );
        f.checkouts
            .deny(polly, denied, Some("le portail suffit pour cela"), t)
            .await
            .unwrap();
        assert_eq!(f.state("alice", denied, t).await, CheckoutState::Denied);
        assert!(
            !f.allows(&format!(
                "UPDATE password_checkout SET state = 'pending' WHERE id = '{denied}'"
            ))
            .await
        );

        // Approved, it serves for an hour.
        let late = f.ask("alice", "root", t).await.unwrap();
        assert!(f.approve("polly", late, t).await.unwrap());
        assert_eq!(
            code(f.show("alice", late, t + USABLE_SECS).await.map(|_| ())),
            CheckoutCode::NotUsable
        );
        // The refusal above gives its lock on the row back in the background,
        // and the sweep leaves a locked row for its next turn.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut ended = f.checkouts.sweep(t + USABLE_SECS).await.unwrap();
        while ended == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
            ended = f.checkouts.sweep(t + USABLE_SECS).await.unwrap();
        }
        assert_eq!(ended, 1);
        assert_eq!(f.state("alice", late, t).await, CheckoutState::Expired);

        // An erased account leaves nothing of its requests; the approver's
        // words go too, and the row of an approver who is erased stays held.
        let kept = f.ask("alice", "lost", t).await.unwrap();
        f.checkouts
            .approve(polly, kept, Some("vu avec l'exploitation"), t)
            .await
            .unwrap();
        inventory::disable_user(&f.pool, "polly").await.unwrap();
        erasure::erase_user(
            &f.pool,
            "polly",
            "départ de la société",
            None,
            30,
            &[],
            now(),
        )
        .await
        .unwrap();
        let words: String = sqlx::query_scalar(
            "SELECT reason FROM password_checkout_approval WHERE reason IS NOT NULL",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!(words.contains("effacé"), "{words}");
        // Then kept no longer than the sessions.
        f.checkouts.sweep(t + 10 * 86_400).await.unwrap();
        f.checkouts.sweep(t + 12 * 86_400).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM password_checkout")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
        f.end().await;
    });
}

#[test]
fn nothing_is_shown_unless_the_core_says_so() {
    block_on(async {
        let Some(f) = fixture("checkout_off", false).await else {
            return;
        };
        let t = now();
        assert_eq!(
            code(f.ask("alice", "root", t).await),
            CheckoutCode::Disabled
        );
        let offered = f
            .checkouts
            .requestable(f.people["alice"], Origin::Any, t)
            .await;
        assert_eq!(offered.unwrap().accounts, []);
        // The accounts are still followed.
        let all = f.checkouts.accounts(&VaultQuery::default()).await.unwrap();
        assert_eq!(all.accounts.len(), 5);
        assert!(f.policies.version().is_some());
        f.end().await;
    });
}

/// The page of the vault (ADR-0059): searched, counted, and a change
/// ordered, recorded in the chain of the core before it leaves.
#[test]
fn the_accounts_of_the_vault_are_followed_and_changed() {
    block_on(async {
        let Some(f) = fixture("checkout_kept", true).await else {
            return;
        };
        let t = now();
        let ask = |query: &str| VaultQuery::parse(Some(query)).unwrap();
        let found = f.checkouts.accounts(&ask("q=SRV%20lost")).await.unwrap();
        assert_eq!((found.accounts.len(), found.total), (1, 1));
        let lost = found.accounts[0].id.clone();
        let page = f.checkouts.accounts(&ask("limit=2&offset=1")).await;
        let page = page.unwrap();
        assert_eq!((page.accounts.len(), page.total), (2, 5));
        assert!(page.truncated);

        let summary = f.checkouts.summary().await.unwrap();
        assert_eq!((summary.total, summary.counted), (5, 5));
        assert_eq!((summary.attention, summary.manual), (1, 1));
        let odd = f.checkouts.accounts(&ask("state=attention")).await.unwrap();
        assert!(odd.total == 1 && odd.accounts[0].id == lost);
        let seen = VaultQuery {
            filter: VaultFilter::Seen,
            ..VaultQuery::default()
        };
        assert_eq!(f.checkouts.accounts(&seen).await.unwrap().total, 0);

        // Who saw the password of an account.
        let id = f.ask("alice", "root", t).await.unwrap();
        assert!(f.approve("polly", id, t).await.unwrap());
        f.show("alice", id, t).await.unwrap();
        let root = f.checkouts.accounts(&ask("q=root")).await.unwrap().accounts[0]
            .id
            .clone();
        let detail = f
            .checkouts
            .account(Uuid::parse(&root).unwrap())
            .await
            .unwrap();
        assert_eq!(detail.account.account, "root");
        assert_eq!(detail.seen.len(), 1);
        assert_eq!(detail.seen[0].approvers.len(), 1);
        assert!(detail.seen[0].rotates_at.is_some());
        let nobody = "00000000-0000-4000-8000-0000000000ff";
        assert!(
            f.checkouts
                .account(Uuid::parse(nobody).unwrap())
                .await
                .is_err()
        );

        // What the vault answers comes back for each, in order.
        let order = ChangeOrder {
            accounts: vec![lost, nobody.to_owned(), root],
        };
        let report = f.checkouts.change(f.people["percy"], &order).await.unwrap();
        let outcomes: Vec<Outcome> = report.results.iter().map(|r| r.outcome).collect();
        assert_eq!(
            outcomes,
            [Outcome::Blocked, Outcome::Absent, Outcome::Ordered]
        );
        assert_eq!(*f.vault.changes.lock().unwrap(), [2]);
        assert_eq!(f.records("vault.rotation_ordered").await.len(), 2);
        f.mood(Mood::Silent);
        assert_eq!(
            code(f.checkouts.change(f.people["percy"], &order).await),
            CheckoutCode::VaultUnavailable
        );
        f.end().await;
    });
}

/// The attacks of several hands at once (test grid of M4, D2): nobody
/// decides their own request, one person counts once, and one approval shows
/// the password once.
#[test]
fn simultaneous_decisions_and_displays_count_once() {
    block_on(async {
        let Some(f) = fixture("checkout_race", true).await else {
            return;
        };
        let t = now();
        let own = f.ask("percy", "root", t).await.unwrap();
        assert_eq!(
            code(f.approve("percy", own, t).await),
            CheckoutCode::SelfDecision
        );
        let two = Requirement {
            approvals: 2,
            ticket: false,
        };
        inventory::set_requirement(
            &f.pool,
            inventory::Admin::Database,
            RequirementScope::Resource("srv"),
            two,
        )
        .await
        .unwrap();
        let id = f.ask("alice", "root", t).await.unwrap();
        let (given, again) = tokio::join!(f.approve("polly", id, t), f.approve("polly", id, t));
        let (given, again) = if given.is_ok() {
            (given, again)
        } else {
            (again, given)
        };
        assert!(!given.unwrap(), "one of the two");
        assert_eq!(code(again), CheckoutCode::AlreadyApproved);
        assert_eq!(
            code(f.show("alice", id, t).await.map(|_| ())),
            CheckoutCode::NotUsable
        );
        assert!(f.approve("percy", id, t).await.unwrap());

        let (first, second, stranger) = tokio::join!(
            f.show("alice", id, t),
            f.show("alice", id, t),
            f.show("bob", id, t)
        );
        assert_eq!(code(stranger.map(|_| ())), CheckoutCode::UnknownRequest);
        assert_ne!(first.is_ok(), second.is_ok(), "one of the two");
        assert_eq!(f.records("checkout.shown").await.len(), 1);
        f.end().await;
    });
}
