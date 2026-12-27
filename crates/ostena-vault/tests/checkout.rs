//! A password shown to a person (ADR-0038, section 13), on a real socket:
//! what the core orders, what the vault refuses, and the change that
//! follows.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic, reason = "test helpers")]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::targets::{Fake, Fate, linux};
use common::{ROOT, TestDb, block_on, refused, scope, secret, ssh_scope, unseal, with_options};
use ostena_common::config::VaultLimitsConfig;
use ostena_crypto::browser_envelope::testing::Page;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::tls::Identity;
use ostena_grant::{Checkout as Order, Issuer, ResourceId, SubjectId};
use ostena_platform::private_file::Reader;
use ostena_vault::Id;
use ostena_vault::checkout::CheckoutAction;
use ostena_vault::net::{Limits, Network};
use ostena_vault::peers::Invited;
use ostena_vault::rotation::Order as RotationOrder;
use ostena_vault::sheet::{Checkout, Stage};
use ostena_vault::vault::{Options, RotationOptions, Vault};
use ostena_vault_proto::checkout::{
    AccountRef, AccountStatus, ChangeOutcome, CheckoutOrder, Display,
};
use ostena_vault_proto::client::{Endpoint, Session, pair};
use ostena_vault_proto::message::{
    Answer, Blob, Bytes, Claim, GrantKey, GrantKeys, PeerRequest, PublicKey, encode,
};
use ostena_vault_proto::store::IdentityStore;
use ostena_vault_proto::token::PairingToken;
use tokio::task::JoinHandle;

/// A resource of [`scope`].
const RESOURCE: Id = Id::from_bytes([1; 16]);
const PERSON: Id = Id::from_bytes([0x20; 16]);
const APPROVER: Id = Id::from_bytes([0x21; 16]);
const VALUE: &str = "canary-S3cret!";

struct Site {
    db: TestDb,
    vault: Arc<Vault>,
    shares: Vec<String>,
    endpoint: Endpoint,
    dir: PathBuf,
    task: JoinHandle<()>,
    issuer: Issuer,
    core_id: Id,
    core: Identity,
    id: Id,
    target: Fake,
}

fn action(id: Id, minutes: u16) -> CheckoutAction {
    let checkout = Checkout { minutes };
    CheckoutAction::Allow { id, checkout }
}

impl Site {
    /// A vault that listens, a confirmed core, and the password of `svc`,
    /// which a person may see.
    async fn start(test: &str, limits: VaultLimitsConfig) -> Option<Self> {
        let db = TestDb::create(test).await?;
        let options = Options {
            limits,
            rotation: Some(RotationOptions {
                keep: Duration::from_hours(24),
                retry: Duration::from_millis(30),
            }),
            ..Options::default()
        };
        let vault = Arc::new(with_options(&db, options).await);
        let shares = common::init(&vault).await;
        unseal(&vault, &shares).await;
        let dir = std::env::temp_dir().join(format!("ostena-vc-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let address = "127.0.0.1:0".parse().unwrap();
        let network = Network::bind(address, &dir, Arc::clone(&vault), Limits::default())
            .await
            .unwrap();
        let authority = vault.status().await.unwrap().authority.unwrap();
        let endpoint = Endpoint {
            address: network.local_addr().unwrap().to_string(),
            authority: ostena_common::config::pair::parse_fingerprint(&authority).unwrap(),
            timeout: Duration::from_secs(5),
        };
        let task = tokio::spawn(network.run());
        for _ in 0..500 {
            if dir.join("server.pem").exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;

        let issuer = Issuer::new(SigningKey::generate().unwrap().0);
        let made = vault
            .peer_invite(ROOT, Invited::Core {}, "x".into())
            .await
            .unwrap();
        let token = PairingToken::parse(&made.token).unwrap();
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let grant_keys = GrantKeys {
            version: 1,
            keys: vec![GrantKey {
                public_key: PublicKey(issuer.verifying_key()),
                retire_at: None,
            }],
            hybrid_keys: vec![],
        };
        let claim = Claim::Core { grant_keys };
        let (core_id, certified) = pair(&endpoint, &token, claim, &key).await.unwrap();
        let store = IdentityStore::new(dir.join("identity.pem"), Reader::CurrentProcess);
        store.save(&certified.certificate, &pkcs8, None).unwrap();
        let core = store.load().unwrap().identity;

        let id = vault
            .create(ROOT, scope("svc"), &secret(VALUE))
            .await
            .unwrap();
        vault.rotation_set(ROOT, id, linux()).await.unwrap();
        vault.checkout_set(ROOT, action(id, 15)).await.unwrap();
        Some(Self {
            db,
            vault,
            shares,
            endpoint,
            dir,
            task,
            issuer,
            core_id,
            core,
            id,
            target: Fake::new(VALUE),
        })
    }

    async fn confirm(&self) {
        let keys = GrantKeys {
            version: 1,
            keys: vec![GrantKey {
                public_key: PublicKey(self.issuer.verifying_key()),
                retire_at: None,
            }],
            hybrid_keys: vec![],
        };
        self.vault
            .peer_confirm(ROOT, self.core_id, keys.fingerprint())
            .await
            .unwrap();
    }

    async fn end(self) {
        self.task.abort();
        self.vault.stop().await;
        drop(self.vault);
        std::fs::remove_dir_all(&self.dir).unwrap();
        self.db.drop_database().await;
    }

    fn signed_by(&self, issuer: &Issuer, n: u8, page: &Page, account: &str) -> CheckoutOrder {
        let _ = self;
        // Later than the unsealing, within the difference admitted.
        let issued_at = ostena_grant::unix_now() + 5;
        let signed = issuer
            .sign_checkout(Order {
                request: [n; 16],
                person: SubjectId::from_bytes(PERSON.to_bytes()),
                approvers: vec![SubjectId::from_bytes(APPROVER.to_bytes())],
                resource: ResourceId::from_bytes(RESOURCE.to_bytes()),
                account: account.into(),
                page_key: page.public.to_bytes(),
                issued_at,
                expires_at: issued_at + 60,
            })
            .unwrap();
        CheckoutOrder {
            request: Id::from_bytes(signed.order.request),
            person: PERSON,
            approvers: vec![APPROVER],
            resource: RESOURCE,
            account: account.into(),
            page_key: Bytes(signed.order.page_key),
            issued_at,
            expires_at: signed.order.expires_at,
            kid: Bytes(signed.kid.to_bytes()),
            signature: Blob(signed.signature),
        }
    }

    fn order(&self, n: u8, page: &Page) -> CheckoutOrder {
        self.signed_by(&self.issuer, n, page, "svc")
    }

    async fn ask(&self, order: &CheckoutOrder) -> Answer {
        let mut session = Session::open(&self.endpoint, &self.core).await.unwrap();
        let order = order.clone();
        let answer = session.ask(&PeerRequest::Checkout { order }).await.unwrap();
        // Refused or not, the connection of the core goes on.
        session.status().await.unwrap();
        answer
    }

    async fn sql(&self, text: &'static str) {
        let pool = self.db.owner_pool().await;
        sqlx::query(text).execute(&pool).await.unwrap();
        pool.close().await;
    }

    /// The time given to the person is over.
    async fn time_is_over(&self) {
        self.sql("UPDATE rotation SET rotates_at = now() - interval '1 second'")
            .await;
    }

    async fn journal(&self, event: &str) -> Vec<String> {
        let pool = self.db.owner_pool().await;
        let bodies: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT body FROM audit_record WHERE event = $1 ORDER BY seq")
                .bind(event)
                .fetch_all(&pool)
                .await
                .unwrap();
        pool.close().await;
        bodies
            .iter()
            .map(|b| format!("{:?}", ostena_audit::Record::decode(b).unwrap()))
            .collect()
    }

    /// The core orders to change the password of `account`.
    async fn change(&self, account: &str) -> ChangeOutcome {
        let mut session = Session::open(&self.endpoint, &self.core).await.unwrap();
        let accounts = vec![AccountRef {
            resource: RESOURCE,
            account: account.into(),
        }];
        match session.ask(&PeerRequest::Change { accounts }).await {
            Ok(Answer::Changes { outcomes }) if outcomes.len() == 1 => outcomes[0],
            other => panic!("{other:?}"),
        }
    }

    async fn state(&self) -> ostena_vault_proto::checkout::AccountState {
        let mut session = Session::open(&self.endpoint, &self.core).await.unwrap();
        let accounts = vec![AccountRef {
            resource: RESOURCE,
            account: "svc".into(),
        }];
        match session.ask(&PeerRequest::Accounts { accounts }).await {
            Ok(Answer::Accounts { mut states }) if states.len() == 1 => states.remove(0),
            other => panic!("{other:?}"),
        }
    }
}

#[track_caller]
fn refusal(answer: Answer, code: &str) {
    match answer {
        Answer::Refused { code: got, .. } => assert_eq!(got, code),
        other => panic!("{other:?} instead of {code}"),
    }
}

/// What the page shows of an answer.
fn seen(page: &Page, order: &CheckoutOrder, answer: Answer) -> (String, u64) {
    let Answer::Shown {
        secret,
        version,
        rotates_at,
        envelope,
    } = answer
    else {
        panic!("{answer:?}");
    };
    let display = Display {
        request: order.request,
        secret,
        version,
        rotates_at,
    };
    let value = page.open(&envelope.0, &display.associated()).unwrap();
    // SECRET-EXPOSURE: throwaway test value.
    #[expect(clippy::disallowed_methods)]
    let text = String::from_utf8(value.expose_secret().to_vec()).unwrap();
    (text, rotates_at)
}

#[test]
fn a_password_is_shown_once_then_changed_under_the_sessions_too() {
    block_on(async {
        let Some(site) = Site::start("checkout_ok", VaultLimitsConfig::default()).await else {
            return;
        };
        site.confirm().await;
        let page = Page::generate().unwrap();
        let order = site.order(1, &page);
        let answer = site.ask(&order).await;
        // What the core carries.
        let wire = String::from_utf8(encode(&answer).unwrap()).unwrap();
        assert!(!wire.contains(VALUE), "{wire}");
        let (value, rotates_at) = seen(&page, &order, answer);
        assert_eq!(value, VALUE);
        let now = ostena_grant::unix_now();
        assert!((now + 14 * 60..=now + 15 * 60).contains(&rotates_at));

        // The same order, then another one: nobody else sees it.
        refusal(site.ask(&order).await, "VLT-E007");
        refusal(site.ask(&site.order(2, &page)).await, "VLT-E010");
        assert_eq!(site.state().await.rotates_at, Some(rotates_at));

        // Not before the time given, even if a rotation is due.
        site.vault
            .rotation_order(ROOT, site.id, RotationOrder::Rotate)
            .await
            .unwrap();
        site.vault.rotate_due(&site.target).await.unwrap();
        assert_eq!(site.target.state().sent.len(), 0);

        // Then, whatever uses it.
        site.sql(
            "INSERT INTO secret_use (jti, secret, ends_at)
             SELECT gen_random_uuid(), id, now() + interval '1 hour' FROM secret",
        )
        .await;
        site.time_is_over().await;
        site.vault.rotate_due(&site.target).await.unwrap();
        assert_ne!(site.target.state().password, VALUE);
        let state = site.state().await;
        assert_eq!(
            (state.status, state.rotates_at),
            (AccountStatus::Ready, None)
        );

        // Changed: it can be shown again.
        let third = site.order(3, &page);
        let (value, _) = seen(&page, &third, site.ask(&third).await);
        assert_eq!(value, site.target.state().password);

        let shown = site.journal("secret.shown").await;
        assert_eq!(shown.len(), 2);
        assert_eq!(site.journal("secret.show_refused").await.len(), 2);
        for record in shown {
            assert!(!record.contains(VALUE) && !record.contains(&value));
            assert!(record.contains(&APPROVER.to_string()), "{record}");
        }
        let prepared = site.journal("secret.rotation_prepared").await;
        assert!(prepared[0].contains("checkout"), "{prepared:?}");
        site.end().await;
    });
}

#[test]
fn a_password_seen_is_changed_even_if_the_first_attempts_fail() {
    block_on(async {
        let Some(site) = Site::start("checkout_retry", VaultLimitsConfig::default()).await else {
            return;
        };
        site.confirm().await;
        let page = Page::generate().unwrap();
        let order = site.order(1, &page);
        seen(&page, &order, site.ask(&order).await);
        site.time_is_over().await;
        site.target.fates(&[Fate::Unreachable, Fate::Refused]);
        site.vault.rotate_due(&site.target).await.unwrap();
        assert_eq!(site.target.state().password, VALUE);
        // Still seen: to nobody else meanwhile.
        refusal(site.ask(&site.order(2, &page)).await, "VLT-E010");
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            site.vault.rotate_due(&site.target).await.unwrap();
        }
        assert_ne!(site.target.state().password, VALUE);
        assert_eq!(site.state().await.rotates_at, None);
        site.end().await;
    });
}

#[test]
fn what_the_vault_refuses_by_itself() {
    block_on(async {
        let limits = VaultLimitsConfig {
            shown_per_hour: 1,
            ..VaultLimitsConfig::default()
        };
        let Some(site) = Site::start("checkout_no", limits).await else {
            return;
        };
        let page = Page::generate().unwrap();
        // A core that nobody confirmed.
        refusal(site.ask(&site.order(1, &page)).await, "VLT-E021");
        site.confirm().await;

        // Not signed by the core, or changed since: another page above all.
        let stranger = Issuer::new(SigningKey::generate().unwrap().0);
        refusal(
            site.ask(&site.signed_by(&stranger, 1, &page, "svc")).await,
            "GRT-E005",
        );
        let mut other = site.order(1, &page);
        other.page_key = Bytes(Page::generate().unwrap().public.to_bytes());
        refusal(site.ask(&other).await, "GRT-E006");
        let mut alone = site.order(1, &page);
        alone.approvers = vec![PERSON];
        refusal(site.ask(&alone).await, "GRT-E006");

        // An account without sheet, then with one that nobody may see.
        let order = |account| site.signed_by(&site.issuer, 1, &page, account);
        refusal(site.ask(&order("other")).await, "VLT-E005");
        site.vault
            .create(ROOT, scope("other"), &secret(VALUE))
            .await
            .unwrap();
        refusal(site.ask(&order("other")).await, "VLT-E035");
        let ssh = site
            .vault
            .create(ROOT, ssh_scope("ssh"), &secret(""))
            .await
            .unwrap();
        refusal(site.ask(&order("ssh")).await, "VLT-E005");
        refused(
            site.vault.checkout_set(ROOT, action(ssh, 15)).await,
            "VLT-E021",
        );

        // Neither the rotation goes while it can be shown, nor the other
        // way round.
        refused(site.vault.rotation_unset(ROOT, site.id).await, "VLT-E021");

        // Nothing above was spent: the same request goes through.
        assert_eq!(site.journal("secret.shown").await.len(), 0);
        let good = site.order(1, &page);
        seen(&page, &good, site.ask(&good).await);
        // One an hour here.
        refusal(site.ask(&site.order(2, &page)).await, "VLT-E006");

        // Forbidden again: what was seen still changes.
        let forbid = CheckoutAction::Forbid { id: site.id };
        site.vault.checkout_set(ROOT, forbid).await.unwrap();
        refusal(site.ask(&site.order(3, &page)).await, "VLT-E035");
        refused(site.vault.rotation_unset(ROOT, site.id).await, "VLT-E021");
        site.time_is_over().await;
        site.vault.rotate_due(&site.target).await.unwrap();
        assert_ne!(site.target.state().password, VALUE);
        site.vault.rotation_unset(ROOT, site.id).await.unwrap();

        // Sealed, then an order older than the unsealing.
        let old = site.order(4, &page);
        assert!(site.vault.seal(ROOT).await);
        tokio::time::sleep(Duration::from_secs(1)).await;
        unseal(&site.vault, &site.shares).await;
        site.vault
            .rotation_set(ROOT, site.id, linux())
            .await
            .unwrap();
        site.vault
            .checkout_set(ROOT, action(site.id, 5))
            .await
            .unwrap();
        site.sql("DELETE FROM shown_secret").await;
        refusal(site.ask(&old).await, "VLT-E007");
        site.end().await;
    });
}

#[test]
fn the_core_learns_where_its_accounts_stand() {
    block_on(async {
        let Some(site) = Site::start("checkout_state", VaultLimitsConfig::default()).await else {
            return;
        };
        site.confirm().await;
        let state = site.state().await;
        assert_eq!(state.status, AccountStatus::Ready);
        assert_eq!(state.shown_for_mins, Some(15));
        assert!(state.rotation && state.changed_at.is_some() && !state.certificate);

        // The target refuses every password.
        site.target.state().password = "someone changed it".into();
        site.vault
            .rotation_order(ROOT, site.id, RotationOrder::Check)
            .await
            .unwrap();
        site.vault.rotate_due(&site.target).await.unwrap();
        let sheet = site.vault.show(site.id).await.unwrap().sheet;
        assert_eq!(sheet.change.map(|c| c.stage), Some(Stage::Incident));
        assert_eq!(site.state().await.status, AccountStatus::Incident);
        let page = Page::generate().unwrap();
        refusal(site.ask(&site.order(1, &page)).await, "VLT-E010");

        site.sql("UPDATE secret SET tag = decode(repeat('00', 32), 'hex')")
            .await;
        assert_eq!(site.state().await.status, AccountStatus::Altered);
        site.task.abort();
        site.vault.stop().await;
        std::fs::remove_dir_all(&site.dir).unwrap();
        site.db.drop_database().await;
    });
}

/// Two people approved for one account at the same instant, and each order
/// sent twice: one display.
#[test]
fn simultaneous_orders_show_a_password_once() {
    block_on(async {
        let Some(site) = Site::start("checkout_race", VaultLimitsConfig::default()).await else {
            return;
        };
        site.confirm().await;
        let page = Page::generate().unwrap();
        let (one, two) = (site.order(1, &page), site.order(2, &page));
        let answers = tokio::join!(
            site.ask(&one),
            site.ask(&two),
            site.ask(&one),
            site.ask(&two)
        );
        let mut shown = 0;
        for answer in [answers.0, answers.1, answers.2, answers.3] {
            match answer {
                Answer::Shown { .. } => shown += 1,
                Answer::Refused { code, .. } => {
                    assert!(["VLT-E007", "VLT-E010"].contains(&&*code), "{code}");
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(shown, 1);
        assert_eq!(site.journal("secret.shown").await.len(), 1);
        site.end().await;
    });
}

#[test]
fn a_core_orders_a_change_and_no_more() {
    block_on(async {
        let Some(site) = Site::start("checkout_change", VaultLimitsConfig::default()).await else {
            return;
        };
        // Not before the administrator of the vault confirmed this core.
        let mut session = Session::open(&site.endpoint, &site.core).await.unwrap();
        let accounts = vec![AccountRef {
            resource: RESOURCE,
            account: "svc".into(),
        }];
        assert!(!matches!(
            session.ask(&PeerRequest::Change { accounts }).await,
            Ok(Answer::Changes { .. })
        ));
        site.confirm().await;
        assert_eq!(site.change("nobody").await, ChangeOutcome::Absent);

        // Just changed: nothing to do. Older: changed, and once.
        assert_eq!(site.change("svc").await, ChangeOutcome::Underway);
        let before = site.target.state().password.clone();
        site.sql("UPDATE rotation SET changed_at = now() - interval '1 day'")
            .await;
        assert_eq!(site.change("svc").await, ChangeOutcome::Ordered);
        assert_eq!(site.change("svc").await, ChangeOutcome::Underway);
        site.vault.rotate_due(&site.target).await.unwrap();
        assert_ne!(site.target.state().password, before);
        let orders = site.journal("vault.rotation_ordered").await;
        assert_eq!(orders.len(), 1);
        assert!(orders[0].contains("core:"), "{orders:?}");
        // A core that insists makes no attempt more.
        site.sql("UPDATE rotation SET changed_at = now() - interval '1 day'")
            .await;
        assert_eq!(site.change("svc").await, ChangeOutcome::Underway);

        // An incident is for the administrator of the vault.
        site.target.state().password = "someone changed it".into();
        site.vault
            .rotation_order(ROOT, site.id, RotationOrder::Check)
            .await
            .unwrap();
        site.vault.rotate_due(&site.target).await.unwrap();
        assert_eq!(site.change("svc").await, ChangeOutcome::Blocked);
        site.end().await;
    });
}
