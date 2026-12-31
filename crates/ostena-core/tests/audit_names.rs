//! The names behind the audit chain on a real PostgreSQL server (ADR-0036;
//! see `common/mod.rs` for the environment): no record names a person, an
//! export is read with its directory of names, and an erased account is named
//! by nothing any more, without a record changed.

#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{TestDb, block_on};
use ostena_audit::export::{ExportReader, Frame};
use ostena_audit::names::{Directory, resolved};
use ostena_audit::{
    ActorKind, Event, EventKind, Options, Outcome, Record, TrustedKeys, Value, field, unix_now_ms,
    verify_export,
};
use ostena_core::audit::{self, Cadence, HeadSigner, ManualClock, Recorder};
use ostena_core::epochs::{self, RetireRules};
use ostena_core::{audit_names, erasure, inventory, schema};
use ostena_crypto::p256::SigningKey;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

/// What names Alice in the records below.
const LOGIN: &str = "alice.durand";
const DISPLAY: &str = "Alice Durand";
const DN: &str = "CN=Alice Durand,OU=Admins,DC=corp";
const PRINCIPAL: &str = "alice@CORP.TEST";
const REASON: &str = "remplacer la carte de Mme Durand";
const ADDRESS: &str = "198.51.100.77";
const HERS: [&str; 6] = [LOGIN, DISPLAY, DN, PRINCIPAL, REASON, ADDRESS];
/// And Bob, who stays.
const BOB: &str = "bob.martin";

struct Fixture {
    db: TestDb,
    pool: PgPool,
    owner: PgPool,
    signer: HeadSigner,
    keys: TrustedKeys,
    clock: Arc<ManualClock>,
}

impl Fixture {
    async fn new(test: &str) -> Option<Self> {
        let db = TestDb::create(test).await?;
        db.migrate().await;
        let (pool, owner) = (db.pool().await, db.owner_pool().await);
        audit::ensure_genesis(&pool).await.unwrap();
        let key = Arc::new(SigningKey::generate().unwrap().0);
        let mut keys = TrustedKeys::new();
        keys.insert(key.verifying_key()).unwrap();
        let clock = Arc::new(ManualClock::new(unix_now_ms()));
        let signer = HeadSigner::new(
            pool.clone(),
            key,
            Cadence {
                head_interval: Duration::from_secs(10),
                heartbeat_secs: 3600,
                max_records: 1000,
            },
            clock.clone(),
            Arc::new(Recorder::new()),
        );
        signer.sign_now().await.unwrap();
        Some(Self {
            db,
            pool,
            owner,
            signer,
            keys,
            clock,
        })
    }

    async fn user(&self, name: &str, display: &str) -> Uuid {
        inventory::add_user(&self.pool, name, display)
            .await
            .unwrap()
    }

    async fn append(&self, event: Event) {
        let mut tx = self.pool.begin().await.unwrap();
        audit::append(&mut tx, event).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn signed(&self) {
        self.clock.advance(Duration::from_secs(2));
        self.signer.sign_now().await.unwrap();
    }

    async fn export(&self) -> Vec<u8> {
        self.signed().await;
        let (export, _) = audit::export(&self.pool, Vec::new(), None).await.unwrap();
        let report = verify_export(&export[..], self.keys.clone(), Options::default()).unwrap();
        assert_eq!(report.errors, 0, "{:?}", report.findings);
        export
    }

    /// The directory of names given with `export`.
    async fn names(&self, export: &[u8]) -> Vec<u8> {
        let records = read(export);
        let mut out = Vec::new();
        audit_names::write_directory(
            &self.pool,
            &mut out,
            records[0].chain_id,
            records[0].seq,
            records.last().unwrap().seq,
        )
        .await
        .unwrap();
        out
    }

    async fn erase(&self, name: &str) -> Uuid {
        inventory::disable_user(&self.pool, name).await.unwrap();
        let now = unix_now_ms() / 1000;
        erasure::erase_user(
            &self.pool,
            name,
            "demande de la personne",
            None,
            365,
            &[],
            now,
        )
        .await
        .unwrap()
    }

    async fn number(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }

    async fn end(self) {
        self.pool.close().await;
        self.owner.close().await;
        self.db.drop_database().await;
    }
}

fn read(export: &[u8]) -> Vec<Record> {
    ExportReader::new(export)
        .unwrap()
        .filter_map(|frame| match frame.unwrap() {
            Frame::Record(body) => Some(Record::decode(&body).unwrap()),
            _ => None,
        })
        .collect()
}

/// Whether `bytes` holds `text`.
fn holds(bytes: &[u8], text: &str) -> bool {
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

/// What an auditor offline reads of `field` in the records of `event`.
fn told(export: &[u8], names: &[u8], event: &str, field: &str) -> Vec<Option<String>> {
    let names = Directory::read(names).unwrap();
    read(export)
        .iter()
        .filter(|r| r.event == event)
        .map(
            |r| match resolved(r, &|reference| names.text(reference)).field(field) {
                Some(Value::Text(text)) => Some(text.clone()),
                _ => None,
            },
        )
        .collect()
}

/// The events of a day of `user`: every kind of text that names them.
fn day(user: Uuid) -> Vec<Event> {
    let own = |kind| Event::new(kind, Outcome::Success, ActorKind::User, user.to_string());
    vec![
        own(EventKind::LoginSucceeded)
            .uuid(field::USER_ID, user.to_bytes())
            .text(field::NAME, LOGIN)
            .text(field::PRINCIPAL, PRINCIPAL)
            .text(field::CLIENT_ADDR, format!("{ADDRESS}:50123")),
        Event::new(
            EventKind::IdentityUserProvisioned,
            Outcome::Success,
            ActorKind::Core,
            "core",
        )
        .uuid(field::USER_ID, user.to_bytes())
        .text(field::NAME, LOGIN)
        .text(field::DISPLAY_NAME, DISPLAY)
        .text(field::DIRECTORY_DN, DN),
        own(EventKind::RecordingViewed).text(field::REASON, REASON),
        Event::new(
            EventKind::LoginRefused,
            Outcome::Refused,
            ActorKind::Peer,
            ADDRESS,
        )
        .uuid(field::USER_ID, user.to_bytes())
        .text(field::NAME, LOGIN),
    ]
}

#[test]
fn an_erased_person_is_named_by_nothing_any_more() {
    block_on(async {
        let Some(f) = Fixture::new("an_erased_person_is_named_by_nothing_any_more").await else {
            return;
        };
        let alice = f.user(LOGIN, DISPLAY).await;
        f.user(BOB, "Bob Martin").await;
        for event in day(alice) {
            f.append(event).await;
        }

        // The export names nobody; its directory tells the auditor.
        let before = f.export().await;
        let names = f.names(&before).await;
        for text in HERS.iter().chain(&[BOB]) {
            assert!(!holds(&before, text), "{text} in the chain");
            assert!(holds(&names, text), "{text} not in the directory");
        }
        let logins = told(&before, &names, "login.succeeded", field::CLIENT_ADDR);
        assert_eq!(logins, [Some(format!("{ADDRESS}:50123"))]);
        let viewed = told(&before, &names, "recording.viewed", field::REASON);
        assert_eq!(viewed, [Some(REASON.into())]);

        // Erased: the records are those of before, and nothing opens them.
        assert_eq!(f.erase(LOGIN).await, alice);
        let after = f.export().await;
        let kept = read(&before);
        assert_eq!(read(&after)[..kept.len()], kept, "records rewritten");
        let names = f.names(&after).await;
        for text in HERS {
            assert!(!holds(&after, text), "{text} in the chain");
            assert!(!holds(&names, text), "{text} in the directory");
        }
        assert!(holds(&names, BOB));
        let logins = told(&after, &names, "login.succeeded", field::CLIENT_ADDR);
        assert_eq!(logins, [None]);

        // An event of hers still queued does not bring her name back.
        for event in day(alice) {
            f.append(event).await;
        }
        assert!(!holds(&f.names(&f.export().await).await, LOGIN));

        // Someone who comes later with the same name is someone else.
        let other = f.user(LOGIN, DISPLAY).await;
        assert_ne!(other, alice);
        let export = f.export().await;
        let created: Vec<_> = read(&export)
            .into_iter()
            .filter(|r| r.event == "user.created")
            .map(|r| r.field(field::NAME).cloned().unwrap())
            .collect();
        assert_eq!(created.len(), 3);
        assert_ne!(created[0], created[2]);
        let names = f.names(&export).await;
        let told = told(&export, &names, "user.created", field::NAME);
        assert_eq!(told, [None, Some(BOB.into()), Some(LOGIN.into())]);
        f.end().await;
    });
}

#[test]
fn the_service_forgets_nobody_who_stays() {
    block_on(async {
        let Some(f) = Fixture::new("the_service_forgets_nobody_who_stays").await else {
            return;
        };
        f.user(BOB, "Bob Martin").await;
        let e = sqlx::query("DELETE FROM audit_name")
            .execute(&f.pool)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("audit_name"), "{e}");
        // Nor can it say something else of him.
        let e = sqlx::query("UPDATE audit_name SET text = 'mallory'")
            .execute(&f.pool)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("permission denied"), "{e}");
        // What the administrator of the database changes proves nothing, and
        // is told to nobody.
        sqlx::query("UPDATE audit_name SET text = 'mallory' WHERE text = $1")
            .bind(BOB)
            .execute(&f.owner)
            .await
            .unwrap();
        let export = f.export().await;
        let names = f.names(&export).await;
        assert!(!holds(&names, "mallory"));
        assert_eq!(
            told(&export, &names, "user.created", field::NAME),
            [None::<String>]
        );
        f.end().await;
    });
}

#[test]
fn a_retired_epoch_takes_its_names_away() {
    block_on(async {
        let Some(f) = Fixture::new("a_retired_epoch_takes_its_names_away").await else {
            return;
        };
        // A stranger at the door: no account to erase, the epoch is the end.
        let stranger = |addr: &str| {
            Event::new(
                EventKind::LoginRefused,
                Outcome::Refused,
                ActorKind::Peer,
                addr,
            )
        };
        f.append(stranger("203.0.113.8")).await;
        f.append(stranger("203.0.113.9")).await;
        f.signed().await;
        f.signer.close_epoch().await.unwrap();
        f.append(stranger("203.0.113.9")).await;
        f.signed().await;
        let (closed, _) = epochs::export(&f.pool, Vec::new(), 1).await.unwrap();
        let rules = RetireRules {
            audit_days: 30,
            timestamping: false,
            now_ms: unix_now_ms() + 31 * 86_400_000,
        };
        epochs::retire(&f.owner, 1, &closed[..], rules)
            .await
            .unwrap();
        let names = f.names(&f.export().await).await;
        assert!(
            !holds(&names, "203.0.113.8"),
            "used by the retired epoch only"
        );
        assert!(holds(&names, "203.0.113.9"), "used since");
        f.end().await;
    });
}

/// The way back, and forth again: the chain stays valid, the names are not
/// lost, and who was erased meanwhile stays forgotten.
#[test]
fn the_schema_goes_back_and_forth() {
    block_on(async {
        let Some(f) = Fixture::new("the_schema_goes_back_and_forth").await else {
            return;
        };
        let alice = f.user(LOGIN, DISPLAY).await;
        f.user(BOB, "Bob Martin").await;
        assert_eq!(
            schema::revert(&f.owner, 44).await.unwrap(),
            [
                70, 69, 68, 67, 66, 65, 64, 63, 62, 61, 60, 59, 58, 57, 56, 55, 54, 53, 52, 51, 50,
                49, 48, 47, 46, 45
            ]
        );
        // As a former version disables, then erases.
        sqlx::query(
            "UPDATE app_user SET state = 'disabled', disabled_at = now()
             WHERE id = $1::text::uuid",
        )
        .bind(alice.to_string())
        .execute(&f.owner)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE app_user
             SET name = id::text, display_name = 'compte effacé', source = 'local',
                 created_at = to_timestamp(1800000000), disabled_at = to_timestamp(1800000000),
                 erased_at = 1800000000
             WHERE id = $1::text::uuid",
        )
        .bind(alice.to_string())
        .execute(&f.owner)
        .await
        .unwrap();
        f.db.migrate().await;
        let names = f.names(&f.export().await).await;
        assert!(holds(&names, BOB));
        assert!(!holds(&names, LOGIN));
        assert_eq!(
            f.number("SELECT count(*) FROM pg_namespace WHERE nspname = 'ostena_reverted'")
                .await,
            0
        );
        f.end().await;
    });
}
