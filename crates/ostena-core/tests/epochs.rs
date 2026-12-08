//! Epochs of the audit chain on a real PostgreSQL server (ADR-0034; see
//! `common/mod.rs` for the environment): close, export, retirement by the
//! owner of the schema, and verification of what remains.

#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{TestDb, block_on};
use ostena_audit::epoch::link;
use ostena_audit::{
    ActorKind, Event, EventKind, Options, Outcome, Report, TrustedKeys, field, verify_export,
};
use ostena_core::audit::{self, Cadence, HeadSigner, ManualClock, Recorder};
use ostena_core::epochs::{self, RetireRules};
use ostena_crypto::p256::SigningKey;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

const DAY_MS: u64 = 86_400_000;

struct Fixture {
    db: TestDb,
    pool: PgPool,
    owner: PgPool,
    signer: HeadSigner,
    key: Arc<SigningKey>,
    clock: Arc<ManualClock>,
}

impl Fixture {
    async fn new(test: &str) -> Option<Self> {
        let db = TestDb::create(test).await?;
        db.migrate().await;
        let pool = db.pool().await;
        let owner = db.owner_pool().await;
        audit::ensure_genesis(&pool).await.unwrap();
        let key = Arc::new(SigningKey::generate().unwrap().0);
        let clock = Arc::new(ManualClock::new(ostena_audit::unix_now_ms()));
        let signer = HeadSigner::new(
            pool.clone(),
            key.clone(),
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
            key,
            clock,
        })
    }

    fn keys(&self) -> TrustedKeys {
        let mut keys = TrustedKeys::new();
        keys.insert(self.key.verifying_key()).unwrap();
        keys
    }

    async fn append(&self, event: Event) {
        let mut tx = self.pool.begin().await.unwrap();
        audit::append(&mut tx, event).await.unwrap();
        tx.commit().await.unwrap();
    }

    async fn records(&self, n: u64) {
        for i in 0..n {
            self.append(
                Event::new(
                    EventKind::CoreStarted,
                    Outcome::Success,
                    ActorKind::Core,
                    "core",
                )
                .u64(field::VERSION, i),
            )
            .await;
        }
        self.clock.advance(Duration::from_secs(2));
        self.signer.sign_now().await.unwrap().unwrap();
    }

    fn verify(&self, bytes: &[u8]) -> Report {
        verify_export(bytes, self.keys(), Options::default()).unwrap()
    }

    async fn epoch(&self, epoch: u64) -> Vec<u8> {
        epochs::export(&self.pool, Vec::new(), epoch)
            .await
            .unwrap()
            .0
    }

    async fn full(&self) -> Vec<u8> {
        audit::export(&self.pool, Vec::new(), None).await.unwrap().0
    }

    async fn min_seq(&self) -> i64 {
        sqlx::query_scalar("SELECT min(seq) FROM audit_record")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn retire(
        &self,
        epoch: u64,
        export: &[u8],
        late_days: u64,
    ) -> Result<epochs::Retired, String> {
        epochs::retire(
            &self.owner,
            epoch,
            export,
            RetireRules {
                audit_days: 30,
                timestamping: false,
                now_ms: ostena_audit::unix_now_ms() + late_days * DAY_MS,
            },
        )
        .await
        .map_err(|e| e.to_string())
    }
}

fn errors(report: &Report) -> Vec<String> {
    report
        .findings
        .iter()
        .filter(|f| f.severity() == ostena_audit::Severity::Error)
        .map(ToString::to_string)
        .collect()
}

#[test]
fn epochs_close_export_retire_and_still_verify() {
    block_on(async {
        let Some(f) = Fixture::new("epochs_close_export_retire_and_still_verify").await else {
            return;
        };
        f.records(3).await;
        let e1 = f.signer.close_epoch().await.unwrap();
        assert_eq!(
            (e1.epoch, e1.first_seq, e1.next_seq),
            (1, 1, e1.last_seq + 1)
        );
        f.records(2).await;
        let e2 = f.signer.close_epoch().await.unwrap();
        assert_eq!((e2.epoch, e2.first_seq), (2, e1.next_seq));
        f.records(1).await;

        let list = epochs::list(&f.pool).await.unwrap();
        assert_eq!(list.closed.len(), 2);
        assert_eq!(list.current.epoch, 3);
        assert_eq!(list.closed[0].head_no, Some(e1.head.head_no()));

        let full = f.verify(&f.full().await);
        assert_eq!(errors(&full), Vec::<String>::new());
        let ex1 = f.epoch(1).await;
        let ex2 = f.epoch(2).await;
        let (r1, r2) = (f.verify(&ex1), f.verify(&ex2));
        assert_eq!(r1.exit_code(), 0, "{:?}", r1.findings);
        assert_eq!(r2.exit_code(), 0, "{:?}", r2.findings);
        assert!(r1.ends_closed && r2.ends_closed);
        link(&r1, &r2).unwrap();

        // Refusals: out of order, not due, an export that differs.
        let e = f.retire(2, &ex2, 31).await.unwrap_err();
        assert!(
            e.contains("CORE-E012") && e.contains("plus ancienne"),
            "{e}"
        );
        let e = f.retire(1, &ex1, 0).await.unwrap_err();
        assert!(e.contains("audit_days"), "{e}");
        let mut altered = ex1.clone();
        let at = altered.len() / 2;
        altered[at] ^= 1;
        let e = f.retire(1, &altered, 31).await.unwrap_err();
        assert!(e.contains("CORE-E012"), "{e}");
        let e = f.retire(1, &ex2, 31).await.unwrap_err();
        assert!(e.contains("ne reproduit pas"), "{e}");
        assert_eq!(f.min_seq().await, 1);

        let retired = f.retire(1, &ex1, 31).await.unwrap();
        assert_eq!(
            (retired.first_seq, retired.last_seq, retired.records),
            (1, e1.last_seq, e1.last_seq)
        );
        assert_eq!(retired.export_sha256, ostena_crypto::sha256::digest(&ex1));
        assert_eq!(f.min_seq().await, i64::try_from(e1.next_seq).unwrap());
        // What remains: anchored on the closing head, linked, still signed
        // (audit.epoch_retired gets its head).
        f.records(0).await;
        let rest = f.verify(&f.full().await);
        assert_eq!(rest.exit_code(), 0, "{:?}", rest.findings);
        assert_eq!(rest.anchor, Some((e1.head.head_no(), e1.head.hash())));
        link(&r1, &rest).unwrap();
        f.records(1).await;
        let online = audit::verify_online(&f.pool, f.keys(), None).await.unwrap();
        assert_eq!(online.exit_code(), 0, "{:?}", online.findings);
        // The export of epoch 2 still works, and it can be retired too.
        // Same frames; only the export time of the header differs.
        assert_eq!(f.epoch(2).await[32..], ex2[32..]);
        f.retire(2, &ex2, 31).await.unwrap();
        f.records(0).await;
        let rest = f.verify(&f.full().await);
        assert_eq!(rest.exit_code(), 0, "{:?}", rest.findings);
        link(&r2, &rest).unwrap();
        assert_eq!(epochs::list(&f.pool).await.unwrap().retired.len(), 2);
        assert!(epochs::export(&f.pool, Vec::new(), 1).await.is_err());
        f.records(1).await;
        f.db.drop_database().await;
    });
}

#[test]
fn only_the_owner_retires_and_only_a_closed_epoch_with_a_next_head() {
    block_on(async {
        let Some(f) =
            Fixture::new("only_the_owner_retires_and_only_a_closed_epoch_with_a_next_head").await
        else {
            return;
        };
        f.records(2).await;
        let e1 = f.signer.close_epoch().await.unwrap();
        let ex1 = f.epoch(1).await;
        // No head covers the next epoch yet.
        let e = f.retire(1, &ex1, 31).await.unwrap_err();
        assert!(e.contains("tête signée"), "{e}");
        f.records(1).await;
        // The service role cannot delete, setting or not.
        let mut tx = f.pool.begin().await.unwrap();
        sqlx::query("SELECT set_config('ostena.audit_retire_through', '100', true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(
            sqlx::query("DELETE FROM audit_record WHERE seq = 1")
                .execute(&mut *tx)
                .await
                .is_err()
        );
        drop(tx);
        // The owner without the setting, or beyond it, is stopped by the
        // triggers.
        for setting in [None, Some(1)] {
            let mut tx = f.owner.begin().await.unwrap();
            if let Some(through) = setting {
                sqlx::query("SELECT set_config('ostena.audit_retire_through', $1, true)")
                    .bind(through.to_string())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
            let e = sqlx::query("DELETE FROM audit_record WHERE seq <= 2")
                .execute(&mut *tx)
                .await
                .unwrap_err();
            assert!(e.to_string().contains("ajout seul"), "{e}");
        }
        for sql in [
            "UPDATE audit_record SET event = 'x' WHERE seq = 1",
            "TRUNCATE audit_head, audit_record",
        ] {
            let mut tx = f.owner.begin().await.unwrap();
            sqlx::query("SELECT set_config('ostena.audit_retire_through', '100', true)")
                .execute(&mut *tx)
                .await
                .unwrap();
            assert!(
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .execute(&mut *tx)
                    .await
                    .is_err(),
                "{sql}"
            );
        }
        // Not the current epoch.
        assert!(epochs::export(&f.pool, Vec::new(), 2).await.is_err());
        f.retire(1, &ex1, 31).await.unwrap();
        assert_eq!(f.min_seq().await, i64::try_from(e1.next_seq).unwrap());
        // A head cannot cover a record that is gone.
        let mut tx = f.owner.begin().await.unwrap();
        let e = sqlx::query(
            "INSERT INTO audit_head (head_no, record_seq, body, hash)
             SELECT max(head_no) + 1, 1, (SELECT body FROM audit_head LIMIT 1), decode(repeat('00', 32), 'hex')
             FROM audit_head",
        )
        .execute(&mut *tx)
        .await
        .unwrap_err();
        assert!(e.to_string().contains("absent"), "{e}");
        f.db.drop_database().await;
    });
}

#[test]
fn a_held_session_keeps_its_epoch() {
    block_on(async {
        let Some(f) = Fixture::new("a_held_session_keeps_its_epoch").await else {
            return;
        };
        let now = ostena_audit::unix_now_ms() / 1000;
        let session = Uuid::from_bytes([7; 16]);
        f.db.execute(&format!(
            "INSERT INTO app_user (id, name, display_name)
                 VALUES ('11111111-1111-1111-1111-111111111111', 'alice', 'Alice');
             INSERT INTO gateway_group (id, name) VALUES ('22222222-2222-2222-2222-222222222222', 'lab');
             INSERT INTO agent (id, gateway_group)
                 VALUES ('33333333-3333-3333-3333-333333333333', '22222222-2222-2222-2222-222222222222');
             INSERT INTO resource (id, name, host, port, gateway_group)
                 VALUES ('44444444-4444-4444-4444-444444444444', 'srv', 'srv.lab', 22,
                         '22222222-2222-2222-2222-222222222222');
             INSERT INTO target_account (id, resource_id, name)
                 VALUES ('55555555-5555-5555-5555-555555555555',
                         '44444444-4444-4444-4444-444444444444', 'root');
             INSERT INTO access_right (id, user_id, account_id, protocol, valid_from,
                                       valid_until, max_session_secs, created_by)
                 VALUES ('66666666-6666-6666-6666-666666666666',
                         '11111111-1111-1111-1111-111111111111',
                         '55555555-5555-5555-5555-555555555555', 'ssh', {0}, {1}, 3600, 'test');
             INSERT INTO login_session (id, user_id, certificate_sha256, started_at, expires_at)
                 VALUES ('77777777-0000-4000-8000-000000000000',
                         '11111111-1111-1111-1111-111111111111',
                         decode(repeat('07', 32), 'hex'), {0}, {1});
             INSERT INTO access_grant (jti, login_session_id, right_id, agent_id,
                     gateway_group, resource_id, account, protocol, max_session_secs,
                     issued_at, expires_at, consumed_at, consumed_by)
                 VALUES (decode(repeat('07', 16), 'hex'), '77777777-0000-4000-8000-000000000000',
                     '66666666-6666-6666-6666-666666666666',
                     '33333333-3333-3333-3333-333333333333',
                     '22222222-2222-2222-2222-222222222222',
                     '44444444-4444-4444-4444-444444444444', 'root', 'ssh', 3600, {0}, {1},
                     NULL, NULL);
             INSERT INTO access_session (id, jti, agent_id, opened_at, closed_at)
                 VALUES ('{session}', decode(repeat('07', 16), 'hex'),
                         '33333333-3333-3333-3333-333333333333', {0}, {1});",
            now - 100,
            now + 100,
        ))
        .await;
        f.append(
            Event::new(
                EventKind::AccessSessionClosed,
                Outcome::Success,
                ActorKind::Core,
                "core",
            )
            .uuid(field::ACCESS_SESSION, session.to_bytes()),
        )
        .await;
        f.records(1).await;
        f.signer.close_epoch().await.unwrap();
        f.records(1).await;
        let ex1 = f.epoch(1).await;
        ostena_core::retention::add_hold(&f.pool, session, "litige en cours, dossier 42", now)
            .await
            .unwrap();
        let e = f.retire(1, &ex1, 31).await.unwrap_err();
        assert!(
            e.contains("gelée") && e.contains(&session.to_string()),
            "{e}"
        );
        ostena_core::retention::remove_hold(&f.pool, session, "litige clos, dossier 42")
            .await
            .unwrap();
        f.records(1).await;
        f.retire(1, &ex1, 31).await.unwrap();
        f.db.drop_database().await;
    });
}

#[test]
fn the_current_epoch_closes_once_old_enough() {
    block_on(async {
        let Some(f) = Fixture::new("the_current_epoch_closes_once_old_enough").await else {
            return;
        };
        f.records(1).await;
        let now = ostena_audit::unix_now_ms();
        assert!(
            epochs::close_if_due(&f.pool, &f.signer, 30, now)
                .await
                .unwrap()
                .is_none()
        );
        let closed = epochs::close_if_due(&f.pool, &f.signer, 30, now + 31 * DAY_MS)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(closed.epoch, 1);
        // The next epoch starts now: not due a day later.
        assert!(
            epochs::close_if_due(&f.pool, &f.signer, 30, now + DAY_MS)
                .await
                .unwrap()
                .is_none()
        );
        f.db.drop_database().await;
    });
}
