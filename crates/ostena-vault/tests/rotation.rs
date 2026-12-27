//! The rotation of the passwords (ADR-0038, section 12) against a target in
//! memory: what is written before what, and whatever fails, a valid
//! password in the vault. The real targets, and the vault killed for good:
//! `ostena-cli/tests/vault_rotation.rs`.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic, reason = "test helpers")]

mod common;

use std::future::Future;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use common::targets::{Fake, Fate, directory, linux};
use common::{ROOT, TestDb, block_on, init, refused, scope, secret, unseal, with_options};
use ostena_vault::Id;
use ostena_vault::rotation::{Order, RotationLine};
use ostena_vault::sheet::{Destination, Kind, Scope, Sheet, Stage};
use ostena_vault::vault::{Options, RotationOptions, Vault};

const OLD: &str = "canary-0ld-password";
/// Never reached: a slow machine would otherwise try again within one call of
/// `rotate_due`. [`Bench::round`] ends the wait itself.
const RETRY: Duration = Duration::from_hours(1);

struct Bench {
    db: TestDb,
    vault: Vault,
    id: Id,
    target: Fake,
}

impl Bench {
    async fn start(test: &str) -> Option<Self> {
        let db = TestDb::create(test).await?;
        let options = Options {
            rotation: Some(RotationOptions {
                keep: Duration::from_hours(24),
                retry: RETRY,
            }),
            ..Options::default()
        };
        let vault = with_options(&db, options).await;
        let shares = init(&vault).await;
        unseal(&vault, &shares).await;
        let id = vault
            .create(ROOT, scope("svc"), &secret(OLD))
            .await
            .unwrap();
        vault.rotation_set(ROOT, id, linux()).await.unwrap();
        Some(Self {
            db,
            vault,
            id,
            target: Fake::new(OLD),
        })
    }

    async fn end(self) {
        // Whatever happened, everything opens and the journal is whole.
        assert_eq!(self.vault.check(ROOT).await.unwrap().altered, 0);
        self.vault.stop().await;
        drop(self.vault);
        self.db.drop_database().await;
    }

    async fn order(&self, order: Order) {
        self.vault
            .rotation_order(ROOT, self.id, order)
            .await
            .unwrap();
    }

    /// One look at what is due, the last wait being over.
    async fn round(&self) {
        self.sql("UPDATE rotation SET not_before = now() WHERE not_before > now()")
            .await;
        self.vault.rotate_due(&self.target).await.unwrap();
    }

    async fn sheet(&self) -> Sheet {
        self.vault.show(self.id).await.unwrap().sheet
    }

    /// The version in use, and where the change stands.
    async fn at(&self) -> (u32, Option<(Stage, u32)>) {
        let sheet = self.sheet().await;
        (
            sheet.current_version,
            sheet.change.map(|c| (c.stage, c.version)),
        )
    }

    async fn line(&self) -> RotationLine {
        let mut lines = self.vault.rotation_status(None).await.unwrap();
        assert_eq!(lines.len(), 1);
        lines.pop().unwrap()
    }

    async fn sql(&self, text: &'static str) {
        let pool = self.db.owner_pool().await;
        sqlx::query(text).execute(&pool).await.unwrap();
        pool.close().await;
    }

    /// The events of the rotations, in order.
    async fn events(&self) -> Vec<String> {
        let pool = self.db.owner_pool().await;
        let names = sqlx::query_scalar(
            "SELECT event FROM audit_record
              WHERE event LIKE 'secret.rot%' OR event LIKE 'secret.versions%' ORDER BY seq",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        pool.close().await;
        names
    }
}

const PREPARED: &str = "secret.rotation_prepared";
const STARTED: &str = "secret.rotation_started";
const ROTATED: &str = "secret.rotated";
const FAILED: &str = "secret.rotation_failed";
const INCIDENT: &str = "secret.rotation_incident";
const CHECKED: &str = "secret.rotation_checked";

#[test]
fn a_password_is_changed_when_it_is_due_and_only_then() {
    block_on(async {
        let Some(bench) = Bench::start("rotation-due").await else {
            return;
        };
        let target = &bench.target;
        bench.round().await;
        assert_eq!(target.state().sent.len(), 0);

        bench.order(Order::Rotate).await;
        bench.round().await;
        assert_eq!(bench.at().await, (2, None));
        assert_eq!(bench.events().await, [PREPARED, STARTED, ROTATED]);
        {
            let state = target.state();
            assert_eq!(state.sent, std::slice::from_ref(&state.password));
            assert_eq!((state.password.len(), state.wrong), (24, 0));
            assert_eq!(state.means, ["srv1.corp.example:22 svc by ostena-rotation"]);
        }
        let line = bench.line().await;
        assert_eq!((line.stage, line.ordered, line.failures), (None, None, 0));

        // At its age.
        let mut planned = linux();
        planned.every_days = Some(30);
        bench
            .vault
            .rotation_set(ROOT, bench.id, planned)
            .await
            .unwrap();
        bench.round().await;
        assert_eq!(bench.at().await, (2, None));
        bench
            .sql("UPDATE rotation SET changed_at = now() - interval '31 days'")
            .await;
        bench.round().await;
        bench.round().await;
        assert_eq!(bench.at().await, (3, None));

        // A check changes nothing.
        bench.order(Order::Check).await;
        bench.round().await;
        assert_eq!(bench.at().await, (3, None));
        assert_eq!(target.state().sent.len(), 2);
        assert_eq!(bench.events().await.last().unwrap(), CHECKED);
        bench.end().await;
    });
}

#[test]
fn a_failure_never_draws_another_password_nor_loses_the_valid_one() {
    block_on(async {
        let Some(bench) = Bench::start("rotation-failures").await else {
            return;
        };
        let target = &bench.target;
        // Nothing sent: only prepared, the password in use is not in doubt.
        target.fates(&[Fate::Unreachable]);
        bench.order(Order::Rotate).await;
        bench.vault.rotate_due(target).await.unwrap();
        assert_eq!(bench.at().await, (1, Some((Stage::Prepared, 2))));
        let line = bench.line().await;
        assert_eq!(
            (line.failures, line.last_code.as_deref()),
            (1, Some("TST-OPEN"))
        );
        // Refused, lost, then believed lost: the same is sent each time.
        for fate in [Fate::Refused, Fate::Lost, Fate::Late] {
            target.fates(&[fate]);
            bench.order(Order::Rotate).await;
            bench.vault.rotate_due(target).await.unwrap();
            assert_eq!(
                bench.at().await,
                (1, Some((Stage::Prepared, 2))),
                "{fate:?}"
            );
            assert_eq!(target.state().password, OLD);
            // The one in use was tried last.
            assert_eq!(target.state().wrong, 0);
        }
        target.fates(&[Fate::AnswerLost]);
        bench.order(Order::Rotate).await;
        bench.vault.rotate_due(target).await.unwrap();
        assert_eq!(bench.at().await, (2, None));
        {
            let state = target.state();
            assert_eq!(state.sent.len(), 4);
            assert!(state.sent.iter().all(|p| *p == state.password));
        }

        // No answer to the proof: in doubt, nothing is concluded.
        target.state().mute = 1;
        bench.order(Order::Rotate).await;
        bench.vault.rotate_due(target).await.unwrap();
        assert_eq!(bench.at().await, (2, Some((Stage::Applying, 3))));
        bench.round().await;
        assert_eq!(bench.at().await, (3, None));
        // Found out without sending it again.
        assert_eq!(target.state().sent.len(), 5);
        let events = bench.events().await;
        assert_eq!(events.iter().filter(|e| *e == PREPARED).count(), 2);
        assert_eq!(events.iter().filter(|e| *e == FAILED).count(), 5);
        assert!(!events.iter().any(|e| e == INCIDENT));
        bench.end().await;
    });
}

#[test]
fn a_target_that_refuses_both_is_an_incident_left_by_an_administrator() {
    block_on(async {
        let Some(bench) = Bench::start("rotation-incident").await else {
            return;
        };
        let (target, id) = (&bench.target, bench.id);
        target.state().password = "changed by hand".into();
        target.fates(&[Fate::Lost]);
        bench.order(Order::Rotate).await;
        bench.vault.rotate_due(target).await.unwrap();
        assert_eq!(bench.at().await, (1, Some((Stage::Incident, 2))));
        assert_eq!(target.state().tried, 2);
        // No attempt, whatever is due.
        bench
            .sql("UPDATE rotation SET changed_at = now() - interval '9 years', every_days = 1")
            .await;
        for _ in 0..3 {
            bench.round().await;
        }
        assert_eq!(target.state().tried, 2);
        refused(
            bench.vault.rotation_set(ROOT, id, linux()).await,
            "VLT-E021",
        );
        refused(bench.vault.rotation_unset(ROOT, id).await, "VLT-E021");
        // Each order is one round of two tries.
        bench.order(Order::Rotate).await;
        for _ in 0..3 {
            bench.round().await;
        }
        assert_eq!(target.state().tried, 4);
        assert_eq!(bench.at().await, (1, Some((Stage::Incident, 2))));
        // The next one was valid after all.
        let sent = target.state().sent[0].clone();
        target.state().password = sent;
        bench.sql("UPDATE rotation SET every_days = NULL").await;
        bench.order(Order::Rotate).await;
        bench.round().await;
        assert_eq!(bench.at().await, (2, None));

        // Found by a check; ended by the valid password.
        target.state().password = "changed by hand".into();
        bench.order(Order::Check).await;
        bench.round().await;
        assert_eq!(bench.at().await, (2, Some((Stage::Incident, 2))));
        let version = bench
            .vault
            .add_version(ROOT, id, &secret("changed by hand"))
            .await
            .unwrap();
        assert_eq!((version, bench.at().await), (3, (3, None)));
        bench.order(Order::Rotate).await;
        bench.round().await;
        assert_eq!(bench.at().await, (4, None));
        bench.end().await;
    });
}

#[test]
fn settings_are_checked_and_an_unsent_password_is_drawn_again() {
    block_on(async {
        let Some(bench) = Bench::start("rotation-settings").await else {
            return;
        };
        let (vault, target, id) = (&bench.vault, &bench.target, bench.id);
        let account = Scope {
            kind: Kind::RotationAccount,
            resources: vec![],
            groups: vec![],
            destinations: vec![
                Destination::parse("dc1.corp.example:636,pki-name=dc1.corp.example").unwrap(),
            ],
            ..scope("CN=rotation,DC=corp,DC=example")
        };
        let account = vault.create(ROOT, account, &secret("bind")).await.unwrap();
        // Neither an unknown sheet, nor one of another type.
        refused(
            vault
                .rotation_set(ROOT, id, directory(Id::from_bytes([9; 16])))
                .await,
            "VLT-E022",
        );
        refused(
            vault.rotation_set(ROOT, id, directory(id)).await,
            "VLT-E021",
        );
        let mut short = linux();
        short.length = 12;
        refused(vault.rotation_set(ROOT, id, short).await, "VLT-E021");
        refused(vault.rotation_set(ROOT, account, linux()).await, "VLT-E021");

        target.fates(&[Fate::Refused]);
        bench.order(Order::Rotate).await;
        vault.rotate_due(target).await.unwrap();
        assert_eq!(bench.at().await, (1, Some((Stage::Prepared, 2))));
        refused(vault.rotation_unset(ROOT, id).await, "VLT-E021");
        let mut longer = directory(account);
        (longer.length, longer.alphanumeric) = (40, true);
        vault.rotation_set(ROOT, id, longer).await.unwrap();
        assert_eq!(bench.at().await, (1, Some((Stage::Prepared, 3))));
        bench.round().await;
        assert_eq!(bench.at().await, (3, None));
        {
            let state = target.state();
            assert_eq!(state.password.len(), 40);
            assert!(state.password.bytes().all(|b| b.is_ascii_alphanumeric()));
            assert_eq!(
                state.means.last().unwrap(),
                "dc1.corp.example:636 CN=svc,OU=Comptes,DC=corp,DC=example by \
                 CN=rotation,DC=corp,DC=example bind"
            );
        }
        // Without its rotation account, nothing is drawn nor sent.
        vault.disable(ROOT, account).await.unwrap();
        bench.order(Order::Rotate).await;
        bench.round().await;
        assert_eq!(bench.at().await, (3, None));
        assert_eq!(bench.line().await.last_code.as_deref(), Some("VLT-E021"));
        vault.rotation_unset(ROOT, id).await.unwrap();
        assert_eq!(vault.rotation_status(None).await.unwrap(), []);
        bench.end().await;
    });
}

#[test]
fn former_versions_go_after_their_delay_never_the_valid_one() {
    block_on(async {
        let Some(bench) = Bench::start("rotation-keep").await else {
            return;
        };
        let vault = &bench.vault;
        for _ in 0..2 {
            bench.order(Order::Rotate).await;
            bench.round().await;
        }
        assert_eq!(vault.destroy_former_versions().await.unwrap(), 0);
        let versions = |v: &ostena_vault::secrets::Details| -> Vec<i32> {
            v.versions.iter().map(|v| v.version).collect()
        };
        assert_eq!(versions(&vault.show(bench.id).await.unwrap()), [3, 2, 1]);
        // Version 2 replaced the first long ago; version 3, just now.
        bench
            .sql("UPDATE secret_version SET created_at = now() - interval '2 days' WHERE version < 3")
            .await;
        bench
            .sql("UPDATE rotation SET changed_at = now() - interval '2 days'")
            .await;
        // Not while a change is in doubt.
        bench.target.fates(&[Fate::Lost]);
        bench.order(Order::Rotate).await;
        vault.rotate_due(&bench.target).await.unwrap();
        assert_eq!(vault.destroy_former_versions().await.unwrap(), 0);
        bench.round().await;
        assert_eq!(bench.at().await, (4, None));
        bench
            .sql("UPDATE rotation SET changed_at = now() - interval '2 days'")
            .await;
        assert_eq!(vault.destroy_former_versions().await.unwrap(), 1);
        assert_eq!(versions(&vault.show(bench.id).await.unwrap()), [4, 3, 2]);
        bench
            .sql("UPDATE secret_version SET created_at = now() - interval '2 days'")
            .await;
        assert_eq!(vault.destroy_former_versions().await.unwrap(), 2);
        assert_eq!(vault.destroy_former_versions().await.unwrap(), 0);
        assert_eq!(versions(&vault.show(bench.id).await.unwrap()), [4]);
        assert_eq!(
            bench.events().await.last().unwrap(),
            "secret.versions_destroyed"
        );
        bench.end().await;
    });
}

/// Runs `work` until its poll number `polls`, then drops it where it is.
async fn cut<T>(work: impl Future<Output = T>, mut polls: u32) -> Option<T> {
    let mut work = pin!(work);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(done) = work.as_mut().poll(cx) {
            return Poll::Ready(Some(done));
        }
        polls = polls.saturating_sub(1);
        if polls == 0 {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}

#[test]
fn cut_anywhere_and_failing_at_random_the_valid_password_is_kept() {
    block_on(async {
        let Some(bench) = Bench::start("rotation-cuts").await else {
            return;
        };
        let target = &bench.target;
        let (mut cuts, mut incidents, mut stages) = (0, 0, std::collections::BTreeMap::new());
        // How many polls a round takes depends on the machine: the rounds go
        // on until enough of them were cut.
        let mut rounds = 0;
        while rounds < 250 || cuts <= 50 {
            rounds += 1;
            assert!(rounds <= 2000, "only {cuts} cut");
            let [fate, when, mute, order] = ostena_crypto::rand::array::<4>().unwrap();
            let fate = [
                Fate::Done,
                Fate::Unreachable,
                Fate::Refused,
                Fate::AnswerLost,
                Fate::Lost,
                Fate::Late,
            ][usize::from(fate) % 6];
            {
                let mut state = target.state();
                state.fates.clear();
                state.fates.push_back(fate);
                state.mute = usize::from(mute % 4 == 0);
            }
            let order = if order % 4 == 0 {
                Order::Check
            } else {
                Order::Rotate
            };
            bench.order(order).await;
            let polls = 1 + u32::from(when) % 90;
            if cut(bench.vault.rotate_due(target), polls).await.is_none() {
                cuts += 1;
            }
            // A request may land between the two tries of a round: both are
            // refused, and one of them is valid all the same.
            let stage = bench.sheet().await.change.map(|c| c.stage.as_str());
            *stages.entry(stage).or_insert(0) += 1;
            if stage == Some("incident") {
                incidents += 1;
            }
        }
        println!("{rounds} rounds: {cuts} cut, {incidents} incidents, {stages:?}");
        assert!(stages.len() >= 3, "{stages:?}");
        // The target is well again: whatever it was left with is in the
        // vault.
        {
            let mut state = target.state();
            state.fates.clear();
            state.mute = 0;
        }
        for _ in 0..5 {
            bench.order(Order::Rotate).await;
            bench.round().await;
        }
        assert_eq!(bench.sheet().await.change, None);
        bench.order(Order::Check).await;
        bench.round().await;
        assert_eq!(bench.events().await.last().unwrap(), CHECKED);
        assert_eq!(target.state().wrong, 0);
        bench.end().await;
    });
}
