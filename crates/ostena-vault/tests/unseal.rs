//! Unsealing, change of custodians, rotation of the master key (ADR-0038,
//! section 7), against PostgreSQL. A new [`Vault`] on the same database is
//! a restarted service.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use std::time::Duration;

use common::{
    ROOT, TestDb, block_on, give, impatient, init, open, refused, scope, secret, typed, unseal,
    vault,
};
use ostena_vault::vault::{Outcome, Purpose, Vault};

const UNSEAL: Purpose = Purpose::Unseal {};
const REKEY: Purpose = Purpose::Rekey {
    shares: 4,
    threshold: 2,
};
const CONFIRM: Purpose = Purpose::RekeyConfirm {};
const ROTATE: Purpose = Purpose::RotateKey {};

async fn state(vault: &Vault) -> String {
    vault.status().await.unwrap().state
}

#[test]
fn a_vault_starts_sealed_and_opens_with_three_shares() {
    block_on(async {
        let Some(db) = TestDb::create("a_vault_starts_sealed").await else {
            return;
        };
        let first = vault(&db).await;
        assert_eq!(state(&first).await, "uninitialised");
        refused(first.submit(ROOT, UNSEAL, &secret("x")).await, "VLT-E017");
        let shares = init(&first).await;
        assert_eq!(shares.len(), 5);
        assert_eq!(state(&first).await, "sealed");
        refused(
            first.create(ROOT, scope("a"), &secret("pw")).await,
            "VLT-E001",
        );
        refused(first.list(None).await, "VLT-E001");
        refused(first.check(ROOT).await, "VLT-E001");
        refused(
            first.submit(ROOT, ROTATE, &secret(&shares[0])).await,
            "VLT-E001",
        );

        // Two shares are not enough, and the same one twice is one.
        assert!(matches!(
            give(&first, UNSEAL, &shares[..2]).await,
            Ok(Outcome::Waiting {
                given: 2,
                needed: 3
            })
        ));
        refused(
            first.submit(ROOT, UNSEAL, &secret(&shares[1])).await,
            "VLT-E019",
        );
        refused(
            first.submit(ROOT, UNSEAL, &secret("mistyped")).await,
            "VLT-E019",
        );
        assert_eq!(state(&first).await, "sealed");
        // The third one, after the mistakes.
        assert!(matches!(
            first.submit(ROOT, UNSEAL, &secret(&shares[4])).await,
            Ok(Outcome::Unsealed)
        ));
        let id = first.create(ROOT, scope("a"), &secret("pw")).await.unwrap();
        refused(
            first.submit(ROOT, UNSEAL, &secret(&shares[0])).await,
            "VLT-E021",
        );

        // Sealed again: nothing is readable; then by a restart too.
        assert!(first.seal(ROOT).await);
        refused(first.show(id).await, "VLT-E001");
        drop(first);
        let second = vault(&db).await;
        assert_eq!(state(&second).await, "sealed");
        refused(second.show(id).await, "VLT-E001");
        unseal(&second, &shares[2..]).await;
        assert_eq!(second.show(id).await.unwrap().sheet.scope, scope("a"));
        assert_eq!(second.check(ROOT).await.unwrap().versions, 1);
        db.drop_database().await;
    });
}

#[test]
fn a_wrong_share_or_another_vault_opens_nothing() {
    block_on(async {
        let (Some(db), Some(other_db)) = (
            TestDb::create("a_wrong_share").await,
            TestDb::create("a_wrong_share").await,
        ) else {
            return;
        };
        let (vault, other) = (vault(&db).await, vault(&other_db).await);
        let (shares, others) = (init(&vault).await, init(&other).await);
        // One share of another vault among three, then three of them.
        let mixed = [shares[0].clone(), shares[1].clone(), others[2].clone()];
        refused(give(&vault, UNSEAL, &mixed).await, "VLT-E020");
        refused(give(&vault, UNSEAL, &others[..3]).await, "VLT-E020");
        // The entry is erased: it starts again from the first share.
        assert_eq!(vault.status().await.unwrap().entry, None);
        unseal(&vault, &shares).await;
        db.drop_database().await;
        other_db.drop_database().await;
    });
}

#[test]
fn incomplete_entries_are_erased() {
    block_on(async {
        let Some(db) = TestDb::create("incomplete_entries_are_erased").await else {
            return;
        };
        let vault = std::sync::Arc::new(impatient(&db, Duration::from_millis(300)).await);
        let shares = init(&vault).await;
        let maintenance = tokio::spawn({
            let vault = std::sync::Arc::clone(&vault);
            async move { vault.maintain().await }
        });
        give(&vault, UNSEAL, &shares[..2]).await.unwrap();
        assert_eq!(
            vault.status().await.unwrap().entry,
            Some(("descellement".into(), 2, 3))
        );
        tokio::time::sleep(Duration::from_millis(600)).await;
        // By the maintenance alone: `cancel_entry` finds nothing left.
        assert!(!vault.cancel_entry(ROOT).await);
        assert!(matches!(
            vault.submit(ROOT, UNSEAL, &secret(&shares[2])).await,
            Ok(Outcome::Waiting { given: 1, .. })
        ));
        assert!(vault.cancel_entry(ROOT).await);
        assert_eq!(state(&vault).await, "sealed");
        maintenance.abort();
        db.drop_database().await;
    });
}

/// Without the maintenance task, a share past its time is not used either.
#[test]
fn an_expired_share_does_not_count() {
    block_on(async {
        let Some(db) = TestDb::create("an_expired_share_does_not_count").await else {
            return;
        };
        let vault = impatient(&db, Duration::from_millis(200)).await;
        let shares = init(&vault).await;
        give(&vault, UNSEAL, &shares[..2]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(matches!(
            vault.submit(ROOT, UNSEAL, &secret(&shares[2])).await,
            Ok(Outcome::Waiting { given: 1, .. })
        ));
        db.drop_database().await;
    });
}

#[test]
fn initialising_twice_never_loses_a_vault_in_use() {
    block_on(async {
        let Some(db) = TestDb::create("initialising_twice").await else {
            return;
        };
        let vault = vault(&db).await;
        refused(vault.init(ROOT, 5, 1, false).await, "VLT-E021");
        refused(vault.init(ROOT, 2, 3, false).await, "VLT-E021");
        let lost = init(&vault).await;
        refused(vault.init(ROOT, 5, 3, false).await, "VLT-E018");
        // The shares were lost before anyone used them: start again.
        let (_, shares) = vault.init(ROOT, 5, 3, true).await.unwrap();
        let shares = typed(&shares);
        refused(give(&vault, UNSEAL, &lost[..3]).await, "VLT-E020");
        unseal(&vault, &shares).await;
        refused(vault.init(ROOT, 5, 3, true).await, "VLT-E018");
        vault.seal(ROOT).await;
        refused(vault.init(ROOT, 5, 3, true).await, "VLT-E018");
        unseal(&vault, &shares).await;
        db.drop_database().await;
    });
}

#[test]
fn new_custodians_replace_the_former_ones_once_confirmed() {
    block_on(async {
        let Some(db) = TestDb::create("new_custodians").await else {
            return;
        };
        let (first, old) = open(&db).await;
        let id = first.create(ROOT, scope("a"), &secret("pw")).await.unwrap();
        let before = first.status().await.unwrap().master_key;
        refused(
            first.submit(ROOT, CONFIRM, &secret(&old[0])).await,
            "VLT-E021",
        );

        let Ok(Outcome::NewShares(new)) = give(&first, REKEY, &old[..3]).await else {
            panic!("no new shares");
        };
        let new = typed(&new);
        assert_eq!(new.len(), 4);
        // Crash before the confirmation, new shares lost: the former ones
        // still open, the new ones do not.
        drop(first);
        let second = vault(&db).await;
        assert!(second.status().await.unwrap().rekey_pending);
        let with_new = [new[0].clone(), new[1].clone(), new[2].clone()];
        refused(give(&second, UNSEAL, &with_new).await, "VLT-E020");
        unseal(&second, &old).await;

        // No rotation meanwhile: the new sharing would miss the key.
        refused(
            second.submit(ROOT, ROTATE, &secret(&old[0])).await,
            "VLT-E021",
        );
        // Former shares do not confirm; the entry fails, nothing changes.
        refused(give(&second, CONFIRM, &old[..2]).await, "VLT-E020");
        assert!(second.status().await.unwrap().rekey_pending);
        assert!(matches!(
            give(&second, CONFIRM, &new[2..]).await,
            Ok(Outcome::Rekeyed)
        ));
        drop(second);

        let third = vault(&db).await;
        let status = third.status().await.unwrap();
        assert_eq!((status.shares, status.rekey_pending), (Some((4, 2)), false));
        // The data did not move: same master key.
        assert_eq!(status.master_key, before);
        refused(give(&third, UNSEAL, &old[..2]).await, "VLT-E020");
        assert!(matches!(
            give(&third, UNSEAL, &new[..2]).await,
            Ok(Outcome::Unsealed)
        ));
        assert_eq!(third.check(ROOT).await.unwrap().altered, 0);
        assert!(third.show(id).await.is_ok());
        db.drop_database().await;
    });
}

#[test]
fn a_change_of_custodians_can_be_given_up() {
    block_on(async {
        let Some(db) = TestDb::create("given_up").await else {
            return;
        };
        let (vault, old) = open(&db).await;
        refused(vault.rekey_cancel(ROOT).await, "VLT-E021");
        let Ok(Outcome::NewShares(new)) = give(&vault, REKEY, &old[..3]).await else {
            panic!("no new shares");
        };
        // One new share given, then the change is cancelled: neither the
        // sharing nor the entry survives.
        give(&vault, CONFIRM, &typed(&new)[..1]).await.unwrap();
        vault.rekey_cancel(ROOT).await.unwrap();
        assert_eq!(vault.status().await.unwrap().entry, None);
        refused(
            vault.submit(ROOT, CONFIRM, &secret(&typed(&new)[1])).await,
            "VLT-E021",
        );
        vault.seal(ROOT).await;
        unseal(&vault, &old).await;
        db.drop_database().await;
    });
}

#[test]
fn shares_given_for_one_purpose_do_not_serve_another() {
    block_on(async {
        let Some(db) = TestDb::create("one_purpose").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        give(&vault, ROTATE, &shares[..2]).await.unwrap();
        refused(
            vault.submit(ROOT, REKEY, &secret(&shares[2])).await,
            "VLT-E021",
        );
        // Nor the same purpose with other parameters.
        assert!(vault.cancel_entry(ROOT).await);
        give(&vault, REKEY, &shares[..2]).await.unwrap();
        let other = Purpose::Rekey {
            shares: 2,
            threshold: 2,
        };
        refused(
            vault.submit(ROOT, other, &secret(&shares[2])).await,
            "VLT-E021",
        );
        db.drop_database().await;
    });
}

/// A rotation killed in the middle of its rewrapping: everything stays
/// readable, the next unsealing finishes it, and only then is the former
/// key destroyed.
#[test]
fn a_killed_rewrapping_resumes() {
    block_on(async {
        let Some(db) = TestDb::create("a_killed_rewrapping_resumes").await else {
            return;
        };
        let (first, shares) = open(&db).await;
        for i in 0..5 {
            let id = first
                .create(ROOT, scope(&format!("account-{i}")), &secret("one"))
                .await
                .unwrap();
            first.add_version(ROOT, id, &secret("two")).await.unwrap();
        }
        let old = first.status().await.unwrap().master_key;
        assert!(matches!(
            give(&first, ROTATE, &shares[..3]).await,
            Ok(Outcome::Rotated(_))
        ));
        let (one, result) = first.rewrap_next(None).await.unwrap().unwrap();
        result.unwrap();
        let (_, result) = first.rewrap_next(Some(one)).await.unwrap().unwrap();
        result.unwrap();
        // Killed here: two sheets moved, three not.
        drop(first);

        let second = vault(&db).await;
        unseal(&second, &shares).await;
        let status = second.status().await.unwrap();
        assert_ne!(status.master_key, old);
        assert_eq!(status.retiring_keys, 1);
        let checked = second.check(ROOT).await.unwrap();
        assert_eq!((checked.versions, checked.altered), (10, 0));
        // Writes go on meanwhile, under the new key.
        second
            .add_version(ROOT, one, &secret("three"))
            .await
            .unwrap();
        second.rewrap_all().await.unwrap();
        let status = second.status().await.unwrap();
        assert_eq!(status.retiring_keys, 0);
        let checked = second.check(ROOT).await.unwrap();
        assert_eq!((checked.versions, checked.altered), (11, 0));
        for summary in second.list(None).await.unwrap() {
            for v in second.show(summary.id).await.unwrap().versions {
                assert_eq!(Some(v.master_key), status.master_key);
            }
        }
        // A second rotation, then a restart, still with the same shares.
        give(&second, ROTATE, &shares[2..]).await.unwrap();
        second.rewrap_all().await.unwrap();
        drop(second);
        let third = vault(&db).await;
        unseal(&third, &shares).await;
        assert_eq!(third.check(ROOT).await.unwrap().versions, 11);
        db.drop_database().await;
    });
}

/// The maintenance task alone finishes a rotation.
#[test]
fn a_rotation_finishes_in_the_background() {
    block_on(async {
        let Some(db) = TestDb::create("in_the_background").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        let vault = std::sync::Arc::new(vault);
        vault.create(ROOT, scope("a"), &secret("pw")).await.unwrap();
        let maintenance = tokio::spawn({
            let vault = std::sync::Arc::clone(&vault);
            async move { vault.maintain().await }
        });
        give(&vault, ROTATE, &shares[..3]).await.unwrap();
        for _ in 0..100 {
            if vault.status().await.unwrap().retiring_keys == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(vault.status().await.unwrap().retiring_keys, 0);
        assert_eq!(vault.check(ROOT).await.unwrap().altered, 0);
        maintenance.abort();
        db.drop_database().await;
    });
}

/// Master keys altered in the database: told apart from wrong shares when
/// another key opens, refused in every case.
#[test]
fn altered_master_keys_are_refused() {
    block_on(async {
        let Some(db) = TestDb::create("altered_master_keys").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        vault.create(ROOT, scope("a"), &secret("pw")).await.unwrap();
        give(&vault, ROTATE, &shares[..3]).await.unwrap();
        vault.seal(ROOT).await;
        // Active and retiring exchanged: the key identifiers no longer
        // match what is sealed.
        db.execute(
            "CREATE TEMP TABLE t AS SELECT kid, sealed FROM sealed_master_key;
             UPDATE sealed_master_key s SET sealed = t.sealed FROM t WHERE t.kid <> s.kid",
        )
        .await;
        refused(give(&vault, UNSEAL, &shares[..3]).await, "VLT-E020");
        db.execute(
            "CREATE TEMP TABLE t AS SELECT kid, sealed FROM sealed_master_key;
             UPDATE sealed_master_key s SET sealed = t.sealed FROM t WHERE t.kid <> s.kid",
        )
        .await;
        db.execute(
            "UPDATE sealed_master_key SET sealed = set_byte(sealed, 40, get_byte(sealed, 40) # 1)
              WHERE kid IN (SELECT kid FROM master_key WHERE state = 'retiring')",
        )
        .await;
        refused(give(&vault, UNSEAL, &shares[..3]).await, "VLT-E009");
        db.execute(
            "DELETE FROM sealed_master_key
              WHERE kid IN (SELECT kid FROM master_key WHERE state = 'retiring')",
        )
        .await;
        refused(give(&vault, UNSEAL, &shares[..3]).await, "VLT-E009");
        assert_eq!(state(&vault).await, "sealed");
        db.drop_database().await;
    });
}
