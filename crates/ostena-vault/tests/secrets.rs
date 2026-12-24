//! Sheets and versions (ADR-0038, sections 5 and 8), and what a database
//! administrator can change by hand: refused, never believed.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use common::{ROOT, TestDb, block_on, open, refused, scope, secret};
use ostena_vault::Id;
use ostena_vault::vault::{Purpose, Vault};

#[test]
fn life_of_a_secret() {
    block_on(async {
        let Some(db) = TestDb::create("life_of_a_secret").await else {
            return;
        };
        let (vault, _) = open(&db).await;
        let id = vault
            .create(ROOT, scope("a"), &secret("one"))
            .await
            .unwrap();
        // One sheet per account of a resource, even for one in common.
        let mut overlapping = scope("a");
        overlapping.resources = vec![Id::from_bytes([2; 16]), Id::from_bytes([9; 16])];
        refused(
            vault.create(ROOT, overlapping.clone(), &secret("x")).await,
            "VLT-E023",
        );
        vault.create(ROOT, scope("b"), &secret("b")).await.unwrap();
        for bad in [String::new(), "x".repeat(4097)] {
            refused(
                vault.create(ROOT, scope("c"), &secret(&bad)).await,
                "VLT-E021",
            );
            refused(vault.add_version(ROOT, id, &secret(&bad)).await, "VLT-E021");
        }
        assert_eq!(
            vault.add_version(ROOT, id, &secret("two")).await.unwrap(),
            2
        );
        let shown = vault.show(id).await.unwrap();
        assert_eq!(shown.sheet.current_version, 2);
        let numbers: Vec<i32> = shown.versions.iter().map(|v| v.version).collect();
        assert_eq!(numbers, [2, 1]);
        let list = vault.list(None).await.unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(vault.list(Some(list[0].id)).await.unwrap(), list[1..]);

        vault.disable(ROOT, id).await.unwrap();
        refused(vault.disable(ROOT, id).await, "VLT-E021");
        refused(
            vault.add_version(ROOT, id, &secret("three")).await,
            "VLT-E021",
        );
        assert!(vault.show(id).await.unwrap().sheet.disabled);
        // The account is free for another sheet.
        vault.create(ROOT, overlapping, &secret("x")).await.unwrap();
        let unknown = Id::from_bytes([7; 16]);
        refused(vault.show(unknown).await, "VLT-E022");
        refused(
            vault.add_version(ROOT, unknown, &secret("x")).await,
            "VLT-E022",
        );
        let checked = vault.check(ROOT).await.unwrap();
        assert_eq!(
            (checked.secrets, checked.versions, checked.altered),
            (3, 4, 0)
        );
        db.drop_database().await;
    });
}

/// Nothing written in the database holds the value of a secret or a share.
#[test]
fn nothing_readable_reaches_the_database() {
    block_on(async {
        let Some(db) = TestDb::create("nothing_readable").await else {
            return;
        };
        let (vault, _) = open(&db).await;
        let canary = "canary-Zq81-secret";
        let id = vault
            .create(ROOT, scope("a"), &secret(canary))
            .await
            .unwrap();
        vault.add_version(ROOT, id, &secret(canary)).await.unwrap();
        db.execute(&format!(
            "DO $$ BEGIN
               IF EXISTS (SELECT FROM secret_version WHERE position('{canary}'::bytea IN sealed) > 0)
                  OR EXISTS (SELECT FROM secret WHERE position('{canary}'::bytea IN sheet) > 0)
                  OR (SELECT count(DISTINCT sealed) FROM secret_version) <> 2
               THEN RAISE EXCEPTION 'readable'; END IF; END $$"
        ))
        .await;
        db.drop_database().await;
    });
}

/// Two accounts, `a` with two versions; then `sql` behind the back of the
/// vault, with `A` and `B` for their identifiers.
async fn altered_by(db: &TestDb, vault: &Vault, (a, b): (Id, Id), sql: &str) {
    db.execute("CREATE TABLE IF NOT EXISTS saved_s AS SELECT * FROM secret; CREATE TABLE IF NOT EXISTS saved_v AS SELECT * FROM secret_version; CREATE TABLE IF NOT EXISTS saved_a AS SELECT * FROM secret_account").await;
    db.execute(
        &sql.replace("$A", &format!("'{a}'"))
            .replace("$B", &format!("'{b}'")),
    )
    .await;
    let checked = vault.check(ROOT).await.unwrap();
    assert!(checked.altered >= 1, "not detected: {sql}");
    assert!(checked.first_altered.contains(&a), "{sql}");
    db.execute(
        "DELETE FROM secret_account; DELETE FROM secret_version; DELETE FROM secret;
         INSERT INTO secret SELECT * FROM saved_s;
         INSERT INTO secret_version SELECT * FROM saved_v;
         INSERT INTO secret_account SELECT * FROM saved_a",
    )
    .await;
    assert_eq!(
        vault.check(ROOT).await.unwrap().altered,
        0,
        "restored: {sql}"
    );
}

#[test]
fn rows_altered_by_hand_are_refused() {
    block_on(async {
        let Some(db) = TestDb::create("rows_altered_by_hand").await else {
            return;
        };
        let (vault, _) = open(&db).await;
        let a = vault.create(ROOT, scope("a"), &secret("a1")).await.unwrap();
        vault.add_version(ROOT, a, &secret("a2")).await.unwrap();
        let b = vault.create(ROOT, scope("b"), &secret("b1")).await.unwrap();
        vault.add_version(ROOT, b, &secret("b2")).await.unwrap();
        for sql in [
            // A destination, the account, a group, redirected.
            "UPDATE secret SET sheet = replace(convert_from(sheet, 'UTF8'), 'srv1', 'evil')::bytea WHERE id = $A",
            "UPDATE secret SET sheet = replace(convert_from(sheet, 'UTF8'), '03030303', '04040404')::bytea WHERE id = $A",
            // A space: same meaning, other bytes.
            "UPDATE secret SET sheet = sheet || ' '::bytea WHERE id = $A",
            "UPDATE secret SET tag = set_byte(tag, 0, get_byte(tag, 0) # 1) WHERE id = $A",
            // The sheet, tag included, of another secret.
            "UPDATE secret s SET sheet = o.sheet, tag = o.tag FROM secret o WHERE s.id = $A AND o.id = $B",
            // Each part of a ciphertext: header, data key, secret.
            "UPDATE secret_version SET sealed = set_byte(sealed, 0, 2) WHERE secret = $A AND version = 2",
            "UPDATE secret_version SET sealed = set_byte(sealed, 5, get_byte(sealed, 5) # 1) WHERE secret = $A AND version = 1",
            "UPDATE secret_version SET sealed = set_byte(sealed, 40, get_byte(sealed, 40) # 1) WHERE secret = $A AND version = 1",
            "UPDATE secret_version SET sealed = set_byte(sealed, 90, get_byte(sealed, 90) # 1) WHERE secret = $A AND version = 1",
            // The version of another sheet, or the former one renumbered.
            "UPDATE secret_version v SET sealed = o.sealed FROM secret_version o WHERE v.secret = $A AND v.version = 2 AND o.secret = $B AND o.version = 2",
            "UPDATE secret_version v SET sealed = o.sealed FROM secret_version o WHERE v.secret = $A AND v.version = 2 AND o.secret = $A AND o.version = 1",
            // Back to the former version by deleting the last one, or a
            // version the sheet does not know.
            "DELETE FROM secret_version WHERE secret = $A AND version = 2",
            "INSERT INTO secret_version SELECT secret, 3, kid, sealed FROM secret_version WHERE secret = $A AND version = 2",
            // The index of the accounts sends another account to the sheet.
            "INSERT INTO secret_account VALUES ('00000000-0000-0000-0000-000000000009', 'admin', $A, 1)",
            "DELETE FROM secret_account WHERE secret = $A",
        ] {
            altered_by(&db, &vault, (a, b), sql).await;
        }

        // An altered sheet cannot be used, and the listing says so.
        db.execute("UPDATE secret SET sheet = sheet || ' '::bytea")
            .await;
        refused(vault.show(a).await, "VLT-E009");
        refused(vault.add_version(ROOT, a, &secret("a3")).await, "VLT-E009");
        refused(vault.disable(ROOT, a).await, "VLT-E009");
        assert!(
            vault
                .list(None)
                .await
                .unwrap()
                .iter()
                .all(|s| s.sheet.is_none())
        );
        db.drop_database().await;
    });
}

/// An altered sheet does not stop a rotation: the others move, it stays,
/// and its key is kept until it is repaired.
#[test]
fn an_altered_sheet_keeps_its_key() {
    block_on(async {
        let Some(db) = TestDb::create("an_altered_sheet_keeps_its_key").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        let a = vault.create(ROOT, scope("a"), &secret("a")).await.unwrap();
        vault.create(ROOT, scope("b"), &secret("b")).await.unwrap();
        db.execute(&format!(
            "UPDATE secret SET sheet = sheet || ' '::bytea WHERE id = '{a}'"
        ))
        .await;
        common::give(&vault, Purpose::RotateKey {}, &shares[..3])
            .await
            .unwrap();
        vault.rewrap_all().await.unwrap();
        let status = vault.status().await.unwrap();
        assert_eq!(status.retiring_keys, 1);
        assert_eq!(vault.check(ROOT).await.unwrap().first_altered, [a]);
        db.execute(&format!(
            "UPDATE secret SET sheet = substring(sheet FOR length(sheet) - 1) WHERE id = '{a}'"
        ))
        .await;
        vault.rewrap_all().await.unwrap();
        assert_eq!(vault.status().await.unwrap().retiring_keys, 0);
        assert_eq!(vault.check(ROOT).await.unwrap().altered, 0);
        db.drop_database().await;
    });
}

/// Versions added at once: numbered one after the other, none lost.
#[test]
fn concurrent_versions() {
    block_on(async {
        let Some(db) = TestDb::create("concurrent_versions").await else {
            return;
        };
        let (vault, _) = open(&db).await;
        let vault = std::sync::Arc::new(vault);
        let id = vault
            .create(ROOT, scope("a"), &secret("one"))
            .await
            .unwrap();
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let vault = std::sync::Arc::clone(&vault);
                tokio::spawn(
                    async move { vault.add_version(ROOT, id, &secret("x")).await.unwrap() },
                )
            })
            .collect();
        let mut numbers = Vec::new();
        for task in tasks {
            numbers.push(task.await.unwrap());
        }
        numbers.sort_unstable();
        assert_eq!(numbers, (2..=9).collect::<Vec<u32>>());
        assert_eq!(vault.check(ROOT).await.unwrap().altered, 0);
        db.drop_database().await;
    });
}
