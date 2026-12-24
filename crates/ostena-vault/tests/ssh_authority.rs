//! The authority of the SSH certificates and their sheets (ADR-0038,
//! section 11).

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic, reason = "test helpers")]

mod common;

use common::{
    ROOT, TestDb, block_on, give, open, refused, scope, secret, ssh_scope, unseal, vault,
};
use ostena_vault::vault::{Outcome, Purpose};

const ROWS: &str = "SELECT count(*) FROM ssh_authority";

#[test]
fn the_authority_outlives_the_master_key() {
    block_on(async {
        let Some(db) = TestDb::create("ssh_rotation").await else {
            return;
        };
        let sealed = vault(&db).await;
        // Nothing shown that no key authenticates.
        refused(sealed.ssh_authority().await, "VLT-E001");
        assert_eq!(db.number(ROWS).await, 0);
        sealed.stop().await;
        let (vault, shares) = open(&db).await;
        let line = vault.ssh_authority().await.unwrap();
        assert!(line.starts_with("ecdsa-sha2-nistp256 "), "{line}");
        assert!(line.contains(" ostena-vault-"), "{line}");
        let id = vault.create(ROOT, ssh_scope("svc"), &secret("")).await;
        id.unwrap();
        let turn = Purpose::RotateKey {};
        let outcome = give(&vault, turn, &shares[..3]).await.unwrap();
        assert!(matches!(outcome, Outcome::Rotated(_)));
        assert_eq!(vault.ssh_authority().await.unwrap(), line);
        // The former master key protects nothing any more.
        vault.rewrap_all().await.unwrap();
        let keys = "SELECT count(*) FROM master_key";
        assert_eq!(db.number(keys).await, 1);
        vault.seal(ROOT).await;
        refused(vault.ssh_authority().await, "VLT-E001");
        unseal(&vault, &shares).await;
        assert_eq!(vault.ssh_authority().await.unwrap(), line);
        assert_eq!(db.number(ROWS).await, 1);
        vault.stop().await;
        drop(vault);
        db.drop_database().await;
    });
}

/// Who writes in the database does not choose what the targets trust.
#[test]
fn an_altered_authority_opens_nothing() {
    block_on(async {
        let Some(db) = TestDb::create("ssh_altered").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        let line = vault.ssh_authority().await.unwrap();
        vault.seal(ROOT).await;
        let unsealed = async || give(&vault, Purpose::Unseal {}, &shares[..3]).await;
        db.execute(
            "CREATE TABLE kept AS SELECT * FROM ssh_authority;
             UPDATE ssh_authority SET public = (SELECT public FROM audit_signing_key)",
        )
        .await;
        refused(unsealed().await, "VLT-E009");
        // The key of the journal in its place: sealed for another use.
        db.execute("UPDATE ssh_authority SET sealed = (SELECT sealed FROM audit_signing_key)")
            .await;
        refused(unsealed().await, "VLT-E009");
        db.execute("DELETE FROM ssh_authority; INSERT INTO ssh_authority SELECT * FROM kept")
            .await;
        unseal(&vault, &shares).await;
        assert_eq!(vault.ssh_authority().await.unwrap(), line);

        // Removed while sheets need it: not drawn again in silence.
        let sheet = vault.create(ROOT, ssh_scope("svc"), &secret("")).await;
        vault.seal(ROOT).await;
        db.execute("DELETE FROM ssh_authority").await;
        refused(unsealed().await, "VLT-E009");
        db.execute("INSERT INTO ssh_authority SELECT * FROM kept")
            .await;
        unseal(&vault, &shares).await;
        vault.disable(ROOT, sheet.unwrap()).await.unwrap();
        vault.stop().await;
        drop(vault);
        db.drop_database().await;
    });
}

#[test]
fn a_sheet_for_ssh_holds_no_secret() {
    block_on(async {
        let Some(db) = TestDb::create("ssh_sheet").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        let create = async |scope, value: &str| vault.create(ROOT, scope, &secret(value)).await;
        refused(create(ssh_scope("svc"), "x").await, "VLT-E021");
        refused(create(scope("svc"), "").await, "VLT-E021");
        let id = create(ssh_scope("svc"), "").await.unwrap();
        // One of each type for an account.
        create(scope("svc"), "x").await.unwrap();
        refused(create(ssh_scope("svc"), "").await, "VLT-E023");
        refused(create(scope("svc"), "x").await, "VLT-E023");
        refused(vault.add_version(ROOT, id, &secret("x")).await, "VLT-E021");
        let shown = vault.show(id).await.unwrap();
        assert_eq!((shown.sheet.current_version, shown.versions.len()), (0, 0));
        let checked = async || {
            let c = vault.check(ROOT).await.unwrap();
            (c.secrets, c.versions, c.altered)
        };
        assert_eq!(checked().await, (2, 1, 0));

        // A new master key takes it along.
        give(&vault, Purpose::RotateKey {}, &shares[..3])
            .await
            .unwrap();
        vault.rewrap_all().await.unwrap();
        assert_eq!(checked().await, (2, 1, 0));
        // The index says another type than the sheet.
        let kinds = "UPDATE secret_account SET kind = 3 - kind;";
        db.execute(&format!(
            "ALTER TABLE secret_account DROP CONSTRAINT secret_account_pkey; {kinds}"
        ))
        .await;
        // Neither is counted as opened.
        assert_eq!(checked().await, (2, 0, 2));
        db.execute(kinds).await;
        vault.disable(ROOT, id).await.unwrap();
        assert_eq!(checked().await, (2, 1, 0));
        create(ssh_scope("svc"), "").await.unwrap();
        vault.stop().await;
        drop(vault);
        db.drop_database().await;
    });
}
