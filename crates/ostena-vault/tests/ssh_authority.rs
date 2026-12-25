//! The authority of the SSH certificates, their sheets and its replacement
//! (ADR-0038, section 11).

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic, reason = "test helpers")]

mod common;

use std::time::Duration;

use common::targets::Fake;
use common::{
    ROOT, TestDb, block_on, give, init, open, refused, scope, secret, ssh_scope, unseal, vault,
    with_options,
};
use ostena_ssh::keys;
use ostena_vault::sheet::{Method, Rotation};
use ostena_vault::ssh::replacement::{Access, Progress, Step};
use ostena_vault::vault::{Options, Outcome, Purpose, RotationOptions, Vault};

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
             -- The P-256 half of the key of the journal: a valid key, not its own.
             UPDATE ssh_authority SET public =
                 (SELECT substr(public, octet_length(public) - 64) FROM audit_signing_key)",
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

// ---------------------------------------------------------- its replacement

/// The access of the sheet of `account`.
fn access(account: &str) -> Access {
    Access {
        server: ssh_scope(account).destinations.remove(0),
        account: account.into(),
    }
}

/// The fingerprints of the lines printed for the targets.
async fn printed(vault: &Vault) -> Vec<String> {
    let lines = vault.ssh_authority().await.unwrap();
    lines
        .lines()
        .map(|l| keys::fingerprint(&keys::parse_public_line(l).unwrap()))
        .collect()
}

fn trust(target: &Fake, account: &str, authorities: &[String]) {
    let mut state = target.state();
    state.trusts.retain(|(a, _)| a.account != account);
    state.trusts.push((access(account), authorities.to_vec()));
}

async fn progress(vault: &Vault) -> Progress {
    vault.ssh_replacement(0).await.unwrap()
}

#[test]
#[expect(clippy::too_many_lines, reason = "one replacement, step by step")]
fn the_authority_is_replaced_without_an_access_lost() {
    block_on(async {
        let Some(db) = TestDb::create("ssh_replaced").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        for account in ["svc", "root"] {
            let made = vault.create(ROOT, ssh_scope(account), &secret("")).await;
            made.unwrap();
        }
        let first = printed(&vault).await;
        let targets = Fake::default();
        for account in ["svc", "root"] {
            trust(&targets, account, &first);
        }
        // Nothing to do before the start.
        let probe =
            async |vault: &Vault, account| vault.ssh_probe(ROOT, &targets, access(account)).await;
        refused(probe(&vault, "svc").await, "VLT-E021");
        refused(vault.ssh_switch(ROOT).await, "VLT-E021");
        refused(vault.ssh_revert(ROOT).await, "VLT-E021");
        refused(vault.ssh_withdraw(ROOT, &first[0]).await, "VLT-E021");
        refused(vault.ssh_cancel(ROOT).await, "VLT-E021");
        assert_eq!(progress(&vault).await.step, Step::None);

        // Prepared: the former one still comes first, and signs.
        let new = vault.ssh_prepare(ROOT).await.unwrap();
        refused(vault.ssh_prepare(ROOT).await, "VLT-E021");
        let both = vec![first[0].clone(), new.clone()];
        assert_eq!(printed(&vault).await, both);
        refused(vault.ssh_switch(ROOT).await, "VLT-E036");
        // A target that has the new line only in part.
        trust(&targets, "svc", &both);
        assert!(probe(&vault, "svc").await.unwrap().new);
        let seen = probe(&vault, "root").await.unwrap();
        assert!(seen.former && !seen.new);
        refused(vault.ssh_switch(ROOT).await, "VLT-E036");
        // One that lost the former one: a return would cut it.
        trust(&targets, "root", &both[1..]);
        assert!(!probe(&vault, "root").await.unwrap().former);
        refused(vault.ssh_switch(ROOT).await, "VLT-E036");
        trust(&targets, "root", &both);
        probe(&vault, "root").await.unwrap();
        // Not reached: what was known of it is kept.
        targets.state().trusts.clear();
        refused(probe(&vault, "root").await, "VLT-E034");
        refused(probe(&vault, "nobody").await, "VLT-E021");

        // The confirmations outlive a stop, and a new master key.
        vault.seal(ROOT).await;
        unseal(&vault, &shares).await;
        give(&vault, Purpose::RotateKey {}, &shares[..3])
            .await
            .unwrap();
        vault.rewrap_all().await.unwrap();
        assert_eq!(db.number("SELECT count(*) FROM master_key").await, 1);
        assert_eq!(progress(&vault).await.step, Step::Prepared);

        refused(vault.ssh_withdraw(ROOT, &first[0]).await, "VLT-E021");
        vault.ssh_switch(ROOT).await.unwrap();
        refused(vault.ssh_switch(ROOT).await, "VLT-E021");
        refused(vault.ssh_cancel(ROOT).await, "VLT-E021");
        let turned = vec![new.clone(), first[0].clone()];
        assert_eq!(printed(&vault).await, turned);
        // And back.
        vault.ssh_revert(ROOT).await.unwrap();
        assert_eq!(printed(&vault).await, both);
        vault.ssh_switch(ROOT).await.unwrap();

        // A sheet created since: its target has to be looked at too, before
        // either end.
        let late = vault.create(ROOT, ssh_scope("late"), &secret("")).await;
        refused(vault.ssh_revert(ROOT).await, "VLT-E036");
        refused(vault.ssh_withdraw(ROOT, &first[0]).await, "VLT-E036");
        vault.disable(ROOT, late.unwrap()).await.unwrap();
        // A certificate signed just before the switch may still serve.
        let released = "INSERT INTO released_grant (jti, agent, released_at, keep_until)
             SELECT gen_random_uuid(), gen_random_uuid(), clock_timestamp() - interval '1 minute',
                    clock_timestamp() + interval '1 hour'";
        db.execute(released).await;
        refused(vault.ssh_withdraw(ROOT, &first[0]).await, "VLT-E036");
        let wait = progress(&vault).await.wait_secs;
        assert!((200..=300).contains(&wait), "{wait}");
        db.execute("UPDATE released_grant SET released_at = released_at - interval '5 minutes'")
            .await;
        // The one in use is never the one withdrawn.
        refused(vault.ssh_withdraw(ROOT, &new).await, "VLT-E021");
        vault.ssh_withdraw(ROOT, &first[0]).await.unwrap();
        assert_eq!(printed(&vault).await, [new.as_str()]);
        refused(vault.ssh_revert(ROOT).await, "VLT-E021");
        for table in ["ssh_replacement", "ssh_confirmation"] {
            let count = format!("SELECT count(*) FROM {table}");
            assert_eq!(db.number(&count).await, 0, "{table}");
        }
        assert_eq!(db.number(ROWS).await, 1);
        vault.seal(ROOT).await;
        unseal(&vault, &shares).await;
        assert_eq!(printed(&vault).await, [new.as_str()]);

        // Another one, given up: nothing of the last one counts for it.
        let next = vault.ssh_prepare(ROOT).await.unwrap();
        let now = progress(&vault).await;
        assert!(now.accesses.iter().all(|(_, seen)| seen.is_none()));
        assert_eq!(vault.ssh_cancel(ROOT).await.unwrap(), next);
        assert_eq!(printed(&vault).await, [new.as_str()]);

        let events = "SELECT string_agg(event, ' ' ORDER BY seq) FROM audit_record
                       WHERE event LIKE 'vault.ssh_a%'";
        let (prepared, checked, switched, destroyed) = (
            "vault.ssh_authority_prepared",
            "vault.ssh_access_checked",
            "vault.ssh_authority_switched",
            "vault.ssh_authority_destroyed",
        );
        let expected = [
            "vault.ssh_authority_created",
            prepared,
            checked,
            checked,
            checked,
            checked,
            switched,
            switched,
            switched,
            destroyed,
            prepared,
            destroyed,
        ];
        assert_eq!(db.text(events).await, Some(expected.join(" ")));
        vault.stop().await;
        drop(vault);
        db.drop_database().await;
    });
}

/// A target that the vault does not reach: its file, brought by hand.
#[test]
fn a_file_confirms_every_account_of_its_machine() {
    block_on(async {
        let Some(db) = TestDb::create("ssh_file").await else {
            return;
        };
        let (vault, _) = open(&db).await;
        for account in ["svc", "root"] {
            let made = vault.create(ROOT, ssh_scope(account), &secret("")).await;
            made.unwrap();
        }
        let server = "srv1.corp.example:22";
        let before = vault.ssh_authority().await.unwrap();
        refused(vault.ssh_confirm(ROOT, server, &before).await, "VLT-E021");
        vault.ssh_prepare(ROOT).await.unwrap();
        let both = vault.ssh_authority().await.unwrap();
        refused(
            vault.ssh_confirm(ROOT, server, "# vide\n").await,
            "VLT-E021",
        );
        refused(vault.ssh_confirm(ROOT, "srv2:22", &both).await, "VLT-E021");
        let seen = vault.ssh_confirm(ROOT, server, &before).await.unwrap();
        assert!(seen.former && !seen.new);
        refused(vault.ssh_switch(ROOT).await, "VLT-E036");
        let file = format!("# autorités\n{both}\n");
        vault.ssh_confirm(ROOT, server, &file).await.unwrap();
        let now = progress(&vault).await;
        assert_eq!((now.total, now.accesses.len()), (2, 2));
        vault.ssh_switch(ROOT).await.unwrap();
        // Read again without the new line: no withdrawal any more.
        vault.ssh_confirm(ROOT, server, &before).await.unwrap();
        let former = now.in_use;
        refused(vault.ssh_withdraw(ROOT, &former).await, "VLT-E036");
        vault.ssh_confirm(ROOT, server, &file).await.unwrap();
        vault.ssh_withdraw(ROOT, &former).await.unwrap();
        vault.stop().await;
        drop(vault);
        db.drop_database().await;
    });
}

/// The machine of a rotation trusts the authority too.
#[test]
fn a_rotation_over_ssh_is_an_access() {
    block_on(async {
        let Some(db) = TestDb::create("ssh_rotation_access").await else {
            return;
        };
        let options = Options {
            rotation: Some(RotationOptions {
                keep: Duration::from_hours(1),
                retry: Duration::from_secs(1),
            }),
            ..Options::default()
        };
        let vault = with_options(&db, options).await;
        let shares = init(&vault).await;
        unseal(&vault, &shares).await;
        let id = vault.create(ROOT, scope("svc"), &secret("x")).await;
        let rotation = Rotation {
            method: Method::Linux {
                server: access("svc").server,
                user: "ostena-rotation".into(),
            },
            every_days: None,
            after_session: true,
            length: 32,
            alphanumeric: false,
        };
        assert_eq!(progress(&vault).await.total, 0);
        let set = vault.rotation_set(ROOT, id.unwrap(), rotation).await;
        set.unwrap();
        vault.ssh_prepare(ROOT).await.unwrap();
        let now = progress(&vault).await;
        assert_eq!(now.accesses, [(access("ostena-rotation"), None)]);
        refused(vault.ssh_switch(ROOT).await, "VLT-E036");
        vault.stop().await;
        drop(vault);
        db.drop_database().await;
    });
}

/// Neither a row changed behind the vault nor a journal that refuses makes a
/// step pass.
#[test]
fn a_replacement_is_not_forged_nor_done_in_silence() {
    block_on(async {
        let Some(db) = TestDb::create("ssh_forged").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        vault
            .create(ROOT, ssh_scope("svc"), &secret(""))
            .await
            .unwrap();
        let first = printed(&vault).await;
        // No record, no act: before the step, whole.
        let block = "CREATE FUNCTION no_record() RETURNS trigger LANGUAGE plpgsql AS
                     $$BEGIN RAISE EXCEPTION 'refused'; END$$;
                     CREATE TRIGGER no_record BEFORE INSERT ON audit_record
                     FOR EACH ROW EXECUTE FUNCTION no_record()";
        let unblock = "DROP TRIGGER no_record ON audit_record; DROP FUNCTION no_record()";
        db.execute(block).await;
        refused(vault.ssh_prepare(ROOT).await, "VLT-E028");
        assert_eq!(printed(&vault).await, first);
        db.execute(unblock).await;
        let new = vault.ssh_prepare(ROOT).await.unwrap();
        let both = vault.ssh_authority().await.unwrap();
        let server = "srv1.corp.example:22";
        let file = async |text: &str| vault.ssh_confirm(ROOT, server, text).await;
        file(&both).await.unwrap();

        // A confirmation altered counts for nothing.
        db.execute("UPDATE ssh_confirmation SET tag = decode(repeat('00', 32), 'hex')")
            .await;
        refused(vault.ssh_switch(ROOT).await, "VLT-E036");
        file(&both).await.unwrap();
        // The state says who signs: neither changed nor removed.
        db.execute("CREATE TABLE kept AS SELECT * FROM ssh_replacement")
            .await;
        for forged in [
            "UPDATE ssh_replacement SET state = convert_to(replace(convert_from(state, 'UTF8'),
                 '\"switched\":false', '\"switched\":true'), 'UTF8')",
            "DELETE FROM ssh_replacement",
        ] {
            db.execute(forged).await;
            refused(vault.ssh_authority().await, "VLT-E009");
            refused(vault.ssh_switch(ROOT).await, "VLT-E009");
            db.execute(
                "DELETE FROM ssh_replacement; INSERT INTO ssh_replacement SELECT * FROM kept",
            )
            .await;
        }
        db.execute(block).await;
        refused(vault.ssh_switch(ROOT).await, "VLT-E028");
        db.execute(unblock).await;
        assert_eq!(printed(&vault).await[0], first[0]);
        vault.ssh_switch(ROOT).await.unwrap();
        db.execute(block).await;
        refused(vault.ssh_withdraw(ROOT, &first[0]).await, "VLT-E028");
        db.execute(unblock).await;
        // Still there: the return is possible.
        vault.ssh_revert(ROOT).await.unwrap();
        vault.ssh_switch(ROOT).await.unwrap();
        vault.ssh_withdraw(ROOT, &first[0]).await.unwrap();
        vault.seal(ROOT).await;
        unseal(&vault, &shares).await;
        assert_eq!(printed(&vault).await, [new]);
        vault.stop().await;
        drop(vault);
        db.drop_database().await;
    });
}
