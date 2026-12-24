//! The sealed journal (ADR-0038, section 9): what each act records, what
//! happens when it cannot be recorded, and what an altered chain does to
//! the vault and to the auditor.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use common::{
    ROOT, TestDb, block_on, give, init, open, refused, scope, secret, typed, unseal, vault,
    with_options,
};
use ostena_audit::names::{Directory, resolved, write_header};
use ostena_audit::{
    ActorKind, Options as VerifyOptions, Outcome, Record, Report, TrustedKeys, Value, verify_export,
};
use ostena_crypto::hybrid::key_file;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki;
use ostena_crypto::sealed::{RootSecret, Sharing};
use ostena_crypto::vault::{Binding, MasterKey};
use ostena_vault::VaultError;
use ostena_vault::journal::Actor;
use ostena_vault::journal::export::Writer;
use ostena_vault::vault::{Options, Outcome as Done, Purpose, Vault};

const UNSEAL: Purpose = Purpose::Unseal {};
const ROTATE: Purpose = Purpose::RotateKey {};
const CONFIRM: Purpose = Purpose::RekeyConfirm {};
const REKEY: Purpose = Purpose::Rekey {
    shares: 3,
    threshold: 2,
};

/// Every record, decoded, in order.
async fn records(db: &TestDb) -> Vec<Record> {
    let pool = db.pool().await;
    let bodies: Vec<Vec<u8>> = sqlx::query_scalar("SELECT body FROM audit_record ORDER BY seq")
        .fetch_all(&pool)
        .await
        .unwrap();
    pool.close().await;
    bodies.iter().map(|b| Record::decode(b).unwrap()).collect()
}

async fn names(db: &TestDb) -> Vec<String> {
    records(db).await.into_iter().map(|r| r.event).collect()
}

/// The records of `kind`.
fn all<'a>(records: &'a [Record], kind: &str) -> Vec<&'a Record> {
    records.iter().filter(|r| r.event == kind).collect()
}

/// An export, as the command line writes it.
async fn export(vault: &Vault, from_head: Option<u64>) -> Vec<u8> {
    let start = vault.export_start(ROOT, from_head, false).await.unwrap();
    let mut writer = Writer::new(Vec::new(), &start).unwrap();
    let mut after = start.after;
    loop {
        let page = vault.export_page(after, start.through).await.unwrap();
        let Some(last) = page.last() else { break };
        after = last.at;
        writer.page(&page).unwrap();
    }
    assert_eq!(after.seq, start.through.seq);
    writer.finish().unwrap()
}

/// The keys an auditor noted at the ceremony.
async fn trusted(vault: &Vault) -> TrustedKeys {
    let text = vault.journal_status().await.unwrap().public_key.unwrap();
    let mut keys = TrustedKeys::new();
    if key_file::is_public(&text) {
        keys.insert(key_file::decode_public(&text).unwrap())
    } else {
        keys.insert(pki::decode_public_key(&text).unwrap())
    }
    .unwrap();
    keys
}

/// The P-256 key a former version drew at the first unsealing, in a vault
/// not opened yet.
async fn former_key(db: &TestDb, shares: &[String]) {
    let sharing = Sharing::vault(5, 3).unwrap();
    let shares: Vec<_> = shares[..3]
        .iter()
        .map(|s| sharing.parse(&secret(s)).unwrap())
        .collect();
    let root = RootSecret::combine_shared(sharing, &shares).unwrap();
    let pool = db.pool().await;
    let (id, sealed): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT uuid_send(vault.id), sealed FROM vault, sealed_master_key")
            .fetch_one(&pool)
            .await
            .unwrap();
    let vault: [u8; 16] = id.try_into().unwrap();
    let master = MasterKey::open(&sealed, &root, vault).unwrap();
    let (key, pkcs8) = SigningKey::generate().unwrap();
    let binding = Binding {
        vault,
        secret: [0; 16],
        version: 1,
        kind: 0xff,
    };
    sqlx::query("INSERT INTO audit_signing_key (public, kid, sealed) VALUES ($1, $2, $3)")
        .bind(key.verifying_key().to_bytes().to_vec())
        .bind(master.kid().to_vec())
        .bind(master.seal(&pkcs8, &binding).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
}

fn verify(export: &[u8], keys: TrustedKeys) -> Report {
    verify_export(export, keys, VerifyOptions::default()).unwrap()
}

async fn verified(vault: &Vault) -> Report {
    verify(&export(vault, None).await, trusted(vault).await)
}

/// Makes every new record fail, as a full disk or a lost privilege would.
async fn block_records(db: &TestDb) {
    db.execute(
        "CREATE FUNCTION no_record() RETURNS trigger LANGUAGE plpgsql AS
           $$ BEGIN RAISE EXCEPTION 'disk full'; END; $$;
         CREATE TRIGGER no_record BEFORE INSERT ON audit_record
           FOR EACH ROW EXECUTE FUNCTION no_record()",
    )
    .await;
}

async fn unblock_records(db: &TestDb) {
    db.execute("DROP TRIGGER no_record ON audit_record").await;
}

/// Who acted, and how it ended.
fn who_and_how(records: &[Record]) {
    for r in records {
        let own = matches!(
            r.event.as_str(),
            "audit.chain_started"
                | "audit.signing_started"
                | "vault.started"
                | "vault.stopped"
                | "vault.master_destroyed"
                | "vault.authority_created"
                | "vault.ssh_authority_created"
        );
        let kind = if own {
            ActorKind::Core
        } else {
            ActorKind::Admin
        };
        assert_eq!(r.actor_kind, kind, "{}", r.event);
        let refusal = r.event == "vault.share_refused";
        assert_eq!(r.outcome == Outcome::Refused, refusal, "{}", r.event);
    }
}

/// Neither a secret nor a share, nor the digest of one.
fn nothing_secret(records: &[Record], hidden: &[String]) {
    for r in records {
        let body = r.encode().unwrap();
        let holds = |what: &[u8]| body.windows(what.len()).any(|w| w == what);
        for text in hidden {
            assert!(!holds(text.as_bytes()), "{}", r.event);
            let digest = ostena_crypto::sha256::digest(text.as_bytes());
            assert!(!holds(&digest[..]), "{}", r.event);
        }
    }
}

/// The creation of the sheet of `svc-a` by uid 1234, with its names: they are
/// not in the chain.
async fn the_sheet_names_nobody(db: &TestDb, records: &[Record]) -> Record {
    // Neither the account nor the administrator is in the chain
    // (ADR-0036): what opens their references is beside it.
    let created = all(records, "vault.sheet_created")[0];
    for name in ["svc-a", "uid:1234"] {
        nothing_secret(records, &[name.to_owned()]);
    }
    assert!(ostena_audit::names::actor_reference(&created.actor).is_some());
    let created = db.named(created).await;
    assert_eq!(created.actor, "uid:1234");
    assert_eq!(created.field("account"), Some(&Value::Text("svc-a".into())));
    created
}

#[test]
fn each_act_is_recorded_and_the_export_verifies() {
    block_on(async {
        let Some(db) = TestDb::create("each_act_is_recorded").await else {
            return;
        };
        let by = Actor::Admin(1234);
        let vault = vault(&db).await;
        let (_, shares) = vault.init(by, 5, 3, false).await.unwrap();
        let shares = typed(&shares);
        // Sealed: chained, not signed.
        assert_eq!(db.number("SELECT count(*) FROM audit_head").await, 0);
        refused(
            vault.submit(by, UNSEAL, &secret("mistyped")).await,
            "VLT-E019",
        );
        vault.submit(by, UNSEAL, &secret(&shares[0])).await.unwrap();
        assert!(vault.cancel_entry(by).await);
        for share in &shares[..3] {
            vault.submit(by, UNSEAL, &secret(share)).await.unwrap();
        }
        let id = vault
            .create(by, scope("svc-a"), &secret("canary-one"))
            .await
            .unwrap();
        vault
            .add_version(by, id, &secret("canary-two"))
            .await
            .unwrap();
        vault.check(by).await.unwrap();
        for share in &shares[..3] {
            vault.submit(by, ROTATE, &secret(share)).await.unwrap();
        }
        vault.rewrap_all().await.unwrap();
        give(&vault, REKEY, &shares[..3]).await.unwrap();
        vault.rekey_cancel(by).await.unwrap();
        let Done::NewShares(new) = give(&vault, REKEY, &shares[1..4]).await.unwrap() else {
            unreachable!()
        };
        let new = typed(&new);
        give(&vault, CONFIRM, &new[..2]).await.unwrap();
        vault.disable(by, id).await.unwrap();

        // Every record is under a head while the vault is open.
        let status = vault.journal_status().await.unwrap();
        assert_eq!(status.covered_seq, status.last_seq);
        let keys = trusted(&vault).await;
        let report = verify(&export(&vault, None).await, keys.clone());
        assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
        assert_eq!(report.covered_seq, report.last_seq);

        assert!(vault.seal(by).await);
        vault.stop().await;
        // The closing heads: sealed with the signer, stopped without.
        let report = verify(&export(&vault, None).await, keys);
        assert!(report.errors == 0 && report.exit_code() == 2, "{report:?}");

        let records = records(&db).await;
        let list: Vec<&str> = records.iter().map(|r| r.event.as_str()).collect();
        let share = "vault.share_given";
        let expected = [
            "audit.chain_started",
            "vault.started",
            "vault.initialised",
            "vault.share_refused",
            share,
            "vault.entry_erased",
            share,
            share,
            "vault.unsealed",
            "audit.signing_started",
            "vault.authority_created",
            "vault.ssh_authority_created",
            "vault.sheet_created",
            "vault.version_added",
            "vault.checked",
            share,
            share,
            "vault.master_rotated",
            "vault.master_destroyed",
            share,
            share,
            "vault.rekey_started",
            "vault.rekey_cancelled",
            share,
            share,
            "vault.rekey_started",
            share,
            "vault.rekey_confirmed",
            "vault.sheet_disabled",
            "audit.exported",
            "vault.sealed",
            "vault.stopped",
            "audit.exported",
        ];
        assert_eq!(list, expected);

        who_and_how(&records);
        let created = the_sheet_names_nobody(&db, &records).await;
        assert_eq!(created.field("sheet_id"), Some(&Value::Uuid(id.to_bytes())));

        let canaries = ["canary-one".to_owned(), "canary-two".to_owned()];
        nothing_secret(&records, &[&canaries[..], &shares, &new].concat());
        db.drop_database().await;
    });
}

#[test]
fn no_record_no_act() {
    block_on(async {
        let Some(db) = TestDb::create("no_record_no_act").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        let id = vault.create(ROOT, scope("a"), &secret("a1")).await.unwrap();
        for share in &shares[..2] {
            vault.submit(ROOT, REKEY, &secret(share)).await.unwrap();
        }
        let before = names(&db).await;
        let master = vault.status().await.unwrap().master_key;
        block_records(&db).await;

        // Granting: nothing is done.
        refused(
            vault.create(ROOT, scope("b"), &secret("b")).await,
            "VLT-E028",
        );
        refused(vault.add_version(ROOT, id, &secret("a2")).await, "VLT-E028");
        refused(vault.check(ROOT).await, "VLT-E028");
        refused(vault.export_start(ROOT, None, false).await, "VLT-E028");
        refused(
            vault.submit(ROOT, REKEY, &secret(&shares[2])).await,
            "VLT-E028",
        );
        assert!(!vault.status().await.unwrap().rekey_pending);
        // The shares given are recorded if possible, taken anyway.
        refused(give(&vault, ROTATE, &shares[..3]).await, "VLT-E028");
        let status = vault.status().await.unwrap();
        assert_eq!((status.master_key, status.retiring_keys), (master, 0));
        assert_eq!(status.secrets, 1);
        assert_eq!(db.number("SELECT count(*) FROM secret_version").await, 1);

        // Protective: done all the same.
        vault.disable(ROOT, id).await.unwrap();
        assert!(vault.seal(ROOT).await);
        assert_eq!(vault.status().await.unwrap().state, "sealed");
        refused(give(&vault, UNSEAL, &shares[..3]).await, "VLT-E028");
        assert_eq!(vault.status().await.unwrap().state, "sealed");
        assert_eq!(names(&db).await, before);

        // And a service that cannot record its start does not run.
        let other = Vault::new(db.pool().await, Options::default());
        refused(other.start().await, "VLT-E028");

        unblock_records(&db).await;
        unseal(&vault, &shares).await;
        let shown = vault.show(id).await.unwrap();
        assert!(shown.sheet.disabled);
        assert_eq!(shown.versions.len(), 1);
        assert_eq!(verified(&vault).await.exit_code(), 0);
        db.drop_database().await;
    });
}

/// The first ceremony too: no key without its record.
#[test]
fn an_initialisation_not_recorded_did_not_happen() {
    block_on(async {
        let Some(db) = TestDb::create("an_initialisation_not_recorded").await else {
            return;
        };
        let vault = vault(&db).await;
        block_records(&db).await;
        refused(vault.init(ROOT, 5, 3, false).await, "VLT-E028");
        assert_eq!(vault.status().await.unwrap().state, "uninitialised");
        unblock_records(&db).await;
        init(&vault).await;
        // Started again before the first unsealing: recorded as such.
        let (_, shares) = vault.init(ROOT, 5, 3, true).await.unwrap();
        unseal(&vault, &typed(&shares)).await;
        let records = records(&db).await;
        let restarts: Vec<_> = all(&records, "vault.initialised")
            .iter()
            .map(|r| r.field("restart").cloned())
            .collect();
        assert_eq!(
            restarts,
            [Some(Value::Bool(false)), Some(Value::Bool(true))]
        );
        assert_eq!(verified(&vault).await.exit_code(), 0);
        db.drop_database().await;
    });
}

/// The task dies between the act and its record: neither remains, and the
/// vault goes on.
#[test]
fn stopped_between_the_act_and_its_record() {
    block_on(async {
        let Some(db) = TestDb::create("stopped_between").await else {
            return;
        };
        let (vault, _) = open(&db).await;
        let vault = Arc::new(vault);
        let before = names(&db).await;
        let lock = db.lock_journal().await;
        let task = tokio::spawn({
            let vault = Arc::clone(&vault);
            async move { vault.create(ROOT, scope("a"), &secret("a")).await }
        });
        // The sheet is written, its record waits.
        lock.wait_for_a_record().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        lock.release().await;

        vault.create(ROOT, scope("a"), &secret("a")).await.unwrap();
        assert_eq!(vault.status().await.unwrap().secrets, 1);
        let after = names(&db).await;
        assert_eq!(after.len(), before.len() + 1);
        assert_eq!(verified(&vault).await.exit_code(), 0);
        db.drop_database().await;
    });
}

/// A record rewritten in the database, hash included: the auditor sees it,
/// and so does the next unsealing when no head covered it yet.
#[test]
fn a_tampered_record() {
    block_on(async {
        let Some(db) = TestDb::create("a_tampered_record").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        vault.create(ROOT, scope("a"), &secret("a")).await.unwrap();
        let keys = trusted(&vault).await;
        assert!(vault.seal(ROOT).await);
        // Not under a head: a refused share, then another record.
        refused(vault.submit(ROOT, UNSEAL, &secret("bad")).await, "VLT-E019");
        vault
            .submit(ROOT, UNSEAL, &secret(&shares[0]))
            .await
            .unwrap();
        let records = records(&db).await;
        let mut forged = all(&records, "vault.share_refused")[0].clone();
        forged.actor = "uid:9".into();
        let body = forged.encode().unwrap();
        let hex = |b: &[u8]| {
            b.iter().fold(String::new(), |mut s, b| {
                write!(s, "{b:02x}").unwrap();
                s
            })
        };
        db_admin(
            &db,
            &format!(
                "UPDATE audit_record SET body = '\\x{}', hash = '\\x{}' WHERE seq = {}",
                hex(&body),
                hex(&ostena_audit::record_hash(&body)),
                forged.seq
            ),
        )
        .await;

        let report = verify(&export(&vault, None).await, keys.clone());
        assert_eq!(report.exit_code(), 1, "{:?}", report.findings);

        // Opening is a granting act: refused until an administrator says so.
        vault
            .submit(ROOT, UNSEAL, &secret(&shares[1]))
            .await
            .unwrap();
        let e = vault.submit(ROOT, UNSEAL, &secret(&shares[2])).await;
        refused(e, "VLT-E029");
        assert_eq!(vault.status().await.unwrap().state, "sealed");
        // Too late a start does not cover the break.
        assert!(!vault.acknowledge_break(ROOT, forged.seq + 5).await.unwrap());
        refused(give(&vault, UNSEAL, &shares[..3]).await, "VLT-E029");
        assert!(!vault.acknowledge_break(ROOT, forged.seq).await.unwrap());
        unseal(&vault, &shares).await;
        vault.create(ROOT, scope("b"), &secret("b")).await.unwrap();
        // The break stays visible for ever.
        assert_eq!(verify(&export(&vault, None).await, keys).exit_code(), 1);
        db.drop_database().await;
    });
}

async fn db_admin(db: &TestDb, sql: &str) {
    db.execute(&format!(
        "ALTER TABLE audit_record DISABLE TRIGGER USER;
         ALTER TABLE audit_head DISABLE TRIGGER USER;
         ALTER TABLE audit_signing_key DISABLE TRIGGER USER;
         {sql};
         ALTER TABLE audit_record ENABLE TRIGGER USER;
         ALTER TABLE audit_head ENABLE TRIGGER USER;
         ALTER TABLE audit_signing_key ENABLE TRIGGER USER;"
    ))
    .await;
}

/// The end of the chain removed under a running vault, heads included: the
/// rest is authentic, but it is not what the vault wrote.
#[test]
fn a_chain_cut_under_the_running_vault() {
    block_on(async {
        let Some(db) = TestDb::create("a_chain_cut").await else {
            return;
        };
        let (vault, shares) = open(&db).await;
        let id = vault.create(ROOT, scope("a"), &secret("a")).await.unwrap();
        let noted = vault.journal_status().await.unwrap();
        db_admin(
            &db,
            &format!(
                "DELETE FROM audit_head WHERE record_seq = {0};
                 DELETE FROM audit_record WHERE seq = {0}",
                noted.last_seq
            ),
        )
        .await;
        refused(
            vault.create(ROOT, scope("b"), &secret("b")).await,
            "VLT-E029",
        );
        refused(vault.check(ROOT).await, "VLT-E029");
        // What protects still works.
        vault.disable(ROOT, id).await.unwrap();

        // Accepted by an administrator, the vault grants again.
        assert!(vault.acknowledge_break(ROOT, noted.last_seq).await.unwrap());
        vault.create(ROOT, scope("b"), &secret("b")).await.unwrap();
        // The auditor who kept the head sees what was removed.
        let head = ostena_audit::Head::from_text(&noted.head.unwrap()).unwrap();
        let bytes = export(&vault, None).await;
        let options = VerifyOptions {
            external_heads: vec![head],
            ..VerifyOptions::default()
        };
        let report = verify_export(&bytes[..], trusted(&vault).await, options).unwrap();
        assert!(report.has("AUD-E013"), "{:?}", report.findings);
        assert!(vault.seal(ROOT).await);
        unseal(&vault, &shares).await;
        db.drop_database().await;
    });
}

/// Records removed beneath a head that remains, while the service is down.
#[test]
fn a_chain_cut_beneath_its_head() {
    block_on(async {
        let Some(db) = TestDb::create("a_chain_cut_beneath").await else {
            return;
        };
        let (first, shares) = open(&db).await;
        first.create(ROOT, scope("a"), &secret("a")).await.unwrap();
        let keys = trusted(&first).await;
        first.stop().await;
        drop(first);
        db_admin(
            &db,
            "ALTER TABLE audit_head DROP CONSTRAINT audit_head_record_seq_fkey;
             DELETE FROM audit_record WHERE seq = (SELECT max(seq) FROM audit_record)",
        )
        .await;
        let second = vault(&db).await;
        refused(give(&second, UNSEAL, &shares[..3]).await, "VLT-E029");
        let report = verify(&export(&second, None).await, keys);
        assert_eq!(report.exit_code(), 1, "{:?}", report.findings);
        // The start took the place of the removed record: acknowledged from
        // there on, the vault opens again.
        let records = records(&db).await;
        let cut = all(&records, "vault.started")[1].seq;
        second.acknowledge_break(ROOT, cut).await.unwrap();
        unseal(&second, &shares).await;
        db.drop_database().await;
    });
}

/// Emptied tables, or a removed signing key, never pass for a new
/// installation.
#[test]
fn an_erased_journal_is_not_a_new_one() {
    block_on(async {
        let Some(db) = TestDb::create("an_erased_journal").await else {
            return;
        };
        let (first, shares) = open(&db).await;
        first.stop().await;
        db.execute(
            "CREATE TABLE kept AS SELECT * FROM audit_signing_key; DELETE FROM audit_signing_key",
        )
        .await;
        let second = vault(&db).await;
        refused(give(&second, UNSEAL, &shares[..3]).await, "VLT-E009");
        // Another public half is not accepted either.
        db_admin(
            &db,
            "INSERT INTO audit_signing_key SELECT * FROM kept;
             UPDATE audit_signing_key SET public = set_byte(public, 40, get_byte(public, 40) # 1)",
        )
        .await;
        refused(give(&second, UNSEAL, &shares[..3]).await, "VLT-E009");
        db_admin(&db, "DELETE FROM audit_head; DELETE FROM audit_record").await;
        let third = Vault::new(db.pool().await, Options::default());
        refused(third.start().await, "VLT-E029");
        db.drop_database().await;
    });
}

/// The signing key follows the master key, and only it: the heads before
/// and after a rotation verify with the same public key, across a restart.
#[test]
fn the_signing_key_survives_a_rotation() {
    block_on(async {
        let Some(db) = TestDb::create("the_signing_key_survives").await else {
            return;
        };
        let (first, shares) = open(&db).await;
        let public = first.journal_status().await.unwrap().public_key;
        give(&first, ROTATE, &shares[..3]).await.unwrap();
        first.rewrap_all().await.unwrap();
        assert_eq!(first.status().await.unwrap().retiring_keys, 0);
        first.stop().await;
        let second = vault(&db).await;
        unseal(&second, &shares).await;
        assert_eq!(second.journal_status().await.unwrap().public_key, public);
        assert_eq!(verified(&second).await.exit_code(), 0);
        db.drop_database().await;
    });
}

/// A vault of a former version keeps its P-256 key until an administrator
/// replaces it; the chain then goes on in double signature, across a
/// rotation and a restart, and never back (ADR-0044).
#[test]
fn a_former_signing_key_is_replaced_once() {
    block_on(async {
        let Some(db) = TestDb::create("a_former_signing_key_is_replaced").await else {
            return;
        };
        let first = vault(&db).await;
        let shares = init(&first).await;
        former_key(&db, &shares).await;
        refused(first.upgrade_signing_key(ROOT).await, "VLT-E001");
        unseal(&first, &shares).await;
        let mut keys = trusted(&first).await;
        let old = first.journal_status().await.unwrap();
        assert!(old.head.unwrap().starts_with("ostena-audit-head-v1:"));
        assert_eq!(verified(&first).await.exit_code(), 0);
        // The way back is open until then, and the key follows a rotation.
        give(&first, ROTATE, &shares[..3]).await.unwrap();
        first.rewrap_all().await.unwrap();

        // Not recorded, not replaced.
        block_records(&db).await;
        refused(first.upgrade_signing_key(ROOT).await, "VLT-E028");
        unblock_records(&db).await;
        let kept = first.journal_status().await.unwrap().public_key;
        assert_eq!(kept, old.public_key);

        first.upgrade_signing_key(ROOT).await.unwrap();
        let new = first.journal_status().await.unwrap();
        assert!(new.head.unwrap().starts_with("ostena-audit-head-v2:"));
        let started = records(&db).await;
        let started = all(&started, "audit.signing_started");
        let last = db.named(started.last().unwrap()).await;
        assert_eq!(last.actor, "uid:0");
        refused(first.upgrade_signing_key(ROOT).await, "VLT-E021");
        give(&first, ROTATE, &shares[..3]).await.unwrap();
        first.rewrap_all().await.unwrap();
        first.stop().await;

        let second = vault(&db).await;
        unseal(&second, &shares).await;
        let text = second.journal_status().await.unwrap().public_key.unwrap();
        assert_eq!(Some(&text), new.public_key.as_ref());
        // Both keys verify the whole chain, neither one alone.
        let whole = export(&second, None).await;
        for alone in [keys.clone(), trusted(&second).await] {
            assert_eq!(verify(&whole, alone).exit_code(), 1);
        }
        keys.insert(key_file::decode_public(&text).unwrap())
            .unwrap();
        assert_eq!(verify(&whole, keys).exit_code(), 0);

        // A former version can no longer take this database.
        let owner = db.owner_pool().await;
        let down = include_str!("../migrations/0010_hybrid_heads.down.sql");
        let error = sqlx::raw_sql(down).execute(&owner).await.unwrap_err();
        assert!(error.to_string().contains("double signature"), "{error}");
        owner.close().await;
        db.drop_database().await;
    });
}

/// An open vault that does nothing still signs; a partial export starts
/// from a head.
#[test]
fn heartbeat_and_partial_export() {
    block_on(async {
        let Some(db) = TestDb::create("heartbeat_and_partial_export").await else {
            return;
        };
        let options = Options {
            heartbeat: Duration::from_secs(1),
            ..Options::default()
        };
        let vault = Arc::new(with_options(&db, options).await);
        let shares = init(&vault).await;
        unseal(&vault, &shares).await;
        let heads = "SELECT count(*) FROM audit_head";
        let signed = db.number(heads).await;
        let seq = vault.journal_status().await.unwrap().last_seq;
        let maintenance = tokio::spawn({
            let vault = Arc::clone(&vault);
            async move { vault.maintain().await }
        });
        tokio::time::timeout(Duration::from_secs(20), async {
            while db.number(heads).await < signed + 2 {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
        maintenance.abort();
        let _ = maintenance.await;
        assert_eq!(vault.journal_status().await.unwrap().last_seq, seq);

        vault.create(ROOT, scope("a"), &secret("a")).await.unwrap();
        let last = u64::try_from(db.number(heads).await).unwrap() - 1;
        let bytes = export(&vault, Some(last)).await;
        let report = verify(&bytes, trusted(&vault).await);
        assert_eq!(report.errors, 0, "{:?}", report.findings);
        assert_eq!(report.first_seq, Some(seq + 1));
        refused::<_>(
            vault.export_start(ROOT, Some(9999), false).await,
            VaultError::Invalid(String::new()).code(),
        );
        db.drop_database().await;
    });
}

/// More records than a page holds.
#[test]
fn a_long_export_takes_several_pages() {
    block_on(async {
        let Some(db) = TestDb::create("a_long_export").await else {
            return;
        };
        let vault = vault(&db).await;
        let shares = init(&vault).await;
        for _ in 0..520 {
            refused(vault.submit(ROOT, UNSEAL, &secret("bad")).await, "VLT-E019");
        }
        // One head for all of them.
        unseal(&vault, &shares).await;
        let report = verified(&vault).await;
        assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
        assert!(report.records > 520, "{}", report.records);
        db.drop_database().await;
    });
}

/// The export and its directory of names, read by the auditor offline: the
/// names appear with it only, each proved by the signed chain, and a line
/// destroyed names nobody any more without touching the export (ADR-0036).
#[test]
fn the_names_of_an_export_are_apart() {
    block_on(async {
        let Some(db) = TestDb::create("the_names_apart").await else {
            return;
        };
        let (vault, _) = open(&db).await;
        vault
            .create(ROOT, scope("svc-a"), &secret("a"))
            .await
            .unwrap();
        let start = vault.export_start(ROOT, None, true).await.unwrap();
        let mut directory = Vec::new();
        let chain = records(&db).await[0].chain_id;
        write_header(&mut directory, chain).unwrap();
        let mut after = None;
        let mut lines = 0;
        loop {
            let page = vault
                .export_names(start.first_seq, start.through.seq, after.as_deref())
                .await
                .unwrap();
            let Some(last) = page.last() else { break };
            after = Some(last.at.clone());
            for item in page {
                directory.extend_from_slice(item.line.as_bytes());
                directory.push(b'\n');
                lines += 1;
            }
        }
        let records = records(&db).await;
        let exported = all(&records, "audit.exported")[0];
        assert_eq!(exported.field("names"), Some(&Value::U64(lines)));

        let names = Directory::read(&directory[..]).unwrap();
        let created = all(&records, "vault.sheet_created")[0];
        let read = resolved(created, &|r| names.text(r));
        assert_eq!(read.field("account"), Some(&Value::Text("svc-a".into())));

        // A line destroyed.
        let text = String::from_utf8(directory).unwrap();
        let kept: String = text
            .lines()
            .filter(|l| !l.ends_with(" svc-a"))
            .flat_map(|l| [l, "\n"])
            .collect();
        let names = Directory::read(kept.as_bytes()).unwrap();
        let read = resolved(created, &|r| names.text(r));
        assert_eq!(read.field("account"), created.field("account"));
        assert_eq!(verified(&vault).await.errors, 0);

        // A name changed in the table is not served.
        db.execute("UPDATE audit_name SET text = 'svc-b' WHERE text = 'svc-a'")
            .await;
        refused(vault.export_names(1, u64::MAX, None).await, "VLT-E009");
        db.drop_database().await;
    });
}
