//! What a backup needs from the database of the vault (ADR-0043): a
//! snapshot that `pg_dump` shares, and the record that tells a restoration
//! in the journal. The encryption and the programs of PostgreSQL are run by
//! `ostena vault backup`.
//!
//! The secrets are in the dump as they are in the database: encrypted under
//! the keys of the vault, which the shares open (ADR-0038).

use ostena_audit::{ChainTip, EventKind, Head, field, store};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use crate::VaultError;
use crate::journal::{self, Actor};

/// Where an audit chain ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainEnd {
    /// Its last record.
    pub tip: ChainTip,
    /// Its last signed head, if any.
    pub head: Option<Head>,
}

/// A read-only transaction whose view of the database `pg_dump` shares: what
/// it says is what the backup holds.
pub struct Snapshot {
    /// For `pg_dump --snapshot`, as long as this value lives.
    pub name: String,
    /// The schema version.
    pub schema_version: i64,
    /// The end of the audit chain.
    pub end: ChainEnd,
    _tx: Transaction<'static, Postgres>,
}

/// A backup, as the chain names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// Its identifier.
    pub id: [u8; 16],
    /// SHA-256 of its file.
    pub sha256: [u8; 32],
    /// Size of its file.
    pub size: u64,
    /// When it was begun (Unix seconds).
    pub time: u64,
}

async fn read_end(conn: &mut PgConnection) -> Result<ChainEnd, VaultError> {
    let record: Option<(i64, Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT seq, body, hash FROM audit_record ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&mut *conn)
            .await?;
    let (seq, body, hash) =
        record.ok_or_else(|| VaultError::JournalBroken("chaîne d'audit vide".into()))?;
    let tip = store::stored_tip(u64_of(seq), &body, &hash).map_err(VaultError::JournalBroken)?;
    let head: Option<(i64, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT head_no, record_seq, body FROM audit_head ORDER BY head_no DESC LIMIT 1",
    )
    .fetch_optional(&mut *conn)
    .await?;
    let head = head
        .map(|(no, seq, body)| store::stored_head(u64_of(no), u64_of(seq), &body))
        .transpose()
        .map_err(VaultError::JournalBroken)?;
    Ok(ChainEnd { tip, head })
}

/// Opens the snapshot of a backup.
///
/// # Errors
///
/// [`VaultError::Database`], or a chain that cannot be read.
pub async fn snapshot(pool: &PgPool) -> Result<Snapshot, VaultError> {
    let mut tx = pool.begin().await?;
    sqlx::raw_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let schema_version: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&mut *tx)
        .await?;
    let end = read_end(&mut tx).await?;
    let name = sqlx::query_scalar("SELECT pg_export_snapshot()")
        .fetch_one(&mut *tx)
        .await?;
    Ok(Snapshot {
        name,
        schema_version,
        end,
        _tx: tx,
    })
}

/// Refuses a database that holds anything: a restoration never replaces.
///
/// # Errors
///
/// [`VaultError::Startup`] or [`VaultError::Database`].
pub async fn require_empty(pool: &PgPool) -> Result<(), VaultError> {
    let holds: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_toast')",
    )
    .fetch_one(pool)
    .await?;
    if holds {
        return Err(VaultError::Startup(
            "la base n'est pas vide : une restauration ne remplace rien ; recréez-la avec \
             ostena vault db init"
                .into(),
        ));
    }
    Ok(())
}

fn u64_of(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// Writes `audit.restored` (granting) right after the end of the restored
/// journal, which must be `expected`, by the account `uid`, before the
/// service starts: no head covers it until the vault is opened. Returns its
/// seq.
///
/// # Errors
///
/// [`VaultError::JournalBroken`] if the journal ends elsewhere,
/// [`VaultError::Journal`], [`VaultError::Database`]: the restored database
/// is then not to be used.
pub async fn record_restored(
    pool: &PgPool,
    expected: &ChainEnd,
    backup: &Named,
    uid: u32,
) -> Result<u64, VaultError> {
    let mut tx = pool.begin().await?;
    let end = read_end(&mut tx).await?;
    if end != *expected {
        return Err(VaultError::JournalBroken(format!(
            "le journal restauré finit à l'enregistrement n° {}, et non au n° {} de la sauvegarde",
            end.tip.seq, expected.tip.seq
        )));
    }
    let mut restored = journal::done(EventKind::AuditRestored, Actor::Admin(uid))
        .uuid(field::BACKUP_ID, backup.id)
        .bytes(field::SHA256, backup.sha256.to_vec())
        .u64(field::SIZE, backup.size)
        .u64(field::BACKUP_TIME, backup.time)
        .u64(field::LAST_SEQ, end.tip.seq);
    if let Some(head) = end.head {
        restored = restored.u64(field::HEAD_NO, head.head_no());
    }
    let mut tip = end.tip;
    journal::insert(&mut tx, &mut tip, restored).await?;
    tx.commit().await?;
    Ok(tip.seq)
}
