//! What a backup needs from the database of the core (ADR-0043): a snapshot
//! that `pg_dump` shares, and the records that tell a restoration in the
//! audit chain. The encryption and the programs of PostgreSQL are run by
//! `ostena core backup`.

use ostena_audit::{ActorKind, ChainTip, Event, EventKind, Head, Outcome, field, store};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

use crate::CoreError;
use crate::audit::{admin_actor, append, chain_error, ensure_genesis, u64_of};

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

async fn read_end(conn: &mut PgConnection) -> Result<ChainEnd, CoreError> {
    let record: Option<(i64, Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT seq, body, hash FROM audit_record ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&mut *conn)
            .await?;
    let (seq, body, hash) = record.ok_or_else(|| chain_error("chaîne d'audit vide"))?;
    let tip = store::stored_tip(u64_of(seq), &body, &hash).map_err(chain_error)?;
    let head: Option<(i64, i64, Vec<u8>)> = sqlx::query_as(
        "SELECT head_no, record_seq, body FROM audit_head ORDER BY head_no DESC LIMIT 1",
    )
    .fetch_optional(&mut *conn)
    .await?;
    let head = head
        .map(|(no, seq, body)| store::stored_head(u64_of(no), u64_of(seq), &body))
        .transpose()
        .map_err(chain_error)?;
    Ok(ChainEnd { tip, head })
}

/// Whether this PostgreSQL is the replica of a pair (ADR-0041): the backup
/// is made by the active node, which alone can record it.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn is_replica(pool: &PgPool) -> Result<bool, CoreError> {
    Ok(sqlx::query_scalar("SELECT pg_is_in_recovery()")
        .fetch_one(pool)
        .await?)
}

/// Opens the snapshot of a backup.
///
/// # Errors
///
/// [`CoreError::Database`], or a chain that cannot be read.
pub async fn snapshot(pool: &PgPool) -> Result<Snapshot, CoreError> {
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
/// [`CoreError::Startup`] or [`CoreError::Database`].
pub async fn require_empty(pool: &PgPool) -> Result<(), CoreError> {
    let holds: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_toast')",
    )
    .fetch_one(pool)
    .await?;
    if holds {
        return Err(CoreError::Startup(
            "la base n'est pas vide : une restauration ne remplace rien ; recréez-la avec \
             ostena core db init"
                .into(),
        ));
    }
    Ok(())
}

fn event(kind: EventKind, actor: String, backup: &Named) -> Event {
    Event::new(kind, Outcome::Success, ActorKind::Admin, actor)
        .uuid(field::BACKUP_ID, backup.id)
        .bytes(field::SHA256, backup.sha256.to_vec())
        .u64(field::SIZE, backup.size)
        .u64(field::BACKUP_TIME, backup.time)
}

/// Writes `backup.created` (granting), once the file is complete: the
/// backup does not hold this record. Returns its seq.
///
/// # Errors
///
/// [`CoreError::AuditWrite`], [`CoreError::AuditChain`],
/// [`CoreError::Database`]: the file itself stays.
pub async fn record_created(pool: &PgPool, backup: &Named) -> Result<u64, CoreError> {
    ensure_genesis(pool).await?;
    let mut tx = pool.begin().await?;
    let actor = admin_actor(&mut tx).await?;
    crate::store::notify_audit(&mut tx).await?;
    let appended = append(&mut tx, event(EventKind::BackupCreated, actor, backup)).await?;
    tx.commit().await?;
    Ok(appended.seq)
}

/// Writes `audit.restored` (granting) right after the end of the restored
/// chain, which must be `expected`, before anything else runs on the
/// database. Returns its seq.
///
/// # Errors
///
/// [`CoreError::AuditChain`] if the chain ends elsewhere, or as
/// [`record_created`]: the restored database is then not to be used.
pub async fn record_restored(
    pool: &PgPool,
    expected: &ChainEnd,
    backup: &Named,
) -> Result<u64, CoreError> {
    let mut tx = pool.begin().await?;
    let end = read_end(&mut tx).await?;
    if end != *expected {
        return Err(chain_error(format!(
            "la chaîne restaurée finit à l'enregistrement n° {}, et non au n° {} de la sauvegarde",
            end.tip.seq, expected.tip.seq
        )));
    }
    let actor = admin_actor(&mut tx).await?;
    let mut restored =
        event(EventKind::AuditRestored, actor, backup).u64(field::LAST_SEQ, end.tip.seq);
    if let Some(head) = end.head {
        restored = restored.u64(field::HEAD_NO, head.head_no());
    }
    let appended = append(&mut tx, restored).await?;
    tx.commit().await?;
    Ok(appended.seq)
}
