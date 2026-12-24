//! Epochs of the audit chain in PostgreSQL (ADR-0034).
//!
//! The core closes the current epoch once its first record is
//! `core.audit.epoch_days` old ([`HeadSigner::close_epoch`], run by
//! [`Keeper`]): `audit.epoch_closed`, a closing head that covers it, and
//! `audit.epoch_started` for the next epoch, which names that head. With
//! `[core.audit.timestamping]`, the closing head is time-stamped at once.
//!
//! A closed epoch is exported alone ([`export`]): a full export for the
//! first one, a partial export anchored on the closing head of the previous
//! epoch for the others. Once its last record is older than
//! `core.retention.audit_days`, the owner of the schema retires it
//! ([`retire`]): its export is compared with the database, then its records
//! and heads are deleted, the closing head excepted, and
//! `audit.epoch_retired` is written. The service role never gets `DELETE`
//! on the chain (ADR-0011).

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use ostena_audit::export::{ExportReader, Frame};
use ostena_audit::{ActorKind, ChainId, Digest, Event, EventKind, Outcome, Record, Value, field};
use ostena_crypto::sha256::Hasher;
use sqlx::{PgConnection, PgPool};

use crate::audit::{
    self, Clock, EpochClosed, ExportSummary, HeadSigner, Recorder, Sink, StoredHead, chain_error,
    i64_of, u64_of, write_error,
};
use crate::error::CoreError;
use crate::timestamping::Timestamper;

/// One day, in milliseconds.
const DAY_MS: u64 = 86_400_000;

/// Period of the [`Keeper`].
const KEEPER_PERIOD: Duration = Duration::from_secs(3600);

/// The epoch being written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Current {
    /// Its number, from 1.
    pub epoch: u64,
    /// Its first seq.
    pub first_seq: u64,
    /// Time of its first record, Unix ms.
    pub started_ms: u64,
}

/// A closed epoch still in the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosedEpoch {
    /// Its number.
    pub epoch: u64,
    /// Its first seq.
    pub first_seq: u64,
    /// Its last seq: the `audit.epoch_closed` record.
    pub last_seq: u64,
    /// Time of that record, Unix ms.
    pub closed_ms: u64,
    /// The closing head, if present.
    pub head_no: Option<u64>,
}

/// An epoch retired from the database (`audit.epoch_retired`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiredEpoch {
    /// Its number.
    pub epoch: u64,
    /// Its first seq.
    pub first_seq: u64,
    /// Its last seq.
    pub last_seq: u64,
    /// When, Unix ms.
    pub retired_ms: u64,
    /// The database account that retired it.
    pub actor: String,
}

/// The epochs of the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Epochs {
    /// Retired, oldest first.
    pub retired: Vec<RetiredEpoch>,
    /// Closed and still in the database, oldest first.
    pub closed: Vec<ClosedEpoch>,
    /// The epoch being written.
    pub current: Current,
}

fn decode(seq: i64, body: &[u8]) -> Result<Record, CoreError> {
    Record::decode(body)
        .map_err(|e| chain_error(format!("enregistrement n° {seq} illisible : {e}")))
}

fn u64_field(record: &Record, name: &str) -> Option<u64> {
    match record.field(name) {
        Some(Value::U64(v)) => Some(*v),
        _ => None,
    }
}

fn malformed(record: &Record) -> CoreError {
    chain_error(format!(
        "enregistrement n° {} ({}) aux champs mal formés",
        record.seq, record.event
    ))
}

/// The epoch being written: the last `audit.epoch_started`, or the first
/// epoch from seq 1.
///
/// # Errors
///
/// [`CoreError::AuditChain`] if the chain starts after seq 1 without an
/// epoch started, or a record does not decode; [`CoreError::Database`].
pub(crate) async fn current(conn: &mut PgConnection) -> Result<Current, CoreError> {
    let started = sqlx::query!(
        "SELECT seq, body FROM audit_record WHERE event = $1 ORDER BY seq DESC LIMIT 1",
        EventKind::AuditEpochStarted.name(),
    )
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(row) = started {
        let record = decode(row.seq, &row.body)?;
        let epoch = u64_field(&record, field::EPOCH).ok_or_else(|| malformed(&record))?;
        return Ok(Current {
            epoch,
            first_seq: record.seq,
            started_ms: record.time_ms,
        });
    }
    let first = sqlx::query!("SELECT seq, body FROM audit_record ORDER BY seq LIMIT 1")
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| CoreError::AuditWrite(audit::NOT_INITIALISED.into()))?;
    if first.seq != 1 {
        return Err(chain_error(format!(
            "la chaîne commence à l'enregistrement n° {} sans audit.epoch_started",
            first.seq
        )));
    }
    let record = decode(first.seq, &first.body)?;
    Ok(Current {
        epoch: 1,
        first_seq: 1,
        started_ms: record.time_ms,
    })
}

async fn closing_head(conn: &mut PgConnection, last_seq: u64) -> Result<Option<u64>, CoreError> {
    let row = sqlx::query_scalar!(
        "SELECT head_no FROM audit_head WHERE record_seq = $1 ORDER BY head_no LIMIT 1",
        i64_of(last_seq),
    )
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row.map(u64_of))
}

async fn closed_epochs(conn: &mut PgConnection) -> Result<Vec<ClosedEpoch>, CoreError> {
    let rows = sqlx::query!(
        "SELECT seq, body FROM audit_record WHERE event = $1 ORDER BY seq",
        EventKind::AuditEpochClosed.name(),
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let record = decode(row.seq, &row.body)?;
        let (Some(epoch), Some(first_seq)) = (
            u64_field(&record, field::EPOCH),
            u64_field(&record, field::FIRST_SEQ),
        ) else {
            return Err(malformed(&record));
        };
        let head_no = closing_head(conn, record.seq).await?;
        out.push(ClosedEpoch {
            epoch,
            first_seq,
            last_seq: record.seq,
            closed_ms: record.time_ms,
            head_no,
        });
    }
    Ok(out)
}

/// The epochs of the chain: retired, closed, current.
///
/// # Errors
///
/// [`CoreError::AuditChain`] for an epoch record that does not decode,
/// [`CoreError::Database`].
pub async fn list(pool: &PgPool) -> Result<Epochs, CoreError> {
    let mut conn = pool.acquire().await?;
    let rows = sqlx::query!(
        "SELECT seq, body FROM audit_record WHERE event = $1 ORDER BY seq",
        EventKind::AuditEpochRetired.name(),
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut retired = Vec::with_capacity(rows.len());
    for row in rows {
        let record = decode(row.seq, &row.body)?;
        let (Some(epoch), Some(first_seq), Some(last_seq)) = (
            u64_field(&record, field::EPOCH),
            u64_field(&record, field::FIRST_SEQ),
            u64_field(&record, field::LAST_SEQ),
        ) else {
            return Err(malformed(&record));
        };
        retired.push(RetiredEpoch {
            epoch,
            first_seq,
            last_seq,
            retired_ms: record.time_ms,
            actor: record.actor,
        });
    }
    let closed = closed_epochs(&mut conn).await?;
    let current = current(&mut conn).await?;
    Ok(Epochs {
        retired,
        closed,
        current,
    })
}

async fn closed_epoch(conn: &mut PgConnection, epoch: u64) -> Result<ClosedEpoch, CoreError> {
    closed_epochs(conn)
        .await?
        .into_iter()
        .find(|c| c.epoch == epoch)
        .ok_or_else(|| {
            CoreError::NotFound(format!(
                "époque close n° {epoch} (en cours, retirée ou jamais close)"
            ))
        })
}

/// Closes the current epoch with `signer` if its first record is at least
/// `epoch_days` old at `now_ms`.
///
/// # Errors
///
/// As [`HeadSigner::close_epoch`].
pub async fn close_if_due(
    pool: &PgPool,
    signer: &HeadSigner,
    epoch_days: u32,
    now_ms: u64,
) -> Result<Option<EpochClosed>, CoreError> {
    let current = {
        let mut conn = pool.acquire().await?;
        current(&mut conn).await?
    };
    let due_ms = current
        .started_ms
        .saturating_add(u64::from(epoch_days).saturating_mul(DAY_MS));
    if now_ms < due_ms {
        return Ok(None);
    }
    signer.close_epoch().await.map(Some)
}

/// Where the export of a closed epoch starts: its anchor, the closing head
/// of the previous epoch (none for an epoch that starts at seq 1).
async fn anchor_of(
    conn: &mut PgConnection,
    closed: &ClosedEpoch,
) -> Result<Option<u64>, CoreError> {
    if closed.first_seq == 1 {
        return Ok(None);
    }
    closing_head(conn, closed.first_seq - 1)
        .await?
        .map(Some)
        .ok_or_else(|| {
            chain_error(format!(
                "tête de clôture de l'époque n° {} absente",
                closed.epoch.saturating_sub(1)
            ))
        })
}

/// Writes the export of the closed epoch `epoch` to `writer` (container
/// v1, ADR-0012): its records and heads, up to its closing head, anchored
/// on the closing head of the previous epoch.
///
/// # Errors
///
/// [`CoreError::NotFound`] for an epoch not closed or retired, as
/// [`audit::export`] otherwise.
pub async fn export<W: Write>(
    pool: &PgPool,
    writer: W,
    epoch: u64,
) -> Result<(W, ExportSummary), CoreError> {
    let (closed, anchor) = {
        let mut conn = pool.acquire().await?;
        let closed = closed_epoch(&mut conn, epoch).await?;
        if closed.head_no.is_none() {
            return Err(chain_error(format!(
                "époque n° {epoch} close sans tête de clôture"
            )));
        }
        let anchor = anchor_of(&mut conn, &closed).await?;
        (closed, anchor)
    };
    let (writer, mut summary) =
        audit::export_range(pool, writer, anchor, Some(closed.last_seq)).await?;
    summary.epoch = Some(epoch);
    Ok((writer, summary))
}

/// Whether an `audit.head_timestamped` record after `after_seq` stamps the
/// head `head_no`.
async fn head_stamped(
    conn: &mut PgConnection,
    head_no: u64,
    after_seq: u64,
) -> Result<bool, CoreError> {
    let rows = sqlx::query!(
        "SELECT seq, body FROM audit_record WHERE event = $1 AND seq > $2 ORDER BY seq LIMIT 1000",
        EventKind::AuditHeadTimestamped.name(),
        i64_of(after_seq),
    )
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows.iter().any(|row| {
        Record::decode(&row.body).is_ok_and(|r| u64_field(&r, field::HEAD_NO) == Some(head_no))
    }))
}

/// What [`retire`] checks besides the export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetireRules {
    /// `core.retention.audit_days`: the last record of the epoch must be
    /// at least this old.
    pub audit_days: u32,
    /// `[core.audit.timestamping]` is set: the closing head must be
    /// time-stamped in the chain.
    pub timestamping: bool,
    /// Now, Unix ms.
    pub now_ms: u64,
}

/// An epoch retired by [`retire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retired {
    /// Its number.
    pub epoch: u64,
    /// Its first seq.
    pub first_seq: u64,
    /// Its last seq.
    pub last_seq: u64,
    /// The closing head, kept as the anchor of what remains.
    pub head_no: u64,
    /// Records deleted.
    pub records: u64,
    /// Heads deleted.
    pub heads: u64,
    /// SHA-256 of the export compared.
    pub export_sha256: Digest,
    /// Seq of the `audit.epoch_retired` record.
    pub seq: u64,
}

fn refused(message: impl Into<String>) -> CoreError {
    CoreError::Invalid(message.into())
}

/// Reads through to a hasher: the SHA-256 of the export compared.
struct Hashing<R> {
    inner: R,
    hasher: Hasher,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

/// Compares the frames of an export with the chain walked in the database,
/// and finds the records of held sessions.
struct Compare<R: Read> {
    frames: ExportReader<Hashing<R>>,
    chain_id: ChainId,
    first_seq: u64,
    held: HashSet<[u8; 16]>,
    held_found: Option<[u8; 16]>,
    records: u64,
    heads: u64,
}

fn differs(what: impl std::fmt::Display) -> CoreError {
    refused(format!(
        "l'export ne reproduit pas l'époque dans la base : {what} ; refaites l'export"
    ))
}

impl<R: Read> Compare<R> {
    fn next(&mut self) -> Result<Frame, CoreError> {
        match self.frames.next() {
            Some(Ok(frame)) => Ok(frame),
            Some(Err(e)) => Err(differs(e)),
            None => Err(differs("fin de l'export")),
        }
    }

    fn same_head(&mut self, head: &StoredHead) -> Result<(), CoreError> {
        match self.next()? {
            Frame::Head(h) if h.encode()[..] == head.body[..] => {
                self.heads += 1;
                Ok(())
            }
            _ => Err(differs(format!("tête n° {}", head.head_no))),
        }
    }
}

impl<R: Read> Sink for Compare<R> {
    fn begin(&mut self, chain_id: ChainId, first_seq: u64) -> Result<(), CoreError> {
        if (self.frames.chain_id(), self.frames.first_seq()) != (chain_id, first_seq)
            || (self.chain_id, self.first_seq) != (chain_id, first_seq)
        {
            return Err(differs("en-tête (chaîne ou premier enregistrement)"));
        }
        Ok(())
    }

    fn anchor(&mut self, head: &StoredHead) -> Result<(), CoreError> {
        self.same_head(head)
    }

    fn record(&mut self, seq: u64, body: &[u8]) -> Result<(), CoreError> {
        match self.next()? {
            Frame::Record(b) if b == body => {}
            _ => return Err(differs(format!("enregistrement n° {seq}"))),
        }
        self.records += 1;
        if self.held_found.is_none()
            && !self.held.is_empty()
            && let Ok(record) = Record::decode(body)
            && let Some(Value::Uuid(session)) = record.field(field::ACCESS_SESSION)
            && self.held.contains(session)
        {
            self.held_found = Some(*session);
        }
        Ok(())
    }

    fn head(&mut self, head: &StoredHead) -> Result<(), CoreError> {
        self.same_head(head)
    }
}

/// Retires the closed epoch `epoch` (ADR-0034), on a pool of the owner of
/// the schema. Refused unless it is the oldest epoch in the database, the
/// next epoch has a head, its last record is at least `audit_days` old,
/// its closing head is time-stamped when the core time-stamps heads, no
/// held session (litigation hold, ADR-0033) is named in it, and `export`
/// reproduces it byte for byte. Then, in one transaction, its records and
/// heads are deleted, its closing head excepted (the anchor of what
/// remains), and `audit.epoch_retired` is written.
///
/// # Errors
///
/// [`CoreError::Invalid`] for a refusal, [`CoreError::NotFound`] for an
/// epoch not closed, [`CoreError::AuditWrite`], [`CoreError::AuditChain`],
/// [`CoreError::Database`].
pub async fn retire<R: Read>(
    pool: &PgPool,
    epoch: u64,
    export: R,
    rules: RetireRules,
) -> Result<Retired, CoreError> {
    let (closed, anchor, head_no, chain_id) = {
        let mut conn = pool.acquire().await?;
        let closed = closed_epoch(&mut conn, epoch).await?;
        let oldest = sqlx::query_scalar!("SELECT min(seq) FROM audit_record")
            .fetch_one(&mut *conn)
            .await?
            .map(u64_of);
        if oldest != Some(closed.first_seq) {
            return Err(refused(format!(
                "l'époque n° {epoch} n'est pas la plus ancienne de la base : les époques se \
                 retirent dans l'ordre"
            )));
        }
        let head_no = closed
            .head_no
            .ok_or_else(|| chain_error(format!("époque n° {epoch} close sans tête de clôture")))?;
        let next_head = sqlx::query_scalar!("SELECT max(record_seq) FROM audit_head")
            .fetch_one(&mut *conn)
            .await?
            .map(u64_of);
        if next_head.is_none_or(|seq| seq <= closed.last_seq) {
            return Err(refused(format!(
                "l'époque n° {} n'a pas encore de tête signée : attendez la tête suivante",
                epoch.saturating_add(1)
            )));
        }
        let due_ms = closed
            .closed_ms
            .saturating_add(u64::from(rules.audit_days).saturating_mul(DAY_MS));
        if rules.now_ms < due_ms {
            return Err(refused(format!(
                "l'époque n° {epoch} n'a pas atteint core.retention.audit_days ({} jours) : \
                 retrait possible à partir de {} ms Unix",
                rules.audit_days, due_ms
            )));
        }
        if rules.timestamping && !head_stamped(&mut conn, head_no, closed.last_seq).await? {
            return Err(refused(format!(
                "la tête de clôture n° {head_no} n'est pas horodatée dans la chaîne : le core \
                 la fait horodater dès que l'autorité répond"
            )));
        }
        let anchor = anchor_of(&mut conn, &closed).await?;
        let body = sqlx::query_scalar!(
            "SELECT body FROM audit_record WHERE seq = $1",
            i64_of(closed.first_seq)
        )
        .fetch_one(&mut *conn)
        .await?;
        let chain_id = decode(i64_of(closed.first_seq), &body)?.chain_id;
        (closed, anchor, head_no, chain_id)
    };
    let held = crate::retention::holds(pool)
        .await?
        .into_iter()
        .map(|h| h.session.to_bytes())
        .collect();
    let frames = ExportReader::new(Hashing {
        inner: export,
        hasher: Hasher::new(),
    })
    .map_err(differs)?;
    let mut compare = Compare {
        frames,
        chain_id,
        first_seq: closed.first_seq,
        held,
        held_found: None,
        records: 0,
        heads: 0,
    };
    audit::walk(pool, anchor, Some(closed.last_seq), &mut compare).await?;
    if !matches!(compare.next()?, Frame::End { .. }) {
        return Err(differs("trames en trop"));
    }
    if let Some(session) = compare.held_found {
        return Err(refused(format!(
            "l'époque n° {epoch} concerne la session {} gelée pour contentieux \
             (ostena core retention hold list) : elle est gardée tant que le gel existe",
            ostena_tunnel::Uuid::from_bytes(session)
        )));
    }
    let export_sha256 = compare.frames_digest();
    delete(pool, &closed, head_no, export_sha256, rules).await
}

impl<R: Read> Compare<R> {
    fn frames_digest(self) -> Digest {
        self.frames.into_inner().hasher.finish()
    }
}

async fn delete(
    pool: &PgPool,
    closed: &ClosedEpoch,
    head_no: u64,
    export_sha256: Digest,
    rules: RetireRules,
) -> Result<Retired, CoreError> {
    let mut tx = pool.begin().await?;
    sqlx::query_scalar!(
        "SELECT set_config('ostena.audit_retire_through', $1, true)",
        closed.last_seq.to_string(),
    )
    .fetch_one(&mut *tx)
    .await?;
    // Nothing moved since the comparison: same start, same closing head.
    let oldest = sqlx::query_scalar!("SELECT min(seq) FROM audit_record")
        .fetch_one(&mut *tx)
        .await?
        .map(u64_of);
    if oldest != Some(closed.first_seq)
        || closing_head(&mut tx, closed.last_seq).await? != Some(head_no)
    {
        return Err(refused(
            "la chaîne a changé pendant le retrait : recommencez",
        ));
    }
    let heads = sqlx::query!(
        "DELETE FROM audit_head WHERE record_seq < $1",
        i64_of(closed.last_seq),
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let records = sqlx::query!(
        "DELETE FROM audit_record WHERE seq <= $1",
        i64_of(closed.last_seq),
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let names = crate::audit_names::retire(&mut tx, closed.last_seq).await?;
    let actor = audit::admin_actor(&mut tx).await?;
    crate::store::notify_audit(&mut tx).await?;
    let appended = audit::append(
        &mut tx,
        Event::new(
            EventKind::AuditEpochRetired,
            Outcome::Success,
            ActorKind::Admin,
            actor,
        )
        .u64(field::EPOCH, closed.epoch)
        .u64(field::FIRST_SEQ, closed.first_seq)
        .u64(field::LAST_SEQ, closed.last_seq)
        .u64(field::HEAD_NO, head_no)
        .u64(field::HEAD_COUNT, heads)
        .bytes(field::SHA256, export_sha256)
        .u64(field::RETENTION_DAYS, u64::from(rules.audit_days)),
    )
    .await?;
    tx.commit().await.map_err(write_error)?;
    tracing::warn!(
        event = "audit.epoch_retired",
        epoch = closed.epoch,
        first_seq = closed.first_seq,
        last_seq = closed.last_seq,
        records,
        heads,
        names,
        "époque de la chaîne d'audit retirée de la base"
    );
    Ok(Retired {
        epoch: closed.epoch,
        first_seq: closed.first_seq,
        last_seq: closed.last_seq,
        head_no,
        records,
        heads,
        export_sha256,
        seq: appended.seq,
    })
}

/// Closes the epochs of the chain when due, has their closing heads
/// time-stamped, and says when an epoch can be retired (ADR-0034).
pub struct Keeper {
    pool: PgPool,
    signer: Arc<HeadSigner>,
    timestamper: Option<Arc<Timestamper>>,
    recorder: Arc<Recorder>,
    epoch_days: u32,
    audit_days: u32,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Keeper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keeper")
            .field("epoch_days", &self.epoch_days)
            .field("audit_days", &self.audit_days)
            .finish_non_exhaustive()
    }
}

impl Keeper {
    /// A keeper of the epochs of `signer`'s chain.
    pub fn new(
        pool: PgPool,
        signer: Arc<HeadSigner>,
        timestamper: Option<Arc<Timestamper>>,
        recorder: Arc<Recorder>,
        days: (u32, u32),
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            pool,
            signer,
            timestamper,
            recorder,
            epoch_days: days.0,
            audit_days: days.1,
            clock,
        }
    }

    /// One pass: close the current epoch if due, time-stamp the last
    /// closing head if it is not yet, report a retirement due. Returns the
    /// epoch closed, if any.
    ///
    /// # Errors
    ///
    /// As [`close_if_due`].
    pub async fn pass(&self) -> Result<Option<EpochClosed>, CoreError> {
        let now = self.clock.now_ms();
        let closed = close_if_due(&self.pool, &self.signer, self.epoch_days, now).await?;
        self.stamp_closing_head().await;
        self.report_due(now).await;
        Ok(closed)
    }

    /// Has the closing head of the last epoch closed time-stamped, if it is
    /// not yet (written through the best-effort queue).
    async fn stamp_closing_head(&self) {
        let Some(timestamper) = &self.timestamper else {
            return;
        };
        let started = async {
            let mut conn = self.pool.acquire().await?;
            let row = sqlx::query!(
                "SELECT seq, body FROM audit_record WHERE event = $1 ORDER BY seq DESC LIMIT 1",
                EventKind::AuditEpochStarted.name(),
            )
            .fetch_optional(&mut *conn)
            .await?;
            let Some(row) = row else {
                return Ok::<_, CoreError>(None);
            };
            let record = decode(row.seq, &row.body)?;
            let head_no = u64_field(&record, field::HEAD_NO).ok_or_else(|| malformed(&record))?;
            let hash = match record.field(field::HEAD_HASH) {
                Some(Value::Bytes(b)) => Digest::try_from(b.as_slice()).ok(),
                _ => None,
            }
            .ok_or_else(|| malformed(&record))?;
            let stamped = head_stamped(&mut conn, head_no, record.seq.saturating_sub(1)).await?;
            Ok((!stamped).then_some((head_no, hash)))
        }
        .await;
        let (head_no, hash) = match started {
            Ok(Some(head)) => head,
            Ok(None) => return,
            Err(e) => {
                tracing::warn!(event = "audit.epoch_failed", code = e.code(), "{e}");
                return;
            }
        };
        match timestamper.stamp_head(head_no, &hash).await {
            Ok(event) => self.recorder.emit(event),
            Err(e) => {
                tracing::error!(
                    event = "audit.timestamp_failed",
                    code = e.code(),
                    head_no,
                    "horodatage de la tête de clôture impossible : {e}"
                );
                self.recorder.emit(crate::timestamping::failed_event(&e));
            }
        }
    }

    /// Logs `audit.epoch_retirement_due` when the oldest epoch in the
    /// database can be retired.
    async fn report_due(&self, now: u64) {
        let oldest = async {
            let mut conn = self.pool.acquire().await?;
            let first = sqlx::query_scalar!("SELECT min(seq) FROM audit_record")
                .fetch_one(&mut *conn)
                .await?
                .map(u64_of);
            let closed = closed_epochs(&mut conn).await?;
            Ok::<_, CoreError>(closed.into_iter().find(|c| Some(c.first_seq) == first))
        }
        .await;
        match oldest {
            Ok(Some(closed))
                if closed
                    .closed_ms
                    .saturating_add(u64::from(self.audit_days).saturating_mul(DAY_MS))
                    <= now =>
            {
                tracing::warn!(
                    event = "audit.epoch_retirement_due",
                    epoch = closed.epoch,
                    first_seq = closed.first_seq,
                    last_seq = closed.last_seq,
                    audit_days = self.audit_days,
                    "époque de la chaîne d'audit à retirer : ostena core audit export --epoch, \
                     puis ostena core audit epoch retire (compte propriétaire de la base)"
                );
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(event = "audit.epoch_failed", code = e.code(), "{e}"),
        }
    }

    /// Runs [`Self::pass`] every hour, the first one at once.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(KEEPER_PERIOD);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                if self.signer.is_broken() {
                    return;
                }
                if let Err(e) = self.pass().await {
                    tracing::warn!(event = "audit.epoch_failed", code = e.code(), "{e}");
                }
            }
        })
    }
}
