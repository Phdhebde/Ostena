//! Retention and purge (ADR-0033): the core keeps what it records about the
//! sessions for the periods of `[core.retention]`, then deletes it.
//!
//! - **Recordings** (`recordings_days`, from their seal): each sealed
//!   transcript or recording past its period is marked purged and sealed
//!   by a `recording.purged` record (session, format, size and SHA-256 of
//!   the seal) in one transaction; its file is then removed from the
//!   write-once storage ([`Transcripts::remove`]). A removal that fails is
//!   retried at the next pass; the record comes first, so that a file is
//!   never gone without a seal of its removal, which `ostena audit verify
//!   --transcripts` checks (a file absent without it stays a break). The
//!   wrapped key of an encrypted recording is destroyed in the same
//!   transaction (crypto-erasure, ADR-0035, `crypto_erased`), and what the search
//!   knew of it deleted ([`crate::search`], ADR-0046).
//! - **Operational rows** (`sessions_days`, from their end): access
//!   sessions whose recording is gone (or that have none), then grants
//!   without session, then login sessions without grant, with their portal
//!   session and their identity provider flows; then the access requests
//!   ended (denied, withdrawn, expired, or approved and their range over),
//!   with their reasons and the rule their approval created. One
//!   `retention.purged` record gives the counts.
//! - **History of the rights** (`sessions_days` too, [`crate::history`],
//!   ADR-0040): its start is raised to the limit, first statement of the
//!   batch, and what ended before goes with it. The core then answers that
//!   it does not know, never that nobody had access; the rules of the
//!   approvals, which the answers name, never go before that.
//! - **Campaigns of review** (`sessions_days`, from their end,
//!   [`crate::review`], ADR-0040, section 10): with their lists and their
//!   decisions. The suspensions they left stay as long as the rights.
//! - **Accounts** ([`crate::erasure`]): the factors of the disabled accounts,
//!   then the accounts disabled for longer than `accounts_days`, erased
//!   (`user.erased`), then the emptied rows nothing refers to any more.
//! - **Litigation holds** ([`add_hold`], [`remove_hold`]): a held access
//!   session keeps its recording, its row, its grant, its login session,
//!   the approved access request it was opened under, and the accounts of
//!   its user and of who approved it.
//!   Adding or removing one needs a reason and writes `retention.hold_added`
//!   or `retention.hold_removed`.
//!
//! The audit chain itself is not purged here: `audit_days` is validated,
//! its purge comes with the epochs of the chain (ADR-0034).
//!
//! The purge and the holds take the same transaction-level advisory lock:
//! a hold added during a pass is seen by the next batch, never half.
//! Each batch is its own transaction, of at most [`BATCH`] rows, so that a
//! first pass over years of rows does not hold a long transaction. The
//! clock is injectable ([`Clock`]), for the tests.

use std::sync::Arc;
use std::time::Duration;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::config::CoreRetentionConfig;
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use tokio::task::JoinHandle;

use crate::audit::{self, Appended, Clock, Recorder, Tx};
use crate::erasure;
use crate::error::CoreError;
use crate::store::{i64_of, notify_audit, truncate, uuid};
use crate::transcripts::{Format, Transcripts, sealed_format};

/// Interval between two passes; the first one comes one interval after the
/// start.
pub const PURGE_INTERVAL: Duration = Duration::from_secs(3600);
/// Rows handled by one transaction.
pub const BATCH: usize = 500;
/// Shortest reason of a hold, in characters, leading and trailing white
/// space not counted.
pub const MIN_HOLD_REASON: usize = 10;
/// Longest reason of a hold, in characters.
pub const MAX_HOLD_REASON: usize = 256;
/// Key of the advisory lock shared by the purge and the holds (`ostena`
/// in ASCII, then 1).
const LOCK: i64 = 0x6f73_7465_6e61_0001;
const DAY: u64 = 86_400;

/// What a pass deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Purged {
    /// Transcripts and recordings marked purged (`recording.purged` for
    /// those that had a file).
    pub recordings: u64,
    /// Files removed from the storage, retries included.
    pub files_removed: u64,
    /// Files whose removal failed (retried at the next pass).
    pub files_failed: u64,
    /// Access sessions deleted.
    pub sessions: u64,
    /// Grants deleted.
    pub grants: u64,
    /// Login sessions deleted.
    pub login_sessions: u64,
    /// Access requests deleted, with the rules of their approvals.
    pub access_requests: u64,
    /// Ended memberships, roles, disablings, zones and requirements deleted
    /// from the history of the rights.
    pub history: u64,
    /// Campaigns of review of the rights deleted, with their decisions.
    pub reviews: u64,
    /// Emergency accesses deleted, reviewed all, with their rules.
    pub emergencies: u64,
    /// Disabled accounts whose factors were deleted.
    pub factors: u64,
    /// Accounts erased, their row emptied.
    pub accounts: u64,
    /// Emptied rows deleted, once nothing referred to them.
    pub emptied_rows: u64,
    /// Periods of the search left empty, removed with their key (ADR-0046).
    pub search_periods: u64,
}

/// The purge of a core.
pub struct Retention {
    pool: PgPool,
    recorder: Arc<Recorder>,
    transcripts: Option<Arc<Transcripts>>,
    periods: CoreRetentionConfig,
    directories: Vec<String>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Retention {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Retention")
            .field("periods", &self.periods)
            .finish_non_exhaustive()
    }
}

/// A sealed file to purge, or purged and still to remove.
struct Doomed {
    session: Uuid,
    format: Format,
    /// Its files: their ranks go from 1 to this one.
    segments: u16,
}

/// The seal of a file of a recording, from its row.
struct SealedFile {
    segment: u16,
    sha256: [u8; 32],
    size: u64,
    /// Its key is destroyed with it (ADR-0035).
    keyed: bool,
}

/// `None` for a file that was never created.
fn sealed_file(
    session: Uuid,
    segment: i32,
    digest: (Option<Vec<u8>>, Option<i64>),
    keyed: bool,
) -> Result<Option<SealedFile>, CoreError> {
    let (Some(sha256), Some(size)) = digest else {
        return Ok(None);
    };
    Ok(Some(SealedFile {
        segment: rank(session, segment)?,
        sha256: <[u8; 32]>::try_from(sha256)
            .map_err(|_| CoreError::Database(format!("empreinte invalide ({session})")))?,
        size: u64::try_from(size).unwrap_or(0),
        keyed,
    }))
}

fn rank(session: Uuid, segment: i32) -> Result<u16, CoreError> {
    u16::try_from(segment).map_err(|_| CoreError::Database(format!("segment invalide ({session})")))
}

/// The files of `session` closed by a takeover, by rank.
async fn closed_files(tx: &mut Tx<'_>, session: Uuid) -> Result<Vec<SealedFile>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT segment, sha256, size, wrapped_key IS NOT NULL AS "keyed!"
           FROM transcript_segment WHERE session_id = $1::text::uuid ORDER BY segment"#,
        session.to_string(),
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut files = Vec::with_capacity(rows.len());
    for row in rows {
        files.extend(sealed_file(
            session,
            row.segment,
            (row.sha256, row.size),
            row.keyed,
        )?);
    }
    Ok(files)
}

impl Retention {
    /// The purge of `pool` for `periods`; without `transcripts` (no
    /// `[core.ssh]`), no file is purged, and the sessions that have one
    /// are kept. `directories` are the sources that are synchronised
    /// ([`crate::erasure::directories`]).
    pub fn new(
        pool: PgPool,
        recorder: Arc<Recorder>,
        transcripts: Option<Arc<Transcripts>>,
        periods: CoreRetentionConfig,
        directories: Vec<String>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            pool,
            recorder,
            transcripts,
            periods,
            directories,
            clock,
        }
    }

    /// Runs a pass every [`PURGE_INTERVAL`]; a failed pass is logged
    /// (`retention.purge_failed`) and the next one tries again.
    pub fn spawn(self: Arc<Self>) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(PURGE_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The first tick is immediate: the first pass waits one interval.
            ticks.tick().await;
            loop {
                ticks.tick().await;
                if let Err(e) = self.purge().await {
                    tracing::error!(
                        event = "retention.purge_failed",
                        code = e.code(),
                        "purge de conservation : {e}"
                    );
                }
            }
        })
    }

    fn now(&self) -> u64 {
        self.clock.now_ms() / 1000
    }

    /// One pass: the recordings, the operational rows, then the accounts.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`], or [`CoreError::AuditWrite`] if a record
    /// cannot be written (nothing of its batch is deleted).
    pub async fn purge(&self) -> Result<Purged, CoreError> {
        let mut purged = Purged::default();
        if let Some(transcripts) = &self.transcripts {
            // Until none is left, or none goes: the other node may be away.
            loop {
                let before = purged.files_removed;
                let n = self.remove_pending(transcripts, &mut purged).await?;
                if n < BATCH || purged.files_removed == before {
                    break;
                }
            }
            loop {
                let n = self.purge_recordings(transcripts, &mut purged).await?;
                if n < BATCH {
                    break;
                }
            }
        }
        purged.search_periods = crate::search::close_periods(&self.pool, self.now()).await?;
        loop {
            let n = self.purge_sessions(&mut purged).await?;
            if n < BATCH {
                break;
            }
        }
        self.forget_unused_addresses().await?;
        self.purge_accounts(&mut purged).await?;
        if purged != Purged::default() {
            tracing::info!(
                event = "retention.purged",
                recordings = purged.recordings,
                files_removed = purged.files_removed,
                files_failed = purged.files_failed,
                sessions = purged.sessions,
                grants = purged.grants,
                login_sessions = purged.login_sessions,
                access_requests = purged.access_requests,
                history = purged.history,
                reviews = purged.reviews,
                emergencies = purged.emergencies,
                factors = purged.factors,
                accounts = purged.accounts,
                emptied_rows = purged.emptied_rows,
                search_periods = purged.search_periods,
                "purge de conservation"
            );
        }
        Ok(purged)
    }

    /// The addresses of the grants no session came of (ADR-0064): expired
    /// for a pass, they are of no use. The close of a session erases its own.
    async fn forget_unused_addresses(&self) -> Result<(), CoreError> {
        sqlx::query!(
            "UPDATE access_grant g SET client_addr = NULL
              WHERE g.client_addr IS NOT NULL AND g.expires_at <= $1
                AND NOT EXISTS (SELECT 1 FROM access_session s WHERE s.jti = g.jti)",
            i64_of(self.now().saturating_sub(PURGE_INTERVAL.as_secs())),
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The limit of a period: what ended before it goes.
    fn limit(&self, days: u32) -> u64 {
        self.now().saturating_sub(u64::from(days) * DAY)
    }

    /// One batch of files purged by an earlier pass whose removal failed;
    /// returns their number.
    async fn remove_pending(
        &self,
        transcripts: &Transcripts,
        purged: &mut Purged,
    ) -> Result<usize, CoreError> {
        let rows = sqlx::query!(
            r#"SELECT session_id::text AS "session!", format, segment FROM session_transcript
               WHERE purged_at IS NOT NULL AND removed_at IS NULL
               ORDER BY purged_at LIMIT $1"#,
            i64_of(BATCH as u64),
        )
        .fetch_all(&self.pool)
        .await?;
        let mut doomed = Vec::with_capacity(rows.len());
        for row in rows {
            let session = uuid(&row.session)?;
            doomed.push(Doomed {
                session,
                format: format_of(&row.format)?,
                segments: rank(session, row.segment)?,
            });
        }
        self.remove_files(transcripts, &doomed, purged).await?;
        Ok(doomed.len())
    }

    /// One batch of recordings past `recordings_days`: marked purged and
    /// sealed by their records in one transaction, then removed. Returns
    /// the number of rows of the batch.
    async fn purge_recordings(
        &self,
        transcripts: &Transcripts,
        purged: &mut Purged,
    ) -> Result<usize, CoreError> {
        let limit = self.limit(self.periods.recordings_days);
        let now = self.now();
        let mut tx = self.pool.begin().await?;
        lock(&mut tx).await?;
        let rows = sqlx::query!(
            r#"SELECT t.session_id::text AS "session!", t.format, t.segment, t.sha256, t.size,
                      t.wrapped_key IS NOT NULL AS "keyed!"
               FROM session_transcript t
               WHERE t.purged_at IS NULL AND t.state <> 'recording' AND t.sealed_at < $1
                 AND NOT EXISTS (SELECT 1 FROM retention_hold h
                                 WHERE h.session_id = t.session_id)
                 AND NOT EXISTS (SELECT 1 FROM access_session s
                                   JOIN access_grant g ON g.jti = s.jti
                                   JOIN access_rule ar ON ar.id = g.rule_id
                                   JOIN emergency_access e ON e.id = ar.emergency_id
                                  WHERE s.id = t.session_id AND e.reviewed_at IS NULL)
               ORDER BY t.sealed_at, t.session_id
               LIMIT $2
               FOR UPDATE OF t"#,
            i64_of(limit),
            i64_of(BATCH as u64),
        )
        .fetch_all(&mut *tx)
        .await?;
        let mut doomed = Vec::with_capacity(rows.len());
        let mut events = Vec::new();
        let count = rows.len();
        for row in rows {
            let session = uuid(&row.session)?;
            let format = format_of(&row.format)?;
            let segments = rank(session, row.segment)?;
            let mut files = if segments > 1 {
                closed_files(&mut tx, session).await?
            } else {
                Vec::new()
            };
            files.extend(sealed_file(
                session,
                row.segment,
                (row.sha256, row.size),
                row.keyed,
            )?);
            // Without a file (incomplete, never created), nothing to seal:
            // the row is done at once.
            let removed = files.is_empty().then(|| i64_of(now));
            // Crypto-erasure (ADR-0035): the wrapped keys go in the
            // transaction of the seal of the purge; from its commit, no copy
            // of the files can be decrypted.
            sqlx::query!(
                "WITH closed AS (
                     UPDATE transcript_segment
                        SET key_destroyed_at = $2::bigint, wrapped_key = NULL
                      WHERE session_id = $1::text::uuid AND wrapped_key IS NOT NULL
                 )
                 UPDATE session_transcript SET purged_at = $2::bigint, removed_at = $3,
                        key_destroyed_at = CASE WHEN wrapped_key IS NULL THEN NULL ELSE $2::bigint END,
                        wrapped_key = NULL
                 WHERE session_id = $1::text::uuid",
                session.to_string(),
                i64_of(now),
                removed,
            )
            .execute(&mut *tx)
            .await?;
            // Nothing of it is found any more (ADR-0046).
            crate::search::forget(&mut tx, session).await?;
            for file in &files {
                events.push(self.purged_event(session, format, file, segments, limit));
                tracing::info!(
                    event = "recording.purged",
                    access_session = %session,
                    segment = file.segment,
                    format = format.name(),
                    size = file.size,
                    sha256 = %hex(&file.sha256),
                    "enregistrement purgé à échéance"
                );
            }
            if !files.is_empty() {
                doomed.push(Doomed {
                    session,
                    format,
                    segments,
                });
            }
        }
        let appended = append_all(&mut tx, events).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&appended);
        purged.recordings += count as u64;
        self.remove_files(transcripts, &doomed, purged).await?;
        Ok(count)
    }

    /// The `recording.purged` record of a file.
    fn purged_event(
        &self,
        session: Uuid,
        format: Format,
        file: &SealedFile,
        segments: u16,
        limit: u64,
    ) -> Event {
        let mut event = core_event(EventKind::RecordingPurged)
            .uuid(field::ACCESS_SESSION, session.to_bytes())
            .bytes(field::SHA256, file.sha256)
            .u64(field::SIZE, file.size)
            .u64(field::PURGED_BEFORE, limit)
            .u64(
                field::RETENTION_DAYS,
                u64::from(self.periods.recordings_days),
            );
        // As in `transcript.sealed`.
        if let Some(format) = sealed_format(format, segments == 1) {
            event = event.text(field::FORMAT, format);
        }
        if segments > 1 {
            event = event.u64(field::SEGMENT, file.segment.into());
        }
        if file.keyed {
            event = event.bool(field::CRYPTO_ERASED, true);
        }
        event
    }

    /// Removes the files of `doomed`, already sealed as purged, and marks
    /// the rows of those removed.
    async fn remove_files(
        &self,
        transcripts: &Transcripts,
        doomed: &[Doomed],
        purged: &mut Purged,
    ) -> Result<(), CoreError> {
        for d in doomed {
            let removed = transcripts.remove(d.session, d.format, d.segments);
            // With a pair, on both nodes: otherwise asked again at the next
            // pass (ADR-0041).
            if removed.is_ok()
                && let Some(copies) = transcripts.copies()
                && !copies.remove(d.session, d.format).await
            {
                continue;
            }
            match removed {
                Ok(()) => {
                    sqlx::query!(
                        "UPDATE session_transcript SET removed_at = $2
                         WHERE session_id = $1::text::uuid",
                        d.session.to_string(),
                        i64_of(self.now()),
                    )
                    .execute(&self.pool)
                    .await?;
                    purged.files_removed += 1;
                }
                Err(e) => {
                    purged.files_failed += 1;
                    tracing::warn!(
                        event = "retention.remove_failed",
                        access_session = %d.session,
                        "suppression d'un enregistrement purgé impossible, reprise à la passe \
                         suivante : {e}"
                    );
                }
            }
        }
        Ok(())
    }

    /// One batch of operational rows past `sessions_days`; returns the
    /// largest count of the batch.
    async fn purge_sessions(&self, purged: &mut Purged) -> Result<usize, CoreError> {
        let limit = self.limit(self.periods.sessions_days);
        let batch = i64_of(BATCH as u64);
        let mut tx = self.pool.begin().await?;
        lock(&mut tx).await?;
        let (history, known_since) = purge_history(&mut tx, limit).await?;
        // Ended sessions (an unclosed one ends at its maximum length at the
        // latest), not held, whose recording is gone or that have none. What
        // an emergency access opened waits for its review (ADR-0039).
        let sessions = sqlx::query_scalar!(
            r#"SELECT s.id::text AS "id!"
               FROM access_session s
               JOIN access_grant g ON g.jti = s.jti
               LEFT JOIN session_transcript t ON t.session_id = s.id
               WHERE COALESCE(s.closed_at, s.opened_at + g.max_session_secs) < $1
                 AND NOT EXISTS (SELECT 1 FROM retention_hold h WHERE h.session_id = s.id)
                 AND (t.session_id IS NULL OR t.removed_at IS NOT NULL)
                 AND NOT EXISTS (SELECT 1 FROM access_rule ar
                                   JOIN emergency_access e ON e.id = ar.emergency_id
                                  WHERE ar.id = g.rule_id AND e.reviewed_at IS NULL)
               ORDER BY s.opened_at, s.id
               LIMIT $2"#,
            i64_of(limit),
            batch,
        )
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query!(
            "DELETE FROM session_transcript WHERE session_id = ANY($1::text[]::uuid[])",
            &sessions,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "DELETE FROM access_session WHERE id = ANY($1::text[]::uuid[])",
            &sessions,
        )
        .execute(&mut *tx)
        .await?;
        // Expired grants that opened no session (any more).
        let grants = sqlx::query!(
            "DELETE FROM access_grant WHERE jti IN (
                 SELECT g.jti FROM access_grant g
                 WHERE g.expires_at < $1
                   AND NOT EXISTS (SELECT 1 FROM access_session s WHERE s.jti = g.jti)
                 ORDER BY g.expires_at LIMIT $2)",
            i64_of(limit),
            batch,
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let logins = delete_logins(&mut tx, limit).await?;
        let requests = delete_requests(&mut tx, limit.min(known_since)).await?;
        let reviews = delete_reviews(&mut tx, limit).await?;
        let emergencies = delete_emergencies(&mut tx, limit.min(known_since)).await?;
        let counts = (sessions.len() as u64, grants, logins, requests);
        let mut appended = Vec::new();
        if counts != (0, 0, 0, 0) || history > 0 || reviews > 0 || emergencies > 0 {
            let event = core_event(EventKind::RetentionPurged)
                .u64(field::PURGED_SESSIONS, counts.0)
                .u64(field::PURGED_GRANTS, counts.1)
                .u64(field::PURGED_LOGIN_SESSIONS, counts.2)
                .u64(field::PURGED_ACCESS_REQUESTS, counts.3)
                .u64(field::PURGED_HISTORY, history)
                .u64(field::PURGED_REVIEWS, reviews)
                .u64(field::PURGED_EMERGENCIES, emergencies)
                .u64(field::PURGED_BEFORE, limit)
                .u64(field::RETENTION_DAYS, u64::from(self.periods.sessions_days));
            appended.push(audit::append(&mut tx, event).await?);
        }
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&appended);
        purged.sessions += counts.0;
        purged.grants += counts.1;
        purged.login_sessions += counts.2;
        purged.access_requests += counts.3;
        purged.history += history;
        purged.reviews += reviews;
        purged.emergencies += emergencies;
        let largest = counts.0.max(counts.1).max(counts.2).max(counts.3);
        Ok(usize::try_from(largest).unwrap_or(usize::MAX))
    }

    /// The accounts, by batches of one transaction: the factors of the
    /// disabled ones, those past `accounts_days`, the emptied rows free of
    /// any reference.
    async fn purge_accounts(&self, purged: &mut Purged) -> Result<(), CoreError> {
        let now = self.now();
        // The links too old to work, with the TOTP secrets they carry.
        let mut tx = self.begin().await?;
        crate::people::invitations::purge(&mut tx, now).await?;
        self.seal(tx, vec![]).await?;
        loop {
            let mut tx = self.begin().await?;
            let erased = erasure::erase_due_factors(&mut tx, now).await?;
            let events = erased
                .iter()
                .map(|(id, factors)| {
                    erasure::factors_event(core_event(EventKind::UserFactorsErased), *id, factors)
                })
                .collect();
            self.seal(tx, events).await?;
            purged.factors += erased.len() as u64;
            if erased.len() < BATCH {
                break;
            }
        }
        let limit = self.limit(self.periods.accounts_days);
        loop {
            let mut tx = self.begin().await?;
            let due = erasure::due_accounts(&mut tx, limit, now, &self.directories).await?;
            if due.is_empty() {
                break;
            }
            erasure::erase(&mut tx, &due, now).await?;
            let events = due
                .iter()
                .map(|id| {
                    Ok(core_event(EventKind::UserErased)
                        .uuid(field::USER_ID, uuid(id)?.to_bytes())
                        .text(field::ORIGIN, "retention")
                        .u64(field::RETENTION_DAYS, u64::from(self.periods.accounts_days)))
                })
                .collect::<Result<_, CoreError>>()?;
            self.seal(tx, events).await?;
            purged.accounts += due.len() as u64;
            for id in &due {
                tracing::info!(event = "user.erased", user = %id, origin = "retention", "compte effacé à échéance");
            }
            if due.len() < BATCH {
                break;
            }
        }
        loop {
            let mut tx = self.begin().await?;
            let removed = erasure::remove_emptied(&mut tx).await?;
            tx.commit().await?;
            purged.emptied_rows += removed as u64;
            if removed < BATCH {
                break;
            }
        }
        Ok(())
    }

    /// A transaction that holds the lock of the purge.
    async fn begin(&self) -> Result<Tx<'static>, CoreError> {
        let mut tx = self.pool.begin().await?;
        lock(&mut tx).await?;
        Ok(tx)
    }

    /// Writes the granting `events` and commits: without them, nothing of
    /// the batch is deleted.
    async fn seal(&self, mut tx: Tx<'static>, events: Vec<Event>) -> Result<(), CoreError> {
        let appended = append_all(&mut tx, events).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&appended);
        Ok(())
    }
}

/// Raises the start of the history of the rights to `limit`, at most one
/// day ago ([`crate::history`]); the database deletes with it what ended
/// before. Returns how many periods went, and the start, Unix seconds.
async fn purge_history(tx: &mut Tx<'_>, limit: u64) -> Result<(u64, u64), CoreError> {
    let limit = i64_of(limit);
    let gone = sqlx::query_scalar!(
        r#"SELECT count(*) AS "gone!" FROM access_history h, access_history_start s
           WHERE h.ended_at <= LEAST(to_timestamp($1::bigint), now() - interval '1 day')
             AND s.known_since < LEAST(to_timestamp($1::bigint), now() - interval '1 day')"#,
        limit,
    )
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query!(
        "UPDATE access_history_start
            SET known_since = LEAST(to_timestamp($1::bigint), now() - interval '1 day')
          WHERE known_since < LEAST(to_timestamp($1::bigint), now() - interval '1 day')",
        limit,
    )
    .execute(&mut **tx)
    .await?;
    let known_since = sqlx::query_scalar!(
        r#"SELECT floor(extract(epoch FROM known_since))::bigint AS "known_since!"
           FROM access_history_start"#
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok((
        u64::try_from(gone).unwrap_or(0),
        u64::try_from(known_since).unwrap_or(0),
    ))
}

/// Deletes one batch of the login sessions expired before `limit` without
/// grant, with their portal session and their flows; returns how many.
async fn delete_logins(tx: &mut Tx<'_>, limit: u64) -> Result<u64, CoreError> {
    let logins = sqlx::query_scalar!(
        r#"SELECT l.id::text AS "id!" FROM login_session l
           WHERE l.expires_at < $1
             AND NOT EXISTS (SELECT 1 FROM access_grant g WHERE g.login_session_id = l.id)
           ORDER BY l.expires_at, l.id
           LIMIT $2"#,
        i64_of(limit),
        i64_of(BATCH as u64),
    )
    .fetch_all(&mut **tx)
    .await?;
    sqlx::query!(
        "DELETE FROM federated_flow WHERE login_session_id = ANY($1::text[]::uuid[])",
        &logins,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "DELETE FROM web_session WHERE login_session_id = ANY($1::text[]::uuid[])",
        &logins,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "DELETE FROM login_session WHERE id = ANY($1::text[]::uuid[])",
        &logins,
    )
    .execute(&mut **tx)
    .await?;
    Ok(logins.len() as u64)
}

/// Deletes the campaigns ended before `limit`, with their lists; returns how
/// many. There are never more than a few: ten may be open at once, for a
/// week at least.
async fn delete_reviews(tx: &mut Tx<'_>, limit: u64) -> Result<u64, CoreError> {
    Ok(sqlx::query!(
        "DELETE FROM review_campaign WHERE closed_at < $1",
        i64_of(limit),
    )
    .execute(&mut **tx)
    .await?
    .rows_affected())
}

/// Deletes one batch of the emergency accesses past their end and reviewed
/// before `limit`, with their rules; returns how many. One not reviewed is
/// never purged (the database refuses it too), nor one whose rule a kept
/// grant was issued under.
async fn delete_emergencies(tx: &mut Tx<'_>, limit: u64) -> Result<u64, CoreError> {
    let ended = sqlx::query_scalar!(
        r#"SELECT e.id::text AS "id!" FROM emergency_access e
           LEFT JOIN access_rule r ON r.emergency_id = e.id
           WHERE GREATEST(e.valid_until, e.reviewed_at) < $1 AND e.reviewed_at IS NOT NULL
             AND NOT EXISTS (SELECT 1 FROM access_grant g WHERE g.rule_id = r.id)
           ORDER BY e.opened_at, e.id
           LIMIT $2"#,
        i64_of(limit),
        i64_of(BATCH as u64),
    )
    .fetch_all(&mut **tx)
    .await?;
    if ended.is_empty() {
        // No statement on the rules: it would raise the policy version.
        return Ok(0);
    }
    sqlx::query!(
        "DELETE FROM access_rule WHERE emergency_id = ANY($1::text[]::uuid[])",
        &ended,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "DELETE FROM emergency_access WHERE id = ANY($1::text[]::uuid[])",
        &ended,
    )
    .execute(&mut **tx)
    .await?;
    Ok(ended.len() as u64)
}

/// Deletes one batch of the access requests ended before `limit`, with the
/// rules their approvals created; returns how many. An approved request
/// ends with its range. It stays as long as a grant issued under its rule
/// does: a session not purged yet, or held, keeps the reason it was allowed
/// for.
async fn delete_requests(tx: &mut Tx<'_>, limit: u64) -> Result<u64, CoreError> {
    let requests = sqlx::query_scalar!(
        r#"SELECT q.id::text AS "id!"
           FROM access_request q
           LEFT JOIN access_rule r ON r.request_id = q.id
           WHERE CASE q.state
                     WHEN 'pending' THEN q.expires_at
                     WHEN 'approved' THEN GREATEST(q.decided_at, r.valid_until)
                     ELSE COALESCE(q.decided_at, q.ended_at)
                 END < $1
             AND NOT EXISTS (SELECT 1 FROM access_grant g WHERE g.rule_id = r.id)
           ORDER BY q.created_at, q.id
           LIMIT $2"#,
        i64_of(limit),
        i64_of(BATCH as u64),
    )
    .fetch_all(&mut **tx)
    .await?;
    if requests.is_empty() {
        // No statement on the rules: it would raise the policy version.
        return Ok(0);
    }
    sqlx::query!(
        "DELETE FROM access_rule WHERE request_id = ANY($1::text[]::uuid[])",
        &requests,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "DELETE FROM access_request WHERE id = ANY($1::text[]::uuid[])",
        &requests,
    )
    .execute(&mut **tx)
    .await?;
    Ok(requests.len() as u64)
}

/// A litigation hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    /// The access session held.
    pub session: Uuid,
    /// Why.
    pub reason: String,
    /// When, Unix seconds.
    pub held_at: u64,
    /// The database user of the command.
    pub held_by: String,
}

/// The reason of a hold or of an erasure, trimmed, if acceptable.
pub(crate) fn reason_of(reason: &str) -> Result<&str, CoreError> {
    let reason = reason.trim();
    let chars = reason.chars().count();
    if !(MIN_HOLD_REASON..=MAX_HOLD_REASON).contains(&chars) || reason.chars().any(char::is_control)
    {
        return Err(CoreError::Invalid(format!(
            "motif : de {MIN_HOLD_REASON} à {MAX_HOLD_REASON} caractères, sans caractère de \
             contrôle"
        )));
    }
    Ok(reason)
}

/// Holds the access session `session` for a litigation, for `reason`
/// (required): neither the session nor its recording is purged until
/// [`remove_hold`]. The actor is the database user; `retention.hold_added`
/// is written in the transaction. Returns whether its recording was
/// already purged (the hold then keeps only the rows).
///
/// # Errors
///
/// [`CoreError::Invalid`] for a reason too short or too long, or a session
/// already held; [`CoreError::NotFound`] for an unknown session (or one
/// already purged); [`CoreError::Database`] or [`CoreError::AuditWrite`].
pub async fn add_hold(
    pool: &PgPool,
    session: Uuid,
    reason: &str,
    now: u64,
) -> Result<bool, CoreError> {
    let reason = reason_of(reason)?;
    let mut tx = pool.begin().await?;
    lock(&mut tx).await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let found = sqlx::query!(
        r#"SELECT t.purged_at AS "purged?" FROM access_session s
           LEFT JOIN session_transcript t ON t.session_id = s.id
           WHERE s.id = $1::text::uuid"#,
        session.to_string(),
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(found) = found else {
        return Err(CoreError::NotFound(format!(
            "identifiant de session d'accès {session}"
        )));
    };
    let inserted = sqlx::query!(
        "INSERT INTO retention_hold (session_id, reason, held_at, held_by)
         VALUES ($1::text::uuid, $2, $3, $4) ON CONFLICT DO NOTHING",
        session.to_string(),
        reason,
        i64_of(now),
        actor,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        return Err(CoreError::Invalid(format!(
            "la session d'accès {session} est déjà gelée"
        )));
    }
    let event = admin_event(EventKind::RetentionHoldAdded, actor)
        .uuid(field::ACCESS_SESSION, session.to_bytes())
        .text(field::REASON, truncate(reason));
    commit_granting(tx, event).await?;
    tracing::warn!(event = "retention.hold_added", access_session = %session, "session gelée");
    Ok(found.purged.is_some())
}

/// Removes the hold of `session`, for `reason` (required):
/// `retention.hold_removed` is written in the transaction; the next pass
/// purges what is past its period.
///
/// # Errors
///
/// [`CoreError::Invalid`] for a reason too short or too long;
/// [`CoreError::NotFound`] for a session not held; [`CoreError::Database`]
/// or [`CoreError::AuditWrite`].
pub async fn remove_hold(pool: &PgPool, session: Uuid, reason: &str) -> Result<(), CoreError> {
    let reason = reason_of(reason)?;
    let mut tx = pool.begin().await?;
    lock(&mut tx).await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let removed = sqlx::query!(
        "DELETE FROM retention_hold WHERE session_id = $1::text::uuid",
        session.to_string(),
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if removed == 0 {
        return Err(CoreError::NotFound(format!(
            "gel de la session d'accès {session}"
        )));
    }
    let event = admin_event(EventKind::RetentionHoldRemoved, actor)
        .uuid(field::ACCESS_SESSION, session.to_bytes())
        .text(field::REASON, truncate(reason));
    commit_granting(tx, event).await?;
    tracing::warn!(event = "retention.hold_removed", access_session = %session, "gel retiré");
    Ok(())
}

/// Every hold, oldest first.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn holds(pool: &PgPool) -> Result<Vec<Hold>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT session_id::text AS "session!", reason, held_at, held_by
           FROM retention_hold ORDER BY held_at, session_id"#
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(Hold {
                session: uuid(&r.session)?,
                reason: r.reason,
                held_at: u64::try_from(r.held_at).unwrap_or(0),
                held_by: r.held_by,
            })
        })
        .collect()
}

pub(crate) async fn lock(tx: &mut Tx<'_>) -> Result<(), CoreError> {
    sqlx::query!("SELECT pg_advisory_xact_lock($1)", LOCK)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn append_all(tx: &mut Tx<'_>, events: Vec<Event>) -> Result<Vec<Appended>, CoreError> {
    if events.is_empty() {
        return Ok(Vec::new());
    }
    audit::append_many(tx, events).await
}

/// Writes a granting record and commits; the record is the last statement.
pub(crate) async fn commit_granting(mut tx: Tx<'_>, event: Event) -> Result<(), CoreError> {
    notify_audit(&mut tx).await?;
    audit::append(&mut tx, event).await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))
}

fn format_of(name: &str) -> Result<Format, CoreError> {
    Format::parse(name)
        .ok_or_else(|| CoreError::Database(format!("format d'enregistrement inconnu : {name}")))
}

fn core_event(kind: EventKind) -> Event {
    Event::new(kind, Outcome::Success, ActorKind::Core, audit::CORE_ACTOR)
}

fn admin_event(kind: EventKind, actor: String) -> Event {
    Event::new(kind, Outcome::Success, ActorKind::Admin, actor)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_reasons_are_bounded() {
        assert!(reason_of("court").is_err());
        assert!(reason_of("   courtcourt   ").is_ok());
        assert_eq!(
            reason_of("  plainte n° 2026-114  ").unwrap(),
            "plainte n° 2026-114"
        );
        assert!(reason_of(&"x".repeat(MAX_HOLD_REASON)).is_ok());
        assert!(reason_of(&"x".repeat(MAX_HOLD_REASON + 1)).is_err());
        assert!(reason_of("plainte\nn° 2026-114").is_err());
    }
}
