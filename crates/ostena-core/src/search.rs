//! Search in the history of the sessions (ADR-0046).
//!
//! - The **index** ([`Indexer`]): once a recording is sealed, a background
//!   task reads it again, cuts what it showed into passages
//!   ([`ostena_recorder::search`]) and writes one row for each: when, where
//!   in the recording, and the keyed hash of each of its words. The rows of
//!   a recording and its mark `indexed_at` are one transaction: a stop
//!   leaves it to be read again, and so are the recordings sealed before
//!   the index existed.
//! - A **search** ([`find`]) goes from the most recent period to the oldest,
//!   asks for the passages that have the hash of every word, and opens each
//!   in its recording to check it: what it returns was really shown.
//! - The **purge** of a recording deletes its rows ([`forget`]); an empty
//!   period goes with its key ([`close_periods`]).
//!
//! Without the master key of the recordings, there is no search: the index
//! would be a readable copy of what the sessions showed.

pub(crate) mod keys;

use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use ostena_recorder::search::{Line, Passage, Query, Reader, Source, normalise, words};
use ostena_tunnel::Uuid;
use sqlx::{PgConnection, PgPool};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use self::keys::SearchKey;
use crate::error::CoreError;
use crate::store::{i64_of, unix_now, uuid};
use crate::stored::{StoredFile, closed_files, read_files};
use crate::transcripts::{Cursor, Format, Transcripts, WindowRead};

/// `SCH-E001`: no search on this core.
pub const DISABLED: &str = "SCH-E001";
/// `SCH-E002`: the search was too long and is given up.
pub const TOO_LONG: &str = "SCH-E002";
/// `SCH-E003`: too many searches at the same time.
pub const BUSY: &str = "SCH-E003";

/// The label of a `SCH-E…` code.
pub fn label(code: &str) -> &'static str {
    match code {
        DISABLED => "recherche dans l'historique absente ou désactivée sur ce core",
        TOO_LONG => "recherche trop longue : précisez les mots ou la période",
        BUSY => "trop de recherches en cours, à réessayer",
        _ => "recherche refusée",
    }
}

/// Between two looks at what is to be indexed.
const INTERVAL: Duration = Duration::from_secs(10);
/// Bytes of clear text read at once: one chunk of a recording (ADR-0035).
const WINDOW: usize = 64 * 1024;
/// Bytes of clear text read to check a passage, at most: the longest line of
/// a file and what surrounds it.
const MAX_CHECKED: usize = 2 * 1024 * 1024;
/// Passages written at once.
const BATCH: usize = 256;
/// Most passages returned.
pub const MAX_HITS: usize = 50;
/// Most passages opened by a search.
pub const MAX_OPENED: usize = 200;
/// Most lines of an excerpt, and most characters of a line of it.
const EXCERPT_LINES: usize = 3;
const EXCERPT_CHARS: usize = 300;
/// Longest time of a statement of a search.
const STATEMENT_TIMEOUT: &str = "SET LOCAL statement_timeout = '5s'";
/// A twelfth of a mean year, in seconds.
const PERIOD_SECS: i64 = 2_629_746;

/// The period of a session opened at `opened_at`.
fn period_of(opened_at: i64) -> i32 {
    i32::try_from(opened_at.max(0) / PERIOD_SECS).unwrap_or(i32::MAX)
}

/// What the plaintext of a recording is, if it has words.
const fn source_of(format: Format) -> Option<Source> {
    match format {
        Format::Asciicast => Some(Source::Terminal),
        Format::WebJsonl => Some(Source::Web),
        Format::MkvWeb => Some(Source::WebScreen),
        Format::Mkv => None,
    }
}

/// The background task that keeps the index.
pub struct Indexer {
    pool: PgPool,
    transcripts: Arc<Transcripts>,
    /// Those that cannot be read: not tried again before the next start.
    unreadable: HashSet<Uuid>,
}

/// A recording to index.
struct ToIndex {
    session: Uuid,
    format: Format,
    source: Source,
    opened_at: i64,
    files: Vec<StoredFile>,
}

/// A row of the index, but its period and its session.
struct Row {
    at: i64,
    from: Cursor,
    skip: usize,
    words: Vec<i32>,
}

impl Indexer {
    /// The indexer of `transcripts`; `None` without the master key of the
    /// recordings.
    pub fn new(pool: PgPool, transcripts: Arc<Transcripts>) -> Option<Self> {
        transcripts.recording_kid()?;
        Some(Self {
            pool,
            transcripts,
            unreadable: HashSet::new(),
        })
    }

    /// Runs it.
    pub fn spawn(mut self) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if let Err(e) = self.catch_up().await {
                    tracing::warn!(event = "search.index_delayed", code = e.code(), "{e}");
                }
                tokio::time::sleep(INTERVAL).await;
            }
        })
    }

    /// Indexes what is sealed and not indexed yet, the most recent first;
    /// how many recordings were.
    ///
    /// # Errors
    ///
    /// [`CoreError`]: the recording being read is left to the next time.
    pub async fn catch_up(&mut self) -> Result<usize, CoreError> {
        let mut indexed = 0;
        while let Some(recording) = self.next().await? {
            let session = recording.session;
            if self.index(recording).await? {
                indexed += 1;
            } else {
                self.unreadable.insert(session);
            }
        }
        Ok(indexed)
    }

    async fn next(&self) -> Result<Option<ToIndex>, CoreError> {
        let skipped: Vec<String> = self.unreadable.iter().map(Uuid::to_string).collect();
        let row = sqlx::query!(
            r#"SELECT t.session_id::text AS "session!", t.format, t.sha256, t.size, t.state,
                      t.wrapped_key, t.key_kid, t.segment, s.opened_at
               FROM session_transcript t JOIN access_session s ON s.id = t.session_id
               WHERE t.indexed_at IS NULL AND t.purged_at IS NULL AND t.state <> 'recording'
                 AND t.format IN ('asciicast', 'web-jsonl', 'mkv-web')
                 AND t.session_id <> ALL ($1::text[]::uuid[])
               ORDER BY t.sealed_at DESC
               LIMIT 1"#,
            &skipped,
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let session = uuid(&row.session)?;
        let format = Format::parse(&row.format)
            .ok_or_else(|| CoreError::Database("format d'enregistrement inconnu".into()))?;
        let mut files = if row.segment > 1 {
            closed_files(&self.pool, session).await?
        } else {
            Vec::new()
        };
        files.extend(StoredFile::of(
            row.segment,
            (row.sha256, row.size),
            (row.wrapped_key, row.key_kid),
            row.state == "sealed",
        ));
        Ok(source_of(format).map(|source| ToIndex {
            session,
            format,
            source,
            opened_at: row.opened_at,
            files,
        }))
    }

    /// Writes the rows of a recording; whether it could be read.
    async fn index(&self, recording: ToIndex) -> Result<bool, CoreError> {
        let session = recording.session;
        let period = period_of(recording.opened_at);
        self.open_period(period).await?;
        let mut tx = self.pool.begin().await?;
        // Locked: the period stays while its recording is read.
        let key = period_key(&mut tx, &self.transcripts, period, true).await?;
        let Some(key) = key else {
            tracing::error!(
                event = "search.key_unavailable",
                period,
                "clé de la recherche absente ou impossible à déballer : période non indexée"
            );
            return Ok(false);
        };
        let (send, mut rows) = mpsc::channel(4);
        let transcripts = self.transcripts.clone();
        let read =
            tokio::task::spawn_blocking(move || read_rows(&transcripts, &recording, &key, &send));
        let mut passages = 0;
        while let Some(batch) = rows.recv().await {
            passages += batch.len();
            write_rows(&mut tx, period, session, &batch).await?;
        }
        let read = read
            .await
            .map_err(|e| CoreError::Database(format!("lecture interrompue : {e}")))?;
        if let Err(why) = read {
            tracing::warn!(
                event = "search.recording_unreadable",
                access_session = %session,
                "enregistrement non indexé : {why}"
            );
            return Ok(false);
        }
        // Last, so that a purge in between is not undone: it waits for this
        // transaction, or this one finds the recording purged.
        let marked = sqlx::query!(
            "UPDATE session_transcript SET indexed_at = $2
             WHERE session_id = $1::text::uuid AND purged_at IS NULL AND indexed_at IS NULL",
            session.to_string(),
            i64_of(unix_now()),
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if marked == 1 {
            tx.commit().await?;
            tracing::debug!(event = "search.indexed", access_session = %session, passages);
        }
        Ok(true)
    }

    /// Makes the key and the partition of `period`, if they are not there.
    async fn open_period(&self, period: i32) -> Result<(), CoreError> {
        let there = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM search_period WHERE period = $1) AS "is!""#,
            period,
        )
        .fetch_one(&self.pool)
        .await?;
        if there {
            return Ok(());
        }
        let key = self
            .transcripts
            .new_search_key(period)
            .map_err(|e| CoreError::Keys(e.to_string()))?;
        let Some((wrapped, kid)) = key else {
            return Ok(());
        };
        sqlx::query!(
            "SELECT search_period_open($1, $2, $3)",
            period,
            wrapped,
            kid
        )
        .execute(&self.pool)
        .await?;
        tracing::info!(event = "search.period_opened", period);
        Ok(())
    }
}

/// The key of `period`, its row locked against its removal if `held`.
async fn period_key(
    db: &mut PgConnection,
    transcripts: &Transcripts,
    period: i32,
    held: bool,
) -> Result<Option<SearchKey>, CoreError> {
    let row = if held {
        sqlx::query!(
            "SELECT wrapped_key, key_kid FROM search_period WHERE period = $1 FOR KEY SHARE",
            period,
        )
        .fetch_optional(db)
        .await?
        .map(|r| (r.wrapped_key, r.key_kid))
    } else {
        sqlx::query!(
            "SELECT wrapped_key, key_kid FROM search_period WHERE period = $1",
            period,
        )
        .fetch_optional(db)
        .await?
        .map(|r| (r.wrapped_key, r.key_kid))
    };
    Ok(row.and_then(|(wrapped, kid)| transcripts.search_key(period, &wrapped, &kid)))
}

/// Reads a recording from its start and sends the rows of its passages, off
/// the runtime. An altered file is not indexed.
fn read_rows(
    transcripts: &Transcripts,
    recording: &ToIndex,
    key: &SearchKey,
    send: &mpsc::Sender<Vec<Row>>,
) -> Result<(), String> {
    if recording.files.is_empty() {
        // An incomplete recording without its file.
        return Ok(());
    }
    let id = (recording.session, recording.format);
    let mut reader = Reader::at(recording.source);
    // Where the windows start, in bytes of clear text, from the one that
    // holds the start of the passage being read.
    let mut windows: Vec<(u64, Cursor)> = Vec::new();
    let mut total = 0u64;
    let mut from = Some(Cursor::START);
    let mut batch = Vec::new();
    while let Some(cursor) = from {
        let window = read_files(transcripts, id, &recording.files, Some(cursor), WINDOW)
            .map_err(|e| e.to_string())?;
        let WindowRead::Bytes { plain, next } = window else {
            return Err("fichier différent de son sceau".into());
        };
        windows.push((total, cursor));
        total += plain.len() as u64;
        for passage in reader.feed(&plain) {
            batch.push(row(recording, key, &mut windows, &passage));
        }
        from = next;
        if batch.len() >= BATCH && send.blocking_send(std::mem::take(&mut batch)).is_err() {
            return Err("base indisponible".into());
        }
    }
    if let Some(passage) = reader.finish() {
        batch.push(row(recording, key, &mut windows, &passage));
    }
    if !batch.is_empty() && send.blocking_send(batch).is_err() {
        return Err("base indisponible".into());
    }
    Ok(())
}

fn row(
    recording: &ToIndex,
    key: &SearchKey,
    windows: &mut Vec<(u64, Cursor)>,
    passage: &Passage,
) -> Row {
    let before = windows.partition_point(|(start, _)| *start <= passage.start);
    windows.drain(..before.saturating_sub(1));
    let (start, from) = windows
        .first()
        .copied()
        .unwrap_or((passage.start, Cursor::START));
    let mut hashes = Vec::new();
    for line in &passage.lines {
        words(&normalise(&line.text), |word| hashes.push(key.hash(word)));
    }
    hashes.sort_unstable();
    hashes.dedup();
    Row {
        at: i64_of(shown_at(
            recording.source,
            recording.opened_at,
            &passage.lines[0],
        )),
        from,
        skip: usize::try_from(passage.start - start).unwrap_or(usize::MAX),
        words: hashes,
    }
}

/// When a line was shown, Unix seconds.
fn shown_at(source: Source, opened_at: i64, line: &Line) -> u64 {
    let secs = line.at_us / 1_000_000;
    match source {
        Source::Terminal => u64::try_from(opened_at).unwrap_or(0).saturating_add(secs),
        Source::Web | Source::WebScreen => secs,
    }
}

/// Writes rows with `COPY`.
async fn write_rows(
    db: &mut PgConnection,
    period: i32,
    session: Uuid,
    rows: &[Row],
) -> Result<(), CoreError> {
    let mut text = String::new();
    for row in rows {
        let _ = write!(
            text,
            "{period}\t{}\t{session}\t{}\t{}\t{}\t{{",
            row.at, row.from.offset, row.from.index, row.skip
        );
        for (i, word) in row.words.iter().enumerate() {
            let _ = write!(text, "{}{word}", if i == 0 { "" } else { "," });
        }
        text.push_str("}\n");
    }
    let mut copy = db
        .copy_in_raw(
            "COPY search_passage (period, at, session_id, file_offset, chunk, skip, words) \
             FROM STDIN",
        )
        .await?;
    copy.send(text.into_bytes()).await?;
    copy.finish().await?;
    Ok(())
}

/// Deletes from the index what the recording of `session` showed, in the
/// transaction of its purge.
pub(crate) async fn forget(db: &mut PgConnection, session: Uuid) -> Result<(), CoreError> {
    sqlx::query!(
        "DELETE FROM search_passage WHERE session_id = $1::text::uuid",
        session.to_string(),
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Closes the periods that ended and have nothing left: their keys are
/// destroyed, and what a backup still has of the index says nothing more.
/// How many went.
pub(crate) async fn close_periods(pool: &PgPool, now: u64) -> Result<u64, CoreError> {
    // Not the last ended one either: a session may still open its first row.
    let ended = period_of(i64_of(now)) - 1;
    let periods = sqlx::query_scalar!(
        r#"SELECT p.period FROM search_period p
           WHERE p.period < $1
             AND NOT EXISTS (SELECT 1 FROM search_passage s WHERE s.period = p.period)
             AND NOT EXISTS (SELECT 1 FROM session_transcript t
                               JOIN access_session a ON a.id = t.session_id
                              WHERE t.indexed_at IS NULL AND t.purged_at IS NULL
                                AND t.format IN ('asciicast', 'web-jsonl', 'mkv-web')
                                AND a.opened_at / $2 = p.period)
           ORDER BY p.period"#,
        ended,
        PERIOD_SECS,
    )
    .fetch_all(pool)
    .await?;
    let mut closed = 0;
    for period in periods {
        let gone = sqlx::query_scalar!(r#"SELECT search_period_close($1) AS "gone!""#, period)
            .fetch_one(pool)
            .await?;
        if gone {
            closed += 1;
            tracing::info!(event = "search.period_closed", period);
        }
    }
    Ok(closed)
}

/// What is searched, and where.
#[derive(Debug, Clone)]
pub struct Search {
    /// The words.
    pub query: Query,
    /// Only the sessions of this user; `None`: those of everyone.
    pub user: Option<Uuid>,
    /// Only the sessions whose user, resource, display name or
    /// `account@resource` contains it (case ignored).
    pub filter: Option<String>,
    /// Shown from this instant on, Unix seconds.
    pub from: Option<u64>,
    /// Shown before this instant.
    pub until: Option<u64>,
}

/// Lines that a session showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The session.
    pub session: Uuid,
    /// When the line that matches was shown, Unix seconds.
    pub at: u64,
    /// The same from the start of the recording, in milliseconds.
    pub offset_ms: u64,
    /// Some lines around it.
    pub lines: Vec<String>,
    /// Which one of them matches.
    pub line: usize,
}

/// What a search found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    /// Most recent first.
    pub hits: Vec<Hit>,
    /// There may be more: narrow the search.
    pub more: bool,
    /// Recordings sealed and not indexed yet, which were not searched.
    pub pending: u64,
}

/// Why a search gave nothing.
#[derive(Debug, thiserror::Error)]
pub enum FindError {
    /// A statement was cut at its longest time.
    #[error("recherche trop longue")]
    TooLong,
    /// The store failed.
    #[error("{0}")]
    Core(CoreError),
}

impl From<CoreError> for FindError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<sqlx::Error> for FindError {
    fn from(e: sqlx::Error) -> Self {
        // `query_canceled`: the statement timeout.
        let cut = e
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .is_some_and(|code| code == "57014");
        if cut {
            Self::TooLong
        } else {
            Self::Core(e.into())
        }
    }
}

/// A passage that may match.
struct Candidate {
    session: Uuid,
    at: i64,
    from: Cursor,
    skip: usize,
}

/// Searches the index and checks what it gives.
///
/// # Errors
///
/// [`FindError`].
pub async fn find(
    pool: &PgPool,
    transcripts: &Arc<Transcripts>,
    search: &Search,
) -> Result<Found, FindError> {
    let mut found = Found {
        pending: pending(pool).await?,
        ..Found::default()
    };
    let periods = sqlx::query_scalar!(
        "SELECT period FROM search_period WHERE $1::integer IS NULL OR period <= $1
         ORDER BY period DESC",
        search.until.map(|t| period_of(i64_of(t))),
    )
    .fetch_all(pool)
    .await?;
    let mut opened = 0;
    for period in periods {
        let mut after = None;
        loop {
            let candidates = candidates(pool, transcripts, search, period, after.take()).await?;
            let last = candidates.len() < MAX_HITS;
            for candidate in candidates {
                if opened == MAX_OPENED || found.hits.len() == MAX_HITS {
                    found.more = true;
                    return Ok(found);
                }
                opened += 1;
                if let Some(hit) = check(pool, transcripts, search, &candidate).await? {
                    found.hits.push(hit);
                }
                after = Some(candidate);
            }
            if last {
                break;
            }
        }
    }
    Ok(found)
}

/// Recordings still to index.
async fn pending(pool: &PgPool) -> Result<u64, CoreError> {
    let n = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM session_transcript
           WHERE indexed_at IS NULL AND purged_at IS NULL AND state <> 'recording'
             AND format IN ('asciicast', 'web-jsonl', 'mkv-web')"#
    )
    .fetch_one(pool)
    .await?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// The passages of `period` that have the hash of every word, those that
/// come after `after`, most recent first.
async fn candidates(
    pool: &PgPool,
    transcripts: &Transcripts,
    search: &Search,
    period: i32,
    after: Option<Candidate>,
) -> Result<Vec<Candidate>, FindError> {
    let mut tx = pool.begin().await?;
    sqlx::query(STATEMENT_TIMEOUT).execute(&mut *tx).await?;
    let Some(key) = period_key(&mut tx, transcripts, period, false).await? else {
        tracing::error!(
            event = "search.key_unavailable",
            period,
            "clé de la recherche absente ou impossible à déballer : période ignorée"
        );
        return Ok(Vec::new());
    };
    let mut hashes = Vec::new();
    search.query.words(|word| hashes.push(key.hash(word)));
    let (at, session, offset, skip) = after.map_or((i64::MAX, None, 0, 0), |c| {
        let skip = i32::try_from(c.skip).unwrap_or(i32::MAX);
        (
            c.at,
            Some(c.session.to_string()),
            i64_of(c.from.offset),
            skip,
        )
    });
    let rows = sqlx::query!(
        r#"SELECT p.session_id::text AS "session!", p.at, p.file_offset, p.chunk, p.skip
           FROM search_passage p
           WHERE p.period = $1 AND p.words @> $2
             AND ($3::bigint IS NULL OR p.at >= $3) AND ($4::bigint IS NULL OR p.at < $4)
             AND (p.at < $7 OR (p.at = $7 AND (p.session_id, p.file_offset, p.skip)
                                               < ($8::text::uuid, $9::bigint, $10::integer)))
             AND EXISTS (SELECT 1 FROM access_session s
                           JOIN session_transcript t ON t.session_id = s.id
                           JOIN access_grant g ON g.jti = s.jti
                           JOIN login_session l ON l.id = g.login_session_id
                           JOIN app_user u ON u.id = l.user_id
                           JOIN resource r ON r.id = g.resource_id
                          WHERE s.id = p.session_id AND t.purged_at IS NULL
                            AND ($5::text IS NULL OR l.user_id = $5::text::uuid)
                            AND ($6::text IS NULL
                                 OR strpos(lower(u.name), lower($6)) > 0
                                 OR strpos(lower(g.account || '@' || r.name), lower($6)) > 0
                                 OR strpos(lower(r.display_name), lower($6)) > 0))
           ORDER BY p.at DESC, p.session_id DESC, p.file_offset DESC, p.skip DESC
           LIMIT $11"#,
        period,
        &hashes,
        search.from.map(i64_of),
        search.until.map(i64_of),
        search.user.map(|u| u.to_string()),
        search.filter,
        at,
        session,
        offset,
        skip,
        i64_of(MAX_HITS as u64),
    )
    .fetch_all(&mut *tx)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(Candidate {
                session: uuid(&r.session)?,
                at: r.at,
                from: Cursor {
                    offset: u64::try_from(r.file_offset).unwrap_or(0),
                    index: u64::try_from(r.chunk).unwrap_or(0),
                },
                skip: usize::try_from(r.skip).unwrap_or(0),
            })
        })
        .collect()
}

/// Opens a passage in its recording: what it shows, if it matches.
async fn check(
    pool: &PgPool,
    transcripts: &Arc<Transcripts>,
    search: &Search,
    candidate: &Candidate,
) -> Result<Option<Hit>, CoreError> {
    let session = candidate.session;
    let row = sqlx::query!(
        "SELECT t.format, t.sha256, t.size, t.state, t.wrapped_key, t.key_kid, t.segment,
                s.opened_at
         FROM session_transcript t JOIN access_session s ON s.id = t.session_id
         WHERE t.session_id = $1::text::uuid AND t.purged_at IS NULL",
        session.to_string(),
    )
    .fetch_optional(pool)
    .await?;
    // Purged since.
    let Some(row) = row else {
        return Ok(None);
    };
    let Some((format, source)) =
        Format::parse(&row.format).and_then(|f| source_of(f).map(|s| (f, s)))
    else {
        return Ok(None);
    };
    let mut files = if row.segment > 1 {
        closed_files(pool, session).await?
    } else {
        Vec::new()
    };
    files.extend(StoredFile::of(
        row.segment,
        (row.sha256, row.size),
        (row.wrapped_key, row.key_kid),
        row.state == "sealed",
    ));
    let (from, skip) = (candidate.from, candidate.skip);
    let transcripts = transcripts.clone();
    let passage = tokio::task::spawn_blocking(move || {
        read_passage(&transcripts, (session, format, source), &files, from, skip)
    })
    .await
    .map_err(|e| CoreError::Database(format!("lecture interrompue : {e}")))?;
    let Some(passage) = passage else {
        tracing::warn!(
            event = "search.recording_unreadable",
            access_session = %session,
            "passage illisible : résultat ignoré"
        );
        return Ok(None);
    };
    let Some(found) = search.query.find(&passage.lines) else {
        return Ok(None);
    };
    let line = &passage.lines[found];
    let first = found
        .saturating_sub(1)
        .min(passage.lines.len().saturating_sub(EXCERPT_LINES));
    let lines = passage.lines[first..].iter().take(EXCERPT_LINES);
    let at = shown_at(source, row.opened_at, line);
    let offset_ms = match source {
        Source::Terminal => line.at_us / 1000,
        Source::Web | Source::WebScreen => (line.at_us / 1000).saturating_sub(
            u64::try_from(row.opened_at)
                .unwrap_or(0)
                .saturating_mul(1000),
        ),
    };
    Ok(Some(Hit {
        session,
        at,
        offset_ms,
        lines: lines
            .map(|l| l.text.chars().take(EXCERPT_CHARS).collect())
            .collect(),
        line: found - first,
    }))
}

/// The passage that starts `skip` bytes after `from`; `None` if it is not
/// there.
fn read_passage(
    transcripts: &Transcripts,
    (session, format, source): (Uuid, Format, Source),
    files: &[StoredFile],
    from: Cursor,
    skip: usize,
) -> Option<Passage> {
    let mut reader = Reader::at(source);
    let mut from = Some(from);
    let mut skip = skip;
    let mut read = 0;
    while let Some(cursor) = from
        && read < MAX_CHECKED
    {
        let window = read_files(transcripts, (session, format), files, Some(cursor), WINDOW);
        let Ok(WindowRead::Bytes { plain, next }) = window else {
            return None;
        };
        read += plain.len();
        let text = plain.get(skip..)?;
        skip = 0;
        if let Some(passage) = reader.feed(text).into_iter().next() {
            return Some(passage);
        }
        from = next;
    }
    reader.finish()
}
