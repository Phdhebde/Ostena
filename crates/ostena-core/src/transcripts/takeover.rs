//! The recordings that a stop of the core left without an end: the core that
//! starts, on this node or on the other one, goes on with them (ADR-0041,
//! section 8).
//!
//! 1. **Waiting.** [`recover`] registers them; the agent, whose session went
//!    on, has its grace to resume its stream. Nothing changes on the disk
//!    until it does. Not resumed, or not resumable, a recording is sealed as
//!    it is, incomplete (`REC-E005`), as before.
//! 2. **Where it stands.** An asciicast is cut to its last state, what
//!    follows was not acknowledged. The other formats are read again from
//!    their start: their files hold the bytes of the agent.
//! 3. **Closing.** The file is cut, made immutable, and copied to the other
//!    node unless this one is declared alone. Then one transaction seals it
//!    (`transcript.sealed`, not final, `REC-E007`) and names the next one,
//!    with its key: a stop before it starts all this again, a stop after it
//!    goes on from the new file. No file is closed twice.
//! 4. **Going on.** The agent is told what is kept, and sends what follows.
//!
//! A recording whose end was received needs no agent: it is sealed whole.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use ostena_audit::Event;
use ostena_crypto::recording::{HEADER_LEN, Opener};
use ostena_crypto::sha256::Hasher;
use ostena_recorder::Sealed;
use ostena_tunnel::recording::{RESUME_TIMEOUT, send_offset};
use ostena_tunnel::{Channel, Uuid};
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::state::{SealedState, StateFile};
use super::{
    Before, CONTINUED, Command, Context, Created, Ending, Format, INCOMPLETE, Item, RESUME_MARGIN,
    Received, Recording, Resumption, Start, StreamReader, Transcripts, conclude, create_file,
    files, is_immutable, measure, measured, record, register_streams, seal_last, seal_rights,
    sealed_event,
};
use crate::audit::{self, Recorder};
use crate::copies;
use crate::error::CoreError;
use crate::store::i64_of;

/// One file of a recording, as its row says.
#[derive(Debug, Clone)]
struct Part {
    wrapped: Vec<u8>,
    kid: String,
    /// Closed: its seal, `None` if nothing of it was kept.
    seal: Option<([u8; 32], u64)>,
}

/// A recording without an end.
struct Abandoned {
    agent: Uuid,
    session: Uuid,
    format: Format,
    /// The rank of its last file.
    segment: u16,
    command: Option<Command>,
    /// Its files, if another core can go on with them.
    parts: BTreeMap<u16, Part>,
    grace: Duration,
    kid: Option<String>,
}

/// What [`recover`] found.
pub struct Recovered {
    /// Recordings sealed as incomplete at once: not resumable.
    pub sealed: usize,
    pool: PgPool,
    recorder: Arc<Recorder>,
    store: Arc<Transcripts>,
    waiting: Vec<(Abandoned, mpsc::Sender<Channel>, mpsc::Receiver<Channel>)>,
}

impl std::fmt::Debug for Recovered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recovered")
            .field("sealed", &self.sealed)
            .field("waiting", &self.waiting.len())
            .finish_non_exhaustive()
    }
}

impl Recovered {
    /// How many wait for their agent.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Waits for the agents, one task for each recording: once the copy to
    /// the other node is set up, if there is one.
    pub fn spawn(self, now: fn() -> u64) -> Vec<JoinHandle<()>> {
        let Self {
            pool,
            recorder,
            store,
            waiting,
            ..
        } = self;
        waiting
            .into_iter()
            .map(|(abandoned, resume_to, streams)| {
                let (pool, recorder, store) = (pool.clone(), recorder.clone(), store.clone());
                tokio::spawn(async move {
                    let at = Context {
                        pool: &pool,
                        recorder: &recorder,
                        store: &store,
                        agent: abandoned.agent,
                        session: abandoned.session,
                        format: abandoned.format,
                    };
                    let registered = Recording {
                        store: &store,
                        session: abandoned.session,
                        resume_to,
                    };
                    resume(&at, &store, abandoned, streams, now).await;
                    drop(registered);
                })
            })
            .collect()
    }
}

/// Finds the recordings left unsealed by a stop of the core. Those that an
/// agent may resume are registered, and wait for it once
/// [`Recovered::spawn`] is called; the others are sealed as incomplete
/// (`REC-E005`), from their files as they are.
///
/// # Errors
///
/// [`CoreError`] if they cannot be read or sealed: the start is refused,
/// an unsealed transcript must not stay unnoticed.
pub async fn recover(
    pool: &PgPool,
    recorder: &Arc<Recorder>,
    store: &Arc<Transcripts>,
    now: u64,
) -> Result<Recovered, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT session_id::text AS "session!", agent_id::text AS "agent!",
                  command_hmac, command_len, command_kid, format, wrapped_key, key_kid,
                  segment, grace_secs
           FROM session_transcript WHERE state = 'recording'"#
    )
    .fetch_all(pool)
    .await?;
    let mut recovered = Recovered {
        sealed: 0,
        pool: pool.clone(),
        recorder: recorder.clone(),
        store: store.clone(),
        waiting: Vec::new(),
    };
    for row in rows {
        let session = crate::store::uuid(&row.session)?;
        let agent = crate::store::uuid(&row.agent)?;
        // The hash of a command, kept in the row as soon as it was known.
        let command = match (&row.command_hmac, row.command_len, &row.command_kid) {
            (Some(tag), Some(len), Some(kid)) => Some(Command {
                tag: <[u8; 32]>::try_from(tag.as_slice()).map_err(|_| {
                    CoreError::Database(format!("empreinte de commande invalide ({session})"))
                })?,
                len: usize::try_from(len).unwrap_or(0),
                kid: kid.clone(),
            }),
            _ => None,
        };
        let format = Format::parse(&row.format).ok_or_else(|| {
            CoreError::Database(format!("format d'enregistrement inconnu ({session})"))
        })?;
        let segment = u16::try_from(row.segment)
            .map_err(|_| CoreError::Database(format!("segment invalide ({session})")))?;
        let grace = row.grace_secs.and_then(|g| u64::try_from(g).ok());
        let mut parts = BTreeMap::new();
        // Without its key nor its grace, nothing to go on with.
        if let (Some(wrapped), Some(kid), Some(_)) = (row.wrapped_key, &row.key_kid, grace) {
            parts = closed_parts(pool, session).await?;
            let kid = kid.clone();
            let seal = None;
            parts.insert(segment, Part { wrapped, kid, seal });
        }
        let abandoned = Abandoned {
            agent,
            session,
            format,
            segment,
            command,
            parts,
            grace: Duration::from_secs(grace.unwrap_or(0)),
            kid: row.key_kid,
        };
        // Every rank up to this one, with room for the next.
        if abandoned.parts.len() == usize::from(segment) && segment < u16::MAX - 1 {
            tracing::info!(
                event = "transcript.awaited",
                agent = %agent,
                session = %session,
                segment,
                grace_secs = abandoned.grace.as_secs(),
                "enregistrement interrompu par l'arrêt du core : reprise par l'agent attendue"
            );
            let (resume_to, streams) = register_streams(store, agent, session);
            recovered.waiting.push((abandoned, resume_to, streams));
            continue;
        }
        let at = Context {
            pool,
            recorder,
            store,
            agent,
            session,
            format,
        };
        seal_as_it_is(&at, &abandoned, now).await?;
        recovered.sealed += 1;
    }
    store.sweep_states(pool).await?;
    Ok(recovered)
}

/// The closed files of the recording of `session`.
async fn closed_parts(pool: &PgPool, session: Uuid) -> Result<BTreeMap<u16, Part>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT segment, sha256, size, wrapped_key AS "wrapped_key!", key_kid
           FROM transcript_segment
           WHERE session_id = $1::text::uuid AND wrapped_key IS NOT NULL"#,
        session.to_string(),
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|row| {
            let seal = match (row.sha256, row.size) {
                (Some(sha256), Some(size)) => Some((
                    <[u8; 32]>::try_from(sha256).ok()?,
                    u64::try_from(size).ok()?,
                )),
                _ => None,
            };
            let part = Part {
                wrapped: row.wrapped_key,
                kid: row.key_kid,
                seal,
            };
            Some((u16::try_from(row.segment).ok()?, part))
        })
        .collect::<Option<_>>()
        .ok_or_else(|| CoreError::Database(format!("segment invalide ({session})")))
}

/// Seals the last file of a recording as it is, incomplete.
async fn seal_as_it_is(at: &Context<'_>, abandoned: &Abandoned, now: u64) -> Result<(), CoreError> {
    let path = at
        .store
        .segment_path(at.session, abandoned.segment, at.format);
    let worm = at.store.worm;
    let ending = {
        let path = path.clone();
        tokio::task::spawn_blocking(move || {
            let on_disk = measure(&path)?;
            if on_disk.is_some() {
                seal_rights(&path, worm)?;
            }
            Ok::<_, io::Error>((on_disk, is_immutable(&path)))
        })
        .await
        .unwrap_or_else(|e| Err(io::Error::other(e)))
    };
    let (on_disk, immutable) =
        ending.map_err(|e| CoreError::Startup(format!("{} : {e}", path.display())))?;
    let ending = Ending {
        segment: abandoned.segment,
        last: true,
        sealed: on_disk.map(|(size, sha256)| measured(size, sha256)),
        output_bytes: 0,
        reason: None,
        code: Some(INCOMPLETE),
        command: abandoned.command.clone(),
        immutable,
        kid: abandoned.kid.clone(),
        copied: None,
    };
    seal_last(at, &ending, now).await?;
    tracing::warn!(
        event = "transcript.incomplete",
        agent = %at.agent,
        session = %at.session,
        code = INCOMPLETE,
        "transcript interrompu par l'arrêt du core, scellé incomplet"
    );
    Ok(())
}

/// Where a recording stands on the disk.
struct Standing {
    /// What goes on from there; its end reason if the end was received.
    start: Start,
    /// Bytes of the last file to keep, and their digest: 0 if there is
    /// nothing, not even its header.
    len: u64,
    sha256: [u8; 32],
    /// The file has its final chunk after the end of the transcript.
    whole: bool,
    /// The state of an asciicast at the end of its last file, if it has one.
    state: Option<SealedState>,
}

type Reason = String;

/// Reads the last file of a recording up to `limit` bytes of authentic
/// chunks, handed to `sink`: how many, their digest, and whether the final
/// chunk is among them.
fn read_part(
    store: &Transcripts,
    (session, segment, format): (Uuid, u16, Format),
    part: &Part,
    limit: u64,
    sink: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<(u64, [u8; 32], bool), Reason> {
    let path = store.segment_path(session, segment, format);
    let key = store
        .data_key(session, format, (&part.wrapped, &part.kid))
        .map_err(|e| e.to_string())?;
    let mut opener = Opener::new(key, session.to_bytes(), format.content());
    let mut hasher = Hasher::new();
    match files::authentic(&path, limit, &mut opener, &mut hasher, sink) {
        Ok(len) => Ok((len, hasher.finish(), opener.is_complete())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((0, hasher.finish(), false)),
        Err(e) => Err(format!("{} : {e}", path.display())),
    }
}

/// The last file of an asciicast, without a state: no more than its header.
/// With more, its state is lost, and what it holds is not to be cut.
fn read_header(
    store: &Transcripts,
    (session, segment): (Uuid, u16),
    part: &Part,
) -> Result<(u64, [u8; 32], bool), Reason> {
    let at = (session, segment, Format::Asciicast);
    let read = read_part(store, at, part, u64::MAX, |_| Ok(()))?;
    if read.0 > HEADER_LEN as u64 {
        return Err("état absent".into());
    }
    Ok(read)
}

/// Where the asciicast of `session` stands.
fn standing_cast(
    store: &Transcripts,
    session: Uuid,
    segment: u16,
    parts: &BTreeMap<u16, Part>,
) -> Result<Standing, Reason> {
    let format = Format::Asciicast;
    let last = parts.get(&segment).ok_or("segment sans clé")?;
    // The state of the last file; before its first one, that of the file
    // before it.
    for (&rank, part) in parts.iter().rev() {
        let key = store
            .state_key(session, rank, (&part.wrapped, &part.kid))
            .map_err(|e| e.to_string())?;
        let path = store.state_path(session, rank);
        let Some((state, sealed)) =
            StateFile::read(&path, key).map_err(|e| format!("{} : {e}", path.display()))?
        else {
            continue;
        };
        let here = rank == segment;
        let (len, sha256, whole) = if here {
            let at = (session, segment, format);
            read_part(store, at, last, state.len, |_| Ok(()))?
        } else {
            read_header(store, (session, segment), last)?
        };
        if here && len != state.len {
            return Err(format!(
                "fichier plus court que son état ({len} octets sur {})",
                state.len
            ));
        }
        return Ok(Standing {
            start: Start {
                reader: StreamReader::resume(store, &state.cast),
                received: state.mark,
                out: Received {
                    reason: state.ended,
                    output_bytes: state.cast.output_bytes(),
                    ..Received::default()
                },
                before: Before {
                    mark: state.mark,
                    cast: Some(state.cast),
                    ..Before::default()
                },
            },
            len,
            sha256,
            whole: here && whole && state.ended.is_some(),
            state: here.then_some(sealed),
        });
    }
    // Nothing was acknowledged without a state.
    let empty = |part: &Part| part.seal.is_none_or(|(_, size)| size <= HEADER_LEN as u64);
    if !parts.values().all(empty) {
        return Err("état absent".into());
    }
    let (len, sha256, _) = read_header(store, (session, segment), last)?;
    Ok(Standing {
        start: Start::fresh(store, session, format),
        len,
        sha256,
        whole: false,
        state: None,
    })
}

/// Where a recording written as received stands: its files, read again.
fn standing_raw(
    store: &Transcripts,
    (session, segment, format): (Uuid, u16, Format),
    parts: &BTreeMap<u16, Part>,
) -> Result<Standing, Reason> {
    let mut start = Start::fresh(store, session, format);
    let mut standing = None;
    for (&rank, part) in parts {
        let (reader, out, before) = (&mut start.reader, &mut start.out, &mut start.before);
        let received = &mut start.received;
        let sink = |plain: &[u8]| {
            *received += plain.len() as u64;
            reader.feed(plain);
            while let Some(item) = reader.next_unit(out).map_err(io::Error::other)? {
                if let Item::Unit(_, message) = item {
                    before.messages += u64::from(message);
                }
            }
            Ok(())
        };
        if rank < segment && part.seal.is_none() {
            continue;
        }
        let limit = part.seal.map_or(u64::MAX, |(_, size)| size);
        let (len, sha256, whole) = read_part(store, (session, rank, format), part, limit, sink)?;
        if rank == segment {
            standing = Some((len, sha256, whole));
        } else if part.seal != Some((sha256, len)) {
            return Err(format!("segment {rank} absent ou différent de son sceau"));
        }
    }
    let (len, sha256, whole) = standing.ok_or("segment sans clé")?;
    start.out.output_bytes = start.reader.output_bytes();
    start.before.mark = start.received;
    start.before.cut = start.reader.pending();
    let ended = start.out.reason.is_some();
    if ended && start.reader.finish().is_err() {
        return Err("octets après la fin de l'enregistrement".into());
    }
    Ok(Standing {
        start,
        len,
        sha256,
        whole: whole && ended,
        state: None,
    })
}

/// The newest stream of `streams`, as they come: an agent that waits too
/// long for an answer comes back with another one.
/// Never ends.
async fn keep_newest(
    streams: &mut mpsc::Receiver<Channel>,
    newest: &mut Option<Channel>,
) -> Infallible {
    while let Some(channel) = streams.recv().await {
        *newest = Some(channel);
    }
    std::future::pending().await
}

/// Goes on with a recording: see the module documentation.
async fn resume(
    at: &Context<'_>,
    store: &Arc<Transcripts>,
    abandoned: Abandoned,
    mut streams: mpsc::Receiver<Channel>,
    now: fn() -> u64,
) {
    let wait = abandoned.grace + RESUME_MARGIN;
    let deadline = Instant::now() + wait;
    let mut newest = None;
    let taken = take_over(
        at,
        store,
        &abandoned,
        (&mut streams, &mut newest),
        deadline,
        now,
    )
    .await;
    let mark = match taken {
        Ok(Taken::Whole(standing)) => {
            let mark = standing.start.received;
            if let Err(e) = seal_whole(at, &abandoned, *standing, now()).await {
                return failed(at, &e);
            }
            mark
        }
        Ok(Taken::Next(created, mut start)) => {
            let (mark, segment) = (start.received, created.segment);
            start.out.command = abandoned.command.clone();
            tracing::info!(
                event = "transcript.taken_over",
                agent = %at.agent,
                session = %at.session,
                segment,
                offset = mark,
                "enregistrement poursuivi dans un nouveau segment"
            );
            let ended = start.out.reason.is_some();
            let mut channel = if ended { None } else { newest.take() };
            if let Some(channel) = &mut channel {
                // A failure shows on the next read.
                let _ = send_offset(channel, mark).await;
            }
            let resumption = Resumption {
                streams: &mut streams,
                wait,
            };
            let recorded = record(at, channel.as_mut(), *created, *start, resumption).await;
            conclude(at, channel, segment, recorded, now, || true).await;
            if !ended {
                return;
            }
            mark
        }
        // The transaction may have been written: the next start will tell.
        Ok(Taken::Unknown(e)) => return failed(at, &e),
        Err(reason) => {
            tracing::warn!(
                event = "transcript.not_resumed",
                agent = %at.agent,
                session = %at.session,
                code = INCOMPLETE,
                "enregistrement non poursuivi : {reason}"
            );
            if let Some(channel) = &mut newest {
                super::recording::refuse(channel);
            }
            if let Err(e) = seal_as_it_is(at, &abandoned, now()).await {
                failed(at, &e);
            }
            return;
        }
    };
    // The agent had sent everything: it only waits to be told so.
    loop {
        let channel = match newest.take() {
            Some(channel) => Some(channel),
            None => tokio::time::timeout_at(deadline, streams.recv())
                .await
                .ok()
                .flatten(),
        };
        let Some(mut channel) = channel else { return };
        let answered = async {
            // Where it goes on from, then the acknowledgement.
            for _ in 0..2 {
                send_offset(&mut channel, mark).await.ok()?;
            }
            channel.send.finish().ok()?;
            while channel.recv.read(&mut [0; 64]).await.ok()?.is_some() {}
            Some(())
        };
        let _ = tokio::time::timeout(RESUME_TIMEOUT, answered).await;
    }
}

/// Goes on with a recording up to its next file, once its agent is back.
async fn take_over(
    at: &Context<'_>,
    store: &Arc<Transcripts>,
    abandoned: &Abandoned,
    (streams, newest): (&mut mpsc::Receiver<Channel>, &mut Option<Channel>),
    deadline: Instant,
    now: fn() -> u64,
) -> Result<Taken, Reason> {
    let standing = tokio::select! {
        standing = standing(at, store, abandoned, deadline) => standing?,
        never = keep_newest(streams, newest) => match never {},
    };
    if standing.whole {
        return Ok(Taken::Whole(Box::new(standing)));
    }
    if standing.start.out.reason.is_none() && newest.is_none() {
        *newest = tokio::time::timeout_at(deadline, streams.recv())
            .await
            .map_err(|_| "non repris par l'agent pendant la grâce")?;
    }
    tokio::select! {
        taken = close(at, abandoned, standing, deadline, now) => taken,
        never = keep_newest(streams, newest) => match never {},
    }
}

fn failed(at: &Context<'_>, e: &CoreError) {
    tracing::error!(
        event = "transcript.seal_failed",
        agent = %at.agent,
        session = %at.session,
        code = e.code(),
        "enregistrement interrompu laissé non scellé, repris au prochain démarrage : {e}"
    );
}

/// What a recording became.
enum Taken {
    /// Its end was received, and its file finished.
    Whole(Box<Standing>),
    /// The next file.
    Next(Box<Created>, Box<Start>),
    /// The database failed.
    Unknown(CoreError),
}

/// Where a recording stands, with what the other node has more: a crash of
/// this one may have lost what both had acknowledged.
async fn standing(
    at: &Context<'_>,
    store: &Arc<Transcripts>,
    abandoned: &Abandoned,
    deadline: Instant,
) -> Result<Standing, Reason> {
    let (session, format, segment) = (at.session, at.format, abandoned.segment);
    if let (Some(copies), Some(part)) = (store.copies(), abandoned.parts.get(&segment)) {
        let source = source(at, segment, part);
        tokio::time::timeout_at(deadline, copies.complete(store, &source, format))
            .await
            .map_err(|_| "autre nœud injoignable pendant la grâce")?;
    }
    let _slot = store.takeovers.acquire().await.map_err(|e| e.to_string())?;
    let (store, parts) = (store.clone(), abandoned.parts.clone());
    tokio::task::spawn_blocking(move || match format {
        Format::Asciicast => standing_cast(&store, session, segment, &parts),
        Format::Mkv | Format::WebJsonl | Format::MkvWeb => {
            standing_raw(&store, (session, segment, format), &parts)
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

fn source(at: &Context<'_>, segment: u16, part: &Part) -> copies::Source {
    copies::Source {
        id: copies::file_id(at.session, segment, at.format),
        path: at.store.segment_path(at.session, segment, at.format),
        wrapped: part.wrapped.clone(),
        kid: part.kid.clone(),
    }
}

/// Seals a recording whose end was received and whose file is whole.
async fn seal_whole(
    at: &Context<'_>,
    abandoned: &Abandoned,
    standing: Standing,
    now: u64,
) -> Result<(), CoreError> {
    let path = at
        .store
        .segment_path(at.session, abandoned.segment, at.format);
    keep(&path, standing.len, at.store.worm)
        .await
        .map_err(|e| CoreError::Startup(format!("{} : {e}", path.display())))?;
    let (events, invalid_utf8) = counts(&standing.start.before);
    let ending = Ending {
        segment: abandoned.segment,
        last: true,
        sealed: Some(Sealed {
            sha256: standing.sha256,
            size: standing.len,
            events,
            invalid_utf8,
        }),
        output_bytes: standing.start.out.output_bytes,
        reason: standing.start.out.reason,
        code: None,
        command: abandoned.command.clone(),
        immutable: is_immutable(&path),
        kid: abandoned.kid.clone(),
        copied: None,
    };
    seal_last(at, &ending, now).await
}

/// Events and invalid sequences so far.
fn counts(before: &Before) -> (u64, u64) {
    before
        .cast
        .as_ref()
        .map_or((before.messages, 0), |c| (c.events(), c.invalid_utf8()))
}

/// Cuts a file to `len` bytes and seals it as it is then.
async fn keep(path: &std::path::Path, len: u64, worm: bool) -> io::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        if len == 0 {
            return files::discard(&path);
        }
        let done = std::fs::metadata(&path)?.len() == len && (!worm || is_immutable(&path));
        if !done {
            files::reopen(&path, worm, len)?.sync_all()?;
        }
        seal_rights(&path, worm)
    })
    .await
    .unwrap_or_else(|e| Err(io::Error::other(e)))
}

/// Closes the last file of a recording and creates the next one.
async fn close(
    at: &Context<'_>,
    abandoned: &Abandoned,
    standing: Standing,
    deadline: Instant,
    now: fn() -> u64,
) -> Result<Taken, Reason> {
    let (session, segment) = (at.session, abandoned.segment);
    let part = abandoned.parts.get(&segment).ok_or("segment sans clé")?;
    let source = source(at, segment, part);
    let path = &source.path;
    let io = |e: io::Error| e.to_string();
    keep(path, standing.len, at.store.worm).await.map_err(io)?;
    let sealed = (standing.len > 0).then_some((standing.sha256, standing.len));
    let copied = match (at.store.copies(), sealed) {
        (Some(copies), Some((sha256, size))) => {
            let copy = copies.copy_closed(&source, (size, sha256), standing.state);
            tokio::time::timeout_at(deadline, copy)
                .await
                .map_err(|_| "segment non copié sur l'autre nœud pendant la grâce")?
        }
        _ => None,
    };
    // Left by a takeover that did not reach the database.
    let next = segment + 1;
    let leftovers = [
        at.store.segment_path(session, next, at.format),
        at.store.state_path(session, next),
    ];
    tokio::task::spawn_blocking(move || leftovers.iter().try_for_each(|p| files::discard(p)))
        .await
        .map_err(|e| e.to_string())?
        .map_err(io)?;
    let master = &at
        .store
        .keys
        .as_ref()
        .ok_or("clé maîtresse absente")?
        .current;
    let key = master
        .master
        .new_data_key(session.to_bytes(), at.format.content())
        .map_err(|e| e.to_string())?;
    let created = create_file(at.store, (session, next, at.format), Some(key)).await?;
    let (events, invalid_utf8) = counts(&standing.start.before);
    let ending = Ending {
        segment,
        last: false,
        sealed: sealed.map(|(sha256, size)| Sealed {
            sha256,
            size,
            events,
            invalid_utf8,
        }),
        output_bytes: standing.start.out.output_bytes,
        reason: None,
        code: Some(CONTINUED),
        command: abandoned.command.clone(),
        immutable: sealed.is_some() && is_immutable(path),
        kid: Some(part.kid.clone()),
        copied,
    };
    let wrapped = created.key.as_ref().map(|(_, w)| w.as_slice());
    let event = sealed_event(at, &ending);
    match move_on(at, &ending, (wrapped, master.kid()), event, now()).await {
        Ok(()) => {}
        Err(e) => return Ok(Taken::Unknown(e)),
    }
    if copied.is_none()
        && let Some(copies) = at.store.copies()
    {
        copies.left_behind();
    }
    Ok(Taken::Next(Box::new(created), Box::new(standing.start)))
}

/// Seals a file that is not the last one and names the next, with its key,
/// in one transaction.
async fn move_on(
    at: &Context<'_>,
    ending: &Ending,
    (wrapped, kid): (Option<&[u8]>, &str),
    event: Event,
    now: u64,
) -> Result<(), CoreError> {
    let (session, segment) = (at.session.to_string(), i32::from(ending.segment));
    let mut tx = at.pool.begin().await?;
    let closed = sqlx::query!(
        "INSERT INTO transcript_segment
                (session_id, segment, sealed_at, sha256, size, wrapped_key, key_kid, copied_to)
         SELECT session_id, segment, $3, $4, $5, wrapped_key, key_kid, $6
         FROM session_transcript
         WHERE session_id = $1::text::uuid AND state = 'recording' AND segment = $2
         FOR UPDATE",
        session,
        segment,
        i64_of(now),
        ending.sealed.as_ref().map(|s| &s.sha256[..]),
        ending.sealed.as_ref().map(|s| i64_of(s.size)),
        ending.copied.as_ref().map(|c| &c[..]),
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let moved = sqlx::query!(
        "UPDATE session_transcript SET segment = segment + 1, wrapped_key = $3, key_kid = $4
         WHERE session_id = $1::text::uuid AND state = 'recording' AND segment = $2",
        session,
        segment,
        wrapped,
        kid,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if (closed, moved) != (1, 1) {
        return Err(CoreError::Database(format!(
            "segment {segment} de l'enregistrement {session} déjà clos"
        )));
    }
    let appended = audit::append(&mut tx, event).await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
    at.recorder.critical(&[appended]);
    Ok(())
}

#[cfg(test)]
mod tests;
