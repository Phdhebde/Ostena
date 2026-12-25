//! Two copies of each recording (ADR-0041, section 8): with a pair, what
//! the active core writes is also on the other node before the agent is
//! told that it is written.
//!
//! - **While a session is recorded** ([`Copies::follow`]): the bytes that
//!   the writer put in the file are read again from it and sent; the agent
//!   gets its acknowledgement once both nodes have them. Nothing more is
//!   kept in memory, whatever the delay: the file is the queue. A link that
//!   comes back goes on from what the other node has.
//! - **Taken over** ([`Copies::complete`], [`Copies::copy_closed`]): what
//!   the core that goes on with a recording keeps of it is that of both
//!   nodes, before the agent forgets anything.
//! - **Declared alone** (`ostena core pair solo`, or the witness), the
//!   acknowledgement is that of this node again.
//! - **Catch-up**: each time the link comes back, the sealed recordings that
//!   the other node lacks are copied, one at a time. `copied_to` in their
//!   row names the storage that has them. The other way too: a file absent
//!   from this node, whose row is sealed, is fetched from the other one.
//! - **Purge** ([`Copies::remove`]): a purged recording is removed on both
//!   nodes before its row says so.
//!
//! The other node is a passive core ([`Receiver`]), joined through the
//! relays ([`ostena_pair::recordings`]). It has the master key: it checks
//! each chunk before it writes it.

mod receiver;
mod stored;

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ostena_pair::recordings::{
    self, Failure, FileId, MAX_BYTES, Request, Response, Seal, VERSION, read_frame,
};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use tokio::io::AsyncWriteExt as _;
use tokio::net::UnixStream;
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

pub use receiver::Receiver;
use stored::{Opened, StoreError, Stored};

use crate::error::CoreError;
use crate::transcripts::state::SealedState;
use crate::transcripts::{Format, Progress, Transcripts};

/// Requests in progress at once, of [`MAX_BYTES`] at most: what bounds the
/// memory of both sides.
const IN_FLIGHT: usize = 32;
/// Between two attempts to reach the other core.
const RETRY: Duration = Duration::from_millis(500);
/// Between two signs of life of an idle link.
const PING: Duration = Duration::from_secs(2);
/// Longest wait for an answer: beyond it, the link is given up.
const ANSWER: Duration = Duration::from_secs(5);
/// The same, for a file that the other node may have to read whole.
const LONG_ANSWER: Duration = Duration::from_secs(120);
/// The passive side gives up a link silent for that long.
const QUIET: Duration = Duration::from_secs(10);
/// Without the other core for that long, the sessions will soon be cut:
/// said once.
const STALLED: Duration = Duration::from_secs(10);
/// Wait for the other node at the end of a recording: the agent waits for 5 s
/// (`ostena_tunnel::recording::FINISH_TIMEOUT`). Later, it is caught up.
const END_WAIT: Duration = Duration::from_secs(4);
/// Pause after a refusal of the other core, and after a failed catch-up.
const REFUSED_PAUSE: Duration = Duration::from_secs(5);
const CATCH_UP_PAUSE: Duration = Duration::from_secs(30);
/// Rows read at once by the catch-up.
const BATCH: i64 = 100;

/// The format of a `content` of [`FileId`].
fn format_of(content: u8) -> Option<Format> {
    // The two of Matroska have the same files.
    Format::ALL
        .into_iter()
        .find(|f| f.content() as u8 == content)
}

/// The names of a file.
pub(crate) fn file_id(session: Uuid, segment: u16, format: Format) -> FileId {
    FileId {
        session: session.to_bytes(),
        segment,
        content: format.content() as u8,
    }
}

/// The seal of a file that was just written.
pub(crate) fn seal_of(sealed: &ostena_recorder::Sealed) -> Seal {
    Seal {
        size: sealed.size,
        sha256: sealed.sha256,
    }
}

/// Why a request had no useful answer.
#[derive(Debug)]
enum Trouble {
    /// The link is lost.
    Down,
    /// The other core said no.
    Refused(Failure, String),
    /// This node cannot read its own file.
    Local(String),
}

impl std::fmt::Display for Trouble {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Down => f.write_str("autre nœud injoignable"),
            Self::Refused(_, reason) => write!(f, "refusé par l'autre nœud : {reason}"),
            Self::Local(reason) => write!(f, "fichier de ce nœud : {reason}"),
        }
    }
}

type Waiting = HashMap<u32, oneshot::Sender<Response>>;

/// A link to the passive core.
struct Link {
    /// Its storage.
    store: [u8; 16],
    frames: mpsc::Sender<Vec<u8>>,
    /// `None` once the link is lost.
    waiting: Arc<Mutex<Option<Waiting>>>,
    numbers: AtomicU32,
    slots: Semaphore,
    /// Given up: an answer did not come.
    given_up: Notify,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Link {
    async fn ask(&self, request: &Request, wait: Duration) -> Result<Response, Trouble> {
        let _slot = self.slots.acquire().await.map_err(|_| Trouble::Down)?;
        let number = self.numbers.fetch_add(1, Ordering::Relaxed);
        let (answer, answered) = oneshot::channel();
        lock(&self.waiting)
            .as_mut()
            .ok_or(Trouble::Down)?
            .insert(number, answer);
        let exchanged = tokio::time::timeout(wait, async {
            self.frames
                .send(request.encode(number))
                .await
                .map_err(|_| Trouble::Down)?;
            answered.await.map_err(|_| Trouble::Down)
        })
        .await;
        match exchanged {
            Ok(Ok(Response::Failed { failure, reason })) => Err(Trouble::Refused(failure, reason)),
            Ok(answer) => answer,
            Err(_) => {
                self.given_up.notify_one();
                Err(Trouble::Down)
            }
        }
    }

    async fn held(&self, request: &Request, wait: Duration) -> Result<u64, Trouble> {
        match self.ask(request, wait).await? {
            Response::Held { len } => Ok(len),
            _ => Err(unexpected()),
        }
    }

    async fn done(&self, request: &Request, wait: Duration) -> Result<(), Trouble> {
        match self.ask(request, wait).await? {
            Response::Done => Ok(()),
            _ => Err(unexpected()),
        }
    }
}

fn unexpected() -> Trouble {
    Trouble::Refused(Failure::Refused, "réponse inattendue".into())
}

/// A file to copy, and its key as stored in its row.
#[derive(Debug, Clone)]
pub(crate) struct Source {
    pub(crate) id: FileId,
    pub(crate) path: PathBuf,
    pub(crate) wrapped: Vec<u8>,
    pub(crate) kid: String,
}

impl Source {
    fn open(&self, seal: Option<Seal>) -> Result<Request, Trouble> {
        let shape = |_| Trouble::Local("clé enveloppée mal formée".into());
        Ok(Request::Open {
            file: self.id,
            kid: self
                .kid
                .as_bytes()
                .try_into()
                .map_err(|_| Trouble::Local("identifiant de clé mal formé".into()))?,
            wrapped: Box::new(self.wrapped.as_slice().try_into().map_err(shape)?),
            seal,
        })
    }
}

/// Reads up to [`MAX_BYTES`] bytes of `file` before `end`.
async fn piece(file: &Arc<File>, offset: u64, end: u64) -> Result<Vec<u8>, Trouble> {
    let file = file.clone();
    let len = usize::try_from(end.saturating_sub(offset)).map_or(MAX_BYTES, |n| n.min(MAX_BYTES));
    let read = tokio::task::spawn_blocking(move || {
        let mut bytes = vec![0; len];
        file.read_exact_at(&mut bytes, offset).map(|()| bytes)
    })
    .await
    .unwrap_or_else(|e| Err(io::Error::other(e)));
    read.map_err(|e| Trouble::Local(e.to_string()))
}

/// Sends the bytes of `file` from `held` to `end`, the last ones with the
/// state of the recording there.
async fn send(
    link: &Link,
    id: FileId,
    file: &Arc<File>,
    held: &mut u64,
    (end, state): (u64, Option<&SealedState>),
) -> Result<(), Trouble> {
    let mut state = state.map(|s| Box::new(*s));
    while *held < end || state.is_some() {
        let bytes = piece(file, *held, end).await?;
        let last = *held + bytes.len() as u64 >= end;
        let sent = bytes.len() as u64;
        let request = Request::Data {
            file: id,
            offset: *held,
            bytes,
            state: if last { state.take() } else { None },
        };
        let now = link.held(&request, ANSWER).await?;
        if now != *held + sent {
            return Err(unexpected());
        }
        *held = now;
    }
    Ok(())
}

/// The active side of the copy.
pub struct Copies {
    peer: String,
    link: watch::Sender<Option<Arc<Link>>>,
    /// This node is declared alone.
    alone: watch::Receiver<bool>,
    /// A recording was sealed without its copy.
    behind: Notify,
}

impl std::fmt::Debug for Copies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Copies").finish_non_exhaustive()
    }
}

/// The copy of a recording in progress; dropped, it stops.
pub(crate) struct Following {
    copies: Arc<Copies>,
    seal: oneshot::Sender<Seal>,
    task: JoinHandle<Option<[u8; 16]>>,
    local: watch::Receiver<Progress>,
    acked: Arc<watch::Sender<Progress>>,
}

impl Drop for Following {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Copies {
    /// Starts to copy the recordings of `transcripts` to the core of
    /// `peer`, through the relay whose sockets are in `socket_dir`; returns
    /// the tasks to stop with the core.
    ///
    /// # Errors
    ///
    /// [`CoreError::Startup`] without a master key: nothing crosses the
    /// relays in clear.
    pub fn start(
        socket_dir: &std::path::Path,
        peer: &str,
        transcripts: &Arc<Transcripts>,
        pool: &PgPool,
        alone: watch::Receiver<bool>,
    ) -> Result<(Arc<Self>, Vec<JoinHandle<()>>), CoreError> {
        require_key(transcripts)?;
        let copies = Arc::new(Self {
            peer: peer.to_owned(),
            link: watch::Sender::new(None),
            alone,
            behind: Notify::new(),
        });
        let tasks = vec![
            tokio::spawn(
                copies
                    .clone()
                    .keep_linked(socket_dir.join(recordings::SOCKET)),
            ),
            tokio::spawn(copies.clone().catch_up(transcripts.clone(), pool.clone())),
        ];
        Ok((copies, tasks))
    }

    fn is_alone(&self) -> bool {
        *self.alone.borrow()
    }

    fn linked(&self) -> Option<Arc<Link>> {
        self.link.borrow().clone()
    }

    /// The next link that is up, `not` this one.
    async fn next_link(&self, not: Option<&Arc<Link>>) -> Arc<Link> {
        let mut links = self.link.subscribe();
        loop {
            let found = links
                .wait_for(|link| {
                    link.as_ref()
                        .is_some_and(|l| not.is_none_or(|n| !Arc::ptr_eq(l, n)))
                })
                .await
                .ok()
                .and_then(|link| link.clone());
            match found {
                Some(link) => return link,
                // The sender lives as long as `self`.
                None => tokio::time::sleep(RETRY).await,
            }
        }
    }

    /// Keeps a link to the passive core.
    async fn keep_linked(self: Arc<Self>, socket: PathBuf) {
        let mut lost_at = Instant::now();
        let mut said = false;
        loop {
            match dial(&socket).await {
                Ok((stream, store)) => {
                    tracing::info!(
                        event = "pair.recordings_linked",
                        peer_node = %self.peer,
                        "enregistrements copiés sur l'autre nœud"
                    );
                    self.run(stream, store).await;
                    tracing::warn!(
                        event = "pair.recordings_unlinked",
                        peer_node = %self.peer,
                        "copie des enregistrements interrompue"
                    );
                    lost_at = Instant::now();
                    said = false;
                }
                Err(e) => tracing::debug!(event = "pair.recordings_unlinked", "{e}"),
            }
            if !said && !self.is_alone() && lost_at.elapsed() >= STALLED {
                said = true;
                tracing::error!(
                    event = "pair.recordings_stalled",
                    peer_node = %self.peer,
                    "aucun core passif ne reçoit les enregistrements depuis {} s : rien n'est \
                     accusé aux agents, les sessions seront coupées à la fin de leur grâce. \
                     Démarrer ostena-core sur l'autre nœud, ou l'arrêter et `ostena core pair \
                     solo`",
                    STALLED.as_secs()
                );
            }
            tokio::time::sleep(RETRY).await;
        }
    }

    /// Runs one link until it is lost.
    async fn run(&self, stream: UnixStream, store: [u8; 16]) {
        let (mut read, mut write) = stream.into_split();
        let (frames, mut queued) = mpsc::channel::<Vec<u8>>(IN_FLIGHT);
        let waiting = Arc::new(Mutex::new(Some(Waiting::new())));
        let link = Arc::new(Link {
            store,
            frames,
            waiting: waiting.clone(),
            numbers: AtomicU32::new(1),
            slots: Semaphore::new(IN_FLIGHT),
            given_up: Notify::new(),
        });
        let sending = async {
            while let Some(frame) = queued.recv().await {
                if write.write_all(&frame).await.is_err() {
                    break;
                }
            }
        };
        let reading = async {
            while let Ok(Some(frame)) = read_frame(&mut read).await {
                let Ok((number, response)) = Response::decode(&frame) else {
                    break;
                };
                let to = lock(&waiting).as_mut().and_then(|w| w.remove(&number));
                if let Some(to) = to {
                    let _ = to.send(response);
                }
            }
        };
        let living = async {
            loop {
                tokio::time::sleep(PING).await;
                if link.done(&Request::Ping, ANSWER).await.is_err() {
                    break;
                }
            }
        };
        self.link.send_replace(Some(link.clone()));
        tokio::select! {
            () = sending => {}
            () = reading => {}
            () = living => {}
            () = link.given_up.notified() => {}
        }
        self.link.send_replace(None);
        // Those who wait learn it at once.
        lock(&waiting).take();
    }

    /// Copies the recording `source` while it is written: `local` says what
    /// this node wrote, `acked` receives what the agent may be told.
    pub(crate) fn follow(
        self: &Arc<Self>,
        source: Source,
        local: watch::Receiver<Progress>,
        acked: watch::Sender<Progress>,
    ) -> Following {
        let acked = Arc::new(acked);
        let (seal, sealed) = oneshot::channel();
        let task = {
            let (copies, local, acked) = (self.clone(), local.clone(), acked.clone());
            tokio::spawn(async move {
                let alone = copies.acknowledge_alone(local.clone(), &acked);
                tokio::select! {
                    store = copies.copy(&source, local.clone(), &acked, sealed) => store,
                    () = alone => None,
                }
            })
        };
        Following {
            copies: self.clone(),
            seal,
            task,
            local,
            acked,
        }
    }

    /// While this node is declared alone, what it wrote is enough.
    async fn acknowledge_alone(
        &self,
        mut local: watch::Receiver<Progress>,
        acked: &watch::Sender<Progress>,
    ) {
        let mut alone = self.alone.clone();
        loop {
            if *alone.borrow_and_update() {
                advance(acked, *local.borrow_and_update());
            }
            let ended = tokio::select! {
                changed = local.changed() => changed.is_err(),
                changed = alone.changed() => changed.is_err(),
            };
            if ended {
                // The end belongs to `Following::finish`.
                return std::future::pending().await;
            }
        }
    }

    async fn copy(
        &self,
        source: &Source,
        mut local: watch::Receiver<Progress>,
        acked: &watch::Sender<Progress>,
        mut sealed: oneshot::Receiver<Seal>,
    ) -> Option<[u8; 16]> {
        let mut last: Option<Arc<Link>> = None;
        let mut seal = None;
        loop {
            let link = self.next_link(last.as_ref()).await;
            let sent = self
                .copy_on(&link, source, &mut local, acked, (&mut sealed, &mut seal))
                .await;
            match sent {
                Ok(true) => return Some(link.store),
                Ok(false) => return None,
                Err(Trouble::Down) => last = Some(link),
                Err(trouble) => {
                    tracing::error!(
                        event = "pair.recording_not_copied",
                        access_session = %Uuid::from_bytes(source.id.session),
                        segment = source.id.segment,
                        "enregistrement non copié, nouvel essai : {trouble}"
                    );
                    last = None;
                    tokio::time::sleep(REFUSED_PAUSE).await;
                }
            }
        }
    }

    /// Copies over one link, to the end and its seal (`true`), or until the
    /// recording is given up (`false`).
    async fn copy_on(
        &self,
        link: &Link,
        source: &Source,
        local: &mut watch::Receiver<Progress>,
        acked: &watch::Sender<Progress>,
        (sealed, seal): (&mut oneshot::Receiver<Seal>, &mut Option<Seal>),
    ) -> Result<bool, Trouble> {
        let file = Arc::new(File::open(&source.path).map_err(|e| Trouble::Local(e.to_string()))?);
        let mut held = link.held(&source.open(None)?, LONG_ANSWER).await?;
        loop {
            let now = *local.borrow_and_update();
            send(
                link,
                source.id,
                &file,
                &mut held,
                (now.len, now.state.as_ref()),
            )
            .await?;
            advance(acked, now);
            if local.changed().await.is_ok() {
                continue;
            }
            // Written whole: the seal follows.
            let expected = match *seal {
                Some(expected) => expected,
                None => match sealed.await {
                    Ok(given) => *seal.insert(given),
                    Err(_) => return Ok(false),
                },
            };
            send(link, source.id, &file, &mut held, (expected.size, None)).await?;
            link.done(
                &Request::Seal {
                    file: source.id,
                    seal: expected,
                },
                LONG_ANSWER,
            )
            .await?;
            advance(acked, *local.borrow());
            return Ok(true);
        }
    }

    /// Runs `work` over the links to the other node, one after the other,
    /// until it is done: the storage of the other node; `None` once this one
    /// is declared alone.
    async fn on_links(&self, source: &Source, work: &Work<'_>) -> Option<[u8; 16]> {
        let mut alone = self.alone.clone();
        let mut last: Option<Arc<Link>> = None;
        let working = async {
            loop {
                let link = self.next_link(last.as_ref()).await;
                match work.run(&link, source).await {
                    Ok(()) => return Some(link.store),
                    Err(Trouble::Down) => last = Some(link),
                    Err(trouble) => {
                        tracing::error!(
                            event = "pair.recording_not_copied",
                            access_session = %Uuid::from_bytes(source.id.session),
                            segment = source.id.segment,
                            "enregistrement à poursuivre non copié, nouvel essai : {trouble}"
                        );
                        last = None;
                        tokio::time::sleep(REFUSED_PAUSE).await;
                    }
                }
            }
        };
        tokio::select! {
            biased;
            _ = alone.wait_for(|alone| *alone) => None,
            done = working => done,
        }
    }

    /// Before this node goes on with a recording: takes from the other one
    /// what it has beyond, which a crash of this one may have lost.
    pub(crate) async fn complete(
        &self,
        transcripts: &Arc<Transcripts>,
        source: &Source,
        format: Format,
    ) {
        let work = Work::Complete(transcripts, format);
        self.on_links(source, &work).await;
    }

    /// Copies a file closed by a takeover, before the database says so: the
    /// storage that has it, `None` if this node is declared alone.
    pub(crate) async fn copy_closed(
        &self,
        source: &Source,
        (size, sha256): (u64, [u8; 32]),
        state: Option<SealedState>,
    ) -> Option<[u8; 16]> {
        let work = Work::Close(Seal { size, sha256 }, state);
        self.on_links(source, &work).await
    }

    /// A recording is sealed in the database without its copy.
    pub(crate) fn left_behind(&self) {
        self.behind.notify_one();
    }

    /// Removes a purged recording from the other node; `false` if it may
    /// still be there: to ask again.
    pub(crate) async fn remove(&self, session: Uuid, format: Format) -> bool {
        let Some(link) = self.linked() else {
            return false;
        };
        let request = Request::Remove {
            session: session.to_bytes(),
            content: format.content() as u8,
        };
        match link.done(&request, LONG_ANSWER).await {
            Ok(()) => true,
            Err(trouble) => {
                tracing::warn!(
                    event = "pair.recording_not_removed",
                    access_session = %session,
                    "enregistrement purgé pas encore retiré de l'autre nœud : {trouble}"
                );
                false
            }
        }
    }

    /// Copies what the other node lacks, each time the link comes back.
    async fn catch_up(self: Arc<Self>, transcripts: Arc<Transcripts>, pool: PgPool) {
        let mut last = None;
        loop {
            let link = self.next_link(last.as_ref()).await;
            loop {
                // Before the pass: a recording sealed during it is not lost.
                let behind = self.behind.notified();
                let again = match self.pass(&link, &transcripts, &pool).await {
                    Ok(true) => None,
                    Ok(false) => Some(CATCH_UP_PAUSE),
                    Err(e) => {
                        tracing::warn!(
                            event = "pair.recordings_catch_up_failed",
                            code = e.code(),
                            "{e}"
                        );
                        Some(CATCH_UP_PAUSE)
                    }
                };
                let gone = async {
                    let mut links = self.link.subscribe();
                    let _ = links
                        .wait_for(|l| !l.as_ref().is_some_and(|l| Arc::ptr_eq(l, &link)))
                        .await;
                };
                tokio::select! {
                    () = gone => break,
                    () = behind => {}
                    () = async {
                        match again {
                            Some(pause) => tokio::time::sleep(pause).await,
                            None => std::future::pending().await,
                        }
                    } => {}
                }
            }
            last = Some(link);
        }
    }

    /// One pass over the sealed recordings; `false` if one could not be
    /// copied, for another reason than the link.
    async fn pass(
        &self,
        link: &Link,
        transcripts: &Arc<Transcripts>,
        pool: &PgPool,
    ) -> Result<bool, CoreError> {
        sqlx::query!(
            "INSERT INTO recording_peer (store) VALUES ($1)
             ON CONFLICT (id) DO UPDATE SET store = $1, linked_at = now()",
            &link.store[..],
        )
        .execute(pool)
        .await?;
        let (mut after, mut from, mut rank) = (
            i64::MIN,
            String::from("00000000-0000-0000-0000-000000000000"),
            0,
        );
        let (mut copied, mut whole) = (0u64, true);
        loop {
            let rows = sqlx::query!(
                r#"SELECT session_id::text AS "session!", segment AS "segment!",
                          format AS "format!", sha256 AS "sha256!", size AS "size!",
                          sealed_at AS "sealed_at!", wrapped_key AS "wrapped_key!",
                          key_kid AS "key_kid!"
                   FROM (SELECT session_id, segment, format, sha256, size, sealed_at,
                                wrapped_key, key_kid, copied_to
                         FROM session_transcript
                         WHERE state <> 'recording' AND purged_at IS NULL
                         UNION ALL
                         SELECT s.session_id, s.segment, t.format, s.sha256, s.size, s.sealed_at,
                                s.wrapped_key, s.key_kid, s.copied_to
                         FROM transcript_segment s JOIN session_transcript t USING (session_id)
                         WHERE t.purged_at IS NULL) f
                   WHERE sha256 IS NOT NULL AND wrapped_key IS NOT NULL
                     AND copied_to IS DISTINCT FROM $1
                     AND (sealed_at, session_id, segment) > ($2, $3::text::uuid, $4)
                   ORDER BY sealed_at, session_id, segment LIMIT $5"#,
                &link.store[..],
                after,
                from,
                rank,
                BATCH,
            )
            .fetch_all(pool)
            .await?;
            let Some(end) = rows.last() else { break };
            (after, from, rank) = (end.sealed_at, end.session.clone(), end.segment);
            for row in rows {
                let session = crate::store::uuid(&row.session)?;
                let (Some(format), Ok(segment), Ok(sha256), Ok(size)) = (
                    Format::parse(&row.format),
                    u16::try_from(row.segment),
                    <[u8; 32]>::try_from(row.sha256.as_slice()),
                    u64::try_from(row.size),
                ) else {
                    return Err(CoreError::Database(format!(
                        "sceau d'enregistrement invalide ({session})"
                    )));
                };
                let source = Source {
                    id: file_id(session, segment, format),
                    path: transcripts.segment_path(session, segment, format),
                    wrapped: row.wrapped_key,
                    kid: row.key_kid,
                };
                let seal = Seal { size, sha256 };
                match self
                    .copy_sealed(link, transcripts, &source, format, seal)
                    .await
                {
                    Ok(()) => {
                        copied += 1;
                        mark_copied(pool, session, segment, link.store).await?;
                    }
                    Err(Trouble::Down) => return Ok(true),
                    Err(trouble) => {
                        whole = false;
                        tracing::error!(
                            event = "pair.recording_not_copied",
                            access_session = %session,
                            segment,
                            "enregistrement scellé non copié : {trouble}"
                        );
                    }
                }
            }
        }
        if copied > 0 {
            tracing::info!(
                event = "pair.recordings_caught_up",
                peer_node = %self.peer,
                copied,
                "enregistrements manquants copiés sur l'autre nœud"
            );
        }
        Ok(whole)
    }

    /// Copies one sealed file. Absent here, it is fetched first.
    async fn copy_sealed(
        &self,
        link: &Link,
        transcripts: &Arc<Transcripts>,
        source: &Source,
        format: Format,
        seal: Seal,
    ) -> Result<(), Trouble> {
        let local = std::fs::metadata(&source.path).map(|m| m.len());
        if !local.is_ok_and(|len| len == seal.size) {
            if crate::transcripts::is_immutable(&source.path) {
                // Kept as it is, for who will look into it.
                return Err(Trouble::Local("taille différente de son sceau".into()));
            }
            fetch(link, transcripts, source, format, seal).await?;
            tracing::warn!(
                event = "pair.recording_fetched",
                access_session = %Uuid::from_bytes(source.id.session),
                "enregistrement absent ou incomplet ici, repris de l'autre nœud"
            );
        }
        let file = Arc::new(File::open(&source.path).map_err(|e| Trouble::Local(e.to_string()))?);
        copy_whole(link, source, &file, seal, (Some(seal), None)).await
    }
}

/// Notes the storage that has a sealed file.
async fn mark_copied(
    pool: &PgPool,
    session: Uuid,
    segment: u16,
    store: [u8; 16],
) -> Result<(), CoreError> {
    sqlx::query!(
        "WITH closed AS (
             UPDATE transcript_segment SET copied_to = $2
             WHERE session_id = $1::text::uuid AND segment = $3
         )
         UPDATE session_transcript SET copied_to = $2
         WHERE session_id = $1::text::uuid AND segment = $3
           AND state <> 'recording' AND purged_at IS NULL",
        session.to_string(),
        &store[..],
        i32::from(segment),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// What a takeover asks of the other node.
enum Work<'a> {
    Complete(&'a Arc<Transcripts>, Format),
    Close(Seal, Option<SealedState>),
}

impl Work<'_> {
    async fn run(&self, link: &Link, source: &Source) -> Result<(), Trouble> {
        match self {
            Self::Complete(transcripts, format) => {
                complete(link, transcripts, source, *format).await
            }
            Self::Close(seal, state) => {
                let file =
                    Arc::new(File::open(&source.path).map_err(|e| Trouble::Local(e.to_string()))?);
                copy_whole(link, source, &file, *seal, (None, state.as_ref())).await
            }
        }
    }
}

/// Copies a whole file and has it sealed, once more if what the other node
/// had was not this one. `known`: its seal is in the database.
async fn copy_whole(
    link: &Link,
    source: &Source,
    file: &Arc<File>,
    seal: Seal,
    (known, state): (Option<Seal>, Option<&SealedState>),
) -> Result<(), Trouble> {
    for attempt in 0..2 {
        let mut held = link.held(&source.open(known)?, LONG_ANSWER).await?;
        // Longer there: refused with its seal, then copied from its start.
        if held <= seal.size {
            send(link, source.id, file, &mut held, (seal.size, state)).await?;
        }
        let request = Request::Seal {
            file: source.id,
            seal,
        };
        match link.done(&request, LONG_ANSWER).await {
            Err(Trouble::Refused(Failure::Altered, _)) if attempt == 0 => {}
            other => return other,
        }
    }
    Ok(())
}

/// The bytes that the other node answers; none if it does not have them.
async fn taken(link: &Link, request: Request) -> Result<Vec<u8>, Trouble> {
    match link.ask(&request, ANSWER).await {
        Ok(Response::Bytes { bytes }) => Ok(bytes),
        Ok(_) => Err(unexpected()),
        Err(Trouble::Refused(..)) => Ok(Vec::new()),
        Err(trouble) => Err(trouble),
    }
}

/// Appends to the file of a recording not sealed what the other node has
/// beyond, and takes its state if it is further.
async fn complete(
    link: &Link,
    transcripts: &Arc<Transcripts>,
    source: &Source,
    format: Format,
) -> Result<(), Trouble> {
    let trouble = |e: StoreError| Trouble::Local(e.to_string());
    let len = std::fs::metadata(&source.path).map_or(0, |m| m.len());
    let read = |offset| Request::Read {
        file: source.id,
        offset,
    };
    let states = taken(link, Request::State { file: source.id }).await?;
    let mut bytes = taken(link, read(len)).await?;
    if bytes.is_empty() && states.is_empty() {
        return Ok(());
    }
    let (t, s) = (transcripts.clone(), source.clone());
    let opened = tokio::task::spawn_blocking(move || {
        Stored::open_recording(
            &t,
            &s.path,
            (s.id, format),
            (&s.wrapped, &s.kid),
            None,
            true,
        )
    })
    .await
    .map_err(|e| Trouble::Local(e.to_string()))?
    .map_err(trouble)?;
    let Opened::Partial(mut stored) = opened else {
        return Ok(());
    };
    // Cut after its last authentic chunk, it may be shorter than it was.
    if stored.len() != len {
        bytes = taken(link, read(stored.len())).await?;
    }
    while !bytes.is_empty() {
        let appended = tokio::task::spawn_blocking(move || {
            stored.append(stored.len(), &bytes).map(|_| stored)
        });
        stored = appended
            .await
            .map_err(|e| Trouble::Local(e.to_string()))?
            .map_err(trouble)?;
        bytes = taken(link, read(stored.len())).await?;
    }
    // The last one stays, whatever their order.
    for state in states.as_chunks::<{ recordings::STATE }>().0 {
        let _ = stored.keep(state);
    }
    Ok(())
}

/// Fetches from the other node a sealed file that this one lacks, checked
/// against its seal.
async fn fetch(
    link: &Link,
    transcripts: &Arc<Transcripts>,
    source: &Source,
    format: Format,
    seal: Seal,
) -> Result<(), Trouble> {
    // Nothing changes here unless the other node has it whole.
    let last = Request::Read {
        file: source.id,
        offset: seal.size.saturating_sub(1),
    };
    match link.ask(&last, ANSWER).await? {
        Response::Bytes { bytes } if bytes.len() == 1 => {}
        _ => {
            return Err(Trouble::Refused(
                Failure::Storage,
                "fichier incomplet sur l'autre nœud aussi".into(),
            ));
        }
    }
    let trouble = |e: StoreError| Trouble::Local(e.to_string());
    let worm = transcripts.worm();
    let (t, s) = (transcripts.clone(), source.clone());
    let opening = move || {
        let key = (&s.wrapped[..], &s.kid[..]);
        Stored::open_recording(&t, &s.path, (s.id, format), key, Some(&seal), false)
    };
    let opened = tokio::task::spawn_blocking(opening)
        .await
        .map_err(|e| Trouble::Local(e.to_string()))?
        .map_err(trouble)?;
    let Opened::Partial(mut stored) = opened else {
        return Ok(());
    };
    while stored.len() < seal.size {
        let request = Request::Read {
            file: source.id,
            offset: stored.len(),
        };
        let Response::Bytes { bytes } = link.ask(&request, ANSWER).await? else {
            return Err(unexpected());
        };
        if bytes.is_empty() {
            return Err(Trouble::Refused(
                Failure::Storage,
                "fichier incomplet sur l'autre nœud aussi".into(),
            ));
        }
        stored = tokio::task::spawn_blocking(move || {
            stored.append(stored.len(), &bytes).map(|_| stored)
        })
        .await
        .map_err(|e| Trouble::Local(e.to_string()))?
        .map_err(trouble)?;
    }
    let path = source.path.clone();
    tokio::task::spawn_blocking(move || stored.seal(&path, worm, &seal))
        .await
        .map_err(|e| Trouble::Local(e.to_string()))?
        .map_err(trouble)
}

/// What the agent may be told only grows.
fn advance(acked: &watch::Sender<Progress>, to: Progress) {
    acked.send_if_modified(|at| {
        let further = to.mark > at.mark;
        if further {
            *at = to;
        }
        further
    });
}

impl Following {
    /// The file is written and sealed on this node: waits, not for long, for
    /// the other one. Returns the storage that has it, `None` if it is left
    /// to the catch-up; what the agent may be told is then in `acked`.
    pub(crate) async fn finish(mut self, seal: Seal) -> Option<[u8; 16]> {
        let (used, _) = oneshot::channel();
        let _ = std::mem::replace(&mut self.seal, used).send(seal);
        let wait = if self.copies.is_alone() {
            // Enough, and maybe nobody to wait for.
            advance(&self.acked, *self.local.borrow());
            self.copies.linked()?;
            END_WAIT / 4
        } else {
            END_WAIT
        };
        tokio::time::timeout(wait, &mut self.task)
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
    }
}

/// Refuses a pair whose recordings would cross the relays in clear.
///
/// # Errors
///
/// [`CoreError::Startup`].
pub fn require_key(transcripts: &Transcripts) -> Result<(), CoreError> {
    if transcripts.recording_kid().is_some() {
        return Ok(());
    }
    Err(CoreError::Startup(
        "[pair] exige core.ssh.recording_key : les enregistrements sont copiés chiffrés sur \
         l'autre nœud (ADR-0041)"
            .into(),
    ))
}

/// Joins the passive core; its storage, once it answers.
async fn dial(socket: &PathBuf) -> io::Result<(UnixStream, [u8; 16])> {
    tokio::time::timeout(LONG_ANSWER / 4, async {
        let mut stream = UnixStream::connect(socket).await?;
        stream.write_u8(recordings::SEND).await?;
        stream
            .write_all(&Request::Hello { version: VERSION }.encode(0))
            .await?;
        let frame = read_frame(&mut stream).await?.unwrap_or_default();
        match Response::decode(&frame) {
            Ok((
                0,
                Response::Hello {
                    version: VERSION,
                    store,
                },
            )) => Ok((stream, store)),
            _ => Err(io::Error::other("aucun core passif à cette version")),
        }
    })
    .await
    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}
