//! The passive side: what the active core sends is written here, beside the
//! recordings of this node.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ostena_common::config::{DatabaseConfig, Mode};
use ostena_crypto::recording::WRAPPED_LEN;
use ostena_pair::recordings::{
    self, Failure, FileId, MAX_BYTES, Request, Response, STATE, VERSION, read_frame,
};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use tokio::io::AsyncWriteExt as _;
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{OnceCell, Semaphore, mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use super::stored::{Opened, StoreError, Stored};
use super::{IN_FLIGHT, QUIET, RETRY, format_of};
use crate::error::CoreError;
use crate::transcripts::files::discard;
use crate::transcripts::{Format, Transcripts, is_immutable};

/// Files open at once: more recordings than an active core has sessions.
const MAX_OPEN: usize = 4096;
/// Looks at the replica of the database, which follows by a moment what the
/// active one committed.
const LOOKS: u32 = 10;
const LOOK_AGAIN: Duration = Duration::from_millis(200);
/// Between two removals of the states of the recordings that are sealed.
const SWEEP: Duration = Duration::from_secs(3600);

/// A question to the replica, answered by yes or no.
type Asked<'q> = sqlx::query::QueryScalar<'q, sqlx::Postgres, bool, sqlx::postgres::PgArguments>;

type Files = Mutex<HashMap<FileId, Arc<Mutex<Stored>>>>;

/// What the requests share.
struct Shelf {
    transcripts: Arc<Transcripts>,
    /// The local database, a replica, read before a purge and a catch-up.
    database: (DatabaseConfig, Mode),
    pool: OnceCell<PgPool>,
    store: [u8; 16],
}

/// The passive side of the copy, until [`Receiver::stop`].
pub struct Receiver {
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
    sweeping: JoinHandle<()>,
}

impl Receiver {
    /// Receives, through the relay whose sockets are in `socket_dir`, the
    /// recordings of the other node into `transcripts`.
    ///
    /// # Errors
    ///
    /// The identifier of the directory cannot be read nor made.
    pub fn spawn(
        socket_dir: &std::path::Path,
        transcripts: Arc<Transcripts>,
        database: DatabaseConfig,
        mode: Mode,
    ) -> io::Result<Self> {
        let shelf = Arc::new(Shelf {
            store: transcripts.store_id()?,
            transcripts,
            database: (
                DatabaseConfig {
                    max_connections: 1,
                    ..database
                },
                mode,
            ),
            pool: OnceCell::new(),
        });
        let (stop, stopped) = watch::channel(false);
        let sweeping = tokio::spawn(sweep(shelf.clone()));
        let socket = socket_dir.join(recordings::SOCKET);
        Ok(Self {
            stop,
            task: tokio::spawn(receive(socket, shelf, stopped)),
            sweeping,
        })
    }

    /// Stops, and returns once nothing is written any more: this core may
    /// then become active.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        self.sweeping.abort();
        let _ = self.sweeping.await;
        let _ = self.task.await;
    }
}

/// Removes the states that no core needs any more, now and then.
async fn sweep(shelf: Arc<Shelf>) {
    loop {
        tokio::time::sleep(SWEEP).await;
        let swept = async {
            let pool = shelf.replica().await?;
            shelf.transcripts.sweep_states(pool).await
        };
        if let Err(e) = swept.await {
            tracing::warn!(event = "pair.states_not_swept", code = e.code(), "{e}");
        }
    }
}

/// A connection joined to the active core, its first request read.
struct Joined {
    read: OwnedReadHalf,
    write: OwnedWriteHalf,
    number: u32,
}

/// Waits until the relay joins this core to the active one.
async fn join(socket: &PathBuf) -> Joined {
    loop {
        let joined = async {
            let mut stream = UnixStream::connect(socket).await?;
            stream.write_u8(recordings::RECEIVE).await?;
            let (mut read, write) = stream.into_split();
            let frame = read_frame(&mut read).await?;
            match frame.as_deref().map(Request::decode) {
                Some(Ok((number, Request::Hello { version }))) if version == VERSION => {
                    Ok(Some(Joined {
                        read,
                        write,
                        number,
                    }))
                }
                Some(Ok((_, Request::Hello { version }))) => {
                    tracing::warn!(
                        event = "pair.recordings_refused",
                        version,
                        "copie des enregistrements dans une autre version : mettre les deux nœuds \
                         à la même"
                    );
                    Ok(None)
                }
                _ => Ok::<_, io::Error>(None),
            }
        };
        if let Ok(Some(joined)) = joined.await {
            return joined;
        }
        tokio::time::sleep(RETRY).await;
    }
}

async fn receive(socket: PathBuf, shelf: Arc<Shelf>, mut stopped: watch::Receiver<bool>) {
    let mut current: Option<(watch::Sender<bool>, JoinHandle<()>)> = None;
    loop {
        // The next connection replaces the one in use: its other end sees
        // the loss of the link sooner than this one.
        let next = tokio::select! {
            biased;
            _ = stopped.wait_for(|s| *s) => None,
            joined = join(&socket) => Some(joined),
        };
        if let Some((stop, task)) = current.take() {
            let _ = stop.send(true);
            let _ = task.await;
        }
        let Some(joined) = next else { return };
        let (stop, stopped) = watch::channel(false);
        current = Some((stop, tokio::spawn(serve(joined, shelf.clone(), stopped))));
    }
}

/// Answers the requests of one connection until its end, a silence, or the
/// stop. Whatever ends it, the writes in progress are finished first.
async fn serve(joined: Joined, shelf: Arc<Shelf>, mut stopped: watch::Receiver<bool>) {
    let Joined {
        mut read,
        mut write,
        number,
    } = joined;
    tracing::info!(
        event = "pair.recordings_receiving",
        "enregistrements reçus du nœud actif"
    );
    let files = Arc::new(Files::default());
    let slots = Arc::new(Semaphore::new(IN_FLIGHT));
    let (answers, mut written) = mpsc::channel::<Vec<u8>>(IN_FLIGHT);
    let hello = Response::Hello {
        version: VERSION,
        store: shelf.store,
    };
    let writer = tokio::spawn(async move {
        if write.write_all(&hello.encode(number)).await.is_err() {
            return;
        }
        while let Some(frame) = written.recv().await {
            if write.write_all(&frame).await.is_err() {
                return;
            }
        }
    });
    let mut working = JoinSet::new();
    let end = loop {
        while working.try_join_next().is_some() {}
        // Before the next request is read: at most IN_FLIGHT in memory.
        let Ok(slot) = slots.clone().acquire_owned().await else {
            break "arrêt".to_owned();
        };
        let frame = tokio::select! {
            biased;
            _ = stopped.wait_for(|s| *s) => break "arrêt".to_owned(),
            frame = tokio::time::timeout(QUIET, read_frame(&mut read)) => frame,
        };
        let frame = match frame {
            Ok(Ok(Some(frame))) => frame,
            Ok(Ok(None)) => break "connexion fermée".to_owned(),
            Ok(Err(e)) => break e.to_string(),
            Err(_) => break "silence du nœud actif".to_owned(),
        };
        let (number, request) = match Request::decode(&frame) {
            Ok(decoded) => decoded,
            Err(e) => break e.to_string(),
        };
        drop(frame);
        let (shelf, files, answers) = (shelf.clone(), files.clone(), answers.clone());
        working.spawn(async move {
            let answer = shelf.answer(&files, request).await;
            let _ = answers.send(answer.encode(number)).await;
            drop(slot);
        });
    };
    writer.abort();
    while working.join_next().await.is_some() {}
    tracing::info!(
        event = "pair.recordings_interrupted",
        "copie des enregistrements interrompue : {end}"
    );
}

fn failed(failure: Failure, reason: &(impl ToString + ?Sized)) -> Response {
    Response::Failed {
        failure,
        reason: reason.to_string(),
    }
}

impl From<StoreError> for Response {
    fn from(e: StoreError) -> Self {
        let failure = match e {
            StoreError::Io(_) => Failure::Storage,
            StoreError::Altered(_) => Failure::Altered,
            StoreError::Refused(_) => Failure::Refused,
        };
        failed(failure, &e)
    }
}

/// Runs `work` on the file system, out of the async workers.
async fn blocking(work: impl FnOnce() -> Response + Send + 'static) -> Response {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| failed(Failure::Storage, &e))
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shelf {
    async fn answer(self: &Arc<Self>, files: &Arc<Files>, request: Request) -> Response {
        let this = self.clone();
        match request {
            Request::Hello { .. } => failed(Failure::Refused, "déjà dit"),
            Request::Ping => Response::Done,
            Request::Open {
                file,
                kid,
                wrapped,
                seal,
            } => self.open(files, file, (wrapped, kid), seal).await,
            Request::Data {
                file,
                offset,
                bytes,
                state,
            } => {
                let Some(stored) = lock(files).get(&file).cloned() else {
                    return failed(Failure::Refused, "fichier non ouvert");
                };
                blocking(move || {
                    let mut stored = lock(&stored);
                    // The bytes first: a state never goes beyond them.
                    let kept = stored.append(offset, &bytes).and_then(|len| {
                        state.map_or(Ok(()), |state| stored.keep(&state))?;
                        Ok(len)
                    });
                    match kept {
                        Ok(len) => Response::Held { len },
                        Err(e) => e.into(),
                    }
                })
                .await
            }
            Request::Seal { file, seal } => {
                let stored = lock(files).remove(&file);
                blocking(move || this.seal(file, stored.as_deref(), &seal)).await
            }
            Request::Remove { session, content } => self.remove(session, content).await,
            Request::State { file } => {
                blocking(move || match this.states(file) {
                    Ok(bytes) => Response::Bytes { bytes },
                    Err(e) => failed(Failure::Storage, &e),
                })
                .await
            }
            Request::Read { file, offset } => {
                blocking(move || match this.read(file, offset) {
                    Ok(bytes) => Response::Bytes { bytes },
                    Err(e) => failed(Failure::Storage, &e),
                })
                .await
            }
        }
    }

    /// Opens a file for what follows, from what this node has of it.
    async fn open(
        self: &Arc<Self>,
        files: &Arc<Files>,
        file: FileId,
        (wrapped, kid): (Box<[u8; WRAPPED_LEN]>, [u8; 16]),
        seal: Option<recordings::Seal>,
    ) -> Response {
        let Some(format) = format_of(file.content) else {
            return failed(Failure::Refused, "contenu inconnu");
        };
        let session = Uuid::from_bytes(file.session);
        let path = self.transcripts.segment_path(session, file.segment, format);
        // Sealed here, for a core that stopped before its database
        // knew: another one goes on with it.
        let again = seal.is_none() && is_immutable(&path);
        let known = match &seal {
            Some(seal) => self.is_sealed(file, format, seal).await,
            None if again => self.is_recorded(file, format).await,
            None => Ok(true),
        };
        match known {
            Ok(true) => {}
            Ok(false) if again => return failed(Failure::Refused, "déjà scellé"),
            Ok(false) => {
                return failed(Failure::NotYet, "sceau absent de la base de ce nœud");
            }
            Err(e) => return failed(Failure::Storage, &e),
        }
        let (this, files) = (self.clone(), files.clone());
        blocking(move || {
            // Forgotten first: it is read again from the disk.
            lock(&files).remove(&file);
            if lock(&files).len() >= MAX_OPEN {
                return failed(Failure::Refused, "trop d'enregistrements ouverts");
            }
            let kid = String::from_utf8_lossy(&kid);
            let key = (&wrapped[..], &kid[..]);
            // Said as such: the keys of the two nodes differ.
            if let Err(e) = this.transcripts.data_key(session, format, key) {
                return failed(Failure::Key, &e);
            }
            let opened = Stored::open_recording(
                &this.transcripts,
                &path,
                (file, format),
                key,
                seal.as_ref(),
                again,
            );
            match (opened, seal) {
                (Ok(Opened::Whole), Some(seal)) => Response::Held { len: seal.size },
                (Ok(Opened::Partial(stored)), _) => {
                    let len = stored.len();
                    lock(&files).insert(file, Arc::new(Mutex::new(*stored)));
                    Response::Held { len }
                }
                (Ok(Opened::Whole), None) => failed(Failure::Refused, "déjà scellé"),
                (Err(e), _) => e.into(),
            }
        })
        .await
    }

    fn seal(
        &self,
        file: FileId,
        stored: Option<&Mutex<Stored>>,
        seal: &recordings::Seal,
    ) -> Response {
        let Some(format) = format_of(file.content) else {
            return failed(Failure::Refused, "contenu inconnu");
        };
        let path =
            self.transcripts
                .segment_path(Uuid::from_bytes(file.session), file.segment, format);
        let Some(stored) = stored else {
            // Whole when it was opened.
            let whole =
                is_immutable(&path) && std::fs::metadata(&path).is_ok_and(|m| m.len() == seal.size);
            return if whole {
                Response::Done
            } else {
                failed(Failure::Refused, "fichier non ouvert")
            };
        };
        match lock(stored).seal(&path, self.transcripts.worm(), seal) {
            Ok(()) => Response::Done,
            Err(e) => {
                // Not the recording of the active node: to copy from its
                // start.
                if matches!(e, StoreError::Altered(_)) {
                    tracing::error!(
                        event = "pair.recording_altered",
                        access_session = %Uuid::from_bytes(file.session),
                        segment = file.segment,
                        "copie différente de son sceau, recommencée : {e}"
                    );
                    if let Err(e) = discard(&path) {
                        return failed(Failure::Storage, &e);
                    }
                }
                e.into()
            }
        }
    }

    fn read(&self, file: FileId, offset: u64) -> io::Result<Vec<u8>> {
        use std::os::unix::fs::FileExt as _;
        let format = format_of(file.content).ok_or_else(|| io::Error::other("contenu inconnu"))?;
        let path =
            self.transcripts
                .segment_path(Uuid::from_bytes(file.session), file.segment, format);
        let mut bytes = vec![0; MAX_BYTES];
        let n = std::fs::File::open(path)?.read_at(&mut bytes, offset)?;
        bytes.truncate(n);
        Ok(bytes)
    }

    /// The states of a file, as they are: only the active node, which gives
    /// its key, knows the last.
    fn states(&self, file: FileId) -> io::Result<Vec<u8>> {
        use std::io::Read as _;
        let path = self
            .transcripts
            .state_path(Uuid::from_bytes(file.session), file.segment);
        let mut bytes = Vec::new();
        match std::fs::File::open(path) {
            Ok(file) => file.take(2 * STATE as u64).read_to_end(&mut bytes)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        Ok(bytes)
    }

    /// Removes a purged recording, if the replica of this node says that it
    /// is: a request alone removes nothing.
    async fn remove(self: &Arc<Self>, session: [u8; 16], content: u8) -> Response {
        let Some(format) = format_of(content) else {
            return failed(Failure::Refused, "contenu inconnu");
        };
        let session = Uuid::from_bytes(session);
        match self.is_purged(session, format).await {
            Ok(true) => {}
            Ok(false) => {
                return failed(Failure::NotYet, "purge absente de la base de ce nœud");
            }
            Err(e) => return failed(Failure::Storage, &e),
        }
        let segments = match self.segments(session).await {
            Ok(segments) => segments,
            Err(e) => return failed(Failure::Storage, &e),
        };
        let this = self.clone();
        blocking(
            move || match this.transcripts.remove(session, format, segments) {
                Ok(()) => {
                    tracing::info!(
                        event = "pair.recording_removed",
                        access_session = %session,
                        "enregistrement purgé retiré de ce nœud"
                    );
                    Response::Done
                }
                Err(e) => failed(Failure::Storage, &e),
            },
        )
        .await
    }

    /// The files of a recording.
    async fn segments(&self, session: Uuid) -> Result<u16, CoreError> {
        let segments: i32 = sqlx::query_scalar(
            "SELECT segment FROM session_transcript WHERE session_id = $1::text::uuid",
        )
        .bind(session.to_string())
        .fetch_one(self.replica().await?)
        .await?;
        u16::try_from(segments)
            .map_err(|_| CoreError::Database(format!("segment invalide ({session})")))
    }

    async fn is_purged(&self, session: Uuid, format: Format) -> Result<bool, CoreError> {
        self.replica_says(|| {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM session_transcript WHERE session_id = $1::text::uuid \
                 AND format = $2 AND purged_at IS NOT NULL)",
            )
            .bind(session.to_string())
            .bind(format.name())
        })
        .await
    }

    /// Whether a file was sealed so: without it, the relays could replace
    /// the copy of a sealed recording.
    async fn is_sealed(
        &self,
        file: FileId,
        format: Format,
        seal: &recordings::Seal,
    ) -> Result<bool, CoreError> {
        let size = i64::try_from(seal.size).unwrap_or(i64::MAX);
        self.replica_says(|| {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM session_transcript t \
                 LEFT JOIN transcript_segment s ON s.session_id = t.session_id AND s.segment = $5 \
                 WHERE t.session_id = $1::text::uuid AND t.format = $2 AND t.purged_at IS NULL \
                 AND ((s.sha256 = $3 AND s.size = $4) OR (t.segment = $5 \
                      AND t.state <> 'recording' AND t.sha256 = $3 AND t.size = $4)))",
            )
            .bind(Uuid::from_bytes(file.session).to_string())
            .bind(format.name())
            .bind(seal.sha256.to_vec())
            .bind(size)
            .bind(i32::from(file.segment))
        })
        .await
    }

    /// Whether a file is still the one that is recorded.
    async fn is_recorded(&self, file: FileId, format: Format) -> Result<bool, CoreError> {
        let recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM session_transcript WHERE session_id = $1::text::uuid \
             AND format = $2 AND state = 'recording' AND segment = $3)",
        )
        .bind(Uuid::from_bytes(file.session).to_string())
        .bind(format.name())
        .bind(i32::from(file.segment))
        .fetch_one(self.replica().await?)
        .await?;
        Ok(recorded)
    }

    async fn replica(&self) -> Result<&PgPool, CoreError> {
        let (config, mode) = &self.database;
        self.pool
            .get_or_try_init(|| crate::db::connect(config, *mode, crate::db::Role::App))
            .await
    }

    /// Asks the replica of this node, which may be a moment late.
    async fn replica_says<'q>(&self, query: impl Fn() -> Asked<'q>) -> Result<bool, CoreError> {
        let pool = self.replica().await?;
        for look in 0..LOOKS {
            if look > 0 {
                tokio::time::sleep(LOOK_AGAIN).await;
            }
            if query().fetch_one(pool).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
