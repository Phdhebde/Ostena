//! Session transcripts, core side (ADR-0016): reception of the stream of
//! an agent, asciicast file, seal in the audit chain.
//!
//! 1. A stream of class `Recording` names an access session. It is
//!    accepted only for an SSH session of this agent, still open, not yet
//!    recorded (`session_transcript`, one row per session); otherwise the
//!    stream is stopped (`REC-E002`, `transcript.refused`) and the agent
//!    cuts the session.
//! 2. The frames are decoded strictly (`ostena_recorder::Decoder`, size and
//!    duration limits) and written as they come to `<session>.cast`, a new
//!    file with private rights in `core.ssh.transcripts_dir`. The command
//!    of an `exec` is recorded in the audit chain by its keyed hash
//!    (HMAC-SHA-256, `access.ssh_exec`).
//! 3. A malformed stream, a limit or a write failure stops the stream
//!    (`REC-E001`, `REC-E003`, `REC-E004`): the agent cuts the session. A
//!    stream cut before its end frame is incomplete (`REC-E005`).
//! 4. Whatever the end, the file is synced, made read-only and **sealed**:
//!    its SHA-256 and size go to the row and to a `transcript.sealed`
//!    record, written in one transaction (granting).
//!
//! A transcript left unsealed by a stop of the core waits, at the next start
//! of a core on either node, for the agent to resume it ([`recover`]): it
//! goes on in a new file, a **segment**, under a key of its own, once the
//! file left is cut to what may be acknowledged, sealed and copied. Not
//! resumed, it is sealed as incomplete, from the file as it is.
//!
//! **Encryption at rest** (ADR-0035): with a master key
//! ([`Transcripts::with_recording_keys`]), each file is encrypted in
//! chunks under a key of its own (`ostena_crypto::recording`), wrapped by
//! the master key and stored in its row before the file is created. The
//! seal is over the encrypted file: it is checked without any key. The
//! purge destroys the wrapped key (crypto-erasure, `retention`).
//!
//! **RDP recordings** (ADR-0023) take the same path: a stream for an RDP
//! session of the agent is read by the strict Matroska reader
//! (`ostena_recorder::graphics`), its units written as received to
//! `<session>.mkv`, and sealed by the same `transcript.sealed` record with
//! `format = "mkv"`; the counts are its messages (`events`) and its bytes
//! on the video track (`output_bytes`).
//!
//! **Web journals** (ADR-0030) too: a stream for a web session of the
//! agent is read line by line by the strict reader of `web-jsonl-v1`
//! (`ostena_recorder::web`, the session of each line checked), written as
//! received to `<session>.jsonl`, and sealed with `format = "web-jsonl"`;
//! the counts are its lines (`events`) and the body bytes sent to the
//! browser (`output_bytes`). It is complete with its `end` line, which
//! gives the end reason of the seal.
//!
//! **Acknowledgements and resumption.** The core acknowledges on the
//! stream the transcript bytes written to the file (flushed to the kernel,
//! synced at the end). When the stream of a session is lost with its
//! connection, the sealing is deferred: the decoder, the file and the
//! counts are kept for the grace the agent announced (bounded, plus
//! [`RESUME_MARGIN`]), and a stream that resumes the transcript, from the
//! same agent, goes on from the bytes received. Past the grace, the
//! transcript is sealed incomplete (`REC-E005`), as before.
//!
//! **Two nodes** (ADR-0041, section 8): with a pair, the file is copied to
//! the other node as it is written, and the agent is told what both have
//! ([`crate::copies`]).
//!
//! The stream is read and decoded on the async workers; the file is
//! written off them ([`tokio::task::spawn_blocking`], a batch at a time: a
//! silent session holds no thread), through a bounded queue, behind a
//! 64 KiB buffer: a slow disk slows down the
//! stream of its session (back-pressure up to the agent), never the
//! workers. A write reaches the kernel cache, not the disk, until the
//! final sync; the directory is synced after the file is created.

pub(crate) mod files;
pub(crate) mod state;
mod takeover;

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ostena_audit::{Event, EventKind, Outcome, field};
use ostena_common::config::WormSetting;
use ostena_common::secret::SecretBytes;
use ostena_crypto::CryptoError;
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::recording::{Content as Contents, DataKey, EncryptWriter, MasterKey, OpenError};
use ostena_platform::worm::{self, Protection};
use ostena_recorder::graphics::{self, Content, GraphicsReader, Profile};
use ostena_recorder::web;
use ostena_recorder::{
    CastState, CastWriter, Decoder, EndReason, Frame, Limits, NoteKind, RecorderError, Sealed,
};
use ostena_tunnel::recording::{self, Preamble, RESET_STALLED, STOP_REPLACED, send_offset};
use ostena_tunnel::{Channel, StreamError, Uuid};
use sqlx::PgPool;
use tokio::sync::{Semaphore, mpsc, watch};

use self::state::{SealedState, State, StateFile, StateKey, StateMaster};
pub use self::takeover::{Recovered, recover};
use crate::audit::{self, Recorder};
use crate::copies::{self, Copies};
use crate::error::CoreError;
use crate::search::keys::{SearchKey, SearchMaster};
use crate::store::{agent_event, i64_of, truncate};

/// Code of a stream the core refuses to record: unknown session, of
/// another agent, closed, not SSH, already recorded.
pub const REFUSED: &str = "REC-E002";
/// Code of a transcript the core cannot write.
pub const WRITE_FAILED: &str = "REC-E004";
/// Code of a transcript cut before its end frame.
pub const INCOMPLETE: &str = "REC-E005";
/// Code of a file closed because another core went on with its recording,
/// in the next one: nothing is missing between the two.
pub const CONTINUED: &str = "REC-E007";
/// Code of a malformed transcript stream.
const MALFORMED: &str = "REC-E001";
/// Code of a transcript directory that does not allow write-once files
/// (`core.audit.worm = "required"`).
pub const WORM_UNAVAILABLE: &str = "REC-E006";

/// Added to the grace announced by the agent: the core and the agent do
/// not see a lost connection at the same instant (each after its idle
/// delay).
pub const RESUME_MARGIN: Duration = Duration::from_secs(30);

/// Domain of the keyed hash of a command: never the same input as another
/// use of the key.
const EXEC_DOMAIN: &[u8] = b"ostena/ssh-exec/v1\0";
/// Domain of the keyed hash of the reason of an access request or of its
/// decision (ADR-0031, § 8), apart from the commands.
const REASON_DOMAIN: &[u8] = b"ostena/access-request-reason/v1\0";
/// Domain of the keyed hash of the ticket number of an access request
/// (ADR-0039).
const TICKET_DOMAIN: &[u8] = b"ostena/access-request-ticket/v1\0";
/// Domain of the keyed hash of a query of the search (ADR-0046).
const QUERY_DOMAIN: &[u8] = b"ostena/search-query/v1\0";
/// Bytes read from the stream at once.
const READ_CHUNK: usize = 16 * 1024;
/// Buffer of the file writer.
const WRITE_BUFFER: usize = 64 * 1024;
/// Frames queued between the stream and the file writer.
const WRITE_QUEUE: usize = 16;

/// The format of a recorded file, from the protocol of its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// SSH: asciicast v2, written by the core (ADR-0016).
    Asciicast,
    /// RDP and VNC: Matroska, written by the agent (ADR-0023, ADR-0029).
    Mkv,
    /// Web application: the `web-jsonl-v1` journal, written by the agent
    /// (ADR-0030).
    WebJsonl,
    /// Web application in an isolated browser: Matroska, its images and the
    /// lines of the same journal, written by the agent (ADR-0013).
    MkvWeb,
}

impl Format {
    /// Every format.
    pub const ALL: [Self; 4] = [Self::Asciicast, Self::Mkv, Self::WebJsonl, Self::MkvWeb];

    /// Its name, in the row and in the seal.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Asciicast => "asciicast",
            Self::Mkv => "mkv",
            Self::WebJsonl => "web-jsonl",
            Self::MkvWeb => "mkv-web",
        }
    }

    /// The extension of its file.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Asciicast => "cast",
            Self::Mkv | Self::MkvWeb => "mkv",
            Self::WebJsonl => "jsonl",
        }
    }

    /// What an encrypted file of this format contains.
    pub const fn content(self) -> Contents {
        match self {
            Self::Asciicast => Contents::Asciicast,
            Self::Mkv | Self::MkvWeb => Contents::Matroska,
            Self::WebJsonl => Contents::WebJsonl,
        }
    }

    /// The format of a name.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == name)
    }
}

/// A window of a sealed file read for the player
/// ([`Transcripts::read_window`]).
#[derive(Debug, PartialEq, Eq)]
pub enum WindowRead {
    /// Plaintext, and where the next window starts (`None` at the end).
    Bytes {
        /// The plaintext of the window.
        plain: Vec<u8>,
        /// Position of the next window.
        next: Option<Cursor>,
    },
    /// Not the file that was sealed: another size, a chunk that does not
    /// authenticate, or cut before its end though sealed complete.
    Altered,
    /// A position that is not one the core gave.
    BadCursor,
}

/// Where a window of a sealed file starts: the offset in the stored file
/// and, for an encrypted file, the number of the chunk there (ADR-0035).
/// `Cursor::START` is the start of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    /// Offset in the stored file.
    pub offset: u64,
    /// Number of the chunk at `offset` (0 for a plaintext file).
    pub index: u64,
}

impl Cursor {
    /// The start of the file.
    pub const START: Self = Self {
        offset: 0,
        index: 0,
    };
}

/// Why a sealed file cannot be read for the player.
#[derive(Debug, thiserror::Error)]
pub enum Unreadable {
    /// The file cannot be read.
    #[error("{0}")]
    Io(std::io::Error),
    /// Encrypted under a master key the core does not have (rotated out of
    /// `core.ssh.recording_previous_keys`, or the core runs without
    /// `recording_key`).
    #[error("clé maîtresse de l'enregistrement absente du core")]
    UnknownKey,
    /// The wrapped key does not open under its master key.
    #[error("clé de l'enregistrement impossible à déballer")]
    Key,
}

/// A master key of the recordings (ADR-0035), what the keys of their
/// states are derived from, and what wraps the keys of the search.
pub struct RecordingKey {
    master: MasterKey,
    states: StateMaster,
    search: SearchMaster,
}

impl RecordingKey {
    /// From its 32 bytes.
    ///
    /// # Errors
    ///
    /// [`CryptoError`], as [`MasterKey::new`].
    pub fn new(bytes: &SecretBytes) -> Result<Self, CryptoError> {
        Ok(Self {
            master: MasterKey::new(bytes)?,
            states: StateMaster::new(bytes)?,
            search: SearchMaster::new(bytes)?,
        })
    }

    /// Its identifier.
    pub fn kid(&self) -> &str {
        self.master.kid()
    }
}

/// The master keys of the recordings (ADR-0035): the current one wraps
/// the key of every new recording; former ones only unwrap.
pub struct RecordingKeys {
    current: RecordingKey,
    previous: Vec<RecordingKey>,
}

impl RecordingKeys {
    /// The current key and the former ones.
    pub fn new(current: RecordingKey, previous: Vec<RecordingKey>) -> Self {
        Self { current, previous }
    }

    /// The master key of identifier `kid`.
    fn find(&self, kid: &str) -> Option<&RecordingKey> {
        std::iter::once(&self.current)
            .chain(&self.previous)
            .find(|k| k.kid() == kid)
    }
}

/// The transcript directory and the key of the command hashes.
pub struct Transcripts {
    dir: PathBuf,
    mac: HmacKey,
    key_id: String,
    limits: Limits,
    graphics_limits: graphics::Limits,
    web_limits: web::Limits,
    /// Files append only while written, immutable once sealed.
    worm: bool,
    /// The master keys of the recordings (ADR-0035); `None`: written in
    /// clear (development only, `CFG-P035`).
    keys: Option<RecordingKeys>,
    /// The transcripts being recorded, by session: their agent, and where
    /// a stream that resumes one is handed over.
    recording: Mutex<HashMap<Uuid, (Uuid, mpsc::Sender<Channel>)>>,
    /// How far each file being written goes, by session, for those who
    /// watch it (ADR-0045).
    growing: Mutex<HashMap<Uuid, watch::Receiver<Progress>>>,
    /// The copy to the other node, with a pair, once this core is active.
    copies: OnceLock<Arc<Copies>>,
    /// Recordings read again at once, before they go on.
    takeovers: Semaphore,
}

/// See `Transcripts::takeovers`: it takes a core of the machine each.
const TAKEOVERS: usize = 2;

/// How far a recording is written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Progress {
    /// Bytes of its file; 0 if it is written in clear.
    pub(crate) len: u64,
    /// Bytes of the stream of the agent that they hold, with the state.
    pub(crate) mark: u64,
    /// What another core needs to go on from there, for an asciicast.
    pub(crate) state: Option<SealedState>,
}

/// The name of the file that identifies a directory of recordings.
const STORE: &str = "store.id";
/// The extension of the states of the recordings in progress.
const STATE_EXTENSION: &str = "state";

/// A transcript being recorded, until dropped.
struct Recording<'a> {
    store: &'a Transcripts,
    session: Uuid,
    resume_to: mpsc::Sender<Channel>,
}

/// Has the streams of `agent` that resume `session` handed to the receiver.
fn register_streams(
    store: &Transcripts,
    agent: Uuid,
    session: Uuid,
) -> (mpsc::Sender<Channel>, mpsc::Receiver<Channel>) {
    let (resume_to, resumed) = mpsc::channel(1);
    if let Ok(mut recording) = store.recording.lock() {
        recording.insert(session, (agent, resume_to.clone()));
    }
    (resume_to, resumed)
}

impl<'a> Recording<'a> {
    /// Registers `session`, recorded for `agent`; the streams that resume it
    /// come to the receiver.
    fn new(store: &'a Transcripts, agent: Uuid, session: Uuid) -> (Self, mpsc::Receiver<Channel>) {
        let (resume_to, resumed) = register_streams(store, agent, session);
        let this = Self {
            store,
            session,
            resume_to,
        };
        (this, resumed)
    }
}

impl Drop for Recording<'_> {
    fn drop(&mut self) {
        if let Ok(mut recording) = self.store.recording.lock()
            && recording
                .get(&self.session)
                .is_some_and(|(_, to)| to.same_channel(&self.resume_to))
        {
            recording.remove(&self.session);
        }
    }
}

/// The file being written for a session, seen by those who watch it until
/// dropped.
struct Growing<'a> {
    store: &'a Transcripts,
    session: Uuid,
}

impl<'a> Growing<'a> {
    fn new(store: &'a Transcripts, session: Uuid, progress: watch::Receiver<Progress>) -> Self {
        if let Ok(mut growing) = store.growing.lock() {
            growing.insert(session, progress);
        }
        Self { store, session }
    }
}

impl Drop for Growing<'_> {
    fn drop(&mut self) {
        // One recorder at a time writes the recording of a session.
        if let Ok(mut growing) = self.store.growing.lock() {
            growing.remove(&self.session);
        }
    }
}

/// The recording of a session, for each step of it.
#[derive(Clone, Copy)]
struct Context<'a> {
    pool: &'a PgPool,
    recorder: &'a Recorder,
    store: &'a Transcripts,
    agent: Uuid,
    session: Uuid,
    format: Format,
}

/// What the reading loop hands to the file writer.
enum Item {
    Frame(Frame),
    /// Validated bytes of a recording, written as they are; `true` for a
    /// message (counted in the seal).
    Unit(Vec<u8>, bool),
    /// The transcript bytes up to here are complete frames, queued before.
    Mark(u64),
}

/// The keyed hash of the command of an `exec`, its length and the
/// identifier of the key: what the audit chain keeps of it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Command {
    tag: [u8; 32],
    len: usize,
    kid: String,
}

impl std::fmt::Debug for Transcripts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transcripts")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// Size and SHA-256 of `path` as it is on disk; `None` if it is absent.
fn measure(path: &Path) -> std::io::Result<Option<(u64, [u8; 32])>> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut hasher = ostena_crypto::sha256::Hasher::new();
    let mut buf = vec![0u8; WRITE_BUFFER];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some((hasher.len(), hasher.finish())))
}

/// The seal of a file measured on disk; the counts of the writer are not
/// known then.
fn measured(size: u64, sha256: [u8; 32]) -> Sealed {
    Sealed {
        sha256,
        size,
        events: 0,
        invalid_utf8: 0,
    }
}

/// Makes a sealed file read-only (owner read only on Unix) and, with
/// `worm`, immutable. An append-only file (being written) already has its
/// final rights, which cannot change until it becomes immutable; an
/// immutable file is left as it is.
pub(crate) fn seal_rights(path: &Path, worm: bool) -> std::io::Result<()> {
    let current = File::open(path).and_then(|f| worm::protection(&f).map(|p| (f, p)));
    let file = match current {
        Ok((_, Protection::Immutable)) => return Ok(()),
        Ok((file, Protection::AppendOnly)) if worm => file,
        Ok((file, Protection::AppendOnly)) => {
            // Written under `worm`, sealed without: the attribute goes,
            // the rights are set as below.
            worm::protect(&file, Protection::None)?;
            read_only(path)?;
            file
        }
        Ok((file, Protection::None)) => {
            read_only(path)?;
            file
        }
        Err(e) if worm => return Err(e),
        Err(_) => return read_only(path),
    };
    if worm {
        worm::protect(&file, Protection::Immutable)?;
    }
    Ok(())
}

/// Read-only rights: owner read only on Unix.
fn read_only(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400))
    }
    #[cfg(not(unix))]
    {
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(path, permissions)
    }
}

/// Whether the file at `path` is immutable, as sealed under `worm`.
pub(crate) fn is_immutable(path: &Path) -> bool {
    File::open(path)
        .and_then(|f| worm::protection(&f))
        .is_ok_and(|p| p == Protection::Immutable)
}

impl Transcripts {
    /// The transcripts of `dir`, created if needed (private rights on
    /// Unix), with the command key `mac`; with [`WormSetting::Required`],
    /// every file is append only while written and immutable once sealed.
    ///
    /// # Errors
    ///
    /// [`CoreError::Startup`] if the directory cannot be created or is not
    /// a directory, or (`REC-E006`) if it does not allow write-once files
    /// under [`WormSetting::Required`].
    pub fn open(dir: &Path, mac: HmacKey, worm: WormSetting) -> Result<Self, CoreError> {
        let fail = |e: &dyn std::fmt::Display| {
            CoreError::Startup(format!(
                "[{WRITE_FAILED}] core.ssh.transcripts_dir {} : {e}",
                dir.display()
            ))
        };
        if !dir.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir).map_err(|e| fail(&e))?;
        }
        if !std::fs::metadata(dir).map_err(|e| fail(&e))?.is_dir() {
            return Err(fail(&"pas un répertoire"));
        }
        let worm = worm == WormSetting::Required;
        if worm && let Err(e) = worm::probe(dir) {
            return Err(CoreError::Startup(format!(
                "[{WORM_UNAVAILABLE}] core.ssh.transcripts_dir {} : fichiers en ajout seul puis \
                 immuables impossibles ({e}) ; il faut Linux, un système de fichiers qui les \
                 prend en charge (ext4, XFS, Btrfs) et la capacité CAP_LINUX_IMMUTABLE pour le \
                 service (core.audit.worm = « disabled » : CFG-P024, refusé en production)",
                dir.display()
            )));
        }
        let key_id = crate::name_mac::key_id(&mac);
        Ok(Self {
            dir: dir.to_path_buf(),
            mac,
            key_id,
            limits: Limits::default(),
            graphics_limits: graphics::Limits::default(),
            web_limits: web::Limits::default(),
            worm,
            keys: None,
            recording: Mutex::default(),
            growing: Mutex::default(),
            copies: OnceLock::new(),
            takeovers: Semaphore::new(TAKEOVERS),
        })
    }

    /// The same, encrypting every new file under a key of its own wrapped
    /// by `keys` (ADR-0035).
    #[must_use]
    pub fn with_recording_keys(mut self, keys: RecordingKeys) -> Self {
        self.keys = Some(keys);
        self
    }

    /// The identifier of the current master key, if the files are
    /// encrypted.
    pub fn recording_kid(&self) -> Option<&str> {
        self.keys.as_ref().map(|k| k.current.kid())
    }

    /// Copies every recording to the other node from now on.
    pub fn copy_to(&self, copies: Arc<Copies>) {
        let _ = self.copies.set(copies);
    }

    pub(crate) fn copies(&self) -> Option<&Arc<Copies>> {
        self.copies.get()
    }

    /// Whether the files are append only, then immutable.
    #[cfg(target_os = "linux")]
    pub(crate) fn worm(&self) -> bool {
        self.worm
    }

    /// Identifies this directory: drawn at its first use, lost with it.
    #[cfg_attr(not(target_os = "linux"), expect(dead_code, reason = "a pair"))]
    pub(crate) fn store_id(&self) -> std::io::Result<[u8; 16]> {
        let path = self.dir.join(STORE);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                return Uuid::parse(text.trim()).map(Uuid::to_bytes).ok_or_else(|| {
                    std::io::Error::other(format!("{} : illisible", path.display()))
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let id = Uuid::random().map_err(std::io::Error::other)?;
        let new = self.dir.join(format!("{STORE}.new"));
        let mut file = File::create(&new)?;
        writeln!(file, "{id}")?;
        file.sync_all()?;
        std::fs::rename(&new, &path)?;
        sync_dir(&self.dir)?;
        Ok(id.to_bytes())
    }

    fn recording_key(&self, kid: &str) -> Result<&RecordingKey, Unreadable> {
        self.keys
            .as_ref()
            .and_then(|k| k.find(kid))
            .ok_or(Unreadable::UnknownKey)
    }

    /// The key of the states of a segment, from its wrapped key.
    pub(crate) fn state_key(
        &self,
        session: Uuid,
        segment: u16,
        (wrapped, kid): (&[u8], &str),
    ) -> Result<StateKey, Unreadable> {
        self.recording_key(kid)?
            .states
            .key(session, segment, wrapped)
            .map_err(|_| Unreadable::Key)
    }

    /// The file of the states of a segment.
    pub(crate) fn state_path(&self, session: Uuid, segment: u16) -> PathBuf {
        self.dir.join(if segment == 1 {
            format!("{session}.{STATE_EXTENSION}")
        } else {
            format!("{session}.{segment}.{STATE_EXTENSION}")
        })
    }

    /// The states kept in this directory, and their sessions.
    fn states(&self) -> std::io::Result<Vec<(Uuid, PathBuf)>> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|e| e == STATE_EXTENSION)
                && let Some(session) = path
                    .file_name()
                    .and_then(|name| name.to_str()?.split('.').next())
                    .and_then(Uuid::parse)
            {
                found.push((session, path));
            }
        }
        Ok(found)
    }

    /// Removes the states of `session`.
    fn remove_states(&self, session: Uuid, segments: u16) -> std::io::Result<()> {
        for segment in 1..=segments {
            files::discard(&self.state_path(session, segment))?;
        }
        Ok(())
    }

    /// Removes the states of the recordings that are sealed, according to
    /// `pool`.
    pub(crate) async fn sweep_states(&self, pool: &PgPool) -> Result<(), CoreError> {
        let io = |e: std::io::Error| {
            CoreError::Startup(format!("[{WRITE_FAILED}] {} : {e}", self.dir.display()))
        };
        let states = self.states().map_err(io)?;
        let sessions: Vec<String> = states.iter().map(|(s, _)| s.to_string()).collect();
        let sealed: Vec<String> = sqlx::query_scalar(
            "SELECT session_id::text FROM session_transcript
             WHERE session_id = ANY($1::text[]::uuid[]) AND state <> 'recording'",
        )
        .bind(&sessions)
        .fetch_all(pool)
        .await?;
        for (session, path) in states {
            if sealed.contains(&session.to_string()) {
                files::discard(&path).map_err(io)?;
            }
        }
        Ok(())
    }

    /// The key of the recording `session`, unwrapped by the master key of
    /// identifier `kid`.
    pub(crate) fn data_key(
        &self,
        session: Uuid,
        format: Format,
        (wrapped, kid): (&[u8], &str),
    ) -> Result<DataKey, Unreadable> {
        self.recording_key(kid)?
            .master
            .open_data_key(wrapped, session.to_bytes(), format.content())
            .map_err(|_| Unreadable::Key)
    }

    /// The same, with other stream limits (tests).
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The same, with other recording limits (tests).
    #[must_use]
    pub fn with_graphics_limits(mut self, limits: graphics::Limits) -> Self {
        self.graphics_limits = limits;
        self
    }

    /// The file of the transcript of `session`.
    pub fn path(&self, session: Uuid, format: Format) -> PathBuf {
        self.segment_path(session, 1, format)
    }

    /// The file of a segment of the recording of `session`.
    pub(crate) fn segment_path(&self, session: Uuid, segment: u16, format: Format) -> PathBuf {
        let extension = format.extension();
        self.dir.join(if segment == 1 {
            format!("{session}.{extension}")
        } else {
            format!("{session}.{segment}.{extension}")
        })
    }

    /// Whether a stored file of `session` is the sealed one (size and
    /// SHA-256 of the stored bytes), read in a bounded buffer: the check
    /// made when a replay by windows opens (ADR-0023, § 7).
    ///
    /// # Errors
    ///
    /// The file cannot be read.
    pub fn matches_seal(
        &self,
        (session, segment): (Uuid, u16),
        format: Format,
        (sha256, size): ([u8; 32], u64),
    ) -> Result<bool, Unreadable> {
        let path = self.segment_path(session, segment, format);
        let file = File::open(path).map_err(Unreadable::Io)?;
        let mut limited = file.take(size.saturating_add(1));
        let mut hasher = ostena_crypto::sha256::Hasher::new();
        let mut buf = vec![0u8; WRITE_BUFFER];
        loop {
            let n = limited.read(&mut buf).map_err(Unreadable::Io)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hasher.len() == size && hasher.finish() == sha256)
    }

    /// One window of a sealed file of `session`, from `cursor`: at least
    /// `want` bytes of plaintext (whole chunks for an encrypted file), or
    /// up to the end. The seal is checked when the replay opens
    /// ([`Self::matches_seal`]); each window checks the size of the file,
    /// and each chunk of an encrypted file authenticates. An incomplete
    /// recording ends at its last authentic chunk.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or its key cannot be unwrapped.
    pub fn read_window(
        &self,
        (session, segment): (Uuid, u16),
        format: Format,
        (size, complete): (u64, bool),
        key: Option<(&[u8], &str)>,
        cursor: Cursor,
        want: usize,
    ) -> Result<WindowRead, Unreadable> {
        use std::io::{Seek, SeekFrom};
        let path = self.segment_path(session, segment, format);
        let mut file = File::open(path).map_err(Unreadable::Io)?;
        if file.metadata().map_err(Unreadable::Io)?.len() != size {
            return Ok(WindowRead::Altered);
        }
        if cursor.offset > size || (cursor.offset == 0 && cursor.index != 0) {
            return Ok(WindowRead::BadCursor);
        }
        if cursor.offset == size {
            // All was read while the file was written ([`Self::read_growing`]).
            return Ok(WindowRead::Bytes {
                plain: Vec::new(),
                next: None,
            });
        }
        file.seek(SeekFrom::Start(cursor.offset))
            .map_err(Unreadable::Io)?;
        let Some(key) = key else {
            if cursor.index != 0 {
                return Ok(WindowRead::BadCursor);
            }
            let left = size - cursor.offset;
            let take = left.min(want as u64);
            let mut plain = vec![0u8; usize::try_from(take).unwrap_or(0)];
            file.read_exact(&mut plain).map_err(Unreadable::Io)?;
            let offset = cursor.offset + take;
            return Ok(WindowRead::Bytes {
                plain,
                next: (offset < size).then_some(Cursor { offset, index: 0 }),
            });
        };
        let data_key = self.data_key(session, format, key)?;
        let window = ostena_crypto::recording::read_window(
            &mut file,
            &data_key,
            (session.to_bytes(), format.content()),
            (cursor.offset == 0, cursor.index),
            want,
        )
        .map_err(Unreadable::Io)?;
        let next = match window.end {
            None => Some(Cursor {
                offset: cursor.offset + window.consumed,
                index: window.next_index,
            }),
            Some(Ok(())) => None,
            Some(Err(OpenError::Truncated)) if !complete => None,
            Some(Err(_)) => return Ok(WindowRead::Altered),
        };
        Ok(WindowRead::Bytes {
            plain: window.plain,
            next,
        })
    }

    /// What the file being written for `session` has from `cursor` on, at
    /// most about `want` bytes of plaintext, for a supervisor who watches the
    /// session (ADR-0045): the position of what follows is always given, the
    /// end is told by the seal. Nothing is checked against a seal, there is
    /// none yet; each chunk of an encrypted file authenticates.
    ///
    /// # Errors
    ///
    /// The file cannot be read, or its key cannot be unwrapped.
    pub fn read_growing(
        &self,
        (session, segment): (Uuid, u16),
        format: Format,
        key: Option<(&[u8], &str)>,
        cursor: Cursor,
        want: usize,
    ) -> Result<WindowRead, Unreadable> {
        use std::io::{Seek, SeekFrom};
        let path = self.segment_path(session, segment, format);
        let mut file = match File::open(path) {
            Ok(file) => file,
            // Its row comes first.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && cursor == Cursor::START => {
                return Ok(WindowRead::Bytes {
                    plain: Vec::new(),
                    next: Some(cursor),
                });
            }
            Err(e) => return Err(Unreadable::Io(e)),
        };
        let size = file.metadata().map_err(Unreadable::Io)?.len();
        if cursor.offset > size || (cursor.offset == 0 && cursor.index != 0) {
            return Ok(WindowRead::BadCursor);
        }
        file.seek(SeekFrom::Start(cursor.offset))
            .map_err(Unreadable::Io)?;
        let Some(key) = key else {
            if cursor.index != 0 {
                return Ok(WindowRead::BadCursor);
            }
            let mut plain = Vec::new();
            file.take(want as u64)
                .read_to_end(&mut plain)
                .map_err(Unreadable::Io)?;
            let offset = cursor.offset + plain.len() as u64;
            return Ok(WindowRead::Bytes {
                plain,
                next: Some(Cursor { offset, index: 0 }),
            });
        };
        let data_key = self.data_key(session, format, key)?;
        let window = ostena_crypto::recording::read_window(
            &mut file,
            &data_key,
            (session.to_bytes(), format.content()),
            (cursor.offset == 0, cursor.index),
            want,
        )
        .map_err(Unreadable::Io)?;
        match window.end {
            // Cut in a chunk being written: read whole the next time.
            None | Some(Ok(()) | Err(OpenError::Truncated)) => Ok(WindowRead::Bytes {
                plain: window.plain,
                next: Some(Cursor {
                    offset: cursor.offset + window.consumed,
                    index: window.next_index,
                }),
            }),
            Some(Err(_)) => Ok(WindowRead::Altered),
        }
    }

    /// A new key for the search in `period` (ADR-0046), wrapped, and the
    /// identifier of the master key; `None` without a master key: there is no
    /// search then.
    ///
    /// # Errors
    ///
    /// [`CryptoError`].
    pub(crate) fn new_search_key(
        &self,
        period: i32,
    ) -> Result<Option<(Vec<u8>, String)>, CryptoError> {
        let Some(keys) = &self.keys else {
            return Ok(None);
        };
        let wrapped = keys.current.search.new_key(period)?;
        Ok(Some((wrapped, keys.current.kid().to_owned())))
    }

    /// The key of the search in `period`, unwrapped; `None` if its master key
    /// is not there or it does not open.
    pub(crate) fn search_key(&self, period: i32, wrapped: &[u8], kid: &str) -> Option<SearchKey> {
        let key = self.keys.as_ref()?.find(kid)?;
        key.search.open(period, wrapped).ok()
    }

    /// The keyed hash of a query of `login_session`, for the audit chain: one
    /// may search for a password that leaked.
    pub fn query_tag(&self, login_session: Uuid, query: &str) -> [u8; 32] {
        self.mac
            .tag(&[QUERY_DOMAIN, &login_session.to_bytes(), query.as_bytes()])
    }

    /// Changes each time the file being written for `session` grows; `None`
    /// if there is none.
    pub(crate) fn growing(&self, session: Uuid) -> Option<watch::Receiver<Progress>> {
        self.growing.lock().ok()?.get(&session).cloned()
    }

    /// Removes the sealed files of `session`, those of its `segments` and
    /// what a takeover cut short left, from the write-once storage
    /// (ADR-0033), once its `recording.purged` records are written: their
    /// attribute is cleared first (`CAP_LINUX_IMMUTABLE`, as for the seal),
    /// then the files are removed and the directory synced. A file already
    /// gone is not an error.
    ///
    /// # Errors
    ///
    /// The attribute cannot be cleared or a file removed.
    pub fn remove(&self, session: Uuid, format: Format, segments: u16) -> std::io::Result<()> {
        let last = segments.saturating_add(1);
        for segment in 1..=last {
            files::discard(&self.segment_path(session, segment, format))?;
        }
        self.remove_states(session, last)?;
        sync_dir(&self.dir)
    }

    /// The keyed hash of the command of `session`.
    pub fn command_tag(&self, session: Uuid, command: &[u8]) -> [u8; 32] {
        self.mac.tag(&[EXEC_DOMAIN, &session.to_bytes(), command])
    }

    /// The keyed hash of the reason of the access request `request` (or of
    /// its decision), for the audit chain: the reason itself stays in the
    /// database (ADR-0031, § 8).
    pub fn reason_tag(&self, request: Uuid, reason: &str) -> [u8; 32] {
        self.mac
            .tag(&[REASON_DOMAIN, &request.to_bytes(), reason.as_bytes()])
    }

    /// The keyed hash of the ticket number of the access request `request`,
    /// for the audit chain (ADR-0039).
    pub fn ticket_tag(&self, request: Uuid, ticket: &str) -> [u8; 32] {
        self.mac
            .tag(&[TICKET_DOMAIN, &request.to_bytes(), ticket.as_bytes()])
    }

    /// The identifier of the command key (16 hexadecimal digits), kept with
    /// each hash so that the key can be rotated.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

/// Writes a **protective** record (`transcript.refused`) at once, in its
/// own transaction: a failure is logged (`audit.append_failed`), never
/// silent.
async fn protect(pool: &PgPool, recorder: &Recorder, event: Option<Event>) {
    let Some(event) = event else { return };
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::error!(
                event = "audit.append_failed",
                audited = "transcript.refused",
                code = "CORE-E010",
                "{e}"
            );
            drop(event);
            return;
        }
    };
    if let Some(appended) = audit::append_protective(&mut tx, event).await {
        match tx.commit().await {
            Ok(()) => recorder.critical(&[appended]),
            Err(e) => tracing::error!(
                event = "audit.append_failed",
                audited = "transcript.refused",
                code = "CORE-E010",
                "{e}"
            ),
        }
    }
}

/// The `transcript.refused` record.
fn refused_event(agent: Uuid, session: Uuid, code: &str, reason: &str) -> Event {
    agent_event(EventKind::TranscriptRefused, Outcome::Refused, agent)
        .uuid(field::ACCESS_SESSION, session.to_bytes())
        .text(field::CODE, code)
        .text(field::REASON, truncate(reason))
}

/// How a file of a transcript ended.
struct Ending {
    /// Its rank, and whether it is the last one.
    segment: u16,
    last: bool,
    /// The file as written or measured, its counts from the start of the
    /// transcript; `None`: no file (it could not be created, or it is gone),
    /// which the seal says.
    sealed: Option<Sealed>,
    output_bytes: u64,
    reason: Option<EndReason>,
    /// `None`: complete.
    code: Option<&'static str>,
    command: Option<Command>,
    /// The file is immutable (`core.audit.worm`).
    immutable: bool,
    /// Encrypted (ADR-0035): the identifier of its master key.
    kid: Option<String>,
    /// The storage of the other node that has it too.
    copied: Option<[u8; 16]>,
}

/// The format in the seal of a file: apart when a recording has several, so
/// that a verifier that knows of one only refuses the seal instead of
/// reading it as that of the whole recording. `None` for a lone asciicast,
/// the format of the jalon M1.
pub(crate) fn sealed_format(format: Format, alone: bool) -> Option<String> {
    match (format, alone) {
        (Format::Asciicast, true) => None,
        (_, true) => Some(format.name().to_owned()),
        (_, false) => Some(format!("{}-segment", format.name())),
    }
}

/// The `transcript.sealed` record of a file.
fn sealed_event(at: &Context<'_>, ending: &Ending) -> Event {
    let complete = ending.code.is_none();
    let mut event = agent_event(
        EventKind::TranscriptSealed,
        // Followed by another file, nothing is missing.
        if complete || !ending.last {
            Outcome::Success
        } else {
            Outcome::Failure
        },
        at.agent,
    )
    .uuid(field::ACCESS_SESSION, at.session.to_bytes());
    // Without a file, no digest: never a made-up value.
    if let Some(sealed) = &ending.sealed {
        event = event
            .bytes(field::SHA256, sealed.sha256)
            .u64(field::SIZE, sealed.size)
            .u64(field::EVENTS, sealed.events)
            .u64(field::INVALID_UTF8, sealed.invalid_utf8);
    }
    event = event
        .u64(field::OUTPUT_BYTES, ending.output_bytes)
        .bool(field::COMPLETE, complete)
        .bool(field::IMMUTABLE, ending.immutable);
    if let Some(command) = &ending.command {
        event = event
            .bytes(field::COMMAND_HMAC, command.tag)
            .u64(field::LENGTH, command.len as u64)
            .text(field::KID, command.kid.as_str());
    }
    if let Some(reason) = ending.reason {
        event = event.text(field::REASON, reason.name());
    }
    if let Some(code) = ending.code {
        event = event.text(field::CODE, code);
    }
    let alone = ending.segment == 1 && ending.last;
    if let Some(format) = sealed_format(at.format, alone) {
        event = event.text(field::FORMAT, format);
    }
    if !alone {
        event = event
            .u64(field::SEGMENT, ending.segment.into())
            .bool(field::FINAL, ending.last);
    }
    if let Some(kid) = &ending.kid {
        event = event
            .bool(field::ENCRYPTED, true)
            .text(field::RECORDING_KID, kid.as_str());
    }
    event
}

/// Seals the last file of a transcript, and the transcript with it: row and
/// `transcript.sealed` record in one transaction.
async fn seal(at: &Context<'_>, ending: &Ending, now: u64) -> Result<(), CoreError> {
    let state = if ending.code.is_none() {
        "sealed"
    } else {
        "incomplete"
    };
    let mut tx = at.pool.begin().await?;
    let updated = sqlx::query!(
        "UPDATE session_transcript SET state = $2, sealed_at = $3, sha256 = $4, size = $5,
                events = $6, invalid_utf8 = $7, output_bytes = $8, end_reason = $9, code = $10,
                command_hmac = $11, command_len = $12, command_kid = $13, copied_to = $14
         WHERE session_id = $1::text::uuid AND state = 'recording' AND segment = $15",
        at.session.to_string(),
        state,
        i64_of(now),
        ending.sealed.as_ref().map(|s| &s.sha256[..]),
        ending.sealed.as_ref().map(|s| i64_of(s.size)),
        ending.sealed.as_ref().map(|s| i64_of(s.events)),
        ending.sealed.as_ref().map(|s| i64_of(s.invalid_utf8)),
        i64_of(ending.output_bytes),
        ending.reason.map(EndReason::name),
        ending.code,
        ending.command.as_ref().map(|c| &c.tag[..]),
        ending
            .command
            .as_ref()
            .map(|c| i32::try_from(c.len).unwrap_or(i32::MAX)),
        ending.command.as_ref().map(|c| c.kid.as_str()),
        ending.copied.as_ref().map(|c| &c[..]),
        i32::from(ending.segment),
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(CoreError::Database(format!(
            "transcript {} déjà scellé",
            at.session
        )));
    }
    let appended = audit::append(&mut tx, sealed_event(at, ending)).await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
    at.recorder.critical(&[appended]);
    Ok(())
}

/// Draws the key of the first file of a recording and stores it wrapped in
/// its row, with the identifier of the master key; `None` without master key
/// (recording in clear, development only). Returned with its wrapped form.
async fn new_key(at: &Context<'_>) -> Result<Option<(DataKey, Vec<u8>)>, String> {
    let Some(keys) = &at.store.keys else {
        return Ok(None);
    };
    let (key, wrapped) = keys
        .current
        .master
        .new_data_key(at.session.to_bytes(), at.format.content())
        .map_err(|e| format!("clé de l'enregistrement : {e}"))?;
    let stored = sqlx::query!(
        "UPDATE session_transcript SET wrapped_key = $2, key_kid = $3
         WHERE session_id = $1::text::uuid AND state = 'recording' AND wrapped_key IS NULL",
        at.session.to_string(),
        &wrapped[..],
        keys.current.kid(),
    )
    .execute(at.pool)
    .await
    .map_err(|e| format!("clé de l'enregistrement non enregistrée : {e}"))?
    .rows_affected();
    if stored != 1 {
        return Err("clé de l'enregistrement non enregistrée".into());
    }
    Ok(Some((key, wrapped)))
}

/// Registers the transcript of `session` for `agent`: an open SSH, RDP,
/// VNC or web session of this agent, not yet recorded; its format follows the
/// protocol, and for a web application where it opened: the isolated browser
/// has no origin of its own, hence no token. The grace of the agent is kept, for the core that may have to
/// go on with it. `None`: not recordable.
async fn register(
    pool: &PgPool,
    agent: Uuid,
    session: Uuid,
    grace: Duration,
    now: u64,
) -> Result<Option<Format>, CoreError> {
    let inserted = sqlx::query_scalar!(
        "INSERT INTO session_transcript (session_id, agent_id, started_at, format, grace_secs)
         SELECT s.id, s.agent_id, $3,
                CASE g.protocol WHEN 'ssh' THEN 'asciicast'
                                WHEN 'web' THEN CASE WHEN g.web_token IS NULL
                                                     THEN 'mkv-web' ELSE 'web-jsonl' END
                                ELSE 'mkv' END, $4
         FROM access_session s JOIN access_grant g ON g.jti = s.jti
         WHERE s.id = $1::text::uuid AND s.agent_id = $2::text::uuid
           AND s.closed_at IS NULL AND g.protocol IN ('ssh', 'rdp', 'vnc', 'web')
         ON CONFLICT (session_id) DO NOTHING
         RETURNING format",
        session.to_string(),
        agent.to_string(),
        i64_of(now.max(1)),
        i32::try_from(grace.as_secs()).ok().filter(|g| *g > 0),
    )
    .fetch_optional(pool)
    .await?;
    Ok(inserted.as_deref().and_then(Format::parse))
}

/// Creates the file of a transcript, never over another, opened for
/// appending, then syncs its directory so that the file survives a crash.
/// Its rights are final at once (read only by the owner on Unix: the
/// descriptor returned stays writable); with `worm`, it is append only.
pub(crate) fn create(path: &Path, worm: bool) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o400);
    }
    let file = options.open(path)?;
    if worm && let Err(e) = worm::protect(&file, Protection::AppendOnly) {
        // Still empty and unprotected: nothing is lost by removing it.
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    if let Some(dir) = path.parent() {
        sync_dir(dir)?;
    }
    Ok(file)
}

/// Syncs a directory (its entries). Not possible on Windows, where the
/// metadata are journaled by NTFS.
#[cfg_attr(
    not(unix),
    expect(clippy::unnecessary_wraps, reason = "fallible on Unix only")
)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// A file created for a recording.
struct Created {
    segment: u16,
    path: PathBuf,
    file: File,
    /// Its key, and the wrapped form.
    key: Option<(DataKey, Vec<u8>)>,
    /// Where the states of an encrypted asciicast are kept.
    states: Option<StateFile>,
}

/// What the files before this one hold: nothing, for the first.
#[derive(Default)]
struct Before {
    /// Bytes of the stream of the agent.
    mark: u64,
    /// Where the asciicast stands.
    cast: Option<CastState>,
    /// Bytes of the next unit of a recording, cut by the end of the file.
    cut: usize,
    /// Messages of a recording.
    messages: u64,
}

/// Writes the frames of `items` to a file until the queue is closed, then
/// flushes, syncs and makes the file read-only. The disk is reached by
/// [`tokio::task::spawn_blocking`], for what the queue holds at that moment:
/// a session that says nothing holds no thread, and thousands may be
/// recorded at once (NF-05). Stops at the first error.
///
/// # Errors
///
/// [`RecorderError::Io`] (`REC-E004`), or an error of the writer.
async fn write_file(
    created: Created,
    before: Before,
    kind: (bool, Format),
    session: Uuid,
    mut items: mpsc::Receiver<Item>,
    written: watch::Sender<Progress>,
) -> Result<Sealed, RecorderError> {
    let mut file =
        blocking(move || Writing::start(created, &before, kind, session, written)).await?;
    let mut queued = Vec::new();
    while items.recv_many(&mut queued, WRITE_QUEUE).await > 0 {
        let batch = std::mem::take(&mut queued);
        file = blocking(move || file.write(batch)).await?;
    }
    blocking(move || file.finish()).await
}

/// Runs `work` off the async workers; a panic is an error of the disk.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, RecorderError> + Send + 'static,
) -> Result<T, RecorderError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| Err(RecorderError::Io(e.to_string())))
}

/// A file being written, between two writings.
struct Writing {
    path: PathBuf,
    worm: bool,
    states: Option<StateFile>,
    writer: FileWriter,
    /// Bytes of the stream of the agent that the file has.
    mark: u64,
    ended: Option<EndReason>,
    written: watch::Sender<Progress>,
}

impl Writing {
    fn start(
        created: Created,
        before: &Before,
        (worm, format): (bool, Format),
        session: Uuid,
        written: watch::Sender<Progress>,
    ) -> Result<Self, RecorderError> {
        let Created {
            path,
            file,
            key,
            states,
            ..
        } = created;
        let out = match key {
            // The encrypting writer buffers one chunk, in place of the buffer.
            Some((key, _)) => Sink::Encrypted(
                EncryptWriter::new(file, key, session.to_bytes(), format.content())
                    .map_err(|e| io_error(&e))?,
            ),
            None => Sink::Plain(BufWriter::with_capacity(WRITE_BUFFER, file)),
        };
        let writer = match format {
            Format::Asciicast => FileWriter::Cast(match &before.cast {
                Some(state) => CastWriter::resume(out, session.to_bytes(), state),
                None => CastWriter::new(out, session.to_bytes()),
            }),
            Format::Mkv | Format::WebJsonl | Format::MkvWeb => FileWriter::Raw {
                out,
                hasher: ostena_crypto::sha256::Hasher::new(),
                messages: before.messages,
                cut: before.cut,
            },
        };
        let mut file = Self {
            path,
            worm,
            states,
            writer,
            mark: before.mark,
            ended: None,
            written,
        };
        if file.mark > 0 {
            // From here on, this file is the one to go on from.
            file.publish()?;
        }
        Ok(file)
    }

    /// Flushes what is written, keeps the state of an asciicast, and tells
    /// both.
    fn publish(&mut self) -> Result<(), RecorderError> {
        self.writer.flush()?;
        let len = self.writer.stored();
        let state = match (&mut self.states, self.writer.cast()) {
            (Some(states), Some(cast)) => Some(
                states
                    .put(State {
                        len,
                        mark: self.mark,
                        cast,
                        ended: self.ended,
                    })
                    .map_err(|e| io_error(&e))?,
            ),
            _ => None,
        };
        let now = Progress {
            len,
            mark: self.mark,
            state,
        };
        self.written
            .send_if_modified(|w| std::mem::replace(w, now) != now);
        Ok(())
    }

    /// Writes `batch`; what it holds is published if it ends with a mark.
    fn write(mut self, batch: Vec<Item>) -> Result<Self, RecorderError> {
        // Only at a mark is the state that of the mark: between a frame and
        // its mark, the batch may end too.
        let whole = matches!(batch.last(), Some(Item::Mark(_)));
        for item in batch {
            match item {
                Item::Frame(frame) => {
                    self.writer.push(&frame)?;
                    if let ostena_recorder::Event::End { reason, .. } = frame.event {
                        self.ended = Some(reason);
                    }
                }
                Item::Unit(bytes, message) => self.writer.unit(&bytes, message)?,
                // Never back: the start of a unit may be in the file before.
                Item::Mark(at) => self.mark = self.mark.max(at),
            }
        }
        if whole {
            self.publish()?;
        }
        Ok(self)
    }

    /// Closes the file: whole on the disk, and read-only.
    fn finish(self) -> Result<Sealed, RecorderError> {
        let Self {
            path,
            worm,
            mut states,
            writer,
            mark,
            ended,
            written,
        } = self;
        let cast = writer.cast();
        let (mut sealed, inner) = writer.finish()?;
        let (file, encrypted) = inner.finish().map_err(|e| io_error(&e))?;
        // Encrypted: the seal is over the file as written, the counts are of
        // the plaintext.
        if let Some(encrypted) = encrypted {
            sealed.size = encrypted.size;
            sealed.sha256 = encrypted.sha256;
        }
        file.sync_all()
            .map_err(|e| RecorderError::Io(e.to_string()))?;
        seal_rights(&path, worm).map_err(|e| RecorderError::Io(e.to_string()))?;
        let len = if encrypted.is_some() { sealed.size } else { 0 };
        // Whole: nobody has to go on with it. Cut, the state stays that of the
        // last frames.
        let state = match (&mut states, cast, ended) {
            (Some(states), Some(cast), Some(_)) => states
                .put(State {
                    len,
                    mark,
                    cast,
                    ended,
                })
                .map(Some)
                .map_err(|e| io_error(&e))?,
            _ => None,
        };
        written.send_replace(Progress { len, mark, state });
        Ok(sealed)
    }
}

/// Where the file writer writes: through a buffer, or through the
/// encrypting writer (ADR-0035), which hashes the encrypted bytes.
enum Sink {
    Plain(BufWriter<File>),
    Encrypted(EncryptWriter<File>),
}

impl Sink {
    /// Bytes of an encrypted file so far, those flushed.
    fn stored(&self) -> u64 {
        match self {
            Self::Plain(_) => 0,
            Self::Encrypted(out) => out.written().size,
        }
    }

    /// Flushes and returns the file, with what was written when encrypted.
    fn finish(self) -> std::io::Result<(File, Option<ostena_crypto::recording::Written>)> {
        match self {
            Self::Plain(out) => out
                .into_inner()
                .map(|f| (f, None))
                .map_err(|e| std::io::Error::other(e.error().to_string())),
            Self::Encrypted(out) => out.finish().map(|(f, w)| (f, Some(w))),
        }
    }
}

impl Write for Sink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(out) => out.write(data),
            Self::Encrypted(out) => out.write(data),
        }
    }

    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(out) => out.write_all(data),
            Self::Encrypted(out) => out.write_all(data),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(out) => out.flush(),
            Self::Encrypted(out) => out.flush(),
        }
    }
}

/// Writes the file: asciicast from the frames, or the units of a
/// recording as they are, hashed as written.
enum FileWriter {
    Cast(CastWriter<Sink>),
    Raw {
        out: Sink,
        hasher: ostena_crypto::sha256::Hasher,
        messages: u64,
        /// Bytes of the next unit that the file before has.
        cut: usize,
    },
}

fn io_error(e: &std::io::Error) -> RecorderError {
    RecorderError::Io(e.to_string())
}

impl FileWriter {
    /// Where an asciicast stands.
    fn cast(&self) -> Option<CastState> {
        match self {
            Self::Cast(w) => w.last_state(),
            Self::Raw { .. } => None,
        }
    }

    fn stored(&self) -> u64 {
        match self {
            Self::Cast(w) => w.get_ref().stored(),
            Self::Raw { out, .. } => out.stored(),
        }
    }

    fn push(&mut self, frame: &Frame) -> Result<(), RecorderError> {
        match self {
            Self::Cast(w) => w.push(frame),
            Self::Raw { .. } => Err(RecorderError::Malformed(
                "trame de transcript dans un enregistrement",
            )),
        }
    }

    fn unit(&mut self, bytes: &[u8], message: bool) -> Result<(), RecorderError> {
        match self {
            Self::Cast(_) => Err(RecorderError::Malformed(
                "enregistrement dans un transcript",
            )),
            Self::Raw {
                out,
                hasher,
                messages,
                cut,
            } => {
                let bytes = bytes
                    .get(std::mem::take(cut)..)
                    .ok_or(RecorderError::Malformed("unité plus courte que son début"))?;
                out.write_all(bytes).map_err(|e| io_error(&e))?;
                hasher.update(bytes);
                *messages += u64::from(message);
                Ok(())
            }
        }
    }

    fn flush(&mut self) -> Result<(), RecorderError> {
        match self {
            Self::Cast(w) => w.flush(),
            Self::Raw { out, .. } => out.flush().map_err(|e| io_error(&e)),
        }
    }

    fn finish(self) -> Result<(Sealed, Sink), RecorderError> {
        match self {
            Self::Cast(w) => w.finish(),
            Self::Raw {
                mut out,
                hasher,
                messages,
                ..
            } => {
                out.flush().map_err(|e| io_error(&e))?;
                Ok((
                    Sealed {
                        size: hasher.len(),
                        sha256: hasher.finish(),
                        events: messages,
                        invalid_utf8: 0,
                    },
                    out,
                ))
            }
        }
    }
}

/// What the reading loop ended on.
#[derive(Default)]
struct Received {
    failure: Option<RecorderError>,
    reason: Option<EndReason>,
    command: Option<Command>,
    output_bytes: u64,
    /// Notes audited: transfers, refused requests.
    audited_notes: usize,
}

/// Most notes of one transcript recorded in the audit chain: the agent
/// sends few (one transfer per session, a bounded number of refusals), a
/// stream that sends more does not flood the chain; they all stay in the
/// sealed transcript.
const MAX_AUDITED_NOTES: usize = 32;

/// The audit record of a note of the transcript of `session`: a transfer
/// (`access.ssh_transfer`), a refused request
/// (`access.ssh_request_refused`) or a forwarding relayed
/// (`access.ssh_forward`); none for a file operation, which stays
/// in the transcript, nor past [`MAX_AUDITED_NOTES`].
fn note_event(
    agent: Uuid,
    session: Uuid,
    kind: NoteKind,
    text: &[u8],
    out: &mut Received,
) -> Option<Event> {
    let (event_kind, outcome, name) = match kind {
        NoteKind::Transfer => (
            EventKind::AccessSshTransfer,
            Outcome::Success,
            field::TRANSFER,
        ),
        NoteKind::Refused => (
            EventKind::AccessSshRequestRefused,
            Outcome::Refused,
            field::REQUEST,
        ),
        NoteKind::Forward => (
            EventKind::AccessSshForward,
            Outcome::Success,
            field::REQUEST,
        ),
        _ => return None,
    };
    if out.audited_notes >= MAX_AUDITED_NOTES {
        return None;
    }
    out.audited_notes += 1;
    // Printable ASCII, checked by the decoder.
    let text = String::from_utf8_lossy(text);
    tracing::info!(
        event = event_kind.name(),
        agent = %agent,
        session = %session,
        detail = %text,
    );
    Some(
        agent_event(event_kind, outcome, agent)
            .uuid(field::ACCESS_SESSION, session.to_bytes())
            .text(name, truncate(&text)),
    )
}

/// Keeps the hash of the command in the row as soon as it is known, so
/// that a transcript sealed at the next start still carries it.
async fn remember_command(pool: &PgPool, session: Uuid, command: &Command) {
    let kept = sqlx::query!(
        "UPDATE session_transcript SET command_hmac = $2, command_len = $3, command_kid = $4
         WHERE session_id = $1::text::uuid AND state = 'recording'",
        session.to_string(),
        &command.tag[..],
        i32::try_from(command.len).unwrap_or(i32::MAX),
        command.kid.as_str(),
    )
    .execute(pool)
    .await;
    if let Err(e) = kept {
        tracing::warn!(
            event = "transcript.command_unsaved",
            session = %session,
            "empreinte de la commande non gardée avant le scellement : {e}"
        );
    }
}

/// The strict reader of a stream, by format.
enum StreamReader {
    Cast(Decoder),
    /// Whether it is that of an isolated browser.
    Mkv(GraphicsReader, bool),
    Web(web::JournalReader),
}

impl StreamReader {
    /// The reader of a transcript that goes on after `state`.
    fn resume(store: &Transcripts, state: &CastState) -> Self {
        Self::Cast(Decoder::resume(store.limits, state))
    }

    fn new(format: Format, store: &Transcripts, session: Uuid) -> Self {
        match format {
            Format::Asciicast => Self::Cast(Decoder::new(store.limits)),
            Format::Mkv | Format::MkvWeb => Self::Mkv(
                GraphicsReader::new(store.graphics_limits),
                format == Format::MkvWeb,
            ),
            Format::WebJsonl => Self::Web(web::JournalReader::new(
                store.web_limits,
                &session.to_string(),
            )),
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        match self {
            Self::Cast(d) => d.feed(bytes),
            Self::Mkv(r, _) => r.feed(bytes),
            Self::Web(r) => r.feed(bytes),
        }
    }

    fn pending(&self) -> usize {
        match self {
            Self::Cast(d) => d.pending(),
            Self::Mkv(r, _) => r.pending(),
            Self::Web(r) => r.pending(),
        }
    }

    fn finish(&self) -> Result<(), RecorderError> {
        match self {
            Self::Cast(d) => d.finish(),
            Self::Mkv(r, _) => r.finish(),
            Self::Web(r) => r.finish(),
        }
    }

    /// The next unit of a recording (Matroska, web journal), written as
    /// received; its end reason goes to `out`.
    fn next_unit(&mut self, out: &mut Received) -> Result<Option<Item>, RecorderError> {
        match self {
            Self::Cast(_) => Err(RecorderError::Malformed(
                "enregistrement dans un transcript",
            )),
            Self::Mkv(r, web) => {
                let Some(unit) = r.next_unit()? else {
                    return Ok(None);
                };
                match &unit.content {
                    Content::Header(h) if (h.profile == Profile::Web) != *web => {
                        return Err(RecorderError::Malformed(
                            "enregistrement d'une autre sorte de session",
                        ));
                    }
                    Content::End { reason, .. } => out.reason = Some(*reason),
                    _ => {}
                }
                let message = matches!(unit.content, Content::Message { .. });
                Ok(Some(Item::Unit(unit.raw, message)))
            }
            Self::Web(r) => Ok(r.next_line()?.map(|line| {
                if let Some(end) = line.event.end {
                    out.reason = Some(end);
                }
                Item::Unit(line.raw, true)
            })),
        }
    }

    /// Output bytes (asciicast), bytes on the video track (Matroska), or
    /// body bytes sent to the browser (web journal).
    fn output_bytes(&self) -> u64 {
        match self {
            Self::Cast(d) => d.output_bytes(),
            Self::Mkv(r, _) => r.counts().video_bytes,
            Self::Web(r) => r.bytes_out(),
        }
    }
}

/// Where the reading of a stream starts.
struct Start {
    reader: StreamReader,
    /// Bytes of the stream that the reader has.
    received: u64,
    /// Its command; its end reason, when the reader is past the end.
    out: Received,
    before: Before,
}

impl Start {
    /// The start of a transcript.
    fn fresh(store: &Transcripts, session: Uuid, format: Format) -> Self {
        Self {
            reader: StreamReader::new(format, store, session),
            received: 0,
            out: Received::default(),
            before: Before::default(),
        }
    }
}

/// Where a transcript stream goes on after a loss.
struct Resumption<'a> {
    /// Streams that resume the transcript.
    streams: &'a mut mpsc::Receiver<Channel>,
    /// How long a lost stream waits for its resumption; zero: not at all.
    wait: Duration,
}

/// Whether a stream error may be followed by a resumption: the connection
/// is lost, or the agent gave up a stream the core no longer acknowledged.
fn resumable(error: &StreamError) -> bool {
    matches!(
        error,
        StreamError::ConnectionLost(_) | StreamError::Closed | StreamError::Reset(RESET_STALLED)
    )
}

/// Replaces the stream of a transcript by the one that resumes it, and
/// tells the agent where to resume from: the bytes received, a partial
/// frame included (the decoder keeps it).
async fn switch(
    channel: &mut Channel,
    resumed: Channel,
    received: u64,
    agent: Uuid,
    session: Uuid,
) {
    let mut old = std::mem::replace(channel, resumed);
    let _ = old.recv.stop(STOP_REPLACED);
    let _ = old.send.reset(STOP_REPLACED);
    drop(old);
    tracing::info!(
        event = "transcript.resumed",
        agent = %agent,
        session = %session,
        offset = received,
        "flux de transcript repris par l'agent"
    );
    // A failure shows on the next read.
    let _ = send_offset(channel, received).await;
}

/// Keeps what the seal needs from `frame`: the keyed hash of the command
/// of an `exec` (consigned at once, `access.ssh_exec`), the end reason.
async fn note(at: &Context<'_>, frame: &Frame, out: &mut Received) {
    let (agent, session) = (at.agent, at.session);
    match &frame.event {
        ostena_recorder::Event::Start {
            command: Some(command),
            ..
        } => {
            let hashed = Command {
                tag: at.store.command_tag(session, command),
                len: command.len(),
                kid: at.store.key_id().to_owned(),
            };
            remember_command(at.pool, session, &hashed).await;
            at.recorder.emit(
                agent_event(EventKind::AccessSshExec, Outcome::Success, agent)
                    .uuid(field::ACCESS_SESSION, session.to_bytes())
                    .bytes(field::COMMAND_HMAC, hashed.tag)
                    .u64(field::LENGTH, command.len() as u64)
                    .text(field::KID, hashed.kid.as_str()),
            );
            out.command = Some(hashed);
            tracing::info!(
                event = "access.ssh_exec",
                agent = %agent,
                session = %session,
                length = command.len(),
                "commande d'une session SSH, empreinte à clé consignée"
            );
        }
        ostena_recorder::Event::Note { kind, text } => {
            if let Some(event) = note_event(agent, session, *kind, text, out) {
                at.recorder.emit(event);
            }
        }
        ostena_recorder::Event::End { reason, .. } => out.reason = Some(*reason),
        _ => {}
    }
}

/// Reads the stream into the queue of the file writer until its end or
/// the first failure, acknowledging what the writer wrote; a stream lost
/// with its connection waits for its resumption.
async fn read_stream(
    at: &Context<'_>,
    channel: &mut Channel,
    writer: &mpsc::Sender<Item>,
    written: &mut watch::Receiver<Progress>,
    resumption: Resumption<'_>,
    (mut decoder, mut received, mut out): (StreamReader, u64, Received),
) -> Received {
    let (agent, session) = (at.agent, at.session);
    let Resumption { streams, wait } = resumption;
    let mut buf = vec![0u8; READ_CHUNK];
    'stream: loop {
        let read = tokio::select! {
            biased;
            Some(resumed) = streams.recv() => {
                switch(channel, resumed, received, agent, session).await;
                continue;
            }
            Ok(()) = written.changed() => {
                let acked = written.borrow_and_update().mark;
                // A failure shows on the next read.
                let _ = send_offset(channel, acked).await;
                continue;
            }
            read = channel.recv.read(&mut buf) => read,
        };
        match read {
            Ok(Some(n)) => {
                received += n as u64;
                decoder.feed(&buf[..n]);
                loop {
                    let item = match &mut decoder {
                        StreamReader::Cast(d) => match d.next_frame() {
                            Ok(Some(frame)) => {
                                note(at, &frame, &mut out).await;
                                Item::Frame(frame)
                            }
                            Ok(None) => break,
                            Err(e) => {
                                out.failure = Some(e);
                                break 'stream;
                            }
                        },
                        reader => match reader.next_unit(&mut out) {
                            Ok(Some(item)) => item,
                            Ok(None) => break,
                            Err(e) => {
                                out.failure = Some(e);
                                break 'stream;
                            }
                        },
                    };
                    // Stopped on an error: it is told at the end.
                    if writer.send(item).await.is_err() {
                        break 'stream;
                    }
                }
                let complete = received - decoder.pending() as u64;
                if writer.send(Item::Mark(complete)).await.is_err() {
                    break 'stream;
                }
                out.output_bytes = decoder.output_bytes();
            }
            Ok(None) => {
                out.failure = decoder.finish().err();
                break;
            }
            Err(e) if !wait.is_zero() && resumable(&e) => {
                tracing::warn!(
                    event = "transcript.interrupted",
                    agent = %agent,
                    session = %session,
                    wait_secs = wait.as_secs(),
                    "flux de transcript interrompu ({e}) : scellement différé, reprise attendue"
                );
                if let Ok(Some(resumed)) = tokio::time::timeout(wait, streams.recv()).await {
                    switch(channel, resumed, received, agent, session).await;
                } else {
                    out.failure = Some(RecorderError::Incomplete(
                        "flux interrompu, non repris pendant la grâce",
                    ));
                    break;
                }
            }
            Err(_) => {
                out.failure = Some(RecorderError::Incomplete("flux interrompu"));
                break;
            }
        }
    }
    out.output_bytes = decoder.output_bytes();
    out
}

/// Reads the stream of a session into a file, written by its own task;
/// returns what was read and what the writer sealed. A writer error is the
/// failure of the stream if it had none. Without a stream, the transcript
/// has its end already: only the file is missing.
async fn record(
    at: &Context<'_>,
    channel: Option<&mut Channel>,
    created: Created,
    start: Start,
    resumption: Resumption<'_>,
) -> Recorded {
    let &Context {
        store,
        session,
        format,
        ..
    } = at;
    let (items, queued) = mpsc::channel(WRITE_QUEUE);
    let (local, mut written) = watch::channel(Progress::default());
    let _growing = Growing::new(store, session, written.clone());
    // With a pair, the agent is told what both nodes have.
    let following = match (store.copies(), &created.key, store.recording_kid()) {
        (Some(copies), Some((_, wrapped)), Some(kid)) => {
            let source = copies::Source {
                id: copies::file_id(session, created.segment, format),
                path: created.path.clone(),
                wrapped: wrapped.clone(),
                kid: kid.to_owned(),
            };
            let (acked, both) = watch::channel(Progress::default());
            Some(copies.follow(source, std::mem::replace(&mut written, both), acked))
        }
        _ => None,
    };
    let Start {
        reader,
        received,
        out,
        before,
    } = start;
    let worm = store.worm;
    let writing = tokio::spawn(write_file(
        created,
        before,
        (worm, format),
        session,
        queued,
        local,
    ));
    let mut read = match channel {
        Some(channel) => {
            let from = (reader, received, out);
            read_stream(at, channel, &items, &mut written, resumption, from).await
        }
        None => out,
    };
    drop(items);
    let sealed = writing
        .await
        .unwrap_or_else(|e| Err(RecorderError::Io(e.to_string())));
    if read.failure.is_none()
        && let Err(e) = &sealed
    {
        read.failure = Some(e.clone());
    }
    // After an error of the writer, the file is measured first: the copy is
    // left to the catch-up.
    let copied = match (following, &sealed) {
        (Some(following), Ok(sealed)) => following.finish(copies::seal_of(sealed)).await,
        _ => None,
    };
    let acked = written.borrow().mark;
    Recorded {
        read,
        sealed,
        acked,
        copied,
    }
}

/// A recording read and written.
struct Recorded {
    read: Received,
    sealed: Result<Sealed, RecorderError>,
    /// Bytes of the stream that the agent may forget.
    acked: u64,
    /// The storage of the other node that has the file.
    copied: Option<[u8; 16]>,
}

/// Hands a stream that resumes the transcript of `session` to the task
/// that records it, if it is one of `agent`; otherwise gives it back.
fn hand_over(store: &Transcripts, agent: Uuid, session: Uuid, channel: Channel) -> Option<Channel> {
    let to = store.recording.lock().ok().and_then(|r| {
        r.get(&session)
            .filter(|(a, _)| *a == agent)
            .map(|(_, tx)| tx.clone())
    });
    match to {
        Some(tx) => tx.try_send(channel).err().map(|e| match e {
            mpsc::error::TrySendError::Full(c) | mpsc::error::TrySendError::Closed(c) => c,
        }),
        None => Some(channel),
    }
}

/// Stops a stream at once (the agent cuts the session), then gives the
/// record to write, if this refusal is within the limit.
fn refuse(
    channel: &mut Channel,
    (agent, session): (Uuid, Uuid),
    (code, reason): (&str, &str),
    allowed: impl FnOnce() -> bool,
) -> Option<Event> {
    recording::refuse(channel);
    allowed().then(|| {
        tracing::warn!(
            event = "transcript.refused",
            agent = %agent,
            session = %session,
            code,
            "{reason}"
        );
        refused_event(agent, session, code, reason)
    })
}

/// Receives the transcript stream of `session` from `agent`, writes it and
/// seals it (see the module documentation); a stream that resumes a
/// transcript is handed to the task recording it. Each refusal of the
/// stream is first counted by `refusal_allowed`, which closes the tunnel of
/// an agent beyond its limit: only refusals within the limit are reported
/// one by one.
#[allow(clippy::too_many_arguments)]
pub async fn receive(
    pool: &PgPool,
    recorder: &Recorder,
    store: &Transcripts,
    agent: Uuid,
    session: Uuid,
    mut channel: Channel,
    now: impl Fn() -> u64,
    refusal_allowed: impl Fn() -> bool,
) {
    let refuse = |channel: &mut Channel, code: &str, reason: &str| {
        refuse(channel, (agent, session), (code, reason), &refusal_allowed)
    };
    let grace = match Preamble::read(&mut channel).await {
        Ok(Preamble::New { grace_secs }) => Duration::from_secs(grace_secs.into()),
        Ok(Preamble::Resume) => {
            if let Some(mut channel) = hand_over(store, agent, session, channel) {
                let event = refuse(
                    &mut channel,
                    REFUSED,
                    "reprise d'un transcript inconnu, terminé ou d'un autre agent",
                );
                protect(pool, recorder, event).await;
            }
            return;
        }
        Err(e) => {
            let event = refuse(&mut channel, MALFORMED, &e.to_string());
            protect(pool, recorder, event).await;
            return;
        }
    };
    let format = match register(pool, agent, session, grace, now()).await {
        Ok(Some(format)) => format,
        Ok(None) => {
            let event = refuse(
                &mut channel,
                REFUSED,
                "session inconnue, d'un autre agent, close, ni SSH, ni RDP, ni web, ou déjà enregistrée",
            );
            protect(pool, recorder, event).await;
            return;
        }
        Err(e) => {
            let event = refuse(&mut channel, REFUSED, &e.to_string());
            protect(pool, recorder, event).await;
            return;
        }
    };
    let at = Context {
        pool,
        recorder,
        store,
        agent,
        session,
        format,
    };
    let (registered, mut resumed) = Recording::new(store, agent, session);
    // The key of the recording, wrapped into its row before the file
    // exists: no encrypted file without its key (ADR-0035).
    let created = match new_key(&at).await {
        Ok(key) => create_file(store, (session, 1, format), key).await,
        Err(e) => Err(e),
    };
    let created = match created {
        Ok(created) => created,
        Err(e) => {
            drop(registered);
            let event = refuse(&mut channel, WRITE_FAILED, &e);
            protect(pool, recorder, event).await;
            // No file written: the seal says so, without a digest.
            let ending = Ending {
                segment: 1,
                last: true,
                sealed: None,
                output_bytes: 0,
                reason: None,
                code: Some(WRITE_FAILED),
                command: None,
                immutable: false,
                kid: None,
                copied: None,
            };
            if let Err(e) = seal(&at, &ending, now()).await {
                tracing::warn!(event = "transcript.seal_failed", session = %session, code = e.code(), "{e}");
            }
            return;
        }
    };
    let resumption = Resumption {
        streams: &mut resumed,
        wait: if grace.is_zero() {
            Duration::ZERO
        } else {
            grace + RESUME_MARGIN
        },
    };
    let start = Start::fresh(store, session, format);
    let done = record(&at, Some(&mut channel), created, start, resumption).await;
    drop(registered);
    conclude(&at, Some(channel), 1, done, now, refusal_allowed).await;
}

/// Creates the file of a segment under `key`, with where its states are
/// kept, off the async workers.
async fn create_file(
    store: &Transcripts,
    (session, segment, format): (Uuid, u16, Format),
    key: Option<(DataKey, Vec<u8>)>,
) -> Result<Created, String> {
    let path = store.segment_path(session, segment, format);
    let states = match (&key, store.recording_kid()) {
        (Some((_, wrapped)), Some(kid)) if format == Format::Asciicast => Some((
            store.state_path(session, segment),
            store
                .state_key(session, segment, (wrapped, kid))
                .map_err(|e| e.to_string())?,
        )),
        _ => None,
    };
    let worm = store.worm;
    tokio::task::spawn_blocking(move || {
        let fail = |path: &Path, e: &std::io::Error| format!("{} : {e}", path.display());
        let states = match states {
            Some((at, key)) => Some(StateFile::open(&at, key).map_err(|e| fail(&at, &e))?),
            None => None,
        };
        let file = create(&path, worm).map_err(|e| fail(&path, &e))?;
        Ok(Created {
            segment,
            path,
            file,
            key,
            states,
        })
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()))
}

/// The end of a recording: answers the agent, then seals the last file.
async fn conclude(
    at: &Context<'_>,
    channel: Option<Channel>,
    segment: u16,
    recorded: Recorded,
    now: impl Fn() -> u64,
    refusal_allowed: impl Fn() -> bool,
) {
    let (agent, session) = (at.agent, at.session);
    let Recorded {
        read,
        sealed: written,
        acked,
        copied,
    } = recorded;
    let path = at.store.segment_path(session, segment, at.format);
    let code = read.failure.as_ref().map(RecorderError::code);
    if let Some(failure) = &read.failure {
        if matches!(failure, RecorderError::Incomplete(_)) {
            tracing::warn!(event = "transcript.incomplete", agent = %agent, session = %session, code = failure.code(), "{failure}");
        } else if let Some(mut channel) = channel {
            // The agent cuts the session.
            let event = refuse(
                &mut channel,
                (agent, session),
                (failure.code(), &failure.to_string()),
                refusal_allowed,
            );
            protect(at.pool, at.recorder, event).await;
        }
    } else if let Some(mut channel) = channel {
        // Written and synced: the agent may let the transcript go.
        let _ = send_offset(&mut channel, acked).await;
        let _ = channel.send.finish();
    }
    let sealed_kid = at.store.recording_kid().map(str::to_owned);
    let Some((sealed, code)) = finish(written, &path, at.store.worm, session, code).await else {
        // Left unsealed, sealed at the next start of the core (or the
        // start is refused): never a made-up digest.
        tracing::error!(
            event = "transcript.seal_failed",
            agent = %agent,
            session = %session,
            code = WRITE_FAILED,
            "fichier du transcript impossible à mesurer après une erreur d'écriture, laissé non scellé"
        );
        return;
    };
    let ending = Ending {
        segment,
        last: true,
        immutable: sealed.is_some() && is_immutable(&path),
        sealed,
        output_bytes: read.output_bytes,
        reason: read.reason,
        code,
        command: read.command,
        kid: sealed_kid,
        copied,
    };
    if let Err(e) = seal_last(at, &ending, now()).await {
        tracing::warn!(event = "transcript.seal_failed", session = %session, code = e.code(), "{e}");
    }
}

/// [`seal`], then forgets the states and says it.
async fn seal_last(at: &Context<'_>, ending: &Ending, now: u64) -> Result<(), CoreError> {
    seal(at, ending, now).await?;
    if let Err(e) = at.store.remove_states(at.session, ending.segment) {
        // Swept at the next start.
        tracing::warn!(event = "transcript.state_left", session = %at.session, "{e}");
    }
    tracing::info!(
        event = "transcript.sealed",
        agent = %at.agent,
        session = %at.session,
        segment = ending.segment,
        size = ending.sealed.as_ref().map_or(0, |s| s.size),
        complete = ending.code.is_none(),
        code = ending.code.unwrap_or_default(),
        "transcript scellé"
    );
    if ending.copied.is_none()
        && let Some(copies) = at.store.copies()
    {
        copies.left_behind();
    }
    Ok(())
}

/// The seal and the code of a transcript, from what the file writer
/// returned. If the file could not be finished, the file as it is on disk
/// is measured and sealed, incomplete; `None` if it cannot be measured:
/// the transcript is then left unsealed.
async fn finish(
    written: Result<Sealed, RecorderError>,
    path: &Path,
    worm: bool,
    session: Uuid,
    code: Option<&'static str>,
) -> Option<(Option<Sealed>, Option<&'static str>)> {
    match written {
        Ok(sealed) => Some((Some(sealed), code)),
        Err(e) => {
            tracing::warn!(event = "transcript.write_failed", session = %session, code = e.code(), "{e}");
            let path = path.to_path_buf();
            let on_disk = tokio::task::spawn_blocking(move || {
                let on_disk = measure(&path)?;
                if on_disk.is_some() {
                    seal_rights(&path, worm)?;
                }
                Ok::<_, std::io::Error>(on_disk)
            })
            .await
            .ok()?
            .ok()?;
            Some((
                on_disk.map(|(size, sha256)| measured(size, sha256)),
                Some(code.unwrap_or(WRITE_FAILED)),
            ))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ostena-core-transcripts-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn secret(byte: u8) -> SecretBytes {
        let mut bytes = vec![byte; 32];
        bytes[0] = 0;
        SecretBytes::from(bytes)
    }

    fn master(byte: u8) -> MasterKey {
        MasterKey::new(&secret(byte)).unwrap()
    }

    pub(super) fn recording_key(byte: u8) -> RecordingKey {
        RecordingKey::new(&secret(byte)).unwrap()
    }

    /// ADR-0035: an encrypted file is decrypted as it is read, checked
    /// against its seal (over the encrypted bytes), served in clear; a
    /// truncated file is served only if it was sealed incomplete.
    #[test]
    fn encrypted_files_are_served_decrypted() {
        let dir = dir("served-encrypted");
        let t = Transcripts::open(
            &dir,
            HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
            WormSetting::Disabled,
        )
        .unwrap()
        .with_recording_keys(RecordingKeys::new(recording_key(1), vec![recording_key(2)]));
        let session = Uuid::from_bytes([4; 16]);
        let plain: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        // Wrapped by the former key: still read after a rotation.
        let former = master(2);
        let (key, wrapped) = former
            .new_data_key(session.to_bytes(), Contents::Matroska)
            .unwrap();
        let mut writer =
            EncryptWriter::new(Vec::new(), key, session.to_bytes(), Contents::Matroska).unwrap();
        writer.write_all(&plain).unwrap();
        let (file, written) = writer.finish().unwrap();
        std::fs::write(t.path(session, Format::Mkv), &file).unwrap();
        let seal = (written.sha256, written.size);
        let key = Some((wrapped.as_slice(), former.kid()));
        // As the portal: the seal, then the file in one window here.
        let read = |seal: ([u8; 32], u64), key, complete| {
            if !t.matches_seal((session, 1), Format::Mkv, seal)? {
                return Ok(None);
            }
            let sealed = (seal.1, complete);
            match t.read_window(
                (session, 1),
                Format::Mkv,
                sealed,
                key,
                Cursor::START,
                1 << 20,
            )? {
                WindowRead::Bytes { plain, next: None } => Ok(Some(plain)),
                WindowRead::Altered => Ok(None),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(read(seal, key, true).unwrap(), Some(plain.clone()));
        // Another seal, another wrapped key, an unknown master key.
        assert_eq!(read(([1; 32], seal.1), key, true).unwrap(), None);
        let mut other = wrapped.clone();
        other[20] ^= 1;
        assert!(matches!(
            read(seal, Some((&other, former.kid())), true),
            Err(Unreadable::Key)
        ));
        assert!(matches!(
            read(seal, Some((&wrapped, "0000000000000000")), true),
            Err(Unreadable::UnknownKey)
        ));
        // A truncated file (core stopped): refused if sealed complete,
        // served up to its last authentic chunk if sealed incomplete.
        let cut = &file[..file.len() - 30];
        std::fs::remove_file(t.path(session, Format::Mkv)).unwrap();
        std::fs::write(t.path(session, Format::Mkv), cut).unwrap();
        let seal = (ostena_crypto::sha256::digest(cut), cut.len() as u64);
        assert_eq!(read(seal, key, true).unwrap(), None);
        let bytes = read(seal, key, false).unwrap().unwrap();
        assert!(!bytes.is_empty() && plain.starts_with(&bytes));
        // An altered chunk is never served.
        let mut altered = file.clone();
        altered[100] ^= 1;
        std::fs::remove_file(t.path(session, Format::Mkv)).unwrap();
        std::fs::write(t.path(session, Format::Mkv), &altered).unwrap();
        let seal = (
            ostena_crypto::sha256::digest(&altered),
            altered.len() as u64,
        );
        assert_eq!(read(seal, key, false).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Reads every window of `session` from the start: the plaintext and
    /// the last outcome.
    fn windows(
        t: &Transcripts,
        session: Uuid,
        size: u64,
        key: Option<(&[u8], &str)>,
        complete: bool,
        want: usize,
    ) -> Result<Vec<u8>, WindowRead> {
        let mut cursor = Cursor::START;
        let mut out = Vec::new();
        loop {
            match t
                .read_window(
                    (session, 1),
                    Format::Mkv,
                    (size, complete),
                    key,
                    cursor,
                    want,
                )
                .unwrap()
            {
                WindowRead::Bytes { plain, next } => {
                    assert!(plain.len() >= want.min(1) || next.is_none());
                    out.extend_from_slice(&plain);
                    match next {
                        Some(n) => {
                            assert!(n.offset > cursor.offset);
                            cursor = n;
                        }
                        None => return Ok(out),
                    }
                }
                other => return Err(other),
            }
        }
    }

    /// Plan M3, PR 14b: a sealed file read by windows, plaintext or
    /// encrypted, gives the plaintext back; the seal is checked at the
    /// opening; a file of another size, an altered chunk, a cut file
    /// sealed complete or a forged position are refused.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one scenario: in clear, then encrypted"
    )]
    fn sealed_files_are_read_by_windows() {
        let dir = dir("windows");
        let t = Transcripts::open(
            &dir,
            HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
            WormSetting::Disabled,
        )
        .unwrap()
        .with_recording_keys(RecordingKeys::new(recording_key(1), vec![]));
        let session = Uuid::from_bytes([5; 16]);
        let plain: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
        let path = t.path(session, Format::Mkv);

        // In clear (written before encryption, or in development).
        std::fs::write(&path, &plain).unwrap();
        let size = plain.len() as u64;
        let seal = (ostena_crypto::sha256::digest(&plain), size);
        assert!(t.matches_seal((session, 1), Format::Mkv, seal).unwrap());
        assert!(
            !t.matches_seal((session, 1), Format::Mkv, ([0; 32], size))
                .unwrap()
        );
        assert!(
            !t.matches_seal((session, 1), Format::Mkv, (seal.0, size - 1))
                .unwrap()
        );
        for want in [1, 1000, 65_536, 1 << 20] {
            assert_eq!(
                windows(&t, session, size, None, true, want),
                Ok(plain.clone())
            );
        }
        assert_eq!(
            windows(&t, session, size + 1, None, true, 10),
            Err(WindowRead::Altered)
        );
        let forged = |cursor| {
            t.read_window((session, 1), Format::Mkv, (size, true), None, cursor, 10)
                .unwrap()
        };
        assert_eq!(
            forged(Cursor {
                offset: size + 1,
                index: 0
            }),
            WindowRead::BadCursor
        );
        assert_eq!(
            forged(Cursor {
                offset: 10,
                index: 1
            }),
            WindowRead::BadCursor
        );
        assert_eq!(
            forged(Cursor {
                offset: 0,
                index: 3
            }),
            WindowRead::BadCursor
        );
        std::fs::remove_file(&path).unwrap();

        // Encrypted, flushed in short chunks here and there.
        let master = master(1);
        let (key, wrapped) = master
            .new_data_key(session.to_bytes(), Contents::Matroska)
            .unwrap();
        let mut writer =
            EncryptWriter::new(Vec::new(), key, session.to_bytes(), Contents::Matroska).unwrap();
        for piece in plain.chunks(77_777) {
            writer.write_all(piece).unwrap();
            writer.flush().unwrap();
        }
        let (file, written) = writer.finish().unwrap();
        std::fs::write(&path, &file).unwrap();
        let key = Some((wrapped.as_slice(), master.kid()));
        assert!(
            t.matches_seal((session, 1), Format::Mkv, (written.sha256, written.size))
                .unwrap()
        );
        for want in [1, 1000, 65_536, 1 << 20] {
            assert_eq!(
                windows(&t, session, written.size, key, true, want),
                Ok(plain.clone())
            );
        }
        // A position off a chunk boundary does not authenticate.
        assert_eq!(
            t.read_window(
                (session, 1),
                Format::Mkv,
                (written.size, true),
                key,
                Cursor {
                    offset: 100,
                    index: 1
                },
                10
            )
            .unwrap(),
            WindowRead::Altered
        );
        // Cut: refused if sealed complete, up to the last authentic chunk
        // if sealed incomplete.
        let cut = &file[..file.len() - 30];
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, cut).unwrap();
        let size = cut.len() as u64;
        assert_eq!(
            windows(&t, session, size, key, true, 50_000),
            Err(WindowRead::Altered)
        );
        let served = windows(&t, session, size, key, false, 50_000).unwrap();
        assert!(!served.is_empty() && plain.starts_with(&served));
        // An altered chunk is never served.
        let mut altered = file.clone();
        altered[200_000] ^= 1;
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, &altered).unwrap();
        let size = altered.len() as u64;
        assert_eq!(
            windows(&t, session, size, key, false, 50_000),
            Err(WindowRead::Altered)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn frames() -> Vec<Frame> {
        vec![
            Frame {
                at_us: 0,
                event: ostena_recorder::Event::Start {
                    cols: 0,
                    rows: 0,
                    started_ms: 1_700_000_000_000,
                    term: String::new(),
                    command: Some(b"id".to_vec()),
                },
            },
            Frame {
                at_us: 10,
                event: ostena_recorder::Event::Output(b"uid=0(root)\n".to_vec()),
            },
            Frame {
                at_us: 20,
                event: ostena_recorder::Event::End {
                    reason: EndReason::Closed,
                    output_bytes: 12,
                },
            },
        ]
    }

    fn created(file: File, key: Option<DataKey>, path: PathBuf) -> Created {
        Created {
            segment: 1,
            path,
            file,
            key: key.map(|key| (key, Vec::new())),
            states: None,
        }
    }

    /// Writes `frames()` through the file writer to a new file of `dir`.
    fn write_frames(dir: &Path, session: Uuid, key: Option<DataKey>) -> (PathBuf, Sealed) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let path = dir.join(format!("{session}.cast"));
        let file = create(&path, false).unwrap();
        assert!(create(&path, false).is_err(), "never over another file");
        let (acked, written_mark) = watch::channel(Progress::default());
        let sealed = rt.block_on(async {
            let (tx, rx) = mpsc::channel(1);
            let written = {
                let path = path.clone();
                tokio::spawn(write_file(
                    created(file, key, path),
                    Before::default(),
                    (false, Format::Asciicast),
                    session,
                    rx,
                    acked,
                ))
            };
            for (i, frame) in frames().into_iter().enumerate() {
                tx.send(Item::Frame(frame)).await.unwrap();
                tx.send(Item::Mark(i as u64 + 1)).await.unwrap();
            }
            drop(tx);
            written.await.unwrap().unwrap()
        });
        // Every mark is acknowledged once written, the last after the sync.
        assert_eq!(written_mark.borrow().mark, frames().len() as u64);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(sealed.size, bytes.len() as u64);
        assert_eq!(sealed.sha256, ostena_crypto::sha256::digest(&bytes));
        assert_eq!(measure(&path).unwrap(), Some((sealed.size, sealed.sha256)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o400);
        }
        (path, sealed)
    }

    /// NF-05: many sessions are recorded with few threads, a silent one
    /// holding none; the disk stays available to the rest of the core.
    #[test]
    fn silent_sessions_hold_no_thread() {
        const SESSIONS: u8 = 40;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(2)
            .enable_time()
            .build()
            .unwrap();
        let dir = dir("silent");
        rt.block_on(async {
            let mut sessions = Vec::new();
            for n in 1..=SESSIONS {
                let session = Uuid::from_bytes([n; 16]);
                let path = dir.join(format!("{session}.cast"));
                let file = create(&path, false).unwrap();
                let (told, acked) = watch::channel(Progress::default());
                let (items, queued) = mpsc::channel(WRITE_QUEUE);
                let kind = (false, Format::Asciicast);
                let file = created(file, None, path);
                let writing = tokio::spawn(write_file(
                    file,
                    Before::default(),
                    kind,
                    session,
                    queued,
                    told,
                ));
                sessions.push((items, acked, writing));
            }
            // All open, each is written as it speaks.
            for (i, frame) in frames().into_iter().enumerate() {
                let mark = i as u64 + 1;
                for (items, acked, _) in &mut sessions {
                    items.send(Item::Frame(frame.clone())).await.unwrap();
                    items.send(Item::Mark(mark)).await.unwrap();
                    let written = acked.wait_for(|p| p.mark == mark);
                    tokio::time::timeout(Duration::from_secs(10), written)
                        .await
                        .expect("a session waits for a thread")
                        .unwrap();
                }
            }
            for (items, _, writing) in sessions {
                drop(items);
                writing.await.unwrap().unwrap();
            }
        });
        for entry in std::fs::read_dir(&dir).unwrap() {
            std::fs::remove_file(entry.unwrap().path()).unwrap();
        }
        std::fs::remove_dir(&dir).unwrap();
    }

    /// ADR-0045, section 5: a file still written is read up to its last
    /// byte, in clear as encrypted, whatever the place it is cut at.
    #[test]
    fn a_growing_file_is_read_as_it_comes() {
        let dir = dir("growing");
        let store = Transcripts::open(
            &dir,
            HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
            WormSetting::Disabled,
        )
        .unwrap()
        .with_recording_keys(RecordingKeys::new(recording_key(1), vec![]));
        let master = master(1);
        let plain: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
        for encrypted in [false, true] {
            let session = Uuid::from_bytes([if encrypted { 7 } else { 6 }; 16]);
            let (file, key) = if encrypted {
                let (key, wrapped) = master
                    .new_data_key(session.to_bytes(), Contents::Matroska)
                    .unwrap();
                let mut writer =
                    EncryptWriter::new(Vec::new(), key, session.to_bytes(), Contents::Matroska)
                        .unwrap();
                writer.write_all(&plain).unwrap();
                (writer.finish().unwrap().0, Some(wrapped))
            } else {
                (plain.clone(), None)
            };
            let key = key.as_deref().map(|w| (w, master.kid()));
            let read = |cursor| {
                let window = store
                    .read_growing((session, 1), Format::Mkv, key, cursor, 100_000)
                    .unwrap();
                match window {
                    WindowRead::Bytes { plain, next } => (plain, next.unwrap()),
                    _ => panic!("not readable at {cursor:?}"),
                }
            };
            // Its row comes before the file: nothing yet.
            assert_eq!(read(Cursor::START), (Vec::new(), Cursor::START));
            let (mut got, mut cursor) = (Vec::new(), Cursor::START);
            for cut in [0, 1, 50, 70_000, 70_001, 200_000, file.len()] {
                std::fs::write(store.path(session, Format::Mkv), &file[..cut]).unwrap();
                loop {
                    let (bytes, next) = read(cursor);
                    let still = bytes.is_empty();
                    got.extend(bytes);
                    cursor = next;
                    if still {
                        break;
                    }
                }
                assert!(plain.starts_with(&got));
            }
            assert_eq!(got, plain, "encrypted: {encrypted}");
            // A position past the end was never given.
            let past = Cursor {
                offset: file.len() as u64 + 1,
                index: 0,
            };
            assert!(matches!(
                store
                    .read_growing((session, 1), Format::Mkv, key, past, 100)
                    .unwrap(),
                WindowRead::BadCursor
            ));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The file writer runs off the async workers, fed by a bounded queue:
    /// what it seals is what is on disk, read-only.
    #[test]
    fn the_file_writer_seals_what_it_wrote() {
        let dir = dir("writer");
        write_frames(&dir, Uuid::random().unwrap(), None);
        assert_eq!(measure(&dir.join("absent.cast")).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ADR-0035: with a key, the file is the encrypted asciicast; the seal
    /// is over the encrypted bytes, the counts are those of the plaintext.
    #[test]
    fn the_file_writer_encrypts_and_seals_the_ciphertext() {
        let dir = dir("writer-encrypted");
        let (plain_path, plain) = write_frames(&dir, Uuid::random().unwrap(), None);
        let session = Uuid::random().unwrap();
        let master = master(5);
        let (key, wrapped) = master
            .new_data_key(session.to_bytes(), Contents::Asciicast)
            .unwrap();
        let (path, sealed) = write_frames(&dir, session, Some(key));
        assert_ne!(sealed.sha256, plain.sha256);
        assert_eq!(sealed.events, plain.events);
        let file = std::fs::read(&path).unwrap();
        assert_eq!(
            ostena_crypto::recording::identify(&file),
            Some((session.to_bytes(), Contents::Asciicast))
        );
        let key = master
            .open_data_key(&wrapped, session.to_bytes(), Contents::Asciicast)
            .unwrap();
        let mut decrypted = Vec::new();
        ostena_crypto::recording::DecryptReader::new(
            &file[..],
            key,
            session.to_bytes(),
            Contents::Asciicast,
        )
        .read_to_end(&mut decrypted)
        .unwrap();
        // The same asciicast, but for the title, which names the session.
        let expected = String::from_utf8(std::fs::read(&plain_path).unwrap()).unwrap();
        let name = |p: &Path| p.file_stem().unwrap().to_string_lossy().into_owned();
        assert_eq!(
            String::from_utf8(decrypted).unwrap(),
            expected.replace(&name(&plain_path), &name(&path))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// After a write error, what is sealed is the file as it is on disk;
    /// an absent file is sealed without a digest; a file that cannot be
    /// measured is not sealed at all.
    #[test]
    fn a_write_error_seals_the_file_on_disk_or_nothing() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let dir = dir("measure");
        let session = Uuid::random().unwrap();
        let failed = || Err(RecorderError::Io("disque plein".into()));
        rt.block_on(async {
            let path = dir.join("partial.cast");
            std::fs::write(&path, b"{\"version\":2,").unwrap();
            let (sealed, code) = finish(failed(), &path, false, session, None).await.unwrap();
            let sealed = sealed.unwrap();
            assert_eq!(sealed.size, 13);
            assert_eq!(
                sealed.sha256,
                ostena_crypto::sha256::digest(b"{\"version\":2,")
            );
            assert_eq!(code, Some(WRITE_FAILED));

            let absent = dir.join("absent.cast");
            let (sealed, code) = finish(failed(), &absent, false, session, Some("REC-E001"))
                .await
                .unwrap();
            assert!(sealed.is_none());
            assert_eq!(code, Some("REC-E001"));

            // A directory cannot be read as a file: nothing is sealed.
            #[cfg(unix)]
            assert!(finish(failed(), &dir, false, session, None).await.is_none());
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Clears the attributes under `dir` and removes it.
    fn remove(dir: &Path) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if let Ok(file) = File::open(entry.path()) {
                let _ = worm::protect(&file, Protection::None);
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Under `core.audit.worm`, a transcript is append only while written,
    /// immutable once sealed; a file left append only by a stop is sealed
    /// immutable at recovery, or unprotected if the setting changed. Only
    /// where the host allows the attributes (not on CI runners).
    #[test]
    fn write_once_transcripts_are_append_only_then_immutable() {
        let dir = dir("worm");
        if worm::probe(&dir).is_err() {
            remove(&dir);
            return;
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let session = Uuid::random().unwrap();
        let path = dir.join(format!("{session}.cast"));
        let file = create(&path, true).unwrap();
        assert_eq!(worm::protection(&file).unwrap(), Protection::AppendOnly);
        assert!(std::fs::remove_file(&path).is_err());
        let (acked, _mark) = watch::channel(Progress::default());
        let sealed = rt.block_on(async {
            let (tx, rx) = mpsc::channel(1);
            let written = {
                let path = path.clone();
                tokio::spawn(write_file(
                    created(file, None, path),
                    Before::default(),
                    (true, Format::Asciicast),
                    session,
                    rx,
                    acked,
                ))
            };
            for frame in frames() {
                tx.send(Item::Frame(frame)).await.unwrap();
            }
            drop(tx);
            written.await.unwrap().unwrap()
        });
        assert!(is_immutable(&path));
        assert_eq!(measure(&path).unwrap(), Some((sealed.size, sealed.sha256)));
        // Sealing again leaves it as it is.
        seal_rights(&path, true).unwrap();
        assert!(is_immutable(&path));

        // Left append only by a stop: immutable at recovery.
        let left = dir.join("left.cast");
        drop(create(&left, true).unwrap());
        seal_rights(&left, true).unwrap();
        assert!(is_immutable(&left));
        // Or unprotected, read-only, when the setting is now disabled.
        let changed = dir.join("changed.cast");
        drop(create(&changed, true).unwrap());
        seal_rights(&changed, false).unwrap();
        assert!(!is_immutable(&changed));
        assert_eq!(
            worm::protection(&File::open(&changed).unwrap()).unwrap(),
            Protection::None
        );
        assert!(
            std::fs::metadata(&changed)
                .unwrap()
                .permissions()
                .readonly()
        );
        remove(&dir);
    }
}
