//! Follows an SFTP stream (version 3, as OpenSSH speaks it), both ways.
//!
//! The requests of the user name the files and carry what is written; the
//! answers of the target carry what is read, and say what succeeded. Each
//! request is remembered until its answer: a write counts only once the
//! target confirmed it. The framing is that of the server (length, type):
//! at most the beginning of a message ([`PREFIX`]) is kept, the data of the
//! files is hashed as it passes.
//!
//! **Complete or partial.** What is written is complete when the file
//! started empty (created or truncated at its opening) or had its size set
//! at the end (`scp`), was written from its start to its end without a
//! hole, and every write and the closing were confirmed. What is read is
//! complete when it was read from its start up to where the target said
//! the file ended. Anything else is partial ([`Partial`]).
//!
//! **Bounds**: [`MAX_PENDING`] requests without an answer, [`MAX_OPENING`]
//! of them opening a file, [`MAX_FILES`] files followed at once. A message
//! longer than the server accepts (256 KiB), a field cut short or an
//! identifier used twice at once ends the observation with an error.

use std::collections::HashMap;

use ostena_recorder::NoteKind;
use ostena_recorder::event::MAX_PATH;

use super::digest::Content;
use super::{Direction, FileReport, Observed, Partial, Seen, TransferError, path};

/// Longest SFTP message, as OpenSSH's `sftp-server` accepts it (its
/// `SFTP_MAX_MSG_LENGTH`).
pub const MAX_MESSAGE: u32 = 256 * 1024;
/// Bytes of a request kept to read its names: the request identifier, two
/// paths of [`MAX_PATH`] with their lengths, an extension name.
pub const PREFIX: usize = 4 + 2 * (4 + MAX_PATH) + 4 + 64;
/// Requests without an answer at once.
pub const MAX_PENDING: usize = 4096;
/// Files being opened at once.
pub const MAX_OPENING: usize = 256;
/// Files followed at once; one more is reported partial at its opening.
pub const MAX_FILES: usize = 256;
/// Longest file handle (the protocol says 256 bytes).
const MAX_HANDLE: usize = 256;

pub(super) const INIT: u8 = 1;
pub(super) const VERSION: u8 = 2;
pub(super) const OPEN: u8 = 3;
pub(super) const CLOSE: u8 = 4;
pub(super) const READ: u8 = 5;
pub(super) const WRITE: u8 = 6;
pub(super) const SETSTAT: u8 = 9;
pub(super) const FSETSTAT: u8 = 10;
pub(super) const REMOVE: u8 = 13;
pub(super) const MKDIR: u8 = 14;
pub(super) const RMDIR: u8 = 15;
pub(super) const RENAME: u8 = 18;
pub(super) const SYMLINK: u8 = 20;
pub(super) const STATUS: u8 = 101;
pub(super) const HANDLE: u8 = 102;
pub(super) const DATA: u8 = 103;
pub(super) const EXTENDED: u8 = 200;

const STATUS_OK: u32 = 0;
const STATUS_EOF: u32 = 1;

/// `SSH_FXF_WRITE`.
const FLAG_WRITE: u32 = 0x02;
/// `SSH_FXF_READ`.
const FLAG_READ: u32 = 0x01;
/// `SSH_FXF_APPEND`.
pub(super) const FLAG_APPEND: u32 = 0x04;
/// `SSH_FXF_CREAT`.
const FLAG_CREATE: u32 = 0x08;
/// `SSH_FXF_TRUNC`.
const FLAG_TRUNCATE: u32 = 0x10;
/// `SSH_FXF_EXCL`.
const FLAG_EXCLUSIVE: u32 = 0x20;
/// Open flags that change the file.
const WRITE_FLAGS: u32 = FLAG_WRITE | FLAG_APPEND | FLAG_CREATE | FLAG_TRUNCATE;
/// `SSH_FILEXFER_ATTR_SIZE`.
pub(super) const ATTR_SIZE: u32 = 0x01;

fn unreadable<T>(what: &'static str) -> Result<T, TransferError> {
    Err(TransferError(what))
}

/// A string of SFTP (u32 length, bytes): what is present of it, cut at
/// [`MAX_PATH`], and the rest of `data`.
pub(super) fn string(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = usize::try_from(u32::from_be_bytes(data.get(..4)?.try_into().ok()?)).ok()?;
    let body = &data[4..];
    let present = &body[..len.min(body.len())];
    let rest = body.get(len..).unwrap_or_default();
    Some((&present[..present.len().min(MAX_PATH)], rest))
}

/// A reader of fields that must all be there.
pub(super) struct Fields<'a>(pub(super) &'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TransferError> {
        let Some((head, rest)) = self.0.split_at_checked(n) else {
            return unreadable("champ tronqué");
        };
        self.0 = rest;
        Ok(head)
    }

    pub(super) fn u32(&mut self) -> Result<u32, TransferError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(super) fn u64(&mut self) -> Result<u64, TransferError> {
        Ok(u64::from(self.u32()?) << 32 | u64::from(self.u32()?))
    }

    pub(super) fn handle(&mut self) -> Result<&'a [u8], TransferError> {
        let len = usize::try_from(self.u32()?).unwrap_or(usize::MAX);
        if len > MAX_HANDLE {
            return unreadable("identifiant de fichier trop long");
        }
        self.take(len)
    }
}

/// The new size in `attributes` (flags, then the size first), if any.
fn new_size(attributes: &[u8]) -> Option<u64> {
    let mut f = Fields(attributes);
    (f.u32().ok()? & ATTR_SIZE != 0)
        .then(|| f.u64().ok())
        .flatten()
}

fn two(a: &[u8], b: &[u8]) -> Vec<u8> {
    [path(a), vec![0], path(b)].concat()
}

/// The operation of a request of `kind` whose body (after the type) begins
/// with `body`, if it is one that is noted.
fn operation(kind: u8, body: &[u8]) -> Option<Observed> {
    // The request identifier.
    let body = body.get(4..)?;
    let (first, rest) = string(body)?;
    let observed = |kind, text| Some(Observed { kind, text });
    match kind {
        OPEN => {
            let note = if open_flags(rest) & WRITE_FLAGS != 0 {
                NoteKind::Write
            } else {
                NoteKind::Read
            };
            observed(note, path(first))
        }
        SETSTAT => observed(NoteKind::Setstat, path(first)),
        REMOVE => observed(NoteKind::Remove, path(first)),
        MKDIR => observed(NoteKind::Mkdir, path(first)),
        RMDIR => observed(NoteKind::Rmdir, path(first)),
        RENAME | SYMLINK => {
            let second = string(rest).map_or(&b""[..], |(s, _)| s);
            let note = if kind == RENAME {
                NoteKind::Rename
            } else {
                NoteKind::Link
            };
            observed(note, two(first, second))
        }
        EXTENDED => {
            let (a, rest) = string(rest)?;
            match first {
                b"posix-rename@openssh.com" | b"hardlink@openssh.com" => {
                    let b = string(rest).map_or(&b""[..], |(s, _)| s);
                    let note = if first == b"hardlink@openssh.com" {
                        NoteKind::Link
                    } else {
                        NoteKind::Rename
                    };
                    observed(note, two(a, b))
                }
                b"lsetstat@openssh.com" => observed(NoteKind::Setstat, path(a)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The flags of an open request, after its path.
fn open_flags(rest: &[u8]) -> u32 {
    rest.get(..4)
        .and_then(|f| f.try_into().ok())
        .map_or(0, u32::from_be_bytes)
}

/// Bytes kept of the body of a request of `kind`.
pub(super) fn wanted_of_user(kind: u8) -> usize {
    match kind {
        INIT => 0,
        OPEN | SETSTAT | REMOVE | MKDIR | RMDIR | RENAME | SYMLINK | EXTENDED => PREFIX,
        CLOSE => 4 + 4 + MAX_HANDLE,
        READ | WRITE | FSETSTAT => 4 + 4 + MAX_HANDLE + 8 + 4,
        _ => 4,
    }
}

/// Bytes kept of the body of an answer of `kind`.
pub(super) fn wanted_of_target(kind: u8) -> usize {
    match kind {
        VERSION => 0,
        STATUS | DATA => 4 + 4,
        HANDLE => 4 + 4 + MAX_HANDLE,
        _ => 4,
    }
}

/// Where the data of a message goes.
#[derive(Debug, Clone, Copy)]
struct Sink {
    file: u64,
    offset: u64,
    /// Bytes of data left; what follows them in the message is not data.
    left: usize,
}

#[derive(Debug)]
enum Stage {
    /// Reading the length and the type of a message.
    Header {
        bytes: [u8; 5],
        have: usize,
    },
    /// Keeping the first `want` bytes of a body of `body` bytes.
    Prefix {
        kind: u8,
        body: usize,
        want: usize,
    },
    /// Passing the `left` last bytes of a message.
    Rest {
        left: usize,
    },
    Failed,
}

/// The messages of one way of the stream.
#[derive(Debug)]
pub(super) struct Messages {
    stage: Stage,
    pub(super) kept: Vec<u8>,
    sink: Option<Sink>,
}

/// What [`Messages::next`] found.
pub(super) enum Part<'a> {
    /// The beginning of a message of `kind` is in [`Messages::kept`];
    /// `more` bytes of it follow.
    Message { kind: u8, more: usize },
    /// The next bytes of the message.
    Rest(&'a [u8]),
}

const START: Stage = Stage::Header {
    bytes: [0; 5],
    have: 0,
};

impl Messages {
    pub(super) fn new() -> Self {
        Self {
            stage: START,
            kept: Vec::new(),
            sink: None,
        }
    }

    /// Whether the beginning of a message was given, and not yet its end.
    pub(super) fn is_passing(&self) -> bool {
        matches!(self.stage, Stage::Rest { .. })
    }

    /// The next part of the stream in `data`; `None` once it is empty.
    pub(super) fn next<'a>(
        &mut self,
        data: &mut &'a [u8],
        wanted: fn(u8) -> usize,
    ) -> Result<Option<Part<'a>>, TransferError> {
        loop {
            match &mut self.stage {
                Stage::Failed => return unreadable("flux déjà refusé"),
                Stage::Header { bytes, have } => {
                    if data.is_empty() {
                        return Ok(None);
                    }
                    let (head, rest) = data.split_at((5 - *have).min(data.len()));
                    bytes[*have..*have + head.len()].copy_from_slice(head);
                    *have += head.len();
                    *data = rest;
                    if *have < 5 {
                        return Ok(None);
                    }
                    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                    let kind = bytes[4];
                    if len == 0 || len > MAX_MESSAGE {
                        return unreadable("longueur de message hors bornes");
                    }
                    let body = usize::try_from(len - 1).unwrap_or(usize::MAX);
                    self.kept.clear();
                    self.stage = Stage::Prefix {
                        kind,
                        body,
                        want: wanted(kind).min(body),
                    };
                }
                Stage::Prefix { kind, body, want } => {
                    let missing = *want - self.kept.len();
                    if missing > 0 {
                        if data.is_empty() {
                            return Ok(None);
                        }
                        let (head, rest) = data.split_at(missing.min(data.len()));
                        self.kept.extend_from_slice(head);
                        *data = rest;
                        if head.len() < missing {
                            return Ok(None);
                        }
                    }
                    let (kind, more) = (*kind, *body - *want);
                    self.stage = if more == 0 {
                        START
                    } else {
                        Stage::Rest { left: more }
                    };
                    return Ok(Some(Part::Message { kind, more }));
                }
                Stage::Rest { left } => {
                    if data.is_empty() {
                        return Ok(None);
                    }
                    let (head, rest) = data.split_at((*left).min(data.len()));
                    *left -= head.len();
                    *data = rest;
                    if *left == 0 {
                        self.stage = START;
                    }
                    return Ok(Some(Part::Rest(head)));
                }
            }
        }
    }
}

/// A request without an answer yet.
#[derive(Debug)]
enum Pending {
    /// Nothing depends on its answer.
    Other,
    Open {
        path: Vec<u8>,
        flags: u32,
    },
    Close {
        file: u64,
    },
    Read {
        file: u64,
        offset: u64,
    },
    Write {
        file: u64,
        length: u64,
    },
    /// The size of an open file set to `size`, when `written` bytes had
    /// been written.
    Resize {
        file: u64,
        size: u64,
        written: u64,
    },
}

/// An open file.
#[derive(Debug)]
struct File {
    path: Vec<u8>,
    written: Option<Content>,
    read: Option<Content>,
    /// The size the file is known to have at least: 0 when it started
    /// empty; `None` when it existed before.
    size: Option<u64>,
    /// Writes without an answer.
    unconfirmed: usize,
    /// The lowest offset where the target said the file ended.
    end: Option<u64>,
}

/// How a file ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Closed,
    Refused,
    Interrupted,
}

/// Follows an SFTP stream (see the module documentation).
#[derive(Debug)]
pub struct SftpFollower {
    user: Messages,
    target: Messages,
    pending: HashMap<u32, Pending>,
    opening: usize,
    handles: HashMap<Vec<u8>, u64>,
    files: HashMap<u64, File>,
    next_file: u64,
    /// Bytes held by the files ([`super::digest::MAX_HELD_SESSION`]).
    held: usize,
}

impl Default for SftpFollower {
    fn default() -> Self {
        Self::new()
    }
}

impl SftpFollower {
    /// A follower at the start of a stream.
    pub fn new() -> Self {
        Self {
            user: Messages::new(),
            target: Messages::new(),
            pending: HashMap::new(),
            opening: 0,
            handles: HashMap::new(),
            files: HashMap::new(),
            next_file: 0,
            held: 0,
        }
    }

    fn fail<T>(&mut self, result: Result<T, TransferError>) -> Result<T, TransferError> {
        if result.is_err() {
            self.user.stage = Stage::Failed;
            self.target.stage = Stage::Failed;
        }
        result
    }

    /// Follows `data`, the next bytes from the user.
    ///
    /// # Errors
    ///
    /// [`TransferError`] for a message that cannot be read; every later
    /// call fails, both ways.
    pub fn from_user(&mut self, data: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        let result = self.user_data(data, out);
        self.fail(result)
    }

    /// Follows `data`, the next bytes from the target.
    ///
    /// # Errors
    ///
    /// As [`SftpFollower::from_user`].
    pub fn from_target(&mut self, data: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        let result = self.target_data(data, out);
        self.fail(result)
    }

    fn user_data(&mut self, mut data: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        while let Some(part) = self.user.next(&mut data, wanted_of_user)? {
            match part {
                Part::Message { kind, more } => {
                    let kept = std::mem::take(&mut self.user.kept);
                    let asked = self.request(kind, &kept, more, out);
                    self.user.kept = kept;
                    self.user.sink = asked?;
                }
                Part::Rest(data) => {
                    if let Some(sink) = &mut self.user.sink {
                        let (offset, file, data) = advance(sink, data);
                        self.write(file, offset, data);
                    }
                }
            }
        }
        Ok(())
    }

    fn target_data(&mut self, mut data: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        while let Some(part) = self.target.next(&mut data, wanted_of_target)? {
            match part {
                Part::Message { kind, more } => {
                    let kept = std::mem::take(&mut self.target.kept);
                    let answered = self.answer(kind, &kept, more, out);
                    self.target.kept = kept;
                    self.target.sink = answered?;
                }
                Part::Rest(data) => {
                    if let Some(sink) = &mut self.target.sink {
                        let (offset, file, data) = advance(sink, data);
                        self.read(file, offset, data);
                    }
                }
            }
        }
        Ok(())
    }

    fn write(&mut self, file: u64, offset: u64, data: &[u8]) {
        if let Some(c) = self.files.get_mut(&file).and_then(|f| f.written.as_mut()) {
            c.data(offset, data, &mut self.held);
        }
    }

    fn read(&mut self, file: u64, offset: u64, data: &[u8]) {
        if let Some(c) = self.files.get_mut(&file).and_then(|f| f.read.as_mut()) {
            c.bytes = c.bytes.saturating_add(data.len() as u64);
            c.data(offset, data, &mut self.held);
        }
    }

    /// A request of the user, its beginning in `body`, `more` bytes of it to
    /// come: where its data goes, if it carries some.
    fn request(
        &mut self,
        kind: u8,
        body: &[u8],
        more: usize,
        out: &mut Vec<Seen>,
    ) -> Result<Option<Sink>, TransferError> {
        if kind == INIT {
            return Ok(None);
        }
        let mut f = Fields(body);
        let id = f.u32()?;
        out.extend(operation(kind, body).map(Seen::Operation));
        let mut sink = None;
        let pending = match kind {
            OPEN => {
                let Some((name, rest)) = string(f.0) else {
                    return unreadable("champ tronqué");
                };
                if self.opening >= MAX_OPENING {
                    return unreadable("trop d'ouvertures en attente");
                }
                self.opening += 1;
                Pending::Open {
                    path: path(name),
                    flags: open_flags(rest),
                }
            }
            CLOSE => match self.handles.remove(f.handle()?) {
                Some(file) => Pending::Close { file },
                None => Pending::Other,
            },
            READ => {
                let file = self.handles.get(f.handle()?).copied();
                let offset = f.u64()?;
                f.u32()?;
                file.map_or(Pending::Other, |file| Pending::Read { file, offset })
            }
            WRITE => {
                let file = self.handles.get(f.handle()?).copied();
                let offset = f.u64()?;
                let length = f.u32()?;
                let left = usize::try_from(length).unwrap_or(usize::MAX);
                if left > f.0.len() + more {
                    return unreadable("données plus longues que leur message");
                }
                match file {
                    Some(file) => {
                        let mut to = Sink { file, offset, left };
                        let (offset, file, data) = advance(&mut to, f.0);
                        if let Some(open) = self.files.get_mut(&file) {
                            open.unconfirmed += 1;
                        }
                        self.write(file, offset, data);
                        sink = Some(to);
                        Pending::Write {
                            file,
                            length: u64::from(length),
                        }
                    }
                    None => Pending::Other,
                }
            }
            FSETSTAT => {
                let file = self.handles.get(f.handle()?).copied();
                match (file, new_size(f.0)) {
                    (Some(file), Some(size)) => Pending::Resize {
                        file,
                        size,
                        written: self.written(file),
                    },
                    _ => Pending::Other,
                }
            }
            SETSTAT => {
                if let Some((name, rest)) = string(f.0)
                    && new_size(rest).is_some()
                {
                    self.touched(&path(name), Partial::Resized);
                }
                Pending::Other
            }
            EXTENDED => {
                self.extension(f)?;
                Pending::Other
            }
            _ => Pending::Other,
        };
        if self.pending.len() >= MAX_PENDING {
            return unreadable("trop de requêtes en attente");
        }
        if self.pending.insert(id, pending).is_some() {
            return unreadable("identifiant de requête déjà en attente");
        }
        Ok(sink)
    }

    /// Bytes written to `file` in order so far.
    fn written(&self, file: u64) -> u64 {
        self.files
            .get(&file)
            .and_then(|f| f.written.as_ref())
            .map_or(0, Content::next)
    }

    /// An extension that changes an open file without its data passing.
    fn extension(&mut self, mut f: Fields<'_>) -> Result<(), TransferError> {
        let Some((name, rest)) = string(f.0) else {
            return unreadable("champ tronqué");
        };
        f.0 = rest;
        match name {
            b"copy-data" => {
                f.handle()?;
                f.u64()?;
                f.u64()?;
                let to = self.handles.get(f.handle()?).copied();
                if let Some(c) = to
                    .and_then(|file| self.files.get_mut(&file))
                    .and_then(|file| file.written.as_mut())
                {
                    c.fault(Partial::TargetCopy, &mut self.held);
                }
            }
            b"lsetstat@openssh.com" => {
                if let Some((name, rest)) = string(f.0)
                    && new_size(rest).is_some()
                {
                    self.touched(&path(name), Partial::Resized);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The file `path` is changed otherwise than through its handle.
    pub(super) fn touched(&mut self, path: &[u8], reason: Partial) {
        for file in self.files.values_mut().filter(|f| f.path == path) {
            if let Some(c) = &mut file.written {
                c.fault(reason, &mut self.held);
            }
        }
    }

    /// An answer of the target, its beginning in `body`, `more` bytes of it
    /// to come: where its data goes, if it carries some.
    fn answer(
        &mut self,
        kind: u8,
        body: &[u8],
        more: usize,
        out: &mut Vec<Seen>,
    ) -> Result<Option<Sink>, TransferError> {
        if kind == VERSION {
            return Ok(None);
        }
        let mut f = Fields(body);
        let Some(pending) = self.pending.remove(&f.u32()?) else {
            // An answer to nothing: the client makes of it what it wants.
            return Ok(None);
        };
        if matches!(pending, Pending::Open { .. }) {
            self.opening = self.opening.saturating_sub(1);
        }
        let status = if kind == STATUS { Some(f.u32()?) } else { None };
        match pending {
            Pending::Other => {}
            Pending::Open { path, flags } => {
                if kind == HANDLE {
                    let handle = f.handle()?.to_vec();
                    self.opened(handle, path, flags, out);
                }
            }
            Pending::Close { file } => {
                let ending = if status == Some(STATUS_OK) {
                    Ending::Closed
                } else {
                    Ending::Refused
                };
                self.close(file, ending, out);
            }
            Pending::Read { file, offset } => {
                if kind == DATA {
                    let left = usize::try_from(f.u32()?).unwrap_or(usize::MAX);
                    if left > f.0.len() + more {
                        return unreadable("données plus longues que leur message");
                    }
                    return Ok(Some(Sink { file, offset, left }));
                }
                if let Some(open) = self.files.get_mut(&file) {
                    if status == Some(STATUS_EOF) {
                        open.end = Some(open.end.map_or(offset, |e| e.min(offset)));
                    } else if let Some(c) = &mut open.read {
                        c.fault(Partial::ReadRefused, &mut self.held);
                    }
                }
            }
            Pending::Write { file, length } => {
                if let Some(open) = self.files.get_mut(&file) {
                    open.unconfirmed = open.unconfirmed.saturating_sub(1);
                    if let Some(c) = &mut open.written {
                        if status == Some(STATUS_OK) {
                            c.bytes = c.bytes.saturating_add(length);
                        } else {
                            c.fault_unsure(Partial::WriteRefused, &mut self.held);
                        }
                    }
                }
            }
            Pending::Resize {
                file,
                size,
                written,
            } => {
                if status == Some(STATUS_OK)
                    && let Some(open) = self.files.get_mut(&file)
                    && let Some(c) = &mut open.written
                {
                    if size < written || !c.contiguous() {
                        c.fault(Partial::Resized, &mut self.held);
                    } else {
                        open.size = Some(size);
                    }
                }
            }
        }
        Ok(None)
    }

    /// A file the target opened under `handle`.
    fn opened(&mut self, handle: Vec<u8>, path: Vec<u8>, flags: u32, out: &mut Vec<Seen>) {
        let writes = flags & (FLAG_WRITE | FLAG_APPEND) != 0;
        if self.files.len() >= MAX_FILES {
            let direction = if writes {
                Direction::Upload
            } else {
                Direction::Download
            };
            out.push(Seen::File(FileReport {
                direction,
                path,
                bytes: 0,
                partial: Some(Partial::TooManyFiles),
                digest: None,
            }));
            return;
        }
        let mut written = writes.then(Content::new);
        if let Some(c) = &mut written {
            if flags & FLAG_APPEND != 0 {
                c.fault(Partial::Append, &mut self.held);
            }
            if self
                .files
                .values()
                .any(|f| f.written.is_some() && f.path == path)
            {
                self.touched(&path, Partial::SeveralOpens);
                c.fault(Partial::SeveralOpens, &mut self.held);
            }
        }
        let empty = flags & FLAG_TRUNCATE != 0
            || flags & (FLAG_CREATE | FLAG_EXCLUSIVE) == FLAG_CREATE | FLAG_EXCLUSIVE;
        let file = self.next_file;
        self.next_file = self.next_file.wrapping_add(1);
        self.files.insert(
            file,
            File {
                path,
                written,
                read: (flags & FLAG_READ != 0).then(Content::new),
                size: empty.then_some(0),
                unconfirmed: 0,
                end: None,
            },
        );
        self.handles.insert(handle, file);
    }

    fn close(&mut self, file: u64, ending: Ending, out: &mut Vec<Seen>) {
        let Some(file) = self.files.remove(&file) else {
            return;
        };
        if let Some(mut c) = file.written {
            let next = c.next();
            // An existing file opened for writing and left as it was.
            let untouched = file.size.is_none() && c.is_untouched() && file.unconfirmed == 0;
            if untouched {
                c.fault(Partial::Interrupted, &mut self.held);
            } else {
                if file.unconfirmed > 0 {
                    c.fault_unsure(Partial::Unconfirmed, &mut self.held);
                }
                let missing = match (ending, file.size) {
                    (Ending::Interrupted, _) => Some(Partial::Interrupted),
                    (Ending::Refused, _) => Some(Partial::Error),
                    (Ending::Closed, None) => Some(Partial::NotTruncated),
                    (Ending::Closed, Some(size)) => (size > next).then_some(Partial::Gap),
                };
                out.push(Seen::File(c.report(
                    Direction::Upload,
                    file.path.clone(),
                    missing,
                    &mut self.held,
                )));
            }
        }
        if let Some(c) = file.read {
            let next = c.next();
            if file.end.is_none() && c.is_untouched() {
                return;
            }
            let missing = match file.end {
                Some(end) if end == next => None,
                Some(end) if end > next => Some(Partial::Gap),
                Some(_) => Some(Partial::Resized),
                None if ending == Ending::Interrupted => Some(Partial::Interrupted),
                None => Some(Partial::EndNotRead),
            };
            out.push(Seen::File(c.report(
                Direction::Download,
                file.path,
                missing,
                &mut self.held,
            )));
        }
    }

    /// The end of the session: the files still open are reported, in the
    /// order of their opening.
    pub fn finish(&mut self, out: &mut Vec<Seen>) {
        self.handles.clear();
        let mut open: Vec<u64> = self.files.keys().copied().collect();
        open.sort_unstable();
        for file in open {
            self.close(file, Ending::Interrupted, out);
        }
    }

    /// Bytes held ahead of their turn, all files together.
    #[cfg(test)]
    pub(super) fn held(&self) -> usize {
        self.held
    }
}

/// Takes from `data` what belongs to `sink`: its offset, its file, its
/// bytes.
fn advance<'a>(sink: &mut Sink, data: &'a [u8]) -> (u64, u64, &'a [u8]) {
    let data = &data[..data.len().min(sink.left)];
    let offset = sink.offset;
    sink.left -= data.len();
    // Past the end of the numbers, the content is already partial.
    sink.offset = sink.offset.saturating_add(data.len() as u64);
    (offset, sink.file, data)
}
