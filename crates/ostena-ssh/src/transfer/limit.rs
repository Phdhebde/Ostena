//! The largest file of the right, enforced on an SFTP stream (ADR-0010).
//!
//! The gate stands before the follower, both ways, and decides each message
//! from its first bytes, before anything of it is relayed. What it refuses
//! never reaches the other side: the user gets an SFTP status in its place,
//! between two messages of the target, and the session goes on.
//!
//! **No state decides.** A write is refused when `offset + length` passes
//! the limit, an answer to a read when its data ends past it. The position
//! in the file is in the message itself: opening the file twice, resuming
//! it, renaming it or reaching it through a link changes nothing. What
//! would give a file more bytes without telling where is refused outright:
//! opening it to append, setting a larger size, `copy-data` and any
//! extension or message the gate does not know. A message whose fields
//! cannot be read is refused too.
//!
//! The table of the open files only names them in the refusals, each once.

use std::collections::HashMap;

use super::sftp::{
    ATTR_SIZE, CLOSE, DATA, EXTENDED, FLAG_APPEND, FSETSTAT, Fields, HANDLE, INIT, MAX_FILES,
    MAX_OPENING, MAX_PENDING, MKDIR, Messages, OPEN, Part, READ, REMOVE, RENAME, RMDIR, SETSTAT,
    STATUS, SYMLINK, WRITE, string, wanted_of_target, wanted_of_user,
};
use super::{Direction, Refused, Seen, TransferError, path, shown};

/// `SSH_FX_FAILURE`.
const FAILURE: u32 = 4;
/// `SSH_FX_OP_UNSUPPORTED`.
const UNSUPPORTED: u32 = 8;
/// Requests of version 3 that move no data and set no size (LSTAT, FSTAT,
/// OPENDIR, READDIR, REMOVE, MKDIR, RMDIR, REALPATH, STAT, RENAME,
/// READLINK, SYMLINK).
const HARMLESS: [u8; 12] = [
    7, 8, 11, 12, REMOVE, MKDIR, RMDIR, 16, 17, RENAME, 19, SYMLINK,
];
/// Extensions of the same kind.
const HARMLESS_EXTENSIONS: [&[u8]; 9] = [
    b"posix-rename@openssh.com",
    b"hardlink@openssh.com",
    b"fsync@openssh.com",
    b"statvfs@openssh.com",
    b"fstatvfs@openssh.com",
    b"limits@openssh.com",
    b"expand-path@openssh.com",
    b"home-directory",
    b"users-groups-by-id@openssh.com",
];

/// What the gate makes of a request.
enum Verdict {
    Pass,
    Refuse {
        code: u32,
        direction: Direction,
        /// The path, when the request names it; else that of `handle`.
        path: Option<Vec<u8>>,
        handle: Option<Vec<u8>>,
        why: &'static str,
    },
}

/// An open file, for the refusals.
#[derive(Debug)]
struct Open {
    path: Vec<u8>,
    told: bool,
}

/// The gate of an SFTP stream (see the module documentation).
#[derive(Debug)]
pub(super) struct SftpGate {
    limit: u64,
    user: Messages,
    target: Messages,
    /// Whether the message being passed goes through, each way.
    user_passes: bool,
    target_passes: bool,
    /// Opens without an answer: their path.
    opening: HashMap<u32, Vec<u8>>,
    /// Reads without an answer: where they start, and their handle.
    reads: HashMap<u32, (u64, Vec<u8>)>,
    open: HashMap<Vec<u8>, Open>,
    /// Answers for the user, not yet placed in the stream of the target.
    replies: Vec<u8>,
    waiting: usize,
}

fn status(id: u32, code: u32, why: &str) -> Vec<u8> {
    let text = why.as_bytes();
    // `why` is one of the constants of this module: a few dozen bytes.
    let length = u32::try_from(text.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(25 + text.len());
    out.extend((1 + 4 + 4 + 4 + length + 4).to_be_bytes());
    out.push(STATUS);
    for word in [id, code, length] {
        out.extend(word.to_be_bytes());
    }
    out.extend(text);
    out.extend(0u32.to_be_bytes());
    out
}

/// The header of a message whose body is `body` bytes long.
fn header(kind: u8, body: usize) -> [u8; 5] {
    // Read from a header: fits.
    let [a, b, c, d] = u32::try_from(body + 1).unwrap_or(0).to_be_bytes();
    [a, b, c, d, kind]
}

impl SftpGate {
    /// A gate at the start of a stream, for files of at most `limit` bytes.
    pub(super) fn new(limit: u64) -> Self {
        Self {
            limit,
            user: Messages::new(),
            target: Messages::new(),
            user_passes: true,
            target_passes: true,
            opening: HashMap::new(),
            reads: HashMap::new(),
            open: HashMap::new(),
            replies: Vec::new(),
            waiting: 0,
        }
    }

    /// Whether `attributes` set a size past the limit, or cannot be read.
    fn too_large(&self, attributes: &[u8]) -> bool {
        let mut f = Fields(attributes);
        match f.u32() {
            Ok(flags) if flags & ATTR_SIZE == 0 => false,
            Ok(_) => f.u64().map_or(true, |size| size > self.limit),
            Err(_) => true,
        }
    }

    fn verdict(&mut self, kind: u8, id: u32, mut f: Fields<'_>) -> Result<Verdict, TransferError> {
        let refuse = |code, path, handle, why| {
            Ok(Verdict::Refuse {
                code,
                direction: Direction::Upload,
                path,
                handle,
                why,
            })
        };
        match kind {
            OPEN => {
                let Some((name, rest)) = string(f.0) else {
                    return Err(TransferError("champ tronqué"));
                };
                let mut rest = Fields(rest);
                let name = path(name);
                let Ok(flags) = rest.u32() else {
                    return refuse(FAILURE, Some(name), None, "ouverture illisible");
                };
                if flags & FLAG_APPEND != 0 {
                    return refuse(FAILURE, Some(name), None, APPEND);
                }
                if self.too_large(rest.0) {
                    return refuse(FAILURE, Some(name), None, SIZE);
                }
                if self.opening.len() >= MAX_OPENING || self.open.len() >= MAX_FILES {
                    return refuse(FAILURE, Some(name), None, "trop de fichiers ouverts");
                }
                self.opening.insert(id, name);
            }
            WRITE => {
                let handle = f.handle()?;
                let end = f.u64()?.checked_add(f.u32()?.into());
                if end.is_none_or(|end| end > self.limit) {
                    return refuse(FAILURE, None, Some(handle.to_vec()), LIMIT);
                }
            }
            READ => {
                let handle = f.handle()?.to_vec();
                let offset = f.u64()?;
                if self.reads.len() >= MAX_PENDING {
                    return Err(TransferError("trop de requêtes en attente"));
                }
                if self.reads.insert(id, (offset, handle)).is_some() {
                    return Err(TransferError("identifiant de requête déjà en attente"));
                }
            }
            CLOSE => {
                self.open.remove(f.handle()?);
            }
            FSETSTAT => {
                let handle = f.handle()?;
                if self.too_large(f.0) {
                    return refuse(FAILURE, None, Some(handle.to_vec()), SIZE);
                }
            }
            SETSTAT => {
                let Some((name, rest)) = string(f.0) else {
                    return Err(TransferError("champ tronqué"));
                };
                if self.too_large(rest) {
                    return refuse(FAILURE, Some(path(name)), None, SIZE);
                }
            }
            EXTENDED => {
                let Some((name, rest)) = string(f.0) else {
                    return Err(TransferError("champ tronqué"));
                };
                if name == b"lsetstat@openssh.com" {
                    let (file, rest) = string(rest).unwrap_or_default();
                    if self.too_large(rest) {
                        return refuse(FAILURE, Some(path(file)), None, SIZE);
                    }
                } else if !HARMLESS_EXTENSIONS.contains(&name) {
                    return refuse(UNSUPPORTED, Some(path(name)), None, EXTENSION);
                }
            }
            _ if HARMLESS.contains(&kind) => {}
            _ => {
                let name = format!("message {kind}").into_bytes();
                return refuse(UNSUPPORTED, Some(name), None, EXTENSION);
            }
        }
        Ok(Verdict::Pass)
    }

    /// Queues the answer to a refused request, and says it once for each
    /// open file.
    fn refused(
        &mut self,
        id: u32,
        (code, direction): (u32, Direction),
        (named, handle): (Option<Vec<u8>>, Option<Vec<u8>>),
        why: &'static str,
        seen: &mut Vec<Seen>,
    ) -> Result<(), TransferError> {
        if self.waiting >= MAX_PENDING {
            return Err(TransferError("trop de requêtes en attente"));
        }
        self.waiting += 1;
        self.replies.extend(status(id, code, why));
        let path = match (named, handle.and_then(|h| self.open.get_mut(&h))) {
            (Some(path), _) => path,
            (None, Some(open)) if open.told => return Ok(()),
            (None, Some(open)) => {
                open.told = true;
                open.path.clone()
            }
            (None, None) => b"?".to_vec(),
        };
        seen.push(Seen::Refused(Refused {
            direction,
            path,
            why,
        }));
        Ok(())
    }

    /// `data` from the user: what may go to the target is added to `pass`.
    pub(super) fn user_data(
        &mut self,
        mut data: &[u8],
        pass: &mut Vec<u8>,
        seen: &mut Vec<Seen>,
    ) -> Result<(), TransferError> {
        while let Some(part) = self.user.next(&mut data, wanted_of_user)? {
            match part {
                Part::Rest(rest) => {
                    if self.user_passes {
                        pass.extend(rest);
                    }
                }
                Part::Message { kind, more } => {
                    let kept = std::mem::take(&mut self.user.kept);
                    self.user_passes = true;
                    if kind != INIT {
                        let mut f = Fields(&kept);
                        let id = f.u32()?;
                        if let Verdict::Refuse {
                            code,
                            direction,
                            path,
                            handle,
                            why,
                        } = self.verdict(kind, id, f)?
                        {
                            self.user_passes = false;
                            self.refused(id, (code, direction), (path, handle), why, seen)?;
                        }
                    }
                    if self.user_passes {
                        pass.extend(header(kind, kept.len() + more));
                        pass.extend(&kept);
                    }
                    self.user.kept = kept;
                }
            }
        }
        Ok(())
    }

    /// `data` from the target: what may go to the user is added to `pass`,
    /// the answers of the gate between its messages.
    pub(super) fn target_data(
        &mut self,
        mut data: &[u8],
        pass: &mut Vec<u8>,
        seen: &mut Vec<Seen>,
    ) -> Result<(), TransferError> {
        while let Some(part) = self.target.next(&mut data, wanted_of_target)? {
            match part {
                Part::Rest(rest) => {
                    if self.target_passes {
                        pass.extend(rest);
                    }
                }
                Part::Message { kind, more } => {
                    let kept = std::mem::take(&mut self.target.kept);
                    // The previous message is over, nothing of this one left.
                    pass.append(&mut self.replies);
                    self.waiting = 0;
                    self.target_passes = self.answer(kind, &kept, more, seen)?;
                    if self.target_passes {
                        pass.extend(header(kind, kept.len() + more));
                        pass.extend(&kept);
                    }
                    self.target.kept = kept;
                }
            }
        }
        pass.extend(self.for_user());
        Ok(())
    }

    /// Whether the answer of `kind` goes to the user.
    fn answer(
        &mut self,
        kind: u8,
        kept: &[u8],
        more: usize,
        seen: &mut Vec<Seen>,
    ) -> Result<bool, TransferError> {
        if kind == super::sftp::VERSION {
            return Ok(true);
        }
        let mut f = Fields(kept);
        let id = f.u32()?;
        let opened = self.opening.remove(&id);
        let read = self.reads.remove(&id);
        if kind == HANDLE
            && let Some(path) = opened
        {
            let handle = f.handle()?.to_vec();
            self.open.insert(handle, Open { path, told: false });
        }
        if kind != DATA {
            return Ok(true);
        }
        let Some((offset, handle)) = read else {
            return Err(TransferError("données sans lecture en attente"));
        };
        f.u32()?;
        // All that follows the length, whatever it announces.
        let data = f.0.len() + more;
        if offset
            .checked_add(data as u64)
            .is_some_and(|e| e <= self.limit)
        {
            return Ok(true);
        }
        self.refused(
            id,
            (FAILURE, Direction::Download),
            (None, Some(handle)),
            LIMIT,
            seen,
        )?;
        Ok(false)
    }

    pub(super) fn waits(&self) -> bool {
        !self.replies.is_empty()
    }

    /// The answers waiting, when the stream of the target is between two
    /// messages.
    pub(super) fn for_user(&mut self) -> Vec<u8> {
        if self.target.is_passing() {
            return Vec::new();
        }
        self.waiting = 0;
        std::mem::take(&mut self.replies)
    }
}

/// Why a write or a read is refused.
pub(super) const LIMIT: &str = "fichier au-delà de la taille maximale du droit";
const SIZE: &str = "taille demandée au-delà de la taille maximale du droit";
const APPEND: &str = "ajout à un fichier refusé : le droit limite la taille des fichiers";
const EXTENSION: &str = "opération refusée : le droit limite la taille des fichiers";

/// What the user reads on the standard error of the session.
pub(super) fn notice(refused: &Refused, limit: u64) -> String {
    format!(
        "Ostena : {} : {} ({} Mio au plus).\r\n",
        shown(&refused.path),
        refused.why,
        limit >> 20
    )
}
