//! File transfers through the agent SSH server (ADR-0010): which requests
//! are transfers, and what their streams show: the files, their size and
//! their SHA-256.
//!
//! **Transfers** are the `sftp` subsystem and three commands: `scp -t` or
//! `scp -f` (the remote end of `scp -O`), `rsync --server` and
//! `sftp-server`. They need the transfer function of the right. A command
//! whose words name one of these tools in another way (`sh -c 'scp -f x'`,
//! `rsync` without `--server`) needs it too, but is recorded as an ordinary
//! command. The function governs these protocols, not what a shell can
//! move through its own output (`cat`, `base64`): that remains in the
//! transcript of the shell.
//!
//! **Following.** Both ways of an SFTP ([`sftp`]) or legacy `scp`
//! ([`scp`]) stream are read as they pass, never changed: each file
//! operation is seen before the request reaches the target, and each file
//! gives a [`FileReport`] once it is closed, with its size and its digest,
//! complete or partial ([`digest`]). A stream that cannot be followed ends
//! with an error: the agent cuts the session rather than let a transfer
//! pass unseen. The protocol of `rsync` is not read: no file of it is
//! named, none has a digest, and the transcript says so
//! ([`NOT_FOLLOWED`]).

use ostena_recorder::NoteKind;
use ostena_recorder::event::MAX_PATH;

pub mod digest;
pub mod scp;
pub mod sftp;

pub use digest::{Direction, FileReport, Partial};
use scp::ScpFollower;
use sftp::SftpFollower;

/// The note of a transfer whose files the agent does not see.
pub const NOT_FOLLOWED: &[u8] = b"unavailable reason=protocol-not-read";

/// A transfer protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// The `sftp` subsystem, or `sftp-server` run as a command.
    Sftp,
    /// `scp -t` or `scp -f`: the legacy protocol (`scp -O`).
    Scp,
    /// `rsync --server`.
    Rsync,
}

impl Protocol {
    /// Its name, as in the notes and the audit records.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sftp => "sftp",
            Self::Scp => "scp",
            Self::Rsync => "rsync",
        }
    }
}

/// What a command is, for the transfer function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// An ordinary command.
    Ordinary,
    /// A transfer: the remote end of a transfer tool, written plainly.
    Transfer(Protocol),
    /// Names a transfer tool otherwise: needs the transfer function, then
    /// runs and is recorded as an ordinary command.
    Mentions(&'static str),
}

/// A character a command word may hold outside quotes without the shell of
/// the target reading anything into it.
fn plain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_./:@%+,=-".contains(&b)
}

/// The words of `command` if it is a plain list of words: separated by
/// spaces, each made of [`plain`] characters or single-quoted parts
/// without a quote inside. `None` for anything the shell would interpret.
fn words(command: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut words = Vec::new();
    let mut word: Option<Vec<u8>> = None;
    let mut quoted = false;
    for &b in command {
        if quoted {
            if b == b'\'' {
                quoted = false;
            } else if b.is_ascii_control() {
                return None;
            } else {
                word.get_or_insert_with(Vec::new).push(b);
            }
        } else if b == b'\'' {
            quoted = true;
            word.get_or_insert_with(Vec::new);
        } else if b == b' ' {
            words.extend(word.take());
        } else if plain(b) {
            word.get_or_insert_with(Vec::new).push(b);
        } else {
            return None;
        }
    }
    if quoted {
        return None;
    }
    words.extend(word);
    Some(words)
}

fn basename(word: &[u8]) -> &[u8] {
    word.rsplit(|b| *b == b'/').next().unwrap_or(word)
}

/// The transfer tool a word names, if any.
fn tool(word: &[u8]) -> Option<&'static str> {
    match basename(word) {
        b"scp" => Some("scp"),
        b"rsync" => Some("rsync"),
        b"sftp" => Some("sftp"),
        b"sftp-server" => Some("sftp-server"),
        _ => None,
    }
}

/// What `command` is (see the module documentation).
pub fn classify(command: &[u8]) -> Command {
    if let Some(words) = words(command)
        && let Some(first) = words.first()
    {
        let options = || {
            words[1..]
                .iter()
                .take_while(|w| w.as_slice() != b"--")
                .filter(|w| w.len() > 1 && w[0] == b'-' && w[1] != b'-')
        };
        match tool(first) {
            Some("scp") if options().any(|w| w.contains(&b't') || w.contains(&b'f')) => {
                return Command::Transfer(Protocol::Scp);
            }
            Some("rsync") if words[1..].iter().any(|w| w.as_slice() == b"--server") => {
                return Command::Transfer(Protocol::Rsync);
            }
            Some("sftp-server") => return Command::Transfer(Protocol::Sftp),
            _ => {}
        }
    }
    // Any word naming a tool, whatever separates it.
    command
        .split(|b| !(b.is_ascii_alphanumeric() || b"_.+-/".contains(b)))
        .find_map(tool)
        .map_or(Command::Ordinary, Command::Mentions)
}

/// A file operation seen in a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    /// What.
    pub kind: NoteKind,
    /// The path, or both paths separated by a NUL, as sent, each cut at
    /// [`MAX_PATH`] bytes; never empty.
    pub text: Vec<u8>,
}

/// What a transfer shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// An operation asked, not yet relayed.
    Operation(Observed),
    /// A file closed.
    File(FileReport),
}

impl Seen {
    /// Its transcript note.
    pub fn note(&self) -> (NoteKind, Vec<u8>) {
        match self {
            Self::Operation(o) => (o.kind, o.text.clone()),
            Self::File(f) => (NoteKind::Digest, f.note()),
        }
    }
}

/// The stream of a transfer cannot be followed: the session must be cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("flux de transfert illisible : {0}")]
pub struct TransferError(pub &'static str);

/// Follows a transfer, both ways.
#[derive(Debug)]
pub enum Follower {
    /// An SFTP stream.
    Sftp(Box<SftpFollower>),
    /// A legacy `scp` stream.
    Scp(Box<ScpFollower>),
}

impl Follower {
    /// The follower of a transfer of `protocol`, started by `command` for
    /// an `exec`; `None` when its protocol is not read.
    pub fn new(protocol: Protocol, command: Option<&[u8]>) -> Option<Self> {
        match protocol {
            Protocol::Sftp => Some(Self::Sftp(Box::default())),
            Protocol::Scp => Some(Self::Scp(Box::new(ScpFollower::new(scp_direction(
                command.unwrap_or_default(),
            ))))),
            Protocol::Rsync => None,
        }
    }

    /// Follows `data`, the next bytes from the user, before they are
    /// relayed, and appends what they show to `out`.
    ///
    /// # Errors
    ///
    /// [`TransferError`]; every later call fails.
    pub fn from_user(&mut self, data: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        match self {
            Self::Sftp(f) => f.from_user(data, out),
            Self::Scp(f) => f.from_user(data, out),
        }
    }

    /// The same for the next bytes from the target.
    ///
    /// # Errors
    ///
    /// [`TransferError`]; every later call fails.
    pub fn from_target(&mut self, data: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        match self {
            Self::Sftp(f) => f.from_target(data, out),
            Self::Scp(f) => f.from_target(data, out),
        }
    }

    /// The end of the session: the files still open are reported.
    pub fn finish(&mut self, out: &mut Vec<Seen>) {
        match self {
            Self::Sftp(f) => f.finish(out),
            Self::Scp(f) => f.finish(out),
        }
    }
}

/// Which way a legacy `scp` command classified as a transfer goes: with
/// `-f` the target sends, with `-t` it receives. With both, OpenSSH sends
/// (it looks at `-f` first).
fn scp_direction(command: &[u8]) -> Direction {
    let sends = words(command).is_some_and(|words| {
        words
            .iter()
            .skip(1)
            .take_while(|w| w.as_slice() != b"--")
            .any(|w| w.len() > 1 && w[0] == b'-' && w[1] != b'-' && w.contains(&b'f'))
    });
    if sends {
        Direction::Download
    } else {
        Direction::Upload
    }
}

/// A path for a note: cut, never empty (a NUL is replaced, so that it
/// cannot pass for a separator).
fn path(p: &[u8]) -> Vec<u8> {
    if p.is_empty() {
        return b"?".to_vec();
    }
    p.iter()
        .take(MAX_PATH)
        .map(|&b| if b == 0 { b'?' } else { b })
        .collect()
}

#[cfg(test)]
mod tests;
