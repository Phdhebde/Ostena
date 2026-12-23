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
//!
//! **Limit.** When the right limits the size of the files, [`Transfer`] also
//! decides what of the stream goes through ([`limit`] for SFTP, [`scp`]),
//! and `rsync`, whose files it cannot see, is refused.

use ostena_recorder::NoteKind;
use ostena_recorder::event::{MAX_NOTE_LABEL, MAX_PATH};

pub mod digest;
mod limit;
pub mod scp;
pub mod sftp;

pub use digest::{Direction, FileReport, Partial};
use limit::SftpGate;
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
    /// A file refused for its size.
    Refused(Refused),
}

/// A file the limit of the right stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// Which way it went.
    pub direction: Direction,
    /// Its path, as sent, cut at [`MAX_PATH`] bytes.
    pub path: Vec<u8>,
    /// Why.
    pub why: &'static str,
}

impl Refused {
    /// The path for a journal event.
    pub fn logged_path(&self) -> String {
        shown(&self.path)
    }

    /// Its transcript note: printable ASCII, the function first.
    pub fn note(&self) -> Vec<u8> {
        format!(
            "max-file-size {} {}",
            self.direction.name(),
            shown(&self.path)
        )
        .bytes()
        .map(|b| {
            if b.is_ascii_graphic() || b == b' ' {
                b
            } else {
                b'?'
            }
        })
        .take(MAX_NOTE_LABEL)
        .collect()
    }
}

impl Seen {
    /// Its transcript note.
    pub fn note(&self) -> (NoteKind, Vec<u8>) {
        match self {
            Self::Operation(o) => (o.kind, o.text.clone()),
            Self::File(f) => (NoteKind::Digest, f.note()),
            Self::Refused(r) => (NoteKind::Refused, r.note()),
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

/// A transfer relayed by the agent: followed, and kept within the limit of
/// the right when it has one.
#[derive(Debug)]
pub struct Transfer {
    follower: Follower,
    limit: Option<u64>,
    /// SFTP under a limit.
    gate: Option<Box<SftpGate>>,
    /// Texts for the standard error of the user.
    notices: String,
}

impl Transfer {
    /// As [`Follower::new`], for files of at most `limit` bytes. With a
    /// limit, a protocol that is not read must be refused (`None`).
    pub fn new(protocol: Protocol, command: Option<&[u8]>, limit: Option<u64>) -> Option<Self> {
        let follower = match (protocol, limit) {
            (Protocol::Scp, Some(limit)) => {
                let direction = scp_direction(command.unwrap_or_default());
                Follower::Scp(Box::new(ScpFollower::with_limit(direction, limit)))
            }
            _ => Follower::new(protocol, command)?,
        };
        let gate = limit
            .filter(|_| protocol == Protocol::Sftp)
            .map(|limit| Box::new(SftpGate::new(limit)));
        Some(Self {
            follower,
            limit,
            gate,
            notices: String::new(),
        })
    }

    /// `data`, the next bytes from the user: what of them goes to the
    /// target, `None` for all of them unchanged.
    ///
    /// # Errors
    ///
    /// [`TransferError`]; nothing more may be relayed, either way.
    pub fn from_user(
        &mut self,
        data: &[u8],
        out: &mut Vec<Seen>,
    ) -> Result<Option<Vec<u8>>, TransferError> {
        self.relay(data, out, SftpGate::user_data, Follower::from_user)
    }

    /// The same for the next bytes from the target, to the user.
    ///
    /// # Errors
    ///
    /// As [`Transfer::from_user`].
    pub fn from_target(
        &mut self,
        data: &[u8],
        out: &mut Vec<Seen>,
    ) -> Result<Option<Vec<u8>>, TransferError> {
        self.relay(data, out, SftpGate::target_data, Follower::from_target)
    }

    #[allow(clippy::type_complexity, reason = "one method of each, by way")]
    fn relay(
        &mut self,
        data: &[u8],
        out: &mut Vec<Seen>,
        gate: fn(&mut SftpGate, &[u8], &mut Vec<u8>, &mut Vec<Seen>) -> Result<(), TransferError>,
        follow: fn(&mut Follower, &[u8], &mut Vec<Seen>) -> Result<(), TransferError>,
    ) -> Result<Option<Vec<u8>>, TransferError> {
        let Some(limit) = self.limit else {
            follow(&mut self.follower, data, out)?;
            return Ok(None);
        };
        let first = out.len();
        let mut pass = Vec::with_capacity(data.len());
        let relayed = if let Some(g) = &mut self.gate {
            gate(g, data, &mut pass, out).and_then(|()| follow(&mut self.follower, &pass, out))
        } else {
            follow(&mut self.follower, data, out)
        };
        if let Follower::Scp(scp) = &mut self.follower {
            pass = scp.passed();
        }
        for one in out.iter().skip(first) {
            let (Seen::Refused(refused), Follower::Sftp(sftp)) = (one, &mut self.follower) else {
                continue;
            };
            // What the target holds is not the whole file of the user.
            if refused.direction == Direction::Upload {
                sftp.touched(&refused.path, Partial::SizeLimit);
            }
            if self.notices.len() < MAX_NOTICES {
                self.notices.push_str(&limit::notice(refused, limit));
            }
        }
        relayed.map(|()| Some(pass))
    }

    /// Whether something waits for the user or for the target; never without
    /// a limit.
    pub fn waits(&self) -> bool {
        !self.notices.is_empty()
            || self.gate.as_ref().is_some_and(|g| g.waits())
            || matches!(&self.follower, Follower::Scp(scp) if scp.waits())
    }

    /// The answers of the agent waiting for the user, if they can be sent
    /// now; to call after [`Transfer::from_user`].
    pub fn for_user(&mut self) -> Vec<u8> {
        match (&mut self.gate, &mut self.follower) {
            (Some(gate), _) => gate.for_user(),
            (None, Follower::Scp(scp)) if scp.is_upload() => scp.for_sender(),
            _ => Vec::new(),
        }
    }

    /// The same for the target, after [`Transfer::from_target`].
    pub fn for_target(&mut self) -> Vec<u8> {
        match &mut self.follower {
            Follower::Scp(scp) if !scp.is_upload() => scp.for_sender(),
            _ => Vec::new(),
        }
    }

    /// What the user should read, on its standard error.
    pub fn notices(&mut self) -> String {
        std::mem::take(&mut self.notices)
    }

    /// The end of the session: the files still open are reported.
    pub fn finish(&mut self, out: &mut Vec<Seen>) {
        self.follower.finish(out);
    }
}

/// Text kept for the user at once.
const MAX_NOTICES: usize = 16 * 1024;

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

/// Longest path shown in the journal (as `rdp.drive_file`) or to the user,
/// in characters.
const MAX_SHOWN: usize = 260;

/// A path for the journal or the user: bounded, the control and format
/// characters replaced.
fn shown(path: &[u8]) -> String {
    let text = String::from_utf8_lossy(path);
    let mut out: String = text
        .chars()
        .map(|c| {
            if c.is_control() || crate::text::is_format(c) {
                '?'
            } else {
                c
            }
        })
        .take(MAX_SHOWN)
        .collect();
    if text.chars().count() > MAX_SHOWN {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests;
