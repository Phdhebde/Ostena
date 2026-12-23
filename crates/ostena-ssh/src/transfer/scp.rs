//! Follows a legacy `scp` stream (`scp -O`), both ways.
//!
//! One side sends lines (`C0644 12 name`, `D0755 0 name`, `E`, `T…`) and the
//! data of the files, the other answers each line and each file with one
//! byte: 0 to go on, 1 or 2 and a message for an error, after which the
//! file or the directory is skipped (2 ends the transfer). The follower
//! reads the answers in the order the sender does, so it knows where the
//! data of a file starts and ends. A sender that does not wait for an
//! answer, or a line that cannot be read, ends the observation with an
//! error.
//!
//! **Limit** ([`ScpFollower::with_limit`]). The line that announces a file
//! larger than the right allows is not relayed: the sender gets an error in
//! place of the answer it waits for and goes on with the next file, as when
//! the other side refuses one. The announced size is a bound: exactly that
//! many bytes are taken for data. Lines are then relayed whole, once read.
//!
//! A file is complete when all its announced bytes passed, the sender said
//! they were good and the other side confirmed them.

use std::collections::VecDeque;

use ostena_recorder::NoteKind;
use ostena_recorder::event::MAX_PATH;

use super::digest::Content;
use super::{Direction, Observed, Partial, Refused, Seen, TransferError, limit, path, shown};

/// Longest line of the sender, its end included.
pub const MAX_LINE: usize = 8 * 1024;
/// Longest error message, in bytes.
pub const MAX_ERROR: usize = 64 * 1024;
/// Deepest directory.
pub const MAX_DEPTH: usize = 4096;
/// Answers ahead of what they answer.
const MAX_ANSWERS: usize = 16;

/// An answer of the receiving side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Yes,
    No,
    /// The transfer is over.
    Fatal,
}

/// What the sender announced, waiting for its answer.
#[derive(Debug)]
enum Announced {
    /// Nothing, or a line without data.
    Line,
    Directory(Vec<u8>),
    File(File),
}

#[derive(Debug)]
struct File {
    path: Vec<u8>,
    left: u64,
    content: Content,
}

#[derive(Debug)]
enum Stage {
    /// The sender waits for the answer to what it announced.
    Answer(Announced),
    /// Reading a line of the sender.
    Line(Vec<u8>),
    /// Passing an error message of the sender, `fatal` or not.
    Message {
        passed: usize,
        fatal: bool,
    },
    Data(File),
    /// After the data: the status of the sender.
    Status(File),
    /// The error message in place of the status.
    StatusMessage {
        file: File,
        passed: usize,
        fatal: bool,
    },
    /// The answer to the file; `good`: what the sender said of it.
    Confirm {
        file: File,
        good: bool,
        fatal: bool,
    },
    /// After a fatal error: nothing more is sent.
    Over,
    Failed,
}

/// Follows a legacy `scp` stream (see the module documentation).
#[derive(Debug)]
pub struct ScpFollower {
    direction: Direction,
    stage: Stage,
    /// Answers read, not yet taken by the sender.
    answers: VecDeque<Answer>,
    /// The error message being read from the receiving side.
    message: Option<(usize, Answer)>,
    /// The directory entered, and its length at each level above.
    directory: Vec<u8>,
    levels: Vec<usize>,
    /// The largest file let through, in bytes.
    limit: Option<u64>,
    /// Under a limit, what is relayed of the bytes given.
    pass: Vec<u8>,
    /// Errors for the sender, not yet placed in the stream of answers.
    replies: Vec<u8>,
}

fn unreadable<T>(what: &'static str) -> Result<T, TransferError> {
    Err(TransferError(what))
}

/// The size and the name of a `C` or `D` line, without its letter.
fn announced(line: &[u8]) -> Option<(u64, &[u8])> {
    let mut words = line.splitn(3, |b| *b == b' ');
    let mode = words.next()?;
    let size = words.next()?;
    let name = words.next()?;
    let octal = (3..=5).contains(&mode.len()) && mode.iter().all(|b| (b'0'..=b'7').contains(b));
    let decimal = !size.is_empty() && size.iter().all(u8::is_ascii_digit);
    if !octal || !decimal || name.is_empty() {
        return None;
    }
    Some((std::str::from_utf8(size).ok()?.parse().ok()?, name))
}

/// How much of `data` a message still running takes, up to its end of line:
/// the bytes taken, and whether it ends there.
fn message(data: &[u8], passed: &mut usize) -> Result<(usize, bool), TransferError> {
    let end = data.iter().position(|b| *b == b'\n');
    let taken = end.map_or(data.len(), |e| e + 1);
    *passed += taken;
    if *passed > MAX_ERROR {
        return unreadable("message d'erreur trop long");
    }
    Ok((taken, end.is_some()))
}

impl ScpFollower {
    /// A follower of files going `direction`, at the start of the stream:
    /// the sender waits for a first answer.
    pub fn new(direction: Direction) -> Self {
        Self {
            direction,
            stage: Stage::Answer(Announced::Line),
            answers: VecDeque::new(),
            message: None,
            directory: Vec::new(),
            levels: Vec::new(),
            limit: None,
            pass: Vec::new(),
            replies: Vec::new(),
        }
    }

    /// The same, for files of at most `limit` bytes.
    pub(super) fn with_limit(direction: Direction, limit: u64) -> Self {
        Self {
            limit: Some(limit),
            ..Self::new(direction)
        }
    }

    pub(super) fn is_upload(&self) -> bool {
        self.direction == Direction::Upload
    }

    /// What is relayed of the bytes given since the last call.
    pub(super) fn passed(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pass)
    }

    /// The errors waiting for the sender, when no answer of the other side
    /// is cut in two.
    pub(super) fn for_sender(&mut self) -> Vec<u8> {
        if self.message.is_some() {
            return Vec::new();
        }
        std::mem::take(&mut self.replies)
    }

    pub(super) fn waits(&self) -> bool {
        !self.replies.is_empty()
    }

    fn relay(&mut self, data: &[u8]) {
        if self.limit.is_some() {
            self.pass.extend_from_slice(data);
        }
    }

    /// Follows `data`, the next bytes from the user.
    ///
    /// # Errors
    ///
    /// [`TransferError`]; every later call fails, both ways.
    pub fn from_user(&mut self, data: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        self.follow(data, self.direction == Direction::Upload, out)
    }

    /// Follows `data`, the next bytes from the target.
    ///
    /// # Errors
    ///
    /// As [`ScpFollower::from_user`].
    pub fn from_target(&mut self, data: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        self.follow(data, self.direction == Direction::Download, out)
    }

    fn follow(
        &mut self,
        data: &[u8],
        sender: bool,
        out: &mut Vec<Seen>,
    ) -> Result<(), TransferError> {
        if matches!(self.stage, Stage::Failed) {
            return unreadable("flux déjà refusé");
        }
        let result = if sender {
            self.sent(data, out)
        } else {
            self.answered(data, out)
        };
        if result.is_err() {
            // The file in progress is reported by `finish`.
            self.interrupt(out);
            self.stage = Stage::Failed;
        }
        result
    }

    /// Bytes of the receiving side: answers.
    fn answered(&mut self, mut data: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        self.relay(data);
        while let Some((&first, rest)) = data.split_first() {
            let answer = if let Some((passed, answer)) = &mut self.message {
                let (taken, ended) = message(data, passed)?;
                data = &data[taken..];
                if !ended {
                    return Ok(());
                }
                let answer = *answer;
                self.message = None;
                answer
            } else {
                data = rest;
                match first {
                    0 => Answer::Yes,
                    1 => {
                        self.message = Some((0, Answer::No));
                        continue;
                    }
                    2 => {
                        self.message = Some((0, Answer::Fatal));
                        continue;
                    }
                    _ => return unreadable("réponse inconnue"),
                }
            };
            if self.answers.len() >= MAX_ANSWERS {
                return unreadable("trop de réponses d'avance");
            }
            self.answers.push_back(answer);
            self.take_answer(out);
        }
        Ok(())
    }

    /// The sender takes the next answer, if it waits for one.
    fn take_answer(&mut self, out: &mut Vec<Seen>) {
        if !matches!(self.stage, Stage::Answer(_) | Stage::Confirm { .. }) {
            return;
        }
        let Some(answer) = self.answers.pop_front() else {
            return;
        };
        let line = Stage::Line(Vec::new());
        let next = match std::mem::replace(&mut self.stage, line) {
            Stage::Answer(announced) => {
                if answer == Answer::Yes {
                    match announced {
                        Announced::Line => None,
                        Announced::Directory(name) => {
                            self.enter(&name);
                            None
                        }
                        Announced::File(file) if file.left == 0 => Some(Stage::Status(file)),
                        Announced::File(file) => Some(Stage::Data(file)),
                    }
                } else {
                    None
                }
            }
            Stage::Confirm { file, good, fatal } => {
                self.closed(file, good && answer == Answer::Yes, out);
                fatal.then_some(Stage::Over)
            }
            other => Some(other),
        };
        if answer == Answer::Fatal {
            self.stage = Stage::Over;
        } else if let Some(stage) = next {
            self.stage = stage;
        }
    }

    fn enter(&mut self, name: &[u8]) {
        self.levels.push(self.directory.len());
        let room = MAX_PATH.saturating_sub(self.directory.len());
        self.directory.extend(name.iter().take(room));
        if self.directory.len() < MAX_PATH {
            self.directory.push(b'/');
        }
    }

    fn closed(&mut self, mut file: File, good: bool, out: &mut Vec<Seen>) {
        let mut held = 0;
        let size = file.content.next();
        match self.direction {
            Direction::Upload if good => file.content.bytes = size,
            // Refused: the target may hold anything.
            Direction::Upload => file.content.fault_unsure(Partial::Error, &mut held),
            Direction::Download => {}
        }
        let missing = (!good).then_some(Partial::Error);
        out.push(Seen::File(file.content.report(
            self.direction,
            file.path,
            missing,
            &mut held,
        )));
    }

    /// Bytes of the sending side: lines, data, status.
    fn sent(&mut self, mut data: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        while !data.is_empty() {
            let before = data;
            // A line is relayed once whole, by `end_of_line`.
            let mut held = false;
            match &mut self.stage {
                Stage::Failed => return unreadable("flux déjà refusé"),
                Stage::Over => return unreadable("données après la fin"),
                Stage::Answer(_) | Stage::Confirm { .. } => {
                    return unreadable("données envoyées sans attendre la réponse");
                }
                Stage::Line(_) => (data, held) = self.line_data(data, out)?,
                Stage::Message { passed, fatal } => {
                    let (taken, ended) = message(data, passed)?;
                    data = &data[taken..];
                    if ended {
                        self.stage = if *fatal {
                            Stage::Over
                        } else {
                            Stage::Line(Vec::new())
                        };
                    }
                }
                Stage::Data(file) => {
                    let n = usize::try_from(file.left)
                        .unwrap_or(usize::MAX)
                        .min(data.len());
                    let (part, rest) = data.split_at(n);
                    data = rest;
                    let mut held = 0;
                    file.content.data(file.content.next(), part, &mut held);
                    if self.direction == Direction::Download {
                        file.content.bytes = file.content.next();
                    }
                    file.left -= n as u64;
                    if file.left == 0
                        && let Stage::Data(file) = std::mem::replace(&mut self.stage, Stage::Over)
                    {
                        self.stage = Stage::Status(file);
                    }
                }
                Stage::Status(_) => {
                    let status = data[0];
                    data = &data[1..];
                    if status > 2 {
                        return unreadable("statut de fichier inconnu");
                    }
                    if let Stage::Status(file) = std::mem::replace(&mut self.stage, Stage::Over) {
                        self.stage = if status == 0 {
                            Stage::Confirm {
                                file,
                                good: true,
                                fatal: false,
                            }
                        } else {
                            Stage::StatusMessage {
                                file,
                                passed: 0,
                                fatal: status == 2,
                            }
                        };
                    }
                    self.take_answer(out);
                }
                Stage::StatusMessage { passed, .. } => {
                    let (taken, ended) = message(data, passed)?;
                    data = &data[taken..];
                    if ended
                        && let Stage::StatusMessage { file, fatal, .. } =
                            std::mem::replace(&mut self.stage, Stage::Over)
                    {
                        self.stage = Stage::Confirm {
                            file,
                            good: false,
                            fatal,
                        };
                        self.take_answer(out);
                    }
                }
            }
            if !held {
                self.relay(&before[..before.len() - data.len()]);
            }
        }
        Ok(())
    }

    /// Bytes of the sender where a line starts or goes on: those left, and
    /// whether the ones taken wait for the end of the line.
    fn line_data<'a>(
        &mut self,
        data: &'a [u8],
        out: &mut Vec<Seen>,
    ) -> Result<(&'a [u8], bool), TransferError> {
        let Stage::Line(line) = &mut self.stage else {
            return Ok((data, false));
        };
        if let (true, Some((&first @ (1 | 2), rest))) = (line.is_empty(), data.split_first()) {
            self.stage = Stage::Message {
                passed: 0,
                fatal: first == 2,
            };
            return Ok((rest, false));
        }
        let end = data.iter().position(|b| *b == b'\n');
        let (taken, rest) = data.split_at(end.map_or(data.len(), |e| e + 1));
        if line.len() + taken.len() > MAX_LINE {
            return unreadable("ligne trop longue");
        }
        line.extend_from_slice(taken);
        if end.is_some() {
            let line = std::mem::take(line);
            self.end_of_line(&line, out)?;
        }
        Ok((rest, true))
    }

    /// A whole line of the sender, its end included: refused, or relayed
    /// and waiting for its answer.
    fn end_of_line(&mut self, whole: &[u8], out: &mut Vec<Seen>) -> Result<(), TransferError> {
        let line = whole.strip_suffix(b"\n").unwrap_or(whole);
        if let Some(limit) = self.limit
            && let Some(rest) = line.strip_prefix(b"C")
            && let Some((size, name)) = announced(rest)
            && size > limit
        {
            // An answer given before it was asked for would be taken for
            // that of the file refused.
            if self.message.is_some() || !self.answers.is_empty() {
                return unreadable("réponse donnée d'avance");
            }
            let refused = Refused {
                direction: self.direction,
                path: path(&[self.directory.as_slice(), name].concat()),
                why: limit::LIMIT,
            };
            let error = format!(
                "\u{1}scp: {} : {} ({} Mio au plus)\n",
                shown(&refused.path),
                refused.why,
                limit >> 20
            );
            // The user reads it too when it is the target that sends.
            if self.direction == Direction::Download {
                self.relay(error.as_bytes());
            }
            self.replies.extend(error.as_bytes());
            out.push(Seen::Refused(refused));
            self.stage = Stage::Line(Vec::new());
            return Ok(());
        }
        let announced = self.line(line, out)?;
        self.relay(whole);
        self.stage = Stage::Answer(announced);
        self.take_answer(out);
        Ok(())
    }

    /// A line of the sender: what it announces.
    fn line(&mut self, line: &[u8], out: &mut Vec<Seen>) -> Result<Announced, TransferError> {
        let Some((&letter, rest)) = line.split_first() else {
            return unreadable("ligne vide");
        };
        match letter {
            b'T' => Ok(Announced::Line),
            b'E' => {
                if let Some(length) = self.levels.pop() {
                    self.directory.truncate(length);
                }
                Ok(Announced::Line)
            }
            b'D' => {
                let Some((_, name)) = announced(rest) else {
                    return unreadable("ligne de dossier invalide");
                };
                if self.levels.len() >= MAX_DEPTH {
                    return unreadable("dossiers trop profonds");
                }
                Ok(Announced::Directory(name.to_vec()))
            }
            b'C' => {
                let Some((size, name)) = announced(rest) else {
                    return unreadable("ligne de fichier invalide");
                };
                let path = path(&[self.directory.as_slice(), name].concat());
                let kind = match self.direction {
                    Direction::Upload => NoteKind::Write,
                    Direction::Download => NoteKind::Read,
                };
                out.push(Seen::Operation(Observed {
                    kind,
                    text: path.clone(),
                }));
                Ok(Announced::File(File {
                    path,
                    left: size,
                    content: Content::new(),
                }))
            }
            _ => unreadable("ligne inconnue"),
        }
    }

    /// Reports the file in progress, if any.
    fn interrupt(&mut self, out: &mut Vec<Seen>) {
        let (Stage::Data(file)
        | Stage::Status(file)
        | Stage::StatusMessage { file, .. }
        | Stage::Confirm { file, .. }) = std::mem::replace(&mut self.stage, Stage::Over)
        else {
            return;
        };
        let mut content = file.content;
        let mut held = 0;
        if self.direction == Direction::Upload {
            content.fault_unsure(Partial::Interrupted, &mut held);
        }
        out.push(Seen::File(content.report(
            self.direction,
            file.path,
            Some(Partial::Interrupted),
            &mut held,
        )));
    }

    /// The end of the session: a file in progress is reported.
    pub fn finish(&mut self, out: &mut Vec<Seen>) {
        if !matches!(self.stage, Stage::Failed) {
            self.interrupt(out);
        }
    }
}
