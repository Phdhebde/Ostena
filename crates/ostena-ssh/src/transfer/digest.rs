//! The SHA-256 digest of a file as its data passes (ADR-0010).
//!
//! The data of one direction of one open file is hashed in the order of the
//! file. Data ahead of its turn waits in a buffer bounded per file
//! ([`MAX_HELD_FILE`]) and per session ([`MAX_HELD_SESSION`]). A digest that
//! does not cover the whole content of the file is **partial**, with its
//! reason: it never passes for complete.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use ostena_crypto::sha256::Hasher;

/// Data of one file waiting for its turn, at most, in bytes.
pub const MAX_HELD_FILE: usize = 512 * 1024;
/// Data of one session waiting for its turn, at most, in bytes.
pub const MAX_HELD_SESSION: usize = 1024 * 1024;
/// What a separate piece of held data counts for besides its bytes.
const PIECE: usize = 64;
/// Longest path in a journal event, in characters (as `rdp.drive_file`).
const MAX_LOGGED_PATH: usize = 260;

/// Which way a file goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the user to the target.
    Upload,
    /// From the target to the user.
    Download,
}

impl Direction {
    /// Its name, as in the notes and the events.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }
}

/// Why a digest is partial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Partial {
    /// The data does not start at the beginning of the file.
    Resumed,
    /// Too much data came ahead of its turn.
    OutOfOrder,
    /// Data already seen was written or read again.
    Rewritten,
    /// A part of the file was never seen.
    Gap,
    /// The file was opened to append to it.
    Append,
    /// The file existed and was not truncated: an older end may remain.
    NotTruncated,
    /// The size of the file changed below what was written or read.
    Resized,
    /// The target copied data into the file by itself (`copy-data`).
    TargetCopy,
    /// The same file was open for writing several times at once.
    SeveralOpens,
    /// The target refused a write.
    WriteRefused,
    /// The target refused a read.
    ReadRefused,
    /// The target did not confirm every write.
    Unconfirmed,
    /// The user stopped before the end of the file.
    EndNotRead,
    /// One side reported an error on the file.
    Error,
    /// The session ended before the file was closed.
    Interrupted,
    /// Too many files open at once to follow this one.
    TooManyFiles,
}

impl Partial {
    /// Its stable name, as in the notes and the events.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Resumed => "resumed",
            Self::OutOfOrder => "out-of-order",
            Self::Rewritten => "rewritten",
            Self::Gap => "gap",
            Self::Append => "append",
            Self::NotTruncated => "not-truncated",
            Self::Resized => "resized",
            Self::TargetCopy => "target-copy",
            Self::SeveralOpens => "several-opens",
            Self::WriteRefused => "write-refused",
            Self::ReadRefused => "read-refused",
            Self::Unconfirmed => "unconfirmed",
            Self::EndNotRead => "end-not-read",
            Self::Error => "error",
            Self::Interrupted => "interrupted",
            Self::TooManyFiles => "too-many-files",
        }
    }
}

/// One direction of one file, once it is closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReport {
    /// Which way.
    pub direction: Direction,
    /// Its path, as sent; never empty, without NUL, at most
    /// [`ostena_recorder::event::MAX_PATH`] bytes.
    pub path: Vec<u8>,
    /// Bytes transferred: relayed to the user, or confirmed by the target.
    pub bytes: u64,
    /// `None`: the digest covers the whole content of the file.
    pub partial: Option<Partial>,
    /// The first bytes of the file hashed, and their digest. For a complete
    /// file, all of them; `None` when what was hashed may not be what the
    /// target wrote.
    pub digest: Option<(u64, [u8; 32])>,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

impl FileReport {
    /// `complete` or `partial`.
    pub const fn state(&self) -> &'static str {
        match self.partial {
            None => "complete",
            Some(_) => "partial",
        }
    }

    /// The digest in hexadecimal, if any.
    pub fn sha256(&self) -> Option<String> {
        self.digest.as_ref().map(|(_, d)| hex(d))
    }

    /// The text of its transcript note: what is known, a NUL, the path. The
    /// path comes last: whatever it holds, it cannot pass for the rest.
    pub fn note(&self) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut text = format!(
            "{} {} bytes={}",
            self.direction.name(),
            self.state(),
            self.bytes
        );
        if let Some(reason) = self.partial {
            let _ = write!(text, " reason={}", reason.name());
        }
        if let Some((hashed, digest)) = &self.digest {
            if self.partial.is_some() {
                let _ = write!(text, " hashed={hashed}");
            }
            let _ = write!(text, " sha256={}", hex(digest));
        }
        let mut text = text.into_bytes();
        text.push(0);
        text.extend_from_slice(&self.path);
        text
    }

    /// The path for a journal event: bounded, the control and format
    /// characters replaced.
    pub fn logged_path(&self) -> String {
        let text = String::from_utf8_lossy(&self.path);
        let mut out: String = text
            .chars()
            .map(|c| {
                if c.is_control() || crate::server::is_format(c) {
                    '?'
                } else {
                    c
                }
            })
            .take(MAX_LOGGED_PATH)
            .collect();
        if text.chars().count() > MAX_LOGGED_PATH {
            out.push('…');
        }
        out
    }
}

/// The content of one direction of an open file.
pub(super) struct Content {
    hasher: Hasher,
    /// Pieces ahead of their turn, by offset; they never overlap.
    held: BTreeMap<u64, Vec<u8>>,
    held_bytes: usize,
    /// Bytes transferred ([`FileReport::bytes`]).
    pub(super) bytes: u64,
    /// The first reason why the digest is partial.
    fault: Option<Partial>,
    /// What was hashed may not be what the target holds.
    unsure: bool,
}

impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Content")
            .field("hashed", &self.hasher.len())
            .field("held", &self.held_bytes)
            .field("bytes", &self.bytes)
            .field("fault", &self.fault)
            .finish_non_exhaustive()
    }
}

impl Content {
    pub(super) fn new() -> Self {
        Self {
            hasher: Hasher::new(),
            held: BTreeMap::new(),
            held_bytes: 0,
            bytes: 0,
            fault: None,
            unsure: false,
        }
    }

    /// Bytes hashed from the start of the file.
    pub(super) fn next(&self) -> u64 {
        self.hasher.len()
    }

    /// Whether nothing waits for its turn.
    pub(super) fn contiguous(&self) -> bool {
        self.held.is_empty()
    }

    /// Whether no data and no fault was seen.
    pub(super) fn is_untouched(&self) -> bool {
        self.bytes == 0 && self.fault.is_none() && self.hasher.is_empty() && self.held.is_empty()
    }

    /// Makes the digest partial: the first reason stays. `held` is what the
    /// session holds.
    pub(super) fn fault(&mut self, reason: Partial, held: &mut usize) {
        self.fault.get_or_insert(reason);
        *held = held.saturating_sub(self.held_bytes);
        self.held_bytes = 0;
        self.held.clear();
    }

    /// The same, when data already hashed may not be on the target.
    pub(super) fn fault_unsure(&mut self, reason: Partial, held: &mut usize) {
        self.unsure = true;
        self.fault(reason, held);
    }

    /// `data`, at `offset` of the file.
    pub(super) fn data(&mut self, offset: u64, data: &[u8], held: &mut usize) {
        if self.fault.is_some() || data.is_empty() {
            return;
        }
        let next = self.next();
        match offset.cmp(&next) {
            Ordering::Equal => {
                // Up to the first piece held: what goes past it overlaps,
                // seen the same however the data is cut.
                let room = self
                    .held
                    .first_key_value()
                    .and_then(|(at, _)| usize::try_from(at - next).ok())
                    .unwrap_or(usize::MAX);
                let (now, over) = data.split_at(room.min(data.len()));
                self.hasher.update(now);
                self.drain(held);
                if !over.is_empty() {
                    self.fault(Partial::Rewritten, held);
                }
            }
            Ordering::Greater => self.hold(offset, data, held),
            Ordering::Less => self.fault(Partial::Rewritten, held),
        }
    }

    /// Hashes the held data whose turn came.
    fn drain(&mut self, held: &mut usize) {
        while let Some(piece) = self.held.first_entry() {
            let next = self.hasher.len();
            if *piece.key() != next {
                return;
            }
            let data = piece.remove();
            self.hasher.update(&data);
            let size = data.len() + PIECE;
            self.held_bytes = self.held_bytes.saturating_sub(size);
            *held = held.saturating_sub(size);
        }
    }

    fn hold(&mut self, offset: u64, data: &[u8], held: &mut usize) {
        let Some(end) = offset.checked_add(data.len() as u64) else {
            self.fault(Partial::Gap, held);
            return;
        };
        if self.held.range(offset..end).next().is_some() {
            self.fault(Partial::Rewritten, held);
            return;
        }
        let before = self
            .held
            .range(..offset)
            .next_back()
            .map(|(at, piece)| (*at, at.saturating_add(piece.len() as u64)));
        if before.is_some_and(|(_, stop)| stop > offset) {
            self.fault(Partial::Rewritten, held);
            return;
        }
        let joined = before.filter(|(_, stop)| *stop == offset).map(|(at, _)| at);
        let size = data.len() + if joined.is_some() { 0 } else { PIECE };
        if self.held_bytes + size > MAX_HELD_FILE || *held + size > MAX_HELD_SESSION {
            // Nothing seen from the start: a transfer taken up again.
            let reason = if self.hasher.is_empty() {
                Partial::Resumed
            } else {
                Partial::OutOfOrder
            };
            self.fault(reason, held);
            return;
        }
        match joined.and_then(|at| self.held.get_mut(&at)) {
            Some(piece) => piece.extend_from_slice(data),
            None => {
                self.held.insert(offset, data.to_vec());
            }
        }
        self.held_bytes += size;
        *held += size;
    }

    /// The report of the file, closed; `missing` is why the caller knows
    /// the content is not whole, if so.
    pub(super) fn report(
        mut self,
        direction: Direction,
        path: Vec<u8>,
        missing: Option<Partial>,
        held: &mut usize,
    ) -> FileReport {
        if !self.held.is_empty() {
            let reason = if self.hasher.is_empty() {
                Partial::Resumed
            } else {
                Partial::Gap
            };
            self.fault(reason, held);
        }
        let partial = self.fault.or(missing);
        let hashed = self.hasher.len();
        let digest = (!self.unsure && (partial.is_none() || hashed > 0))
            .then(|| (hashed, self.hasher.finish()));
        FileReport {
            direction,
            path,
            bytes: self.bytes,
            partial,
            digest,
        }
    }
}

#[cfg(test)]
mod tests {
    use ostena_crypto::sha256::digest;
    use proptest::prelude::*;

    use super::*;

    fn report(pieces: &[(u64, Vec<u8>)]) -> (FileReport, usize) {
        let mut held = 0;
        let mut content = Content::new();
        for (offset, data) in pieces {
            content.data(*offset, data, &mut held);
            assert!(held <= MAX_HELD_SESSION && content.held_bytes <= MAX_HELD_FILE);
            assert_eq!(held, content.held_bytes);
        }
        let report = content.report(Direction::Upload, b"/f".to_vec(), None, &mut held);
        (report, held)
    }

    #[test]
    fn what_is_missing_is_partial_with_its_reason() {
        let whole: Vec<u8> = (0..=255).collect();
        let piece = |a: usize, b: usize| (a as u64, whole[a..b].to_vec());
        for (pieces, partial, hashed) in [
            (vec![piece(0, 100), piece(100, 256)], None, 256),
            (vec![piece(100, 256), piece(0, 100)], None, 256),
            (
                vec![piece(200, 256), piece(100, 200), piece(0, 100)],
                None,
                256,
            ),
            (vec![piece(100, 256)], Some(Partial::Resumed), 0),
            (
                vec![piece(0, 100), piece(150, 256)],
                Some(Partial::Gap),
                100,
            ),
            (
                vec![piece(0, 100), piece(50, 256)],
                Some(Partial::Rewritten),
                100,
            ),
            (
                vec![piece(10, 100), piece(50, 60)],
                Some(Partial::Rewritten),
                0,
            ),
            (
                vec![piece(50, 60), piece(10, 100)],
                Some(Partial::Rewritten),
                0,
            ),
            (
                vec![piece(50, 60), piece(0, 55)],
                Some(Partial::Rewritten),
                60,
            ),
            (vec![(u64::MAX, vec![1, 2])], Some(Partial::Gap), 0),
        ] {
            let (r, held) = report(&pieces);
            assert_eq!(r.partial, partial, "{pieces:?}");
            assert_eq!(held, 0);
            let expected = (hashed > 0 || partial.is_none())
                .then(|| (hashed as u64, digest(&whole[..hashed])));
            assert_eq!(r.digest, expected);
        }
    }

    #[test]
    fn data_ahead_of_its_turn_is_bounded() {
        let mut held = 0;
        let mut content = Content::new();
        content.data(0, b"a", &mut held);
        for i in 0..256u64 {
            content.data(1_000_000 + i * 40_000, &[0; 8_192], &mut held);
        }
        assert_eq!(held, 0, "given back");
        let r = content.report(Direction::Upload, b"/f".to_vec(), None, &mut held);
        assert_eq!(r.partial, Some(Partial::OutOfOrder));
        // One byte pieces count for more than their bytes.
        let mut content = Content::new();
        content.data(0, b"a", &mut held);
        for i in 0..100_000u64 {
            content.data(10 + i * 2, b"x", &mut held);
        }
        assert_eq!(content.fault, Some(Partial::OutOfOrder));
        // What other files hold counts.
        let mut other = MAX_HELD_SESSION - 10;
        let mut content = Content::new();
        content.data(5, b"x", &mut other);
        assert_eq!(content.fault, Some(Partial::Resumed));
    }

    #[test]
    fn the_note_ends_with_the_path_and_the_journal_is_safe() {
        let mut held = 0;
        let mut content = Content::new();
        content.data(0, b"abc", &mut held);
        content.bytes = 3;
        let path = "/tmp/a\nupload complete\u{202e}".as_bytes().to_vec();
        let r = content.report(
            Direction::Upload,
            path.clone(),
            Some(Partial::NotTruncated),
            &mut held,
        );
        let note = r.note();
        let label = b"upload partial bytes=3 reason=not-truncated hashed=3 sha256=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\0";
        assert_eq!(note, [label.as_slice(), &path].concat());
        assert_eq!(r.logged_path(), "/tmp/a?upload complete?");
    }

    proptest! {
        /// Any order of the pieces of a file gives its digest while the
        /// buffer holds them.
        #[test]
        fn prop_the_order_does_not_matter(
            data in proptest::collection::vec(any::<u8>(), 1..4000),
            cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..20),
            seed in any::<u64>(),
        ) {
            let mut at: Vec<usize> = cuts.iter().map(|c| c.index(data.len())).collect();
            at.extend([0, data.len()]);
            at.sort_unstable();
            at.dedup();
            let mut pieces: Vec<(u64, Vec<u8>)> =
                at.windows(2).map(|w| (w[0] as u64, data[w[0]..w[1]].to_vec())).collect();
            pieces.sort_by_key(|(o, _)| digest(&[o.to_be_bytes(), seed.to_be_bytes()].concat()));
            let (r, held) = report(&pieces);
            prop_assert_eq!(held, 0);
            prop_assert_eq!(r.partial, None);
            prop_assert_eq!(r.digest, Some((data.len() as u64, digest(&data))));
        }

        /// Whatever the pieces, a digest said complete is that of the whole
        /// file, and a partial one that of its start.
        #[test]
        fn prop_a_digest_never_lies(
            data in proptest::collection::vec(any::<u8>(), 1..300),
            ranges in proptest::collection::vec((any::<prop::sample::Index>(), 1usize..80), 0..12),
        ) {
            let mut seen = vec![false; data.len()];
            let pieces: Vec<(u64, Vec<u8>)> = ranges
                .iter()
                .map(|(i, n)| {
                    let a = i.index(data.len());
                    let b = (a + n).min(data.len());
                    seen[a..b].fill(true);
                    (a as u64, data[a..b].to_vec())
                })
                .collect();
            let (r, _) = report(&pieces);
            if let Some((hashed, d)) = r.digest {
                let hashed = usize::try_from(hashed).unwrap();
                prop_assert_eq!(d, digest(&data[..hashed]));
                prop_assert!(seen[..hashed].iter().all(|s| *s));
                if r.partial.is_none() {
                    prop_assert!(seen[hashed..].iter().all(|s| !*s));
                }
            }
        }
    }
}
