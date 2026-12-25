//! Streaming verifier of an audit chain (ADR-0012).
//!
//! Records and heads are pushed in chain order; the verifier keeps only the
//! current tip, the last head and counters, so memory does not grow with the
//! chain. The same code checks an export offline (`ostena audit verify`) and,
//! later, segments of the chain inside the core.
//!
//! Exit codes of [`Report::exit_code`]: 0 intact and covered by a head,
//! 1 at least one error, 2 warnings only. The command line uses 3 for usage
//! and input/output errors.

use std::fmt;
use std::io::Read;

use crate::AuditError;
use crate::epoch::{EpochClose, EpochStart, EpochTracker};
use crate::event::EventKind;
use crate::export::{ExportReader, Frame};
use crate::head::{Head, TrustedKeys};
use crate::ids::ChainId;
use crate::record::{Digest, Record, Value, ZERO_DIGEST, record_hash};
use crate::timestamp::Stamped;

/// Heads remembered to check the time-stamps that follow them.
const RECENT_HEADS: usize = 64;

/// Largest number of findings kept in a report; the others are only counted.
pub const MAX_FINDINGS: usize = 1000;

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    /// The chain is not intact, or cannot be trusted.
    Error,
    /// The chain is intact, but its coverage or its clock is doubtful.
    Warning,
}

/// What the verifier found. Codes are stable: never renumber or reuse one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A record, a head or the export is malformed, or a head does not
    /// verify (`AUD-E001` to `AUD-E004`, `AUD-E008`, `AUD-E009`).
    Invalid {
        /// Expected seq of the record concerned, if known.
        seq: Option<u64>,
        /// The error.
        error: AuditError,
    },
    /// `AUD-E005`: a record or head of another chain.
    ChainId {
        /// Chain of the export.
        expected: ChainId,
        /// Chain found.
        got: ChainId,
    },
    /// `AUD-E006`: the seq does not follow (deletion, reordering, duplicate).
    Sequence {
        /// Expected seq.
        expected: u64,
        /// Seq found.
        got: u64,
    },
    /// `AUD-E007`: the previous hash of a record is not the hash of the
    /// record before it.
    HashLink {
        /// Seq of the record.
        seq: u64,
    },
    /// `AUD-E011`: a head does not match the chain tip at its position.
    HeadMismatch {
        /// Head number.
        head_no: u64,
        /// Record seq announced by the head.
        record_seq: u64,
        /// Seq of the last record read, if any.
        tip_seq: Option<u64>,
    },
    /// `AUD-E012`: head number or previous head hash does not follow.
    HeadSequence {
        /// Expected head number.
        expected: u64,
        /// Head number found.
        got: u64,
    },
    /// `AUD-E029`: a head signed by ECDSA P-256 alone after a hybrid one
    /// (ADR-0044): whoever breaks a former classical key could write it.
    HeadDowngrade {
        /// Head number.
        head_no: u64,
    },
    /// `AUD-E013`: the export disagrees with an external head.
    External {
        /// Number of the external head.
        head_no: u64,
        /// Record seq it covers.
        record_seq: u64,
        /// `true`: the export has this record with another hash (fork);
        /// `false`: the export lacks it (truncation).
        fork: bool,
    },
    /// `AUD-E014`: a partial export without a trusted anchor head.
    NoAnchor {
        /// First seq of the export.
        first_seq: u64,
    },
    /// `AUD-W001`: records after the last head, covered by no signature.
    UncoveredTail {
        /// Number of records.
        count: u64,
    },
    /// `AUD-W002`: time goes backwards beyond the tolerance.
    ClockBackwards {
        /// Seq of the record (or record seq of the head).
        seq: u64,
        /// Previous time, Unix ms.
        previous_ms: u64,
        /// Time found, Unix ms.
        time_ms: u64,
    },
    /// `AUD-W003`: two heads further apart than heartbeat plus tolerance,
    /// unless the first one covers the sealing of a vault.
    HeadGap {
        /// Number of the later head.
        head_no: u64,
        /// Interval, seconds.
        gap_secs: u64,
        /// Accepted interval, seconds.
        allowed_secs: u64,
    },
    /// `AUD-W004`: last head older than twice its heartbeat at export time.
    StaleHead {
        /// Number of the last head.
        head_no: u64,
        /// Its age at export time, seconds.
        age_secs: u64,
        /// Accepted age, seconds.
        allowed_secs: u64,
    },
    /// `AUD-E017`: a transcript sealed in the chain is absent from the
    /// transcript directory.
    TranscriptMissing {
        /// Its file name.
        file: String,
        /// Seq of its seal.
        seq: u64,
    },
    /// `AUD-E018`: a transcript differs from its seal (size or SHA-256).
    TranscriptAltered {
        /// Its file name.
        file: String,
        /// Seq of its seal.
        seq: u64,
    },
    /// `AUD-W005`: a transcript file without a seal in the export (not
    /// sealed yet, sealed outside the export, or added).
    TranscriptUnsealed {
        /// Its file name.
        file: String,
    },
    /// `AUD-E019`: an SSH session opened in the export (`access.session_opened`)
    /// whose transcript is not sealed in it, though the session must have
    /// ended before the export.
    TranscriptNeverSealed {
        /// The file its transcript would have.
        file: String,
        /// Seq of `access.session_opened`.
        seq: u64,
    },
    /// `AUD-W007`: an SSH session opened in the export, not sealed in it,
    /// that may still have been running at export time.
    TranscriptPending {
        /// The file its transcript would have.
        file: String,
        /// Seq of `access.session_opened`.
        seq: u64,
    },
    /// `AUD-W013`: the first segments of a recording are sealed before the
    /// start of the export: their files are not checked.
    TranscriptStartsBefore {
        /// The file of the first segment sealed in the export.
        file: String,
        /// Seq of its seal.
        seq: u64,
    },
    /// `AUD-E020`: a `transcript.sealed` record that is malformed, or a
    /// second seal for the same session.
    TranscriptSealInvalid {
        /// Seq of the record.
        seq: u64,
        /// What is wrong.
        why: &'static str,
    },
    /// `AUD-W008`: a transcript seal not covered by a signed head: the
    /// record may still be changed with its file.
    TranscriptSealUncovered {
        /// Its file name.
        file: String,
        /// Seq of its seal.
        seq: u64,
    },
    /// `AUD-E021`: an `audit.head_timestamped` record that is malformed,
    /// whose token does not verify against the trusted authorities, or
    /// that does not stamp the head it names.
    TimestampInvalid {
        /// Seq of the record.
        seq: u64,
        /// What is wrong (with the `TSP-E…` code of a token).
        why: String,
    },
    /// `AUD-W009`: a head time-stamped before the time it carries, beyond
    /// the clock tolerance: the clock of the core was ahead.
    TimestampBeforeHead {
        /// Seq of the record.
        seq: u64,
        /// The head.
        head_no: u64,
        /// How far ahead, ms.
        ahead_ms: u64,
    },
    /// `AUD-W010`: a transcript purged (`recording.purged`, ADR-0033) whose
    /// purge record is not covered by a signed head: the record may still
    /// be changed, and the absence of the file is not yet proven lawful.
    TranscriptPurgeUncovered {
        /// Its file name.
        file: String,
        /// Seq of its purge record.
        seq: u64,
    },
    /// `AUD-W011`: a transcript purged in the export still in the
    /// directory, as sealed: its removal failed or was not done yet (the
    /// core removes it again at its next pass).
    TranscriptPurgedPresent {
        /// Its file name.
        file: String,
        /// Seq of its purge record.
        seq: u64,
    },
    /// `AUD-E023`: the epochs of the chain do not follow (ADR-0034): an
    /// epoch closed without its closing head or without the start of the
    /// next one, an epoch started without the close of the previous one,
    /// an epoch record that is malformed, or exports of epochs that do not
    /// follow each other ([`crate::epoch::link`]).
    Epoch {
        /// Seq of the record concerned, if any.
        seq: Option<u64>,
        /// What is wrong.
        why: String,
    },
    /// `AUD-W006`: a transcript sealed as incomplete (stream cut, core
    /// stopped): it is intact, but the session may not be in full.
    TranscriptIncomplete {
        /// Its file name.
        file: String,
        /// Seq of its seal.
        seq: u64,
        /// Why (`REC-E…`).
        code: String,
    },
}

/// An SSH or RDP session opened in the export (`access.session_opened`):
/// its transcript or recording must be sealed once it ends (ADR-0016,
/// ADR-0023).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSession {
    /// Seq of the record.
    pub seq: u64,
    /// The access session.
    pub session: [u8; 16],
    /// Time of the record, Unix milliseconds.
    pub opened_ms: u64,
    /// Its maximum length, seconds.
    pub max_session_secs: u64,
    /// Extension of its file: `cast` (SSH) or `mkv` (RDP).
    pub extension: &'static str,
}

impl SshSession {
    /// The session opened by `record`, if it is an `access.session_opened`
    /// record of SSH (every session of the jalon M1; a record without a
    /// protocol is one) or of RDP.
    fn of(record: &Record) -> Option<Self> {
        if record.event != "access.session_opened" {
            return None;
        }
        let get = |name: &str| {
            record
                .fields
                .iter()
                .find(|f| f.name == name)
                .map(|f| &f.value)
        };
        let extension = match get(crate::field::PROTOCOL) {
            None => "cast",
            Some(Value::Text(p)) if p == "ssh" => "cast",
            Some(Value::Text(p)) if p == "rdp" => "mkv",
            // Its images too, in an isolated browser (ADR-0013).
            Some(Value::Text(p)) if p == "web" => match get(crate::field::ISOLATED) {
                Some(Value::Bool(true)) => "mkv",
                _ => "jsonl",
            },
            Some(_) => return None,
        };
        let session = match get(crate::field::ACCESS_SESSION)? {
            Value::Uuid(u) => *u,
            _ => return None,
        };
        let max_session_secs = match get(crate::field::MAX_SESSION_SECS) {
            Some(Value::U64(n)) => *n,
            _ => u64::MAX,
        };
        Some(Self {
            seq: record.seq,
            session,
            opened_ms: record.time_ms,
            max_session_secs,
            extension,
        })
    }

    /// When it ended at the latest, with `margin_ms` for the end of its
    /// transcript.
    pub fn ended_by_ms(&self, margin_ms: u64) -> u64 {
        self.opened_ms
            .saturating_add(self.max_session_secs.saturating_mul(1000))
            .saturating_add(margin_ms)
    }

    /// The file name of its transcript or recording.
    pub fn file_name(&self) -> String {
        file_name(&self.session, 1, self.extension)
    }
}

/// The format of a recorded file, as sealed or purged: its extension, and
/// whether it is one segment of several (ADR-0041).
///
/// A segment has a format of its own name, `…-segment`, that a verifier
/// older than the segments does not know: it refuses the seal
/// (`AUD-E020`), and never takes a part for the whole.
fn extension_of(format: Option<&Value>) -> Option<(&'static str, bool)> {
    match format {
        None => Some(("cast", false)),
        Some(Value::Text(f)) => match f.as_str() {
            "asciicast" => Some(("cast", false)),
            "mkv" | "mkv-web" => Some(("mkv", false)),
            "web-jsonl" => Some(("jsonl", false)),
            "asciicast-segment" => Some(("cast", true)),
            "mkv-segment" | "mkv-web-segment" => Some(("mkv", true)),
            "web-jsonl-segment" => Some(("jsonl", true)),
            _ => None,
        },
        Some(_) => None,
    }
}

/// The number of the segment of a record: 1 for a recording in one file.
fn segment_of(field: Option<&Value>, segmented: bool) -> Option<u16> {
    match (field, segmented) {
        (None, false) => Some(1),
        (Some(Value::U64(n)), true) => u16::try_from(*n).ok().filter(|n| *n > 0),
        _ => None,
    }
}

/// The file name of a segment of the transcript of `session`:
/// `<uuid>.<extension>` for the first one, then `<uuid>.<n>.<extension>`.
pub(crate) fn file_name(session: &[u8; 16], segment: u16, extension: &str) -> String {
    let number = if segment == 1 {
        String::new()
    } else {
        format!(".{segment}")
    };
    let h = |range: std::ops::Range<usize>| {
        session[range].iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
    };
    format!(
        "{}-{}-{}-{}-{}{number}.{extension}",
        h(0..4),
        h(4..6),
        h(6..8),
        h(8..10),
        h(10..16)
    )
}

/// A transcript seal read from a `transcript.sealed` record (ADR-0016).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptSeal {
    /// Seq of the record.
    pub seq: u64,
    /// The access session, which names the file (`<uuid>.cast`).
    pub session: [u8; 16],
    /// Size and SHA-256 of the file; `None` when the core wrote no file
    /// (it could not be created, or was gone): the file must then be
    /// absent.
    pub digest: Option<(u64, [u8; 32])>,
    /// Ended by its end frame.
    pub complete: bool,
    /// Why it is incomplete.
    pub code: Option<String>,
    /// Extension of its file: `cast`, or `mkv` for an RDP recording
    /// (`format`, ADR-0023).
    pub extension: &'static str,
    /// Its rank among the files of the recording, from 1 (ADR-0041).
    pub segment: u16,
    /// The last file of the recording.
    pub last: bool,
    /// Time of the record, Unix milliseconds.
    pub time_ms: u64,
}

/// The purge of a sealed transcript or recording, read from a
/// `recording.purged` record (ADR-0033): it names the session and repeats
/// the size and SHA-256 of the seal. A malformed one is ignored: it then
/// excuses no absence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptPurge {
    /// Seq of the record.
    pub seq: u64,
    /// The access session.
    pub session: [u8; 16],
    /// Size and SHA-256 of the purged file, as sealed.
    pub digest: (u64, [u8; 32]),
    /// Extension of its file.
    pub extension: &'static str,
    /// Its rank among the files of the recording, from 1.
    pub segment: u16,
}

impl TranscriptPurge {
    /// The purge carried by `record`, if it is a well-formed
    /// `recording.purged` record.
    fn of(record: &Record) -> Option<Self> {
        if record.event != "recording.purged" {
            return None;
        }
        let get = |name: &str| {
            record
                .fields
                .iter()
                .find(|f| f.name == name)
                .map(|f| &f.value)
        };
        let session = match get(crate::field::ACCESS_SESSION)? {
            Value::Uuid(u) => *u,
            _ => return None,
        };
        let digest = match (get(crate::field::SIZE)?, get(crate::field::SHA256)?) {
            (Value::U64(size), Value::Bytes(b)) => {
                (*size, <[u8; 32]>::try_from(b.as_slice()).ok()?)
            }
            _ => return None,
        };
        let (extension, segmented) = extension_of(get(crate::field::FORMAT))?;
        Some(Self {
            seq: record.seq,
            session,
            digest,
            extension,
            segment: segment_of(get(crate::field::SEGMENT), segmented)?,
        })
    }

    /// Whether it purges the file of `seal`: same session, same file, same
    /// digest, after the seal.
    pub fn purges(&self, seal: &TranscriptSeal) -> bool {
        self.session == seal.session
            && self.segment == seal.segment
            && self.extension == seal.extension
            && seal.digest == Some(self.digest)
            && self.seq > seal.seq
    }
}

impl TranscriptSeal {
    /// The seal carried by `record`, if it is a well-formed
    /// `transcript.sealed` record.
    fn of(record: &Record) -> Option<Self> {
        if record.event != "transcript.sealed" {
            return None;
        }
        let get = |name: &str| {
            record
                .fields
                .iter()
                .find(|f| f.name == name)
                .map(|f| &f.value)
        };
        let session = match get(crate::field::ACCESS_SESSION)? {
            Value::Uuid(u) => *u,
            _ => return None,
        };
        let digest = match (get(crate::field::SIZE), get(crate::field::SHA256)) {
            (Some(Value::U64(size)), Some(Value::Bytes(b))) => {
                Some((*size, <[u8; 32]>::try_from(b.as_slice()).ok()?))
            }
            (None, None) => None,
            _ => return None,
        };
        let complete = matches!(get(crate::field::COMPLETE), Some(Value::Bool(true)));
        let code = match get(crate::field::CODE) {
            Some(Value::Text(t)) => Some(t.clone()),
            _ => None,
        };
        let (extension, segmented) = extension_of(get(crate::field::FORMAT))?;
        let last = match (get(crate::field::FINAL), segmented) {
            (None, false) => true,
            (Some(Value::Bool(last)), true) => *last,
            _ => return None,
        };
        // Only the last file of a recording can hold its end.
        if complete && !last {
            return None;
        }
        Some(Self {
            seq: record.seq,
            session,
            digest,
            complete,
            code,
            extension,
            segment: segment_of(get(crate::field::SEGMENT), segmented)?,
            last,
            time_ms: record.time_ms,
        })
    }

    /// The file name of the transcript: `<uuid>.cast` or `<uuid>.mkv`,
    /// `<uuid>.2.cast` for its second segment.
    pub fn file_name(&self) -> String {
        file_name(&self.session, self.segment, self.extension)
    }

    /// Why this seal cannot come after `previous`, the one before it for
    /// the same session, if it cannot.
    pub(crate) fn after(&self, previous: &Self) -> Result<(), &'static str> {
        if previous.last {
            Err("second sceau pour la même session")
        } else if previous.segment.checked_add(1) != Some(self.segment) {
            Err("segments d'une même session dans le désordre")
        } else if previous.extension != self.extension {
            Err("segments d'une même session de formats différents")
        } else {
            Ok(())
        }
    }
}

impl Finding {
    /// The stable code, e.g. `AUD-E007`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid { error, .. } => error.code(),
            Self::ChainId { .. } => "AUD-E005",
            Self::Sequence { .. } => "AUD-E006",
            Self::HashLink { .. } => "AUD-E007",
            Self::HeadMismatch { .. } => "AUD-E011",
            Self::HeadSequence { .. } => "AUD-E012",
            Self::HeadDowngrade { .. } => "AUD-E029",
            Self::External { .. } => "AUD-E013",
            Self::NoAnchor { .. } => "AUD-E014",
            Self::UncoveredTail { .. } => "AUD-W001",
            Self::ClockBackwards { .. } => "AUD-W002",
            Self::HeadGap { .. } => "AUD-W003",
            Self::StaleHead { .. } => "AUD-W004",
            Self::TranscriptMissing { .. } => "AUD-E017",
            Self::TranscriptAltered { .. } => "AUD-E018",
            Self::TranscriptUnsealed { .. } => "AUD-W005",
            Self::TranscriptIncomplete { .. } => "AUD-W006",
            Self::TranscriptNeverSealed { .. } => "AUD-E019",
            Self::TranscriptPending { .. } => "AUD-W007",
            Self::TranscriptSealInvalid { .. } => "AUD-E020",
            Self::TranscriptSealUncovered { .. } => "AUD-W008",
            Self::TranscriptStartsBefore { .. } => "AUD-W013",
            Self::TimestampInvalid { .. } => "AUD-E021",
            Self::TimestampBeforeHead { .. } => "AUD-W009",
            Self::TranscriptPurgeUncovered { .. } => "AUD-W010",
            Self::TranscriptPurgedPresent { .. } => "AUD-W011",
            Self::Epoch { .. } => "AUD-E023",
        }
    }

    /// Error or warning.
    pub fn severity(&self) -> Severity {
        match self {
            Self::UncoveredTail { .. }
            | Self::ClockBackwards { .. }
            | Self::HeadGap { .. }
            | Self::StaleHead { .. }
            | Self::TranscriptUnsealed { .. }
            | Self::TranscriptIncomplete { .. }
            | Self::TranscriptPending { .. }
            | Self::TranscriptSealUncovered { .. }
            | Self::TranscriptStartsBefore { .. }
            | Self::TimestampBeforeHead { .. }
            | Self::TranscriptPurgeUncovered { .. }
            | Self::TranscriptPurgedPresent { .. } => Severity::Warning,
            _ => Severity::Error,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.code();
        match self {
            Self::Invalid {
                seq: Some(seq),
                error,
            } => {
                write!(f, "{error} (enregistrement attendu n° {seq})")
            }
            Self::Invalid { seq: None, error } => write!(f, "{error}"),
            Self::ChainId { expected, got } => write!(
                f,
                "[{code}] élément d'une autre chaîne : {got} au lieu de {expected}"
            ),
            Self::Sequence { expected, got } => write!(
                f,
                "[{code}] numéro d'enregistrement inattendu : {got} au lieu de {expected} \
                 (suppression, réordonnancement ou doublon)"
            ),
            Self::HashLink { seq } => write!(
                f,
                "[{code}] chaînage rompu : l'enregistrement n° {seq} ne référence pas le hash \
                 de l'enregistrement qui le précède"
            ),
            Self::HeadMismatch {
                head_no,
                record_seq,
                tip_seq: Some(tip),
            } => write!(
                f,
                "[{code}] la tête n° {head_no} couvre l'enregistrement n° {record_seq}, qui ne \
                 correspond pas à l'enregistrement n° {tip} lu juste avant"
            ),
            Self::HeadMismatch {
                head_no,
                record_seq,
                tip_seq: None,
            } => write!(
                f,
                "[{code}] la tête n° {head_no} couvre l'enregistrement n° {record_seq}, mais \
                 aucun enregistrement ne la précède"
            ),
            Self::HeadSequence { expected, got } => write!(
                f,
                "[{code}] suite des têtes rompue : tête n° {got} au lieu de la n° {expected}, ou \
                 hash de la tête précédente différent (tête supprimée ou rejouée)"
            ),
            Self::HeadDowngrade { head_no } => write!(
                f,
                "[{code}] la tête n° {head_no} est signée par ECDSA P-256 seul après une tête en \
                 double signature : retour refusé, l'ancienne clé ne signe plus cette chaîne"
            ),
            Self::External {
                head_no,
                record_seq,
                fork: true,
            } => write!(
                f,
                "[{code}] divergence avec la tête externe n° {head_no} : l'enregistrement \
                 n° {record_seq} de l'export a un autre hash"
            ),
            Self::External {
                head_no,
                record_seq,
                fork: false,
            } => write!(
                f,
                "[{code}] troncature : la tête externe n° {head_no} couvre l'enregistrement \
                 n° {record_seq}, absent de l'export"
            ),
            Self::NoAnchor { first_seq } => write!(
                f,
                "[{code}] export partiel commençant à l'enregistrement n° {first_seq} sans tête \
                 d'ancrage de confiance qui le précède directement"
            ),
            Self::TranscriptMissing { file, seq } => write!(
                f,
                "[{code}] transcript {file} scellé par l'enregistrement n° {seq}, absent du \
                 répertoire"
            ),
            Self::TranscriptAltered { file, seq } => write!(
                f,
                "[{code}] transcript {file} différent de son sceau (enregistrement n° {seq}) : \
                 taille ou SHA-256"
            ),
            Self::TranscriptSealInvalid { seq, why } => write!(
                f,
                "[{code}] sceau de transcript invalide à l'enregistrement n° {seq} : {why}"
            ),
            Self::TranscriptNeverSealed { file, seq } => write!(
                f,
                "[{code}] session SSH ouverte (enregistrement n° {seq}) sans transcript scellé \
                 dans l'export, alors qu'elle était forcément terminée : {file}"
            ),
            Self::TimestampInvalid { seq, why } => write!(
                f,
                "[{code}] horodatage invalide à l'enregistrement n° {seq} : {why}"
            ),
            _ => self.fmt_warning(f, code),
        }
    }
}

impl Finding {
    fn fmt_warning(&self, f: &mut fmt::Formatter<'_>, code: &str) -> fmt::Result {
        match self {
            Self::UncoveredTail { count } => write!(
                f,
                "[{code}] {count} enregistrement(s) en fin de chaîne, après la dernière tête : \
                 non couverts par une signature"
            ),
            Self::ClockBackwards {
                seq,
                previous_ms,
                time_ms,
            } => write!(
                f,
                "[{code}] l'horloge recule à l'enregistrement n° {seq} : {time_ms} ms après \
                 {previous_ms} ms, au-delà de la tolérance"
            ),
            Self::HeadGap {
                head_no,
                gap_secs,
                allowed_secs,
            } => write!(
                f,
                "[{code}] {gap_secs} s entre la tête n° {head_no} et la précédente, plus que le \
                 battement et la tolérance ({allowed_secs} s)"
            ),
            Self::StaleHead {
                head_no,
                age_secs,
                allowed_secs,
            } => write!(
                f,
                "[{code}] la dernière tête (n° {head_no}) a {age_secs} s au moment de l'export, \
                 plus que deux battements ({allowed_secs} s) : fin de chaîne peut-être tronquée"
            ),
            Self::TranscriptUnsealed { file } => write!(
                f,
                "[{code}] transcript {file} sans sceau dans l'export (pas encore scellé, scellé \
                 hors de l'export, ou ajouté)"
            ),
            Self::TranscriptIncomplete {
                file,
                seq,
                code: why,
            } => write!(
                f,
                "[{code}] transcript {file} scellé incomplet (enregistrement n° {seq}, {why}) : \
                 intact, mais la session n'y est peut-être pas en entier"
            ),
            Self::TranscriptSealUncovered { file, seq } => write!(
                f,
                "[{code}] sceau du transcript {file} (enregistrement n° {seq}) non couvert par \
                 une tête signée : attendre la tête suivante et réexporter"
            ),
            Self::TranscriptStartsBefore { file, seq } => write!(
                f,
                "[{code}] segment {file} (enregistrement n° {seq}) : les segments précédents sont \
                 scellés avant le début de l'export, leurs fichiers ne sont pas vérifiés ; vérifier \
                 aussi l'export de l'époque précédente"
            ),
            Self::TranscriptPending { file, seq } => write!(
                f,
                "[{code}] session SSH ouverte (enregistrement n° {seq}) sans transcript scellé \
                 dans l'export, peut-être encore en cours à l'export : {file}"
            ),
            Self::TimestampBeforeHead {
                seq,
                head_no,
                ahead_ms,
            } => write!(
                f,
                "[{code}] la tête n° {head_no} est horodatée (enregistrement n° {seq}) \
                 {ahead_ms} ms avant l'heure qu'elle porte : horloge du core en avance"
            ),
            Self::TranscriptPurgeUncovered { file, seq } => write!(
                f,
                "[{code}] transcript {file} purgé (enregistrement n° {seq}) : purge non couverte \
                 par une tête signée ; attendre la tête suivante et réexporter"
            ),
            Self::TranscriptPurgedPresent { file, seq } => write!(
                f,
                "[{code}] transcript {file} purgé (enregistrement n° {seq}) mais encore présent \
                 dans le répertoire : suppression échouée ou pas encore faite"
            ),
            Self::Epoch {
                seq: Some(seq),
                why,
            } => write!(
                f,
                "[{code}] époques rompues à l'enregistrement n° {seq} : {why}"
            ),
            Self::Epoch { seq: None, why } => {
                write!(f, "[{code}] enchaînement des époques rompu : {why}")
            }
            // Other errors are written by `Display::fmt`.
            _ => write!(f, "[{code}]"),
        }
    }
}

/// Verification options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The trusted certificates of the time-stamping authorities: every
    /// `audit.head_timestamped` token is then verified (`AUD-E021`).
    /// Without them, tokens are counted, not verified.
    pub tsa: Option<ostena_crypto::tsp::TsaTrust>,
    /// Heads kept outside the core (noted by an administrator, sent to a
    /// second system): each must verify, and the export must contain its
    /// record with the same hash, otherwise `AUD-E013`.
    pub external_heads: Vec<Head>,
    /// Accepted backward step of the clock between two records, ms.
    pub clock_tolerance_ms: u64,
    /// Accepted delay of a head beyond its heartbeat, seconds.
    pub head_gap_tolerance_secs: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            tsa: None,
            external_heads: Vec::new(),
            clock_tolerance_ms: 5_000,
            head_gap_tolerance_secs: 60,
        }
    }
}

/// Result of a verification.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Records read.
    pub records: u64,
    /// Heads read, the anchor included.
    pub heads: u64,
    /// First record seq.
    pub first_seq: Option<u64>,
    /// Last record seq.
    pub last_seq: Option<u64>,
    /// Last record seq covered by a valid head.
    pub covered_seq: Option<u64>,
    /// Findings, in order, at most [`MAX_FINDINGS`].
    pub findings: Vec<Finding>,
    /// Errors found, beyond the cap included.
    pub errors: u64,
    /// Warnings found, beyond the cap included.
    pub warnings: u64,
    /// The transcript seals of the export, in chain order, for
    /// [`crate::transcripts::check`].
    pub transcripts: Vec<TranscriptSeal>,
    /// The SSH sessions opened in the export, in chain order, for
    /// [`crate::transcripts::check`].
    pub ssh_sessions: Vec<SshSession>,
    /// The purges of transcripts and recordings in the export, in chain
    /// order, for [`crate::transcripts::check`] (ADR-0033).
    pub purges: Vec<TranscriptPurge>,
    /// Transcripts sealed in the export, absent from the directory and
    /// purged by a matching `recording.purged` record: not a break.
    pub transcripts_purged: u64,
    /// Time of the export, Unix milliseconds, when known.
    pub export_time_ms: Option<u64>,
    /// `audit.head_timestamped` records read.
    pub timestamps: u64,
    /// Those whose token verified against the trusted authorities.
    pub timestamps_verified: u64,
    /// The last head whose time-stamp verified, and its `genTime` (Unix
    /// ms): the chain up to this head existed then.
    pub last_timestamp: Option<(u64, u64)>,
    /// The chain read.
    pub chain_id: Option<ChainId>,
    /// The anchor of a partial export: number and hash of the head.
    pub anchor: Option<(u64, Digest)>,
    /// The epoch started by the first record after the anchor (ADR-0034).
    pub epoch_started: Option<EpochStart>,
    /// The last epoch closed in the export and sealed by its closing head.
    pub epoch_closed: Option<EpochClose>,
    /// Whether the export ends on that closed epoch: its last record is
    /// the `audit.epoch_closed`, covered by the closing head.
    pub ends_closed: bool,
}

impl Report {
    /// Adds a finding found outside the chain (transcripts).
    pub fn add(&mut self, finding: Finding) {
        match finding.severity() {
            Severity::Error => self.errors += 1,
            Severity::Warning => self.warnings += 1,
        }
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(finding);
        }
    }

    /// 0: intact and covered; 1: at least one error; 2: warnings only.
    pub fn exit_code(&self) -> u8 {
        if self.errors > 0 {
            1
        } else if self.warnings > 0 {
            2
        } else {
            0
        }
    }

    /// Whether a finding with this code was kept.
    pub fn has(&self, code: &str) -> bool {
        self.findings.iter().any(|f| f.code() == code)
    }

    /// Findings beyond the cap, not kept.
    pub fn dropped(&self) -> u64 {
        (self.errors + self.warnings).saturating_sub(self.findings.len() as u64)
    }
}

/// The last valid head read.
#[derive(Debug, Clone, Copy)]
struct LastHead {
    head_no: u64,
    hash: Digest,
    time_ms: u64,
    heartbeat_secs: u32,
    /// It covers a record that announces that no head follows for a time.
    quiet: bool,
    /// Its signature is hybrid: every later one must be.
    hybrid: bool,
}

/// Whether `event` announces that the signer has no key any more: a vault
/// sealed or stopped signs nothing until it is opened (ADR-0038, section
/// 9). The next head may come late without `AUD-W003`; `AUD-W004` stays,
/// because a chain cut there would look the same.
fn silences(event: &str) -> bool {
    [EventKind::VaultSealed, EventKind::VaultStopped]
        .iter()
        .any(|k| k.name() == event)
}

#[derive(Debug, Clone)]
struct External {
    head: Head,
    seen: bool,
}

/// Streaming verifier. Push the optional anchor, then records and heads in
/// chain order, then call [`Verifier::finish`].
#[derive(Debug)]
pub struct Verifier {
    keys: TrustedKeys,
    clock_tolerance_ms: u64,
    head_gap_tolerance_secs: u64,
    external: Vec<External>,
    chain_id: Option<ChainId>,
    expected_first: Option<u64>,
    /// Seq and hash of the last record read, or of the anchor.
    tip: Option<(u64, Digest)>,
    /// The last record read [`silences`] the signer.
    tip_silences: bool,
    anchored: bool,
    last_time_ms: Option<u64>,
    last_head: Option<LastHead>,
    records: u64,
    heads: u64,
    first_seq: Option<u64>,
    last_seq: Option<u64>,
    covered_seq: Option<u64>,
    findings: Vec<Finding>,
    errors: u64,
    warnings: u64,
    transcripts: Vec<TranscriptSeal>,
    /// The last seal of each session, its rank in `transcripts`: only the
    /// next segment may come after it.
    sealed_sessions: std::collections::HashMap<[u8; 16], usize>,
    ssh_sessions: Vec<SshSession>,
    purges: Vec<TranscriptPurge>,
    tsa: Option<ostena_crypto::tsp::TsaTrust>,
    /// The last heads read: number, hash, time.
    recent_heads: std::collections::VecDeque<(u64, Digest, u64)>,
    timestamps: u64,
    timestamps_verified: u64,
    last_timestamp: Option<(u64, u64)>,
    anchor_head: Option<(u64, Digest)>,
    epochs: EpochTracker,
}

impl Verifier {
    /// A verifier trusting `keys`. External heads that do not verify are
    /// reported and ignored.
    pub fn new(keys: TrustedKeys, options: Options) -> Self {
        let mut verifier = Self {
            keys,
            clock_tolerance_ms: options.clock_tolerance_ms,
            head_gap_tolerance_secs: options.head_gap_tolerance_secs,
            external: Vec::with_capacity(options.external_heads.len()),
            chain_id: None,
            expected_first: None,
            tip: None,
            tip_silences: false,
            anchored: false,
            last_time_ms: None,
            last_head: None,
            records: 0,
            heads: 0,
            first_seq: None,
            last_seq: None,
            covered_seq: None,
            findings: Vec::new(),
            errors: 0,
            warnings: 0,
            transcripts: Vec::new(),
            sealed_sessions: std::collections::HashMap::new(),
            ssh_sessions: Vec::new(),
            purges: Vec::new(),
            tsa: options.tsa,
            recent_heads: std::collections::VecDeque::with_capacity(RECENT_HEADS),
            timestamps: 0,
            timestamps_verified: 0,
            last_timestamp: None,
            anchor_head: None,
            epochs: EpochTracker::default(),
        };
        for head in options.external_heads {
            match head.verify(&verifier.keys) {
                Ok(()) => verifier.external.push(External { head, seen: false }),
                Err(error) => verifier.report(Finding::Invalid { seq: None, error }),
            }
        }
        verifier
    }

    /// Declares the chain and the first seq expected (from an export
    /// header). Optional: otherwise the first record sets the chain.
    pub fn expect(&mut self, chain_id: ChainId, first_seq: u64) {
        self.chain_id = Some(chain_id);
        self.expected_first = Some(first_seq);
    }

    /// Reports an element that could not even be decoded where the caller
    /// read it (a head stored in a database): an [`Finding::Invalid`] error;
    /// the state of the verifier is unchanged.
    pub fn push_malformed(&mut self, seq: Option<u64>, error: AuditError) {
        self.report(Finding::Invalid { seq, error });
    }

    fn report(&mut self, finding: Finding) {
        match finding.severity() {
            Severity::Error => self.errors += 1,
            Severity::Warning => self.warnings += 1,
        }
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(finding);
        }
    }

    /// Reports `finding`, keeping the first error of the current push.
    fn flag(&mut self, first: &mut Option<Finding>, finding: Finding) {
        if first.is_none() && finding.severity() == Severity::Error {
            *first = Some(finding.clone());
        }
        self.report(finding);
    }

    /// Checks the chain of a record or head; adopts it if none is known.
    fn check_chain(&mut self, first: &mut Option<Finding>, got: ChainId) {
        match self.chain_id {
            Some(expected) if expected != got => {
                self.flag(first, Finding::ChainId { expected, got });
            }
            Some(_) => {}
            None => self.chain_id = Some(got),
        }
    }

    fn check_external(&mut self, first: &mut Option<Finding>, seq: u64, hash: &Digest) {
        let mut forks = Vec::new();
        for external in self
            .external
            .iter_mut()
            .filter(|e| e.head.record_seq() == seq)
        {
            external.seen = true;
            if external.head.record_hash() != *hash {
                forks.push(external.head.head_no());
            }
        }
        for head_no in forks {
            self.flag(
                first,
                Finding::External {
                    head_no,
                    record_seq: seq,
                    fork: true,
                },
            );
        }
    }

    /// Sets the trusted starting point of a partial export: head N, with
    /// `record_seq + 1` equal to the first seq. Must come before any record.
    ///
    /// # Errors
    ///
    /// The finding that makes the anchor unusable (also kept in the report).
    pub fn anchor(&mut self, head: &Head) -> Result<(), Finding> {
        self.heads += 1;
        let mut first = None;
        if let Err(error) = head.verify(&self.keys) {
            self.flag(&mut first, Finding::Invalid { seq: None, error });
        } else if self.tip.is_some() || self.last_head.is_some() {
            self.flag(
                &mut first,
                Finding::Invalid {
                    seq: None,
                    error: AuditError::MalformedExport(
                        "la tête d'ancrage doit précéder tout autre élément".into(),
                    ),
                },
            );
        } else {
            self.check_chain(&mut first, head.chain_id());
            if let Some(first_seq) = self.expected_first
                && head.record_seq().checked_add(1) != Some(first_seq)
            {
                self.flag(&mut first, Finding::NoAnchor { first_seq });
            }
        }
        if let Some(finding) = first {
            return Err(finding);
        }
        self.anchored = true;
        self.anchor_head = Some((head.head_no(), head.hash()));
        self.tip = Some((head.record_seq(), head.record_hash()));
        self.covered_seq = Some(head.record_seq());
        self.last_head = Some(LastHead {
            head_no: head.head_no(),
            hash: head.hash(),
            time_ms: head.time_ms(),
            heartbeat_secs: head.heartbeat_secs(),
            quiet: false,
            hybrid: head.is_hybrid(),
        });
        self.remember_head(head);
        let mut ignored = None;
        self.check_external(&mut ignored, head.record_seq(), &head.record_hash());
        Ok(())
    }

    /// Keeps the SSH sessions opened and the transcript seals of the export
    /// (ADR-0016); a malformed seal, or a second one for a session that is
    /// not its next segment (ADR-0041), is an error (`AUD-E020`).
    fn collect_transcripts(&mut self, first: &mut Option<Finding>, record: &Record) {
        if record.event == "transcript.sealed" {
            let why = match TranscriptSeal::of(record) {
                Some(seal) => {
                    let previous = self
                        .sealed_sessions
                        .get(&seal.session)
                        .and_then(|i| self.transcripts.get(*i));
                    let ordered = match previous {
                        Some(previous) => seal.after(previous),
                        // Sealed before this export, unless it is whole.
                        None if seal.segment > 1 && !self.anchored => {
                            Err("segment sans les précédents")
                        }
                        None => Ok(()),
                    };
                    match ordered {
                        Ok(()) => {
                            self.sealed_sessions
                                .insert(seal.session, self.transcripts.len());
                            self.transcripts.push(seal);
                            return;
                        }
                        Err(why) => why,
                    }
                }
                None => "champs absents ou mal formés",
            };
            self.flag(
                first,
                Finding::TranscriptSealInvalid {
                    seq: record.seq,
                    why,
                },
            );
        } else if let Some(opened) = SshSession::of(record) {
            self.ssh_sessions.push(opened);
        } else if let Some(purge) = TranscriptPurge::of(record) {
            self.purges.push(purge);
        }
    }

    fn remember_head(&mut self, head: &Head) {
        if self.recent_heads.len() == RECENT_HEADS {
            self.recent_heads.pop_front();
        }
        self.recent_heads
            .push_back((head.head_no(), head.hash(), head.time_ms()));
    }

    /// Checks an `audit.head_timestamped` record: well formed, naming a
    /// head already read with its hash (when still remembered), and, with
    /// trusted authorities, a token that stamps that hash at the time
    /// recorded (`AUD-E021`); a stamp before the time of its head is
    /// `AUD-W009`.
    fn check_timestamp(&mut self, first: &mut Option<Finding>, record: &Record) {
        let Some(parsed) = Stamped::of(record) else {
            return;
        };
        self.timestamps += 1;
        let invalid = |why: String| Finding::TimestampInvalid {
            seq: record.seq,
            why,
        };
        let stamped = match parsed {
            Ok(stamped) => stamped,
            Err(why) => return self.flag(first, invalid(why.into())),
        };
        let known = self
            .recent_heads
            .iter()
            .find(|(no, _, _)| *no == stamped.head_no)
            .copied();
        match known {
            Some((_, hash, _)) if hash != stamped.head_hash => {
                return self.flag(
                    first,
                    invalid(format!(
                        "hash différent de celui de la tête n° {}",
                        stamped.head_no
                    )),
                );
            }
            None if self
                .last_head
                .is_none_or(|last| stamped.head_no > last.head_no) =>
            {
                return self.flag(
                    first,
                    invalid(format!(
                        "la tête n° {} n'a pas encore été lue",
                        stamped.head_no
                    )),
                );
            }
            _ => {}
        }
        let Some(trust) = &self.tsa else {
            return;
        };
        match stamped.verify(trust) {
            Err(e) => self.flag(first, invalid(e.to_string())),
            Ok(stamp) => {
                self.timestamps_verified += 1;
                if self
                    .last_timestamp
                    .is_none_or(|(no, _)| stamped.head_no >= no)
                {
                    self.last_timestamp = Some((stamped.head_no, stamp.gen_time_ms));
                }
                if let Some((_, _, head_ms)) = known {
                    let tolerance = self
                        .clock_tolerance_ms
                        .saturating_add(stamp.accuracy_ms.unwrap_or(0));
                    if stamp.gen_time_ms.saturating_add(tolerance) < head_ms {
                        self.flag(
                            first,
                            Finding::TimestampBeforeHead {
                                seq: record.seq,
                                head_no: stamped.head_no,
                                ahead_ms: head_ms - stamp.gen_time_ms,
                            },
                        );
                    }
                }
            }
        }
    }

    /// Checks the next record and returns its hash.
    ///
    /// # Errors
    ///
    /// The first error found on this record (every finding is also kept in
    /// the report). Verification goes on with the next record.
    pub fn push_record(&mut self, body: &[u8]) -> Result<Digest, Finding> {
        let hash = record_hash(body);
        let expected = self
            .tip
            .map(|(seq, _)| seq.saturating_add(1))
            .or(self.expected_first);
        let mut first = None;
        self.tip_silences = false;
        let seq = match Record::decode(body) {
            Err(error) => {
                self.flag(
                    &mut first,
                    Finding::Invalid {
                        seq: expected,
                        error,
                    },
                );
                // Assume it holds the expected place: the next record then
                // shows whether the chain goes on.
                expected.unwrap_or(1)
            }
            Ok(record) => {
                self.check_chain(&mut first, record.chain_id);
                if let (Some((_, prev)), Some(expected)) = (self.tip, expected) {
                    if record.seq != expected {
                        self.flag(
                            &mut first,
                            Finding::Sequence {
                                expected,
                                got: record.seq,
                            },
                        );
                    }
                    if record.prev_hash != prev {
                        self.flag(&mut first, Finding::HashLink { seq: record.seq });
                    }
                } else {
                    // First record, no trusted anchor.
                    if let Some(expected) = expected
                        && record.seq != expected
                    {
                        self.flag(
                            &mut first,
                            Finding::Sequence {
                                expected,
                                got: record.seq,
                            },
                        );
                    }
                    if record.seq != 1 {
                        self.flag(
                            &mut first,
                            Finding::NoAnchor {
                                first_seq: record.seq,
                            },
                        );
                    } else if record.prev_hash != ZERO_DIGEST {
                        self.flag(&mut first, Finding::HashLink { seq: 1 });
                    }
                }
                if let Some(previous_ms) = self.last_time_ms
                    && record.time_ms.saturating_add(self.clock_tolerance_ms) < previous_ms
                {
                    self.flag(
                        &mut first,
                        Finding::ClockBackwards {
                            seq: record.seq,
                            previous_ms,
                            time_ms: record.time_ms,
                        },
                    );
                }
                self.last_time_ms = Some(record.time_ms);
                self.tip_silences = silences(&record.event);
                self.check_external(&mut first, record.seq, &hash);
                self.collect_transcripts(&mut first, &record);
                self.check_timestamp(&mut first, &record);
                let after_anchor = if self.records == 0 {
                    self.anchor_head
                } else {
                    None
                };
                for finding in self.epochs.record(&record, after_anchor) {
                    self.flag(&mut first, finding);
                }
                record.seq
            }
        };
        self.records += 1;
        self.first_seq.get_or_insert(seq);
        self.last_seq = Some(seq);
        self.tip = Some((seq, hash));
        first.map_or(Ok(hash), Err)
    }

    /// Checks a head read after the record it covers.
    ///
    /// # Errors
    ///
    /// The first error found on this head (every finding is also kept in the
    /// report). An invalid signature leaves the verifier state unchanged.
    pub fn push_head(&mut self, head: &Head) -> Result<(), Finding> {
        self.heads += 1;
        let mut first = None;
        if let Err(error) = head.verify(&self.keys) {
            self.flag(&mut first, Finding::Invalid { seq: None, error });
            return first.map_or(Ok(()), Err);
        }
        self.check_chain(&mut first, head.chain_id());
        let matches_tip = self
            .tip
            .is_some_and(|(seq, hash)| seq == head.record_seq() && hash == head.record_hash());
        if !matches_tip {
            self.flag(
                &mut first,
                Finding::HeadMismatch {
                    head_no: head.head_no(),
                    record_seq: head.record_seq(),
                    tip_seq: self.tip.map(|(seq, _)| seq),
                },
            );
        }
        match self.last_head {
            Some(previous) => {
                let expected = previous.head_no.saturating_add(1);
                if head.head_no() != expected || head.prev_head_hash() != previous.hash {
                    self.flag(
                        &mut first,
                        Finding::HeadSequence {
                            expected,
                            got: head.head_no(),
                        },
                    );
                }
                if previous.hybrid && !head.is_hybrid() {
                    self.flag(
                        &mut first,
                        Finding::HeadDowngrade {
                            head_no: head.head_no(),
                        },
                    );
                }
                let allowed_secs =
                    u64::from(previous.heartbeat_secs).saturating_add(self.head_gap_tolerance_secs);
                let gap_ms = head.time_ms().saturating_sub(previous.time_ms);
                if !previous.quiet && gap_ms > allowed_secs.saturating_mul(1000) {
                    self.flag(
                        &mut first,
                        Finding::HeadGap {
                            head_no: head.head_no(),
                            gap_secs: gap_ms / 1000,
                            allowed_secs,
                        },
                    );
                }
                if head.time_ms().saturating_add(self.clock_tolerance_ms) < previous.time_ms {
                    self.flag(
                        &mut first,
                        Finding::ClockBackwards {
                            seq: head.record_seq(),
                            previous_ms: previous.time_ms,
                            time_ms: head.time_ms(),
                        },
                    );
                }
            }
            // A full export starts with head 1; a partial one without
            // anchor is already reported (AUD-E014).
            None if !self.anchored && self.first_seq == Some(1) && head.head_no() != 1 => {
                self.flag(
                    &mut first,
                    Finding::HeadSequence {
                        expected: 1,
                        got: head.head_no(),
                    },
                );
            }
            None => {}
        }
        self.last_head = Some(LastHead {
            head_no: head.head_no(),
            hash: head.hash(),
            time_ms: head.time_ms(),
            heartbeat_secs: head.heartbeat_secs(),
            quiet: matches_tip && self.tip_silences,
            // Once hybrid, always hybrid: a second classical head is
            // refused like the first.
            hybrid: head.is_hybrid() || self.last_head.is_some_and(|h| h.hybrid),
        });
        self.remember_head(head);
        if matches_tip {
            self.covered_seq = Some(head.record_seq());
            self.epochs
                .head(head.record_seq(), head.head_no(), head.hash());
        }
        first.map_or(Ok(()), Err)
    }

    /// Ends the verification. `export_time_ms`, when known, checks that the
    /// last head is fresh (`AUD-W004`).
    pub fn finish(mut self, export_time_ms: Option<u64>) -> Report {
        if let (Some(first), Some(last)) = (self.first_seq, self.last_seq) {
            let covered = self.covered_seq.unwrap_or(first.saturating_sub(1));
            if last > covered {
                self.report(Finding::UncoveredTail {
                    count: last - covered,
                });
            }
        }
        let ends_closed = self.epochs.ends_closed(self.last_seq);
        // A closed epoch is exported long after its closing head: its age
        // says nothing of a truncation (ADR-0034).
        if let (Some(now), Some(head), false) = (export_time_ms, self.last_head, ends_closed) {
            let allowed_secs = u64::from(head.heartbeat_secs).saturating_mul(2);
            let age_ms = now.saturating_sub(head.time_ms);
            if age_ms > allowed_secs.saturating_mul(1000) {
                self.report(Finding::StaleHead {
                    head_no: head.head_no,
                    age_secs: age_ms / 1000,
                    allowed_secs,
                });
            }
        }
        let external = std::mem::take(&mut self.external);
        for e in external {
            if let Some(expected) = self.chain_id
                && e.head.chain_id() != expected
            {
                self.report(Finding::ChainId {
                    expected,
                    got: e.head.chain_id(),
                });
                continue;
            }
            if e.seen {
                continue;
            }
            let record_seq = e.head.record_seq();
            // Before the start of a partial export (and not its anchor):
            // nothing to compare.
            if self
                .first_seq
                .is_some_and(|first| record_seq.saturating_add(1) < first)
            {
                continue;
            }
            let fork = self.last_seq.is_some_and(|last| record_seq <= last);
            self.report(Finding::External {
                head_no: e.head.head_no(),
                record_seq,
                fork,
            });
        }
        Report {
            records: self.records,
            heads: self.heads,
            first_seq: self.first_seq,
            last_seq: self.last_seq,
            covered_seq: self.covered_seq,
            findings: self.findings,
            errors: self.errors,
            warnings: self.warnings,
            transcripts: self.transcripts,
            ssh_sessions: self.ssh_sessions,
            purges: self.purges,
            transcripts_purged: 0,
            export_time_ms,
            timestamps: self.timestamps,
            timestamps_verified: self.timestamps_verified,
            last_timestamp: self.last_timestamp,
            chain_id: self.chain_id,
            anchor: self.anchor_head,
            epoch_started: self.epochs.started,
            epoch_closed: self.epochs.closed,
            ends_closed,
        }
    }
}

/// Verifies a whole export.
///
/// A malformed or truncated export is a finding (`AUD-E004`), and
/// verification stops there.
///
/// # Errors
///
/// [`AuditError::Io`] only, when the export cannot be read.
pub fn verify_export<R: Read>(
    reader: R,
    keys: TrustedKeys,
    options: Options,
) -> Result<Report, AuditError> {
    let mut verifier = Verifier::new(keys, options);
    let mut export = match ExportReader::new(reader) {
        Ok(export) => export,
        Err(error @ AuditError::Io(_)) => return Err(error),
        Err(error) => {
            verifier.report(Finding::Invalid { seq: None, error });
            return Ok(verifier.finish(None));
        }
    };
    let first_seq = export.first_seq();
    let export_time_ms = export.export_time_ms();
    verifier.expect(export.chain_id(), first_seq);
    let mut first_frame = true;
    for frame in export.by_ref() {
        match frame {
            Ok(Frame::Head(head)) if first_frame && first_seq > 1 => {
                let _ = verifier.anchor(&head);
            }
            Ok(Frame::Head(head)) => {
                let _ = verifier.push_head(&head);
            }
            Ok(Frame::Record(body)) => {
                let _ = verifier.push_record(&body);
            }
            Ok(Frame::End { .. }) => {}
            Err(error @ AuditError::Io(_)) => return Err(error),
            Err(error) => verifier.report(Finding::Invalid { seq: None, error }),
        }
        first_frame = false;
    }
    Ok(verifier.finish(Some(export_time_ms)))
}

#[cfg(test)]
mod tests;
