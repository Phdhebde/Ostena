//! Epochs of a chain (ADR-0034).
//!
//! An epoch is a segment of the chain. The first one starts at seq 1
//! (`audit.chain_started`); the core closes the current one with an
//! `audit.epoch_closed` record at seq C, covered at once by a head, the
//! *closing head*, then opens the next one with `audit.epoch_started` at
//! seq C + 1, which names that head (number and hash). A closed epoch can
//! then be exported alone, as a partial export anchored on the closing head
//! of the previous epoch, and retired from the database: what remains
//! starts with the next epoch, anchored on its closing head.
//!
//! The verifier checks these rules inside an export (`AUD-E023`), and
//! [`link`] checks that the exports of consecutive epochs follow each
//! other.

use crate::event::{EventKind, field};
use crate::record::{Digest, Record, Value};
use crate::verify::{Finding, Report};

/// An epoch closed in an export, sealed by its closing head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochClose {
    /// Number of the epoch.
    pub epoch: u64,
    /// Its first seq, as written in `audit.epoch_closed`.
    pub first_seq: u64,
    /// Seq of the `audit.epoch_closed` record.
    pub record_seq: u64,
    /// The closing head: number.
    pub head_no: u64,
    /// The closing head: hash.
    pub head_hash: Digest,
}

/// An `audit.epoch_started` record read first after the anchor of a
/// partial export: the export starts with this epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochStart {
    /// Number of the epoch.
    pub epoch: u64,
    /// Seq of the record.
    pub seq: u64,
    /// Closing head of the previous epoch: number.
    pub head_no: u64,
    /// Closing head of the previous epoch: hash.
    pub head_hash: Digest,
}

/// The epoch records, parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EpochRecord {
    /// `audit.epoch_closed`.
    Closed {
        /// Number of the epoch.
        epoch: u64,
        /// Its first seq.
        first_seq: u64,
    },
    /// `audit.epoch_started`.
    Started {
        /// Number of the epoch.
        epoch: u64,
        /// Closing head of the previous epoch: number.
        head_no: u64,
        /// Closing head of the previous epoch: hash.
        head_hash: Digest,
    },
}

impl EpochRecord {
    /// `None` for another event; `Some(Err)` for a malformed epoch record.
    pub(crate) fn of(record: &Record) -> Option<Result<Self, &'static str>> {
        let u64_of = |name| match record.field(name) {
            Some(Value::U64(v)) if *v > 0 => Some(*v),
            _ => None,
        };
        if record.event == EventKind::AuditEpochClosed.name() {
            let parsed = match (u64_of(field::EPOCH), u64_of(field::FIRST_SEQ)) {
                (Some(epoch), Some(first_seq)) if first_seq <= record.seq => {
                    Ok(Self::Closed { epoch, first_seq })
                }
                _ => Err("audit.epoch_closed aux champs absents ou mal formés"),
            };
            return Some(parsed);
        }
        if record.event == EventKind::AuditEpochStarted.name() {
            let hash = match record.field(field::HEAD_HASH) {
                Some(Value::Bytes(b)) => <Digest>::try_from(b.as_slice()).ok(),
                _ => None,
            };
            let parsed = match (u64_of(field::EPOCH), u64_of(field::HEAD_NO), hash) {
                (Some(epoch), Some(head_no), Some(head_hash)) if epoch >= 2 => Ok(Self::Started {
                    epoch,
                    head_no,
                    head_hash,
                }),
                _ => Err("audit.epoch_started aux champs absents ou mal formés"),
            };
            return Some(parsed);
        }
        None
    }
}

/// What the verifier tracks about epochs.
#[derive(Debug, Default)]
pub(crate) struct EpochTracker {
    /// The epoch being read and its first seq, when known.
    pub(crate) current: Option<(u64, u64)>,
    /// An epoch closed by the last record read, with its closing head
    /// once read.
    pub(crate) closing: Option<Closing>,
    /// The last epoch closed and sealed by its closing head.
    pub(crate) closed: Option<EpochClose>,
    /// The epoch started by the first record after the anchor.
    pub(crate) started: Option<EpochStart>,
}

/// An epoch closed by a record, waiting for its closing head and for the
/// start of the next epoch.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Closing {
    pub(crate) epoch: u64,
    pub(crate) first_seq: u64,
    pub(crate) seq: u64,
    pub(crate) head: Option<(u64, Digest)>,
}

fn epoch_finding(seq: Option<u64>, why: impl Into<String>) -> Finding {
    Finding::Epoch {
        seq,
        why: why.into(),
    }
}

impl EpochTracker {
    /// Checks a decoded record against the epochs read so far.
    /// `first_after_anchor` is the anchor head (number, hash) when the
    /// record is the first one after it. Returns the findings (`AUD-E023`).
    pub(crate) fn record(
        &mut self,
        record: &Record,
        first_after_anchor: Option<(u64, Digest)>,
    ) -> Vec<Finding> {
        let mut out = Vec::new();
        let parsed = EpochRecord::of(record);
        if let Some(Err(why)) = parsed {
            out.push(epoch_finding(Some(record.seq), why));
        }
        let parsed = parsed.and_then(Result::ok);
        if record.seq == 1 {
            self.current = Some((1, 1));
        }
        if let Some(closing) = self.closing.take() {
            self.after_close(closing, record.seq, parsed, &mut out);
        } else if let Some(EpochRecord::Started {
            epoch,
            head_no,
            head_hash,
        }) = parsed
        {
            let start = EpochStart {
                epoch,
                seq: record.seq,
                head_no,
                head_hash,
            };
            self.start_without_close(start, first_after_anchor, &mut out);
        }
        if let Some(EpochRecord::Closed { epoch, first_seq }) = parsed {
            if let Some((current, start)) = self.current
                && (current, start) != (epoch, first_seq)
            {
                out.push(epoch_finding(
                    Some(record.seq),
                    format!(
                        "audit.epoch_closed annonce l'époque n° {epoch} commencée au n° \
                         {first_seq}, mais l'époque lue est la n° {current} commencée au n° \
                         {start}"
                    ),
                ));
            }
            self.closing = Some(Closing {
                epoch,
                first_seq,
                seq: record.seq,
                head: None,
            });
        }
        out
    }

    /// The record `seq` that follows the close of an epoch: it must be the
    /// start of the next one, after the closing head, naming it.
    fn after_close(
        &mut self,
        closing: Closing,
        seq: u64,
        parsed: Option<EpochRecord>,
        out: &mut Vec<Finding>,
    ) {
        let started = match parsed {
            Some(EpochRecord::Started {
                epoch,
                head_no,
                head_hash,
            }) => Some((epoch, head_no, head_hash)),
            _ => None,
        };
        self.current = None;
        match (closing.head, started) {
            (None, _) => out.push(epoch_finding(
                Some(seq),
                format!(
                    "l'époque n° {} close à l'enregistrement n° {} n'a pas de tête de clôture \
                     avant l'enregistrement suivant",
                    closing.epoch, closing.seq
                ),
            )),
            (Some(_), None) => out.push(epoch_finding(
                Some(seq),
                format!(
                    "l'époque n° {} close à l'enregistrement n° {} n'est pas suivie de \
                     audit.epoch_started",
                    closing.epoch, closing.seq
                ),
            )),
            (Some((head_no, hash)), Some((epoch, named_no, named_hash))) => {
                if seq != closing.seq.saturating_add(1)
                    || epoch != closing.epoch.saturating_add(1)
                    || named_no != head_no
                    || named_hash != hash
                {
                    out.push(epoch_finding(
                        Some(seq),
                        format!(
                            "audit.epoch_started (époque n° {epoch}, tête n° {named_no}) ne suit \
                             pas la clôture de l'époque n° {} par la tête n° {head_no}",
                            closing.epoch
                        ),
                    ));
                }
                self.current = Some((epoch, seq));
            }
        }
    }

    /// An epoch started without a close just before: only as the first
    /// record after the anchor of a partial export, naming that anchor.
    fn start_without_close(
        &mut self,
        start: EpochStart,
        first_after_anchor: Option<(u64, Digest)>,
        out: &mut Vec<Finding>,
    ) {
        let EpochStart {
            epoch,
            seq,
            head_no,
            head_hash,
        } = start;
        let Some((anchor_no, anchor_hash)) = first_after_anchor else {
            out.push(epoch_finding(
                Some(seq),
                format!(
                    "audit.epoch_started (époque n° {epoch}) sans clôture de l'époque \
                     précédente juste avant"
                ),
            ));
            self.current = None;
            return;
        };
        if anchor_no != head_no || anchor_hash != head_hash {
            out.push(epoch_finding(
                Some(seq),
                format!(
                    "audit.epoch_started (époque n° {epoch}) nomme la tête n° {head_no}, mais \
                     l'export est ancré sur la tête n° {anchor_no}"
                ),
            ));
        }
        self.started = Some(start);
        self.current = Some((epoch, seq));
    }

    /// A valid head that matches the tip `tip_seq`: the closing head if an
    /// epoch was just closed at that seq.
    pub(crate) fn head(&mut self, tip_seq: u64, head_no: u64, hash: Digest) {
        if let Some(closing) = &mut self.closing
            && closing.seq == tip_seq
        {
            closing.head = Some((head_no, hash));
            self.closed = Some(EpochClose {
                epoch: closing.epoch,
                first_seq: closing.first_seq,
                record_seq: closing.seq,
                head_no,
                head_hash: hash,
            });
        }
    }

    /// Whether the export ends on a closed epoch: its last record closes
    /// an epoch, covered by its closing head.
    pub(crate) fn ends_closed(&self, last_seq: Option<u64>) -> bool {
        self.closing
            .is_some_and(|c| c.head.is_some() && Some(c.seq) == last_seq)
    }
}

/// Checks that `next` is the export of the epoch that follows the one of
/// `previous`: same chain, `previous` ends on a closed epoch, `next` is
/// anchored on its closing head and starts with the next epoch.
///
/// # Errors
///
/// The `AUD-E023` finding that says what does not follow.
pub fn link(previous: &Report, next: &Report) -> Result<(), Finding> {
    let fail = |why: String| Err(epoch_finding(None, why));
    if let (Some(a), Some(b)) = (previous.chain_id, next.chain_id)
        && a != b
    {
        return fail(format!("exports de deux chaînes : {a} puis {b}"));
    }
    let Some(closed) = previous.epoch_closed.filter(|_| previous.ends_closed) else {
        return fail(
            "l'export précédent ne se termine pas par une époque close (audit.epoch_closed \
             couvert par sa tête de clôture)"
                .into(),
        );
    };
    match next.anchor {
        Some((head_no, hash)) if head_no == closed.head_no && hash == closed.head_hash => {}
        Some((head_no, _)) => {
            return fail(format!(
                "export ancré sur la tête n° {head_no}, et non sur la tête de clôture n° {} de \
                 l'époque n° {}",
                closed.head_no, closed.epoch
            ));
        }
        None => {
            return fail(format!(
                "export non ancré : il devrait l'être sur la tête de clôture n° {} de l'époque \
                 n° {}",
                closed.head_no, closed.epoch
            ));
        }
    }
    match next.epoch_started {
        Some(start) if start.epoch == closed.epoch.saturating_add(1) => Ok(()),
        Some(start) => fail(format!(
            "l'export commence l'époque n° {} au lieu de la n° {}",
            start.epoch,
            closed.epoch.saturating_add(1)
        )),
        None => fail(format!(
            "l'export ne commence pas par audit.epoch_started (époque n° {})",
            closed.epoch.saturating_add(1)
        )),
    }
}

#[cfg(test)]
mod tests;
