//! A chain kept in a database: what its writers share, without any SQL.
//!
//! The core (ADR-0012) and the vault (ADR-0038, section 9) each keep a
//! chain of their own, in a table of records and a table of heads. The
//! queries are theirs; the checks of what they read back are here:
//!
//! - [`stored_tip`] and [`stored_head`]: a row against its own content;
//! - [`Segment`]: the records since the last head, before the next one is
//!   signed, and the breaks found in them;
//! - [`acknowledges`]: whether an administrator accepted these breaks.

use std::fmt;

use crate::event::{ChainTip, EventKind, field};
use crate::head::{Head, TrustedKeys};
use crate::ids::ChainId;
use crate::record::{Digest, Record, Value, record_hash};
use crate::verify::{Options, Verifier};

/// A stored record: its body and its hash column.
pub type Row<'a> = (&'a [u8], &'a [u8]);

/// Messages kept by [`Breaks`]; the others only extend its range.
const MAX_MESSAGES: usize = 5;

/// The tip of a chain from its last row, checked against its content.
///
/// # Errors
///
/// Why the row cannot be the tip: nothing can be appended after it.
pub fn stored_tip(seq: u64, body: &[u8], hash: &[u8]) -> Result<ChainTip, String> {
    let record = Record::decode(body)
        .map_err(|e| format!("dernier enregistrement (n° {seq}) illisible : {e}"))?;
    let computed = record_hash(body);
    if record.seq != seq || hash != computed {
        return Err(format!(
            "dernier enregistrement (n° {seq}) incohérent avec son contenu"
        ));
    }
    Ok(ChainTip {
        chain_id: record.chain_id,
        seq,
        hash: computed,
    })
}

/// A head from its row, checked against its content; its signature is not.
///
/// # Errors
///
/// Why the row is not a head.
pub fn stored_head(head_no: u64, record_seq: u64, body: &[u8]) -> Result<Head, String> {
    let head = Head::decode(body).map_err(|e| format!("tête n° {head_no} illisible : {e}"))?;
    if head.head_no() != head_no || head.record_seq() != record_seq {
        return Err(format!("tête n° {head_no} incohérente avec ses colonnes"));
    }
    Ok(head)
}

/// Where a check of a segment found problems.
#[derive(Debug, Default)]
pub struct Breaks {
    range: Option<(u64, u64)>,
    messages: Vec<String>,
}

impl Breaks {
    /// Adds a problem at `seq`.
    pub fn add(&mut self, seq: u64, message: impl fmt::Display) {
        self.range = Some(
            self.range
                .map_or((seq, seq), |(first, last)| (first.min(seq), last.max(seq))),
        );
        if self.messages.len() < MAX_MESSAGES {
            self.messages.push(message.to_string());
        }
    }

    /// First and last seq in cause; `None` without any break.
    pub fn range(&self) -> Option<(u64, u64)> {
        self.range
    }
}

impl fmt::Display for Breaks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (first, last) = self.range.unwrap_or_default();
        write!(
            f,
            "enregistrements n° {first} à {last} : {}",
            self.messages.join(" ; ")
        )
    }
}

/// The records written since a head, checked in order before the next head
/// is signed: no signature ever covers a tail altered in the database.
#[derive(Debug)]
pub struct Segment {
    verifier: Verifier,
    tip: Option<ChainTip>,
    breaks: Breaks,
}

impl Segment {
    /// A segment after `anchor` (the last head), or the whole chain without
    /// one. The anchor comes with the row of the record it covers, `None`
    /// if it is gone.
    pub fn new(keys: TrustedKeys, anchor: Option<(&Head, Option<Row<'_>>)>) -> Self {
        let mut verifier = Verifier::new(keys, Options::default());
        let mut breaks = Breaks::default();
        let tip = anchor.map(|(head, covered)| {
            if let Err(finding) = verifier.anchor(head) {
                breaks.add(head.record_seq(), finding);
            }
            let expected = head.record_hash();
            let problem = match covered {
                None => Some("est absent"),
                Some((body, hash)) if record_hash(body) != expected || hash != expected => {
                    Some("ne lui correspond plus")
                }
                Some(_) => None,
            };
            if let Some(problem) = problem {
                breaks.add(
                    head.record_seq(),
                    format!(
                        "l'enregistrement n° {} couvert par la tête n° {} {problem}",
                        head.record_seq(),
                        head.head_no()
                    ),
                );
            }
            ChainTip {
                chain_id: head.chain_id(),
                seq: head.record_seq(),
                hash: expected,
            }
        });
        Self {
            verifier,
            tip,
            breaks,
        }
    }

    /// The next row: its position, body and hash column. Returns the hash
    /// of the body.
    pub fn record(&mut self, seq: u64, body: &[u8], hash: &[u8]) -> Digest {
        let computed = record_hash(body);
        if hash != computed {
            self.breaks.add(
                seq,
                format!("colonne hash de l'enregistrement n° {seq} différente de son contenu"),
            );
        }
        if let Err(finding) = self.verifier.push_record(body) {
            self.breaks.add(seq, finding);
        }
        let chain_id = self.tip.map_or_else(
            || Record::decode(body).map_or(ChainId::from_bytes([0; 16]), |r| r.chain_id),
            |t| t.chain_id,
        );
        self.tip = Some(ChainTip {
            chain_id,
            seq,
            hash: computed,
        });
        computed
    }

    /// Adds a break that the caller found itself.
    pub fn add_break(&mut self, seq: u64, message: impl fmt::Display) {
        self.breaks.add(seq, message);
    }

    /// The tip (`None` for an empty chain) and the breaks.
    pub fn finish(self) -> (Option<ChainTip>, Breaks) {
        (self.tip, self.breaks)
    }
}

/// Whether the record at `seq`, the last `audit.break_acknowledged`, covers
/// the breaks from `first` to `last`: written after them, from a seq at or
/// before the first.
pub fn acknowledges(seq: u64, body: &[u8], (first, last): (u64, u64)) -> bool {
    Record::decode(body).is_ok_and(|record| {
        record.event == EventKind::AuditBreakAcknowledged.name()
            && seq > last
            && matches!(record.field(field::FIRST_SEQ), Some(Value::U64(from)) if *from <= first)
    })
}

#[cfg(test)]
mod tests {
    use ostena_crypto::p256::SigningKey;

    use super::*;
    use crate::event::{Appended, Event};
    use crate::head::UnsignedHead;
    use crate::record::{ActorKind, Outcome};

    fn event(kind: EventKind) -> Event {
        Event::new(kind, Outcome::Success, ActorKind::Core, "x")
    }

    /// Four records, a head over the second one.
    fn chain() -> (TrustedKeys, Vec<Appended>, Head) {
        let key = SigningKey::generate().unwrap().0;
        let mut tip = ChainTip::empty(ChainId::random().unwrap());
        let rows: Vec<Appended> = (0..4)
            .map(|i| tip.append(event(EventKind::CoreStarted), 1000 + i).unwrap())
            .collect();
        let head = UnsignedHead::after(None, tip.chain_id, 2, rows[1].hash, 1002, 60)
            .sign(&key)
            .unwrap();
        let mut keys = TrustedKeys::new();
        keys.insert(key.verifying_key()).unwrap();
        (keys, rows, head)
    }

    fn row(r: &Appended) -> Row<'_> {
        (&r.body, &r.hash)
    }

    #[test]
    fn a_row_is_checked_against_its_content() {
        let (_, rows, head) = chain();
        let last = &rows[3];
        let tip = stored_tip(4, &last.body, &last.hash).unwrap();
        assert_eq!((tip.seq, tip.hash), (4, last.hash));
        assert!(stored_tip(5, &last.body, &last.hash).is_err());
        assert!(stored_tip(4, &last.body, &rows[2].hash).is_err());
        assert!(stored_tip(4, &last.body[1..], &last.hash).is_err());
        let body = head.encode();
        assert_eq!(stored_head(1, 2, &body), Ok(head));
        assert!(stored_head(2, 2, &body).is_err());
        assert!(stored_head(1, 3, &body).is_err());
        assert!(stored_head(1, 2, &body[1..]).is_err());
    }

    #[test]
    fn an_intact_segment_gives_its_tip() {
        let (keys, rows, head) = chain();
        for anchor in [None, Some((&head, Some(row(&rows[1]))))] {
            let from = if anchor.is_some() { 2 } else { 0 };
            let mut segment = Segment::new(keys.clone(), anchor);
            for r in &rows[from..] {
                assert_eq!(segment.record(r.seq, &r.body, &r.hash), r.hash);
            }
            let (tip, breaks) = segment.finish();
            assert_eq!(tip.unwrap().hash, rows[3].hash);
            assert_eq!(breaks.range(), None);
        }
        assert_eq!(Segment::new(keys, None).finish().0, None);
    }

    #[test]
    fn every_break_of_a_segment_is_seen() {
        let (keys, rows, head) = chain();
        let covered = Some(row(&rows[1]));
        // A record removed, a hash column changed.
        let mut segment = Segment::new(keys.clone(), Some((&head, covered)));
        segment.record(4, &rows[3].body, &rows[3].hash);
        assert_eq!(segment.finish().1.range(), Some((4, 4)));
        let mut segment = Segment::new(keys.clone(), Some((&head, covered)));
        segment.record(3, &rows[2].body, &rows[0].hash);
        segment.add_break(7, "seen by the caller");
        let breaks = segment.finish().1;
        assert_eq!(breaks.range(), Some((3, 7)));
        assert!(breaks.to_string().contains("seen by the caller"));
        // The covered record gone or replaced; an unknown signer.
        for bad in [None, Some(row(&rows[0]))] {
            let segment = Segment::new(keys.clone(), Some((&head, bad)));
            assert_eq!(segment.finish().1.range(), Some((2, 2)));
        }
        let segment = Segment::new(TrustedKeys::new(), Some((&head, covered)));
        assert_eq!(segment.finish().1.range(), Some((2, 2)));
    }

    #[test]
    fn an_acknowledgement_covers_what_precedes_it() {
        let mut tip = ChainTip::empty(ChainId::random().unwrap());
        tip.append(event(EventKind::CoreStarted), 1).unwrap();
        let ack = event(EventKind::AuditBreakAcknowledged).u64(field::FIRST_SEQ, 5);
        let body = tip.append(ack, 2).unwrap().body;
        assert!(acknowledges(9, &body, (5, 8)));
        assert!(acknowledges(9, &body, (6, 6)));
        assert!(!acknowledges(9, &body, (4, 8)), "an earlier break");
        assert!(!acknowledges(9, &body, (5, 9)), "a later break");
        let other = event(EventKind::CoreStarted).u64(field::FIRST_SEQ, 1);
        let body = tip.append(other, 3).unwrap().body;
        assert!(!acknowledges(9, &body, (5, 8)), "another event");
    }
}
