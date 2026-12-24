use ostena_crypto::p256::SigningKey;
use proptest::prelude::*;

use super::*;
use crate::event::{ChainTip, Event, EventKind, field};
use crate::export::ExportWriter;
use crate::head::{Head, TrustedKeys, UnsignedHead};
use crate::ids::ChainId;
use crate::record::{ActorKind, Outcome};
use crate::verify::{Options, verify_export};

const HEARTBEAT: u32 = 60;

#[derive(Clone)]
enum Item {
    Record(u64, Vec<u8>),
    Head(Head),
}

/// A chain cut into epochs as the core does: `audit.epoch_closed`, the
/// closing head, `audit.epoch_started`.
struct Chain {
    key: SigningKey,
    tip: ChainTip,
    last_head: Option<Head>,
    time_ms: u64,
    items: Vec<Item>,
    epoch: u64,
    epoch_first: u64,
}

impl Chain {
    fn new() -> Self {
        let mut chain = Self {
            key: SigningKey::generate().unwrap().0,
            tip: ChainTip::empty(ChainId::from_bytes([0x3c; 16])),
            last_head: None,
            time_ms: 1_800_000_000_000,
            items: Vec::new(),
            epoch: 1,
            epoch_first: 1,
        };
        chain.append(Event::new(
            EventKind::AuditChainStarted,
            Outcome::Success,
            ActorKind::Core,
            "core",
        ));
        chain
    }

    fn append(&mut self, event: Event) -> u64 {
        self.time_ms += 1000;
        let appended = self.tip.append(event, self.time_ms).unwrap();
        self.items.push(Item::Record(appended.seq, appended.body));
        appended.seq
    }

    fn record(&mut self) {
        let n = self.tip.seq;
        self.append(
            Event::new(
                EventKind::CoreStarted,
                Outcome::Success,
                ActorKind::Core,
                "core",
            )
            .u64(field::VERSION, n),
        );
    }

    fn head(&mut self) -> Head {
        self.time_ms += 1;
        let head = UnsignedHead::after(
            self.last_head.as_ref(),
            self.tip.chain_id,
            self.tip.seq,
            self.tip.hash,
            self.time_ms,
            HEARTBEAT,
        )
        .sign(&self.key)
        .unwrap();
        self.last_head = Some(head.clone());
        self.items.push(Item::Head(head.clone()));
        head
    }

    fn close(&mut self) {
        self.append(
            Event::new(
                EventKind::AuditEpochClosed,
                Outcome::Success,
                ActorKind::Core,
                "core",
            )
            .u64(field::EPOCH, self.epoch)
            .u64(field::FIRST_SEQ, self.epoch_first),
        );
        let head = self.head();
        self.epoch += 1;
        self.epoch_first = self.append(
            Event::new(
                EventKind::AuditEpochStarted,
                Outcome::Success,
                ActorKind::Core,
                "core",
            )
            .u64(field::EPOCH, self.epoch)
            .u64(field::HEAD_NO, head.head_no())
            .bytes(field::HEAD_HASH, head.hash()),
        );
    }

    fn keys(&self) -> TrustedKeys {
        let mut keys = TrustedKeys::new();
        keys.insert(self.key.verifying_key()).unwrap();
        keys
    }

    /// The export of the records `first..=last` with their heads, anchored
    /// on the head that covers `first - 1`.
    fn export(&self, first: u64, last: u64) -> Vec<u8> {
        let mut writer =
            ExportWriter::new(Vec::new(), self.tip.chain_id, self.time_ms + 1000, first).unwrap();
        let mut seq = 0;
        for item in &self.items {
            match item {
                Item::Record(s, body) => {
                    seq = *s;
                    if (first..=last).contains(s) {
                        writer.record(body).unwrap();
                    }
                }
                Item::Head(head) => {
                    if (first.saturating_sub(1)..=last).contains(&seq) && seq > 0 {
                        writer.head(head).unwrap();
                    }
                }
            }
        }
        writer.finish().unwrap()
    }

    /// The epochs: `(first, last)` seq of each closed one, then the open one.
    fn ranges(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut first = 1;
        for item in &self.items {
            if let Item::Record(seq, body) = item {
                let record = Record::decode(body).unwrap();
                if record.event == EventKind::AuditEpochClosed.name() {
                    out.push((first, *seq));
                    first = seq + 1;
                }
            }
        }
        out.push((first, self.tip.seq));
        out
    }

    fn verify(&self, bytes: &[u8]) -> Report {
        verify_export(bytes, self.keys(), Options::default()).unwrap()
    }
}

fn codes(report: &Report) -> Vec<&'static str> {
    report.findings.iter().map(Finding::code).collect()
}

fn three_epochs() -> Chain {
    let mut chain = Chain::new();
    for _ in 0..3 {
        chain.record();
        chain.record();
        chain.head();
        chain.close();
    }
    chain.record();
    chain.head();
    chain
}

#[test]
fn a_full_export_across_epochs_passes() {
    let chain = three_epochs();
    let report = chain.verify(&chain.export(1, chain.tip.seq));
    assert_eq!(codes(&report), Vec::<&str>::new());
    assert_eq!(report.epoch_closed.map(|c| c.epoch), Some(3));
    assert!(!report.ends_closed);
}

#[test]
fn each_epoch_verifies_alone_and_they_link() {
    let chain = three_epochs();
    let ranges = chain.ranges();
    assert_eq!(ranges.len(), 4);
    let reports: Vec<Report> = ranges
        .iter()
        .map(|(first, last)| chain.verify(&chain.export(*first, *last)))
        .collect();
    for (i, report) in reports.iter().enumerate() {
        assert_eq!(codes(report), Vec::<&str>::new(), "epoch {}", i + 1);
        assert_eq!(report.ends_closed, i < 3);
    }
    assert_eq!(reports[0].anchor, None);
    assert_eq!(reports[1].epoch_started.map(|s| s.epoch), Some(2));
    for pair in reports.windows(2) {
        link(&pair[0], &pair[1]).unwrap();
    }
    // Out of order, or one missing.
    assert_eq!(
        link(&reports[1], &reports[0]).unwrap_err().code(),
        "AUD-E023"
    );
    assert!(link(&reports[0], &reports[2]).is_err());
    // The open epoch does not end closed.
    assert!(link(&reports[3], &reports[3]).is_err());
}

/// The same export, made `late_ms` later.
fn later(bytes: &[u8], late_ms: u64) -> Vec<u8> {
    let reader = crate::ExportReader::new(bytes).unwrap();
    let mut writer = ExportWriter::new(
        Vec::new(),
        reader.chain_id(),
        reader.export_time_ms() + late_ms,
        reader.first_seq(),
    )
    .unwrap();
    for frame in reader {
        match frame.unwrap() {
            crate::Frame::Record(body) => writer.record(&body).unwrap(),
            crate::Frame::Head(head) => writer.head(&head).unwrap(),
            crate::Frame::End { .. } => {}
        }
    }
    writer.finish().unwrap()
}

#[test]
fn a_closed_epoch_exported_late_is_not_stale() {
    let chain = three_epochs();
    let year = 400 * 86_400_000;
    let (first, last) = chain.ranges()[0];
    let report = chain.verify(&later(&chain.export(first, last), year));
    assert_eq!(codes(&report), Vec::<&str>::new());
    // The open chain exported as late is stale.
    let report = chain.verify(&later(&chain.export(1, chain.tip.seq), year));
    assert_eq!(codes(&report), ["AUD-W004"]);
}

fn event(kind: EventKind) -> Event {
    Event::new(kind, Outcome::Success, ActorKind::Core, "core")
}

#[test]
fn broken_epoch_records_are_errors() {
    // A close not followed by a head.
    let mut chain = Chain::new();
    chain.append(
        event(EventKind::AuditEpochClosed)
            .u64(field::EPOCH, 1)
            .u64(field::FIRST_SEQ, 1),
    );
    chain.record();
    chain.head();
    assert!(
        chain
            .verify(&chain.export(1, chain.tip.seq))
            .has("AUD-E023")
    );

    // A close followed by its head, then something else than a start.
    let mut chain = Chain::new();
    chain.append(
        event(EventKind::AuditEpochClosed)
            .u64(field::EPOCH, 1)
            .u64(field::FIRST_SEQ, 1),
    );
    chain.head();
    chain.record();
    chain.head();
    assert!(
        chain
            .verify(&chain.export(1, chain.tip.seq))
            .has("AUD-E023")
    );

    // A wrong epoch number or first seq in a close.
    let mut chain = Chain::new();
    chain.epoch = 4;
    chain.close();
    chain.head();
    assert!(
        chain
            .verify(&chain.export(1, chain.tip.seq))
            .has("AUD-E023")
    );

    // A start out of the blue, a start naming another head.
    let mut chain = Chain::new();
    let head = chain.head();
    chain.append(
        event(EventKind::AuditEpochStarted)
            .u64(field::EPOCH, 2)
            .u64(field::HEAD_NO, head.head_no())
            .bytes(field::HEAD_HASH, head.hash()),
    );
    chain.head();
    assert!(
        chain
            .verify(&chain.export(1, chain.tip.seq))
            .has("AUD-E023")
    );

    // Malformed fields.
    let mut chain = Chain::new();
    chain.append(event(EventKind::AuditEpochClosed).u64(field::EPOCH, 0));
    chain.head();
    let report = chain.verify(&chain.export(1, chain.tip.seq));
    assert!(report.has("AUD-E023"));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.to_string().contains("mal formés"))
    );
}

#[test]
fn a_partial_export_must_start_with_the_closing_head_it_names() {
    let mut chain = Chain::new();
    chain.record();
    chain.head();
    chain.close();
    chain.record();
    chain.head();
    let (first, last) = chain.ranges()[1];
    // Anchored on another head than the one named: export from the head
    // before the close.
    let report = chain.verify(&chain.export(first, last));
    assert_eq!(codes(&report), Vec::<&str>::new());
    let mut writer =
        ExportWriter::new(Vec::new(), chain.tip.chain_id, chain.time_ms + 1000, first).unwrap();
    let Item::Head(wrong) = chain.items[2].clone() else {
        panic!("head expected");
    };
    // An anchor that does not precede the first seq is AUD-E014; here the
    // epoch link is checked on a forged anchor of the right seq.
    let forged = UnsignedHead {
        record_seq: first - 1,
        ..*wrong.fields()
    };
    writer.head(&forged.sign(&chain.key).unwrap()).unwrap();
    for item in &chain.items {
        match item {
            Item::Record(seq, body) if *seq >= first => writer.record(body).unwrap(),
            _ => {}
        }
    }
    let report = chain.verify(&writer.finish().unwrap());
    assert!(report.has("AUD-E023"), "{:?}", codes(&report));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Any number of epochs: each exported alone verifies and links to the
    /// next; dropping or swapping one breaks the link.
    #[test]
    fn epochs_link_in_order_only(
        sizes in proptest::collection::vec(0usize..4, 1..5),
        drop in any::<proptest::sample::Index>(),
    ) {
        let mut chain = Chain::new();
        for size in &sizes {
            for _ in 0..*size {
                chain.record();
            }
            chain.head();
            chain.close();
        }
        chain.head();
        let reports: Vec<Report> = chain
            .ranges()
            .iter()
            .map(|(first, last)| chain.verify(&chain.export(*first, *last)))
            .collect();
        for report in &reports {
            prop_assert_eq!(report.exit_code(), 0, "{:?}", codes(report));
        }
        for pair in reports.windows(2) {
            prop_assert!(link(&pair[0], &pair[1]).is_ok());
        }
        if reports.len() >= 3 {
            let i = drop.index(reports.len() - 2);
            prop_assert!(link(&reports[i], &reports[i + 2]).is_err());
            prop_assert!(link(&reports[i + 1], &reports[i]).is_err());
        }
    }
}
