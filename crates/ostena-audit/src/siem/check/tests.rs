use ostena_crypto::p256::SigningKey;
use proptest::prelude::*;

use super::*;
use crate::event::{ChainTip, Event, EventKind};
use crate::export::ExportWriter;
use crate::head::UnsignedHead;
use crate::names::Memory;
use crate::record::{ActorKind, Outcome};
use crate::siem::{
    Format, frame, head_message, head_message_as, message, message_as, message_named,
};

/// A chain of `records` records, with a head after each record in
/// `heads_after`.
struct Chain {
    key: SigningKey,
    id: ChainId,
    records: Vec<Vec<u8>>,
    heads: Vec<Head>,
    t_end: u64,
}

impl Chain {
    fn new(records: u64, heads_after: &[u64]) -> Self {
        Self::salted(records, heads_after, "user")
    }

    /// The same chain id, names `<salt>-<seq>`.
    fn salted(records: u64, heads_after: &[u64], salt: &str) -> Self {
        // In clear, as before ADR-0036: such chains stay provable.
        Self::build(records, heads_after, salt, None)
    }

    fn build(
        records: u64,
        heads_after: &[u64],
        salt: &str,
        mut names: Option<&mut Memory>,
    ) -> Self {
        let key = SigningKey::generate().unwrap().0;
        let chain_id = ChainId::from_bytes([0x5a; 16]);
        let mut tip = ChainTip::empty(chain_id);
        let mut bodies = Vec::new();
        let mut heads: Vec<Head> = Vec::new();
        let mut t = 1_800_000_000_000;
        for seq in 1..=records {
            t += 1000;
            let event = Event::new(
                EventKind::CoreStarted,
                Outcome::Success,
                ActorKind::Admin,
                "operator",
            )
            .text("name", format!("{salt}-{seq}"))
            .u64("version", seq);
            let appended = match names.as_mut() {
                None => tip.append_clear(event, t),
                Some(names) => tip.append(names.hide(event).unwrap(), t),
            };
            bodies.push(appended.unwrap().body);
            if heads_after.contains(&seq) {
                t += 1;
                let head = UnsignedHead::after(heads.last(), chain_id, tip.seq, tip.hash, t, 60)
                    .sign(&key)
                    .unwrap();
                heads.push(head);
            }
        }
        Self {
            key,
            id: chain_id,
            records: bodies,
            heads,
            t_end: t + 1000,
        }
    }

    fn keys(&self) -> TrustedKeys {
        let mut keys = TrustedKeys::new();
        keys.insert(self.key.verifying_key()).unwrap();
        keys
    }

    /// The export of records `first..=last`, heads in place.
    fn export(&self, first: u64, last: u64) -> Vec<u8> {
        let mut writer = ExportWriter::new(Vec::new(), self.id, self.t_end, first).unwrap();
        if first > 1 {
            let anchor = self
                .heads
                .iter()
                .find(|h| h.record_seq() + 1 == first)
                .unwrap();
            writer.head(anchor).unwrap();
        }
        for seq in first..=last {
            writer
                .record(&self.records[usize::try_from(seq - 1).unwrap()])
                .unwrap();
            for head in self.heads.iter().filter(|h| h.record_seq() == seq) {
                writer.head(head).unwrap();
            }
        }
        writer.finish().unwrap()
    }

    fn record(&self, seq: u64) -> Record {
        Record::decode(&self.records[usize::try_from(seq - 1).unwrap()]).unwrap()
    }

    /// The messages the core sends: each record (tagged with its seq), then
    /// the heads covering it (tagged `HEAD + seq`).
    fn messages(&self, pseudonym: Option<&dyn Fn(&str) -> String>) -> Vec<(u64, Vec<u8>)> {
        self.messages_as(Format::Ocsf, pseudonym)
    }

    fn messages_as(
        &self,
        format: Format,
        pseudonym: Option<&dyn Fn(&str) -> String>,
    ) -> Vec<(u64, Vec<u8>)> {
        let mut out = Vec::new();
        for seq in 1..=self.records.len() as u64 {
            let record = self.record(seq);
            let record = match pseudonym {
                Some(p) => pseudonymized(&record, p),
                None => record,
            };
            out.push((seq, message_as(format, &record, "core", "0.3.0")));
            for head in self.heads.iter().filter(|h| h.record_seq() == seq) {
                out.push((HEAD + seq, head_message_as(format, head, "core", "0.3.0")));
            }
        }
        out
    }

    fn received(&self, messages: &[(u64, Vec<u8>)]) -> Received {
        let mut received = Received::new(self.keys());
        for (_, m) in messages {
            received.push(m);
        }
        received
    }

    #[allow(clippy::unused_self, reason = "reads as chain.check")]
    fn check(&self, received: Received, export: &[u8]) -> SiemReport {
        check(received, export, Options::default(), None).unwrap()
    }
}

/// Tag of the message of a head: `HEAD + ` the seq it covers.
const HEAD: u64 = 1000;

fn codes(report: &SiemReport) -> Vec<&'static str> {
    report.findings.iter().map(SiemFinding::code).collect()
}

#[test]
fn a_complete_copy_is_proved() {
    let chain = Chain::new(10, &[4, 10]);
    let messages = chain.messages(None);
    let report = chain.check(chain.received(&messages), &chain.export(1, 10));
    assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
    assert_eq!(report.matched, 10);
    assert_eq!(report.heads, 2);
    assert_eq!(report.covered_seq, Some(10));
    assert_eq!(report.messages, 12);
}

#[test]
fn duplicates_and_another_version_change_nothing() {
    let chain = Chain::new(6, &[3, 6]);
    let mut messages = chain.messages(None);
    // Sent again after a lost connection, by an updated core.
    messages.push((2, message(&chain.record(2), "core", "9.9.9-rc.1")));
    messages.push((3, message(&chain.record(3), "other-host", "0.3.0")));
    let report = chain.check(chain.received(&messages), &chain.export(1, 6));
    assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
    assert_eq!(report.duplicates, 2);
    assert_eq!(report.matched, 6);
}

#[test]
fn a_gap_is_found() {
    let chain = Chain::new(8, &[8]);
    let mut messages = chain.messages(None);
    messages.retain(|(seq, _)| *seq != 5);
    let report = chain.check(chain.received(&messages), &chain.export(1, 8));
    assert_eq!(report.exit_code(), 1);
    assert_eq!(report.findings, vec![SiemFinding::Missing { seq: 5 }]);
}

#[test]
fn an_altered_event_is_found() {
    let chain = Chain::new(5, &[5]);
    let mut messages = chain.messages(None);
    let altered = String::from_utf8(messages[2].1.clone())
        .unwrap()
        .replace("user-3", "user-X");
    messages[2].1 = altered.into_bytes();
    let report = chain.check(chain.received(&messages), &chain.export(1, 5));
    assert_eq!(report.exit_code(), 1);
    assert_eq!(codes(&report), vec!["AUD-E024", "AUD-E025"]);
    assert!(report.findings.contains(&SiemFinding::Unmatched {
        uid: format!("{}:3", chain.id)
    }));
}

#[test]
fn records_after_the_last_head_may_be_pending() {
    let chain = Chain::new(9, &[6, 9]);
    let mut messages = chain.messages(None);
    // Not yet received: records 8 and 9, the head of 9.
    messages.retain(|(seq, _)| *seq <= 7 || *seq == HEAD + 6);
    let report = chain.check(chain.received(&messages), &chain.export(1, 9));
    assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
    assert_eq!(report.pending, 2);
    assert_eq!(report.covered_seq, Some(6));
}

#[test]
fn without_a_head_completeness_is_not_proved() {
    let chain = Chain::new(4, &[4]);
    let mut messages = chain.messages(None);
    messages.retain(|(seq, _)| *seq < HEAD);
    let report = chain.check(chain.received(&messages), &chain.export(1, 4));
    assert_eq!(report.exit_code(), 1);
    assert_eq!(report.findings, vec![SiemFinding::NoHead]);
}

#[test]
fn bad_heads_are_refused() {
    let chain = Chain::new(4, &[2, 4]);
    let messages = chain.messages(None);
    let head_message_at = messages.iter().position(|(s, _)| *s >= HEAD).unwrap();
    let original = String::from_utf8(messages[head_message_at].1.clone()).unwrap();

    // The signature broken: the last hex digit changed.
    let text = chain.heads[0].to_text();
    let mut broken = text.clone();
    let last = broken.pop().unwrap();
    broken.push(if last == '0' { '1' } else { '0' });
    // An event that does not match the head it carries.
    let lying = original.replace("\"head_no\":1", "\"head_no\":7");
    // Not signed by a trusted key.
    let stranger = UnsignedHead::after(
        None,
        chain.id,
        2,
        chain.heads[0].record_hash(),
        chain.heads[0].time_ms(),
        60,
    )
    .sign(&SigningKey::generate().unwrap().0)
    .unwrap();
    for bad in [
        original.replace(&text, &broken),
        lying,
        String::from_utf8(head_message(&stranger, "core", "0.3.0")).unwrap(),
        original.replace(&text, "nothing"),
    ] {
        let mut m = messages.clone();
        m[head_message_at].1 = bad.into_bytes();
        let report = chain.check(chain.received(&m), &chain.export(1, 4));
        assert_eq!(codes(&report), vec!["AUD-E026"], "{:?}", report.findings);
    }
}

#[test]
fn two_heads_under_one_number_are_refused() {
    let chain = Chain::new(3, &[3]);
    let other = Chain::new(3, &[2]);
    // The same chain id and number, another key and content: trusted too.
    let mut received = Received::new({
        let mut keys = chain.keys();
        keys.insert(other.key.verifying_key()).unwrap();
        keys
    });
    for (_, m) in chain.messages(None) {
        received.push(&m);
    }
    received.push(&head_message(&other.heads[0], "core", "0.3.0"));
    let report = chain.check(received, &chain.export(1, 3));
    assert!(
        codes(&report).contains(&"AUD-E026"),
        "{:?}",
        report.findings
    );
}

#[test]
fn a_truncated_or_rewritten_chain_is_found() {
    let chain = Chain::new(8, &[4, 8]);
    let messages = chain.messages(None);
    // The collector saw head 2 (record 8); the export stops at 6.
    let mut writer = ExportWriter::new(Vec::new(), chain.id, chain.t_end, 1).unwrap();
    for seq in 1..=6u64 {
        writer
            .record(&chain.records[usize::try_from(seq - 1).unwrap()])
            .unwrap();
        if seq == 4 {
            writer.head(&chain.heads[0]).unwrap();
        }
    }
    let truncated = writer.finish().unwrap();
    let report = chain.check(chain.received(&messages), &truncated);
    assert_eq!(report.exit_code(), 1);
    assert!(report.findings.contains(&SiemFinding::External {
        head_no: 2,
        record_seq: 8,
        fork: false
    }));

    // Rewritten: another chain under the same id, its own heads.
    let rewritten = Chain::salted(8, &[4, 8], "forged");
    let report = chain.check(chain.received(&messages), &rewritten.export(1, 8));
    assert!(report.has("AUD-E013"), "{:?}", report.findings);
}

#[test]
fn pseudonyms_are_compared_under_the_key() {
    let chain = Chain::new(5, &[5]);
    let pseudonym = |t: &str| format!("ps-{}", t.len());
    let messages = chain.messages(Some(&pseudonym));
    assert!(!String::from_utf8_lossy(&messages[0].1).contains("user-1"));
    let export = chain.export(1, 5);
    let report = check(
        chain.received(&messages),
        export.as_slice(),
        Options::default(),
        Some(&pseudonym),
    )
    .unwrap();
    assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
    // Without the key: nothing matches.
    let report = chain.check(chain.received(&messages), &export);
    assert_eq!(report.matched, 0);
    assert!(report.has("AUD-E025") && report.has("AUD-E024"));
}

#[test]
fn a_cef_copy_is_proved_like_an_ocsf_one() {
    let chain = Chain::new(8, &[4, 8]);
    let export = chain.export(1, 8);
    let messages = chain.messages_as(Format::Cef, None);
    assert!(messages.iter().all(|(_, m)| {
        let parsed = parse_message(m).unwrap();
        parsed.msg.starts_with(b"CEF:0|Ostena|Ostena|0.3.0|")
    }));
    let report = chain.check(chain.received(&messages), &export);
    assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
    assert_eq!((report.matched, report.covered_seq), (8, Some(8)));

    // Another version, whatever it holds, changes nothing.
    let mut again = messages.clone();
    again.push((2, message_as(Format::Cef, &chain.record(2), "core", "9|\\")));
    let report = chain.check(chain.received(&again), &export);
    assert_eq!((report.exit_code(), report.duplicates), (0, 1));

    // A gap, an altered event.
    let mut gap = messages.clone();
    gap.retain(|(seq, _)| *seq != 5);
    let report = chain.check(chain.received(&gap), &export);
    assert_eq!(report.findings, vec![SiemFinding::Missing { seq: 5 }]);
    for (from, to) in [("user-3", "user-X"), ("outcome=success", "outcome=failure")] {
        let mut altered = messages.clone();
        let text = String::from_utf8(altered[2].1.clone()).unwrap();
        assert!(text.contains(from));
        altered[2].1 = text.replace(from, to).into_bytes();
        let report = chain.check(chain.received(&altered), &export);
        assert_eq!(codes(&report), vec!["AUD-E024", "AUD-E025"]);
        assert!(report.findings.contains(&SiemFinding::Unmatched {
            uid: format!("{}:3", chain.id)
        }));
    }

    // A head whose event says something else than the head it carries.
    let at = messages.iter().position(|(s, _)| *s >= HEAD).unwrap();
    let mut lying = messages.clone();
    let text = String::from_utf8(lying[at].1.clone()).unwrap();
    assert!(text.contains("cn3=1 ") || text.ends_with("cn3=1"), "{text}");
    lying[at].1 = text.replace("cn3=1", "cn3=7").into_bytes();
    let report = chain.check(chain.received(&lying), &export);
    assert_eq!(codes(&report), vec!["AUD-E026"], "{:?}", report.findings);
}

#[test]
fn a_copy_may_mix_both_formats_and_pseudonyms() {
    let chain = Chain::new(6, &[3, 6]);
    let pseudonym = |t: &str| format!("ps-{}", t.len());
    // The format changed after record 3; record 3 and its head went again.
    let mut messages = chain.messages_as(Format::Ocsf, Some(&pseudonym));
    messages.retain(|(seq, _)| *seq % HEAD <= 3);
    let mut cef = chain.messages_as(Format::Cef, Some(&pseudonym));
    cef.retain(|(seq, _)| *seq % HEAD >= 3);
    assert!(!String::from_utf8_lossy(&cef[0].1).contains("user-"));
    messages.extend(cef);
    let export = chain.export(1, 6);
    let report = check(
        chain.received(&messages),
        export.as_slice(),
        Options::default(),
        Some(&pseudonym),
    )
    .unwrap();
    assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
    assert_eq!(report.matched, 6);
}

#[test]
fn a_partial_export_compares_its_range() {
    let chain = Chain::new(8, &[3, 8]);
    let messages = chain.messages(None);
    let report = chain.check(chain.received(&messages), &chain.export(4, 8));
    assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
    assert_eq!(report.matched, 5);
    assert_eq!(report.before_export, 3);
}

#[test]
fn foreign_messages_are_reported() {
    let chain = Chain::new(3, &[3]);
    let mut messages = chain.messages(None);
    let mut foreign = chain.record(1);
    foreign.chain_id = ChainId::from_bytes([0x11; 16]);
    messages.push((0, message(&foreign, "core", "0.3.0")));
    messages.push((0, b"<14>1 - h other - audit - {}".to_vec()));
    messages.push((0, b"<14>1 - h ostena - x - {}".to_vec()));
    messages.push((0, b"garbage".to_vec()));
    let report = chain.check(chain.received(&messages), &chain.export(1, 3));
    assert_eq!(
        codes(&report),
        vec!["AUD-E022", "AUD-E022", "AUD-E022", "AUD-W012"],
        "{:?}",
        report.findings
    );
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn a_bad_export_is_reported() {
    let chain = Chain::new(2, &[2]);
    let report = chain.check(chain.received(&chain.messages(None)), b"not an export");
    assert_eq!(report.exit_code(), 1);
    assert!(report.has("AUD-E004"), "{:?}", report.export.findings);
}

#[test]
fn the_version_is_left_out_of_the_digest_only() {
    let record = Chain::new(1, &[]).record(1);
    let a = ocsf(&record, "0.1.0");
    let b = ocsf(&record, "x\"y\\z");
    assert_eq!(event_digest(a.as_bytes()), event_digest(b.as_bytes()));
    let c = a.replace("operator", "operatos");
    assert_ne!(event_digest(a.as_bytes()), event_digest(c.as_bytes()));
    // No product part, or an unterminated version: the whole text.
    assert_ne!(event_digest(b"{}"), event_digest(b"{} "));
    let cut = &a.as_bytes()[..a.find("0.1.0").unwrap() + 2];
    assert_ne!(event_digest(cut), event_digest(a.as_bytes()));
}

#[test]
fn frames_carry_the_same_messages() {
    let chain = Chain::new(3, &[3]);
    let stream: Vec<u8> = chain
        .messages(None)
        .iter()
        .flat_map(|(_, m)| frame(m))
        .collect();
    let mut decoder = crate::siem::FrameDecoder::new();
    decoder.push(&stream);
    let mut received = Received::new(chain.keys());
    while let Some(m) = decoder.next_message().unwrap() {
        received.push(&m);
    }
    assert_eq!(chain.check(received, &chain.export(1, 3)).exit_code(), 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// Whatever is dropped, exactly the dropped records up to the last
    /// head received are reported missing.
    #[test]
    fn prop_every_gap_is_found(drop in prop::collection::btree_set(1u64..=12, 0..6)) {
        let chain = Chain::new(12, &[5, 9, 12]);
        let mut messages = chain.messages(None);
        // The head of 12 not received yet.
        messages.retain(|(seq, _)| !drop.contains(seq) && *seq != HEAD + 12);
        let report = chain.check(chain.received(&messages), &chain.export(1, 12));
        let missing: Vec<u64> = report
            .findings
            .iter()
            .filter_map(|f| match f {
                SiemFinding::Missing { seq } => Some(*seq),
                _ => None,
            })
            .collect();
        let expected: Vec<u64> = drop.iter().copied().filter(|s| *s <= 9).collect();
        prop_assert_eq!(&missing, &expected);
        prop_assert_eq!(report.exit_code(), u8::from(!expected.is_empty()));
        prop_assert_eq!(report.pending, drop.iter().filter(|s| **s > 9).count() as u64);
    }
}

// ------------------------------------------------- the names (ADR-0036)

/// A chain with its names out of it, its directory, and the same directory
/// without the names of the records at `erased`.
fn named_chain(records: u64, erased: &[u64]) -> (Chain, Directory, Directory) {
    let mut names = Memory::default();
    let chain = Chain::build(records, &[records], "jdupont", Some(&mut names));
    let mut file = Vec::new();
    names.write(&mut file, chain.id).unwrap();
    let file = String::from_utf8(file).unwrap();
    let left: String = file
        .lines()
        .filter(|l| {
            !erased
                .iter()
                .any(|seq| l.ends_with(&format!(" jdupont-{seq}")))
        })
        .flat_map(|l| [l, "\n"])
        .collect();
    (
        chain,
        Directory::read(file.as_bytes()).unwrap(),
        Directory::read(left.as_bytes()).unwrap(),
    )
}

/// What the core sends of `chain`, with the names of `directory`.
fn sent(
    chain: &Chain,
    directory: &Directory,
    format: Format,
    names: Names<'_>,
) -> Vec<(u64, Vec<u8>)> {
    let text = |d: &Digest| directory.text(d);
    let mut out: Vec<_> = (1..=chain.records.len() as u64)
        .map(|seq| {
            let r = chain.record(seq);
            (
                seq,
                message_named(format, &r, "core", "0.4.0", names, &text),
            )
        })
        .collect();
    for head in &chain.heads {
        out.push((HEAD, head_message_as(format, head, "core", "0.4.0")));
    }
    out
}

fn contains(messages: &[(u64, Vec<u8>)], text: &str) -> bool {
    messages
        .iter()
        .any(|(_, m)| String::from_utf8_lossy(m).contains(text))
}

#[test]
fn a_collector_reads_references_unless_told_otherwise() {
    let (chain, directory, _) = named_chain(4, &[]);
    let pseudonym = |t: &str| format!("ps-{}", t.len());
    let old = Chain::new(3, &[3]);
    for format in [Format::Ocsf, Format::Cef] {
        let references = sent(&chain, &directory, format, Names::default());
        assert!(!contains(&references, "dupont") && !contains(&references, "operator"));
        let report = chain.check(chain.received(&references), &chain.export(1, 4));
        assert_eq!((report.exit_code(), report.names_unproved), (0, 0));

        let clear = sent(&chain, &directory, format, Names::Clear);
        assert!(contains(&clear, "jdupont-2") && contains(&clear, "operator"));
        let hidden = sent(&chain, &directory, format, Names::Pseudonyms(&pseudonym));
        assert!(contains(&hidden, "ps-9") && !contains(&hidden, "dupont"));

        // The records of before, whose names are in the chain itself.
        let masked = sent(&old, &directory, format, Names::default());
        assert!(!contains(&masked, "user-") && !contains(&masked, "operator"));
        let report = old.check(old.received(&masked), &old.export(1, 3));
        assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
    }
}

#[test]
fn a_copy_with_names_is_proved_before_and_after_an_erasure() {
    let (chain, directory, left) = named_chain(4, &[2]);
    let pseudonym = |t: &str| format!("ps-{}", t.len());
    let export = chain.export(1, 4);
    for format in [Format::Ocsf, Format::Cef] {
        for keyed in [false, true] {
            let names = if keyed {
                Names::Pseudonyms(&pseudonym)
            } else {
                Names::Clear
            };
            let key: Option<&dyn Fn(&str) -> String> = keyed.then_some(&pseudonym as _);
            let messages = sent(&chain, &directory, format, names);
            let check = |received| check(received, &export[..], Options::default(), key).unwrap();
            // Nothing to compare the names with: the events are proved.
            let report = check(chain.received(&messages));
            assert_eq!((report.exit_code(), report.names_unproved), (0, 4));
            // The names too.
            let report = check(chain.received(&messages).with_names(directory.clone()));
            assert_eq!((report.exit_code(), report.names_unproved), (0, 0));
            // One was erased since: its event stays proved.
            let report = check(chain.received(&messages).with_names(left.clone()));
            assert_eq!((report.exit_code(), report.names_unproved), (0, 1));
            assert_eq!(report.matched, 4);
        }
    }
}

#[test]
fn a_name_changed_in_a_copy_is_found_with_the_directory() {
    let (chain, directory, _) = named_chain(3, &[]);
    for format in [Format::Ocsf, Format::Cef] {
        let mut messages = sent(&chain, &directory, format, Names::Clear);
        let text = String::from_utf8(messages[1].1.clone()).unwrap();
        messages[1].1 = text.replace("jdupont-2", "jdurand-2").into_bytes();
        let export = chain.export(1, 3);
        let report = chain.check(chain.received(&messages), &export);
        assert_eq!((report.exit_code(), report.names_unproved), (0, 3));
        let report = chain.check(
            chain.received(&messages).with_names(directory.clone()),
            &export,
        );
        assert_eq!(codes(&report), ["AUD-E025"]);
        // The event itself, altered, is found without any name.
        messages[1].1 = text
            .replacen("jdupont-2", "x", 1)
            .replacen("ref:", "ref:0", 1)
            .into_bytes();
        let report = chain.check(chain.received(&messages), &export);
        assert_eq!(codes(&report), ["AUD-E024", "AUD-E025"]);
    }
}

#[test]
fn a_hybrid_head_is_received_in_both_formats() {
    let (key, _) = ostena_crypto::hybrid::signature::SigningKey::generate().unwrap();
    let mut chain = Chain::new(4, &[2, 4]);
    // The same chain, its heads signed again.
    let mut heads: Vec<Head> = Vec::new();
    for old in &chain.heads {
        let head = UnsignedHead::after(
            heads.last(),
            chain.id,
            old.record_seq(),
            old.record_hash(),
            old.time_ms(),
            60,
        );
        heads.push(head.sign_hybrid(&key).unwrap());
    }
    chain.heads = heads;
    for format in [Format::Ocsf, Format::Cef] {
        let mut keys = TrustedKeys::new();
        keys.insert(key.verifying_key().clone()).unwrap();
        let mut received = Received::new(keys.clone());
        for (_, message) in chain.messages_as(format, None) {
            // RFC 5425, section 4.3.1: what a collector should accept.
            assert!(message.len() <= 8192, "{}", message.len());
            received.push(&message);
        }
        let export = chain.export(1, 4);
        let report = check(received, &export[..], Options::default(), None).unwrap();
        assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
    }
}
