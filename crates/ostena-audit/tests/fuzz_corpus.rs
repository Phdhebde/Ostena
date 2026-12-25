//! Replays the cargo-fuzz corpora (`fuzz/corpus/audit_decode`,
//! `fuzz/corpus/audit_verify`, `fuzz/corpus/syslog_frame` and
//! `fuzz/corpus/siem_check`) on the stable toolchain, so that every input
//! the fuzzer kept is a regression test.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::path::PathBuf;

use ostena_audit::siem::Format;
use ostena_audit::{
    ActorKind, ChainId, ChainTip, Event, EventKind, ExportWriter, Head, Options, Outcome, Record,
    UnsignedHead, field, verify_export,
};
use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::{key_file, signature as hybrid};
use ostena_crypto::p256::SigningKey;

fn corpus_dir(target: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../fuzz/corpus/{target}"))
}

fn replay(target: &str, run: fn(&[u8])) {
    let mut count = 0;
    for entry in std::fs::read_dir(corpus_dir(target)).expect("corpus directory must exist") {
        let path = entry.expect("readable entry").path();
        let data = std::fs::read(&path).expect("readable corpus file");
        run(&data);
        count += 1;
    }
    assert!(count > 0, "empty corpus {target}");
}

#[test]
fn replay_decode_corpus() {
    replay("audit_decode", ostena_audit::fuzz::decode);
}

#[test]
fn replay_verify_corpus() {
    replay("audit_verify", ostena_audit::fuzz::verify);
}

#[test]
fn replay_syslog_corpus() {
    replay("syslog_frame", ostena_audit::fuzz::syslog);
}

#[test]
fn replay_siem_check_corpus() {
    replay("siem_check", ostena_audit::fuzz::siem_check);
}

/// Regenerates the seeds of `siem_check`: an export, the separator, then
/// what a collector received (records and heads, framed), whole, with a
/// gap, and as lines.
/// `cargo test -p ostena-audit --test fuzz_corpus write_siem_check_seeds -- --ignored`.
#[test]
#[ignore = "writes files; run on demand"]
fn write_siem_check_seeds() {
    let dir = corpus_dir("siem_check");
    std::fs::create_dir_all(&dir).unwrap();
    let s = seeds(false);
    let messages = siem_messages(&s, Format::Ocsf);
    let framed = |ms: &[Vec<u8>]| -> Vec<u8> {
        ms.iter()
            .flat_map(|m| ostena_audit::siem::frame(m))
            .collect()
    };
    let seed = |received: &[u8]| {
        let mut out = s.full.clone();
        out.extend_from_slice(ostena_audit::fuzz::SIEM_SEPARATOR);
        out.extend_from_slice(received);
        out
    };
    std::fs::write(dir.join("seed-complete.bin"), seed(&framed(&messages))).unwrap();
    let mut gap = messages.clone();
    gap.remove(2);
    std::fs::write(dir.join("seed-gap.bin"), seed(&framed(&gap))).unwrap();
    let lines: Vec<u8> = messages
        .iter()
        .flat_map(|m| m.iter().copied().chain(std::iter::once(b'\n')))
        .collect();
    std::fs::write(dir.join("seed-lines.bin"), seed(&lines)).unwrap();
    let cef = siem_messages(&s, Format::Cef);
    std::fs::write(dir.join("seed-cef.bin"), seed(&framed(&cef))).unwrap();
}

/// The messages a collector receives for the seed chain: each record,
/// then the heads covering it.
fn siem_messages(s: &Seeds, format: Format) -> Vec<Vec<u8>> {
    use ostena_audit::siem::{head_message_as, message_as};
    let mut out = Vec::new();
    for body in &s.records {
        let record = Record::decode(body).unwrap();
        out.push(message_as(format, &record, "core.example", "0.1.0"));
        for head in s.heads.iter().filter(|h| h.record_seq() == record.seq) {
            out.push(head_message_as(format, head, "core.example", "0.1.0"));
        }
    }
    out
}

/// The complete seed passes the harness check.
#[test]
fn the_complete_siem_seed_is_proved() {
    use ostena_audit::siem::check::{Received, check};
    let s = seeds(false);
    for format in [Format::Ocsf, Format::Cef] {
        let mut received = Received::new(ostena_audit::fuzz::keys());
        for m in siem_messages(&s, format) {
            received.push(&m);
        }
        let report = check(received, s.full.as_slice(), Options::default(), None).unwrap();
        assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
        assert_eq!(report.matched, 5);
    }
}

/// Regenerates the seeds of `syslog_frame`:
/// `cargo test -p ostena-audit --test fuzz_corpus write_syslog_seeds -- --ignored`.
#[test]
#[ignore = "writes files; run on demand"]
fn write_syslog_seeds() {
    use ostena_audit::siem::{frame, message};

    let dir = corpus_dir("syslog_frame");
    std::fs::create_dir_all(&dir).unwrap();
    let records: Vec<_> = seeds(false)
        .records
        .iter()
        .map(|body| Record::decode(body).unwrap())
        .collect();
    let messages: Vec<_> = records
        .iter()
        .map(|r| message(r, "core.example", "0.1.0"))
        .collect();
    std::fs::write(dir.join("seed-message.txt"), &messages[1]).unwrap();
    let stream: Vec<u8> = messages.iter().flat_map(|m| frame(m)).collect();
    std::fs::write(dir.join("seed-stream.txt"), &stream).unwrap();
    std::fs::write(dir.join("seed-cut.txt"), &stream[..stream.len() - 7]).unwrap();
    std::fs::write(
        dir.join("seed-sd.txt"),
        frame(b"<165>1 2026-11-27T12:00:00.000Z h app 12 ID47 [x@1 a=\"b\\\"]\"][y] m"),
    )
    .unwrap();
}

/// The RFC 6979 appendix A.2.5 P-256 test key (public test vector), whose
/// public key the fuzz harness trusts.
fn harness_key() -> SigningKey {
    let scalar = vec![
        0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6,
        0x93, 0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f,
        0x67, 0x21,
    ];
    SigningKey::from_scalar(&SecretBytes::from(scalar)).expect("RFC 6979 key")
}

/// The hybrid key of the harness, from fixed bytes: a test key, no secret.
fn harness_hybrid_key() -> hybrid::SigningKey {
    // Magic, version, kind and suite, then the seed and the scalar.
    let mut encoded = b"OSTH\x01\x05\x01\x01".to_vec();
    encoded.extend_from_slice(&[0x11; 32]);
    encoded.extend_from_slice(&[0x22; 32]);
    hybrid::SigningKey::from_bytes(&SecretBytes::from(encoded)).expect("fixed key")
}

#[test]
fn harness_keys_match_the_fuzz_keys() {
    assert_eq!(
        harness_key().verifying_key().to_bytes(),
        ostena_audit::fuzz::FUZZ_KEY
    );
    assert_eq!(
        key_file::encode_public(harness_hybrid_key().verifying_key()),
        ostena_audit::fuzz::FUZZ_HYBRID_KEY
    );
}

/// A chain of five records with heads after records 2 and 5, as export
/// items; returns the export bytes and the parts used by the seeds.
struct Seeds {
    records: Vec<Vec<u8>>,
    heads: Vec<Head>,
    full: Vec<u8>,
    partial: Vec<u8>,
}

/// With `switch`, the second head is hybrid (ADR-0044).
fn seeds(switch: bool) -> Seeds {
    let key = harness_key();
    let chain_id = ChainId::from_bytes([0x0a; 16]);
    let mut tip = ChainTip::empty(chain_id);
    let mut records = Vec::new();
    let mut heads: Vec<Head> = Vec::new();
    let mut after = Vec::new();
    let t0 = 1_800_000_000_000;
    for seq in 1..=5u64 {
        let event = match seq {
            1 => Event::new(
                EventKind::AuditChainStarted,
                Outcome::Success,
                ActorKind::Core,
                "core",
            ),
            2 => Event::new(
                EventKind::AgentEnrolled,
                Outcome::Success,
                ActorKind::Agent,
                "agent",
            )
            .uuid(field::AGENT_ID, [1; 16])
            .bytes(field::KID, [2; 8])
            .bool("renewal", false),
            _ => Event::new(
                EventKind::TunnelRefused,
                Outcome::Refused,
                ActorKind::Peer,
                "192.0.2.7",
            )
            .text(field::CODE, "TUN-E012")
            .u64(field::FIRST_SEQ, seq),
        };
        let appended = tip.append_clear(event, t0 + seq * 1000).unwrap();
        records.push(appended.body);
        if seq == 2 || seq == 5 {
            let head = UnsignedHead::after(
                heads.last(),
                chain_id,
                tip.seq,
                tip.hash,
                t0 + seq * 1000 + 1,
                60,
            );
            let head = if switch && seq == 5 {
                head.sign_hybrid(&harness_hybrid_key()).unwrap()
            } else {
                head.sign(&key).unwrap()
            };
            heads.push(head);
            after.push(seq);
        }
    }
    let export = |first_seq: u64| {
        let mut writer = ExportWriter::new(Vec::new(), chain_id, t0 + 6000, first_seq).unwrap();
        if first_seq > 1 {
            writer.head(&heads[0]).unwrap();
        }
        for seq in first_seq..=5 {
            writer
                .record(&records[usize::try_from(seq - 1).unwrap()])
                .unwrap();
            for (head, &at) in heads.iter().zip(&after) {
                if at == seq {
                    writer.head(head).unwrap();
                }
            }
        }
        writer.finish().unwrap()
    };
    Seeds {
        full: export(1),
        partial: export(3),
        records,
        heads,
    }
}

/// Regenerates the seed inputs:
/// `cargo test -p ostena-audit --test fuzz_corpus -- --ignored`. The heads
/// are signed with the key the harness trusts, so the fuzzer starts from
/// exports that pass verification.
#[test]
#[ignore = "writes files; run on demand"]
fn write_seed_corpus() {
    let public = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/fuzz/hybrid.pub");
    std::fs::write(
        public,
        key_file::encode_public(harness_hybrid_key().verifying_key()),
    )
    .unwrap();
    let (s, switched) = (seeds(false), seeds(true));
    let decode = corpus_dir("audit_decode");
    std::fs::create_dir_all(&decode).unwrap();
    std::fs::write(decode.join("seed-record-1.bin"), &s.records[0]).unwrap();
    std::fs::write(decode.join("seed-record-2.bin"), &s.records[1]).unwrap();
    std::fs::write(decode.join("seed-record-3.bin"), &s.records[2]).unwrap();
    std::fs::write(decode.join("seed-record-short.bin"), &s.records[1][..40]).unwrap();
    std::fs::write(decode.join("seed-head.bin"), s.heads[0].encode()).unwrap();
    std::fs::write(decode.join("seed-head.txt"), s.heads[1].to_text()).unwrap();
    std::fs::write(decode.join("seed-head-v2.bin"), switched.heads[1].encode()).unwrap();
    std::fs::write(decode.join("seed-head-v2.txt"), switched.heads[1].to_text()).unwrap();
    std::fs::write(decode.join("seed-export.bin"), &s.full).unwrap();
    std::fs::write(decode.join("seed-empty.bin"), b"").unwrap();
    let verify = corpus_dir("audit_verify");
    std::fs::create_dir_all(&verify).unwrap();
    std::fs::write(verify.join("seed-full.bin"), &s.full).unwrap();
    std::fs::write(verify.join("seed-hybrid.bin"), &switched.full).unwrap();
    std::fs::write(verify.join("seed-partial.bin"), &s.partial).unwrap();
    std::fs::write(
        verify.join("seed-truncated.bin"),
        &s.full[..s.full.len() - 20],
    )
    .unwrap();
    std::fs::write(verify.join("seed-empty.bin"), b"").unwrap();
}

/// The valid seeds must pass the harness verifier, otherwise the fuzzer
/// never reaches the code behind the signatures.
#[test]
fn valid_seeds_pass_the_harness_verifier() {
    for name in ["seed-full.bin", "seed-hybrid.bin", "seed-partial.bin"] {
        let seed = std::fs::read(corpus_dir("audit_verify").join(name)).expect("seed");
        let report = verify_export(
            seed.as_slice(),
            ostena_audit::fuzz::keys(),
            Options::default(),
        )
        .unwrap();
        assert_eq!(report.exit_code(), 0, "{name}: {:?}", report.findings);
    }
    // Freshly generated seeds pass too (the files may be older).
    let (s, switched) = (seeds(false), seeds(true));
    for export in [&s.full, &s.partial, &switched.full] {
        let report = verify_export(
            export.as_slice(),
            ostena_audit::fuzz::keys(),
            Options::default(),
        )
        .unwrap();
        assert_eq!(report.exit_code(), 0, "{:?}", report.findings);
    }
}
