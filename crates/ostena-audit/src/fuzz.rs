//! Entry points shared by the cargo-fuzz targets (`fuzz/`) and the stable
//! tests that replay their corpora. Not part of the API.

use ostena_crypto::hybrid::key_file;
use ostena_crypto::p256::VerifyingKey;

use crate::export::ExportReader;
use crate::head::{Head, TrustedKeys};
use crate::record::Record;
use crate::verify::{Options, verify_export};

/// RFC 6979 appendix A.2.5 P-256 public key (uncompressed SEC1): a valid key
/// whose kid the fuzzer can reach (same test key as the grant harness).
pub const FUZZ_KEY: [u8; 65] = [
    0x04, 0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d,
    0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f,
    0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc,
    0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22,
    0x99,
];

/// Runs every decoder on untrusted input. Must never panic; checks that the
/// decoders only accept canonical encodings.
pub fn decode(data: &[u8]) {
    if let Ok(record) = Record::decode(data) {
        let encoded = record.encode();
        assert_eq!(
            encoded.as_deref(),
            Ok(data),
            "a decoded record re-encodes to the same bytes"
        );
    }
    if let Ok(head) = Head::decode(data) {
        assert_eq!(head.encode().as_slice(), data, "canonical head");
        assert_eq!(Head::from_text(&head.to_text()), Ok(head.clone()));
        let _ = head.hash();
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Head::from_text(text);
    }
    if let Ok(reader) = ExportReader::new(data) {
        for frame in reader {
            if frame.is_err() {
                break;
            }
        }
    }
    names(data);
}

/// The public file of the hybrid test key of the harness, for heads v2; its
/// private half is in `tests/fuzz_corpus.rs`.
pub const FUZZ_HYBRID_KEY: &str = include_str!("fuzz/hybrid.pub");

/// The trusted keys of the harness: [`FUZZ_KEY`] and [`FUZZ_HYBRID_KEY`].
pub fn keys() -> TrustedKeys {
    let mut keys = TrustedKeys::new();
    if let Ok(key) = VerifyingKey::from_bytes(&FUZZ_KEY) {
        let _ = keys.insert(key);
    }
    if let Ok(key) = key_file::decode_public(FUZZ_HYBRID_KEY) {
        let _ = keys.insert(key);
    }
    keys
}

/// Verifies untrusted input as an export, with [`FUZZ_KEY`] trusted. Must
/// never panic. The report is also linked to itself as the export of
/// the next epoch (ADR-0034), which never holds.
pub fn verify(data: &[u8]) {
    if let Ok(report) = verify_export(data, keys(), Options::default()) {
        let _ = report.exit_code();
        for finding in &report.findings {
            let _ = finding.to_string();
        }
        if let Err(finding) = crate::epoch::link(&report, &report) {
            let _ = finding.to_string();
        }
    }
}

/// Reads untrusted bytes as a syslog stream (RFC 5425 frames of RFC 5424
/// messages) and as one message. Must never panic; a stream read whole or
/// byte by byte gives the same messages.
pub fn syslog(data: &[u8]) {
    use crate::siem::{FrameDecoder, frame, parse_message};

    let _ = parse_message(data);
    let mut whole = FrameDecoder::new();
    whole.push(data);
    let mut messages = Vec::new();
    while let Ok(Some(message)) = whole.next_message() {
        if let Ok(parsed) = parse_message(&message) {
            assert!(parsed.facility <= 23 && parsed.severity <= 7);
        }
        messages.push(message);
    }
    let mut bytewise = FrameDecoder::new();
    let mut again = Vec::new();
    'bytes: for b in data {
        bytewise.push(std::slice::from_ref(b));
        loop {
            match bytewise.next_message() {
                Ok(Some(message)) => again.push(message),
                Ok(None) => break,
                Err(_) => break 'bytes,
            }
        }
    }
    assert_eq!(messages, again, "the chunks change nothing");
    let framed: Vec<u8> = messages.iter().flat_map(|m| frame(m)).collect();
    assert!(
        data.starts_with(&framed),
        "frames re-encode to the same bytes"
    );
}

/// Separates the export from what the collector received in an input of
/// [`siem_check`].
pub const SIEM_SEPARATOR: &[u8] = b"--SIEM--";

/// Reads untrusted bytes as an export, then [`SIEM_SEPARATOR`], then what
/// a collector received (RFC 5425 frames, and the same bytes as one
/// message per line), and compares them (`ostena audit verify-siem`), with
/// [`FUZZ_KEY`] trusted. Must never panic.
pub fn siem_check(data: &[u8]) {
    use crate::siem::FrameDecoder;
    use crate::siem::check::{Received, check};

    let (export, data) = data
        .windows(SIEM_SEPARATOR.len())
        .position(|w| w == SIEM_SEPARATOR)
        .map_or((data, data), |at| {
            (&data[..at], &data[at + SIEM_SEPARATOR.len()..])
        });
    let mut received = Received::new(keys());
    let mut frames = FrameDecoder::new();
    frames.push(data);
    while let Ok(Some(message)) = frames.next_message() {
        received.push(&message);
    }
    for line in data.split(|&b| b == b'\n') {
        received.push(line);
    }
    let pseudonym = |t: &str| format!("ps-{}", t.len());
    if let Ok(report) = check(received, export, Options::default(), Some(&pseudonym)) {
        let _ = report.exit_code();
        for finding in &report.findings {
            let _ = finding.to_string();
        }
    }
}

/// Reads untrusted bytes as a directory of names (ADR-0036). Must never
/// panic; what is read and written again opens the same references.
pub fn names(data: &[u8]) {
    let Ok(directory) = crate::names::Directory::read(data) else {
        return;
    };
    let mut again = Vec::new();
    if directory.write(&mut again).is_ok() {
        let read = crate::names::Directory::read(&again[..]);
        assert!(
            read.is_ok_and(|d| d == directory),
            "a directory written again is the same"
        );
    }
}
