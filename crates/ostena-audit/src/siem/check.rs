//! The proof that what a collector received is complete and intact (plan
//! M3, line 12; ADR-0012 « Export syslog TLS en OCSF »).
//!
//! The chain stays the proof: a collector holds a copy. What it received
//! is compared with an export of the chain, verified as usual:
//!
//! - every message is a strict RFC 5424 message of `ostena`, `MSGID`
//!   `audit` (a record) or `head` (a signed head);
//! - every head received is valid (signed by a trusted key) and its event
//!   is exactly the one the core writes for it;
//! - the heads received are copies kept outside the bastion: the export
//!   must hold the record each one covers, with the same hash, otherwise
//!   the chain was truncated or rewritten after the collector saw it
//!   (`AUD-E013`);
//! - every record of the export up to the last record covered by a head
//!   received is there (no gap, `AUD-E024`), and every event received is
//!   byte for byte the event of a record of the export (`AUD-E025`), the
//!   product version aside (the core may have been updated meanwhile) and
//!   with the same pseudonyms when the collector receives pseudonyms.
//!
//! A copy may hold OCSF events, CEF events, or both (the format of the
//! collector was changed): each is compared with the event of its own
//! format. CEF cuts long texts: what is proved is that the message is the
//! one the core writes for the record, not that it says all of it.
//!
//! The names added to an event ([`super::Names`]) are apart from it: the
//! event is proved without them, so also once they are destroyed. With the
//! directory of the names of the export ([`Received::with_names`]), they are
//! compared too; those it does not open are counted
//! ([`SiemReport::names_unproved`]).
//!
//! Memory: one digest and the `metadata.uid` per distinct event received,
//! and the heads of the chain; the export itself is streamed.

use std::collections::HashMap;
use std::fmt;
use std::io::Read;

use super::{
    ENRICHMENTS, Format, HIDDEN_TEXT, MSGID_HEAD, MSGID_RECORD, Names, PRODUCT_PREFIX, SiemError,
    cef, event_named, head_cef, head_ocsf, hidden, ocsf, parse_message, pseudonymized,
};
use crate::AuditError;
use crate::export::{ExportReader, Frame};
use crate::head::{Head, TrustedKeys};
use crate::ids::ChainId;
use crate::names::{Directory, named};
use crate::record::{Digest, Record, record_hash};
use crate::verify::{MAX_FINDINGS, Options, Report, Severity, Verifier};

/// Versions of the names of one event compared: in clear, in pseudonyms,
/// whole or after an erasure; more only from a forger.
const MAX_NAMES: usize = 16;
/// Longest `metadata.uid` kept for the report.
const MAX_UID: usize = 96;

/// What is wrong with what the collector received. Codes are stable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiemFinding {
    /// `AUD-E022`: message `index` (from 1) is not a message of the core.
    Malformed {
        /// Position in what was received, from 1.
        index: u64,
        /// Why.
        error: SiemError,
    },
    /// `AUD-E013`: the export disagrees with a head the collector received.
    External {
        /// Number of the head.
        head_no: u64,
        /// Record it covers.
        record_seq: u64,
        /// The export holds this record with another hash (a rewrite);
        /// otherwise it does not hold it (a truncation).
        fork: bool,
    },
    /// `AUD-E024`: a record covered by a head the collector received is
    /// missing from what it received.
    Missing {
        /// Its seq.
        seq: u64,
    },
    /// `AUD-E025`: an event received is the event of no record of the
    /// export: altered, forged, or pseudonymized under another key.
    Unmatched {
        /// Its `metadata.uid`, as received (`?` if unreadable).
        uid: String,
    },
    /// `AUD-E026`: a head received is malformed, not signed by a trusted
    /// key, carried by another event than its own, or differs from another
    /// head received under the same number.
    BadHead {
        /// Position in what was received, from 1.
        index: u64,
        /// Why.
        detail: String,
    },
    /// `AUD-E027`: no valid head of the chain received: completeness
    /// cannot be proved.
    NoHead,
    /// `AUD-W012`: events or heads of another chain received, not compared.
    OtherChain {
        /// How many.
        count: u64,
    },
}

impl SiemFinding {
    /// The stable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed { .. } => "AUD-E022",
            Self::External { .. } => "AUD-E013",
            Self::Missing { .. } => "AUD-E024",
            Self::Unmatched { .. } => "AUD-E025",
            Self::BadHead { .. } => "AUD-E026",
            Self::NoHead => "AUD-E027",
            Self::OtherChain { .. } => "AUD-W012",
        }
    }

    /// Error or warning.
    pub fn severity(&self) -> Severity {
        match self {
            Self::OtherChain { .. } => Severity::Warning,
            _ => Severity::Error,
        }
    }
}

impl fmt::Display for SiemFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.code();
        match self {
            Self::Malformed { index, error } => write!(f, "[{code}] message n° {index} : {error}"),
            Self::External {
                head_no,
                record_seq,
                fork: true,
            } => write!(
                f,
                "[{code}] la tête n° {head_no} reçue par le collecteur couvre l'enregistrement \
                 n° {record_seq} avec un autre hash que l'export : chaîne réécrite"
            ),
            Self::External {
                head_no,
                record_seq,
                fork: false,
            } => write!(
                f,
                "[{code}] la tête n° {head_no} reçue par le collecteur couvre l'enregistrement \
                 n° {record_seq}, absent de l'export : chaîne tronquée"
            ),
            Self::Missing { seq } => write!(
                f,
                "[{code}] enregistrement n° {seq} couvert par une tête reçue, mais pas reçu"
            ),
            Self::Unmatched { uid } => write!(
                f,
                "[{code}] événement reçu {uid} : aucun enregistrement de l'export ne le donne \
                 (altéré, forgé, ou pseudonymisé sous une autre clé)"
            ),
            Self::BadHead { index, detail } => {
                write!(f, "[{code}] tête reçue (message n° {index}) : {detail}")
            }
            Self::NoHead => write!(
                f,
                "[{code}] aucune tête valide de la chaîne reçue : complétude non prouvée"
            ),
            Self::OtherChain { count } => write!(
                f,
                "[{code}] {count} message(s) d'une autre chaîne reçu(s), non comparé(s)"
            ),
        }
    }
}

/// One distinct event received.
#[derive(Debug)]
struct Event {
    count: u64,
    uid: Box<str>,
    /// The distinct names added to it, by digest.
    names: Vec<Digest>,
}

/// What a collector received, read message by message.
#[derive(Debug)]
pub struct Received {
    keys: TrustedKeys,
    messages: u64,
    events: HashMap<Digest, Event>,
    duplicates: u64,
    /// Whether an event in CEF was received.
    cef: bool,
    heads: HashMap<(ChainId, u64), Head>,
    directory: Option<Directory>,
    findings: Vec<SiemFinding>,
    errors: u64,
    warnings: u64,
}

impl Received {
    /// Nothing received yet; heads must be signed by one of `keys`.
    pub fn new(keys: TrustedKeys) -> Self {
        Self {
            keys,
            messages: 0,
            events: HashMap::new(),
            duplicates: 0,
            cef: false,
            heads: HashMap::new(),
            directory: None,
            findings: Vec::new(),
            errors: 0,
            warnings: 0,
        }
    }

    /// The same, the names added to the events compared with those of
    /// `directory`.
    #[must_use]
    pub fn with_names(mut self, directory: Directory) -> Self {
        self.directory = Some(directory);
        self
    }

    fn report(&mut self, finding: SiemFinding) {
        match finding.severity() {
            Severity::Error => self.errors += 1,
            Severity::Warning => self.warnings += 1,
        }
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(finding);
        }
    }

    /// Messages read so far.
    pub fn messages(&self) -> u64 {
        self.messages
    }

    /// Reports what follows in the capture as unreadable (a broken frame,
    /// after which the stream cannot be resynchronised).
    pub fn push_unreadable(&mut self, error: SiemError) {
        self.messages += 1;
        let index = self.messages;
        self.report(SiemFinding::Malformed { index, error });
    }

    /// Reads one RFC 5424 message, as the collector received it.
    pub fn push(&mut self, message: &[u8]) {
        self.messages += 1;
        let index = self.messages;
        let parsed = match parse_message(message) {
            Ok(parsed) => parsed,
            Err(error) => return self.report(SiemFinding::Malformed { index, error }),
        };
        if parsed.app_name != "ostena" {
            return self.report(SiemFinding::Malformed {
                index,
                error: SiemError::Message("APP-NAME"),
            });
        }
        match parsed.msg_id {
            MSGID_RECORD => {
                let (msg, names) = split_names(parsed.msg);
                let digest = event_digest(&msg);
                self.cef |= is_cef(&msg);
                let event = self.events.entry(digest).or_insert_with(|| Event {
                    count: 0,
                    uid: uid_of(&msg).into(),
                    names: Vec::new(),
                });
                if let Some(names) = names
                    && !event.names.contains(&names)
                    && event.names.len() < MAX_NAMES
                {
                    event.names.push(names);
                }
                event.count += 1;
                if event.count > 1 {
                    self.duplicates += 1;
                }
            }
            MSGID_HEAD => self.push_head(index, parsed.msg),
            _ => self.report(SiemFinding::Malformed {
                index,
                error: SiemError::Message("MSGID"),
            }),
        }
    }

    fn push_head(&mut self, index: u64, msg: &[u8]) {
        let bad = |detail: String| SiemFinding::BadHead { index, detail };
        let text = std::str::from_utf8(msg).ok().and_then(|event| {
            if is_cef(msg) {
                return cef::head_text(event);
            }
            // A JSON string: the text form holds nothing to escape.
            let start = event.find("ostena-audit-head-v")?;
            event[start..].split('"').next().map(str::to_owned)
        });
        let Some(text) = text else {
            return self.report(bad("forme texte ostena-audit-head absente".into()));
        };
        let head = match Head::from_text(&text).and_then(|h| h.verify(&self.keys).map(|()| h)) {
            Ok(head) => head,
            Err(e) => return self.report(bad(e.to_string())),
        };
        let expected = if is_cef(msg) {
            head_cef(&head, "")
        } else {
            head_ocsf(&head, "")
        };
        if event_digest(expected.as_bytes()) != event_digest(msg) {
            return self.report(bad(format!(
                "l'événement n'est pas celui de la tête n° {} qu'il porte",
                head.head_no()
            )));
        }
        match self.heads.get(&(head.chain_id(), head.head_no())) {
            Some(known) if known.hash() == head.hash() => {}
            Some(_) => self.report(bad(format!(
                "deux têtes différentes sous le n° {}",
                head.head_no()
            ))),
            None => {
                self.heads.insert((head.chain_id(), head.head_no()), head);
            }
        }
    }
}

/// The outcome of [`check`].
#[derive(Debug)]
pub struct SiemReport {
    /// The verification of the export itself.
    pub export: Report,
    /// Messages received.
    pub messages: u64,
    /// Distinct events of records received.
    pub events: u64,
    /// Events received more than once (delivery is at least once).
    pub duplicates: u64,
    /// Distinct valid heads of the chain received.
    pub heads: u64,
    /// The last record covered by a head received.
    pub covered_seq: Option<u64>,
    /// Records of the export whose event was received.
    pub matched: u64,
    /// Records after `covered_seq` not received yet (not an error: the
    /// export runs behind).
    pub pending: u64,
    /// Events received of records before the start of a partial export.
    pub before_export: u64,
    /// Events matched whose names were not compared: no directory, or one
    /// that does not open them (an erased account).
    pub names_unproved: u64,
    /// Findings, at most [`MAX_FINDINGS`].
    pub findings: Vec<SiemFinding>,
    /// Errors, counted beyond the findings kept.
    pub errors: u64,
    /// Warnings, counted beyond the findings kept.
    pub warnings: u64,
}

impl SiemReport {
    /// 0 complete and intact, 1 at least one error (here or in the
    /// export), 2 warnings only.
    pub fn exit_code(&self) -> u8 {
        let export = self.export.exit_code();
        if self.errors > 0 || export == 1 {
            1
        } else if self.warnings > 0 || export == 2 {
            2
        } else {
            0
        }
    }

    /// Whether a finding with this code is present.
    pub fn has(&self, code: &str) -> bool {
        self.findings.iter().any(|f| f.code() == code) || self.export.has(code)
    }

    fn report(&mut self, finding: SiemFinding) {
        match finding.severity() {
            Severity::Error => self.errors += 1,
            Severity::Warning => self.warnings += 1,
        }
        if self.findings.len() < MAX_FINDINGS {
            self.findings.push(finding);
        }
    }
}

/// A head received, compared with the export.
struct Copy {
    head_no: u64,
    record_hash: Digest,
    seen: bool,
}

/// Compares what a collector `received` with the `export` of the chain,
/// verified with `options` and the keys of `received`. `pseudonym` is the
/// pseudonym function of the core when the collector receives pseudonyms.
///
/// # Errors
///
/// [`AuditError::Io`] only, when the export cannot be read.
pub fn check<R: Read>(
    received: Received,
    export: R,
    options: Options,
    pseudonym: Option<&dyn Fn(&str) -> String>,
) -> Result<SiemReport, AuditError> {
    let Received {
        keys,
        messages,
        mut events,
        duplicates,
        cef,
        heads,
        directory,
        findings,
        errors,
        warnings,
    } = received;
    let mut verifier = Verifier::new(keys, options);
    let mut report = SiemReport {
        export: Report::default(),
        messages,
        events: events.len() as u64,
        duplicates,
        heads: 0,
        covered_seq: None,
        matched: 0,
        pending: 0,
        before_export: 0,
        names_unproved: 0,
        findings,
        errors,
        warnings,
    };
    let mut reader = match ExportReader::new(export) {
        Ok(reader) => reader,
        Err(error @ AuditError::Io(_)) => return Err(error),
        Err(error) => {
            verifier.push_malformed(None, error);
            report.export = verifier.finish(None);
            return Ok(report);
        }
    };
    let chain = reader.chain_id();
    let first_seq = reader.first_seq();
    let export_time_ms = reader.export_time_ms();
    verifier.expect(chain, first_seq);

    // The heads of the chain received, by the record they cover.
    let mut copies: HashMap<u64, Vec<Copy>> = HashMap::new();
    let mut other_chain = 0u64;
    for ((head_chain, _), head) in &heads {
        if *head_chain != chain {
            other_chain += 1;
            continue;
        }
        report.heads += 1;
        report.covered_seq = report.covered_seq.max(Some(head.record_seq()));
        copies.entry(head.record_seq()).or_default().push(Copy {
            head_no: head.head_no(),
            record_hash: head.record_hash(),
            seen: false,
        });
    }
    drop(heads);
    let covered = report.covered_seq.unwrap_or(0);

    let mut first_frame = true;
    for frame in reader.by_ref() {
        match frame {
            Ok(Frame::Head(head)) if first_frame && first_seq > 1 => {
                let _ = verifier.anchor(&head);
                compare_copies(
                    &mut report,
                    &mut copies,
                    head.record_seq(),
                    &head.record_hash(),
                );
            }
            Ok(Frame::Head(head)) => {
                let _ = verifier.push_head(&head);
            }
            Ok(Frame::Record(body)) => {
                let _ = verifier.push_record(&body);
                if let Ok(record) = Record::decode(&body) {
                    compare(
                        &mut report,
                        &mut events,
                        &mut copies,
                        &record,
                        &body,
                        covered,
                        pseudonym,
                        directory.as_ref().filter(|d| d.chain() == chain),
                        cef,
                    );
                }
            }
            Ok(Frame::End { .. }) => {}
            Err(error @ AuditError::Io(_)) => return Err(error),
            Err(error) => verifier.push_malformed(None, error),
        }
        first_frame = false;
    }
    report.export = verifier.finish(Some(export_time_ms));
    conclude(&mut report, copies, events, chain, first_seq, other_chain);
    Ok(report)
}

/// What is left once the export is read: heads received whose record the
/// export does not hold, events received that no record gave.
fn conclude(
    report: &mut SiemReport,
    copies: HashMap<u64, Vec<Copy>>,
    events: HashMap<Digest, Event>,
    chain: ChainId,
    first_seq: u64,
    mut other_chain: u64,
) {
    // Heads received whose record the export does not hold: truncation,
    // unless before the start of a partial export.
    let mut unseen: Vec<(u64, u64)> = copies
        .into_iter()
        .filter(|(seq, _)| seq.saturating_add(1) >= first_seq)
        .flat_map(|(seq, list)| {
            list.into_iter()
                .filter(|c| !c.seen)
                .map(move |c| (c.head_no, seq))
        })
        .collect();
    unseen.sort_unstable();
    for (head_no, record_seq) in unseen {
        report.report(SiemFinding::External {
            head_no,
            record_seq,
            fork: false,
        });
    }

    // Events received that no record gave.
    let chain_text = chain.to_string();
    let mut left: Vec<Box<str>> = Vec::new();
    for event in events.into_values() {
        match event.uid.split_once(':') {
            Some((c, seq)) if c == chain_text => {
                if seq.parse::<u64>().is_ok_and(|s| s < first_seq) {
                    report.before_export += 1;
                } else {
                    left.push(event.uid);
                }
            }
            Some(_) => other_chain += 1,
            None => left.push(event.uid),
        }
    }
    left.sort_unstable();
    for uid in left {
        report.report(SiemFinding::Unmatched { uid: uid.into() });
    }
    if other_chain > 0 {
        report.report(SiemFinding::OtherChain { count: other_chain });
    }
    if report.covered_seq.is_none() {
        report.report(SiemFinding::NoHead);
    }
}

/// One record of the export against what was received, in either format
/// (`with_cef`: some of it is in CEF).
#[allow(clippy::too_many_arguments, reason = "the state of one pass")]
fn compare(
    report: &mut SiemReport,
    events: &mut HashMap<Digest, Event>,
    copies: &mut HashMap<u64, Vec<Copy>>,
    record: &Record,
    body: &[u8],
    covered: u64,
    pseudonym: Option<&dyn Fn(&str) -> String>,
    directory: Option<&Directory>,
    with_cef: bool,
) {
    compare_copies(report, copies, record.seq, &record_hash(body));
    // Every way the core may have sent it: the setting of the names may
    // have changed, and the record may have been sent again since. With a
    // key, a record whose texts are in clear must not have been received so.
    let mut sent = vec![hidden(record, &|_| HIDDEN_TEXT.to_owned())];
    match pseudonym {
        Some(p) => sent.extend([pseudonymized(record, p), hidden(record, p)]),
        None => sent.push(record.clone()),
    }
    sent.dedup();
    let mut found = false;
    for sent in &sent {
        for format in [Format::Ocsf, Format::Cef] {
            let event = match format {
                Format::Ocsf => ocsf(sent, ""),
                Format::Cef if with_cef => cef(sent, ""),
                Format::Cef => continue,
            };
            let Some(event) = events.remove(&event_digest(event.as_bytes())) else {
                continue;
            };
            found = true;
            compare_names(report, &event, record, format, pseudonym, directory);
        }
    }
    if found {
        report.matched += 1;
    } else if record.seq <= covered {
        report.report(SiemFinding::Missing { seq: record.seq });
    } else {
        report.pending += 1;
    }
}

/// The names received with the event of `record` against those that
/// `directory` opens.
fn compare_names(
    report: &mut SiemReport,
    event: &Event,
    record: &Record,
    format: Format,
    pseudonym: Option<&dyn Fn(&str) -> String>,
    directory: Option<&Directory>,
) {
    if event.names.is_empty() {
        return;
    }
    let text = |d: &Digest| directory.and_then(|names| names.text(d));
    if named(record, &text).iter().any(|n| n.text.is_none()) {
        report.names_unproved += 1;
        return;
    }
    let names = pseudonym.map_or(Names::Clear, Names::Pseudonyms);
    let expected = event_named(format, record, "", names, &text);
    let (_, expected) = split_names(expected.as_bytes());
    if event.names.iter().any(|n| Some(*n) != expected) {
        report.report(SiemFinding::Unmatched {
            uid: event.uid.to_string(),
        });
    }
}

/// `event` without the names added to it, and their digest.
fn split_names(event: &[u8]) -> (Vec<u8>, Option<Digest>) {
    let (mark, end) = if is_cef(event) {
        (cef::NAMES, "")
    } else {
        (ENRICHMENTS, "}")
    };
    let Some(at) = find(event, mark.as_bytes()) else {
        return (event.to_vec(), None);
    };
    let (base, names) = event.split_at(at);
    let digest = ostena_crypto::sha256::digest_concat(&[b"n\0", names]);
    ([base, end.as_bytes()].concat(), Some(digest))
}

/// The heads received covering `seq` against its hash in the export.
fn compare_copies(
    report: &mut SiemReport,
    copies: &mut HashMap<u64, Vec<Copy>>,
    seq: u64,
    hash: &Digest,
) {
    let Some(list) = copies.get_mut(&seq) else {
        return;
    };
    let mut forks = Vec::new();
    for copy in list.iter_mut() {
        copy.seen = true;
        if copy.record_hash != *hash {
            forks.push(copy.head_no);
        }
    }
    for head_no in forks {
        report.report(SiemFinding::External {
            head_no,
            record_seq: seq,
            fork: true,
        });
    }
}

fn is_cef(event: &[u8]) -> bool {
    event.starts_with(b"CEF:")
}

/// The digest of an event of the core, OCSF or CEF, its product version
/// left out: the same for an event and its copy written by another version.
pub fn event_digest(event: &[u8]) -> Digest {
    if is_cef(event) {
        let version = event.strip_prefix(cef::PREFIX.as_bytes());
        // The version field, up to its unescaped `|`.
        let end = version.and_then(|v| {
            let mut escaped = false;
            v.iter().position(|&b| {
                let end = b == b'|' && !escaped;
                escaped = b == b'\\' && !escaped;
                end
            })
        });
        return match (version, end) {
            (Some(v), Some(end)) => ostena_crypto::sha256::digest_concat(&[b"c\0", &v[end..]]),
            _ => ostena_crypto::sha256::digest_concat(&[b"x\0", event]),
        };
    }
    ocsf_digest(event)
}

fn ocsf_digest(json: &[u8]) -> Digest {
    let Some(start) = find(json, PRODUCT_PREFIX.as_bytes()).map(|p| p + PRODUCT_PREFIX.len())
    else {
        return ostena_crypto::sha256::digest_concat(&[b"x\0", json]);
    };
    // The version string: `"`, escaped characters, `"`.
    let mut end = None;
    if json.get(start) == Some(&b'"') {
        let mut i = start + 1;
        while let Some(&b) = json.get(i) {
            match b {
                b'\\' => i += 2,
                b'"' => {
                    end = Some(i + 1);
                    break;
                }
                _ => i += 1,
            }
        }
    }
    match end {
        Some(end) => {
            ostena_crypto::sha256::digest_concat(&[b"v\0", &json[..start], b"\0", &json[end..]])
        }
        None => ostena_crypto::sha256::digest_concat(&[b"x\0", json]),
    }
}

/// The `metadata.uid` of an event, for the report; in CEF, the same from
/// `cs1` (chain) and `externalId` (record).
fn uid_of(event: &[u8]) -> String {
    if is_cef(event) {
        let chain = value_after(event, b" cs1=", b' ');
        let seq = value_after(event, b" externalId=", b' ');
        return match (chain, seq) {
            (Some(chain), Some(seq)) => format!("{chain}:{seq}"),
            _ => "?".into(),
        };
    }
    value_after(event, b",\"uid\":\"", b'"').unwrap_or_else(|| "?".into())
}

/// What follows `key`, up to `end`, printable; `None` if absent or empty.
fn value_after(event: &[u8], key: &[u8], end: u8) -> Option<String> {
    let start = find(event, key)? + key.len();
    let value: String = event[start..]
        .iter()
        .take_while(|&&b| b != end)
        .take(MAX_UID)
        .map(|&b| {
            if b.is_ascii_graphic() {
                char::from(b)
            } else {
                '?'
            }
        })
        .collect();
    (!value.is_empty()).then_some(value)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests;
