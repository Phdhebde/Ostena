//! Offline check of the session transcripts against their seals
//! (ADR-0016): `ostena audit verify --transcripts <directory>`.
//!
//! Each `transcript.sealed` record of a verified export names a file,
//! `<session>.cast`, or `<session>.mkv` for an RDP recording (ADR-0023),
//! with its size and SHA-256. The file must be in the
//! directory and match (`AUD-E017`, `AUD-E018`). A transcript sealed as
//! incomplete is reported (`AUD-W006`), as is a `.cast` file the export does
//! not seal (`AUD-W005`), and so is a `.mkv` file. Every SSH or RDP session
//! opened in the export
//! (`access.session_opened`) must have its transcript sealed in it
//! (`AUD-E019`), unless it may still have been running at export time
//! (`AUD-W007`). A seal after the last signed head is reported for each
//! transcript (`AUD-W008`). Nothing else in the directory is read, and no
//! secret is needed.
//!
//! **Purged files** (ADR-0033). A file sealed in the export and absent from
//! the directory is not a break when a later `recording.purged` record of
//! the export names the same session and file with the digest of the seal:
//! it is counted ([`Report::transcripts_purged`]), and its purge record not
//! yet covered by a signed head is reported (`AUD-W010`). A purged file
//! still present, as sealed, is reported (`AUD-W011`). A file absent
//! without such a record stays an error (`AUD-E017`), as before.
//!
//! **Segments** (ADR-0041). A recording taken over by another core goes on
//! in `<session>.2.cast`, then `.3`, each sealed on its own: their numbers
//! follow one another, all the files are there, and the last seal says that
//! it is the last. Otherwise the rest is missing: `AUD-E019`, or `AUD-W007`
//! while the session may still run. An export that starts between two
//! segments (epochs, ADR-0034) says so: `AUD-W013`.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use ostena_crypto::sha256::Hasher;

use crate::AuditError;
use crate::verify::{Finding, Report, TranscriptPurge, TranscriptSeal, file_name};

/// Time after the maximum length of a session within which its transcript
/// may still be unsealed: the cut of the session, the end of the stream,
/// the seal.
const END_MARGIN_MS: u64 = 5 * 60 * 1000;
/// The same, from the last seal of a recording whose session is opened
/// before the export: longer than any session.
const ANY_SESSION_MS: u64 = 24 * 60 * 60 * 1000;

/// Whether `name` is that of a recorded file: `<uuid>.<extension>` or
/// `<uuid>.<segment>.<extension>`.
fn is_recording(name: &str) -> bool {
    let Some((_, rest)) = name.split_at_checked(36) else {
        return false;
    };
    let mut parts = rest.split('.');
    let (Some(""), Some(extension)) = (parts.next(), parts.next_back()) else {
        return false;
    };
    let segment = parts.next();
    parts.next().is_none()
        && segment.is_none_or(|n| n.parse::<u16>().is_ok())
        && ["cast", "mkv", "jsonl"]
            .iter()
            .any(|e| extension.eq_ignore_ascii_case(e))
}

/// The last seal of each session, in chain order, once the segments of each
/// recording are checked to follow one another across the exports.
fn last_seals(report: &mut Report, seals: &[TranscriptSeal]) -> Vec<TranscriptSeal> {
    let mut last: HashMap<[u8; 16], &TranscriptSeal> = HashMap::new();
    for seal in seals {
        match last.insert(seal.session, seal) {
            Some(previous) => {
                if let Err(why) = seal.after(previous) {
                    report.add(Finding::TranscriptSealInvalid { seq: seal.seq, why });
                }
            }
            None if seal.segment > 1 => report.add(Finding::TranscriptStartsBefore {
                file: seal.file_name(),
                seq: seal.seq,
            }),
            None => {}
        }
    }
    let mut last: Vec<_> = last.into_values().cloned().collect();
    last.sort_by_key(|s| s.seq);
    last
}

/// Size and SHA-256 of `path`, read in chunks.
fn measure(path: &Path) -> std::io::Result<(u64, [u8; 32])> {
    let mut file = File::open(path)?;
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.len(), hasher.finish()))
}

/// Checks the file of `seal` in `dir`, with the purge of its session.
fn check_file(
    report: &mut Report,
    dir: &Path,
    seal: &TranscriptSeal,
    file: String,
    purge: Option<&TranscriptPurge>,
) -> Result<(), AuditError> {
    let on_disk = match measure(&dir.join(&file)) {
        Ok(on_disk) => Some(on_disk),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(AuditError::Io(format!("{} : {e}", dir.display()))),
    };
    let purge = purge.filter(|p| p.purges(seal));
    match (seal.digest, on_disk) {
        // As sealed: with its digest, or absent when the core wrote
        // no file.
        (Some(sealed), Some(on_disk)) if sealed == on_disk => {
            if let Some(purge) = purge {
                report.add(Finding::TranscriptPurgedPresent {
                    file,
                    seq: purge.seq,
                });
                return Ok(());
            }
        }
        (None, None) => {}
        (Some(_), None) => {
            // Purged past its retention, sealed by its purge record.
            if let Some(purge) = purge {
                report.transcripts_purged += 1;
                if report.covered_seq.is_none_or(|covered| purge.seq > covered) {
                    report.add(Finding::TranscriptPurgeUncovered {
                        file,
                        seq: purge.seq,
                    });
                }
                return Ok(());
            }
            report.add(Finding::TranscriptMissing {
                file,
                seq: seal.seq,
            });
            return Ok(());
        }
        // Altered, or a file where the core sealed none.
        (_, Some(_)) => {
            report.add(Finding::TranscriptAltered {
                file,
                seq: seal.seq,
            });
            return Ok(());
        }
    }
    // A segment that another one follows has no end of its own.
    if !seal.complete && seal.last {
        report.add(Finding::TranscriptIncomplete {
            file,
            seq: seal.seq,
            code: seal.code.clone().unwrap_or_default(),
        });
    }
    Ok(())
}

/// Checks the transcripts of `dir` against the seals of `report`, and adds
/// the findings to it. The last seal of a file counts (it is sealed once; a
/// second seal would be an anomaly of the core, and the file must match the
/// last one).
///
/// # Errors
///
/// [`AuditError::Io`] if the directory cannot be listed.
pub fn check(report: &mut Report, dir: &Path) -> Result<(), AuditError> {
    let io = |e: std::io::Error| AuditError::Io(format!("{} : {e}", dir.display()));
    let seals = std::mem::take(&mut report.transcripts);
    let purges = std::mem::take(&mut report.purges);
    let ends = last_seals(report, &seals);
    // The last purge of each file.
    let by_file: HashMap<([u8; 16], u16), &TranscriptPurge> =
        purges.iter().map(|p| ((p.session, p.segment), p)).collect();
    let mut sealed = HashSet::with_capacity(seals.len());
    for seal in seals.iter().rev() {
        let file = seal.file_name();
        if !sealed.insert(file.clone()) {
            continue;
        }
        // A seal after the last signed head can still be changed together
        // with its file.
        if report.covered_seq.is_none_or(|covered| seal.seq > covered) {
            report.add(Finding::TranscriptSealUncovered {
                file: file.clone(),
                seq: seal.seq,
            });
        }
        check_file(
            report,
            dir,
            seal,
            file,
            by_file.get(&(seal.session, seal.segment)).copied(),
        )?;
    }
    let mut unsealed: Vec<String> = std::fs::read_dir(dir)
        .map_err(io)?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| is_recording(name) && !sealed.contains(name))
        .collect();
    unsealed.sort();
    for file in unsealed {
        report.add(Finding::TranscriptUnsealed { file });
    }
    // Every SSH, RDP or web session opened in the export has its
    // transcript, recording or journal sealed in it, unless it may still have been running at
    // export time.
    let export_ms = report.export_time_ms.unwrap_or(u64::MAX);
    let sessions = std::mem::take(&mut report.ssh_sessions);
    for opened in &sessions {
        let file = opened.file_name();
        if sealed.contains(&file) {
            continue;
        }
        if opened.ended_by_ms(END_MARGIN_MS) > export_ms {
            report.add(Finding::TranscriptPending {
                file,
                seq: opened.seq,
            });
        } else {
            report.add(Finding::TranscriptNeverSealed {
                file,
                seq: opened.seq,
            });
        }
    }
    // Every recording taken over goes on to a last segment.
    for seal in ends.iter().filter(|s| !s.last) {
        let ended_by = sessions
            .iter()
            .find(|s| s.session == seal.session)
            .map_or(seal.time_ms.saturating_add(ANY_SESSION_MS), |s| {
                s.ended_by_ms(END_MARGIN_MS)
            });
        let file = file_name(
            &seal.session,
            seal.segment.saturating_add(1),
            seal.extension,
        );
        let seq = seal.seq;
        report.add(if ended_by > export_ms {
            Finding::TranscriptPending { file, seq }
        } else {
            Finding::TranscriptNeverSealed { file, seq }
        });
    }
    report.ssh_sessions = sessions;
    report.transcripts = seals;
    report.purges = purges;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::{SshSession, TranscriptSeal};

    fn report(seals: Vec<TranscriptSeal>) -> Report {
        Report {
            records: 0,
            heads: 0,
            first_seq: None,
            last_seq: None,
            covered_seq: Some(100),
            findings: Vec::new(),
            errors: 0,
            warnings: 0,
            transcripts: seals,
            ssh_sessions: Vec::new(),
            purges: Vec::new(),
            transcripts_purged: 0,
            export_time_ms: Some(10_000_000),
            timestamps: 0,
            timestamps_verified: 0,
            last_timestamp: None,
            chain_id: None,
            anchor: None,
            epoch_started: None,
            epoch_closed: None,
            ends_closed: false,
        }
    }

    fn seal(session: u8, content: &[u8], complete: bool) -> TranscriptSeal {
        TranscriptSeal {
            seq: u64::from(session),
            session: [session; 16],
            digest: Some((content.len() as u64, ostena_crypto::sha256::digest(content))),
            complete,
            code: (!complete).then(|| "REC-E005".to_owned()),
            extension: "cast",
            segment: 1,
            last: true,
            time_ms: 0,
        }
    }

    #[test]
    fn files_are_checked_against_their_seals() {
        let dir =
            std::env::temp_dir().join(format!("ostena-audit-transcripts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ok = seal(1, b"{\"version\":2}\n", true);
        let cut = seal(2, b"{\"version\":2}\n[0.1,\"o\",\"x\"]\n", false);
        let altered = seal(3, b"original", true);
        let missing = seal(4, b"gone", true);
        std::fs::write(dir.join(ok.file_name()), b"{\"version\":2}\n").unwrap();
        std::fs::write(
            dir.join(cut.file_name()),
            b"{\"version\":2}\n[0.1,\"o\",\"x\"]\n",
        )
        .unwrap();
        std::fs::write(dir.join(altered.file_name()), b"0riginal").unwrap();
        let stray = seal(5, b"", true).file_name();
        std::fs::write(dir.join(&stray), b"").unwrap();
        std::fs::write(dir.join("notes.txt"), b"ignored").unwrap();
        assert_eq!(ok.file_name(), "01010101-0101-0101-0101-010101010101.cast");

        // Sealed without a file: none must be there.
        let mut none = seal(6, b"", false);
        none.digest = None;
        let mut appeared = seal(7, b"", false);
        appeared.digest = None;
        std::fs::write(dir.join(appeared.file_name()), b"added").unwrap();

        let mut r = report(vec![ok, cut, altered, missing, none, appeared]);
        check(&mut r, &dir).unwrap();
        let codes: Vec<&str> = r.findings.iter().map(Finding::code).collect();
        assert_eq!(
            codes,
            [
                "AUD-E018", "AUD-W006", "AUD-E017", "AUD-E018", "AUD-W006", "AUD-W005"
            ]
        );
        assert_eq!((r.errors, r.warnings), (3, 3));
        assert_eq!(r.exit_code(), 1);
        assert_eq!(r.transcripts.len(), 6);
        for finding in &r.findings {
            assert!(
                finding
                    .to_string()
                    .starts_with(&format!("[{}]", finding.code()))
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An SSH session opened in the export without a seal: an error once
    /// it must have ended, a warning while it may still run.
    #[test]
    fn every_ssh_session_has_its_transcript_sealed() {
        let dir = std::env::temp_dir().join(format!(
            "ostena-audit-transcripts-sessions-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sealed = seal(1, b"x", true);
        std::fs::write(dir.join(sealed.file_name()), b"x").unwrap();
        let opened = |session: u8, opened_ms: u64| SshSession {
            seq: u64::from(session) + 100,
            session: [session; 16],
            opened_ms,
            max_session_secs: 60,
            extension: "cast",
        };
        let mut r = report(vec![sealed]);
        // Its seal is after the last head.
        r.covered_seq = Some(0);
        // Sealed; ended long ago; may still run (export at 10 000 s).
        r.ssh_sessions = vec![opened(1, 0), opened(2, 0), opened(3, 9_900_000)];
        check(&mut r, &dir).unwrap();
        let codes: Vec<&str> = r.findings.iter().map(Finding::code).collect();
        assert_eq!(codes, ["AUD-W008", "AUD-E019", "AUD-W007"]);
        assert!(r.findings[1].to_string().contains("02020202-"));
        assert_eq!(r.exit_code(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ADR-0033: a file purged by a matching `recording.purged` record is
    /// not a break; a file removed by hand, or purged under another digest
    /// or before its seal, still is; a purged file still present is
    /// reported.
    #[test]
    fn purged_files_are_accepted_and_removed_ones_refused() {
        let dir = std::env::temp_dir().join(format!(
            "ostena-audit-transcripts-purged-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let purge_of = |seal: &TranscriptSeal, seq: u64| TranscriptPurge {
            seq,
            session: seal.session,
            digest: seal.digest.unwrap(),
            extension: seal.extension,
            segment: seal.segment,
        };
        let purged = seal(1, b"purged", true);
        let by_hand = seal(2, b"removed by hand", true);
        let other_digest = seal(3, b"original", true);
        let before_seal = seal(4, b"early", true);
        let present = seal(5, b"still here", true);
        let uncovered = TranscriptSeal {
            extension: "mkv",
            ..seal(6, b"recording", true)
        };
        std::fs::write(dir.join(present.file_name()), b"still here").unwrap();
        let mut wrong = purge_of(&other_digest, 50);
        wrong.digest.0 += 1;
        let records = vec![
            purge_of(&purged, 50),
            wrong,
            purge_of(&before_seal, 3),
            purge_of(&present, 50),
            purge_of(&uncovered, 150),
        ];
        let mut r = report(vec![
            purged,
            by_hand,
            other_digest,
            before_seal,
            present,
            uncovered,
        ]);
        r.purges = records;
        check(&mut r, &dir).unwrap();
        let codes: Vec<&str> = r.findings.iter().map(Finding::code).collect();
        assert_eq!(
            codes,
            ["AUD-W010", "AUD-W011", "AUD-E017", "AUD-E017", "AUD-E017"]
        );
        assert!(r.findings[0].to_string().contains(".mkv"));
        assert!(r.findings[2].to_string().contains("04040404-"));
        assert!(r.findings[3].to_string().contains("03030303-"));
        assert!(r.findings[4].to_string().contains("02020202-"));
        assert_eq!(r.transcripts_purged, 2);
        assert_eq!((r.errors, r.warnings), (3, 2));
        assert_eq!(r.purges.len(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ADR-0041: every file of a recording in segments is checked, and the
    /// rest of one that has no last segment is missing.
    #[test]
    fn every_segment_is_checked_up_to_the_last() {
        let dir =
            std::env::temp_dir().join(format!("ostena-audit-segments-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut seq = 0;
        let mut segment = |session: u8, segment: u16, last: bool| {
            seq += 1;
            let content = [session, u8::try_from(segment).unwrap()];
            let seal = TranscriptSeal {
                seq,
                segment,
                last,
                time_ms: 9_000_000,
                ..seal(session, &content, last)
            };
            std::fs::write(dir.join(seal.file_name()), content).unwrap();
            seal
        };
        let whole = [
            segment(1, 1, false),
            segment(1, 2, false),
            segment(1, 3, true),
        ];
        assert_eq!(
            whole[1].file_name(),
            "01010101-0101-0101-0101-010101010101.2.cast"
        );
        let codes = |seals: &[TranscriptSeal], export_ms: u64| {
            let mut r = report(seals.to_vec());
            r.export_time_ms = Some(export_ms);
            r.ssh_sessions = vec![SshSession {
                seq: 1,
                session: [1; 16],
                opened_ms: 0,
                max_session_secs: 60,
                extension: "cast",
            }];
            check(&mut r, &dir).unwrap();
            r.findings.iter().map(Finding::code).collect::<Vec<_>>()
        };
        assert_eq!(codes(&whole, 10_000_000), [""; 0]);
        // The end is missing, or may still come.
        assert_eq!(codes(&whole[..2], 10_000_000), ["AUD-W005", "AUD-E019"]);
        assert_eq!(codes(&whole[..2], 100_000), ["AUD-W005", "AUD-W007"]);
        // The start is in another export; without it, a gap.
        assert_eq!(codes(&whole[1..], 10_000_000)[0], "AUD-W013");
        let gap = [whole[0].clone(), whole[2].clone()];
        assert_eq!(codes(&gap, 10_000_000), ["AUD-E020", "AUD-W005"]);
        // A file altered, or gone, in the middle.
        std::fs::write(dir.join(whole[1].file_name()), b"??").unwrap();
        assert_eq!(codes(&whole, 10_000_000), ["AUD-E018"]);
        std::fs::remove_file(dir.join(whole[1].file_name())).unwrap();
        assert_eq!(codes(&whole, 10_000_000), ["AUD-E017"]);
        // Its purge excuses that file alone.
        let purge = |segment| TranscriptPurge {
            seq: 90,
            session: [1; 16],
            digest: whole[1].digest.unwrap(),
            extension: "cast",
            segment,
        };
        let mut r = report(whole.to_vec());
        r.purges = vec![purge(2)];
        check(&mut r, &dir).unwrap();
        assert!(r.findings.is_empty(), "{:?}", r.findings);
        r.purges = vec![purge(1)];
        check(&mut r, &dir).unwrap();
        assert!(r.has("AUD-E017"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_recorded_files_are_looked_at() {
        let id = "01010101-0101-0101-0101-010101010101";
        for name in [".cast", ".mkv", ".jsonl", ".2.cast", ".12.MKV"] {
            assert!(is_recording(&format!("{id}{name}")), "{name}");
        }
        for name in [
            "",
            ".state",
            ".2.state",
            "cast",
            ".2.3.cast",
            ".x.cast",
            ".cast.new",
        ] {
            assert!(!is_recording(&format!("{id}{name}")), "{name}");
        }
        assert!(!is_recording("notes.cast"));
    }

    proptest::proptest! {
        /// A purge excuses the absence of a sealed file exactly when it
        /// names the same session and file with the digest of the seal,
        /// after it; otherwise the absence stays `AUD-E017`.
        #[test]
        fn a_purge_excuses_only_its_own_file(
            session in proptest::prelude::any::<u8>(),
            other_session in proptest::prelude::any::<bool>(),
            mkv in proptest::prelude::any::<bool>(),
            size_delta in 0u64..2,
            flip in proptest::prelude::any::<bool>(),
            purge_seq in 0u64..200,
        ) {
            let dir = std::env::temp_dir().join(format!(
                "ostena-audit-purge-prop-{}",
                std::process::id()
            ));
            let _ = std::fs::create_dir_all(&dir);
            let sealed = seal(session, b"content", true);
            let (size, mut sha256) = sealed.digest.unwrap();
            if flip {
                sha256[0] ^= 1;
            }
            let purge = TranscriptPurge {
                seq: purge_seq,
                session: if other_session { [session ^ 1; 16] } else { [session; 16] },
                digest: (size + size_delta, sha256),
                extension: if mkv { "mkv" } else { "cast" },
                segment: 1,
            };
            let lawful = !other_session && !mkv && size_delta == 0 && !flip
                && purge_seq > sealed.seq;
            let mut r = report(vec![sealed]);
            r.purges = vec![purge];
            check(&mut r, &dir).unwrap();
            proptest::prop_assert_eq!(r.has("AUD-E017"), !lawful);
            proptest::prop_assert_eq!(r.transcripts_purged, u64::from(lawful));
        }
    }

    /// `REG-RDP-07`, offline: an RDP recording is checked against its seal
    /// like a transcript; any change to the file is found, an unsealed
    /// `.mkv` is reported, and an RDP session without a sealed recording is
    /// an error once it must have ended.
    #[test]
    fn reg_rdp_07_rdp_recordings_are_checked_against_their_seals() {
        let dir =
            std::env::temp_dir().join(format!("ostena-audit-recordings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mkv = |session: u8, content: &[u8]| TranscriptSeal {
            extension: "mkv",
            ..seal(session, content, true)
        };
        let content = b"\x1a\x45\xdf\xa3 matroska recording";
        let ok = mkv(1, content);
        assert_eq!(ok.file_name(), "01010101-0101-0101-0101-010101010101.mkv");
        std::fs::write(dir.join(ok.file_name()), content).unwrap();
        // One bit changed, one byte appended.
        let flipped = mkv(2, content);
        let mut altered = content.to_vec();
        altered[10] ^= 1;
        std::fs::write(dir.join(flipped.file_name()), &altered).unwrap();
        let longer = mkv(3, content);
        let mut appended = content.to_vec();
        appended.push(0);
        std::fs::write(dir.join(longer.file_name()), &appended).unwrap();
        // Sealed as a transcript: its .mkv twin is not it.
        let cast = seal(4, content, true);
        std::fs::write(dir.join(mkv(4, content).file_name()), content).unwrap();
        std::fs::write(dir.join(cast.file_name()), content).unwrap();
        let mut r = report(vec![ok, flipped, longer, cast]);
        r.ssh_sessions = vec![SshSession {
            seq: 200,
            session: [9; 16],
            opened_ms: 0,
            max_session_secs: 60,
            extension: "mkv",
        }];
        check(&mut r, &dir).unwrap();
        let codes: Vec<&str> = r.findings.iter().map(Finding::code).collect();
        assert_eq!(codes, ["AUD-E018", "AUD-E018", "AUD-W005", "AUD-E019"]);
        assert!(
            r.findings[2]
                .to_string()
                .contains("04040404-0404-0404-0404-040404040404.mkv")
        );
        assert!(r.findings[3].to_string().contains(".mkv"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The journal of a web session (ADR-0030) is sealed and checked like
    /// a recording: `.jsonl`, an unsealed one reported, a web session
    /// without its journal an error once it must have ended.
    #[test]
    fn web_journals_are_checked_against_their_seals() {
        let dir =
            std::env::temp_dir().join(format!("ostena-audit-journals-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let jsonl = |session: u8, content: &[u8]| TranscriptSeal {
            extension: "jsonl",
            ..seal(session, content, true)
        };
        let content = b"{\"v\":\"web-jsonl-v1\"}\n";
        let ok = jsonl(1, content);
        assert_eq!(ok.file_name(), "01010101-0101-0101-0101-010101010101.jsonl");
        std::fs::write(dir.join(ok.file_name()), content).unwrap();
        let altered = jsonl(2, content);
        std::fs::write(dir.join(altered.file_name()), b"{}\n").unwrap();
        std::fs::write(dir.join(jsonl(3, content).file_name()), content).unwrap();
        let mut r = report(vec![ok, altered]);
        r.ssh_sessions = vec![SshSession {
            seq: 200,
            session: [9; 16],
            opened_ms: 0,
            max_session_secs: 60,
            extension: "jsonl",
        }];
        check(&mut r, &dir).unwrap();
        let codes: Vec<&str> = r.findings.iter().map(Finding::code).collect();
        assert_eq!(codes, ["AUD-E018", "AUD-W005", "AUD-E019"]);
        assert!(r.findings[2].to_string().contains(".jsonl"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
