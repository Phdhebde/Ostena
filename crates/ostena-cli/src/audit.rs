//! `ostena audit verify`: offline verification of an audit export
//! (ADR-0012), on any workstation, without any secret; several exports of
//! consecutive epochs are verified one by one, then their link (ADR-0034).
//!
//! Exit codes: 0 intact and covered by a signed head, 1 at least one error,
//! 2 warnings only, 3 usage or input/output error.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ostena_audit::export::ExportReader;
use ostena_audit::names::Directory;
use ostena_audit::{
    Finding, Head, HeadVerifyingKey, Options, Report, Severity, TrustedKeys, epoch, transcripts,
    verify_export,
};
use ostena_crypto::hybrid::key_file;
use ostena_crypto::pki;
use ostena_crypto::tsp::TsaTrust;

/// Exit code of a usage or input/output error.
pub(crate) const USAGE_ERROR: u8 = 3;

/// What `ostena audit verify` was given.
pub(crate) struct VerifyArgs<'a> {
    pub(crate) exports: &'a [PathBuf],
    pub(crate) keys: &'a [PathBuf],
    pub(crate) heads: &'a [String],
    pub(crate) transcripts: Option<&'a Path>,
    pub(crate) tsa_ca: &'a [PathBuf],
    pub(crate) json: bool,
    pub(crate) clock_tolerance_ms: u64,
    pub(crate) head_gap_tolerance_secs: u64,
}

/// `ostena audit verify`.
pub(crate) fn verify(args: &VerifyArgs<'_>) -> ExitCode {
    match run(args) {
        Ok((reports, links)) => {
            let (text, code) = match (&reports[..], args.exports) {
                ([report], [export]) => (
                    if args.json {
                        json(export, report)
                    } else {
                        summary(export, report)
                    },
                    report.exit_code(),
                ),
                _ => several(args, &reports, &links),
            };
            let _ = io::stdout().write_all(text.as_bytes());
            ExitCode::from(code)
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "ostena audit : {e}");
            ExitCode::from(USAGE_ERROR)
        }
    }
}

/// The trusted keys, from public key files (`ostena-p256-public-key-v1`, or
/// `ostena-hybrid-public-key-v1` for the heads in double signature).
pub(crate) fn read_keys(paths: &[PathBuf]) -> Result<TrustedKeys, String> {
    let mut keys = TrustedKeys::new();
    for path in paths {
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("{} : {e}", path.display()))?;
        let key = if key_file::is_public(&text) {
            key_file::decode_public(&text)
                .map(HeadVerifyingKey::from)
                .map_err(|e| e.to_string())
        } else {
            pki::decode_public_key(&text)
                .map(HeadVerifyingKey::from)
                .map_err(|e| e.to_string())
        }
        .map_err(|e| format!("{} : {e}", path.display()))?;
        keys.insert(key).map_err(|e| e.to_string())?;
    }
    Ok(keys)
}

/// The directory of the names of an export (ADR-0036).
pub(crate) fn read_names(path: &Path) -> Result<Directory, String> {
    let failed = |e: &dyn std::fmt::Display| format!("{} : {e}", path.display());
    let file = File::open(path).map_err(|e| failed(&e))?;
    Directory::read(BufReader::new(file)).map_err(|e| failed(&e))
}

/// The trusted certificates of the time-stamping authorities, from PEM
/// files; `None` without any.
pub(crate) fn read_tsa(paths: &[PathBuf]) -> Result<Option<TsaTrust>, String> {
    let mut trust: Option<TsaTrust> = None;
    for path in paths {
        let pem = std::fs::read(path).map_err(|e| format!("{} : {e}", path.display()))?;
        let more = TsaTrust::from_pem(&pem).map_err(|e| format!("{} : {e}", path.display()))?;
        match &mut trust {
            Some(trust) => trust.extend(more).map_err(|e| e.to_string())?,
            None => trust = Some(more),
        }
    }
    Ok(trust)
}

/// The first seq in the header of each export, to give each external head
/// to the export that holds its record.
fn first_seqs(exports: &[PathBuf]) -> Result<Vec<u64>, String> {
    exports
        .iter()
        .map(|path| {
            let file = File::open(path).map_err(|e| format!("{} : {e}", path.display()))?;
            // A malformed header is reported by the verification itself.
            Ok(ExportReader::new(BufReader::new(file)).map_or(1, |r| r.first_seq()))
        })
        .collect()
}

/// The reports of the exports, in order, and the findings of their links.
fn run(args: &VerifyArgs<'_>) -> Result<(Vec<Report>, Vec<Finding>), String> {
    let keys = read_keys(args.keys)?;
    let mut external_heads = Vec::with_capacity(args.heads.len());
    for head in args.heads {
        external_heads.push(read_head(head)?);
    }
    let tsa = read_tsa(args.tsa_ca)?;
    let firsts = first_seqs(args.exports)?;
    let mut reports = Vec::with_capacity(args.exports.len());
    for (i, export) in args.exports.iter().enumerate() {
        // An external head goes to the export whose range holds its record
        // (the first export takes the older ones, the last the newer ones).
        let mine = |h: &&Head| {
            let after_start = i == 0 || h.record_seq() >= firsts[i];
            let before_next = firsts.get(i + 1).is_none_or(|next| h.record_seq() < *next);
            after_start && before_next
        };
        let options = Options {
            tsa: tsa.clone(),
            external_heads: external_heads.iter().filter(mine).cloned().collect(),
            clock_tolerance_ms: args.clock_tolerance_ms,
            head_gap_tolerance_secs: args.head_gap_tolerance_secs,
        };
        let file = File::open(export).map_err(|e| format!("{} : {e}", export.display()))?;
        let report = verify_export(BufReader::new(file), keys.clone(), options)
            .map_err(|e| format!("{} : {e}", export.display()))?;
        reports.push(report);
    }
    let links = reports
        .windows(2)
        .filter_map(|pair| epoch::link(&pair[0], &pair[1]).err())
        .collect();
    if let Some(dir) = args.transcripts {
        // The seals, sessions and purges of every export, checked together
        // with the last one.
        let mut seals = Vec::new();
        let mut sessions = Vec::new();
        let mut purges = Vec::new();
        for report in &mut reports {
            seals.append(&mut report.transcripts);
            sessions.append(&mut report.ssh_sessions);
            purges.append(&mut report.purges);
        }
        if let Some(last) = reports.last_mut() {
            last.transcripts = seals;
            last.ssh_sessions = sessions;
            last.purges = purges;
            transcripts::check(last, dir).map_err(|e| e.to_string())?;
        }
    }
    Ok((reports, links))
}

/// The output of several exports: each summary, then their link.
fn several(args: &VerifyArgs<'_>, reports: &[Report], links: &[Finding]) -> (String, u8) {
    let link_code = u8::from(!links.is_empty());
    let code = reports
        .iter()
        .map(Report::exit_code)
        .fold(link_code, |a, b| match (a, b) {
            (1, _) | (_, 1) => 1,
            (2, _) | (_, 2) => 2,
            _ => 0,
        });
    if args.json {
        let exports: Vec<serde_json::Value> = args
            .exports
            .iter()
            .zip(reports)
            .filter_map(|(e, r)| serde_json::from_str(&json(e, r)).ok())
            .collect();
        let links: Vec<serde_json::Value> = links
            .iter()
            .map(|f| serde_json::json!({ "code": f.code(), "message": f.to_string() }))
            .collect();
        let value = serde_json::json!({ "exports": exports, "links": links, "exit_code": code });
        return (format!("{value}\n"), code);
    }
    let mut out = String::new();
    for (export, report) in args.exports.iter().zip(reports) {
        out.push_str(&summary(export, report));
        out.push('\n');
    }
    if links.is_empty() {
        let _ = writeln!(
            out,
            "Enchaînement des époques : {} export(s) qui se suivent",
            reports.len()
        );
    } else {
        let _ = writeln!(out, "Enchaînement des époques : {} rupture(s)", links.len());
        for finding in links {
            let _ = writeln!(out, "  {finding}");
        }
    }
    let _ = writeln!(out, "Résultat global : code {code}");
    (out, code)
}

/// A head given in its text form, or the file that holds it.
fn read_head(arg: &str) -> Result<Head, String> {
    let text = if Head::is_text(arg) {
        arg.to_owned()
    } else {
        std::fs::read_to_string(arg).map_err(|e| format!("--head {arg} : {e}"))?
    };
    Head::from_text(text.trim()).map_err(|e| format!("--head : {e}"))
}

/// `YYYY-MM-DD HH:MM:SS.mmm UTC` of Unix milliseconds.
pub(crate) fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{:03} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        ms % 1000
    )
}

fn seq(value: Option<u64>) -> String {
    value.map_or_else(|| "aucun".to_owned(), |v| format!("n° {v}"))
}

/// The French summary.
pub(crate) fn summary(export: &Path, report: &Report) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Export : {}", export.display());
    let _ = writeln!(
        out,
        "Enregistrements : {} (premier : {}, dernier : {})",
        report.records,
        seq(report.first_seq),
        seq(report.last_seq)
    );
    let _ = writeln!(
        out,
        "Têtes signées : {} ; dernier enregistrement couvert : {}",
        report.heads,
        seq(report.covered_seq)
    );
    if let Some(start) = report.epoch_started {
        let _ = writeln!(
            out,
            "Commence l'époque n° {} (ancrée sur la tête de clôture n° {})",
            start.epoch, start.head_no
        );
    }
    if let Some(closed) = report.epoch_closed {
        let _ = writeln!(
            out,
            "{} l'époque n° {} (enregistrements n° {} à {}, tête de clôture n° {})",
            if report.ends_closed {
                "Se termine par"
            } else {
                "Contient la clôture de"
            },
            closed.epoch,
            closed.first_seq,
            closed.record_seq,
            closed.head_no
        );
    }
    if !report.transcripts.is_empty() {
        let _ = writeln!(out, "Transcripts scellés : {}", report.transcripts.len());
    }
    if report.transcripts_purged > 0 {
        let _ = writeln!(
            out,
            "Transcripts purgés à échéance (recording.purged) : {}",
            report.transcripts_purged
        );
    }
    if report.timestamps > 0 {
        let _ = writeln!(
            out,
            "Horodatages RFC 3161 : {} ({} vérifié(s){})",
            report.timestamps,
            report.timestamps_verified,
            if report.timestamps_verified == 0 {
                " ; --tsa-ca pour les vérifier"
            } else {
                ""
            }
        );
    }
    if let Some((head_no, ms)) = report.last_timestamp {
        let _ = writeln!(
            out,
            "Dernière tête horodatée : n° {head_no}, existante au plus tard à {} (heure de l'autorité)",
            utc(ms)
        );
    }
    let _ = writeln!(
        out,
        "Constats : {} erreur(s), {} avertissement(s)",
        report.errors, report.warnings
    );
    for finding in &report.findings {
        let _ = writeln!(out, "  {finding}");
    }
    if report.dropped() > 0 {
        let _ = writeln!(out, "  … et {} constat(s) non affiché(s)", report.dropped());
    }
    let verdict = match report.exit_code() {
        0 => "chaîne intacte et couverte par une tête signée",
        2 => "chaîne intacte, avec des avertissements à examiner",
        _ => "CHAÎNE NON INTÈGRE OU NON VÉRIFIABLE",
    };
    let _ = writeln!(out, "Résultat : {verdict} (code {})", report.exit_code());
    out
}

/// The report as one JSON object.
pub(crate) fn json(export: &Path, report: &Report) -> String {
    let findings: Vec<serde_json::Value> = report
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "code": f.code(),
                "severity": match f.severity() {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                },
                "message": f.to_string(),
            })
        })
        .collect();
    let value = serde_json::json!({
        "export": export.display().to_string(),
        "records": report.records,
        "heads": report.heads,
        "first_seq": report.first_seq,
        "last_seq": report.last_seq,
        "covered_seq": report.covered_seq,
        "epoch_started": report.epoch_started.map(|s| s.epoch),
        "epoch_closed": report.epoch_closed.map(|c| c.epoch),
        "ends_closed": report.ends_closed,
        "transcripts": report.transcripts.len(),
        "transcripts_purged": report.transcripts_purged,
        "timestamps": report.timestamps,
        "timestamps_verified": report.timestamps_verified,
        "last_timestamp": report.last_timestamp.map(|(head_no, ms)| serde_json::json!({
            "head_no": head_no,
            "gen_time_ms": ms,
        })),
        "errors": report.errors,
        "warnings": report.warnings,
        "dropped": report.dropped(),
        "exit_code": report.exit_code(),
        "findings": findings,
    });
    format!("{value}\n")
}
