//! `ostena audit verify-siem`: proves, offline, that what a SIEM collector
//! received is complete and intact, against an export of the chain
//! (ADR-0012, « Export syslog TLS en OCSF »; plan M3, line 12).
//!
//! Exit codes: 0 complete and intact, 1 at least one error (in the copy or
//! in the export), 2 warnings only, 3 usage or input/output error.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ostena_audit::siem::check::{Received, SiemReport, check};
use ostena_audit::siem::{FrameDecoder, MAX_MESSAGE, pseudonym};
use ostena_audit::{Options, Severity};
use ostena_common::secret::SecretBytes;
use ostena_crypto::hmac::HmacKey;

use crate::audit::{USAGE_ERROR, read_keys, read_names, summary};

/// How the collector stored what it received.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum Format {
    /// The RFC 5425 stream: octet-counted frames, as on the wire.
    Frames,
    /// One RFC 5424 message per line.
    Lines,
}

/// What `ostena audit verify-siem` was given.
pub(crate) struct VerifySiemArgs<'a> {
    pub(crate) received: &'a Path,
    pub(crate) format: Format,
    pub(crate) export: &'a Path,
    pub(crate) keys: &'a [PathBuf],
    pub(crate) pseudonym_key: Option<&'a Path>,
    pub(crate) names: Option<&'a Path>,
    pub(crate) json: bool,
    pub(crate) clock_tolerance_ms: u64,
    pub(crate) head_gap_tolerance_secs: u64,
}

/// `ostena audit verify-siem`.
pub(crate) fn verify_siem(args: &VerifySiemArgs<'_>) -> ExitCode {
    match run(args) {
        Ok(report) => {
            let text = if args.json {
                json(args, &report)
            } else {
                text(args, &report)
            };
            let _ = io::stdout().write_all(text.as_bytes());
            ExitCode::from(report.exit_code())
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "ostena audit : {e}");
            ExitCode::from(USAGE_ERROR)
        }
    }
}

fn run(args: &VerifySiemArgs<'_>) -> Result<SiemReport, String> {
    let keys = read_keys(args.keys)?;
    let key = match args.pseudonym_key {
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|e| format!("{} : {e}", path.display()))?;
            Some(
                HmacKey::new(&SecretBytes::from(bytes))
                    .map_err(|e| format!("{} : {e} (32 octets attendus)", path.display()))?,
            )
        }
        None => None,
    };
    let mut received = Received::new(keys);
    if let Some(path) = args.names {
        received = received.with_names(read_names(path)?);
    }
    let file =
        File::open(args.received).map_err(|e| format!("{} : {e}", args.received.display()))?;
    read_received(file, args.format, &mut received)
        .map_err(|e| format!("{} : {e}", args.received.display()))?;
    let options = Options {
        clock_tolerance_ms: args.clock_tolerance_ms,
        head_gap_tolerance_secs: args.head_gap_tolerance_secs,
        ..Options::default()
    };
    let export = File::open(args.export).map_err(|e| format!("{} : {e}", args.export.display()))?;
    let of = |text: &str| -> String {
        key.as_ref()
            .map_or_else(String::new, |key| pseudonym(key, text))
    };
    let pseudonym: Option<&dyn Fn(&str) -> String> = key.as_ref().map(|_| &of as _);
    check(received, BufReader::new(export), options, pseudonym)
        .map_err(|e| format!("{} : {e}", args.export.display()))
}

/// Reads the capture into `received`, in bounded memory.
pub(crate) fn read_received<R: Read>(
    mut reader: R,
    format: Format,
    received: &mut Received,
) -> io::Result<()> {
    let mut chunk = vec![0u8; 64 * 1024];
    match format {
        Format::Frames => {
            let mut decoder = FrameDecoder::new();
            loop {
                let n = reader.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                decoder.push(&chunk[..n]);
                loop {
                    match decoder.next_message() {
                        Ok(Some(message)) => received.push(&message),
                        Ok(None) => break,
                        Err(error) => {
                            // The stream cannot be resynchronised.
                            received.push_unreadable(error);
                            return Ok(());
                        }
                    }
                }
            }
            if decoder.pending() > 0 {
                received.push_unreadable(ostena_audit::siem::SiemError::Frame(
                    "trame tronquée en fin de fichier",
                ));
            }
        }
        Format::Lines => {
            let mut line: Vec<u8> = Vec::new();
            let mut skipping = false;
            loop {
                let n = reader.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                for &b in &chunk[..n] {
                    if b == b'\n' {
                        if !skipping {
                            if line.last() == Some(&b'\r') {
                                line.pop();
                            }
                            if !line.is_empty() {
                                received.push(&line);
                            }
                        }
                        line.clear();
                        skipping = false;
                    } else if !skipping {
                        line.push(b);
                        if line.len() > MAX_MESSAGE + 1 {
                            // Too long for a message of the core: kept
                            // as such (unmatched), the rest skipped.
                            received.push(&line);
                            line.clear();
                            skipping = true;
                        }
                    }
                }
            }
            if !skipping && !line.is_empty() {
                received.push(&line);
            }
        }
    }
    Ok(())
}

fn seq(value: Option<u64>) -> String {
    value.map_or_else(|| "aucun".into(), |s| s.to_string())
}

fn text(args: &VerifySiemArgs<'_>, report: &SiemReport) -> String {
    let mut out = summary(args.export, &report.export);
    let _ = writeln!(out, "Copie du collecteur : {}", args.received.display());
    let _ = writeln!(
        out,
        "Messages reçus : {} ; événements distincts : {} ; doublons : {}",
        report.messages, report.events, report.duplicates
    );
    let _ = writeln!(
        out,
        "Têtes signées reçues : {} ; dernier enregistrement couvert : {}",
        report.heads,
        seq(report.covered_seq)
    );
    let _ = writeln!(
        out,
        "Enregistrements retrouvés : {} ; pas encore reçus après la dernière tête : {}{}",
        report.matched,
        report.pending,
        if report.before_export > 0 {
            format!(" ; antérieurs à l'export : {}", report.before_export)
        } else {
            String::new()
        }
    );
    if args.pseudonym_key.is_some() {
        let _ = writeln!(out, "Pseudonymes recalculés avec la clé donnée");
    }
    if report.names_unproved > 0 {
        let _ = writeln!(
            out,
            "Événements dont les noms reçus n'ont pas pu être comparés : {}{}",
            report.names_unproved,
            if args.names.is_none() {
                " (--names pour les vérifier)"
            } else {
                ""
            }
        );
    }
    let _ = writeln!(
        out,
        "Constats sur la copie : {} erreur(s), {} avertissement(s)",
        report.errors, report.warnings
    );
    for finding in &report.findings {
        let _ = writeln!(out, "  {finding}");
    }
    let shown = report.findings.len() as u64;
    if report.errors + report.warnings > shown {
        let _ = writeln!(
            out,
            "  … et {} constat(s) non affiché(s)",
            report.errors + report.warnings - shown
        );
    }
    let verdict = match report.exit_code() {
        0 => "copie complète et intègre jusqu'à la dernière tête reçue",
        2 => "copie complète et intègre, avec des avertissements à examiner",
        _ => "COPIE INCOMPLÈTE, ALTÉRÉE OU NON VÉRIFIABLE",
    };
    let _ = writeln!(
        out,
        "Résultat SIEM : {verdict} (code {})",
        report.exit_code()
    );
    out
}

fn json(args: &VerifySiemArgs<'_>, report: &SiemReport) -> String {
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
    let export: serde_json::Value =
        serde_json::from_str(&crate::audit::json(args.export, &report.export))
            .unwrap_or(serde_json::Value::Null);
    let value = serde_json::json!({
        "received": args.received.display().to_string(),
        "messages": report.messages,
        "events": report.events,
        "duplicates": report.duplicates,
        "heads": report.heads,
        "covered_seq": report.covered_seq,
        "matched": report.matched,
        "pending": report.pending,
        "before_export": report.before_export,
        "pseudonymized": args.pseudonym_key.is_some(),
        "names_unproved": report.names_unproved,
        "errors": report.errors,
        "warnings": report.warnings,
        "exit_code": report.exit_code(),
        "findings": findings,
        "export": export,
    });
    format!("{value}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(data: &[u8], format: Format) -> Received {
        let mut received = Received::new(ostena_audit::TrustedKeys::new());
        read_received(data, format, &mut received).unwrap();
        received
    }

    #[test]
    fn lines_and_frames_are_split() {
        let m = b"<110>1 - h ostena - audit - {}";
        let mut framed = ostena_audit::siem::frame(m);
        framed.extend(ostena_audit::siem::frame(m));
        assert_eq!(read(&framed, Format::Frames).messages(), 2);
        // A frame cut at the end is reported, as one more message.
        assert_eq!(
            read(&framed[..framed.len() - 3], Format::Frames).messages(),
            2
        );
        assert_eq!(read(b"x 12", Format::Frames).messages(), 1);
        let mut lines = m.to_vec();
        lines.extend_from_slice(b"\r\n\n");
        lines.extend_from_slice(m);
        assert_eq!(read(&lines, Format::Lines).messages(), 2);
        // An endless line: one message, the rest skipped.
        let long = vec![b'a'; MAX_MESSAGE * 3];
        assert_eq!(read(&long, Format::Lines).messages(), 1);
    }
}
