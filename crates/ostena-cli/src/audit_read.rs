//! `ostena audit read`: an export in text or in OCSF, one line per record,
//! with the names of the people when their directory is given (ADR-0036).
//! Offline and without any key: `ostena audit verify` says whether the
//! export is genuine; the names prove themselves against it.
//!
//! Exit codes: 0, or 3 for a usage or input/output error.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;

use ostena_audit::export::{ExportReader, Frame};
use ostena_audit::names::{Directory, actor_reference, field_reference, resolved};
use ostena_audit::siem::ocsf;
use ostena_audit::{ActorKind, Digest, Outcome, Record, Value};

use crate::audit::{USAGE_ERROR, read_names, utc};

/// `ostena audit read`.
pub(crate) fn run(export: &Path, names: Option<&Path>, json: bool) -> ExitCode {
    let mut out = BufWriter::new(io::stdout().lock());
    let result = read(export, names, json, &mut out);
    let flushed = out.flush();
    match result {
        Ok(()) if flushed.is_ok() => ExitCode::SUCCESS,
        // The reader of a pipe had enough.
        Ok(()) => ExitCode::from(USAGE_ERROR),
        Err(e) => {
            let _ = writeln!(io::stderr(), "ostena audit : {e}");
            ExitCode::from(USAGE_ERROR)
        }
    }
}

fn read(
    export: &Path,
    names: Option<&Path>,
    json: bool,
    out: &mut impl Write,
) -> Result<(), String> {
    let failed = |e: &dyn std::fmt::Display| format!("{} : {e}", export.display());
    let file = File::open(export).map_err(|e| failed(&e))?;
    let reader = ExportReader::new(BufReader::new(file)).map_err(|e| failed(&e))?;
    let names = names.map(|path| names_of(path, &reader)).transpose()?;
    let text = |reference: &Digest| names.as_ref().and_then(|n| n.text(reference));
    for frame in reader {
        let Frame::Record(body) = frame.map_err(|e| failed(&e))? else {
            continue;
        };
        let record = Record::decode(&body).map_err(|e| failed(&e))?;
        let record = resolved(&record, &text);
        let line = if json {
            ocsf(&record, ostena_common::VERSION)
        } else {
            line(&record)
        };
        writeln!(out, "{line}").map_err(|e| format!("sortie : {e}"))?;
    }
    Ok(())
}

/// The directory at `path`, if it is the one of the chain of `export`.
pub(crate) fn names_of<R: io::Read>(
    path: &Path,
    export: &ExportReader<R>,
) -> Result<Directory, String> {
    let names = read_names(path)?;
    if names.chain() == export.chain_id() {
        return Ok(names);
    }
    Err(format!(
        "{} : noms de la chaîne {}, et l'export est de la chaîne {}",
        path.display(),
        names.chain(),
        export.chain_id()
    ))
}

/// What is left of a person without their name: the start of the reference,
/// enough to follow it from line to line.
fn short(reference: &Digest) -> String {
    let mut out = String::from("ref:");
    for byte in &reference[..8] {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// One record. The texts are quoted and escaped: they come from people.
fn line(record: &Record) -> String {
    let outcome = match record.outcome {
        Outcome::Success => "réussi",
        Outcome::Refused => "refusé",
        Outcome::Failure => "échec",
    };
    let kind = match record.actor_kind {
        ActorKind::Core => "core",
        ActorKind::Admin => "admin",
        ActorKind::Agent => "agent",
        ActorKind::Peer => "pair",
        ActorKind::User => "utilisateur",
    };
    let actor =
        actor_reference(&record.actor).map_or_else(|| format!("{:?}", record.actor), |r| short(&r));
    let mut out = format!(
        "{}  {}  {}  {outcome}  {kind}:{actor}",
        record.seq,
        utc(record.time_ms),
        record.event,
    );
    for field in &record.fields {
        let _ = write!(out, "  {}=", field.name);
        let _ = match (&field.value, field_reference(&record.event, field)) {
            (_, Some(reference)) => write!(out, "{}", short(&reference)),
            (Value::Text(text), None) => write!(out, "{text:?}"),
            (Value::U64(n), None) => write!(out, "{n}"),
            (Value::Bool(b), None) => write!(out, "{b}"),
            (Value::Uuid(id), None) => {
                write!(out, "{}", ostena_audit::ChainId::from_bytes(*id))
            }
            (Value::Bytes(bytes), None) => bytes.iter().try_for_each(|b| write!(out, "{b:02x}")),
        };
    }
    out
}
