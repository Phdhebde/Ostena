//! `ostena backup`: what the offline workstation does with the encrypted
//! backups of the core and of the vault (ADR-0043). It keeps the recovery
//! key, opens one backup at a time, and tells a restored audit chain from a
//! truncated one. No network, no database.
//!
//! Exit codes of `check-chain`: 0 nothing lost, 1 a loss that no known
//! restoration explains, 2 losses that a known one explains, 3 usage or
//! input/output error.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Subcommand;
use ostena_audit::{
    EventKind, ExportReader, Frame, Head, Options, Record, TrustedKeys, Value, field, record_hash,
    verify_export,
};
use ostena_common::secret::SecretBytes;
use ostena_crypto::backup::{self, Header, Origin};
use ostena_crypto::release::hex;
use ostena_crypto::sha256::Hasher;
use ostena_platform::private_file::{self, Reader};

use crate::audit::{USAGE_ERROR, read_keys, utc};

#[derive(Debug, Subcommand)]
pub(crate) enum BackupCommand {
    /// Draw the recovery key, on the offline workstation: its public half
    /// goes to the machines that back up, its private half never leaves the
    /// offline media.
    KeyNew {
        /// Private key to create (mode 0600), on an encrypted medium.
        #[arg(long)]
        private_out: PathBuf,
        /// Public key to create.
        #[arg(long)]
        public_out: PathBuf,
    },
    /// Open one backup with the recovery key: writes the key of this backup
    /// only, for the machine that restores. The header of the backup is
    /// enough (its first 2 KiB).
    Unlock {
        /// The backup, or its beginning.
        file: PathBuf,
        /// The private recovery key.
        #[arg(long)]
        key: PathBuf,
        /// Opening key to create (mode 0600).
        #[arg(long)]
        out: PathBuf,
    },
    /// Tell what a backup says of itself and its SHA-256, without any key.
    Show {
        /// The backup.
        file: PathBuf,
    },
    /// Check an audit chain after a restoration: verify the export, then
    /// tell what each head kept elsewhere has become.
    CheckChain {
        /// Export of the chain (`audit export`), taken after the restoration.
        export: PathBuf,
        /// Public key of the heads (repeatable).
        #[arg(long = "key", required = true)]
        keys: Vec<PathBuf>,
        /// Heads kept outside the machine, one per line (repeatable).
        #[arg(long = "heads", required = true)]
        heads: Vec<PathBuf>,
        /// SHA-256 of a backup whose restoration was decided (repeatable):
        /// any other restoration explains nothing.
        #[arg(long = "backup-sha256", value_parser = digest)]
        backups: Vec<[u8; 32]>,
    },
}

/// A SHA-256 in hexadecimal digits.
pub(crate) fn digest(text: &str) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("SHA-256 attendu : 64 chiffres hexadécimaux".into());
    }
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

pub(crate) fn origin_name(origin: Origin) -> &'static str {
    match origin {
        Origin::Core => "core",
        Origin::Vault => "vault",
    }
}

pub(crate) fn at(path: &Path) -> impl Fn(io::Error) -> String + '_ {
    move |e| format!("{} : {e}", path.display())
}

/// The SHA-256 and the size of what is left of `file`.
pub(crate) fn hash_file(file: &mut impl Read) -> io::Result<([u8; 32], u64)> {
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut buf)? {
            0 => return Ok((hasher.digest(), hasher.len())),
            n => hasher.update(&buf[..n]),
        }
    }
}

/// Runs a command.
pub(crate) fn main(command: BackupCommand) -> ExitCode {
    let done = match command {
        BackupCommand::KeyNew {
            private_out,
            public_out,
        } => key_new(&private_out, &public_out),
        BackupCommand::Unlock { file, key, out } => unlock(&file, &key, &out),
        BackupCommand::Show { file } => show(&file),
        BackupCommand::CheckChain {
            export,
            keys,
            heads,
            backups,
        } => {
            return match check_chain(&export, &keys, &heads, &backups) {
                Ok((text, code)) => {
                    let _ = io::stdout().write_all(text.as_bytes());
                    ExitCode::from(code)
                }
                Err(e) => {
                    let _ = writeln!(io::stderr(), "ostena backup : {e}");
                    ExitCode::from(USAGE_ERROR)
                }
            };
        }
    };
    match done {
        Ok(text) => {
            let _ = writeln!(io::stdout(), "{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "{e}");
            ExitCode::FAILURE
        }
    }
}

fn write_secret(path: &Path, text: &SecretBytes) -> Result<(), String> {
    // SECRET-EXPOSURE: written to a private file, on the workstation that restores.
    #[expect(clippy::disallowed_methods)]
    private_file::create(path, text.expose_secret(), Reader::CurrentProcess).map_err(at(path))
}

fn key_new(private_out: &Path, public_out: &Path) -> Result<String, String> {
    if public_out.exists() {
        return Err(format!("{} existe déjà", public_out.display()));
    }
    let (private, public) = backup::new_recovery_key().map_err(|e| e.to_string())?;
    let print = backup::parse_public(&public).map_err(|e| e.to_string())?;
    write_secret(private_out, &private)?;
    File::create_new(public_out)
        .and_then(|mut f| f.write_all(&public).and_then(|()| f.sync_all()))
        .map_err(at(public_out))?;
    Ok(format!(
        "empreinte de la clé de récupération : {}",
        backup::fingerprint(&print)
    ))
}

fn unlock(file: &Path, key: &Path, out: &Path) -> Result<String, String> {
    let private = fs::read(key).map(SecretBytes::from).map_err(at(key))?;
    let private = backup::parse_private(&private)
        .map_err(|_| format!("{} : clé privée de récupération attendue", key.display()))?;
    let header = File::open(file)
        .map_err(at(file))
        .and_then(|mut f| Header::read(&mut f).map_err(|e| e.to_string()))?;
    let opening = header.unlock(&private).map_err(|e| e.to_string())?;
    write_secret(out, &opening.to_text())?;
    Ok(format!(
        "sauvegarde {} ({}) du {} : clé d'ouverture dans {}",
        hex(&header.id),
        origin_name(header.origin),
        utc(header.time.saturating_mul(1000)),
        out.display()
    ))
}

fn show(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(at(path))?;
    let header = Header::read(&mut file).map_err(|e| e.to_string())?;
    let mut file = File::open(path).map_err(at(path))?;
    let (sha256, size) = hash_file(&mut file).map_err(at(path))?;
    Ok(format!(
        "sauvegarde : {}\norigine : {}\ndate : {}\ntaille : {size}\nsha256 : {}\n\
         (l'en-tête n'est authentifié qu'à l'ouverture : comparez le SHA-256 avec celui noté à la \
         création)",
        hex(&header.id),
        origin_name(header.origin),
        utc(header.time.saturating_mul(1000)),
        hex(&sha256)
    ))
}

// ----------------------------------------------------------- check-chain

/// A restoration that the chain tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Restoration {
    /// Its `audit.restored` record.
    seq: u64,
    time_ms: u64,
    sha256: [u8; 32],
}

/// What a kept head has become.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// The chain still holds the record it covers.
    Present,
    /// Before the export.
    Before,
    /// Lost by the restoration told at this record.
    Restored(u64),
    /// Lost, and nothing known explains it.
    Unexplained,
}

/// The fate of `head`, whose record now has the hash `found` in the export
/// that begins at `first_seq`.
fn fate(
    head: &Head,
    found: Option<[u8; 32]>,
    first_seq: u64,
    restorations: &[Restoration],
    known: &[[u8; 32]],
) -> Fate {
    if head.record_seq() < first_seq {
        return Fate::Before;
    }
    if found == Some(head.record_hash()) {
        return Fate::Present;
    }
    // A restoration takes the place of the first record lost, and what it
    // lost was signed before it.
    restorations
        .iter()
        .find(|r| {
            r.seq <= head.record_seq() && head.time_ms() <= r.time_ms && known.contains(&r.sha256)
        })
        .map_or(Fate::Unexplained, |r| Fate::Restored(r.seq))
}

fn read_heads(paths: &[PathBuf], keys: &TrustedKeys) -> Result<Vec<Head>, String> {
    let mut heads = Vec::new();
    for path in paths {
        let text = fs::read_to_string(path).map_err(at(path))?;
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let head = Head::from_text(line).map_err(|e| format!("{} : {e}", path.display()))?;
            head.verify(keys)
                .map_err(|e| format!("{}, tête n° {} : {e}", path.display(), head.head_no()))?;
            heads.push(head);
        }
    }
    if heads.is_empty() {
        return Err("aucune tête gardée à comparer".into());
    }
    Ok(heads)
}

fn check_chain(
    export: &Path,
    keys: &[PathBuf],
    heads: &[PathBuf],
    known: &[[u8; 32]],
) -> Result<(String, u8), String> {
    let keys = read_keys(keys)?;
    let heads = read_heads(heads, &keys)?;
    let open = || File::open(export).map(BufReader::new).map_err(at(export));
    let named = |e: ostena_audit::AuditError| format!("{} : {e}", export.display());

    let report = verify_export(open()?, keys, Options::default()).map_err(named)?;
    let mut out = crate::audit::summary(export, &report);
    if report.exit_code() == 1 {
        return Ok((out, 1));
    }

    let reader = ExportReader::new(open()?).map_err(named)?;
    let (chain, first_seq) = (reader.chain_id(), reader.first_seq());
    if let Some(other) = heads.iter().find(|h| h.chain_id() != chain) {
        return Err(format!(
            "la tête n° {} est celle d'une autre chaîne ({})",
            other.head_no(),
            other.chain_id()
        ));
    }
    let mut found = vec![None; heads.len()];
    let mut restorations = Vec::new();
    for frame in reader {
        let Frame::Record(body) = frame.map_err(named)? else {
            continue;
        };
        let record = Record::decode(&body).map_err(named)?;
        for (head, found) in heads.iter().zip(&mut found) {
            if head.record_seq() == record.seq {
                *found = Some(record_hash(&body));
            }
        }
        if record.event == EventKind::AuditRestored.name()
            && let Some(Value::Bytes(sha256)) = record.field(field::SHA256)
            && let Ok(sha256) = <[u8; 32]>::try_from(&sha256[..])
        {
            restorations.push(Restoration {
                seq: record.seq,
                time_ms: record.time_ms,
                sha256,
            });
        }
    }

    let _ = writeln!(out, "\nRestaurations inscrites : {}", restorations.len());
    for r in &restorations {
        let _ = writeln!(
            out,
            "  n° {}, le {}, sauvegarde {}{}",
            r.seq,
            utc(r.time_ms),
            hex(&r.sha256),
            if known.contains(&r.sha256) {
                ""
            } else {
                " : INCONNUE (--backup-sha256)"
            }
        );
    }
    let mut code = u8::from(!restorations.iter().all(|r| known.contains(&r.sha256)));
    for (head, found) in heads.iter().zip(found) {
        let text = match fate(head, found, first_seq, &restorations, known) {
            Fate::Present => "présente".to_owned(),
            Fate::Before => "antérieure à l'export".to_owned(),
            Fate::Restored(seq) => {
                code = code.max(if code == 1 { 1 } else { 2 });
                format!(
                    "perdue, expliquée par la restauration n° {seq} : enregistrements n° {seq} à {} \
                     perdus, à relire dans le SIEM",
                    head.record_seq()
                )
            }
            Fate::Unexplained => {
                code = 1;
                "PERDUE SANS RESTAURATION CONNUE : chaîne tronquée ou réécrite".to_owned()
            }
        };
        let _ = writeln!(
            out,
            "Tête gardée n° {} (enregistrement n° {}, {}) : {text}",
            head.head_no(),
            head.record_seq(),
            utc(head.time_ms())
        );
    }
    let verdict = match code {
        0 => "rien de perdu",
        2 => "pertes expliquées par une restauration connue",
        _ => "PERTE OU RESTAURATION INEXPLIQUÉE",
    };
    let _ = writeln!(out, "Contrôle de la restauration : {verdict} (code {code})");
    Ok((out, code))
}

#[cfg(test)]
mod tests {
    use ostena_audit::{ChainId, UnsignedHead};
    use ostena_crypto::p256::SigningKey;

    use super::fate as fate_of;
    use super::*;

    #[test]
    fn only_a_known_and_later_restoration_explains_a_loss() {
        let key = SigningKey::generate().unwrap().0;
        let head = UnsignedHead::after(None, ChainId::random().unwrap(), 50, [7; 32], 1_000, 60)
            .sign(&key)
            .unwrap();
        let known = [[1u8; 32]];
        let restored = |seq, time_ms, sha: u8| {
            [Restoration {
                seq,
                time_ms,
                sha256: [sha; 32],
            }]
        };
        let fate = |found, first, r: &[Restoration]| fate_of(&head, found, first, r, &known);
        assert_eq!(fate(Some([7; 32]), 1, &[]), Fate::Present);
        assert_eq!(fate(None, 51, &[]), Fate::Before);
        assert_eq!(fate(None, 1, &[]), Fate::Unexplained);
        assert_eq!(fate(None, 1, &restored(40, 2_000, 1)), Fate::Restored(40));
        // The chain grew again past the lost record.
        assert_eq!(
            fate(Some([8; 32]), 1, &restored(50, 1_000, 1)),
            Fate::Restored(50)
        );
        // Another backup, a restoration after the record, or before the head.
        assert_eq!(fate(None, 1, &restored(40, 2_000, 2)), Fate::Unexplained);
        assert_eq!(fate(None, 1, &restored(51, 2_000, 1)), Fate::Unexplained);
        assert_eq!(fate(None, 1, &restored(40, 999, 1)), Fate::Unexplained);
    }

    #[test]
    fn a_digest_is_64_hexadecimal_digits() {
        assert_eq!(digest(&"0f".repeat(32)), Ok([0x0f; 32]));
        for bad in ["", "0f", &"0g".repeat(32), &"é".repeat(32)] {
            assert!(digest(bad).is_err(), "{bad}");
        }
    }
}
