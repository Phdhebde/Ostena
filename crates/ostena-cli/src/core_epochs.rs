//! `ostena core audit epoch list|retire`: the epochs of the audit chain
//! (ADR-0034).
//!
//! The core closes the epochs itself; `list` shows them, and `retire`,
//! run as the owner of the schema (`migration_user`, as `ostena core
//! migrate`), deletes a closed epoch once its export, made beforehand by
//! `ostena core audit export --epoch`, is compared with the database.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::Path;
use std::process::ExitCode;

use ostena_core::db::{self, Role};
use ostena_core::epochs::{self, Epochs, RetireRules};
use ostena_core::schema;

use crate::audit::utc;
use crate::core::{admin, fail, init_admin_logging, load_for_database, runtime};

/// The listing of `epoch list`.
fn listing(epochs: &Epochs) -> String {
    let mut out = String::new();
    for r in &epochs.retired {
        let _ = writeln!(
            out,
            "époque {}\tretirée\tn° {} à {}\tle {} par {}",
            r.epoch,
            r.first_seq,
            r.last_seq,
            utc(r.retired_ms),
            r.actor
        );
    }
    for c in &epochs.closed {
        let _ = writeln!(
            out,
            "époque {}\tclose\tn° {} à {}\tle {}\ttête de clôture {}",
            c.epoch,
            c.first_seq,
            c.last_seq,
            utc(c.closed_ms),
            c.head_no
                .map_or_else(|| "absente".to_owned(), |h| format!("n° {h}"))
        );
    }
    let c = &epochs.current;
    let _ = writeln!(
        out,
        "époque {}\ten cours\tdepuis le n° {}\tle {}",
        c.epoch,
        c.first_seq,
        utc(c.started_ms)
    );
    out
}

/// `ostena core audit epoch list`.
pub(crate) fn list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    match admin(path, async |pool| epochs::list(&pool).await) {
        Ok(epochs) => {
            let _ = io::stdout().write_all(listing(&epochs).as_bytes());
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// `ostena core audit epoch retire <epoch> --export <file>`: as the owner
/// of the schema.
pub(crate) fn retire(path: &Path, epoch: u64, export: &Path) -> ExitCode {
    init_admin_logging(path);
    let file = match File::open(export) {
        Ok(file) => file,
        Err(e) => return fail(&format!("{} : {e}", export.display())),
    };
    let outcome = load_for_database(path).and_then(|loaded| {
        let rules = RetireRules {
            audit_days: loaded.core.retention().audit_days,
            timestamping: loaded.core.audit.timestamping.is_some(),
            now_ms: ostena_audit::unix_now_ms(),
        };
        runtime(1)?
            .block_on(async {
                let pool =
                    db::connect(&loaded.core.database, loaded.config.mode, Role::Owner).await?;
                schema::require_up_to_date(&pool).await?;
                epochs::retire(&pool, epoch, BufReader::new(file), rules).await
            })
            .map_err(|e| e.to_string())
    });
    match outcome {
        Ok(r) => {
            let _ = writeln!(
                io::stdout(),
                "époque {} retirée : enregistrements n° {} à {} ({}), {} tête(s) ; tête de \
                 clôture n° {} gardée ; export SHA-256 {} ; audit.epoch_retired n° {}",
                r.epoch,
                r.first_seq,
                r.last_seq,
                r.records,
                r.heads,
                r.head_no,
                ostena_crypto::release::hex(&r.export_sha256),
                r.seq
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}
