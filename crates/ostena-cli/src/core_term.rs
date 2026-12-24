//! `ostena agent core-term reset`: makes the agent forget the highest core
//! term it has seen (ADR-0041), after confirmation, the agent stopped.
//!
//! The term only goes back when the core database is restored in a new
//! cluster (a logical dump): every agent then refuses the core
//! (`TUN-E031`), which is what protects it from a former active node. The
//! operator says here, agent by agent, that the lower term is the right
//! one. Also the way out of a damaged file.
//!
//! The file is kept as `<file>.reset-<time>`. The agent then accepts the
//! term of the next core that answers, and none lower afterwards. The
//! operation is logged (`core_term.reset`).

use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use ostena_common::config::{self, LoggingConfig};
use ostena_platform::control::{ControlListener, DEFAULT_ENDPOINT};
use ostena_tunnel::term;

use crate::core_link::core_term_state;

/// What the operator types to confirm.
const CONFIRMATION: &str = "oublier le mandat";

fn say(text: &str) {
    let _ = writeln!(io::stderr(), "{text}");
}

/// Asks for [`CONFIRMATION`] on standard input.
fn confirmed(path: &Path, known: Option<u64>) -> bool {
    let state = known.map_or_else(
        || format!("{} est illisible.", path.display()),
        |term| format!("Mandat le plus haut connu de cet agent : {term}."),
    );
    say(&format!(
        "{state}\nL'oublier fait accepter à l'agent le prochain core qui répond, quel que soit son \
         mandat, y compris un ancien nœud actif. Vérifiez d'abord que ce nœud est éteint ou \
         débranché, et que le mandat du core en service (`ostena core pair status`) est bien plus \
         bas à cause d'une base restaurée.\nTapez « {CONFIRMATION} » pour confirmer :"
    ));
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).is_ok() && line.trim() == CONFIRMATION
}

/// `ostena agent core-term reset`.
pub(crate) fn reset(config_path: &Path, yes: bool) -> ExitCode {
    if ostena_common::logging::init(&LoggingConfig::default()).is_err() {
        return ExitCode::FAILURE;
    }
    match run(config_path, yes) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(event = "core_term.reset_failed", "{e}");
            ExitCode::FAILURE
        }
    }
}

fn run(config_path: &Path, yes: bool) -> Result<(), String> {
    let config = config::load_for_enrollment(config_path).map_err(|e| e.to_string())?;
    let agent = config
        .agent
        .ok_or("la configuration n'a pas de section [agent]")?;
    let path = core_term_state(&agent);
    let endpoint = agent
        .control_endpoint
        .as_deref()
        .unwrap_or(DEFAULT_ENDPOINT);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    // Holding the control endpoint proves the agent is stopped, and keeps it
    // from starting meanwhile: a running agent would write its term again.
    let _guard = runtime.enter();
    let _control = ControlListener::bind(endpoint).map_err(|e| {
        format!("l'agent semble en marche ({e}) : arrêtez-le avant d'oublier le mandat")
    })?;
    let known = match term::read(&path) {
        Ok(None) => {
            say(&format!(
                "{} n'existe pas : aucun mandat à oublier.",
                path.display()
            ));
            return Ok(());
        }
        Ok(known) => known,
        // Damaged; anything else (rights, disk) fails at the rename below.
        Err(_) => None,
    };
    if !yes && !confirmed(&path, known) {
        return Err("abandon : confirmation absente".into());
    }
    let mut backup = path.as_os_str().to_owned();
    backup.push(format!(".reset-{}", ostena_grant::unix_now()));
    std::fs::rename(&path, &backup).map_err(|e| format!("{} : {e}", path.display()))?;
    tracing::warn!(
        event = "core_term.reset",
        path = %path.display(),
        backup = %Path::new(&backup).display(),
        term = known,
        "mandat du core oublié ; l'original est conservé. L'agent acceptera le mandat du prochain \
         core qui répondra"
    );
    Ok(())
}
