//! `ostena agent rdp-secret set`: deposits or changes the secret of a
//! resource account on the agent (ADR-0019, decision of 2026-11-30). The
//! password never passes on the command line: it is typed twice without
//! echo, or read from the standard input (`--stdin`, for a deployment
//! script).
//!
//! The file is written encrypted for the agent service only
//! ([`ostena_platform::account_secrets`]): DPAPI with the machine scope,
//! taken into account at the next session. RDP is served by the Windows
//! agent only (decision of 2026-11-30): elsewhere, the command refuses
//! (`AGT-E016`).

use std::path::Path;
use std::process::ExitCode;

#[cfg(all(windows, feature = "rdp"))]
use ostena_common::config::{Mode, SecretStorage};
#[cfg(all(windows, feature = "rdp"))]
use ostena_common::secret::SecretString;
#[cfg(all(windows, feature = "rdp"))]
use ostena_platform::account_secrets::{self, Protection, Sealing};

/// `AGT-E016`: RDP is not served by this agent (Windows agent only).
pub(crate) const RDP_UNAVAILABLE: &str = "AGT-E016";

/// The refusal of RDP on an agent that does not link the driver.
pub(crate) fn unavailable() -> String {
    format!(
        "[{RDP_UNAVAILABLE}] RDP non pris en charge sur cet agent : seul l'agent Windows \
         sert les sessions RDP (ADR-0019) ; retirez [agent.rdp] ou installez un agent Windows"
    )
}

fn fail(text: &str) -> ExitCode {
    #[allow(clippy::print_stderr, reason = "the command reports on the console")]
    {
        eprintln!("{text}");
    }
    ExitCode::FAILURE
}

/// Reads the secret: twice without echo on a terminal, or one line of the
/// standard input.
#[cfg(all(windows, feature = "rdp"))]
fn secret(stdin: bool) -> Result<SecretString, String> {
    if stdin {
        return ostena_platform::tty::read_stdin_line().map_err(|e| e.to_string());
    }
    let first = ostena_platform::tty::read_hidden("Mot de passe du compte : ")
        .map_err(|e| e.to_string())?;
    let second = ostena_platform::tty::read_hidden("Confirmation : ").map_err(|e| e.to_string())?;
    // SECRET-EXPOSURE: comparison of the two inputs, nothing kept.
    #[expect(clippy::disallowed_methods)]
    let same = first.expose_secret() == second.expose_secret();
    if !same {
        return Err("les deux saisies diffèrent".into());
    }
    Ok(first)
}

/// `ostena agent rdp-secret set --account <account>`.
///
/// Compiled into the Windows agent with RDP only: elsewhere, DPAPI and its
/// DLLs are not even linked (ADR-0019, section 12).
pub(crate) fn set(config: &Path, account: &str, stdin: bool) -> ExitCode {
    #[cfg(all(windows, feature = "rdp"))]
    {
        write_secret(config, account, stdin)
    }
    #[cfg(not(all(windows, feature = "rdp")))]
    {
        let _ = (config, account, stdin);
        fail(&unavailable())
    }
}

#[cfg(all(windows, feature = "rdp"))]
fn write_secret(config: &Path, account: &str, stdin: bool) -> ExitCode {
    let loaded = match crate::agent::read(config) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    let Some(rdp) = loaded.agent.as_ref().and_then(|a| a.rdp.as_ref()) else {
        return fail(&format!(
            "section [agent.rdp] absente de {} : accounts_dir n'est pas connu",
            config.display()
        ));
    };
    let protection = match rdp.secret_storage {
        SecretStorage::Platform => Protection::Platform,
        SecretStorage::Plain if loaded.mode == Mode::Production => {
            return fail(
                "[CFG-P028] agent.rdp.secret_storage = \"plain\" est refusé en production : \
                 les secrets des comptes sont chiffrés au repos",
            );
        }
        SecretStorage::Plain => Protection::Plain,
    };
    // The TPM in production; the host key admitted in development only.
    let sealing = match loaded.mode {
        Mode::Production => Sealing::Tpm,
        Mode::Development => Sealing::Auto,
    };
    let value = match secret(stdin) {
        Ok(v) => v,
        Err(e) => return fail(&format!("secret non lu : {e}")),
    };
    match account_secrets::write(&rdp.accounts_dir, account, &value, protection, sealing) {
        Ok(path) => {
            #[allow(clippy::print_stdout, reason = "the command reports on the console")]
            {
                println!(
                    "Secret du compte « {account} » écrit dans {}.",
                    path.display()
                );
            }
            tracing::info!(
                event = "agent.rdp_secret_written",
                account = %account,
                file = %path.display(),
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e.to_string()),
    }
}
