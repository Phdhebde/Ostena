//! `ostena core vault`: the vault of this core (ADR-0038). Run as the
//! service account of the core, which owns its identity at the vault.

use std::path::PathBuf;

use clap::Subcommand;
use ostena_common::logging::utc_text;
use ostena_core::vault_link::{self, VaultLinkError};
use ostena_vault_proto::token::PairingToken;

use crate::core::{admin_core, fail, init_admin_logging};

#[derive(Debug, Subcommand)]
pub(crate) enum CoreVaultCommand {
    /// Pair this core with the vault of `[core.vault]`, with the token made
    /// there (`ostena vault peer token --role core`).
    Pair {
        /// Read the token from the standard input instead of the terminal.
        #[arg(long)]
        stdin: bool,
        /// Replace the present pairing; then revoke the former one on the
        /// vault.
        #[arg(long)]
        replace: bool,
        /// Configuration file.
        #[arg(long, default_value_os_t = crate::core_config())]
        config: PathBuf,
    },
    /// Ask the vault what it knows of this core.
    Status {
        /// Configuration file.
        #[arg(long, default_value_os_t = crate::core_config())]
        config: PathBuf,
    },
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub(crate) fn main(command: CoreVaultCommand) -> std::process::ExitCode {
    let done = match command {
        CoreVaultCommand::Pair {
            stdin,
            replace,
            config,
        } => pair(&config, stdin, replace),
        CoreVaultCommand::Status { config } => status(&config),
    };
    match done.and_then(|text| crate::vault::say(&text)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

const NO_VAULT: &str = "section [core.vault] absente de la configuration";

fn pair(config: &std::path::Path, stdin: bool, replace: bool) -> Result<String, String> {
    init_admin_logging(config);
    let token =
        PairingToken::parse(&crate::agent_vault::read_token(stdin)?).map_err(|e| e.to_string())?;
    let paired = admin_core(config, async |pool, core| {
        Ok(match &core.vault {
            None => Err(NO_VAULT.to_owned()),
            Some(vault) => vault_link::pair(&pool, vault, &token, replace)
                .await
                .map_err(|e| e.to_string()),
        })
    })??;
    tracing::info!(event = "vault_link.paired", peer = %paired.id);
    let fingerprint = hex(&paired.grant_keys);
    Ok(format!(
        "core appairé sous l'identifiant {id}, certificat valable jusqu'au {until}\n\
         empreinte des clés de vérification des grants :\n  {fingerprint}\n\
         Sur le coffre, son administrateur compare cette empreinte puis valide :\n  \
         ostena vault peer confirm {id} --fingerprint {fingerprint}",
        id = paired.id,
        until = utc_text(paired.not_after),
    ))
}

fn status(config: &std::path::Path) -> Result<String, String> {
    init_admin_logging(config);
    let (state, ours) = admin_core(config, async |pool, core| {
        Ok(match &core.vault {
            None => Err(NO_VAULT.to_owned()),
            Some(vault) => vault_link::status(&pool, vault)
                .await
                .map_err(|e: VaultLinkError| e.to_string()),
        })
    })??;
    let same = state.grant_keys.is_some_and(|(_, theirs)| theirs == ours);
    Ok(format!(
        "coffre joint ; ce core y est {id}, {confirmed}\n\
         certificat valable jusqu'au {until}\n\
         empreinte des clés de vérification des grants : {fingerprint}{known}",
        id = state.id,
        confirmed = if state.confirmed {
            "validé"
        } else {
            "à valider sur le coffre (ostena vault peer confirm)"
        },
        until = utc_text(state.not_after),
        fingerprint = hex(&ours),
        known = if same {
            ""
        } else {
            "\nle coffre en a d'autres : le core en service les annonce dans la minute"
        },
    ))
}
