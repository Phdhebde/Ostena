//! `ostena vault checkout`: which passwords a person may see (ADR-0038,
//! section 13). The core decides who, after an approval; the vault only
//! shows what its own administrator allowed here.

use clap::Subcommand;
use ostena_vault::Id;
use ostena_vault::checkout::CheckoutAction;
use ostena_vault::control::Request;
use ostena_vault::sheet::Checkout;

use crate::vault::{ConfigArg, id, say, send};

#[derive(Debug, Subcommand)]
pub(crate) enum CheckoutCommand {
    /// Let the password of a sheet be shown to a person that the core names,
    /// once somebody else approved it. It needs a rotation: the password is
    /// changed `--minutes` after it was shown, whatever uses it.
    Allow {
        /// Identifier of the sheet.
        #[arg(value_parser = id)]
        id: Id,
        /// Minutes between the display and the change, 5 to 60.
        #[arg(long, default_value_t = 15)]
        minutes: u16,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Show it to nobody any more. One already seen still changes.
    Forbid {
        /// Identifier of the sheet.
        #[arg(value_parser = id)]
        id: Id,
        #[command(flatten)]
        config: ConfigArg,
    },
}

/// Runs a command.
pub(crate) fn run(command: CheckoutCommand) -> Result<(), String> {
    match command {
        CheckoutCommand::Allow {
            id,
            minutes,
            config,
        } => {
            let checkout = Checkout { minutes };
            let action = CheckoutAction::Allow { id, checkout };
            send(&config, &Request::Checkout { action })?;
            say(&format!(
                "consultation admise sur approbation : le mot de passe change {minutes} min après, \
                 même sous une session"
            ))
        }
        CheckoutCommand::Forbid { id, config } => {
            let action = CheckoutAction::Forbid { id };
            send(&config, &Request::Checkout { action })?;
            say("consultation retirée")
        }
    }
}
