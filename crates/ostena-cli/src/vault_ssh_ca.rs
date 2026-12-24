//! `ostena vault ssh-ca …`: the replacement of the authority that the SSH
//! targets trust, step by step and without any access lost (ADR-0038,
//! section 11). Through the local socket, as the other commands of
//! [`crate::vault`]; the service decides, and refuses a step that would cut
//! an access.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use ostena_vault::control::Request;
use ostena_vault::ssh::replacement::{Access, Means, Progress, Seen, SshCaAction, Step};

use crate::vault::{ConfigArg, decode, json, say, send};

/// Largest file of `TrustedUserCAKeys` read.
const MAX_FILE: u64 = 32 * 1024;

#[derive(Debug, Subcommand)]
pub(crate) enum SshCaCommand {
    /// Where the replacement stands, and which accesses are confirmed. Exit
    /// code 1 while one is not.
    Status {
        /// Print it as JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Draw the next authority. It signs nothing yet: `ostena vault ssh-ca`
    /// then prints both, to put on every target.
    Prepare(ConfigArg),
    /// Log in to the targets not confirmed yet with a certificate of each
    /// authority, and run nothing there. Needs `[vault.rotation]` and the
    /// targets in `[vault.scope]`.
    Check {
        /// Only this machine, `host:port`, confirmed or not.
        server: Option<String>,
        /// Those already confirmed too.
        #[arg(long, conflicts_with = "server")]
        all: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Confirm a machine that the vault does not reach, from the content of
    /// the file its `TrustedUserCAKeys` names.
    Confirm {
        /// The machine, `host:port`.
        server: String,
        /// That content, read on the machine; `-`: the standard input.
        #[arg(long)]
        file: PathBuf,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Sign with the next authority. Refused while an access is not
    /// confirmed for both.
    Switch(ConfigArg),
    /// Sign with the former authority again.
    Revert(ConfigArg),
    /// Destroy the former authority, for good.
    Withdraw {
        /// Its fingerprint, `SHA256:…` (`ostena vault ssh-ca status`).
        #[arg(long)]
        fingerprint: String,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Give up the next authority, before a switch or after a return.
    Cancel(ConfigArg),
}

fn act(config: &ConfigArg, action: SshCaAction) -> Result<ostena_vault::control::Answer, String> {
    send(config, &Request::SshCa { action })
}

/// The whole progress, page after page.
fn progress(config: &ConfigArg) -> Result<Progress, String> {
    let page =
        |skip| -> Result<Progress, String> { decode(act(config, SshCaAction::Status { skip })?) };
    let mut whole = page(0)?;
    while whole.accesses.len() < whole.total {
        let next = page(whole.accesses.len())?;
        if next.accesses.is_empty() {
            break;
        }
        whole.accesses.extend(next.accesses);
    }
    Ok(whole)
}

fn is_confirmed(seen: Option<&Seen>) -> bool {
    seen.is_some_and(|s| s.former && s.new)
}

fn verdict(seen: Option<&Seen>) -> &'static str {
    match seen {
        None => "à confirmer",
        Some(Seen {
            former: true,
            new: true,
            by,
            ..
        }) => match by {
            Means::Probe => "confirmé par une connexion",
            Means::File => "confirmé par son fichier",
        },
        Some(Seen { former: true, .. }) => "REFUSE la nouvelle autorité",
        Some(Seen { new: true, .. }) => "REFUSE l'ancienne autorité",
        Some(_) => "REFUSE les deux autorités",
    }
}

fn status(config: &ConfigArg, as_json: bool) -> Result<(), String> {
    let now = progress(config)?;
    if as_json {
        json(&now)?;
    } else {
        say(match now.step {
            Step::None => "aucun remplacement en cours",
            Step::Prepared => "nouvelle autorité préparée ; l'ancienne signe",
            Step::Switched => "la nouvelle autorité signe ; l'ancienne reste à retirer",
        })?;
        say(&format!("autorité en service : {}", now.in_use))?;
        if let Some(other) = &now.other {
            say(&format!("autre autorité : {other}"))?;
        }
        if now.wait_secs > 0 {
            say(&format!(
                "certificats signés avant la bascule : encore {} s",
                now.wait_secs
            ))?;
        }
        for (access, seen) in &now.accesses {
            if now.step == Step::None {
                say(&format!("{access}"))?;
            } else {
                say(&format!("{access}  {}", verdict(seen.as_ref())))?;
            }
        }
        if now.altered > 0 {
            say(&format!(
                "fiches altérées, qui n'ouvrent rien : {} (ostena vault secret check)",
                now.altered
            ))?;
        }
    }
    if now.step == Step::None {
        return Ok(());
    }
    remaining(&now)
}

/// An error while an access is not confirmed.
fn remaining(now: &Progress) -> Result<(), String> {
    let left = now
        .accesses
        .iter()
        .filter(|(_, seen)| !is_confirmed(seen.as_ref()))
        .count();
    if left == 0 {
        Ok(())
    } else {
        Err(format!("{left} accès sur {} à confirmer", now.total))
    }
}

/// The machine of `access`, as typed by the administrator.
fn is_on(access: &Access, server: &str) -> bool {
    access
        .to_string()
        .strip_prefix(&access.account)
        .and_then(|rest| rest.strip_prefix('@'))
        == Some(server)
}

fn check(config: &ConfigArg, server: Option<&str>, all: bool) -> Result<(), String> {
    let now = progress(config)?;
    if now.step == Step::None {
        return Err("aucun remplacement en cours (ostena vault ssh-ca prepare)".into());
    }
    let mut tried = 0;
    for (access, seen) in &now.accesses {
        let chosen = match server {
            Some(server) => is_on(access, server),
            None => all || !is_confirmed(seen.as_ref()),
        };
        if !chosen {
            continue;
        }
        tried += 1;
        let access_named = access.to_string();
        let probe = SshCaAction::Probe {
            access: access.clone(),
        };
        // One machine that does not answer does not hide the others.
        match act(config, probe).and_then(decode::<Seen>) {
            Ok(seen) => say(&format!("{access_named}  {}", verdict(Some(&seen))))?,
            Err(e) => say(&format!("{access_named}  {e}"))?,
        }
    }
    if let (Some(server), 0) = (server, tried) {
        return Err(format!("aucune fiche en service pour {server}"));
    }
    remaining(&progress(config)?)
}

fn read(path: &Path) -> Result<String, String> {
    let failed = |e: std::io::Error| format!("{} : {e}", path.display());
    let mut text = String::new();
    if path == Path::new("-") {
        std::io::stdin().take(MAX_FILE).read_to_string(&mut text)
    } else {
        let file = std::fs::File::open(path).map_err(failed)?;
        file.take(MAX_FILE).read_to_string(&mut text)
    }
    .map_err(failed)?;
    Ok(text)
}

/// Runs a command.
pub(crate) fn run(command: SshCaCommand) -> Result<(), String> {
    match command {
        SshCaCommand::Status {
            json: as_json,
            config,
        } => status(&config, as_json),
        SshCaCommand::Prepare(config) => {
            let fingerprint: String = decode(act(&config, SshCaAction::Prepare {})?)?;
            say(&format!(
                "nouvelle autorité préparée : {fingerprint}\nPortez les deux lignes d'« ostena \
                 vault ssh-ca » sur chaque cible, puis lancez « ostena vault ssh-ca check »."
            ))
        }
        SshCaCommand::Check {
            server,
            all,
            config,
        } => check(&config, server.as_deref(), all),
        SshCaCommand::Confirm {
            server,
            file,
            config,
        } => {
            let file = read(&file)?;
            let action = SshCaAction::Confirm {
                server: server.clone(),
                file,
            };
            let seen: Seen = decode(act(&config, action)?)?;
            let said = format!("{server}  {}", verdict(Some(&seen)));
            if is_confirmed(Some(&seen)) {
                say(&said)
            } else {
                Err(said)
            }
        }
        SshCaCommand::Switch(config) => {
            act(&config, SshCaAction::Switch {})?;
            say(
                "la nouvelle autorité signe. Sauvegardez le coffre maintenant ; l'ancienne reste \
                 sur les cibles jusqu'à son retrait (ostena vault ssh-ca withdraw).",
            )
        }
        SshCaCommand::Revert(config) => {
            act(&config, SshCaAction::Revert {})?;
            say("l'ancienne autorité signe de nouveau")
        }
        SshCaCommand::Withdraw {
            fingerprint,
            config,
        } => {
            act(&config, SshCaAction::Withdraw { fingerprint })?;
            say(
                "ancienne autorité détruite. Portez la ligne d'« ostena vault ssh-ca » sur \
                 chaque cible, à la place des deux.",
            )
        }
        SshCaCommand::Cancel(config) => {
            let gone: String = decode(act(&config, SshCaAction::Cancel {})?)?;
            say(&format!(
                "nouvelle autorité {gone} détruite : retirez sa ligne des cibles"
            ))
        }
    }
}
