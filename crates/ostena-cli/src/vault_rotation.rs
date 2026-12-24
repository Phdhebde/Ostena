//! `ostena vault rotation`: how and when the vault changes the passwords it
//! keeps (ADR-0038, section 12). Through the local socket, as the other
//! commands of [`crate::vault`]; the service does the work.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use clap::Subcommand;
use ostena_vault::Id;
use ostena_vault::control::Request;
use ostena_vault::rotation::{Order, RotationAction, RotationLine};
use ostena_vault::sheet::{Destination, Method, Rotation, Stage};

use crate::vault::{ConfigArg, decode, destination, id, json, say, send};

#[derive(Debug, Subcommand)]
pub(crate) enum RotationCommand {
    /// Rotate the password of a sheet: by a reset in Active Directory
    /// (`--ad-dn`) or by `chpasswd` on a Linux machine (`--linux`). A
    /// password older than `--every-days` is changed at once.
    Set {
        /// Identifier of the sheet.
        #[arg(value_parser = id)]
        id: Id,
        /// Distinguished name of the account in the directory.
        #[arg(long, requires = "credential", required_unless_present = "linux")]
        ad_dn: Option<String>,
        /// Identifier of the sheet of the rotation account (type
        /// `rotation-account`), whose destination is the domain controller.
        #[arg(long, value_parser = id, requires = "ad_dn")]
        credential: Option<Id>,
        /// The Linux machine: `host:port,ssh-host-key=SHA256:…`.
        #[arg(long, value_parser = destination, requires = "linux_user", conflicts_with = "ad_dn")]
        linux: Option<Destination>,
        /// Its account that may run `chpasswd` through sudo.
        #[arg(long, requires = "linux")]
        linux_user: Option<String>,
        /// Change it at this age, in days.
        #[arg(long)]
        every_days: Option<u16>,
        /// Change it once the last session that uses it is over.
        #[arg(long)]
        after_session: bool,
        /// Characters of the passwords drawn, 24 to 127.
        #[arg(long, default_value_t = 32)]
        length: u8,
        /// Letters and digits only.
        #[arg(long)]
        alphanumeric: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Stop rotating the password of a sheet.
    Unset {
        /// Identifier of the sheet.
        #[arg(value_parser = id)]
        id: Id,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Change the password of a sheet as soon as no session uses it; try
    /// again the passwords of a rotation in incident.
    Run {
        /// Identifier of the sheet.
        #[arg(value_parser = id)]
        id: Id,
        /// Under the sessions too.
        #[arg(long)]
        force: bool,
        /// Wait this long, in seconds, for the end; exit code 1 without it.
        #[arg(long, default_value_t = 0)]
        wait: u64,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Try the password in use on its target, without changing it: after a
    /// restore of the vault or of a target. A password refused is an
    /// incident.
    Check {
        /// Identifier of the sheet.
        #[arg(value_parser = id, required_unless_present = "all")]
        id: Option<Id>,
        /// Every sheet with a rotation.
        #[arg(long, conflicts_with = "id")]
        all: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// List the rotations and where they stand. Exit code 1 if one is in
    /// incident.
    Status {
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
}

fn act(config: &ConfigArg, action: RotationAction) -> Result<(), String> {
    send(config, &Request::Rotation { action }).map(|_| ())
}

fn lines(config: &ConfigArg) -> Result<Vec<RotationLine>, String> {
    let mut all: Vec<RotationLine> = Vec::new();
    loop {
        let after = all.last().map(|l| l.id);
        let action = RotationAction::Status { after };
        let page: Vec<RotationLine> = decode(send(config, &Request::Rotation { action })?)?;
        if page.is_empty() {
            return Ok(all);
        }
        all.extend(page);
    }
}

/// Runs a command.
pub(crate) fn run(command: RotationCommand) -> Result<(), String> {
    match command {
        RotationCommand::Set {
            id,
            ad_dn,
            credential,
            linux,
            linux_user,
            every_days,
            after_session,
            length,
            alphanumeric,
            config,
        } => {
            let method = match (ad_dn.zip(credential), linux.zip(linux_user)) {
                (Some((dn, credential)), None) => Method::ActiveDirectory { credential, dn },
                (None, Some((server, user))) => Method::Linux { server, user },
                _ => return Err("--ad-dn et --credential, ou --linux et --linux-user".into()),
            };
            let rotation = Rotation {
                method,
                every_days,
                after_session,
                length,
                alphanumeric,
            };
            act(&config, RotationAction::Set { id, rotation })?;
            say("rotation réglée")
        }
        RotationCommand::Unset { id, config } => {
            act(&config, RotationAction::Unset { id })?;
            say("rotation retirée : le mot de passe en service le reste")
        }
        RotationCommand::Run {
            id,
            force,
            wait,
            config,
        } => {
            let order = if force { Order::Force } else { Order::Rotate };
            act(&config, RotationAction::Order { id, order })?;
            if wait == 0 {
                return say("rotation demandée (ostena vault rotation status)");
            }
            wait_for(&config, id, Duration::from_secs(wait))
        }
        RotationCommand::Check {
            id: one,
            all,
            config,
        } => {
            let ids: Vec<Id> = match one {
                Some(id) if !all => vec![id],
                _ => lines(&config)?.iter().map(|l| l.id).collect(),
            };
            let order = Order::Check;
            for id in &ids {
                act(&config, RotationAction::Order { id: *id, order })?;
            }
            say(&format!(
                "{} essai(s) demandé(s) (ostena vault rotation status)",
                ids.len()
            ))
        }
        RotationCommand::Status {
            json: as_json,
            config,
        } => status(&config, as_json),
    }
}

/// Until the order on `id` is carried out.
fn wait_for(config: &ConfigArg, id: Id, longest: Duration) -> Result<(), String> {
    let start = Instant::now();
    loop {
        let line = lines(config)?
            .into_iter()
            .find(|l| l.id == id)
            .ok_or("la rotation a été retirée")?;
        if line.stage == Some(Stage::Incident) && line.ordered.is_none() {
            return Err(format!(
                "incident : la cible refuse les mots de passe de {id}"
            ));
        }
        if line.ordered.is_none() && line.stage.is_none() {
            return say("mot de passe changé");
        }
        if start.elapsed() >= longest {
            return Err(format!(
                "pas encore terminée, elle continue : {}",
                shown(&line)
            ));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn shown(line: &RotationLine) -> String {
    let Some((account, method)) = &line.sheet else {
        return format!("{}  ALTÉRÉE", line.id);
    };
    let stage = match line.stage {
        None => "stable",
        Some(Stage::Prepared) => "préparée",
        Some(Stage::Applying) => "à réconcilier",
        Some(Stage::Incident) => "INCIDENT",
    };
    let mut text = format!(
        "{}  {account}  {method}  {stage}  en service depuis {}",
        line.id, line.changed_at
    );
    if let Some(days) = line.every_days {
        let _ = write!(text, "  tous les {days} j");
    }
    if line.after_session {
        text += "  après session";
    }
    if line.sessions > 0 {
        let _ = write!(text, "  {} session(s)", line.sessions);
    }
    if let Some(at) = &line.rotates_at {
        let _ = write!(text, "  CONSULTÉ, change le {at}");
    }
    if line.failures > 0 {
        let _ = write!(
            text,
            "  {} échec(s), {}, prochain essai {}",
            line.failures,
            line.last_code.as_deref().unwrap_or("?"),
            line.not_before
        );
    }
    text
}

fn status(config: &ConfigArg, as_json: bool) -> Result<(), String> {
    let all = lines(config)?;
    if as_json {
        json(&all)?;
    } else {
        all.iter().try_for_each(|line| say(&shown(line)))?;
    }
    let incidents = all
        .iter()
        .filter(|l| l.stage == Some(Stage::Incident))
        .count();
    if incidents == 0 {
        Ok(())
    } else {
        Err(format!("{incidents} rotation(s) en incident"))
    }
}
