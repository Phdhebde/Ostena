//! `ostena vault peer`: the core and the agents allowed to talk to the
//! vault (ADR-0038, sections 3 and 4). Through the local socket, as the
//! other commands of [`crate::vault`].

use std::io::{self, Write};

use clap::{Subcommand, ValueEnum};
use ostena_vault::Id;
use ostena_vault::control::{PeerAction, Request};
use ostena_vault::peers::{Invited, PeerSummary};
use ostena_vault::vault::Status;

use crate::vault::{ConfigArg, decode, json, say, send};

#[derive(Debug, Subcommand)]
pub(crate) enum PeerCommand {
    /// Make a pairing token, printed once: single use, 15 minutes.
    Token {
        /// Whom it is for.
        #[arg(long)]
        role: Role,
        /// Identifier of the agent (`ostena core agent list`).
        #[arg(long, required_if_eq("role", "agent"))]
        agent: Option<String>,
        /// Its gateway group.
        #[arg(long, required_if_eq("role", "agent"))]
        group: Option<String>,
        /// Name shown in the lists.
        #[arg(long, default_value = "")]
        label: String,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Validate a core, once the fingerprint of its grant keys was read on
    /// the core itself: nothing is released on its grants before.
    Confirm {
        /// Identifier of the core at the vault.
        id: String,
        /// Fingerprint printed by `ostena core vault pair`.
        #[arg(long)]
        fingerprint: String,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Say from which addresses an agent opens its SSH sessions, as the
    /// targets see them: its certificates are of use from there only.
    Addresses {
        /// Identifier of the agent.
        id: String,
        /// Addresses or networks (`10.0.0.0/24`), in place of the former
        /// ones.
        #[arg(required_unless_present = "none")]
        addresses: Vec<String>,
        /// None: the agent gets no certificate any more.
        #[arg(long, conflicts_with = "addresses")]
        none: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// List the core and the agents.
    List {
        /// Print them as JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Refuse one from now on and close its connections; works on a sealed
    /// vault.
    Revoke {
        /// Its identifier.
        id: String,
        #[command(flatten)]
        config: ConfigArg,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Role {
    /// A core.
    Core,
    /// A gateway agent.
    Agent,
}

fn id(text: &str) -> Result<Id, String> {
    Id::parse(text).ok_or_else(|| format!("« {} » : UUID attendu", text.escape_debug()))
}

pub(crate) fn run(command: PeerCommand) -> Result<(), String> {
    match command {
        PeerCommand::Token {
            role,
            agent,
            group,
            label,
            config,
        } => {
            let whom = match (role, agent, group) {
                (Role::Core, None, None) => Invited::Core {},
                (Role::Agent, Some(agent), Some(group)) => Invited::Agent {
                    agent: id(&agent)?,
                    group: id(&group)?,
                },
                _ => return Err("--agent et --group vont avec --role agent, et lui seul".into()),
            };
            token(&config, whom, label)
        }
        PeerCommand::Confirm {
            id: peer,
            fingerprint,
            config,
        } => {
            let id = id(&peer)?;
            let action = PeerAction::Confirm { id, fingerprint };
            send(&config, &Request::Peer { action })?;
            say(&format!("core {id} validé"))
        }
        PeerCommand::Addresses {
            id: peer,
            addresses,
            none: _,
            config,
        } => {
            let id = id(&peer)?;
            let text = if addresses.is_empty() {
                format!("agent {id} : plus aucune adresse, donc plus aucun certificat SSH")
            } else {
                format!(
                    "agent {id} : ses certificats SSH ne servent que depuis {}",
                    addresses.join(", ")
                )
            };
            let action = PeerAction::Addresses { id, addresses };
            send(&config, &Request::Peer { action })?;
            say(&text)
        }
        PeerCommand::List {
            json: as_json,
            config,
        } => list(&config, as_json),
        PeerCommand::Revoke { id: peer, config } => {
            let id = id(&peer)?;
            let action = PeerAction::Revoke { id };
            let answer = send(&config, &Request::Peer { action })?;
            if answer.value.get("revoked") == Some(&serde_json::Value::Bool(false)) {
                return say(&format!("{id} était déjà révoqué"));
            }
            say(&format!(
                "{id} révoqué, ses connexions sont fermées ; un agent se révoque aussi sur le \
                 core (ostena core agent revoke)"
            ))
        }
    }
}

fn token(config: &ConfigArg, whom: Invited, label: String) -> Result<(), String> {
    let status: Status = decode(send(config, &Request::Status {})?)?;
    let action = PeerAction::Invite { whom, label };
    let answer = send(config, &Request::Peer { action })?;
    let field = |name: &str| answer.value.get(name).cloned().unwrap_or_default();
    // The token alone on the standard output, to be piped; the rest is for
    // the eyes.
    let mut err = io::stderr();
    let _ = writeln!(
        err,
        "pair {}, jeton à usage unique valable {} minutes ; empreinte de l'autorité du coffre : \
         {}",
        field("id").as_str().unwrap_or("?"),
        field("ttl_secs").as_u64().unwrap_or(0) / 60,
        status.authority.as_deref().unwrap_or("?")
    );
    let mut out = io::stdout().lock();
    // SECRET-EXPOSURE: the token is shown once, to be carried to the client.
    #[expect(clippy::disallowed_methods)]
    let text = answer.secret.expose_secret();
    out.write_all(text)
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush())
        .map_err(|e| format!("jeton non affiché ({e}) : faites-en un autre"))
}

fn list(config: &ConfigArg, as_json: bool) -> Result<(), String> {
    let mut all: Vec<PeerSummary> = Vec::new();
    loop {
        let after = all.last().map(|p| p.id);
        let action = PeerAction::List { after };
        let page: Vec<PeerSummary> = decode(send(config, &Request::Peer { action })?)?;
        if page.is_empty() {
            break;
        }
        all.extend(page);
    }
    if as_json {
        return json(&all);
    }
    if all.is_empty() {
        return say("aucun pair");
    }
    all.iter().try_for_each(|peer| {
        let state = match peer.state.as_str() {
            "active" => "actif",
            "unconfirmed" => "à valider",
            "expired" => "expiré",
            "revoked" => "révoqué",
            "altered" => "ALTÉRÉ",
            "unverified" => "non vérifié (coffre scellé)",
            other => other,
        };
        let role = peer.role.as_deref().unwrap_or("?");
        say(&format!("{}  {role}  {state}  {}", peer.id, peer.label))?;
        if let Some(group) = peer.group {
            say(&format!("    groupe : {group}"))?;
        }
        if let Some((version, fingerprint)) = &peer.grant_keys {
            say(&format!(
                "    clés de vérification des grants n° {version} : {fingerprint}"
            ))?;
        }
        if let Some(fingerprint) = &peer.envelope_sha256 {
            say(&format!("    clé d'enveloppe : {fingerprint}"))?;
        }
        if !peer.addresses.is_empty() {
            say(&format!(
                "    sessions SSH depuis : {}",
                peer.addresses.join(", ")
            ))?;
        }
        match peer.not_after {
            Some(at) => say(&format!(
                "    certificat valable jusqu'à : {}",
                ostena_common::logging::utc_text(at)
            )),
            None => Ok(()),
        }
    })
}
