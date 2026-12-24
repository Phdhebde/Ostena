//! `ostena core scim add|list|rotate|revoke|allow-departures`: the SCIM
//! clients of the identity providers (ADR-0040, section 9).

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use ostena_common::secret::SecretString;
use ostena_core::scim::clients::{self, ClientRow, DEFAULT_TOKEN_DAYS};
use ostena_platform::private_file::{self, Reader};

use crate::audit::utc;
use crate::core::{admin, admin_core, fail, init_admin_logging};

/// What every command takes.
#[derive(Debug, Args)]
pub(crate) struct Common {
    /// Configuration file.
    #[arg(long, default_value_os_t = crate::core_config())]
    config: PathBuf,
}

/// The token of a client.
#[derive(Debug, Args)]
pub(crate) struct Token {
    /// Life of the token in days (1 to 365).
    #[arg(long, default_value_t = DEFAULT_TOKEN_DAYS)]
    days: u32,
    /// File to create for the token (mode 0600, never overwritten), or `-`
    /// for standard output. It is shown nowhere else, nor again.
    #[arg(long)]
    out: PathBuf,
}

/// `ostena core scim`.
#[derive(Debug, Subcommand)]
pub(crate) enum ScimCommand {
    /// Create the client of an identity source, with its first token. A
    /// source has one active client at most.
    Add {
        #[command(flatten)]
        common: Common,
        /// Name of the client, in the audit chain (never given again).
        name: String,
        /// The OIDC or SAML source of the configuration it is bound to.
        #[arg(long)]
        source: String,
        /// Network it may call from (`10.0.0.0/24`), repeated; none: any.
        #[arg(long = "address")]
        addresses: Vec<String>,
        #[command(flatten)]
        token: Token,
    },
    /// List the clients, their tokens still valid and their people.
    List {
        #[command(flatten)]
        common: Common,
    },
    /// Issue a new token; the current one stays valid for a while.
    Rotate {
        #[command(flatten)]
        common: Common,
        /// Name of the client.
        name: String,
        /// How long the current token stays valid, hours (0 to 168).
        #[arg(long, default_value_t = 24)]
        overlap_hours: u32,
        #[command(flatten)]
        token: Token,
    },
    /// Revoke a client for good: its next request is refused.
    Revoke {
        #[command(flatten)]
        common: Common,
        /// Name of the client.
        name: String,
        /// Give the people it still presents back to their logins: groups
        /// and names as their provider asserts them. Without it, they stay
        /// as they are until another client announces them.
        #[arg(long)]
        release: bool,
    },
    /// Admit a departure in number, which the guard would refuse.
    AllowDepartures {
        #[command(flatten)]
        common: Common,
        /// Name of the client.
        name: String,
        /// How many people more than the guard admits.
        #[arg(long)]
        count: u32,
        /// For how long, hours (1 to 168).
        #[arg(long, default_value_t = 24)]
        hours: u32,
    },
}

/// Refuses an output that exists before a token is issued for it.
fn check_out(out: &Path) -> Result<(), String> {
    if out != Path::new("-") && out.exists() {
        return Err(format!("{} existe déjà : jamais écrasé", out.display()));
    }
    Ok(())
}

fn write_token(token: &SecretString, out: &Path) -> Result<(), String> {
    // SECRET-EXPOSURE: the token is handed to the operator once, to a private file or a pipe.
    #[expect(clippy::disallowed_methods)]
    let bytes = token.expose_secret().as_bytes();
    if out == Path::new("-") {
        let mut stdout = io::stdout();
        stdout
            .write_all(bytes)
            .and_then(|()| stdout.write_all(b"\n"))
            .map_err(|e| e.to_string())
    } else {
        private_file::create(out, bytes, Reader::CurrentProcess)
            .map_err(|e| format!("{} : {e}", out.display()))
    }
}

fn listing(rows: &[ClientRow]) -> String {
    let mut out = String::new();
    for r in rows {
        let state = if r.revoked {
            "révoqué".to_owned()
        } else if r.tokens.is_empty() {
            "actif, aucun jeton valable".to_owned()
        } else {
            let ends: Vec<String> = r.tokens.iter().map(|t| utc(t * 1_000)).collect();
            format!("actif, jeton jusqu'au {}", ends.join(" et au "))
        };
        let from = if r.addresses.is_empty() {
            "toute adresse".to_owned()
        } else {
            r.addresses.join(",")
        };
        let _ = writeln!(
            out,
            "{}\tsource {}\t{state}\t{} personnes\t{from}",
            r.name, r.source, r.people
        );
    }
    out
}

fn execute(command: ScimCommand) -> Result<(), String> {
    match command {
        ScimCommand::Add {
            common,
            name,
            source,
            addresses,
            token,
        } => {
            check_out(&token.out)?;
            let secret = admin_core(&common.config, async |pool, core| {
                let sources: Vec<&str> = core.federated_sources().iter().map(|(s, _)| *s).collect();
                clients::create(&pool, &name, &source, &sources, &addresses, token.days).await
            })?;
            write_token(&secret, &token.out)
        }
        ScimCommand::List { common } => {
            let rows = admin(&common.config, async |pool| clients::list(&pool).await)?;
            io::stdout()
                .write_all(listing(&rows).as_bytes())
                .map_err(|e| e.to_string())
        }
        ScimCommand::Rotate {
            common,
            name,
            overlap_hours,
            token,
        } => {
            check_out(&token.out)?;
            let secret = admin(&common.config, async |pool| {
                clients::rotate(&pool, &name, token.days, overlap_hours).await
            })?;
            write_token(&secret, &token.out)
        }
        ScimCommand::Revoke {
            common,
            name,
            release,
        } => admin(&common.config, async |pool| {
            clients::revoke(&pool, &name, release).await
        }),
        ScimCommand::AllowDepartures {
            common,
            name,
            count,
            hours,
        } => admin(&common.config, async |pool| {
            clients::allow_departures(&pool, &name, count, hours).await
        }),
    }
}

/// Runs `command`.
pub(crate) fn run(command: ScimCommand) -> ExitCode {
    let config = match &command {
        ScimCommand::Add { common, .. }
        | ScimCommand::List { common }
        | ScimCommand::Rotate { common, .. }
        | ScimCommand::Revoke { common, .. }
        | ScimCommand::AllowDepartures { common, .. } => common.config.clone(),
    };
    init_admin_logging(&config);
    match execute(command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_listing_tells_a_client_without_a_token() {
        let row = |name: &str, revoked: bool, tokens: Vec<u64>| ClientRow {
            name: name.into(),
            source: "entra".into(),
            addresses: Vec::new(),
            revoked,
            tokens,
            people: 2,
        };
        let out = listing(&[
            row("a", false, vec![1_800_000_000]),
            row("b", false, Vec::new()),
            row("c", true, Vec::new()),
        ]);
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].contains("jusqu'au 2027-01-15"), "{out}");
        assert!(lines[1].contains("aucun jeton valable"));
        assert!(lines[2].contains("révoqué"));
    }
}
