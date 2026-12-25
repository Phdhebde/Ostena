//! `ostena vault`: the vault, a Linux role on a machine of its own
//! (ADR-0038).
//!
//! - `run` is the service: it starts sealed;
//! - `db init` and `migrate` prepare its PostgreSQL database;
//! - every other command goes through the local socket of the running
//!   service, as root or as its account.
//!
//! A share or a password is typed without echo, or read from the standard
//! input with `--stdin`: never an argument, which `ps` shows to everybody.
//! No command prints the value of a secret.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Subcommand};
use ostena_audit::names::DIRECTORY_HEADER;
use ostena_common::config::{self, LoggingConfig, Mode, VaultConfig, VaultDatabaseConfig};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_platform::private_file::{self, Reader};
use ostena_vault::control::{self, Answer, Request};
use ostena_vault::db::{self, Role};
use ostena_vault::journal::export::{ExportStart, Item, JournalStatus, Writer};
use ostena_vault::journal::names::NameItem;
use ostena_vault::rotation::Targets;
use ostena_vault::secrets::{Checked, Details, Summary};
use ostena_vault::sheet::{Destination, Identity, Kind, Scope, Settings};
use ostena_vault::vault::{Purpose, Status};
use ostena_vault::{Id, VaultError, service};
use serde::de::DeserializeOwned;

use crate::core::{fail, init_admin_logging, runtime};
use crate::vault_checkout::CheckoutCommand;
use crate::vault_peer::PeerCommand;
use crate::vault_rotation::RotationCommand;
use crate::vault_ssh_ca::SshCaCommand;
use crate::vault_targets::VaultTargets;

/// Default configuration file: never the one of the core.
pub(crate) const CONFIG: &str = "/etc/ostena/vault.toml";

/// The configuration of the vault.
#[derive(Debug, Args)]
pub(crate) struct ConfigArg {
    /// Path to the configuration file of the vault.
    #[arg(long, default_value = CONFIG)]
    config: PathBuf,
}

/// Where a share or a password comes from.
#[derive(Debug, Args)]
pub(crate) struct Input {
    /// Read it from the standard input (one line) instead of the terminal.
    #[arg(long)]
    stdin: bool,
    #[command(flatten)]
    config: ConfigArg,
}

#[derive(Debug, Subcommand)]
pub(crate) enum VaultCommand {
    /// Run the vault, sealed at first (service account).
    Run(ConfigArg),
    /// The PostgreSQL database of the vault.
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
    /// Apply the migrations of this binary (migration account).
    Migrate {
        /// Only tell whether some are pending (exit code 1 then).
        #[arg(long)]
        check: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Encrypted backups of the database (ADR-0043).
    Backup {
        #[command(subcommand)]
        command: crate::backup_db::DbBackupCommand,
    },
    /// Create the keys and print the shares, once. The vault stays sealed.
    Init {
        /// Shares to make, one per custodian.
        #[arg(long, default_value_t = 5)]
        shares: u8,
        /// Shares needed to open the vault.
        #[arg(long, default_value_t = 3)]
        threshold: u8,
        /// Start again: only while the vault has never been unsealed (shares
        /// lost or shown to the wrong person).
        #[arg(long)]
        restart: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// State of the vault.
    Status {
        /// Print the state as JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Give one share to open the vault; each custodian runs it in turn.
    Unseal(Input),
    /// Erase the keys from memory at once.
    Seal(ConfigArg),
    /// Erase the shares given so far, whatever they were given for.
    Cancel(ConfigArg),
    /// Change the shares and their custodians, the secrets untouched.
    Rekey {
        #[command(subcommand)]
        command: RekeyCommand,
    },
    /// Give one share to draw a new master key; the data keys are wrapped
    /// again in the background.
    RotateKey(Input),
    /// The secrets: sheets and versions, never their values.
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },
    /// The rotation of the passwords: how, when, and where it stands.
    Rotation {
        #[command(subcommand)]
        command: RotationCommand,
    },
    /// Which passwords a person may see in the portal, once somebody else
    /// approved it: none by default.
    Checkout {
        #[command(subcommand)]
        command: CheckoutCommand,
    },
    /// Print the authority of the SSH certificates, one line for the file
    /// that `TrustedUserCAKeys` names on the targets. The vault must be
    /// open: a sealed one could not tell it from a key put in its database.
    /// Two lines while it is being replaced, by the commands below.
    #[command(args_conflicts_with_subcommands = true)]
    SshCa {
        #[command(subcommand)]
        command: Option<SshCaCommand>,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// The core and the agents allowed to talk to the vault.
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
    /// The sealed journal of the vault: export, last head, public key,
    /// break acknowledgement.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AuditCommand {
    /// Export the journal (records and signed heads) to a file, for
    /// `ostena audit verify` on another workstation.
    Export {
        /// File to create (mode 0600, never overwritten).
        #[arg(long)]
        out: PathBuf,
        /// Export only what follows this head (partial export anchored on it).
        #[arg(long)]
        from_head: Option<u64>,
        /// Also write what the references of the export name (ADR-0036:
        /// accounts, administrators, addresses) in this second file (mode
        /// 0600, never overwritten), to keep apart and destroy first.
        #[arg(long)]
        names: Option<PathBuf>,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Print the last signed head, in text form, to keep outside the vault.
    Head(ConfigArg),
    /// Print the public key that signs the heads, a key file for `ostena
    /// audit verify --key`. To note once, at the ceremony.
    PublicKey(ConfigArg),
    /// Replace the P-256 key that signs the journal by a hybrid one, ECDSA
    /// P-256 and ML-DSA-65 (ADR-0044), and print its public key. The vault
    /// must be open. There is no way back.
    UpgradeKey(ConfigArg),
    /// Record that an administrator acknowledged a break of the journal from
    /// record `--seq`, so that the vault grants and signs again.
    AcknowledgeBreak {
        /// First record of the break.
        #[arg(long)]
        seq: u64,
        #[command(flatten)]
        config: ConfigArg,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum DbCommand {
    /// Create the roles and the database. Run as the PostgreSQL superuser
    /// (sudo -u postgres). Idempotent.
    Init {
        /// PostgreSQL superuser to connect as; with peer, the account that
        /// runs the command.
        #[arg(long, default_value = "postgres")]
        superuser: String,
        #[command(flatten)]
        config: ConfigArg,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum RekeyCommand {
    /// Give one current share; the last one needed prints the new shares.
    /// The current ones stay valid until `confirm`.
    Start {
        /// New shares to make.
        #[arg(long, default_value_t = 5)]
        shares: u8,
        /// New shares needed to open the vault.
        #[arg(long, default_value_t = 3)]
        threshold: u8,
        #[command(flatten)]
        input: Input,
    },
    /// Give one new share; the last one needed puts them into use, and the
    /// former ones open nothing.
    Confirm(Input),
    /// Give up the new shares not confirmed.
    Cancel(ConfigArg),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum SecretType {
    /// A password.
    Password,
    /// SSH certificates.
    SshCertificate,
    /// The account that resets the passwords of a directory: used by the
    /// vault itself (`ostena vault rotation`), never released.
    RotationAccount,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SecretCommand {
    /// Create a sheet and its first version; prints its identifier.
    Put {
        /// Identifier of a resource of the core (repeatable); none for a
        /// rotation account.
        #[arg(long = "resource", value_parser = id)]
        resources: Vec<Id>,
        /// What it is: a password (RDP, VNC, web), or an SSH account, for which
        /// nothing is asked: the vault signs a certificate for each session;
        /// or the account that resets the passwords of a directory, by its
        /// distinguished name, with its domain controller as destination.
        #[arg(long = "type", value_enum, default_value_t = SecretType::Password)]
        kind: SecretType,
        /// The account whose password it is, or that the certificates name.
        #[arg(long)]
        account: String,
        /// Identifier of a gateway group allowed to use it (repeatable);
        /// none for a rotation account.
        #[arg(long = "group", value_parser = id)]
        groups: Vec<Id>,
        /// Where it may be presented (repeatable): `host:port,` then
        /// `certificate-sha256=…`, `pki-name=…`, `spki-sha256=…` for a web
        /// application with a pinned key or, for SSH, `ssh-host-key=SHA256:…`.
        #[arg(long = "destination", required = true, value_parser = destination)]
        destinations: Vec<Destination>,
        /// Text for the administrators.
        #[arg(long, default_value = "")]
        label: String,
        #[command(flatten)]
        input: Input,
    },
    /// Add a version to a sheet: it becomes the current one.
    NewVersion {
        /// Identifier of the sheet.
        #[arg(value_parser = id)]
        id: Id,
        #[command(flatten)]
        input: Input,
    },
    /// List the sheets.
    List {
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Show a sheet and its versions, without any value.
    Show {
        /// Identifier of the sheet.
        #[arg(value_parser = id)]
        id: Id,
        /// Print the sheet as JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Disable a sheet, for good.
    Disable {
        /// Identifier of the sheet.
        #[arg(value_parser = id)]
        id: Id,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// Open every version and check every sheet (after a restore, for
    /// example). Exit code 1 if something is altered.
    Check(ConfigArg),
}

pub(crate) fn id(text: &str) -> Result<Id, String> {
    Id::parse(text).ok_or_else(|| "UUID attendu (minuscules, forme canonique)".into())
}

pub(crate) fn destination(text: &str) -> Result<Destination, String> {
    Destination::parse(text)
}

/// Runs a command.
pub(crate) fn main(command: VaultCommand) -> ExitCode {
    let done = match command {
        VaultCommand::Run(c) => return run(&c.config),
        VaultCommand::Backup { command } => {
            return crate::backup_db::main(ostena_crypto::backup::Origin::Vault, command);
        }
        VaultCommand::Db {
            command: DbCommand::Init { superuser, config },
        } => db_init(&config.config, &superuser),
        VaultCommand::Migrate { check, config } => migrate(&config.config, check),
        VaultCommand::Init {
            shares,
            threshold,
            restart,
            config,
        } => init(&config, shares, threshold, restart),
        VaultCommand::Status { json, config } => status(&config, json),
        VaultCommand::Unseal(input) => share(&input, Purpose::Unseal {}),
        VaultCommand::Seal(config) => send(&config, &Request::Seal {})
            .and_then(|_| say("coffre scellé : ses clés sont effacées de la mémoire")),
        VaultCommand::Cancel(config) => {
            send(&config, &Request::CancelEntry {}).and_then(|_| say("saisie des parts effacée"))
        }
        VaultCommand::Rekey { command } => match command {
            RekeyCommand::Start {
                shares,
                threshold,
                input,
            } => share(&input, Purpose::Rekey { shares, threshold }),
            RekeyCommand::Confirm(input) => share(&input, Purpose::RekeyConfirm {}),
            RekeyCommand::Cancel(config) => send(&config, &Request::RekeyCancel {})
                .and_then(|_| say("nouvelles parts abandonnées : les parts en service le restent")),
        },
        VaultCommand::RotateKey(input) => share(&input, Purpose::RotateKey {}),
        VaultCommand::Secret { command } => secret(command),
        VaultCommand::Rotation { command } => crate::vault_rotation::run(command),
        VaultCommand::Checkout { command } => crate::vault_checkout::run(command),
        VaultCommand::SshCa { command, config } => match command {
            None => ssh_ca(&config),
            Some(command) => crate::vault_ssh_ca::run(command),
        },
        VaultCommand::Peer { command } => crate::vault_peer::run(command),
        VaultCommand::Audit { command } => audit(command),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

// ------------------------------------------------- service and database

/// The mode and the `[vault]` section of `path`, checked; the weakenings
/// are logged.
pub(crate) fn load(path: &Path) -> Result<(Mode, VaultConfig), String> {
    let loaded = config::load_with(path, ostena_platform::permission_checker())
        .map_err(|e| e.to_string())?;
    loaded.log_weakenings();
    let vault = loaded
        .config
        .vault
        .ok_or_else(|| format!("section [vault] absente de {}", path.display()))?;
    Ok((loaded.config.mode, vault))
}

/// The vault adds its audit records.
struct VaultSource;

impl crate::metrics::Source for VaultSource {
    fn write(&self, text: &mut ostena_common::metrics::Text) -> impl Future<Output = ()> + Send {
        text.audit();
        std::future::ready(())
    }
}

/// `ostena vault run`.
fn run(path: &Path) -> ExitCode {
    let (logging, metrics) =
        crate::agent::read(path).map_or_else(|_| Default::default(), |c| (c.logging, c.metrics));
    if ostena_common::logging::init(&logging).is_err() {
        let _ = ostena_common::logging::init(&LoggingConfig::default());
    }
    let (mode, vault) = match load(path) {
        Ok(loaded) => loaded,
        Err(e) => {
            tracing::error!(event = "vault.config_refused", "{e}");
            return ExitCode::FAILURE;
        }
    };
    let targets = match VaultTargets::load(mode, &vault) {
        Ok(targets) => targets.map(|t| Arc::new(t) as Arc<dyn Targets>),
        Err(e) => {
            tracing::error!(event = "vault.config_refused", "{e}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match runtime(2) {
        Ok(rt) => rt,
        Err(e) => return fail(&e),
    };
    let ready = || ostena_platform::service::notify("READY=1");
    let outcome = rt.block_on(async {
        let _metrics = crate::metrics::start(metrics.as_ref(), "vault", VaultSource).await;
        let stop = crate::agent::wait_for_signals();
        service::run(&vault, mode, targets, ready, stop).await
    });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(event = "vault.start_failed", code = e.code(), "{e}");
            ExitCode::FAILURE
        }
    }
}

/// `ostena vault db init`.
fn db_init(path: &Path, superuser: &str) -> Result<(), String> {
    init_admin_logging(path);
    let (mode, vault) = load(path)?;
    let database = &vault.database;
    if mode == Mode::Production && database.user == database.migration_user {
        return Err(VaultError::Roles(format!(
            "{} sert au service et aux migrations : vault.database.user et migration_user \
             doivent désigner deux comptes distincts",
            database.user
        ))
        .to_string());
    }
    let cluster = VaultDatabaseConfig {
        name: "postgres".into(),
        user: superuser.into(),
        ..database.clone()
    };
    let changes = runtime(1)?
        .block_on(async {
            let pool = db::connect(&cluster, mode, Role::Login).await?;
            let changes = db::init(&pool, database).await?;
            // The service would refuse to start on roles too powerful.
            db::enforce(&pool, database, mode).await?;
            pool.close().await;
            Ok::<_, VaultError>(changes)
        })
        .map_err(|e| e.to_string())?;
    if changes.is_empty() {
        return say("rôles et base déjà en place : rien à faire");
    }
    changes.iter().try_for_each(|change| {
        tracing::info!(event = "vault.database_initialised", change = %change);
        say(change)
    })
}

/// `ostena vault migrate [--check]`.
fn migrate(path: &Path, check: bool) -> Result<(), String> {
    init_admin_logging(path);
    let (mode, vault) = load(path)?;
    let versions = runtime(1)?
        .block_on(async {
            let pool = db::connect(&vault.database, mode, Role::Owner).await?;
            let versions = if check {
                db::pending(&pool).await?
            } else {
                db::migrate(&pool).await?
            };
            pool.close().await;
            Ok::<_, VaultError>(versions)
        })
        .map_err(|e| e.to_string())?;
    if versions.is_empty() {
        return say("schéma à jour");
    }
    if check {
        return Err(format!("migrations en attente : {versions:?}"));
    }
    tracing::info!(event = "vault.migrated", versions = ?versions);
    say(&format!("migrations appliquées : {versions:?}"))
}

// ------------------------------------------------- through the service

pub(crate) fn say(text: &str) -> Result<(), String> {
    writeln!(io::stdout(), "{text}").map_err(|e| format!("sortie standard : {e}"))
}

pub(crate) fn send(config: &ConfigArg, request: &Request) -> Result<Answer, String> {
    send_with(config, request, &SecretBytes::from(Vec::new()))
}

fn send_with(
    config: &ConfigArg,
    request: &Request,
    secret: &SecretBytes,
) -> Result<Answer, String> {
    let (_, vault) = load(&config.config)?;
    runtime(1)?
        .block_on(control::call(
            &vault.control_socket,
            &vault.database.user,
            request,
            secret,
        ))
        .map_err(|e| e.to_string())
}

pub(crate) fn decode<T: DeserializeOwned>(answer: Answer) -> Result<T, String> {
    serde_json::from_value(answer.value).map_err(|e| format!("réponse du service illisible : {e}"))
}

pub(crate) fn json(value: &impl serde::Serialize) -> Result<(), String> {
    say(&serde_json::to_string_pretty(value).map_err(|e| e.to_string())?)
}

fn bytes(text: &SecretString) -> SecretBytes {
    // SECRET-EXPOSURE: from text to bytes, sent to the local service.
    #[expect(clippy::disallowed_methods)]
    SecretBytes::from(text.expose_secret().as_bytes().to_vec())
}

/// The shares of an answer, on the standard output and nowhere else.
fn show_shares(answer: &Answer) -> Result<(), String> {
    let mut out = io::stdout().lock();
    // SECRET-EXPOSURE: the shares are shown once, to be copied on paper.
    #[expect(clippy::disallowed_methods)]
    let shares = answer.secret.expose_secret();
    let numbered = shares
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty());
    (|| {
        for (i, share) in numbered.enumerate() {
            write!(out, "part {} : ", i + 1)?;
            out.write_all(share)?;
            out.write_all(b"\n")?;
        }
        out.flush()
    })()
    .map_err(|e: io::Error| format!("parts non affichées ({e}) : recommencez l'opération"))
}

/// `ostena vault init`.
fn init(config: &ConfigArg, shares: u8, threshold: u8, restart: bool) -> Result<(), String> {
    let answer = send(
        config,
        &Request::Init {
            shares,
            threshold,
            restart,
        },
    )?;
    show_shares(&answer)?;
    say(&format!(
        "\nCes parts ne seront plus jamais affichées. Une par dépositaire, sur papier ; {threshold} \
         d'entre elles ouvrent le coffre.\nLe coffre reste scellé : vérifiez les copies en \
         l'ouvrant avec elles (ostena vault unseal), puis effacez cet écran."
    ))
}

/// Gives one share.
fn share(input: &Input, purpose: Purpose) -> Result<(), String> {
    let text = if input.stdin {
        ostena_platform::tty::read_stdin_line()
    } else {
        ostena_platform::tty::read_hidden(&format!("Part ({}) : ", purpose.name()))
    }
    .map_err(|e| format!("part non lue : {e}"))?;
    let answer = send_with(&input.config, &Request::Share { purpose }, &bytes(&text))?;
    let field = |name: &str| answer.value.get(name).cloned().unwrap_or_default();
    match field("result").as_str() {
        Some("waiting") => say(&format!(
            "part acceptée : {} sur {} (saisie effacée 15 minutes après la première part)",
            field("given"),
            field("needed")
        )),
        Some("unsealed") => say("coffre ouvert"),
        Some("new-shares") => {
            show_shares(&answer)?;
            say(
                "\nCes nouvelles parts ne seront plus jamais affichées et ne servent pas encore : \
                 les anciennes restent valables jusqu'à la confirmation, faite avec les nouvelles \
                 (ostena vault rekey confirm).",
            )
        }
        Some("rekeyed") => {
            say("nouvelles parts en service ; les anciennes n'ouvrent plus le coffre")
        }
        Some("rotated") => say(&format!(
            "nouvelle clé maîtresse {} en service ; les clés de données sont réemballées en \
             arrière-plan (ostena vault status)",
            field("master_key").as_str().unwrap_or("?")
        )),
        _ => Err("réponse du service inconnue : binaires de versions différentes ?".into()),
    }
}

/// `ostena vault status`.
fn status(config: &ConfigArg, as_json: bool) -> Result<(), String> {
    let status: Status = decode(send(config, &Request::Status {})?)?;
    if as_json {
        return json(&status);
    }
    say(match status.state.as_str() {
        "uninitialised" => "état : non initialisé",
        "sealed" => "état : scellé",
        "unsealed" => "état : ouvert",
        other => other,
    })?;
    if let Some(vault) = status.vault {
        say(&format!("coffre : {vault}"))?;
    }
    if let Some((shares, threshold)) = status.shares {
        say(&format!("parts : {threshold} sur {shares}"))?;
    }
    if let Some((purpose, given, needed)) = &status.entry {
        say(&format!(
            "saisie en cours : {purpose}, {given} sur {needed}"
        ))?;
    }
    if status.rekey_pending {
        say("changement de dépositaires : nouvelles parts à confirmer")?;
    }
    if let Some(kid) = &status.master_key {
        say(&format!("clé maîtresse : {kid}"))?;
    }
    if status.retiring_keys > 0 {
        say(&format!(
            "anciennes clés maîtresses pas encore détruites : {}",
            status.retiring_keys
        ))?;
    }
    if let Some(authority) = &status.authority {
        say(&format!("empreinte de l'autorité : {authority}"))?;
    }
    say(&format!("pairs : {}", status.peers))?;
    say(&format!("fiches : {}", status.secrets))
}

/// A new password: twice without echo, or one line of the standard input.
fn password(input: &Input) -> Result<SecretBytes, String> {
    let read = |e: io::Error| format!("mot de passe non lu : {e}");
    if input.stdin {
        return Ok(bytes(
            &ostena_platform::tty::read_stdin_line().map_err(read)?,
        ));
    }
    let first = ostena_platform::tty::read_hidden("Mot de passe du compte : ").map_err(read)?;
    let second = ostena_platform::tty::read_hidden("Confirmation : ").map_err(read)?;
    // SECRET-EXPOSURE: comparison of the two inputs, nothing kept.
    #[expect(clippy::disallowed_methods)]
    let same = first.expose_secret() == second.expose_secret();
    if same {
        Ok(bytes(&first))
    } else {
        Err("les deux saisies diffèrent".into())
    }
}

fn secret(command: SecretCommand) -> Result<(), String> {
    match command {
        SecretCommand::Put {
            kind,
            resources,
            account,
            groups,
            destinations,
            label,
            input,
        } => {
            let scope = Scope {
                kind: match kind {
                    SecretType::Password => Kind::Password,
                    SecretType::SshCertificate => Kind::SshCertificate,
                    SecretType::RotationAccount => Kind::RotationAccount,
                },
                resources,
                account,
                groups,
                destinations,
                settings: Settings {
                    label,
                    rotation: None,
                    checkout: None,
                },
            };
            // Before the password is asked for.
            scope.check().map_err(|e| e.to_string())?;
            let value = match kind {
                SecretType::Password | SecretType::RotationAccount => password(&input)?,
                SecretType::SshCertificate => SecretBytes::from(Vec::new()),
            };
            let answer = send_with(&input.config, &Request::SecretCreate { scope }, &value)?;
            say(answer
                .value
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("?"))
        }
        SecretCommand::NewVersion { id, input } => {
            let value = password(&input)?;
            let answer = send_with(&input.config, &Request::SecretVersion { id }, &value)?;
            say(&format!(
                "version {}",
                answer.value.get("version").cloned().unwrap_or_default()
            ))
        }
        SecretCommand::List {
            json: as_json,
            config,
        } => list(&config, as_json),
        SecretCommand::Show {
            id,
            json: as_json,
            config,
        } => {
            let details: Details = decode(send(&config, &Request::SecretShow { id })?)?;
            if as_json {
                json(&details)
            } else {
                show(&details)
            }
        }
        SecretCommand::Disable { id, config } => {
            send(&config, &Request::SecretDisable { id })?;
            say("fiche désactivée")
        }
        SecretCommand::Check(config) => {
            let checked: Checked = decode(send(&config, &Request::SecretCheck {})?)?;
            say(&format!(
                "{} fiche(s) et {} version(s) lues",
                checked.secrets, checked.versions
            ))?;
            if checked.altered == 0 {
                return Ok(());
            }
            let first: Vec<String> = checked.first_altered.iter().map(Id::to_string).collect();
            Err(format!(
                "{} fiche(s) altérée(s) : {}",
                checked.altered,
                first.join(", ")
            ))
        }
    }
}

/// `ostena vault ssh-ca`: ready for the file of the targets.
fn ssh_ca(config: &ConfigArg) -> Result<(), String> {
    let line: String = decode(send(config, &Request::SshAuthority {})?)?;
    say(&line)
}

fn audit(command: AuditCommand) -> Result<(), String> {
    let journal = |config: &ConfigArg| -> Result<JournalStatus, String> {
        decode(send(config, &Request::JournalStatus {})?)
    };
    match command {
        AuditCommand::Export {
            out,
            from_head,
            names,
            config,
        } => export(&config, &out, from_head, names.as_deref()),
        AuditCommand::Head(config) => say(&journal(&config)?
            .head
            .ok_or("aucune tête signée : le coffre n'a jamais été ouvert")?),
        AuditCommand::PublicKey(config) => {
            let key = journal(&config)?
                .public_key
                .ok_or("pas encore de clé de signature : elle est créée à la première ouverture")?;
            say(key.trim_end())
        }
        AuditCommand::UpgradeKey(config) => {
            send(&config, &Request::JournalUpgradeKey {})?;
            let key = journal(&config)?
                .public_key
                .ok_or("clé publique absente après le changement")?;
            say(key.trim_end())
        }
        AuditCommand::AcknowledgeBreak { seq, config } => {
            let answer = send(&config, &Request::JournalAcknowledge { first_seq: seq })?;
            let signed = answer
                .value
                .get("signed")
                .and_then(serde_json::Value::as_bool);
            say(&format!(
                "rupture à partir de l'enregistrement n° {seq} reconnue{}",
                if signed == Some(true) {
                    " ; signature reprise"
                } else {
                    " ; aucune tête signée pour l'instant : elle le sera à l'ouverture, si la \
                     rupture ne commence pas plus tôt"
                }
            ))
        }
    }
}

/// `ostena vault audit export`: new files, mode 0600; nothing is left of an
/// export that failed.
fn export(
    config: &ConfigArg,
    out: &Path,
    from_head: Option<u64>,
    names: Option<&Path>,
) -> Result<(), String> {
    for file in [Some(out), names].into_iter().flatten() {
        if file.exists() {
            return Err(format!("{} : existe déjà : jamais écrasé", file.display()));
        }
    }
    let mut created = Vec::new();
    let written = export_files(config, out, from_head, names, &mut created);
    if written.is_err() {
        for file in &created {
            let _ = std::fs::remove_file(file);
        }
    }
    let (start, count) = written?;
    say(&format!(
        "{}\tchaîne {}\tenregistrements n° {} à {}\tdernière tête n° {}",
        out.display(),
        start.chain,
        start.first_seq,
        start.through.seq,
        start.through.head
    ))?;
    match names {
        Some(names) => say(&format!(
            "{}\tnoms {count}\tà garder à part et à détruire en premier",
            names.display()
        )),
        None => Ok(()),
    }
}

fn new_file<'a>(
    path: &'a Path,
    created: &mut Vec<&'a Path>,
) -> Result<io::BufWriter<std::fs::File>, String> {
    let file = private_file::create_new(path, Reader::CurrentProcess)
        .map_err(|e| format!("{} : {e}", path.display()))?;
    created.push(path);
    Ok(io::BufWriter::new(file))
}

fn close(path: &Path, writer: io::BufWriter<std::fs::File>) -> Result<(), String> {
    let failed = |e: &dyn std::fmt::Display| format!("{} : {e}", path.display());
    let file = writer.into_inner().map_err(|e| failed(&e))?;
    file.sync_all().map_err(|e| failed(&e))
}

/// Writes the export, then its directory of names; how many it holds.
fn export_files<'a>(
    config: &ConfigArg,
    out: &'a Path,
    from_head: Option<u64>,
    names: Option<&'a Path>,
    created: &mut Vec<&'a Path>,
) -> Result<(ExportStart, usize), String> {
    let failed = |e: &dyn std::fmt::Display| format!("{} : {e}", out.display());
    let file = new_file(out, created)?;
    let request = Request::JournalExport {
        from_head,
        names: names.is_some(),
    };
    let start: ExportStart = decode(send(config, &request)?)?;
    let mut writer = Writer::new(file, &start).map_err(|e| failed(&e))?;
    let (mut after, through) = (start.after, start.through);
    loop {
        let page: Vec<Item> = decode(send(config, &Request::JournalPage { after, through })?)?;
        let Some(last) = page.last() else { break };
        if last.at <= after {
            return Err("réponse du service incohérente : page déjà reçue".into());
        }
        after = last.at;
        writer.page(&page).map_err(|e| failed(&e))?;
    }
    close(out, writer.finish().map_err(|e| failed(&e))?)?;
    let Some(path) = names else {
        return Ok((start, 0));
    };
    let failed = |e: &dyn std::fmt::Display| format!("{} : {e}", path.display());
    let mut file = new_file(path, created)?;
    writeln!(file, "{DIRECTORY_HEADER} {}", start.chain).map_err(|e| failed(&e))?;
    let (mut after, mut count) = (None::<String>, 0);
    loop {
        let request = Request::JournalNames {
            first_seq: start.first_seq,
            last_seq: start.through.seq,
            after: after.clone(),
        };
        let page: Vec<NameItem> = decode(send(config, &request)?)?;
        let Some(last) = page.last() else { break };
        if after.as_ref().is_some_and(|after| last.at <= *after) {
            return Err("réponse du service incohérente : page déjà reçue".into());
        }
        after = Some(last.at.clone());
        count += page.len();
        for item in page {
            writeln!(file, "{}", item.line).map_err(|e| failed(&e))?;
        }
    }
    close(path, file)?;
    Ok((start, count))
}

fn list(config: &ConfigArg, as_json: bool) -> Result<(), String> {
    let mut all: Vec<Summary> = Vec::new();
    loop {
        let after = all.last().map(|s| s.id);
        let page: Vec<Summary> = decode(send(config, &Request::SecretList { after })?)?;
        if page.is_empty() {
            break;
        }
        all.extend(page);
    }
    if as_json {
        return json(&all);
    }
    all.iter().try_for_each(|s| match &s.sheet {
        None => say(&format!("{}  ALTÉRÉE", s.id)),
        Some(sheet) => say(&format!(
            "{}  {}  {}{}  {}",
            s.id,
            sheet.account,
            match sheet.kind {
                Kind::Password => format!("version {}", sheet.current_version),
                Kind::RotationAccount => {
                    format!("compte de rotation, version {}", sheet.current_version)
                }
                Kind::SshCertificate => "certificats SSH".into(),
            },
            if sheet.disabled { "  désactivée" } else { "" },
            sheet.label
        )),
    })
}

fn show(details: &Details) -> Result<(), String> {
    let sheet = &details.sheet;
    let scope = &sheet.scope;
    let ids = |list: &[Id]| {
        list.iter()
            .map(Id::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    say(&format!(
        "fiche : {}\ntype : {}\nétat : {}\ncompte : {}\nlibellé : {}\nressources : {}\ngroupes de \
         passerelles : {}",
        details.id,
        match scope.kind {
            Kind::Password => "mot de passe",
            Kind::RotationAccount => "compte de rotation d'un annuaire (jamais libéré)",
            Kind::SshCertificate => "certificats SSH (aucun secret gardé)",
        },
        if sheet.disabled {
            "désactivée"
        } else {
            "active"
        },
        scope.account,
        scope.settings.label,
        ids(&scope.resources),
        ids(&scope.groups),
    ))?;
    for d in &scope.destinations {
        let proof = match &d.identity {
            Identity::CertificateSha256(v) => format!("certificate-sha256={v}"),
            Identity::SpkiSha256(v) => format!("spki-sha256={v}"),
            Identity::PkiName(v) => format!("pki-name={v}"),
            Identity::SshHostKey(v) => format!("ssh-host-key={v}"),
        };
        say(&format!(
            "destination : {} port {}, {proof}",
            d.host, d.port
        ))?;
    }
    if let Some(checkout) = scope.settings.checkout {
        say(&format!(
            "consultation : admise sur approbation, mot de passe changé {} min après",
            checkout.minutes
        ))?;
    }
    details.versions.iter().try_for_each(|v| {
        say(&format!(
            "version {}{} : {}, clé maîtresse {}",
            v.version,
            if u32::try_from(v.version) == Ok(sheet.current_version) {
                " (en service)"
            } else if sheet
                .change
                .is_some_and(|c| u32::try_from(v.version) == Ok(c.version))
            {
                " (rotation en cours)"
            } else {
                ""
            },
            v.created_at,
            v.master_key
        ))
    })
}
