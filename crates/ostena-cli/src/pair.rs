//! `ostena pair` and `ostena core pair`: a pair of core nodes (ADR-0041,
//! docs/exploitation/paire-de-noeuds.md).
//!
//! - `ostena pair run` is the relay between both nodes, a service of its
//!   own under its own account;
//! - `ostena core pair init|status|solo` act on the local PostgreSQL, as
//!   its superuser;
//! - `ostena core pair keys` carries the shared keys to the other node in a
//!   sealed file.
//!
//! No command promotes a standby yet: until the core has its activation
//! barrier (PR 12b), it would be a dangerous one.

use std::fs;
use std::io::{self, BufRead as _, Write};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use clap::{Args, Subcommand};
use ostena_common::config::pair::{PAIR_ACCOUNT, REPLICATION_ROLE, REPLICATION_SLOT, shared_keys};
use ostena_common::config::{
    self, CoreConfig, DatabaseConfig, KeySource, LoggingConfig, Mode, PairConfig,
};
use ostena_common::secret::SecretBytes;
use ostena_core::db::{self, Role};
use ostena_core::pair::{self as database, Database};
use ostena_core::{CoreError, server};
use ostena_crypto::hybrid::envelope::RecipientKey;
use ostena_crypto::sha256;
use ostena_pair::keys::{self, SharedKey};
use ostena_pair::relay::{self, Limits, Settings};
use ostena_pair::status::{self, LinkState, RelayStatus};
use serde::Serialize;

use crate::core::{fail, init_admin_logging, runtime};

/// The configuration of the core, which holds `[pair]`.
#[derive(Debug, Args)]
pub(crate) struct ConfigArg {
    /// Configuration file.
    #[arg(long, default_value_os_t = crate::core_config())]
    config: PathBuf,
}

/// How `init`, `status` and `solo` reach PostgreSQL.
#[derive(Debug, Args)]
pub(crate) struct Superuser {
    /// The PostgreSQL superuser, authenticated as the configuration says
    /// (peer on the socket in production): `sudo -u postgres`.
    #[arg(long, default_value = "postgres")]
    superuser: String,
    #[command(flatten)]
    config: ConfigArg,
}

/// `ostena pair`.
#[derive(Debug, Subcommand)]
pub(crate) enum PairCommand {
    /// Run the relay between the two nodes (service account of the pair).
    Run(ConfigArg),
}

/// `ostena core pair`.
#[derive(Debug, Subcommand)]
pub(crate) enum CorePairCommand {
    /// Prepare the local PostgreSQL: on the primary, before the copy; on
    /// the standby, once it runs. Idempotent. Tells what is missing in the
    /// files of PostgreSQL, which it never edits.
    Init(Superuser),
    /// State of the pair, seen from this node. Exit code 1 if one more
    /// failure would not be covered.
    Status {
        /// Print the state as JSON.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        superuser: Superuser,
    },
    /// On a primary that waits for a lost standby: go on alone. What is
    /// acknowledged from then on is on one disk only.
    Solo {
        /// The standby follows (again): require it, and leave « solo ».
        #[arg(long)]
        end: bool,
        #[command(flatten)]
        superuser: Superuser,
    },
    /// Carry the keys both nodes share to the other node.
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
}

/// `ostena core pair keys`.
#[derive(Debug, Subcommand)]
pub(crate) enum KeysCommand {
    /// On the node that receives: draw an ephemeral key, write the request
    /// that carries its public part, show the fingerprint of the request.
    Request {
        /// The request to create, carried to the other node.
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        ephemeral: Ephemeral,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// On the node that has the keys, as the account of the core: seal them
    /// for the request. Recorded in the audit chain first.
    Export {
        /// The request received.
        #[arg(long)]
        request: PathBuf,
        /// Its fingerprint, read on the screen of the other node.
        #[arg(long)]
        fingerprint: String,
        /// The envelope to create.
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        config: ConfigArg,
    },
    /// On the node that receives, as root: open the envelope, encrypt each
    /// key as a systemd credential of this machine, destroy the ephemeral
    /// key.
    Import {
        /// The envelope received.
        #[arg(long)]
        envelope: PathBuf,
        /// Its fingerprint, read on the screen of the other node.
        #[arg(long)]
        fingerprint: String,
        /// Replace the keys already there (rotation).
        #[arg(long)]
        replace: bool,
        /// Where the encrypted credentials go, as `<name>.cred`.
        #[arg(long, default_value = "/etc/ostena/credentials")]
        credentials: PathBuf,
        /// The systemd tool that encrypts them.
        #[arg(long, default_value = "/usr/bin/systemd-creds")]
        systemd_creds: PathBuf,
        #[command(flatten)]
        ephemeral: Ephemeral,
        #[command(flatten)]
        config: ConfigArg,
    },
}

/// The ephemeral key, between `request` and `import`.
#[derive(Debug, Args)]
pub(crate) struct Ephemeral {
    /// Ephemeral private key; `/run` is in memory and never saved.
    #[arg(long, default_value = "/run/ostena-pair-keys.key")]
    key: PathBuf,
}

fn say(text: &str) {
    let _ = writeln!(io::stdout(), "{text}");
}

/// `[core]` and `[pair]` of a configuration, checked but for the files of
/// the core service, which these commands may not read.
struct Loaded {
    mode: Mode,
    core: CoreConfig,
    pair: PairConfig,
}

fn load(path: &Path) -> Result<Loaded, String> {
    let loaded = config::load_for_pair(path, ostena_platform::permission_checker())
        .map_err(|e| e.to_string())?;
    loaded.log_weakenings();
    let shown = loaded.path.display();
    let missing = |section: &str| format!("section [{section}] absente de {shown}");
    Ok(Loaded {
        mode: loaded.config.mode,
        core: loaded.config.core.ok_or_else(|| missing("core"))?,
        pair: loaded.config.pair.ok_or_else(|| missing("pair"))?,
    })
}

/// `ostena pair …`.
pub(crate) fn main(command: PairCommand) -> ExitCode {
    let PairCommand::Run(ConfigArg { config }) = command;
    let logging =
        crate::agent::read(&config).map_or_else(|_| LoggingConfig::default(), |c| c.logging);
    if ostena_common::logging::init(&logging).is_err() {
        let _ = ostena_common::logging::init(&LoggingConfig::default());
    }
    let settings = load(&config).and_then(|Loaded { core, pair, .. }| {
        let credentials = server::credentials_directory();
        Settings::load(&pair, &core, credentials.as_deref(), Limits::default())
            .map_err(|e| e.to_string())
    });
    let ran = settings.and_then(|settings| {
        // One thread carries well over the write rate of a core.
        runtime(1)?.block_on(async {
            let stopped = crate::agent::wait_for_signals();
            relay::run(
                settings,
                || {
                    ostena_platform::service::notify("READY=1");
                },
                async {
                    stopped.await;
                    ostena_platform::service::notify("STOPPING=1");
                },
            )
            .await
            .map_err(|e| e.to_string())
        })
    });
    match ran {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(event = "pair.start_failed", "{e}");
            ExitCode::FAILURE
        }
    }
}

/// `ostena core pair …`.
pub(crate) fn core(command: CorePairCommand) -> ExitCode {
    let outcome = match command {
        CorePairCommand::Init(superuser) => init(&superuser),
        CorePairCommand::Status { json, superuser } => pair_status(&superuser, json),
        CorePairCommand::Solo { end, superuser } => solo(&superuser, end),
        CorePairCommand::Keys { command } => match command {
            KeysCommand::Request {
                out,
                ephemeral,
                config,
            } => request(&config, &ephemeral.key, &out),
            KeysCommand::Export {
                request,
                fingerprint,
                out,
                config,
            } => export(&config.config, &request, &fingerprint, &out),
            KeysCommand::Import {
                envelope,
                fingerprint,
                replace,
                credentials,
                systemd_creds,
                ephemeral,
                config,
            } => import(&Import {
                config: &config.config,
                envelope: &envelope,
                fingerprint: &fingerprint,
                replace,
                credentials: &credentials,
                systemd_creds: &systemd_creds,
                key: &ephemeral.key,
            }),
        },
    };
    outcome.unwrap_or_else(|e| fail(&format!("ostena core pair : {e}")))
}

/// Runs `task` as the superuser on the database of the core, where the
/// audit chain is.
fn as_superuser<T>(
    args: &Superuser,
    loaded: &Loaded,
    task: impl AsyncFnOnce(&db::Pool) -> Result<T, CoreError>,
) -> Result<T, String> {
    let target = DatabaseConfig {
        user: args.superuser.clone(),
        max_connections: 2,
        ..loaded.core.database.clone()
    };
    runtime(1)?
        .block_on(async {
            let pool = db::connect(&target, loaded.mode, Role::Login).await?;
            let result = task(&pool).await;
            pool.close().await;
            result
        })
        .map_err(|e| e.to_string())
}

fn init(args: &Superuser) -> Result<ExitCode, String> {
    init_admin_logging(&args.config.config);
    let loaded = load(&args.config.config)?;
    let pair = &loaded.pair;
    let done = as_superuser(args, &loaded, async |pool| {
        database::prepare(pool, &pair.node, &pair.peer_node).await
    })?;
    say(if done.standby {
        "Ce PostgreSQL est la réplique."
    } else {
        "Ce PostgreSQL est le primaire."
    });
    if done.changes.is_empty() {
        say("Réglages déjà en place.");
    }
    for change in &done.changes {
        tracing::info!(event = "pair.postgresql_prepared", change = %change);
        say(&format!("  {change}"));
    }
    if !done.restart.is_empty() {
        say(&format!(
            "PostgreSQL doit être redémarré pour : {}.",
            done.restart.join(", ")
        ));
    }
    if !done.missing.is_empty() {
        let _ = writeln!(
            io::stderr(),
            "À corriger dans les fichiers de PostgreSQL, puis relancer cette commande :\n  {}",
            done.missing.join("\n  ")
        );
        if loaded.mode == Mode::Production {
            return Ok(ExitCode::FAILURE);
        }
    }
    if !done.standby {
        say(&format!(
            "Copie de la base, à lancer sur {peer} sous le compte {account}, dans un dossier de \
             données vide :\n  pg_basebackup -d \"host={dir} port={port} user={REPLICATION_ROLE} \
             requirepeer={PAIR_ACCOUNT} application_name={peer}\" -S {REPLICATION_SLOT} -X stream \
             -R -D <dossier de données>\nLa réplique n'est pas encore exigée : une fois qu'elle \
             suit, `ostena core pair solo --end`.",
            peer = pair.peer_node,
            account = pair.postgresql_account,
            dir = pair.socket_dir.display(),
            port = loaded.core.database.port,
        ));
    }
    Ok(ExitCode::SUCCESS)
}

/// What `ostena core pair status` prints.
#[derive(Debug, Serialize)]
struct Report {
    node: String,
    peer_node: String,
    /// Whether one more failure loses nothing that was acknowledged.
    covered: bool,
    /// Why not, and what else needs attention.
    problems: Vec<String>,
    database: Database,
    relay: Option<RelayStatus>,
}

impl Report {
    fn new(
        pair: &PairConfig,
        database: Database,
        relay: Result<RelayStatus, String>,
        now: u64,
    ) -> Self {
        let mut problems = Vec::new();
        if !database.is_covered(&pair.peer_node) {
            problems.push(if database.standby {
                "ce nœud ne reçoit plus le journal du primaire : ne le promouvez pas sans savoir \
                 depuis quand"
                    .to_owned()
            } else if database.required.is_empty() {
                "ce nœud écrit seul, sans exiger de réplique".to_owned()
            } else {
                format!(
                    "la réplique {} manque : toute écriture attend (ostena core pair solo)",
                    pair.peer_node
                )
            });
        }
        if database.slot_lost {
            problems.push(
                "l'emplacement de réplication a perdu le journal attendu : la réplique est à \
                 recopier"
                    .into(),
            );
        }
        let relay = match relay {
            Ok(relay) => {
                if relay.link != LinkState::Ready {
                    problems.push(format!(
                        "lien vers {} : {}",
                        relay.peer_node,
                        link_text(relay.link)
                    ));
                }
                if relay.certificate_not_after <= now {
                    problems.push("le certificat de paire de ce nœud a expiré".into());
                }
                Some(relay)
            }
            Err(e) => {
                problems.push(e);
                None
            }
        };
        Self {
            node: pair.node.clone(),
            peer_node: pair.peer_node.clone(),
            covered: problems.is_empty(),
            problems,
            database,
            relay,
        }
    }

    fn print(&self, now: u64) {
        let db = &self.database;
        say(&format!(
            "Nœud {} : {}, ligne de temps {}",
            self.node,
            if db.standby { "réplique" } else { "primaire" },
            db.timeline
        ));
        for s in &db.standbys {
            say(&format!(
                "Réplique {} : {}, {}, retard {} octets",
                s.node,
                s.state,
                s.sync_state,
                s.lag_bytes.map_or_else(|| "?".into(), |l| l.to_string())
            ));
        }
        if db.standby {
            say(&format!(
                "Réception : {} ; dernière écriture rejouée il y a {} s",
                db.receiver.as_deref().unwrap_or("arrêtée"),
                db.last_replay_secs
                    .map_or_else(|| "?".into(), |s| s.to_string())
            ));
        }
        if let Some(relay) = &self.relay {
            say(&format!(
                "Lien vers {} : {}",
                relay.peer_node,
                link_text(relay.link)
            ));
            if let Some(detail) = &relay.detail {
                say(&format!("  {detail}"));
            }
            say(&format!(
                "Certificat de paire : {} jours restants",
                relay.certificate_not_after.saturating_sub(now) / 86_400
            ));
        }
        if self.covered {
            say("Une panne de plus est couverte : ce qui est acquitté est sur les deux nœuds.");
        } else {
            say("Une panne de plus N'EST PAS couverte :");
            for problem in &self.problems {
                say(&format!("  - {problem}"));
            }
        }
        say("La bascule n'est pas automatique (docs/exploitation/paire-de-noeuds.md).");
    }
}

fn link_text(link: LinkState) -> &'static str {
    match link {
        LinkState::Ready => "PostgreSQL de l'autre nœud répond",
        LinkState::Busy => "l'autre nœud relaie déjà trop de connexions",
        LinkState::PostgresqlStopped => "l'autre machine répond, son PostgreSQL non",
        LinkState::Rejected => "l'autre machine répond, le relais est refusé (certificats, délai)",
        LinkState::Unsupported => "le relais de l'autre nœud est d'une autre version",
        LinkState::RelayStopped => "l'autre machine répond, son relais est arrêté",
        LinkState::Unreachable => "aucune réponse de l'autre machine",
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn pair_status(args: &Superuser, json: bool) -> Result<ExitCode, String> {
    init_admin_logging(&args.config.config);
    let loaded = load(&args.config.config)?;
    let state = as_superuser(args, &loaded, async |pool| database::database(pool).await)?;
    let relay = status::query(&loaded.pair.socket_dir).map_err(|e| e.to_string());
    let now = now();
    let report = Report::new(&loaded.pair, state, relay, now);
    if json {
        say(&serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    } else {
        report.print(now);
    }
    Ok(if report.covered {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn solo(args: &Superuser, end: bool) -> Result<ExitCode, String> {
    init_admin_logging(&args.config.config);
    let loaded = load(&args.config.config)?;
    let peer = &loaded.pair.peer_node;
    if end {
        as_superuser(args, &loaded, async |pool| {
            database::restore(pool, peer).await
        })?;
        tracing::info!(event = "pair.restored", peer_node = %peer);
        say(&format!(
            "La réplique {peer} est exigée : ce qui est acquitté est de nouveau sur les deux nœuds."
        ));
        return Ok(ExitCode::SUCCESS);
    }
    let state = as_superuser(args, &loaded, async |pool| {
        let state = database::database(pool).await?;
        database::check_solo(&state, peer)?;
        Ok(state)
    })?;
    // Without the relay, nothing tells a dead node from a cut link.
    let link = status::query(&loaded.pair.socket_dir)
        .map_err(|e| format!("{e} ; démarrez ostena-pair.service : il dit si l'autre nœud répond"))?
        .link;
    if matches!(link, LinkState::Ready | LinkState::Busy) {
        return Err(format!(
            "PostgreSQL répond sur {peer} : arrêtez-le d'abord là-bas, ou laissez-le rattraper son \
             retard. Une réplique laissée en marche pourrait être promue plus tard sans ce qui \
             s'écrit ici"
        ));
    }
    confirm_solo(peer, link, &state)?;
    as_superuser(args, &loaded, async |pool| {
        database::solo(pool, peer, link.as_str()).await
    })?;
    tracing::warn!(event = "pair.solo", peer_node = %peer, link = link.as_str());
    say(&format!(
        "Ce nœud écrit seul. NE PROMOUVEZ PLUS {peer} : il lui manque ce qui s'écrit à partir de \
         maintenant. À son retour comme réplique : `ostena core pair solo --end`."
    ));
    Ok(ExitCode::SUCCESS)
}

/// The operator types the name of the other node: two nodes alone cannot
/// tell « it is dead » from « I am cut off ».
fn confirm_solo(peer: &str, link: LinkState, state: &Database) -> Result<(), String> {
    let mut err = io::stderr().lock();
    let _ = write!(
        err,
        "Lien vers {peer} : {}.\nLigne de temps de ce nœud : {}.\n\n\
         Ce nœud va acquitter des écritures sans copie. Vérifiez vous-même que {peer} n'est PAS \
         primaire de son côté, promu ou jamais arrêté : sinon la chaîne d'audit aura deux branches.\n\
         Pour confirmer, tapez le nom de l'autre nœud : ",
        link_text(link),
        state.timeline
    );
    let _ = err.flush();
    let mut typed = String::new();
    io::stdin()
        .lock()
        .read_line(&mut typed)
        .map_err(|e| e.to_string())?;
    if typed.trim() == peer {
        Ok(())
    } else {
        Err("non confirmé : rien n'est changé".into())
    }
}

// ------------------------------------------------------------------ keys

fn read(path: &Path) -> Result<Vec<u8>, String> {
    /// Far above a request or an envelope.
    const MAX: u64 = 1024 * 1024;
    let shown = path.display();
    let meta = fs::metadata(path).map_err(|e| format!("{shown} : {e}"))?;
    if meta.len() > MAX {
        return Err(format!("{shown} : fichier trop gros"));
    }
    fs::read(path).map_err(|e| format!("{shown} : {e}"))
}

fn request(config: &ConfigArg, key: &Path, out: &Path) -> Result<ExitCode, String> {
    let loaded = load(&config.config)?;
    let (recipient, private) = RecipientKey::generate().map_err(|e| e.to_string())?;
    let public = recipient.public_key().to_bytes();
    // SECRET-EXPOSURE: written once to a new 0600 file, destroyed by `import`.
    #[expect(clippy::disallowed_methods)]
    crate::ca::create(key, private.expose_secret(), true)?;
    if let Err(e) = crate::ca::create(out, &public, false) {
        let _ = destroy(key);
        return Err(e);
    }
    say(&format!(
        "Demande à porter sur {} : {}\nEmpreinte, à lire là-bas sur cet écran (--fingerprint) :\n  \
         {}\nClé éphémère : {} (ne quitte pas cette machine ; détruite par « keys import » ou au \
         redémarrage)",
        loaded.pair.peer_node,
        out.display(),
        keys::fingerprint(&public),
        key.display()
    ));
    Ok(ExitCode::SUCCESS)
}

/// The shared keys of `core`, read as the core reads them.
fn read_shared(core: &CoreConfig, credentials: Option<&Path>) -> Result<Vec<SharedKey>, String> {
    shared_keys(core)
        .into_iter()
        .map(|(field, source)| {
            let path = match source {
                KeySource::File(path) => path.clone(),
                KeySource::Credential(name) => credentials
                    .ok_or_else(|| {
                        format!(
                            "{field} : credential « {name} », mais CREDENTIALS_DIRECTORY n'est pas \
                             défini ; lancez cette commande par systemd-run comme l'indique \
                             docs/exploitation/paire-de-noeuds.md"
                        )
                    })?
                    .join(name),
            };
            let value = fs::read(&path)
                .map(SecretBytes::from)
                .map_err(|e| format!("{field} : {} : {e}", path.display()))?;
            Ok(SharedKey { field, value })
        })
        .collect()
}

fn export(
    config: &Path,
    request: &Path,
    fingerprint: &str,
    out: &Path,
) -> Result<ExitCode, String> {
    init_admin_logging(config);
    let loaded = load(config)?;
    let (from, to) = (&loaded.pair.node, &loaded.pair.peer_node);
    let request = read(request)?;
    keys::compare(&request, fingerprint).map_err(|e| e.to_string())?;
    if out.symlink_metadata().is_ok() {
        return Err(format!("{} existe déjà : rien n'est écrasé", out.display()));
    }
    let shared = read_shared(&loaded.core, server::credentials_directory().as_deref())?;
    let envelope = keys::seal(&request, from, to, &shared).map_err(|e| e.to_string())?;
    // Recorded first: no envelope exists that the chain does not know.
    crate::core::admin(config, async |pool| {
        database::record_keys_exported(
            &pool,
            to,
            sha256::digest(&request),
            sha256::digest(&envelope),
        )
        .await
    })?;
    crate::ca::create(out, &envelope, true)?;
    say(&format!(
        "Enveloppe à porter sur {to} : {}\nEmpreinte, à lire là-bas sur cet écran \
         (--fingerprint) :\n  {}\nClés transférées :",
        out.display(),
        keys::fingerprint(&envelope)
    ));
    for key in &shared {
        say(&format!("  {}", key.field));
    }
    say(
        "Propres à chaque nœud, non transférées : clé TLS du serveur, clé de paire, clés client \
         des sorties syslog.",
    );
    Ok(ExitCode::SUCCESS)
}

struct Import<'a> {
    config: &'a Path,
    envelope: &'a Path,
    fingerprint: &'a str,
    replace: bool,
    credentials: &'a Path,
    systemd_creds: &'a Path,
    key: &'a Path,
}

/// A key to install: written beside its place, then renamed.
struct Staged {
    temporary: PathBuf,
    target: PathBuf,
}

/// Removes what was not renamed.
struct Staging(Vec<Staged>);

impl Drop for Staging {
    fn drop(&mut self) {
        for file in &self.0 {
            let _ = fs::remove_file(&file.temporary);
        }
    }
}

fn import(args: &Import<'_>) -> Result<ExitCode, String> {
    let loaded = load(args.config)?;
    let (from, to) = (&loaded.pair.peer_node, &loaded.pair.node);
    let envelope = read(args.envelope)?;
    keys::compare(&envelope, args.fingerprint).map_err(|e| e.to_string())?;
    let private = SecretBytes::from(read(args.key)?);
    let received = keys::open(&private, from, to, &envelope).map_err(|e| e.to_string())?;
    drop(private);
    let places = places(&loaded.core, &received, args.credentials)?;
    if !args.replace
        && let Some((_, path, _)) = places.iter().find(|p| p.1.symlink_metadata().is_ok())
    {
        return Err(format!(
            "{} existe déjà (--replace pour une rotation)",
            path.display()
        ));
    }
    let mut staging = Staging(Vec::new());
    for (source, target, value) in places {
        let mut name = target.clone().into_os_string();
        name.push(".new");
        let temporary = PathBuf::from(name);
        // Left by an import that was killed.
        let _ = fs::remove_file(&temporary);
        staging.0.push(Staged {
            temporary: temporary.clone(),
            target,
        });
        match source {
            KeySource::Credential(name) => encrypt(args.systemd_creds, name, value, &temporary)?,
            // SECRET-EXPOSURE: written once to a new 0600 file, where the
            // configuration wants it (refused in production).
            #[expect(clippy::disallowed_methods)]
            KeySource::File(_) => crate::ca::create(&temporary, value.expose_secret(), true)?,
        }
    }
    // Everything is encrypted: only renames are left.
    for file in &staging.0 {
        fs::rename(&file.temporary, &file.target)
            .map_err(|e| format!("{} : {e}", file.target.display()))?;
        say(&format!("  {}", file.target.display()));
    }
    let installed = staging.0.len();
    destroy(args.key).map_err(|e| {
        format!(
            "clés installées, mais clé éphémère {} non détruite ({e}) : effacez-la",
            args.key.display()
        )
    })?;
    say(&format!(
        "{installed} clés installées, clé éphémère détruite. Effacez l'enveloppe et la demande."
    ));
    Ok(ExitCode::SUCCESS)
}

type Place<'a> = (&'a KeySource, PathBuf, &'a SecretBytes);

/// Where each key received goes. Both configurations must name the same
/// keys: a missing one would show at the failover only.
fn places<'a>(
    core: &'a CoreConfig,
    received: &'a [SharedKey],
    credentials: &Path,
) -> Result<Vec<Place<'a>>, String> {
    let expected = shared_keys(core);
    let absent: Vec<&str> = expected
        .iter()
        .filter(|(field, _)| !received.iter().any(|k| k.field == *field))
        .map(|(field, _)| field.as_str())
        .collect();
    let unknown: Vec<&str> = received
        .iter()
        .filter(|k| !expected.iter().any(|(field, _)| *field == k.field))
        .map(|k| k.field.as_str())
        .collect();
    if !absent.is_empty() || !unknown.is_empty() {
        return Err(format!(
            "les deux configurations ne nomment pas les mêmes clés : absentes de l'enveloppe [{}], \
             inconnues ici [{}]",
            absent.join(", "),
            unknown.join(", ")
        ));
    }
    let mut places: Vec<Place<'a>> = Vec::with_capacity(expected.len());
    for (field, source) in expected {
        let Some(key) = received.iter().find(|k| k.field == field) else {
            continue;
        };
        let target = match source {
            KeySource::File(path) => path.clone(),
            KeySource::Credential(name) => credentials.join(format!("{name}.cred")),
        };
        // One credential may serve several fields.
        if let Some((_, _, value)) = places.iter().find(|p| p.1 == target) {
            if digest(value) != digest(&key.value) {
                return Err(format!(
                    "{field} : {} reçoit déjà une autre clé",
                    target.display()
                ));
            }
            continue;
        }
        places.push((source, target, &key.value));
    }
    Ok(places)
}

fn digest(value: &SecretBytes) -> [u8; 32] {
    // SECRET-EXPOSURE: compared by their digests, never shown.
    #[expect(clippy::disallowed_methods)]
    sha256::digest(value.expose_secret())
}

/// Encrypts `value` for this machine (TPM when there is one, and host key).
/// It goes through a pipe, never an argument nor a file.
fn encrypt(tool: &Path, name: &str, value: &SecretBytes, out: &Path) -> Result<(), String> {
    let failed = |e: &dyn std::fmt::Display| format!("{} : {e}", tool.display());
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .map_err(|e| format!("{} : {e}", out.display()))?;
    let sync = file.try_clone().map_err(|e| failed(&e))?;
    let mut child = Command::new(tool)
        .arg("encrypt")
        .arg(format!("--name={name}"))
        .args(["-", "-"])
        .stdin(Stdio::piped())
        .stdout(file)
        .spawn()
        .map_err(|e| failed(&e))?;
    let written = child.stdin.take().map_or(Ok(()), |mut stdin| {
        // SECRET-EXPOSURE: to the tool that encrypts it, by a pipe.
        #[expect(clippy::disallowed_methods)]
        stdin.write_all(value.expose_secret())
    });
    let status = child.wait().map_err(|e| failed(&e))?;
    if !status.success() {
        return Err(format!("{name} : {}", failed(&status)));
    }
    written.map_err(|e| failed(&e))?;
    if sync.metadata().map_err(|e| failed(&e))?.len() == 0 {
        return Err(format!("{name} : {}", failed(&"aucun credential produit")));
    }
    sync.sync_all().map_err(|e| failed(&e))
}

/// Overwrites then removes a key file. In `/run`, that is memory; on a
/// disk, copies may remain below the file system.
fn destroy(path: &Path) -> io::Result<()> {
    let mut file = fs::OpenOptions::new().write(true).open(path)?;
    let len = usize::try_from(file.metadata()?.len()).unwrap_or(0);
    file.write_all(&vec![0u8; len])?;
    file.sync_all()?;
    fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ostena_core::pair::Standby;

    fn pair() -> PairConfig {
        toml::from_str(&format!(
            "node = \"a\"\npeer_node = \"b\"\nlisten = \"127.0.0.1:8447\"\n\
             peer_address = \"b.example:8447\"\ncertificate = \"/pair.pem\"\n\
             private_key = {{ credential = \"pair.key\" }}\npeer_fingerprints = [\"{}\"]\n",
            "ab".repeat(32)
        ))
        .unwrap()
    }

    fn relay(link: LinkState) -> RelayStatus {
        RelayStatus {
            node: "a".into(),
            peer_node: "b".into(),
            link,
            detail: None,
            certificate_not_after: 2_000,
            connections_in: 1,
            connections_out: 0,
        }
    }

    fn primary() -> Database {
        Database {
            standby: false,
            timeline: 1,
            required: "\"b\"".into(),
            standbys: vec![Standby {
                node: "b".into(),
                state: "streaming".into(),
                sync_state: "sync".into(),
                lag_bytes: Some(0),
            }],
            receiver: None,
            last_replay_secs: None,
            slot_lost: false,
        }
    }

    #[test]
    fn covered_only_when_nothing_is_missing() {
        let report = |db, relay, now| Report::new(&pair(), db, relay, now);
        assert!(report(primary(), Ok(relay(LinkState::Ready)), 1_000).covered);
        for (db, relay, now) in [
            (primary(), Err("no relay".to_owned()), 1_000),
            (primary(), Ok(relay(LinkState::PostgresqlStopped)), 1_000),
            (primary(), Ok(relay(LinkState::Ready)), 2_000),
            (
                Database {
                    required: String::new(),
                    ..primary()
                },
                Ok(relay(LinkState::Ready)),
                1_000,
            ),
            (
                Database {
                    slot_lost: true,
                    ..primary()
                },
                Ok(relay(LinkState::Ready)),
                1_000,
            ),
        ] {
            let report = report(db, relay, now);
            assert!(!report.covered);
            assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
        }
    }

    #[test]
    fn a_destroyed_key_is_gone() {
        let path = std::env::temp_dir().join(format!("ostena-pair-destroy-{}", std::process::id()));
        fs::write(&path, b"secret").unwrap();
        destroy(&path).unwrap();
        assert!(!path.exists());
        assert!(destroy(&path).is_err());
    }
}
