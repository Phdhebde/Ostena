//! `ostena pair` and `ostena core pair`: a pair of core nodes (ADR-0041,
//! docs/exploitation/paire-de-noeuds.md).
//!
//! - `ostena pair run` is the relay between both nodes, a service of its
//!   own under its own account;
//! - `ostena core pair init|status|solo|promote` act on the local
//!   PostgreSQL, as its superuser;
//! - `ostena core pair rejoin` makes a former active node the standby of the
//!   other one, by a full copy, under the account of PostgreSQL;
//! - `ostena core pair keys` carries the shared keys to the other node in a
//!   sealed file.
//!
//! Two machines alone cannot tell « the other one is dead » from « I am cut
//! off »: nothing is promoted by itself, and `promote` refuses as long as
//! the other machine answers anything.

use std::fs;
use std::io::{self, BufRead as _, Write};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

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
use ostena_pair::mark;
use ostena_pair::relay::{self, Limits, Settings};
use ostena_pair::status::{self, LinkState, RelayStatus};
use serde::Serialize;

use crate::core::{fail, init_admin_logging, runtime};
use crate::witness::Seen;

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

impl Superuser {
    pub(crate) fn config(&self) -> &Path {
        &self.config.config
    }

    /// The database of the core, as this superuser.
    pub(crate) fn target(&self, loaded: &Loaded) -> DatabaseConfig {
        DatabaseConfig {
            user: self.superuser.clone(),
            max_connections: 2,
            ..loaded.core.database.clone()
        }
    }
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
    /// On the standby, once the other machine is off: become the primary,
    /// alone. Refused as long as the other machine answers.
    Promote(Superuser),
    /// On a former active node, under the account of PostgreSQL: become the
    /// standby of the node promoted meanwhile, by a full copy. The former
    /// data are kept aside.
    Rejoin {
        /// Account of the relay, the only one PostgreSQL talks to.
        #[arg(long, default_value = PAIR_ACCOUNT)]
        relay_account: String,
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

pub(crate) fn say(text: &str) {
    let _ = writeln!(io::stdout(), "{text}");
}

/// `[core]` and `[pair]` of a configuration, checked but for the files of
/// the core service, which these commands may not read.
pub(crate) struct Loaded {
    pub(crate) mode: Mode,
    pub(crate) core: CoreConfig,
    pub(crate) pair: PairConfig,
}

pub(crate) fn load(path: &Path) -> Result<Loaded, String> {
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

/// The relay of a node, or the one of the witness.
fn relay_settings(path: &Path) -> Result<Settings, String> {
    let credentials = server::credentials_directory();
    let credentials = credentials.as_deref();
    if let Some(witness) = crate::witness::section(path)? {
        return Settings::load_witness(&witness, credentials, Limits::default())
            .map_err(|e| e.to_string());
    }
    let Loaded { core, pair, .. } = load(path)?;
    Settings::load(&pair, &core, credentials, Limits::default()).map_err(|e| e.to_string())
}

/// `ostena pair …`.
pub(crate) fn main(command: PairCommand) -> ExitCode {
    let PairCommand::Run(ConfigArg { config }) = command;
    let logging =
        crate::agent::read(&config).map_or_else(|_| LoggingConfig::default(), |c| c.logging);
    if ostena_common::logging::init(&logging).is_err() {
        let _ = ostena_common::logging::init(&LoggingConfig::default());
    }
    let settings = relay_settings(&config);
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
        CorePairCommand::Promote(superuser) => promote(&superuser),
        CorePairCommand::Rejoin {
            relay_account,
            superuser,
        } => rejoin(&superuser, &relay_account),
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
pub(crate) fn as_superuser<T>(
    args: &Superuser,
    loaded: &Loaded,
    task: impl AsyncFnOnce(&db::Pool) -> Result<T, CoreError>,
) -> Result<T, String> {
    let target = args.target(loaded);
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
    crate::witness::refuse_manual(&loaded, "pair init")?;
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
    /// The machine that decides the failover, once this node was handed
    /// over to it.
    witness: Option<Seen>,
}

impl Report {
    fn new(
        pair: &PairConfig,
        database: Database,
        relay: Result<RelayStatus, String>,
        witness: Option<Seen>,
        now: u64,
    ) -> Self {
        let mut problems = Vec::new();
        let covered = if witness.is_some() {
            database.is_covered_with_witness()
        } else {
            database.is_covered(&pair.peer_node)
        };
        if !covered {
            problems.push(if database.standby {
                "ce nœud ne reçoit plus le journal du primaire : ne le promouvez pas sans savoir \
                 depuis quand"
                    .to_owned()
            } else if witness.is_some() {
                format!(
                    "la réplique {} manque ou rattrape son retard ; le témoin s'en charge",
                    pair.peer_node
                )
            } else if database.required.is_empty() {
                "ce nœud écrit seul, sans exiger de réplique".to_owned()
            } else {
                format!(
                    "la réplique {peer} manque : toute écriture attend. Si {peer} a été promu, \
                     `ostena core pair rejoin` ici ; s'il est perdu, `ostena core pair solo`",
                    peer = pair.peer_node
                )
            });
        }
        if database.standby && database.solo != Some(false) {
            problems.push(format!(
                "la dernière copie reçue dit que {} écrivait seul : ce nœud n'est pas promouvable",
                pair.peer_node
            ));
        }
        if database.slot_lost {
            problems.push(
                "l'emplacement de réplication a perdu le journal attendu : la réplique est à \
                 recopier"
                    .into(),
            );
        }
        if let Some(behind) = database.recordings_behind.filter(|n| *n > 0) {
            problems.push(format!(
                "{behind} enregistrement(s) scellé(s) pas encore sur {} (rattrapage en cours si les \
                 deux cores tournent)",
                pair.peer_node
            ));
        }
        let relay = match relay {
            Ok(relay) => {
                if database.standby && is_left_behind(&database, &relay) {
                    problems.push(format!(
                        "{} a prévenu qu'il continuait seul : ce nœud n'est pas promouvable",
                        relay.peer_node
                    ));
                }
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
                if let Some(third) = &relay.witness
                    && third.link != LinkState::Ready
                {
                    problems.push(format!(
                        "lien vers le témoin {} : {}",
                        third.node,
                        link_text(third.link)
                    ));
                }
                Some(relay)
            }
            Err(e) => {
                problems.push(e);
                None
            }
        };
        if let Some(witness) = &witness {
            problems.extend(witness.problems.iter().cloned());
        }
        Self {
            node: pair.node.clone(),
            peer_node: pair.peer_node.clone(),
            covered: problems.is_empty(),
            problems,
            database,
            relay,
            witness,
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
        if let Some(active) = &db.activation {
            say(&format!(
                "Dernier core actif : {}, mandat {}{}",
                active.node.as_deref().unwrap_or("hors paire"),
                active.term,
                if active.stopped { ", arrêté" } else { "" }
            ));
        }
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
        if let Some(witness) = &self.witness {
            witness.print();
        }
        if self.covered {
            say("Une panne de plus est couverte : ce qui est acquitté est sur les deux nœuds.");
        } else {
            say("Une panne de plus N'EST PAS couverte :");
            for problem in &self.problems {
                say(&format!("  - {problem}"));
            }
        }
        say(if self.witness.is_some() {
            "Le témoin décide de la bascule (docs/exploitation/paire-de-noeuds.md)."
        } else {
            "La bascule n'est pas automatique (docs/exploitation/paire-de-noeuds.md)."
        });
    }
}

/// Whether the other node went on alone since what this copy holds.
fn is_left_behind(database: &Database, relay: &RelayStatus) -> bool {
    relay
        .left_behind
        .is_some_and(|mark| i64::try_from(mark).unwrap_or(i64::MAX) >= database.generation)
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

pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn pair_status(args: &Superuser, json: bool) -> Result<ExitCode, String> {
    init_admin_logging(&args.config.config);
    let loaded = load(&args.config.config)?;
    let state = as_superuser(args, &loaded, async |pool| database::database(pool).await)?;
    let relay = status::query(&loaded.pair.socket_dir).map_err(|e| e.to_string());
    let witness = crate::witness::seen(&loaded)?;
    let now = now();
    let report = Report::new(&loaded.pair, state, relay, witness, now);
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
    crate::witness::refuse_manual(&loaded, "pair solo")?;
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
            "PostgreSQL répond sur {peer}. S'il a été promu, ce nœud est l'ancien actif : `ostena \
             core pair rejoin` ici. Sinon, arrêtez-le d'abord là-bas, ou laissez-le rattraper son \
             retard"
        ));
    }
    confirm_solo(peer, link, &state)?;
    // Before anything is acknowledged alone: the other node must know.
    let warned = mark::send(&loaded.pair.socket_dir, database::next_generation(&state));
    if let Err(e) = &warned {
        if link == LinkState::PostgresqlStopped {
            return Err(format!(
                "{e}. {peer} répond mais ne peut pas retenir qu'il est laissé en arrière : \
                 éteignez-le d'abord. Rien n'est changé"
            ));
        }
        tracing::warn!(event = "pair.left_behind_unknown", peer_node = %peer, "{e}");
    }
    as_superuser(args, &loaded, async |pool| {
        database::solo(pool, peer, link.as_str()).await
    })?;
    tracing::warn!(event = "pair.solo", peer_node = %peer, link = link.as_str());
    say(&format!(
        "Ce nœud écrit seul. NE PROMOUVEZ PLUS {peer} : il lui manque ce qui s'écrit à partir de \
         maintenant. À son retour comme réplique : `ostena core pair solo --end`."
    ));
    if warned.is_err() {
        say(&format!(
            "{peer} N'A PAS PU ÊTRE PRÉVENU : notez-le. Tant qu'il n'a pas suivi ce nœud de \
             nouveau, rien là-bas ne dit qu'il lui manque des enregistrements."
        ));
    }
    Ok(ExitCode::SUCCESS)
}

/// The operator types the name of the other node: two nodes alone cannot
/// tell « it is dead » from « I am cut off ».
fn confirm_solo(peer: &str, link: LinkState, state: &Database) -> Result<(), String> {
    confirm(
        &format!(
            "Lien vers {peer} : {}.\nLigne de temps de ce nœud : {}.\n\n\
             Ce nœud va acquitter des écritures sans copie. Vérifiez vous-même que {peer} n'est \
             PAS primaire de son côté, promu ou jamais arrêté : sinon la chaîne d'audit aura deux \
             branches.\nPour confirmer, tapez le nom de l'autre nœud : ",
            link_text(link),
            state.timeline
        ),
        peer,
    )
}

/// Asks to type `expected`.
pub(crate) fn confirm(question: &str, expected: &str) -> Result<(), String> {
    let mut err = io::stderr().lock();
    let _ = write!(err, "{question}");
    let _ = err.flush();
    let mut typed = String::new();
    io::stdin()
        .lock()
        .read_line(&mut typed)
        .map_err(|e| e.to_string())?;
    if typed.trim() == expected {
        Ok(())
    } else {
        Err("non confirmé : rien n'est changé".into())
    }
}

// --------------------------------------------------------------- failover

/// What the operator types: nothing on this node can tell it.
const NEVER_ALONE: &str = "jamais seul";

/// The other machine must answer nothing at all: one that refuses a
/// connection runs, and so may its PostgreSQL.
fn silent(pair: &PairConfig) -> Result<RelayStatus, String> {
    let relay = status::query(&pair.socket_dir).map_err(|e| {
        format!("{e} ; démarrez ostena-pair.service : il dit si l'autre machine répond")
    })?;
    if relay.link == LinkState::Unreachable {
        Ok(relay)
    } else {
        Err(format!(
            "{} : {}. Une machine qui répond peut encore être active : éteignez-la ou \
             débranchez-la, puis relancez",
            pair.peer_node,
            link_text(relay.link)
        ))
    }
}

fn promote(args: &Superuser) -> Result<ExitCode, String> {
    init_admin_logging(&args.config.config);
    let loaded = load(&args.config.config)?;
    crate::witness::refuse_manual(&loaded, "pair promote")?;
    let pair = &loaded.pair;
    let peer = &pair.peer_node;
    let relay = silent(pair)?;
    let looked = Instant::now();
    let state = as_superuser(args, &loaded, async |pool| {
        let state = database::database(pool).await?;
        database::check_promote(&state, peer, relay.left_behind)?;
        Ok(state)
    })?;
    confirm(
        &format!(
            "Lien vers {peer} : {}.\nLigne de temps de ce nœud : {}. Dernière transaction reçue \
             et rejouée il y a {} s.\n\n\
             Ce nœud va devenir primaire et écrire seul. Si {peer} fonctionne encore, même coupé \
             du réseau, il y aura deux bastions actifs. Allez voir : {peer} doit être ÉTEINT ou \
             DÉBRANCHÉ.\nPour confirmer qu'il l'est, tapez le nom de l'autre nœud : ",
            link_text(relay.link),
            state.timeline,
            state
                .last_replay_secs
                .map_or_else(|| "?".into(), |s| s.to_string())
        ),
        peer,
    )?;
    confirm(
        &format!(
            "Si {peer} écrivait seul avant sa perte (`ostena core pair solo`), des \
             enregistrements acquittés manquent ici. Rien sur ce nœud ne le signale, mais {peer} \
             n'a peut-être pas pu le prévenir.\nPour confirmer que ce n'était pas le cas, tapez \
             « {NEVER_ALONE} » : "
        ),
        NEVER_ALONE,
    )?;
    // Twice silent, further apart than the time a core takes to stop once
    // its PostgreSQL is lost.
    std::thread::sleep(database::PROMOTE_PAUSE.saturating_sub(looked.elapsed()));
    let relay = silent(pair)?;
    as_superuser(args, &loaded, async |pool| {
        database::promote(pool, peer, relay.left_behind, relay.link.as_str()).await
    })?;
    tracing::warn!(event = "pair.promoted", peer_node = %peer);
    say(&format!(
        "Ce nœud est primaire et écrit seul ; son core devient actif de lui-même (ostena core \
         pair status). Au retour de {peer} : `ostena core pair rejoin` là-bas, jamais « solo »."
    ));
    Ok(ExitCode::SUCCESS)
}

/// Asks the PostgreSQL of the other node who it is, as a replica would.
fn other(psql: &Path, conninfo: &str) -> Result<database::Other, String> {
    let ask = |query: &str| {
        let out = Command::new(psql)
            .args(["-XAtq", "-v", "ON_ERROR_STOP=1", "-d"])
            .arg(format!("{conninfo} replication=1"))
            .args(["-c", query])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("{} : {e}", psql.display()))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
        } else {
            Err(format!(
                "l'autre PostgreSQL ne répond pas à {query} : {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    };
    let identity = ask("IDENTIFY_SYSTEM")?;
    let mut fields = identity.split('|');
    let (Some(system), Some(Ok(timeline))) = (fields.next(), fields.next().map(str::parse)) else {
        return Err(format!("réponse inattendue à IDENTIFY_SYSTEM : {identity}"));
    };
    let standby = match ask("SHOW in_hot_standby")?.as_str() {
        "on" => true,
        "off" => false,
        other => return Err(format!("in_hot_standby = {other}")),
    };
    let history = if timeline == 1 {
        Vec::new()
    } else {
        history(&ask(&format!("TIMELINE_HISTORY {timeline}"))?)
    };
    Ok(database::Other {
        system: system.to_owned(),
        timeline,
        standby,
        history,
    })
}

/// The timelines named by a history file, given as `<file>|<content>`.
fn history(answer: &str) -> Vec<i32> {
    answer
        .split_once('|')
        .map_or("", |(_, content)| content)
        .lines()
        .filter_map(|line| line.split_whitespace().next()?.parse().ok())
        .collect()
}

/// The files of PostgreSQL that belong to a node, where they are in its
/// data directory.
const OWN_FILES: [&str; 3] = ["postgresql.conf", "pg_hba.conf", "pg_ident.conf"];

pub(crate) fn beside(data: &Path, suffix: &str) -> PathBuf {
    let mut name = data.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Refuses what would leave this node without any usable data directory.
fn check_data(data: &Path, copy: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let shown = data.display();
    let meta =
        |path: &Path| fs::symlink_metadata(path).map_err(|e| format!("{} : {e}", path.display()));
    let (own, own_parent) = (meta(data)?, data.parent().map(meta).transpose()?);
    // The link itself belongs to root: what it leads to, to this process.
    let process = fs::metadata("/proc/self").map_err(|e| format!("/proc/self : {e}"))?;
    if process.uid() != own.uid() {
        return Err(format!(
            "à lancer sous le compte de PostgreSQL, propriétaire de {shown}"
        ));
    }
    // Both directories are exchanged by a rename.
    if !own.is_dir() || own_parent.is_none_or(|p| p.dev() != own.dev()) {
        return Err(format!(
            "{shown} est un lien ou un point de montage : copie à faire à la main"
        ));
    }
    let wal = data.join("pg_wal");
    if !meta(&wal)?.is_dir() {
        return Err(format!(
            "{} est un lien : copie à faire à la main",
            wal.display()
        ));
    }
    if copy.symlink_metadata().is_ok() {
        return Err(format!(
            "{} existe déjà, d'une copie interrompue : effacez-le, puis relancez",
            copy.display()
        ));
    }
    Ok(())
}

fn succeeded(program: &str, command: &mut Command) -> Result<(), String> {
    let status = command.status().map_err(|e| format!("{program} : {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{program} : {status}"))
    }
}

/// Makes the copy a standby of this node: its own files, and `peer`
/// required should it be promoted.
fn adapt(data: &Path, copy: &Path, peer: &str) -> io::Result<()> {
    for name in OWN_FILES {
        if data.join(name).is_file() {
            fs::copy(data.join(name), copy.join(name))?;
        }
    }
    let mut auto = fs::OpenOptions::new()
        .append(true)
        .open(copy.join("postgresql.auto.conf"))?;
    // The last value counts; `peer` is a name the configuration checked.
    writeln!(auto, "synchronous_standby_names = '\"{peer}\"'")?;
    auto.sync_all()
}

fn rejoin(args: &Superuser, relay_account: &str) -> Result<ExitCode, String> {
    init_admin_logging(&args.config.config);
    let loaded = load(&args.config.config)?;
    crate::witness::refuse_manual(&loaded, "pair rejoin")?;
    let pair = &loaded.pair;
    let (node, peer) = (&pair.node, &pair.peer_node);
    let link = status::query(&pair.socket_dir)
        .map_err(|e| format!("{e} ; démarrez ostena-pair.service"))?
        .link;
    if link != LinkState::Ready {
        return Err(format!("lien vers {peer} : {}", link_text(link)));
    }
    let (state, cluster) = as_superuser(args, &loaded, async |pool| {
        Ok((
            database::database(pool).await?,
            database::cluster(pool).await?,
        ))
    })?;
    let data = &cluster.data;
    let copy = beside(data, ".rejoin");
    check_data(data, &copy)?;
    let conninfo = format!(
        "host='{}' port={} user={REPLICATION_ROLE} requirepeer='{}' application_name={node} \
         connect_timeout=60",
        quoted(&pair.socket_dir.display().to_string()),
        loaded.core.database.port,
        quoted(relay_account),
    );
    let other = other(&cluster.programs.join("psql"), &conninfo)?;
    database::check_rejoin(&state, &cluster, peer, &other).map_err(|e| e.to_string())?;
    let former = beside(data, &format!(".former-{}", now()));
    confirm(
        &format!(
            "{peer} est primaire, ligne de temps {} ; {node} en est à la {}.\n\
             {node} va devenir la réplique de {peer}, par une copie complète. Ses données \
             actuelles seront mises de côté dans {}, jamais effacées ici.\n\
             Pour confirmer, tapez le nom de ce nœud : ",
            other.timeline,
            state.timeline,
            former.display()
        ),
        node,
    )?;
    // PostgreSQL still runs: a copy that fails changes nothing.
    let copied = succeeded(
        "pg_basebackup",
        Command::new(cluster.programs.join("pg_basebackup"))
            .arg("-d")
            .arg(&conninfo)
            .arg("-D")
            .arg(&copy)
            .args(["-S", REPLICATION_SLOT, "-X", "stream", "-R", "-c", "fast"])
            .stdin(Stdio::null()),
    )
    .and_then(|()| adapt(data, &copy, peer).map_err(|e| format!("{} : {e}", copy.display())));
    if let Err(e) = copied {
        // Made by this command, seconds ago.
        let _ = fs::remove_dir_all(&copy);
        return Err(format!("{e}. Rien n'est changé"));
    }
    succeeded(
        "pg_ctl stop",
        Command::new(cluster.programs.join("pg_ctl"))
            .arg("-D")
            .arg(data)
            .args(["-m", "fast", "-w", "-t", "120", "stop"])
            .stdin(Stdio::null()),
    )
    .map_err(|e| format!("{e}. La copie est prête dans {}", copy.display()))?;
    fs::rename(data, &former)
        .and_then(|()| fs::rename(&copy, data))
        .map_err(|e| {
            format!(
                "PostgreSQL est arrêté, mais les dossiers n'ont pas été échangés ({e}) : {} doit \
                 devenir {}",
                copy.display(),
                data.display()
            )
        })?;
    tracing::warn!(event = "pair.rejoined", peer_node = %peer, former = %former.display());
    say(&format!(
        "Copie en place. Anciennes données : {} (à effacer une fois la paire couverte).\n\
         Ensuite :\n  1. démarrez PostgreSQL ici ;\n  2. ici, `ostena core pair init` ;\n  \
         3. sur {peer}, `ostena core pair solo --end`.",
        former.display()
    ));
    Ok(ExitCode::SUCCESS)
}

/// A value between quotes in a connection string.
fn quoted(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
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
            left_behind: None,
            witness: None,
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
            solo: Some(false),
            generation: 2,
            activation: None,
            recordings_behind: Some(0),
        }
    }

    #[test]
    fn covered_only_when_nothing_is_missing() {
        let report = |db, relay, now| Report::new(&pair(), db, relay, None, now);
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
    fn a_pair_whose_witness_is_lost_is_not_covered() {
        // The tool names the standby as it likes.
        let mut database = primary();
        database.required = "ANY 1 (standby_2)".into();
        database.standbys[0].node = "standby_2".into();
        database.standbys[0].sync_state = "quorum".into();
        let seen = |problems: Vec<String>| Seen {
            answers: problems.is_empty(),
            ready: problems.is_empty(),
            nodes: Vec::new(),
            problems,
        };
        let report = |witness, link| {
            let relay = RelayStatus {
                witness: Some(status::WitnessLink {
                    node: "w".into(),
                    link,
                    detail: None,
                    certificate_not_after: None,
                }),
                ..relay(LinkState::Ready)
            };
            Report::new(&pair(), database.clone(), Ok(relay), witness, 1_000)
        };
        assert!(report(Some(seen(vec![])), LinkState::Ready).covered);
        assert!(!report(Some(seen(vec![])), LinkState::Unreachable).covered);
        assert!(!report(Some(seen(vec!["muet".into()])), LinkState::Ready).covered);
        assert!(!report(None, LinkState::Ready).covered);
    }

    #[test]
    fn a_standby_left_behind_is_not_covered() {
        let standby = Database {
            standby: true,
            standbys: Vec::new(),
            receiver: Some("streaming".into()),
            ..primary()
        };
        let report = |solo, mark| {
            let db = Database {
                solo,
                ..standby.clone()
            };
            let relay = RelayStatus {
                left_behind: mark,
                ..relay(LinkState::Ready)
            };
            Report::new(&pair(), db, Ok(relay), None, 1_000)
        };
        assert!(report(Some(false), None).covered);
        // A mark of a former passage alone, ended since.
        assert!(report(Some(false), Some(1)).covered);
        for (solo, mark) in [
            (Some(false), Some(2)),
            (Some(false), Some(u64::MAX)),
            (Some(true), None),
            (None, None),
        ] {
            assert_eq!(report(solo, mark).problems.len(), 1);
        }
    }

    #[test]
    fn the_history_of_a_timeline_is_read() {
        let answer = "00000003.history|1\t0/3000000\tno recovery target specified\n\n\
                      2\t0/5000A00\tno recovery target specified";
        assert_eq!(history(answer), [1, 2]);
        assert_eq!(history(""), Vec::<i32>::new());
    }

    #[test]
    fn a_connection_string_keeps_its_quotes() {
        assert_eq!(quoted(r"/run/a'b\c"), r"/run/a\'b\\c");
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
