//! `ostena core`: the core, a Linux component (ADR-0011).
//!
//! - `run` connects to PostgreSQL (Unix socket, `peer`) as the service
//!   role, checks the schema and the roles, and serves the tunnel and
//!   enrolment listeners; in a pair, it waits until its PostgreSQL is the
//!   primary, and becomes passive again when it is not (ADR-0041);
//! - `migrate` applies, checks or reverts the migrations, as the owner of
//!   the schema;
//! - `db init` creates the roles and the database (ADR-0011);
//! - `agent token|list|revoke` administer the registry, in the database,
//!   while the core runs: it is notified and applies the change at once;
//! - `audit export|head|verify|acknowledge-break` read the audit chain in
//!   the database, or record an acknowledged break (ADR-0012).

use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ostena_common::config::{self, Config, CoreConfig, DatabaseConfig, LoggingConfig};
use ostena_common::metrics::{Kind, Text};
use ostena_core::audit::{self as core_audit, ExportSummary};
use ostena_core::cache::AgentCache;
use ostena_core::db::Role;
use ostena_core::node::{self, Pair, Readiness};
use ostena_core::policy;
use ostena_core::roles::{self, Logins};
use ostena_core::schema::{self, SchemaState};
use ostena_core::server::{self, Keys, RunningCore, StartInfo};
use ostena_core::store::{self, PgStore};
use ostena_core::{CoreError, db};
use ostena_platform::private_file::{self, Reader};
use ostena_tunnel::Uuid;

pub(crate) fn fail(text: &str) -> ExitCode {
    let _ = writeln!(io::stderr(), "{text}");
    ExitCode::FAILURE
}

pub(crate) fn runtime(threads: usize) -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .map_err(|e| format!("runtime Tokio : {e}"))
}

/// A configuration loaded for the core.
pub(crate) struct Loaded {
    pub(crate) config: Config,
    pub(crate) core: CoreConfig,
    /// Weakenings and waivers in effect: (code, message).
    waivers: Vec<(String, String)>,
}

/// The validated configuration and its `[core]` section; weakenings and
/// waivers are logged.
fn load(path: &Path) -> Result<Loaded, String> {
    loaded(config::load_with(
        path,
        ostena_platform::permission_checker(),
    ))
}

/// [`load`] for `db init` and `migrate`, run under other accounts than the
/// service: its keys and transcripts, private to it, are not checked.
pub(crate) fn load_for_database(path: &Path) -> Result<Loaded, String> {
    loaded(config::load_for_database(
        path,
        ostena_platform::permission_checker(),
    ))
}

fn loaded(result: Result<config::LoadedConfig, config::ConfigError>) -> Result<Loaded, String> {
    let loaded = result.map_err(|e| e.to_string())?;
    loaded.log_weakenings();
    let core = loaded
        .config
        .core
        .clone()
        .ok_or_else(|| format!("section [core] absente de {}", loaded.path.display()))?;
    let waivers = loaded
        .weakenings
        .iter()
        .chain(&loaded.tolerated)
        .map(|v| (v.code.as_str().to_owned(), v.message.clone()))
        .collect();
    Ok(Loaded {
        config: loaded.config,
        core,
        waivers,
    })
}

/// Logging from the raw configuration if it parses, as the agent does.
fn init_logging(path: &Path) {
    let logging = crate::agent::read(path).map_or_else(|_| LoggingConfig::default(), |c| c.logging);
    if ostena_common::logging::init(&logging).is_err() {
        let _ = ostena_common::logging::init(&LoggingConfig::default());
    }
}

/// Logging of an administration command: the configured destinations but
/// standard output, which carries the result (a token, a listing); the
/// operator reads errors on standard error.
pub(crate) fn init_admin_logging(path: &Path) {
    let mut logging =
        crate::agent::read(path).map_or_else(|_| LoggingConfig::default(), |c| c.logging);
    logging
        .outputs
        .retain(|o| !matches!(o, config::Output::Stdout {}));
    if !logging.outputs.is_empty() {
        let _ = ostena_common::logging::init(&logging);
    }
}

/// `ostena core run`.
pub(crate) fn run(path: &Path) -> ExitCode {
    init_logging(path);
    let loaded = match load(path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(event = "core.config_refused", "{e}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match runtime(loaded.core.worker_threads()) {
        Ok(rt) => rt,
        Err(e) => return fail(&e),
    };
    let end = rt.block_on(serve(loaded));
    // Tasks of open sessions may remain after a halt.
    rt.shutdown_background();
    match end {
        Ok(End::Stopped) => ExitCode::SUCCESS,
        Ok(End::Failed) => ExitCode::FAILURE,
        Ok(End::Passive) => again(),
        Err(e) => {
            tracing::error!(event = "core.start_failed", code = e.code(), "{e}");
            ExitCode::FAILURE
        }
    }
}

/// How the service ended.
enum End {
    /// On a signal, in order.
    Stopped,
    /// A single node whose database went to another core.
    Failed,
    /// A node of a pair that must start again, passive.
    Passive,
}

/// Runs this program again in the same process: the kernel closes every
/// connection, nothing of the active core remains in memory, and the unit
/// never reaches its start limit. On failure, systemd does the same.
fn again() -> ExitCode {
    use std::os::unix::process::CommandExt as _;
    let failed = match std::env::current_exe() {
        Ok(program) => std::process::Command::new(program)
            .args(std::env::args_os().skip(1))
            .exec(),
        Err(e) => e,
    };
    tracing::error!(event = "core.restart_failed", "{failed}");
    ExitCode::FAILURE
}

/// Interval between two looks of a passive core at its PostgreSQL.
const PASSIVE_POLL: Duration = Duration::from_secs(1);
/// Pause of a node of a pair whose activation failed.
const RETRY: Duration = Duration::from_secs(5);
/// Time left to a start in progress when the stop is asked.
const START_GRACE: Duration = Duration::from_secs(5);

/// Waits until the PostgreSQL of this node is a primary that may serve,
/// PostgreSQL stopped included. Says why it waits, once per reason.
async fn wait_for_primary(
    core: &CoreConfig,
    mode: config::Mode,
    pair: &Pair,
) -> Result<db::Pool, CoreError> {
    let mut pool: Option<db::Pool> = None;
    let mut said = String::new();
    loop {
        let current = match pool.take() {
            Some(pool) => Ok(pool),
            None => db::connect(&core.database, mode, Role::App).await,
        };
        let looked = match current {
            Ok(current) => node::readiness(&current, Some(pair))
                .await
                .map(|readiness| (current, readiness)),
            Err(e) => Err(e),
        };
        let reason = match looked {
            Ok((current, Readiness::Ready)) => return Ok(current),
            Ok((current, Readiness::Passive)) => {
                pool = Some(current);
                "PostgreSQL est la réplique".to_owned()
            }
            Ok((current, Readiness::Blocked(reason))) => {
                pool = Some(current);
                reason
            }
            // Not there yet, or stopped: the pool is opened again.
            Err(CoreError::Database(reason)) => reason,
            Err(e) => return Err(e),
        };
        if reason != said {
            tracing::warn!(event = "core.passive", node = %pair.node, "core passif : {reason}");
            ostena_platform::service::notify("STATUS=passif");
            said = reason;
        }
        tokio::time::sleep(PASSIVE_POLL).await;
    }
}

/// While this node is passive, receives the recordings of the other one
/// (ADR-0041, section 8).
#[cfg(target_os = "linux")]
fn receive_recordings(
    config: &Config,
    core: &CoreConfig,
    keys: &Keys,
) -> Result<Option<ostena_core::copies::Receiver>, CoreError> {
    let (Some(pair), Some(transcripts)) = (&config.pair, &keys.transcripts) else {
        return Ok(None);
    };
    ostena_core::copies::require_key(transcripts)?;
    ostena_core::copies::Receiver::spawn(
        &pair.socket_dir,
        transcripts.clone(),
        core.database.clone(),
        config.mode,
    )
    .map(Some)
    .map_err(|e| CoreError::Startup(format!("core.ssh.transcripts_dir : {e}")))
}

/// The metrics of the core, once it is active.
struct CoreSource(Arc<std::sync::OnceLock<server::CoreMetrics>>);

impl crate::metrics::Source for CoreSource {
    async fn write(&self, text: &mut Text) {
        let active = self.0.get();
        text.single(
            "ostena_core_active",
            Kind::Gauge,
            "1 si ce nœud est le core actif, 0 s'il attend.",
            u8::from(active.is_some()),
        );
        if let Some(active) = active {
            active.write(text).await;
        }
    }
}

async fn serve(loaded: Loaded) -> Result<End, CoreError> {
    let Loaded {
        config,
        core,
        waivers,
    } = loaded;
    let keys = Keys::load(&core, server::credentials_directory().as_deref())?;
    // Served while this node is passive too: it says so.
    let active = Arc::new(std::sync::OnceLock::new());
    let _metrics = crate::metrics::start(
        config.metrics.as_ref(),
        "core",
        CoreSource(Arc::clone(&active)),
    )
    .await;
    let mut stopped = std::pin::pin!(crate::agent::wait_for_signals());
    let pair = config.pair.as_ref().map(|p| Pair {
        node: p.node.clone(),
        peer_node: p.peer_node.clone(),
        witness: p.witness.is_some(),
    });
    let paired = pair.is_some();
    let pool = match &pair {
        None => db::connect(&core.database, config.mode, Role::App).await?,
        Some(pair) => {
            // A passive node is a service that runs, not one that starts.
            ostena_platform::service::notify("READY=1");
            let receiver = receive_recordings(&config, &core, &keys)?;
            let pool = tokio::select! {
                pool = wait_for_primary(&core, config.mode, pair) => pool?,
                () = &mut stopped => return Ok(End::Stopped),
            };
            // Nothing more from the former active node, once this one is.
            if let Some(receiver) = receiver {
                receiver.stop().await;
            }
            pool
        }
    };
    // The core never migrates (ADR-0011): `ostena core migrate`, under the
    // administration account, does.
    schema::require_up_to_date(&pool).await?;
    roles::check_service(&pool).await?;
    enforce_roles(&pool, &core.database, config.mode).await?;
    // Separate administration roles (ADR-0022), POL-E006.
    policy::enforce_role_separation(&pool, policy::separation(&core.admin), config.mode).await?;
    let store = PgStore::new(pool, Arc::new(AgentCache::default()));
    if let Some(warning) = core.retention().accounts_warning() {
        tracing::warn!(
            event = "config.warning",
            code = warning.code.as_str(),
            "{}",
            warning.message
        );
    }
    let info = StartInfo {
        waivers,
        audit_outputs: config.audit.outputs.clone(),
        notice: load_notice(&core, config.mode)?,
        pair,
        pair_sockets: config.pair.as_ref().map(|p| p.socket_dir.clone()),
    };
    let mut start = std::pin::pin!(RunningCore::start(&core, store, &keys, &info));
    let mut asked = false;
    let started = tokio::select! {
        started = &mut start => started,
        () = &mut stopped => {
            asked = true;
            // It may wait for another core, or for the standby.
            match tokio::time::timeout(START_GRACE, &mut start).await {
                Ok(started) => started,
                Err(_) => return Ok(End::Stopped),
            }
        }
    };
    let running = match started {
        Ok(running) => running,
        Err(e @ (CoreError::Database(_) | CoreError::AuditWrite(_) | CoreError::NotActive(_)))
            if paired && !asked =>
        {
            tracing::error!(event = "core.start_failed", code = e.code(), "{e}");
            tokio::select! {
                () = tokio::time::sleep(RETRY) => {}
                () = &mut stopped => return Ok(End::Stopped),
            }
            return Ok(End::Passive);
        }
        Err(e) => return Err(e),
    };
    let _ = active.set(running.metrics());
    if !asked {
        ostena_platform::service::notify("READY=1\nSTATUS=actif");
        let reason = tokio::select! {
            reason = running.lost() => Some(reason),
            () = &mut stopped => None,
        };
        if let Some(reason) = reason {
            // First: what follows may take time, another node may not wait.
            running.halt().await;
            tracing::error!(event = "core.activation_lost", "core arrêté : {reason}");
            return Ok(if paired { End::Passive } else { End::Failed });
        }
    }
    ostena_platform::service::notify("STOPPING=1");
    running.stop().await;
    Ok(End::Stopped)
}

/// The information notice of `[core.notice]`, its files read now
/// (`CFG-V023` refuses the start); in production, a notice that still has
/// blanks of the template is logged at every start (`CFG-W001`), never
/// refused.
fn load_notice(core: &CoreConfig, mode: config::Mode) -> Result<config::Notice, CoreError> {
    let notice = config::Notice::load(core.notice.as_ref())
        .map_err(|v| CoreError::Startup(v.to_string()))?;
    if mode == config::Mode::Production
        && let Some(warning) = notice.blanks_warning()
    {
        tracing::warn!(
            event = "config.warning",
            code = warning.code.as_str(),
            "{}",
            warning.message
        );
    }
    Ok(notice)
}

/// Logs what weakens the separation of the roles (`core.database_role_weak`)
/// and refuses it in production (`CORE-E014`): the login role of the
/// service is a superuser, could take the owner role or create roles, or is
/// also the migration role.
async fn enforce_roles(
    pool: &db::Pool,
    database: &DatabaseConfig,
    mode: config::Mode,
) -> Result<(), CoreError> {
    let logins = Logins {
        service: &database.user,
        migration: &database.migration_user,
    };
    roles::enforce(pool, logins, mode).await
}

/// Runs an administration task against the database of `path`, on a small
/// runtime; the schema must be the one of this binary.
pub(crate) fn admin<T>(
    path: &Path,
    task: impl AsyncFnOnce(db::Pool) -> Result<T, CoreError>,
) -> Result<T, String> {
    let loaded = load(path)?;
    let rt = runtime(1)?;
    rt.block_on(async {
        let pool = db::connect(&loaded.core.database, loaded.config.mode, Role::App).await?;
        enforce_roles(&pool, &loaded.core.database, loaded.config.mode).await?;
        schema::require_up_to_date(&pool).await?;
        task(pool).await
    })
    .map_err(|e| e.to_string())
}

/// As [`admin`], with the `[core]` section of `path`.
pub(crate) fn admin_core<T>(
    path: &Path,
    task: impl AsyncFnOnce(db::Pool, CoreConfig) -> Result<T, CoreError>,
) -> Result<T, String> {
    let loaded = load(path)?;
    let rt = runtime(1)?;
    rt.block_on(async {
        let pool = db::connect(&loaded.core.database, loaded.config.mode, Role::App).await?;
        enforce_roles(&pool, &loaded.core.database, loaded.config.mode).await?;
        schema::require_up_to_date(&pool).await?;
        task(pool, loaded.core).await
    })
    .map_err(|e| e.to_string())
}

/// `ostena core migrate [--check | --revert-to <version>]`: as the owner
/// of the schema; what changed is written to the audit chain
/// (`core.migrated`, `core.migration_reverted`).
pub(crate) fn migrate(path: &Path, check: bool, revert_to: Option<i64>) -> ExitCode {
    init_admin_logging(path);
    let outcome = load_for_database(path).and_then(|loaded| {
        runtime(1)?
            .block_on(async {
                let pool =
                    db::connect(&loaded.core.database, loaded.config.mode, Role::Owner).await?;
                if check {
                    return schema::state(&pool).await;
                }
                let (versions, version, reverted) = match revert_to {
                    None => {
                        let applied = schema::migrate(&pool).await?;
                        (applied, schema::latest_version(), false)
                    }
                    Some(target) => (schema::revert(&pool, target).await?, target, true),
                };
                if !versions.is_empty() {
                    ostena_core::audit::record_migration(&pool, &versions, version, reverted)
                        .await?;
                }
                let _ = writeln!(
                    io::stdout(),
                    "schéma à la version {version}{}",
                    if versions.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " ({} : {versions:?})",
                            if reverted { "retirées" } else { "appliquées" }
                        )
                    }
                );
                Ok(if reverted {
                    SchemaState::UpToDate
                } else {
                    schema::state(&pool).await?
                })
            })
            .map_err(|e| e.to_string())
    });
    match outcome {
        Ok(SchemaState::UpToDate) => ExitCode::SUCCESS,
        Ok(SchemaState::Pending(versions)) => {
            fail(&format!("migrations en attente : {versions:?}"))
        }
        Err(e) => fail(&e),
    }
}

/// `ostena core db init`: the roles, the database, and the objects an M1
/// installation left to the service account, as `superuser`.
pub(crate) fn db_init(path: &Path, superuser: &str) -> ExitCode {
    init_admin_logging(path);
    let outcome = load_for_database(path).and_then(|loaded| {
        runtime(1)?
            .block_on(async {
                let database = &loaded.core.database;
                let logins = Logins {
                    service: &database.user,
                    migration: &database.migration_user,
                };
                if loaded.config.mode == config::Mode::Production
                    && database.user == database.migration_user
                {
                    return Err(CoreError::RolesWeak(format!(
                        "{} sert au service et aux migrations : core.database.user et \
                         migration_user doivent désigner deux comptes distincts",
                        database.user
                    )));
                }
                let cluster = DatabaseConfig {
                    name: "postgres".into(),
                    user: superuser.into(),
                    max_connections: 1,
                    ..database.clone()
                };
                let pool = db::connect(&cluster, loaded.config.mode, Role::Login).await?;
                let mut changes = roles::init_cluster(&pool, logins).await?;
                changes.extend(roles::init_database(&pool, &database.name, logins).await?);
                pool.close().await;
                let target = DatabaseConfig {
                    name: database.name.clone(),
                    ..cluster
                };
                let pool = db::connect(&target, loaded.config.mode, Role::Login).await?;
                changes.extend(roles::adopt_m1_objects(&pool, &database.user).await?);
                let weak = roles::weaknesses(&pool, logins).await?;
                pool.close().await;
                Ok::<_, CoreError>((changes, weak, loaded.config.mode))
            })
            .map_err(|e| e.to_string())
    });
    match outcome {
        Ok((changes, weak, mode)) => {
            let mut stdout = io::stdout().lock();
            if changes.is_empty() {
                let _ = writeln!(stdout, "rôles et base déjà en place : rien à faire");
            }
            for change in &changes {
                tracing::info!(event = "core.database_initialized", change = %change);
                let _ = writeln!(stdout, "{change}");
            }
            for reason in &weak {
                tracing::warn!(event = "core.database_role_weak", reason = %reason);
                let _ = writeln!(io::stderr(), "attention : {reason}");
            }
            drop(stdout);
            if mode == config::Mode::Production && !weak.is_empty() {
                // The core would refuse to start on these roles.
                return fail(&CoreError::RolesWeak(weak.join(" ; ")).to_string());
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// `ostena core agent token`: the token goes to `out` (created with mode
/// 0600, never overwritten) or, with `-`, to standard output.
pub(crate) fn agent_token(path: &Path, group: &str, ttl_mins: u64, out: &Path) -> ExitCode {
    init_admin_logging(path);
    let Some(group) = Uuid::parse(group) else {
        return fail("--group : UUID attendu (minuscules, forme canonique)");
    };
    if out != Path::new("-") && out.exists() {
        return fail(&format!("{} existe déjà : jamais écrasé", out.display()));
    }
    let ttl = Duration::from_secs(ttl_mins.saturating_mul(60));
    let token = match admin(path, async move |pool| {
        store::issue_token(&pool, group, ttl).await
    }) {
        Ok(t) => t,
        Err(e) => return fail(&e),
    };
    let text = token.to_text();
    // SECRET-EXPOSURE: the token is handed to the operator once, to a private file or a pipe.
    #[expect(clippy::disallowed_methods)]
    let bytes = text.expose_secret();
    let written = if out == Path::new("-") {
        let mut stdout = io::stdout();
        stdout
            .write_all(bytes)
            .and_then(|()| stdout.write_all(b"\n"))
            .map_err(|e| e.to_string())
    } else {
        private_file::create(out, bytes, Reader::CurrentProcess)
            .map_err(|e| format!("{} : {e}", out.display()))
    };
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

/// `ostena core agent list`: one line per agent.
pub(crate) fn agent_list(path: &Path) -> ExitCode {
    init_admin_logging(path);
    let agents = match admin(path, async |pool| store::list_agents(&pool).await) {
        Ok(a) => a,
        Err(e) => return fail(&e),
    };
    let mut stdout = io::stdout().lock();
    let _ = writeln!(stdout, "agent\tgroupe\tenrôlé\tcertificats\trévoqué");
    for a in agents {
        let _ = writeln!(
            stdout,
            "{}\t{}\t{}\t{}\t{}",
            a.id,
            a.group,
            a.enrolled_at,
            a.certificates,
            a.revoked_at.as_deref().unwrap_or("-")
        );
    }
    ExitCode::SUCCESS
}

/// `ostena core agent revoke`.
pub(crate) fn agent_revoke(path: &Path, agent: &str) -> ExitCode {
    init_admin_logging(path);
    let Some(agent) = Uuid::parse(agent) else {
        return fail("identifiant d'agent : UUID attendu (minuscules, forme canonique)");
    };
    match admin(path, async move |pool| {
        store::revoke_agent(&pool, agent).await
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

/// `ostena core audit export`: the chain, or its part after head
/// `from_head`, to `out`, and what its references name to `names`
/// (ADR-0036), both created with mode 0600 and never overwritten; then
/// records `audit.exported`.
pub(crate) fn audit_export(
    path: &Path,
    out: &Path,
    from_head: Option<u64>,
    epoch: Option<u64>,
    names: Option<&Path>,
) -> ExitCode {
    init_admin_logging(path);
    for file in [Some(out), names].into_iter().flatten() {
        if file.exists() {
            return fail(&format!("{} existe déjà : jamais écrasé", file.display()));
        }
    }
    let target = out.to_path_buf();
    let directory = names.map(Path::to_path_buf);
    let outcome = admin(path, async move |pool| {
        let mut created = Vec::new();
        let written = async {
            let file = create_export(&target, &mut created)?;
            let (writer, summary) = match epoch {
                Some(epoch) => ostena_core::epochs::export(&pool, file, epoch).await?,
                None => core_audit::export(&pool, file, from_head).await?,
            };
            finish_export(&target, writer)?;
            let written_names = match (&directory, summary.last_seq) {
                (Some(directory), last) => {
                    let mut file = create_export(directory, &mut created)?;
                    let written_names = ostena_core::audit_names::write_directory(
                        &pool,
                        &mut file,
                        summary.chain_id,
                        summary.first_seq,
                        last.unwrap_or(0),
                    )
                    .await?;
                    finish_export(directory, file)?;
                    Some(written_names)
                }
                (None, _) => None,
            };
            // Without its record, an export is not given.
            core_audit::record_export(&pool, &summary, written_names).await?;
            Ok((summary, written_names))
        }
        .await;
        if written.is_err() {
            // A partial export is of no use: never leave one behind.
            for file in &created {
                let _ = std::fs::remove_file(file);
            }
        }
        written
    });
    match outcome {
        Ok((summary, written_names)) => {
            let mut stdout = io::stdout();
            let _ = writeln!(stdout, "{}", export_line(out, &summary));
            if let (Some(names), Some(written_names)) = (names, written_names) {
                let _ = writeln!(
                    stdout,
                    "{}\tnoms {written_names}\tà garder à part et à détruire en premier",
                    names.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

fn create_export(
    path: &Path,
    created: &mut Vec<PathBuf>,
) -> Result<BufWriter<std::fs::File>, CoreError> {
    let file = private_file::create_new(path, Reader::CurrentProcess)
        .map_err(|e| CoreError::AuditWrite(format!("{} : {e}", path.display())))?;
    created.push(path.to_path_buf());
    Ok(BufWriter::new(file))
}

fn finish_export(path: &Path, writer: BufWriter<std::fs::File>) -> Result<(), CoreError> {
    let failed =
        |e: &dyn std::fmt::Display| CoreError::AuditWrite(format!("{} : {e}", path.display()));
    let file = writer.into_inner().map_err(|e| failed(&e))?;
    file.sync_all().map_err(|e| failed(&e))
}

fn export_line(out: &Path, summary: &ExportSummary) -> String {
    format!(
        "{}{}\tchaîne {}\tenregistrements {} (n° {} à {})\ttêtes {}",
        out.display(),
        summary
            .epoch
            .map_or_else(String::new, |e| format!("\tépoque {e}")),
        summary.chain_id,
        summary.records,
        summary.first_seq,
        summary
            .last_seq
            .map_or_else(|| "-".to_owned(), |s| s.to_string()),
        summary.heads
    )
}

/// `ostena core audit head`: the last signed head, in text form, to keep
/// outside the bastion.
pub(crate) fn audit_head(path: &Path) -> ExitCode {
    init_admin_logging(path);
    match admin(path, async |pool| core_audit::last_head(&pool).await) {
        Ok(Some(head)) => {
            let _ = writeln!(io::stdout(), "{}", head.to_text());
            ExitCode::SUCCESS
        }
        Ok(None) => fail("aucune tête signée : le core n'a pas encore démarré"),
        Err(e) => fail(&e),
    }
}

/// `ostena core audit verify`: the whole chain in the database, with the
/// public keys of the signer. Exit codes of `ostena audit verify`.
pub(crate) fn audit_verify(
    path: &Path,
    keys: &[PathBuf],
    tsa_ca: &[PathBuf],
    json: bool,
) -> ExitCode {
    init_admin_logging(path);
    let trusted =
        crate::audit::read_keys(keys).and_then(|k| Ok((k, crate::audit::read_tsa(tsa_ca)?)));
    let (trusted, tsa) = match trusted {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(io::stderr(), "ostena core audit : {e}");
            return ExitCode::from(crate::audit::USAGE_ERROR);
        }
    };
    match admin(path, async move |pool| {
        core_audit::verify_online(&pool, trusted, tsa).await
    }) {
        Ok(report) => {
            let label = Path::new("(base PostgreSQL du core)");
            let text = if json {
                crate::audit::json(label, &report)
            } else {
                crate::audit::summary(label, &report)
            };
            let _ = io::stdout().write_all(text.as_bytes());
            ExitCode::from(report.exit_code())
        }
        Err(e) => {
            let _ = writeln!(io::stderr(), "ostena core audit : {e}");
            ExitCode::from(crate::audit::USAGE_ERROR)
        }
    }
}

/// `ostena core audit acknowledge-break`: records that an administrator
/// acknowledged a break of the chain from record `seq`; the core then
/// resumes signing (see the break procedure).
pub(crate) fn audit_acknowledge_break(path: &Path, seq: u64) -> ExitCode {
    init_admin_logging(path);
    match admin(path, async move |pool| {
        core_audit::acknowledge_break(&pool, seq).await
    }) {
        Ok(appended) => {
            let _ = writeln!(
                io::stdout(),
                "rupture à partir de l'enregistrement n° {seq} reconnue (enregistrement n° {})",
                appended.seq
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// `ostena core portal-manifest`: the embedded portal, each file checked
/// against its SHA-256 (ADR-0020). Prints the digest of `SHA256SUMS`, then
/// `SHA256SUMS`; `sha256sum SHA256SUMS` on a rebuild gives the same digest.
pub(crate) fn portal_manifest() -> ExitCode {
    match ostena_core::web::portal::EMBEDDED.manifest() {
        Ok(m) => {
            let _ = write!(
                io::stdout(),
                "portail embarqué : {} fichiers, vérifiés\n\
                 empreinte du manifeste (SHA-256 de SHA256SUMS) : {}\n\n{}",
                m.files,
                m.digest,
                m.sums
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&format!("ostena core portal-manifest : {e}")),
    }
}
