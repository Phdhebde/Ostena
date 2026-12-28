//! `ostena agent install | uninstall | run | status` (ADR-0007).

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ostena_common::config::{self, AgentConfig, Config, LoggingConfig};
use ostena_common::metrics::{Kind, Text};
use ostena_grant::FileReplayStore;
use ostena_platform::control::{ControlListener, DEFAULT_ENDPOINT, ExpectedServer};
use ostena_platform::service::{InstallOptions, ServiceManager, ServiceState, service_manager};

use crate::control;
use crate::core_link;
use crate::sessions::Sessions;

/// Delay before the idle footprint is measured (`agent.idle_footprint`).
const IDLE_FOOTPRINT_DELAY: Duration = Duration::from_secs(5);

/// SHA-256 of the configuration file as loaded, for `status`.
fn fingerprint(path: &Path) -> String {
    std::fs::read(path).map_or_else(
        |_| "indisponible".to_owned(),
        |bytes| {
            use std::fmt::Write as _;
            let digest = ostena_crypto::sha256::digest(&bytes);
            digest.iter().fold(String::from("sha256:"), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
        },
    )
}

/// Exit code of `status` when the service is installed but not running
/// (LSB convention).
const NOT_RUNNING: u8 = 3;

/// Default configuration path.
pub(crate) fn default_config() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData")
            .map_or_else(|| PathBuf::from("C:\\ProgramData"), PathBuf::from);
        base.join("Ostena").join("ostena.toml")
    } else {
        PathBuf::from("/etc/ostena/ostena.toml")
    }
}

fn say(quiet: bool, text: &str) {
    if !quiet {
        let _ = writeln!(io::stdout(), "{text}");
    }
}

fn fail(text: &str) -> ExitCode {
    let _ = writeln!(io::stderr(), "{text}");
    ExitCode::FAILURE
}

/// Reads the configuration without the startup checks, to install or to set
/// up logging before the full load.
pub(crate) fn read(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{} : {e}", path.display()))?;
    Config::from_toml_str(&text).map_err(|e| e.to_string())
}

pub(crate) fn install(
    config: &Path,
    executable: Option<PathBuf>,
    start: bool,
    quiet: bool,
) -> ExitCode {
    match install_service(config, executable, start) {
        Ok(()) => {
            say(
                quiet,
                if start {
                    "Agent installé et démarré."
                } else {
                    "Agent installé."
                },
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// Registers the service, sets the permissions of its files and starts it
/// if asked: `ostena agent install`, also the last step of `agent setup`.
pub(crate) fn install_service(
    config: &Path,
    executable: Option<PathBuf>,
    start: bool,
) -> Result<(), String> {
    let parsed = read(config)?;
    parsed.validate().map_err(|v| v.to_string())?;
    let agent = parsed
        .agent
        .ok_or_else(|| format!("{} : section [agent] absente", config.display()))?;
    let executable = executable
        .map_or_else(std::env::current_exe, Ok)
        .map_err(|e| format!("exécutable introuvable : {e}"))?;
    let options = InstallOptions {
        executable,
        config: config.to_path_buf(),
        private_key: key_to_protect(&agent.tls_private_key),
        state_dir: agent.replay_journal.parent().map(Path::to_path_buf),
        start,
    };
    service_manager()
        .and_then(|m| m.install(&options))
        .map_err(|e| e.to_string())
}

/// The private key whose rights `install` sets: only an existing one. An
/// agent set up without an enrollment token has no key yet, and
/// `agent enroll` creates it with its final rights
/// (`ostena_platform::private_file`): there is nothing to protect, and
/// asking would fail the installation (`AGT-E002`).
fn key_to_protect(key: &Path) -> Option<PathBuf> {
    key.exists().then(|| key.to_path_buf())
}

pub(crate) fn uninstall(quiet: bool) -> ExitCode {
    match service_manager().and_then(ServiceManager::uninstall) {
        Ok(()) => {
            say(
                quiet,
                "Agent désinstallé (configuration, données et compte conservés).",
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e.to_string()),
    }
}

/// `ostena agent ssh-key`: the agent key on the targets and the
/// `authorized_keys` line (ADR-0010). Read only: the agent creates its keys.
pub(crate) fn ssh_key(config: &Path, from: &[String], pty: bool, line: bool) -> ExitCode {
    let parsed = match read(config) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    let Some(agent) = parsed.agent else {
        return fail(&format!("{} : section [agent] absente", config.display()));
    };
    #[cfg(feature = "ssh")]
    match crate::ssh::show_key(&agent, from, pty, line) {
        Ok(text) => {
            let _ = write!(io::stdout(), "{}{}", text, if line { "\n" } else { "" });
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
    #[cfg(not(feature = "ssh"))]
    {
        let _ = (agent, from, pty, line);
        fail("ce binaire est construit sans le serveur SSH")
    }
}

/// Control plane endpoint of a configuration (or the platform default).
fn endpoint_of(config: &Path) -> String {
    read(config)
        .ok()
        .and_then(|c| c.agent)
        .and_then(|a| a.control_endpoint)
        .unwrap_or_else(|| DEFAULT_ENDPOINT.to_owned())
}

/// What the running agent says of itself through its control plane.
pub(crate) fn service_status(
    config: &Path,
    expected: ExpectedServer,
) -> Result<serde_json::Value, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime
        .block_on(control::query(&endpoint_of(config), expected, "status"))
        .map_err(|e| e.to_string())
}

/// `ostena agent status`: the service state, then, if it runs, what its
/// control plane reports. `pid` targets a foreground agent (development).
pub(crate) fn status(config: &Path, pid: Option<u32>) -> ExitCode {
    let expected = if let Some(pid) = pid {
        ExpectedServer::Process(pid)
    } else {
        let state = match service_manager().and_then(ServiceManager::state) {
            Ok(s) => s,
            Err(e) => return fail(&e.to_string()),
        };
        let (text, code) = match state {
            ServiceState::Running => ("en cours d'exécution", 0),
            ServiceState::Starting => ("en cours de démarrage", 0),
            ServiceState::Stopping => ("en cours d'arrêt", NOT_RUNNING),
            ServiceState::Stopped => ("arrêté", NOT_RUNNING),
            ServiceState::Failed => ("arrêté après des échecs répétés", NOT_RUNNING),
            ServiceState::NotInstalled => ("non installé", 4),
            ServiceState::Other(ref s) => (s.as_str(), 1),
        };
        say(false, &format!("Agent : {text}"));
        if state != ServiceState::Running {
            return ExitCode::from(code);
        }
        ExpectedServer::Service
    };
    let answer = match service_status(config, expected) {
        Ok(a) => a,
        Err(e) => return fail(&e),
    };
    let field = |k: &str| {
        answer[k]
            .as_str()
            .map_or_else(|| answer[k].to_string(), str::to_owned)
    };
    #[expect(clippy::cast_precision_loss, reason = "display only")]
    let mib = answer["resident_bytes"].as_u64().map_or_else(
        || "?".to_owned(),
        |b| format!("{:.1}", b as f64 / 1_048_576.0),
    );
    say(
        false,
        &format!(
            "Version : {}\nGroupe : {}\nCore : {}\nSessions : {}\nEn service depuis : {} s\nMémoire résidente : {mib} Mio\nEmpreinte de la configuration : {}",
            field("version"),
            field("gateway_group"),
            field("core"),
            field("sessions"),
            field("uptime_secs"),
            field("config_fingerprint"),
        ),
    );
    core_details(&answer);
    ssh_details(&answer["ssh"]);
    local_secrets(config);
    if let Some(last) = crate::agent_update::Outcome::last(config) {
        say(false, &format!("Dernière mise à jour : {}", last.summary()));
    }
    ExitCode::SUCCESS
}

/// `ostena agent status --json`: the state of the service, and what the
/// agent answers (`agent`) or why it does not (`error`). Succeeds whenever
/// the state is known.
pub(crate) fn status_json(config: &Path, pid: Option<u32>) -> ExitCode {
    let (state, expected) = if let Some(pid) = pid {
        ("running", Some(ExpectedServer::Process(pid)))
    } else {
        match service_manager().and_then(ServiceManager::state) {
            Err(e) => return fail(&e.to_string()),
            Ok(ServiceState::Running) => ("running", Some(ExpectedServer::Service)),
            Ok(ServiceState::Starting) => ("starting", None),
            Ok(ServiceState::Stopping) => ("stopping", None),
            Ok(ServiceState::Stopped) => ("stopped", None),
            Ok(ServiceState::Failed) => ("failed", None),
            Ok(ServiceState::NotInstalled) => ("not_installed", None),
            Ok(ServiceState::Other(_)) => ("other", None),
        }
    };
    // Enrolled: without its certificate, the agent has yet to join the core.
    let enrolled = read(config)
        .ok()
        .and_then(|c| c.agent)
        .is_some_and(|a| a.tls_certificate.exists());
    let mut out = serde_json::json!({ "service": state, "enrolled": enrolled });
    if let Some(expected) = expected {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => return fail(&e.to_string()),
        };
        match runtime.block_on(control::query(&endpoint_of(config), expected, "status")) {
            Ok(answer) => out["agent"] = answer,
            Err(e) => out["error"] = e.to_string().into(),
        }
    }
    say(false, &out.to_string());
    ExitCode::SUCCESS
}

/// With a vault, the passwords this agent still has in files (ADR-0038,
/// section 10): the vault protects nothing of them.
fn local_secrets(config: &Path) {
    let Some(agent) = read(config).ok().and_then(|c| c.agent) else {
        return;
    };
    if agent.vault.is_none() {
        return;
    }
    let files = crate::agent_vault::local_secrets(&agent);
    let mut text = format!("Secrets encore en fichier sur cet agent : {}", files.len());
    for file in &files {
        text.push_str("\n  ");
        text.push_str(&file.display().to_string());
    }
    say(false, &text);
}

/// What the agent says about its SSH server, if configured.
fn ssh_details(ssh: &serde_json::Value) {
    if !ssh.is_object() {
        return;
    }
    let listen = ssh["listen"].as_array().map_or_else(String::new, |a| {
        a.iter()
            .filter_map(serde_json::Value::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    });
    let identity = match (
        ssh["identity"].as_bool(),
        ssh["host_certificate_valid_before"].as_u64(),
    ) {
        (Some(true), Some(end)) => {
            let now = ostena_grant::unix_now();
            format!(
                "prête, certificat d'hôte valide encore {} h",
                end.saturating_sub(now) / 3600
            )
        }
        (Some(true), None) => "prête".to_owned(),
        _ => match ssh["identity_refusal"].as_str() {
            Some(reason) => format!("aucune : {reason} (aucune connexion SSH possible)"),
            None => "pas encore reçue du core (aucune connexion SSH possible)".to_owned(),
        },
    };
    let identity = match (
        ssh["trust_version"].as_u64(),
        ssh["trust_version_received"].as_u64(),
    ) {
        (Some(applied), Some(received)) if applied != received => format!(
            "{identity}, confiance version {applied} (version {received} reçue, non applicable)"
        ),
        (Some(applied), _) => format!("{identity}, confiance version {applied}"),
        (None, Some(received)) => {
            format!("{identity}, confiance version {received} reçue, non applicable")
        }
        (None, None) => identity,
    };
    say(
        false,
        &format!(
            "SSH : à l'écoute sur {listen}, {} session(s)\nIdentité SSH : {identity}",
            ssh["sessions"]
        ),
    );
}

/// What the agent says about the core: pushed versions, certificate.
fn core_details(answer: &serde_json::Value) {
    let pushes = &answer["pushes"];
    if pushes.is_object() {
        let policy = pushes["policy"].as_u64().map_or_else(
            || "non reçue (aucune session possible)".to_owned(),
            |v| format!("version {v}"),
        );
        let keys = match (pushes["keyset"].as_u64(), pushes["keyset_floor"].as_u64()) {
            (Some(v), _) => format!("version {v}"),
            (None, Some(floor)) => format!(
                "non reçues (dernière version acceptée : {floor}, aucune version inférieure ne \
                 sera acceptée)"
            ),
            (None, None) => "non reçues (aucune session possible)".to_owned(),
        };
        say(
            false,
            &format!("Politique du core : {policy}\nClés de grant : {keys}"),
        );
    }
    let link = &answer["core_link"];
    if let Some(address) = link["core_address"].as_str() {
        let term = link["core_term"].as_u64().map_or_else(String::new, |t| {
            format!(", mandat le plus haut connu : {t}")
        });
        say(false, &format!("Core : {address}{term}"));
    }
    if let (Some(not_after), Some(due)) = (
        link["certificate_not_after"].as_u64(),
        link["renewal_due"].as_u64(),
    ) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let days = |t: u64| t.saturating_sub(now) / 86_400;
        say(
            false,
            &format!(
                "Certificat : expire dans {} j, renouvellement automatique dans {} j",
                days(not_after),
                days(due)
            ),
        );
        if link["renewal_overdue"].as_bool() == Some(true) {
            say(
                false,
                &format!(
                    "AVERTISSEMENT : certificat non renouvelé à 90 % de sa validité, il expire dans \
                     {} h. Vérifiez le lien avec le core (événement tunnel.renewal_overdue).",
                    not_after.saturating_sub(now) / 3600
                ),
            );
        }
    }
}

/// How the agent learns it must stop.
pub(crate) enum StopSource {
    /// `SIGTERM` or `SIGINT` (Unix), Ctrl-C (Windows console).
    Signals,
    /// The Windows SCM.
    #[cfg_attr(not(windows), expect(dead_code, reason = "Windows only"))]
    Service(std::sync::mpsc::Receiver<()>),
}

impl StopSource {
    /// Starts listening now (the signal handlers are installed before the
    /// agent says it started) and returns the wait for the stop request.
    fn arm(self) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {
        match self {
            Self::Service(rx) => Box::pin(async move {
                let _ = tokio::task::spawn_blocking(move || rx.recv()).await;
            }),
            Self::Signals => Box::pin(wait_for_signals()),
        }
    }
}

/// Installs the stop signal handlers at once, then returns the wait for the
/// first signal: a signal received in between is not lost.
#[cfg(unix)]
pub(crate) fn wait_for_signals() -> impl Future<Output = ()> + Send + 'static {
    use std::sync::Arc;
    use tokio::signal::unix::{SignalKind, signal};
    let notify = Arc::new(tokio::sync::Notify::new());
    for kind in [SignalKind::terminate(), SignalKind::interrupt()] {
        match signal(kind) {
            Ok(mut stream) => {
                let notify = Arc::clone(&notify);
                tokio::spawn(async move {
                    stream.recv().await;
                    notify.notify_one();
                });
            }
            Err(e) => tracing::error!(event = "agent.signal_failed", "signal non installé : {e}"),
        }
    }
    async move { notify.notified().await }
}

/// Installs the Ctrl-C handler at once, then returns the wait for it.
#[cfg(not(unix))]
pub(crate) fn wait_for_signals() -> impl Future<Output = ()> + Send + 'static {
    let installed = tokio::signal::windows::ctrl_c();
    async move {
        match installed {
            Ok(mut ctrl_c) => {
                ctrl_c.recv().await;
            }
            Err(e) => {
                tracing::error!(event = "agent.signal_failed", "Ctrl-C non installé : {e}");
                std::future::pending::<()>().await;
            }
        }
    }
}

/// `ostena agent run`: in the foreground, under systemd, or under the SCM
/// (`--service`, Windows).
pub(crate) fn run(config: &Path, service: bool) -> ExitCode {
    if service {
        #[cfg(windows)]
        {
            let config = config.to_path_buf();
            return match ostena_platform::service::run_service(move |ctx| {
                agent_main(&config, StopSource::Service(ctx.stop), ctx.ready)
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(&e.to_string()),
            };
        }
        #[cfg(not(windows))]
        return fail(
            "--service n'existe que sous Windows ; sous Linux, systemd lance `ostena agent run`",
        );
    }
    let ready: Box<dyn FnOnce() + Send> = Box::new(|| {
        #[cfg(target_os = "linux")]
        ostena_platform::service::notify("READY=1");
    });
    ExitCode::from(u8::try_from(agent_main(config, StopSource::Signals, ready)).unwrap_or(1))
}

/// What the running agent shares between its parts.
struct Running {
    info: Arc<control::AgentInfo>,
    /// The anti-replay journal, for the SSH sessions.
    journal: Arc<FileReplayStore>,
    /// The configuration file, whose directory places the updates.
    config: PathBuf,
}

/// Whether this binary serves the sections of `agent`: a build for the
/// footprint has neither SSH nor RDP, and RDP is linked into the Windows
/// agent only (ADR-0019, decision of 2026-11-30).
fn binary_serves(agent: &AgentConfig) -> bool {
    if cfg!(not(all(windows, feature = "rdp"))) && agent.rdp.is_some() {
        tracing::error!(
            event = "agent.config_refused",
            code = crate::rdp_secret::RDP_UNAVAILABLE,
            "{}",
            crate::rdp_secret::unavailable()
        );
        return false;
    }
    if cfg!(not(all(windows, feature = "rdp")))
        && (agent.rdp_native.is_some() || agent.rd_gateway.is_some())
    {
        // The native server and the RD Gateway relay to the RDP driver,
        // linked into the Windows agent only (ADR-0028).
        tracing::error!(
            event = "agent.config_refused",
            code = "AGT-E018",
            "[AGT-E018] [agent.rdp_native] ou [agent.rd_gateway] présent, mais ce binaire ne lie \
             pas le driver RDP (agent Windows seulement, ADR-0028) : retirez la section"
        );
        return false;
    }
    if cfg!(not(feature = "vnc")) && (agent.vnc.is_some() || agent.vnc_native.is_some()) {
        tracing::error!(
            event = "agent.config_refused",
            code = "AGT-E019",
            "[AGT-E019] [agent.vnc] ou [agent.vnc_native] présent, mais ce binaire est construit \
             sans VNC (mesure d'empreinte seulement) : utilisez le binaire de release"
        );
        return false;
    }
    if cfg!(not(feature = "ssh")) && agent.ssh.is_some() {
        tracing::error!(
            event = "agent.config_refused",
            "[agent.ssh] présent, mais ce binaire est construit sans le serveur SSH (mesure \
             d'empreinte seulement) : utilisez le binaire de release"
        );
        return false;
    }
    true
}

/// Follows the certificate of the native listeners when one is
/// configured (`[agent.rdp_native]` and `[agent.rd_gateway]` on Windows,
/// `[agent.vnc_native]`).
///
/// # Errors
///
/// No link to the core, listener key unreadable.
#[cfg(any(feature = "vnc", all(windows, feature = "rdp")))]
fn native_listener_certificate(
    agent: &AgentConfig,
    info: &control::AgentInfo,
) -> Result<Option<(crate::listener_cert::Certified, tokio::task::JoinHandle<()>)>, String> {
    let names = crate::listener_cert::names(agent);
    if names.is_empty() {
        return Ok(None);
    }
    let unusable = if agent.vnc_native.is_some() {
        "AGT-E019"
    } else {
        "AGT-E018"
    };
    let core = info
        .gateway
        .get()
        .ok_or_else(|| format!("[{unusable}] l'écoute native demande le lien avec le core"))?;
    let key = crate::listener_cert::listener_key(agent).map_err(|e| format!("[{unusable}] {e}"))?;
    Ok(Some(crate::listener_cert::follow(
        core.link().clone(),
        core.subscribe_listener_certificate(),
        key,
        names,
        unusable,
    )))
}

/// The agent itself. Returns the process exit code.
fn agent_main(config_path: &Path, stop: StopSource, ready: Box<dyn FnOnce() + Send>) -> u32 {
    let started = Instant::now();
    // Logging first, from the raw configuration if it parses.
    let logging = read(config_path).map_or_else(|_| LoggingConfig::default(), |c| c.logging);
    if ostena_common::logging::init(&logging).is_err() {
        let _ = ostena_common::logging::init(&LoggingConfig::default());
    }
    let loaded = match config::load_with(config_path, ostena_platform::permission_checker()) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(event = "agent.config_refused", codes = ?e.codes(), "{e}");
            return 1;
        }
    };
    loaded.log_weakenings();
    let Some(agent) = loaded.config.agent.clone() else {
        tracing::error!(
            event = "agent.config_refused",
            "section [agent] absente de {}",
            config_path.display()
        );
        return 1;
    };
    if !binary_serves(&agent) {
        return 1;
    }
    let journal = match FileReplayStore::open(&agent.replay_journal) {
        Ok(j) => Arc::new(j),
        Err(e) => {
            tracing::error!(event = "agent.replay_store_refused", "{e}");
            return 1;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(agent.worker_threads())
        .thread_name("ostena-agent")
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(event = "agent.runtime_failed", "{e}");
            return 1;
        }
    };
    let endpoint = agent
        .control_endpoint
        .clone()
        .unwrap_or_else(|| DEFAULT_ENDPOINT.to_owned());
    let info = Arc::new(control::AgentInfo {
        started,
        gateway_group: agent.gateway_group.clone(),
        config_fingerprint: fingerprint(config_path),
        sessions: Arc::new(Sessions::new()),
        link: Arc::default(),
        gateway: Arc::default(),
        #[cfg(feature = "ssh")]
        ssh: std::sync::OnceLock::new(),
    });
    let grace = Duration::from_secs(agent.shutdown_grace_secs);
    let served = runtime.block_on(serve_until_stopped(
        &agent,
        &loaded.config,
        &endpoint,
        Running {
            info,
            journal: journal.clone(),
            config: config_path.to_path_buf(),
        },
        grace,
        stop,
        ready,
    ));
    if !served {
        return 1;
    }
    let code = match journal.sync() {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(event = "agent.replay_store_sync_failed", "{e}");
            1
        }
    };
    drop(journal);
    runtime.shutdown_timeout(Duration::from_secs(5));
    tracing::info!(
        event = "agent.stopped",
        uptime_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
    );
    code
}

/// Starts the link to the core and what it pushes; `false` refuses the
/// start (unreadable key set state or core term: the rollback protection
/// could not be guaranteed). Without a core CA, the agent runs without link.
async fn start_core_link(
    agent: &AgentConfig,
    mode: config::Mode,
    infrastructure: core_link::Infrastructure,
    info: &control::AgentInfo,
) -> bool {
    let known_term = match core_link::known_term(agent) {
        Ok(known) => known,
        Err(e) => {
            tracing::error!(event = "agent.config_refused", code = "TUN-E015", "{e}");
            return false;
        }
    };
    match core_link::start(agent, &info.config_fingerprint, known_term) {
        Ok(link) => {
            let link = Arc::new(link);
            // What the core pushes; an unreadable key set state refuses the
            // start: the rollback protection could not be guaranteed.
            match core_link::start_gateway(agent, mode, infrastructure, link.clone()) {
                Ok(gateway) => {
                    let _ = info.gateway.set(gateway);
                }
                Err(e) => {
                    tracing::error!(event = "agent.config_refused", code = "TUN-E015", "{e}");
                    link.stop().await;
                    return false;
                }
            }
            let _ = info.link.set(link);
        }
        Err(e) => tracing::warn!(event = "agent.core_link_disabled", "{e}"),
    }
    true
}

/// What serves the request streams of the web applications (ADR-0030):
/// the session they belong to and the stream.
type Transfers = Arc<dyn Fn(ostena_tunnel::Uuid, ostena_tunnel::Channel) + Send + Sync>;

/// Serves the browser streams the core opens (ADR-0020, § 4): each grant
/// is verified and consumed in the journal, then the session is run by
/// `drivers` (the SSH terminal), or refused with `GTW-E006` for a protocol
/// it does not serve. `None` without link to the core.
fn serve_browser_streams<D: ostena_tunnel::browser::BrowserDriver + Clone>(
    gateway: Arc<std::sync::OnceLock<ostena_tunnel::gateway::Gateway>>,
    journal: Arc<FileReplayStore>,
    drivers: D,
    transfers: Option<Transfers>,
) -> Option<tokio::task::JoinHandle<()>> {
    use ostena_tunnel::browser;
    let mut incoming = gateway.get()?.link().take_incoming()?;
    Some(tokio::spawn(async move {
        while let Some((session, class, channel)) = incoming.recv().await {
            // Only the core opens channels: browser streams, and the
            // request streams of the web applications (ADR-0030).
            if class == ostena_tunnel::StreamClass::Transfer
                && let Some(attach) = &transfers
            {
                attach(session, channel);
                continue;
            }
            if class != ostena_tunnel::StreamClass::Interactive {
                tracing::warn!(event = "agent.channel_refused", class = ?class);
                continue;
            }
            let (gateway, journal, drivers) = (gateway.clone(), journal.clone(), drivers.clone());
            tokio::spawn(async move {
                if let Some(gateway) = gateway.get() {
                    browser::serve(
                        gateway,
                        channel,
                        &*journal,
                        &drivers,
                        ostena_grant::unix_now(),
                    )
                    .await;
                }
            });
        }
    }))
}

/// Starts the native SSH server when configured (ADR-0010): its keys and its
/// addresses must be usable, or the agent does not start (`Err`).
#[cfg(feature = "ssh")]
async fn start_ssh(
    agent: &AgentConfig,
    info: &control::AgentInfo,
    journal: Arc<FileReplayStore>,
    vault: Option<Arc<crate::agent_vault::AgentVault>>,
) -> Result<Option<crate::ssh::SshService>, ()> {
    let side = crate::ssh::CoreSide {
        link: info.link.clone(),
        gateway: info.gateway.clone(),
    };
    match crate::ssh::start(agent, side, journal, vault).await {
        Ok(ssh) => {
            if let Some(ssh) = &ssh {
                let _ = info.ssh.set(ssh.report());
            }
            Ok(ssh)
        }
        Err((e, code)) => {
            tracing::error!(event = "agent.ssh_unavailable", code, "{e}");
            if let Some(link) = info.link.get() {
                link.stop().await;
            }
            Err(())
        }
    }
}

/// The metrics of the agent.
struct AgentSource {
    info: Arc<control::AgentInfo>,
    #[cfg(feature = "ssh")]
    sessions: ostena_session::SessionManager,
}

impl crate::metrics::Source for AgentSource {
    fn write(&self, text: &mut Text) -> impl Future<Output = ()> + Send {
        self.measure(text);
        std::future::ready(())
    }
}

impl AgentSource {
    fn measure(&self, text: &mut Text) {
        let link = self.info.link.get().map(|link| link.status());
        let up = link
            .as_ref()
            .is_some_and(|l| matches!(l.state, ostena_tunnel::link::LinkState::Connected { .. }));
        text.single(
            "ostena_core_link_up",
            Kind::Gauge,
            "1 si l'agent est relié au core.",
            u8::from(up),
        );
        if let Some(rtt) = link.as_ref().and_then(|l| l.rtt_micros) {
            text.single(
                "ostena_core_link_rtt_seconds",
                Kind::Gauge,
                "Aller et retour entre l'agent et le core, lissé, en secondes.",
                ostena_common::metrics::seconds(rtt),
            );
        }
        if let Some(end) = link.as_ref().and_then(|l| l.certificate_not_after) {
            text.single(
                "ostena_agent_certificate_not_after_seconds",
                Kind::Gauge,
                "Fin de validité du certificat de l'agent, en secondes Unix.",
                end,
            );
        }
        #[cfg(feature = "ssh")]
        {
            use ostena_session::Protocol;
            let name = "ostena_sessions_open";
            text.family(name, Kind::Gauge, "Sessions ouvertes, par protocole.");
            for protocol in [Protocol::Ssh, Protocol::Rdp, Protocol::Vnc, Protocol::Web] {
                let count = self.sessions.count(|s| s.claim.protocol == protocol);
                text.sample(name, &[("protocol", protocol.as_str())], count);
            }
        }
    }
}

/// Control plane and idle footprint until the stop request, then the bounded
/// shutdown of the sessions. Returns `false` when the control plane cannot
/// start (`AGT-E006`: another agent or a squat).
#[allow(
    clippy::too_many_lines,
    reason = "the start and the stop of every part, in order"
)]
async fn serve_until_stopped(
    agent: &AgentConfig,
    loaded: &Config,
    endpoint: &str,
    running: Running,
    grace: Duration,
    stop: StopSource,
    ready: Box<dyn FnOnce() + Send>,
) -> bool {
    let Running {
        info,
        journal,
        config,
    } = running;
    let mode = loaded.mode;
    let listener = match ControlListener::bind(endpoint) {
        Ok(l) => Arc::new(l),
        Err(e) => {
            tracing::error!(event = "agent.control_unavailable", code = e.code.as_str(), endpoint = %endpoint, "{e}");
            return false;
        }
    };
    // The Ostena components must be known before anything else (CFG-P010).
    let infrastructure = match core_link::resolve_infrastructure(agent, mode).await {
        Ok(i) => i,
        Err(e) => {
            tracing::error!(event = "agent.config_refused", code = "CFG-P010", "{e}");
            return false;
        }
    };
    let refresher = core_link::refresh_infrastructure(agent, infrastructure.clone());
    if !start_core_link(agent, mode, infrastructure, &info).await {
        refresher.abort();
        return false;
    }
    // The vault, for the accounts it serves (ADR-0038).
    #[cfg(feature = "ssh")]
    let secrets = match crate::agent_vault::AgentVault::new(agent, &info.gateway) {
        Ok(vault) => vault,
        Err(e) => {
            tracing::error!(event = "agent.vault_unavailable", "{e}");
            refresher.abort();
            if let Some(link) = info.link.get() {
                link.stop().await;
            }
            return false;
        }
    };
    #[cfg(feature = "ssh")]
    let Ok(ssh) = start_ssh(agent, &info, journal.clone(), secrets.clone()).await else {
        refresher.abort();
        return false;
    };
    // The RDP sessions of the portal (ADR-0019), in the manager of the SSH
    // server when it runs: the same quotas for every protocol (ADR-0018).
    // The web applications (ADR-0030) as well.
    #[cfg(feature = "ssh")]
    let shared_sessions = ssh.as_ref().map_or_else(
        || {
            let bounds = agent.session_bounds();
            ostena_session::SessionManager::new(
                ostena_session::Limits {
                    max_per_user: Some(bounds.max_sessions_per_user as usize),
                    max_per_target: Some(bounds.max_sessions_per_target as usize),
                    idle_timeout: bounds.idle_timeout_secs.map(Duration::from_secs),
                    end_warning: Duration::from_secs(bounds.end_warning_secs),
                    ..ostena_session::Limits::new(bounds.max_sessions as usize)
                },
                Vec::new(),
            )
        },
        crate::ssh::SshService::sessions_manager,
    );
    // The deadlines and the orders of the core (ADR-0031, ADR-0045):
    // followed by the SSH server for its manager; here when RDP or VNC has a manager of its own.
    #[cfg(any(feature = "vnc", all(windows, feature = "rdp")))]
    if ssh.is_none()
        && let Some(gateway) = info.gateway.get()
    {
        tokio::spawn(crate::ssh::follow_deadlines(
            gateway.subscribe_session_deadlines(),
            shared_sessions.clone(),
        ));
        tokio::spawn(crate::ssh::follow_orders(
            gateway.subscribe_supervisor_orders(),
            shared_sessions.clone(),
        ));
    }
    #[cfg(all(windows, feature = "rdp"))]
    let rdp_sessions = shared_sessions.clone();
    #[cfg(all(windows, feature = "rdp"))]
    let rdp = match crate::web_rdp::start(
        loaded,
        agent,
        info.gateway.clone(),
        rdp_sessions.clone(),
        secrets.clone(),
    ) {
        Ok(rdp) => rdp,
        Err(e) => {
            tracing::error!(event = "agent.rdp_unavailable", "{e}");
            refresher.abort();
            if let Some(link) = info.link.get() {
                link.stop().await;
            }
            return false;
        }
    };
    // The certificate of the native listeners, RDP and VNC (ADR-0028,
    // ADR-0029): one key, one certificate, the names of both.
    #[cfg(any(feature = "vnc", all(windows, feature = "rdp")))]
    let (certified, listener_cert) = match native_listener_certificate(agent, &info) {
        Ok(followed) => followed.unzip(),
        Err(e) => {
            tracing::error!(event = "agent.native_listener_unavailable", "{e}");
            refresher.abort();
            if let Some(link) = info.link.get() {
                link.stop().await;
            }
            return false;
        }
    };
    // The native RDP server (ADR-0028), on the sessions of the portal.
    #[cfg(all(windows, feature = "rdp"))]
    let native = match crate::native_rdp::start(
        agent,
        rdp.as_ref(),
        info.gateway.clone(),
        journal.clone(),
        certified.clone(),
    )
    .await
    {
        Ok(native) => native,
        Err(e) => {
            tracing::error!(event = "agent.rdp_native_unavailable", "{e}");
            refresher.abort();
            if let Some(link) = info.link.get() {
                link.stop().await;
            }
            return false;
        }
    };
    // The RD Gateway (ADR-0028, door 3), towards the same native server.
    #[cfg(all(windows, feature = "rdp"))]
    let rd_gateway = match crate::rd_gateway::native::start(
        agent,
        rdp.as_ref(),
        info.gateway.clone(),
        journal.clone(),
        certified.clone(),
    )
    .await
    {
        Ok(gateway) => gateway,
        Err(e) => {
            tracing::error!(event = "agent.rd_gateway_unavailable", "{e}");
            refresher.abort();
            if let Some(link) = info.link.get() {
                link.stop().await;
            }
            return false;
        }
    };
    // The native VNC listener (ADR-0029), on the shared manager.
    #[cfg(feature = "vnc")]
    let native_vnc = match crate::native_vnc::start(
        agent,
        mode,
        info.gateway.clone(),
        journal.clone(),
        shared_sessions.clone(),
        certified,
        secrets.clone(),
    )
    .await
    {
        Ok(native) => native,
        Err(e) => {
            tracing::error!(event = "agent.vnc_native_unavailable", "{e}");
            refresher.abort();
            if let Some(link) = info.link.get() {
                link.stop().await;
            }
            return false;
        }
    };
    #[cfg(feature = "web")]
    let web = match crate::web_apps::WebApps::start(
        agent,
        info.gateway.clone(),
        shared_sessions.clone(),
        secrets.clone(),
    ) {
        Ok(web) => web,
        Err(e) => {
            tracing::error!(event = "agent.web_unavailable", "{e}");
            refresher.abort();
            if let Some(link) = info.link.get() {
                link.stop().await;
            }
            return false;
        }
    };
    // The VNC desktops of the portal (ADR-0029, section 9).
    #[cfg(feature = "vnc")]
    let web_vnc = match crate::web_vnc::start(
        agent,
        mode,
        info.gateway.clone(),
        shared_sessions.clone(),
        secrets,
    ) {
        Ok(vnc) => vnc,
        Err(e) => {
            tracing::error!(event = "agent.vnc_web_unavailable", "{e}");
            refresher.abort();
            if let Some(link) = info.link.get() {
                link.stop().await;
            }
            return false;
        }
    };
    #[cfg(feature = "web")]
    let transfers = web
        .clone()
        .map(|web| Arc::new(move |session, channel| web.attach(session, channel)) as Transfers);
    #[cfg(not(feature = "web"))]
    let transfers = None;
    // The terminal of the portal when the SSH server runs (ADR-0020).
    #[cfg(feature = "ssh")]
    let drivers = crate::web_ssh::Drivers {
        ssh: ssh.as_ref().map(crate::ssh::SshService::web),
        #[cfg(all(windows, feature = "rdp"))]
        rdp,
        #[cfg(feature = "web")]
        web,
        #[cfg(feature = "vnc")]
        vnc: web_vnc,
    };
    #[cfg(not(feature = "ssh"))]
    let drivers = ostena_tunnel::browser::NoDriver;
    // The tests of a destination, from the portal (ADR-0054).
    #[cfg(feature = "ssh")]
    let probes = crate::probe::follow(
        loaded,
        agent,
        &info.gateway,
        ssh.as_ref().map(crate::ssh::SshService::driver),
    );
    // The updates of this agent, from the portal (ADR-0063).
    let updates = crate::agent_update::follow::follow(config, info.gateway.clone());
    let browsers = serve_browser_streams(info.gateway.clone(), journal, drivers, transfers);
    let server = tokio::spawn(control::serve(Arc::clone(&listener), Arc::clone(&info)));
    let footprint = tokio::spawn(async {
        tokio::time::sleep(IDLE_FOOTPRINT_DELAY).await;
        tracing::info!(
            event = "agent.idle_footprint",
            resident_bytes = ostena_platform::memory::resident_bytes()
        );
    });
    let stopped = stop.arm();
    ready();
    tracing::info!(
        event = "agent.started",
        version = ostena_common::VERSION,
        gateway_group = %agent.gateway_group,
        worker_threads = agent.worker_threads(),
        control_endpoint = %endpoint,
        pid = std::process::id(),
    );
    let vault = crate::agent_vault::keep(agent, &info.gateway);
    let source = AgentSource {
        info: Arc::clone(&info),
        #[cfg(feature = "ssh")]
        sessions: shared_sessions.clone(),
    };
    let metrics = crate::metrics::start(loaded.metrics.as_ref(), "agent", source).await;
    stopped.await;
    drop(metrics);
    if let Some(vault) = vault {
        vault.abort();
    }
    if let Some(updates) = updates {
        updates.abort();
    }
    #[cfg(feature = "ssh")]
    if let Some(probes) = probes {
        probes.abort();
    }
    #[cfg(target_os = "linux")]
    ostena_platform::service::notify("STOPPING=1");
    tracing::info!(
        event = "agent.stopping",
        sessions = info.sessions.active(),
        grace_secs = grace.as_secs()
    );
    // No new native RDP connection once the stop is asked.
    #[cfg(all(windows, feature = "rdp"))]
    drop(native);
    #[cfg(all(windows, feature = "rdp"))]
    drop(rd_gateway);
    // Nor native VNC connection.
    #[cfg(feature = "vnc")]
    drop(native_vnc);
    #[cfg(any(feature = "vnc", all(windows, feature = "rdp")))]
    if let Some(task) = listener_cert {
        task.abort();
    }
    // One grace for every session, SSH or not: both stop at once, and the
    // SSH reports are sent before the link closes.
    #[cfg(feature = "ssh")]
    let report = {
        let deadline = Instant::now() + grace;
        let ssh = async {
            if let Some(ssh) = ssh {
                ssh.stop(deadline).await;
            }
        };
        // The RDP sessions: their manager is the SSH one when it runs
        // (stopped with it), else their own; each logs its Windows session
        // off (ADR-0026) within the grace.
        // The web sessions likewise.
        let rdp = async {
            shared_sessions.shutdown();
            let _ = tokio::time::timeout_at(deadline.into(), shared_sessions.drained()).await;
        };
        tokio::join!(ssh, rdp, info.sessions.shutdown(grace)).2
    };
    #[cfg(not(feature = "ssh"))]
    let report = info.sessions.shutdown(grace).await;
    tracing::info!(
        event = "agent.sessions_closed",
        finished = report.finished,
        aborted = report.aborted
    );
    if let Some(link) = info.link.get() {
        link.stop().await;
    }
    refresher.abort();
    if let Some(browsers) = browsers {
        browsers.abort();
    }
    footprint.abort();
    server.abort();
    let _ = server.await;
    // Dropping the listener removes the Unix socket.
    drop(listener);
    true
}

#[cfg(all(test, unix))]
mod tests {
    use std::time::Duration;

    /// A SIGTERM received after the handlers are armed but before the wait
    /// is first polled (the agent has just logged `agent.started`) is not
    /// lost and does not kill the process: the wait ends at once.
    #[test]
    fn a_signal_before_the_first_poll_is_not_lost() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let stopped = super::wait_for_signals();
                let sent = std::process::Command::new("kill")
                    .args(["-TERM", &std::process::id().to_string()])
                    .status()
                    .unwrap();
                assert!(sent.success());
                tokio::time::timeout(Duration::from_secs(10), stopped)
                    .await
                    .expect("SIGTERM seen by the armed wait");
            });
    }
}

#[cfg(test)]
mod install_tests {
    use super::key_to_protect;

    #[test]
    fn only_an_existing_key_is_protected() {
        let dir = std::env::temp_dir().join(format!("ostena-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("agent.key");
        let _ = std::fs::remove_file(&key);
        // Set up without a token: not enrolled, no key yet.
        assert_eq!(key_to_protect(&key), None);
        std::fs::write(&key, b"key").unwrap();
        assert_eq!(key_to_protect(&key), Some(key.clone()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
