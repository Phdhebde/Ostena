//! The runs of the installer: woken up by the agent, or
//! `ostena agent update <file>`.

use std::fs::{self, File};
use std::io::{self, Read, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use ostena_crypto::agent_release::{Head, Package, Platform};
use ostena_platform::control::ExpectedServer;
use ostena_platform::service::{ServiceManager, ServiceState, service_manager};
use ostena_platform::untrusted;

use super::engine::{Host, Open, apply, check, cut, read_head, signer};
use super::{
    Build, Code, Failure, Outcome, REQUEST, RESULT, create_dir, fail, io_error, replace,
    staged_dir, trusted, work_dir,
};

/// Time given to the agent to run and to be connected to the core.
const HEALTH_WAIT: Duration = Duration::from_secs(180);
/// The agent must be seen connected this many times in a row.
const HEALTH_PASSES: u32 = 3;
const HEALTH_PERIOD: Duration = Duration::from_secs(2);
/// Longest detail kept in the result.
const MAX_DETAIL: usize = 1000;

/// What `ostena agent update-run` was given.
#[derive(Debug, Clone, clap::Args)]
pub(crate) struct RunArgs {
    /// Configuration file of the agent.
    #[arg(long, default_value_os_t = crate::agent::default_config())]
    pub config: PathBuf,
    /// A signed file, instead of what the agent left.
    #[arg(long)]
    pub file: Option<PathBuf>,
    /// Started by the Windows SCM.
    #[arg(long)]
    pub service: bool,
    /// Where the program is installed (Windows).
    #[arg(long)]
    pub program_dir: Option<PathBuf>,
}

/// Says what is done: on the standard output, that is the journal under
/// systemd, or in a file for a process of Windows without console.
pub(super) fn log(file: Option<&Path>, text: &str) {
    let Some(file) = file else {
        let _ = writeln!(io::stdout(), "{text}");
        return;
    };
    let _ = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(file)
        .and_then(|mut f| writeln!(f, "{} {text}", ostena_grant::unix_now()));
}

/// Whether the agent runs and is connected to the core.
#[derive(Debug, Clone)]
pub(super) struct Health {
    config: PathBuf,
    /// Not asked of an agent that was not connected before a local update.
    link: bool,
}

impl Health {
    fn now(&self) -> Result<(), String> {
        match service_manager().and_then(ServiceManager::state) {
            Ok(ServiceState::Running) => {}
            Ok(state) => return Err(format!("le service de l'agent n'est pas lancé ({state:?})")),
            Err(e) => return Err(e.to_string()),
        }
        let status = crate::agent::service_status(&self.config, ExpectedServer::Service)?;
        let link = &status["core_link"];
        if !self.link || link["state"] == "connected" {
            return Ok(());
        }
        Err(match link["error"].as_str() {
            Some(error) => format!("l'agent n'est pas relié au core ({error})"),
            None => "l'agent n'est pas relié au core".into(),
        })
    }

    pub(super) fn wait(&self) -> Result<(), String> {
        let end = Instant::now() + HEALTH_WAIT;
        let mut passes = 0;
        loop {
            match self.now() {
                Ok(()) => passes += 1,
                Err(e) if Instant::now() >= end => {
                    return Err(format!("{e} après {} s", HEALTH_WAIT.as_secs()));
                }
                Err(_) => passes = 0,
            }
            if passes == HEALTH_PASSES {
                return Ok(());
            }
            std::thread::sleep(HEALTH_PERIOD);
        }
    }
}

/// `ostena agent update-run`: the installer itself, hidden from the help.
pub(crate) fn run(args: &RunArgs) -> ExitCode {
    if args.service {
        #[cfg(windows)]
        {
            let args = args.clone();
            return match ostena_platform::service::run_service(move |ctx| {
                (ctx.ready)();
                match super::windows::detach(&args.config, None) {
                    Ok(()) => 0,
                    Err(e) => {
                        let _ = create_dir(&work_dir(&args.config));
                        log(
                            Some(&super::windows::log_file(&args.config)),
                            &e.to_string(),
                        );
                        1
                    }
                }
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(&Failure::new(Code::Io, e.to_string())),
            };
        }
        #[cfg(not(windows))]
        return fail(&Failure::new(
            Code::Unsupported,
            "--service n'existe que sous Windows",
        ));
    }
    match perform(args, true) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

/// `ostena agent update <file>`, by an administrator on the machine.
pub(crate) fn update(config: &Path, file: &Path) -> ExitCode {
    let done = || {
        let file = fs::canonicalize(file).map_err(io_error(file))?;
        #[cfg(windows)]
        {
            // This very program is about to be replaced: another process
            // does it, this one lets go of the file.
            super::windows::detach(config, Some(&file))?;
            log(
                None,
                &format!(
                    "Mise à jour lancée. Suivi : {}\nRésultat : `ostena agent status`.",
                    super::windows::log_file(config).display()
                ),
            );
            Ok(())
        }
        #[cfg(not(windows))]
        perform(
            &RunArgs {
                config: config.to_path_buf(),
                file: Some(file),
                service: false,
                program_dir: None,
            },
            false,
        )
    };
    match done() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e),
    }
}

#[cfg(target_os = "linux")]
fn host(_: &RunArgs, health: Health) -> Result<Box<dyn Host>, Failure> {
    super::debian::packaged().map_err(|e| Failure::new(Code::Unsupported, e))?;
    Ok(Box::new(super::debian::Debian { health }))
}

#[cfg(windows)]
fn host(args: &RunArgs, health: Health) -> Result<Box<dyn Host>, Failure> {
    super::windows::Msi::new(args, health).map(|h| Box::new(h) as Box<dyn Host>)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn host(_: &RunArgs, _: Health) -> Result<Box<dyn Host>, Failure> {
    Err(Failure::new(
        Code::Unsupported,
        "système non pris en charge",
    ))
}

/// Where the update comes from.
enum Source {
    /// A signed file, as `ostena release agents` makes it.
    File(PathBuf),
    /// What the agent left: the head, then each package under its name.
    Staged(PathBuf),
}

impl Source {
    fn head(&self) -> Result<(Head, usize), Failure> {
        let path = match self {
            Self::File(path) => path.clone(),
            Self::Staged(dir) => dir.join(REQUEST),
        };
        read_head(untrusted::open(&path).map_err(io_error(&path))?)
    }

    fn open(&self, package: &Package, at: u64) -> io::Result<Box<dyn Read>> {
        Ok(match self {
            Self::File(path) => {
                let mut file = File::open(path)?;
                file.seek(SeekFrom::Start(at))?;
                Box::new(file)
            }
            Self::Staged(dir) => Box::new(untrusted::open(&dir.join(&package.name))?),
        })
    }
}

/// One run: never two at once, and its result is written whatever happens.
fn perform(args: &RunArgs, link: bool) -> Result<(), Failure> {
    let source = args
        .file
        .clone()
        .map_or_else(|| Source::Staged(staged_dir(&args.config)), Source::File);
    if let Source::Staged(dir) = &source
        && !dir.join(REQUEST).exists()
    {
        // Woken up by the agent that cleans up behind an update.
        return Ok(());
    }
    let work = work_dir(&args.config);
    create_dir(&work)?;
    let lock = work.join("lock");
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock)
        .map_err(io_error(&lock))?;
    lock.try_lock().map_err(|e| match e {
        fs::TryLockError::WouldBlock => {
            Failure::new(Code::Busy, "une autre mise à jour est en cours")
        }
        fs::TryLockError::Error(e) => Failure::new(Code::Io, e.to_string()),
    })?;
    let mut outcome = Outcome {
        offered: None,
        before: None,
        code: None,
        detail: String::new(),
        finished_at: 0,
    };
    let done = install(args, link, &source, &work, &mut outcome);
    if let Err(e) = &done {
        outcome.code = Some(e.code.as_str().to_owned());
        cut(&e.detail, MAX_DETAIL).clone_into(&mut outcome.detail);
    }
    outcome.finished_at = ostena_grant::unix_now();
    let bytes = serde_json::to_vec(&outcome)
        .map_err(|e| Failure::new(Code::Io, format!("résultat : {e}")))?;
    let log_to = cfg!(windows).then(|| work.join("update.log"));
    log(log_to.as_deref(), &outcome.summary());
    replace(&work.join(RESULT), &bytes)?;
    done
}

fn install(
    args: &RunArgs,
    link: bool,
    source: &Source,
    work: &Path,
    outcome: &mut Outcome,
) -> Result<(), Failure> {
    let platform = Platform::own()
        .ok_or_else(|| Failure::new(Code::Unsupported, "aucun paquet n'existe pour ce système"))?;
    let mut health = Health {
        config: args.config.clone(),
        link: true,
    };
    // Someone on the machine may update an agent that the core does not
    // reach; it must then only run.
    health.link = link || health.now().is_ok();
    let host = host(args, health)?;
    let installed = host.installed()?;
    outcome.before = Some(installed.clone());
    let keys = trusted(&args.config)?;
    let (head, start) = source.head()?;
    // For the report only, until the signature is verified.
    outcome.offered = head.unverified().ok().map(|r| Build {
        version: r.description().version().to_owned(),
        serial: r.description().serial(),
    });
    let release = check(&head, &keys, platform, &installed)?;
    host.say(&format!(
        "mise à jour vérifiée, signée par la clé {}",
        signer(&head)
    ));
    let start = u64::try_from(start).unwrap_or(u64::MAX);
    let open: &mut Open<'_> =
        &mut |package: &Package, at| source.open(package, start.saturating_add(at));
    apply(&*host, &release, platform, open, work)
}
