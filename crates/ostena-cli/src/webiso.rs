//! `ostena webiso`: the isolated browser service (ADR-0013), beside a
//! Debian agent, under its own account and with its own configuration.
//!
//! - `run` is the service: the agent asks it for a browser;
//! - `jail`, started by it for each session and never by hand, enters the
//!   sandbox and runs the browser there.

use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::Subcommand;
use ostena_common::config::{self, LoggingConfig, Mode};
use ostena_platform::jail::{self, Jail};
use ostena_webproxy::isolated::link::{self, Sandbox};
use ostena_webproxy::isolated::service::{Launcher, Service};

use crate::core::{fail, runtime};

/// `ostena webiso`.
#[derive(Debug, Subcommand)]
pub(crate) enum WebisoCommand {
    /// Run the service that starts the isolated browsers (account
    /// `ostena-web`).
    Run {
        /// Configuration file.
        #[arg(long, default_value = "/etc/ostena/webiso.toml")]
        config: PathBuf,
    },
    /// The sandbox of one session, started by the service.
    #[command(hide = true)]
    Jail,
}

/// `ostena webiso …`.
pub(crate) fn main(command: WebisoCommand) -> ExitCode {
    match command {
        WebisoCommand::Jail => match read_sandbox().and_then(|jail| jail::run(&jail)) {
            Ok(0) => ExitCode::SUCCESS,
            Ok(_) => ExitCode::FAILURE,
            Err(e) => fail(&format!("ostena webiso : bac à sable : {e}")),
        },
        WebisoCommand::Run { config } => {
            let logging = crate::agent::read(&config)
                .map_or_else(|_| LoggingConfig::default(), |c| c.logging);
            if ostena_common::logging::init(&logging).is_err() {
                let _ = ostena_common::logging::init(&LoggingConfig::default());
            }
            match run(&config) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    tracing::error!(event = "webiso.start_failed", "{e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn run(path: &Path) -> Result<(), String> {
    let loaded = config::load(path).map_err(|e| e.to_string())?;
    loaded.log_weakenings();
    let webiso = loaded
        .config
        .webiso
        .clone()
        .ok_or_else(|| format!("{} : section [webiso] absente", path.display()))?;
    let launcher = Launcher {
        // The file of this process, even replaced by an update meanwhile.
        program: PathBuf::from("/proc/self/exe"),
        arguments: vec!["webiso".into(), "jail".into()],
    };
    let bounded = loaded.config.mode == Mode::Production;
    runtime(2)?.block_on(async {
        let stopped = crate::agent::wait_for_signals();
        let service = Service::start(webiso, launcher, bounded)
            .await
            .map_err(|e| e.to_string())?;
        ostena_platform::service::notify("READY=1");
        tokio::select! {
            () = Arc::new(service).run() => {}
            () = stopped => {
                ostena_platform::service::notify("STOPPING=1");
            }
        }
        Ok(())
    })
}

/// The description that the service writes first on the standard input. The
/// protocol of the browser follows: not one byte more is read.
fn read_sandbox() -> io::Result<Jail> {
    // `Stdin` reads ahead: a plain file on the same descriptor does not.
    let mut input =
        std::fs::File::from(std::os::fd::AsFd::as_fd(&io::stdin()).try_clone_to_owned()?);
    let mut head = [0; 4];
    input.read_exact(&mut head)?;
    let mut body = vec![0; link::length(head)?];
    input.read_exact(&mut body)?;
    let sandbox: Sandbox = serde_json::from_slice(&body)?;
    Ok(Jail {
        program: sandbox.program,
        arguments: sandbox.arguments.into_iter().map(Into::into).collect(),
        files: sandbox
            .policy_paths
            .into_iter()
            .map(|path| (path, sandbox.policy.clone()))
            .collect(),
        egress: sandbox.egress,
        home_mib: sandbox.home_mib,
        executable_memory: sandbox.allow_jit,
    })
}
