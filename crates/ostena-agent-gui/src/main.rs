//! The window of the Windows agent (ADR-0061), beside `ostena.exe` in the
//! package: it joins the machine to Ostena with the invitation file of the
//! portal, then shows the state of the agent.
//!
//! It holds no logic of the agent and no secret: each action is a command of
//! `ostena.exe`, in the same folder. It runs as an administrator (its
//! manifest asks for it), because these commands need it, and only while
//! someone looks at it.

#![forbid(unsafe_code)]
// No console behind the window.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod agent;
mod assistant;
mod status;

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    // A double-click on an invitation gives its path.
    let invitation = std::env::args_os().nth(1).map(PathBuf::from);
    let app = assistant::Assistant::new(Box::new(agent::Installed::beside_me()), invitation);
    match ostena_platform::window::run("Ostena - Passerelle", Box::new(app)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
