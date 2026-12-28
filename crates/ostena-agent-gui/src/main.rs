//! The window of the Windows agent (ADR-0061), beside `ostena.exe` in the
//! package: it joins the machine to Ostena with the invitation file of the
//! portal, then shows the state of the agent.
//!
//! It holds no logic of the agent and no secret: each action is a command of
//! `ostena.exe`, in the same folder. It runs as an administrator, because
//! these commands need it, and only while someone looks at it. It asks
//! Windows for that itself rather than in its manifest: the package, which
//! opens it at the end of an installation, cannot start a program whose
//! manifest asks.

#![forbid(unsafe_code)]
// No console behind the window.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod agent;
mod assistant;
mod status;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use ostena_platform::window;

/// First argument once the rights have been asked for.
const ASKED: &str = "--elevated";

/// Given by the package at the end of an installation: open the window in a
/// program of its own and end at once. Windows Installer has to wait for
/// this one: on Windows Server 2022 it fails to start, without a word, an
/// action that it does not wait for (error 1631).
const OPEN: &str = "--open";

/// The arguments of the same program, once an administrator. A path of
/// Windows holds no quotation mark.
fn command_line(invitation: Option<&Path>) -> String {
    invitation.map_or_else(
        || ASKED.to_owned(),
        |file| format!("{ASKED} \"{}\"", file.display()),
    )
}

fn main() -> ExitCode {
    let mut arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    if arguments.first().is_some_and(|a| a == OPEN) {
        return match std::env::current_exe().and_then(|me| Command::new(me).spawn()) {
            Ok(_) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    let asked = arguments.first().is_some_and(|a| a == ASKED);
    if asked {
        arguments.remove(0);
    }
    // A double-click on an invitation gives its path.
    let invitation = arguments.into_iter().next().map(PathBuf::from);
    // Asked once: where Windows grants nothing (UAC turned off, ordinary
    // account), the window opens and its commands say what is missing.
    if !asked && !window::is_elevated() {
        return match window::restart_as_administrator(&command_line(invitation.as_deref())) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }
    let app = assistant::Assistant::new(Box::new(agent::Installed::beside_me()), invitation);
    match window::run("Ostena - Passerelle", Box::new(app)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_survives_the_question_of_windows() {
        assert_eq!(command_line(None), "--elevated");
        assert_eq!(
            command_line(Some(Path::new("C:\\Mes fichiers\\site.ostena"))),
            "--elevated \"C:\\Mes fichiers\\site.ostena\""
        );
    }
}
