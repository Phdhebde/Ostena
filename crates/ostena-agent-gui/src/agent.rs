//! The commands of `ostena.exe`, run apart from the thread of the window.

use std::ffi::OsString;
use std::io::{BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

/// What the window asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Task {
    /// What an invitation says.
    Read(PathBuf),
    /// Joins the machine with an invitation.
    Join(PathBuf),
    /// The state of the agent.
    Status,
    /// Starts the service.
    Start,
}

/// What a task says while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum News {
    /// One line of its output.
    Line(String),
    /// Its end: all its output, or its error.
    End(Result<String, String>),
}

/// Runs the tasks.
pub(crate) trait Agent {
    fn run(&self, task: Task) -> Receiver<News>;
    /// Opens the log in the reader of the system.
    fn open_log(&self);
}

/// The agent installed on this machine.
pub(crate) struct Installed {
    ostena: PathBuf,
    system: PathBuf,
    data: PathBuf,
}

fn folder(variable: &str, default: &str) -> PathBuf {
    std::env::var_os(variable).map_or_else(|| PathBuf::from(default), PathBuf::from)
}

impl Installed {
    /// `ostena.exe`, in the folder of this program: never one of the `PATH`.
    pub(crate) fn beside_me() -> Self {
        let ostena = std::env::current_exe()
            .ok()
            .and_then(|me| me.parent().map(|dir| dir.join("ostena.exe")))
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Ostena\ostena.exe"));
        Self {
            ostena,
            system: folder("SystemRoot", r"C:\Windows").join("System32"),
            data: folder("ProgramData", r"C:\ProgramData").join("Ostena"),
        }
    }

    fn command(&self, task: &Task) -> Command {
        let (program, args): (PathBuf, Vec<OsString>) = match task {
            Task::Read(file) => (
                self.ostena.clone(),
                vec![
                    "agent".into(),
                    "invitation".into(),
                    "--".into(),
                    file.into(),
                ],
            ),
            Task::Join(file) => (
                self.ostena.clone(),
                vec![
                    "agent".into(),
                    "setup".into(),
                    "--log".into(),
                    self.data.join("setup.log").into(),
                    // One argument: a path may begin with a dash.
                    joined("--invitation=", file),
                ],
            ),
            Task::Status => (
                self.ostena.clone(),
                vec!["agent".into(), "status".into(), "--json".into()],
            ),
            Task::Start => (
                self.system.join("sc.exe"),
                vec!["start".into(), "OstenaAgent".into()],
            ),
        };
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        command
    }
}

fn joined(option: &str, path: &Path) -> OsString {
    let mut text = OsString::from(option);
    text.push(path);
    text
}

impl Agent for Installed {
    fn run(&self, task: Task) -> Receiver<News> {
        let (sender, receiver) = mpsc::channel();
        let command = self.command(&task);
        thread::spawn(move || {
            let end = follow(command, &sender);
            let _ = sender.send(News::End(end));
        });
        receiver
    }

    fn open_log(&self) {
        let log = self.data.join("state").join("agent.log");
        let log = if log.exists() {
            log
        } else {
            self.data.join("setup.log")
        };
        let _ = Command::new(self.system.join("notepad.exe"))
            .arg(log)
            .spawn();
    }
}

/// Runs `command` to its end, one line after the other.
fn follow(mut command: Command, news: &Sender<News>) -> Result<String, String> {
    let program = command.get_program().to_string_lossy().into_owned();
    let failed = |e: std::io::Error| format!("{program} : {e}");
    let mut child = command.spawn().map_err(failed)?;
    // The errors on a thread of their own: neither pipe may fill up.
    let mut errors = child.stderr.take();
    let errors = thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(pipe) = &mut errors {
            let _ = pipe.read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).trim().to_owned()
    });
    let mut all = String::new();
    if let Some(pipe) = child.stdout.take() {
        for line in BufReader::new(pipe).split(b'\n') {
            let Ok(line) = line else { break };
            let line = String::from_utf8_lossy(&line).trim_end().to_owned();
            all.push_str(&line);
            all.push('\n');
            let _ = news.send(News::Line(line));
        }
    }
    let status = child.wait().map_err(failed)?;
    let errors = errors.join().unwrap_or_default();
    if status.success() {
        Ok(all)
    } else if errors.is_empty() {
        // sc.exe writes its errors to its standard output.
        Err(format!("{} ({status})", all.trim()).trim().to_owned())
    } else {
        Err(errors)
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::*;

    fn shell(script: &str) -> (Vec<News>, Result<String, String>) {
        let (sender, receiver) = mpsc::channel();
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", script])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let end = follow(command, &sender);
        drop(sender);
        (receiver.iter().collect(), end)
    }

    #[test]
    fn lines_then_the_end() {
        let (news, end) = shell("echo un; echo deux");
        assert_eq!(news, [News::Line("un".into()), News::Line("deux".into())]);
        assert_eq!(end.unwrap(), "un\ndeux\n");
        assert_eq!(shell("echo a; echo b >&2; exit 3").1.unwrap_err(), "b");
        assert!(
            shell("echo refus; exit 3")
                .1
                .unwrap_err()
                .starts_with("refus (")
        );
        // More errors than a pipe holds.
        let (_, end) = shell("head -c 300000 /dev/zero >&2; echo fini");
        assert_eq!(end.unwrap(), "fini\n");
    }

    #[test]
    fn the_invitation_is_a_path_never_an_option() {
        let installed = Installed::beside_me();
        let args = |task| {
            installed
                .command(&task)
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        let file = PathBuf::from("--serve");
        assert_eq!(args(Task::Read(file.clone()))[2..], ["--", "--serve"]);
        assert_eq!(
            args(Task::Join(file)).last().unwrap(),
            "--invitation=--serve"
        );
    }
}
