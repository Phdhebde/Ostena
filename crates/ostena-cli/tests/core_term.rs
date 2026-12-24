//! `ostena agent core-term reset` with the real binary.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A development configuration with its own control endpoint; the state
/// file is `state/core.term`.
fn setup(name: &str) -> (Dir, PathBuf) {
    let dir = std::env::temp_dir().join(format!("ostena-core-term-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    let path = |p: &str| dir.join(p).display().to_string().replace('\\', "\\\\");
    let endpoint = if cfg!(windows) {
        format!(
            r"\\\\.\\pipe\\ostena-core-term-{name}-{}",
            std::process::id()
        )
    } else {
        path("run/agent.sock")
    };
    let config = format!(
        "mode = \"development\"\n\n[agent]\ngateway_group = \"2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6\"\n\
         core_address = \"core.invalid:8443\"\ntls_certificate = \"{}\"\ntls_private_key = \"{}\"\n\
         replay_journal = \"{}\"\nshutdown_grace_secs = 2\ncontrol_endpoint = \"{endpoint}\"\n",
        path("agent.crt"),
        path("agent.key"),
        path("state/replay.journal"),
    );
    let file = dir.join("ostena.toml");
    std::fs::write(&file, config).unwrap();
    std::fs::write(dir.join("agent.key"), b"key").unwrap();
    (Dir(dir), file)
}

fn state(dir: &Dir) -> PathBuf {
    dir.0.join("state").join("core.term")
}

fn backups(dir: &Dir) -> Vec<PathBuf> {
    std::fs::read_dir(dir.0.join("state"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("core.term.reset-"))
        })
        .collect()
}

fn reset(config: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ostena"))
        .args(["agent", "core-term", "reset", "--config"])
        .arg(config)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn a_known_term_is_forgotten_after_confirmation_and_kept_aside() {
    let (dir, config) = setup("confirm");
    std::fs::write(state(&dir), "1099511627779\n").unwrap();
    let out = reset(&config, &[], "oublier le mandat\n");
    let text = text(&out);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("1099511627779"), "the term is shown: {text}");
    assert!(text.contains("core_term.reset"), "{text}");
    assert!(!state(&dir).exists());
    let kept = backups(&dir);
    assert_eq!(kept.len(), 1);
    assert_eq!(
        std::fs::read_to_string(&kept[0]).unwrap(),
        "1099511627779\n"
    );
}

#[test]
fn nothing_is_forgotten_without_confirmation() {
    let (dir, config) = setup("refuse");
    std::fs::write(state(&dir), "7\n").unwrap();
    let out = reset(&config, &[], "oui\n");
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("core_term.reset_failed"));
    assert_eq!(std::fs::read_to_string(state(&dir)).unwrap(), "7\n");
    assert_eq!(backups(&dir), Vec::<PathBuf>::new());
}

#[test]
fn a_missing_file_needs_nothing() {
    let (dir, config) = setup("missing");
    let out = reset(&config, &["--yes"], "");
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(backups(&dir), Vec::<PathBuf>::new());
}

struct Agent(Child);

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn agent(config: &Path) -> Agent {
    Agent(
        Command::new(env!("CARGO_BIN_EXE_ostena"))
            .args(["agent", "run", "--config"])
            .arg(config)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

/// Whether a line of the agent's journal holds `event` before it ends.
fn says(agent: &mut Agent, event: &str) -> bool {
    std::io::BufReader::new(agent.0.stdout.as_mut().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|l| l.contains(event))
}

#[test]
fn a_damaged_file_refuses_the_start_until_reset() {
    let (dir, config) = setup("damaged");
    std::fs::write(state(&dir), "garbage").unwrap();
    let mut refused = agent(&config);
    assert!(says(&mut refused, "core-term reset"));
    assert!(!refused.0.wait().unwrap().success());
    let out = reset(&config, &["--yes"], "");
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(backups(&dir).len(), 1);
    assert!(says(&mut agent(&config), "agent.started"));
}

#[test]
fn a_running_agent_forgets_nothing() {
    let (dir, config) = setup("running");
    let mut agent = agent(&config);
    assert!(says(&mut agent, "agent.started"));
    std::fs::write(state(&dir), "7\n").unwrap();
    let out = reset(&config, &["--yes"], "");
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("arrêtez-le"), "{}", text(&out));
    assert_eq!(std::fs::read_to_string(state(&dir)).unwrap(), "7\n");
}
