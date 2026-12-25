//! The sandbox of the isolated browser (ADR-0013), seen from inside.
//!
//! The kernel must let an ordinary account create user namespaces. A
//! machine that refuses is told, and the tests are skipped, except with
//! `OSTENA_TEST_SANDBOX=1`, set in CI.

#![cfg(all(target_os = "linux", feature = "web"))]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers outside #[test] functions"
)]

use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use ostena_webproxy::isolated::link::{Sandbox, encode};

/// `nobody`, when the tests run as root: a sandbox never does.
const NOBODY: u32 = 65534;

struct Place {
    dir: PathBuf,
    egress: UnixListener,
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn place(name: &str) -> Place {
    let dir = std::env::temp_dir().join(format!("ostena-webiso-{}-{name}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    // The build directory may be closed to `nobody`.
    // Copied by another process: a test that forks meanwhile would hold the
    // file open for writing.
    let copied = Command::new("cp")
        .arg(env!("CARGO_BIN_EXE_ostena"))
        .arg(dir.join("ostena"))
        .status();
    assert!(copied.unwrap().success());
    let egress = UnixListener::bind(dir.join("egress.sock")).unwrap();
    std::fs::set_permissions(
        dir.join("egress.sock"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    Place { dir, egress }
}

fn uid() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

fn command(place: &Place) -> Command {
    let mut command = Command::new(place.dir.join("ostena"));
    command.args(["webiso", "jail"]);
    if uid() == 0 {
        command.uid(NOBODY).gid(NOBODY);
    }
    command
}

/// Starts `script` in a sandbox, by the shell of the system.
fn start(place: &Place, script: &str, allow_jit: bool) -> Child {
    let mut child = command(place)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let sandbox = Sandbox {
        program: "/usr/bin/bash".into(),
        arguments: vec!["-c".into(), script.into()],
        policy: "{\"policy\":1}".into(),
        policy_paths: vec!["/etc/chromium/policies/managed/ostena.json".into()],
        egress: place.dir.join("egress.sock"),
        home_mib: 16,
        allow_jit,
    };
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&encode(&sandbox).unwrap())
        .unwrap();
    child
}

/// Runs `script` and gives what it wrote on its descriptor 4; `None` if
/// this machine cannot run a sandbox.
fn run(place: &Place, script: &str, allow_jit: bool) -> Option<String> {
    let output = start(place, script, allow_jit).wait_with_output().unwrap();
    let error = String::from_utf8(output.stderr).unwrap();
    if !error.is_empty() {
        assert!(
            std::env::var_os("OSTENA_TEST_SANDBOX").is_none(),
            "no sandbox: {error}"
        );
        // Only a kernel that refuses the namespaces is an excuse; AppArmor
        // on Ubuntu grants one without any right in it, not even that of
        // writing `setgroups`. The CI lifts this in a step that skips nothing.
        let steps = [
            "espaces de noms",
            "setgroups",
            "uid_map",
            "gid_map",
            "montage de",
        ];
        assert!(steps.iter().any(|step| error.contains(step)), "{error}");
        eprintln!("skipped, no unprivileged namespace here: {error}");
        return None;
    }
    Some(String::from_utf8(output.stdout).unwrap())
}

#[test]
fn a_sandbox_holds_only_what_the_browser_reads() {
    let place = place("root");
    let script = r#"
        exec >&4
        echo root $(ls /)
        echo etc $(ls /etc)
        echo dev $(ls /dev)
        echo policy $(cat /etc/chromium/policies/managed/ostena.json)
        for f in /x /usr/x /etc/x /etc/chromium/policies/managed/ostena.json /dev/x /run/x /tmp/x /proc/sys/kernel/hostname; do
            (echo x > $f) 2>/dev/null && echo written $f
        done
        echo x > "$HOME/x" && echo home $(cat "$HOME/x")
        cp /usr/bin/true "$HOME/true"; "$HOME/true" 2>/dev/null && echo executed
        echo links $(sed -n 's/^ *\([^ ]*\):.*/\1/p' /proc/net/dev)
        echo pids $(ls /proc | grep -c '^[0-9]')
        echo env $(env | cut -d= -f1 | sort)
        echo uid $(id -u)
        grep -E '^(Cap(Eff|Prm|Bnd|Amb|Inh)|NoNewPrivs)' /proc/self/status
        echo mounts $(grep -c old /proc/self/mounts)
        mount -t tmpfs none /s 2>/dev/null && echo mounted
        echo end
    "#;
    let Some(seen) = run(&place, script, false) else {
        return;
    };
    let line = |name: &str| {
        seen.lines()
            .find_map(|l| l.strip_prefix(name))
            .unwrap_or_else(|| panic!("no {name} in {seen}"))
            .trim()
            .to_owned()
    };
    let known = [
        "bin", "dev", "etc", "lib", "lib64", "proc", "run", "s", "sbin", "usr",
    ];
    assert!(
        line("root").split(' ').all(|n| known.contains(&n)),
        "{seen}"
    );
    assert!(
        line("etc")
            .split(' ')
            .all(|n| ["chromium", "fonts", "ld.so.cache"].contains(&n)),
        "{seen}"
    );
    assert_eq!(line("dev"), "full null random urandom zero");
    assert_eq!(line("policy"), "{\"policy\":1}");
    assert_eq!(line("home"), "x");
    assert_eq!(line("links"), "lo");
    let own = if uid() == 0 { NOBODY } else { uid() };
    assert_eq!(line("uid"), own.to_string());
    // The guardian, the shell and its pipeline.
    assert!(line("pids").parse::<u32>().unwrap() < 8, "{seen}");
    assert!(!line("env").contains("CARGO"), "{seen}");
    assert_eq!(seen.matches("0000000000000000").count(), 5, "{seen}");
    assert_eq!(line("NoNewPrivs:"), "1");
    for never in ["written", "executed", "mounted"] {
        assert!(!seen.contains(never), "{seen}");
    }
    assert!(seen.ends_with("end\n"), "{seen}");
}

#[test]
fn the_only_way_out_is_the_perimeter_proxy() {
    let place = place("egress");
    let script = r"
        exec 5<>/dev/tcp/127.0.0.1/3128
        echo ask >&5
        head -n 1 <&5 >&4
        for to in 127.0.0.1/22 169.254.169.254/80 1.1.1.1/443; do
            (exec 6<>/dev/tcp/$to) 2>/dev/null && echo reached $to >&4
        done
        cat <&3 >&4
    ";
    let mut child = start(&place, script, false);
    place.egress.set_nonblocking(true).unwrap();
    let mut proxy = loop {
        match place.egress.accept() {
            Ok((stream, _)) => break stream,
            Err(_) if child.try_wait().unwrap().is_some() => {
                // Told and judged by the same rule as the others.
                assert!(run(&place, "true", false).is_none());
                return;
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    };
    proxy.set_nonblocking(false).unwrap();
    let mut asked = [0; 4];
    proxy.read_exact(&mut asked).unwrap();
    assert_eq!(&asked, b"ask\n");
    proxy.write_all(b"answer\n").unwrap();
    // The descriptor 3 is what the service writes, up to its end.
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"protocol\0").unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.stdout, b"answer\nprotocol\0");
}

/// `PR_SET_MDWE`, inherited by the browser.
#[test]
fn memory_is_never_writable_and_executable() {
    let place = place("mdwe");
    let probe = "import mmap,ctypes\n\
        try: mmap.mmap(-1, 4096, prot=7); print('both')\n\
        except PermissionError: print('refused')";
    // The interpreter itself: the link may go through `/etc/alternatives`,
    // which a sandbox does not have.
    let Ok(python) = Path::new("/usr/bin/python3").canonicalize() else {
        return;
    };
    for (allow_jit, expected) in [(false, "refused\n"), (true, "both\n")] {
        let script = format!("{} -I -c \"{probe}\" >&4", python.display());
        match run(&place, &script, allow_jit) {
            Some(seen) => assert_eq!(seen, expected),
            None => return,
        }
    }
}

/// Killing the guardian ends everything, a child that hides included.
#[test]
fn nothing_survives_the_guardian() {
    let place = place("end");
    let mark = format!("{}", 100_000 + std::process::id());
    let script = format!("setsid sleep {mark} & echo ready >&4; exec sleep {mark}");
    let mut child = start(&place, &script, false);
    let mut ready = String::new();
    let mut output = child.stdout.take().unwrap();
    let mut byte = [0; 1];
    while !ready.ends_with('\n') && output.read(&mut byte).unwrap() == 1 {
        ready.push(char::from(byte[0]));
    }
    if ready.is_empty() {
        assert!(run(&place, "true", false).is_none());
        child.wait().unwrap();
        return;
    }
    let sleeping = || {
        std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|entry| std::fs::read(entry.path().join("cmdline")).ok())
            .filter(|line| *line == format!("sleep\0{mark}\0").into_bytes())
            .count()
    };
    for _ in 0..100 {
        if sleeping() == 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(sleeping(), 2);
    child.kill().unwrap();
    child.wait().unwrap();
    for _ in 0..100 {
        if sleeping() == 0 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("a process of the sandbox survived");
}

#[test]
fn a_sandbox_is_never_root() {
    if uid() != 0 {
        return;
    }
    let place = place("never-root");
    let mut child = Command::new(place.dir.join("ostena"))
        .args(["webiso", "jail"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let sandbox = Sandbox {
        program: "/usr/bin/true".into(),
        arguments: Vec::new(),
        policy: String::new(),
        policy_paths: Vec::new(),
        egress: place.dir.join("egress.sock"),
        home_mib: 16,
        allow_jit: false,
    };
    let mut input = child.stdin.take().unwrap();
    input.write_all(&encode(&sandbox).unwrap()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("root"));
}
