//! File transfers and port forwarding through the agent with the real
//! OpenSSH tools (ADR-0010): `scp` (legacy protocol and SFTP mode), `sftp`
//! and `rsync` reach a target running the real `sftp-server`, `scp` and
//! `rsync`, only under the transfer function of the right; the file names
//! are noted in the transcript with their size and SHA-256, never the
//! contents. `ssh -W` (as `-L` and
//! `ProxyJump` do) is relayed only under the port forwarding function.
//! Unix only: the test target runs processes.

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stderr,
    clippy::panic,
    reason = "test helpers outside #[test] functions; notices go to stderr"
)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::{
    ExecTarget, certificate_line, dir, events, events_on, keygen, load, loopback, openssh, point,
    public, public_line, runtime, serve_handler, user_template, wait_event,
};
use ostena_grant::Rights;
use ostena_recorder::{Event, NoteKind};
use ostena_ssh::server::{ServerSettings, SessionSummary};

const TRANSFER: Rights = Rights::FILE_UPLOAD.with(Rights::FILE_DOWNLOAD);

/// The agent, a target running processes in `remote`, and the user's key
/// and certificate in `local`.
struct Bench {
    _dir: common::Dir,
    agent: common::Agent,
    local: PathBuf,
    remote: PathBuf,
    options: Vec<String>,
}

/// The tool `name` (`scp`, `sftp`, `rsync`) and the target's
/// `sftp-server`, if present; required with `OSTENA_REQUIRE_OPENSSH=1`.
fn tool(name: &str) -> Option<PathBuf> {
    let found = Command::new(name)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
        && common::sftp_server().is_some();
    if !found {
        assert!(
            std::env::var("OSTENA_REQUIRE_OPENSSH").as_deref() != Ok("1"),
            "{name} ou sftp-server introuvable alors que OSTENA_REQUIRE_OPENSSH=1"
        );
        eprintln!("{name} ou sftp-server introuvable : test sauté");
        return None;
    }
    Some(PathBuf::from(name))
}

fn bench(name: &str, rights: Rights) -> Option<(tokio::runtime::Runtime, Bench)> {
    events();
    let keygen_bin = openssh("ssh-keygen")?;
    openssh("ssh")?;
    let runtime = runtime();
    let dir = dir(name);
    let local = dir.0.join("local");
    let remote = dir.0.join("remote");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::create_dir_all(&remote).unwrap();
    let (host_path, _) = keygen(&keygen_bin, &dir.0, "agent_host");
    let (agent_path, agent_public) = keygen(&keygen_bin, &dir.0, "agent_target");
    let (target_host_path, target_host_public) = keygen(&keygen_bin, &dir.0, "target_host");
    let (user_key, user_public) = keygen(&keygen_bin, &dir.0, "user");
    let agent = runtime.block_on(async {
        let target = serve_handler(
            load(&target_host_path),
            ExecTarget::new(public(&agent_public), remote.clone()),
            &format!("target-{name}"),
        )
        .await;
        let agent = common::agent(
            load(&host_path),
            load(&agent_path),
            ServerSettings::default(),
        )
        .await;
        let pinned = loopback(target.port()).await;
        agent.authorizer.targets.lock().unwrap().insert(
            "srv-lab01".into(),
            (pinned, point(&public(&target_host_public))),
        );
        agent
    });
    *agent.authorizer.rights.lock().unwrap() = rights;
    let blob =
        ostena_ssh::cert::issue(&user_template(point(&public(&user_public))), &agent.user_ca)
            .unwrap();
    let certificate = dir.0.join("user-cert.pub");
    std::fs::write(&certificate, certificate_line(&blob)).unwrap();
    let known_hosts = dir.0.join("known_hosts");
    std::fs::write(
        &known_hosts,
        format!(
            "@cert-authority [127.0.0.1]:{} {}\n",
            agent.addr.port(),
            public_line(&agent.host_ca.verifying_key())
        ),
    )
    .unwrap();
    let options = [
        "BatchMode=yes".to_owned(),
        "StrictHostKeyChecking=yes".to_owned(),
        format!("UserKnownHostsFile={}", known_hosts.display()),
        "GlobalKnownHostsFile=/dev/null".to_owned(),
        "IdentitiesOnly=yes".to_owned(),
        "IdentityAgent=none".to_owned(),
        "ConnectTimeout=10".to_owned(),
        "LogLevel=ERROR".to_owned(),
        format!("IdentityFile={}", user_key.display()),
        format!("CertificateFile={}", certificate.display()),
        "User=root@srv-lab01".to_owned(),
    ]
    .into_iter()
    .flat_map(|o| ["-o".to_owned(), o])
    .collect();
    Some((
        runtime,
        Bench {
            _dir: dir,
            agent,
            local,
            remote,
            options,
        },
    ))
}

impl Bench {
    /// Runs `program` with `-F none`, the options, `port_flag` and the
    /// port of the agent, then `args`, in the local directory.
    fn run(&self, program: &Path, port_flag: &str, args: &[&str]) -> Output {
        Command::new(program)
            .args(["-F", "none"])
            .args(&self.options)
            .args([port_flag, &self.agent.addr.port().to_string()])
            .args(args)
            .current_dir(&self.local)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// The `ssh` command line for `rsync -e`.
    fn rsync_shell(&self) -> String {
        let mut line = vec!["ssh".to_owned(), "-F".to_owned(), "none".to_owned()];
        line.extend(self.options.iter().cloned());
        line.extend(["-p".to_owned(), self.agent.addr.port().to_string()]);
        line.join(" ")
    }

    /// Waits for `count` closed sessions.
    fn closed(&self, count: usize) -> Vec<SessionSummary> {
        for _ in 0..200 {
            let closed = self.agent.authorizer.closed.lock().unwrap().clone();
            if closed.len() >= count {
                return closed;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("{count} sessions not closed");
    }

    /// The notes of the transcript of `session`, as `(kind, text)`.
    fn notes(&self, session: &SessionSummary) -> Vec<(NoteKind, String)> {
        self.agent
            .authorizer
            .transcript(&session.session_id)
            .into_iter()
            .filter_map(|f| match f.event {
                Event::Note { kind, text } => {
                    Some((kind, String::from_utf8_lossy(&text).into_owned()))
                }
                _ => None,
            })
            .collect()
    }

    /// Everything the transcript of `session` recorded of the outputs.
    fn output(&self, session: &SessionSummary) -> Vec<u8> {
        self.agent
            .authorizer
            .transcript(&session.session_id)
            .into_iter()
            .filter_map(|f| match f.event {
                Event::Output(d) => Some(d),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// The `function` of each `ssh.request_refused` event, after waiting
    /// for `count` of them.
    fn refused(&self, count: usize, code: &str) -> Vec<String> {
        for _ in 0..200 {
            let events = events_on(self.agent.addr, "ssh.request_refused");
            if events.len() >= count {
                let codes: Vec<_> = events.iter().map(|e| e.code.as_str()).collect();
                assert!(codes.iter().all(|c| *c == code), "{codes:?}");
                return events
                    .iter()
                    .map(|e| format!("{} {}", e.field("function"), e.field("detail")))
                    .collect();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("fewer than {count} requests refused");
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The SHA-256 of `content` in hexadecimal.
fn hex(content: &[u8]) -> String {
    use std::fmt::Write as _;
    ostena_crypto::sha256::digest(content)
        .iter()
        .fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
}

/// Whether `notes` has the digest of `content`, for a path ending with
/// `path`, after `label`.
fn has_digest(notes: &[(NoteKind, String)], label: &str, content: &[u8], path: &str) -> bool {
    let start = format!("{label} bytes={} sha256={}\0", content.len(), hex(content));
    notes
        .iter()
        .any(|(k, t)| *k == NoteKind::Digest && t.starts_with(&start) && t.ends_with(path))
}

/// Bytes that no compression nor repetition hides, `n` of them.
fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[0]
        })
        .collect()
}

/// A content that no note may carry.
const CONTENT: &[u8] = b"contenu-secret-du-fichier\n";

#[test]
fn transfers_without_the_transfer_function_are_refused() {
    let (Some(scp), Some(sftp)) = (tool("scp"), tool("sftp")) else {
        return;
    };
    let Some((_runtime, b)) = bench("transfer-refused", Rights::NONE) else {
        return;
    };
    std::fs::write(b.local.join("a.txt"), CONTENT).unwrap();
    // scp, legacy protocol (exec "scp -t") and SFTP mode (subsystem).
    let out = b.run(&scp, "-P", &["-O", "a.txt", "127.0.0.1:a.txt"]);
    assert!(!out.status.success());
    let out = b.run(&scp, "-P", &["a.txt", "127.0.0.1:b.txt"]);
    assert!(!out.status.success());
    let batch = b.local.join("batch");
    std::fs::write(&batch, "put a.txt c.txt\n").unwrap();
    let out = b.run(&sftp, "-P", &["-b", batch.to_str().unwrap(), "127.0.0.1"]);
    assert!(!out.status.success());
    let mut expected = vec!["transfer scp", "transfer sftp", "transfer sftp"];
    if let Some(rsync) = tool("rsync") {
        let out = Command::new(rsync)
            .args(["-e", &b.rsync_shell(), "a.txt", "127.0.0.1:d.txt"])
            .current_dir(&b.local)
            .output()
            .unwrap();
        assert!(!out.status.success());
        expected.push("transfer rsync");
    }
    let mut refused = b.refused(expected.len(), "SSH-E022");
    refused.sort();
    expected.sort_unstable();
    assert_eq!(refused, expected);
    // Nothing reached the target.
    assert_eq!(std::fs::read_dir(&b.remote).unwrap().count(), 0);
    // An ordinary command naming a transfer tool is refused too: it could
    // be a transfer the agent cannot read.
    let ssh = openssh("ssh").unwrap();
    let out = b.run(&ssh, "-p", &["127.0.0.1", "echo x | rsync --version"]);
    assert!(!out.status.success());
    let out = b.run(&ssh, "-p", &["127.0.0.1", "echo bonjour"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(out.stdout, b"bonjour\n");
}

#[test]
fn scp_both_protocols_and_directions_are_relayed_and_noted() {
    let Some(scp) = tool("scp") else {
        return;
    };
    let Some((_runtime, b)) = bench("transfer-scp", TRANSFER) else {
        return;
    };
    std::fs::write(b.local.join("a.txt"), CONTENT).unwrap();
    std::fs::write(b.remote.join("r.txt"), CONTENT).unwrap();
    // Legacy protocol, both ways.
    let out = b.run(&scp, "-P", &["-O", "a.txt", "127.0.0.1:up-legacy.txt"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = b.run(&scp, "-P", &["-O", "127.0.0.1:r.txt", "down-legacy.txt"]);
    assert!(out.status.success(), "{}", stderr(&out));
    // SFTP mode (the default since OpenSSH 9.0), both ways.
    let out = b.run(&scp, "-P", &["a.txt", "127.0.0.1:up-sftp.txt"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = b.run(&scp, "-P", &["127.0.0.1:r.txt", "down-sftp.txt"]);
    assert!(out.status.success(), "{}", stderr(&out));
    for path in [
        b.remote.join("up-legacy.txt"),
        b.remote.join("up-sftp.txt"),
        b.local.join("down-legacy.txt"),
        b.local.join("down-sftp.txt"),
    ] {
        assert_eq!(std::fs::read(&path).unwrap(), CONTENT, "{}", path.display());
    }
    let closed = b.closed(4);
    let mut all = Vec::new();
    for session in &closed {
        let notes = b.notes(session);
        assert!(
            notes.iter().any(|(k, _)| *k == NoteKind::Transfer),
            "{notes:?}"
        );
        // The contents never reach the transcript.
        let output = b.output(session);
        assert!(!output.windows(CONTENT.len()).any(|w| w == CONTENT));
        all.extend(notes);
    }
    for (label, path) in [
        ("upload complete", "a.txt"),
        ("download complete", "r.txt"),
        ("upload complete", "up-sftp.txt"),
    ] {
        assert!(has_digest(&all, label, CONTENT, path), "{path} in {all:?}");
    }
    assert_eq!(
        all.iter().filter(|(k, _)| *k == NoteKind::Digest).count(),
        4
    );
    for (kind, path) in [
        (NoteKind::Transfer, "scp"),
        (NoteKind::Transfer, "sftp"),
        // The legacy protocol names the local file.
        (NoteKind::Write, "a.txt"),
        (NoteKind::Write, "up-sftp.txt"),
        (NoteKind::Read, "r.txt"),
    ] {
        assert!(
            all.iter().any(|(k, t)| *k == kind && t.ends_with(path)),
            "{kind:?} {path} in {all:?}"
        );
    }
    // The legacy command (with its path) starts the transcript.
    assert!(closed.iter().any(|s| {
        b.agent
            .authorizer
            .transcript(&s.session_id)
            .first()
            .is_some_and(|f| {
                matches!(&f.event, Event::Start { command: Some(c), .. }
                    if String::from_utf8_lossy(c).contains("up-legacy.txt"))
            })
    }));
    assert_eq!(wait_event(b.agent.addr, "ssh.transfer_started").len(), 4);
}

#[test]
fn sftp_operations_are_noted_with_their_file_names() {
    let Some(sftp) = tool("sftp") else {
        return;
    };
    let Some((_runtime, b)) = bench("transfer-sftp", TRANSFER) else {
        return;
    };
    std::fs::write(b.local.join("a.txt"), CONTENT).unwrap();
    std::fs::write(b.remote.join("r.txt"), CONTENT).unwrap();
    let batch = b.local.join("batch");
    std::fs::write(
        &batch,
        "mkdir d\nput a.txt d/a.txt\nrename d/a.txt d/b.txt\nget r.txt r.txt\n\
         rm d/b.txt\nrmdir d\n",
    )
    .unwrap();
    let out = b.run(&sftp, "-P", &["-b", batch.to_str().unwrap(), "127.0.0.1"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(b.local.join("r.txt")).unwrap(), CONTENT);
    assert!(!b.remote.join("d").exists());
    let closed = b.closed(1);
    let notes = b.notes(&closed[0]);
    let at = |kind: NoteKind, path: &str| {
        notes
            .iter()
            .position(|(k, t)| *k == kind && t.ends_with(path))
            .unwrap_or_else(|| panic!("{kind:?} {path} in {notes:?}"))
    };
    // In the order of the operations; the paths as the client sends them
    // (absolute for sftp), a rename with both.
    let order = [
        at(NoteKind::Transfer, "sftp"),
        at(NoteKind::Mkdir, "/d"),
        at(NoteKind::Write, "/d/a.txt"),
        at(NoteKind::Rename, "/d/b.txt"),
        at(NoteKind::Read, "/r.txt"),
        at(NoteKind::Remove, "/d/b.txt"),
        at(NoteKind::Rmdir, "/d"),
    ];
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{notes:?}");
    assert!(
        !b.output(&closed[0])
            .windows(CONTENT.len())
            .any(|w| w == CONTENT)
    );
}

/// Large files and trees, whose requests are in flight together: the
/// digests noted are those of the files on the disk; a transfer taken up
/// again says it is partial.
#[test]
fn digests_are_those_of_the_files_on_both_sides() {
    let (Some(scp), Some(sftp)) = (tool("scp"), tool("sftp")) else {
        return;
    };
    let Some((_runtime, b)) = bench("transfer-digests", TRANSFER) else {
        return;
    };
    let big = noise(5 * 1024 * 1024 + 123);
    let tree = b.local.join("tree").join("sub dir");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("big.bin"), &big).unwrap();
    std::fs::write(b.local.join("tree").join("empty"), b"").unwrap();
    // An existing longer file, as scp finds it: cut to the new size.
    std::fs::write(b.remote.join("big.bin"), noise(6 * 1024 * 1024)).unwrap();
    let up = "tree/sub dir/big.bin";
    for args in [
        &["-r", "tree", "127.0.0.1:tree-sftp"][..],
        &["-O", "-r", "tree", "127.0.0.1:tree-scp"],
        &[up, "127.0.0.1:big.bin"],
        &["-r", "127.0.0.1:tree-sftp", "back-sftp"],
        &["-O", "-r", "127.0.0.1:tree-scp", "back-scp"],
    ] {
        let out = b.run(&scp, "-P", args);
        assert!(out.status.success(), "{args:?} {}", stderr(&out));
    }
    assert_eq!(std::fs::read(b.remote.join("big.bin")).unwrap(), big);
    let back = b.local.join("back-scp").join("sub dir").join("big.bin");
    assert_eq!(std::fs::read(back).unwrap(), big);
    let closed = b.closed(5);
    let notes: Vec<_> = closed.iter().map(|s| b.notes(s)).collect();
    let count = |label, content: &[u8], path| {
        notes
            .iter()
            .filter(|n| has_digest(n, label, content, path))
            .count()
    };
    assert_eq!(count("upload complete", &big, "big.bin"), 3, "{notes:?}");
    assert_eq!(count("download complete", &big, "big.bin"), 2, "{notes:?}");
    assert_eq!(count("upload complete", b"", "/empty"), 2, "{notes:?}");
    assert_eq!(count("download complete", b"", "/empty"), 2, "{notes:?}");
    // In the journal too, as for the redirected drives.
    let journal = common::events_with("ssh.transfer_file", "sha256", &hex(&big));
    assert_eq!(journal.len(), 5);
    assert!(journal.iter().all(|e| {
        e.field("state") == "complete"
            && e.field("bytes") == big.len().to_string()
            && e.field("path").ends_with("big.bin")
    }));

    // Taken up again: only the end passes.
    std::fs::write(b.remote.join("again.bin"), &big[..1_000_000]).unwrap();
    let batch = b.local.join("batch");
    std::fs::write(&batch, format!("reput \"{up}\" again.bin\n")).unwrap();
    let out = b.run(&sftp, "-P", &["-b", batch.to_str().unwrap(), "127.0.0.1"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(b.remote.join("again.bin")).unwrap(), big);
    let last = b.closed(6);
    let new = last
        .iter()
        .find(|s| !closed.iter().any(|c| c.session_id == s.session_id))
        .unwrap();
    let notes = b.notes(new);
    let expected = format!(
        // `sftp` opens it to append.
        "upload partial bytes={} reason=append\0",
        big.len() - 1_000_000
    );
    assert!(
        notes
            .iter()
            .any(|(k, t)| *k == NoteKind::Digest && t.starts_with(&expected)),
        "{notes:?}"
    );
}

/// The throughput of `sftp` through the agent, both ways: a measure, to run
/// in release (`cargo test --release -p ostena-ssh --test transfers --
/// --ignored --nocapture throughput`).
#[test]
#[ignore = "measure"]
fn sftp_throughput() {
    const MIB: usize = 512;
    let Some(sftp) = tool("sftp") else {
        return;
    };
    let Some((_runtime, b)) = bench("transfer-throughput", TRANSFER) else {
        return;
    };
    std::fs::write(b.local.join("a.bin"), noise(MIB * 1024 * 1024)).unwrap();
    let batch = b.local.join("batch");
    for _ in 0..3 {
        for line in ["put a.bin b.bin\n", "get b.bin c.bin\n"] {
            std::fs::write(&batch, line).unwrap();
            let start = std::time::Instant::now();
            let out = b.run(&sftp, "-P", &["-b", batch.to_str().unwrap(), "127.0.0.1"]);
            assert!(out.status.success(), "{}", stderr(&out));
            let rate = f64::from(u32::try_from(MIB).unwrap()) / start.elapsed().as_secs_f64();
            eprintln!("{} {rate:.0} Mio/s", &line[..3]);
        }
    }
}

#[test]
fn rsync_is_relayed_with_its_command_recorded() {
    let Some(rsync) = tool("rsync") else {
        return;
    };
    let Some((_runtime, b)) = bench("transfer-rsync", TRANSFER) else {
        return;
    };
    std::fs::write(b.local.join("a.txt"), CONTENT).unwrap();
    let out = Command::new(&rsync)
        .args(["-e", &b.rsync_shell(), "a.txt", "127.0.0.1:up.txt"])
        .current_dir(&b.local)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let out = Command::new(&rsync)
        .args(["-e", &b.rsync_shell(), "127.0.0.1:up.txt", "down.txt"])
        .current_dir(&b.local)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read(b.remote.join("up.txt")).unwrap(), CONTENT);
    assert_eq!(std::fs::read(b.local.join("down.txt")).unwrap(), CONTENT);
    for session in b.closed(2) {
        let frames = b.agent.authorizer.transcript(&session.session_id);
        assert!(
            matches!(&frames[0].event, Event::Start { command: Some(c), .. }
            if c.starts_with(b"rsync --server"))
        );
        assert_eq!(
            b.notes(&session),
            vec![
                (NoteKind::Transfer, "rsync".to_owned()),
                (
                    NoteKind::Digest,
                    "unavailable reason=protocol-not-read".to_owned()
                ),
            ]
        );
        assert!(
            !b.output(&session)
                .windows(CONTENT.len())
                .any(|w| w == CONTENT)
        );
    }
}

/// A TCP server that answers each connection with what it receives, in
/// upper case, until the end.
async fn upper_server() -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let upper = buf[..n].to_ascii_uppercase();
                    if tcp.write_all(&upper).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// `ssh -W` through the agent, sending `input`.
fn stdio_forward(b: &Bench, port: u16, input: &[u8]) -> Output {
    use std::io::Write;
    let mut child = Command::new(openssh("ssh").unwrap())
        .args(["-F", "none"])
        .args(&b.options)
        .args(["-p", &b.agent.addr.port().to_string()])
        .args(["-W", &format!("127.0.0.1:{port}"), "127.0.0.1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input).unwrap();
    // The answer comes back before the end of the input.
    std::thread::sleep(std::time::Duration::from_millis(500));
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn stdio_forwarding_is_relayed_under_the_port_forwarding_function() {
    let Some((runtime, b)) = bench("forward-allowed", Rights::SSH_PORT_FORWARDING) else {
        return;
    };
    let port = runtime.block_on(upper_server());
    let out = stdio_forward(&b, port, b"bonjour\n");
    assert_eq!(out.stdout, b"BONJOUR\n", "{}", stderr(&out));
    let opened = wait_event(b.agent.addr, "ssh.forward_opened");
    assert_eq!(opened[0].field("destination"), format!("127.0.0.1:{port}"));
    // The transfer function is not implied.
    let ssh = openssh("ssh").unwrap();
    let out = b.run(&ssh, "-p", &["-s", "127.0.0.1", "sftp"]);
    assert!(!out.status.success());
    assert_eq!(b.refused(1, "SSH-E022"), vec!["transfer sftp"]);
}

#[test]
fn stdio_forwarding_without_the_function_is_refused() {
    let Some((runtime, b)) = bench("forward-refused", TRANSFER) else {
        return;
    };
    let port = runtime.block_on(upper_server());
    let out = stdio_forward(&b, port, b"bonjour\n");
    assert_eq!(out.stdout, b"");
    assert_eq!(
        b.refused(1, "SSH-E022"),
        vec![format!("port-forwarding 127.0.0.1:{port}")]
    );
    assert!(events_on(b.agent.addr, "ssh.forward_opened").is_empty());
}

impl Bench {
    /// `ssh` with `extra` options first (the first value of an option
    /// wins), the options and the port of the agent, then `args`, with the
    /// environment `env`.
    fn ssh(&self, env: &[(&str, &str)], extra: &[&str], args: &[&str]) -> Command {
        let mut command = Command::new(openssh("ssh").unwrap());
        command
            .args(["-F", "none"])
            .args(extra)
            .args(&self.options)
            .args(["-p", &self.agent.addr.port().to_string()])
            .args(args)
            .envs(env.iter().copied())
            .current_dir(&self.local)
            .stdin(Stdio::null());
        command
    }

    /// The text of the notes of the forwardings in `session`.
    fn forwards(&self, session: &SessionSummary) -> Vec<String> {
        self.notes(session)
            .into_iter()
            .filter(|(kind, _)| *kind == NoteKind::Forward)
            .map(|(_, text)| text)
            .collect()
    }
}

/// Waits for an `ssh.target_channel_refused` event of `kind`.
fn target_refused(kind: &str) -> bool {
    for _ in 0..200 {
        if !common::events_with("ssh.target_channel_refused", "kind", kind).is_empty() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

#[test]
fn remote_forwarding_is_relayed_under_the_port_forwarding_function() {
    let Some((runtime, b)) = bench("forward-remote", Rights::SSH_PORT_FORWARDING) else {
        return;
    };
    let upper = runtime.block_on(upper_server());
    let child = b
        .ssh(
            &[],
            &["-o", "ExitOnForwardFailure=yes"],
            &[
                "-R",
                &format!("127.0.0.1:0:127.0.0.1:{upper}"),
                "127.0.0.1",
                "sleep 4",
            ],
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The port the target chose, asked as 0.
    let requested = wait_event(b.agent.addr, "ssh.forward_requested");
    assert_eq!(requested[0].field("function"), "port-forwarding");
    let detail = requested[0].field("detail").to_owned();
    let port: u16 = detail
        .strip_prefix("-R 127.0.0.1:")
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(port, 0);
    // A program on the target side reaches the user's side.
    let answer = runtime.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        tcp.write_all(b"bonjour\n").await.unwrap();
        let mut buf = [0u8; 8];
        tcp.read_exact(&mut buf).await.unwrap();
        buf
    });
    assert_eq!(&answer, b"BONJOUR\n");
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let opened = wait_event(b.agent.addr, "ssh.forward_opened");
    assert_eq!(opened[0].field("function"), "port-forwarding");
    let channel = format!("-R 127.0.0.1:{port} <- 127.0.0.1:");
    assert!(opened[0].field("destination").starts_with(&channel));
    let closed = b.closed(1);
    let forwards = b.forwards(&closed[0]);
    assert_eq!(forwards[0], format!("port-forwarding -R 127.0.0.1:{port}"));
    assert!(
        forwards[1].starts_with(&format!("port-forwarding {channel}")),
        "{forwards:?}"
    );
}

#[test]
fn agent_forwarding_is_relayed_under_its_function() {
    let Some((_runtime, b)) = bench("forward-agent", Rights::SSH_AGENT_FORWARDING) else {
        return;
    };
    let Some(ssh_agent) = openssh("ssh-agent") else {
        return;
    };
    // Not asked by the user: the channel the target opens is refused.
    let out = b
        .ssh(&[], &[], &["127.0.0.1", "ostena-agent"])
        .output()
        .unwrap();
    assert_eq!(out.stdout, b"refused\n", "{}", stderr(&out));
    assert!(target_refused("agent"));
    // An agent holding the user's key, forwarded.
    let socket = b.local.join("agent.sock");
    let mut agent = Command::new(ssh_agent)
        .args(["-D", "-a"])
        .arg(&socket)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let added = Command::new(openssh("ssh-add").unwrap())
        .arg(b.local.parent().unwrap().join("user"))
        .env("SSH_AUTH_SOCK", &socket)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(added.success());
    let identity_agent = format!("IdentityAgent={}", socket.display());
    let out = b
        .ssh(
            &[],
            &["-o", &identity_agent, "-o", "ForwardAgent=yes"],
            &["127.0.0.1", "ostena-agent"],
        )
        .output()
        .unwrap();
    let _ = agent.kill();
    let _ = agent.wait();
    // SSH_AGENT_IDENTITIES_ANSWER, with the key (and its certificate).
    let answer = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        answer.starts_with("agent 12 ") && answer != "agent 12 0\n",
        "{answer} {}",
        stderr(&out)
    );
    let opened = wait_event(b.agent.addr, "ssh.forward_opened");
    assert_eq!(opened[0].field("function"), "agent-forwarding");
    let closed = b.closed(2);
    let forwards: Vec<Vec<String>> = closed.iter().map(|s| b.forwards(s)).collect();
    assert!(
        forwards.contains(&vec![
            "agent-forwarding agent".to_owned(),
            "agent-forwarding agent channel".to_owned()
        ]),
        "{forwards:?}"
    );
}

/// A display on the loopback that answers `X11OK` to its first connection,
/// and the first byte that connection sent.
fn fake_display() -> (u16, std::thread::JoinHandle<u8>) {
    use std::io::{Read, Write};
    let (display, listener) = (10..100)
        .find_map(|n| {
            std::net::TcpListener::bind(("127.0.0.1", 6000 + n))
                .ok()
                .map(|l| (n, l))
        })
        .unwrap();
    let served = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let mut setup = [0u8; 12];
        tcp.read_exact(&mut setup).unwrap();
        tcp.write_all(b"X11OK").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        setup[0]
    });
    (display, served)
}

#[test]
fn x11_forwarding_is_relayed_under_its_function() {
    let Some((_runtime, b)) = bench("forward-x11", Rights::SSH_X11_FORWARDING) else {
        return;
    };
    // Not asked by the user: refused.
    let out = b
        .ssh(&[], &[], &["127.0.0.1", "ostena-x11"])
        .output()
        .unwrap();
    assert_eq!(out.stdout, b"refused\n", "{}", stderr(&out));
    assert!(target_refused("x11"));
    // Trusted forwarding without xauth: the client makes up the cookie,
    // checks it on the X11 channel and replaces it.
    let (display, served) = fake_display();
    let display = format!("127.0.0.1:{display}");
    let out = b
        .ssh(
            &[("DISPLAY", &display)],
            &[
                "-o",
                "ForwardX11=yes",
                "-o",
                "ForwardX11Trusted=yes",
                "-o",
                "XAuthLocation=/nonexistent",
            ],
            &["127.0.0.1", "ostena-x11"],
        )
        .output()
        .unwrap();
    assert_eq!(out.stdout, b"x11 X11OK\n", "{}", stderr(&out));
    assert_eq!(served.join().unwrap(), b'l');
    let opened = wait_event(b.agent.addr, "ssh.forward_opened");
    assert_eq!(opened[0].field("function"), "x11-forwarding");
    let closed = b.closed(2);
    let forwards: Vec<Vec<String>> = closed.iter().map(|s| b.forwards(s)).collect();
    assert!(
        forwards.contains(&vec![
            "x11-forwarding screen 0".to_owned(),
            "x11-forwarding x11 <- 127.0.0.1:50000".to_owned()
        ]),
        "{forwards:?}"
    );
}

/// The largest file of the tests below: over several SFTP messages.
const LIMIT: usize = 300_000;

fn limited(name: &str) -> Option<(tokio::runtime::Runtime, Bench)> {
    let (runtime, b) = bench(name, TRANSFER)?;
    *b.agent.authorizer.max_file_bytes.lock().unwrap() = Some(LIMIT as u64);
    std::fs::write(b.local.join("fits"), noise(LIMIT)).unwrap();
    std::fs::write(b.local.join("big"), noise(LIMIT * 4)).unwrap();
    std::fs::write(b.remote.join("fits"), noise(LIMIT)).unwrap();
    std::fs::write(b.remote.join("big"), noise(LIMIT * 4)).unwrap();
    Some((runtime, b))
}

/// The start of the big file, and no more than the limit of it.
fn is_cut(path: &Path) -> bool {
    std::fs::read(path).is_ok_and(|c| c.len() <= LIMIT && noise(LIMIT * 4).starts_with(&c))
}

#[test]
fn sftp_stops_each_file_at_the_limit_and_goes_on() {
    let Some(sftp) = tool("sftp") else { return };
    let Some((_runtime, b)) = limited("limit-sftp") else {
        return;
    };
    let run = |lines: &str| {
        let batch = b.local.join("batch");
        std::fs::write(&batch, lines).unwrap();
        b.run(&sftp, "-P", &["-b", batch.to_str().unwrap(), "127.0.0.1"])
    };
    // `-` : the batch goes on after an error.
    let out = run("-put big up-big\nput fits up-fits\n-get big down-big\nget fits down-fits\n");
    let said = stderr(&out);
    assert!(out.status.success(), "{said}");
    assert_eq!(
        std::fs::read(b.remote.join("up-fits")).unwrap(),
        noise(LIMIT)
    );
    assert_eq!(
        std::fs::read(b.local.join("down-fits")).unwrap(),
        noise(LIMIT)
    );
    assert!(is_cut(&b.remote.join("up-big")));
    assert!(is_cut(&b.local.join("down-big")));
    // The client says it failed, and the agent why.
    assert!(
        said.contains("up-big") && said.contains("taille maximale"),
        "{said}"
    );

    let session = &b.closed(1)[0];
    let notes = b.notes(session);
    let refused: Vec<&str> = notes
        .iter()
        .filter(|(k, _)| *k == NoteKind::Refused)
        .map(|(_, t)| t.as_str())
        .collect();
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert!(refused[0].starts_with("max-file-size upload ") && refused[0].ends_with("up-big"));
    assert!(refused[1].starts_with("max-file-size download ") && refused[1].ends_with("/big"));
    assert!(has_digest(
        &notes,
        "upload complete",
        &noise(LIMIT),
        "up-fits"
    ));
    assert!(notes.iter().any(|(k, t)| *k == NoteKind::Digest
        && t.starts_with("upload partial")
        && t.contains("reason=size-limit")));
    let events = common::events_with("ssh.transfer_refused", "code", "SSH-E024");
    let here = |e: &&common::Event| e.field("path").contains("limit-sftp");
    assert_eq!(events.iter().filter(here).count(), 2);

    // Resuming the cut file, adding to it: nothing more reaches it.
    let before = std::fs::read(b.remote.join("up-big")).unwrap();
    for line in ["reput big up-big\n", "put -a big up-big\n"] {
        assert!(!run(line).status.success(), "{line}");
        assert_eq!(std::fs::read(b.remote.join("up-big")).unwrap(), before);
    }
    // Nor to the local copy.
    assert!(!run("reget big down-big\n").status.success());
    assert!(is_cut(&b.local.join("down-big")));
    // Through a link and after a rename.
    let out = run("symlink up-fits link\nrename up-fits moved\n-put big link\n-get big again\n");
    assert!(out.status.success(), "{}", stderr(&out));
    for file in std::fs::read_dir(&b.remote).unwrap() {
        let file = file.unwrap();
        let name = file.file_name();
        let size = std::fs::metadata(file.path()).map_or(0, |m| m.len());
        assert!(name == "big" || size <= LIMIT as u64, "{name:?} : {size}");
    }
}

#[test]
fn scp_stops_each_file_at_the_limit_and_goes_on() {
    let Some(scp) = tool("scp") else { return };
    let Some((_runtime, b)) = limited("limit-scp") else {
        return;
    };
    // Legacy protocol: a large file is not even announced, the next goes on.
    std::fs::create_dir(b.remote.join("d")).unwrap();
    std::fs::create_dir(b.local.join("d")).unwrap();
    for options in [&["-O"][..], &["-O", "-p"], &[]] {
        let up = [options, &["big", "fits", "127.0.0.1:d"]].concat();
        let out = b.run(&scp, "-P", &up);
        assert!(!out.status.success());
        let said = stderr(&out);
        assert!(
            said.contains("big") && said.contains("taille maximale"),
            "{said}"
        );
        let down = [options, &["127.0.0.1:big", "127.0.0.1:fits", "d"]].concat();
        let out = b.run(&scp, "-P", &down);
        assert!(!out.status.success());
        let said = stderr(&out);
        assert!(
            said.contains("big") && said.contains("taille maximale"),
            "{said}"
        );
        for side in [&b.remote, &b.local] {
            let big = side.join("d/big");
            if options.is_empty() {
                assert!(is_cut(&big));
            } else {
                assert!(!big.exists(), "{options:?}");
            }
            let _ = std::fs::remove_file(big);
            // The SFTP mode of scp stops at its first error when it uploads.
            if !options.is_empty() {
                assert_eq!(std::fs::read(side.join("d/fits")).unwrap(), noise(LIMIT));
            }
            let _ = std::fs::remove_file(side.join("d/fits"));
        }
    }
}

#[test]
fn what_cannot_be_measured_is_refused_under_a_limit() {
    let (Some(rsync), Some(ssh)) = (tool("rsync"), openssh("ssh")) else {
        return;
    };
    let Some((_runtime, b)) = limited("limit-rsync") else {
        return;
    };
    let out = Command::new(rsync)
        .args(["-e", &b.rsync_shell(), "fits", "127.0.0.1:r"])
        .current_dir(&b.local)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let said = stderr(&out);
    assert!(
        said.contains("rsync refusé : le droit limite la taille"),
        "{said}"
    );
    // A transfer tool the agent cannot follow, inside a shell.
    let out = b.run(&ssh, "-p", &["127.0.0.1", "sh -c 'scp -f big'"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(out.stdout, b"");
    assert_eq!(b.refused(2, "SSH-E024"), ["transfer rsync", "transfer scp"]);
    assert!(!b.remote.join("r").exists());
    // Ordinary commands stay.
    let out = b.run(&ssh, "-p", &["127.0.0.1", "echo bonjour"]);
    assert_eq!(out.stdout, b"bonjour\n");
}
