//! Repository automation, invoked with `cargo xtask <task>`.
//!
//! Standard library only, so that it builds offline before any vendoring.

#![forbid(unsafe_code)]
// A developer tool: reporting progress on the console is its job.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod bench;
mod bundle;
mod json;
mod pe;
mod portal;
mod secrets;

use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const USAGE: &str = "\
Usage: cargo xtask <TASK>

Tasks:
  ci             Run fmt, clippy, tests, cargo-deny and check-secrets like the CI
  check-secrets  Check that every secret exposure is justified
  vendor [cargo|npm]
                 Vendor the dependencies for offline builds: crates into vendor/,
                 npm packages of the portal into vendor/npm/ (needs Node); both
                 unless one is named
  portal [--offline]
                 Check the pinned Node and the npm lockfile, install (offline from
                 vendor/npm/ when present; --offline requires it), type-check, build
                 and pack the portal into portal/dist/, and enforce its budget
  sbom           Generate CycloneDX SBOMs into target/sbom/ (needs cargo-cyclonedx)
  footprint [--target TRIPLE] [--build-references DIR | --binaries DIR]
                 Measure the idle memory of the agent, with and without SSH (release
                 build, for TRIPLE if given, such as x86_64-unknown-linux-musl); fail
                 on a blocking regression (ADR-0009). The CI does it in two steps:
                 --build-references only builds the reference agents and the test
                 core into DIR; --binaries measures those of DIR, with the release
                 agent copied next to them, and builds nothing
  bench [native|portal|load|rdp|endurance [SECS]]
                 Run the access benches and fail if an objective of latency or of
                 session setup is missed or not measured (docs/bancs.md): native
                 (default), the SSH, RDP, VNC and tunnel benches of the crates;
                 portal, the SSH terminal and the VNC desktop of the portal in
                 Chromium, end to end (tests/portal/e2e.sh and its environment);
                 load, the same and the native SSH client while up to 64 sessions
                 are open; rdp, the RDP desktop through the Windows agent, on the
                 host of the laboratory (lab/bench-rdp.sh); endurance, 50 mixed
                 sessions for SECS (default 28800, 8 hours) on the core, the agent
                 and PostgreSQL held to 2 processors and 3 GiB. Raw samples and
                 summary in target/bench/, summary appended to
                 $GITHUB_STEP_SUMMARY if set
  fuzz [SECS] [--shard I/N | TARGET...]
                 Run fuzz targets, each for SECS (default 60, all targets);
                 --shard runs the part I of N of the whole list
  check-release [BINARY]
                 Fail if a test-only feature is in the release build of ostena-cli,
                 if the SSH server is not linked, or if BINARY contains the test
                 core, lacks the SSH server or imports a GUI or COM DLL statically
  offline-bundle --debs DIR [--lock FILE] [--cache DIR] [--out DIR]
                 [--mirror ORIGIN=URL]... [--offline]
                 Build the offline installation bundle of an all-in-one node
                 (ADR-0032): the ostena, ostena-core and ostena-agent .deb of DIR
                 and the Debian and PostgreSQL packages pinned by the lock
                 (default packaging/bundle/debian12-amd64.lock), checked against
                 their size and SHA-256, in a flat APT repository archived as
                 target/bundle/ostena-bundle-<version>-debian12-amd64.tar
                 (reproducible), with its description (.update), both to be
                 signed by `ostena release sign`. Packages missing from the
                 cache (target/bundle-cache) are fetched with curl unless
                 --offline
  help           Print this message
";

/// Directory receiving vendored crates.
pub(crate) const VENDOR_DIR: &str = "vendor";
/// Cargo configuration snippet that redirects crates.io to `VENDOR_DIR`.
pub(crate) const VENDOR_CONFIG: &str = ".cargo/vendor.toml";

fn main() -> ExitCode {
    let task = std::env::args().nth(1);
    let result = match task.as_deref() {
        Some("ci") => ci(),
        Some("check-secrets") => check_secrets(),
        Some("vendor") => vendor(std::env::args().nth(2).as_deref()),
        Some("portal") => portal::portal(&std::env::args().skip(2).collect::<Vec<_>>()),
        Some("sbom") => sbom(),
        Some("footprint") => footprint(&std::env::args().skip(2).collect::<Vec<_>>()),
        Some("bench") => access_bench(
            std::env::args().nth(2).as_deref(),
            std::env::args().nth(3).as_deref(),
        ),
        Some("fuzz") => fuzz(&std::env::args().skip(2).collect::<Vec<_>>()),
        Some("offline-bundle") => {
            bundle::offline_bundle(&std::env::args().skip(2).collect::<Vec<_>>())
        }
        Some("check-release") => check_release(std::env::args().nth(2).as_deref()),
        None | Some("help" | "-h" | "--help") => {
            print!("{USAGE}");
            Ok(())
        }
        Some(other) => Err(format!("unknown task '{other}'\n\n{USAGE}").into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Root of the workspace (parent of the `xtask` directory).
fn workspace_root() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "xtask must live inside the workspace".into())
}

fn cargo() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

/// Runs a command in the workspace root and fails if it does not succeed.
fn run(cmd: Command) -> Result<()> {
    run_in(cmd, &workspace_root()?)
}

/// Runs a command in `dir` and fails if it does not succeed.
fn run_in(mut cmd: Command, dir: &Path) -> Result<()> {
    cmd.current_dir(dir);
    let shown = format!(
        "{} {}",
        cmd.get_program().to_string_lossy(),
        cmd.get_args()
            .map(OsStr::to_string_lossy)
            .collect::<Vec<_>>()
            .join(" ")
    );
    eprintln!("$ {shown}");
    let status = cmd
        .status()
        .map_err(|e| format!("cannot run `{shown}`: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("`{shown}` failed with {status}").into())
    }
}

fn ci() -> Result<()> {
    let steps: [&[&str]; 4] = [
        &["fmt", "--all", "--check"],
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
        &["test", "--workspace", "--locked"],
        &["deny", "--locked", "check"],
    ];
    for args in steps {
        let mut cmd = cargo();
        cmd.args(args);
        run(cmd)?;
    }
    check_secrets()?;
    check_release(None)
}

fn check_secrets() -> Result<()> {
    let crates = workspace_root()?.join("crates");
    eprintln!("$ check-secrets {}", crates.display());
    let report = secrets::check_tree(&crates)?;
    if report.is_empty() {
        eprintln!("every secret exposure is justified");
        Ok(())
    } else {
        for line in &report {
            eprintln!("{line}");
        }
        Err(format!("{} unjustified secret exposure(s)", report.len()).into())
    }
}

fn vendor(only: Option<&str>) -> Result<()> {
    let root = workspace_root()?;
    match only {
        None | Some("cargo") => vendor_cargo(&root)?,
        Some("npm") => {}
        Some(other) => return Err(format!("vendor takes [cargo|npm], not {other}").into()),
    }
    if only == Some("cargo") {
        return Ok(());
    }
    portal::vendor_npm(&root)
}

fn vendor_cargo(root: &Path) -> Result<()> {
    let mut cmd = cargo();
    // The glue tool of the portal has its own lockfile: vendored with the
    // workspace, so that `cargo xtask portal --offline` builds it too.
    cmd.args([
        "vendor",
        "--locked",
        "--versioned-dirs",
        "--sync",
        portal::BINDGEN_MANIFEST,
        VENDOR_DIR,
    ])
    .current_dir(root);
    eprintln!(
        "$ cargo vendor --locked --versioned-dirs --sync {} {VENDOR_DIR}",
        portal::BINDGEN_MANIFEST
    );
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(format!(
            "cargo vendor failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    // `cargo vendor` prints the source replacement to stdout.
    fs::write(root.join(VENDOR_CONFIG), &output.stdout)?;
    eprintln!(
        "Vendored into {VENDOR_DIR}/. Offline build:\n  \
         cargo build --offline --locked --config {VENDOR_CONFIG}"
    );
    Ok(())
}

fn sbom() -> Result<()> {
    let root = workspace_root()?;
    let mut cmd = cargo();
    cmd.args([
        "cyclonedx",
        "--format",
        "json",
        "--spec-version",
        "1.5",
        "--all-features",
    ]);
    run(cmd)?;

    // cargo-cyclonedx writes one `<crate>.cdx.json` next to each manifest:
    // gather them in one place so they are not left in the source tree.
    let out_dir = root.join("target").join("sbom");
    fs::create_dir_all(&out_dir)?;
    let mut count = 0usize;
    for dir in ["crates", "xtask"] {
        count += collect_sboms(&root.join(dir), &out_dir)?;
    }
    if count == 0 {
        return Err("cargo cyclonedx produced no SBOM".into());
    }
    count += portal::sbom(&root, &out_dir)?;
    eprintln!("{count} SBOM(s) written to {}", out_dir.display());
    Ok(())
}

/// The benches of the native suite: package, bench.
const NATIVE_BENCHES: [(&str, &str); 4] = [
    ("ostena-ssh", "relay"),
    ("ostena-rdp", "native"),
    ("ostena-rfb", "relay"),
    ("ostena-tunnel", "latency"),
];

/// Runs a suite of access benches and holds it to its objectives.
fn access_bench(suite: Option<&str>, seconds: Option<&str>) -> Result<()> {
    let (suite, name) = match suite {
        None | Some("native") => (bench::Suite::Native, "native"),
        Some("portal") => (bench::Suite::Portal, "portal"),
        Some("load") => (bench::Suite::Load, "load"),
        Some("rdp") => (bench::Suite::Rdp, "rdp"),
        Some("endurance") => (bench::Suite::Endurance, "endurance-run"),
        Some(other) => return Err(format!("unknown bench suite: {other}").into()),
    };
    let root = workspace_root()?;
    let out_dir = root.join("target").join("bench");
    fs::create_dir_all(&out_dir)?;
    let lines = out_dir.join(format!("{name}.jsonl"));
    if lines.exists() {
        fs::remove_file(&lines)?;
    }
    match suite {
        bench::Suite::Native => {
            // Built first: nothing compiles while a bench runs.
            for only_build in [true, false] {
                for (package, bench) in NATIVE_BENCHES {
                    let mut cmd = cargo();
                    cmd.args(["bench", "--locked", "-p", package, "--bench", bench]);
                    if only_build {
                        cmd.arg("--no-run");
                    }
                    cmd.env("OSTENA_BENCH_OUT", &lines);
                    run(cmd)?;
                }
            }
        }
        bench::Suite::Portal | bench::Suite::Load | bench::Suite::Endurance => {
            let target = bench_target(&root, "ostena-rfb")?;
            let mut cmd = Command::new("bash");
            cmd.arg(root.join("tests/portal/e2e.sh"))
                .args(["--config", "bench.config.ts"])
                .env("OSTENA_E2E_BENCH", &lines)
                .env("OSTENA_BENCH_VNC_TARGET", target);
            match suite {
                bench::Suite::Load => {
                    cmd.arg("load.spec.ts").env("OSTENA_E2E_BENCH_LOAD", "1");
                }
                bench::Suite::Endurance => {
                    let seconds: u32 = seconds.unwrap_or("28800").parse()?;
                    cmd.arg("endurance.spec.ts")
                        .env("OSTENA_E2E_BENCH_LOAD", "1")
                        .env("OSTENA_E2E_BENCH_ENDURANCE", seconds.to_string());
                }
                _ => {
                    cmd.arg("latency.spec.ts");
                }
            }
            run(cmd)?;
        }
        bench::Suite::Rdp => {
            let target = bench_target(&root, "ostena-rdp")?;
            let mut cmd = Command::new("bash");
            cmd.arg(root.join("lab/bench-rdp.sh"))
                .env("OSTENA_E2E_BENCH", &lines)
                .env("OSTENA_E2E_BENCH_LOAD", "1")
                .env("OSTENA_BENCH_RDP_TARGET", target);
            run(cmd)?;
        }
    }
    let results = bench::read(&fs::read_to_string(&lines)?)?;
    let outcomes = bench::outcomes(suite, &results);
    let mut summary = bench::markdown(&outcomes, &machine());
    summary.push_str(&bench::resources(&results));
    fs::write(out_dir.join(format!("{name}.md")), &summary)?;
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY") {
        use std::io::Write as _;
        fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)?
            .write_all(summary.as_bytes())?;
        println!("{}", bench::annotation(&outcomes, &results, &machine()));
    }
    print!("{summary}");
    let failures = bench::failures(&outcomes);
    if failures.is_empty() {
        return Ok(());
    }
    Err(format!("objectives missed:\n  {}", failures.join("\n  ")).into())
}

/// Builds the scripted target of the benches of a crate, its example
/// `bench_target`, and gives its path.
fn bench_target(root: &Path, package: &str) -> Result<PathBuf> {
    let dir = root.join("target").join("bench").join(package);
    let mut cmd = cargo();
    cmd.args(["build", "--locked", "--release", "-p", package])
        .args(["--example", "bench_target", "--target-dir"])
        .arg(root.join("target"));
    run(cmd)?;
    // Both crates name their example the same: each keeps its own copy.
    fs::create_dir_all(&dir)?;
    let copy = dir.join("bench_target");
    fs::copy(root.join("target/release/examples/bench_target"), &copy)?;
    Ok(copy)
}

/// The machine of a measure, for its table.
fn machine() -> String {
    let processor = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|l| l.strip_prefix("model name")?.split_once(": "))
                .map(|(_, name)| name.to_owned())
        })
        .or_else(|| std::env::var("PROCESSOR_IDENTIFIER").ok())
        .unwrap_or_else(|| "processeur inconnu".to_owned());
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let mut text = format!("{processor}, {cores} cœurs, {}", std::env::consts::OS);
    if let Ok(run) = std::env::var("GITHUB_RUN_ID") {
        let commit = std::env::var("GITHUB_SHA").unwrap_or_default();
        text = format!("{text} ; exécution {run}, commit `{commit}`");
    }
    text
}

/// Moves every `*.cdx.json` found under `dir` into `out_dir`.
fn collect_sboms(dir: &Path, out_dir: &Path) -> Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            count += collect_sboms(&path, out_dir)?;
        } else if path
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|n| n.ends_with(".cdx.json"))
        {
            let name = path.file_name().ok_or("SBOM path without file name")?;
            let dest = out_dir.join(name);
            // `rename` fails across filesystems; copy then remove instead.
            fs::copy(&path, &dest)?;
            fs::remove_file(&path)?;
            count += 1;
        }
    }
    Ok(count)
}

/// Indicative idle footprint target (ADR-0007): displayed, not enforced.
const FOOTPRINT_TARGET_MIB: f64 = 20.0;

/// The gateway group of the measured agent.
const FOOTPRINT_GROUP: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";

/// Accepted cost of the native SSH server in the idle agent: in any state,
/// the agent with SSH may take at most this much more than the agent built
/// without it; over it, the footprint fails. A ceiling accepted by the
/// project lead on 2026-11-25 (ADR-0009, "Décision du 2026-11-25") in
/// place of the general rule (+10 % and +1 MiB, CLAUDE.md), which the SSH
/// cost exceeds; that rule stays for every other regression. Linux: the
/// highest measure, +2.31 MiB (static musl binary, after the core grew in
/// the same binary), plus about 0.4 MiB of noise; raised from 2.25 MiB by
/// the project lead on 2026-11-25; raised to 3 MiB on 2026-12-08 (highest
/// measure +2.84 MiB, file-backed pages only, after the core grew again in
/// the same binary; rule of the project lead of 2026-11-30, ADR-0009);
/// raised to 3.5 MiB on 2026-12-23 (highest measure +3.12 MiB, moving by
/// ±0.4 MiB with the layout of the code) together with a ceiling on the
/// anonymous memory alone, which does not depend on that layout; raised to
/// 4 MiB on 2026-12-27 (highest measure +3.60 MiB, same anonymous memory).
#[cfg(not(windows))]
const SSH_ACCEPTED_BYTES: u64 = 4096 * 1024;
/// Linux: accepted cost of the SSH server in anonymous memory (heap,
/// stacks), what the agent allocates itself. Highest measure +256 KiB,
/// stable to a few KiB from one binary to the next (ADR-0009, revision of
/// 2026-12-23).
const SSH_ACCEPTED_ANONYMOUS_BYTES: u64 = 512 * 1024;
/// Windows: the highest CI measure, 1 404 928 bytes without link (agent with
/// SSH only, Windows Server 2025, with the RDP wiring), plus 10 %: accepted
/// by the project lead on 2026-11-30 (ADR-0009, revision of 2026-11-30),
/// raised from 1 280 KiB. Why the agent with SSH loads `mswsock.dll` without
/// link is an open point.
#[cfg(windows)]
const SSH_ACCEPTED_BYTES: u64 = 1509 * 1024;

/// Accepted cost of the RDP driver in the idle Windows agent, over the agent
/// with SSH only. The project lead accepted about +5 MiB on 2026-11-30
/// (ADR-0019, section 12), the RDP driver being linked into the Windows
/// agent only. The measure moves by more than 0.3 MiB from one run to the
/// next (512 000 then 602 112 bytes without link, Windows Server 2025): the
/// ceiling is 1 MiB, the absolute threshold of the footprint rule of the
/// project, still far under the accepted cost.
const RDP_ACCEPTED_BYTES: u64 = 1024 * 1024;

/// A component whose resident cost at rest is bounded.
struct Cost {
    /// As in "the agent with …".
    name: &'static str,
    /// The accepted ceiling, in bytes.
    accepted: u64,
    /// The accepted ceiling of the anonymous memory alone (Linux), in bytes.
    accepted_anonymous: Option<u64>,
    /// Where it was decided.
    adr: &'static str,
}

/// The native SSH server, over the agent without SSH nor RDP.
const SSH_COST: Cost = Cost {
    name: "SSH",
    accepted: SSH_ACCEPTED_BYTES,
    accepted_anonymous: Some(SSH_ACCEPTED_ANONYMOUS_BYTES),
    adr: "ADR-0009",
};

/// The RDP driver (Windows), over the agent with SSH only.
const RDP_COST: Cost = Cost {
    name: "RDP",
    accepted: RDP_ACCEPTED_BYTES,
    accepted_anonymous: None,
    adr: "ADR-0019",
};

/// One idle measure of an agent.
struct Measure {
    /// Resident memory (`agent.idle_footprint`).
    bytes: u64,
    /// Anonymous part of it (Linux), `None` elsewhere.
    anonymous: Option<u64>,
    /// Linux breakdown, empty elsewhere.
    detail: String,
    /// Shared libraries (Linux) or DLLs (Windows) loaded, lower case.
    modules: Vec<String>,
}

/// The binaries of a footprint measure.
struct Binaries {
    /// The release agent.
    exe: PathBuf,
    /// The reference, without SSH nor RDP (`ostena-without-ssh`).
    reference: PathBuf,
    /// Windows: the agent with SSH only (`ostena-without-rdp`), to isolate
    /// the cost of RDP; elsewhere the release agent has no RDP.
    ssh_only: Option<PathBuf>,
    /// The test core.
    test_core: PathBuf,
}

/// The paths of the binaries of `footprint` in one directory.
fn footprint_paths(dir: &Path, windows: bool) -> Binaries {
    let named = |n: &str| dir.join(format!("{n}{}", std::env::consts::EXE_SUFFIX));
    Binaries {
        exe: named("ostena"),
        reference: named("ostena-without-ssh"),
        // RDP is linked into the Windows agent only (ADR-0019).
        ssh_only: windows.then(|| named("ostena-without-rdp")),
        test_core: named("test_core"),
    }
}

/// Whether the agent measured for `target` (the host if `None`) runs on
/// Windows.
fn is_windows(target: Option<&str>) -> bool {
    target.map_or(cfg!(windows), |t| t.contains("windows"))
}

/// Builds `ostena-cli` in release with `features`, for `target` or the host.
fn build_agent(target: Option<&str>, features: &[&str]) -> Result<()> {
    let mut build = cargo();
    build.args(["build", "--release", "--locked", "--package", "ostena-cli"]);
    build.args(features);
    if let Some(target) = target {
        build.args(["--target", target]);
    }
    run(build)
}

/// The release directory of cargo for `target`, or for the host.
fn release_dir(target: Option<&str>) -> Result<PathBuf> {
    let dir = workspace_root()?.join("target");
    Ok(target
        .map_or_else(|| dir.clone(), |t| dir.join(t))
        .join("release"))
}

/// Builds the reference agents and the test core, and copies them to `dir`.
/// `target`: a target triple, such as `x86_64-unknown-linux-musl` for the
/// static Linux release; the host if `None`. The test core is built for the
/// host.
fn build_references(target: Option<&str>, dir: &Path) -> Result<Binaries> {
    let binaries = footprint_paths(dir, is_windows(target));
    let exe = footprint_paths(&release_dir(target)?, false).exe;
    fs::create_dir_all(dir)?;
    build_agent(target, &["--no-default-features"])?;
    fs::copy(&exe, &binaries.reference)?;
    if let Some(ssh_only) = &binaries.ssh_only {
        build_agent(target, &["--no-default-features", "--features", "ssh"])?;
        fs::copy(&exe, ssh_only)?;
    }
    let mut build = cargo();
    build.args([
        "build",
        "--release",
        "--locked",
        "--package",
        "ostena-tunnel",
        "--features",
        "testing",
        "--example",
        "test_core",
    ]);
    run(build)?;
    let example = footprint_paths(&release_dir(None)?.join("examples"), false).test_core;
    fs::copy(example, &binaries.test_core)?;
    Ok(binaries)
}

/// The options of `footprint`.
#[derive(Debug, Default, PartialEq, Eq)]
struct FootprintArgs<'a> {
    target: Option<&'a str>,
    /// Build the references into this directory, and measure nothing.
    build_references: Option<&'a str>,
    /// Measure the binaries of this directory, and build nothing.
    binaries: Option<&'a str>,
}

fn footprint_args(args: &[String]) -> Result<FootprintArgs<'_>> {
    let mut parsed = FootprintArgs::default();
    let (pairs, rest) = args.as_chunks::<2>();
    let mut valid = rest.is_empty();
    for [flag, value] in pairs {
        let slot = match flag.as_str() {
            "--target" => &mut parsed.target,
            "--build-references" => &mut parsed.build_references,
            "--binaries" => &mut parsed.binaries,
            _ => {
                valid = false;
                break;
            }
        };
        valid &= slot.replace(value).is_none();
    }
    if !valid || (parsed.build_references.is_some() && parsed.binaries.is_some()) {
        return Err(format!(
            "footprint takes [--target TRIPLE] [--build-references DIR | --binaries DIR]\n\n{USAGE}"
        )
        .into());
    }
    Ok(parsed)
}

/// The measures of one state: the reference, the agent with SSH, and on
/// Windows the agent with SSH and RDP.
struct StateMeasures {
    state: &'static str,
    reference: Measure,
    ssh: Measure,
    rdp: Option<Measure>,
}

/// Measures the idle footprint of a release agent in three states: without
/// a link to the core, with a link that cannot connect, and connected to a
/// test core (the `test_core` example, in its own process). In each state:
/// an agent built without SSH nor RDP (features `ssh` and `rdp` off: the
/// reference), the agent with `[agent.ssh]` listening, and on Windows the
/// agent with SSH and `[agent.rdp]` (the RDP driver is linked into the
/// Windows agent only, ADR-0019; it is idle until a session). Each agent
/// runs in the foreground with a development configuration; its
/// `agent.idle_footprint` event (5 s after start) gives the resident
/// memory.
///
/// Fails when, in any state:
/// - the agent with SSH takes more than the accepted SSH cost over the
///   reference ([`SSH_ACCEPTED_BYTES`], ADR-0009), or the agent with RDP
///   more than the accepted RDP cost over the agent with SSH only
///   ([`RDP_ACCEPTED_BYTES`], ADR-0019);
/// - one of them loads a library or DLL the references load in no state;
/// - one of them loads a GUI or COM DLL (`user32`, `gdi32`, `win32u`,
///   `combase`, `ole32`, `oleaut32`).
fn footprint(args: &[String]) -> Result<()> {
    use std::io::BufRead;
    use std::process::Stdio;

    let args = footprint_args(args)?;
    if let Some(dir) = args.build_references {
        build_references(args.target, Path::new(dir))?;
        return Ok(());
    }
    let binaries = if let Some(dir) = args.binaries {
        footprint_paths(Path::new(dir), is_windows(args.target))
    } else {
        let release = release_dir(args.target)?;
        // The references first: the release binary stays in target/release.
        let binaries = build_references(args.target, &release)?;
        build_agent(args.target, &[])?;
        binaries
    };
    print_sizes(&binaries)?;
    let (ssh_exe, rdp_exe) = match &binaries.ssh_only {
        Some(ssh_only) => (ssh_only.clone(), Some(binaries.exe.clone())),
        None => (binaries.exe.clone(), None),
    };

    let dir = std::env::temp_dir().join(format!("ostena-footprint-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("state"))?;
    fs::create_dir_all(dir.join("rdp-accounts"))?;
    // Every agent once before the measures: see [`warm_up`].
    warm_up(&binaries.reference)?;
    warm_up(&ssh_exe)?;
    if let Some(exe) = &rdp_exe {
        warm_up(exe)?;
    }

    // The test core writes the agent identity and the root, then serves.
    let mut core = Command::new(&binaries.test_core)
        .arg(&dir)
        .arg(FOOTPRINT_GROUP)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let core_line = std::io::BufReader::new(core.stdout.take().ok_or("no test core output")?)
        .lines()
        .map_while(std::result::Result::ok)
        .find(|l| l.starts_with("core "));
    let measures = core_line
        .and_then(|l| l.strip_prefix("core ").map(str::to_owned))
        .ok_or_else(|| "the test core did not start".into())
        .and_then(|address| {
            [
                ("without link", None),
                ("not connected", Some("127.0.0.1:9")),
                ("connected", Some(address.as_str())),
            ]
            .into_iter()
            .map(|(state, core)| {
                let reference = measure(&binaries.reference, &dir, core, None, false)?;
                let ssh = measure(&ssh_exe, &dir, core, Some(free_port()?), false)?;
                let rdp = rdp_exe
                    .as_ref()
                    .map(|exe| measure(exe, &dir, core, Some(free_port()?), true))
                    .transpose()?;
                Ok(StateMeasures {
                    state,
                    reference,
                    ssh,
                    rdp,
                })
            })
            .collect::<Result<Vec<_>>>()
        });
    drop(core.stdin.take());
    let _ = core.wait();
    let _ = fs::remove_dir_all(&dir);
    if args.binaries.is_none() {
        let _ = fs::remove_file(&binaries.reference);
        if let Some(ssh_only) = &binaries.ssh_only {
            let _ = fs::remove_file(ssh_only);
        }
    }

    let failures = verdicts(&measures?);
    if failures.is_empty() {
        println!(
            "footprint: SSH cost within the accepted {:.2} MiB, {:.2} MiB of anonymous memory \
             on Linux (ADR-0009){}, no module \
             loaded in addition, no GUI or COM DLL",
            mib(SSH_ACCEPTED_BYTES),
            mib(SSH_ACCEPTED_ANONYMOUS_BYTES),
            if binaries.ssh_only.is_some() {
                format!(
                    ", RDP cost within the accepted {:.2} MiB (ADR-0019)",
                    mib(RDP_ACCEPTED_BYTES)
                )
            } else {
                String::new()
            }
        );
        Ok(())
    } else {
        Err(format!("footprint:\n  {}", failures.join("\n  ")).into())
    }
}

/// Prints the size of the binaries, for the record (ADR-0009, ADR-0019):
/// the gate is on the resident memory.
fn print_sizes(binaries: &Binaries) -> Result<()> {
    let size = |p: &Path| fs::metadata(p).map(|m| m.len());
    let (full, reference) = (size(&binaries.exe)?, size(&binaries.reference)?);
    match &binaries.ssh_only {
        Some(ssh_only) => {
            let ssh = size(ssh_only)?;
            println!(
                "binary: {reference} bytes without SSH nor RDP, {ssh} with SSH ({:+.2} MiB), \
                 {full} with SSH and RDP (RDP {:+} bytes, {:+.2} MiB)",
                mib(ssh) - mib(reference),
                i128::from(full) - i128::from(ssh),
                mib(full) - mib(ssh),
            );
        }
        None => println!(
            "binary: {full} bytes with SSH (no RDP on this platform), {reference} without \
             ({:+.2} MiB)",
            mib(full) - mib(reference)
        ),
    }
    Ok(())
}

/// Prints the measures of every state; returns the blocking differences.
fn verdicts(measures: &[StateMeasures]) -> Vec<String> {
    // A library a reference loads in some state is not one the SSH server
    // or the RDP driver adds: listening on a socket loads the Winsock
    // provider (mswsock.dll) before the reference opens its first socket.
    let reference_modules: Vec<String> = measures
        .iter()
        .flat_map(|m| m.reference.modules.iter().cloned())
        .collect();
    let ssh_modules: Vec<String> = measures
        .iter()
        .flat_map(|m| m.ssh.modules.iter().cloned())
        .chain(reference_modules.iter().cloned())
        .collect();
    let mut failures = Vec::new();
    for m in measures {
        let state = m.state;
        let mut rows = vec![("without SSH", &m.reference), ("with SSH", &m.ssh)];
        if let Some(rdp) = &m.rdp {
            rows.push(("with SSH and RDP", rdp));
        }
        for (name, measure) in rows {
            let mib = mib(measure.bytes);
            let verdict = if mib <= FOOTPRINT_TARGET_MIB {
                "within"
            } else {
                "ABOVE"
            };
            println!(
                "idle footprint ({state}, {name}): {mib:.2} MiB resident ({verdict} the \
                 indicative {FOOTPRINT_TARGET_MIB} MiB target){}",
                measure.detail
            );
        }
        print_cost(state, &SSH_COST, &m.reference, &m.ssh);
        failures.extend(compare(
            state,
            &SSH_COST,
            &m.reference,
            &m.ssh,
            &reference_modules,
        ));
        if let Some(rdp) = &m.rdp {
            print_cost(state, &RDP_COST, &m.ssh, rdp);
            failures.extend(compare(state, &RDP_COST, &m.ssh, rdp, &ssh_modules));
        }
    }
    failures
}

/// Prints the resident cost of `cost` in `state`.
fn print_cost(state: &str, cost: &Cost, without: &Measure, with: &Measure) {
    let delta = with.bytes.saturating_sub(without.bytes);
    #[expect(clippy::cast_precision_loss, reason = "display only")]
    let percent = delta as f64 * 100.0 / without.bytes.max(1) as f64;
    println!(
        "  {} cost ({state}): {:+.2} MiB, {delta} bytes ({percent:+.1} %), modules: {} \
         without, {} with",
        cost.name,
        mib(delta),
        without.modules.len(),
        with.modules.len()
    );
    // Which libraries differ, even when another state explains them.
    let added: Vec<&str> = with
        .modules
        .iter()
        .filter(|m| !without.modules.contains(m))
        .map(String::as_str)
        .collect();
    if !added.is_empty() {
        println!(
            "    loaded with {} in this state: {}",
            cost.name,
            added.join(", ")
        );
    }
}

#[expect(clippy::cast_precision_loss, reason = "display only")]
fn mib(bytes: u64) -> f64 {
    bytes as f64 / 1_048_576.0
}

/// The blocking differences between an agent without `cost` and the agent
/// with it.
fn compare(
    state: &str,
    cost: &Cost,
    without: &Measure,
    with: &Measure,
    reference_modules: &[String],
) -> Vec<String> {
    let mut failures = Vec::new();
    let delta = with.bytes.saturating_sub(without.bytes);
    if delta > cost.accepted {
        failures.push(format!(
            "{state}: the agent with {} takes {delta} bytes more than without, over the \
             accepted {} ({})",
            cost.name, cost.accepted, cost.adr
        ));
    }
    if let (Some(accepted), Some(without), Some(with)) =
        (cost.accepted_anonymous, without.anonymous, with.anonymous)
    {
        let delta = with.saturating_sub(without);
        if delta > accepted {
            failures.push(format!(
                "{state}: the agent with {} takes {delta} bytes of anonymous memory more than \
                 without, over the accepted {accepted} ({})",
                cost.name, cost.adr
            ));
        }
    }
    let extra: Vec<&str> = with
        .modules
        .iter()
        .filter(|m| !without.modules.contains(m) && !reference_modules.contains(m))
        .map(String::as_str)
        .collect();
    if !extra.is_empty() {
        failures.push(format!(
            "{state}: loaded with {} only: {}",
            cost.name,
            extra.join(", ")
        ));
    }
    let forbidden: Vec<&str> = with
        .modules
        .iter()
        .map(String::as_str)
        .filter(|m| pe::is_forbidden(m))
        .collect();
    if !forbidden.is_empty() {
        failures.push(format!(
            "{state}: GUI or COM DLLs loaded at rest: {}",
            forbidden.join(", ")
        ));
    }
    failures
}

/// Runs `exe --version` once. Windows loads the application compatibility
/// layer (`apphelp.dll`) into the first process of an executable file it
/// has not run yet, never again after: without this run, the first measure
/// of each freshly built binary carries it, and the cost of SSH or RDP
/// would depend on which binaries an earlier step of the job already ran
/// (ADR-0019, section 12).
fn warm_up(exe: &Path) -> Result<()> {
    let status = Command::new(exe)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{} --version: {status}", exe.display()).into())
    }
}

/// A TCP port free on the loopback now.
fn free_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

/// Runs one agent until its `agent.idle_footprint` event; `core` is the
/// core address, `None` for an agent without link (no `tls_core_ca`);
/// `ssh` the port of `[agent.ssh]`, `None` for none; `rdp` adds
/// `[agent.rdp]` (Windows agent).
fn measure(
    exe: &Path,
    dir: &Path,
    core: Option<&str>,
    ssh: Option<u16>,
    rdp: bool,
) -> Result<Measure> {
    use std::io::BufRead;
    use std::process::Stdio;

    let path = |p: &str| dir.join(p).display().to_string().replace('\\', "\\\\");
    let endpoint = if cfg!(windows) {
        format!(r"\\\\.\\pipe\\ostena-footprint-{}", std::process::id())
    } else {
        path("run/agent.sock")
    };
    let ca = core.map_or_else(String::new, |_| {
        format!("tls_core_ca = \"{}\"\n", path("root.pem"))
    });
    let ssh_section = ssh.map_or_else(String::new, |port| {
        format!("\n[agent.ssh]\nlisten = [\"127.0.0.1:{port}\"]\n")
    });
    let rdp_section = if rdp {
        format!(
            "\n[agent.rdp]\naccounts_dir = \"{}\"\n",
            path("rdp-accounts")
        )
    } else {
        String::new()
    };
    let config = format!(
        "mode = \"development\"\n\n[agent]\ngateway_group = \"{FOOTPRINT_GROUP}\"\n\
         core_address = \"{}\"\ntls_certificate = \"{}\"\ntls_private_key = \"{}\"\n{ca}\
         replay_journal = \"{}\"\ncontrol_endpoint = \"{endpoint}\"\n{ssh_section}\
         {rdp_section}",
        core.unwrap_or("core.invalid:8443"),
        path("agent.crt"),
        path("agent.key"),
        path("state/replay.journal"),
    );
    let file = dir.join("ostena.toml");
    fs::write(&file, config)?;

    eprintln!("$ {} agent run --config {}", exe.display(), file.display());
    let mut child = Command::new(exe)
        .args(["agent", "run", "--config"])
        .arg(&file)
        .stdout(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("no agent output")?;
    let mut connected = false;
    let mut ssh_started = false;
    let mut rdp_started = false;
    let mut footprint = None;
    for line in std::io::BufReader::new(stdout)
        .lines()
        .map_while(std::result::Result::ok)
    {
        connected |= line.contains("agent.core_connected");
        ssh_started |= line.contains("agent.ssh_started");
        rdp_started |= line.contains(RDP_STARTED);
        if line.contains("agent.idle_footprint") {
            footprint = Some(line);
            break;
        }
    }
    let detail = breakdown(child.id());
    let anonymous = anonymous_bytes(child.id());
    let modules = modules(child.id(), exe);
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_file(dir.join("state/replay.journal"));
    let line = footprint.ok_or("the agent stopped before reporting its footprint")?;
    let modules = modules?;
    if core.is_some_and(|c| c != "127.0.0.1:9") && !connected {
        return Err("the agent did not connect to the test core".into());
    }
    if ssh.is_some() && !ssh_started {
        return Err("the SSH server of the agent did not start".into());
    }
    if rdp && !rdp_started {
        return Err("the RDP service of the agent did not start".into());
    }
    let bytes = resident_bytes_of(&line).ok_or_else(|| format!("no resident_bytes in: {line}"))?;
    // The ceiling of the anonymous memory must not pass unread.
    if cfg!(target_os = "linux") && anonymous.is_none() {
        return Err("no RssAnon in /proc/<pid>/status of the agent".into());
    }
    Ok(Measure {
        bytes,
        anonymous,
        detail,
        modules,
    })
}

/// The shared libraries (Linux, `/proc/<pid>/maps`) or DLLs (Windows, through
/// PowerShell) loaded by `pid`, running `exe`, lower case, sorted.
///
/// # Errors
///
/// The list cannot be read, or it cannot be the one of the agent (see
/// [`windows_modules`] and [`linux_modules`]): an empty list must not pass
/// the module checks unnoticed.
fn modules(pid: u32, exe: &Path) -> Result<Vec<String>> {
    let mut found = if cfg!(windows) {
        let script =
            format!("(Get-Process -Id {pid}).Modules | ForEach-Object {{ $_.ModuleName }}");
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
            .map_err(|e| format!("modules of the agent: PowerShell: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "modules of the agent: PowerShell failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )
            .into());
        }
        windows_modules(&String::from_utf8_lossy(&out.stdout))?
    } else if cfg!(target_os = "linux") {
        let maps = fs::read_to_string(format!("/proc/{pid}/maps"))
            .map_err(|e| format!("modules of the agent: /proc/{pid}/maps: {e}"))?;
        let name = exe
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or("modules of the agent: executable without a name")?;
        linux_modules(&maps, name)?
    } else {
        return Err("modules of the agent: not listed on this system".into());
    };
    found.sort();
    found.dedup();
    Ok(found)
}

/// The DLLs of a PowerShell module list. Every process maps `ntdll.dll`
/// and `kernel32.dll`: a list without them was not read from the agent.
fn windows_modules(text: &str) -> Result<Vec<String>> {
    let found = parse_module_names(text);
    let missing: Vec<&str> = ["ntdll.dll", "kernel32.dll"]
        .into_iter()
        .filter(|m| !found.iter().any(|f| f == m))
        .collect();
    if missing.is_empty() {
        Ok(found)
    } else {
        Err(format!(
            "modules of the agent: {} missing from the list ({} modules): not the list of a \
             running process",
            missing.join(", "),
            found.len()
        )
        .into())
    }
}

/// The shared libraries of a `/proc/<pid>/maps` that maps the executable
/// `exe` (file name). A static musl binary maps no shared library: an
/// empty list is then expected, but the executable is always mapped.
fn linux_modules(maps: &str, exe: &str) -> Result<Vec<String>> {
    let mapped = maps
        .lines()
        .filter_map(|l| l.split_whitespace().nth(5))
        .any(|p| p.rsplit('/').next() == Some(exe));
    if !mapped {
        return Err(format!(
            "modules of the agent: {exe} is not mapped in the process: not the agent"
        )
        .into());
    }
    Ok(parse_maps(maps))
}

/// One module name per line (PowerShell), the executable excluded.
fn parse_module_names(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| {
            Path::new(l)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("dll"))
        })
        .collect()
}

/// The shared libraries of a `/proc/<pid>/maps`.
fn parse_maps(maps: &str) -> Vec<String> {
    maps.lines()
        .filter_map(|l| l.split_whitespace().nth(5))
        .filter_map(|p| p.rsplit('/').next())
        .filter(|name| name.contains(".so"))
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Linux: anonymous (heap, stacks) and file-backed (code of the binary and
/// of the libraries) resident memory, the proportional (PSS) and private
/// resident memory (pages shared with no other process), and the thread
/// count, to explain a difference. Empty elsewhere.
fn breakdown(pid: u32) -> String {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return String::new();
    };
    let rollup = fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).unwrap_or_default();
    let field = |text: &str, name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .map_or("?", str::trim)
            .to_owned()
    };
    format!(
        " [anonymous {}, file-backed {}, PSS {}, private {}, threads {}]",
        field(&status, "RssAnon:"),
        field(&status, "RssFile:"),
        field(&rollup, "Pss:"),
        private_kib(&rollup).map_or_else(|| "?".to_owned(), |k| format!("{k} kB")),
        field(&status, "Threads:")
    )
}

/// Linux: the anonymous resident memory of `pid`; `None` elsewhere.
fn anonymous_bytes(pid: u32) -> Option<u64> {
    anonymous_bytes_of(&fs::read_to_string(format!("/proc/{pid}/status")).ok()?)
}

/// `RssAnon` of a `/proc/<pid>/status`, in bytes.
fn anonymous_bytes_of(status: &str) -> Option<u64> {
    let kib: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix("RssAnon:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()?;
    kib.checked_mul(1024)
}

/// `Private_Clean` plus `Private_Dirty` of a `smaps_rollup`, in KiB.
fn private_kib(rollup: &str) -> Option<u64> {
    let kib = |name: &str| {
        rollup
            .lines()
            .find_map(|l| l.strip_prefix(name))?
            .trim()
            .trim_end_matches("kB")
            .trim()
            .parse::<u64>()
            .ok()
    };
    Some(kib("Private_Clean:")? + kib("Private_Dirty:")?)
}

/// `"resident_bytes":12345` in a JSON log line.
fn resident_bytes_of(line: &str) -> Option<u64> {
    let rest = line.split("\"resident_bytes\":").nth(1)?;
    rest.chars()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .ok()
}

/// Text the test core of ostena-tunnel puts in any binary that links it
/// (`ostena_tunnel::testing::MARKER`).
const TESTING_MARKER: &[u8] = b"ostena-testing-core";

/// The SSH identification every Ostena SSH end sends
/// (`ostena_ssh::config::IDENTIFICATION`): present in a binary that links
/// the SSH server.
const SSH_MARKER: &[u8] = b"SSH-2.0-Ostena";

/// The event of the RDP service of the agent (`web_rdp`, ADR-0019).
const RDP_STARTED: &str = "agent.rdp_started";

/// The module of that service, as its events name it: present in a binary
/// that links the RDP driver, which only the Windows agent does. Not the event
/// itself: the guides embedded in the portal tell it.
const RDP_MARKER: &[u8] = b"ostena::web_rdp";

/// Fails if a test-only feature (`testing`) of an Ostena crate is enabled in
/// the release build of ostena-cli, if the SSH server or the RDP feature is
/// off, or, for `binary`: if it contains the test core, lacks the SSH
/// server, lacks the RDP driver (Windows) or links it (Linux), or (Windows)
/// imports a GUI or COM DLL statically (ADR-0009, ADR-0019).
fn check_release(binary: Option<&str>) -> Result<()> {
    let root = workspace_root()?;
    let args = [
        "tree",
        "--locked",
        "-p",
        "ostena-cli",
        "-e",
        "normal,features",
        "--prefix",
        "none",
        "--target",
        "all",
    ];
    eprintln!("$ cargo {}", args.join(" "));
    let out = cargo().args(args).current_dir(&root).output()?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned().into());
    }
    let found = testing_features(&String::from_utf8_lossy(&out.stdout));
    if !found.is_empty() {
        return Err(format!(
            "test-only features in the release build: {}",
            found.join(", ")
        )
        .into());
    }
    eprintln!("no test-only feature in the release build of ostena-cli");
    match ssh_without_library(&String::from_utf8_lossy(&out.stdout)) {
        SshLink::WithLibrary => eprintln!("ostena-ssh linked with its SSH library (feature russh)"),
        SshLink::Absent => {
            return Err(
                "ostena-ssh is not in the release build of ostena-cli (feature `ssh` off?): the \
                 agent would have no SSH server (ADR-0010)"
                    .into(),
            );
        }
        SshLink::WithoutLibrary => {
            return Err(
                "ostena-ssh is linked without its feature `russh`: the release binary would \
                 have no SSH server (ADR-0009)"
                    .into(),
            );
        }
    }
    if !String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|l| l.trim().starts_with("ostena-rdp v"))
    {
        return Err(
            "ostena-rdp is not in the release build of ostena-cli (feature `rdp` off?): the \
             Windows agent would serve no RDP session (ADR-0019)"
                .into(),
        );
    }
    eprintln!("ostena-rdp enabled (RDP sessions of the portal, Windows agent)");
    if let Some(path) = binary {
        let bytes = fs::read(path)?;
        if contains(&bytes, TESTING_MARKER) {
            return Err(format!("{path} contains the test core").into());
        }
        eprintln!("{path}: no test core");
        if !contains(&bytes, SSH_MARKER) {
            return Err(
                format!("{path} has no SSH server (built without the feature `ssh`?)").into(),
            );
        }
        eprintln!("{path}: SSH server linked");
        let rdp = contains(&bytes, RDP_MARKER);
        if pe::is_pe(&bytes) {
            // The Windows agent serves the RDP sessions of the portal.
            if !rdp {
                return Err(format!(
                    "{path} has no RDP driver (built without the feature `rdp`?): the \
                     Windows agent would serve no RDP session (ADR-0019)"
                )
                .into());
            }
            eprintln!("{path}: RDP driver linked");
            check_windows_imports(path, &bytes)?;
        } else {
            // RDP is linked into the Windows agent only (ADR-0019, decision
            // of 2026-11-30).
            if rdp {
                return Err(format!(
                    "{path} links the RDP driver: only the Windows agent may (ADR-0019)"
                )
                .into());
            }
            eprintln!("{path}: no RDP driver (Windows agent only)");
            // The core, and so the portal, is in the Linux binary only.
            if !has_portal(&bytes) {
                return Err(format!(
                    "{path} has no portal (built without portal/dist/: run `cargo xtask \
                     portal` first, ADR-0020)"
                )
                .into());
            }
            eprintln!("{path}: portal embedded");
        }
    }
    Ok(())
}

/// Whether `bytes` embed the `SHA256SUMS` of a portal: a line naming
/// `index.html` after a SHA-256 in hex (ADR-0020).
fn has_portal(bytes: &[u8]) -> bool {
    const LINE: &[u8] = b"  index.html\n";
    bytes.windows(LINE.len()).enumerate().any(|(i, w)| {
        w == LINE
            && i >= 64
            && bytes[i - 64..i]
                .iter()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// ADR-0009: no GUI or COM DLL in the static imports of the Windows binary;
/// `oleaut32.dll`, imported by the SSH library, must be delay-loaded.
fn check_windows_imports(path: &str, bytes: &[u8]) -> Result<()> {
    let imports = pe::imports(bytes).map_err(|e| format!("{path}: {e}"))?;
    eprintln!("{path}: static imports: {}", imports.static_dlls.join(", "));
    eprintln!("{path}: delay-loaded: {}", imports.delayed.join(", "));
    let forbidden = imports.forbidden();
    if !forbidden.is_empty() {
        return Err(format!(
            "{path} imports GUI or COM DLLs statically: {} (ADR-0009: delay-load them, see \
             crates/ostena-cli/build.rs)",
            forbidden.join(", ")
        )
        .into());
    }
    eprintln!(
        "{path}: no GUI or COM DLL imported statically ({}), nor an API set resolving to \
         one ({}*)",
        pe::FORBIDDEN.join(", "),
        pe::FORBIDDEN_API_SETS.join("*, ")
    );
    Ok(())
}

/// The `testing` features of Ostena crates in a `cargo tree -e features`
/// output.
fn testing_features(tree: &str) -> Vec<String> {
    let mut found: Vec<String> = tree
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("ostena-") && l.contains("feature \"testing\""))
        .map(|l| l.split(" (").next().unwrap_or(l).to_owned())
        .collect();
    found.sort();
    found.dedup();
    found
}

/// How `ostena-ssh` is linked into the release build.
#[derive(Debug, PartialEq, Eq)]
enum SshLink {
    /// Not a dependency: refused, the agent would have no SSH server.
    Absent,
    /// With the `russh` feature, as the agent needs it.
    WithLibrary,
    /// Without it: only the pre-check, no SSH server. Refused.
    WithoutLibrary,
}

/// Reads a `cargo tree -e normal,features --prefix none` output. The
/// feature `russh` shows as an edge only when a dependency declaration
/// enables it; enabled by a feature of ostena-cli itself (`ssh`, while
/// `ostena login` links ostena-ssh without it), only the library shows.
fn ssh_without_library(tree: &str) -> SshLink {
    let lines: Vec<&str> = tree.lines().map(str::trim).collect();
    if !lines.iter().any(|l| l.starts_with("ostena-ssh v")) {
        SshLink::Absent
    } else if lines
        .iter()
        .any(|l| l.starts_with("ostena-ssh feature \"russh\"") || l.starts_with("russh v"))
    {
        SshLink::WithLibrary
    } else {
        SshLink::WithoutLibrary
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Fuzz target run by `cargo xtask fuzz`.
const FUZZ_TARGETS: [&str; 79] = [
    "grant_decode",
    "scope_target",
    "scope_policy",
    "frame_decode",
    "frame_reassembly",
    "tunnel_control_decode",
    "tunnel_mux_decode",
    "ssh_precheck",
    "ssh_certificate",
    "ssh_login",
    "ssh_sftp",
    "audit_decode",
    "audit_verify",
    "login_messages",
    "web_messages",
    "smtp_reply",
    "scim_messages",
    "release_manifest",
    "recorder_decode",
    "recorder_cast",
    "recorder_graphics",
    "recorder_web",
    "recorder_search",
    "recording_open",
    "hybrid_decode",
    "rdp_x224",
    "rdp_mcs_gcc",
    "rdp_tsrequest",
    "rdp_license",
    "rdp_license_file",
    "rdp_redirection",
    "rdp_remote_app",
    "rdp_session",
    "rdp_smb_negotiate",
    "rdp_egfx",
    "rdp_drdynvc",
    "rdp_cliprdr",
    "rdp_server_x224",
    "rdp_server_mcs",
    "rdp_server_credssp",
    "rdp_server_relay",
    "rdp_server_rdpdr",
    "rdp_server_cliprdr",
    "web_rdp_bitmap",
    "web_rdp_egfx",
    "ldap_message",
    "ldap_filter",
    "ldap_laps",
    "kerberos_token",
    "kerberos_keytab",
    "radius_packet",
    "ws_frame",
    "tsp_response",
    "syslog_frame",
    "siem_check",
    "oidc_jws",
    "oidc_jwks",
    "oidc_provider",
    "saml_provider",
    "saml_xml",
    "webauthn_cbor",
    "webproxy_url",
    "webproxy_connect",
    "webproxy_browser",
    "webproxy_headers",
    "webproxy_cookie",
    "webproxy_form",
    "rfb_handshake",
    "rfb_server_messages",
    "rfb_zrle",
    "rfb_tight",
    "rfb_native_client",
    "tsgu_http",
    "tsgu_packets",
    "tsgu_upstream",
    "tsgu_websocket",
    "vault_at_rest",
    "pair_decode",
    "vault_protocol",
];

/// The part `shard` (`I/N`, from 1) of the fuzz targets: one target out of
/// N, so that the parts together run each target exactly once.
fn fuzz_shard(shard: &str) -> Result<Vec<&'static str>> {
    let (index, count) = shard
        .split_once('/')
        .and_then(|(i, n)| Some((i.parse::<usize>().ok()?, n.parse::<usize>().ok()?)))
        .filter(|(i, n)| (1..=*n).contains(i) && *n <= FUZZ_TARGETS.len())
        .ok_or_else(|| {
            format!(
                "--shard takes I/N, with I from 1 to N and N at most {}, not {shard}",
                FUZZ_TARGETS.len()
            )
        })?;
    Ok(FUZZ_TARGETS
        .iter()
        .copied()
        .skip(index - 1)
        .step_by(count)
        .collect())
}

/// Runs each fuzz target (all by default) for `SECS` seconds with the nightly
/// pinned in `fuzz/rust-toolchain.toml`. libFuzzer is only reliable on Linux
/// (the CI runs it there).
fn fuzz(args: &[String]) -> Result<()> {
    let seconds: u32 = args
        .first()
        .map_or(Ok(60), |s| s.parse())
        .map_err(|_| "fuzz duration must be a number of seconds")?;
    let targets: Vec<&str> = match args.get(1..).unwrap_or_default() {
        [] => FUZZ_TARGETS.to_vec(),
        [flag, shard] if flag == "--shard" => fuzz_shard(shard)?,
        named => named.iter().map(String::as_str).collect(),
    };
    if let Some(unknown) = targets.iter().find(|t| !FUZZ_TARGETS.contains(t)) {
        return Err(format!(
            "unknown fuzz target {unknown} (known: {})",
            FUZZ_TARGETS.join(", ")
        )
        .into());
    }
    let root = workspace_root()?;
    let channel = fuzz_toolchain(&fs::read_to_string(root.join("fuzz/rust-toolchain.toml"))?)
        .ok_or("no channel in fuzz/rust-toolchain.toml")?;
    // cargo-fuzz defaults to the target it was itself built for (musl for the
    // prebuilt CI binary), and AddressSanitizer refuses a static libc: always
    // build for the host.
    let host = host_triple(&channel)?;
    // The rustup proxy, not $CARGO: `+toolchain` selects the pinned nightly.
    let fuzz = |args: &[&str]| {
        let mut cmd = Command::new("cargo");
        cmd.env_remove("RUSTUP_TOOLCHAIN")
            .env_remove("RUSTC")
            .current_dir(&root)
            .arg(format!("+{channel}"))
            .arg("fuzz")
            .args(args)
            .args(["--target", &host]);
        cmd
    };
    // The builds first, then the runs side by side: libFuzzer is
    // single-threaded, so the machine runs as many targets at once as it has
    // cores, each for the whole duration.
    if targets.len() == FUZZ_TARGETS.len() {
        run(fuzz(&["build"]))?;
    } else {
        for target in &targets {
            run(fuzz(&["build", target]))?;
        }
    }
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(targets.len());
    let queue = std::sync::Mutex::new(targets.into_iter());
    let failed = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let next = queue.lock().map_or(None, |mut q| q.next());
                    let Some(target) = next else { break };
                    let mut cmd = fuzz(&["run"]);
                    cmd.args([target, "--"])
                        .arg(format!("-max_total_time={seconds}"));
                    let ok = match cmd.output() {
                        Ok(out) => {
                            // Whole, so the logs of two targets do not mix.
                            eprintln!(
                                "--- fuzz {target}\n{}{}",
                                String::from_utf8_lossy(&out.stdout),
                                String::from_utf8_lossy(&out.stderr)
                            );
                            out.status.success()
                        }
                        Err(e) => {
                            eprintln!("--- fuzz {target}: cannot run: {e}");
                            false
                        }
                    };
                    if !ok && let Ok(mut f) = failed.lock() {
                        f.push(target);
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().map_err(|_| "fuzz worker panicked")?;
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("fuzz targets failed: {}", failed.join(", ")).into())
    }
}

/// Host triple of a toolchain, from `rustc -vV`.
fn host_triple(channel: &str) -> Result<String> {
    let output = Command::new("rustc")
        .env_remove("RUSTUP_TOOLCHAIN")
        .arg(format!("+{channel}"))
        .arg("-vV")
        .output()?;
    parse_host(&String::from_utf8_lossy(&output.stdout))
        .ok_or_else(|| format!("no host triple in `rustc +{channel} -vV`").into())
}

/// Reads the `host: <triple>` line of `rustc -vV`.
fn parse_host(version: &str) -> Option<String> {
    version
        .lines()
        .find_map(|l| l.strip_prefix("host:"))
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
}

/// Reads `channel = "..."` from a rust-toolchain.toml.
fn fuzz_toolchain(toml: &str) -> Option<String> {
    toml.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("channel"))
        .and_then(|rest| rest.trim_start().strip_prefix('='))
        .map(|v| v.trim().trim_matches('"').to_owned())
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_resident_bytes() {
        let line = r#"{"fields":{"event":"agent.idle_footprint","resident_bytes":9437184},"level":"INFO"}"#;
        assert_eq!(resident_bytes_of(line), Some(9_437_184));
        assert_eq!(resident_bytes_of(r#"{"resident_bytes":null}"#), None);
    }

    /// The shards `shard: [1, 2, ...]` of a workflow, checked against the
    /// `--shard` of its command.
    fn workflow_shards(file: &str, seconds: &str) -> usize {
        let path = workspace_root()
            .unwrap()
            .join(".github/workflows")
            .join(file);
        let text = fs::read_to_string(path).unwrap();
        let lines = || text.lines().map(str::trim);
        let shards: Vec<usize> = lines()
            .find_map(|l| l.strip_prefix("shard: [")?.strip_suffix(']'))
            .unwrap_or_else(|| panic!("no shard matrix in {file}"))
            .split(',')
            .map(|n| n.trim().parse().unwrap())
            .collect();
        let count = shards.len();
        assert_eq!(shards, (1..=count).collect::<Vec<_>>(), "{file}");
        let command =
            format!("- run: cargo xtask fuzz {seconds} --shard ${{{{ matrix.shard }}}}/{count}");
        assert!(lines().any(|l| l == command), "{file} must run `{command}`");
        count
    }

    #[test]
    fn ci_runs_every_fuzz_target() {
        workflow_shards("ci.yml", "30");
        // A runner has 4 cores: at most 4 targets in a nightly job, or it
        // would last two hours and hit its time limit.
        let nightly = workflow_shards("fuzz-nightly.yml", "\"$SECONDS_PER_TARGET\"");
        for i in 1..=nightly {
            let targets = fuzz_shard(&format!("{i}/{nightly}")).unwrap();
            assert!(
                targets.len() <= 4,
                "add a shard to fuzz-nightly.yml: {targets:?}"
            );
        }
    }

    #[test]
    fn fuzz_shards_cover_each_target_once() {
        for count in [1, 2, 16, FUZZ_TARGETS.len()] {
            let mut run: Vec<&str> = (1..=count)
                .flat_map(|i| fuzz_shard(&format!("{i}/{count}")).unwrap())
                .collect();
            let mut expected = FUZZ_TARGETS.to_vec();
            run.sort_unstable();
            expected.sort_unstable();
            assert_eq!(run, expected, "{count} shards");
        }
        for bad in ["", "1", "0/2", "3/2", "1/0", "a/2", "1/1000"] {
            assert!(fuzz_shard(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_footprint_options() {
        let args = |list: &[&str]| list.iter().map(|&s| s.to_owned()).collect::<Vec<_>>();
        assert_eq!(footprint_args(&[]).unwrap(), FootprintArgs::default());
        assert_eq!(
            footprint_args(&args(&["--binaries", "d", "--target", "t"])).unwrap(),
            FootprintArgs {
                target: Some("t"),
                build_references: None,
                binaries: Some("d"),
            }
        );
        for bad in [
            &["--target"][..],
            &["--other", "x"],
            &["--target", "a", "--target", "b"],
            &["--binaries", "a", "--build-references", "b"],
        ] {
            assert!(footprint_args(&args(bad)).is_err(), "{bad:?}");
        }
    }

    /// The campaign of the M2 exit criterion 5 covers ostena-frame, SSH and
    /// every RDP parser: a new `frame_`, `ssh_` or `rdp_` target joins its
    /// default list.
    #[test]
    fn fuzz_campaign_covers_frame_ssh_and_rdp() {
        let text = fs::read_to_string(
            workspace_root()
                .unwrap()
                .join(".github/workflows/fuzz-campaign.yml"),
        )
        .unwrap();
        let mut lines = text.lines().map(str::trim);
        lines.find(|l| *l == "targets:").expect("no targets input");
        let defaults = lines
            .find_map(|l| l.strip_prefix("default: "))
            .expect("no default targets");
        let mut listed: Vec<&str> = defaults.trim_matches('"').split(' ').collect();
        let mut expected: Vec<&str> = FUZZ_TARGETS
            .iter()
            .copied()
            .filter(|t| ["frame_", "ssh_", "rdp_"].iter().any(|p| t.starts_with(p)))
            .collect();
        listed.sort_unstable();
        expected.sort_unstable();
        assert_eq!(
            listed, expected,
            "fuzz-campaign.yml default targets out of sync"
        );
    }

    #[test]
    fn finds_testing_features_in_a_cargo_tree() {
        let clean = "ostena-cli v0.0.0 (C:\\x)\nostena-tunnel feature \"default\"\nquinn feature \"testing\"\n";
        assert_eq!(testing_features(clean), Vec::<String>::new());
        let leaked = "ostena-tunnel feature \"testing\"\nostena-crypto feature \"testing\" (*)\nostena-tunnel feature \"testing\"\n";
        assert_eq!(
            testing_features(leaked),
            vec![
                "ostena-crypto feature \"testing\"",
                "ostena-tunnel feature \"testing\""
            ]
        );
    }

    fn measure_of(bytes: u64, modules: &[&str]) -> Measure {
        Measure {
            bytes,
            anonymous: None,
            detail: String::new(),
            modules: modules.iter().map(|m| (*m).to_owned()).collect(),
        }
    }

    #[test]
    fn footprint_ssh_cost_blocks_over_the_accepted_ceiling_only() {
        const MIB: u64 = 1024 * 1024;
        let base = measure_of(7 * MIB, &["kernel32.dll"]);
        let none: Vec<String> = Vec::new();
        // Up to the ceiling: accepted.
        let at = measure_of(7 * MIB + SSH_ACCEPTED_BYTES, &["kernel32.dll"]);
        assert_eq!(compare("s", &SSH_COST, &base, &at, &[]), none);
        // One page over it: blocking, whatever the base.
        let over = measure_of(7 * MIB + SSH_ACCEPTED_BYTES + 4096, &["kernel32.dll"]);
        let failures = compare("s", &SSH_COST, &base, &over, &[]);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("ADR-0009"));
        let big = measure_of(300 * MIB, &[]);
        let failures = compare(
            "s",
            &SSH_COST,
            &big,
            &measure_of(300 * MIB + SSH_ACCEPTED_BYTES + 4096, &[]),
            &[],
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        // Smaller with SSH: fine.
        let smaller = measure_of(6 * MIB, &["kernel32.dll"]);
        assert_eq!(compare("s", &SSH_COST, &base, &smaller, &[]), none);
    }

    #[test]
    fn footprint_bounds_the_anonymous_memory_apart() {
        const MIB: u64 = 1024 * 1024;
        let of = |anonymous| Measure {
            anonymous: Some(anonymous),
            ..measure_of(7 * MIB, &[])
        };
        let at = of(MIB + SSH_ACCEPTED_ANONYMOUS_BYTES);
        let none: Vec<String> = Vec::new();
        assert_eq!(compare("s", &SSH_COST, &of(MIB), &at, &[]), none);
        // Blocking even when the resident memory does not grow.
        let over = of(MIB + SSH_ACCEPTED_ANONYMOUS_BYTES + 4096);
        let failures = compare("s", &SSH_COST, &of(MIB), &over, &[]);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("anonymous"));

        let status = "VmRSS:\t    9615 kB\nRssAnon:\t     908 kB\nRssFile:\t    8768 kB\n";
        assert_eq!(anonymous_bytes_of(status), Some(908 * 1024));
        assert_eq!(anonymous_bytes_of("VmRSS:\t 1 kB\n"), None);
    }

    #[test]
    fn footprint_rdp_cost_has_its_own_ceiling() {
        const MIB: u64 = 1024 * 1024;
        let ssh = measure_of(12 * MIB, &["kernel32.dll"]);
        let none: Vec<String> = Vec::new();
        let at = measure_of(12 * MIB + RDP_ACCEPTED_BYTES, &["kernel32.dll"]);
        assert_eq!(compare("s", &RDP_COST, &ssh, &at, &[]), none);
        let over = measure_of(12 * MIB + RDP_ACCEPTED_BYTES + 4096, &["kernel32.dll"]);
        let failures = compare("s", &RDP_COST, &ssh, &over, &[]);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("with RDP") && failures[0].contains("ADR-0019"));
        // A module the agent with SSH loads is not one RDP adds.
        let wts = measure_of(12 * MIB, &["kernel32.dll", "wtsapi32.dll"]);
        let failures = compare("s", &RDP_COST, &ssh, &wts, &[]);
        assert!(failures[0].contains("loaded with RDP only: wtsapi32.dll"));
        assert_eq!(
            compare("s", &RDP_COST, &ssh, &wts, &["wtsapi32.dll".to_owned()]),
            none
        );
    }

    #[test]
    fn footprint_refuses_extra_and_com_modules() {
        let base = measure_of(100, &["kernel32.dll", "ws2_32.dll"]);
        let with = measure_of(
            100,
            &["combase.dll", "kernel32.dll", "oleaut32.dll", "ws2_32.dll"],
        );
        let failures = compare("connected", &SSH_COST, &base, &with, &[]);
        assert_eq!(failures.len(), 2, "{failures:?}");
        assert!(failures[0].contains("combase.dll, oleaut32.dll"));
        assert!(failures[1].contains("GUI or COM"));
    }

    #[test]
    fn footprint_accepts_a_module_the_reference_loads_in_another_state() {
        // Without a link, only the agent with SSH has a socket: Winsock loads
        // its provider, which the reference loads once it connects.
        let base = measure_of(100, &["kernel32.dll"]);
        let with = measure_of(100, &["kernel32.dll", "mswsock.dll"]);
        let none: Vec<String> = Vec::new();
        assert_eq!(
            compare(
                "without link",
                &SSH_COST,
                &base,
                &with,
                &["mswsock.dll".to_owned()]
            ),
            none
        );
        // A library the reference never loads still blocks.
        let failures = compare(
            "without link",
            &SSH_COST,
            &base,
            &with,
            &["kernel32.dll".to_owned()],
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        // A forbidden DLL blocks even if the reference loads it somewhere.
        let com = measure_of(100, &["kernel32.dll", "ole32.dll"]);
        let failures = compare(
            "connected",
            &SSH_COST,
            &base,
            &com,
            &["ole32.dll".to_owned()],
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("GUI or COM"));
    }

    #[test]
    fn reads_loaded_modules() {
        let maps = "\
55d0c0a00000-55d0c0a20000 r--p 00000000 08:01 1234 /usr/local/bin/ostena
7f00a0000000-7f00a0020000 r-xp 00000000 08:01 42 /usr/lib/x86_64-linux-gnu/libc.so.6
7f00a0100000-7f00a0120000 r--p 00000000 08:01 43 /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
7f00a0200000-7f00a0220000 rw-p 00000000 00:00 0
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0 [stack]
";
        assert_eq!(parse_maps(maps), ["libc.so.6", "ld-linux-x86-64.so.2"]);
        assert_eq!(
            parse_module_names("ostena.exe\r\nntdll.dll\r\nKERNEL32.DLL\r\n\r\n"),
            ["ntdll.dll", "kernel32.dll"]
        );
    }

    #[test]
    fn module_lists_that_cannot_be_the_agent_fail() {
        // Windows: nothing, or no ntdll.dll and kernel32.dll.
        assert!(windows_modules("").is_err());
        assert!(windows_modules("ostena.exe\r\nws2_32.dll\r\n").is_err());
        assert!(windows_modules("ntdll.dll\r\n").is_err());
        assert_eq!(
            windows_modules("ostena.exe\r\nNTDLL.DLL\r\nkernel32.dll\r\n").unwrap(),
            ["ntdll.dll", "kernel32.dll"]
        );
        // Linux, static musl: the executable alone, no shared library.
        let musl = "\
55d0c0a00000-55d0c0a20000 r--p 00000000 08:01 1234 /tmp/x/ostena
55d0c0a20000-55d0c0b20000 r-xp 00020000 08:01 1234 /tmp/x/ostena
7f00a0200000-7f00a0220000 rw-p 00000000 00:00 0
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0 [stack]
7ffd00100000-7ffd00102000 r-xp 00000000 00:00 0 [vdso]
";
        assert_eq!(linux_modules(musl, "ostena").unwrap(), Vec::<String>::new());
        // Nothing, or another executable: not the agent.
        assert!(linux_modules("", "ostena").is_err());
        assert!(linux_modules(musl, "ostena-reference").is_err());
    }

    #[test]
    fn reads_private_memory() {
        let rollup = "Rss:  9000 kB\nPss:  6000 kB\nPrivate_Clean:  300 kB\n\
                      Private_Dirty:  900 kB\n";
        assert_eq!(private_kib(rollup), Some(1200));
        assert_eq!(private_kib("Rss: 1 kB\n"), None);
    }

    #[test]
    fn finds_the_embedded_portal() {
        let digest = "c79c91a47385aff07aa1e70194de6f5f98d641f488f72f7861eb500c2d34b16b";
        let with = format!("\0\0{digest}  index.html\n{digest}  theme.js\n");
        assert!(has_portal(with.as_bytes()));
        assert!(!has_portal(b"index.html"));
        assert!(!has_portal(
            format!("{}  index.html\n", &digest[1..]).as_bytes()
        ));
        assert!(!has_portal(
            format!("{}X  index.html\n", &digest[1..]).as_bytes()
        ));
    }

    #[test]
    fn release_build_needs_the_ssh_library() {
        assert_eq!(
            ssh_without_library("ostena-cli v0.0.0 (C:\\x)\n"),
            SshLink::Absent
        );
        let with = "ostena-ssh v0.0.0 (C:\\x)\nostena-ssh feature \"default\"\nostena-ssh feature \"russh\"\n";
        assert_eq!(ssh_without_library(with), SshLink::WithLibrary);
        let by_root_feature =
            "ostena-ssh v0.0.0 (C:\\x)\nrussh v0.65.1\nrussh feature \"aws-lc-rs\"\n";
        assert_eq!(ssh_without_library(by_root_feature), SshLink::WithLibrary);
        let without = "ostena-ssh v0.0.0 (C:\\x)\nrussh feature \"aws-lc-rs\"\n";
        assert_eq!(ssh_without_library(without), SshLink::WithoutLibrary);
    }

    #[test]
    fn finds_the_test_core_marker_in_a_binary() {
        let mut binary = vec![0u8; 1000];
        assert!(!contains(&binary, TESTING_MARKER));
        binary[500..500 + TESTING_MARKER.len()].copy_from_slice(TESTING_MARKER);
        assert!(contains(&binary, TESTING_MARKER));
    }

    #[test]
    fn reads_host_triple() {
        let out = "rustc 1.101.0-nightly (f9ceb4a4d 2026-10-31)
binary: rustc
host: x86_64-unknown-linux-gnu
release: 1.101.0-nightly
";
        assert_eq!(parse_host(out).as_deref(), Some("x86_64-unknown-linux-gnu"));
        assert_eq!(
            parse_host(
                "rustc 1.0
"
            ),
            None
        );
    }

    #[test]
    fn reads_fuzz_toolchain() {
        let toml = "# comment
[toolchain]
channel = \"nightly-2026-11-01\"
profile = \"minimal\"
";
        assert_eq!(fuzz_toolchain(toml).as_deref(), Some("nightly-2026-11-01"));
        assert_eq!(
            fuzz_toolchain(
                "[toolchain]
"
            ),
            None
        );
        let real =
            fs::read_to_string(workspace_root().unwrap().join("fuzz/rust-toolchain.toml")).unwrap();
        assert!(fuzz_toolchain(&real).is_some_and(|c| c.starts_with("nightly-")));
    }

    #[test]
    fn workspace_root_contains_manifest() {
        let root = workspace_root().unwrap();
        assert!(root.join("Cargo.toml").is_file());
        assert!(root.join("xtask").is_dir());
    }

    #[test]
    fn collect_sboms_moves_only_cdx_files() {
        let base = std::env::temp_dir().join(format!("xtask-sbom-{}", std::process::id()));
        let src = base.join("src").join("nested");
        let out = base.join("out");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&out).unwrap();
        fs::write(src.join("a.cdx.json"), "{}").unwrap();
        fs::write(src.join("Cargo.toml"), "").unwrap();

        let moved = collect_sboms(&base.join("src"), &out).unwrap();

        assert_eq!(moved, 1);
        assert!(out.join("a.cdx.json").is_file());
        assert!(!src.join("a.cdx.json").exists());
        assert!(src.join("Cargo.toml").exists());
        fs::remove_dir_all(&base).unwrap();
    }
}
