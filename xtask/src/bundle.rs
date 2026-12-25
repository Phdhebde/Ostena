//! `cargo xtask offline-bundle`: the offline installation bundle of an
//! all-in-one node (ADR-0032).
//!
//! The bundle is a flat APT repository in one tar archive: the Ostena
//! packages (`ostena`, `ostena-core`, `ostena-agent`, and `ostena-vault` for
//! the machine of the vault, ADR-0038) and the Debian and PostgreSQL (PGDG) packages pinned by `packaging/bundle/*.lock`, with their
//! `Packages` index and `SHA256SUMS`. Every third-party package is checked
//! against the size and SHA-256 of the lock before it enters the bundle; a
//! cache directory lets a builder without network (or with an internal
//! mirror) build it again. Two builds from the same inputs give the same
//! archive, byte for byte (names sorted, owners root, times set to
//! `SOURCE_DATE_EPOCH`).
//!
//! Beside the archive, `<bundle>.update` gives the version, a serial that
//! only grows and the SHA-256 of `SHA256SUMS`. Both files are then signed,
//! elsewhere, by `ostena release sign` (ADR-0017): this task holds no key.
//!
//! External tools, all from the base system of a Debian or Ubuntu builder:
//! `curl` (only to fill the cache), `sha256sum`, `dpkg-deb`, `tar`.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{Result, workspace_root};

/// Default lock file, relative to the workspace root.
const DEFAULT_LOCK: &str = "packaging/bundle/debian12-amd64.lock";
/// The locks of the appliance (ADR-0050) start so: its bundle also takes its
/// own two packages.
const APPLIANCE: &str = "appliance-";

/// The guides of the bundle: under `docs/`, then their name in it.
const GUIDES: [(&str, &str); 4] = [
    ("guide-installation.md", "guide-installation.md"),
    (
        "exploitation/coffre-installation.md",
        "coffre-installation.md",
    ),
    ("exploitation/sauvegarde.md", "sauvegarde.md"),
    ("exploitation/paire-de-noeuds.md", "paire-de-noeuds.md"),
];

/// One package of the lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Locked {
    /// Archive it comes from: `debian`, `debian-security` or `pgdg`.
    pub(crate) origin: String,
    /// Path under the root of the archive (`pool/…/x.deb`).
    pub(crate) path: String,
    /// Size in bytes.
    pub(crate) size: u64,
    /// SHA-256, lowercase hexadecimal.
    pub(crate) sha256: String,
}

impl Locked {
    /// File name of the package.
    pub(crate) fn file_name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
}

/// The parsed lock file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Lock {
    /// Timestamp of the Debian snapshot the lock was resolved against
    /// (`20261222T000000Z`), for the snapshot.debian.org fallback.
    pub(crate) snapshot: Option<String>,
    /// Packages, in the order of the file.
    pub(crate) packages: Vec<Locked>,
}

const ORIGINS: [&str; 3] = ["debian", "debian-security", "pgdg"];

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "pool file names are lowercase .deb"
)]
fn valid_path(p: &str) -> bool {
    p.starts_with("pool/")
        && p.ends_with(".deb")
        && !p.split('/').any(|c| c.is_empty() || c == "." || c == "..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+~/-".contains(&b))
}

/// Parses a lock: `#` comments, one `snapshot <timestamp>` line, then
/// `<origin> <pool path> <size> <sha256>` lines.
pub(crate) fn parse_lock(text: &str) -> Result<Lock> {
    let mut lock = Lock::default();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let bad = |what: &str| format!("lock line {}: {what}: {raw}", n + 1);
        match fields.as_slice() {
            ["snapshot", ts] => {
                if lock.snapshot.is_some() {
                    return Err(bad("second snapshot line").into());
                }
                if ts.len() != 16
                    || !ts.ends_with('Z')
                    || ts.as_bytes().get(8) != Some(&b'T')
                    || !ts
                        .bytes()
                        .enumerate()
                        .all(|(i, b)| i == 8 || i == 15 || b.is_ascii_digit())
                {
                    return Err(bad("snapshot timestamp YYYYMMDDTHHMMSSZ expected").into());
                }
                lock.snapshot = Some((*ts).to_owned());
            }
            [origin, path, size, sha256] => {
                if !ORIGINS.contains(origin) {
                    return Err(bad("unknown origin").into());
                }
                if !valid_path(path) {
                    return Err(bad("pool path expected").into());
                }
                let size = size.parse::<u64>().map_err(|_| bad("size"))?;
                if !is_hex64(sha256) {
                    return Err(bad("SHA-256 expected (64 lowercase hex digits)").into());
                }
                let entry = Locked {
                    origin: (*origin).to_owned(),
                    path: (*path).to_owned(),
                    size,
                    sha256: (*sha256).to_owned(),
                };
                if lock
                    .packages
                    .iter()
                    .any(|p| p.file_name() == entry.file_name())
                {
                    return Err(bad("same file name twice").into());
                }
                lock.packages.push(entry);
            }
            _ => return Err(bad("4 fields expected").into()),
        }
    }
    if lock.packages.is_empty() {
        return Err("lock: no package".into());
    }
    Ok(lock)
}

/// The URLs tried for a package, mirrors given on the command line first.
pub(crate) fn urls(
    entry: &Locked,
    snapshot: Option<&str>,
    mirrors: &[(String, String)],
) -> Vec<String> {
    let mut bases: Vec<String> = mirrors
        .iter()
        .filter(|(o, _)| *o == entry.origin)
        .map(|(_, u)| u.trim_end_matches('/').to_owned())
        .collect();
    match entry.origin.as_str() {
        "debian" | "debian-security" => {
            bases.push(format!("https://deb.debian.org/{}", entry.origin));
            if let Some(ts) = snapshot {
                bases.push(format!(
                    "https://snapshot.debian.org/archive/{}/{ts}",
                    entry.origin
                ));
            }
        }
        _ => {
            bases.push("https://apt.postgresql.org/pub/repos/apt".to_owned());
            bases.push("https://apt-archive.postgresql.org/pub/repos/apt".to_owned());
        }
    }
    bases
        .into_iter()
        .map(|b| format!("{b}/{}", entry.path))
        .collect()
}

/// The stanza of the `Packages` index for one package: its control fields,
/// then where it is and its digest.
pub(crate) fn stanza(control: &str, filename: &str, size: u64, sha256: &str) -> String {
    let mut out = String::new();
    for line in control.lines() {
        let field = line.split(':').next().unwrap_or("");
        // Fields that describe the file are ours, never the control's.
        if !line.starts_with([' ', '\t'])
            && matches!(field, "Filename" | "Size" | "SHA256" | "MD5sum")
        {
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    let _ = write!(
        out,
        "Filename: {filename}\nSize: {size}\nSHA256: {sha256}\n"
    );
    out
}

/// `(package, version)` of an Ostena package file name
/// (`ostena-core_1.0.0~rc.1_amd64.deb`).
pub(crate) fn ostena_deb(name: &str) -> Option<(&str, &str)> {
    let stem = name.strip_suffix("_amd64.deb")?;
    let (package, version) = stem.split_once('_')?;
    matches!(
        package,
        "ostena"
            | "ostena-core"
            | "ostena-agent"
            | "ostena-vault"
            | "ostena-appliance"
            | "ostena-appliance-boot"
    )
    .then_some((package, version))
}

fn sha256(path: &Path) -> Result<String> {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .map_err(|e| format!("cannot run sha256sum: {e}"))?;
    if !out.status.success() {
        return Err(format!("sha256sum {} failed", path.display()).into());
    }
    let text = String::from_utf8(out.stdout)?;
    let digest = text.split_whitespace().next().unwrap_or("").to_owned();
    if is_hex64(&digest) {
        Ok(digest)
    } else {
        Err(format!("sha256sum {}: unexpected output", path.display()).into())
    }
}

fn matches_lock(path: &Path, entry: &Locked) -> Result<bool> {
    Ok(fs::metadata(path).is_ok_and(|m| m.len() == entry.size) && sha256(path)? == entry.sha256)
}

/// Puts the package in the cache, from a mirror unless `offline`.
fn fetch(entry: &Locked, cache: &Path, urls: &[String], offline: bool) -> Result<PathBuf> {
    let target = cache.join(entry.file_name());
    if target.exists() {
        if matches_lock(&target, entry)? {
            return Ok(target);
        }
        fs::remove_file(&target)?;
        eprintln!(
            "bundle: {} in the cache differs from the lock, fetched again",
            entry.file_name()
        );
    }
    if offline {
        return Err(format!("{} missing from the cache (--offline)", entry.file_name()).into());
    }
    let partial = cache.join(format!("{}.partial", entry.file_name()));
    for url in urls {
        let _ = fs::remove_file(&partial);
        let status = Command::new("curl")
            .args([
                "-fsSL",
                "--retry",
                "3",
                "--proto",
                "=https",
                "--tlsv1.2",
                "-o",
            ])
            .arg(&partial)
            .arg(url)
            .status()
            .map_err(|e| format!("cannot run curl: {e}"))?;
        if !status.success() {
            eprintln!("bundle: {url}: {status}");
            continue;
        }
        if matches_lock(&partial, entry)? {
            fs::rename(&partial, &target)?;
            return Ok(target);
        }
        eprintln!("bundle: {url}: size or SHA-256 differs from the lock, refused");
    }
    let _ = fs::remove_file(&partial);
    Err(format!("{}: no mirror gave the locked file", entry.file_name()).into())
}

fn source_date_epoch() -> Result<String> {
    if let Ok(v) = std::env::var("SOURCE_DATE_EPOCH") {
        return Ok(v);
    }
    let out = Command::new("git")
        .args(["log", "-1", "--format=%ct"])
        .current_dir(workspace_root()?)
        .output()?;
    let text = String::from_utf8(out.stdout)?.trim().to_owned();
    if out.status.success() && !text.is_empty() {
        Ok(text)
    } else {
        Err("SOURCE_DATE_EPOCH not set and no git commit".into())
    }
}

fn control_of(deb: &Path) -> Result<String> {
    let out = Command::new("dpkg-deb")
        .arg("-f")
        .arg(deb)
        .output()
        .map_err(|e| format!("cannot run dpkg-deb: {e}"))?;
    if !out.status.success() {
        return Err(format!("dpkg-deb -f {} failed", deb.display()).into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

struct Options {
    debs: PathBuf,
    lock: PathBuf,
    cache: PathBuf,
    out: PathBuf,
    mirrors: Vec<(String, String)>,
    offline: bool,
}

fn options(args: &[String]) -> Result<Options> {
    let root = workspace_root()?;
    let mut o = Options {
        debs: PathBuf::new(),
        lock: root.join(DEFAULT_LOCK),
        cache: root.join("target/bundle-cache"),
        out: root.join("target/bundle"),
        mirrors: Vec::new(),
        offline: false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a}: value expected"))
        };
        match a.as_str() {
            "--debs" => o.debs = PathBuf::from(value()?),
            "--lock" => o.lock = PathBuf::from(value()?),
            "--cache" => o.cache = PathBuf::from(value()?),
            "--out" => o.out = PathBuf::from(value()?),
            "--mirror" => {
                let v = value()?;
                let (origin, url) = v
                    .split_once('=')
                    .filter(|(origin, url)| ORIGINS.contains(origin) && url.starts_with("https://"))
                    .ok_or("--mirror <debian|debian-security|pgdg>=https://…")?;
                o.mirrors.push((origin.to_owned(), url.to_owned()));
            }
            "--offline" => o.offline = true,
            other => return Err(format!("offline-bundle: unknown argument '{other}'").into()),
        }
    }
    if o.debs.as_os_str().is_empty() {
        return Err("offline-bundle: --debs <directory of the ostena .deb> required".into());
    }
    Ok(o)
}

/// Entry point of `cargo xtask offline-bundle`.
pub(crate) fn offline_bundle(args: &[String]) -> Result<()> {
    let o = options(args)?;
    let lock = parse_lock(
        &fs::read_to_string(&o.lock).map_err(|e| format!("{}: {e}", o.lock.display()))?,
    )?;
    let epoch = source_date_epoch()?;

    // Name of the bundle after `ostena-bundle-<version>-`.
    let flavour = o
        .lock
        .file_stem()
        .and_then(|n| n.to_str())
        .ok_or("--lock: name expected")?;

    let (mut ours, version) = ostena_packages(&o.debs)?;
    if !flavour.starts_with(APPLIANCE) {
        ours.retain(|(name, _)| !name.starts_with("ostena-appliance"));
    }

    fs::create_dir_all(&o.cache)?;
    let binary = ours
        .iter()
        .find(|(n, _)| ostena_deb(n).is_some_and(|(p, _)| p == "ostena"))
        .ok_or("ostena .deb expected")?;
    let serial = serial_of(&binary.1)?.unwrap_or_else(|| epoch.clone());
    let mut all: Vec<(String, PathBuf)> = ours;
    for entry in &lock.packages {
        let urls = urls(entry, lock.snapshot.as_deref(), &o.mirrors);
        all.push((
            entry.file_name().to_owned(),
            fetch(entry, &o.cache, &urls, o.offline)?,
        ));
    }
    all.sort();

    // A signed manifest takes no "~" in a name.
    let name = format!("ostena-bundle-{}-{flavour}", version.replace('~', "-"));
    let sums = stage(&o.out.join(&name), &all)?;
    let tar = o.out.join(format!("{name}.tar"));
    archive(&o.out, &name, &tar, &epoch)?;
    let digest = sha256(&tar)?;
    fs::write(
        o.out.join(format!("{name}.tar.sha256")),
        format!("{digest}  {name}.tar\n"),
    )?;
    fs::write(
        o.out.join(format!("{name}.update")),
        description(&version, &serial, &sums),
    )?;
    eprintln!(
        "bundle: {} packages ({} pinned by {}), SHA-256 {digest}",
        all.len(),
        lock.packages.len(),
        o.lock.display()
    );
    println!("{}", tar.display());
    Ok(())
}

/// The Ostena packages of `dir`, of one version. The vault is absent from the
/// versions that had none, and those of the appliance from a first bundle, from
/// which they are built (packaging/appliance/build-debs.sh). The witness of a pair (ADR-0041) is for a third
/// machine and needs packages that the lock does not hold.
fn ostena_packages(dir: &Path) -> Result<(Vec<(String, PathBuf)>, String)> {
    let mut ours: Vec<(String, PathBuf)> = Vec::new();
    let mut version: Option<String> = None;
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if let Some((_, v)) = ostena_deb(&name) {
            if version.as_deref().is_some_and(|known| known != v) {
                return Err(
                    format!("{}: Ostena packages of different versions", dir.display()).into(),
                );
            }
            version = Some(v.to_owned());
            ours.push((name, path));
        }
    }
    ours.sort();
    let mut names: Vec<&str> = ours
        .iter()
        .filter_map(|(n, _)| ostena_deb(n).map(|(p, _)| p))
        .filter(|p| *p != "ostena-vault" && !p.starts_with("ostena-appliance"))
        .collect();
    names.sort_unstable();
    if names != ["ostena", "ostena-agent", "ostena-core"] {
        return Err(format!(
            "{}: ostena, ostena-agent and ostena-core .deb expected, found {names:?}",
            dir.display()
        )
        .into());
    }
    Ok((ours, version.unwrap_or_default()))
}

/// `<bundle>.update`, read by `ostena update`: a test of ostena-cli holds
/// the same text.
fn description(version: &str, serial: &str, sums: &str) -> String {
    format!("ostena-update-v1\nversion: {version}\nserial: {serial}\nsums: {sums}\n")
}

/// The serial of a package `ostena`, from its `/usr/share/ostena/release`;
/// `None` for the versions before `ostena update`.
fn serial_of(deb: &Path) -> Result<Option<String>> {
    let mut data = Command::new("dpkg-deb")
        .arg("--fsys-tarfile")
        .arg(deb)
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run dpkg-deb: {e}"))?;
    let input = data.stdout.take().ok_or("dpkg-deb: no output")?;
    let out = Command::new("tar")
        .args(["-xOf", "-", "./usr/share/ostena/release"])
        .stdin(input)
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run tar: {e}"))?;
    data.wait()?;
    Ok(String::from_utf8(out.stdout)?
        .lines()
        .find_map(|l| l.strip_prefix("serial: "))
        .map(str::to_owned))
}

/// The directory of the bundle: packages, `Packages` index, guide,
/// `SHA256SUMS`, whose digest it returns.
fn stage(stage: &Path, all: &[(String, PathBuf)]) -> Result<String> {
    if stage.exists() {
        fs::remove_dir_all(stage)?;
    }
    let debs = stage.join("debs");
    fs::create_dir_all(&debs)?;
    let mut packages = String::new();
    for (file, src) in all {
        let dest = debs.join(file);
        fs::copy(src, &dest)?;
        let size = fs::metadata(&dest)?.len();
        let digest = sha256(&dest)?;
        if !packages.is_empty() {
            packages.push('\n');
        }
        packages.push_str(&stanza(
            &control_of(&dest)?,
            &format!("debs/{file}"),
            size,
            &digest,
        ));
    }
    fs::write(stage.join("Packages"), &packages)?;
    let docs = workspace_root()?.join("docs");
    let mut files: Vec<String> = vec!["Packages".to_owned()];
    for (guide, name) in GUIDES {
        let guide = docs.join(guide);
        if guide.exists() {
            fs::copy(&guide, stage.join(name))?;
            files.push(name.to_owned());
        }
    }
    // SHA256SUMS of every file, relative paths, sorted.
    files.extend(all.iter().map(|(f, _)| format!("debs/{f}")));
    files.sort();
    let mut sums = String::new();
    for f in &files {
        let _ = writeln!(sums, "{}  {f}", sha256(&stage.join(f))?);
    }
    fs::write(stage.join("SHA256SUMS"), sums)?;
    sha256(&stage.join("SHA256SUMS"))
}

/// Reproducible tar archive of `out/name`.
fn archive(out: &Path, name: &str, tar: &Path, epoch: &str) -> Result<()> {
    let status = Command::new("tar")
        .args([
            "--sort=name",
            "--format=gnu",
            &format!("--mtime=@{epoch}"),
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--mode=u=rwX,go=rX",
            "-cf",
        ])
        .arg(tar)
        .arg("-C")
        .arg(out)
        .arg(name)
        .status()
        .map_err(|e| format!("cannot run tar: {e}"))?;
    if !status.success() {
        return Err(format!("tar: {status}").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn a_lock_parses_and_refuses_what_it_should() {
        let text = format!(
            "# comment\nsnapshot 20261222T000000Z\n\
             pgdg pool/main/p/postgresql-16/postgresql-16_16.11-1.pgdg120+1_amd64.deb 123 {H}\n\
             debian pool/main/s/ssl-cert/ssl-cert_1.1.2_all.deb 9 {H} # trailing\n"
        );
        let lock = parse_lock(&text).unwrap();
        assert_eq!(lock.snapshot.as_deref(), Some("20261222T000000Z"));
        assert_eq!(lock.packages.len(), 2);
        assert_eq!(lock.packages[1].file_name(), "ssl-cert_1.1.2_all.deb");
        for bad in [
            format!("other pool/a/b.deb 1 {H}"),
            format!("debian pool/../etc/x.deb 1 {H}"),
            format!("debian /pool/x.deb 1 {H}"),
            format!("debian pool/x.tar 1 {H}"),
            format!("debian pool/x y.deb 1 {H}"),
            "debian pool/x.deb 1 ABC".to_owned(),
            format!("debian pool/x.deb -1 {H}"),
            format!("snapshot 2026\ndebian pool/x.deb 1 {H}"),
            format!("debian pool/a/x.deb 1 {H}\ndebian pool/b/x.deb 1 {H}"),
            String::new(),
        ] {
            assert!(parse_lock(&bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn urls_put_given_mirrors_first_then_the_fallbacks() {
        let e = Locked {
            origin: "debian".into(),
            path: "pool/main/s/ssl-cert/ssl-cert_1.1.2_all.deb".into(),
            size: 1,
            sha256: H.into(),
        };
        let mirrors = vec![
            (
                "debian".to_owned(),
                "https://miroir.local/debian/".to_owned(),
            ),
            ("pgdg".to_owned(), "https://miroir.local/pgdg".to_owned()),
        ];
        assert_eq!(
            urls(&e, Some("20261222T000000Z"), &mirrors),
            [
                "https://miroir.local/debian/pool/main/s/ssl-cert/ssl-cert_1.1.2_all.deb",
                "https://deb.debian.org/debian/pool/main/s/ssl-cert/ssl-cert_1.1.2_all.deb",
                "https://snapshot.debian.org/archive/debian/20261222T000000Z/pool/main/s/ssl-cert/ssl-cert_1.1.2_all.deb",
            ]
        );
        let p = Locked {
            origin: "pgdg".into(),
            ..e
        };
        assert_eq!(urls(&p, None, &[]).len(), 2);
        assert!(urls(&p, None, &[])[1].starts_with("https://apt-archive.postgresql.org/"));
    }

    #[test]
    fn the_stanza_takes_the_file_fields_from_the_bundle() {
        let control = "Package: ostena\nVersion: 1.0\nSize: 9\nDescription: x\n y\n .\n z\n\n";
        assert_eq!(
            stanza(control, "debs/ostena_1.0_amd64.deb", 42, H),
            format!(
                "Package: ostena\nVersion: 1.0\nDescription: x\n y\n .\n z\n\
                 Filename: debs/ostena_1.0_amd64.deb\nSize: 42\nSHA256: {H}\n"
            )
        );
    }

    #[test]
    fn the_description_is_the_one_ostena_update_reads() {
        assert_eq!(
            description("1.0.0~rc.1", "1766570000", H),
            format!("ostena-update-v1\nversion: 1.0.0~rc.1\nserial: 1766570000\nsums: {H}\n")
        );
    }

    #[test]
    fn ostena_packages_are_recognised_by_name() {
        assert_eq!(
            ostena_deb("ostena-core_1.0.0~rc.1_amd64.deb"),
            Some(("ostena-core", "1.0.0~rc.1"))
        );
        assert_eq!(
            ostena_deb("ostena_0.0.0_amd64.deb"),
            Some(("ostena", "0.0.0"))
        );
        assert_eq!(
            ostena_deb("ostena-vault_0.0.0_amd64.deb"),
            Some(("ostena-vault", "0.0.0"))
        );
        assert_eq!(
            ostena_deb("ostena-appliance-boot_0.0.0_amd64.deb"),
            Some(("ostena-appliance-boot", "0.0.0"))
        );
        assert_eq!(ostena_deb("ostena-witness_0.0.0_amd64.deb"), None);
        assert_eq!(ostena_deb("postgresql-16_16.1_amd64.deb"), None);
        assert_eq!(ostena_deb("ostena_0.0.0_arm64.deb"), None);
    }

    #[test]
    fn the_vault_enters_the_bundle_when_it_is_there() {
        let dir = std::env::temp_dir().join(format!("ostena-bundle-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let names = |dir: &Path| {
            ostena_packages(dir).map(|(all, _)| all.into_iter().map(|(n, _)| n).collect::<Vec<_>>())
        };
        let add = |name: &str| fs::write(dir.join(name), "").unwrap();
        add("ostena_1.0_amd64.deb");
        add("ostena-core_1.0_amd64.deb");
        assert!(names(&dir).is_err(), "without the agent");
        add("ostena-agent_1.0_amd64.deb");
        add("ostena-witness_1.0_amd64.deb");
        let before = names(&dir).unwrap();
        assert_eq!(before.len(), 3, "{before:?}");
        add("ostena-vault_1.0_amd64.deb");
        let all = names(&dir).unwrap();
        assert_eq!(all.len(), 4, "{all:?}");
        assert!(all.contains(&"ostena-vault_1.0_amd64.deb".to_owned()));
        add("ostena-vault_2.0_amd64.deb");
        assert!(names(&dir).is_err(), "two versions");
        fs::remove_dir_all(&dir).unwrap();
    }
}
