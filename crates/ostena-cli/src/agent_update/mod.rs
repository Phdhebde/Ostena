//! Update of the agent (ADR-0063): the signed file, checked against the
//! release keys this machine trusts, then installed by a process that is not
//! the agent, with the previous version put back if the new one fails.
//!
//! - [`follow`] is the agent's part: it downloads what the core offers and
//!   hands it over, without any right on its own program;
//! - [`engine`] is the installer's part, as root or SYSTEM, which believes
//!   nothing of what the agent hands over;
//! - `ostena agent update <file>` does the same without the portal.
//!
//! Every refusal has a stable code, `AGU-E…`; never renumber or reuse one.

use std::fs;
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ostena_common::config::Mode;
use ostena_crypto::agent_release::{self, Platform};
use ostena_crypto::hybrid::signature::VerifyingKey;
use ostena_crypto::release;
use ostena_crypto::release_key::{self, KeyUse, ReleaseKey};
use serde::{Deserialize, Serialize};

use crate::release::read_bounded;

#[cfg(target_os = "linux")]
mod debian;
mod engine;
pub(crate) mod follow;
mod run;
#[cfg(windows)]
mod windows;

pub(crate) use run::{RunArgs, run, update};

/// What the agent hands over, under its state directory.
const STAGED: &str = "update";
/// The head of the signed file there, written last.
const REQUEST: &str = "request";
/// What the installer says of its last run, in its own directory.
const RESULT: &str = "result.json";
/// Largest result file.
const MAX_RESULT_LEN: usize = 8 * 1024;

/// Stable error codes of the updates of the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Code {
    NoKey,
    BadKey,
    Signature,
    Description,
    Altered,
    NotNewer,
    Unsupported,
    NoPackage,
    InstallFailed,
    NotConnected,
    NotRestored,
    Io,
    Busy,
}

impl Code {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NoKey => "AGU-E001",
            Self::BadKey => "AGU-E002",
            Self::Signature => "AGU-E003",
            Self::Description => "AGU-E004",
            Self::Altered => "AGU-E005",
            Self::NotNewer => "AGU-E006",
            Self::Unsupported => "AGU-E007",
            Self::NoPackage => "AGU-E008",
            Self::InstallFailed => "AGU-E009",
            Self::NotConnected => "AGU-E010",
            Self::NotRestored => "AGU-E011",
            Self::Io => "AGU-E012",
            // AGU-E013 is the core's: no news of the machine.
            Self::Busy => "AGU-E014",
        }
    }
}

/// Why an update is refused, or failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[{}] {detail}", code.as_str())]
pub(crate) struct Failure {
    pub code: Code,
    pub detail: String,
}

impl Failure {
    fn new(code: Code, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> Failure + '_ {
    move |e| Failure::new(Code::Io, format!("{} : {e}", path.display()))
}

/// Version and serial of a build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Build {
    pub version: String,
    pub serial: u64,
}

impl std::fmt::Display for Build {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (série {})", self.version, self.serial)
    }
}

impl Build {
    /// Reads the file `release` of a package.
    fn parse(text: &str) -> Option<Self> {
        let mut lines = text.strip_suffix('\n')?.split('\n');
        let version = lines.next()?.strip_prefix("version: ")?;
        let serial = lines.next()?.strip_prefix("serial: ")?.parse().ok()?;
        (lines.next().is_none() && agent_release::is_version(version)).then(|| Self {
            version: version.to_owned(),
            serial,
        })
    }

    /// The build whose file `release` is `path`; `None` if there is none.
    fn read(path: &Path) -> Result<Option<Self>, Failure> {
        match fs::read_to_string(path) {
            Ok(text) => Self::parse(&text)
                .map(Some)
                .ok_or_else(|| Failure::new(Code::Io, format!("{} illisible", path.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(path)(e)),
        }
    }
}

/// The last run of the installer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Outcome {
    /// What was offered; absent when it could not be read.
    pub offered: Option<Build>,
    /// What was installed before.
    pub before: Option<Build>,
    /// `AGU-E…`; absent: installed.
    pub code: Option<String>,
    /// What went wrong, in French.
    pub detail: String,
    /// Unix seconds.
    pub finished_at: u64,
}

impl Outcome {
    /// The last one, if the installer has already run.
    pub(crate) fn last(config: &Path) -> Option<Self> {
        let bytes = read_bounded(&work_dir(config).join(RESULT), MAX_RESULT_LEN).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// One line in French.
    pub(crate) fn summary(&self) -> String {
        let offered = self
            .offered
            .as_ref()
            .map_or_else(|| "version inconnue".into(), Build::to_string);
        match &self.code {
            None => format!("{offered} installée"),
            Some(code) => format!("{offered} : [{code}] {}", self.detail),
        }
    }
}

/// Where the installer works and says what it did: only root, or SYSTEM and
/// the Administrators, write there; the agent reads it.
fn work_dir(config: &Path) -> PathBuf {
    if cfg!(windows) {
        config.parent().unwrap_or(Path::new(".")).join("updater")
    } else {
        PathBuf::from("/var/lib/ostena-agent-update")
    }
}

/// Where the agent leaves an update.
fn staged_dir(config: &Path) -> PathBuf {
    crate::setup::Layout::for_config(config).state.join(STAGED)
}

/// Where the program is installed: on Windows, that of this executable.
fn program_dir() -> PathBuf {
    if cfg!(windows) {
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
            .unwrap_or_default()
    } else {
        PathBuf::from("/usr/share/ostena")
    }
}

/// What is installed, from the package.
pub(crate) fn installed_build() -> Option<Build> {
    Build::read(&program_dir().join("release")).ok().flatten()
}

/// Whether `config` is one of a production machine: always, unless it says
/// otherwise.
fn is_production(config: &Path) -> bool {
    crate::agent::read(config).map_or(true, |c| c.mode != Mode::Development)
}

// ------------------------------------------------------------------- keys

/// The keys pinned on this machine, beside the configuration.
fn keys_dir(config: &Path) -> PathBuf {
    config
        .parent()
        .unwrap_or(Path::new("."))
        .join("release-keys")
}

fn read_key(path: &Path) -> Result<ReleaseKey, Failure> {
    let bad = |e: String| Failure::new(Code::BadKey, format!("clé {} : {e}", path.display()));
    let bytes = read_bounded(path, release_key::MAX_LINE_LEN).map_err(bad)?;
    let text = String::from_utf8(bytes).map_err(|_| bad("UTF-8 invalide".into()))?;
    ReleaseKey::from_text(&text).map_err(|e| bad(e.to_string()))
}

/// The pinned keys. One that is not usable is an error: ignored, it would
/// be missed at the next rotation only.
fn pinned(dir: &Path) -> Result<Vec<ReleaseKey>, Failure> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_error(dir)(e)),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry.map_err(io_error(dir))?.path();
        if path.extension().is_some_and(|e| e == "pub") {
            paths.push(path);
        }
    }
    paths.sort();
    paths
        .iter()
        .map(|path| {
            ostena_platform::permission_checker()
                .not_writable_by_others(path)
                .map_err(|e| Failure::new(Code::BadKey, format!("clé {} : {e}", path.display())))?;
            read_key(path)
        })
        .collect()
}

/// The keys that may sign an update of this machine: those delivered in the
/// binary and those pinned by an administrator.
fn trusted(config: &Path) -> Result<Vec<VerifyingKey>, Failure> {
    let mut keys = agent_release::published_keys()
        .map_err(|e| Failure::new(Code::BadKey, format!("clés du binaire : {e}")))?;
    keys.extend(pinned(&keys_dir(config))?);
    if is_production(config)
        && let Some(test) = keys.iter().find(|k| k.key_use() == KeyUse::Test)
    {
        return Err(Failure::new(
            Code::BadKey,
            format!(
                "clé de test {} refusée en production : elle ne prouve pas l'origine d'une version",
                release::hex(&test.kid())
            ),
        ));
    }
    if keys.is_empty() {
        return Err(Failure::new(
            Code::NoKey,
            "aucune clé de publication connue sur cette machine : `ostena agent trust-key` d'abord",
        ));
    }
    keys.sort_by_key(ReleaseKey::kid);
    keys.dedup_by_key(|k| k.kid());
    Ok(keys.iter().map(|k| k.key().clone()).collect())
}

/// `ostena agent trust-key`.
pub(crate) fn trust_key(config: &Path, public: &Path, fingerprint: Option<&str>) -> ExitCode {
    match try_trust_key(config, public, fingerprint) {
        Ok(text) => {
            let _ = writeln!(io::stdout(), "{text}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

fn fail(e: &Failure) -> ExitCode {
    let _ = writeln!(io::stderr(), "ostena agent : {e}");
    ExitCode::FAILURE
}

fn try_trust_key(
    config: &Path,
    public: &Path,
    fingerprint: Option<&str>,
) -> Result<String, Failure> {
    let key = read_key(public)?;
    let (kid, expected) = (release::hex(&key.kid()), release::hex(&key.fingerprint()));
    if key.key_use() == KeyUse::Test && is_production(config) {
        return Err(Failure::new(
            Code::BadKey,
            format!("clé de test {kid} refusée en production"),
        ));
    }
    let typed = if let Some(given) = fingerprint {
        given.to_owned()
    } else {
        let _ = write!(
            io::stderr(),
            "Empreinte SHA-256 de la clé, lue au procès-verbal : "
        );
        let mut line = String::new();
        io::stdin()
            .take(1024)
            .read_to_string(&mut line)
            .map_err(|e| Failure::new(Code::Io, e.to_string()))?;
        line
    };
    let typed: String = typed
        .chars()
        .filter(|c| !matches!(c, ' ' | ':' | '\r' | '\n'))
        .collect();
    if !typed.eq_ignore_ascii_case(&expected) {
        return Err(Failure::new(
            Code::BadKey,
            format!(
                "l'empreinte de {} est {expected}, pas celle donnée",
                public.display()
            ),
        ));
    }
    let dir = keys_dir(config);
    let keys = pinned(&dir)?;
    if keys.iter().any(|k| k.kid() == key.kid()) {
        return Ok(format!("Clé {kid} déjà acceptée."));
    }
    if keys.len() >= release::MAX_TRUSTED_KEYS {
        return Err(Failure::new(
            Code::BadKey,
            format!("{} clés déjà acceptées", keys.len()),
        ));
    }
    create_dir(&dir)?;
    let path = dir.join(format!("{kid}.pub"));
    write_new(&path, key.to_text().as_bytes())?;
    ostena_platform::permission_checker()
        .not_writable_by_others(&path)
        .map_err(|e| {
            let _ = fs::remove_file(&path);
            Failure::new(Code::BadKey, format!("{} : {e}", path.display()))
        })?;
    Ok(format!(
        "Clé {kid} ({}) acceptée pour les mises à jour de cet agent.\nEmpreinte : {expected}",
        key.key_use().as_str()
    ))
}

// ------------------------------------------------------------------ files

/// Creates `dir`, that everyone reads and only this account writes,
/// whatever the umask. On Windows, it inherits the rights of its parent.
fn create_dir(dir: &Path) -> Result<(), Failure> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o755);
    }
    builder.create(dir).map_err(io_error(dir))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(io_error(dir))?;
    }
    Ok(())
}

/// Creates a file that everyone reads and only this account writes.
fn create_file(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o644);
    }
    options.open(path)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    create_file(path)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            file.sync_all()
        })
        .map_err(io_error(path))
}

/// Replaces `path` as a whole.
fn replace(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let partial = path.with_extension("partial");
    let _ = fs::remove_file(&partial);
    write_new(&partial, bytes)?;
    fs::rename(&partial, path).map_err(io_error(path))
}

/// Empties `dir` by making it again.
fn renew_dir(dir: &Path) -> Result<(), Failure> {
    match fs::remove_dir_all(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error(dir)(e)),
    }
    create_dir(dir)
}

// ------------------------------------------------------------------ ready

/// Whether this machine can update its agent this way, for the core to know
/// before it orders anything.
pub(crate) fn ready(config: &Path) -> Result<Build, Failure> {
    let build = supported()?;
    trusted(config)?;
    Ok(build)
}

/// The agent is the one of a package, alone on its machine, with the
/// installer beside.
fn supported() -> Result<Build, Failure> {
    let refused = |why: &str| Err(Failure::new(Code::Unsupported, why));
    if Platform::own().is_none() {
        return refused("aucun paquet n'existe pour ce système");
    }
    let Some(build) = installed_build() else {
        return refused("cet agent n'a pas été installé par un paquet récent");
    };
    #[cfg(target_os = "linux")]
    if let Err(why) = debian::packaged() {
        return refused(&why);
    }
    if !ostena_platform::service::updater_installed() {
        return refused("l'installateur des mises à jour est absent : réinstallez le paquet");
    }
    Ok(build)
}

#[cfg(test)]
mod tests;
