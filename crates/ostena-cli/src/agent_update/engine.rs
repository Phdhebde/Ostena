//! The installer (ADR-0063, section 3): everything is checked again on
//! copies that only it can write, then the packages are installed, and the
//! previous ones put back if the agent does not come back.

use std::fmt::Write as _;
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};

use ostena_crypto::agent_release::{AgentReleaseError, Head, Package, Platform, Release};
use ostena_crypto::hybrid::signature::VerifyingKey;
use ostena_crypto::release;
use ostena_crypto::sha256::Hasher;

use super::{Build, Code, Failure, create_file, io_error, renew_dir};

/// The machine, as the installer sees it.
pub(super) trait Host {
    /// What is installed.
    fn installed(&self) -> Result<Build, Failure>;
    /// Keeps the installed packages in `dir`, ready to be put back.
    fn save(&self, dir: &Path) -> Result<Vec<PathBuf>, Failure>;
    /// Installs `packages`; the error is for the administrator.
    fn install(&self, packages: &[PathBuf]) -> Result<(), String>;
    /// Puts back what [`Host::save`] kept, whatever is there.
    fn restore(&self, saved: &[PathBuf]) -> Result<(), String>;
    /// Waits for the agent to run and to be connected to the core.
    fn healthy(&self) -> Result<(), String>;
    /// Says what is being done.
    fn say(&self, text: &str);
}

/// Checks the signature and what is offered, before any package is read.
pub(super) fn check(
    head: &Head,
    trusted: &[VerifyingKey],
    platform: Platform,
    installed: &Build,
) -> Result<Release, Failure> {
    let release = head.verify(trusted).map_err(|e| {
        let code = match e {
            AgentReleaseError::Release(_) | AgentReleaseError::Manifest(_) => Code::Signature,
            AgentReleaseError::Description(_) | AgentReleaseError::Malformed(_) => {
                Code::Description
            }
        };
        Failure::new(code, e.to_string())
    })?;
    let offered = release.description();
    if offered.packages_for(platform).next().is_none() {
        return Err(Failure::new(
            Code::NoPackage,
            format!("aucun paquet {} dans ce fichier", platform.as_str()),
        ));
    }
    if offered.serial() <= installed.serial {
        return Err(Failure::new(
            Code::NotNewer,
            format!(
                "la version {} (série {}) n'est pas plus récente que celle installée, {installed}",
                offered.version(),
                offered.serial()
            ),
        ));
    }
    Ok(release)
}

/// Copies one package while hashing it: what is installed is exactly what
/// was verified, even if the source changes meanwhile.
pub(super) fn copy_verified(
    package: &Package,
    digest: &[u8; 32],
    source: impl Read,
    to: &Path,
) -> Result<(), Failure> {
    let altered = |why: &str| Failure::new(Code::Altered, format!("{} : {why}", package.name));
    let mut file = create_file(to).map_err(io_error(to))?;
    let mut source = source.take(package.size);
    let mut hasher = Hasher::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        match source.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buffer[..n]);
                file.write_all(&buffer[..n]).map_err(io_error(to))?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(altered(&e.to_string())),
        }
    }
    if hasher.len() != package.size {
        return Err(altered("tronqué"));
    }
    if hasher.finish() != *digest {
        return Err(altered("empreinte différente de celle signée"));
    }
    file.sync_all().map_err(io_error(to))
}

/// Opens a package, given where it starts after the head.
pub(super) type Open<'a> = dyn FnMut(&Package, u64) -> io::Result<Box<dyn Read>> + 'a;

/// Installs `release`, or leaves the machine as it was.
pub(super) fn apply(
    host: &dyn Host,
    release: &Release,
    platform: Platform,
    open: &mut Open<'_>,
    work: &Path,
) -> Result<(), Failure> {
    let (staged, previous) = (work.join("new"), work.join("previous"));
    renew_dir(&staged)?;
    renew_dir(&previous)?;
    let mut packages = Vec::new();
    for (package, digest, start) in release.located() {
        if package.platform != platform {
            continue;
        }
        let source = open(package, start)
            .map_err(|e| Failure::new(Code::Altered, format!("{} : {e}", package.name)))?;
        // The name is one of a release (`release::check_name`): no path.
        let to = staged.join(&package.name);
        copy_verified(package, digest, source, &to)?;
        packages.push(to);
    }
    let before = host.installed()?;
    let saved = host.save(&previous)?;
    let offered = release.description();
    host.say(&format!(
        "installation de {} (série {}) à la place de {before}",
        offered.version(),
        offered.serial()
    ));
    let done = host
        .install(&packages)
        .map_err(|e| (Code::InstallFailed, e))
        .and_then(|()| match host.installed() {
            Ok(now) if now.serial == offered.serial() => Ok(()),
            Ok(now) => Err((
                Code::InstallFailed,
                format!("les paquets annoncent {now}, pas la série signée"),
            )),
            Err(e) => Err((Code::InstallFailed, e.detail)),
        })
        .and_then(|()| host.healthy().map_err(|e| (Code::NotConnected, e)));
    let Err((code, why)) = done else {
        host.say("agent relié au core : mise à jour terminée");
        let _ = std::fs::remove_dir_all(&previous);
        let _ = std::fs::remove_dir_all(&staged);
        return Ok(());
    };
    host.say(&format!("échec : {why} ; retour à {before}"));
    // What counts is the state of the machine, not what the tools say: a
    // package manager that was busy has changed nothing.
    let restored = host.restore(&saved);
    let back = host.installed().is_ok_and(|now| now == before);
    let healthy = host.healthy();
    let _ = std::fs::remove_dir_all(&staged);
    match (back, healthy) {
        (true, Ok(())) => {
            let _ = std::fs::remove_dir_all(&previous);
            Err(Failure::new(
                code,
                format!("{why}. La version précédente, {before}, est remise en service"),
            ))
        }
        (_, healthy) => {
            // The packages stay there, to be put back by hand.
            let mut detail =
                format!("{why}. La version précédente, {before}, n'est pas en service");
            for e in [restored.err(), healthy.err()].into_iter().flatten() {
                detail.push_str(" ; ");
                detail.push_str(&e);
            }
            let _ = write!(detail, ". Paquets précédents : {}", previous.display());
            Err(Failure::new(Code::NotRestored, detail))
        }
    }
}

/// `text` cut to `max` bytes, on a character.
pub(super) fn cut(text: &str, max: usize) -> &str {
    &text[..text.floor_char_boundary(max)]
}

#[cfg(target_os = "linux")]
/// The end of what a tool wrote, on one line, for a detail.
pub(super) fn tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let start = line.ceil_char_boundary(line.len().saturating_sub(400));
    line[start..].to_owned()
}

/// Reads the start of a signed file.
pub(super) fn read_head(source: impl Read) -> Result<(Head, usize), Failure> {
    let mut start = Vec::new();
    let max = u64::try_from(ostena_crypto::agent_release::MAX_HEAD_LEN).unwrap_or(u64::MAX);
    source
        .take(max)
        .read_to_end(&mut start)
        .map_err(|e| Failure::new(Code::Altered, e.to_string()))?;
    Head::decode(&start).map_err(|e| Failure::new(Code::Description, e.to_string()))
}

/// The identifier of the key that signed `head`, for the journal.
pub(super) fn signer(head: &Head) -> String {
    release::ReleaseSignature::from_text(&head.signature)
        .map_or_else(|_| "?".into(), |s| release::hex(&s.kid()))
}
