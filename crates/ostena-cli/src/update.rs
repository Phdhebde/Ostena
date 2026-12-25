//! `ostena update`: the offline bundle, checked against the release keys
//! pinned on this machine before anything of it is used (ADR-0017,
//! docs/guide-installation.md, « Mise à jour »).
//!
//! - `key` pins, lists and removes the release keys of this machine;
//! - `verify` checks a bundle and changes nothing;
//! - `open` checks a bundle, then unpacks it;
//! - `apt` checks an unpacked bundle again, every file, then runs `apt-get`
//!   on it alone: no source is left behind that APT would trust unchecked.
//!
//! # What is signed
//!
//! The manifest lists the archive and `<bundle>.update`, which gives the
//! version, a serial that only grows, and the SHA-256 of `SHA256SUMS`: the
//! archive is checked before it is unpacked, and the unpacked files at any
//! time after.
//!
//! Every refusal has a stable code, `UPD-E…`; never renumber or reuse one.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Subcommand};
use ostena_common::config::{LoggingConfig, Output};
use ostena_crypto::hybrid::signature::VerifyingKey;
use ostena_crypto::release::{self, MAX_MANIFEST_LEN, MAX_SIGNATURE_LEN, Manifest};
use ostena_crypto::release_key::{self, KeyUse, ReleaseKey};

use crate::release::{read_bounded, signature_path};

/// The pinned keys, one file per key.
const KEYS: &str = "etc/ostena/release-keys";
/// Every configuration that may say `mode`.
const CONFIGS: [&str; 4] = [
    "etc/ostena/core.toml",
    "etc/ostena/ostena.toml",
    "etc/ostena/vault.toml",
    "etc/ostena/witness.toml",
];
/// What was pinned, unpacked, installed or refused on this machine.
const HISTORY: &str = "var/lib/ostena-update";
/// Version and serial of the installed package `ostena`.
const INSTALLED: &str = "usr/share/ostena/release";
/// The signed manifest, once in an unpacked bundle.
const MANIFEST: &str = "ostena-release.manifest";
/// The description of the bundle, there too.
const DESCRIPTION: &str = "ostena-release.update";
const SUMS: &str = "SHA256SUMS";
/// First line of `<bundle>.update`, written by `cargo xtask offline-bundle`.
const DESCRIPTION_HEADER: &str = "ostena-update-v1";
const MAX_DESCRIPTION_LEN: usize = 1024;
const MAX_SUMS_LEN: usize = 256 * 1024;

/// `ostena update`.
#[derive(Debug, Subcommand)]
pub(crate) enum UpdateCommand {
    /// The release keys pinned on this machine.
    Key {
        #[command(subcommand)]
        command: UpdateKeyCommand,
    },
    /// Check a bundle against the pinned keys and the installed version;
    /// nothing is changed.
    Verify(Bundle),
    /// Check a bundle, then unpack it.
    Open {
        #[command(flatten)]
        bundle: Bundle,
        /// Directory to create.
        #[arg(long)]
        to: PathBuf,
    },
    /// Check every file of an unpacked bundle, then run `apt-get update` and
    /// `apt-get <ARGS>` on this bundle alone.
    Apt {
        /// The unpacked bundle.
        dir: PathBuf,
        #[command(flatten)]
        rollback: Rollback,
        #[command(flatten)]
        machine: Machine,
        /// Arguments of `apt-get`, after `--`.
        #[arg(last = true, required = true)]
        args: Vec<OsString>,
    },
    /// Hand the service of a pair without a witness over to the other node.
    Pair {
        #[command(subcommand)]
        command: crate::update_pair::PairUpdateCommand,
    },
}

#[derive(Debug, Args)]
pub(crate) struct Bundle {
    /// The manifest, beside its signature, the archive and its description.
    manifest: PathBuf,
    #[command(flatten)]
    rollback: Rollback,
    #[command(flatten)]
    machine: Machine,
}

#[derive(Debug, Args)]
pub(crate) struct Rollback {
    /// Accept a version older than the installed one, for this reason,
    /// which is logged.
    #[arg(long, value_name = "REASON")]
    allow_rollback: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct Machine {
    /// Root of the system to act on.
    #[arg(long, default_value = "/")]
    root: PathBuf,
}

#[derive(Debug, Subcommand)]
pub(crate) enum UpdateKeyCommand {
    /// Pin a release key: its fingerprint, read from a trusted source, or
    /// the approval of a key already pinned.
    Add {
        /// Public key file, from `ostena release key new`.
        public: PathBuf,
        /// SHA-256 of the key; asked if neither is given.
        #[arg(long, conflicts_with = "approval")]
        fingerprint: Option<String>,
        /// Approval by a pinned key (`ostena release key approve`).
        #[arg(long)]
        approval: Option<PathBuf>,
        #[command(flatten)]
        machine: Machine,
    },
    /// List the pinned keys.
    List {
        #[command(flatten)]
        machine: Machine,
    },
    /// Remove a pinned key. The last one is never removed.
    Remove {
        /// Its identifier, 16 hexadecimal digits.
        kid: String,
        #[command(flatten)]
        machine: Machine,
    },
}

/// Why an update is refused.
#[derive(Debug, thiserror::Error)]
pub(crate) enum UpdateError {
    #[error(
        "[UPD-E001] aucune clé de publication épinglée dans {0} : `ostena update key add` d'abord"
    )]
    NoKey(String),
    #[error("[UPD-E002] clé de publication {0} : {1}")]
    BadKey(String, String),
    #[error(
        "[UPD-E003] clé de test {0} refusée en production : elle ne prouve pas l'origine d'une \
         version"
    )]
    TestKey(String),
    #[error("[UPD-E004] manifeste refusé : {0}")]
    Manifest(String),
    #[error("[UPD-E005] description de la version refusée : {0}")]
    Description(String),
    #[error("[UPD-E006] {0} : absent, tronqué ou modifié ; rien n'est installé")]
    Altered(String),
    #[error(
        "[UPD-E007] version {offered} (série {serial}) plus ancienne que l'installée, {installed} \
         ; pour un retour arrière voulu : --allow-rollback \"motif\""
    )]
    Older {
        offered: String,
        serial: u64,
        installed: String,
    },
    #[error("[UPD-E008] bundle non déballé : {0}")]
    Unpack(String),
    #[error("[UPD-E009] {0} : accessible en écriture à un autre compte")]
    Writable(String),
    #[error("[UPD-E010] clé non épinglée : {0}")]
    NotPinned(String),
    #[error("[UPD-E011] {0}")]
    Io(String),
}

type Result<T> = std::result::Result<T, UpdateError>;

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> UpdateError + '_ {
    move |e| UpdateError::Io(format!("{} : {e}", path.display()))
}

fn say(text: &str) {
    let _ = writeln!(io::stdout(), "{text}");
}

/// `ostena update …`.
pub(crate) fn main(command: UpdateCommand) -> ExitCode {
    // journald and syslog, whichever reads it: the configuration of this
    // machine may be the one of another version.
    let socket = PathBuf::from("/dev/log");
    if socket.exists() {
        let _ = ostena_common::logging::init(&LoggingConfig {
            outputs: vec![Output::SyslogUnix { path: socket }],
            ..LoggingConfig::default()
        });
    }
    let done = match command {
        UpdateCommand::Key { command } => key(command),
        UpdateCommand::Verify(bundle) => verify(&bundle).map(|()| ExitCode::SUCCESS),
        UpdateCommand::Open { bundle, to } => open(&bundle, &to).map(|()| ExitCode::SUCCESS),
        UpdateCommand::Apt {
            dir,
            rollback,
            machine,
            args,
        } => apt(&dir, &rollback, &machine.root, &args),
        UpdateCommand::Pair { command } => return crate::update_pair::main(command),
    };
    done.unwrap_or_else(|e| {
        tracing::warn!(event = "update.refused", "{e}");
        let _ = writeln!(io::stderr(), "ostena update : {e}");
        ExitCode::FAILURE
    })
}

// ------------------------------------------------------------ this machine

/// Appends one line to the history of this machine, and logs it. An action
/// that cannot be recorded is not done.
fn record(root: &Path, event: &str, fields: &[(&str, &str)]) -> Result<()> {
    let dir = root.join(HISTORY);
    let path = dir.join("history.jsonl");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut line = serde_json::Map::new();
    line.insert("time".into(), now.into());
    line.insert("event".into(), event.into());
    for (name, value) in fields {
        line.insert((*name).into(), (*value).into());
    }
    let line = serde_json::Value::Object(line).to_string();
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(io_error(&dir))?;
    fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| {
            file.write_all(format!("{line}\n").as_bytes())?;
            file.sync_all()
        })
        .map_err(io_error(&path))?;
    tracing::warn!(event, detail = %line);
    Ok(())
}

/// Whether this machine is in production: always, unless it has
/// configurations of Ostena and every one of them says otherwise.
fn is_production(root: &Path) -> bool {
    let modes: Vec<Option<String>> = CONFIGS
        .iter()
        .map(|name| root.join(name))
        .filter(|path| path.exists())
        .map(|path| {
            let table: toml::Table = fs::read_to_string(path).ok()?.parse().ok()?;
            Some(table.get("mode")?.as_str()?.to_owned())
        })
        .collect();
    modes.is_empty() || modes.iter().any(|m| m.as_deref() != Some("development"))
}

fn read_key(path: &Path) -> Result<ReleaseKey> {
    let bad = |e: String| UpdateError::BadKey(path.display().to_string(), e);
    let bytes = read_bounded(path, release_key::MAX_LINE_LEN).map_err(bad)?;
    let text = String::from_utf8(bytes).map_err(|_| bad("UTF-8 invalide".into()))?;
    ReleaseKey::from_text(&text).map_err(|e| bad(e.to_string()))
}

/// The pinned keys, with their files. One that is not usable is an error:
/// ignored, it would be missed at the next rotation only.
fn pinned(root: &Path) -> Result<Vec<(PathBuf, ReleaseKey)>> {
    let dir = root.join(KEYS);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_error(&dir)(e)),
    };
    let mut keys = Vec::new();
    for entry in entries {
        let path = entry.map_err(io_error(&dir))?.path();
        if path.extension().is_some_and(|e| e == "pub") {
            private(&path)?;
            keys.push((path.clone(), read_key(&path)?));
        }
    }
    if !keys.is_empty() {
        private(&dir)?;
    }
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(keys)
}

/// The keys that may sign an update of this machine.
fn trusted(root: &Path) -> Result<Vec<VerifyingKey>> {
    let keys = pinned(root)?;
    if keys.is_empty() {
        return Err(UpdateError::NoKey(root.join(KEYS).display().to_string()));
    }
    if is_production(root)
        && let Some((_, test)) = keys.iter().find(|(_, k)| k.key_use() == KeyUse::Test)
    {
        return Err(UpdateError::TestKey(release::hex(&test.kid())));
    }
    Ok(keys.iter().map(|(_, k)| k.key().clone()).collect())
}

fn own_uid() -> Result<u32> {
    let path = Path::new("/proc/self");
    Ok(fs::metadata(path).map_err(io_error(path))?.uid())
}

/// Refuses what another account than this one, or root, can change.
fn private(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path).map_err(io_error(path))?;
    let own = own_uid()?;
    if meta.is_symlink() || (meta.uid() != own && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
        return Err(UpdateError::Writable(path.display().to_string()));
    }
    Ok(())
}

/// Refuses a directory that another account can replace by another one: each
/// directory above, `dir` included, must be one that only this account, or
/// root, can write, or a sticky one, as `/tmp`. `dir` is canonical.
fn sheltered(dir: &Path) -> Result<()> {
    let own = own_uid()?;
    for above in dir.ancestors() {
        let meta = fs::symlink_metadata(above).map_err(io_error(above))?;
        let shared = meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0;
        if !meta.is_dir() || (meta.uid() != own && meta.uid() != 0) || shared {
            return Err(UpdateError::Writable(above.display().to_string()));
        }
    }
    Ok(())
}

/// Creates a file that `private` accepts, whatever the umask of the caller.
fn place(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

// ------------------------------------------------------------------- keys

fn normalized(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .filter(|c| !matches!(c, ' ' | ':' | '\n' | '\r'))
        .collect::<String>()
        .to_ascii_lowercase()
}

fn key(command: UpdateKeyCommand) -> Result<ExitCode> {
    match command {
        UpdateKeyCommand::Add {
            public,
            fingerprint,
            approval,
            machine,
        } => key_add(
            &public,
            fingerprint.as_deref(),
            approval.as_deref(),
            &machine.root,
        )?,
        UpdateKeyCommand::List { machine } => {
            for (path, key) in pinned(&machine.root)? {
                say(&format!(
                    "{}  {}  {}  {}",
                    release::hex(&key.kid()),
                    key.key_use().as_str(),
                    release::hex(&key.fingerprint()),
                    path.display()
                ));
            }
        }
        UpdateKeyCommand::Remove { kid, machine } => {
            let keys = pinned(&machine.root)?;
            let (path, _) = keys
                .iter()
                .find(|(_, k)| release::hex(&k.kid()) == normalized(&kid))
                .ok_or_else(|| UpdateError::Io(format!("aucune clé {kid} épinglée")))?;
            if keys.len() == 1 {
                return Err(UpdateError::Io(format!(
                    "{kid} est la seule clé épinglée : épinglez d'abord la suivante"
                )));
            }
            record(
                &machine.root,
                "update.key_removed",
                &[("kid", &normalized(&kid))],
            )?;
            fs::remove_file(path).map_err(io_error(path))?;
            say(&format!("Clé {kid} retirée."));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn key_add(
    public: &Path,
    fingerprint: Option<&str>,
    approval: Option<&Path>,
    root: &Path,
) -> Result<()> {
    let key = read_key(public)?;
    let kid = release::hex(&key.kid());
    if key.key_use() == KeyUse::Test && is_production(root) {
        return Err(UpdateError::TestKey(kid));
    }
    let keys = pinned(root)?;
    let by = if let Some(approval) = approval {
        let refused = |e: String| UpdateError::NotPinned(format!("{} : {e}", approval.display()));
        let text = read_bounded(approval, release_key::MAX_LINE_LEN)
            .and_then(|b| String::from_utf8(b).map_err(|_| "UTF-8 invalide".into()))
            .map_err(refused)?;
        let known: Vec<ReleaseKey> = keys.iter().map(|(_, k)| k.clone()).collect();
        let signer = release_key::verify_endorsement(&text, &key, &known)
            .map_err(|e| refused(e.to_string()))?;
        release::hex(&signer.kid())
    } else {
        let typed = if let Some(given) = fingerprint {
            given.to_owned()
        } else {
            let _ = write!(
                io::stderr(),
                "Empreinte SHA-256 de la clé, lue au procès-verbal : "
            );
            let mut line = String::new();
            io::stdin()
                .read_line(&mut line)
                .map_err(|e| UpdateError::Io(e.to_string()))?;
            line
        };
        if normalized(&typed) != release::hex(&key.fingerprint()) {
            return Err(UpdateError::NotPinned(format!(
                "l'empreinte de {} est {}, pas celle donnée",
                public.display(),
                release::hex(&key.fingerprint())
            )));
        }
        "fingerprint".to_owned()
    };
    if keys.iter().any(|(_, k)| k.kid() == key.kid()) {
        say(&format!("Clé {kid} déjà épinglée."));
        return Ok(());
    }
    if keys.len() >= release::MAX_TRUSTED_KEYS {
        return Err(UpdateError::NotPinned(format!(
            "{} clés déjà épinglées",
            keys.len()
        )));
    }
    let dir = root.join(KEYS);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&dir)
        .map_err(io_error(&dir))?;
    record(
        root,
        "update.key_added",
        &[
            ("kid", &kid),
            ("use", key.key_use().as_str()),
            ("accepted_by", &by),
        ],
    )?;
    let path = dir.join(format!("{kid}.pub"));
    place(&path, key.to_text().as_bytes()).map_err(io_error(&path))?;
    say(&format!(
        "Clé {kid} ({}) épinglée. Empreinte : {}",
        key.key_use().as_str(),
        release::hex(&key.fingerprint())
    ));
    Ok(())
}

// ----------------------------------------------------------------- bundle

/// `<bundle>.update`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Description {
    version: String,
    /// Time of the commit it is built from: it only grows.
    serial: u64,
    /// SHA-256 of `SHA256SUMS`.
    sums: String,
}

/// A Debian version, without what a shell or a terminal would interpret.
fn is_version(text: &str) -> bool {
    text.len() <= 64
        && text.starts_with(|c: char| c.is_ascii_digit())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+~-".contains(&b))
}

fn fields<const N: usize>(text: &str, names: [&str; N]) -> Option<[String; N]> {
    let mut lines = text.strip_suffix('\n')?.split('\n');
    let mut out = [const { String::new() }; N];
    for (value, name) in out.iter_mut().zip(names) {
        lines
            .next()?
            .strip_prefix(name)?
            .strip_prefix(": ")?
            .clone_into(value);
    }
    lines.next().is_none().then_some(out)
}

fn serial_of(text: &str) -> Option<u64> {
    let serial: u64 = text.parse().ok()?;
    (serial.to_string() == text).then_some(serial)
}

fn is_digest(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Description {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let bad = |e: &str| UpdateError::Description(e.into());
        let text = std::str::from_utf8(bytes).map_err(|_| bad("UTF-8 invalide"))?;
        let text = text
            .strip_prefix(DESCRIPTION_HEADER)
            .and_then(|t| t.strip_prefix('\n'))
            .ok_or_else(|| bad("format inconnu"))?;
        let [version, serial, sums] = fields(text, ["version", "serial", "sums"])
            .ok_or_else(|| bad("version, serial et sums attendus"))?;
        let serial = serial_of(&serial).ok_or_else(|| bad("série illisible"))?;
        if !is_version(&version) || !is_digest(&sums) {
            return Err(bad("version ou empreinte illisible"));
        }
        Ok(Self {
            version,
            serial,
            sums,
        })
    }
}

/// What is installed: its version, and its serial from the first signed
/// version on.
fn installed(root: &Path) -> Result<Option<(String, Option<u64>)>> {
    let path = root.join(INSTALLED);
    match fs::read_to_string(&path) {
        Ok(text) => {
            let read = fields(&text, ["version", "serial"])
                .and_then(|[version, serial]| Some((version, Some(serial_of(&serial)?))));
            return read
                .map(Some)
                .ok_or_else(|| UpdateError::Io(format!("{} illisible", path.display())));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error(&path)(e)),
    }
    let out = Command::new("dpkg-query")
        .arg("--admindir")
        .arg(root.join("var/lib/dpkg"))
        .args(["-W", "-f", "${Version}", "ostena"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| UpdateError::Io(format!("dpkg-query : {e}")))?;
    let version = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    Ok((out.status.success() && !version.is_empty()).then_some((version, None)))
}

/// Refuses a version older than the installed one, unless asked for.
fn not_older(offered: &Description, rollback: &Rollback, root: &Path) -> Result<()> {
    let Some((version, serial)) = installed(root)? else {
        return Ok(());
    };
    let compared = Command::new("dpkg")
        .args(["--compare-versions", &offered.version, "lt", &version])
        .status()
        .map_err(|e| UpdateError::Io(format!("dpkg : {e}")))?;
    let older = match compared.code() {
        Some(0) => true,
        Some(1) => serial.is_some_and(|s| offered.serial < s),
        _ => return Err(UpdateError::Io("dpkg --compare-versions en échec".into())),
    };
    if !older {
        return Ok(());
    }
    match rollback.allow_rollback.as_deref().map(str::trim) {
        Some(reason) if !reason.is_empty() => record(
            root,
            "update.rollback_allowed",
            &[
                ("from", &version),
                ("to", &offered.version),
                ("reason", reason),
            ],
        ),
        _ => Err(UpdateError::Older {
            offered: offered.version.clone(),
            serial: offered.serial,
            installed: version,
        }),
    }
}

/// A manifest whose signature is verified, with what was read.
struct Signed {
    manifest: Manifest,
    bytes: Vec<u8>,
    signature: String,
}

impl Signed {
    fn read(path: &Path, root: &Path) -> Result<Self> {
        // Before anything of the bundle is read.
        let keys = trusted(root)?;
        let refused = UpdateError::Manifest;
        let bytes = read_bounded(path, MAX_MANIFEST_LEN).map_err(refused)?;
        let signature = String::from_utf8(
            read_bounded(&signature_path(path), MAX_SIGNATURE_LEN).map_err(refused)?,
        )
        .map_err(|_| refused("signature : UTF-8 invalide".into()))?;
        let manifest =
            release::verify(&bytes, &signature, &keys).map_err(|e| refused(e.to_string()))?;
        Ok(Self {
            manifest,
            bytes,
            signature,
        })
    }

    /// The name and the digest of its only file that ends with `suffix`.
    fn one(&self, suffix: &str) -> Result<(&str, &[u8; 32])> {
        let mut found = self
            .manifest
            .entries()
            .iter()
            .filter(|e| e.name().ends_with(suffix));
        match (found.next(), found.next()) {
            (Some(entry), None) => Ok((entry.name(), entry.digest())),
            _ => Err(UpdateError::Manifest(format!(
                "un fichier *{suffix} et un seul attendu : ce n'est pas celui d'un bundle"
            ))),
        }
    }

    /// The description, read from `path`.
    fn description(&self, path: &Path) -> Result<(Description, Vec<u8>)> {
        let altered = || UpdateError::Altered(path.display().to_string());
        let (_, digest) = self.one(".update")?;
        let bytes = read_bounded(path, MAX_DESCRIPTION_LEN).map_err(|_| altered())?;
        if ostena_crypto::sha256::digest(&bytes) != *digest {
            return Err(altered());
        }
        Ok((Description::parse(&bytes)?, bytes))
    }
}

/// A bundle whose every file is verified.
struct Verified {
    signed: Signed,
    description: Description,
    description_bytes: Vec<u8>,
    archive: PathBuf,
    digest: [u8; 32],
}

fn check(bundle: &Bundle) -> Result<Verified> {
    let root = &bundle.machine.root;
    let signed = Signed::read(&bundle.manifest, root)?;
    let dir = bundle.manifest.parent().unwrap_or(Path::new(""));
    let (name, _) = signed.one(".update")?;
    let (description, description_bytes) = signed.description(&dir.join(name))?;
    let (name, digest) = signed.one(".tar")?;
    let (archive, digest) = (dir.join(name), *digest);
    let found = File::open(&archive).and_then(release::digest_reader);
    if found.ok() != Some(digest) {
        return Err(UpdateError::Altered(archive.display().to_string()));
    }
    not_older(&description, &bundle.rollback, root)?;
    Ok(Verified {
        signed,
        description,
        description_bytes,
        archive,
        digest,
    })
}

fn verify(bundle: &Bundle) -> Result<()> {
    let verified = check(bundle)?;
    say(&format!(
        "Bundle vérifié : version {}, série {}.",
        verified.description.version, verified.description.serial
    ));
    Ok(())
}

/// Hashes what goes through it.
struct Tee<R, W> {
    from: R,
    to: W,
}

impl<R: Read, W: io::Write> Read for Tee<R, W> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.from.read(buffer)?;
        self.to.write_all(&buffer[..read])?;
        Ok(read)
    }
}

fn open(bundle: &Bundle, to: &Path) -> Result<()> {
    let verified = check(bundle)?;
    let parent = match to.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent).map_err(io_error(parent))?;
    sheltered(&parent)?;
    let name = to
        .file_name()
        .ok_or_else(|| UpdateError::Unpack(format!("{} : nom attendu", to.display())))?;
    let to = &parent.join(name);
    // Beside its place until it is whole.
    let partial = crate::pair::beside(to, ".partiel");
    for path in [to, &partial] {
        if path.symlink_metadata().is_ok() {
            return Err(UpdateError::Unpack(format!(
                "{} existe déjà",
                path.display()
            )));
        }
    }
    // Closed to the others while it is not verified: the archive may have
    // been changed since its check, and root unpacks it.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&partial)
        .map_err(io_error(&partial))?;
    let done = unpack(&verified, &partial)
        .and_then(|()| check_dir(&partial, &bundle.machine.root).map(drop))
        .and_then(|()| {
            // apt reads it under its own account.
            fs::set_permissions(&partial, fs::Permissions::from_mode(0o755))
                .map_err(io_error(&partial))
        })
        .and_then(|()| {
            record(
                &bundle.machine.root,
                "update.opened",
                &[
                    ("version", &verified.description.version),
                    ("serial", &verified.description.serial.to_string()),
                ],
            )
        })
        .and_then(|()| fs::rename(&partial, to).map_err(io_error(to)));
    if done.is_err() {
        let _ = fs::remove_dir_all(&partial);
    }
    done?;
    say(&format!(
        "Bundle vérifié et déballé dans {} : version {}, série {}.",
        to.display(),
        verified.description.version,
        verified.description.serial
    ));
    Ok(())
}

fn unpack(verified: &Verified, dir: &Path) -> Result<()> {
    let failed = |e: String| UpdateError::Unpack(e);
    let mut tar = Command::new("tar")
        .args([
            "-x",
            "-f",
            "-",
            "--strip-components=1",
            "--no-same-owner",
            "-C",
        ])
        .arg(dir)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| failed(format!("tar : {e}")))?;
    let archive = File::open(&verified.archive).map_err(io_error(&verified.archive))?;
    let input = tar
        .stdin
        .take()
        .ok_or_else(|| failed("tar : entrée absente".into()))?;
    // What tar reads is what was verified, even if the file changes.
    let read = release::digest_reader(Tee {
        from: archive,
        to: input,
    });
    let status = tar.wait().map_err(|e| failed(format!("tar : {e}")))?;
    if !status.success() {
        return Err(failed(format!("tar : {status}")));
    }
    if read.map_err(|e| failed(format!("tar : {e}")))? != verified.digest {
        return Err(UpdateError::Altered(verified.archive.display().to_string()));
    }
    for (name, bytes) in [
        (MANIFEST.into(), &verified.signed.bytes[..]),
        (
            signature_path(Path::new(MANIFEST)),
            verified.signed.signature.as_bytes(),
        ),
        (PathBuf::from(DESCRIPTION), &verified.description_bytes),
    ] {
        let path = dir.join(name);
        place(&path, bytes).map_err(io_error(&path))?;
    }
    Ok(())
}

/// The digests of `SHA256SUMS`, by path.
fn sums(text: &str) -> Option<BTreeMap<PathBuf, String>> {
    text.lines()
        .map(|line| {
            let (digest, name) = line.split_once("  ")?;
            is_digest(digest).then(|| (PathBuf::from(name), digest.to_owned()))
        })
        .collect()
}

/// Checks an unpacked bundle: the signature, then that every file is one of
/// the version, unchanged, and that nobody else can change it.
fn check_dir(dir: &Path, root: &Path) -> Result<Description> {
    private(dir)?;
    let signed = Signed::read(&dir.join(MANIFEST), root)?;
    let (description, _) = signed.description(&dir.join(DESCRIPTION))?;
    let path = dir.join(SUMS);
    let altered = |path: &Path| UpdateError::Altered(path.display().to_string());
    let bytes = read_bounded(&path, MAX_SUMS_LEN).map_err(|_| altered(&path))?;
    if release::hex(&ostena_crypto::sha256::digest(&bytes)) != description.sums {
        return Err(altered(&path));
    }
    let mut expected = std::str::from_utf8(&bytes)
        .ok()
        .and_then(sums)
        .ok_or_else(|| altered(&path))?;
    let own = [
        PathBuf::from(MANIFEST),
        signature_path(Path::new(MANIFEST)),
        PathBuf::from(DESCRIPTION),
        PathBuf::from(SUMS),
    ];
    let mut left = vec![dir.to_path_buf()];
    while let Some(current) = left.pop() {
        for entry in fs::read_dir(&current).map_err(io_error(&current))? {
            let path = entry.map_err(io_error(&current))?.path();
            private(&path)?;
            if path.is_dir() {
                left.push(path);
                continue;
            }
            let name = path.strip_prefix(dir).unwrap_or(&path);
            if own.iter().any(|o| o == name) {
                continue;
            }
            // One that no version has is refused as well.
            let digest = expected.remove(name).ok_or_else(|| altered(&path))?;
            let found = File::open(&path).and_then(release::digest_reader);
            if found.map(|d| release::hex(&d)).ok() != Some(digest) {
                return Err(altered(&path));
            }
        }
    }
    match expected.keys().next() {
        Some(missing) => Err(altered(&dir.join(missing))),
        None => Ok(description),
    }
}

// -------------------------------------------------------------------- apt

fn apt(dir: &Path, rollback: &Rollback, root: &Path, args: &[OsString]) -> Result<ExitCode> {
    let dir = fs::canonicalize(dir).map_err(io_error(dir))?;
    // apt reads it again, later, by its name.
    sheltered(&dir)?;
    let description = check_dir(&dir, root)?;
    not_older(&description, rollback, root)?;
    let shown = dir
        .to_str()
        .filter(|d| {
            d.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        })
        .ok_or_else(|| UpdateError::Io("chemin du bundle : caractère inattendu".into()))?;
    let run = root.join("run");
    let own = run.join(format!("ostena-update-{}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o755)
        .create(&own)
        .map_err(io_error(&own))?;
    let done = run_apt(&own.join("bundle.list"), shown, &description, root, args);
    let _ = fs::remove_dir_all(&own);
    done
}

fn run_apt(
    list: &Path,
    dir: &str,
    description: &Description,
    root: &Path,
    args: &[OsString],
) -> Result<ExitCode> {
    // APT cannot check our signature: every file was, just now, and this
    // source is gone with this command.
    let line = format!("deb [trusted=yes] file:{dir} ./\n");
    place(list, line.as_bytes()).map_err(io_error(list))?;
    let mut source = OsString::from("Dir::Etc::sourcelist=");
    source.push(list);
    let line = args.iter().fold(String::new(), |mut line, arg| {
        let _ = write!(line, "{} ", arg.to_string_lossy());
        line
    });
    for args in [&[OsString::from("update")][..], args] {
        let mut command = Command::new("apt-get");
        command
            .arg("-o")
            .arg(&source)
            .args(["-o", "Dir::Etc::sourceparts=-"])
            .args(args);
        if std::env::var_os("DEBIAN_FRONTEND").is_none() {
            command.env("DEBIAN_FRONTEND", "noninteractive");
        }
        let status = command
            .status()
            .map_err(|e| UpdateError::Io(format!("apt-get : {e}")))?;
        if !status.success() {
            record(
                root,
                "update.apt_failed",
                &[
                    ("version", &description.version),
                    ("arguments", line.trim_end()),
                ],
            )?;
            return Ok(ExitCode::from(
                status
                    .code()
                    .and_then(|c| u8::try_from(c).ok())
                    .unwrap_or(1),
            ));
        }
    }
    record(
        root,
        "update.apt_done",
        &[
            ("version", &description.version),
            ("arguments", line.trim_end()),
        ],
    )?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// As `cargo xtask offline-bundle` writes it (its tests hold the same).
    const TEXT: &str = "ostena-update-v1\nversion: 1.0.0~rc.1\nserial: 1766570000\nsums: \
         0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";

    #[test]
    fn a_description_is_read_strictly() {
        let read = Description::parse(TEXT.as_bytes()).unwrap();
        assert_eq!(
            (read.version.as_str(), read.serial),
            ("1.0.0~rc.1", 1_766_570_000)
        );
        for (from, to) in [
            ("v1", "v2"),
            ("1.0.0", "x"),
            ("1.0.0", "1 0"),
            ("serial: 1", "serial: +1"),
            ("serial: 1", "serial: 01"),
            ("cdef\n", "cdeg\n"),
            ("cdef\n", "cdef"),
            ("cdef\n", "cdef\nautre: 1\n"),
            ("version: 1.0.0~rc.1\n", ""),
        ] {
            let text = TEXT.replacen(from, to, 1);
            assert_ne!(text, TEXT);
            assert!(Description::parse(text.as_bytes()).is_err(), "{text}");
        }
    }

    proptest! {
        #[test]
        fn no_description_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = Description::parse(&bytes);
            let _ = Description::parse(&[TEXT.as_bytes(), &bytes].concat());
        }
    }
}
