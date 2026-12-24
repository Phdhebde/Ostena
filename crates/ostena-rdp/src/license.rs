//! The RDS client access licence ([MS-RDPELE], REG-RDP-06, ADR-0042
//! section 8): kept by the agent, one per farm, and presented at the next
//! connection.
//!
//! A host of a farm issues a licence to a *device*: a client name and a
//! hardware identifier, which the agent derives from its own key and the
//! target ([`crate::profile::client_identity`]), the same on every host of
//! the farm. Without the licence, each session would ask for another one.
//!
//! - [`Licenses`] is the cache of **one connection**: it presents the
//!   licence kept, captures the one issued, and tells whether the server
//!   refused.
//! - [`LicenseFiles`] keeps them: one private file per farm, sealed by a
//!   HMAC under the key of the agent, bounded in size and in number.
//! - [`SessionLicense`] is the rule of a session: a licence refused is
//!   dropped, and the connection made again **once** without it.
//!
//! A licence is an optimisation, never an authorisation: a file that is
//! missing, unreadable, altered or of another farm counts as no licence,
//! and a file that cannot be written loses only the licence. The licence is
//! never logged: its `Debug` gives its size only, and the connector, which
//! traces the PDUs that carry it, is silenced while it handles them
//! ([`silenced`]).

use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use ironrdp_connector::{ConnectorResult, LicenseCache};
use ironrdp_pdu::rdp::server_license::LicenseInformation;
use ostena_crypto::hmac::{HmacKey, TAG_LEN};
use ostena_platform::private_file::{self, Reader};

use crate::error::RdpError;
use crate::profile::to_hex;

/// Largest licence kept, in bytes. Those of Windows Server hold a chain of
/// certificates, a few KiB.
pub const MAX_LICENSE: usize = 16 * 1024;
/// Longest scope, company name or product identifier, in bytes.
pub const MAX_FIELD: usize = 1024;
/// Most files kept by an agent; beyond, the oldest leaves.
pub const MAX_FILES: usize = 256;
/// Longest wait for each answer of a server to which a licence was
/// presented: one that hangs on it must not use up the delay of the
/// session.
pub(crate) const ANSWER_DELAY: Duration = Duration::from_secs(4);

/// Head of a file, with the version of its format.
const MAGIC: &[u8; 8] = b"OSTRDSL\x01";
/// Largest file: head, tag, version, four lengths and the fields.
const MAX_FILE: usize = MAGIC.len() + TAG_LEN + 4 + 4 * 4 + 3 * MAX_FIELD + MAX_LICENSE;
const EXTENSION: &str = "lic";
const TEMPORARY: &str = "new";

/// A licence issued by a server, with what tells which server takes it.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredLicense {
    version: u32,
    scope: String,
    company_name: String,
    product_id: String,
    license: Vec<u8>,
}

impl std::fmt::Debug for StoredLicense {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredLicense")
            .field("bytes", &self.license.len())
            .finish_non_exhaustive()
    }
}

/// A field without the nul characters some servers leave at its end.
fn trimmed(text: &str) -> &str {
    text.trim_end_matches('\0')
}

impl StoredLicense {
    /// The licence of `info`, received from a server; `None` if it is empty
    /// or out of bounds, and then not kept.
    pub fn from_issued(info: &LicenseInformation) -> Option<Self> {
        let new = Self {
            version: info.version,
            scope: trimmed(&info.scope).to_owned(),
            company_name: trimmed(&info.company_name).to_owned(),
            product_id: trimmed(&info.product_id).to_owned(),
            license: info.license_info.clone(),
        };
        new.in_bounds().then_some(new)
    }

    fn in_bounds(&self) -> bool {
        (1..=MAX_LICENSE).contains(&self.license.len())
            && [&self.scope, &self.company_name, &self.product_id]
                .iter()
                .all(|f| f.len() <= MAX_FIELD && !f.chars().any(char::is_control))
    }

    /// Whether the server that asks with `info` takes this licence. The
    /// version is not compared: a server upgrades an older licence.
    fn answers(&self, info: &LicenseInformation) -> bool {
        self.scope == trimmed(&info.scope)
            && self.company_name == trimmed(&info.company_name)
            && self.product_id == trimmed(&info.product_id)
    }

    /// The body of a file: the version, then each field after its length,
    /// little endian.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.version.to_le_bytes().to_vec();
        for field in [
            self.scope.as_bytes(),
            self.company_name.as_bytes(),
            self.product_id.as_bytes(),
            &self.license,
        ] {
            // Bounded by `in_bounds`.
            let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    /// Reads the body of a file, whole and within the bounds.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        fn word(rest: &mut &[u8]) -> Option<u32> {
            let (head, tail) = rest.split_first_chunk::<4>()?;
            *rest = tail;
            Some(u32::from_le_bytes(*head))
        }
        fn field<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
            let len = usize::try_from(word(rest)?).ok()?;
            let (head, tail) = rest.split_at_checked(len)?;
            *rest = tail;
            Some(head)
        }
        fn text(rest: &mut &[u8]) -> Option<String> {
            Some(std::str::from_utf8(field(rest)?).ok()?.to_owned())
        }
        let mut rest = bytes;
        let read = Self {
            version: word(&mut rest)?,
            scope: text(&mut rest)?,
            company_name: text(&mut rest)?,
            product_id: text(&mut rest)?,
            license: field(&mut rest)?.to_vec(),
        };
        (rest.is_empty() && read.in_bounds()).then_some(read)
    }
}

/// What the licensing of one connection did.
#[derive(Debug, Default)]
struct Outcome {
    presented: bool,
    refused: bool,
    out_of_bounds: bool,
    issued: Option<StoredLicense>,
}

/// The licence cache of one connection: presents the licence kept, captures
/// a new one.
#[derive(Debug, Default)]
pub struct Licenses {
    stored: Option<StoredLicense>,
    outcome: Mutex<Outcome>,
}

impl Licenses {
    /// A cache presenting `stored`.
    pub fn new(stored: Option<StoredLicense>) -> Arc<Self> {
        Arc::new(Self {
            stored,
            outcome: Mutex::default(),
        })
    }

    fn outcome(&self) -> std::sync::MutexGuard<'_, Outcome> {
        self.outcome.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The licence issued by the target during this connection, if any.
    pub fn issued(&self) -> Option<StoredLicense> {
        self.outcome().issued.clone()
    }

    /// Whether the licence kept was sent to the server.
    pub fn presented(&self) -> bool {
        self.outcome().presented
    }

    /// Whether the server answered it with an error, rather than nothing.
    pub fn refused(&self) -> bool {
        self.outcome().refused
    }

    pub(crate) fn mark_refused(&self) {
        let mut outcome = self.outcome();
        outcome.refused = outcome.presented;
    }
}

impl LicenseCache for Licenses {
    fn get_license(&self, info: LicenseInformation) -> ConnectorResult<Option<Vec<u8>>> {
        let found = self.stored.as_ref().filter(|s| s.answers(&info));
        if found.is_some() {
            self.outcome().presented = true;
        }
        Ok(found.map(|s| s.license.clone()))
    }

    fn store_license(&self, info: LicenseInformation) -> ConnectorResult<()> {
        let issued = StoredLicense::from_issued(&info);
        let mut outcome = self.outcome();
        outcome.out_of_bounds = issued.is_none();
        outcome.issued = issued;
        Ok(())
    }
}

/// Runs `step`, a step of the connector on a licensing PDU, without its
/// traces: at the levels `debug` and `trace` they hold the licence and the
/// keys that protect it. Its errors are returned, and logged by the driver.
/// (`tracing` may then disable for good an event first met here: only
/// traces of the connector are.)
pub(crate) fn silenced<T>(step: impl FnOnce() -> T) -> T {
    tracing::dispatcher::with_default(&tracing::Dispatch::none(), step)
}

/// The licences an agent keeps: one private file per farm.
///
/// The name of a file is a HMAC of the farm, and its content is sealed with
/// that name of farm: the directory reveals no target, and a file altered,
/// or moved from another farm or another agent, is recognised.
pub struct LicenseFiles {
    dir: PathBuf,
    key: HmacKey,
    /// One change at a time.
    writing: Mutex<()>,
}

impl std::fmt::Debug for LicenseFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LicenseFiles")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl LicenseFiles {
    /// The files of `dir`, created with the first licence, under the key of
    /// the client identity: another key is another device, for which these
    /// licences are worth nothing.
    pub fn new(dir: PathBuf, key: HmacKey) -> Self {
        Self {
            dir,
            key,
            writing: Mutex::new(()),
        }
    }

    fn path(&self, farm: &str) -> PathBuf {
        let tag = self
            .key
            .tag(&[b"ostena-rdp-license-name\0", farm.as_bytes()]);
        self.dir.join(format!("{}.{EXTENSION}", to_hex(&tag[..16])))
    }

    fn seal(&self, farm: &str, body: &[u8]) -> [u8; TAG_LEN] {
        self.key
            .tag(&[b"ostena-rdp-license\0", MAGIC, farm.as_bytes(), b"\0", body])
    }

    /// Reads the file of `farm`: `Ok(None)` without one, an error with why
    /// it is not used.
    fn read(&self, farm: &str) -> Result<Option<StoredLicense>, String> {
        let path = self.path(farm);
        // Before opening it: a pipe would block.
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Err("pas un fichier ordinaire".into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        }
        let mut bytes = Vec::new();
        let limit = u64::try_from(MAX_FILE).unwrap_or(u64::MAX);
        fs::File::open(&path)
            .and_then(|f| f.take(limit.saturating_add(1)).read_to_end(&mut bytes))
            .map_err(|e| e.to_string())?;
        if bytes.len() > MAX_FILE {
            return Err("taille hors bornes".into());
        }
        bytes
            .strip_prefix(MAGIC)
            .and_then(|sealed| sealed.split_first_chunk::<TAG_LEN>())
            .filter(|(tag, body)| {
                ostena_crypto::constant_time_eq(&self.seal(farm, body), tag.as_slice())
            })
            .and_then(|(_, body)| StoredLicense::decode(body))
            .map(Some)
            .ok_or_else(|| "contenu altéré, ou d'une autre ferme ou d'un autre agent".into())
    }

    /// The licence kept for `farm`; a file that cannot be used counts as
    /// none, and is logged.
    pub fn load(&self, farm: &str) -> Option<StoredLicense> {
        self.read(farm).unwrap_or_else(|why| {
            tracing::warn!(
                event = "rdp.license_file_ignored",
                file = %self.path(farm).display(),
                "licence RDS conservée inutilisable, la session s'en passe : {why}"
            );
            None
        })
    }

    /// Keeps `license` for `farm`, in place of the previous one.
    ///
    /// # Errors
    ///
    /// The file cannot be written; the previous one stays.
    pub fn save(&self, farm: &str, license: &StoredLicense) -> io::Result<()> {
        let _one = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        create_private_dir(&self.dir)?;
        let path = self.path(farm);
        self.make_room(&path)?;
        let body = license.encode();
        let tag = self.seal(farm, &body);
        write_atomically(&path, &[&MAGIC[..], &tag, &body].concat())
    }

    /// Removes the licence of `farm` if it is still `license`: another
    /// session may have kept a newer one meanwhile. Tells whether it did.
    ///
    /// # Errors
    ///
    /// The file cannot be removed.
    pub fn forget(&self, farm: &str, license: &StoredLicense) -> io::Result<bool> {
        let _one = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        if self.read(farm).ok().flatten().as_ref() != Some(license) {
            return Ok(false);
        }
        fs::remove_file(self.path(farm))?;
        Ok(true)
    }

    /// Removes the oldest files until `path` fits in [`MAX_FILES`].
    fn make_room(&self, path: &Path) -> io::Result<()> {
        let mut others: Vec<(SystemTime, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let other = entry.path();
            if other != path && other.extension().is_some_and(|e| e == EXTENSION) {
                let written = entry.metadata().and_then(|m| m.modified());
                others.push((written.unwrap_or(SystemTime::UNIX_EPOCH), other));
            }
        }
        let excess = (others.len() + 1).saturating_sub(MAX_FILES);
        others.sort_unstable();
        for (_, oldest) in others.into_iter().take(excess) {
            fs::remove_file(oldest)?;
        }
        Ok(())
    }
}

/// Creates the directory of the files. On Windows it inherits the rights of
/// the state directory; each file has its own in any case.
fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Replaces `path` by a private file: the old content or the new one after
/// an interruption, never a part.
fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension(TEMPORARY);
    // Left by an interruption.
    match fs::remove_file(&temporary) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    private_file::create(&temporary, bytes, Reader::CurrentProcess)
        .and_then(|()| fs::rename(&temporary, path))
        .inspect_err(|_| {
            let _ = fs::remove_file(&temporary);
        })
}

/// The licence of one session, from host to host of its farm.
pub(crate) struct SessionLicense {
    files: Option<Arc<LicenseFiles>>,
    farm: String,
    label: String,
    /// What the next connection presents.
    kept: Option<StoredLicense>,
    /// Presented without an answer: dropped once a connection without it
    /// gets through, since the network may be the cause.
    suspect: Option<StoredLicense>,
    /// The connection was made again without licence: none is presented any
    /// more in this session.
    retried: bool,
    issued: bool,
    presented: bool,
}

impl SessionLicense {
    /// Reads the licence kept for `farm`, the target of the session.
    pub(crate) async fn load(
        files: Option<Arc<LicenseFiles>>,
        farm: String,
        label: String,
    ) -> Self {
        let kept = match files.clone() {
            Some(files) => {
                let farm = farm.clone();
                tokio::task::spawn_blocking(move || files.load(&farm))
                    .await
                    .ok()
                    .flatten()
            }
            None => None,
        };
        Self {
            files,
            farm,
            label,
            kept,
            suspect: None,
            retried: false,
            issued: false,
            presented: false,
        }
    }

    /// The cache of the next connection.
    pub(crate) fn next(&self) -> Arc<Licenses> {
        Licenses::new(self.kept.clone())
    }

    /// Whether a licence was issued, and one presented, in this session.
    pub(crate) fn used(&self) -> (bool, bool) {
        (self.issued, self.presented)
    }

    /// Draws the consequences of a connection that ended with `error`, or
    /// got through the licensing. True when it must be made again, without
    /// licence.
    pub(crate) fn settle(&mut self, licenses: &Licenses, error: Option<&RdpError>) -> bool {
        self.presented |= licenses.presented();
        if licenses.outcome().out_of_bounds {
            self.not_kept("licence vide ou hors bornes");
        }
        if let Some(issued) = licenses.issued() {
            self.issued = true;
            if !self.retried {
                self.kept = Some(issued.clone());
            }
            self.keep(issued);
        }
        match error {
            None => {
                if let Some(suspect) = self.suspect.take() {
                    self.drop_file(suspect);
                }
                false
            }
            Some(RdpError::License(why)) if licenses.presented() && !self.retried => {
                self.retried = true;
                tracing::warn!(
                    event = "rdp.license_refused",
                    target = self.label,
                    answered = licenses.refused(),
                    "licence RDS conservée refusée par la cible, nouvelle connexion sans elle : \
                     {why}"
                );
                if let Some(kept) = self.kept.take() {
                    if licenses.refused() {
                        self.drop_file(kept);
                    } else {
                        self.suspect = Some(kept);
                    }
                }
                true
            }
            Some(_) => false,
        }
    }

    fn not_kept(&self, why: &str) {
        not_kept(&self.label, why);
    }

    /// Written aside: a slow disk does not hold the session.
    fn keep(&self, license: StoredLicense) {
        let Some(files) = self.files.clone() else {
            return;
        };
        let (farm, label) = (self.farm.clone(), self.label.clone());
        tokio::task::spawn_blocking(move || match files.save(&farm, &license) {
            Ok(()) => tracing::info!(
                event = "rdp.license_kept",
                target = label,
                "licence RDS délivrée par la cible, conservée pour sa ferme"
            ),
            Err(e) => not_kept(&label, &e.to_string()),
        });
    }

    fn drop_file(&self, license: StoredLicense) {
        let Some(files) = self.files.clone() else {
            return;
        };
        let (farm, label) = (self.farm.clone(), self.label.clone());
        tokio::task::spawn_blocking(move || match files.forget(&farm, &license) {
            Ok(true) => tracing::info!(
                event = "rdp.license_dropped",
                target = label,
                "licence RDS refusée supprimée"
            ),
            Ok(false) => {}
            Err(e) => tracing::warn!(
                event = "rdp.license_drop_failed",
                target = label,
                "licence RDS refusée non supprimée : {e}"
            ),
        });
    }
}

fn not_kept(label: &str, why: &str) {
    tracing::warn!(
        event = "rdp.license_not_kept",
        target = label,
        "licence RDS délivrée par la cible non conservée : {why}"
    );
}

#[cfg(test)]
mod tests;
