//! The local socket of the vault, for `ostena vault …` (ADR-0038, section
//! 2): on the pattern of `ostena_platform::control`, for one Linux service
//! account, with larger messages and a separate frame for what is secret.
//!
//! The socket (0600) is in a directory of the service account (0700). The
//! server accepts root and its own account only (`SO_PEERCRED`); the client
//! checks the owner of the socket and of its directory before it sends
//! anything.
//!
//! A message is a JSON part then a secret part, each a 4-byte big-endian
//! length and its bytes. Shares and passwords travel in the secret part
//! only: they never go through a JSON parser, whose buffers are not erased.

use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ostena_common::secret::SecretBytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroizing;

use crate::checkout::CheckoutAction;
use crate::error::VaultError;
use crate::id::Id;
use crate::journal::export::Position;
use crate::peers::Invited;
use crate::rotation::RotationAction;
use crate::sheet::Scope;
use crate::ssh::replacement::SshCaAction;
use crate::vault::Purpose;

/// Largest JSON part of a request.
const MAX_REQUEST: usize = 64 * 1024;
/// Largest JSON part of an answer.
const MAX_ANSWER: usize = 512 * 1024;
/// Largest secret part.
const MAX_SECRET_PART: usize = 8 * 1024;
/// Time given to a caller to send its request, and to take the answer.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// A command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    /// State of the vault.
    Status {},
    /// Create the vault.
    Init {
        /// Shares to make.
        shares: u8,
        /// Shares needed.
        threshold: u8,
        /// Make again a vault never unsealed.
        restart: bool,
    },
    /// One share, in the secret part.
    Share {
        /// What it is given for.
        purpose: Purpose,
    },
    /// Erase the shares given so far.
    CancelEntry {},
    /// Erase the keys from memory.
    Seal {},
    /// Give up a change of custodians not confirmed.
    RekeyCancel {},
    /// Create a sheet; its value in the secret part.
    SecretCreate {
        /// The sheet.
        scope: Scope,
    },
    /// Add a version, in the secret part.
    SecretVersion {
        /// Sheet.
        id: Id,
    },
    /// Disable a sheet.
    SecretDisable {
        /// Sheet.
        id: Id,
    },
    /// Show a sheet, without any value.
    SecretShow {
        /// Sheet.
        id: Id,
    },
    /// One page of sheets.
    SecretList {
        /// Last identifier of the page before.
        after: Option<Id>,
    },
    /// Check every sheet and every version.
    SecretCheck {},
    /// Show the authority that the SSH targets trust.
    SshAuthority {},
    /// Replace it.
    SshCa {
        /// What to do.
        action: SshCaAction,
    },
    /// Act on the clients of the vault.
    Peer {
        /// What to do.
        action: PeerAction,
    },
    /// Act on the rotations.
    Rotation {
        /// What to do.
        action: RotationAction,
    },
    /// Whether a password may be shown to a person.
    Checkout {
        /// What.
        action: CheckoutAction,
    },
    /// Last head and public key of the journal.
    JournalStatus {},
    /// Record an export of the journal and say what it holds.
    JournalExport {
        /// Only what follows this head.
        from_head: Option<u64>,
        /// The directory of the names is read with it.
        #[serde(default)]
        names: bool,
    },
    /// One page of that export.
    JournalPage {
        /// Last item of the page before.
        after: Position,
        /// End of the export.
        through: Position,
    },
    /// One page of the directory of names of that export (ADR-0036).
    JournalNames {
        /// First record of the export.
        first_seq: u64,
        /// Its last record.
        last_seq: u64,
        /// The last reference of the page before.
        after: Option<String>,
    },
    /// Sign the journal with a hybrid key from now on (ADR-0044).
    JournalUpgradeKey {},
    /// Accept a break of the journal.
    JournalAcknowledge {
        /// First record in cause.
        first_seq: u64,
    },
}

/// What an administrator does to the clients of the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PeerAction {
    /// Make a pairing token, in the secret part of the answer.
    Invite {
        /// Whom it is for.
        whom: Invited,
        /// Name shown in the lists.
        label: String,
    },
    /// Validate a core.
    Confirm {
        /// The core.
        id: Id,
        /// Fingerprint of its grant keys, read on the core.
        fingerprint: String,
    },
    /// Say from where an agent opens its SSH sessions.
    Addresses {
        /// The agent.
        id: Id,
        /// Addresses and networks, in place of the former ones.
        addresses: Vec<String>,
    },
    /// Refuse a client from now on.
    Revoke {
        /// The client.
        id: Id,
    },
    /// One page of clients.
    List {
        /// Last identifier of the page before.
        after: Option<Id>,
    },
}

/// An answer: a JSON value, and shares to show once (one per line).
pub struct Answer {
    /// The result.
    pub value: Value,
    /// The secret part, often empty.
    pub secret: SecretBytes,
}

impl Answer {
    /// An answer without secret part.
    pub fn new(value: Value) -> Self {
        Self {
            value,
            secret: SecretBytes::from(Vec::new()),
        }
    }
}

/// What travels back: the result, or the error as shown to the operator.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
enum Envelope {
    Ok(Value),
    Error(String),
}

fn failed(what: impl std::fmt::Display, e: impl std::fmt::Display) -> VaultError {
    VaultError::Control(format!("{what} : {e}"))
}

async fn write(stream: &mut UnixStream, json: &[u8], secret: &SecretBytes) -> io::Result<()> {
    let len = |n: usize| {
        u32::try_from(n)
            .map(u32::to_be_bytes)
            .map_err(io::Error::other)
    };
    // SECRET-EXPOSURE: sent to the other end of the local socket.
    #[expect(clippy::disallowed_methods)]
    let secret = secret.expose_secret();
    stream.write_all(&len(json.len())?).await?;
    stream.write_all(json).await?;
    stream.write_all(&len(secret.len())?).await?;
    stream.write_all(secret).await?;
    stream.flush().await
}

async fn read_part(stream: &mut UnixStream, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let len = stream.read_u32().await? as usize;
    if len > max {
        return Err(io::Error::other("message trop long"));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn read(stream: &mut UnixStream, max: usize) -> io::Result<(Vec<u8>, SecretBytes)> {
    let json = read_part(stream, max).await?.to_vec();
    let mut secret = read_part(stream, MAX_SECRET_PART).await?;
    Ok((json, SecretBytes::from(std::mem::take(&mut *secret))))
}

/// Effective uid, from the owner of `/proc/self` (no FFI).
fn euid() -> io::Result<u32> {
    std::fs::metadata("/proc/self").map(|m| m.uid())
}

/// Uid of `account`, from `/etc/passwd`.
fn uid_of(account: &str) -> Option<u32> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next() == Some(account)).then(|| fields.nth(1)?.parse().ok())?
    })
}

/// The server side.
#[derive(Debug)]
pub struct Listener {
    socket: UnixListener,
    path: PathBuf,
    euid: u32,
}

/// A caller, root or the service account.
pub struct Caller {
    stream: UnixStream,
    /// Its uid, for the journal.
    pub uid: u32,
}

impl Listener {
    /// Binds the socket; creates its directory (0700) if needed.
    ///
    /// # Errors
    ///
    /// [`VaultError::Control`]: directory open to others or to another
    /// account, another service listening, I/O error.
    pub fn bind(path: &Path) -> Result<Self, VaultError> {
        let shown = path.display();
        let euid = euid().map_err(|e| failed(&shown, e))?;
        let dir = path
            .parent()
            .ok_or_else(|| failed(&shown, "sans dossier"))?;
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| failed(dir.display(), e))?;
        }
        let meta = std::fs::metadata(dir).map_err(|e| failed(dir.display(), e))?;
        if meta.mode() & 0o077 != 0 || meta.uid() != euid {
            return Err(failed(
                dir.display(),
                "doit appartenir au compte du service, en mode 0700",
            ));
        }
        if path.exists() {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(failed(&shown, "un autre service du coffre écoute déjà"));
            }
            std::fs::remove_file(path).map_err(|e| failed(&shown, e))?;
        }
        let listener = UnixListener::bind(path).map_err(|e| failed(&shown, e))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| failed(&shown, e))?;
        Ok(Self {
            socket: listener,
            path: path.to_path_buf(),
            euid,
        })
    }

    /// The next caller allowed; another uid is dropped and logged.
    ///
    /// # Errors
    ///
    /// [`VaultError::Control`].
    pub async fn accept(&self) -> Result<Caller, VaultError> {
        loop {
            let (stream, _) = self
                .socket
                .accept()
                .await
                .map_err(|e| failed("connexion", e))?;
            let uid = stream
                .peer_cred()
                .map_err(|e| failed("identité de l'appelant", e))?
                .uid();
            if uid == 0 || uid == self.euid {
                return Ok(Caller { stream, uid });
            }
            tracing::warn!(event = "vault.control_denied", uid, "appelant refusé");
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Caller {
    /// Reads the request and its secret part.
    ///
    /// # Errors
    ///
    /// [`VaultError::Control`]: malformed, too long or too slow.
    pub async fn request(&mut self) -> Result<(Request, SecretBytes), VaultError> {
        let (json, secret) = tokio::time::timeout(IO_TIMEOUT, read(&mut self.stream, MAX_REQUEST))
            .await
            .map_err(|_| failed("lecture", "délai dépassé"))?
            .map_err(|e| failed("lecture", e))?;
        // The parser may quote the input: its message is not repeated.
        let request = serde_json::from_slice(&json)
            .map_err(|e| failed("requête invalide", format!("colonne {}", e.column())))?;
        Ok((request, secret))
    }

    /// Sends the answer.
    ///
    /// # Errors
    ///
    /// [`VaultError::Control`].
    pub async fn answer(mut self, result: Result<Answer, VaultError>) -> Result<(), VaultError> {
        let (envelope, secret) = match result {
            Ok(answer) => (Envelope::Ok(answer.value), answer.secret),
            Err(e) => (
                Envelope::Error(e.to_string()),
                SecretBytes::from(Vec::new()),
            ),
        };
        let json = serde_json::to_vec(&envelope).map_err(|e| failed("réponse", e))?;
        tokio::time::timeout(IO_TIMEOUT, write(&mut self.stream, &json, &secret))
            .await
            .map_err(|_| failed("écriture", "délai dépassé"))?
            .map_err(|e| failed("écriture", e))
    }
}

/// Why a command failed, on the side of the command line.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The service refused it: its message, code included.
    #[error("{0}")]
    Refused(String),
    /// It did not reach the service, or its answer was lost.
    #[error("{0}")]
    Channel(#[from] VaultError),
}

/// Sends `request` to the service whose account is `service`, and waits for
/// its answer.
///
/// # Errors
///
/// [`CallError`].
pub async fn call(
    path: &Path,
    service: &str,
    request: &Request,
    secret: &SecretBytes,
) -> Result<Answer, CallError> {
    let mut stream = connect(path, service).await?;
    let json = serde_json::to_vec(request).map_err(|e| failed("requête", e))?;
    write(&mut stream, &json, secret)
        .await
        .map_err(|e| failed("écriture", e))?;
    // No delay: a check of the whole vault takes the time it takes.
    let (json, secret) = read(&mut stream, MAX_ANSWER)
        .await
        .map_err(|e| failed("réponse perdue", e))?;
    match serde_json::from_slice(&json).map_err(|e| failed("réponse illisible", e))? {
        Envelope::Ok(value) => Ok(Answer { value, secret }),
        Envelope::Error(text) => Err(CallError::Refused(text)),
    }
}

/// Connects once the socket and its directory are known to belong to root,
/// to the service account or to the caller, the directory closed to others.
async fn connect(path: &Path, service: &str) -> Result<UnixStream, VaultError> {
    let own = euid().map_err(|e| failed("compte", e))?;
    let service = uid_of(service);
    let dir = path.parent().unwrap_or(path);
    for (checked, closed) in [(dir, true), (path, false)] {
        let meta = std::fs::metadata(checked).map_err(|e| {
            failed(
                checked.display(),
                format!("{e} (service arrêté, ou commande à lancer sous root)"),
            )
        })?;
        let uid = meta.uid();
        if !(uid == 0 || uid == own || Some(uid) == service) || (closed && meta.mode() & 0o077 != 0)
        {
            return Err(failed(
                checked.display(),
                format!("n'est pas réservé au compte du service (uid {uid})"),
            ));
        }
    }
    UnixStream::connect(path)
        .await
        .map_err(|e| failed(path.display(), e))
}

#[cfg(test)]
mod tests;
