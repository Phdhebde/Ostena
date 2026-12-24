//! The identity of a client of the vault: one private file, replaced in one
//! step, that holds its certificate, its key and, for an agent, the key
//! that opens the secrets released to it.

use std::path::{Path, PathBuf};

use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::envelope::RecipientKey;
use ostena_crypto::pki;
use ostena_crypto::tls::Identity;
use ostena_platform::private_file::{self, Reader};

use crate::error::LinkError;

/// Largest file read.
const MAX_FILE: u64 = 64 * 1024;

/// Where the identity is kept.
#[derive(Debug, Clone)]
pub struct IdentityStore {
    path: PathBuf,
    reader: Reader,
}

/// The identity as stored. No `Debug`.
pub struct Stored {
    /// Certificate and key, for TLS.
    pub identity: Identity,
    /// Start of validity of the certificate (Unix seconds).
    pub not_before: u64,
    /// End of validity of the certificate (Unix seconds).
    pub not_after: u64,
    /// Opens the envelopes of the vault; an agent only.
    pub envelope: Option<RecipientKey>,
    /// The same, as stored.
    envelope_bytes: Option<SecretBytes>,
}

impl IdentityStore {
    /// The store at `path`, readable by `reader`.
    pub fn new(path: PathBuf, reader: Reader) -> Self {
        Self { path, reader }
    }

    /// Its file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether there is one.
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    fn failed(&self, e: impl std::fmt::Display) -> LinkError {
        LinkError::Store(format!("{} : {e}", self.path.display()))
    }

    fn staging(&self) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(".new");
        PathBuf::from(name)
    }

    /// Reads the identity.
    ///
    /// # Errors
    ///
    /// [`LinkError::Store`]: absent, open to others, unreadable.
    pub fn load(&self) -> Result<Stored, LinkError> {
        let meta = std::fs::metadata(&self.path).map_err(|e| self.failed(e))?;
        if meta.len() > MAX_FILE {
            return Err(self.failed("fichier trop long"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(self.failed("lisible par d'autres comptes : mode 0600 attendu"));
            }
        }
        let file = SecretBytes::from(std::fs::read(&self.path).map_err(|e| self.failed(e))?);
        // SECRET-EXPOSURE: the certificate is read from the same document.
        #[expect(clippy::disallowed_methods)]
        let identity =
            Identity::from_pem(file.expose_secret(), &file).map_err(|e| self.failed(e))?;
        let (not_before, not_after) = pki::certificate_validity(identity.certificate())
            .ok_or_else(|| self.failed("certificat illisible"))?;
        let envelope = pki::vault::envelope_key_from_pem(&file).map_err(|e| self.failed(e))?;
        let (envelope, envelope_bytes) = envelope.unzip();
        Ok(Stored {
            identity,
            not_before,
            not_after,
            envelope,
            envelope_bytes,
        })
    }

    /// Checks that the identity can be written, before a token is spent.
    ///
    /// # Errors
    ///
    /// [`LinkError::Store`].
    pub fn check_writable(&self) -> Result<(), LinkError> {
        let staging = self.staging();
        let _ = std::fs::remove_file(&staging);
        private_file::create(&staging, b"", self.reader)
            .and_then(|()| {
                let ours = owns_directory(&staging);
                std::fs::remove_file(&staging)?;
                ours
            })
            .map_err(|e| self.failed(e))
    }

    /// Writes a renewed certificate and its key in place of those of
    /// `stored`, whose envelope key stays.
    ///
    /// # Errors
    ///
    /// As [`Self::save`].
    pub fn save_renewed(
        &self,
        certificate: &str,
        key: &SecretBytes,
        stored: &Stored,
    ) -> Result<(), LinkError> {
        self.save(certificate, key, stored.envelope_bytes.as_ref())
    }

    /// Writes the identity in place of the former one, in one step.
    ///
    /// # Errors
    ///
    /// [`LinkError::Store`]: the former one is still there.
    pub fn save(
        &self,
        certificate: &str,
        key: &SecretBytes,
        envelope: Option<&SecretBytes>,
    ) -> Result<(), LinkError> {
        // Sized at once: never moved, so no copy of a key is left behind.
        let mut file = Vec::with_capacity(16 * 1024);
        file.extend_from_slice(certificate.as_bytes());
        let envelope = envelope.map(pki::vault::pem_envelope_key);
        for part in std::iter::once(pki::pem_private_key(key)).chain(envelope) {
            // SECRET-EXPOSURE: written to the private file, nowhere else.
            #[expect(clippy::disallowed_methods)]
            file.extend_from_slice(part.expose_secret());
        }
        let file = SecretBytes::from(file);
        let staging = self.staging();
        let _ = std::fs::remove_file(&staging);
        // SECRET-EXPOSURE: same file.
        #[expect(clippy::disallowed_methods)]
        let bytes = file.expose_secret();
        private_file::create(&staging, bytes, self.reader)
            .and_then(|()| std::fs::rename(&staging, &self.path))
            .and_then(|()| sync_directory(&self.path))
            .map_err(|e| self.failed(e))
    }
}

/// Refuses a file that the service could not read: written by root, say, in
/// the directory of the service account.
#[cfg_attr(
    not(unix),
    expect(clippy::unnecessary_wraps, reason = "it can only fail on Unix")
)]
fn owns_directory(file: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(directory) = file.parent() {
        use std::os::unix::fs::MetadataExt as _;
        if std::fs::metadata(file)?.uid() != std::fs::metadata(directory)?.uid() {
            return Err(std::io::Error::other(
                "ce dossier appartient à un autre compte : lancez la commande sous le compte du \
                 service (sudo -u …)",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

/// Makes the renaming durable.
#[cfg_attr(
    not(unix),
    expect(clippy::unnecessary_wraps, reason = "it can only fail on Unix")
)]
fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    if let Some(directory) = path.parent() {
        std::fs::File::open(directory)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use ostena_crypto::p256::SigningKey;
    use ostena_crypto::pki::Validity;
    use ostena_crypto::pki::vault::{VaultAuthority, VaultClient};

    use super::*;

    const VALIDITY: Validity = Validity {
        not_before: 1_700_000_000,
        not_after: 1_900_000_000,
    };

    fn directory(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ostena-vp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn certified() -> (String, SecretBytes) {
        let (authority, _) = VaultAuthority::generate("v", VALIDITY).unwrap();
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let der = authority
            .issue_client(&key.verifying_key(), VaultClient::Agent, "a", VALIDITY)
            .unwrap();
        (pki::pem_certificate(&der), pkcs8)
    }

    #[test]
    fn an_identity_is_replaced_and_keeps_its_envelope_key() {
        let dir = directory("store");
        let store = IdentityStore::new(dir.join("vault.pem"), Reader::CurrentProcess);
        assert_eq!(store.load().err().unwrap().code(), "VLT-E030");
        store.check_writable().unwrap();
        assert!(!store.exists());
        let (certificate, key) = certified();
        let (_, envelope) = RecipientKey::generate().unwrap();
        store.save(&certificate, &key, Some(&envelope)).unwrap();
        let first = store.load().unwrap();
        assert_eq!(
            (first.not_before, first.not_after),
            (VALIDITY.not_before, VALIDITY.not_after)
        );
        let (certificate, key) = certified();
        store.save_renewed(&certificate, &key, &first).unwrap();
        let second = store.load().unwrap();
        assert_ne!(first.identity.certificate(), second.identity.certificate());
        let public = |s: &Stored| s.envelope.as_ref().unwrap().public_key().to_bytes();
        assert_eq!(public(&first), public(&second));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_open_to_others_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = directory("mode");
        let store = IdentityStore::new(dir.join("vault.pem"), Reader::CurrentProcess);
        let (certificate, key) = certified();
        store.save(&certificate, &key, None).unwrap();
        assert!(store.load().unwrap().envelope.is_none());
        let open = std::fs::Permissions::from_mode(0o640);
        std::fs::set_permissions(store.path(), open).unwrap();
        assert_eq!(store.load().err().unwrap().code(), "VLT-E030");
        let missing = IdentityStore::new(dir.join("absent/vault.pem"), Reader::CurrentProcess);
        assert!(missing.check_writable().is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
