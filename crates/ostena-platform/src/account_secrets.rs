//! Secrets of the resource accounts on the agent, before the vault
//! (ADR-0019, decision of 2026-11-30): one file per account in
//! `[agent.rdp] accounts_dir`, readable by the service only, **encrypted at
//! rest**.
//!
//! - **Windows**: DPAPI with the machine scope (`CryptProtectData`,
//!   `CRYPTPROTECT_LOCAL_MACHINE`), with the name of the file as additional
//!   entropy: a file renamed to another account does not decrypt. The file
//!   is created with a protected ACL (SYSTEM, Administrators, the service
//!   account: [`crate::private_file`]).
//! - **Linux**: an encrypted systemd credential (`systemd-creds encrypt`,
//!   bound to the TPM 2.0; the host key only in development). systemd
//!   decrypts the directory for the service (`LoadCredentialEncrypted=rdp:
//!   <accounts_dir>`): the agent reads `$CREDENTIALS_DIRECTORY/rdp_<file>`
//!   and never touches the TPM itself (`PrivateDevices=yes`).
//! - **Plain** ([`Protection::Plain`]): the secret in clear in a private
//!   file, development only (`CFG-P027`).
//!
//! The secret is read at each use into a [`SecretString`], erased when it
//! is dropped; the intermediate buffers are erased too.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use ostena_common::secret::SecretString;
use zeroize::Zeroizing;

use crate::error::{Code, PlatformError};

/// Longest secret accepted, in bytes.
pub const MAX_SECRET: usize = 1024;
/// Prefix of the credentials of the accounts in the unit
/// (`LoadCredentialEncrypted=rdp:<accounts_dir>`).
pub const CREDENTIAL_PREFIX: &str = "rdp";
/// Extension of a secret file.
pub const EXTENSION: &str = "cred";

/// How the secrets are protected at rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// DPAPI (Windows) or systemd credential (Linux).
    Platform,
    /// In clear, in a private file (development only).
    Plain,
}

/// How `systemd-creds` seals a new credential (Linux).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sealing {
    /// The TPM 2.0 (`--with-key=tpm2`): production.
    Tpm,
    /// The TPM when present, else the host key (`--with-key=auto`):
    /// development only.
    Auto,
}

fn error(message: impl Into<String>) -> PlatformError {
    PlatformError::new(Code::AccountSecret, message)
}

/// The name of the file of `account`: lower case (Windows compares account
/// names without case), every byte outside `[a-z0-9._@-]` written `%XX`,
/// then `.cred`. `CORP\Admin` gives `corp%5cadmin.cred`.
///
/// # Errors
///
/// `AGT-E015` for an empty account, a control character, or more than 256
/// bytes.
pub fn file_name(account: &str) -> Result<String, PlatformError> {
    if account.is_empty() || account.len() > 256 || account.chars().any(char::is_control) {
        return Err(error(
            "nom de compte vide, trop long ou avec un caractère de contrôle",
        ));
    }
    let mut out = String::with_capacity(account.len() + 8);
    for b in account.to_lowercase().bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'@' | b'-') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02x}");
        }
    }
    // Never a hidden file, nor `.` or `..`.
    if out.starts_with('.') {
        out.replace_range(..1, "%2e");
    }
    out.push('.');
    out.push_str(EXTENSION);
    Ok(out)
}

/// The path of the file of `account` in `dir`.
///
/// # Errors
///
/// See [`file_name`].
pub fn path(dir: &Path, account: &str) -> Result<PathBuf, PlatformError> {
    Ok(dir.join(file_name(account)?))
}

/// The secret of `account`, read now.
///
/// - [`Protection::Plain`]: the file in `dir`;
/// - [`Protection::Platform`], Windows: the file in `dir`, decrypted by
///   DPAPI; Linux: `rdp_<file>` in `credentials` (`$CREDENTIALS_DIRECTORY`),
///   which systemd decrypted.
///
/// # Errors
///
/// `AGT-E015`: the file is absent or unreadable, cannot be decrypted, is
/// empty, too long or not UTF-8.
pub fn read(
    dir: &Path,
    credentials: Option<&Path>,
    account: &str,
    protection: Protection,
) -> Result<SecretString, PlatformError> {
    let name = file_name(account)?;
    let bytes = match protection {
        Protection::Plain => read_file(&dir.join(&name))?,
        Protection::Platform => imp::read(dir, credentials, &name)?,
    };
    into_secret(bytes)
}

/// Writes the secret of `account` in `dir`, replacing the previous one:
/// written beside it with its final rights, then renamed.
///
/// # Errors
///
/// `AGT-E015`: invalid account or secret, protection or write failure.
pub fn write(
    dir: &Path,
    account: &str,
    secret: &SecretString,
    protection: Protection,
    sealing: Sealing,
) -> Result<PathBuf, PlatformError> {
    // SECRET-EXPOSURE: encrypted (or written to a private file) at once.
    #[expect(clippy::disallowed_methods)]
    let value = secret.expose_secret().as_bytes();
    if value.is_empty() || value.len() > MAX_SECRET {
        return Err(error(format!(
            "secret vide ou de plus de {MAX_SECRET} octets"
        )));
    }
    let name = file_name(account)?;
    let target = dir.join(&name);
    // Hidden, so that a credential directory never loads it.
    let staging = dir.join(format!(".{name}.new"));
    let _ = std::fs::remove_file(&staging);
    let written = match protection {
        Protection::Plain => {
            crate::private_file::create(&staging, value, crate::private_file::Reader::Service)
                .map_err(|e| error(format!("{} : {e}", staging.display())))
        }
        Protection::Platform => imp::write(&staging, &name, value, sealing),
    };
    if let Err(e) = written {
        let _ = std::fs::remove_file(&staging);
        return Err(e);
    }
    std::fs::rename(&staging, &target).map_err(|e| {
        let _ = std::fs::remove_file(&staging);
        error(format!("{} : {e}", target.display()))
    })?;
    Ok(target)
}

/// Reads a whole file into an erased buffer, bounded.
fn read_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .map_err(|e| error(format!("secret illisible {} : {e}", path.display())))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(256));
    // One byte more than the bound of an encrypted file: detects an
    // oversized one.
    file.take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| error(format!("secret illisible {} : {e}", path.display())))?;
    if bytes.len() > 64 * 1024 {
        return Err(error(format!("{} : fichier trop grand", path.display())));
    }
    Ok(bytes)
}

/// The secret of a decrypted buffer: UTF-8, 1 to [`MAX_SECRET`] bytes; a
/// final line feed (written by an editor or `echo`) is dropped.
fn into_secret(mut bytes: Zeroizing<Vec<u8>>) -> Result<SecretString, PlatformError> {
    while bytes.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() || bytes.len() > MAX_SECRET {
        return Err(error("secret vide ou trop long"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| error("secret qui n'est pas en UTF-8"))?;
    Ok(SecretString::from(text.to_owned()))
}

#[cfg(target_os = "linux")]
mod imp {
    use std::io::Write as _;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use zeroize::Zeroizing;

    use super::{CREDENTIAL_PREFIX, Sealing, error, read_file};
    use crate::error::PlatformError;

    pub(super) fn read(
        _dir: &Path,
        credentials: Option<&Path>,
        name: &str,
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        let credentials = credentials.ok_or_else(|| {
            error(
                "CREDENTIALS_DIRECTORY absent : l'unité systemd doit charger les secrets des \
                 comptes (LoadCredentialEncrypted=rdp:<accounts_dir>)",
            )
        })?;
        read_file(&credentials.join(format!("{CREDENTIAL_PREFIX}_{name}")))
    }

    pub(super) fn write(
        staging: &Path,
        name: &str,
        value: &[u8],
        sealing: Sealing,
    ) -> Result<(), PlatformError> {
        let key = match sealing {
            Sealing::Tpm => "tpm2",
            Sealing::Auto => "auto",
        };
        // The name systemd checks when it loads the directory: the prefix
        // of the unit, then the file name.
        let mut child = Command::new("systemd-creds")
            .arg("encrypt")
            .arg(format!("--with-key={key}"))
            .arg(format!("--name={CREDENTIAL_PREFIX}_{name}"))
            .arg("-")
            .arg(staging)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| error(format!("systemd-creds : {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(value)
                .map_err(|e| error(format!("systemd-creds : {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| error(format!("systemd-creds : {e}")))?;
        if !out.status.success() {
            return Err(error(format!(
                "systemd-creds encrypt --with-key={key} : {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        // systemd-creds writes 0600 with the umask of the caller.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(staging, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| error(format!("{} : {e}", staging.display())))?;
        }
        Ok(())
    }
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "DPAPI (CryptProtectData, CryptUnprotectData, LocalFree); documented and tested"
)]
mod imp {
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
        CryptProtectData, CryptUnprotectData,
    };
    use zeroize::{Zeroize as _, Zeroizing};

    use super::{Sealing, error, read_file};
    use crate::error::PlatformError;

    /// The additional entropy of a file: its name, so that a file renamed
    /// to another account does not decrypt.
    fn entropy(name: &str) -> Vec<u8> {
        format!("ostena-rdp-account:{name}").into_bytes()
    }

    fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
            pbData: bytes.as_ptr().cast_mut(),
        }
    }

    /// Copies the output blob of DPAPI, erases it and frees it.
    ///
    /// # Safety
    ///
    /// `out` is a blob DPAPI allocated with `LocalAlloc` on success, not
    /// freed yet.
    unsafe fn take(out: &CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
        let len = out.cbData as usize;
        let mut copy = Zeroizing::new(Vec::with_capacity(len));
        if !out.pbData.is_null() {
            // SAFETY: by the contract, `pbData` holds `cbData` bytes owned
            // by this blob and writable.
            let data = unsafe { std::slice::from_raw_parts_mut(out.pbData, len) };
            copy.extend_from_slice(data);
            data.zeroize();
            // SAFETY: allocated by DPAPI with LocalAlloc, freed once here.
            unsafe { LocalFree(out.pbData.cast()) };
        }
        copy
    }

    /// Encrypts `value` with the machine key, `name` as entropy.
    pub(super) fn protect(name: &str, value: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        let entropy = entropy(name);
        let input = blob(value);
        let extra = blob(&entropy);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        // SAFETY: the input blobs point into buffers alive for the call;
        // `out` receives a LocalAlloc buffer, taken and freed by `take`.
        let ok = unsafe {
            CryptProtectData(
                &raw const input,
                null(),
                &raw const extra,
                null(),
                null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out,
            )
        };
        if ok == 0 {
            return Err(error(format!(
                "DPAPI : chiffrement impossible ({})",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: a successful call allocated `out`.
        Ok(unsafe { take(&out) })
    }

    /// Decrypts `sealed` written for `name`.
    pub(super) fn unprotect(
        name: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        let entropy = entropy(name);
        let input = blob(sealed);
        let extra = blob(&entropy);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        // SAFETY: as in `protect`; the description is not asked for (null).
        let ok = unsafe {
            CryptUnprotectData(
                &raw const input,
                null_mut(),
                &raw const extra,
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out,
            )
        };
        if ok == 0 {
            return Err(error(format!(
                "DPAPI : déchiffrement impossible ({})",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: a successful call allocated `out`.
        Ok(unsafe { take(&out) })
    }

    pub(super) fn read(
        dir: &Path,
        _credentials: Option<&Path>,
        name: &str,
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        let sealed = read_file(&dir.join(name))?;
        unprotect(name, &sealed)
    }

    pub(super) fn write(
        staging: &Path,
        name: &str,
        value: &[u8],
        _sealing: Sealing,
    ) -> Result<(), PlatformError> {
        let sealed = protect(name, value)?;
        crate::private_file::create(staging, &sealed, crate::private_file::Reader::Service)
            .map_err(|e| error(format!("{} : {e}", staging.display())))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn dpapi_round_trip_is_bound_to_the_name() {
            let sealed = protect("corp%5cadmin.cred", b"P@ssw0rd").unwrap();
            assert!(!sealed.windows(8).any(|w| w == b"P@ssw0rd"));
            assert_eq!(
                &unprotect("corp%5cadmin.cred", &sealed).unwrap()[..],
                b"P@ssw0rd"
            );
            assert!(unprotect("other.cred", &sealed).is_err());
            let mut tampered = sealed.to_vec();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            assert!(unprotect("corp%5cadmin.cred", &tampered).is_err());
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use std::path::Path;

    use zeroize::Zeroizing;

    use super::{Sealing, error};
    use crate::error::PlatformError;

    pub(super) fn read(
        _: &Path,
        _: Option<&Path>,
        _: &str,
    ) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        Err(error(
            "protection des secrets non prise en charge sur cette plateforme",
        ))
    }

    pub(super) fn write(_: &Path, _: &str, _: &[u8], _: Sealing) -> Result<(), PlatformError> {
        Err(error(
            "protection des secrets non prise en charge sur cette plateforme",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exposed(s: &SecretString) -> String {
        // SECRET-EXPOSURE: test assertion on a throwaway value.
        #[expect(clippy::disallowed_methods)]
        let v = s.expose_secret().to_owned();
        v
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ostena-account-secrets-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn file_names_are_safe_and_case_insensitive() {
        assert_eq!(file_name("CORP\\Admin").unwrap(), "corp%5cadmin.cred");
        assert_eq!(
            file_name("admin@corp.example.test").unwrap(),
            "admin@corp.example.test.cred"
        );
        assert_eq!(file_name("Admin").unwrap(), file_name("admin").unwrap());
        assert_eq!(file_name("../x").unwrap(), "%2e.%2fx.cred");
        assert_eq!(file_name("a b/c").unwrap(), "a%20b%2fc.cred");
        assert!(file_name("").is_err());
        assert!(file_name("a\nb").is_err());
        assert!(file_name(&"a".repeat(257)).is_err());
    }

    proptest::proptest! {
        #[test]
        fn a_file_name_never_leaves_the_directory(account in "\\PC{1,64}") {
            if let Ok(name) = file_name(&account) {
                proptest::prop_assert!(!name.contains('/') && !name.contains('\\'));
                proptest::prop_assert!(!name.starts_with('.'));
                proptest::prop_assert!(name.rsplit_once('.').is_some_and(|(_, e)| e == EXTENSION));
            }
        }
    }

    #[test]
    fn plain_secrets_round_trip_and_are_replaced() {
        let dir = temp_dir("plain");
        let first = SecretString::from("premier".to_owned());
        let written = write(
            &dir,
            "CORP\\admin",
            &first,
            Protection::Plain,
            Sealing::Auto,
        )
        .unwrap();
        assert_eq!(written, dir.join("corp%5cadmin.cred"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&written).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let read_back = read(&dir, None, "corp\\ADMIN", Protection::Plain).unwrap();
        assert_eq!(exposed(&read_back), "premier");
        let second = SecretString::from("second".to_owned());
        write(
            &dir,
            "CORP\\admin",
            &second,
            Protection::Plain,
            Sealing::Auto,
        )
        .unwrap();
        assert_eq!(
            exposed(&read(&dir, None, "CORP\\admin", Protection::Plain).unwrap()),
            "second"
        );
        // Nothing left beside it.
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_secrets_are_refused() {
        let dir = temp_dir("bad");
        let empty = SecretString::from(String::new());
        assert!(write(&dir, "a", &empty, Protection::Plain, Sealing::Auto).is_err());
        let long = SecretString::from("x".repeat(MAX_SECRET + 1));
        assert!(write(&dir, "a", &long, Protection::Plain, Sealing::Auto).is_err());
        std::fs::write(dir.join("b.cred"), [0xff, 0xfe]).unwrap();
        assert!(read(&dir, None, "b", Protection::Plain).is_err());
        std::fs::write(dir.join("c.cred"), b"secret\r\n").unwrap();
        assert_eq!(
            exposed(&read(&dir, None, "c", Protection::Plain).unwrap()),
            "secret"
        );
        assert!(read(&dir, None, "absent", Protection::Plain).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn systemd_credentials_are_read_from_the_credential_directory() {
        let dir = temp_dir("creds");
        std::fs::write(dir.join("rdp_corp%5cadmin.cred"), b"decrypted").unwrap();
        assert_eq!(
            exposed(
                &read(
                    Path::new("/nonexistent"),
                    Some(&dir),
                    "CORP\\admin",
                    Protection::Platform
                )
                .unwrap()
            ),
            "decrypted"
        );
        // Without CREDENTIALS_DIRECTORY: refused, never read from the file.
        assert!(read(&dir, None, "CORP\\admin", Protection::Platform).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
