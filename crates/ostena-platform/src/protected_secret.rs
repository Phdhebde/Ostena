//! Secrets that Windows encrypted for accounts of the domain (DPAPI-NG):
//! the passwords of Windows LAPS (ADR-0049, section 1).
//!
//! `NCryptUnprotectSecret` decides alone whether the account that runs the
//! service may decrypt; it asks a domain controller for the group key when
//! it does not have it yet, so the call may block for seconds.

use zeroize::Zeroizing;

use crate::error::{Code, PlatformError};

fn error(message: impl Into<String>) -> PlatformError {
    PlatformError::new(Code::AccountSecret, message)
}

/// Decrypts `sealed` as the account of this process. Blocking.
///
/// # Errors
///
/// `AGT-E015`: refused to this account, no domain controller, damaged, or
/// not Windows.
pub fn unprotect(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    imp::unprotect(sealed)
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "DPAPI-NG (NCryptUnprotectSecret, LocalFree); documented and tested"
)]
mod imp {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{NCRYPT_SILENT_FLAG, NCryptUnprotectSecret};
    use zeroize::{Zeroize as _, Zeroizing};

    use super::error;
    use crate::error::PlatformError;

    pub(super) fn unprotect(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        let size = u32::try_from(sealed.len()).map_err(|_| error("secret chiffré trop long"))?;
        let mut out: *mut u8 = null_mut();
        let mut len = 0u32;
        // SAFETY: `sealed` holds `size` readable bytes for the call; the
        // descriptor is not asked for (null), nor another allocator (null:
        // LocalAlloc), nor a window (null, silent); `out` and `len` are
        // written on success.
        let status = unsafe {
            NCryptUnprotectSecret(
                null_mut(),
                NCRYPT_SILENT_FLAG,
                sealed.as_ptr(),
                size,
                null(),
                null_mut(),
                &raw mut out,
                &raw mut len,
            )
        };
        if status < 0 {
            return Err(error(format!(
                "DPAPI-NG : déchiffrement refusé ou impossible (0x{status:08X})"
            )));
        }
        if out.is_null() {
            return Err(error("DPAPI-NG : réponse vide"));
        }
        let len = len as usize;
        let mut copy = Zeroizing::new(Vec::with_capacity(len));
        // SAFETY: a successful call allocated `len` bytes at `out`, owned
        // here and writable.
        let data = unsafe { std::slice::from_raw_parts_mut(out, len) };
        copy.extend_from_slice(data);
        data.zeroize();
        // SAFETY: allocated with LocalAlloc, freed once, not used after.
        unsafe { LocalFree(out.cast()) };
        Ok(copy)
    }

    #[cfg(test)]
    mod tests {
        use windows_sys::Win32::Security::Cryptography::{
            NCryptCloseProtectionDescriptor, NCryptCreateProtectionDescriptor, NCryptProtectSecret,
        };

        use super::*;

        /// Encrypts for this account, without a domain.
        fn protect(value: &[u8]) -> Vec<u8> {
            let rule: Vec<u16> = "LOCAL=user\0".encode_utf16().collect();
            let mut descriptor = Default::default();
            // SAFETY: `rule` is NUL-terminated; `descriptor` is written on
            // success.
            let status =
                unsafe { NCryptCreateProtectionDescriptor(rule.as_ptr(), 0, &raw mut descriptor) };
            assert_eq!(status, 0);
            let mut out: *mut u8 = null_mut();
            let mut len = 0u32;
            // SAFETY: a valid descriptor and `value` readable for its
            // length; the outputs are written on success.
            let status = unsafe {
                NCryptProtectSecret(
                    descriptor,
                    NCRYPT_SILENT_FLAG,
                    value.as_ptr(),
                    u32::try_from(value.len()).unwrap(),
                    null(),
                    null_mut(),
                    &raw mut out,
                    &raw mut len,
                )
            };
            assert_eq!(status, 0);
            // SAFETY: `len` bytes allocated by the call, copied then freed
            // once; the descriptor is closed once.
            unsafe {
                let sealed = std::slice::from_raw_parts(out, len as usize).to_vec();
                LocalFree(out.cast());
                NCryptCloseProtectionDescriptor(descriptor);
                sealed
            }
        }

        #[test]
        fn a_secret_of_this_account_comes_back() {
            let mut sealed = protect(b"P@ssw0rd");
            assert_eq!(&unprotect(&sealed).unwrap()[..], b"P@ssw0rd");
            let last = sealed.len() - 1;
            sealed[last] ^= 1;
            assert!(unprotect(&sealed).is_err());
            assert!(unprotect(b"").is_err());
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use zeroize::Zeroizing;

    use super::error;
    use crate::error::PlatformError;

    pub(super) fn unprotect(_: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        Err(error("DPAPI-NG : Windows seulement"))
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn refused_elsewhere() {
            let e = super::unprotect(b"x").unwrap_err();
            assert_eq!(e.code.as_str(), "AGT-E015");
        }
    }
}
