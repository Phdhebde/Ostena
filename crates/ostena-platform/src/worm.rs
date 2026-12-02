//! Write once, read many files (ADR-0012, « Stockage en ajout seul ») on
//! Linux: the inode attributes `append only` (`chattr +a`) while a file is
//! written, then `immutable` (`chattr +i`) once it is sealed.
//!
//! - An append-only file can only be opened for appending: it cannot be
//!   truncated, overwritten, renamed, linked or removed.
//! - An immutable file cannot be changed at all: content, rights, name.
//!
//! Setting or clearing these attributes needs `CAP_LINUX_IMMUTABLE` and the
//! ownership of the file (or `CAP_FOWNER`), and a file system that supports
//! them (ext4, XFS, Btrfs, tmpfs since Linux 6.0). [`probe`] tells at
//! startup whether a directory allows them. They do not stop an account
//! that holds `CAP_LINUX_IMMUTABLE` itself (root, or the service), which
//! can clear them: they stop every other account, and mistakes.
//!
//! In a container, the capability can come from the binary itself (a file
//! capability, permitted but not effective, ADR-0027) instead of the
//! service manager: [`protect`] then raises it in the effective set of the
//! calling thread, just before the change, if it is permitted.
//!
//! Other systems have no equivalent: every function returns
//! [`io::ErrorKind::Unsupported`].

use std::fs::File;
use std::io;
use std::path::Path;

/// The write-once state of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// Neither attribute.
    None,
    /// Append only (`+a`), being written.
    AppendOnly,
    /// Immutable (`+i`), sealed.
    Immutable,
}

/// Name of the probe file of [`probe`], removed afterwards.
const PROBE: &str = ".ostena-worm-probe";

/// The protection of `file`.
///
/// # Errors
///
/// The error of the system call; [`io::ErrorKind::Unsupported`] outside
/// Linux or on a file system without these attributes.
pub fn protection(file: &File) -> io::Result<Protection> {
    imp::protection(file)
}

/// Sets the protection of `file`, keeping its other attributes. Going from
/// [`Protection::AppendOnly`] to [`Protection::Immutable`] is one change.
///
/// # Errors
///
/// [`io::ErrorKind::PermissionDenied`] without `CAP_LINUX_IMMUTABLE` or
/// the ownership of the file; [`io::ErrorKind::Unsupported`] outside Linux
/// or on a file system without these attributes.
pub fn protect(file: &File, protection: Protection) -> io::Result<()> {
    imp::protect(file, protection)
}

/// Checks that files of `dir` can be made append only and immutable, with
/// a probe file created, protected, unprotected and removed.
///
/// # Errors
///
/// The first failure; a leftover probe file of an interrupted probe is
/// unprotected and removed first.
pub fn probe(dir: &Path) -> io::Result<()> {
    let path = dir.join(PROBE);
    match File::open(&path) {
        Ok(file) => {
            imp::protect(&file, Protection::None)?;
            drop(file);
            std::fs::remove_file(&path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let file = std::fs::OpenOptions::new()
        .append(true)
        .create_new(true)
        .open(&path)?;
    let checked = (|| {
        imp::protect(&file, Protection::AppendOnly)?;
        if imp::protection(&file)? != Protection::AppendOnly {
            return Err(io::Error::other("attribut « ajout seul » non conservé"));
        }
        imp::protect(&file, Protection::Immutable)?;
        if imp::protection(&file)? != Protection::Immutable {
            return Err(io::Error::other("attribut « immuable » non conservé"));
        }
        Ok(())
    })();
    // Always unprotected, so that the probe file can be removed.
    let cleared = imp::protect(&file, Protection::None);
    drop(file);
    let removed = std::fs::remove_file(&path);
    checked?;
    cleared?;
    removed
}

#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "FS_IOC_GETFLAGS and FS_IOC_SETFLAGS on an owned descriptor; documented and tested"
)]
mod imp {
    use std::fs::File;
    use std::io;
    use std::os::fd::AsRawFd;

    use super::Protection;

    /// `FS_APPEND_FL` of `linux/fs.h`.
    const APPEND: libc::c_int = 0x0000_0020;
    /// `FS_IMMUTABLE_FL` of `linux/fs.h`.
    const IMMUTABLE: libc::c_int = 0x0000_0010;

    fn flags(file: &File) -> io::Result<libc::c_int> {
        let mut flags: libc::c_int = 0;
        // SAFETY: the descriptor is open for the lifetime of `file`; the
        // kernel writes one `int` to the pointer (the ioctl number says
        // `long`, the kernel ABI is an `int`, as e2fsprogs uses it), which
        // points to a live local of that type.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_GETFLAGS, &raw mut flags) };
        if rc == 0 {
            Ok(flags)
        } else {
            Err(unsupported(io::Error::last_os_error()))
        }
    }

    /// `ENOTTY` (no such ioctl on this file system) reads as unsupported.
    fn unsupported(e: io::Error) -> io::Error {
        if e.raw_os_error() == Some(libc::ENOTTY) || e.raw_os_error() == Some(libc::EOPNOTSUPP) {
            io::Error::new(io::ErrorKind::Unsupported, e)
        } else {
            e
        }
    }

    pub(super) fn protection(file: &File) -> io::Result<Protection> {
        let flags = flags(file)?;
        Ok(if flags & IMMUTABLE != 0 {
            Protection::Immutable
        } else if flags & APPEND != 0 {
            Protection::AppendOnly
        } else {
            Protection::None
        })
    }

    pub(super) fn protect(file: &File, protection: Protection) -> io::Result<()> {
        let mut flags = flags(file)? & !(APPEND | IMMUTABLE);
        flags |= match protection {
            Protection::None => 0,
            Protection::AppendOnly => APPEND,
            Protection::Immutable => IMMUTABLE,
        };
        super::caps::raise_linux_immutable();
        // SAFETY: as in `flags`: the kernel reads one `int` from a live
        // local; the descriptor is open for the lifetime of `file`.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &raw const flags) };
        if rc == 0 {
            Ok(())
        } else {
            Err(unsupported(io::Error::last_os_error()))
        }
    }
}

/// `CAP_LINUX_IMMUTABLE` held as a file capability (ADR-0027): permitted
/// after `execve`, but not effective, so that a container without it in its
/// bounding set can still run the binary. Raised here, thread by thread
/// (capabilities belong to a thread), only for the threads that change the
/// attributes.
#[cfg(target_os = "linux")]
#[allow(
    unsafe_code,
    reason = "capget and capset on the calling thread; documented and tested"
)]
pub(crate) mod caps {
    /// `_LINUX_CAPABILITY_VERSION_3` of `linux/capability.h`.
    const VERSION_3: u32 = 0x2008_0522;
    /// `CAP_LINUX_IMMUTABLE` of `linux/capability.h`, in the first word.
    pub(crate) const LINUX_IMMUTABLE: u32 = 1 << 9;

    /// `struct __user_cap_header_struct`.
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }

    /// `struct __user_cap_data_struct`.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(crate) struct Data {
        pub(crate) effective: u32,
        pub(crate) permitted: u32,
        pub(crate) inheritable: u32,
    }

    /// The two words of capabilities of the calling thread.
    pub(crate) fn get() -> Option<[Data; 2]> {
        let mut header = Header {
            version: VERSION_3,
            pid: 0,
        };
        let mut data = [Data::default(); 2];
        // SAFETY: version 3 of the ABI reads one header and writes two
        // data structures, laid out as in `linux/capability.h` (repr(C),
        // three `u32` each); both point to live locals; pid 0 is the
        // calling thread.
        let rc = unsafe { libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr()) };
        (rc == 0).then_some(data)
    }

    /// Makes `CAP_LINUX_IMMUTABLE` effective on the calling thread if it is
    /// permitted. Without it, nothing changes: the change of attributes
    /// then fails with `EPERM`, as before.
    pub(crate) fn raise_linux_immutable() {
        let Some(mut data) = get() else {
            return;
        };
        if data[0].permitted & LINUX_IMMUTABLE == 0 || data[0].effective & LINUX_IMMUTABLE != 0 {
            return;
        }
        data[0].effective |= LINUX_IMMUTABLE;
        // Raising a permitted capability in the effective set of the
        // calling thread is always allowed; a failure leaves the EPERM of
        // the change to tell.
        let _ = set(&data);
    }

    /// Sets the capabilities of the calling thread.
    pub(crate) fn set(data: &[Data; 2]) -> bool {
        let mut header = Header {
            version: VERSION_3,
            pid: 0,
        };
        // SAFETY: as in `get`, the kernel reads the header and two data
        // structures from live locals (version 3, pid 0: calling thread).
        let rc = unsafe { libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr()) };
        rc == 0
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::fs::File;
    use std::io;

    use super::Protection;

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "fichiers en ajout seul : Linux seulement",
        )
    }

    pub(super) fn protection(_: &File) -> io::Result<Protection> {
        Err(unsupported())
    }

    pub(super) fn protect(_: &File, _: Protection) -> io::Result<()> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests;
