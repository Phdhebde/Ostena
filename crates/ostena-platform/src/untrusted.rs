//! Opens a file left by a less privileged account (the packages that the
//! agent hands to the installer, ADR-0063): only a regular file, and the one
//! of that name, never what a link names. What it holds is still to verify.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

/// Opens the regular file `path` for reading.
///
/// # Errors
///
/// It is a link, a pipe, a directory..., or cannot be opened.
pub fn open(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // A pipe would block the opening for ever.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        // The link itself is then opened, and refused below.
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path)?;
    if file.metadata()?.file_type().is_file() {
        Ok(file)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ce n'est pas un fichier ordinaire",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;

    #[test]
    fn only_a_regular_file() {
        let dir = std::env::temp_dir().join(format!("ostena-untrusted-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file");
        std::fs::write(&file, b"content").unwrap();
        let mut read = String::new();
        open(&file).unwrap().read_to_string(&mut read).unwrap();
        assert_eq!(read, "content");
        assert!(open(&dir).is_err());
        assert!(open(&dir.join("absent")).is_err());
        #[cfg(unix)]
        {
            let link = dir.join("link");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(open(&link).is_err());
            let pipe = dir.join("pipe");
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&pipe)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(open(&pipe).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
