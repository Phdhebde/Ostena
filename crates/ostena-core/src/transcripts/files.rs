//! Recorded files found on the disk after a loss: read up to their last
//! authentic chunk, cut, continued or removed.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read};
use std::path::Path;

use ostena_crypto::recording::{CHUNK, CHUNK_OVERHEAD, HEADER_LEN, Opener};
use ostena_crypto::sha256::Hasher;
use ostena_platform::worm::{self, Protection};

/// Bytes of a chunk word, before the encrypted bytes and their tag.
const WORD: usize = 4;

/// Clears the protection of the file at `path`, whose rights change.
fn release(path: &Path) -> io::Result<()> {
    let file = File::open(path)?;
    match worm::protection(&file) {
        Ok(Protection::None) => {}
        Ok(_) => worm::protect(&file, Protection::None)?,
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Read only, or writable again, for its owner.
fn writable(path: &Path, writable: bool) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = if writable { 0o600 } else { 0o400 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_readonly(!writable);
        std::fs::set_permissions(path, permissions)
    }
}

/// Opens again, for appending, a file whose recording is not sealed, cut to
/// `len` bytes if it is longer.
pub(crate) fn reopen(path: &Path, worm: bool, len: u64) -> io::Result<File> {
    release(path)?;
    writable(path, true)?;
    if std::fs::metadata(path)?.len() > len {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(len)?;
        file.sync_all()?;
    }
    let file = OpenOptions::new().append(true).open(path)?;
    writable(path, false)?;
    if worm {
        worm::protect(&file, Protection::AppendOnly)?;
    }
    Ok(file)
}

/// Removes a file that is not what it should be, protected or not; one
/// already gone is not an error.
pub(crate) fn discard(path: &Path) -> io::Result<()> {
    match release(path).and_then(|()| {
        // Windows removes no read-only file.
        #[cfg(not(unix))]
        writable(path, true)?;
        std::fs::remove_file(path)
    }) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Reads up to `limit` bytes of `path` while its chunks are whole and
/// authentic, their clear text handed to `sink`; returns how many are.
pub(crate) fn authentic(
    path: &Path,
    limit: u64,
    opener: &mut Opener,
    hasher: &mut Hasher,
    mut sink: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<u64> {
    let mut from = BufReader::new(File::open(path)?).take(limit);
    let mut piece = vec![0u8; CHUNK + CHUNK_OVERHEAD];
    let mut plain = Vec::with_capacity(CHUNK);
    // Whether `piece` was filled: its end is the end of the file.
    let mut fill = |piece: &mut [u8]| match from.read_exact(piece) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    };
    if !fill(&mut piece[..HEADER_LEN])? {
        return Ok(0);
    }
    if opener.feed(&piece[..HEADER_LEN], &mut plain).is_err() {
        return Ok(0);
    }
    hasher.update(&piece[..HEADER_LEN]);
    let mut len = HEADER_LEN as u64;
    while fill(&mut piece[..WORD])? {
        let word = u32::from_be_bytes([piece[0], piece[1], piece[2], piece[3]]);
        // Without the bit of the final chunk.
        let end = (word & 0x7fff_ffff) as usize + CHUNK_OVERHEAD;
        if end > piece.len() || !fill(&mut piece[WORD..end])? {
            break;
        }
        plain.clear();
        if opener.feed(&piece[..end], &mut plain).is_err() {
            break;
        }
        sink(&plain)?;
        hasher.update(&piece[..end]);
        len += end as u64;
    }
    Ok(len)
}
