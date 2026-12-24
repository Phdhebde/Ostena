//! « Left behind »: what a node that goes on alone tells the other one
//! (`ostena core pair solo`, ADR-0041).
//!
//! From then on, the standby lacks what the primary acknowledges, and
//! nothing in its own copy says so. The relay of the primary tells the
//! relay of the standby, which keeps it on its disk:
//! `ostena core pair promote` then refuses. The mark is the number of the
//! passage alone; it no longer applies once the copy of the standby holds
//! a later one, the end of that passage.

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::PairError;
use crate::status::TIMEOUT;

/// Name of the socket that takes a mark for the other node, in
/// `pair.socket_dir`.
pub const SOCKET: &str = "mark.sock";
/// The mark received, in `pair.state_dir`.
const FILE: &str = "left-behind";
/// Answer of the relay when the other node has the mark on its disk.
pub(crate) const DELIVERED: &str = "ok";
const MAX_LEN: u64 = 4096;

/// The mark kept in `dir`, if any. One that cannot be read is the highest:
/// this node is then refused.
pub(crate) fn read(dir: &Path) -> Option<u64> {
    match std::fs::read_to_string(dir.join(FILE)) {
        Ok(text) => Some(text.trim().parse().unwrap_or(u64::MAX)),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(_) => Some(u64::MAX),
    }
}

/// Keeps `mark` in `dir`, on the disk when this returns. A lower one than
/// the mark already there changes nothing.
pub(crate) fn write(dir: &Path, mark: u64) -> std::io::Result<()> {
    if read(dir).is_some_and(|kept| kept >= mark) {
        return Ok(());
    }
    if !dir.exists() {
        std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    let temporary = dir.join(format!("{FILE}.new"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    writeln!(file, "{mark}")?;
    file.sync_all()?;
    std::fs::rename(&temporary, dir.join(FILE))?;
    std::fs::File::open(dir)?.sync_all()
}

/// Asks the relay of this node, whose sockets are in `socket_dir`, to leave
/// `mark` on the other node. Returns once it is on its disk.
///
/// # Errors
///
/// [`PairError::Status`] if the local relay does not answer,
/// [`PairError::Mark`] with what the other node answered.
pub fn send(socket_dir: &Path, mark: u64) -> Result<(), PairError> {
    let path = socket_dir.join(SOCKET);
    let failed = |e: &dyn std::fmt::Display| PairError::Status(format!("{} : {e}", path.display()));
    let mut stream = UnixStream::connect(&path).map_err(|e| failed(&e))?;
    stream
        .set_read_timeout(Some(TIMEOUT))
        .map_err(|e| failed(&e))?;
    stream
        .write_all(&mark.to_be_bytes())
        .map_err(|e| failed(&e))?;
    let mut answer = String::new();
    stream
        .take(MAX_LEN)
        .read_to_string(&mut answer)
        .map_err(|e| failed(&e))?;
    if answer == DELIVERED {
        Ok(())
    } else {
        Err(PairError::Mark(if answer.is_empty() {
            "aucune réponse du relais local".into()
        } else {
            answer
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_only_grows_and_a_damaged_one_refuses() {
        let dir = std::env::temp_dir().join(format!("ostena-mark-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(read(&dir), None);
        write(&dir, 3).unwrap();
        write(&dir, 2).unwrap();
        assert_eq!(read(&dir), Some(3));
        write(&dir, 4).unwrap();
        assert_eq!(read(&dir), Some(4));
        std::fs::write(dir.join(FILE), "").unwrap();
        assert_eq!(read(&dir), Some(u64::MAX));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
