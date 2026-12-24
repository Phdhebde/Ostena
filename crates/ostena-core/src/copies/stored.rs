//! A file received from the other node: only authentic chunks count, and
//! what is written is what the active core wrote.
//!
//! The chunk of a given rank under a given data key was encrypted once
//! (ADR-0035): a file whose chunks all authenticate is a prefix of the one
//! of the active node, wherever it came from. A file found on the disk is
//! thus read again, cut after its last whole chunk, and continued. No other
//! comparison of the two nodes is needed.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Write as _};
use std::path::Path;

use ostena_crypto::recording::{CHUNK, CHUNK_OVERHEAD, Content, DataKey, HEADER_LEN, Opener};
use ostena_crypto::sha256::Hasher;
use ostena_pair::recordings::Seal;
use ostena_platform::worm::{self, Protection};

use crate::transcripts::{create, is_immutable, seal_rights};

/// Bytes of a chunk word, before the encrypted bytes and their tag.
const WORD: usize = 4;

/// Why bytes are not kept.
#[derive(Debug, thiserror::Error)]
pub(super) enum StoreError {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Altered(&'static str),
    #[error("{0}")]
    Refused(&'static str),
}

/// A file being received.
pub(super) struct Stored {
    file: File,
    /// Checks each chunk before it is written. `None` for a sealed file,
    /// checked whole against its seal: one that a crash left damaged was
    /// sealed as it was.
    opener: Option<Opener>,
    hasher: Hasher,
    /// The clear text of the last piece, for nobody.
    plain: Vec<u8>,
    failed: bool,
}

/// What is on the disk when a file is opened.
pub(super) enum Opened {
    /// Whole already, as sealed.
    Whole,
    /// To continue from its end.
    Partial(Stored),
}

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

#[cfg(unix)]
fn rights(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// Opens again, for appending, a file that was never sealed, cut to `len`
/// bytes if it is longer.
pub(super) fn reopen(path: &Path, worm: bool, len: u64) -> io::Result<File> {
    release(path)?;
    rights(path, 0o600)?;
    if std::fs::metadata(path)?.len() > len {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(len)?;
        file.sync_all()?;
    }
    let file = OpenOptions::new().append(true).open(path)?;
    rights(path, 0o400)?;
    if worm {
        worm::protect(&file, Protection::AppendOnly)?;
    }
    Ok(file)
}

/// Reads up to `limit` bytes of `path` while its chunks are whole and
/// authentic; returns how many are.
fn authentic(path: &Path, limit: u64, opener: &mut Opener, hasher: &mut Hasher) -> io::Result<u64> {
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
        hasher.update(&piece[..end]);
        len += end as u64;
    }
    Ok(len)
}

impl Stored {
    /// Opens the file of a recording, created if it is absent. With `seal`,
    /// it is that of a sealed one: what is already whole stays, what is
    /// longer is cut. `key` gives the data key, twice at most.
    pub(super) fn open(
        path: &Path,
        worm: bool,
        (recording, content): ([u8; 16], Content),
        seal: Option<&Seal>,
        key: impl Fn() -> Result<DataKey, StoreError>,
    ) -> Result<Opened, StoreError> {
        let new = |file| -> Result<Opened, StoreError> {
            Ok(Opened::Partial(Self {
                file,
                opener: match seal {
                    Some(_) => None,
                    None => Some(Opener::new(key()?, recording, content)),
                },
                hasher: Hasher::new(),
                plain: Vec::new(),
                failed: false,
            }))
        };
        let size = match std::fs::metadata(path) {
            Ok(meta) => meta.len(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return new(create(path, worm)?),
            Err(e) => return Err(e.into()),
        };
        if is_immutable(path) {
            match seal {
                // Checked when it was made immutable, and unique for its
                // length.
                Some(seal) if seal.size == size => return Ok(Opened::Whole),
                Some(_) => {}
                None => {
                    return Err(StoreError::Refused(
                        "enregistrement déjà scellé sur ce nœud",
                    ));
                }
            }
        }
        let limit = seal.map_or(u64::MAX, |s| s.size);
        let mut opener = Opener::new(key()?, recording, content);
        let mut hasher = Hasher::new();
        let len = authentic(path, limit, &mut opener, &mut hasher)?;
        // An opener that met a chunk it refuses goes no further.
        if len < size.min(limit) {
            opener = Opener::new(key()?, recording, content);
            hasher = Hasher::new();
            authentic(path, len, &mut opener, &mut hasher)?;
        }
        Ok(Opened::Partial(Self {
            file: reopen(path, worm, len)?,
            opener: seal.is_none().then_some(opener),
            hasher,
            plain: Vec::new(),
            failed: false,
        }))
    }

    /// Bytes written.
    pub(super) fn len(&self) -> u64 {
        self.hasher.len()
    }

    /// Writes `bytes` at `offset`, its end, once they authenticate.
    pub(super) fn append(&mut self, offset: u64, bytes: &[u8]) -> Result<u64, StoreError> {
        if self.failed || offset != self.len() {
            return Err(StoreError::Refused("morceau hors de sa place"));
        }
        self.plain.clear();
        if let Some(opener) = &mut self.opener
            && opener.feed(bytes, &mut self.plain).is_err()
        {
            self.failed = true;
            return Err(StoreError::Altered("morceau non authentique"));
        }
        if let Err(e) = self.file.write_all(bytes) {
            // Part of it may be there: to open again.
            self.failed = true;
            return Err(e.into());
        }
        self.hasher.update(bytes);
        Ok(self.len())
    }

    /// Checks the file against `seal`, syncs it and makes it immutable.
    pub(super) fn seal(&self, path: &Path, worm: bool, seal: &Seal) -> Result<(), StoreError> {
        if self.failed || self.len() != seal.size || self.hasher.digest() != seal.sha256 {
            return Err(StoreError::Altered("fichier différent de son sceau"));
        }
        self.file.sync_all()?;
        Ok(seal_rights(path, worm)?)
    }
}

/// Removes a file that is not what it should be, protected or not.
pub(super) fn discard(path: &Path) -> io::Result<()> {
    release(path)?;
    std::fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use ostena_common::secret::SecretBytes;
    use ostena_crypto::recording::EncryptWriter;
    use proptest::prelude::*;

    use super::*;

    const ID: [u8; 16] = [3; 16];

    #[expect(clippy::unnecessary_wraps, reason = "as `Stored::open` takes it")]
    fn key() -> Result<DataKey, StoreError> {
        Ok(DataKey::from_bytes(&SecretBytes::from(vec![9u8; 32])).unwrap())
    }

    /// A file of `pieces` chunks, final one included if `whole`.
    fn file(pieces: &[usize], whole: bool) -> (Vec<u8>, Seal) {
        let mut writer =
            EncryptWriter::new(Vec::new(), key().unwrap(), ID, Content::Matroska).unwrap();
        for (i, n) in pieces.iter().enumerate() {
            writer
                .write_all(&vec![u8::try_from(i % 251).unwrap(); *n])
                .unwrap();
            writer.flush().unwrap();
        }
        if whole {
            let (bytes, written) = writer.finish().unwrap();
            return (
                bytes,
                Seal {
                    size: written.size,
                    sha256: written.sha256,
                },
            );
        }
        unreachable!("only whole files here")
    }

    fn path(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ostena-stored-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(label);
        let _ = std::fs::remove_file(&path);
        path
    }

    fn open(path: &Path, seal: Option<&Seal>) -> Stored {
        match Stored::open(path, false, (ID, Content::Matroska), seal, key).unwrap() {
            Opened::Partial(stored) => stored,
            Opened::Whole => panic!("whole"),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        /// Whatever is found on the disk (cut anywhere, garbage after, one
        /// bit changed), the file ends up as sealed.
        #[test]
        fn any_leftover_is_continued_to_the_same_file(
            pieces in proptest::collection::vec(1usize..70_000, 1..5),
            cut in any::<prop::sample::Index>(),
            damage in proptest::option::of(any::<prop::sample::Index>()),
            garbage in proptest::collection::vec(any::<u8>(), 0..100),
            step in 1usize..100_000,
            sealed in any::<bool>(),
        ) {
            let (bytes, seal) = file(&pieces, true);
            let path = path("leftover");
            let mut found = bytes[..cut.index(bytes.len())].to_vec();
            if let Some(at) = damage && !found.is_empty() {
                let at = at.index(found.len());
                found[at] ^= 1;
            }
            found.extend(&garbage);
            std::fs::write(&path, &found).unwrap();
            let mut stored = open(&path, sealed.then_some(&seal));
            let from = usize::try_from(stored.len()).unwrap();
            prop_assert_eq!(&std::fs::read(&path).unwrap()[..], &bytes[..from]);
            for piece in bytes[from..].chunks(step) {
                stored.append(stored.len(), piece).unwrap();
            }
            stored.seal(&path, false, &seal).unwrap();
            prop_assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn nothing_foreign_is_written() {
        let (bytes, seal) = file(&[100, 200], true);
        let path = path("foreign");
        let mut stored = open(&path, None);
        assert_eq!(stored.append(0, &bytes[..150]).unwrap(), 150);
        // Twice, or further.
        for offset in [0, 151] {
            assert!(matches!(
                stored.append(offset, &bytes[150..]),
                Err(StoreError::Refused(_))
            ));
        }
        assert!(matches!(
            stored.seal(&path, false, &seal),
            Err(StoreError::Altered(_))
        ));
        let mut altered = bytes[150..].to_vec();
        altered[10] ^= 1;
        assert!(matches!(
            stored.append(150, &altered),
            Err(StoreError::Altered(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), &bytes[..150]);
        // Refused from then on, until it is opened again.
        assert!(stored.append(150, &bytes[150..]).is_err());
        let mut stored = open(&path, None);
        let from = usize::try_from(stored.len()).unwrap();
        stored.append(stored.len(), &bytes[from..]).unwrap();
        stored.seal(&path, false, &seal).unwrap();
        discard(&path).unwrap();
        assert!(!path.exists());
    }
}
