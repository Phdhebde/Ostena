//! A file received from the other node: only authentic chunks count, and
//! what is written is what the active core wrote.
//!
//! The chunk of a given rank under a given data key was encrypted once
//! (ADR-0035): a file whose chunks all authenticate is a prefix of the one
//! of the active node, wherever it came from. A file found on the disk is
//! thus read again, cut after its last whole chunk, and continued. No other
//! comparison of the two nodes is needed.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::Path;

use ostena_crypto::recording::{Content, DataKey, Opener};
use ostena_crypto::sha256::Hasher;
use ostena_pair::recordings::{FileId, Seal};
use ostena_tunnel::Uuid;

use crate::transcripts::files::{authentic, reopen};
use crate::transcripts::state::{SealedState, StateFile};
use crate::transcripts::{Format, Transcripts, create, is_immutable, seal_rights};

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
    /// What another core needs to go on after the last byte.
    states: Option<StateFile>,
    failed: bool,
}

/// What is on the disk when a file is opened.
pub(super) enum Opened {
    /// Whole already, as sealed.
    Whole,
    /// To continue from its end.
    Partial(Box<Stored>),
}

impl Stored {
    /// [`Self::open`] for a file of `transcripts`, under its wrapped key,
    /// with where its states are kept while it is not sealed.
    pub(super) fn open_recording(
        transcripts: &Transcripts,
        path: &Path,
        (id, format): (FileId, Format),
        key: (&[u8], &str),
        seal: Option<&Seal>,
        again: bool,
    ) -> Result<Opened, StoreError> {
        let session = Uuid::from_bytes(id.session);
        let unread = |_| StoreError::Refused("clé de l'enregistrement illisible");
        let opened = Self::open(
            path,
            transcripts.worm(),
            (id.session, format.content()),
            (seal, again),
            || transcripts.data_key(session, format, key).map_err(unread),
        )?;
        Ok(match opened {
            Opened::Partial(mut stored) if seal.is_none() && format == Format::Asciicast => {
                let key = transcripts
                    .state_key(session, id.segment, key)
                    .map_err(unread)?;
                let at = transcripts.state_path(session, id.segment);
                stored.states = Some(StateFile::open(&at, key)?);
                Opened::Partial(stored)
            }
            opened => opened,
        })
    }

    /// Opens the file of a recording, created if it is absent. With `seal`,
    /// it is that of a sealed one: what is already whole stays, what is
    /// longer is cut. Without, a file already immutable is refused, unless
    /// it is opened `again`: the stop of a core came before the database
    /// knew its seal. `key` gives the data key, twice at most.
    pub(super) fn open(
        path: &Path,
        worm: bool,
        (recording, content): ([u8; 16], Content),
        (seal, again): (Option<&Seal>, bool),
        key: impl Fn() -> Result<DataKey, StoreError>,
    ) -> Result<Opened, StoreError> {
        let new = |file| -> Result<Opened, StoreError> {
            Ok(Opened::Partial(Box::new(Self {
                file,
                opener: match seal {
                    Some(_) => None,
                    None => Some(Opener::new(key()?, recording, content)),
                },
                hasher: Hasher::new(),
                plain: Vec::new(),
                states: None,
                failed: false,
            })))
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
                None if again => {}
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
        let len = authentic(path, limit, &mut opener, &mut hasher, |_| Ok(()))?;
        // An opener that met a chunk it refuses goes no further.
        if len < size.min(limit) {
            opener = Opener::new(key()?, recording, content);
            hasher = Hasher::new();
            authentic(path, len, &mut opener, &mut hasher, |_| Ok(()))?;
        }
        Ok(Opened::Partial(Box::new(Self {
            file: reopen(path, worm, len)?,
            opener: seal.is_none().then_some(opener),
            hasher,
            plain: Vec::new(),
            states: None,
            failed: false,
        })))
    }

    /// Keeps the state of the recording after the bytes written so far.
    pub(super) fn keep(&mut self, state: &SealedState) -> Result<(), StoreError> {
        let len = self.len();
        let Some(states) = &mut self.states else {
            return Err(StoreError::Refused("état d'un enregistrement sans état"));
        };
        if states.put_sealed(state, len)? {
            Ok(())
        } else {
            Err(StoreError::Refused("état non authentique ou dépassé"))
        }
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

#[cfg(test)]
mod tests {
    use ostena_common::secret::SecretBytes;
    use ostena_crypto::recording::EncryptWriter;
    use proptest::prelude::*;

    use super::*;
    use crate::transcripts::files::discard;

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
        match Stored::open(path, false, (ID, Content::Matroska), (seal, false), key).unwrap() {
            Opened::Partial(stored) => *stored,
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
