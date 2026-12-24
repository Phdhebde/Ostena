//! Where a transcript stands, kept beside its file so that another core can
//! go on with it (ADR-0041, section 8).
//!
//! An asciicast does not say how many bytes of the stream of the agent it
//! holds, nor what was left of a cut UTF-8 sequence. The writer keeps that,
//! after each flush, in `<session>.state` (`<session>.<n>.state` for a later
//! segment), and the copy on the other node has it before the agent is told
//! anything. The other formats hold the stream as it came: reading them again
//! is enough.
//!
//! The file has two slots, written in turn: a write cut by a crash costs the
//! last state only, and nothing of it was acknowledged. Each is sealed by
//! AES-256-GCM (random nonce) under a key of its segment, derived
//! (HKDF-SHA-256, a domain of its own) from the master key of the recordings,
//! with the wrapped key of the segment as salt: a state opens for its segment
//! alone, and no longer once the purge has destroyed that key. It holds at
//! most three bytes of the output of the session.

use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;

use ostena_common::secret::SecretBytes;
use ostena_crypto::CryptoError;
use ostena_crypto::aead::{self, AeadKey};
use ostena_recorder::resume::STATE_LEN;
use ostena_recorder::{CastState, EndReason};
use ostena_tunnel::Uuid;

/// Bytes of a state: two offsets, the end, the state of the writer.
const PLAIN_LEN: usize = 8 + 8 + 1 + STATE_LEN;
/// Bytes of a sealed state.
pub(crate) const SEALED_LEN: usize = PLAIN_LEN + aead::OVERHEAD;
/// A state as stored, and as sent to the other node.
pub(crate) type SealedState = [u8; SEALED_LEN];

/// Domains of the keys of the states.
const MASTER_INFO: &[u8] = b"ostena/recording/state/v1";
const SEGMENT_INFO: &[u8] = b"ostena/recording/state-segment/v1\0";

/// The state of a transcript after whole frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct State {
    /// Bytes of the file of the segment.
    pub(crate) len: u64,
    /// Bytes of the stream of the agent, from its start.
    pub(crate) mark: u64,
    pub(crate) cast: CastState,
    /// Its end frame is among them.
    pub(crate) ended: Option<EndReason>,
}

impl State {
    fn encode(&self) -> [u8; PLAIN_LEN] {
        let mut out = [0; PLAIN_LEN];
        out[..8].copy_from_slice(&self.len.to_be_bytes());
        out[8..16].copy_from_slice(&self.mark.to_be_bytes());
        out[16] = self.ended.map_or(0, |reason| reason as u8);
        out[17..].copy_from_slice(&self.cast.encode());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let (len, rest) = bytes.split_first_chunk()?;
        let (mark, rest) = rest.split_first_chunk()?;
        let (&end, cast) = rest.split_first()?;
        Some(Self {
            len: u64::from_be_bytes(*len),
            mark: u64::from_be_bytes(*mark),
            cast: CastState::decode(cast)?,
            ended: match end {
                0 => None,
                reason => Some(EndReason::from_u8(reason)?),
            },
        })
    }
}

/// What the keys of the states are derived from.
pub(super) struct StateMaster(SecretBytes);

impl StateMaster {
    pub(super) fn new(master: &SecretBytes) -> Result<Self, CryptoError> {
        ostena_crypto::hkdf::derive(&[], master, MASTER_INFO, aead::KEY_LEN).map(Self)
    }

    /// The key of the states of a segment.
    pub(super) fn key(
        &self,
        session: Uuid,
        segment: u16,
        wrapped: &[u8],
    ) -> Result<StateKey, CryptoError> {
        let mut info = SEGMENT_INFO.to_vec();
        info.extend_from_slice(&session.to_bytes());
        info.extend_from_slice(&segment.to_be_bytes());
        let key = ostena_crypto::hkdf::derive(wrapped, &self.0, &info, aead::KEY_LEN)?;
        Ok(StateKey(AeadKey::from_bytes(&key)?))
    }
}

/// The key of the states of one segment.
pub(crate) struct StateKey(AeadKey);

impl StateKey {
    fn seal(&self, state: &State) -> io::Result<SealedState> {
        let plain = SecretBytes::from(state.encode().to_vec());
        self.0
            .seal(&plain, &[])
            .ok()
            .and_then(|sealed| sealed.try_into().ok())
            .ok_or_else(|| io::Error::other("état de l'enregistrement non chiffré"))
    }

    fn open(&self, sealed: &[u8]) -> Option<State> {
        let plain = self.0.open(sealed, &[]).ok()?;
        // SECRET-EXPOSURE: decoded in place, never copied out nor logged.
        #[expect(clippy::disallowed_methods)]
        let state = State::decode(plain.expose_secret());
        state
    }
}

/// The states of a segment on the disk.
pub(crate) struct StateFile {
    key: StateKey,
    file: File,
    /// The last one, as sealed too, and the slot of the next.
    last: Option<(State, SealedState)>,
    next: usize,
}

impl StateFile {
    /// Opens the states at `path`, made if absent.
    pub(crate) fn open(path: &Path, key: StateKey) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        let mut bytes = Vec::with_capacity(2 * SEALED_LEN);
        (&mut file)
            .take(2 * SEALED_LEN as u64)
            .read_to_end(&mut bytes)?;
        let last = bytes
            .as_chunks::<SEALED_LEN>()
            .0
            .iter()
            .enumerate()
            .filter_map(|(slot, sealed)| Some((slot, key.open(sealed)?, *sealed)))
            .max_by_key(|(_, state, _)| (state.mark, state.len));
        Ok(Self {
            key,
            file,
            next: last.as_ref().map_or(0, |(slot, ..)| 1 - slot),
            last: last.map(|(_, state, sealed)| (state, sealed)),
        })
    }

    /// The last state of the file at `path`, if there is one of this key.
    pub(crate) fn read(path: &Path, key: StateKey) -> io::Result<Option<(State, SealedState)>> {
        if path.exists() {
            Ok(Self::open(path, key)?.last)
        } else {
            Ok(None)
        }
    }

    fn write(&mut self, state: State, sealed: &SealedState) -> io::Result<()> {
        self.file
            .seek(SeekFrom::Start((self.next * SEALED_LEN) as u64))?;
        self.file.write_all(sealed)?;
        self.next = 1 - self.next;
        self.last = Some((state, *sealed));
        Ok(())
    }

    /// Keeps `state`; as sealed, for the other node.
    pub(crate) fn put(&mut self, state: State) -> io::Result<SealedState> {
        let sealed = self.key.seal(&state)?;
        self.write(state, &sealed)?;
        Ok(sealed)
    }

    /// Keeps a state sealed by the other node, that of a file of which this
    /// one has `len` bytes; `false` if it is not authentic, beyond them or
    /// behind the last.
    #[cfg_attr(
        not(any(target_os = "linux", test)),
        expect(dead_code, reason = "a pair")
    )]
    pub(crate) fn put_sealed(&mut self, sealed: &SealedState, len: u64) -> io::Result<bool> {
        let Some(state) = self.key.open(sealed) else {
            return Ok(false);
        };
        let behind = self.last.as_ref().is_some_and(|(l, _)| state.mark < l.mark);
        if state.len > len || behind {
            return Ok(false);
        }
        self.write(state, sealed)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use ostena_recorder::{CastWriter, Event, Frame};
    use proptest::prelude::*;

    use super::*;

    fn cast(output: &[u8]) -> CastState {
        let mut writer = CastWriter::new(Vec::new(), [1; 16]);
        let mut push = |at_us, event| writer.push(&Frame { at_us, event }).unwrap();
        push(
            0,
            Event::Start {
                cols: 80,
                rows: 24,
                started_ms: 0,
                term: String::new(),
                command: None,
            },
        );
        if !output.is_empty() {
            push(7, Event::Output(output.to_vec()));
        }
        writer.state().unwrap()
    }

    fn state(mark: u64, len: u64) -> State {
        State {
            len,
            mark,
            cast: cast(b"ab\xf0\x9f"),
            ended: None,
        }
    }

    fn key(segment: u16, wrapped: &[u8]) -> StateKey {
        StateMaster::new(&SecretBytes::from((0..32).collect::<Vec<u8>>()))
            .unwrap()
            .key(Uuid::from_bytes([9; 16]), segment, wrapped)
            .unwrap()
    }

    fn read(path: &Path, key: StateKey) -> Option<State> {
        StateFile::read(path, key).unwrap().map(|(state, _)| state)
    }

    fn path(label: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("ostena-state-{label}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn the_last_whole_state_is_found_again() {
        let path = path("last");
        assert_eq!(read(&path, key(1, b"w")), None);
        let mut file = StateFile::open(&path, key(1, b"w")).unwrap();
        for n in 1..=5 {
            file.put(state(n * 10, n)).unwrap();
            let found = read(&path, key(1, b"w"));
            assert_eq!(found, Some(state(n * 10, n)));
        }
        // The fifth, in the first slot, is cut or altered: the fourth stays.
        let mut bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.len(), 2 * SEALED_LEN);
        bytes[40] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        let found = read(&path, key(1, b"w"));
        assert_eq!(found, Some(state(40, 4)));
        // Goes on over the altered one.
        let mut file = StateFile::open(&path, key(1, b"w")).unwrap();
        file.put(state(60, 6)).unwrap();
        let found = read(&path, key(1, b"w"));
        assert_eq!(found, Some(state(60, 6)));
        // Of another segment, or once its wrapped key is destroyed: nothing.
        assert_eq!(read(&path, key(2, b"w")), None);
        assert_eq!(read(&path, key(1, b"")), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_state_of_the_other_node_is_checked() {
        let [a, b] = [path("a"), path("b")];
        let mut from = StateFile::open(&a, key(1, b"w")).unwrap();
        let mut to = StateFile::open(&b, key(1, b"w")).unwrap();
        let first = from.put(state(10, 100)).unwrap();
        let second = from.put(state(20, 200)).unwrap();
        assert!(to.put_sealed(&second, 200).unwrap());
        // Behind, beyond the file, altered.
        assert!(!to.put_sealed(&first, 100).unwrap());
        assert!(!to.put_sealed(&second, 199).unwrap());
        let mut altered = second;
        altered[30] ^= 1;
        assert!(!to.put_sealed(&altered, 200).unwrap());
        assert_eq!(read(&b, key(1, b"w")), Some(state(20, 200)));
        for path in [a, b] {
            let _ = std::fs::remove_file(path);
        }
    }

    proptest! {
        #[test]
        fn states_round_trip(
            len in any::<u64>(), mark in any::<u64>(), end in 0u8..8,
            output in proptest::collection::vec(any::<u8>(), 0..9),
        ) {
            let given = State { len, mark, cast: cast(&output), ended: EndReason::from_u8(end) };
            prop_assert_eq!(State::decode(&given.encode()), Some(given.clone()));
            let mut bytes = given.encode();
            bytes[16] = 9;
            prop_assert_eq!(State::decode(&bytes), None);
        }
    }
}
