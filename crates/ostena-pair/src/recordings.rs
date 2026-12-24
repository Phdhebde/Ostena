//! The copy of the recordings, from the active core to the passive one
//! (ADR-0041, section 8): the messages that the two cores exchange through
//! the relays.
//!
//! ```text
//! core A ─ recordings.sock ─ relay A ══ TLS 1.3 ══ relay B ─ recordings.sock ─ core B
//! (active: SEND)                                              (passive: RECEIVE)
//! ```
//!
//! Both cores connect to the relay of their node: none has a listener of its
//! own. The passive one leaves a connection waiting, which the relay joins
//! to the next one from the other node.
//!
//! What crosses is the file as stored, encrypted by the active core
//! (ADR-0035), its key wrapped by the master key that both cores hold. The
//! relays see sizes and identifiers, never the content.
//!
//! **Frames**, integers big-endian: `length u32 ‖ number u32 ‖ kind u8 ‖
//! body`, the length being that of what follows it. Each request has one
//! answer, of the same number. The decoders are strict: what they accept
//! encodes to the same bytes.

use tokio::io::{AsyncRead, AsyncReadExt as _};

/// Name of the local socket, in `pair.socket_dir`.
pub const SOCKET: &str = "recordings.sock";
/// First byte of the active core on the local socket: join me to the core
/// of the other node.
pub const SEND: u8 = 1;
/// First byte of the passive core: join me to the next one that asks.
pub const RECEIVE: u8 = 2;
/// Version of these messages.
pub const VERSION: u16 = 2;
/// Most bytes of a file in one message.
pub const MAX_BYTES: usize = 256 * 1024;
/// Most bytes of the reason of a failure.
const MAX_REASON: usize = 256;
/// Bytes of a wrapped key (`ostena_crypto::recording::WRAPPED_LEN`).
const WRAPPED: usize = 61;
/// Longest frame, its length left out.
const MAX_FRAME: usize = MAX_BYTES + 128;
/// Bytes of the state of a recording, sealed by the active core: what
/// another one needs to go on after the bytes it comes with.
pub const STATE: usize = 84;

/// One file of a recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId {
    /// The access session.
    pub session: [u8; 16],
    /// The segment, from 1.
    pub segment: u16,
    /// What it contains, as in the header of the file: 1 to 3.
    pub content: u8,
}

/// The seal of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seal {
    /// Bytes of the file.
    pub size: u64,
    /// SHA-256 of the file.
    pub sha256: [u8; 32],
}

/// What the active core asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// First: the version. Answered by [`Response::Hello`].
    Hello {
        /// [`VERSION`].
        version: u16,
    },
    /// The link is alive. [`Response::Done`].
    Ping,
    /// The next bytes of this file follow. [`Response::Held`]: how many the
    /// other node has already, all of them authentic.
    Open {
        /// The file.
        file: FileId,
        /// Identifier of the master key, 16 hexadecimal digits.
        kid: [u8; 16],
        /// The key of the file, wrapped by that master key.
        wrapped: Box<[u8; WRAPPED]>,
        /// Sealed already.
        seal: Option<Seal>,
    },
    /// The bytes of an open file at `offset`, its end so far.
    /// [`Response::Held`], once written.
    Data {
        /// The file.
        file: FileId,
        /// Where they go.
        offset: u64,
        /// Up to [`MAX_BYTES`]; empty only with a state.
        bytes: Vec<u8>,
        /// The state of the recording after these bytes, if it has one.
        state: Option<Box<[u8; STATE]>>,
    },
    /// The file is whole: to check, sync and make immutable.
    /// [`Response::Done`].
    Seal {
        /// The file.
        file: FileId,
        /// What it must be.
        seal: Seal,
    },
    /// The recording is purged: to remove, if the database of the other
    /// node says so too. [`Response::Done`] once nothing is left.
    Remove {
        /// The access session.
        session: [u8; 16],
        /// As [`FileId::content`].
        content: u8,
    },
    /// Up to [`MAX_BYTES`] bytes of a sealed file, which the active node
    /// lacks. [`Response::Bytes`].
    Read {
        /// The file.
        file: FileId,
        /// From where.
        offset: u64,
    },
    /// The last state of a file, which the active node may have lost.
    /// [`Response::Bytes`], empty if there is none.
    State {
        /// The file.
        file: FileId,
    },
}

/// Why a request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Failure {
    /// Out of order, or beyond a limit.
    Refused = 1,
    /// The file cannot be written or read.
    Storage = 2,
    /// Not authentic, or not what the seal says.
    Altered = 3,
    /// The database of this node does not say so yet.
    NotYet = 4,
    /// This node does not have the master key.
    Key = 5,
}

impl Failure {
    fn of(byte: u8) -> Option<Self> {
        [
            Self::Refused,
            Self::Storage,
            Self::Altered,
            Self::NotYet,
            Self::Key,
        ]
        .into_iter()
        .find(|f| *f as u8 == byte)
    }
}

/// What the passive core answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// To [`Request::Hello`].
    Hello {
        /// [`VERSION`].
        version: u16,
        /// Identifies its storage: another one, or a new disk, has another.
        store: [u8; 16],
    },
    /// Done.
    Done,
    /// The bytes of the file that are written.
    Held {
        /// From its start.
        len: u64,
    },
    /// Part of a file, empty past its end.
    Bytes {
        /// At most [`MAX_BYTES`].
        bytes: Vec<u8>,
    },
    /// Not done.
    Failed {
        /// Why.
        failure: Failure,
        /// The same, for the log.
        reason: String,
    },
}

/// A frame that is not one of these messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("message de copie des enregistrements mal formé : {0}")]
pub struct Malformed(&'static str);

/// Reads the fields of a frame, all of them present.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        let (taken, rest) = self
            .0
            .split_at_checked(n)
            .ok_or(Malformed("message trop court"))?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        self.take(N)?
            .try_into()
            .map_err(|_| Malformed("message trop court"))
    }

    fn u8(&mut self) -> Result<u8, Malformed> {
        self.array().map(u8::from_be_bytes)
    }

    fn u16(&mut self) -> Result<u16, Malformed> {
        self.array().map(u16::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64, Malformed> {
        self.array().map(u64::from_be_bytes)
    }

    fn content(&mut self) -> Result<u8, Malformed> {
        let content = self.u8()?;
        if (1..=3).contains(&content) {
            Ok(content)
        } else {
            Err(Malformed("contenu inconnu"))
        }
    }

    fn file(&mut self) -> Result<FileId, Malformed> {
        let session = self.array()?;
        let segment = self.u16()?;
        if segment == 0 {
            return Err(Malformed("segment nul"));
        }
        Ok(FileId {
            session,
            segment,
            content: self.content()?,
        })
    }

    fn seal(&mut self) -> Result<Seal, Malformed> {
        Ok(Seal {
            size: self.u64()?,
            sha256: self.array()?,
        })
    }

    /// The rest, at most [`MAX_BYTES`].
    fn bytes(&mut self) -> Result<Vec<u8>, Malformed> {
        let rest = std::mem::take(&mut self.0);
        if rest.len() > MAX_BYTES {
            return Err(Malformed("morceau trop long"));
        }
        Ok(rest.to_vec())
    }

    fn end<T>(self, value: T) -> Result<T, Malformed> {
        if self.0.is_empty() {
            Ok(value)
        } else {
            Err(Malformed("octets en trop"))
        }
    }
}

/// Writes a frame, whose length is known at the end.
struct Frame(Vec<u8>);

impl Frame {
    fn new(number: u32, kind: u8) -> Self {
        let mut out = vec![0; 4];
        out.extend_from_slice(&number.to_be_bytes());
        out.push(kind);
        Self(out)
    }

    fn put(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    fn file(self, file: &FileId) -> Self {
        self.put(&file.session)
            .put(&file.segment.to_be_bytes())
            .put(&[file.content])
    }

    fn seal(self, seal: &Seal) -> Self {
        self.put(&seal.size.to_be_bytes()).put(&seal.sha256)
    }

    fn end(mut self) -> Vec<u8> {
        // Bounded by MAX_FRAME.
        let len = u32::try_from(self.0.len() - 4).unwrap_or(u32::MAX);
        self.0[..4].copy_from_slice(&len.to_be_bytes());
        self.0
    }
}

impl Request {
    /// The frame of this request, its length included.
    #[must_use]
    pub fn encode(&self, number: u32) -> Vec<u8> {
        match self {
            Self::Hello { version } => Frame::new(number, 0).put(&version.to_be_bytes()),
            Self::Ping => Frame::new(number, 1),
            Self::Open {
                file,
                kid,
                wrapped,
                seal,
            } => {
                let frame = Frame::new(number, 2)
                    .file(file)
                    .put(kid)
                    .put(&wrapped[..])
                    .put(&[u8::from(seal.is_some())]);
                match seal {
                    Some(seal) => frame.seal(seal),
                    None => frame,
                }
            }
            Self::Data {
                file,
                offset,
                bytes,
                state,
            } => Frame::new(number, 3)
                .file(file)
                .put(&offset.to_be_bytes())
                .put(&[u8::from(state.is_some())])
                .put(state.as_ref().map_or(&[], |s| &s[..]))
                .put(bytes),
            Self::Seal { file, seal } => Frame::new(number, 4).file(file).seal(seal),
            Self::Remove { session, content } => {
                Frame::new(number, 5).put(session).put(&[*content])
            }
            Self::Read { file, offset } => {
                Frame::new(number, 6).file(file).put(&offset.to_be_bytes())
            }
            Self::State { file } => Frame::new(number, 7).file(file),
        }
        .end()
    }

    /// Reads a frame, its length left out.
    ///
    /// # Errors
    ///
    /// [`Malformed`].
    pub fn decode(frame: &[u8]) -> Result<(u32, Self), Malformed> {
        let mut f = Fields(frame);
        let number = f.array().map(u32::from_be_bytes)?;
        let request = match f.u8()? {
            0 => Self::Hello { version: f.u16()? },
            1 => Self::Ping,
            2 => Self::Open {
                file: f.file()?,
                kid: {
                    let kid = f.array::<16>()?;
                    if !kid.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                        return Err(Malformed("identifiant de clé"));
                    }
                    kid
                },
                wrapped: Box::new(f.array()?),
                seal: match f.u8()? {
                    0 => None,
                    1 => Some(f.seal()?),
                    _ => return Err(Malformed("drapeau")),
                },
            },
            3 => {
                let (file, offset) = (f.file()?, f.u64()?);
                let state = match f.u8()? {
                    0 => None,
                    1 => Some(Box::new(f.array()?)),
                    _ => return Err(Malformed("drapeau")),
                };
                let bytes = f.bytes()?;
                if bytes.is_empty() && state.is_none() {
                    return Err(Malformed("morceau vide"));
                }
                Self::Data {
                    file,
                    offset,
                    bytes,
                    state,
                }
            }
            4 => Self::Seal {
                file: f.file()?,
                seal: f.seal()?,
            },
            5 => Self::Remove {
                session: f.array()?,
                content: f.content()?,
            },
            6 => Self::Read {
                file: f.file()?,
                offset: f.u64()?,
            },
            7 => Self::State { file: f.file()? },
            _ => return Err(Malformed("demande inconnue")),
        };
        f.end((number, request))
    }
}

impl Response {
    /// The frame of this answer, its length included.
    #[must_use]
    pub fn encode(&self, number: u32) -> Vec<u8> {
        match self {
            Self::Hello { version, store } => {
                Frame::new(number, 0).put(&version.to_be_bytes()).put(store)
            }
            Self::Done => Frame::new(number, 1),
            Self::Held { len } => Frame::new(number, 2).put(&len.to_be_bytes()),
            Self::Bytes { bytes } => Frame::new(number, 3).put(bytes),
            Self::Failed { failure, reason } => {
                let end = reason.floor_char_boundary(MAX_REASON);
                Frame::new(number, 4)
                    .put(&[*failure as u8])
                    .put(&reason.as_bytes()[..end])
            }
        }
        .end()
    }

    /// Reads a frame, its length left out.
    ///
    /// # Errors
    ///
    /// [`Malformed`].
    pub fn decode(frame: &[u8]) -> Result<(u32, Self), Malformed> {
        let mut f = Fields(frame);
        let number = f.array().map(u32::from_be_bytes)?;
        let response = match f.u8()? {
            0 => Self::Hello {
                version: f.u16()?,
                store: f.array()?,
            },
            1 => Self::Done,
            2 => Self::Held { len: f.u64()? },
            3 => Self::Bytes { bytes: f.bytes()? },
            4 => {
                let failure = Failure::of(f.u8()?).ok_or(Malformed("échec inconnu"))?;
                let reason = f.bytes()?;
                if reason.len() > MAX_REASON {
                    return Err(Malformed("raison trop longue"));
                }
                Self::Failed {
                    failure,
                    reason: String::from_utf8(reason).map_err(|_| Malformed("raison"))?,
                }
            }
            _ => return Err(Malformed("réponse inconnue")),
        };
        f.end((number, response))
    }
}

/// The next frame of `stream`, its length left out; `None` at its end. Not
/// to be cancelled: the bytes read would be lost.
///
/// # Errors
///
/// An error of `stream`, a stream cut inside a frame, or a frame beyond the
/// limit, which is refused before it is read.
pub async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    if stream.read(&mut len[..1]).await? == 0 {
        return Ok(None);
    }
    stream.read_exact(&mut len[1..]).await?;
    let len = usize::try_from(u32::from_be_bytes(len)).unwrap_or(usize::MAX);
    if len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            Malformed("message trop long"),
        ));
    }
    let mut frame = vec![0; len];
    stream.read_exact(&mut frame).await?;
    Ok(Some(frame))
}

/// Fuzzing entry point: the two decoders accept only what they write.
///
/// # Panics
///
/// On a broken invariant.
pub fn fuzz(data: &[u8]) {
    if let Ok((number, request)) = Request::decode(data) {
        assert_eq!(&request.encode(number)[4..], data);
    }
    if let Ok((number, response)) = Response::decode(data) {
        assert_eq!(&response.encode(number)[4..], data);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn file() -> impl Strategy<Value = FileId> {
        (any::<[u8; 16]>(), 1..=u16::MAX, 1..=3u8).prop_map(|(session, segment, content)| FileId {
            session,
            segment,
            content,
        })
    }

    fn seal() -> impl Strategy<Value = Seal> {
        (any::<u64>(), any::<[u8; 32]>()).prop_map(|(size, sha256)| Seal { size, sha256 })
    }

    fn request() -> impl Strategy<Value = Request> {
        prop_oneof![
            any::<u16>().prop_map(|version| Request::Hello { version }),
            Just(Request::Ping),
            (file(), any::<[u8; 32]>(), proptest::option::of(seal())).prop_map(
                |(file, wrapped, seal)| {
                    let mut key = [7; WRAPPED];
                    key[..32].copy_from_slice(&wrapped);
                    Request::Open {
                        file,
                        kid: *b"0123456789abcdef",
                        wrapped: Box::new(key),
                        seal,
                    }
                }
            ),
            (
                file(),
                any::<u64>(),
                proptest::collection::vec(any::<u8>(), 0..200),
                proptest::option::of(any::<u8>())
            )
                .prop_filter("neither bytes nor state", |(.., bytes, state)| {
                    !bytes.is_empty() || state.is_some()
                })
                .prop_map(|(file, offset, bytes, state)| Request::Data {
                    file,
                    offset,
                    bytes,
                    state: state.map(|byte| Box::new([byte; STATE])),
                }),
            (file(), seal()).prop_map(|(file, seal)| Request::Seal { file, seal }),
            (any::<[u8; 16]>(), 1..=3u8)
                .prop_map(|(session, content)| Request::Remove { session, content }),
            (file(), any::<u64>()).prop_map(|(file, offset)| Request::Read { file, offset }),
            file().prop_map(|file| Request::State { file }),
        ]
    }

    fn response() -> impl Strategy<Value = Response> {
        prop_oneof![
            (any::<u16>(), any::<[u8; 16]>())
                .prop_map(|(version, store)| Response::Hello { version, store }),
            Just(Response::Done),
            any::<u64>().prop_map(|len| Response::Held { len }),
            proptest::collection::vec(any::<u8>(), 0..200)
                .prop_map(|bytes| Response::Bytes { bytes }),
            (1..=5u8, "[a-zé ]{0,100}").prop_map(|(failure, reason)| Response::Failed {
                failure: Failure::of(failure).unwrap(),
                reason,
            }),
        ]
    }

    proptest! {
        #[test]
        fn what_is_written_is_read(
            number in any::<u32>(), request in request(), response in response()
        ) {
            let frame = request.encode(number);
            prop_assert_eq!(frame.len() - 4, u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize);
            prop_assert_eq!(Request::decode(&frame[4..]), Ok((number, request)));
            // Cut anywhere, it is refused, or it is another whole message.
            for cut in 4..frame.len() {
                fuzz(&frame[4..cut]);
            }
            let frame = response.encode(number);
            prop_assert_eq!(Response::decode(&frame[4..]), Ok((number, response)));
        }

        #[test]
        fn any_bytes_are_read_strictly(data in proptest::collection::vec(any::<u8>(), 0..300)) {
            fuzz(&data);
        }
    }

    #[tokio::test]
    async fn a_frame_beyond_the_limit_is_refused_before_it_is_read() {
        let mut long: &[u8] = &u32::MAX.to_be_bytes();
        assert!(read_frame(&mut long).await.is_err());
        let mut end: &[u8] = &[];
        assert_eq!(read_frame(&mut end).await.unwrap(), None);
        let frame = Request::Ping.encode(3);
        let mut cut = &frame[..frame.len() - 1];
        assert!(read_frame(&mut cut).await.is_err());
        let most = Request::Data {
            file: FileId {
                session: [1; 16],
                segment: 1,
                content: 1,
            },
            offset: 0,
            bytes: vec![0; MAX_BYTES],
            state: Some(Box::new([0; STATE])),
        }
        .encode(1);
        assert!(read_frame(&mut most.as_slice()).await.unwrap().is_some());
    }
}
