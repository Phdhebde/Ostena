//! Encryption at rest of session recordings (ADR-0035): AES-256-GCM in
//! chunks, under a random key per recording, wrapped by a master key of
//! the core.
//!
//! **Stream format** (version 1), integers big-endian:
//!
//! ```text
//! header  = "OSTRECE1" ‖ suite u8 (1) ‖ content u8 ‖ 0 u16 ‖ recording id (16)
//! chunk   = word u32 ‖ AES-256-GCM(data key, nonce, aad, plaintext) ‖ tag (16)
//! word    = final (bit 31) ‖ plaintext length (bits 0 to 16, at most 65 536)
//! nonce   = 0 u32 ‖ chunk index u64 (0, 1, 2…)
//! aad     = header (28 bytes) ‖ word
//! ```
//!
//! The file is the header, then chunks. The nonce is the chunk index: a
//! chunk moved, dropped or repeated does not open. The word, with its
//! final bit, is authenticated: the stream ends with exactly one final
//! chunk (possibly empty), so a truncated file is told apart from a
//! complete one, even at a chunk boundary. Only the final chunk may be
//! empty. The header, in every associated data, binds each chunk to its
//! recording and its content type.
//!
//! **Keys.** A data key is drawn for each recording and used for that one
//! file only, written once and never reopened for writing: the deterministic
//! nonces never repeat under a key. It is stored wrapped (AES-256-GCM,
//! random nonce, [`crate::aead`]) under a key derived from the master key,
//! the associated data naming the recording and its content type. Destroying
//! the wrapped key makes every copy of the file unreadable (crypto-erasure).
//!
//! The writer ([`EncryptWriter`]) hashes what it writes (SHA-256 of the
//! ciphertext): the seal of the audit chain is over the encrypted file and
//! is checked without any key. The reader ([`Opener`], sans I/O, and
//! [`DecryptReader`]) holds at most one chunk.

use std::io::{self, Read, Write};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ostena_common::secret::SecretBytes;

use crate::CryptoError;
use crate::aead::AeadKey;
use crate::sha256::Hasher;

/// First bytes of an encrypted recording.
pub const MAGIC: [u8; 8] = *b"OSTRECE1";
/// The only suite: AES-256-GCM, chunks of at most [`CHUNK`] bytes.
const SUITE: u8 = 1;
/// Bytes of the header.
pub const HEADER_LEN: usize = MAGIC.len() + 4 + 16;
/// Largest plaintext of a chunk.
pub const CHUNK: usize = 64 * 1024;
/// Bytes of the chunk word.
const WORD_LEN: usize = 4;
/// Bytes of a tag.
const TAG_LEN: usize = 16;
/// Bytes added to each chunk.
pub const CHUNK_OVERHEAD: usize = WORD_LEN + TAG_LEN;
/// Final bit of the word.
const FINAL: u32 = 1 << 31;
/// Chunks under one data key: far beyond any recording (256 Tio).
const MAX_CHUNKS: u64 = 1 << 32;
/// Bytes of a key.
pub const KEY_LEN: usize = 32;
/// Bytes of a wrapped data key.
pub const WRAPPED_LEN: usize = crate::aead::OVERHEAD + KEY_LEN;

/// Domain of the wrapping key derived from the master key.
const WRAP_INFO: &[u8] = b"ostena/recording/wrap/v1";
/// Domain of the identifier of the master key.
const KID_INFO: &[u8] = b"ostena/recording/key-id/v1";
/// Domain of the associated data of a wrapped key.
const WRAP_AAD: &[u8] = b"ostena/recording-key/v1\0";

/// What an encrypted recording contains, bound to its chunks and to its
/// wrapped key: a key or a chunk of one type does not open as another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Content {
    /// SSH transcript, asciicast v2 (ADR-0016).
    Asciicast = 1,
    /// Graphical recording, Matroska (ADR-0023, ADR-0029).
    Matroska = 2,
    /// Journal of a web application, `web-jsonl-v1` (ADR-0030).
    WebJsonl = 3,
}

impl Content {
    fn of(byte: u8) -> Option<Self> {
        [Self::Asciicast, Self::Matroska, Self::WebJsonl]
            .into_iter()
            .find(|c| *c as u8 == byte)
    }
}

/// Why an encrypted recording does not open. The cryptographic reasons
/// (key, content) are not told apart from one another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    /// Not an encrypted recording of this version, of this recording and
    /// content type; or a malformed chunk word; or data after the final
    /// chunk.
    #[error("enregistrement chiffré mal formé")]
    Format,
    /// A chunk does not authenticate: another key, altered, moved.
    #[error("enregistrement chiffré : morceau non authentique")]
    Decrypt,
    /// The stream ends before its final chunk.
    #[error("enregistrement chiffré tronqué : pas de morceau final")]
    Truncated,
}

/// The header of a recording.
fn header(recording: [u8; 16], content: Content) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[..8].copy_from_slice(&MAGIC);
    out[8] = SUITE;
    out[9] = content as u8;
    out[12..].copy_from_slice(&recording);
    out
}

/// The recording identifier and content type of an encrypted file, read
/// from its header, without any key (to tell an encrypted file from a
/// plaintext one).
#[must_use]
pub fn identify(file_start: &[u8]) -> Option<([u8; 16], Content)> {
    let head = file_start.get(..HEADER_LEN)?;
    if head[..8] != MAGIC || head[8] != SUITE || head[10..12] != [0, 0] {
        return None;
    }
    let content = Content::of(head[9])?;
    let mut recording = [0u8; 16];
    recording.copy_from_slice(&head[12..]);
    Some((recording, content))
}

fn nonce(index: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&index.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn aad(header: &[u8; HEADER_LEN], word: u32) -> [u8; HEADER_LEN + WORD_LEN] {
    let mut out = [0u8; HEADER_LEN + WORD_LEN];
    out[..HEADER_LEN].copy_from_slice(header);
    out[HEADER_LEN..].copy_from_slice(&word.to_be_bytes());
    out
}

/// The key of one recording. No `Debug`, no `Clone`: it lives in memory
/// while its file is written or read, and is stored only wrapped.
pub struct DataKey(LessSafeKey);

impl DataKey {
    /// Draws a new key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`].
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = SecretBytes::from(vec![0u8; KEY_LEN]);
        // SECRET-EXPOSURE: the buffer is filled in place by the system generator.
        #[expect(clippy::disallowed_methods)]
        crate::rand::fill(bytes.expose_secret_mut())?;
        Self::from_bytes(&bytes)
    }

    /// A key from its 32 bytes (tests, fuzzing, and unwrapping).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for another length.
    pub fn from_bytes(bytes: &SecretBytes) -> Result<Self, CryptoError> {
        // SECRET-EXPOSURE: the key is handed to AES-GCM.
        #[expect(clippy::disallowed_methods)]
        let raw = bytes.expose_secret();
        if raw.len() != KEY_LEN {
            return Err(CryptoError::InvalidKey);
        }
        let unbound = UnboundKey::new(&AES_256_GCM, raw).map_err(|_| CryptoError::InvalidKey)?;
        Ok(Self(LessSafeKey::new(unbound)))
    }
}

/// The master key of the recordings: wraps and unwraps the data keys. No
/// `Debug`, no `Clone`.
pub struct MasterKey {
    wrap: AeadKey,
    kid: String,
}

impl MasterKey {
    /// The master key from its 32 bytes; the wrapping key and the
    /// identifier are derived from it (HKDF-SHA-256, separate domains).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for another length or a key of identical
    /// bytes (an all-zero or uninitialised buffer).
    pub fn new(bytes: &SecretBytes) -> Result<Self, CryptoError> {
        {
            // SECRET-EXPOSURE: length and degenerate-key checks only.
            #[expect(clippy::disallowed_methods)]
            let raw = bytes.expose_secret();
            if raw.len() != KEY_LEN || raw.iter().all(|b| *b == raw[0]) {
                return Err(CryptoError::InvalidKey);
            }
        }
        let wrap = AeadKey::from_bytes(&crate::hkdf::derive(&[], bytes, WRAP_INFO, KEY_LEN)?)?;
        let id = crate::hkdf::derive(&[], bytes, KID_INFO, 8)?;
        // SECRET-EXPOSURE: a one-way identifier of the key, made to be shown.
        #[expect(clippy::disallowed_methods)]
        let kid = id.expose_secret().iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
        Ok(Self { wrap, kid })
    }

    /// The identifier of the key (16 hexadecimal digits), stored with each
    /// wrapped key: after a rotation, it tells which master key opens it.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Draws the data key of a new recording and returns it with its
    /// wrapped form ([`WRAPPED_LEN`] bytes), to be stored apart from the
    /// file.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`], or [`CryptoError::Decrypt`] if the library
    /// fails.
    pub fn new_data_key(
        &self,
        recording: [u8; 16],
        content: Content,
    ) -> Result<(DataKey, Vec<u8>), CryptoError> {
        let mut bytes = SecretBytes::from(vec![0u8; KEY_LEN]);
        // SECRET-EXPOSURE: the buffer is filled in place by the system generator.
        #[expect(clippy::disallowed_methods)]
        crate::rand::fill(bytes.expose_secret_mut())?;
        let wrapped = self.wrap.seal(&bytes, &wrap_aad(recording, content))?;
        Ok((DataKey::from_bytes(&bytes)?, wrapped))
    }

    /// Unwraps the data key of `recording`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Decrypt`] for another master key, another recording
    /// or content type, or an altered wrapped key.
    pub fn open_data_key(
        &self,
        wrapped: &[u8],
        recording: [u8; 16],
        content: Content,
    ) -> Result<DataKey, CryptoError> {
        if wrapped.len() != WRAPPED_LEN {
            return Err(CryptoError::Decrypt);
        }
        let bytes = self.wrap.open(wrapped, &wrap_aad(recording, content))?;
        DataKey::from_bytes(&bytes).map_err(|_| CryptoError::Decrypt)
    }
}

fn wrap_aad(recording: [u8; 16], content: Content) -> Vec<u8> {
    let mut out = Vec::with_capacity(WRAP_AAD.len() + 17);
    out.extend_from_slice(WRAP_AAD);
    out.extend_from_slice(&recording);
    out.push(content as u8);
    out
}

/// Size and SHA-256 of an encrypted file, as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Written {
    /// Bytes of the file.
    pub size: u64,
    /// SHA-256 of the file.
    pub sha256: [u8; 32],
}

/// Encrypts a recording as it is written to `W`. Buffers at most one
/// chunk; [`Write::flush`] writes what is buffered as a (short) chunk, so
/// that what was flushed is in the file. [`EncryptWriter::finish`] writes
/// the final chunk: a writer dropped without it leaves a truncated file,
/// which the reader refuses ([`OpenError::Truncated`]).
///
/// After an error of `W`, the writer refuses everything: the file may hold
/// part of a chunk.
pub struct EncryptWriter<W: Write> {
    inner: W,
    key: DataKey,
    header: [u8; HEADER_LEN],
    index: u64,
    /// The word slot, the plaintext buffered, room for the tag.
    buf: Vec<u8>,
    hasher: Hasher,
    failed: bool,
}

impl<W: Write> EncryptWriter<W> {
    /// Writes the header of `recording` to `inner` and returns the writer.
    ///
    /// # Errors
    ///
    /// An error of `inner`.
    pub fn new(
        mut inner: W,
        key: DataKey,
        recording: [u8; 16],
        content: Content,
    ) -> io::Result<Self> {
        let header = header(recording, content);
        inner.write_all(&header)?;
        let mut hasher = Hasher::new();
        hasher.update(&header);
        let mut buf = Vec::with_capacity(CHUNK_OVERHEAD + CHUNK);
        buf.extend_from_slice(&[0; WORD_LEN]);
        Ok(Self {
            inner,
            key,
            header,
            index: 0,
            buf,
            hasher,
            failed: false,
        })
    }

    /// What has reached `W` so far: size and SHA-256.
    pub fn written(&self) -> Written {
        Written {
            size: self.hasher.len(),
            sha256: self.hasher.digest(),
        }
    }

    fn check(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("écrivain chiffrant en échec"));
        }
        Ok(())
    }

    /// Encrypts and writes the buffered plaintext as one chunk.
    fn emit(&mut self, last: bool) -> io::Result<()> {
        self.check()?;
        if self.index >= MAX_CHUNKS {
            self.failed = true;
            return Err(io::Error::other(
                "enregistrement chiffré : trop de morceaux",
            ));
        }
        let len = self.buf.len() - WORD_LEN;
        // At most CHUNK (2^16): fits in the 17 low bits.
        let word = u32::try_from(len).unwrap_or(u32::MAX) | if last { FINAL } else { 0 };
        self.buf[..WORD_LEN].copy_from_slice(&word.to_be_bytes());
        let sealed = self.key.0.seal_in_place_separate_tag(
            nonce(self.index),
            Aad::from(aad(&self.header, word)),
            &mut self.buf[WORD_LEN..],
        );
        let Ok(tag) = sealed else {
            self.failed = true;
            return Err(io::Error::other("échec du chiffrement"));
        };
        self.buf.extend_from_slice(tag.as_ref());
        if let Err(e) = self.inner.write_all(&self.buf) {
            self.failed = true;
            return Err(e);
        }
        self.hasher.update(&self.buf);
        self.index += 1;
        self.buf.truncate(WORD_LEN);
        Ok(())
    }

    /// Writes the final chunk, flushes `W` and returns it with what was
    /// written. Syncing to disk is the caller's.
    ///
    /// # Errors
    ///
    /// An error of `W`, or a writer already in error.
    pub fn finish(mut self) -> io::Result<(W, Written)> {
        self.emit(true)?;
        self.inner.flush()?;
        let written = self.written();
        Ok((self.inner, written))
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.check()?;
        let room = CHUNK + WORD_LEN - self.buf.len();
        let n = data.len().min(room);
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() == CHUNK + WORD_LEN {
            self.emit(false)?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        if self.buf.len() > WORD_LEN {
            self.emit(false)?;
        }
        self.inner.flush()
    }
}

/// Where the opener is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Header,
    Chunks,
    Done,
}

/// Decrypts an encrypted recording fed in pieces of any size, without I/O.
/// Holds at most one chunk. Plaintext is handed out only once its chunk is
/// authenticated; a stream is complete only after its final chunk.
pub struct Opener {
    key: DataKey,
    header: [u8; HEADER_LEN],
    state: State,
    index: u64,
    pending: Vec<u8>,
    failed: Option<OpenError>,
}

impl Opener {
    /// An opener for the recording `recording` of type `content`, under
    /// its data key.
    #[must_use]
    pub fn new(key: DataKey, recording: [u8; 16], content: Content) -> Self {
        Self {
            key,
            header: header(recording, content),
            state: State::Header,
            index: 0,
            pending: Vec::new(),
            failed: None,
        }
    }

    /// Feeds `input` and appends to `out` the plaintext of every chunk it
    /// completes. After an error, every call returns it.
    ///
    /// # Errors
    ///
    /// [`OpenError::Format`] or [`OpenError::Decrypt`].
    pub fn feed(&mut self, mut input: &[u8], out: &mut Vec<u8>) -> Result<(), OpenError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let result = self.feed_inner(&mut input, out);
        if let Err(e) = result {
            self.failed = Some(e);
            self.pending.clear();
        }
        result
    }

    fn feed_inner(&mut self, input: &mut &[u8], out: &mut Vec<u8>) -> Result<(), OpenError> {
        while !input.is_empty() {
            match self.state {
                State::Done => return Err(OpenError::Format),
                State::Header => {
                    if !self.fill(input, HEADER_LEN) {
                        return Ok(());
                    }
                    if self.pending[..] != self.header[..] {
                        return Err(OpenError::Format);
                    }
                    self.pending.clear();
                    self.state = State::Chunks;
                }
                State::Chunks => {
                    if !self.fill(input, WORD_LEN) {
                        return Ok(());
                    }
                    let word = u32::from_be_bytes([
                        self.pending[0],
                        self.pending[1],
                        self.pending[2],
                        self.pending[3],
                    ]);
                    let last = word & FINAL != 0;
                    let len = (word & !FINAL) as usize;
                    if len > CHUNK || (len == 0 && !last) || self.index >= MAX_CHUNKS {
                        return Err(OpenError::Format);
                    }
                    if !self.fill(input, WORD_LEN + len + TAG_LEN) {
                        return Ok(());
                    }
                    let plain = self
                        .key
                        .0
                        .open_in_place(
                            nonce(self.index),
                            Aad::from(aad(&self.header, word)),
                            &mut self.pending[WORD_LEN..],
                        )
                        .map_err(|_| OpenError::Decrypt)?;
                    out.extend_from_slice(plain);
                    self.pending.clear();
                    self.index += 1;
                    if last {
                        self.state = State::Done;
                    }
                }
            }
        }
        Ok(())
    }

    /// Moves bytes from `input` until `pending` holds `want`; whether it
    /// holds at least that much (a chunk word is read again once its body
    /// is under way).
    fn fill(&mut self, input: &mut &[u8], want: usize) -> bool {
        let take = want.saturating_sub(self.pending.len()).min(input.len());
        // Exactly what the chunk needs, once: no doubling of the buffer.
        self.pending
            .reserve_exact(want.saturating_sub(self.pending.len()));
        self.pending.extend_from_slice(&input[..take]);
        *input = &input[take..];
        self.pending.len() >= want
    }

    /// Whether the final chunk was read.
    pub fn is_complete(&self) -> bool {
        self.failed.is_none() && self.state == State::Done
    }

    /// The end of the stream.
    ///
    /// # Errors
    ///
    /// The error met, or [`OpenError::Truncated`] before the final chunk.
    pub fn finish(&self) -> Result<(), OpenError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.state == State::Done {
            Ok(())
        } else {
            Err(OpenError::Truncated)
        }
    }
}

/// Bytes read from the inner reader at once.
pub const READ_SIZE: usize = 16 * 1024;

/// Decrypts an encrypted recording read from `R`, as plaintext. The end of
/// the plaintext (`Ok(0)`) comes only after the final chunk; a truncated or
/// altered stream gives an error ([`io::ErrorKind::UnexpectedEof`] or
/// [`io::ErrorKind::InvalidData`], wrapping the [`OpenError`]) after the
/// plaintext of the chunks that authenticate. Also hashes what it reads,
/// to compare with the seal ([`DecryptReader::read_so_far`]).
pub struct DecryptReader<R: Read> {
    inner: R,
    opener: Opener,
    plain: Vec<u8>,
    at: usize,
    raw: Vec<u8>,
    hasher: Hasher,
}

impl<R: Read> DecryptReader<R> {
    /// A reader of the recording `recording` of type `content` from
    /// `inner`, under its data key.
    pub fn new(inner: R, key: DataKey, recording: [u8; 16], content: Content) -> Self {
        Self {
            inner,
            opener: Opener::new(key, recording, content),
            // One read completes at most a full chunk and smaller ones
            // within the read: no growth past this.
            plain: Vec::with_capacity(CHUNK + READ_SIZE),
            at: 0,
            raw: vec![0; READ_SIZE],
            hasher: Hasher::new(),
        }
    }

    /// Size and SHA-256 of the encrypted bytes read so far.
    pub fn read_so_far(&self) -> Written {
        Written {
            size: self.hasher.len(),
            sha256: self.hasher.digest(),
        }
    }
}

fn io_error(e: OpenError) -> io::Error {
    let kind = if e == OpenError::Truncated {
        io::ErrorKind::UnexpectedEof
    } else {
        io::ErrorKind::InvalidData
    };
    io::Error::new(kind, e)
}

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.at == self.plain.len() {
            self.plain.clear();
            self.at = 0;
            let n = self.inner.read(&mut self.raw)?;
            if n == 0 {
                return self.opener.finish().map(|()| 0).map_err(io_error);
            }
            self.hasher.update(&self.raw[..n]);
            self.opener
                .feed(&self.raw[..n], &mut self.plain)
                .map_err(io_error)?;
        }
        let n = out.len().min(self.plain.len() - self.at);
        out[..n].copy_from_slice(&self.plain[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// A window of plaintext read by [`read_window`].
#[derive(Debug, Default)]
pub struct Window {
    /// The plaintext of the chunks read, every one authenticated.
    pub plain: Vec<u8>,
    /// Encrypted bytes read: the next window starts this far after the
    /// start of this one, at a chunk boundary.
    pub consumed: u64,
    /// Number of the next chunk.
    pub next_index: u64,
    /// `None` while the stream goes on; `Some(Ok(()))` once the final
    /// chunk is read; `Some(Err(_))` when it stopped: the plaintext before
    /// it stays authentic ([`OpenError::Truncated`] for a stream that ends
    /// before its final chunk).
    pub end: Option<Result<(), OpenError>>,
}

/// Reads whole chunks of the recording `recording` of type `content` from
/// `inner`, until at least `want` bytes of plaintext or the end: the
/// replay of a large recording by windows (ADR-0023, § 7, PR 14b of
/// plan M3), without holding the file.
///
/// `inner` is positioned at the start of the file (`index` 0, `header`
/// true: the header is checked first) or at the boundary of chunk `index`
/// given by an earlier window (`header` false). A wrong position or
/// number fails to authenticate, as a moved chunk does: the nonce and the
/// associated data bind each chunk to its number and to its recording.
///
/// # Errors
///
/// An I/O error of `inner`.
pub fn read_window<R: Read>(
    inner: &mut R,
    key: &DataKey,
    (recording, content): ([u8; 16], Content),
    (header_first, index): (bool, u64),
    want: usize,
) -> io::Result<Window> {
    let head = header(recording, content);
    let mut window = Window {
        plain: Vec::new(),
        consumed: 0,
        next_index: index,
        end: None,
    };
    if header_first {
        let mut read = [0u8; HEADER_LEN];
        if read_full(inner, &mut read)? < HEADER_LEN {
            window.end = Some(Err(OpenError::Truncated));
            return Ok(window);
        }
        if read != head {
            window.end = Some(Err(OpenError::Format));
            return Ok(window);
        }
        window.consumed = HEADER_LEN as u64;
    }
    let mut chunk = Vec::with_capacity(WORD_LEN + CHUNK + TAG_LEN);
    while window.plain.len() < want {
        let mut word = [0u8; WORD_LEN];
        let n = read_full(inner, &mut word)?;
        if n < WORD_LEN {
            window.end = Some(Err(OpenError::Truncated));
            return Ok(window);
        }
        let value = u32::from_be_bytes(word);
        let last = value & FINAL != 0;
        let len = (value & !FINAL) as usize;
        if len > CHUNK || (len == 0 && !last) || window.next_index >= MAX_CHUNKS {
            window.end = Some(Err(OpenError::Format));
            return Ok(window);
        }
        chunk.clear();
        chunk.resize(len + TAG_LEN, 0);
        if read_full(inner, &mut chunk)? < len + TAG_LEN {
            window.end = Some(Err(OpenError::Truncated));
            return Ok(window);
        }
        let Ok(plain) = key.0.open_in_place(
            nonce(window.next_index),
            Aad::from(aad(&head, value)),
            &mut chunk,
        ) else {
            window.end = Some(Err(OpenError::Decrypt));
            return Ok(window);
        };
        window.plain.extend_from_slice(plain);
        window.consumed += (WORD_LEN + len + TAG_LEN) as u64;
        window.next_index += 1;
        if last {
            // Nothing may follow the final chunk.
            let mut extra = [0u8; 1];
            window.end = Some(if read_full(inner, &mut extra)? == 0 {
                Ok(())
            } else {
                Err(OpenError::Format)
            });
            return Ok(window);
        }
    }
    Ok(window)
}

/// Reads until `buf` is full or the end of `inner`; the bytes read.
fn read_full<R: Read>(inner: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut at = 0;
    while at < buf.len() {
        match inner.read(&mut buf[at..]) {
            Ok(0) => break,
            Ok(n) => at += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(at)
}

/// Entry point of the cargo-fuzz target `recording_open` and of the stable
/// test that replays its corpus. Not part of the API.
#[doc(hidden)]
pub mod fuzz {
    use ostena_common::secret::SecretBytes;

    use super::{Content, DataKey, EncryptWriter, OpenError, Opener};
    use std::io::Write;

    /// Reads `file` by windows of `want` bytes, each from the position the
    /// previous one gave.
    fn by_windows(file: &[u8], want: usize) -> (Vec<u8>, Result<(), OpenError>) {
        let key = key();
        let mut out = Vec::new();
        let (mut offset, mut index) = (0usize, 0u64);
        loop {
            let mut at = file.get(offset..).unwrap_or_default();
            let Ok(w) = super::read_window(
                &mut at,
                &key,
                (RECORDING, Content::Asciicast),
                (offset == 0, index),
                want,
            ) else {
                return (out, Err(OpenError::Truncated));
            };
            out.extend_from_slice(&w.plain);
            if let Some(end) = w.end {
                return (out, end);
            }
            offset += usize::try_from(w.consumed).unwrap_or(usize::MAX);
            index = w.next_index;
        }
    }

    /// The fixed key of the fuzz target.
    fn key() -> DataKey {
        let Ok(key) = DataKey::from_bytes(&SecretBytes::from(vec![7u8; 32])) else {
            unreachable!("32-byte key")
        };
        key
    }

    /// The recording of the fuzz target.
    pub const RECORDING: [u8; 16] = [0x52; 16];

    fn open_chunked(stream: &[u8], chunk: usize) -> (Vec<u8>, Result<(), OpenError>) {
        let mut opener = Opener::new(key(), RECORDING, Content::Asciicast);
        let mut out = Vec::new();
        for piece in stream.chunks(chunk.max(1)) {
            if let Err(e) = opener.feed(piece, &mut out) {
                return (out, Err(e));
            }
        }
        let end = opener.finish();
        (out, end)
    }

    /// Encrypts `plain` with the fixed key, flushing after each piece of
    /// `cuts` bytes (a short chunk each).
    #[must_use]
    pub fn encrypt(plain: &[u8], cuts: &[usize]) -> Vec<u8> {
        let Ok(mut writer) = EncryptWriter::new(Vec::new(), key(), RECORDING, Content::Asciicast)
        else {
            unreachable!("writing to memory")
        };
        let mut rest = plain;
        for &cut in cuts {
            let (piece, tail) = rest.split_at(cut.min(rest.len()));
            assert!(writer.write_all(piece).is_ok() && writer.flush().is_ok());
            rest = tail;
        }
        assert!(writer.write_all(rest).is_ok());
        let Ok((file, written)) = writer.finish() else {
            unreachable!("writing to memory")
        };
        assert_eq!(written.size, file.len() as u64);
        assert_eq!(written.sha256, crate::sha256::digest(&file));
        file
    }

    /// The opener on untrusted input. First byte: the size of the pieces
    /// fed; if it is odd, the rest is plaintext, encrypted in pieces cut by
    /// its own bytes, then opened and compared. Otherwise the rest is an
    /// encrypted stream. Must never panic; the outcome must not depend on
    /// the pieces; plaintext comes out only from a stream that opens.
    pub fn open(data: &[u8]) {
        let Some((&chunk, stream)) = data.split_first() else {
            return;
        };
        if chunk % 2 == 1 {
            let cuts: Vec<usize> = stream.iter().take(8).map(|b| usize::from(*b)).collect();
            let file = encrypt(stream, &cuts);
            let (plain, end) = open_chunked(&file, usize::from(chunk));
            assert_eq!(end, Ok(()), "own output opens");
            assert_eq!(plain, stream, "round trip");
            // Every strict prefix is truncated or, cut inside the header,
            // only waiting for more.
            for cut in [0, file.len() / 2, file.len() - 1] {
                let (_, end) = open_chunked(&file[..cut], usize::from(chunk));
                assert_eq!(end, Err(OpenError::Truncated), "prefix {cut}");
            }
            return;
        }
        let (plain, end) = open_chunked(stream, usize::from(chunk));
        let (whole, whole_end) = open_chunked(stream, stream.len());
        assert_eq!(end, whole_end, "outcome independent of the pieces");
        assert_eq!(plain, whole, "plaintext independent of the pieces");
        // Read by windows, as the player is served: the same outcome.
        let (windows, windows_end) = by_windows(stream, usize::from(chunk).max(1));
        assert_eq!(windows_end, whole_end, "windows: same outcome");
        assert_eq!(windows, whole, "windows: same plaintext");
        if end.is_ok() {
            // A header and at least the final chunk.
            assert!(stream.len() >= super::HEADER_LEN + super::CHUNK_OVERHEAD);
        } else {
            assert!(plain.len() <= stream.len(), "no more plaintext than input");
        }
    }
}

#[cfg(test)]
mod tests;
