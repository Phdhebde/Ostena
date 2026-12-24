//! Encrypted backups (ADR-0043): a stream encrypted to an offline recovery
//! key. The machine that writes a backup holds the public half only, and
//! cannot read what it wrote.
//!
//! **Format** (version 1), integers big-endian:
//!
//! ```text
//! file     = prefix ‖ envelope ‖ chunk… ‖ final chunk
//! prefix   = "OSTBAKP1" ‖ suite u8 (1) ‖ origin u8 ‖ 0 u16 ‖ backup id (16) ‖ time u64
//! envelope = hybrid envelope (P-256, ML-KEM-768) of the data key (32),
//!            associated data = "ostena/backup/v1\0" ‖ prefix
//! chunk    = word u32 ‖ AES-256-GCM(data key, nonce, aad, plaintext) ‖ tag (16)
//! word     = final (bit 31) ‖ plaintext length (at most 65 536)
//! nonce    = 0 u32 ‖ chunk index u64
//! aad      = SHA-256(prefix ‖ envelope) ‖ word
//! ```
//!
//! The chunks follow the construction of [`crate::recording`]: moved,
//! repeated or missing ones do not open, and a truncated file is told apart
//! from a complete one. The data key is drawn for one file, written once:
//! no nonce repeats under it.
//!
//! **What it does not prove.** Anyone who has the public key can make a
//! backup that opens: the origin of a file is proven by its SHA-256, kept
//! elsewhere (ADR-0043, section 4).
//!
//! **Opening key.** The recovery key opens the envelope on its offline
//! workstation; only the data key of that one file ([`OpeningKey`]) goes to
//! the machine that restores.

use std::io::{self, Read, Write};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ostena_common::secret::SecretBytes;

use crate::CryptoError;
use crate::hybrid::envelope::{self, RecipientKey, RecipientPublicKey};
use crate::sha256::{Hasher, digest};

const MAGIC: [u8; 8] = *b"OSTBAKP1";
const SUITE: u8 = 1;
const PREFIX_LEN: usize = 36;
const KEY_LEN: usize = 32;
const ENVELOPE_LEN: usize = KEY_LEN + envelope::OVERHEAD;
/// Bytes before the first chunk: all that the recovery key needs.
pub const HEADER_LEN: usize = PREFIX_LEN + ENVELOPE_LEN;
/// Largest plaintext of a chunk.
pub const CHUNK: usize = 64 * 1024;
const WORD_LEN: usize = 4;
const TAG_LEN: usize = 16;
const FINAL: u32 = 1 << 31;
/// Chunks under one data key (256 Tio).
const MAX_CHUNKS: u64 = 1 << 32;
const ENVELOPE_AAD: &[u8] = b"ostena/backup/v1\0";
const OPENING_PREFIX: &str = "ostena-backup-key-v1";

/// What a backup holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Origin {
    /// The database of the core.
    Core = 1,
    /// The database of the vault.
    Vault = 2,
}

/// Why a backup does not open.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// Not a backup of this version, or a malformed chunk.
    #[error("sauvegarde mal formée")]
    Format,
    /// Another key, or an altered file: not told apart.
    #[error("sauvegarde qui ne s'ouvre pas : autre clé, ou fichier altéré")]
    Decrypt,
    /// The file ends before its final chunk.
    #[error("sauvegarde tronquée : pas de morceau final")]
    Truncated,
    /// An error of the file itself.
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// The header of a backup, readable without any key. It is authenticated
/// only once the file is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// What it holds.
    pub origin: Origin,
    /// Its identifier.
    pub id: [u8; 16],
    /// When it was begun (Unix seconds).
    pub time: u64,
    bytes: Box<[u8; HEADER_LEN]>,
}

impl Header {
    /// Reads the header at the start of `file`.
    ///
    /// # Errors
    ///
    /// [`BackupError::Format`] or [`BackupError::Io`].
    pub fn read(file: &mut impl Read) -> Result<Self, BackupError> {
        let mut bytes = Box::new([0u8; HEADER_LEN]);
        file.read_exact(&mut bytes[..]).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                BackupError::Format
            } else {
                BackupError::Io(e)
            }
        })?;
        Self::decode(bytes).ok_or(BackupError::Format)
    }

    fn decode(bytes: Box<[u8; HEADER_LEN]>) -> Option<Self> {
        let (&[suite, origin, 0, 0], rest) =
            bytes.strip_prefix(&MAGIC)?.split_first_chunk::<4>()?
        else {
            return None;
        };
        let origin = match origin {
            1 => Origin::Core,
            2 => Origin::Vault,
            _ => return None,
        };
        let (&id, rest) = rest.split_first_chunk::<16>()?;
        let time = u64::from_be_bytes(*rest.first_chunk::<8>()?);
        (suite == SUITE).then_some(Self {
            origin,
            id,
            time,
            bytes,
        })
    }

    fn aad(&self) -> Vec<u8> {
        [ENVELOPE_AAD, &self.bytes[..PREFIX_LEN]].concat()
    }

    /// Opens the envelope with the recovery key.
    ///
    /// # Errors
    ///
    /// [`BackupError::Decrypt`]: a backup made for another key, or altered.
    pub fn unlock(&self, key: &RecipientKey) -> Result<OpeningKey, BackupError> {
        let bytes = key
            .open(&self.bytes[PREFIX_LEN..], &self.aad())
            .map_err(|_| BackupError::Decrypt)?;
        OpeningKey::new(self.id, bytes).ok_or(BackupError::Decrypt)
    }
}

/// The data key of one backup. No `Debug`, no `Clone`.
pub struct OpeningKey {
    id: [u8; 16],
    bytes: SecretBytes,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

impl OpeningKey {
    fn new(id: [u8; 16], bytes: SecretBytes) -> Option<Self> {
        // SECRET-EXPOSURE: length check only.
        #[expect(clippy::disallowed_methods)]
        let exact = bytes.expose_secret().len() == KEY_LEN;
        exact.then_some(Self { id, bytes })
    }

    /// The backup it opens.
    #[must_use]
    pub fn id(&self) -> [u8; 16] {
        self.id
    }

    /// Its text, to carry to the machine that restores: one line.
    #[must_use]
    pub fn to_text(&self) -> SecretBytes {
        // SECRET-EXPOSURE: encoded for the file that carries it.
        #[expect(clippy::disallowed_methods)]
        let mut key = STANDARD.encode(self.bytes.expose_secret());
        // The exact size: no copy is left behind by a growth.
        let mut out = Vec::with_capacity(OPENING_PREFIX.len() + 34 + key.len());
        for part in [OPENING_PREFIX, ".", &hex(&self.id), ".", &key] {
            out.extend_from_slice(part.as_bytes());
        }
        zeroize::Zeroize::zeroize(&mut key);
        SecretBytes::from(out)
    }

    /// Reads [`OpeningKey::to_text`], spaces around it ignored.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`].
    pub fn parse(text: &SecretBytes) -> Result<Self, CryptoError> {
        // SECRET-EXPOSURE: decoded into another secret.
        #[expect(clippy::disallowed_methods)]
        let text = text.expose_secret().trim_ascii();
        let parsed = || {
            let rest = text.strip_prefix(OPENING_PREFIX.as_bytes())?;
            let (id, key) = rest.strip_prefix(b".")?.split_at_checked(32)?;
            let digits = std::str::from_utf8(id).ok()?;
            let id: [u8; 16] = u128::from_str_radix(digits, 16).ok()?.to_be_bytes();
            let key = SecretBytes::from(STANDARD.decode(key.strip_prefix(b".")?).ok()?);
            (hex(&id) == digits).then(|| Self::new(id, key)).flatten()
        };
        parsed().ok_or(CryptoError::InvalidKey)
    }

    fn cipher(&self) -> Result<LessSafeKey, CryptoError> {
        // SECRET-EXPOSURE: the key is handed to AES-GCM.
        #[expect(clippy::disallowed_methods)]
        UnboundKey::new(&AES_256_GCM, self.bytes.expose_secret())
            .map(LessSafeKey::new)
            .map_err(|_| CryptoError::InvalidKey)
    }
}

fn nonce(index: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&index.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn chunk_aad(header: &[u8; 32], word: u32) -> [u8; 36] {
    let mut out = [0u8; 36];
    out[..32].copy_from_slice(header);
    out[32..].copy_from_slice(&word.to_be_bytes());
    out
}

/// Encrypts what is written to it. Without [`Writer::finish`], the file is
/// truncated, and refused by the reader.
pub struct Writer<W: Write> {
    inner: W,
    key: LessSafeKey,
    header: Header,
    header_hash: [u8; 32],
    index: u64,
    /// The word, then the plaintext buffered.
    buf: Vec<u8>,
    hasher: Hasher,
    failed: bool,
}

impl<W: Write> Writer<W> {
    /// Begins a backup of `origin`, at `time` (Unix seconds), that only
    /// `recovery` opens.
    ///
    /// # Errors
    ///
    /// An error of `inner`, of the system generator or of the library.
    pub fn new(
        mut inner: W,
        recovery: &RecipientPublicKey,
        origin: Origin,
        time: u64,
    ) -> io::Result<Self> {
        let id: [u8; 16] = crate::rand::array().map_err(io::Error::other)?;
        let mut key = SecretBytes::from(vec![0u8; KEY_LEN]);
        // SECRET-EXPOSURE: the buffer is filled in place by the system generator.
        #[expect(clippy::disallowed_methods)]
        crate::rand::fill(key.expose_secret_mut()).map_err(io::Error::other)?;

        let mut bytes = Box::new([0u8; HEADER_LEN]);
        bytes[..8].copy_from_slice(&MAGIC);
        bytes[8] = SUITE;
        bytes[9] = origin as u8;
        bytes[12..28].copy_from_slice(&id);
        bytes[28..PREFIX_LEN].copy_from_slice(&time.to_be_bytes());
        let mut header = Header {
            origin,
            id,
            time,
            bytes,
        };
        let sealed = recovery
            .seal(&key, &header.aad())
            .map_err(io::Error::other)?;
        header.bytes[PREFIX_LEN..].copy_from_slice(&sealed);

        inner.write_all(&header.bytes[..])?;
        let mut hasher = Hasher::new();
        hasher.update(&header.bytes[..]);
        let mut buf = Vec::with_capacity(WORD_LEN + CHUNK + TAG_LEN);
        buf.extend_from_slice(&[0; WORD_LEN]);
        let key = OpeningKey { id, bytes: key }
            .cipher()
            .map_err(io::Error::other)?;
        Ok(Self {
            inner,
            key,
            header_hash: digest(&header.bytes[..]),
            header,
            index: 0,
            buf,
            hasher,
            failed: false,
        })
    }

    /// The header written.
    pub fn header(&self) -> &Header {
        &self.header
    }

    fn emit(&mut self, last: bool) -> io::Result<()> {
        // Set back only once the chunk is written whole.
        if std::mem::replace(&mut self.failed, true) || self.index >= MAX_CHUNKS {
            return Err(io::Error::other("sauvegarde en échec"));
        }
        let len = self.buf.len() - WORD_LEN;
        let word = u32::try_from(len).unwrap_or(u32::MAX) | if last { FINAL } else { 0 };
        self.buf[..WORD_LEN].copy_from_slice(&word.to_be_bytes());
        let tag = self
            .key
            .seal_in_place_separate_tag(
                nonce(self.index),
                Aad::from(chunk_aad(&self.header_hash, word)),
                &mut self.buf[WORD_LEN..],
            )
            .map_err(|_| io::Error::other("échec du chiffrement"))?;
        self.buf.extend_from_slice(tag.as_ref());
        self.inner.write_all(&self.buf)?;
        self.hasher.update(&self.buf);
        self.index += 1;
        self.buf.truncate(WORD_LEN);
        self.failed = false;
        Ok(())
    }

    /// Writes the final chunk; returns the file, its size and its SHA-256.
    ///
    /// # Errors
    ///
    /// An error of the file, now or before.
    pub fn finish(mut self) -> io::Result<(W, u64, [u8; 32])> {
        self.emit(true)?;
        self.inner.flush()?;
        let (size, sha256) = (self.hasher.len(), self.hasher.digest());
        Ok((self.inner, size, sha256))
    }
}

impl<W: Write> Write for Writer<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = data.len().min(CHUNK + WORD_LEN - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() == CHUNK + WORD_LEN {
            self.emit(false)?;
        }
        Ok(n)
    }

    /// Nothing: a backup is of use only once finished.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Decrypts a backup. Each chunk is given only once authenticated.
pub struct Reader<R: Read> {
    inner: R,
    key: LessSafeKey,
    header_hash: [u8; 32],
    index: u64,
    done: bool,
    buf: Vec<u8>,
}

impl<R: Read> Reader<R> {
    /// Reads the header of `inner`, which `key` must open.
    ///
    /// # Errors
    ///
    /// [`BackupError::Format`], [`BackupError::Io`], or
    /// [`BackupError::Decrypt`] for the key of another backup.
    pub fn new(mut inner: R, key: &OpeningKey) -> Result<(Header, Self), BackupError> {
        let header = Header::read(&mut inner)?;
        if header.id != key.id {
            return Err(BackupError::Decrypt);
        }
        let reader = Self {
            inner,
            key: key.cipher().map_err(|_| BackupError::Decrypt)?,
            header_hash: digest(&header.bytes[..]),
            index: 0,
            done: false,
            buf: Vec::with_capacity(CHUNK + TAG_LEN),
        };
        Ok((header, reader))
    }

    /// The next plaintext; `None` once the final chunk was given and the
    /// file ends there.
    ///
    /// # Errors
    ///
    /// [`BackupError`]. What was given before is authentic, not complete.
    pub fn next_chunk(&mut self) -> Result<Option<&[u8]>, BackupError> {
        if self.done {
            // Nothing may follow the final chunk.
            return match self.inner.read(&mut [0u8; 1])? {
                0 => Ok(None),
                _ => Err(BackupError::Format),
            };
        }
        let mut word = [0u8; WORD_LEN];
        self.exact(&mut word)?;
        let word = u32::from_be_bytes(word);
        let last = word & FINAL != 0;
        let len = (word & !FINAL) as usize;
        if len > CHUNK || (len == 0 && !last) || self.index >= MAX_CHUNKS {
            return Err(BackupError::Format);
        }
        let mut buf = std::mem::take(&mut self.buf);
        buf.resize(len + TAG_LEN, 0);
        let read = self.exact(&mut buf);
        self.buf = buf;
        read?;
        let aad = Aad::from(chunk_aad(&self.header_hash, word));
        let plain = self
            .key
            .open_in_place(nonce(self.index), aad, &mut self.buf)
            .map_err(|_| BackupError::Decrypt)?;
        self.index += 1;
        self.done = last;
        Ok(Some(plain))
    }

    fn exact(&mut self, buf: &mut [u8]) -> Result<(), BackupError> {
        self.inner.read_exact(buf).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => BackupError::Truncated,
            _ => BackupError::Io(e),
        })
    }
}

/// The text of a recovery key, public or private: its encoding
/// ([`crate::hybrid`]) in base64 between two marks.
const PUBLIC_LABEL: &str = "OSTENA BACKUP RECOVERY PUBLIC KEY";
const PRIVATE_LABEL: &str = "OSTENA BACKUP RECOVERY PRIVATE KEY";

fn armor(label: &str, bytes: &[u8]) -> Vec<u8> {
    let mut body = STANDARD.encode(bytes);
    let mut out = Vec::with_capacity(2 * label.len() + 64 + body.len() + body.len() / 64);
    out.extend_from_slice(format!("-----BEGIN {label}-----\n").as_bytes());
    for line in body.as_bytes().chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(format!("-----END {label}-----\n").as_bytes());
    zeroize::Zeroize::zeroize(&mut body);
    out
}

fn dearmor(label: &str, text: &[u8]) -> Option<SecretBytes> {
    let body = text
        .trim_ascii()
        .strip_prefix(format!("-----BEGIN {label}-----").as_bytes())?
        .strip_suffix(format!("-----END {label}-----").as_bytes())?;
    let mut compact = Vec::with_capacity(body.len());
    compact.extend(body.iter().filter(|b| !b.is_ascii_whitespace()));
    let compact = zeroize::Zeroizing::new(compact);
    Some(SecretBytes::from(STANDARD.decode(&*compact).ok()?))
}

/// Draws a recovery key: the texts of its private and public files.
///
/// # Errors
///
/// [`CryptoError::Random`].
pub fn new_recovery_key() -> Result<(SecretBytes, Vec<u8>), CryptoError> {
    let (key, bytes) = RecipientKey::generate()?;
    // SECRET-EXPOSURE: encoded for the file of the offline medium.
    #[expect(clippy::disallowed_methods)]
    let private = armor(PRIVATE_LABEL, bytes.expose_secret());
    let public = armor(PUBLIC_LABEL, &key.public_key().to_bytes());
    Ok((SecretBytes::from(private), public))
}

/// Reads a public recovery key.
///
/// # Errors
///
/// [`CryptoError::InvalidKey`].
pub fn parse_public(text: &[u8]) -> Result<RecipientPublicKey, CryptoError> {
    let bytes = dearmor(PUBLIC_LABEL, text).ok_or(CryptoError::InvalidKey)?;
    // SECRET-EXPOSURE: a public key, in the type of the shared decoder.
    #[expect(clippy::disallowed_methods)]
    RecipientPublicKey::from_bytes(bytes.expose_secret())
}

/// Reads a private recovery key.
///
/// # Errors
///
/// [`CryptoError::InvalidKey`].
pub fn parse_private(text: &SecretBytes) -> Result<RecipientKey, CryptoError> {
    // SECRET-EXPOSURE: decoded into another secret.
    #[expect(clippy::disallowed_methods)]
    let bytes = dearmor(PRIVATE_LABEL, text.expose_secret()).ok_or(CryptoError::InvalidKey)?;
    RecipientKey::from_bytes(&bytes)
}

/// The fingerprint of a public recovery key, to compare with the record of
/// the ceremony.
#[must_use]
pub fn fingerprint(key: &RecipientPublicKey) -> String {
    hex(&digest(&key.to_bytes()))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    struct Keys {
        private: RecipientKey,
        public: RecipientPublicKey,
    }

    fn keys() -> &'static Keys {
        static KEYS: std::sync::OnceLock<Keys> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| {
            let (private, public) = new_recovery_key().unwrap();
            Keys {
                private: parse_private(&private).unwrap(),
                public: parse_public(&public).unwrap(),
            }
        })
    }

    fn sealed(plain: &[u8]) -> Vec<u8> {
        let mut writer = Writer::new(Vec::new(), &keys().public, Origin::Core, 7).unwrap();
        writer.write_all(plain).unwrap();
        let (file, size, sha256) = writer.finish().unwrap();
        assert_eq!(size, file.len() as u64);
        assert_eq!(sha256, digest(&file));
        file
    }

    fn open(file: &[u8]) -> Result<Vec<u8>, BackupError> {
        let key = Header::read(&mut &file[..])?.unlock(&keys().private)?;
        open_with(file, &key)
    }

    fn open_with(file: &[u8], key: &OpeningKey) -> Result<Vec<u8>, BackupError> {
        let (_, mut reader) = Reader::new(file, key)?;
        let mut out = Vec::new();
        while let Some(chunk) = reader.next_chunk()? {
            out.extend_from_slice(chunk);
        }
        Ok(out)
    }

    #[test]
    fn a_backup_opens_with_its_recovery_key_only() {
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK] {
            let plain: Vec<u8> = (0..=250).cycle().take(len).collect();
            assert!(open(&sealed(&plain)).unwrap() == plain, "{len}");
        }
        let file = sealed(b"x");
        let header = Header::read(&mut &file[..]).unwrap();
        assert_eq!((header.origin, header.time), (Origin::Core, 7));
        let (other, _) = new_recovery_key().unwrap();
        let other = parse_private(&other).unwrap();
        assert!(matches!(header.unlock(&other), Err(BackupError::Decrypt)));
    }

    #[test]
    fn the_opening_key_is_for_one_backup() {
        let (first, second) = (sealed(b"first"), sealed(b"second"));
        let header = Header::read(&mut &first[..]).unwrap();
        let key = header.unlock(&keys().private).unwrap();
        let key = OpeningKey::parse(&key.to_text()).unwrap();
        assert_eq!(open_with(&first, &key).unwrap(), b"first");
        assert!(matches!(
            open_with(&second, &key),
            Err(BackupError::Decrypt)
        ));
        // Even under a forged identifier.
        let mut forged = second.clone();
        forged[12..28].copy_from_slice(&key.id());
        assert!(matches!(
            open_with(&forged, &key),
            Err(BackupError::Decrypt)
        ));
        for bad in ["", "ostena-backup-key-v1.", "ostena-backup-key-v1.00.AAAA"] {
            assert!(OpeningKey::parse(&SecretBytes::from(bad.as_bytes().to_vec())).is_err());
        }
    }

    #[test]
    fn a_cut_file_is_truncated_wherever_the_cut_is() {
        let file = sealed(&vec![7; 2 * CHUNK]);
        let chunk = WORD_LEN + CHUNK + TAG_LEN;
        for end in [
            HEADER_LEN,
            HEADER_LEN + 2,
            HEADER_LEN + 100,
            HEADER_LEN + chunk,
            HEADER_LEN + 2 * chunk,
            file.len() - 1,
        ] {
            assert!(
                matches!(open(&file[..end]), Err(BackupError::Truncated)),
                "{end}"
            );
        }
        assert!(matches!(
            open(&file[..HEADER_LEN - 1]),
            Err(BackupError::Format)
        ));
        let mut longer = file.clone();
        longer.push(0);
        assert!(matches!(open(&longer), Err(BackupError::Format)));
        // Two chunks exchanged.
        let mut swapped = file[..HEADER_LEN].to_vec();
        swapped.extend_from_slice(&file[HEADER_LEN + chunk..HEADER_LEN + 2 * chunk]);
        swapped.extend_from_slice(&file[HEADER_LEN..HEADER_LEN + chunk]);
        swapped.extend_from_slice(&file[HEADER_LEN + 2 * chunk..]);
        assert!(matches!(open(&swapped), Err(BackupError::Decrypt)));
    }

    #[test]
    fn a_failed_writer_finishes_nothing() {
        struct Full(usize);
        impl Write for Full {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0 = self
                    .0
                    .checked_sub(data.len())
                    .ok_or_else(|| io::Error::other("full"))?;
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writer =
            Writer::new(Full(HEADER_LEN + 10), &keys().public, Origin::Vault, 0).unwrap();
        assert!(writer.write_all(&vec![0; CHUNK]).is_err());
        assert!(writer.finish().is_err());
    }

    #[test]
    fn a_key_file_is_not_taken_for_the_other() {
        let (private, public) = new_recovery_key().unwrap();
        assert!(parse_private(&SecretBytes::from(public)).is_err());
        // SECRET-EXPOSURE: test only.
        #[expect(clippy::disallowed_methods)]
        let private = private.expose_secret();
        assert!(parse_public(private).is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Whatever byte is changed, header included, nothing opens.
        #[test]
        fn an_altered_file_never_opens(at in any::<prop::sample::Index>(), bit in 0u8..8) {
            let mut file = sealed(b"rows of a database");
            let at = at.index(file.len());
            file[at] ^= 1 << bit;
            prop_assert!(open(&file).is_err());
        }

        /// The decoder on untrusted input: no panic, nothing opens.
        #[test]
        fn garbage_never_opens(mut file in prop::collection::vec(any::<u8>(), 0..3000), magic: bool) {
            if magic && file.len() >= 12 {
                file[..12].copy_from_slice(b"OSTBAKP1\x01\x01\0\0");
            }
            prop_assert!(open(&file).is_err());
        }
    }
}
