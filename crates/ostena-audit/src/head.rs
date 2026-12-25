//! Heads: the signed tip of an audit chain (ADR-0012, ADR-0044).
//!
//! Two versions, told apart by their first byte, share the part to be
//! signed (TBS, 118 bytes, big-endian):
//!
//! | Offset | Size | Field | Rule |
//! |---|---|---|---|
//! | 0 | 1 | version | 1 or 2 |
//! | 1 | 16 | chain id | |
//! | 17 | 8 | head number | from 1, no gap |
//! | 25 | 8 | record seq | last record covered, at least 1 |
//! | 33 | 32 | record hash | hash of that record |
//! | 65 | 32 | previous head hash | zeros if and only if head number = 1 |
//! | 97 | 8 | time (Unix ms) | |
//! | 105 | 4 | heartbeat (s) | at least 1: a new head comes at least that often |
//! | 109 | 1 | algorithm | v1: 2 (ECDSA P-256 / SHA-256), as for grants; v2: 3 (ML-DSA-65 and ECDSA P-256) |
//! | 110 | 8 | kid | |
//!
//! then the signature:
//!
//! - **v1**, 182 bytes in all: the 64-byte low-S signature `r ‖ s` over
//!   `"ostena-audit-head-v1" ‖ 0x00 ‖ TBS`;
//! - **v2**, 3499 bytes in all: the encoded hybrid signature
//!   ([`ostena_crypto::hybrid::signature`]) of the TBS under the context
//!   `"ostena-audit-head-v2"`. Both halves must verify.
//!
//! The head hash, which the next head carries, is
//! SHA-256(`"ostena-audit-head-hash-v1" ‖ 0x00 ‖ TBS ‖ signature`), `v2` for
//! a head v2. A chain goes from v1 to v2 with its signing key, never back
//! ([`crate::Finding::HeadDowngrade`]).

use std::sync::Arc;

use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::{SIGNATURE_LEN, Signature, SigningKey, VerifyingKey};

use crate::AuditError;
use crate::event::{Event, field};
use crate::ids::{ChainId, Kid, from_hex, to_hex};
use crate::record::{Digest, MAX_BYTES_LEN, Record, Value, ZERO_DIGEST};

/// Version of a head signed by ECDSA P-256 alone.
pub const HEAD_VERSION: u8 = 1;
/// Version of a head with a hybrid signature.
pub const HEAD_V2_VERSION: u8 = 2;
/// The signature algorithm of a head v1: ECDSA P-256 / SHA-256.
pub const ALG_ECDSA_P256_SHA256: u8 = 2;
/// The signature algorithm of a head v2: ML-DSA-65 and ECDSA P-256, both
/// required.
pub const ALG_HYBRID: u8 = 3;
/// Length of the signed part.
pub const HEAD_TBS_LEN: usize = 118;
/// Length of an encoded head v1.
pub const HEAD_LEN: usize = HEAD_TBS_LEN + SIGNATURE_LEN;
/// Length of an encoded head v2.
pub const HEAD_V2_LEN: usize = HEAD_TBS_LEN + hybrid::SIGNATURE_LEN;
/// Prefix of the text form of a head v1, followed by the lowercase
/// hexadecimal encoding.
pub const TEXT_PREFIX: &str = "ostena-audit-head-v1:";
/// The same for a head v2.
pub const TEXT_V2_PREFIX: &str = "ostena-audit-head-v2:";
/// Largest number of trusted keys.
pub const MAX_TRUSTED_KEYS: usize = 16;

const SIGN_DOMAIN: &[u8] = b"ostena-audit-head-v1\0";
const HASH_DOMAIN: &[u8] = b"ostena-audit-head-hash-v1\0";
const SIGN_V2_CONTEXT: &[u8] = b"ostena-audit-head-v2";
const HASH_V2_DOMAIN: &[u8] = b"ostena-audit-head-hash-v2\0";

// The migrations 2 and 47 of the core check these lengths.
const _: () = assert!(HEAD_LEN == 182 && HEAD_V2_LEN == 3499);
const _: () = assert!(hybrid::PUBLIC_KEY_LEN.div_ceil(MAX_BYTES_LEN) == field::HYBRID_PUBLIC.len());
const _: () = assert!(1 + 16 + 8 + 8 + 32 + 32 + 8 + 4 + 1 + 8 == HEAD_TBS_LEN);

/// The key that signs the heads of a chain; it decides their version.
#[derive(Clone)]
pub enum HeadSigningKey {
    /// ECDSA P-256 alone: heads v1.
    Classical(Arc<SigningKey>),
    /// ML-DSA-65 and ECDSA P-256: heads v2.
    Hybrid(Arc<hybrid::SigningKey>),
}

impl HeadSigningKey {
    /// The public key that verifies its heads.
    pub fn verifying_key(&self) -> HeadVerifyingKey {
        match self {
            Self::Classical(key) => key.verifying_key().into(),
            Self::Hybrid(key) => key.verifying_key().clone().into(),
        }
    }

    /// Whether its heads hold against a quantum computer.
    pub fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }

    /// Whether a head of this key may follow `previous`: a chain signed by
    /// a hybrid key never goes back to a classical one.
    pub fn may_follow(&self, previous: Option<&Head>) -> bool {
        self.is_hybrid() || !previous.is_some_and(Head::is_hybrid)
    }
}

impl From<Arc<SigningKey>> for HeadSigningKey {
    fn from(key: Arc<SigningKey>) -> Self {
        Self::Classical(key)
    }
}

impl From<Arc<hybrid::SigningKey>> for HeadSigningKey {
    fn from(key: Arc<hybrid::SigningKey>) -> Self {
        Self::Hybrid(key)
    }
}

/// A public key that verifies heads of one version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadVerifyingKey {
    /// Of heads v1.
    Classical(VerifyingKey),
    /// Of heads v2.
    Hybrid(Box<hybrid::VerifyingKey>),
}

impl HeadVerifyingKey {
    /// Its identifier: the first 8 bytes of SHA-256 of the public key,
    /// uncompressed SEC1 for P-256 ([`Kid::of`]), the whole encoding for a
    /// hybrid key.
    pub fn kid(&self) -> Kid {
        match self {
            Self::Classical(key) => Kid::of(key),
            Self::Hybrid(key) => {
                let mut kid = [0u8; 8];
                kid.copy_from_slice(&key.id()[..8]);
                Kid::from_bytes(kid)
            }
        }
    }

    /// Adds the key and its identifier to `event`, which announces it in
    /// the chain (`audit.signing_started`, `audit.epoch_started`).
    #[must_use]
    pub fn announce(&self, event: Event) -> Event {
        let event = event.bytes(field::KID, self.kid().to_bytes());
        match self {
            Self::Classical(key) => event.bytes(field::P256_PUBLIC, key.to_bytes()),
            Self::Hybrid(key) => field::HYBRID_PUBLIC
                .into_iter()
                .zip(key.to_bytes().chunks(MAX_BYTES_LEN))
                .fold(event, |event, (name, piece)| event.bytes(name, piece)),
        }
    }

    /// The key announced by `record`, if it holds one.
    pub fn announced(record: &Record) -> Option<Self> {
        if let Some(Value::Bytes(bytes)) = record.field(field::P256_PUBLIC) {
            let bytes = <&[u8; 65]>::try_from(bytes.as_slice()).ok()?;
            return VerifyingKey::from_bytes(bytes).ok().map(Self::from);
        }
        let mut bytes = Vec::with_capacity(hybrid::PUBLIC_KEY_LEN);
        for name in field::HYBRID_PUBLIC {
            let Some(Value::Bytes(piece)) = record.field(name) else {
                return None;
            };
            bytes.extend_from_slice(piece);
        }
        hybrid::VerifyingKey::from_bytes(&bytes)
            .ok()
            .map(Self::from)
    }

    /// Whether it verifies heads v2.
    pub fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }
}

impl From<VerifyingKey> for HeadVerifyingKey {
    fn from(key: VerifyingKey) -> Self {
        Self::Classical(key)
    }
}

impl From<hybrid::VerifyingKey> for HeadVerifyingKey {
    fn from(key: hybrid::VerifyingKey) -> Self {
        Self::Hybrid(Box::new(key))
    }
}

/// The content of a head, before signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnsignedHead {
    /// The chain.
    pub chain_id: ChainId,
    /// Head number, from 1.
    pub head_no: u64,
    /// Seq of the last record covered.
    pub record_seq: u64,
    /// Hash of that record.
    pub record_hash: Digest,
    /// Hash of the previous head ([`ZERO_DIGEST`] for head 1).
    pub prev_head_hash: Digest,
    /// Signing time, Unix milliseconds.
    pub time_ms: u64,
    /// Longest interval between two heads announced by the signer, seconds.
    pub heartbeat_secs: u32,
}

impl UnsignedHead {
    /// The head that follows `previous` (head 1 if `None`), covering the
    /// record `record_seq` whose hash is `record_hash`.
    pub fn after(
        previous: Option<&Head>,
        chain_id: ChainId,
        record_seq: u64,
        record_hash: Digest,
        time_ms: u64,
        heartbeat_secs: u32,
    ) -> Self {
        let (head_no, prev_head_hash) = previous.map_or((1, ZERO_DIGEST), |p| {
            (p.fields.head_no.saturating_add(1), p.hash())
        });
        Self {
            chain_id,
            head_no,
            record_seq,
            record_hash,
            prev_head_hash,
            time_ms,
            heartbeat_secs,
        }
    }

    fn check(&self) -> Result<(), AuditError> {
        if self.head_no == 0 {
            return Err(AuditError::MalformedHead("numéro de tête nul"));
        }
        if (self.head_no == 1) != (self.prev_head_hash == ZERO_DIGEST) {
            return Err(AuditError::MalformedHead(
                "hash de la tête précédente nul si et seulement si le numéro vaut 1",
            ));
        }
        if self.record_seq == 0 {
            return Err(AuditError::MalformedHead("numéro d'enregistrement nul"));
        }
        if self.heartbeat_secs == 0 {
            return Err(AuditError::MalformedHead("battement nul"));
        }
        Ok(())
    }

    fn tbs(&self, kid: Kid, (version, algorithm): (u8, u8)) -> [u8; HEAD_TBS_LEN] {
        let mut out = [0u8; HEAD_TBS_LEN];
        out[0] = version;
        out[1..17].copy_from_slice(&self.chain_id.to_bytes());
        out[17..25].copy_from_slice(&self.head_no.to_be_bytes());
        out[25..33].copy_from_slice(&self.record_seq.to_be_bytes());
        out[33..65].copy_from_slice(&self.record_hash);
        out[65..97].copy_from_slice(&self.prev_head_hash);
        out[97..105].copy_from_slice(&self.time_ms.to_be_bytes());
        out[105..109].copy_from_slice(&self.heartbeat_secs.to_be_bytes());
        out[109] = algorithm;
        out[110..118].copy_from_slice(&kid.to_bytes());
        out
    }

    /// Signs the head as a head v1.
    ///
    /// # Errors
    ///
    /// [`AuditError::MalformedHead`] if a field breaks a rule of the format,
    /// [`AuditError::Crypto`] if signing fails.
    pub fn sign(&self, key: &SigningKey) -> Result<Head, AuditError> {
        self.check()?;
        let kid = Kid::of(&key.verifying_key());
        let tbs = self.tbs(kid, V1);
        let signature = key
            .sign(&signed_message(&tbs))
            .map_err(AuditError::Crypto)?
            .to_bytes();
        Ok(Head {
            fields: *self,
            kid,
            signature: HeadSignature::Classical(signature),
        })
    }

    /// Signs the head as a head v2.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    pub fn sign_hybrid(&self, key: &hybrid::SigningKey) -> Result<Head, AuditError> {
        self.check()?;
        let kid = HeadVerifyingKey::from(key.verifying_key().clone()).kid();
        let signature = key
            .sign(SIGN_V2_CONTEXT, &self.tbs(kid, V2))
            .map_err(AuditError::Crypto)?;
        Ok(Head {
            fields: *self,
            kid,
            signature: HeadSignature::Hybrid(signature),
        })
    }

    /// Signs the head in the version of `key`.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    pub fn sign_with(&self, key: &HeadSigningKey) -> Result<Head, AuditError> {
        match key {
            HeadSigningKey::Classical(key) => self.sign(key),
            HeadSigningKey::Hybrid(key) => self.sign_hybrid(key),
        }
    }
}

/// Version and algorithm of a head v1.
const V1: (u8, u8) = (HEAD_VERSION, ALG_ECDSA_P256_SHA256);
/// Version and algorithm of a head v2.
const V2: (u8, u8) = (HEAD_V2_VERSION, ALG_HYBRID);

fn signed_message(tbs: &[u8; HEAD_TBS_LEN]) -> [u8; SIGN_DOMAIN.len() + HEAD_TBS_LEN] {
    let mut message = [0u8; SIGN_DOMAIN.len() + HEAD_TBS_LEN];
    message[..SIGN_DOMAIN.len()].copy_from_slice(SIGN_DOMAIN);
    message[SIGN_DOMAIN.len()..].copy_from_slice(tbs);
    message
}

/// A signed head. Decoding checks the format only: [`Head::verify`] checks
/// the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    fields: UnsignedHead,
    kid: Kid,
    signature: HeadSignature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HeadSignature {
    Classical([u8; SIGNATURE_LEN]),
    Hybrid(hybrid::Signature),
}

impl HeadSignature {
    fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Classical(signature) => signature.to_vec(),
            Self::Hybrid(signature) => signature.to_bytes(),
        }
    }
}

impl Head {
    /// The signed content.
    pub fn fields(&self) -> &UnsignedHead {
        &self.fields
    }

    /// The chain.
    pub fn chain_id(&self) -> ChainId {
        self.fields.chain_id
    }

    /// Head number.
    pub fn head_no(&self) -> u64 {
        self.fields.head_no
    }

    /// Seq of the last record covered.
    pub fn record_seq(&self) -> u64 {
        self.fields.record_seq
    }

    /// Hash of the last record covered.
    pub fn record_hash(&self) -> Digest {
        self.fields.record_hash
    }

    /// Hash of the previous head.
    pub fn prev_head_hash(&self) -> Digest {
        self.fields.prev_head_hash
    }

    /// Signing time, Unix milliseconds.
    pub fn time_ms(&self) -> u64 {
        self.fields.time_ms
    }

    /// Announced heartbeat, seconds.
    pub fn heartbeat_secs(&self) -> u32 {
        self.fields.heartbeat_secs
    }

    /// Identifier of the signing key.
    pub fn kid(&self) -> Kid {
        self.kid
    }

    /// Whether it is a head v2, with a hybrid signature.
    pub fn is_hybrid(&self) -> bool {
        matches!(self.signature, HeadSignature::Hybrid(_))
    }

    fn tbs(&self) -> [u8; HEAD_TBS_LEN] {
        self.fields
            .tbs(self.kid, if self.is_hybrid() { V2 } else { V1 })
    }

    /// The encoding: [`HEAD_LEN`] or [`HEAD_V2_LEN`] bytes.
    pub fn encode(&self) -> Vec<u8> {
        [&self.tbs()[..], &self.signature.to_bytes()].concat()
    }

    /// Decodes a head (format only, see [`Head::verify`]).
    ///
    /// # Errors
    ///
    /// [`AuditError::MalformedHead`] for a wrong length or field,
    /// [`AuditError::Unsupported`] for another version or algorithm.
    pub fn decode(data: &[u8]) -> Result<Self, AuditError> {
        let (len, algorithm) = match data.first() {
            Some(&HEAD_VERSION) => (HEAD_LEN, ALG_ECDSA_P256_SHA256),
            Some(&HEAD_V2_VERSION) => (HEAD_V2_LEN, ALG_HYBRID),
            Some(&value) => {
                return Err(AuditError::Unsupported {
                    what: "version de tête",
                    value,
                });
            }
            None => return Err(AuditError::MalformedHead("tête vide")),
        };
        if data.len() != len {
            return Err(AuditError::MalformedHead(
                "longueur différente de celle de sa version (182 octets en v1, 3499 en v2)",
            ));
        }
        if data[109] != algorithm {
            return Err(AuditError::Unsupported {
                what: "algorithme de signature de tête (v1 : ECDSA P-256 / SHA-256, valeur 2 ; \
                       v2 : ECDSA P-256 et ML-DSA-65, valeur 3)",
                value: data[109],
            });
        }
        let array = |range: std::ops::Range<usize>| -> [u8; 32] {
            let mut out = [0u8; 32];
            out.copy_from_slice(&data[range]);
            out
        };
        let u64_at = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[at..at + 8]);
            u64::from_be_bytes(b)
        };
        let mut chain_id = [0u8; 16];
        chain_id.copy_from_slice(&data[1..17]);
        let mut heartbeat = [0u8; 4];
        heartbeat.copy_from_slice(&data[105..109]);
        let mut kid = [0u8; 8];
        kid.copy_from_slice(&data[110..118]);
        let signature = if algorithm == ALG_HYBRID {
            HeadSignature::Hybrid(
                hybrid::Signature::from_bytes(&data[HEAD_TBS_LEN..])
                    .map_err(|_| AuditError::MalformedHead("signature hybride mal formée"))?,
            )
        } else {
            let mut signature = [0u8; SIGNATURE_LEN];
            signature.copy_from_slice(&data[HEAD_TBS_LEN..]);
            HeadSignature::Classical(signature)
        };
        let fields = UnsignedHead {
            chain_id: ChainId::from_bytes(chain_id),
            head_no: u64_at(17),
            record_seq: u64_at(25),
            record_hash: array(33..65),
            prev_head_hash: array(65..97),
            time_ms: u64_at(97),
            heartbeat_secs: u32::from_be_bytes(heartbeat),
        };
        fields.check()?;
        Ok(Self {
            fields,
            kid: Kid::from_bytes(kid),
            signature,
        })
    }

    /// Hash of the head, carried by the next one; also what an RFC 3161
    /// timestamp covers.
    pub fn hash(&self) -> Digest {
        let domain = if self.is_hybrid() {
            HASH_V2_DOMAIN
        } else {
            HASH_DOMAIN
        };
        ostena_crypto::sha256::digest_concat(&[domain, &self.tbs(), &self.signature.to_bytes()])
    }

    /// Checks the signature with the trusted key of its kid.
    ///
    /// # Errors
    ///
    /// [`AuditError::UnknownKid`] if no trusted key has this kid,
    /// [`AuditError::BadSignature`] if the signature does not verify, or is
    /// not of the kind of that key.
    pub fn verify(&self, keys: &TrustedKeys) -> Result<(), AuditError> {
        let key = keys.get(self.kid).ok_or(AuditError::UnknownKid {
            head_no: self.fields.head_no,
            kid: self.kid,
        })?;
        let valid = match (key, &self.signature) {
            (HeadVerifyingKey::Classical(key), HeadSignature::Classical(signature)) => key.verify(
                &signed_message(&self.tbs()),
                &Signature::from_bytes(signature),
            ),
            (HeadVerifyingKey::Hybrid(key), HeadSignature::Hybrid(signature)) => {
                key.verify(SIGN_V2_CONTEXT, &self.tbs(), signature)
            }
            _ => Err(ostena_crypto::CryptoError::BadSignature),
        };
        valid.map_err(|_| AuditError::BadSignature {
            head_no: self.fields.head_no,
        })
    }

    /// Text form: `ostena-audit-head-v1:` then 364 lowercase hexadecimal
    /// digits, or `ostena-audit-head-v2:` then 6998. One line, to keep or to
    /// send to a second system.
    pub fn to_text(&self) -> String {
        let prefix = if self.is_hybrid() {
            TEXT_V2_PREFIX
        } else {
            TEXT_PREFIX
        };
        format!("{prefix}{}", to_hex(&self.encode()))
    }

    /// Whether `text` starts like the text form of a head.
    pub fn is_text(text: &str) -> bool {
        text.starts_with(TEXT_PREFIX) || text.starts_with(TEXT_V2_PREFIX)
    }

    /// Parses the text form, strictly (prefix, lowercase digits, length).
    ///
    /// # Errors
    ///
    /// [`AuditError::MalformedHead`] for another text, or the errors of
    /// [`Head::decode`].
    pub fn from_text(text: &str) -> Result<Self, AuditError> {
        let (digits, len, version) = if let Some(digits) = text.strip_prefix(TEXT_PREFIX) {
            (digits, HEAD_LEN, HEAD_VERSION)
        } else if let Some(digits) = text.strip_prefix(TEXT_V2_PREFIX) {
            (digits, HEAD_V2_LEN, HEAD_V2_VERSION)
        } else {
            return Err(AuditError::MalformedHead(
                "préfixe ostena-audit-head-v1: ou ostena-audit-head-v2: absent",
            ));
        };
        let mut raw = vec![0u8; len];
        if !from_hex(digits, &mut raw) {
            return Err(AuditError::MalformedHead(
                "forme texte : 364 chiffres hexadécimaux minuscules attendus en v1, 6998 en v2",
            ));
        }
        if raw[0] != version {
            return Err(AuditError::MalformedHead(
                "forme texte : préfixe d'une autre version que la tête",
            ));
        }
        Self::decode(&raw)
    }
}

/// Public keys trusted to sign heads, by kid (at most [`MAX_TRUSTED_KEYS`]:
/// the current key and the previous ones of the chain).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedKeys {
    keys: Vec<(Kid, HeadVerifyingKey)>,
}

impl TrustedKeys {
    /// No key.
    pub fn new() -> Self {
        Self::default()
    }

    /// Trusts `key`; inserting it again changes nothing.
    ///
    /// # Errors
    ///
    /// [`AuditError::TooManyKeys`] beyond [`MAX_TRUSTED_KEYS`].
    pub fn insert(&mut self, key: impl Into<HeadVerifyingKey>) -> Result<(), AuditError> {
        let key = key.into();
        let kid = key.kid();
        if self.get(kid).is_some() {
            return Ok(());
        }
        if self.keys.len() >= MAX_TRUSTED_KEYS {
            return Err(AuditError::TooManyKeys);
        }
        self.keys.push((kid, key));
        Ok(())
    }

    /// The key of `kid`.
    pub fn get(&self, kid: Kid) -> Option<&HeadVerifyingKey> {
        self.keys
            .iter()
            .find(|(k, _)| *k == kid)
            .map(|(_, key)| key)
    }

    /// Number of keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether there is no key.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

#[cfg(test)]
mod tests;
