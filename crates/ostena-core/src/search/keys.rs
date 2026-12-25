//! The keys of the search (ADR-0046, section 2): one for each period, drawn
//! at random, wrapped by a key derived from the master key of the recordings
//! (HKDF-SHA-256, a domain of its own), the period authenticated.

use ostena_common::secret::SecretBytes;
use ostena_crypto::CryptoError;
use ostena_crypto::aead::{self, AeadKey};
use ostena_crypto::hmac::HmacKey;

const MASTER_INFO: &[u8] = b"ostena/search/wrap/v1";
const PERIOD_AAD: &[u8] = b"ostena/search-key/v1\0";
/// Domain of the hash of a word.
const WORD_DOMAIN: &[u8] = b"ostena/search-word/v1\0";

/// What wraps the keys of the periods.
pub(crate) struct SearchMaster(AeadKey);

fn aad(period: i32) -> Vec<u8> {
    [PERIOD_AAD, &period.to_be_bytes()].concat()
}

impl SearchMaster {
    /// From the master key of the recordings.
    pub(crate) fn new(master: &SecretBytes) -> Result<Self, CryptoError> {
        let key = ostena_crypto::hkdf::derive(&[], master, MASTER_INFO, aead::KEY_LEN)?;
        AeadKey::from_bytes(&key).map(Self)
    }

    /// A new key for `period`, wrapped.
    pub(crate) fn new_key(&self, period: i32) -> Result<Vec<u8>, CryptoError> {
        self.0.seal(&HmacKey::generate()?, &aad(period))
    }

    /// The key of `period`.
    pub(crate) fn open(&self, period: i32, wrapped: &[u8]) -> Result<SearchKey, CryptoError> {
        let key = self.0.open(wrapped, &aad(period))?;
        HmacKey::new(&key).map(SearchKey)
    }
}

/// The key of a period.
pub(crate) struct SearchKey(HmacKey);

impl SearchKey {
    /// The hash of a word as the index holds it: 32 bits. A collision costs
    /// the check of a passage, never a wrong answer.
    pub(crate) fn hash(&self, word: &str) -> i32 {
        let tag = self.0.tag(&[WORD_DOMAIN, word.as_bytes()]);
        i32::from_be_bytes([tag[0], tag[1], tag[2], tag[3]])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master(byte: u8) -> SearchMaster {
        let bytes: Vec<u8> = (0..32).map(|i| i ^ byte).collect();
        SearchMaster::new(&SecretBytes::from(bytes)).unwrap()
    }

    #[test]
    fn a_key_opens_for_its_period_and_its_master_only() {
        let wrapped = master(1).new_key(682).unwrap();
        assert_eq!(wrapped.len(), 61);
        let key = master(1).open(682, &wrapped).unwrap();
        assert_eq!(
            key.hash("iptables"),
            master(1).open(682, &wrapped).unwrap().hash("iptables")
        );
        assert_ne!(key.hash("iptables"), key.hash("iptable"));
        assert!(master(1).open(683, &wrapped).is_err());
        assert!(master(2).open(682, &wrapped).is_err());
        let other = master(1).new_key(682).unwrap();
        let other = master(1).open(682, &other).unwrap();
        assert_ne!(key.hash("iptables"), other.hash("iptables"));
    }
}
