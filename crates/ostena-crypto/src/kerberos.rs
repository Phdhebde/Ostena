//! Kerberos encryption (RFC 3961 framework), for the tickets that the core
//! accepts from the browsers (SPNEGO, ADR-0021, amendment of 2026-11-30).
//!
//! One encryption type only, **`aes256-cts-hmac-sha384-192`** (RFC 8009,
//! number 20): AES-256 in CBC mode with ciphertext stealing, and
//! HMAC-SHA-384 truncated to 192 bits over the zero initial vector and the
//! ciphertext (encrypt-then-MAC). Its keys are derived from the long-term
//! key by the counter-mode KDF of SP 800-108 over HMAC-SHA-384. Every
//! primitive is in the frozen list of ADR-0009: there is no SHA-1, no RC4,
//! no DES here. The SHA-1 types (17, 18) of Active Directory are not
//! offered (ADR-0021, « Kerberos »).
//!
//! The ciphertext stealing mode (CS3 of SP 800-38A addendum, the one of
//! RFC 3962: the last two blocks always swapped) is built on the unpadded
//! CBC and ECB modes of aws-lc-rs, which do not offer it.

use aws_lc_rs::cipher::{
    AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::hmac;
use aws_lc_rs::iv::FixedLength;
use ostena_common::secret::SecretBytes;
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;

/// `aes256-cts-hmac-sha384-192` (RFC 8009).
pub const AES256_CTS_HMAC_SHA384_192: i32 = 20;
/// Length of its keys, in bytes.
pub const KEY_LEN: usize = 32;
/// AES block, and length of the confounder.
const BLOCK: usize = 16;
/// Length of the truncated HMAC, in bytes (192 bits).
const MAC_LEN: usize = 24;

/// Whether `etype` is offered.
pub fn is_supported(etype: i32) -> bool {
    etype == AES256_CTS_HMAC_SHA384_192
}

/// A Kerberos key of an offered type: a long-term key of a keytab or a
/// session key of a ticket. Implements neither `Debug` nor `Clone`.
pub struct KerberosKey {
    etype: i32,
    key: SecretBytes,
}

/// The three keys of one usage (RFC 8009 § 5).
struct Derived {
    ke: Zeroizing<[u8; KEY_LEN]>,
    ki: Zeroizing<[u8; MAC_LEN]>,
}

impl KerberosKey {
    /// A key of type `etype` from its bytes.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for a type that is not offered or a key
    /// of the wrong length.
    pub fn new(etype: i32, key: SecretBytes) -> Result<Self, CryptoError> {
        // SECRET-EXPOSURE: only the length of the key is read.
        #[expect(clippy::disallowed_methods)]
        let len = key.expose_secret().len();
        if !is_supported(etype) || len != KEY_LEN {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Self { etype, key })
    }

    /// A fresh random key of type `etype` (session keys of the tests).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`], [`CryptoError::Random`].
    pub fn generate(etype: i32) -> Result<Self, CryptoError> {
        let mut bytes = SecretBytes::from(vec![0u8; KEY_LEN]);
        // SECRET-EXPOSURE: the key buffer is filled in place.
        #[expect(clippy::disallowed_methods)]
        crate::rand::fill(bytes.expose_secret_mut())?;
        Self::new(etype, bytes)
    }

    /// Its encryption type.
    pub fn etype(&self) -> i32 {
        self.etype
    }

    /// Its bytes, to be written into a structure that carries a key (an
    /// `EncryptionKey` of a ticket built by a test KDC).
    pub fn bytes(&self) -> &SecretBytes {
        &self.key
    }

    /// The SP 800-108 KDF of RFC 8009 § 3: the first `out.len()` bytes of
    /// HMAC-SHA-384(key, 00000001 | usage | constant | 00 | bits).
    fn kdf(&self, usage: u32, constant: u8, out: &mut [u8]) {
        // SECRET-EXPOSURE: the base key is handed to the HMAC key schedule.
        #[expect(clippy::disallowed_methods)]
        let key = hmac::Key::new(hmac::HMAC_SHA384, self.key.expose_secret());
        let bits = u32::try_from(out.len() * 8).unwrap_or(0);
        let mut context = hmac::Context::with_key(&key);
        context.update(&1u32.to_be_bytes());
        context.update(&usage.to_be_bytes());
        context.update(&[constant, 0]);
        context.update(&bits.to_be_bytes());
        let tag = context.sign();
        out.copy_from_slice(&tag.as_ref()[..out.len()]);
    }

    fn derive(&self, usage: u32) -> Derived {
        let mut ke = Zeroizing::new([0u8; KEY_LEN]);
        let mut ki = Zeroizing::new([0u8; MAC_LEN]);
        self.kdf(usage, 0xAA, &mut ke[..]);
        self.kdf(usage, 0x55, &mut ki[..]);
        Derived { ke, ki }
    }

    /// Opens `data` (confounder, plaintext, then the 192-bit HMAC) for the
    /// key usage `usage`: the HMAC is checked first, in constant time.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Decrypt`] for a ciphertext too short, altered, or
    /// made under another key or usage.
    pub fn decrypt(&self, usage: u32, data: &[u8]) -> Result<SecretBytes, CryptoError> {
        if data.len() < BLOCK + MAC_LEN {
            return Err(CryptoError::Decrypt);
        }
        let (cipher, mac) = data.split_at(data.len() - MAC_LEN);
        let keys = self.derive(usage);
        if !crate::constant_time_eq(&mac_of(&keys.ki, cipher)[..MAC_LEN], mac) {
            return Err(CryptoError::Decrypt);
        }
        let mut plain = Zeroizing::new(cipher.to_vec());
        cts_decrypt(&keys.ke, &mut plain)?;
        Ok(SecretBytes::from(plain[BLOCK..].to_vec()))
    }

    /// Seals `plain` for the key usage `usage`, under a fresh confounder.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`], or [`CryptoError::InvalidKey`] if the
    /// cipher cannot be keyed.
    pub fn encrypt(&self, usage: u32, plain: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let confounder = crate::rand::array::<BLOCK>()?;
        self.encrypt_with(usage, &confounder, plain)
    }

    /// [`Self::encrypt`] with a given confounder (known-answer tests).
    fn encrypt_with(
        &self,
        usage: u32,
        confounder: &[u8; BLOCK],
        plain: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let keys = self.derive(usage);
        let mut out = Vec::with_capacity(BLOCK + plain.len() + MAC_LEN);
        out.extend_from_slice(confounder);
        out.extend_from_slice(plain);
        cts_encrypt(&keys.ke, &mut out)?;
        let mac = mac_of(&keys.ki, &out);
        out.extend_from_slice(&mac[..MAC_LEN]);
        Ok(out)
    }
}

/// HMAC-SHA-384(Ki, zero IV | ciphertext), untruncated.
fn mac_of(ki: &[u8; MAC_LEN], cipher: &[u8]) -> [u8; 48] {
    let key = hmac::Key::new(hmac::HMAC_SHA384, ki);
    let mut context = hmac::Context::with_key(&key);
    context.update(&[0u8; BLOCK]);
    context.update(cipher);
    let mut out = [0u8; 48];
    out.copy_from_slice(context.sign().as_ref());
    out
}

fn unbound(ke: &[u8; KEY_LEN]) -> Result<UnboundCipherKey, CryptoError> {
    UnboundCipherKey::new(&AES_256, ke).map_err(|_| CryptoError::InvalidKey)
}

/// AES-256-CBC with a zero IV over whole blocks, in place.
fn cbc_encrypt(ke: &[u8; KEY_LEN], blocks: &mut [u8]) -> Result<(), CryptoError> {
    let key = EncryptingKey::cbc(unbound(ke)?).map_err(|_| CryptoError::InvalidKey)?;
    let iv = EncryptionContext::Iv128(FixedLength::from([0u8; BLOCK]));
    key.less_safe_encrypt(blocks, iv)
        .map(|_| ())
        .map_err(|_| CryptoError::InvalidKey)
}

/// AES-256-CBC decryption with a zero IV over whole blocks, in place.
fn cbc_decrypt(ke: &[u8; KEY_LEN], blocks: &mut [u8]) -> Result<(), CryptoError> {
    let key = DecryptingKey::cbc(unbound(ke)?).map_err(|_| CryptoError::InvalidKey)?;
    let iv = DecryptionContext::Iv128(FixedLength::from([0u8; BLOCK]));
    key.decrypt(blocks, iv)
        .map(|_| ())
        .map_err(|_| CryptoError::Decrypt)
}

/// One AES-256 block decrypted (ECB), in place.
fn block_decrypt(ke: &[u8; KEY_LEN], block: &mut [u8; BLOCK]) -> Result<(), CryptoError> {
    let key = DecryptingKey::ecb(unbound(ke)?).map_err(|_| CryptoError::InvalidKey)?;
    key.decrypt(block, DecryptionContext::None)
        .map(|_| ())
        .map_err(|_| CryptoError::Decrypt)
}

/// CBC-CS3 encryption of `data` (at least one block), in place.
fn cts_encrypt(ke: &[u8; KEY_LEN], data: &mut Vec<u8>) -> Result<(), CryptoError> {
    let n = data.len();
    if n < BLOCK {
        return Err(CryptoError::InvalidKey);
    }
    if n == BLOCK {
        return cbc_encrypt(ke, data);
    }
    // Zero padding of the last block, CBC, then the last two blocks
    // swapped and the result cut to the length of the plaintext.
    let m = n.div_ceil(BLOCK);
    data.resize(m * BLOCK, 0);
    cbc_encrypt(ke, data)?;
    let last = (m - 1) * BLOCK;
    let before = (m - 2) * BLOCK;
    let mut swap = [0u8; BLOCK];
    swap.copy_from_slice(&data[last..]);
    data.copy_within(before..last, last);
    data[before..last].copy_from_slice(&swap);
    data.truncate(n);
    Ok(())
}

/// CBC-CS3 decryption of `data` (at least one block), in place.
fn cts_decrypt(ke: &[u8; KEY_LEN], data: &mut Zeroizing<Vec<u8>>) -> Result<(), CryptoError> {
    let n = data.len();
    if n < BLOCK {
        return Err(CryptoError::Decrypt);
    }
    if n == BLOCK {
        return cbc_decrypt(ke, data);
    }
    let m = n.div_ceil(BLOCK);
    let r = n - (m - 1) * BLOCK;
    let before = (m - 2) * BLOCK;
    let last = (m - 1) * BLOCK;
    // The block at m-1 is the last CBC block; decrypted alone, it gives
    // the previous CBC block XOR the zero-padded last plaintext.
    let mut d = Zeroizing::new([0u8; BLOCK]);
    d.copy_from_slice(&data[before..last]);
    block_decrypt(ke, &mut d)?;
    let mut tail = Zeroizing::new([0u8; BLOCK]);
    tail[..r].copy_from_slice(&data[last..]);
    // The previous CBC block: the stolen bytes, then the end of `d`.
    let mut previous = [0u8; BLOCK];
    previous[..r].copy_from_slice(&tail[..r]);
    previous[r..].copy_from_slice(&d[r..]);
    for i in 0..r {
        tail[i] ^= d[i];
    }
    data[before..last].copy_from_slice(&previous);
    data.truncate(last);
    cbc_decrypt(ke, data)?;
    data.extend_from_slice(&tail[..r]);
    previous.zeroize();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(bytes: &[u8]) -> KerberosKey {
        KerberosKey::new(
            AES256_CTS_HMAC_SHA384_192,
            SecretBytes::from(bytes.to_vec()),
        )
        .unwrap()
    }

    fn open(k: &KerberosKey, usage: u32, data: &[u8]) -> Vec<u8> {
        // SECRET-EXPOSURE: the test reads back what it sealed.
        #[expect(clippy::disallowed_methods)]
        k.decrypt(usage, data).unwrap().expose_secret().to_vec()
    }

    /// The base key of the RFC 8009 vectors (appendix A).
    const BASE: [u8; 32] = [
        0x6D, 0x40, 0x4D, 0x37, 0xFA, 0xF7, 0x9F, 0x9D, 0xF0, 0xD3, 0x35, 0x68, 0xD3, 0x20, 0x66,
        0x98, 0x00, 0xEB, 0x48, 0x36, 0x47, 0x2E, 0xA8, 0xA0, 0x26, 0xD1, 0x6B, 0x71, 0x82, 0x46,
        0x0C, 0x52,
    ];

    /// RFC 8009 appendix A, `aes256-cts-hmac-sha384-192`, key usage 2:
    /// plaintexts of 0, 6, 16 and 21 bytes (empty, short, one block,
    /// stolen block).
    const VECTORS: &[(usize, &[u8])] = &[
        (
            0,
            &[
                0x41, 0xF5, 0x3F, 0xA5, 0xBF, 0xE7, 0x02, 0x6D, 0x91, 0xFA, 0xF9, 0xBE, 0x95, 0x91,
                0x95, 0xA0, 0x58, 0x70, 0x72, 0x73, 0xA9, 0x6A, 0x40, 0xF0, 0xA0, 0x19, 0x60, 0x62,
                0x1A, 0xC6, 0x12, 0x74, 0x8B, 0x9B, 0xBF, 0xBE, 0x7E, 0xB4, 0xCE, 0x3C,
            ],
        ),
        (
            6,
            &[
                0x4E, 0xD7, 0xB3, 0x7C, 0x2B, 0xCA, 0xC8, 0xF7, 0x4F, 0x23, 0xC1, 0xCF, 0x07, 0xE6,
                0x2B, 0xC7, 0xB7, 0x5F, 0xB3, 0xF6, 0x37, 0xB9, 0xF5, 0x59, 0xC7, 0xF6, 0x64, 0xF6,
                0x9E, 0xAB, 0x7B, 0x60, 0x92, 0x23, 0x75, 0x26, 0xEA, 0x0D, 0x1F, 0x61, 0xCB, 0x20,
                0xD6, 0x9D, 0x10, 0xF2,
            ],
        ),
        (
            16,
            &[
                0xBC, 0x47, 0xFF, 0xEC, 0x79, 0x98, 0xEB, 0x91, 0xE8, 0x11, 0x5C, 0xF8, 0xD1, 0x9D,
                0xAC, 0x4B, 0xBB, 0xE2, 0xE1, 0x63, 0xE8, 0x7D, 0xD3, 0x7F, 0x49, 0xBE, 0xCA, 0x92,
                0x02, 0x77, 0x64, 0xF6, 0x8C, 0xF5, 0x1F, 0x14, 0xD7, 0x98, 0xC2, 0x27, 0x3F, 0x35,
                0xDF, 0x57, 0x4D, 0x1F, 0x93, 0x2E, 0x40, 0xC4, 0xFF, 0x25, 0x5B, 0x36, 0xA2, 0x66,
            ],
        ),
        (
            21,
            &[
                0x40, 0x01, 0x3E, 0x2D, 0xF5, 0x8E, 0x87, 0x51, 0x95, 0x7D, 0x28, 0x78, 0xBC, 0xD2,
                0xD6, 0xFE, 0x10, 0x1C, 0xCF, 0xD5, 0x56, 0xCB, 0x1E, 0xAE, 0x79, 0xDB, 0x3C, 0x3E,
                0xE8, 0x64, 0x29, 0xF2, 0xB2, 0xA6, 0x02, 0xAC, 0x86, 0xFE, 0xF6, 0xEC, 0xB6, 0x47,
                0xD6, 0x29, 0x5F, 0xAE, 0x07, 0x7A, 0x1F, 0xEB, 0x51, 0x75, 0x08, 0xD2, 0xC1, 0x6B,
                0x41, 0x92, 0xE0, 0x1F, 0x62,
            ],
        ),
    ];

    fn plain(len: usize) -> Vec<u8> {
        (0..len).map(|i| u8::try_from(i).unwrap()).collect()
    }

    #[test]
    fn rfc8009_vectors_decrypt() {
        let k = key(&BASE);
        for (len, cipher) in VECTORS {
            assert_eq!(open(&k, 2, cipher), plain(*len), "{len}");
        }
    }

    /// The RFC confounder is the first block of the decrypted ciphertext:
    /// encryption under it gives the vector back, byte for byte.
    #[test]
    fn rfc8009_vectors_encrypt() {
        let k = key(&BASE);
        let keys = k.derive(2);
        for (len, cipher) in VECTORS {
            let mut opened = Zeroizing::new(cipher[..cipher.len() - MAC_LEN].to_vec());
            cts_decrypt(&keys.ke, &mut opened).unwrap();
            let confounder: [u8; BLOCK] = opened[..BLOCK].try_into().unwrap();
            assert_eq!(
                k.encrypt_with(2, &confounder, &plain(*len)).unwrap(),
                cipher.to_vec(),
                "{len}"
            );
        }
    }

    #[test]
    fn every_length_round_trips() {
        let k = KerberosKey::generate(AES256_CTS_HMAC_SHA384_192).unwrap();
        for len in 0..80 {
            let data = plain(len);
            let sealed = k.encrypt(11, &data).unwrap();
            assert_eq!(sealed.len(), BLOCK + len + MAC_LEN);
            assert_eq!(open(&k, 11, &sealed), data);
        }
    }

    #[test]
    fn another_usage_key_or_byte_does_not_open() {
        let k = key(&BASE);
        let other = KerberosKey::generate(AES256_CTS_HMAC_SHA384_192).unwrap();
        let cipher = VECTORS[3].1;
        assert!(k.decrypt(3, cipher).is_err());
        assert!(other.decrypt(2, cipher).is_err());
        for i in 0..cipher.len() {
            let mut bad = cipher.to_vec();
            bad[i] ^= 1;
            assert!(k.decrypt(2, &bad).is_err(), "{i}");
        }
        assert!(k.decrypt(2, &cipher[..BLOCK + MAC_LEN - 1]).is_err());
        assert!(k.decrypt(2, &[]).is_err());
    }

    #[test]
    fn other_types_and_lengths_are_refused() {
        for etype in [1, 3, 17, 18, 19, 23, -128] {
            assert!(KerberosKey::new(etype, SecretBytes::from(vec![1u8; 32])).is_err());
        }
        assert!(KerberosKey::new(20, SecretBytes::from(vec![1u8; 16])).is_err());
        assert!(!is_supported(18));
        assert!(is_supported(20));
    }
}
