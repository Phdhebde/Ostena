//! Kerberos encryption (RFC 3961 framework), for the tickets that the core
//! accepts from the browsers (SPNEGO, ADR-0021, amendment of 2026-11-30).
//!
//! Three encryption types, AES in CBC mode with ciphertext stealing (CS3
//! of SP 800-38A addendum, the one of RFC 3962: the last two blocks always
//! swapped), built on the unpadded CBC and ECB modes of aws-lc-rs, which do
//! not offer it:
//!
//! - **`aes256-cts-hmac-sha384-192`** (RFC 8009, number 20), preferred:
//!   HMAC-SHA-384 truncated to 192 bits over the zero initial vector and
//!   the ciphertext (encrypt-then-MAC), keys derived by the counter-mode
//!   KDF of SP 800-108 over HMAC-SHA-384. No deviation.
//! - **`aes256-cts-hmac-sha1-96`** and **`aes128-cts-hmac-sha1-96`**
//!   (RFC 3962, numbers 18 and 17), the types of Active Directory:
//!   HMAC-SHA-1 truncated to 96 bits over the plaintext, keys derived by
//!   the `DK` function of RFC 3961 (n-fold, then AES). A deviation decided
//!   on 2026-11-30 (ADR-0009, « Kerberos du portail »): HMAC-SHA-1 is
//!   reached through `HMAC_SHA1_FOR_LEGACY_USE_ONLY` here only, for these
//!   two types, besides the TOTP.
//!
//! RC4 (23) and DES are never offered: [`KerberosKey::new`] refuses them.

use aws_lc_rs::cipher::{
    AES_128, AES_256, Algorithm, DecryptingKey, DecryptionContext, EncryptingKey,
    EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::hmac;
use aws_lc_rs::iv::FixedLength;
use ostena_common::secret::SecretBytes;
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;

/// `aes128-cts-hmac-sha1-96` (RFC 3962).
pub const AES128_CTS_HMAC_SHA1_96: i32 = 17;
/// `aes256-cts-hmac-sha1-96` (RFC 3962).
pub const AES256_CTS_HMAC_SHA1_96: i32 = 18;
/// `aes256-cts-hmac-sha384-192` (RFC 8009).
pub const AES256_CTS_HMAC_SHA384_192: i32 = 20;
/// AES block, and length of the confounder.
const BLOCK: usize = 16;
/// Length of the truncated HMAC of RFC 8009, in bytes (192 bits).
const MAC_LEN: usize = 24;
/// Length of the truncated HMAC of RFC 3962, in bytes (96 bits).
const SHA1_MAC_LEN: usize = 12;

/// Whether `etype` is offered: 20, 18 or 17.
pub fn is_supported(etype: i32) -> bool {
    key_len(etype).is_some()
}

/// Whether `etype` is one of the SHA-1 types of RFC 3962 (17, 18): the
/// deviation of ADR-0009, refused by a realm that requires SHA-2.
pub fn is_sha1(etype: i32) -> bool {
    matches!(etype, AES128_CTS_HMAC_SHA1_96 | AES256_CTS_HMAC_SHA1_96)
}

/// The name of an offered type, as RFC 3962 and RFC 8009 write it.
pub fn name(etype: i32) -> Option<&'static str> {
    match etype {
        AES128_CTS_HMAC_SHA1_96 => Some("aes128-cts-hmac-sha1-96"),
        AES256_CTS_HMAC_SHA1_96 => Some("aes256-cts-hmac-sha1-96"),
        AES256_CTS_HMAC_SHA384_192 => Some("aes256-cts-hmac-sha384-192"),
        _ => None,
    }
}

/// The preference among offered types: RFC 8009 first, then AES-256 and
/// AES-128 with SHA-1 (the order of the RDP agent, ADR-0019). Higher is
/// preferred; 0 for a type not offered.
pub fn preference(etype: i32) -> u8 {
    match etype {
        AES256_CTS_HMAC_SHA384_192 => 3,
        AES256_CTS_HMAC_SHA1_96 => 2,
        AES128_CTS_HMAC_SHA1_96 => 1,
        _ => 0,
    }
}

/// Length of the keys of an offered type, in bytes.
fn key_len(etype: i32) -> Option<usize> {
    match etype {
        AES128_CTS_HMAC_SHA1_96 => Some(16),
        AES256_CTS_HMAC_SHA1_96 | AES256_CTS_HMAC_SHA384_192 => Some(32),
        _ => None,
    }
}

/// A Kerberos key of an offered type: a long-term key of a keytab or a
/// session key of a ticket. Implements neither `Debug` nor `Clone`.
pub struct KerberosKey {
    etype: i32,
    key: SecretBytes,
}

/// The encryption and integrity keys of one usage.
struct Derived {
    ke: Zeroizing<Vec<u8>>,
    ki: Zeroizing<Vec<u8>>,
}

impl KerberosKey {
    /// A key of type `etype` from its bytes.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] for a type that is not offered (RC4,
    /// DES, …) or a key of the wrong length.
    pub fn new(etype: i32, key: SecretBytes) -> Result<Self, CryptoError> {
        // SECRET-EXPOSURE: only the length of the key is read.
        #[expect(clippy::disallowed_methods)]
        let len = key.expose_secret().len();
        if key_len(etype) != Some(len) {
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
        let len = key_len(etype).ok_or(CryptoError::InvalidKey)?;
        let mut bytes = SecretBytes::from(vec![0u8; len]);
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

    /// `DK(key, usage | constant)` of RFC 3961 § 5.1 for AES (RFC 3962
    /// § 6): the 5-byte constant n-folded to a block, then encrypted again
    /// and again under the base key until a key length is produced.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidKey`] if the cipher cannot be keyed.
    fn dk(&self, constant: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        // SECRET-EXPOSURE: the base key keys the AES of the derivation.
        #[expect(clippy::disallowed_methods)]
        let base = self.key.expose_secret();
        let mut block = Zeroizing::new(nfold(constant, BLOCK));
        let mut out = Zeroizing::new(Vec::with_capacity(base.len() + BLOCK));
        while out.len() < base.len() {
            cbc_encrypt(base, &mut block[..])?;
            out.extend_from_slice(&block);
        }
        out.truncate(base.len());
        Ok(out)
    }

    fn derive(&self, usage: u32) -> Result<Derived, CryptoError> {
        if is_sha1(self.etype) {
            let mut constant = [0u8; 5];
            constant[..4].copy_from_slice(&usage.to_be_bytes());
            constant[4] = 0xAA;
            let ke = self.dk(&constant)?;
            constant[4] = 0x55;
            let ki = self.dk(&constant)?;
            return Ok(Derived { ke, ki });
        }
        let mut ke = Zeroizing::new(vec![0u8; 32]);
        let mut ki = Zeroizing::new(vec![0u8; MAC_LEN]);
        self.kdf(usage, 0xAA, &mut ke[..]);
        self.kdf(usage, 0x55, &mut ki[..]);
        Ok(Derived { ke, ki })
    }

    /// Opens `data` (confounder and plaintext, encrypted, then the
    /// truncated HMAC) for the key usage `usage`. RFC 8009: the HMAC of
    /// the ciphertext is checked first. RFC 3962: the HMAC is over the
    /// plaintext, checked after decryption. Both in constant time.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Decrypt`] for a ciphertext too short, altered, or
    /// made under another key or usage.
    pub fn decrypt(&self, usage: u32, data: &[u8]) -> Result<SecretBytes, CryptoError> {
        let sha1 = is_sha1(self.etype);
        let mac_len = if sha1 { SHA1_MAC_LEN } else { MAC_LEN };
        if data.len() < BLOCK + mac_len {
            return Err(CryptoError::Decrypt);
        }
        let (cipher, mac) = data.split_at(data.len() - mac_len);
        let keys = self.derive(usage).map_err(|_| CryptoError::Decrypt)?;
        if !sha1 && !crate::constant_time_eq(&mac_of(&keys.ki, cipher)[..MAC_LEN], mac) {
            return Err(CryptoError::Decrypt);
        }
        let mut plain = Zeroizing::new(cipher.to_vec());
        cts_decrypt(&keys.ke, &mut plain)?;
        if sha1 && !crate::constant_time_eq(&sha1_mac_of(&keys.ki, &plain)[..SHA1_MAC_LEN], mac) {
            return Err(CryptoError::Decrypt);
        }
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
        let keys = self.derive(usage)?;
        let mut out = Vec::with_capacity(BLOCK + plain.len() + MAC_LEN);
        out.extend_from_slice(confounder);
        out.extend_from_slice(plain);
        if is_sha1(self.etype) {
            let mac = sha1_mac_of(&keys.ki, &out);
            cts_encrypt(&keys.ke, &mut out)?;
            out.extend_from_slice(&mac[..SHA1_MAC_LEN]);
        } else {
            cts_encrypt(&keys.ke, &mut out)?;
            let mac = mac_of(&keys.ki, &out);
            out.extend_from_slice(&mac[..MAC_LEN]);
        }
        Ok(out)
    }
}

/// The n-fold of RFC 3961 § 5.1: `input` repeated to the least common
/// multiple of both lengths, each repetition rotated right by 13 more
/// bits, then cut into `out_len`-byte pieces added with end-around carry
/// (ones' complement). Public data only (the derivation constants).
fn nfold(input: &[u8], out_len: usize) -> Vec<u8> {
    let in_len = input.len();
    if in_len == 0 || out_len == 0 {
        return vec![0; out_len];
    }
    let (mut a, mut b) = (in_len, out_len);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    let lcm = in_len / a * out_len;
    let in_bits = in_len * 8;
    let mut sum = vec![0u8; out_len];
    let mut piece = vec![0u8; out_len];
    for start in (0..lcm).step_by(out_len) {
        piece.fill(0);
        for (offset, byte) in piece.iter_mut().enumerate() {
            let at = start + offset;
            let copy = at / in_len;
            let rotation = (13 * copy) % in_bits;
            for bit in 0..8 {
                // The bit of the rotated copy at this position comes from
                // `rotation` bits earlier in the input.
                let dst = (at % in_len) * 8 + bit;
                let src = (dst + in_bits - rotation) % in_bits;
                let value = (input[src / 8] >> (7 - src % 8)) & 1;
                *byte |= value << (7 - bit);
            }
        }
        let mut carry = 0u16;
        for i in (0..out_len).rev() {
            let t = u16::from(sum[i]) + u16::from(piece[i]) + carry;
            sum[i] = t.to_be_bytes()[1];
            carry = t >> 8;
        }
        while carry != 0 {
            for i in (0..out_len).rev() {
                let t = u16::from(sum[i]) + carry;
                sum[i] = t.to_be_bytes()[1];
                carry = t >> 8;
                if carry == 0 {
                    break;
                }
            }
        }
    }
    sum
}

/// HMAC-SHA-384(Ki, zero IV | ciphertext), untruncated (RFC 8009).
fn mac_of(ki: &[u8], cipher: &[u8]) -> [u8; 48] {
    let key = hmac::Key::new(hmac::HMAC_SHA384, ki);
    let mut context = hmac::Context::with_key(&key);
    context.update(&[0u8; BLOCK]);
    context.update(cipher);
    let mut out = [0u8; 48];
    out.copy_from_slice(context.sign().as_ref());
    out
}

/// HMAC-SHA-1(Ki, confounder | plaintext), untruncated (RFC 3962): the
/// deviation of ADR-0009, for the types 17 and 18 only.
fn sha1_mac_of(ki: &[u8], plain: &[u8]) -> [u8; 20] {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, ki);
    let mut out = [0u8; 20];
    out.copy_from_slice(hmac::sign(&key, plain).as_ref());
    out
}

fn unbound(ke: &[u8]) -> Result<UnboundCipherKey, CryptoError> {
    let algorithm: &'static Algorithm = match ke.len() {
        16 => &AES_128,
        32 => &AES_256,
        _ => return Err(CryptoError::InvalidKey),
    };
    UnboundCipherKey::new(algorithm, ke).map_err(|_| CryptoError::InvalidKey)
}

/// AES-CBC with a zero IV over whole blocks, in place.
fn cbc_encrypt(ke: &[u8], blocks: &mut [u8]) -> Result<(), CryptoError> {
    let key = EncryptingKey::cbc(unbound(ke)?).map_err(|_| CryptoError::InvalidKey)?;
    let iv = EncryptionContext::Iv128(FixedLength::from([0u8; BLOCK]));
    key.less_safe_encrypt(blocks, iv)
        .map(|_| ())
        .map_err(|_| CryptoError::InvalidKey)
}

/// AES-CBC decryption with a zero IV over whole blocks, in place.
fn cbc_decrypt(ke: &[u8], blocks: &mut [u8]) -> Result<(), CryptoError> {
    let key = DecryptingKey::cbc(unbound(ke)?).map_err(|_| CryptoError::InvalidKey)?;
    let iv = DecryptionContext::Iv128(FixedLength::from([0u8; BLOCK]));
    key.decrypt(blocks, iv)
        .map(|_| ())
        .map_err(|_| CryptoError::Decrypt)
}

/// One AES block decrypted (ECB), in place.
fn block_decrypt(ke: &[u8], block: &mut [u8; BLOCK]) -> Result<(), CryptoError> {
    let key = DecryptingKey::ecb(unbound(ke)?).map_err(|_| CryptoError::InvalidKey)?;
    key.decrypt(block, DecryptionContext::None)
        .map(|_| ())
        .map_err(|_| CryptoError::Decrypt)
}

/// CBC-CS3 encryption of `data` (at least one block), in place.
fn cts_encrypt(ke: &[u8], data: &mut Vec<u8>) -> Result<(), CryptoError> {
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
fn cts_decrypt(ke: &[u8], data: &mut Zeroizing<Vec<u8>>) -> Result<(), CryptoError> {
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
        let keys = k.derive(2).unwrap();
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
        // DES (1, 3), DES3 (16), RC4 (23, 24), AES-SHA-2 128 (19), others.
        for etype in [1, 3, 16, 19, 23, 24, -128] {
            assert!(!is_supported(etype), "{etype}");
            assert!(KerberosKey::new(etype, SecretBytes::from(vec![1u8; 16])).is_err());
            assert!(KerberosKey::new(etype, SecretBytes::from(vec![1u8; 32])).is_err());
            assert!(KerberosKey::generate(etype).is_err());
            assert_eq!(name(etype), None);
            assert_eq!(preference(etype), 0);
        }
        assert!(KerberosKey::new(20, SecretBytes::from(vec![1u8; 16])).is_err());
        assert!(KerberosKey::new(18, SecretBytes::from(vec![1u8; 16])).is_err());
        assert!(KerberosKey::new(17, SecretBytes::from(vec![1u8; 32])).is_err());
        assert!(is_supported(17) && is_supported(18) && is_supported(20));
        assert!(is_sha1(17) && is_sha1(18) && !is_sha1(20) && !is_sha1(23));
        assert!(preference(20) > preference(18) && preference(18) > preference(17));
    }

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 3961 appendix A.1.
    #[test]
    fn rfc3961_nfold_vectors() {
        let vectors: &[(usize, &str, &str)] = &[
            (64, "012345", "be072631276b1955"),
            (56, "password", "78a07b6caf85fa"),
            (64, "Rough Consensus, and Running Code", "bb6ed30870b7f0e0"),
            (
                168,
                "password",
                "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e",
            ),
            (
                192,
                "MASSACHVSETTS INSTITVTE OF TECHNOLOGY",
                "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b",
            ),
            (168, "Q", "518a54a215a8452a518a54a215a8452a518a54a215"),
            (168, "ba", "fb25d531ae8974499f52fd92ea9857c4ba24cf297e"),
            (64, "kerberos", "6b65726265726f73"),
            (128, "kerberos", "6b65726265726f737b9b5b2b93132b93"),
            (
                168,
                "kerberos",
                "8372c236344e5f1550cd0747e15d62ca7a5a3bcea4",
            ),
            (
                256,
                "kerberos",
                "6b65726265726f737b9b5b2b93132b935c9bdcdad95c9899c4cae4dee6d6cae4",
            ),
        ];
        for (bits, input, output) in vectors {
            assert_eq!(
                nfold(input.as_bytes(), bits / 8),
                hex(output),
                "{bits} {input}"
            );
        }
    }

    /// RFC 3962 appendix B, string-to-key: the key is `DK(tkey,
    /// "kerberos")` of the PBKDF2-HMAC-SHA1 output `tkey` (iterations 1, 2
    /// and 1200 of "password" salted "ATHENA.MIT.EDUraeburn"), for AES-128
    /// and AES-256.
    #[test]
    fn rfc3962_derivation_vectors() {
        let vectors: &[(i32, &str, &str)] = &[
            (
                17,
                "cdedb5281bb2f801565a1122b2563515",
                "42263c6e89f4fc28b8df68ee09799f15",
            ),
            (
                18,
                "cdedb5281bb2f801565a1122b25635150ad1f7a04bb9f3a333ecc0e2e1f70837",
                "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161",
            ),
            (
                17,
                "01dbee7f4a9e243e988b62c73cda935d",
                "c651bf29e2300ac27fa469d693bdda13",
            ),
            (
                18,
                "01dbee7f4a9e243e988b62c73cda935da05378b93244ec8f48a99e61ad799d86",
                "a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff",
            ),
            (
                17,
                "5c08eb61fdf71e4e4ec3cf6ba1f5512b",
                "4c01cd46d632d01e6dbe230a01ed642a",
            ),
            (
                18,
                "5c08eb61fdf71e4e4ec3cf6ba1f5512ba7e52ddbc5e5142f708a31e2e62b1e13",
                "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a",
            ),
        ];
        for (etype, tkey, key) in vectors {
            let k = KerberosKey::new(*etype, SecretBytes::from(hex(tkey))).unwrap();
            assert_eq!(k.dk(b"kerberos").unwrap().to_vec(), hex(key), "{tkey}");
        }
    }

    /// RFC 3962 appendix B, AES-128 CBC-CS3 under "chicken teriyaki" with
    /// a zero IV: 17 to 64 bytes.
    #[test]
    fn rfc3962_cts_vectors() {
        let key = b"chicken teriyaki";
        let text = b"I would like the General Gau's Chicken, please, and wonton soup.";
        let vectors: &[(usize, &str)] = &[
            (17, "c6353568f2bf8cb4d8a580362da7ff7f97"),
            (
                31,
                "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5",
            ),
            (
                32,
                "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584",
            ),
            (
                47,
                "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e\
                 39312523a78662d5be7fcbcc98ebf5",
            ),
            (
                48,
                "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd8\
                 39312523a78662d5be7fcbcc98ebf5a8",
            ),
            (
                64,
                "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a8\
                 4807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8",
            ),
        ];
        for (len, cipher) in vectors {
            let mut data = text[..*len].to_vec();
            cts_encrypt(key, &mut data).unwrap();
            assert_eq!(data, hex(cipher), "{len}");
            let mut opened = Zeroizing::new(data);
            cts_decrypt(key, &mut opened).unwrap();
            assert_eq!(&opened[..], &text[..*len], "{len}");
        }
    }

    #[test]
    fn sha1_types_round_trip_and_detect_changes() {
        for etype in [AES128_CTS_HMAC_SHA1_96, AES256_CTS_HMAC_SHA1_96] {
            let k = KerberosKey::generate(etype).unwrap();
            let other = KerberosKey::generate(etype).unwrap();
            for len in 0..80 {
                let data = plain(len);
                let sealed = k.encrypt(11, &data).unwrap();
                assert_eq!(sealed.len(), BLOCK + len + SHA1_MAC_LEN);
                assert_eq!(open(&k, 11, &sealed), data);
                assert!(k.decrypt(12, &sealed).is_err());
                assert!(other.decrypt(11, &sealed).is_err());
            }
            let sealed = k.encrypt(2, &plain(21)).unwrap();
            for i in 0..sealed.len() {
                let mut bad = sealed.clone();
                bad[i] ^= 1;
                assert!(k.decrypt(2, &bad).is_err(), "{etype} {i}");
            }
            assert!(k.decrypt(2, &sealed[..BLOCK + SHA1_MAC_LEN - 1]).is_err());
            assert!(k.decrypt(2, &[]).is_err());
        }
    }
}
