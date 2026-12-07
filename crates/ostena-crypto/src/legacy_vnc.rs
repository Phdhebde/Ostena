//! The legacy authentications of the VNC targets (ADR-0029, ADR-0009
//! amendment of 2026-12-07, proposed: awaiting the decision of the project
//! lead).
//!
//! Neither is a compliant mechanism ([PG-083]); both are admitted towards
//! the targets that offer nothing better, declared target by target and
//! logged at every session, VeNCrypt being preferred whenever the target
//! offers it:
//!
//! - **VNC Authentication** (RFC 6143, § 7.2.2): the 16-byte challenge of
//!   the target encrypted with single DES in ECB mode, under the first 8
//!   bytes of the password with the bits of each byte reversed;
//! - **Apple Remote Desktop** (security type 30): an anonymous
//!   Diffie-Hellman exchange in the group the target chooses, MD5 of the
//!   shared secret as an AES-128 key, the user name and password encrypted
//!   in ECB mode.
//!
//! Nothing here protects the session: a VNC Authentication response can be
//! brute-forced offline from one exchange, and the Diffie-Hellman exchange
//! is not authenticated. These primitives only answer the target as it
//! demands, on the agent-target segment; the user-bastion link stays in
//! TLS 1.3. They are exposed for that purpose only: no generic DES, MD5,
//! AES-ECB or modular exponentiation leaves this module.
//!
//! DES comes from the `des` crate (RustCrypto) rather than from the
//! `legacy-des` feature of aws-lc-rs, which switches the whole build to
//! other bindings and refuses the weak DES keys that short VNC passwords
//! produce (an empty password is the all-zero key). MD5 comes from `md-5`
//! (aws-lc-rs exposes none), the modular exponentiation from
//! `crypto-bigint` (constant time in the exponent; aws-lc-rs exposes no
//! big integer). AES-128 in ECB mode comes from aws-lc-rs. The three crates
//! were already in the dependency graph; `deny.toml` admits them under
//! `ostena-crypto` for this module.

use aws_lc_rs::cipher::{AES_128, EncryptingKey, UnboundCipherKey};
use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use des::Des;
use des::cipher::{BlockCipherEncrypt, KeyInit};
use md5::{Digest, Md5};
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;

/// Length of the challenge of VNC Authentication.
pub const VNC_CHALLENGE_LEN: usize = 16;

/// Smallest group the ARD exchange accepts: 1 024 bits. Smaller groups are
/// refused (the exchange would not even resist a passive observer).
pub const ARD_MIN_KEY_LEN: usize = 128;

/// Largest group the ARD exchange accepts: 4 096 bits (bounds the work a
/// target can impose).
pub const ARD_MAX_KEY_LEN: usize = 512;

/// Length of the encrypted credentials of ARD: 64 bytes of user name and
/// 64 bytes of password, each NUL-terminated.
pub const ARD_CREDENTIALS_LEN: usize = 128;

/// The response to the challenge of VNC Authentication.
///
/// Only the first 8 bytes of `password` count (a limit of the protocol);
/// a shorter password is completed with zeros.
pub fn vnc_auth_response(
    password: &[u8],
    challenge: &[u8; VNC_CHALLENGE_LEN],
) -> [u8; VNC_CHALLENGE_LEN] {
    let mut key = Zeroizing::new([0u8; 8]);
    for (k, p) in key.iter_mut().zip(password) {
        *k = p.reverse_bits();
    }
    // A DES key is 8 bytes: the length cannot be refused, and DES has no
    // other failure.
    let Ok(cipher) = Des::new_from_slice(key.as_slice()) else {
        return [0; VNC_CHALLENGE_LEN];
    };
    let mut out = *challenge;
    for block in out.as_chunks_mut::<8>().0 {
        let mut b = des::cipher::Block::<Des>::default();
        b.copy_from_slice(block);
        cipher.encrypt_block(&mut b);
        block.copy_from_slice(&b);
    }
    out
}

/// What the client of an ARD exchange sends: its encrypted credentials,
/// then its public value (as long as the prime).
#[derive(Clone, PartialEq, Eq)]
pub struct ArdResponse {
    /// The user name and password, encrypted.
    pub credentials: [u8; ARD_CREDENTIALS_LEN],
    /// The public value of the client.
    pub public: Vec<u8>,
}

impl std::fmt::Debug for ArdResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArdResponse")
            .field("public_len", &self.public.len())
            .finish_non_exhaustive()
    }
}

/// Answers the ARD exchange: `generator` (2 bytes on the wire), `prime` and
/// `server_public` (big-endian, as long as each other) as the target sent
/// them, and the credentials to play.
///
/// # Errors
///
/// [`CryptoError::InvalidKey`] if the group is outside the bounds (prime of
/// 1 024 to 4 096 bits, odd, with its top byte set; generator and server
/// value in `[2, p − 2]`), or a user name or password longer than 63 bytes
/// or containing a NUL; [`CryptoError::Random`] if the system generator
/// fails.
pub fn ard_response(
    generator: u16,
    prime: &[u8],
    server_public: &[u8],
    username: &[u8],
    password: &[u8],
) -> Result<ArdResponse, CryptoError> {
    let mut private = Zeroizing::new(vec![0u8; prime.len()]);
    crate::rand::fill(&mut private)?;
    let mut padding = Zeroizing::new([0u8; ARD_CREDENTIALS_LEN]);
    crate::rand::fill(padding.as_mut_slice())?;
    ard_response_with(
        generator,
        prime,
        server_public,
        username,
        password,
        &private,
        &padding,
    )
}

fn ard_response_with(
    generator: u16,
    prime: &[u8],
    server_public: &[u8],
    username: &[u8],
    password: &[u8],
    private: &[u8],
    padding: &[u8; ARD_CREDENTIALS_LEN],
) -> Result<ArdResponse, CryptoError> {
    let len = prime.len();
    if !(ARD_MIN_KEY_LEN..=ARD_MAX_KEY_LEN).contains(&len)
        || server_public.len() != len
        || prime[0] == 0
        || prime[len - 1] & 1 == 0
    {
        return Err(CryptoError::InvalidKey);
    }
    let field = |s: &[u8]| s.len() < 64 && !s.contains(&0);
    if !field(username) || !field(password) {
        return Err(CryptoError::InvalidKey);
    }
    let bits = u32::try_from(len * 8).map_err(|_| CryptoError::InvalidKey)?;
    let p = BoxedUint::from_be_slice(prime, bits).map_err(|_| CryptoError::InvalidKey)?;
    let g = BoxedUint::from_be_slice(&generator.to_be_bytes(), bits)
        .map_err(|_| CryptoError::InvalidKey)?;
    let y = BoxedUint::from_be_slice(server_public, bits).map_err(|_| CryptoError::InvalidKey)?;
    let two = BoxedUint::from_be_slice(&[2], bits).map_err(|_| CryptoError::InvalidKey)?;
    let p_minus_two = p.wrapping_sub(&two);
    let in_range = |v: &BoxedUint| *v >= two && *v <= p_minus_two;
    if !in_range(&g) || !in_range(&y) {
        return Err(CryptoError::InvalidKey);
    }
    let modulus = Odd::new(p).into_option().ok_or(CryptoError::InvalidKey)?;
    let params = BoxedMontyParams::new(modulus);
    let x = BoxedUint::from_be_slice(private, bits).map_err(|_| CryptoError::InvalidKey)?;
    let public = BoxedMontyForm::new(g, &params).pow(&x).retrieve();
    let shared = BoxedMontyForm::new(y, &params).pow(&x).retrieve();
    let shared = Zeroizing::new(shared.to_be_bytes());
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(&Md5::digest(&shared[shared.len() - len..]));

    let mut credentials = *padding;
    credentials[..username.len()].copy_from_slice(username);
    credentials[username.len()] = 0;
    credentials[64..64 + password.len()].copy_from_slice(password);
    credentials[64 + password.len()] = 0;
    let cipher = UnboundCipherKey::new(&AES_128, key.as_slice())
        .and_then(EncryptingKey::ecb)
        .map_err(|_| CryptoError::InvalidKey)?;
    if cipher.encrypt(&mut credentials).is_err() {
        credentials.zeroize();
        return Err(CryptoError::InvalidKey);
    }
    let public = public.to_be_bytes();
    Ok(ArdResponse {
        credentials,
        public: public[public.len() - len..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn vnc_auth_vectors() {
        // Computed independently: DES-ECB under the bit-reversed key.
        let challenge: [u8; 16] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(
            vnc_auth_response(b"secret", &challenge).to_vec(),
            hex("ee22539f33a5983ec12f9c2edbc995dd")
        );
        // The all-zero key (empty password), weak for DES, is answered.
        assert_eq!(
            vnc_auth_response(b"", &challenge).to_vec(),
            hex("491e890de9ace932838a49792f2213f3")
        );
        // Only the first 8 bytes count.
        assert_eq!(
            vnc_auth_response(b"secret\0\0ignored", &challenge),
            vnc_auth_response(b"secret", &challenge)
        );
    }

    /// The RFC 3526 group 14 prime (2 048 bits), as a target might send.
    const MODP_2048: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

    #[test]
    fn ard_vector() {
        // Computed independently (Python: pow, hashlib.md5, AES-128-ECB):
        // server value 2^(0x0707…) mod p, client exponent 0x0102…ff00,
        // padding 0xAA.
        let prime = hex(MODP_2048);
        let vector = include_str!("legacy_vnc/ard_vector.txt");
        let mut lines = vector.lines().map(hex);
        let server = lines.next().unwrap();
        #[allow(clippy::cast_possible_truncation, reason = "wraps on purpose")]
        let private: Vec<u8> = (1..=prime.len()).map(|i| i as u8).collect();
        let r = ard_response_with(
            2,
            &prime,
            &server,
            b"admin",
            b"pass",
            &private,
            &[0xaa; 128],
        )
        .unwrap();
        assert_eq!(lines.next().unwrap(), r.public, "client public");
        assert_eq!(lines.next().unwrap(), r.credentials.to_vec(), "credentials");
    }

    #[test]
    fn ard_refusals() {
        let prime = hex(MODP_2048);
        let mut one = vec![0u8; prime.len()];
        one[prime.len() - 1] = 1;
        let mut ok = vec![0u8; prime.len()];
        ok[prime.len() - 1] = 5;
        assert!(ard_response(2, &prime, &ok, b"a", b"b").is_ok());
        // Server value 1, 0, p - 1, p: refused.
        assert!(ard_response(2, &prime, &one, b"a", b"b").is_err());
        assert!(ard_response(2, &prime, &vec![0; prime.len()], b"a", b"b").is_err());
        let mut p_minus_one = prime.clone();
        *p_minus_one.last_mut().unwrap() -= 1;
        assert!(ard_response(2, &prime, &p_minus_one, b"a", b"b").is_err());
        assert!(ard_response(2, &prime, &prime, b"a", b"b").is_err());
        // Generator 0 and 1.
        assert!(ard_response(0, &prime, &ok, b"a", b"b").is_err());
        assert!(ard_response(1, &prime, &ok, b"a", b"b").is_err());
        // Small group, even modulus, leading zero, length mismatch.
        assert!(ard_response(2, &prime[..64], &ok[..64], b"a", b"b").is_err());
        let mut even = prime.clone();
        *even.last_mut().unwrap() &= 0xfe;
        assert!(ard_response(2, &even, &ok, b"a", b"b").is_err());
        let mut lead = prime.clone();
        lead[0] = 0;
        assert!(ard_response(2, &lead, &ok, b"a", b"b").is_err());
        assert!(ard_response(2, &prime, &ok[1..], b"a", b"b").is_err());
        // Credentials too long or with a NUL.
        assert!(ard_response(2, &prime, &ok, &[b'a'; 64], b"b").is_err());
        assert!(ard_response(2, &prime, &ok, b"a", &[b'b'; 64]).is_err());
        assert!(ard_response(2, &prime, &ok, b"a\0", b"b").is_err());
        assert!(ard_response(2, &prime, &ok, &[b'a'; 63], &[b'b'; 63]).is_ok());
    }
}
