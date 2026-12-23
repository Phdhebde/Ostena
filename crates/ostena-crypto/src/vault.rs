//! Keys and secrets of the vault at rest (ADR-0038, sections 7 and 8).
//!
//! Three levels: the **unseal secret** ([`RootSecret`], split between the
//! custodians) opens the **master keys**; a master key wraps one **data
//! key** per version of a secret, and authenticates the sheets. Everything
//! here is symmetric ([`AT_REST_SUITE`]).
//!
//! **Formats**, integers big-endian, `aead(…)` being the one of
//! [`crate::aead`] (version ‖ nonce ‖ ciphertext ‖ tag):
//!
//! ```text
//! header     = version u8 (1) ‖ suite u16 (0x0201) ‖ key identifier (8)
//! master key = header ‖ aead(unseal key, master key)
//!              aad = "ostena/vault/master-key/v1\0" ‖ header ‖ vault
//! secret     = header ‖ aead(wrapping key, data key) ‖ aead(data key, padded)
//!              aad of the data key = "ostena/vault/data-key/v1\0" ‖ header ‖ binding
//!              aad of the secret   = "ostena/vault/secret/v1\0" ‖ binding
//! binding    = vault (16) ‖ secret (16) ‖ version number u32 ‖ type u8
//! padded     = length u16 ‖ secret ‖ zeros, up to a multiple of 64 bytes
//! tag        = HMAC-SHA-256(sheet key, "ostena/vault/sheet/v1\0" ‖ vault ‖ secret ‖ sheet)
//! ```
//!
//! The key identifier is that of the master key. It is not in the
//! associated data of the secret itself, so that a rotation wraps the data
//! key again without touching the secret; it is in the one of the data key.
//! The binding keeps a ciphertext from being moved to another sheet, or an
//! old version from being served under a new number. The padding hides the
//! length of a password from whoever reads the database.
//!
//! The unseal key, the wrapping key, the sheet key and the key identifier
//! are derived by HKDF-SHA-256 under separate domains. The unseal secret
//! has 256 random bits: no slow derivation is needed.

use ostena_common::secret::SecretBytes;

use crate::CryptoError;
use crate::aead::{self, AeadKey};
use crate::hkdf;
use crate::hmac::HmacKey;
pub use crate::hybrid::AT_REST_SUITE;
use crate::sealed::RootSecret;

const VERSION: u8 = 1;
/// Bytes of a master key identifier.
pub const KID_LEN: usize = 8;
const HEADER_LEN: usize = 1 + 2 + KID_LEN;
const KEY_LEN: usize = 32;
/// Bytes of a wrapped key, header excluded.
const WRAPPED_LEN: usize = aead::OVERHEAD + KEY_LEN;
/// Bytes of a sealed master key.
pub const SEALED_KEY_LEN: usize = HEADER_LEN + WRAPPED_LEN;
/// Bytes of a sheet tag.
pub const TAG_LEN: usize = crate::hmac::TAG_LEN;
/// Largest secret.
pub const MAX_SECRET: usize = 4096;
/// The padded secret is a multiple of this.
const PAD: usize = 64;
/// Bytes before the ciphertext of the secret.
const BODY: usize = HEADER_LEN + WRAPPED_LEN;

const UNSEAL_INFO: &[u8] = b"ostena/vault/unseal/v1";
const WRAP_INFO: &[u8] = b"ostena/vault/wrap/v1";
const SHEET_INFO: &[u8] = b"ostena/vault/sheet-key/v1";
const KID_INFO: &[u8] = b"ostena/vault/key-id/v1";
const MASTER_AAD: &[u8] = b"ostena/vault/master-key/v1\0";
const DATA_AAD: &[u8] = b"ostena/vault/data-key/v1\0";
const SECRET_AAD: &[u8] = b"ostena/vault/secret/v1\0";
const SHEET_DOMAIN: &[u8] = b"ostena/vault/sheet/v1\0";

/// Identifier of a master key.
pub type Kid = [u8; KID_LEN];

/// What a sealed secret belongs to: authenticated, never stored in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    /// Identifier of the vault.
    pub vault: [u8; 16],
    /// Identifier of the sheet.
    pub secret: [u8; 16],
    /// Number of the version, from 1.
    pub version: u32,
    /// Type of the secret.
    pub kind: u8,
}

impl Binding {
    fn encode(&self) -> [u8; 37] {
        let mut out = [0u8; 37];
        out[..16].copy_from_slice(&self.vault);
        out[16..32].copy_from_slice(&self.secret);
        out[32..36].copy_from_slice(&self.version.to_be_bytes());
        out[36] = self.kind;
        out
    }
}

fn header(kid: Kid) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    out[0] = VERSION;
    out[1..3].copy_from_slice(&AT_REST_SUITE.to_be_bytes());
    out[3..].copy_from_slice(&kid);
    out
}

/// The identifier of the master key that sealed `bytes` (a master key or a
/// secret), read without any key. `None` for another version or suite.
pub fn kid(bytes: &[u8]) -> Option<Kid> {
    let kid: Kid = bytes.get(3..HEADER_LEN)?.try_into().ok()?;
    bytes.starts_with(&header(kid)).then_some(kid)
}

fn random_key() -> Result<SecretBytes, CryptoError> {
    AeadKey::generate().map(|(_, bytes)| bytes)
}

fn unseal_key(unseal: &RootSecret) -> Result<AeadKey, CryptoError> {
    AeadKey::from_bytes(&hkdf::derive(&[], unseal.bytes(), UNSEAL_INFO, KEY_LEN)?)
}

/// A master key in use. No `Debug`, no `Clone`: only the derived keys are
/// kept in memory.
pub struct MasterKey {
    wrap: AeadKey,
    sheet: HmacKey,
    kid: Kid,
}

impl MasterKey {
    fn derive(bytes: &SecretBytes) -> Result<Self, CryptoError> {
        let id = hkdf::derive(&[], bytes, KID_INFO, KID_LEN)?;
        // SECRET-EXPOSURE: a one-way identifier of the key, made to be shown.
        #[expect(clippy::disallowed_methods)]
        let kid = id
            .expose_secret()
            .try_into()
            .map_err(|_| CryptoError::Derivation)?;
        Ok(Self {
            wrap: AeadKey::from_bytes(&hkdf::derive(&[], bytes, WRAP_INFO, KEY_LEN)?)?,
            sheet: HmacKey::new(&hkdf::derive(&[], bytes, SHEET_INFO, KEY_LEN)?)?,
            kid,
        })
    }

    /// Draws a master key of `vault`; returns it with its sealed form.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Random`], or [`CryptoError::Decrypt`] if the library
    /// fails.
    pub fn generate(unseal: &RootSecret, vault: [u8; 16]) -> Result<(Self, Vec<u8>), CryptoError> {
        let bytes = random_key()?;
        let key = Self::derive(&bytes)?;
        let sealed = seal_master(&bytes, key.kid, unseal, vault)?;
        Ok((key, sealed))
    }

    /// Opens a sealed master key of `vault`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Decrypt`] for another unseal secret, another vault or
    /// an altered key; the reasons are not told apart.
    pub fn open(sealed: &[u8], unseal: &RootSecret, vault: [u8; 16]) -> Result<Self, CryptoError> {
        open_master(sealed, unseal, vault).map(|(_, key)| key)
    }

    /// Seals a master key again under another unseal secret (change of
    /// custodians): the key itself does not change.
    ///
    /// # Errors
    ///
    /// As [`MasterKey::open`], and [`CryptoError::Random`].
    pub fn reseal(
        sealed: &[u8],
        from: &RootSecret,
        to: &RootSecret,
        vault: [u8; 16],
    ) -> Result<Vec<u8>, CryptoError> {
        let (bytes, key) = open_master(sealed, from, vault)?;
        seal_master(&bytes, key.kid, to, vault)
    }

    /// The identifier of the key.
    pub fn kid(&self) -> Kid {
        self.kid
    }

    /// Encrypts one version of a secret under a data key of its own.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Encrypt`] for an empty secret or one above
    /// [`MAX_SECRET`], [`CryptoError::Random`].
    pub fn seal(&self, secret: &SecretBytes, binding: &Binding) -> Result<Vec<u8>, CryptoError> {
        let padded = pad(secret)?;
        let (data, data_bytes) = AeadKey::generate()?;
        let mut out = header(self.kid).to_vec();
        out.extend(self.wrap.seal(&data_bytes, &data_aad(self.kid, binding))?);
        out.extend(data.seal(&padded, &secret_aad(binding))?);
        Ok(out)
    }

    fn data_key(&self, sealed: &[u8], binding: &Binding) -> Result<SecretBytes, CryptoError> {
        if kid(sealed) != Some(self.kid) {
            return Err(CryptoError::Decrypt);
        }
        let wrapped = sealed.get(HEADER_LEN..BODY).ok_or(CryptoError::Decrypt)?;
        self.wrap.open(wrapped, &data_aad(self.kid, binding))
    }

    /// Decrypts what [`MasterKey::seal`] produced for the same binding.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Decrypt`]: another key, another binding, or altered.
    pub fn open_secret(
        &self,
        sealed: &[u8],
        binding: &Binding,
    ) -> Result<SecretBytes, CryptoError> {
        let data = AeadKey::from_bytes(&self.data_key(sealed, binding)?)?;
        unpad(&data.open(&sealed[BODY..], &secret_aad(binding))?)
    }

    /// Wraps the data key of a secret sealed under `self` with `to`
    /// instead. The secret is not decrypted, and its ciphertext is copied.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Decrypt`] as [`MasterKey::open_secret`], for the data
    /// key only; [`CryptoError::Random`].
    pub fn rewrap(
        &self,
        to: &Self,
        sealed: &[u8],
        binding: &Binding,
    ) -> Result<Vec<u8>, CryptoError> {
        let data = self.data_key(sealed, binding)?;
        let mut out = header(to.kid).to_vec();
        out.extend(to.wrap.seal(&data, &data_aad(to.kid, binding))?);
        out.extend_from_slice(&sealed[BODY..]);
        Ok(out)
    }

    /// The tag of a sheet (its exact stored bytes).
    pub fn tag(&self, vault: [u8; 16], secret: [u8; 16], sheet: &[u8]) -> [u8; TAG_LEN] {
        self.sheet.tag(&[SHEET_DOMAIN, &vault, &secret, sheet])
    }

    /// Whether `tag` is the one of the sheet, compared in constant time.
    pub fn verify_tag(&self, vault: [u8; 16], secret: [u8; 16], sheet: &[u8], tag: &[u8]) -> bool {
        self.sheet
            .verify(&[SHEET_DOMAIN, &vault, &secret, sheet], tag)
    }
}

fn master_aad(kid: Kid, vault: [u8; 16]) -> Vec<u8> {
    [MASTER_AAD, &header(kid), &vault].concat()
}

fn data_aad(kid: Kid, binding: &Binding) -> Vec<u8> {
    [DATA_AAD, &header(kid), &binding.encode()].concat()
}

fn secret_aad(binding: &Binding) -> Vec<u8> {
    [SECRET_AAD, &binding.encode()].concat()
}

fn seal_master(
    bytes: &SecretBytes,
    kid: Kid,
    unseal: &RootSecret,
    vault: [u8; 16],
) -> Result<Vec<u8>, CryptoError> {
    let mut out = header(kid).to_vec();
    out.extend(unseal_key(unseal)?.seal(bytes, &master_aad(kid, vault))?);
    Ok(out)
}

fn open_master(
    sealed: &[u8],
    unseal: &RootSecret,
    vault: [u8; 16],
) -> Result<(SecretBytes, MasterKey), CryptoError> {
    let kid = kid(sealed).ok_or(CryptoError::Decrypt)?;
    if sealed.len() != SEALED_KEY_LEN {
        return Err(CryptoError::Decrypt);
    }
    let bytes = unseal_key(unseal)?.open(&sealed[HEADER_LEN..], &master_aad(kid, vault))?;
    let key = MasterKey::derive(&bytes)?;
    if key.kid != kid {
        return Err(CryptoError::Decrypt);
    }
    Ok((bytes, key))
}

fn pad(secret: &SecretBytes) -> Result<SecretBytes, CryptoError> {
    // SECRET-EXPOSURE: copied into the padded buffer, a secret too.
    #[expect(clippy::disallowed_methods)]
    let raw = secret.expose_secret();
    let len = u16::try_from(raw.len()).map_err(|_| CryptoError::Encrypt)?;
    if raw.is_empty() || raw.len() > MAX_SECRET {
        return Err(CryptoError::Encrypt);
    }
    // Sized at once: never moved, so no copy is left behind.
    let mut out = vec![0u8; (2 + raw.len()).next_multiple_of(PAD)];
    out[..2].copy_from_slice(&len.to_be_bytes());
    out[2..2 + raw.len()].copy_from_slice(raw);
    Ok(SecretBytes::from(out))
}

/// Strict: the exact padded size, zeros only.
fn unpad(padded: &SecretBytes) -> Result<SecretBytes, CryptoError> {
    // SECRET-EXPOSURE: the secret is copied out of its padding.
    #[expect(clippy::disallowed_methods)]
    let raw = padded.expose_secret();
    let (len, rest) = raw.split_first_chunk().ok_or(CryptoError::Decrypt)?;
    let len = usize::from(u16::from_be_bytes(*len));
    let zeros = rest.get(len..).ok_or(CryptoError::Decrypt)?;
    if !(1..=MAX_SECRET).contains(&len)
        || raw.len() != (2 + len).next_multiple_of(PAD)
        || zeros.iter().any(|b| *b != 0)
    {
        return Err(CryptoError::Decrypt);
    }
    Ok(SecretBytes::from(rest[..len].to_vec()))
}

/// Entry point of the cargo-fuzz target `vault_at_rest` and of the stable
/// test that replays its corpus. Not part of the API.
#[doc(hidden)]
pub mod fuzz {
    use super::{Binding, MasterKey, kid, pad, unpad};
    use crate::sealed::RootSecret;
    use ostena_common::secret::SecretBytes;

    /// What the seeds are bound to.
    pub const BINDING: Binding = Binding {
        vault: [0x11; 16],
        secret: [0x22; 16],
        version: 3,
        kind: 1,
    };
    /// The secret of the seed.
    pub const SECRET: &[u8] = b"correct horse battery staple";

    /// The fixed, public test keys: unseal secret and master key.
    ///
    /// # Panics
    ///
    /// Never: the bytes are valid keys.
    #[must_use]
    #[expect(clippy::expect_used, reason = "fixed test keys")]
    pub fn keys() -> (RootSecret, MasterKey) {
        let master: Vec<u8> = (64..96).collect();
        (
            RootSecret::from_test_bytes((0..32).collect()),
            MasterKey::derive(&SecretBytes::from(master)).expect("fixed key"),
        )
    }

    /// The seeds: a sealed master key and a sealed secret under [`keys`].
    ///
    /// # Panics
    ///
    /// If the random generator fails.
    #[must_use]
    #[expect(clippy::expect_used, reason = "test helper")]
    pub fn seeds() -> [Vec<u8>; 2] {
        let (unseal, key) = keys();
        let master: Vec<u8> = (64..96).collect();
        [
            super::seal_master(&SecretBytes::from(master), key.kid, &unseal, BINDING.vault)
                .expect("sealed key"),
            key.seal(&SecretBytes::from(SECRET.to_vec()), &BINDING)
                .expect("sealed secret"),
        ]
    }

    /// Every decoder on untrusted input: no panic, nothing but `seeds`
    /// opens, and the padding is canonical.
    ///
    /// # Panics
    ///
    /// When one of these properties is broken.
    pub fn decode(data: &[u8], unseal: &RootSecret, key: &MasterKey, seeds: [&[u8]; 2]) {
        if MasterKey::open(data, unseal, BINDING.vault).is_ok() {
            assert_eq!(data, seeds[0], "forged master key");
        }
        if key.open_secret(data, &BINDING).is_ok() {
            assert_eq!(data, seeds[1], "forged secret");
        }
        if let Ok(again) = key.rewrap(key, data, &BINDING) {
            assert_eq!(kid(&again), Some(key.kid()));
            // Only the data key is authenticated by a rewrapping.
            assert_eq!(data[..super::BODY], seeds[1][..super::BODY]);
        }
        let padded = SecretBytes::from(data.to_vec());
        if let Ok(secret) = unpad(&padded) {
            let again = pad(&secret).map(|p| {
                // SECRET-EXPOSURE: arbitrary fuzzer input, compared.
                #[expect(clippy::disallowed_methods)]
                let same = p.expose_secret() == data;
                same
            });
            assert_eq!(again, Ok(true), "canonical padding");
        }
    }
}

#[cfg(test)]
mod tests;
