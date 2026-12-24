//! Files of the hybrid signature keys: a header line that names the kind of
//! file, then the encoding of the key in base64url, on one line.
//!
//! The headers differ from those of the P-256 files (PEM PKCS#8, and
//! `ostena-p256-public-key-v1`): a reader that knows one kind refuses the
//! other, and none is taken for the other.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_common::secret::SecretBytes;
use zeroize::Zeroizing;

use super::signature::{PRIVATE_KEY_LEN, SigningKey, VerifyingKey};
use crate::CryptoError;

/// First line of a private key file.
pub const PRIVATE_HEADER: &str = "ostena-hybrid-private-key-v1";
/// First line of a public key file.
pub const PUBLIC_HEADER: &str = "ostena-hybrid-public-key-v1";

/// Whether `text` announces a hybrid private key file.
#[must_use]
pub fn is_private(text: &SecretBytes) -> bool {
    // SECRET-EXPOSURE: only the public header line is compared.
    #[expect(clippy::disallowed_methods)]
    text.expose_secret().starts_with(PRIVATE_HEADER.as_bytes())
}

/// Whether `text` announces a hybrid public key file.
#[must_use]
pub fn is_public(text: &str) -> bool {
    text.lines().next() == Some(PUBLIC_HEADER)
}

/// The private key file of `encoded`, as returned by
/// [`SigningKey::generate`].
#[must_use]
pub fn encode_private(encoded: &SecretBytes) -> SecretBytes {
    // SECRET-EXPOSURE: encoded into another secret, for a private file.
    #[expect(clippy::disallowed_methods)]
    let body = Zeroizing::new(URL_SAFE_NO_PAD.encode(encoded.expose_secret()));
    let mut out = Vec::with_capacity(PRIVATE_HEADER.len() + body.len() + 2);
    out.extend_from_slice(PRIVATE_HEADER.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(body.as_bytes());
    out.push(b'\n');
    SecretBytes::from(out)
}

/// Reads a file written by [`encode_private`].
///
/// # Errors
///
/// [`CryptoError::InvalidKey`] for another file or key.
pub fn decode_private(text: &SecretBytes) -> Result<SigningKey, CryptoError> {
    // SECRET-EXPOSURE: decoded into another secret, wiped with it.
    #[expect(clippy::disallowed_methods)]
    let body = body(text.expose_secret(), PRIVATE_HEADER).ok_or(CryptoError::InvalidKey)?;
    // One size, never grown: no copy is left behind by a reallocation.
    let mut raw = Zeroizing::new([0u8; PRIVATE_KEY_LEN + 3]);
    let len = URL_SAFE_NO_PAD
        .decode_slice(body, &mut raw[..])
        .map_err(|_| CryptoError::InvalidKey)?;
    SigningKey::from_bytes(&SecretBytes::from(raw[..len].to_vec()))
}

/// The public key file of `key`.
#[must_use]
pub fn encode_public(key: &VerifyingKey) -> String {
    format!(
        "{PUBLIC_HEADER}\n{}\n",
        URL_SAFE_NO_PAD.encode(key.to_bytes())
    )
}

/// Reads a file written by [`encode_public`].
///
/// # Errors
///
/// [`CryptoError::InvalidKey`] for another file or key.
pub fn decode_public(text: &str) -> Result<VerifyingKey, CryptoError> {
    let raw = body(text.as_bytes(), PUBLIC_HEADER)
        .and_then(|b| URL_SAFE_NO_PAD.decode(b).ok())
        .ok_or(CryptoError::InvalidKey)?;
    VerifyingKey::from_bytes(&raw)
}

/// The only line after `header`, with or without a final line break (LF or
/// CRLF).
fn body<'a>(text: &'a [u8], header: &str) -> Option<&'a [u8]> {
    let rest = text.strip_prefix(header.as_bytes())?;
    let rest = rest
        .strip_prefix(b"\r\n")
        .or_else(|| rest.strip_prefix(b"\n"))?;
    let line = rest.strip_suffix(b"\n").unwrap_or(rest);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    (!line.is_empty()).then_some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(secret: &SecretBytes) -> Vec<u8> {
        // SECRET-EXPOSURE: test assertion on a throwaway key.
        #[expect(clippy::disallowed_methods)]
        let v = secret.expose_secret().to_vec();
        v
    }

    #[test]
    fn both_files_round_trip() {
        let (key, encoded) = SigningKey::generate().unwrap();
        let private = encode_private(&encoded);
        assert!(is_private(&private));
        let read = decode_private(&private).unwrap();
        assert_eq!(read.verifying_key(), key.verifying_key());

        let public = encode_public(key.verifying_key());
        assert!(is_public(&public));
        assert_eq!(decode_public(&public).unwrap(), *key.verifying_key());
        // Copied by a Windows machine, or without its last line break.
        assert!(decode_public(&public.replace('\n', "\r\n")).is_ok());
        assert!(decode_public(public.trim_end()).is_ok());
    }

    #[test]
    fn another_file_is_refused() {
        let (key, encoded) = SigningKey::generate().unwrap();
        let public = encode_public(key.verifying_key());
        let private = bytes(&encode_private(&encoded));
        let (p256, pkcs8) = crate::p256::SigningKey::generate().unwrap();
        let pem = crate::pki::pem_private_key(&pkcs8);
        assert!(!is_private(&pem));
        assert!(decode_private(&pem).is_err());
        assert!(crate::pki::signing_key_from_pem(&SecretBytes::from(private.clone())).is_err());
        let classical = crate::pki::encode_public_key(&p256.verifying_key());
        assert!(!is_public(&classical));
        assert!(decode_public(&classical).is_err());
        assert!(crate::pki::decode_public_key(&public).is_err());

        assert!(decode_private(&SecretBytes::from(public.clone().into_bytes())).is_err());
        assert!(decode_public(std::str::from_utf8(&private).unwrap()).is_err());
        assert!(decode_public(&format!("{public}more\n")).is_err());
        assert!(decode_public(&public[..public.len() - 3]).is_err());
        assert!(decode_public(PUBLIC_HEADER).is_err());
        let mut long = private;
        long.truncate(long.len() - 1);
        long.extend_from_slice(b"AAAAAAAA");
        assert!(decode_private(&SecretBytes::from(long)).is_err());
    }
}
