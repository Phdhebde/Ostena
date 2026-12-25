//! The keys that sign the releases, as a machine pins them (ADR-0017):
//! the public key, what it is for, and a proof that its holder said so.
//!
//! ```text
//! ostena-release-key-v2:<publication|test>:<public key, base64url>:<signature>
//! ostena-release-key-endorsement-v2:<kid of the signer>:<signature>
//! ```
//!
//! The first line is signed by the key itself: a test key cannot be given
//! as a publication key without its private half. The second one, made by a
//! key already pinned, lets a machine accept the next key of a rotation.
//! Both decoders accept the canonical encoding only. The keys and the
//! signatures are hybrid, ECDSA P-256 and ML-DSA-65 (ADR-0044); the lines
//! v1, in ECDSA alone, are refused.

use base64::Engine;

use crate::CryptoError;
use crate::hybrid::signature::{
    PUBLIC_KEY_LEN, SIGNATURE_LEN, Signature, SigningKey, VerifyingKey,
};
use crate::release;

/// Start of a key line.
pub const KEY_PREFIX: &str = "ostena-release-key-v2:";
/// Start of an endorsement line.
pub const ENDORSEMENT_PREFIX: &str = "ostena-release-key-endorsement-v2:";
/// Start of a key line in ECDSA alone, before ADR-0044.
const FORMER_PREFIX: &str = "ostena-release-key-v1:";
/// Longest of these lines, in bytes.
pub const MAX_LINE_LEN: usize = 8 * 1024;
const _: () = assert!(MAX_LINE_LEN > 64 + (PUBLIC_KEY_LEN + SIGNATURE_LEN) * 4 / 3);
/// Context of the signature of a key by itself.
const KEY_DOMAIN: &[u8] = b"ostena/release-key/v2";
/// Context of an endorsement.
const ENDORSEMENT_DOMAIN: &[u8] = b"ostena/release-key-endorsement/v2";

/// Why a key or an endorsement is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseKeyError {
    /// Not in the canonical encoding.
    #[error("ligne mal formée : {0}")]
    Malformed(&'static str),
    /// The key did not sign this line: altered, or its use was changed.
    #[error("la clé n'a pas signé cette ligne (usage ou clé modifiés)")]
    NotSelfSigned,
    /// No pinned key of this kid.
    #[error("clé de l'approbation inconnue : kid {0}")]
    UnknownSigner(String),
    /// Signed by a known key, but for something else.
    #[error("signature de l'approbation invalide")]
    BadEndorsement,
    /// A test key endorses no publication key, nor the other way round.
    #[error("une clé de test et une clé de publication ne s'approuvent pas l'une l'autre")]
    OtherUse,
    /// The library failed.
    #[error("échec de la signature : {0}")]
    Signing(CryptoError),
}

/// What a key signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyUse {
    /// The releases of the project.
    Publication,
    /// Tests only: refused in production.
    Test,
}

impl KeyUse {
    /// Its name in the file.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Publication => "publication",
            Self::Test => "test",
        }
    }
}

/// The public half of a release key, with its use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKey {
    key_use: KeyUse,
    key: VerifyingKey,
    signature: Signature,
}

fn encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn decode(text: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

fn decode_signature(text: &str) -> Option<Signature> {
    Signature::from_bytes(&decode(text)?).ok()
}

fn key_message(key_use: KeyUse, key: &VerifyingKey) -> Vec<u8> {
    [key_use.as_str().as_bytes(), b"\0", &key.to_bytes()].concat()
}

impl ReleaseKey {
    /// The public half of `key`, declared for `key_use`.
    ///
    /// # Errors
    ///
    /// [`ReleaseKeyError::Signing`].
    pub fn declare(key: &SigningKey, key_use: KeyUse) -> Result<Self, ReleaseKeyError> {
        let public = key.verifying_key();
        let signature = key
            .sign(KEY_DOMAIN, &key_message(key_use, public))
            .map_err(ReleaseKeyError::Signing)?;
        Ok(Self {
            key_use,
            key: public.clone(),
            signature,
        })
    }

    /// What it signs.
    pub fn key_use(&self) -> KeyUse {
        self.key_use
    }

    /// The key itself.
    pub fn key(&self) -> &VerifyingKey {
        &self.key
    }

    /// Its identifier in the signatures.
    pub fn kid(&self) -> [u8; 8] {
        release::kid(&self.key)
    }

    /// The SHA-256 of the public key, which people compare; the kid is its
    /// start.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.key.id()
    }

    /// The canonical line, ending in `\n`.
    pub fn to_text(&self) -> String {
        format!(
            "{KEY_PREFIX}{}:{}:{}\n",
            self.key_use.as_str(),
            encode(&self.key.to_bytes()),
            encode(&self.signature.to_bytes())
        )
    }

    /// Reads a key line and checks that the key signed it.
    ///
    /// # Errors
    ///
    /// [`ReleaseKeyError::Malformed`] or [`ReleaseKeyError::NotSelfSigned`].
    pub fn from_text(text: &str) -> Result<Self, ReleaseKeyError> {
        let malformed = ReleaseKeyError::Malformed;
        if text.len() > MAX_LINE_LEN {
            return Err(malformed("trop longue"));
        }
        if text.starts_with(FORMER_PREFIX) {
            return Err(malformed(
                "clé v1, en ECDSA seul, plus acceptée : supprimez-la et épinglez la clé hybride",
            ));
        }
        let mut fields = text
            .strip_suffix('\n')
            .and_then(|l| l.strip_prefix(KEY_PREFIX))
            .ok_or(malformed("clé de publication Ostena attendue"))?
            .split(':');
        let (Some(key_use), Some(key), Some(signature), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(malformed("trois champs attendus"));
        };
        let key_use = match key_use {
            "publication" => KeyUse::Publication,
            "test" => KeyUse::Test,
            _ => return Err(malformed("usage inconnu")),
        };
        let key = decode(key)
            .and_then(|k| VerifyingKey::from_bytes(&k).ok())
            .ok_or(malformed("clé publique illisible"))?;
        let signature = decode_signature(signature).ok_or(malformed("signature illisible"))?;
        let parsed = Self {
            key_use,
            key,
            signature,
        };
        if parsed.to_text() != text {
            return Err(malformed("encodage non canonique"));
        }
        parsed
            .key
            .verify(
                KEY_DOMAIN,
                &key_message(key_use, &parsed.key),
                &parsed.signature,
            )
            .map_err(|_| ReleaseKeyError::NotSelfSigned)?;
        Ok(parsed)
    }
}

/// The line by which `key` approves `next` as its successor.
///
/// # Errors
///
/// [`ReleaseKeyError::Signing`].
pub fn endorse(key: &SigningKey, next: &ReleaseKey) -> Result<String, ReleaseKeyError> {
    let signature = key
        .sign(ENDORSEMENT_DOMAIN, &key_message(next.key_use, &next.key))
        .map_err(ReleaseKeyError::Signing)?;
    Ok(format!(
        "{ENDORSEMENT_PREFIX}{}:{}\n",
        release::hex(&release::kid(key.verifying_key())),
        encode(&signature.to_bytes())
    ))
}

/// Checks that one of the `pinned` keys approved `next`; returns that key.
///
/// # Errors
///
/// [`ReleaseKeyError`].
pub fn verify_endorsement<'a>(
    text: &str,
    next: &ReleaseKey,
    pinned: &'a [ReleaseKey],
) -> Result<&'a ReleaseKey, ReleaseKeyError> {
    let malformed = ReleaseKeyError::Malformed;
    if text.len() > MAX_LINE_LEN {
        return Err(malformed("trop longue"));
    }
    let (kid, signature) = text
        .strip_suffix('\n')
        .and_then(|l| l.strip_prefix(ENDORSEMENT_PREFIX))
        .and_then(|l| l.split_once(':'))
        .ok_or(malformed("approbation de clé Ostena attendue"))?;
    let decoded = decode_signature(signature).ok_or(malformed("signature illisible"))?;
    if kid.len() != 16 || encode(&decoded.to_bytes()) != signature {
        return Err(malformed("encodage non canonique"));
    }
    let signer = pinned
        .iter()
        .find(|k| release::hex(&k.kid()) == kid)
        .ok_or_else(|| ReleaseKeyError::UnknownSigner(kid.escape_debug().to_string()))?;
    if signer.key_use != next.key_use {
        return Err(ReleaseKeyError::OtherUse);
    }
    signer
        .key
        .verify(
            ENDORSEMENT_DOMAIN,
            &key_message(next.key_use, &next.key),
            &decoded,
        )
        .map_err(|_| ReleaseKeyError::BadEndorsement)?;
    Ok(signer)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn key(key_use: KeyUse) -> (SigningKey, ReleaseKey) {
        let (key, _) = SigningKey::generate().unwrap();
        let public = ReleaseKey::declare(&key, key_use).unwrap();
        (key, public)
    }

    #[test]
    fn a_key_reads_back_and_its_use_cannot_be_changed() {
        for key_use in [KeyUse::Publication, KeyUse::Test] {
            let (_, public) = key(key_use);
            let text = public.to_text();
            assert!(text.len() <= MAX_LINE_LEN);
            assert_eq!(ReleaseKey::from_text(&text).unwrap(), public);
            assert_eq!(public.fingerprint()[..8], public.kid());
        }
        let text = key(KeyUse::Test).1.to_text();
        assert_eq!(
            ReleaseKey::from_text(&text.replace(":test:", ":publication:")),
            Err(ReleaseKeyError::NotSelfSigned)
        );
        for bad in [
            text.trim_end().to_owned(),
            format!("{text}\n"),
            text.replace(":test:", ":autre:"),
            text.replace(":test:", ":test::"),
            text.replace("v2", "v1"),
            String::new(),
        ] {
            assert!(
                matches!(
                    ReleaseKey::from_text(&bad),
                    Err(ReleaseKeyError::Malformed(_))
                ),
                "accepted: {bad:?}"
            );
        }
    }

    #[test]
    fn only_a_pinned_key_of_the_same_use_approves_its_successor() {
        let (old, old_public) = key(KeyUse::Publication);
        let (_, next) = key(KeyUse::Publication);
        let (_, other) = key(KeyUse::Publication);
        let (test, test_public) = key(KeyUse::Test);
        let line = endorse(&old, &next).unwrap();
        let pinned = [old_public.clone(), test_public];
        assert_eq!(
            verify_endorsement(&line, &next, &pinned).unwrap(),
            &old_public
        );
        assert_eq!(
            verify_endorsement(&line, &other, &pinned),
            Err(ReleaseKeyError::BadEndorsement)
        );
        assert!(matches!(
            verify_endorsement(&line, &next, std::slice::from_ref(&other)),
            Err(ReleaseKeyError::UnknownSigner(_))
        ));
        assert_eq!(
            verify_endorsement(&endorse(&test, &next).unwrap(), &next, &pinned),
            Err(ReleaseKeyError::OtherUse)
        );
    }

    proptest! {
        #[test]
        fn nothing_but_the_canonical_text_is_read(text in ".{0,300}", at in any::<prop::sample::Index>(), with in any::<u8>()) {
            let _ = ReleaseKey::from_text(&text);
            let (signing, public) = key(KeyUse::Test);
            let _ = verify_endorsement(&text, &public, std::slice::from_ref(&public));
            for line in [public.to_text(), endorse(&signing, &public).unwrap()] {
                let mut bytes = line.clone().into_bytes();
                let at = at.index(bytes.len());
                bytes[at] = with & 0x7f;
                let changed = String::from_utf8(bytes).unwrap();
                if changed != line {
                    prop_assert!(ReleaseKey::from_text(&changed).is_err());
                    prop_assert!(verify_endorsement(&changed, &public, std::slice::from_ref(&public)).is_err());
                }
            }
        }
    }
}
