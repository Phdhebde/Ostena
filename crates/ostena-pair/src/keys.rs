//! The keys that both nodes share (ADR-0041, section 6), from one to the
//! other in a file: the receiving node makes an ephemeral key, the other
//! seals everything to it ([`ostena_crypto::hybrid`], P-256 and ML-KEM-768).
//!
//! Neither file authenticates itself: whoever holds the public key can seal
//! to it, and whoever carries the request can replace it. The operators
//! compare two fingerprints instead, that of the request before the export
//! and that of the envelope before the import; the commands require them.
//!
//! Clear text of the envelope: [`MAGIC`], then for each key the length of
//! its name (`u8`), the name, the length of its value (`u16`, big endian)
//! and the value.

use std::fmt::Write as _;

use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::envelope::{MAX_SECRET_LEN, RecipientKey, RecipientPublicKey};
use ostena_crypto::sha256;

use crate::PairError;

const MAGIC: &[u8] = b"ostena-pair-keys-v1\n";
/// Most keys in one envelope.
const MAX_KEYS: usize = 128;

/// One key: the field of the configuration that names it, and its content,
/// as the core reads it.
pub struct SharedKey {
    /// For example `core.grant_signing_key`.
    pub field: String,
    /// The file or credential, byte for byte.
    pub value: SecretBytes,
}

fn refused(text: &str) -> PairError {
    PairError::Keys(text.to_owned())
}

/// SHA-256 of a file exchanged between the nodes, shown for comparison:
/// eight groups of eight hexadecimal digits.
pub fn fingerprint(file: &[u8]) -> String {
    let mut out = String::new();
    for (i, byte) in sha256::digest(file).iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push(' ');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Checks `file` against the fingerprint read on the other node; spaces,
/// colons, dashes and case are ignored.
///
/// # Errors
///
/// [`PairError::Keys`] if it differs or is not complete.
pub fn compare(file: &[u8], expected: &str) -> Result<(), PairError> {
    let digits: String = expected
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ':' | '-'))
        .collect();
    let Some(expected) = ostena_common::config::pair::parse_fingerprint(&digits) else {
        return Err(refused(
            "empreinte incomplète : les 64 chiffres hexadécimaux affichés sur l'autre nœud",
        ));
    };
    if expected == sha256::digest(file) {
        Ok(())
    } else {
        Err(refused(
            "l'empreinte du fichier n'est pas celle lue sur l'autre nœud : fichier altéré ou \
             remplacé pendant le transport, n'allez pas plus loin",
        ))
    }
}

/// Binds an envelope to its direction.
fn context(from: &str, to: &str) -> Vec<u8> {
    format!("ostena/pair-keys/v1\0{from}\0{to}").into_bytes()
}

fn encode(keys: &[SharedKey]) -> Result<SecretBytes, PairError> {
    if keys.is_empty() || keys.len() > MAX_KEYS {
        return Err(refused("aucune clé à transférer, ou trop"));
    }
    // SECRET-EXPOSURE: copied once into the clear text of the envelope.
    #[expect(clippy::disallowed_methods)]
    let parts: Vec<(&str, &[u8])> = keys
        .iter()
        .map(|k| (k.field.as_str(), k.value.expose_secret()))
        .collect();
    let len = parts
        .iter()
        .fold(MAGIC.len(), |sum, (f, v)| sum + 3 + f.len() + v.len());
    if len > MAX_SECRET_LEN {
        return Err(PairError::Keys(format!(
            "clés trop volumineuses : {len} octets, {MAX_SECRET_LEN} au plus"
        )));
    }
    // The exact size: no key is left behind by a growth.
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(MAGIC);
    for (field, value) in parts {
        let too_long = |_| PairError::Keys(format!("{field} : trop long"));
        out.push(u8::try_from(field.len()).map_err(too_long)?);
        out.extend_from_slice(field.as_bytes());
        out.extend_from_slice(&u16::try_from(value.len()).map_err(too_long)?.to_be_bytes());
        out.extend_from_slice(value);
    }
    Ok(SecretBytes::from(out))
}

fn decode(clear: &SecretBytes) -> Option<Vec<SharedKey>> {
    // SECRET-EXPOSURE: split into the keys, each a secret of its own.
    #[expect(clippy::disallowed_methods)]
    let mut rest = clear.expose_secret().strip_prefix(MAGIC)?;
    let mut keys: Vec<SharedKey> = Vec::new();
    while let Some((&len, after)) = rest.split_first() {
        let (field, after) = after.split_at_checked(usize::from(len))?;
        let (len, after) = after.split_first_chunk::<2>()?;
        let (value, after) = after.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
        let field = std::str::from_utf8(field).ok()?;
        let known = keys.iter().any(|k| k.field == field);
        if field.is_empty()
            || field.contains(char::is_control)
            || value.is_empty()
            || known
            || keys.len() == MAX_KEYS
        {
            return None;
        }
        keys.push(SharedKey {
            field: field.to_owned(),
            value: SecretBytes::from(value.to_vec()),
        });
        rest = after;
    }
    (!keys.is_empty()).then_some(keys)
}

/// Seals `keys` of the node `from` to the request of the node `to`.
///
/// # Errors
///
/// [`PairError::Keys`].
pub fn seal(
    request: &[u8],
    from: &str,
    to: &str,
    keys: &[SharedKey],
) -> Result<Vec<u8>, PairError> {
    let recipient = RecipientPublicKey::from_bytes(request)
        .map_err(|_| refused("demande illisible (ostena core pair keys request)"))?;
    recipient
        .seal(&encode(keys)?, &context(from, to))
        .map_err(|e| PairError::Keys(e.to_string()))
}

/// Opens an envelope of the node `from` with the ephemeral key of the node
/// `to`.
///
/// # Errors
///
/// [`PairError::Keys`].
pub fn open(
    private: &SecretBytes,
    from: &str,
    to: &str,
    envelope: &[u8],
) -> Result<Vec<SharedKey>, PairError> {
    let key = RecipientKey::from_bytes(private).map_err(|_| refused("clé éphémère illisible"))?;
    let clear = key.open(envelope, &context(from, to)).map_err(|_| {
        refused(
            "enveloppe illisible : faite pour une autre demande, pour un autre sens, ou altérée",
        )
    })?;
    decode(&clear).ok_or_else(|| refused("contenu de l'enveloppe inattendu"))
}

/// Fuzzing entry point: whatever decodes encodes back to the same bytes.
///
/// # Panics
///
/// On a broken invariant.
pub fn fuzz(data: &[u8]) {
    let clear = SecretBytes::from(data.to_vec());
    if let Some(keys) = decode(&clear)
        && let Ok(again) = encode(&keys)
    {
        // SECRET-EXPOSURE: the input of the fuzzer, no secret.
        #[expect(clippy::disallowed_methods)]
        let same = again.expose_secret() == data;
        assert!(same, "encoding not canonical");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn keys(items: &[(&str, &[u8])]) -> Vec<SharedKey> {
        items
            .iter()
            .map(|(field, value)| SharedKey {
                field: (*field).to_owned(),
                value: SecretBytes::from(value.to_vec()),
            })
            .collect()
    }

    fn plain(keys: &[SharedKey]) -> Vec<(String, Vec<u8>)> {
        keys.iter()
            .map(|k| {
                // SECRET-EXPOSURE: test values.
                #[expect(clippy::disallowed_methods)]
                let value = k.value.expose_secret().to_vec();
                (k.field.clone(), value)
            })
            .collect()
    }

    #[test]
    fn keys_travel_in_one_direction_only() {
        let (key, private) = RecipientKey::generate().unwrap();
        let request = key.public_key().to_bytes();
        let sent = keys(&[("core.grant_signing_key", b"one"), ("b", b"\0\xff")]);
        let envelope = seal(&request, "a", "b", &sent).unwrap();
        let got = open(&private, "a", "b", &envelope).unwrap();
        assert_eq!(plain(&got), plain(&sent));
        assert!(open(&private, "b", "a", &envelope).is_err());
        let (_, other) = RecipientKey::generate().unwrap();
        assert!(open(&other, "a", "b", &envelope).is_err());
        let mut altered = envelope.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(open(&private, "a", "b", &altered).is_err());
        assert!(seal(b"not a key", "a", "b", &sent).is_err());
    }

    #[test]
    fn what_cannot_be_carried_is_refused() {
        let long = vec![1u8; 70_000];
        for bad in [keys(&[]), keys(&[("a", &long)])] {
            assert!(encode(&bad).is_err());
        }
        let decoded = |bytes: &[u8]| decode(&SecretBytes::from(bytes.to_vec())).is_some();
        let with = |body: &[u8]| [MAGIC, body].concat();
        assert!(decoded(&with(b"\x01a\x00\x01x")));
        for body in [
            &b""[..],
            b"\x01a\x00\x02x",
            b"\x01a\x00\x00",
            b"\x00\x00\x01x",
            b"\x01\n\x00\x01x",
            b"\x01\xff\x00\x01x",
            b"\x01a\x00\x01x\x01a\x00\x01y",
        ] {
            assert!(!decoded(&with(body)), "{body:?}");
        }
        assert!(!decoded(b"\x01a\x00\x01x"));
    }

    #[test]
    fn fingerprints_are_compared_as_shown() {
        let shown = fingerprint(b"file");
        assert_eq!(shown.len(), 64 + 7);
        compare(b"file", &shown).unwrap();
        compare(b"file", &shown.to_uppercase().replace(' ', ":")).unwrap();
        assert!(compare(b"other", &shown).is_err());
        // Not the first digits only.
        assert!(compare(b"file", &shown[..35]).is_err());
        assert!(compare(b"file", "").is_err());
    }

    proptest! {
        #[test]
        fn decoding_never_panics_and_is_canonical(
            body in proptest::collection::vec(any::<u8>(), 0..64)
        ) {
            fuzz(&body);
            fuzz(&[MAGIC, &body].concat());
        }
    }
}
