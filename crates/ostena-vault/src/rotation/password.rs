//! The passwords drawn by the vault.

use ostena_common::secret::SecretString;
use ostena_crypto::CryptoError;
use zeroize::Zeroizing;

use crate::sheet::Rotation;

const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const DIGITS: &[u8] = b"0123456789";
/// Neither `:` nor what a shell, a script or an end of line would cut.
const SYMBOLS: &[u8] = b"!#%*+-./=?@_~^";

/// A password of the length asked, each character drawn evenly, drawn again
/// whole until every class is there (what a domain requires).
///
/// # Errors
///
/// The random generator.
pub(super) fn draw(rotation: &Rotation) -> Result<SecretString, CryptoError> {
    let classes: &[&[u8]] = if rotation.alphanumeric {
        &[UPPER, LOWER, DIGITS]
    } else {
        &[UPPER, LOWER, DIGITS, SYMBOLS]
    };
    let alphabet = classes.concat();
    // Above, a remainder would favour the first characters.
    let limit = 256 - 256 % alphabet.len();
    let length = usize::from(rotation.length);
    loop {
        let mut out = Zeroizing::new(String::with_capacity(length));
        while out.len() < length {
            let mut random = Zeroizing::new([0u8; 64]);
            ostena_crypto::rand::fill(&mut random[..])?;
            for byte in random.iter().map(|b| usize::from(*b)) {
                if byte < limit && out.len() < length {
                    out.push(char::from(alphabet[byte % alphabet.len()]));
                }
            }
        }
        if classes
            .iter()
            .all(|class| out.bytes().any(|b| class.contains(&b)))
        {
            return Ok(SecretString::from(std::mem::take(&mut *out)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::Id;
    use crate::sheet::Method;

    #[test]
    // SECRET-EXPOSURE: throwaway test values.
    #[expect(clippy::disallowed_methods)]
    fn passwords_have_the_length_and_every_class() {
        let mut rotation = Rotation {
            method: Method::ActiveDirectory {
                credential: Id::from_bytes([1; 16]),
                dn: "CN=a".into(),
            },
            every_days: None,
            after_session: false,
            length: 24,
            alphanumeric: false,
        };
        let mut seen = std::collections::BTreeSet::new();
        for alphanumeric in [false, true] {
            rotation.alphanumeric = alphanumeric;
            for length in [24, 127] {
                rotation.length = length;
                for _ in 0..50 {
                    let drawn = draw(&rotation).unwrap();
                    let text = drawn.expose_secret();
                    assert_eq!(text.len(), usize::from(length));
                    let has = |class: &[u8]| text.bytes().any(|b| class.contains(&b));
                    assert!(has(UPPER) && has(LOWER) && has(DIGITS));
                    assert_eq!(has(SYMBOLS), !alphanumeric);
                    assert!(!text.contains(':'));
                    assert!(seen.insert(text.to_owned()));
                }
            }
        }
    }
}
