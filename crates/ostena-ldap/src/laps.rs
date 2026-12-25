//! What Windows LAPS keeps in the directory (ADR-0049, section 1):
//! `msLAPS-Password` ([MS-ADA2] 2.64) and `msLAPS-EncryptedPassword`
//! ([MS-ADA2] 2.66), read and never written.
//!
//! The decryption belongs to Windows (DPAPI-NG): only the envelope and the
//! text inside are read here. No error quotes what it read.

use ostena_common::secret::SecretString;
use zeroize::Zeroizing;

/// The password in clear, for those who may read the attribute.
pub const PASSWORD: &str = "msLAPS-Password";
/// The password encrypted for those the policy of LAPS names.
pub const ENCRYPTED_PASSWORD: &str = "msLAPS-EncryptedPassword";

/// Largest value accepted, bytes.
pub const MAX_VALUE: usize = 16 * 1024;
/// Before the encrypted buffer: time, size, reserved.
const HEADER: usize = 16;

/// Why a value of the directory was not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LapsError {
    /// Not the format of the specification.
    #[error("valeur LAPS illisible : {0}")]
    Malformed(&'static str),
    /// LAPS manages another account of this machine.
    #[error("LAPS gère un autre compte de cette machine")]
    OtherAccount,
}

/// The part of `value` (`msLAPS-EncryptedPassword`) to decrypt.
///
/// # Errors
///
/// [`LapsError::Malformed`].
pub fn encrypted_part(value: &[u8]) -> Result<&[u8], LapsError> {
    if value.len() > MAX_VALUE {
        return Err(LapsError::Malformed("trop longue"));
    }
    let Some((header, encrypted)) = value.split_at_checked(HEADER) else {
        return Err(LapsError::Malformed("en-tête incomplet"));
    };
    let word = |at: usize| {
        let bytes = [header[at], header[at + 1], header[at + 2], header[at + 3]];
        u32::from_le_bytes(bytes)
    };
    if word(12) != 0 {
        return Err(LapsError::Malformed("champ réservé non nul"));
    }
    if encrypted.is_empty() || usize::try_from(word(8)) != Ok(encrypted.len()) {
        return Err(LapsError::Malformed("taille inexacte"));
    }
    Ok(encrypted)
}

/// The JSON object of a password; its other members are not needed.
#[derive(serde::Deserialize)]
struct Stored {
    #[serde(rename = "n")]
    account: String,
    #[serde(rename = "p")]
    #[serde(deserialize_with = "secret")]
    password: SecretString,
}

fn secret<'de, D: serde::Deserializer<'de>>(from: D) -> Result<SecretString, D::Error> {
    let text = <String as serde::Deserialize>::deserialize(from)?;
    if text.is_empty() {
        return Err(serde::de::Error::custom("empty"));
    }
    Ok(SecretString::from(text))
}

/// The password of the local account `account` in `text`: the value of
/// `msLAPS-Password`, or what the decryption of the other one gave (UTF-16
/// or UTF-8, with or without a final NUL).
///
/// # Errors
///
/// [`LapsError::Malformed`], [`LapsError::OtherAccount`].
pub fn password_of(text: &[u8], account: &str) -> Result<SecretString, LapsError> {
    const MALFORMED: LapsError = LapsError::Malformed("objet JSON attendu");
    if text.len() > MAX_VALUE {
        return Err(LapsError::Malformed("trop longue"));
    }
    // `{` then a zero byte: UTF-16.
    let decoded = if text.get(1) == Some(&0) {
        let (pairs, []) = text.as_chunks::<2>() else {
            return Err(MALFORMED);
        };
        let units: Zeroizing<Vec<u16>> =
            Zeroizing::new(pairs.iter().map(|c| u16::from_le_bytes(*c)).collect());
        Zeroizing::new(String::from_utf16(&units).map_err(|_| MALFORMED)?)
    } else {
        let text = std::str::from_utf8(text).map_err(|_| MALFORMED)?;
        Zeroizing::new(text.to_owned())
    };
    let stored: Stored =
        serde_json::from_str(decoded.trim_end_matches('\0')).map_err(|_| MALFORMED)?;
    if stored.account.to_lowercase() != account.to_lowercase() {
        return Err(LapsError::OtherAccount);
    }
    Ok(stored.password)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The example of the documentation of Microsoft.
    const EXAMPLE: &str = r#"{"n":"Administrator","t":"1d8161b41c41cde","p":"A6a3#7%eb!57be4a4B95Z43394ba956de69e5d8975#$8a6d)4f82da6ad500HGx"}"#;

    // SECRET-EXPOSURE: a password of the test.
    #[expect(clippy::disallowed_methods)]
    fn read(text: &[u8], account: &str) -> Result<String, LapsError> {
        password_of(text, account).map(|p| p.expose_secret().to_owned())
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn sealed(size: u32, reserved: u32, body: &[u8]) -> Vec<u8> {
        let mut out = vec![7; 8];
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&reserved.to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn a_password_is_read_in_both_encodings() {
        let expected = "A6a3#7%eb!57be4a4B95Z43394ba956de69e5d8975#$8a6d)4f82da6ad500HGx";
        for text in [
            EXAMPLE.as_bytes().to_vec(),
            format!("{EXAMPLE}\0").into_bytes(),
            utf16(EXAMPLE),
            utf16(&format!("{EXAMPLE}\0")),
        ] {
            assert_eq!(read(&text, "administrator").unwrap(), expected);
        }
        // Escapes, accents and members to come.
        let text = r#"{"n":"Administré","t":"0","p":"a\"b\\é","x":[1]}"#;
        assert_eq!(read(text.as_bytes(), "ADMINISTRÉ").unwrap(), "a\"b\\é");
    }

    #[test]
    fn another_account_or_text_gives_nothing() {
        let other = read(EXAMPLE.as_bytes(), "admin");
        assert_eq!(other.unwrap_err(), LapsError::OtherAccount);
        let mut odd = utf16(EXAMPLE);
        odd.push(0);
        for text in [
            &b""[..],
            b"{",
            b"{}",
            br#"{"n":"Administrator"}"#,
            br#"{"n":"Administrator","p":""}"#,
            br#"{"n":"Administrator","p":12}"#,
            b"\xFF\xFE",
            &odd,
            &vec![b' '; MAX_VALUE + 1],
        ] {
            let e = read(text, "Administrator").unwrap_err();
            assert!(matches!(e, LapsError::Malformed(_)), "{text:?}");
        }
        // Never a piece of what was read.
        let e = read(br#"{"n":"a","p":secret}"#, "a").unwrap_err();
        assert!(!e.to_string().contains("secret"));
    }

    #[test]
    fn the_envelope_is_exact() {
        assert_eq!(encrypted_part(&sealed(3, 0, b"abc")).unwrap(), b"abc");
        for value in [
            vec![],
            vec![0; 15],
            sealed(0, 0, b""),
            sealed(2, 0, b"abc"),
            sealed(4, 0, b"abc"),
            sealed(3, 1, b"abc"),
            sealed(u32::MAX, 0, b"abc"),
            sealed(16 * 1024, 0, &[1; 16 * 1024]),
        ] {
            assert!(encrypted_part(&value).is_err());
        }
    }

    proptest! {
        #[test]
        fn never_panics(data in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = encrypted_part(&data);
            let _ = password_of(&data, "a");
        }

        #[test]
        fn any_password_comes_back(password in "\\PC{1,40}", wide in any::<bool>()) {
            let text = serde_json::json!({"n": "adm", "t": "0", "p": password}).to_string();
            let bytes = if wide { utf16(&text) } else { text.into_bytes() };
            prop_assert_eq!(read(&bytes, "ADM").unwrap(), password);
        }
    }
}
