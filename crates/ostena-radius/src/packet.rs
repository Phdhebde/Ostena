//! RADIUS/1.1 packets (RFC 9765 section 4): the header carries a token in
//! place of the Identifier and the Authenticator, and no attribute is
//! obfuscated or signed with MD5: TLS protects the whole exchange.
//!
//! ```text
//! Code (1) | Reserved-1 (1) | Length (2) | Token (4) | Reserved-2 (12)
//! Attributes: Type (1) | Length (1, >= 2) | Value
//! ```

use ostena_common::secret::{SecretBytes, SecretString};

use crate::RadiusError;
use crate::client::Verdict;

type Result<T> = std::result::Result<T, RadiusError>;

/// Header length.
pub(crate) const HEADER: usize = 20;
/// Largest packet (RFC 2865 section 3).
pub const MAX_PACKET: usize = 4096;
/// Longest user name sent, bytes.
pub const MAX_USER_NAME: usize = 253;
/// Longest code sent as `User-Password`, bytes (RFC 2865 section 5.2).
pub const MAX_CODE: usize = 128;

/// Packet codes.
pub mod code {
    /// `Access-Request`.
    pub const ACCESS_REQUEST: u8 = 1;
    /// `Access-Accept`.
    pub const ACCESS_ACCEPT: u8 = 2;
    /// `Access-Reject`.
    pub const ACCESS_REJECT: u8 = 3;
    /// `Access-Challenge`.
    pub const ACCESS_CHALLENGE: u8 = 11;
    /// `Protocol-Error` (RFC 7930 section 4).
    pub const PROTOCOL_ERROR: u8 = 52;
}

/// Attribute types.
pub mod attr {
    /// `User-Name`.
    pub const USER_NAME: u8 = 1;
    /// `User-Password`, in clear inside TLS (RFC 9765 section 5.1).
    pub const USER_PASSWORD: u8 = 2;
    /// `Reply-Message`.
    pub const REPLY_MESSAGE: u8 = 18;
    /// `State`.
    pub const STATE: u8 = 24;
    /// `NAS-Identifier`.
    pub const NAS_IDENTIFIER: u8 = 32;
    /// `Message-Authenticator`: never sent and ignored when received in
    /// RADIUS/1.1 (RFC 9765 section 5.2).
    pub const MESSAGE_AUTHENTICATOR: u8 = 80;
    /// `Error-Cause`.
    pub const ERROR_CAUSE: u8 = 101;
}

/// A packet read from a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Its code.
    pub code: u8,
    /// Its token, the one of the request it answers.
    pub token: u32,
    attributes: Vec<(u8, &'a [u8])>,
}

/// The length a header announces (its first four bytes), checked.
///
/// # Errors
///
/// [`RadiusError::Malformed`] below the header or above [`MAX_PACKET`].
pub(crate) fn frame_length(header: &[u8]) -> Result<usize> {
    let [_, _, high, low, ..] = header else {
        return Err(RadiusError::Malformed("en-tête tronqué"));
    };
    let length = usize::from(u16::from_be_bytes([*high, *low]));
    if !(HEADER..=MAX_PACKET).contains(&length) {
        return Err(RadiusError::Malformed("longueur hors limites"));
    }
    Ok(length)
}

impl<'a> Packet<'a> {
    /// Reads one whole packet. The reserved fields are ignored, as are
    /// `Message-Authenticator` attributes.
    ///
    /// # Errors
    ///
    /// [`RadiusError::Malformed`] if a length does not hold.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if frame_length(data)? != data.len() {
            return Err(RadiusError::Malformed("longueur différente du paquet"));
        }
        let (header, mut rest) = data.split_at(HEADER);
        let token = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let mut attributes = Vec::new();
        while let [kind, length, ..] = rest {
            let length = usize::from(*length);
            if length < 2 || length > rest.len() {
                return Err(RadiusError::Malformed("longueur d'attribut invalide"));
            }
            let (attribute, tail) = rest.split_at(length);
            if *kind != attr::MESSAGE_AUTHENTICATOR {
                attributes.push((*kind, &attribute[2..]));
            }
            rest = tail;
        }
        if !rest.is_empty() {
            return Err(RadiusError::Malformed("attribut tronqué"));
        }
        Ok(Self {
            code: header[0],
            token,
            attributes,
        })
    }

    /// The value of the first attribute of type `kind`.
    pub fn attribute(&self, kind: u8) -> Option<&'a [u8]> {
        self.attributes
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, v)| *v)
    }

    /// The verdict of an answer to an `Access-Request`.
    ///
    /// # Errors
    ///
    /// [`RadiusError::ProtocolError`] for `Protocol-Error`,
    /// [`RadiusError::Malformed`] for any other code.
    pub fn verdict(&self) -> Result<Verdict> {
        match self.code {
            code::ACCESS_ACCEPT => Ok(Verdict::Accept),
            code::ACCESS_REJECT => Ok(Verdict::Reject),
            code::ACCESS_CHALLENGE => Ok(Verdict::Challenge),
            code::PROTOCOL_ERROR => Err(RadiusError::ProtocolError),
            _ => Err(RadiusError::Malformed("code de réponse inattendu")),
        }
    }
}

fn push(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    // Callers bound every value to 253 bytes.
    out.push(kind);
    out.push(u8::try_from(value.len() + 2).unwrap_or(u8::MAX));
    out.extend_from_slice(value);
}

/// An `Access-Request` of token `token` for `user`, its `code` as
/// `User-Password`, from `nas`. A secret: the code is in clear.
///
/// # Errors
///
/// [`RadiusError::Request`] if a value is empty or too long.
pub fn access_request(
    token: u32,
    user: &str,
    code: &SecretString,
    nas: &str,
) -> Result<SecretBytes> {
    // SECRET-EXPOSURE: the code is written into the request, itself a
    // secret, sent inside TLS only (RFC 9765 section 5.1).
    #[expect(clippy::disallowed_methods)]
    let password = code.expose_secret().as_bytes();
    if user.is_empty() || user.len() > MAX_USER_NAME {
        return Err(RadiusError::Request("nom d'utilisateur vide ou trop long"));
    }
    if password.is_empty() || password.len() > MAX_CODE {
        return Err(RadiusError::Request("code vide ou trop long"));
    }
    if nas.is_empty() || nas.len() > MAX_USER_NAME {
        return Err(RadiusError::Request("NAS-Identifier vide ou trop long"));
    }
    let mut out = Vec::with_capacity(HEADER + user.len() + password.len() + nas.len() + 6);
    out.extend_from_slice(&[code::ACCESS_REQUEST, 0, 0, 0]);
    out.extend_from_slice(&token.to_be_bytes());
    out.extend_from_slice(&[0; 12]);
    push(&mut out, attr::USER_NAME, user.as_bytes());
    push(&mut out, attr::USER_PASSWORD, password);
    push(&mut out, attr::NAS_IDENTIFIER, nas.as_bytes());
    let length = u16::try_from(out.len()).unwrap_or(u16::MAX).to_be_bytes();
    out[2..4].copy_from_slice(&length);
    Ok(SecretBytes::from(out))
}

/// A packet written by a test server.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn encode(code: u8, token: u32, attributes: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = vec![code, 0, 0, 0];
    out.extend_from_slice(&token.to_be_bytes());
    out.extend_from_slice(&[0; 12]);
    for (kind, value) in attributes {
        push(&mut out, *kind, value);
    }
    let length = u16::try_from(out.len()).unwrap_or(u16::MAX).to_be_bytes();
    out[2..4].copy_from_slice(&length);
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn secret(s: &str) -> SecretString {
        SecretString::from(s.to_owned())
    }

    #[test]
    fn an_access_request_reads_back() {
        let request = access_request(0xDEAD_BEEF, "jdupont", &secret("123456"), "ostena").unwrap();
        // SECRET-EXPOSURE: the test reads back the request it wrote.
        #[expect(clippy::disallowed_methods)]
        let bytes = request.expose_secret();
        assert_eq!(&bytes[..4], &[1, 0, 0, 45]);
        let p = Packet::parse(bytes).unwrap();
        assert_eq!(p.code, code::ACCESS_REQUEST);
        assert_eq!(p.token, 0xDEAD_BEEF);
        assert_eq!(p.attribute(attr::USER_NAME), Some(&b"jdupont"[..]));
        assert_eq!(p.attribute(attr::USER_PASSWORD), Some(&b"123456"[..]));
        assert_eq!(p.attribute(attr::NAS_IDENTIFIER), Some(&b"ostena"[..]));
        assert!(access_request(1, "", &secret("1"), "n").is_err());
        assert!(access_request(1, "u", &secret(""), "n").is_err());
        assert!(access_request(1, "u", &secret(&"9".repeat(129)), "n").is_err());
        assert!(access_request(1, &"u".repeat(254), &secret("1"), "n").is_err());
        assert!(access_request(1, "u", &secret("1"), "").is_err());
    }

    #[test]
    fn verdicts_and_ignored_attributes() {
        let accept = encode(
            code::ACCESS_ACCEPT,
            7,
            &[(attr::MESSAGE_AUTHENTICATOR, &[0; 16])],
        );
        let p = Packet::parse(&accept).unwrap();
        assert_eq!(p.verdict(), Ok(Verdict::Accept));
        assert_eq!(p.attribute(attr::MESSAGE_AUTHENTICATOR), None);
        let reject = encode(code::ACCESS_REJECT, 7, &[(attr::REPLY_MESSAGE, b"non")]);
        let p = Packet::parse(&reject).unwrap();
        assert_eq!(p.verdict(), Ok(Verdict::Reject));
        assert_eq!(p.attribute(attr::REPLY_MESSAGE), Some(&b"non"[..]));
        let challenge = encode(code::ACCESS_CHALLENGE, 7, &[(attr::STATE, b"s")]);
        assert_eq!(
            Packet::parse(&challenge).unwrap().verdict(),
            Ok(Verdict::Challenge)
        );
        let error = encode(
            code::PROTOCOL_ERROR,
            7,
            &[(attr::ERROR_CAUSE, &[0, 0, 1, 0xFB])],
        );
        assert_eq!(
            Packet::parse(&error).unwrap().verdict(),
            Err(RadiusError::ProtocolError)
        );
        let other = encode(code::ACCESS_REQUEST, 7, &[]);
        assert!(Packet::parse(&other).unwrap().verdict().is_err());
    }

    #[test]
    fn lengths_are_strict() {
        let ok = encode(code::ACCESS_ACCEPT, 1, &[(attr::REPLY_MESSAGE, b"x")]);
        // Truncated, longer than announced, attribute of length 0 or 1,
        // attribute beyond the end, announced length out of bounds.
        assert!(Packet::parse(&ok[..ok.len() - 1]).is_err());
        let mut longer = ok.clone();
        longer.push(0);
        assert!(Packet::parse(&longer).is_err());
        for bad_length in [0u8, 1, 4] {
            let mut bad = ok.clone();
            bad[HEADER + 1] = bad_length;
            assert!(Packet::parse(&bad).is_err());
        }
        let mut dangling = encode(code::ACCESS_ACCEPT, 1, &[]);
        dangling.push(18);
        dangling[3] = 21;
        assert!(Packet::parse(&dangling).is_err());
        assert!(frame_length(&[2, 0, 0, 19]).is_err());
        assert!(frame_length(&[2, 0, 0x10, 0x01]).is_err());
        assert_eq!(frame_length(&[2, 0, 0x10, 0x00]), Ok(4096));
        assert!(frame_length(&[2, 0, 0]).is_err());
    }

    proptest! {
        #[test]
        fn any_bytes_parse_or_fail_without_panic(data in proptest::collection::vec(any::<u8>(), 0..300)) {
            crate::fuzz::packet(&data);
        }

        #[test]
        fn written_packets_read_back(
            token in any::<u32>(),
            values in proptest::collection::vec((1u8..80, proptest::collection::vec(any::<u8>(), 0..64)), 0..8),
        ) {
            let attributes: Vec<(u8, &[u8])> = values.iter().map(|(k, v)| (*k, v.as_slice())).collect();
            let bytes = encode(code::ACCESS_ACCEPT, token, &attributes);
            let p = Packet::parse(&bytes).unwrap();
            prop_assert_eq!(p.token, token);
            prop_assert_eq!(p.attributes, attributes);
        }
    }
}
