//! The token of a pairing: made by an administrator of the vault, given to
//! the one of the core or of the agent, used once.
//!
//! Unlike the enrolment token of the core (ADR-0008), its secret is never
//! sent: the client proves that it holds it, over the transcript of the
//! connection. Whoever receives the request, a relay included, learns
//! nothing it could use.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_common::secret::SecretBytes;
use ostena_crypto::CryptoError;
use ostena_crypto::hmac::HmacKey;

use crate::error::LinkError;
use crate::message::Bytes;

const PREFIX: &str = "ostena-vault-pair-v1.";

/// A token: an identifier and a 256-bit secret. No `Debug`.
pub struct PairingToken {
    id: [u8; 16],
    secret: SecretBytes,
}

impl PairingToken {
    /// Draws a token.
    ///
    /// # Errors
    ///
    /// If the system random generator fails.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self {
            id: ostena_crypto::rand::array()?,
            secret: HmacKey::generate()?,
        })
    }

    /// Its identifier, not secret.
    pub fn id(&self) -> [u8; 16] {
        self.id
    }

    /// The text given to the operator: `ostena-vault-pair-v1.<id>.<secret>`,
    /// base64url.
    pub fn to_text(&self) -> SecretBytes {
        // SECRET-EXPOSURE: encoded into a new secret, shown once.
        #[expect(clippy::disallowed_methods)]
        let secret = URL_SAFE_NO_PAD.encode(self.secret.expose_secret());
        let id = URL_SAFE_NO_PAD.encode(self.id);
        SecretBytes::from(format!("{PREFIX}{id}.{secret}").into_bytes())
    }

    /// Reads the text; whitespace around it is ignored.
    ///
    /// # Errors
    ///
    /// [`LinkError::TokenRefused`] for anything else.
    pub fn parse(text: &SecretBytes) -> Result<Self, LinkError> {
        // SECRET-EXPOSURE: decoded into a new secret.
        #[expect(clippy::disallowed_methods)]
        let text = std::str::from_utf8(text.expose_secret()).ok();
        let parsed = text
            .and_then(|t| t.trim().strip_prefix(PREFIX))
            .and_then(|rest| rest.split_once('.'))
            .and_then(|(id, secret)| {
                let id = URL_SAFE_NO_PAD.decode(id).ok()?.try_into().ok()?;
                let secret = SecretBytes::from(URL_SAFE_NO_PAD.decode(secret).ok()?);
                // SECRET-EXPOSURE: its length only.
                #[expect(clippy::disallowed_methods)]
                let complete = secret.expose_secret().len() == 32;
                complete.then_some(Self { id, secret })
            });
        parsed.ok_or(LinkError::TokenRefused)
    }

    /// Proves that the secret is known, over `transcript`.
    ///
    /// # Errors
    ///
    /// If the library fails.
    pub fn prove(&self, transcript: &[u8]) -> Result<Bytes<32>, CryptoError> {
        Ok(Bytes(HmacKey::new(&self.secret)?.tag(&[transcript])))
    }

    /// Whether `proof` was made with this token over `transcript`; in
    /// constant time.
    pub fn proves(&self, transcript: &[u8], proof: &Bytes<32>) -> bool {
        HmacKey::new(&self.secret).is_ok_and(|key| key.verify(&[transcript], &proof.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(t: &str) -> SecretBytes {
        SecretBytes::from(t.as_bytes().to_vec())
    }

    #[test]
    fn a_token_survives_its_text_and_proves_one_transcript() {
        let token = PairingToken::generate().unwrap();
        let read = PairingToken::parse(&token.to_text()).unwrap();
        assert_eq!(read.id(), token.id());
        let proof = read.prove(b"one").unwrap();
        assert!(token.proves(b"one", &proof));
        assert!(!token.proves(b"two", &proof));
        assert!(!PairingToken::generate().unwrap().proves(b"one", &proof));
    }

    #[test]
    fn other_texts_are_refused() {
        let id = "AAAAAAAAAAAAAAAAAAAAAA";
        let secret = "A".repeat(43);
        assert!(PairingToken::parse(&text(&format!(" {PREFIX}{id}.{secret}\n"))).is_ok());
        for bad in [
            String::new(),
            format!("ostena-enroll-v1.{id}.{secret}"),
            format!("{PREFIX}{id}{secret}"),
            format!("{PREFIX}{id}.{}", "A".repeat(42)),
            format!("{PREFIX}{id}."),
            format!("{PREFIX}{id}AA.{secret}"),
        ] {
            assert!(PairingToken::parse(&text(&bad)).is_err(), "{bad}");
        }
    }
}
