//! WebAuthn messages of the portal API (ADR-0021): the challenges the
//! core issues, the credentials the browser returns, the list of the
//! authenticators of a user.
//!
//! The binary fields travel in base64url without padding, as the browsers
//! give them (`PublicKeyCredential.toJSON()`); the core decodes them and
//! `ostena-authn` checks them. The challenge of a ceremony is bound to the
//! browser by the cookie `__Host-ostena_webauthn`: [`WebAuthnAssertion::flow_sha256`]
//! and [`WebAuthnRegistration::flow_sha256`] are set by the core from that
//! cookie, never read from the body.

use serde::{Deserialize, Serialize};

use super::login::is_uuid;
use super::web::WireError;

/// Longest base64url field (client data, attestation object, signature).
pub const MAX_FIELD: usize = 12 * 1024;
/// Longest authenticator name, in characters.
pub const MAX_NAME: usize = 64;
/// Most authenticators of one user.
pub const MAX_CREDENTIALS: usize = 16;

fn parse_json<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, WireError> {
    if body.len() > super::web::MAX_BODY {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

/// Whether `s` is base64url without padding, 1 to `max` characters.
pub fn is_base64url(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.len() % 4 != 1
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn field(value: &str, name: &'static str) -> Result<(), WireError> {
    if is_base64url(value, MAX_FIELD) {
        Ok(())
    } else {
        Err(WireError::Field(name, "base64url sans remplissage attendu"))
    }
}

/// An assertion (`navigator.credentials.get`): the second factor of a
/// login, of a session opened by a provider, or of a sensitive action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnAssertion {
    /// The credential ID (`rawId`).
    pub credential_id: String,
    /// `response.clientDataJSON`.
    pub client_data_json: String,
    /// `response.authenticatorData`.
    pub authenticator_data: String,
    /// `response.signature`.
    pub signature: String,
    /// `response.userHandle`, if the authenticator gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
    /// The SHA-256 of the cookie of the ceremony: set by the core.
    #[serde(skip)]
    pub flow_sha256: Option<[u8; 32]>,
}

impl WebAuthnAssertion {
    /// Checks the fields.
    ///
    /// # Errors
    ///
    /// [`WireError::Field`].
    pub fn check(&self) -> Result<(), WireError> {
        field(&self.credential_id, "credential_id")?;
        field(&self.client_data_json, "client_data_json")?;
        field(&self.authenticator_data, "authenticator_data")?;
        field(&self.signature, "signature")?;
        if let Some(handle) = &self.user_handle {
            field(handle, "user_handle")?;
        }
        Ok(())
    }
}

/// Browser → core: `POST /api/v1/webauthn/credentials`, a new
/// authenticator (`navigator.credentials.create`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnRegistration {
    /// The name the user gives it, 1 to 64 characters.
    pub name: String,
    /// The credential ID (`rawId`).
    pub credential_id: String,
    /// `response.clientDataJSON`.
    pub client_data_json: String,
    /// `response.attestationObject`.
    pub attestation_object: String,
    /// The SHA-256 of the cookie of the ceremony: set by the core.
    #[serde(skip)]
    pub flow_sha256: Option<[u8; 32]>,
}

impl WebAuthnRegistration {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_json(body)?;
        if !is_name(&request.name) {
            return Err(WireError::Field(
                "name",
                "1 à 64 caractères sans caractère de contrôle",
            ));
        }
        field(&request.credential_id, "credential_id")?;
        field(&request.client_data_json, "client_data_json")?;
        field(&request.attestation_object, "attestation_object")?;
        Ok(request)
    }
}

/// An authenticator name: 1 to [`MAX_NAME`] characters, no control
/// character, not only spaces.
pub fn is_name(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= MAX_NAME && !s.chars().any(char::is_control)
}

/// Core → browser: `POST /api/v1/webauthn/challenge`, the options of an
/// assertion. The credentials are discoverable: no list is sent, so the
/// answer says nothing of any account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnChallenge {
    /// The challenge, 32 bytes in base64url.
    pub challenge: String,
    /// The RP ID: the host of the portal.
    pub rp_id: String,
    /// How long the browser waits for the authenticator, ms.
    pub timeout_ms: u32,
}

/// Core → browser: `POST /api/v1/webauthn/credentials/challenge`, the
/// options of a registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnCreation {
    /// The challenge, 32 bytes in base64url.
    pub challenge: String,
    /// The RP ID: the host of the portal.
    pub rp_id: String,
    /// The RP name shown by the authenticator.
    pub rp_name: String,
    /// The user handle: the 16 bytes of the user ID, base64url.
    pub user_id: String,
    /// The user name.
    pub user_name: String,
    /// The display name.
    pub user_display_name: String,
    /// The COSE algorithms admitted, preferred first (−7, then −257 if
    /// admitted).
    pub algorithms: Vec<i64>,
    /// The credentials the user already has (base64url), not to register
    /// twice.
    pub exclude_credentials: Vec<String>,
    /// How long the browser waits for the authenticator, ms.
    pub timeout_ms: u32,
}

/// One authenticator of a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnCredentialItem {
    /// Its ID (canonical UUID).
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its algorithm, `ES256` or `RS256`.
    pub algorithm: String,
    /// Registered at, Unix seconds.
    pub created_at: u64,
    /// Last used at, Unix seconds.
    pub last_used_at: Option<u64>,
}

/// Core → browser: `GET /api/v1/webauthn/credentials`, the active
/// authenticators of the user of the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnCredentialList {
    /// The authenticators, oldest first.
    pub credentials: Vec<WebAuthnCredentialItem>,
}

impl WebAuthnCredentialList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_json(body)?;
        if list.credentials.len() > MAX_CREDENTIALS {
            return Err(WireError::Field("credentials", "16 au plus"));
        }
        for c in &list.credentials {
            if !is_uuid(&c.id) {
                return Err(WireError::Field("id", "UUID canonique attendu"));
            }
            if !is_name(&c.name) {
                return Err(WireError::Field("name", "1 à 64 caractères"));
            }
            if c.algorithm != "ES256" && c.algorithm != "RS256" {
                return Err(WireError::Field("algorithm", "ES256 ou RS256"));
            }
        }
        Ok(list)
    }
}

/// The fuzzing entry point of these messages (`web_messages`).
///
/// # Panics
///
/// When an accepted message does not round-trip: a finding.
pub fn fuzz(data: &[u8]) {
    if let Ok(r) = WebAuthnRegistration::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(
            again.and_then(|b| WebAuthnRegistration::parse(&b).ok()),
            Some(r)
        );
    }
    if let Ok(r) = WebAuthnCredentialList::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(
            again.and_then(|b| WebAuthnCredentialList::parse(&b).ok()),
            Some(r)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_fields() {
        for ok in ["AA", "AAA", "AAAA", "a-_9"] {
            assert!(is_base64url(ok, 8), "{ok}");
        }
        for bad in ["", "A", "AAAAA", "AA==", "A+/A", "AA AA", "AAAAAAAAAAAA"] {
            assert!(!is_base64url(bad, 8), "{bad}");
        }
    }

    #[test]
    fn registrations_are_strict() {
        let ok = r#"{"name":"Clé bleue","credential_id":"AAAA","client_data_json":"AAAA","attestation_object":"AAAA"}"#;
        let r = WebAuthnRegistration::parse(ok.as_bytes()).unwrap();
        assert_eq!((r.name.as_str(), r.flow_sha256), ("Clé bleue", None));
        for bad in [
            &br#"{"name":"","credential_id":"AAAA","client_data_json":"AAAA","attestation_object":"AAAA"}"#[..],
            br#"{"name":"   ","credential_id":"AAAA","client_data_json":"AAAA","attestation_object":"AAAA"}"#,
            br#"{"name":"a\nb","credential_id":"AAAA","client_data_json":"AAAA","attestation_object":"AAAA"}"#,
            br#"{"name":"k","credential_id":"AA==","client_data_json":"AAAA","attestation_object":"AAAA"}"#,
            br#"{"name":"k","credential_id":"AAAA","client_data_json":"AAAA"}"#,
            br#"{"name":"k","credential_id":"AAAA","client_data_json":"AAAA","attestation_object":"AAAA","flow_sha256":[]}"#,
        ] {
            assert!(WebAuthnRegistration::parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        let long = format!(
            r#"{{"name":"{}","credential_id":"AAAA","client_data_json":"AAAA","attestation_object":"AAAA"}}"#,
            "é".repeat(65)
        );
        assert!(WebAuthnRegistration::parse(long.as_bytes()).is_err());
    }

    #[test]
    fn assertions_are_checked() {
        let mut a = WebAuthnAssertion {
            credential_id: "AAAA".into(),
            client_data_json: "AAAA".into(),
            authenticator_data: "AAAA".into(),
            signature: "AAAA".into(),
            user_handle: None,
            flow_sha256: Some([1; 32]),
        };
        assert!(a.check().is_ok());
        let json = serde_json::to_string(&a).unwrap();
        assert!(!json.contains("flow") && !json.contains("user_handle"));
        a.user_handle = Some("A".into());
        assert!(a.check().is_err());
    }

    #[test]
    fn lists_are_checked() {
        let item = WebAuthnCredentialItem {
            id: "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70".into(),
            name: "Clé".into(),
            algorithm: "ES256".into(),
            created_at: 1,
            last_used_at: None,
        };
        let list = WebAuthnCredentialList {
            credentials: vec![item.clone()],
        };
        let body = serde_json::to_vec(&list).unwrap();
        assert_eq!(WebAuthnCredentialList::parse(&body).unwrap(), list);
        let mut bad = item;
        bad.algorithm = "EdDSA".into();
        let body = serde_json::to_vec(&WebAuthnCredentialList {
            credentials: vec![bad],
        })
        .unwrap();
        assert!(WebAuthnCredentialList::parse(&body).is_err());
    }
}
