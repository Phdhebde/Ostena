//! The portal side of Ostena as an identity provider (ADR-0047): the
//! request of an application, answered by the person it sent.

use serde::{Deserialize, Serialize};

use super::web::{MAX_BODY, WireError};

/// `GET /api/v1/federation/requests/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingFederation {
    /// The resource of the application.
    pub resource: String,
    /// Its display name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// The accounts the person may enter with now.
    pub accounts: Vec<FederatedAccount>,
    /// The application wants a new authentication first.
    pub reauthenticate: bool,
}

/// One account of the application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederatedAccount {
    /// Its name.
    pub account: String,
}

/// `POST /api/v1/federation/requests/{id}`: the account chosen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationAnswer {
    /// Its name.
    pub account: String,
}

impl FederationAnswer {
    /// Reads and checks the body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        if body.len() > MAX_BODY {
            return Err(WireError::TooLarge);
        }
        let answer: Self =
            serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))?;
        let size = answer.account.len();
        if !(1..=256).contains(&size) || answer.account.chars().any(char::is_control) {
            return Err(WireError::Field("account", "nom de compte attendu"));
        }
        Ok(answer)
    }
}

/// Where the browser goes next, at the application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FederationRedirect {
    /// The address.
    pub redirect_url: String,
}

/// Fuzz entry of the parser.
///
/// # Panics
///
/// When an accepted message does not round-trip: a finding.
pub(super) fn fuzz(data: &[u8]) {
    if let Ok(r) = FederationAnswer::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(
            again.and_then(|b| FederationAnswer::parse(&b).ok()),
            Some(r)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_is_checked() {
        let parse = |body: &str| FederationAnswer::parse(body.as_bytes());
        assert_eq!(
            parse(r#"{"account":"amartin"}"#).unwrap().account,
            "amartin"
        );
        for bad in [
            "",
            "{}",
            r#"{"account":""}"#,
            r#"{"account":"a\u0007"}"#,
            r#"{"account":"a","resource":"b"}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(FederationAnswer::parse(&vec![b' '; MAX_BODY + 1]).is_err());
    }
}
