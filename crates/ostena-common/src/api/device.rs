//! Messages of the device authorization of `ostena login --device`
//! (RFC 8628, ADR-0021, amendment of 2026-11-30).
//!
//! The workstation asks the login API for a code (`POST
//! /v1/device/authorize`), shows the user code, and polls (`POST
//! /v1/device/token`) while the user, signed in to the portal, confirms
//! that code (`POST /api/v1/device/lookup`, then `/api/v1/device/decision`).
//! Once approved, the poll answers the [`LoginResponse`](super::login::LoginResponse)
//! of a normal login, for the public key given at the start.
//!
//! Strict JSON, as the rest of the login API; fuzzed with it
//! (`login_messages`).

use serde::{Deserialize, Serialize};

use super::login::{
    MAX_SESSION_SECS, WireError, check_protocol, is_base64url, parse_json, secret_from_string,
    secret_len, secret_to_string,
};
use super::web;
use crate::secret::SecretString;

/// Path of the device authorization request (login API).
pub const DEVICE_AUTHORIZE_PATH: &str = "/v1/device/authorize";
/// Path of the token request, polled by the workstation (login API).
pub const DEVICE_TOKEN_PATH: &str = "/v1/device/token";
/// Path of the lookup of a user code by the portal (web API).
pub const DEVICE_LOOKUP_PATH: &str = "/api/v1/device/lookup";
/// Path of the decision on a user code by the portal (web API).
pub const DEVICE_DECISION_PATH: &str = "/api/v1/device/decision";
/// Letters of a user code: 20 consonants, no vowel (no word), no letter
/// that reads as a digit (RFC 8628 section 6.1).
pub const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
/// Letters of a user code (20^8: about 2^34.6 codes).
pub const USER_CODE_LEN: usize = 8;
/// Length of a device code: 32 random bytes in base64url.
pub const DEVICE_CODE_LEN: usize = 43;
/// Lifetime of a device authorization, seconds.
pub const DEVICE_EXPIRES_SECS: u64 = 600;
/// Least interval between two polls, seconds.
pub const DEVICE_INTERVAL_SECS: u64 = 5;
/// Longest verification URI.
pub const MAX_VERIFICATION_URI: usize = 2048;

/// The canonical user code (8 letters of [`USER_CODE_ALPHABET`]) of what a
/// user typed: case, spaces and dashes are ignored.
pub fn user_code_from(input: &str) -> Option<String> {
    if input.len() > 32 {
        return None;
    }
    let code: String = input
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (code.len() == USER_CODE_LEN && code.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)))
        .then_some(code)
}

/// A canonical user code as shown: `BCDF-GHJK`.
pub fn display_user_code(code: &str) -> String {
    match (code.get(..4), code.get(4..)) {
        (Some(a), Some(b)) => format!("{a}-{b}"),
        _ => code.to_owned(),
    }
}

fn check_public(p256_public: &str) -> Result<(), WireError> {
    // 65 bytes in base64url without padding: 87 characters.
    if p256_public.len() != 87 || !is_base64url(p256_public) {
        return Err(WireError::Field(
            "p256_public",
            "point P-256 non compressé de 65 octets en base64url",
        ));
    }
    Ok(())
}

fn check_device_code(code: &SecretString) -> Result<(), WireError> {
    // SECRET-EXPOSURE: only the form of the code is checked.
    #[expect(clippy::disallowed_methods)]
    let ok = is_base64url(code.expose_secret());
    if secret_len(code) != DEVICE_CODE_LEN || !ok {
        return Err(WireError::Field("device_code", "43 caractères base64url"));
    }
    Ok(())
}

/// Workstation → core: `POST /v1/device/authorize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthorizeRequest {
    /// [`PROTOCOL`].
    pub protocol: u16,
    /// The new public key of the session, as in a login request.
    pub p256_public: String,
    /// Requested session length, at most 8 h.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

impl DeviceAuthorizeRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_json(body)?;
        check_protocol(request.protocol)?;
        check_public(&request.p256_public)?;
        if let Some(ttl) = request.ttl_secs
            && !(60..=MAX_SESSION_SECS).contains(&ttl)
        {
            return Err(WireError::Field("ttl_secs", "de 60 à 28800 secondes"));
        }
        Ok(request)
    }
}

/// Core → workstation: the codes. No `Debug`: the device code is a bearer
/// secret until it is used.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAuthorizeResponse {
    /// [`PROTOCOL`].
    pub protocol: u16,
    /// The device code, polled with.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub device_code: SecretString,
    /// The user code, as shown (`BCDF-GHJK`).
    pub user_code: String,
    /// The portal page where the user confirms it.
    pub verification_uri: String,
    /// Lifetime of the codes, seconds.
    pub expires_in: u64,
    /// Least interval between two polls, seconds.
    pub interval: u64,
}

impl DeviceAuthorizeResponse {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let response: Self = parse_json(body)?;
        check_protocol(response.protocol)?;
        check_device_code(&response.device_code)?;
        if user_code_from(&response.user_code).is_none() {
            return Err(WireError::Field(
                "user_code",
                "8 lettres BCDFGHJKLMNPQRSTVWXZ",
            ));
        }
        let uri = &response.verification_uri;
        if uri.len() > MAX_VERIFICATION_URI
            || !uri.starts_with("https://")
            || !uri.bytes().all(|b| (0x21..0x7f).contains(&b))
        {
            return Err(WireError::Field(
                "verification_uri",
                "URL https:// imprimable de 2 048 octets au plus",
            ));
        }
        if !(1..=3600).contains(&response.expires_in) || !(1..=60).contains(&response.interval) {
            return Err(WireError::Field("expires_in", "durées hors limites"));
        }
        Ok(response)
    }
}

/// Workstation → core: `POST /v1/device/token`. No `Debug`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceTokenRequest {
    /// [`PROTOCOL`].
    pub protocol: u16,
    /// The device code.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub device_code: SecretString,
}

impl DeviceTokenRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_json(body)?;
        check_protocol(request.protocol)?;
        check_device_code(&request.device_code)?;
        Ok(request)
    }
}

/// Portal → core: `POST /api/v1/device/lookup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceLookupRequest {
    /// The user code as typed.
    pub user_code: String,
}

impl DeviceLookupRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`web::WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, web::WireError> {
        let request: Self = web::parse_json(body)?;
        if user_code_from(&request.user_code).is_none() {
            return Err(web::WireError::Field(
                "user_code",
                "8 lettres BCDFGHJKLMNPQRSTVWXZ",
            ));
        }
        Ok(request)
    }
}

/// Portal → core: `POST /api/v1/device/decision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDecisionRequest {
    /// The user code as typed.
    pub user_code: String,
    /// Approve (`true`) or deny.
    pub approve: bool,
}

impl DeviceDecisionRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`web::WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, web::WireError> {
        let request: Self = web::parse_json(body)?;
        if user_code_from(&request.user_code).is_none() {
            return Err(web::WireError::Field(
                "user_code",
                "8 lettres BCDFGHJKLMNPQRSTVWXZ",
            ));
        }
        Ok(request)
    }
}

/// Core → portal: what the user confirms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceInfo {
    /// The user code, as shown.
    pub user_code: String,
    /// The address the workstation asked from.
    pub client_addr: String,
    /// When it asked, Unix seconds.
    pub requested_at: u64,
    /// When the code expires, Unix seconds.
    pub expires_at: u64,
    /// The fingerprint of the session key, as `ssh-keygen -l` shows it
    /// (`SHA256:…`).
    pub key_fingerprint: String,
}

/// Fuzzing: every message above on `data`; what is accepted must
/// round-trip.
///
/// # Panics
///
/// When an accepted message does not round-trip: a finding.
pub fn fuzz(data: &[u8]) {
    if let Ok(r) = DeviceAuthorizeRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(
            again.and_then(|b| DeviceAuthorizeRequest::parse(&b).ok()),
            Some(r)
        );
    }
    if let Ok(r) = DeviceAuthorizeResponse::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        let back = again.and_then(|b| DeviceAuthorizeResponse::parse(&b).ok());
        assert!(
            back.is_some_and(
                |b| b.user_code == r.user_code && b.verification_uri == r.verification_uri
            ),
            "device authorization does not round-trip"
        );
    }
    if let Ok(r) = DeviceTokenRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        let back = again.and_then(|b| DeviceTokenRequest::parse(&b).ok());
        assert!(
            back.is_some_and(|b| secret_len(&b.device_code) == secret_len(&r.device_code)),
            "token request does not round-trip"
        );
    }
    for r in [
        DeviceLookupRequest::parse(data).map(|r| r.user_code),
        DeviceDecisionRequest::parse(data).map(|r| r.user_code),
    ]
    .into_iter()
    .flatten()
    {
        assert!(user_code_from(&r).is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::login::PROTOCOL;

    const KEY: &str =
        "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const CODE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn user_codes_are_read_as_typed() {
        assert_eq!(user_code_from("bcdf-ghjk").as_deref(), Some("BCDFGHJK"));
        assert_eq!(user_code_from(" BCDF GHJK ").as_deref(), Some("BCDFGHJK"));
        assert_eq!(display_user_code("BCDFGHJK"), "BCDF-GHJK");
        for bad in [
            "BCDF-GHJ",
            "BCDF-GHJKL",
            "ABCD-GHJK",
            "BCDF-GHJ1",
            "BCDF_GHJK",
            "",
        ] {
            assert_eq!(user_code_from(bad), None, "{bad}");
        }
    }

    #[test]
    fn messages_are_strict() {
        let ok = format!(r#"{{"protocol":1,"p256_public":"{KEY}","ttl_secs":3600}}"#);
        assert!(DeviceAuthorizeRequest::parse(ok.as_bytes()).is_ok());
        for bad in [
            format!(r#"{{"protocol":2,"p256_public":"{KEY}"}}"#),
            r#"{"protocol":1,"p256_public":"short"}"#.to_owned(),
            format!(r#"{{"protocol":1,"p256_public":"{KEY}","ttl_secs":30}}"#),
            format!(r#"{{"protocol":1,"p256_public":"{KEY}","extra":1}}"#),
        ] {
            assert!(
                DeviceAuthorizeRequest::parse(bad.as_bytes()).is_err(),
                "{bad}"
            );
        }
        let token = format!(r#"{{"protocol":1,"device_code":"{CODE}"}}"#);
        assert!(DeviceTokenRequest::parse(token.as_bytes()).is_ok());
        assert!(DeviceTokenRequest::parse(br#"{"protocol":1,"device_code":"x"}"#).is_err());
        let response = format!(
            r#"{{"protocol":1,"device_code":"{CODE}","user_code":"BCDF-GHJK",
                "verification_uri":"https://bastion.example/","expires_in":600,"interval":5}}"#
        );
        let parsed = DeviceAuthorizeResponse::parse(response.as_bytes()).unwrap();
        assert_eq!(parsed.user_code, "BCDF-GHJK");
        for (from, to) in [
            ("https://bastion.example/", "http://bastion.example/"),
            ("BCDF-GHJK", "AEIO-UAEI"),
            ("\"interval\":5", "\"interval\":0"),
        ] {
            let bad = response.replace(from, to);
            assert!(
                DeviceAuthorizeResponse::parse(bad.as_bytes()).is_err(),
                "{to}"
            );
        }
        assert!(DeviceLookupRequest::parse(br#"{"user_code":"bcdf ghjk"}"#).is_ok());
        assert!(DeviceLookupRequest::parse(br#"{"user_code":"1234-5678"}"#).is_err());
        assert!(
            DeviceDecisionRequest::parse(br#"{"user_code":"BCDFGHJK","approve":true}"#).is_ok()
        );
        assert!(DeviceDecisionRequest::parse(br#"{"user_code":"BCDFGHJK"}"#).is_err());
        assert_eq!(PROTOCOL, 1);
    }
}
