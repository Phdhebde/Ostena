//! Messages of the REST API of the portal (`/api/v1`, ADR-0020).
//!
//! Strict JSON: unknown fields, duplicate fields, a body over its bound or
//! a field out of bounds are refused. The contract is
//! `crates/ostena-core/api/openapi.json`, whose examples are checked
//! against these types. The parsers are pure and fuzzed (`web_messages`):
//! the core parses requests, the portal and the tests parse responses.
//!
//! The password and the TOTP code are read into [`SecretString`]s; the
//! caller wipes the body it read.

use serde::{Deserialize, Serialize};

use super::administration::Permission;
use super::login::{
    MAX_PASSWORD, MAX_TOTP, is_account, is_resource, is_username, is_uuid, opt_secret_from_string,
    opt_secret_to_string, secret_from_string, secret_len, secret_to_string,
};
use super::webauthn::WebAuthnAssertion;
use crate::secret::SecretString;

/// Largest JSON body of a request or a response.
pub const MAX_BODY: usize = 64 * 1024;
/// Largest CSP violation report.
pub const MAX_CSP_REPORT: usize = 8 * 1024;
/// Longest display name, in characters.
pub const MAX_DISPLAY_NAME: usize = 128;
/// Longest revocation reason, in characters.
pub const MAX_REASON: usize = 256;
/// Longest error message, in bytes.
pub const MAX_MESSAGE: usize = 512;
/// Most login sessions in one list.
pub const MAX_LISTED_SESSIONS: usize = 500;

/// Why a message is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// Not the expected JSON (syntax, unknown, duplicate or missing field,
    /// type).
    #[error("message JSON invalide : {0}")]
    Json(String),
    /// Body larger than [`MAX_BODY`].
    #[error("message de plus de 64 Kio")]
    TooLarge,
    /// A field out of bounds.
    #[error("champ « {0} » invalide : {1}")]
    Field(&'static str, &'static str),
}

pub(super) fn parse_json<'a, T: Deserialize<'a>>(body: &'a [u8]) -> Result<T, WireError> {
    if body.len() > MAX_BODY {
        return Err(WireError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|e| WireError::Json(e.to_string()))
}

fn check_password(password: &SecretString) -> Result<(), WireError> {
    let password = secret_len(password);
    if password == 0 || password > MAX_PASSWORD {
        return Err(WireError::Field("password", "1 à 1024 octets"));
    }
    Ok(())
}

fn check_totp(totp: &SecretString) -> Result<(), WireError> {
    let totp = secret_len(totp);
    if totp == 0 || totp > MAX_TOTP {
        return Err(WireError::Field("totp", "1 à 16 octets"));
    }
    Ok(())
}

/// Exactly one second factor: a TOTP code or a WebAuthn assertion.
fn check_second(
    totp: Option<&SecretString>,
    webauthn: Option<&WebAuthnAssertion>,
) -> Result<(), WireError> {
    match (totp, webauthn) {
        (Some(totp), None) => check_totp(totp),
        (None, Some(assertion)) => assertion.check(),
        _ => Err(WireError::Field(
            "totp",
            "un second facteur exactement : totp ou webauthn",
        )),
    }
}

/// The second factor of a request: a TOTP code or a WebAuthn assertion.
#[derive(Clone, Copy)]
pub enum SecondProof<'a> {
    /// A TOTP code.
    Totp(&'a SecretString),
    /// A WebAuthn assertion.
    WebAuthn(&'a WebAuthnAssertion),
}

fn proof<'a>(
    totp: Option<&'a SecretString>,
    webauthn: Option<&'a WebAuthnAssertion>,
) -> Option<SecondProof<'a>> {
    match (totp, webauthn) {
        (Some(t), None) => Some(SecondProof::Totp(t)),
        (None, Some(w)) => Some(SecondProof::WebAuthn(w)),
        _ => None,
    }
}

pub(super) fn is_clean_text(s: &str, max_chars: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max_chars && !s.chars().any(char::is_control)
}

/// Browser → core: `POST /api/v1/session`, name, password and second
/// factor (TOTP code or WebAuthn assertion) in one request. No `Debug`: it
/// holds secrets.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRequest {
    /// The user name.
    pub username: String,
    /// The password, 1 to 1024 bytes.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub password: SecretString,
    /// The TOTP code (six digits, checked by the core), or
    #[serde(
        default,
        deserialize_with = "opt_secret_from_string",
        serialize_with = "opt_secret_to_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub totp: Option<SecretString>,
    /// a WebAuthn assertion (`POST /api/v1/webauthn/challenge` first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<WebAuthnAssertion>,
}

impl SessionRequest {
    /// The second factor (always one after [`Self::parse`]).
    pub fn proof(&self) -> Option<SecondProof<'_>> {
        proof(self.totp.as_ref(), self.webauthn.as_ref())
    }

    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_json(body)?;
        if !is_username(&request.username) {
            return Err(WireError::Field(
                "username",
                "[a-z0-9._-], 1 à 64 octets, commençant par une lettre ou un chiffre",
            ));
        }
        check_password(&request.password)?;
        check_second(request.totp.as_ref(), request.webauthn.as_ref())?;
        Ok(request)
    }
}

/// Browser → core: `POST /api/v1/session/reauthenticate`, the two factors
/// again, for a sensitive action. No `Debug`: it holds secrets.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReauthenticateRequest {
    /// The password, 1 to 1024 bytes.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub password: SecretString,
    /// The TOTP code (six digits, checked by the core), or
    #[serde(
        default,
        deserialize_with = "opt_secret_from_string",
        serialize_with = "opt_secret_to_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub totp: Option<SecretString>,
    /// a WebAuthn assertion (`POST /api/v1/webauthn/challenge` first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<WebAuthnAssertion>,
}

impl ReauthenticateRequest {
    /// The second factor (always one after [`Self::parse`]).
    pub fn proof(&self) -> Option<SecondProof<'_>> {
        proof(self.totp.as_ref(), self.webauthn.as_ref())
    }

    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_json(body)?;
        check_password(&request.password)?;
        check_second(request.totp.as_ref(), request.webauthn.as_ref())?;
        Ok(request)
    }
}

/// Browser → core: `POST /api/v1/session/second-factor`, the second
/// factor (TOTP code or WebAuthn assertion) of a session opened by an
/// identity provider (or again, for a sensitive action). No `Debug`: it
/// holds a secret.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecondFactorRequest {
    /// The TOTP code (six digits, checked by the core), or
    #[serde(
        default,
        deserialize_with = "opt_secret_from_string",
        serialize_with = "opt_secret_to_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub totp: Option<SecretString>,
    /// a WebAuthn assertion (`POST /api/v1/webauthn/challenge` first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<WebAuthnAssertion>,
}

impl SecondFactorRequest {
    /// The second factor (always one after [`Self::parse`]).
    pub fn proof(&self) -> Option<SecondProof<'_>> {
        proof(self.totp.as_ref(), self.webauthn.as_ref())
    }

    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_json(body)?;
        check_second(request.totp.as_ref(), request.webauthn.as_ref())?;
        Ok(request)
    }
}

/// The kind of an identity provider of the portal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    /// `OpenID` Connect.
    Oidc,
    /// SAML 2.0.
    Saml,
}

/// One identity provider offered on the login page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderItem {
    /// The name of the source (`source=` of the start route).
    pub source: String,
    /// The label of the button.
    pub label: String,
    /// Its kind.
    pub kind: ProviderKind,
}

/// Core → browser: `GET /api/v1/notice`, the information notice of the
/// persons whose sessions are recorded, shown on the login page and before
/// a grant for a native client that cannot show it (`[core.notice]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoticeBody {
    /// `[core.notice]` is written; false for the template of the product.
    pub configured: bool,
    /// In French.
    pub fr: String,
    /// In English.
    pub en: String,
}

impl NoticeBody {
    /// The body of `notice`.
    pub fn of(notice: &crate::config::Notice) -> Self {
        Self {
            configured: notice.configured,
            fr: notice.fr.clone(),
            en: notice.en.clone(),
        }
    }

    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let notice: Self = parse_json(body)?;
        for (field, text) in [("fr", &notice.fr), ("en", &notice.en)] {
            if crate::config::notice::normalize(text).as_deref() != Ok(text.as_str()) {
                return Err(WireError::Field(
                    field,
                    "texte de mention normalisé attendu",
                ));
            }
        }
        Ok(notice)
    }
}

/// Core → browser: `GET /api/v1/sso/providers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderList {
    /// The providers, in the order of the configuration.
    pub providers: Vec<ProviderItem>,
}

impl ProviderList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_json(body)?;
        if list.providers.len() > 32 {
            return Err(WireError::Field("providers", "32 au plus"));
        }
        for p in &list.providers {
            if !crate::config::identity::is_source_name(&p.source) {
                return Err(WireError::Field("source", "nom de source attendu"));
            }
            if !is_clean_text(&p.label, 64) {
                return Err(WireError::Field("label", "1 à 64 caractères"));
            }
        }
        Ok(list)
    }
}

/// Core → browser: the answer to `DELETE /api/v1/session` for a session of
/// an identity provider that ends its own session too: where to send the
/// browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogoutRedirect {
    /// The logout URL of the provider (`https://`).
    pub logout_url: String,
}

impl LogoutRedirect {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let redirect: Self = parse_json(body)?;
        let url = &redirect.logout_url;
        if !url.starts_with("https://") || url.len() > 4096 || url.chars().any(char::is_control) {
            return Err(WireError::Field("logout_url", "URL https:// attendue"));
        }
        Ok(redirect)
    }
}

/// Core → browser: the answer to `POST /api/v1/sso/reauthenticate`, where
/// to send the browser to authenticate again at the provider of its
/// session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsoRedirect {
    /// The URL of the provider (`https://`), with the request of the core.
    pub redirect_url: String,
}

impl SsoRedirect {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let redirect: Self = parse_json(body)?;
        let url = &redirect.redirect_url;
        if !url.starts_with("https://") || url.len() > 8192 || url.chars().any(char::is_control) {
            return Err(WireError::Field("redirect_url", "URL https:// attendue"));
        }
        Ok(redirect)
    }
}

/// Browser → core: `POST /api/v1/session/negotiate`, the TOTP code; the
/// first factor is the Kerberos ticket of the `Authorization: Negotiate`
/// header (ADR-0021). No `Debug`: it holds a secret.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegotiateRequest {
    /// The TOTP code.
    #[serde(
        deserialize_with = "secret_from_string",
        serialize_with = "secret_to_string"
    )]
    pub totp: SecretString,
}

impl NegotiateRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_json(body)?;
        let totp = secret_len(&request.totp);
        if totp == 0 || totp > MAX_TOTP {
            return Err(WireError::Field("totp", "1 à 16 octets"));
        }
        Ok(request)
    }
}

/// A role of a user in the portal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Administration of the users, the groups and the inventory.
    Admin,
    /// Administration of the access rules and the rights (ADR-0022).
    Policy,
    /// Reading of the audit chain, the sessions and their transcripts;
    /// incompatible with the two that widen an access (ADR-0022).
    Audit,
    /// The sessions in progress of every user: see them, write to their
    /// user, cut them; incompatible with the same two (ADR-0045).
    Supervisor,
}

impl Role {
    /// Every role.
    pub const ALL: [Self; 4] = [Self::Admin, Self::Policy, Self::Audit, Self::Supervisor];

    /// The name stored and sent, e.g. `admin`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Policy => "policy",
            Self::Audit => "audit",
            Self::Supervisor => "supervisor",
        }
    }

    /// The role named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == name)
    }
}

/// Core → browser: the current browser session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInfo {
    /// The login session (canonical UUID).
    pub login_session: String,
    /// The user (canonical UUID).
    pub user: String,
    /// The user name.
    pub username: String,
    /// The display name.
    pub display_name: String,
    /// The roles of the user, held whole or in part, sorted.
    pub roles: Vec<Role>,
    /// What the user may do in the administration, sorted (ADR-0057).
    pub permissions: Vec<Permission>,
    /// Those of them that hold on a group only, sorted; empty: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limited: Vec<Permission>,
    /// The names of the groups that limit them; empty: nothing does.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Last authentication with both factors, Unix seconds.
    pub authenticated_at: u64,
    /// End of the session whatever the activity, Unix seconds.
    pub expires_at: u64,
    /// End of the session without activity, Unix seconds (never after
    /// `expires_at`).
    pub idle_expires_at: u64,
    /// The session was opened by an identity provider and waits for the
    /// second factor (`POST /api/v1/session/second-factor`): nothing else
    /// answers it until then (`WEB-E009`).
    pub second_factor_pending: bool,
    /// The identity provider that opened the session, if any (`null`
    /// otherwise).
    pub identity_source: Option<String>,
}

impl SessionInfo {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let info: Self = parse_json(body)?;
        if !is_uuid(&info.login_session) {
            return Err(WireError::Field("login_session", "UUID canonique attendu"));
        }
        if !is_uuid(&info.user) {
            return Err(WireError::Field("user", "UUID canonique attendu"));
        }
        if !is_username(&info.username) {
            return Err(WireError::Field("username", "nom d'utilisateur attendu"));
        }
        if !is_clean_text(&info.display_name, MAX_DISPLAY_NAME) {
            return Err(WireError::Field(
                "display_name",
                "1 à 128 caractères, sans caractère de contrôle",
            ));
        }
        if info
            .identity_source
            .as_deref()
            .is_some_and(|s| !crate::config::identity::is_source_name(s))
        {
            return Err(WireError::Field("identity_source", "nom de source attendu"));
        }
        if !info.roles.windows(2).all(|w| w[0] < w[1]) {
            return Err(WireError::Field("roles", "rôles triés, sans doublon"));
        }
        if info.idle_expires_at > info.expires_at || info.authenticated_at > info.expires_at {
            return Err(WireError::Field(
                "idle_expires_at",
                "échéances incohérentes avec expires_at",
            ));
        }
        Ok(info)
    }
}

/// How a login session was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    /// `ostena login` (user certificate).
    Cli,
    /// The portal (browser cookie).
    Web,
}

impl Channel {
    /// The name stored and sent, e.g. `web`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Web => "web",
        }
    }

    /// The channel named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "cli" => Some(Self::Cli),
            "web" => Some(Self::Web),
            _ => None,
        }
    }
}

/// One open login session, in [`LoginSessionList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginSessionItem {
    /// The login session (canonical UUID).
    pub id: String,
    /// The user (canonical UUID).
    pub user: String,
    /// The user name.
    pub username: String,
    /// How it was opened.
    pub channel: Channel,
    /// Start, Unix seconds.
    pub started_at: u64,
    /// End whatever the activity, Unix seconds.
    pub expires_at: u64,
}

/// Core → browser: `GET /api/v1/login-sessions`, the open login sessions
/// (not revoked, not expired), most recent first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginSessionList {
    /// At most [`MAX_LISTED_SESSIONS`].
    pub sessions: Vec<LoginSessionItem>,
}

impl LoginSessionList {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let list: Self = parse_json(body)?;
        if list.sessions.len() > MAX_LISTED_SESSIONS {
            return Err(WireError::Field("sessions", "500 sessions au plus"));
        }
        for s in &list.sessions {
            if !is_uuid(&s.id) || !is_uuid(&s.user) {
                return Err(WireError::Field("sessions", "UUID canonique attendu"));
            }
            if !is_username(&s.username) {
                return Err(WireError::Field("username", "nom d'utilisateur attendu"));
            }
            if s.expires_at <= s.started_at {
                return Err(WireError::Field("expires_at", "après started_at"));
            }
        }
        Ok(list)
    }
}

/// Browser → core: `DELETE /api/v1/login-sessions/{id}`, the reason of a
/// revocation by an administrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeRequest {
    /// 1 to 256 characters, no control character.
    pub reason: String,
}

impl RevokeRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_json(body)?;
        if !is_clean_text(&request.reason, MAX_REASON) {
            return Err(WireError::Field(
                "reason",
                "1 à 256 caractères, sans caractère de contrôle",
            ));
        }
        Ok(request)
    }
}

/// Length of the text form of a grant (ADR-0004), v2 then v3: 184 and 3501
/// bytes in base64url without padding. It travels as the subprotocol
/// `ostena-grant.<grant>`.
pub const GRANT_TEXT_LENS: [usize; 2] = [246, 4668];

/// The protocols a browser session may ask for (ADR-0020, § 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessProtocol {
    /// An SSH terminal.
    Ssh,
    /// An RDP desktop (ADR-0019), served by a Windows agent.
    Rdp,
    /// A VNC desktop (ADR-0029): in the portal (`web`) or on the native
    /// listener of the agents (`vnc-native`).
    Vnc,
    /// A web application of the isolated proxy (ADR-0030).
    Web,
}

impl AccessProtocol {
    /// The name stored and sent, e.g. `ssh`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::Web => "web",
        }
    }
}

/// Where the grant of an access is presented (ADR-0028).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccessChannel {
    /// The browser gateway (`/api/v1/gateway`), the default.
    #[default]
    Web,
    /// The direct door of the native RDP server of the agents: the grant
    /// is the password of `account#resource`, pushed to the agents of the
    /// group.
    RdpDirect,
    /// A signed single-use `.rdp` file (ADR-0028, section 3): without RD
    /// Gateway, it targets the direct door, and the grant is pushed to the
    /// agents of the group as for [`Self::RdpDirect`].
    RdpFile,
    /// The native VNC listener of the agents (ADR-0029): the grant is the
    /// password of VeNCrypt X509Plain, copied by the user.
    VncNative,
}

impl AccessChannel {
    /// The name stored and sent, e.g. `rdp-direct`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::RdpDirect => "rdp-direct",
            Self::RdpFile => "rdp-file",
            Self::VncNative => "vnc-native",
        }
    }

    /// A channel of the native RDP server: the direct door, or a `.rdp`
    /// file (ADR-0028).
    pub const fn is_native_rdp(self) -> bool {
        matches!(self, Self::RdpDirect | Self::RdpFile)
    }

    #[allow(
        clippy::trivially_copy_pass_by_ref,
        reason = "the signature of serde's skip_serializing_if"
    )]
    const fn is_web(&self) -> bool {
        matches!(self, Self::Web)
    }
}

/// Smallest side of an RDP desktop, pixels ([MS-RDPBCGR] 2.2.1.3.2).
pub const DESKTOP_MIN: u16 = 200;
/// Largest side of an RDP desktop, pixels.
pub const DESKTOP_MAX: u16 = 8192;

/// The size of the desktop an RDP access asks for: the size of the viewer
/// in the browser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Desktop {
    /// Width, [`DESKTOP_MIN`] to [`DESKTOP_MAX`] pixels.
    pub width: u16,
    /// Height, same bounds.
    pub height: u16,
}

/// Browser → core: `POST /api/v1/access`, an access to `account@resource`
/// for the current browser session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequest {
    /// The resource (`[a-z0-9][a-z0-9.-]{0,62}`).
    pub resource: String,
    /// The account on the resource.
    pub account: String,
    /// The protocol.
    pub protocol: AccessProtocol,
    /// RDP only, and then required on the browser gateway: the size of the
    /// desktop. The native client chooses its own on the direct door.
    #[serde(default)]
    pub desktop: Option<Desktop>,
    /// Where the grant is presented: the browser gateway by default.
    #[serde(default, skip_serializing_if = "AccessChannel::is_web")]
    pub channel: AccessChannel,
}

impl AccessRequest {
    /// Parses and checks a request body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let request: Self = parse_json(body)?;
        if !is_resource(&request.resource) {
            return Err(WireError::Field(
                "resource",
                "[a-z0-9][a-z0-9.-], 1 à 63 octets",
            ));
        }
        if !is_account(&request.account) {
            return Err(WireError::Field(
                "account",
                "1 à 256 octets, sans caractère de contrôle ni espace aux extrémités",
            ));
        }
        if request.channel.is_native_rdp() {
            return match (request.protocol, request.desktop) {
                (AccessProtocol::Rdp, None) => Ok(request),
                (AccessProtocol::Rdp, Some(_)) => Err(WireError::Field(
                    "desktop",
                    "absent pour le client natif : il choisit son bureau",
                )),
                (AccessProtocol::Ssh | AccessProtocol::Vnc | AccessProtocol::Web, _) => Err(
                    WireError::Field("channel", "rdp-direct, rdp-file : RDP seul"),
                ),
            };
        }
        // The native VNC listener serves VNC only; VNC is served there and
        // in the portal (ADR-0029, sections 8 and 9).
        if request.channel == AccessChannel::VncNative && request.protocol != AccessProtocol::Vnc {
            return Err(WireError::Field("channel", "vnc-native : VNC seul"));
        }
        match (request.protocol, request.desktop) {
            (AccessProtocol::Rdp, Some(d))
                if (DESKTOP_MIN..=DESKTOP_MAX).contains(&d.width)
                    && (DESKTOP_MIN..=DESKTOP_MAX).contains(&d.height) => {}
            (AccessProtocol::Rdp, _) => {
                return Err(WireError::Field(
                    "desktop",
                    "largeur et hauteur de 200 à 8192 pixels, requises pour RDP",
                ));
            }
            (AccessProtocol::Ssh | AccessProtocol::Vnc | AccessProtocol::Web, Some(_)) => {
                return Err(WireError::Field("desktop", "réservé à RDP"));
            }
            (AccessProtocol::Ssh | AccessProtocol::Vnc | AccessProtocol::Web, None) => {}
        }
        Ok(request)
    }
}

/// Core → browser: the grant of an access, to present once, within its
/// validity, in the opening of the WebSocket `/api/v1/gateway`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessGrant {
    /// The grant, text form ([`GRANT_TEXT_LENS`] base64url characters). It
    /// carries the authorisation, never a secret of the target.
    pub grant: String,
    /// The resource.
    pub resource: String,
    /// The account on the resource.
    pub account: String,
    /// The protocol.
    pub protocol: AccessProtocol,
    /// End of validity of the grant, Unix seconds.
    pub expires_at: u64,
    /// Longest session it allows, seconds.
    pub max_session_secs: u32,
    /// Web (ADR-0030): the core presented the grant itself and opened the
    /// session; the portal opens this URL, `https://<site>.<apps
    /// domain>/.ostena/launch?code=…`, once, within 60 s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<String>,
    /// Channel `rdp-file` (ADR-0028): the signed `.rdp` file, CRLF lines,
    /// for the portal to save as `<resource>.rdp`. It carries the grant
    /// only in RD Gateway mode; on the direct door, the grant is pasted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp_file: Option<String>,
    /// Nothing typed reaches the target while no supervisor watches the
    /// session (ADR-0045, section 7). Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub supervised: bool,
    /// Web in an isolated browser (ADR-0013): no `launch`, the page presents
    /// the grant and receives images, as for a desktop. Absent when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub isolated: bool,
}

impl AccessGrant {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let grant: Self = parse_json(body)?;
        if !GRANT_TEXT_LENS.contains(&grant.grant.len())
            || !grant
                .grant
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(WireError::Field(
                "grant",
                "246 ou 4668 caractères base64url attendus",
            ));
        }
        if !is_resource(&grant.resource) || !is_account(&grant.account) {
            return Err(WireError::Field("resource", "ressource ou compte invalide"));
        }
        if grant.expires_at == 0 || grant.max_session_secs == 0 {
            return Err(WireError::Field(
                "expires_at",
                "échéance et durée non nulles",
            ));
        }
        if grant.isolated && grant.protocol != AccessProtocol::Web {
            return Err(WireError::Field("isolated", "pour le web seulement"));
        }
        let launched = grant.protocol == AccessProtocol::Web && !grant.isolated;
        if launched != grant.launch.is_some()
            || grant.launch.as_deref().is_some_and(|l| {
                !l.starts_with("https://")
                    || l.len() > 512
                    || l.bytes().any(|b| !b.is_ascii_graphic())
            })
        {
            return Err(WireError::Field(
                "launch",
                "URL de lancement https pour le web du proxy seulement",
            ));
        }
        Ok(grant)
    }
}

/// Core → browser: every refusal. The portal shows the translation of
/// `code`, never `message`, which is for the logs and the tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    /// Stable code, e.g. `WEB-E001`.
    pub code: String,
    /// Message in French, at most 512 bytes.
    pub message: String,
    /// The field of the request the refusal is about, when there is one:
    /// `[a-z][a-z0-9_.]{0,63}`. The portal says how to correct it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}

/// The name of a field in a refusal.
fn is_field(s: &str) -> bool {
    s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.'))
}

impl ErrorBody {
    /// Parses and checks a response body.
    ///
    /// # Errors
    ///
    /// [`WireError`].
    pub fn parse(body: &[u8]) -> Result<Self, WireError> {
        let error: Self = parse_json(body)?;
        let code_ok = error.code.split_once('-').is_some_and(|(prefix, number)| {
            (2..=4).contains(&prefix.len())
                && prefix.bytes().all(|b| b.is_ascii_uppercase())
                && number.len() == 4
                && number.starts_with('E')
                && number[1..].bytes().all(|b| b.is_ascii_digit())
        });
        if !code_ok {
            return Err(WireError::Field("code", "code stable attendu (XXX-E000)"));
        }
        if error.message.len() > MAX_MESSAGE || error.message.chars().any(char::is_control) {
            return Err(WireError::Field(
                "message",
                "512 octets au plus, sans caractère de contrôle",
            ));
        }
        if error.field.as_deref().is_some_and(|f| !is_field(f)) {
            return Err(WireError::Field("field", "nom de champ attendu"));
        }
        Ok(error)
    }
}

/// Fuzz entry point (`web_messages`): what is accepted must serialise and
/// parse back to the same value.
///
/// # Panics
///
/// When an accepted message does not round-trip: a finding.
pub fn fuzz(data: &[u8]) {
    super::webauthn::fuzz(data);
    super::alerts::fuzz(data);
    super::discovery::fuzz(data);
    super::requirements::fuzz(data);
    super::supervision::fuzz(data);
    super::search::fuzz(data);
    super::federation::fuzz(data);
    if let Ok(r) = SessionInfo::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| SessionInfo::parse(&b).ok()), Some(r));
    }
    if let Ok(r) = LoginSessionList::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(
            again.and_then(|b| LoginSessionList::parse(&b).ok()),
            Some(r)
        );
    }
    if let Ok(r) = RevokeRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| RevokeRequest::parse(&b).ok()), Some(r));
    }
    if let Ok(r) = ErrorBody::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| ErrorBody::parse(&b).ok()), Some(r));
    }
    if let Ok(r) = AccessRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| AccessRequest::parse(&b).ok()), Some(r));
    }
    if let Ok(r) = AccessGrant::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert_eq!(again.and_then(|b| AccessGrant::parse(&b).ok()), Some(r));
    }
    if let Ok(r) = SessionRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        let back = again.and_then(|b| SessionRequest::parse(&b).ok());
        assert!(back.is_some_and(|b| b.username == r.username));
    }
    if let Ok(r) = ReauthenticateRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert!(again.is_some_and(|b| ReauthenticateRequest::parse(&b).is_ok()));
    }
    if let Ok(r) = NegotiateRequest::parse(data) {
        let again = serde_json::to_vec(&r).ok();
        assert!(again.is_some_and(|b| NegotiateRequest::parse(&b).is_ok()));
    }
    super::portal::fuzz(data);
    super::approval::fuzz(data);
    super::emergency::fuzz(data);
    super::checkout::fuzz(data);
    super::security::fuzz(data);
    super::vault::fuzz(data);
    crate::ticket::fuzz_answer(data);
    super::review::fuzz(data);
    super::people::fuzz(data);
    super::rights::fuzz(data);
    super::gateways::fuzz(data);
    super::destinations::fuzz(data);
    super::journal::fuzz(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sso_redirect_is_https_only() {
        let ok = SsoRedirect::parse(br#"{"redirect_url":"https://idp.example/a?b=c"}"#).unwrap();
        assert_eq!(ok.redirect_url, "https://idp.example/a?b=c");
        for body in [
            br#"{"redirect_url":"http://idp.example/"}"#.as_slice(),
            br#"{"redirect_url":"javascript:alert(1)"}"#,
            br#"{"redirect_url":"https://idp.example/\n"}"#,
            br#"{"redirect_url":"https://idp.example/","x":1}"#,
        ] {
            assert!(SsoRedirect::parse(body).is_err());
        }
        let long = format!(r#"{{"redirect_url":"https://{}"}}"#, "a".repeat(8192));
        assert!(SsoRedirect::parse(long.as_bytes()).is_err());
    }

    #[test]
    fn session_request_is_strict() {
        let ok = br#"{"username":"alice","password":"pw","totp":"123456"}"#;
        let r = SessionRequest::parse(ok).unwrap();
        assert_eq!(r.username, "alice");
        for bad in [
            &br#"{"username":"alice","password":"pw"}"#[..],
            br#"{"username":"alice","password":"pw","totp":"1","x":1}"#,
            br#"{"username":"alice","username":"bob","password":"pw","totp":"1"}"#,
            br#"{"username":"Alice","password":"pw","totp":"1"}"#,
            br#"{"username":"alice","password":"","totp":"1"}"#,
            br#"{"username":"alice","password":"pw","totp":""}"#,
            br#"{"username":"alice","password":"pw","totp":"12345678901234567"}"#,
        ] {
            assert!(
                SessionRequest::parse(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let big = vec![b' '; MAX_BODY + 1];
        assert_eq!(SessionRequest::parse(&big).err(), Some(WireError::TooLarge));
        assert!(ReauthenticateRequest::parse(br#"{"password":"pw","totp":"1"}"#).is_ok());
        // A WebAuthn assertion instead of the TOTP code, never both.
        let w = r#""webauthn":{"credential_id":"AAAA","client_data_json":"AAAA","authenticator_data":"AAAA","signature":"AAAA"}"#;
        let r = SessionRequest::parse(
            format!(r#"{{"username":"alice","password":"pw",{w}}}"#).as_bytes(),
        )
        .unwrap();
        assert!(matches!(r.proof(), Some(SecondProof::WebAuthn(_))));
        assert!(
            SessionRequest::parse(
                format!(r#"{{"username":"alice","password":"pw","totp":"1",{w}}}"#).as_bytes()
            )
            .is_err()
        );
        assert!(
            ReauthenticateRequest::parse(format!(r#"{{"password":"pw",{w}}}"#).as_bytes()).is_ok()
        );
        let r = SecondFactorRequest::parse(format!("{{{w}}}").as_bytes()).unwrap();
        assert!(matches!(r.proof(), Some(SecondProof::WebAuthn(_))));
        let r = SecondFactorRequest::parse(br#"{"totp":"123456"}"#).unwrap();
        assert!(matches!(r.proof(), Some(SecondProof::Totp(_))));
        assert!(SecondFactorRequest::parse(b"{}").is_err());
        assert!(SecondFactorRequest::parse(br#"{"totp":null}"#).is_err());
        assert!(ReauthenticateRequest::parse(br#"{"password":"pw"}"#).is_err());
        assert!(NegotiateRequest::parse(br#"{"totp":"123456"}"#).is_ok());
        for bad in [
            &br#"{"totp":""}"#[..],
            br#"{"totp":"12345678901234567"}"#,
            br#"{"totp":"1","password":"pw"}"#,
            b"{}",
        ] {
            assert!(NegotiateRequest::parse(bad).is_err());
        }
    }

    #[test]
    fn responses_are_checked() {
        let info = SessionInfo {
            login_session: "0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70".into(),
            user: "5a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d".into(),
            username: "alice".into(),
            display_name: "Alice".into(),
            roles: vec![Role::Admin],
            permissions: vec![Permission::PeopleView],
            limited: vec![],
            scopes: vec![],
            authenticated_at: 100,
            expires_at: 200,
            idle_expires_at: 150,
            second_factor_pending: false,
            identity_source: None,
        };
        let body = serde_json::to_vec(&info).unwrap();
        assert_eq!(SessionInfo::parse(&body).unwrap(), info);
        let mut late = info.clone();
        late.idle_expires_at = 201;
        assert!(SessionInfo::parse(&serde_json::to_vec(&late).unwrap()).is_err());
        let mut twice = info;
        twice.roles = vec![Role::Admin, Role::Admin];
        assert!(SessionInfo::parse(&serde_json::to_vec(&twice).unwrap()).is_err());
        assert!(ErrorBody::parse(br#"{"code":"WEB-E001","message":"x"}"#).is_ok());
        assert!(ErrorBody::parse(br#"{"code":"AUTH-E001","message":"x"}"#).is_ok());
        for bad in [
            "web-E001",
            "WEB-001",
            "WEB-E00a",
            "WEBE0001",
            "W-E001",
            "WEBXY-E001",
            "WEB-E0001",
        ] {
            let body = format!(r#"{{"code":"{bad}","message":"x"}}"#);
            assert!(ErrorBody::parse(body.as_bytes()).is_err(), "{bad}");
        }
        for (field, ok) in [
            ("ssh_host_key", true),
            ("web.auth.name", true),
            ("", false),
            ("Name", false),
            ("a b", false),
            ("<b>", false),
        ] {
            let body = format!(r#"{{"code":"WEB-E006","message":"x","field":"{field}"}}"#);
            assert_eq!(ErrorBody::parse(body.as_bytes()).is_ok(), ok, "{field}");
        }
        assert!(RevokeRequest::parse(br#"{"reason":"poste perdu"}"#).is_ok());
        assert!(RevokeRequest::parse(br#"{"reason":""}"#).is_err());
        assert!(RevokeRequest::parse(br#"{"reason":"a\nb"}"#).is_err());
    }

    #[test]
    fn a_rdp_file_request_is_rdp_without_desktop() {
        let file = AccessRequest::parse(
            br#"{"resource":"win-01","account":"adm","protocol":"rdp","channel":"rdp-file"}"#,
        )
        .unwrap();
        assert_eq!((file.channel, file.desktop), (AccessChannel::RdpFile, None));
        assert!(file.channel.is_native_rdp() && !AccessChannel::VncNative.is_native_rdp());
        for bad in [
            &br#"{"resource":"srv-01","account":"root","protocol":"ssh","channel":"rdp-file"}"#[..],
            br#"{"resource":"srv-01","account":"root","protocol":"rdp","channel":"rdp-file","desktop":{"width":1280,"height":720}}"#,
        ] {
            assert!(AccessRequest::parse(bad).is_err());
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of valid and refused messages"
    )]
    fn access_messages_are_strict() {
        let ok = br#"{"resource":"srv-01","account":"root","protocol":"ssh"}"#;
        let r = AccessRequest::parse(ok).unwrap();
        assert_eq!(
            (r.resource.as_str(), r.account.as_str(), r.protocol),
            ("srv-01", "root", AccessProtocol::Ssh)
        );
        let rdp = AccessRequest::parse(
            br#"{"resource":"win-01","account":"CORP\\adm","protocol":"rdp","desktop":{"width":1280,"height":720}}"#,
        )
        .unwrap();
        assert_eq!(rdp.account, r"CORP\adm");
        assert_eq!(
            rdp.desktop,
            Some(Desktop {
                width: 1280,
                height: 720
            })
        );
        assert_eq!(rdp.channel, AccessChannel::Web);
        let direct = AccessRequest::parse(
            br#"{"resource":"win-01","account":"adm","protocol":"rdp","channel":"rdp-direct"}"#,
        )
        .unwrap();
        assert_eq!(
            (direct.channel, direct.desktop),
            (AccessChannel::RdpDirect, None)
        );
        let again = serde_json::to_vec(&direct).unwrap();
        assert_eq!(AccessRequest::parse(&again).unwrap(), direct);
        let vnc = AccessRequest::parse(
            br#"{"resource":"kvm-01","account":"vnc","protocol":"vnc","channel":"vnc-native"}"#,
        )
        .unwrap();
        assert_eq!(
            (vnc.protocol, vnc.channel),
            (AccessProtocol::Vnc, AccessChannel::VncNative)
        );
        // The VNC desktop of the portal (ADR-0029, section 9): no desktop
        // size, the target imposes its own.
        let web_vnc =
            AccessRequest::parse(br#"{"resource":"kvm-01","account":"vnc","protocol":"vnc"}"#)
                .unwrap();
        assert_eq!(
            (web_vnc.channel, web_vnc.desktop),
            (AccessChannel::Web, None)
        );
        assert!(
            !String::from_utf8(serde_json::to_vec(&rdp).unwrap())
                .unwrap()
                .contains("channel")
        );
        for bad in [
            &br#"{"resource":"srv-01","account":"root"}"#[..],
            // The direct door: RDP, without a desktop.
            br#"{"resource":"srv-01","account":"root","protocol":"ssh","channel":"rdp-direct"}"#,
            br#"{"resource":"srv-01","account":"root","protocol":"rdp","channel":"rdp-direct","desktop":{"width":1280,"height":720}}"#,
            // The native VNC listener: VNC only; no desktop for VNC.
            br#"{"resource":"srv-01","account":"root","protocol":"vnc","desktop":{"width":1280,"height":720}}"#,
            br#"{"resource":"srv-01","account":"root","protocol":"ssh","channel":"vnc-native"}"#,
            br#"{"resource":"srv-01","account":"root","protocol":"vnc","channel":"rdp-direct"}"#,
            br#"{"resource":"srv-01","account":"root","protocol":"vnc","channel":"vnc-native","desktop":{"width":1280,"height":720}}"#,
            // RDP needs the size of the desktop, within bounds; SSH has none.
            br#"{"resource":"srv-01","account":"root","protocol":"rdp"}"#,
            br#"{"resource":"srv-01","account":"root","protocol":"rdp","desktop":{"width":199,"height":720}}"#,
            br#"{"resource":"srv-01","account":"root","protocol":"rdp","desktop":{"width":1280,"height":8193}}"#,
            br#"{"resource":"srv-01","account":"root","protocol":"rdp","desktop":{"width":1280}}"#,
            br#"{"resource":"srv-01","account":"root","protocol":"ssh","desktop":{"width":1280,"height":720}}"#,
            br#"{"resource":"Srv","account":"root","protocol":"ssh"}"#,
            br#"{"resource":"srv-01","account":" root","protocol":"ssh"}"#,
            br#"{"resource":"srv-01","account":"root","protocol":"ssh","x":1}"#,
        ] {
            assert!(
                AccessRequest::parse(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let grant = AccessGrant {
            grant: "A".repeat(GRANT_TEXT_LENS[0]),
            resource: "srv-01".into(),
            account: "root".into(),
            protocol: AccessProtocol::Ssh,
            expires_at: 1_800_000_060,
            max_session_secs: 3600,
            launch: None,
            rdp_file: None,
            supervised: false,
            isolated: false,
        };
        let body = serde_json::to_vec(&grant).unwrap();
        assert_eq!(AccessGrant::parse(&body).unwrap(), grant);
        let mut web = grant.clone();
        web.protocol = AccessProtocol::Web;
        web.launch = Some("https://abc.apps.example/.ostena/launch?code=x".into());
        assert_eq!(
            AccessGrant::parse(&serde_json::to_vec(&web).unwrap()).unwrap(),
            web
        );
        let edits: [fn(&mut AccessGrant); 6] = [
            |g| g.grant.push('A'),
            |g| g.grant.replace_range(..1, "+"),
            |g| g.max_session_secs = 0,
            |g| g.protocol = AccessProtocol::Web,
            |g| g.launch = Some("https://x/".into()),
            |g| {
                g.protocol = AccessProtocol::Web;
                g.launch = Some("http://x/".into());
            },
        ];
        for edit in edits {
            let mut bad = grant.clone();
            edit(&mut bad);
            assert!(AccessGrant::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
    }

    #[test]
    fn names_are_stable() {
        assert_eq!(Role::parse("admin"), Some(Role::Admin));
        assert_eq!(Role::parse("policy"), Some(Role::Policy));
        assert_eq!(Role::parse("audit"), Some(Role::Audit));
        for role in Role::ALL {
            assert_eq!(Role::parse(role.as_str()), Some(role));
            assert_eq!(
                serde_json::to_string(&role).unwrap(),
                format!("\"{}\"", role.as_str())
            );
        }
        assert_eq!(Role::parse("root"), None);
        assert_eq!(Channel::parse(Channel::Web.as_str()), Some(Channel::Web));
        assert_eq!(Channel::parse(Channel::Cli.as_str()), Some(Channel::Cli));
    }

    proptest::proptest! {
        #[test]
        fn fuzz_never_panics(data in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            fuzz(&data);
        }
    }
}
