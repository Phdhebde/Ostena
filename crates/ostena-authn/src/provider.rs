//! `OpenID` Connect, the side of the provider (ADR-0047): the authorization
//! request and the token request of the applications that trust Ostena,
//! their `private_key_jwt` assertions, and the tokens given to them.
//!
//! The profile is the one of RFC 9700, fixed:
//!
//! - the authorization code flow only (`response_type=code`), answered in
//!   the query of the redirection;
//! - PKCE with `S256`, whether it may be absent being decided by the caller
//!   for its client; `plain` does not exist here;
//! - request objects (`request`, `request_uri`) are refused;
//! - a client shows its secret in one way only per request.
//!
//! Parsing separates what is known before the client and its redirection
//! address are checked ([`Head`]), whose errors are shown to the person,
//! from the rest, whose errors go back to the application.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ostena_crypto::assertion::{Algorithm, PublicKey};
use ostena_crypto::assertion_signer::AssertionSigner;
use ostena_crypto::{CryptoError, constant_time_eq};
use serde_json::{Map, Value, json};

use crate::form;
use crate::jose::{Jwk, JwkSet, Jws};
use crate::json;
use crate::oidc::{BACKCHANNEL_LOGOUT_EVENT, pkce_challenge};

/// Longest query of an authorization request.
pub const MAX_REQUEST: usize = 8 * 1024;
/// Longest body of a token request.
pub const MAX_TOKEN_REQUEST: usize = 24 * 1024;
/// Longest client identifier.
pub const MAX_CLIENT_ID: usize = 128;
/// Longest `state`.
pub const MAX_STATE: usize = 2048;
/// Longest `nonce`.
pub const MAX_NONCE: usize = 512;
/// Longest redirection address.
pub const MAX_REDIRECT_URI: usize = 1024;
/// Longest secret, code or `jti` received.
const MAX_OPAQUE: usize = 256;
/// The latest `exp` of a client assertion, seconds from now.
pub const MAX_ASSERTION_SECS: u64 = 600;
/// The clock tolerance on a client assertion, seconds.
pub const SKEW_SECS: u64 = 60;
/// `client_assertion_type` of RFC 7523.
pub const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// The claims Ostena writes itself: no declared attribute may take their
/// place.
pub const RESERVED_CLAIMS: [&str; 17] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "auth_time",
    "nonce",
    "acr",
    "amr",
    "azp",
    "sid",
    "at_hash",
    "c_hash",
    "events",
    "cnf",
];

/// The error names of OAuth 2.0 and `OpenID` Connect sent to an
/// application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum OauthError {
    /// `invalid_request`.
    #[error("invalid_request")]
    InvalidRequest,
    /// `unsupported_response_type`.
    #[error("unsupported_response_type")]
    UnsupportedResponseType,
    /// `invalid_scope`: `openid` is missing.
    #[error("invalid_scope")]
    InvalidScope,
    /// `request_not_supported`.
    #[error("request_not_supported")]
    RequestNotSupported,
    /// `request_uri_not_supported`.
    #[error("request_uri_not_supported")]
    RequestUriNotSupported,
    /// `login_required`: `prompt=none`, where the portal must ask.
    #[error("login_required")]
    LoginRequired,
    /// `access_denied`.
    #[error("access_denied")]
    AccessDenied,
    /// `invalid_client`.
    #[error("invalid_client")]
    InvalidClient,
    /// `invalid_grant`.
    #[error("invalid_grant")]
    InvalidGrant,
    /// `unsupported_grant_type`.
    #[error("unsupported_grant_type")]
    UnsupportedGrantType,
    /// `invalid_token`.
    #[error("invalid_token")]
    InvalidToken,
    /// `temporarily_unavailable`.
    #[error("temporarily_unavailable")]
    Unavailable,
}

/// Printable ASCII, 1 to `max` bytes.
fn is_visible(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len()) && text.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// Optional text, refused when it is malformed.
fn optional(
    fields: &[(String, String)],
    name: &str,
    max: usize,
) -> Result<Option<String>, OauthError> {
    match form::get(fields, name) {
        None | Some("") => Ok(None),
        Some(v) if v.len() <= max && !v.chars().any(char::is_control) => Ok(Some(v.to_owned())),
        Some(_) => Err(OauthError::InvalidRequest),
    }
}

/// What an authorization request says of its client: checked against the
/// inventory before anything goes back to an address it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// `client_id`.
    pub client_id: String,
    /// `redirect_uri`.
    pub redirect_uri: String,
    fields: Vec<(String, String)>,
}

/// An authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    /// `state`, given back as it came.
    pub state: Option<String>,
    /// `nonce`, written in the ID token.
    pub nonce: Option<String>,
    /// `code_challenge` (`S256`), 43 characters; `None`: no PKCE.
    pub challenge: Option<String>,
    /// The oldest authentication admitted, seconds (`max_age`, 0 for
    /// `prompt=login`).
    pub max_age: Option<u64>,
}

impl Head {
    /// Reads the query of an authorization request.
    ///
    /// # Errors
    ///
    /// [`OauthError::InvalidRequest`]: nothing may be sent back.
    pub fn parse(query: &str) -> Result<Self, OauthError> {
        let fields = form::parse(query, MAX_REQUEST).map_err(|_| OauthError::InvalidRequest)?;
        let field = |name: &str, max: usize| {
            form::get(&fields, name)
                .filter(|v| is_visible(v, max))
                .map(str::to_owned)
                .ok_or(OauthError::InvalidRequest)
        };
        Ok(Self {
            client_id: field("client_id", MAX_CLIENT_ID)?,
            redirect_uri: field("redirect_uri", MAX_REDIRECT_URI)?,
            fields,
        })
    }

    /// `state`, for an error sent back; `None` when malformed.
    #[must_use]
    pub fn state(&self) -> Option<String> {
        optional(&self.fields, "state", MAX_STATE).ok().flatten()
    }

    /// The request, once its client and address are known.
    ///
    /// # Errors
    ///
    /// The error to send back to the application.
    pub fn request(&self, pkce_required: bool) -> Result<AuthorizationRequest, OauthError> {
        let get = |name: &str| form::get(&self.fields, name);
        if get("request").is_some() {
            return Err(OauthError::RequestNotSupported);
        }
        if get("request_uri").is_some() {
            return Err(OauthError::RequestUriNotSupported);
        }
        match get("response_type") {
            Some("code") => {}
            Some(_) => return Err(OauthError::UnsupportedResponseType),
            None => return Err(OauthError::InvalidRequest),
        }
        if get("response_mode").is_some_and(|m| m != "query") {
            return Err(OauthError::InvalidRequest);
        }
        if !get("scope").is_some_and(|s| s.split(' ').any(|s| s == "openid")) {
            return Err(OauthError::InvalidScope);
        }
        let challenge = match (get("code_challenge"), get("code_challenge_method")) {
            (None, None) if !pkce_required => None,
            (Some(challenge), Some("S256"))
                if URL_SAFE_NO_PAD
                    .decode(challenge)
                    .is_ok_and(|d| d.len() == 32) =>
            {
                Some(challenge.to_owned())
            }
            _ => return Err(OauthError::InvalidRequest),
        };
        let prompts: Vec<&str> = get("prompt").unwrap_or("").split(' ').collect();
        if prompts.contains(&"none") {
            return Err(if prompts.len() == 1 {
                OauthError::LoginRequired
            } else {
                OauthError::InvalidRequest
            });
        }
        let max_age = match get("max_age") {
            None | Some("") => None,
            Some(v) => Some(v.parse().map_err(|_| OauthError::InvalidRequest)?),
        };
        Ok(AuthorizationRequest {
            state: optional(&self.fields, "state", MAX_STATE)?,
            nonce: optional(&self.fields, "nonce", MAX_NONCE)?,
            challenge,
            max_age: if prompts.contains(&"login") {
                Some(0)
            } else {
                max_age
            },
        })
    }
}

/// The address that takes a code back to the application (RFC 9207: with
/// `iss`).
#[must_use]
pub fn code_location(redirect_uri: &str, code: &str, state: Option<&str>, issuer: &str) -> String {
    location(redirect_uri, ("code", code), state, issuer)
}

/// The address that takes an error back to the application.
#[must_use]
pub fn error_location(
    redirect_uri: &str,
    error: OauthError,
    state: Option<&str>,
    issuer: &str,
) -> String {
    location(redirect_uri, ("error", &error.to_string()), state, issuer)
}

fn location(redirect_uri: &str, first: (&str, &str), state: Option<&str>, issuer: &str) -> String {
    let mut fields = vec![first];
    if let Some(state) = state {
        fields.push(("state", state));
    }
    fields.push(("iss", issuer));
    form::url(redirect_uri, &fields)
}

/// How a client shows who it is.
#[derive(Clone, PartialEq, Eq)]
pub enum ClientProof {
    /// `client_secret_basic`: its secret, in the `Authorization` header.
    Basic(String),
    /// `client_secret_post`: its secret, in the form.
    Post(String),
    /// `private_key_jwt`: an assertion it signed.
    Jwt(String),
}

impl std::fmt::Debug for ClientProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Basic(_) => "ClientProof::Basic",
            Self::Post(_) => "ClientProof::Post",
            Self::Jwt(_) => "ClientProof::Jwt",
        })
    }
}

/// A token request, its client not checked yet.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenRequest {
    /// The client it names.
    pub client_id: String,
    /// Its proof.
    pub proof: ClientProof,
    /// The authorization code.
    pub code: String,
    /// `redirect_uri`, the one of the authorization request.
    pub redirect_uri: String,
    /// `code_verifier`, if any.
    pub verifier: Option<String>,
}

impl std::fmt::Debug for TokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenRequest")
            .field("client_id", &self.client_id)
            .field("proof", &self.proof)
            .finish_non_exhaustive()
    }
}

/// `Basic` credentials (RFC 6749, section 2.3.1): both parts form-encoded.
fn basic(header: &str) -> Option<(String, String)> {
    let (scheme, value) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let bytes = STANDARD.decode(value.trim()).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let (id, secret) = text.split_once(':')?;
    let one = |part: &str| {
        form::parse(&format!("v={part}"), MAX_REQUEST)
            .ok()
            .and_then(|f| form::get(&f, "v").map(str::to_owned))
    };
    Some((one(id)?, one(secret)?))
}

impl TokenRequest {
    /// Reads the form `body` and the `Authorization` header of a token
    /// request.
    ///
    /// # Errors
    ///
    /// The error to answer.
    pub fn parse(body: &str, authorization: Option<&str>) -> Result<Self, OauthError> {
        let fields =
            form::parse(body, MAX_TOKEN_REQUEST).map_err(|_| OauthError::InvalidRequest)?;
        let get = |name: &str| form::get(&fields, name);
        match get("grant_type") {
            Some("authorization_code") => {}
            Some(_) => return Err(OauthError::UnsupportedGrantType),
            None => return Err(OauthError::InvalidRequest),
        }
        let named = optional(&fields, "client_id", MAX_CLIENT_ID)?;
        let (client_id, proof) = match (
            authorization,
            get("client_secret"),
            get("client_assertion"),
            get("client_assertion_type"),
        ) {
            (Some(header), None, None, None) => {
                let (id, secret) = basic(header).ok_or(OauthError::InvalidClient)?;
                (id, ClientProof::Basic(secret))
            }
            (None, Some(secret), None, None) => (
                named.clone().ok_or(OauthError::InvalidClient)?,
                ClientProof::Post(secret.to_owned()),
            ),
            (None, None, Some(token), Some(JWT_BEARER)) => (
                client_of(token).ok_or(OauthError::InvalidClient)?,
                ClientProof::Jwt(token.to_owned()),
            ),
            (None, None, None, None) => return Err(OauthError::InvalidClient),
            _ => return Err(OauthError::InvalidRequest),
        };
        if !is_visible(&client_id, MAX_CLIENT_ID) || named.is_some_and(|n| n != client_id) {
            return Err(OauthError::InvalidClient);
        }
        let field = |name: &str, max: usize| {
            get(name)
                .filter(|v| is_visible(v, max))
                .map(str::to_owned)
                .ok_or(OauthError::InvalidRequest)
        };
        Ok(Self {
            client_id,
            proof,
            code: field("code", MAX_OPAQUE)?,
            redirect_uri: field("redirect_uri", MAX_REDIRECT_URI)?,
            verifier: optional(&fields, "code_verifier", MAX_OPAQUE)?,
        })
    }
}

/// Whether `verifier` is the one of `challenge` (RFC 7636, `S256`). Both
/// must be there, or neither.
#[must_use]
pub fn verifier_fits(challenge: Option<&str>, verifier: Option<&str>) -> bool {
    match (challenge, verifier) {
        (None, None) => true,
        (Some(challenge), Some(verifier)) => {
            (43..=128).contains(&verifier.len())
                && verifier
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                && constant_time_eq(pkce_challenge(verifier).as_bytes(), challenge.as_bytes())
        }
        _ => false,
    }
}

/// The client an assertion names, its signature not verified.
fn client_of(token: &str) -> Option<String> {
    let jws = Jws::parse(token).ok()?;
    let claims = json::object(jws.claimed_payload())?;
    json::string(&claims, "sub").map(str::to_owned)
}

/// An accepted client assertion: what makes it single use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientAssertion {
    /// `jti`.
    pub jti: String,
    /// When it can be forgotten, Unix seconds.
    pub forget_at: u64,
}

/// Checks a `private_key_jwt` assertion (RFC 7523): signed in `ES256` by
/// `key`, `iss` and `sub` the client, `aud` one of `audiences` alone, a
/// `jti`, and `exp` within [`MAX_ASSERTION_SECS`].
///
/// # Errors
///
/// [`OauthError::InvalidClient`].
pub fn check_client_assertion(
    token: &str,
    key: &PublicKey,
    client_id: &str,
    audiences: &[&str],
    now: u64,
) -> Result<ClientAssertion, OauthError> {
    let bad = OauthError::InvalidClient;
    let jws = Jws::parse(token).map_err(|_| bad)?;
    let keys = JwkSet::new(vec![Jwk {
        // One key per client: the identifier it gives does not choose.
        kid: jws.kid().map(str::to_owned),
        alg: Some(Algorithm::Es256),
        key: key.clone(),
    }]);
    let (_, payload) = jws.verify(&keys, &[Algorithm::Es256]).map_err(|_| bad)?;
    let claims = json::object(payload).ok_or(bad)?;
    let text = |name: &str| json::string(&claims, name);
    if text("iss") != Some(client_id) || text("sub") != Some(client_id) {
        return Err(bad);
    }
    let audience = match claims.get("aud") {
        Some(Value::String(one)) => Some(one.as_str()),
        Some(Value::Array(list)) if list.len() == 1 => list[0].as_str(),
        _ => None,
    };
    if !audience.is_some_and(|a| audiences.contains(&a)) {
        return Err(bad);
    }
    let number = |name: &str| match claims.get(name) {
        None => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or(bad),
    };
    let exp = number("exp")?.ok_or(bad)?;
    let latest = now.saturating_add(SKEW_SECS);
    if exp.saturating_add(SKEW_SECS) <= now
        || exp > latest.saturating_add(MAX_ASSERTION_SECS)
        || number("nbf")?.is_some_and(|n| n > latest)
        || number("iat")?.is_some_and(|n| n > latest)
    {
        return Err(bad);
    }
    let jti = text("jti")
        .filter(|j| is_visible(j, MAX_OPAQUE))
        .ok_or(bad)?;
    Ok(ClientAssertion {
        jti: jti.to_owned(),
        forget_at: exp.saturating_add(SKEW_SECS),
    })
}

/// The compact JWS of `claims` signed by `signer`.
fn compact(
    signer: &AssertionSigner,
    typ: &str,
    claims: &Map<String, Value>,
) -> Result<String, CryptoError> {
    let header = json!({"alg": signer.algorithm().jose(), "kid": signer.kid(), "typ": typ});
    let mut out = URL_SAFE_NO_PAD.encode(header.to_string());
    out.push('.');
    URL_SAFE_NO_PAD.encode_string(Value::Object(claims.clone()).to_string(), &mut out);
    let signature = signer.sign(out.as_bytes())?;
    out.push('.');
    URL_SAFE_NO_PAD.encode_string(signature, &mut out);
    Ok(out)
}

/// What an ID token says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdClaims<'a> {
    /// `iss`.
    pub issuer: &'a str,
    /// `sub`: the account on the application.
    pub subject: &'a str,
    /// `aud`: the client.
    pub client_id: &'a str,
    /// `iat`.
    pub issued_at: u64,
    /// `exp`.
    pub expires_at: u64,
    /// `auth_time`: the authentication on Ostena.
    pub auth_time: u64,
    /// `nonce`, if the request had one.
    pub nonce: Option<&'a str>,
    /// `amr` (RFC 8176).
    pub amr: &'a [&'a str],
    /// `sid`: what a logout names.
    pub sid: &'a str,
    /// The attributes declared for the application.
    pub attributes: &'a [(String, String)],
}

/// `attributes` as claims; the reserved ones are left out.
#[must_use]
pub fn attribute_claims(attributes: &[(String, String)]) -> Map<String, Value> {
    let mut out: Map<String, Value> = Map::new();
    for (name, value) in attributes {
        if RESERVED_CLAIMS.contains(&name.as_str()) {
            continue;
        }
        // An attribute declared twice is a list (`groups`).
        match out.get_mut(name) {
            None => {
                out.insert(name.clone(), json!(value));
            }
            Some(Value::Array(list)) => list.push(json!(value)),
            Some(one) => *one = json!([one.clone(), value]),
        }
    }
    out
}

/// The ID token of `claims`.
///
/// # Errors
///
/// [`CryptoError::Signing`].
pub fn id_token(signer: &AssertionSigner, claims: &IdClaims<'_>) -> Result<String, CryptoError> {
    let mut map = attribute_claims(claims.attributes);
    for (name, value) in [
        ("iss", json!(claims.issuer)),
        ("sub", json!(claims.subject)),
        ("aud", json!(claims.client_id)),
        ("iat", json!(claims.issued_at)),
        ("exp", json!(claims.expires_at)),
        ("auth_time", json!(claims.auth_time)),
        ("amr", json!(claims.amr)),
        ("sid", json!(claims.sid)),
    ] {
        map.insert(name.to_owned(), value);
    }
    if let Some(nonce) = claims.nonce {
        map.insert("nonce".to_owned(), json!(nonce));
    }
    compact(signer, "JWT", &map)
}

/// The logout token (Back-Channel Logout 1.0) of the session `sid` of
/// `subject`, valid two minutes.
///
/// # Errors
///
/// [`CryptoError::Signing`].
pub fn logout_token(
    signer: &AssertionSigner,
    (issuer, client_id): (&str, &str),
    (subject, sid): (&str, &str),
    jti: &str,
    now: u64,
) -> Result<String, CryptoError> {
    let claims = json!({
        "iss": issuer,
        "sub": subject,
        "aud": client_id,
        "iat": now,
        "exp": now.saturating_add(120),
        "jti": jti,
        "sid": sid,
        "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
    });
    let Value::Object(claims) = claims else {
        return Err(CryptoError::Signing);
    };
    compact(signer, "logout+jwt", &claims)
}

/// The JWK set of `signers`.
#[must_use]
pub fn jwks<'a>(signers: impl Iterator<Item = &'a AssertionSigner>) -> String {
    let keys: Vec<String> = signers.map(AssertionSigner::jwk).collect();
    format!(r#"{{"keys":[{}]}}"#, keys.join(","))
}

/// The addresses of a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints<'a> {
    /// The issuer.
    pub issuer: &'a str,
    /// Where a browser asks for an authorization.
    pub authorization: &'a str,
    /// Where a server exchanges a code.
    pub token: &'a str,
    /// Where a server reads the attributes again.
    pub userinfo: &'a str,
    /// The JWK set.
    pub keys: &'a str,
}

/// The discovery document (`/.well-known/openid-configuration`); `rs256`
/// when an application may be given RSA.
#[must_use]
pub fn discovery(endpoints: &Endpoints<'_>, rs256: bool) -> String {
    let algorithms: &[&str] = if rs256 {
        &["ES256", "RS256"]
    } else {
        &["ES256"]
    };
    json!({
        "issuer": endpoints.issuer,
        "authorization_endpoint": endpoints.authorization,
        "token_endpoint": endpoints.token,
        "userinfo_endpoint": endpoints.userinfo,
        "jwks_uri": endpoints.keys,
        "scopes_supported": ["openid"],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": algorithms,
        "token_endpoint_auth_methods_supported":
            ["client_secret_basic", "client_secret_post", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use ostena_crypto::assertion::testing::IssuerKey;
    use ostena_crypto::p256::SigningKey;

    use super::*;
    use crate::jose::testing::sign;
    use crate::oidc::{Rules, validate_id_token, validate_logout_token};

    const NOW: u64 = 1_800_000_000;
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    fn query(extra: &str) -> String {
        format!(
            "client_id=app&redirect_uri=https%3A%2F%2Fapp.test%2Fcb&response_type=code\
             &scope=openid%20profile&state=s%26t&nonce=n1{extra}"
        )
    }

    fn pkce() -> String {
        format!("&code_challenge={CHALLENGE}&code_challenge_method=S256")
    }

    #[test]
    fn a_request_is_read_and_answered() {
        let head = Head::parse(&query(&pkce())).unwrap();
        assert_eq!(head.client_id, "app");
        assert_eq!(head.redirect_uri, "https://app.test/cb");
        let request = head.request(true).unwrap();
        assert_eq!(request.state.as_deref(), Some("s&t"));
        assert_eq!(request.nonce.as_deref(), Some("n1"));
        assert_eq!(request.challenge.as_deref(), Some(CHALLENGE));
        assert_eq!(request.max_age, None);
        assert_eq!(
            code_location(
                "https://app.test/cb?a=1",
                "c",
                Some("s&t"),
                "https://b.test"
            ),
            "https://app.test/cb?a=1&code=c&state=s%26t&iss=https%3A%2F%2Fb.test"
        );
        assert_eq!(
            error_location(
                "https://app.test/cb",
                OauthError::AccessDenied,
                None,
                "https://b"
            ),
            "https://app.test/cb?error=access_denied&iss=https%3A%2F%2Fb"
        );
    }

    #[test]
    fn what_the_profile_does_not_admit_is_refused() {
        let refused = |extra: &str| {
            Head::parse(&query(&(pkce() + extra)))
                .and_then(|h| h.request(true))
                .unwrap_err()
        };
        assert_eq!(refused("&request=x"), OauthError::RequestNotSupported);
        assert_eq!(
            refused("&request_uri=https://x"),
            OauthError::RequestUriNotSupported
        );
        assert_eq!(refused("&prompt=none"), OauthError::LoginRequired);
        assert_eq!(refused("&prompt=none%20login"), OauthError::InvalidRequest);
        assert_eq!(refused("&max_age=-1"), OauthError::InvalidRequest);
        assert_eq!(
            refused("&response_mode=fragment"),
            OauthError::InvalidRequest
        );
        // A parameter twice.
        assert_eq!(refused("&client_id=other"), OauthError::InvalidRequest);
        // PKCE absent, plain, or without its method.
        for extra in [
            String::new(),
            format!("&code_challenge={CHALLENGE}"),
            format!("&code_challenge={CHALLENGE}&code_challenge_method=plain"),
            "&code_challenge=short&code_challenge_method=S256".to_owned(),
        ] {
            assert_eq!(
                Head::parse(&query(&extra)).unwrap().request(true),
                Err(OauthError::InvalidRequest),
                "{extra}"
            );
        }
        // The exception only covers a request without PKCE at all.
        let bare = Head::parse(&query("")).unwrap().request(false).unwrap();
        assert_eq!(bare.challenge, None);
        assert!(
            Head::parse(&query("&code_challenge_method=S256"))
                .unwrap()
                .request(false)
                .is_err()
        );
        for (from, to, error) in [
            ("=code&", "=token&", OauthError::UnsupportedResponseType),
            ("openid", "profile2", OauthError::InvalidScope),
        ] {
            let text = query(&pkce()).replacen(from, to, 1);
            assert_eq!(Head::parse(&text).unwrap().request(true), Err(error));
        }
        assert!(Head::parse("client_id=app").is_err());
    }

    #[test]
    fn login_asks_for_a_new_authentication() {
        for (extra, age) in [
            ("&prompt=login", Some(0)),
            ("&prompt=login&max_age=300", Some(0)),
            ("&prompt=consent&max_age=300", Some(300)),
            ("&prompt=select_account", None),
        ] {
            let head = Head::parse(&query(&(pkce() + extra))).unwrap();
            assert_eq!(head.request(true).unwrap().max_age, age, "{extra}");
        }
    }

    const TOKEN: &str = "grant_type=authorization_code&code=abc&redirect_uri=https://app.test/cb";

    #[test]
    fn a_client_shows_who_it_is_in_one_way() {
        // RFC 6749: both parts of `Basic` are form-encoded.
        let header = format!("Basic {}", STANDARD.encode("a%3Ab:p%2Bq"));
        let basic = TokenRequest::parse(TOKEN, Some(&header)).unwrap();
        assert_eq!(basic.client_id, "a:b");
        assert_eq!(basic.proof, ClientProof::Basic("p+q".into()));
        assert!(!format!("{basic:?}").contains("p+q"));
        let post =
            TokenRequest::parse(&format!("{TOKEN}&client_id=app&client_secret=s"), None).unwrap();
        assert_eq!(post.proof, ClientProof::Post("s".into()));
        for (body, header, error) in [
            (TOKEN.to_owned(), None, OauthError::InvalidClient),
            (
                format!("{TOKEN}&client_id=app&client_secret=s"),
                Some(header.as_str()),
                OauthError::InvalidRequest,
            ),
            (
                format!("{TOKEN}&client_id=app"),
                Some(header.as_str()),
                OauthError::InvalidClient,
            ),
            (
                TOKEN.replace("authorization_code", "refresh_token"),
                Some(header.as_str()),
                OauthError::UnsupportedGrantType,
            ),
            (
                format!("{TOKEN}&client_assertion=x&client_assertion_type=y"),
                None,
                OauthError::InvalidRequest,
            ),
        ] {
            assert_eq!(TokenRequest::parse(&body, header), Err(error), "{body}");
        }
    }

    #[test]
    fn pkce_binds_the_code_to_who_asked() {
        assert!(verifier_fits(Some(CHALLENGE), Some(VERIFIER)));
        assert!(verifier_fits(None, None));
        assert!(!verifier_fits(Some(CHALLENGE), None));
        // A verifier sent for a request without PKCE: a downgrade (RFC 9700).
        assert!(!verifier_fits(None, Some(VERIFIER)));
        assert!(!verifier_fits(
            Some(CHALLENGE),
            Some(&VERIFIER.replace('d', "e"))
        ));
        assert!(!verifier_fits(Some(CHALLENGE), Some("short")));
    }

    fn assertion(key: &IssuerKey, claims: &Value) -> String {
        sign(key, Algorithm::Es256, Some("k"), &claims.to_string())
    }

    #[test]
    fn a_client_assertion_is_checked() {
        let key = IssuerKey::p256();
        let good = json!({"iss": "app", "sub": "app", "aud": "https://b/token",
                          "exp": NOW + 60, "jti": "j1"});
        let check = |token: &str| {
            check_client_assertion(
                token,
                &key.public(),
                "app",
                &["https://b", "https://b/token"],
                NOW,
            )
        };
        let token = assertion(&key, &good);
        assert_eq!(
            check(&token).unwrap(),
            ClientAssertion {
                jti: "j1".into(),
                forget_at: NOW + 120
            }
        );
        let body = format!(
            "{TOKEN}&client_assertion_type={}&client_assertion={token}",
            JWT_BEARER.replace(':', "%3A")
        );
        assert_eq!(TokenRequest::parse(&body, None).unwrap().client_id, "app");
        for (name, value) in [
            ("iss", json!("other")),
            ("sub", json!("other")),
            ("aud", json!("https://other")),
            ("aud", json!(["https://b", "https://other"])),
            ("exp", json!(NOW - 60)),
            ("exp", json!(NOW + 3600)),
            ("exp", Value::Null),
            ("iat", json!(NOW + 600)),
            ("jti", Value::Null),
            ("jti", json!("")),
        ] {
            let mut bad = good.clone();
            bad[name] = value.clone();
            assert!(check(&assertion(&key, &bad)).is_err(), "{name} {value}");
        }
        assert!(check(&assertion(&IssuerKey::p256(), &good)).is_err());
        let rsa = sign(&IssuerKey::rsa(), Algorithm::Rs256, None, &good.to_string());
        assert!(check(&rsa).is_err());
    }

    fn signer() -> AssertionSigner {
        AssertionSigner::from_p256(SigningKey::generate().unwrap().0).unwrap()
    }

    fn rules() -> Rules<'static> {
        Rules {
            issuer: "https://b.test",
            client_id: "app",
            algorithms: &[Algorithm::Es256],
            skew_secs: 0,
            max_age_secs: Some(60),
            username_claim: "preferred_username",
            groups_claim: Some("groups"),
        }
    }

    #[test]
    fn the_tokens_are_those_a_client_accepts() {
        let signer = signer();
        let keys = JwkSet::parse(jwks([&signer].into_iter()).as_bytes()).unwrap();
        let attributes = [
            ("groups", "admins"),
            ("groups", "ops"),
            ("preferred_username", "admin-net"),
            ("sub", "root"),
        ]
        .map(|(n, v)| (n.to_owned(), v.to_owned()));
        let token = id_token(
            &signer,
            &IdClaims {
                issuer: "https://b.test",
                subject: "admin-net",
                client_id: "app",
                issued_at: NOW,
                expires_at: NOW + 300,
                auth_time: NOW - 30,
                nonce: Some("n1"),
                amr: &["pwd", "otp", "mfa"],
                sid: "s1",
                attributes: &attributes,
            },
        )
        .unwrap();
        let read = validate_id_token(&token, &keys, &rules(), "n1", NOW + 1).unwrap();
        // A declared attribute never takes the place of a claim.
        assert_eq!(read.subject, "admin-net");
        assert_eq!(read.username.as_deref(), Some("admin-net"));
        assert_eq!(read.groups, ["admins", "ops"]);
        assert_eq!(read.amr, ["pwd", "otp", "mfa"]);
        assert_eq!(read.sid.as_deref(), Some("s1"));
        assert!(validate_id_token(&token, &keys, &rules(), "n1", NOW + 301).is_err());

        let logout = logout_token(
            &signer,
            ("https://b.test", "app"),
            ("admin-net", "s1"),
            "j",
            NOW,
        )
        .unwrap();
        let read = validate_logout_token(&logout, &keys, &rules(), NOW).unwrap();
        assert_eq!(read.sid.as_deref(), Some("s1"));
        // Neither is taken for the other.
        assert!(validate_id_token(&logout, &keys, &rules(), "n1", NOW).is_err());
        assert!(validate_logout_token(&token, &keys, &rules(), NOW).is_err());
    }

    #[test]
    fn the_discovery_tells_the_profile() {
        let endpoints = Endpoints {
            issuer: "https://b.test",
            authorization: "https://p.test/a",
            token: "https://b.test/t",
            userinfo: "https://b.test/u",
            keys: "https://b.test/k",
        };
        let document = |rsa| json::object(discovery(&endpoints, rsa).as_bytes()).unwrap();
        assert_eq!(
            document(false)["id_token_signing_alg_values_supported"],
            json!(["ES256"])
        );
        assert_eq!(
            document(true)["id_token_signing_alg_values_supported"],
            json!(["ES256", "RS256"])
        );
        assert_eq!(
            document(false)["code_challenge_methods_supported"],
            json!(["S256"])
        );
    }

    proptest::proptest! {
        #[test]
        fn what_goes_back_is_what_came(state in "[^\\p{Cc}]{1,64}", code in "[A-Za-z0-9_-]{43}") {
            let query = query(&pkce()).replace("state=s%26t", &form::body(&[("state", &state)]));
            let request = Head::parse(&query).unwrap().request(true).unwrap();
            proptest::prop_assert_eq!(request.state.as_deref(), Some(state.as_str()));
            let back = code_location("https://app.test/cb", &code, Some(&state), "https://b.test");
            let (_, sent) = back.split_once('?').unwrap();
            let fields = form::parse(sent, MAX_REQUEST).unwrap();
            proptest::prop_assert_eq!(form::get(&fields, "state"), Some(state.as_str()));
            proptest::prop_assert_eq!(form::get(&fields, "code"), Some(code.as_str()));
        }

        #[test]
        fn nothing_received_panics(text in ".{0,200}") {
            crate::fuzz::provider(text.as_bytes());
        }
    }
}
