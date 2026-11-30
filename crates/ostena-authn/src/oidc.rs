//! `OpenID` Connect: the checks of an ID token (Core 1.0, § 3.1.3.7), of a
//! back-channel logout token (Back-Channel Logout 1.0, § 2.6), the token
//! response, and PKCE (RFC 7636, `S256` only).
//!
//! An ID token is accepted only if, in this order:
//!
//! 1. it is a compact JWS whose algorithm the provider admits, signed by a
//!    key of the provider's JWK set ([`crate::jose`]);
//! 2. `typ`, if present, is `JWT` (a logout token must say
//!    `logout+jwt` or nothing);
//! 3. `iss` is exactly the configured issuer;
//! 4. `aud` (a string or an array) holds the client identifier; with more
//!    than one audience, `azp` must be present and be the client;
//!    otherwise `azp`, if present, must be the client too;
//! 5. `exp` is in the future and `iat` not in the future, both within the
//!    clock tolerance; `iat` is at most [`MAX_TOKEN_AGE`] old; `nbf`, if
//!    present, is past;
//! 6. `nonce` is exactly the nonce of the flow;
//! 7. `sub` is present, 1 to 255 bytes, without control characters;
//! 8. with a `max_age`, `auth_time` is present and recent enough.
//!
//! The claims the core uses are then read: the login name (a configured
//! claim), the display name, the groups (a configured claim, an array of
//! strings), `acr`, `amr`, `sid`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_crypto::assertion::Algorithm;
use serde_json::{Map, Value};

use crate::jose::{JoseError, JwkSet, Jws};
use crate::json;

/// Oldest `iat` accepted, seconds: an ID token is used right after it is
/// issued.
pub const MAX_TOKEN_AGE: u64 = 600;
/// Largest token response.
pub const MAX_TOKEN_RESPONSE: usize = 64 * 1024;
/// Most groups read from a token.
pub const MAX_GROUPS: usize = 512;
/// The event of a back-channel logout token.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Why a token is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OidcError {
    /// The JWS or its signature.
    #[error(transparent)]
    Jose(#[from] JoseError),
    /// The payload is not a JSON object, or a claim has the wrong type.
    #[error("revendications du jeton mal formées")]
    Malformed,
    /// `typ` is not the one expected.
    #[error("type de jeton inattendu")]
    Type,
    /// `iss` is not the issuer.
    #[error("émetteur inattendu")]
    Issuer,
    /// `aud` or `azp` do not designate the client.
    #[error("audience inattendue")]
    Audience,
    /// Expired, issued in the future or too long ago, not yet valid.
    #[error("jeton hors de sa période de validité")]
    Time,
    /// `nonce` absent or not the one of the flow (or present in a logout
    /// token).
    #[error("nonce inattendu")]
    Nonce,
    /// `sub` absent or invalid; a logout token without `sub` nor `sid`.
    #[error("sujet absent ou invalide")]
    Subject,
    /// `auth_time` absent or too old for `max_age`.
    #[error("authentification trop ancienne")]
    AuthTime,
    /// A logout token without its event or its `jti`.
    #[error("jeton de déconnexion invalide")]
    Logout,
    /// The token response holds no ID token, or an error.
    #[error("réponse du point de jeton invalide")]
    TokenResponse,
}

/// What the checks of a provider need.
#[derive(Debug, Clone)]
pub struct Rules<'a> {
    /// The exact issuer (`iss`).
    pub issuer: &'a str,
    /// The client identifier (`aud`, `azp`).
    pub client_id: &'a str,
    /// The admitted algorithms.
    pub algorithms: &'a [Algorithm],
    /// The clock tolerance, seconds.
    pub skew_secs: u64,
    /// The largest age of the authentication, if the flow asked one.
    pub max_age_secs: Option<u64>,
    /// The claim of the login name (`preferred_username`, `upn`, `email`…).
    pub username_claim: &'a str,
    /// The claim of the groups, if any.
    pub groups_claim: Option<&'a str>,
}

/// The claims of an accepted ID token that the core uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdToken {
    /// The algorithm that signed it.
    pub algorithm: Algorithm,
    /// `sub`: the stable identifier at the provider.
    pub subject: String,
    /// The login name claim, if present (a string).
    pub username: Option<String>,
    /// `name`, if present.
    pub display_name: Option<String>,
    /// The groups claim (an array of strings; absent: empty).
    pub groups: Vec<String>,
    /// `acr`, if present.
    pub acr: Option<String>,
    /// `amr`, if present.
    pub amr: Vec<String>,
    /// `sid`, if present.
    pub sid: Option<String>,
    /// `auth_time`, if present.
    pub auth_time: Option<u64>,
    /// `exp`.
    pub expires_at: u64,
}

/// The claims of an accepted logout token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutToken {
    /// `sub`, if present.
    pub subject: Option<String>,
    /// `sid`, if present.
    pub sid: Option<String>,
    /// `jti`, to be checked against replay.
    pub jti: String,
    /// `iat`.
    pub issued_at: u64,
}

fn is_text(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && !s.chars().any(char::is_control)
}

/// An optional string claim: absent, or a valid string.
fn optional_text(
    map: &Map<String, Value>,
    name: &str,
    max: usize,
) -> Result<Option<String>, OidcError> {
    match map.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if is_text(s, max) => Ok(Some(s.clone())),
        Some(_) => Err(OidcError::Malformed),
    }
}

/// An optional array of strings (a single string is taken as one item).
fn string_list(map: &Map<String, Value>, name: &str) -> Result<Vec<String>, OidcError> {
    match map.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) if is_text(s, 256) => Ok(vec![s.clone()]),
        Some(Value::Array(items)) if items.len() <= MAX_GROUPS => items
            .iter()
            .map(|v| match v {
                Value::String(s) if is_text(s, 256) => Ok(s.clone()),
                _ => Err(OidcError::Malformed),
            })
            .collect(),
        Some(_) => Err(OidcError::Malformed),
    }
}

/// Verifies the signature and returns the claims.
fn verified(
    token: &str,
    keys: &JwkSet,
    rules: &Rules<'_>,
    typ: &[&str],
) -> Result<(Algorithm, Map<String, Value>), OidcError> {
    let jws = Jws::parse(token)?;
    let (algorithm, payload) = jws.verify(keys, rules.algorithms)?;
    if jws
        .typ()
        .is_some_and(|t| !typ.iter().any(|x| x.eq_ignore_ascii_case(t)))
    {
        return Err(OidcError::Type);
    }
    let claims = json::object(payload).ok_or(OidcError::Malformed)?;
    Ok((algorithm, claims))
}

/// `iss` and `aud` (with `azp`).
fn issuer_audience(claims: &Map<String, Value>, rules: &Rules<'_>) -> Result<(), OidcError> {
    if json::string(claims, "iss") != Some(rules.issuer) {
        return Err(OidcError::Issuer);
    }
    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(list)) => list
            .iter()
            .map(|v| v.as_str().ok_or(OidcError::Malformed))
            .collect::<Result<_, _>>()?,
        _ => return Err(OidcError::Audience),
    };
    if !audiences.contains(&rules.client_id) {
        return Err(OidcError::Audience);
    }
    match (claims.get("azp"), audiences.len()) {
        (None, 1) => Ok(()),
        (Some(Value::String(azp)), _) if azp == rules.client_id => Ok(()),
        _ => Err(OidcError::Audience),
    }
}

/// `iat` (required), `exp` (required for an ID token), `nbf`.
fn times(
    claims: &Map<String, Value>,
    rules: &Rules<'_>,
    now: u64,
    exp_required: bool,
) -> Result<(u64, Option<u64>), OidcError> {
    let skew = rules.skew_secs;
    let number = |name: &str| -> Result<Option<u64>, OidcError> {
        match claims.get(name) {
            None => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or(OidcError::Malformed),
        }
    };
    let iat = number("iat")?.ok_or(OidcError::Time)?;
    let exp = number("exp")?;
    if exp_required && exp.is_none() {
        return Err(OidcError::Time);
    }
    let too_old = iat.saturating_add(MAX_TOKEN_AGE).saturating_add(skew) < now;
    let future = iat > now.saturating_add(skew);
    let expired = exp.is_some_and(|e| e.saturating_add(skew) <= now);
    let early = number("nbf")?.is_some_and(|n| n > now.saturating_add(skew));
    if too_old || future || expired || early {
        return Err(OidcError::Time);
    }
    Ok((iat, exp))
}

/// Checks an ID token against `keys`, `rules`, the `nonce` of the flow and
/// the time `now` (Unix seconds).
///
/// # Errors
///
/// [`OidcError`]: the first check that fails.
pub fn validate_id_token(
    token: &str,
    keys: &JwkSet,
    rules: &Rules<'_>,
    nonce: &str,
    now: u64,
) -> Result<IdToken, OidcError> {
    let (algorithm, claims) = verified(token, keys, rules, &["JWT"])?;
    issuer_audience(&claims, rules)?;
    let (_, exp) = times(&claims, rules, now, true)?;
    let presented = json::string(&claims, "nonce").ok_or(OidcError::Nonce)?;
    if !ostena_crypto::constant_time_eq(presented.as_bytes(), nonce.as_bytes()) {
        return Err(OidcError::Nonce);
    }
    let subject = match json::string(&claims, "sub") {
        Some(s) if is_text(s, 255) => s.to_owned(),
        _ => return Err(OidcError::Subject),
    };
    let auth_time = match claims.get("auth_time") {
        None => None,
        Some(v) => Some(v.as_u64().ok_or(OidcError::Malformed)?),
    };
    if let Some(max_age) = rules.max_age_secs {
        let recent = auth_time
            .is_some_and(|t| t.saturating_add(max_age).saturating_add(rules.skew_secs) >= now);
        if !recent {
            return Err(OidcError::AuthTime);
        }
    }
    Ok(IdToken {
        algorithm,
        subject,
        username: optional_text(&claims, rules.username_claim, 256)?,
        display_name: optional_text(&claims, "name", 256)?,
        groups: match rules.groups_claim {
            Some(claim) => string_list(&claims, claim)?,
            None => Vec::new(),
        },
        acr: optional_text(&claims, "acr", 256)?,
        amr: string_list(&claims, "amr")?,
        sid: optional_text(&claims, "sid", 256)?,
        auth_time,
        expires_at: exp.unwrap_or(0),
    })
}

/// Checks a back-channel logout token (Back-Channel Logout 1.0, § 2.6):
/// signature, `typ`, `iss`, `aud`, `iat`, the logout event, `jti`, `sub`
/// or `sid`, and no `nonce`.
///
/// # Errors
///
/// [`OidcError`].
pub fn validate_logout_token(
    token: &str,
    keys: &JwkSet,
    rules: &Rules<'_>,
    now: u64,
) -> Result<LogoutToken, OidcError> {
    let (_, claims) = verified(token, keys, rules, &["logout+jwt", "JWT"])?;
    issuer_audience(&claims, rules)?;
    let (issued_at, _) = times(&claims, rules, now, false)?;
    if claims.contains_key("nonce") {
        return Err(OidcError::Nonce);
    }
    let event = matches!(
        claims.get("events"),
        Some(Value::Object(events))
            if matches!(events.get(BACKCHANNEL_LOGOUT_EVENT), Some(Value::Object(_)))
    );
    let jti = optional_text(&claims, "jti", 256)?;
    let (true, Some(jti)) = (event, jti) else {
        return Err(OidcError::Logout);
    };
    let subject = optional_text(&claims, "sub", 255)?;
    let sid = optional_text(&claims, "sid", 256)?;
    if subject.is_none() && sid.is_none() {
        return Err(OidcError::Subject);
    }
    Ok(LogoutToken {
        subject,
        sid,
        jti,
        issued_at,
    })
}

/// The ID token of a token response (`application/json`, RFC 6749
/// § 5.1). The access and refresh tokens are not kept.
///
/// # Errors
///
/// [`OidcError::TokenResponse`].
pub fn id_token_of_response(body: &[u8]) -> Result<String, OidcError> {
    if body.len() > MAX_TOKEN_RESPONSE {
        return Err(OidcError::TokenResponse);
    }
    let map = json::object(body).ok_or(OidcError::TokenResponse)?;
    let bearer = json::string(&map, "token_type").is_some_and(|t| t.eq_ignore_ascii_case("bearer"));
    match (bearer, json::string(&map, "id_token")) {
        (true, Some(token)) => Ok(token.to_owned()),
        _ => Err(OidcError::TokenResponse),
    }
}

/// The `error` of an error answer of the token endpoint, if any, for the
/// logs (a short printable code only).
pub fn token_error(body: &[u8]) -> Option<String> {
    let map = json::object(body)?;
    json::string(&map, "error")
        .filter(|e| is_text(e, 64) && e.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_owned)
}

/// The PKCE `S256` challenge of `verifier`.
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(ostena_crypto::sha256::digest(verifier.as_bytes()))
}

#[cfg(test)]
mod tests {
    use ostena_crypto::assertion::testing::IssuerKey;

    use super::*;
    use crate::jose::testing::{jwks, sign};

    const NOW: u64 = 1_800_000_000;

    fn rules(algorithms: &[Algorithm]) -> Rules<'_> {
        Rules {
            issuer: "https://idp.test/realm",
            client_id: "ostena",
            algorithms,
            skew_secs: 60,
            max_age_secs: None,
            username_claim: "preferred_username",
            groups_claim: Some("groups"),
        }
    }

    fn claims(extra: &str) -> String {
        format!(
            r#"{{"iss":"https://idp.test/realm","aud":"ostena","sub":"248289761001",
                "iat":{},"exp":{},"nonce":"n-0S6_WzA2Mj","preferred_username":"jdupont",
                "name":"Jean Dupont","groups":["admins","rdp"],"acr":"urn:mfa",
                "amr":["pwd","otp"],"sid":"s1","auth_time":{}{extra}}}"#,
            NOW - 5,
            NOW + 300,
            NOW - 10
        )
    }

    struct Idp {
        key: IssuerKey,
        set: JwkSet,
    }

    impl Idp {
        fn new() -> Self {
            let key = IssuerKey::p256();
            let set = JwkSet::parse(jwks(&[(&key, "k1")]).as_bytes()).unwrap();
            Self { key, set }
        }

        fn token(&self, claims: &str) -> String {
            sign(&self.key, Algorithm::Es256, Some("k1"), claims)
        }

        fn check(&self, claims: &str) -> Result<IdToken, OidcError> {
            validate_id_token(
                &self.token(claims),
                &self.set,
                &rules(&[Algorithm::Es256]),
                "n-0S6_WzA2Mj",
                NOW,
            )
        }
    }

    #[test]
    fn a_valid_token_gives_its_claims() {
        let idp = Idp::new();
        let token = idp.check(&claims("")).unwrap();
        assert_eq!(token.subject, "248289761001");
        assert_eq!(token.username.as_deref(), Some("jdupont"));
        assert_eq!(token.display_name.as_deref(), Some("Jean Dupont"));
        assert_eq!(token.groups, ["admins", "rdp"]);
        assert_eq!(token.acr.as_deref(), Some("urn:mfa"));
        assert_eq!(token.amr, ["pwd", "otp"]);
        assert_eq!(token.sid.as_deref(), Some("s1"));
        assert_eq!(token.algorithm, Algorithm::Es256);
        // Several audiences with azp = client.
        let many = claims("").replace(
            r#""aud":"ostena""#,
            r#""aud":["other","ostena"],"azp":"ostena""#,
        );
        assert!(idp.check(&many).is_ok());
    }

    #[test]
    fn each_check_refuses() {
        let idp = Idp::new();
        let base = claims("");
        let swap = |from: &str, to: &str| base.replace(from, to);
        let cases = [
            (
                swap("https://idp.test/realm", "https://idp.test/other"),
                OidcError::Issuer,
            ),
            (
                swap("https://idp.test/realm", "https://idp.test/realm/"),
                OidcError::Issuer,
            ),
            (
                swap(r#""aud":"ostena""#, r#""aud":"other""#),
                OidcError::Audience,
            ),
            (
                swap(r#""aud":"ostena""#, r#""aud":["other","ostena"]"#),
                OidcError::Audience,
            ),
            (
                swap(
                    r#""aud":"ostena""#,
                    r#""aud":["other","ostena"],"azp":"other""#,
                ),
                OidcError::Audience,
            ),
            (
                swap(r#""aud":"ostena""#, r#""aud":"ostena","azp":"x""#),
                OidcError::Audience,
            ),
            (
                swap(&format!("{}", NOW + 300), &format!("{}", NOW - 61)),
                OidcError::Time,
            ),
            (
                swap(
                    &format!(r#""iat":{}"#, NOW - 5),
                    &format!(r#""iat":{}"#, NOW + 61),
                ),
                OidcError::Time,
            ),
            (
                swap(
                    &format!(r#""iat":{}"#, NOW - 5),
                    &format!(r#""iat":{}"#, NOW - 700),
                ),
                OidcError::Time,
            ),
            (claims(&format!(r#","nbf":{}"#, NOW + 120)), OidcError::Time),
            (swap("n-0S6_WzA2Mj", "n-0S6_WzA2Mk"), OidcError::Nonce),
            (swap(r#""nonce":"n-0S6_WzA2Mj","#, ""), OidcError::Nonce),
            (swap(r#""sub":"248289761001","#, ""), OidcError::Subject),
            (
                swap(r#""sub":"248289761001""#, r#""sub":"""#),
                OidcError::Subject,
            ),
            (
                swap(r#""groups":["admins","rdp"]"#, r#""groups":[1]"#),
                OidcError::Malformed,
            ),
            (
                swap(
                    r#""preferred_username":"jdupont""#,
                    r#""preferred_username":7"#,
                ),
                OidcError::Malformed,
            ),
            (claims(r#","sub":"x""#), OidcError::Malformed),
        ];
        for (claims, expected) in cases {
            assert_eq!(idp.check(&claims).unwrap_err(), expected, "{claims}");
        }
        // The skew admits a slightly late clock.
        let late = swap(&format!("{}", NOW + 300), &format!("{}", NOW - 30));
        assert!(idp.check(&late).is_ok());
        // max_age.
        let mut r = rules(&[Algorithm::Es256]);
        r.max_age_secs = Some(0);
        let token = idp.token(&swap(
            &format!(r#""auth_time":{}"#, NOW - 10),
            &format!(r#""auth_time":{}"#, NOW - 100),
        ));
        assert_eq!(
            validate_id_token(&token, &idp.set, &r, "n-0S6_WzA2Mj", NOW).unwrap_err(),
            OidcError::AuthTime
        );
        let token = idp.token(&base);
        assert!(validate_id_token(&token, &idp.set, &r, "n-0S6_WzA2Mj", NOW).is_ok());
    }

    #[test]
    fn rsa_only_when_admitted() {
        let key = IssuerKey::rsa();
        let set = JwkSet::parse(jwks(&[(&key, "r")]).as_bytes()).unwrap();
        let token = sign(&key, Algorithm::Rs256, Some("r"), &claims(""));
        let es = rules(&[Algorithm::Es256]);
        assert_eq!(
            validate_id_token(&token, &set, &es, "n-0S6_WzA2Mj", NOW).unwrap_err(),
            OidcError::Jose(JoseError::Algorithm)
        );
        let both = [Algorithm::Es256, Algorithm::Rs256];
        let accepted = validate_id_token(&token, &set, &rules(&both), "n-0S6_WzA2Mj", NOW).unwrap();
        assert_eq!(accepted.algorithm, Algorithm::Rs256);
    }

    #[test]
    fn logout_tokens() {
        let idp = Idp::new();
        let logout = |extra: &str| {
            format!(
                r#"{{"iss":"https://idp.test/realm","aud":"ostena","iat":{},"jti":"j1",
                    "events":{{"{BACKCHANNEL_LOGOUT_EVENT}":{{}}}}{extra}}}"#,
                NOW - 2
            )
        };
        let check = |claims: &str| {
            validate_logout_token(
                &idp.token(claims),
                &idp.set,
                &rules(&[Algorithm::Es256]),
                NOW,
            )
        };
        let ok = check(&logout(r#","sid":"s1""#)).unwrap();
        assert_eq!(
            (ok.sid.as_deref(), ok.subject, ok.jti.as_str()),
            (Some("s1"), None, "j1")
        );
        assert!(check(&logout(r#","sub":"u1""#)).is_ok());
        assert_eq!(check(&logout("")).unwrap_err(), OidcError::Subject);
        assert_eq!(
            check(&logout(r#","sid":"s1","nonce":"x""#)).unwrap_err(),
            OidcError::Nonce
        );
        let no_event = logout(r#","sid":"s1""#).replace(BACKCHANNEL_LOGOUT_EVENT, "urn:other");
        assert_eq!(check(&no_event).unwrap_err(), OidcError::Logout);
        let no_jti = logout(r#","sid":"s1""#).replace(r#""jti":"j1","#, "");
        assert_eq!(check(&no_jti).unwrap_err(), OidcError::Logout);
        // An ID token is not a logout token, and conversely.
        assert!(check(&claims("")).is_err());
    }

    #[test]
    fn token_responses() {
        assert_eq!(
            id_token_of_response(
                br#"{"access_token":"a","token_type":"Bearer","id_token":"x.y.z"}"#
            ),
            Ok("x.y.z".into())
        );
        for bad in [
            &br#"{"access_token":"a","token_type":"Bearer"}"#[..],
            br#"{"token_type":"mac","id_token":"x"}"#,
            br#"{"error":"invalid_grant"}"#,
            b"<html>",
        ] {
            assert!(id_token_of_response(bad).is_err());
        }
        assert_eq!(
            token_error(br#"{"error":"invalid_grant"}"#).as_deref(),
            Some("invalid_grant")
        );
        assert_eq!(token_error(br#"{"error":"a b"}"#), None);
    }

    #[test]
    fn pkce_s256_of_rfc7636() {
        // RFC 7636, appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
