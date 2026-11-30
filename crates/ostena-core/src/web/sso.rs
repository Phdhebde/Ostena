//! The federated logins of the portal (ADR-0021, sources fédérées): the
//! routes of the OIDC and SAML flows, the propagated logouts and the second
//! factor of a session opened by a provider.
//!
//! The flow cookie `__Host-ostena_sso` holds 256 random bits for the
//! browser, like the session cookie, but `SameSite=Lax`: the provider sends
//! the browser back by a top-level navigation from its own site. The store
//! keeps only its SHA-256; the PKCE verifier and the nonce are derived from
//! it ([`crate::identity::oidc::flow_secrets`]). A SAML provider sends the
//! browser back by a cross-site `POST`, which carries no `Lax` cookie: its
//! flow cookie `__Host-ostena_saml` is `SameSite=None`, and the `ID` of the
//! request is derived from it ([`crate::identity::saml::request_id`]).

use std::net::{IpAddr, SocketAddr};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{HeaderValue, LOCATION, SET_COOKIE};
use hyper::{Response, StatusCode};
use ostena_common::api::web::{SecondFactorRequest, SsoRedirect, WireError};
use ostena_common::secret::SecretBytes;
use zeroize::Zeroizing;

use super::session::{self, COOKIE_BYTES, WebBackend};
use super::{Context, WebCode, WebError, empty, json};
use crate::api::{ApiError, source_of};
use crate::identity::federated::{SsoCode, SsoError};

/// Name of the flow cookie.
pub const FLOW_COOKIE: &str = "__Host-ostena_sso";
/// Life of the flow cookie, seconds: the flow itself.
pub const FLOW_SECS: u64 = crate::identity::oidc::FLOW_SECS;
/// Longest query of a federated route.
const MAX_QUERY: usize = 8 * 1024;
/// Longest body of a back-channel logout (`logout_token=…`).
pub const MAX_LOGOUT_BODY: usize = ostena_authn::jose::MAX_JWS + 64;
/// Name of the flow cookie of a SAML login.
pub const SAML_FLOW_COOKIE: &str = "__Host-ostena_saml";
/// Longest form posted by a SAML provider (`SAMLResponse=…`, the base64
/// partly percent-encoded, and `RelayState`).
pub const MAX_SAML_BODY: usize = 2 * ostena_authn::saml::MAX_MESSAGE + 1024;

/// The generic label of a code, told to the browser; the detail goes to
/// the audit chain and the logs only.
pub fn label(code: SsoCode) -> &'static str {
    match code {
        SsoCode::UnknownSource => "source d'identité inconnue",
        SsoCode::Flow => "connexion expirée ou ouverte dans un autre navigateur",
        SsoCode::ProviderError => "connexion refusée par la source d'identité",
        SsoCode::Unreachable => "source d'identité injoignable",
        SsoCode::Malformed
        | SsoCode::Signature
        | SsoCode::Claims
        | SsoCode::Replay
        | SsoCode::User => "connexion refusée",
        SsoCode::NoSecondFactor => "second facteur non enrôlé : voyez votre administrateur",
    }
}

/// The answer to a refused federated login or logout.
pub fn refused(error: &SsoError) -> WebError {
    let status = match error.code {
        SsoCode::UnknownSource => StatusCode::NOT_FOUND,
        SsoCode::Unreachable => StatusCode::BAD_GATEWAY,
        _ => StatusCode::FORBIDDEN,
    };
    WebError::refused(status, error.code.as_str(), label(error.code))
}

/// `SSO-E001`, for a store without providers.
pub fn unknown_source() -> WebError {
    refused(&SsoError::new(
        SsoCode::UnknownSource,
        "aucune source fédérée",
    ))
}

/// A new flow cookie: its text for `Set-Cookie`, and its secret.
///
/// # Errors
///
/// [`ApiError::unavailable`] if the random generator fails.
pub fn new_flow_cookie() -> Result<(Zeroizing<String>, SecretBytes), ApiError> {
    let raw = Zeroizing::new(
        ostena_crypto::rand::array::<COOKIE_BYTES>().map_err(|_| ApiError::unavailable())?,
    );
    let text = Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..]));
    Ok((text, SecretBytes::from(raw.to_vec())))
}

/// The `Set-Cookie` value of a flow cookie: sent back on the top-level
/// navigation from the provider, never to scripts, ten minutes.
pub fn set_flow_cookie(value: &str) -> String {
    format!("{FLOW_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={FLOW_SECS}")
}

/// The `Set-Cookie` value that removes the flow cookie.
pub fn clear_flow_cookie() -> String {
    format!("{FLOW_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0")
}

/// The `Set-Cookie` value of a SAML flow cookie: `SameSite=None`, since
/// the response comes back by a cross-site `POST`; never to scripts, ten
/// minutes.
pub fn set_saml_flow_cookie(value: &str) -> String {
    format!(
        "{SAML_FLOW_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=None; Max-Age={FLOW_SECS}"
    )
}

/// The `Set-Cookie` value that removes the SAML flow cookie.
pub fn clear_saml_flow_cookie() -> String {
    format!("{SAML_FLOW_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=0")
}

/// A SAML message posted to the core by the browser.
pub struct SamlPost<'a> {
    /// The message, base64-decoded.
    pub message: Vec<u8>,
    /// The `RelayState`, if any.
    pub relay_state: Option<&'a str>,
    /// The secret of the SAML flow cookie, if the browser presented one.
    pub browser: Option<SecretBytes>,
    /// The SHA-256 of the session cookie to open.
    pub cookie_sha256: [u8; 32],
    /// The source the session is bound to.
    pub client: IpAddr,
    /// Longest browser session, seconds.
    pub session_secs: u64,
    /// The origin of the portal.
    pub origin: &'a str,
    /// The peer.
    pub peer: SocketAddr,
}

impl std::fmt::Debug for SamlPost<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SamlPost")
            .field("bytes", &self.message.len())
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// A login at a provider coming back to the core.
pub struct Callback<'a> {
    /// The `state`: the flow.
    pub state: &'a str,
    /// The authorization code, if the provider gave one.
    pub code: Option<&'a str>,
    /// The error of the provider, if any.
    pub error: Option<&'a str>,
    /// The secret of the flow cookie, if the browser presented one.
    pub browser: Option<SecretBytes>,
    /// The SHA-256 of the session cookie to open.
    pub cookie_sha256: [u8; 32],
    /// The source the session is bound to.
    pub client: IpAddr,
    /// Longest browser session, seconds.
    pub session_secs: u64,
    /// The origin of the portal.
    pub origin: &'a str,
    /// The peer.
    pub peer: SocketAddr,
}

impl std::fmt::Debug for Callback<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Callback")
            .field("state", &self.state)
            .field("error", &self.error)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// The fields of the query of the request.
fn query<B>(c: &Context<'_, B>) -> Result<Vec<(String, String)>, WebError> {
    ostena_authn::form::parse(c.query.as_deref().unwrap_or(""), MAX_QUERY)
        .map_err(|_| WebError::body(&WireError::Field("query", "paramètres invalides")))
}

fn see_other(location: &str) -> Response<Full<Bytes>> {
    let mut response = empty(StatusCode::SEE_OTHER);
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, value);
    }
    response
}

fn add_cookie(response: &mut Response<Full<Bytes>>, cookie: &str) {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(SET_COOKIE, value);
    }
}

/// `GET /api/v1/sso/oidc/start?source=…` and `GET
/// /api/v1/sso/saml/start?source=…`: a flow cookie, then `303` to the
/// provider.
pub(super) async fn start<B: WebBackend>(
    c: &Context<'_, B>,
    saml: bool,
) -> Result<Response<Full<Bytes>>, WebError> {
    c.admit()?;
    let fields = query(c)?;
    let source = ostena_authn::form::get(&fields, "source").unwrap_or("");
    let (cookie, browser) = new_flow_cookie()?;
    let origin = &c.shared.settings.origin;
    let backend = &c.shared.backend;
    let (url, set) = if saml {
        let url = backend.saml_start(source, &browser, origin).await?;
        (url, set_saml_flow_cookie(&cookie))
    } else {
        let url = backend.sso_start(source, &browser, origin).await?;
        (url, set_flow_cookie(&cookie))
    };
    let mut response = see_other(&url);
    add_cookie(&mut response, &set);
    Ok(response)
}

/// The SAML message of a form posted by the browser: `SAMLResponse` or
/// `SAMLRequest`, base64-decoded, with its `RelayState`.
fn saml_form<'f, B>(
    c: &'f Context<'_, B>,
    form: &'f [(String, String)],
    field: &str,
    cookie_sha256: [u8; 32],
) -> Result<SamlPost<'f>, WebError>
where
    B: WebBackend,
{
    let message = ostena_authn::form::get(form, field)
        .ok_or_else(|| sso_refusal(SsoCode::Malformed, "message SAML absent"))?;
    let message = ostena_authn::saml::decode_field(message)
        .map_err(|e| sso_refusal(SsoCode::Malformed, &e.to_string()))?;
    Ok(SamlPost {
        message,
        relay_state: ostena_authn::form::get(form, "RelayState"),
        browser: session::cookie_secret(c.headers, SAML_FLOW_COOKIE)
            .map(|raw| SecretBytes::from(raw.to_vec())),
        cookie_sha256,
        client: source_of(c.peer.ip()),
        session_secs: c.shared.settings.session_secs,
        origin: &c.shared.settings.origin,
        peer: c.peer,
    })
}

fn sso_refusal(code: SsoCode, detail: &str) -> WebError {
    refused(&SsoError::new(code, detail))
}

/// The fields of a form body (`application/x-www-form-urlencoded`).
fn form_body(
    headers: &hyper::HeaderMap,
    body: &[u8],
    max: usize,
) -> Result<Vec<(String, String)>, WebError> {
    let bad = || sso_refusal(SsoCode::Malformed, "formulaire attendu");
    if !super::content_type_is(headers, &["application/x-www-form-urlencoded"]) {
        return Err(bad());
    }
    let text = std::str::from_utf8(body).map_err(|_| bad())?;
    ostena_authn::form::parse(text, max).map_err(|_| bad())
}

/// `POST /api/v1/sso/saml/acs` (HTTP-POST binding): always `303`, as the
/// OIDC callback; the SAML flow cookie is removed either way.
pub(super) async fn saml_acs<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Response<Full<Bytes>> {
    let outcome = async {
        c.admit()?;
        let form = form_body(c.headers, body, MAX_SAML_BODY)?;
        let (cookie, digest) = session::new_cookie()?;
        let post = saml_form(c, &form, "SAMLResponse", digest)?;
        c.shared.backend.saml_acs(post).await?;
        Ok::<_, WebError>(cookie)
    }
    .await;
    let mut response = match &outcome {
        Ok(cookie) => {
            let mut response = see_other("/?sso=ok");
            add_cookie(&mut response, &session::set_cookie(cookie));
            response
        }
        Err(e) => see_other(&format!("/?sso_error={}", e.code())),
    };
    add_cookie(&mut response, &clear_saml_flow_cookie());
    response
}

/// `POST /api/v1/sso/saml/slo` (HTTP-POST binding): a logout request of
/// the provider revokes the sessions it names, then `303` to the provider
/// with the answer of the core; the answer of the provider to a logout
/// request of the core, `303` to the portal. A refusal is `303` to the
/// portal with its code.
pub(super) async fn saml_slo<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Response<Full<Bytes>> {
    let outcome = async {
        c.admit()?;
        let form = form_body(c.headers, body, MAX_SAML_BODY)?;
        if ostena_authn::form::get(&form, "SAMLRequest").is_none() {
            // The answer to a logout of the core: the session is already
            // closed here, nothing to check.
            return Ok("/".to_owned());
        }
        let post = saml_form(c, &form, "SAMLRequest", [0; 32])?;
        c.shared.backend.saml_logout(post).await
    }
    .await;
    match outcome {
        Ok(location) => see_other(&location),
        Err(e) => see_other(&format!("/?sso_error={}", e.code())),
    }
}

/// `GET /api/v1/sso/saml/slo` (HTTP-Redirect binding): the answer of the
/// provider to a logout of the core, `303` to the portal. A logout request
/// of the provider by this binding (signed in the query, compressed) is not
/// supported: the provider sends it by `POST`.
pub(super) fn saml_slo_return() -> Response<Full<Bytes>> {
    see_other("/")
}

/// `GET /api/v1/sso/oidc/callback`: always `303`, to the portal with the
/// session cookie (`?sso=ok`, so that it asks for the session), or with
/// the code of the refusal (`?sso_error=`). The
/// flow cookie is removed either way.
pub(super) async fn callback<B: WebBackend>(c: &Context<'_, B>) -> Response<Full<Bytes>> {
    let outcome = async {
        c.admit()?;
        let fields = query(c)?;
        let get = |name| ostena_authn::form::get(&fields, name);
        let (cookie, digest) = session::new_cookie()?;
        let browser = session::cookie_secret(c.headers, FLOW_COOKIE)
            .map(|raw| SecretBytes::from(raw.to_vec()));
        let callback = Callback {
            state: get("state").unwrap_or(""),
            code: get("code"),
            error: get("error"),
            browser,
            cookie_sha256: digest,
            client: source_of(c.peer.ip()),
            session_secs: c.shared.settings.session_secs,
            origin: &c.shared.settings.origin,
            peer: c.peer,
        };
        c.shared.backend.sso_callback(callback).await?;
        Ok::<_, WebError>(cookie)
    }
    .await;
    let mut response = match &outcome {
        Ok(cookie) => {
            let mut response = see_other("/?sso=ok");
            add_cookie(&mut response, &session::set_cookie(cookie));
            response
        }
        Err(e) => see_other(&format!("/?sso_error={}", e.code())),
    };
    add_cookie(&mut response, &clear_flow_cookie());
    response
}

/// `POST /api/v1/sso/oidc/backchannel-logout?source=…` (Back-Channel
/// Logout 1.0): `200` once the sessions are revoked, `400` otherwise.
pub(super) async fn backchannel_logout<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let bad = |message: &'static str| {
        WebError::refused(StatusCode::BAD_REQUEST, WebCode::Body.as_str(), message)
    };
    if !super::content_type_is(c.headers, &["application/x-www-form-urlencoded"]) {
        return Err(bad("formulaire attendu"));
    }
    let fields = query(c)?;
    let source = ostena_authn::form::get(&fields, "source").unwrap_or("");
    let text = std::str::from_utf8(body).map_err(|_| bad("formulaire invalide"))?;
    let form =
        ostena_authn::form::parse(text, MAX_LOGOUT_BODY).map_err(|_| bad("formulaire invalide"))?;
    let token =
        ostena_authn::form::get(&form, "logout_token").ok_or_else(|| bad("logout_token absent"))?;
    c.shared
        .backend
        .sso_backchannel_logout(source, token, c.peer)
        .await
        .map_err(|e| WebError::refused(StatusCode::BAD_REQUEST, e.code(), e.message.clone()))?;
    Ok(empty(StatusCode::OK))
}

/// `POST /api/v1/sso/reauthenticate`: a federated session sends its user to
/// its provider again (`prompt=login`, `ForceAuthn`), the flow cookie set;
/// the callback gives the session a fresh authentication and a new cookie
/// value, then `303` to `/?sso=ok`.
pub(super) async fn reauthenticate<B: WebBackend>(
    c: &Context<'_, B>,
) -> Result<Response<Full<Bytes>>, WebError> {
    let current = c.session()?;
    if current.identity_source.is_none() {
        return Err(WebError::refused(
            StatusCode::BAD_REQUEST,
            WebCode::Body.as_str(),
            "session sans source d'identité : utilisez reauthenticate",
        ));
    }
    c.admit()?;
    let (cookie, browser) = new_flow_cookie()?;
    let origin = &c.shared.settings.origin;
    let (url, saml) = c
        .shared
        .backend
        .sso_reauthenticate(current, &browser, origin)
        .await?;
    let set = if saml {
        set_saml_flow_cookie(&cookie)
    } else {
        set_flow_cookie(&cookie)
    };
    let mut response = json(StatusCode::OK, &SsoRedirect { redirect_url: url });
    add_cookie(&mut response, &set);
    Ok(response)
}

/// `POST /api/v1/session/second-factor`: lifts the wait of a session opened
/// by a provider, or authenticates it again (a federated user has no
/// password for `reauthenticate`). A new cookie value either way.
pub(super) async fn second_factor<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let current = c.session()?;
    if current.identity_source.is_none() {
        return Err(WebError::refused(
            StatusCode::BAD_REQUEST,
            WebCode::Body.as_str(),
            "session sans source d'identité : utilisez reauthenticate",
        ));
    }
    c.admit()?;
    let mut request = SecondFactorRequest::parse(body).map_err(|e| WebError::body(&e))?;
    super::webauthn::bind(request.webauthn.as_mut(), c.headers);
    let (cookie, digest) = session::new_cookie()?;
    let record = c
        .shared
        .backend
        .second_factor(current, request, digest, c.peer)
        .await?;
    let mut response = json(StatusCode::OK, &record.info(c.shared.settings.idle_secs));
    add_cookie(&mut response, &session::set_cookie(&cookie));
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_cookies() {
        let (value, secret) = new_flow_cookie().unwrap();
        assert_eq!(value.len(), session::COOKIE_LEN);
        let set = set_flow_cookie(&value);
        assert!(set.starts_with("__Host-ostena_sso="));
        for attribute in [
            "Path=/",
            "Secure",
            "HttpOnly",
            "SameSite=Lax",
            "Max-Age=600",
        ] {
            assert!(set.contains(attribute), "{attribute}");
        }
        assert!(!set.contains("Domain"));
        assert!(clear_flow_cookie().contains("Max-Age=0"));
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            hyper::header::COOKIE,
            HeaderValue::from_str(&format!("{FLOW_COOKIE}={}", *value)).unwrap(),
        );
        let raw = session::cookie_secret(&headers, FLOW_COOKIE).unwrap();
        // SECRET-EXPOSURE: test compares the cookie secret.
        #[expect(clippy::disallowed_methods)]
        let expected = secret.expose_secret().to_vec();
        assert_eq!(*raw, expected);
        assert!(session::presented(&headers).is_none());
    }

    #[test]
    fn every_code_has_a_label_without_detail() {
        for code in [
            SsoCode::UnknownSource,
            SsoCode::Flow,
            SsoCode::ProviderError,
            SsoCode::Unreachable,
            SsoCode::Malformed,
            SsoCode::Signature,
            SsoCode::Claims,
            SsoCode::Replay,
            SsoCode::User,
            SsoCode::NoSecondFactor,
        ] {
            let e = refused(&SsoError::new(code, "détail secret"));
            assert_eq!(e.code(), code.as_str());
            assert!(!e.message.contains("détail"));
        }
    }
}
