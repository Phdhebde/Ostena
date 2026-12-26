//! The WebAuthn routes of the portal (ADR-0021): the challenges, the
//! registration, the list and the removal of the authenticators.
//!
//! A challenge is bound to the browser by the cookie
//! `__Host-ostena_webauthn` (256 random bits, `SameSite=Strict`, two
//! minutes); the store keeps the SHA-256 of the cookie and the challenge,
//! consumed by the first assertion or registration that presents it. The
//! assertion itself goes with the request it authenticates: the login
//! (`POST /api/v1/session`), the second factor of a session opened by a
//! provider, a re-authentication.

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{HeaderMap, HeaderValue, SET_COOKIE};
use hyper::{Response, StatusCode};
use ostena_common::api::webauthn::{WebAuthnAssertion, WebAuthnRegistration};
use zeroize::Zeroizing;

use super::session::{self, WebBackend};
use super::sso::new_flow_cookie;
use super::{Context, WebCode, WebError, empty, json};

/// Name of the cookie of a ceremony.
pub const COOKIE: &str = "__Host-ostena_webauthn";
/// Life of a challenge and of its cookie, seconds.
pub const CHALLENGE_SECS: u64 = 120;
/// How long the browser waits for the authenticator, ms.
pub const TIMEOUT_MS: u32 = 60_000;

/// The `Set-Cookie` value of the cookie of a ceremony: same site only,
/// never to scripts, two minutes.
pub fn set_cookie(value: &str) -> String {
    format!("{COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={CHALLENGE_SECS}")
}

/// The SHA-256 of the cookie of a ceremony, if the browser sent one.
pub fn presented(headers: &HeaderMap) -> Option<[u8; 32]> {
    let secret = session::cookie_secret(headers, COOKIE)?;
    Some(ostena_crypto::sha256::digest(&secret))
}

/// Binds `assertion`, if any, to the cookie of the ceremony.
pub fn bind(assertion: Option<&mut WebAuthnAssertion>, headers: &HeaderMap) {
    if let Some(a) = assertion {
        a.flow_sha256 = presented(headers);
    }
}

/// A new ceremony cookie: its `Set-Cookie` value and its SHA-256.
fn new_ceremony() -> Result<(Zeroizing<String>, [u8; 32]), WebError> {
    let (text, secret) = new_flow_cookie()?;
    // SECRET-EXPOSURE: only the digest of the browser secret is kept.
    #[expect(clippy::disallowed_methods)]
    let digest = ostena_crypto::sha256::digest(secret.expose_secret());
    Ok((Zeroizing::new(set_cookie(&text)), digest))
}

fn with_cookie(mut response: Response<Full<Bytes>>, cookie: &str) -> Response<Full<Bytes>> {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(SET_COOKIE, value);
    }
    response
}

/// `POST /api/v1/webauthn/challenge`: the options of an assertion, for a
/// login or a second factor. Counted by the attempt limiter: each one
/// writes a row.
pub(super) async fn challenge<B: WebBackend>(
    c: &Context<'_, B>,
) -> Result<Response<Full<Bytes>>, WebError> {
    c.admit()?;
    let (cookie, digest) = new_ceremony()?;
    let options = c.shared.backend.webauthn_challenge(digest).await?;
    Ok(with_cookie(json(StatusCode::OK, &options), &cookie))
}

/// `POST /api/v1/webauthn/credentials/challenge`: the options of a
/// registration, for the user of the session.
pub(super) async fn creation<B: WebBackend>(
    c: &Context<'_, B>,
) -> Result<Response<Full<Bytes>>, WebError> {
    let current = c.session()?;
    let (cookie, digest) = new_ceremony()?;
    let options = c.shared.backend.webauthn_creation(current, digest).await?;
    Ok(with_cookie(json(StatusCode::OK, &options), &cookie))
}

/// `POST /api/v1/webauthn/credentials`: registers an authenticator; the
/// session gets a new cookie value.
pub(super) async fn register<B: WebBackend>(
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let current = c.session()?;
    let mut registration = WebAuthnRegistration::parse(body).map_err(|e| WebError::body(&e))?;
    registration.flow_sha256 = presented(c.headers);
    let (cookie, digest) = session::new_cookie()?;
    let item = c
        .shared
        .backend
        .webauthn_register(current, registration, digest, c.peer)
        .await?;
    Ok(with_cookie(
        json(StatusCode::CREATED, &item),
        &session::set_cookie(&cookie),
    ))
}

/// `GET /api/v1/webauthn/credentials`.
pub(super) async fn list<B: WebBackend>(
    c: &Context<'_, B>,
) -> Result<Response<Full<Bytes>>, WebError> {
    let list = c.shared.backend.webauthn_credentials(c.session()?).await?;
    Ok(json(StatusCode::OK, &list))
}

/// `DELETE /api/v1/webauthn/credentials/{id}`.
pub(super) async fn disable<B: WebBackend>(
    c: &Context<'_, B>,
) -> Result<Response<Full<Bytes>>, WebError> {
    let id = c
        .params
        .id
        .ok_or_else(|| WebError::from(WebCode::NotFound))?;
    if c.shared
        .backend
        .webauthn_disable(c.session()?, id, c.peer)
        .await?
    {
        Ok(empty(StatusCode::NO_CONTENT))
    } else {
        Err(WebError {
            status: StatusCode::NOT_FOUND,
            code: WebCode::NotFound.as_str(),
            message: "authentificateur inconnu".into(),
            field: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceremony_cookie() {
        let set = set_cookie("abc");
        assert!(set.starts_with("__Host-ostena_webauthn=abc;"));
        for attribute in [
            "Path=/",
            "Secure",
            "HttpOnly",
            "SameSite=Strict",
            "Max-Age=120",
        ] {
            assert!(set.contains(attribute), "{attribute}");
        }
        let (cookie, digest) = new_ceremony().unwrap();
        let value = cookie
            .strip_prefix("__Host-ostena_webauthn=")
            .and_then(|v| v.split(';').next())
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            hyper::header::COOKIE,
            HeaderValue::from_str(&format!("{COOKIE}={value}")).unwrap(),
        );
        assert_eq!(presented(&headers), Some(digest));
        assert_eq!(presented(&HeaderMap::new()), None);
    }
}
