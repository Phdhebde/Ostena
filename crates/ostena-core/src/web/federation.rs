//! Ostena as an identity provider, on the listener of the portal
//! (ADR-0047): the authorization request that an application sends by the
//! browser, the choice of the person, the answer that the browser posts to a
//! SAML application, and, without a listener of their own,
//! the routes of the servers of the applications.
//!
//! The session cookie is `SameSite=Strict`: it does not come with a
//! navigation from the application. The request is therefore kept by the
//! core, and the page of the portal asks for it by its identifier, with its
//! own cookie.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderValue, LOCATION, REFERRER_POLICY,
};
use hyper::{Response, StatusCode};
use ostena_authn::saml_provider::Received;
use ostena_common::api::federation::{FederationAnswer, FederationRedirect};
use ostena_crypto::sha256;
use ostena_policy::Origin;

use super::routes::Handler;
use super::session::{SessionRecord, WebBackend};
use super::{Context, WebCode, WebError, empty, json};
use crate::api::ApiError;
use crate::federation::flow::Refused;
use crate::federation::listener::ServerRoute;
use crate::federation::saml::{Landing, Posted};
use crate::federation::{FedCode, Federation};

fn provider<'a, B: WebBackend>(c: &'a Context<'_, B>) -> Result<&'a Arc<Federation>, WebError> {
    c.shared
        .backend
        .federation()
        .ok_or_else(|| WebCode::NotFound.into())
}

fn see_other(location: &str) -> Response<Full<Bytes>> {
    let mut response = empty(StatusCode::SEE_OTHER);
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, value);
    }
    response
}

/// `GET /api/v1/federation/oidc/authorize`: always `303`, to the portal
/// with the identifier of the request or the code of a refusal, or back to
/// the application with the error of its protocol.
pub(super) async fn authorize<B: WebBackend>(
    c: &Context<'_, B>,
) -> Result<Response<Full<Bytes>>, WebError> {
    let federation = provider(c)?;
    let begun = match c.admit() {
        Ok(()) => federation
            .begin(c.query.as_deref().unwrap_or(""), c.peer)
            .await
            .map_err(|e| code(&e)),
        Err(e) => Err(e.code()),
    };
    Ok(match begun {
        Ok(location) => see_other(&location),
        Err(code) => see_other(&format!("/#federation_error={code}")),
    })
}

/// The page that posts an answer by itself; without scripts, a button does.
const POST_SCRIPT: &str = "document.forms[0].submit()";

fn origin(url: &str) -> &str {
    let host = url.find("://").map_or(0, |i| i + 3);
    let end = url[host..].find(['/', '?']).map_or(url.len(), |i| host + i);
    &url[..end]
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// The page that takes `posted` to its application. Its policy admits this
/// script only, and a form to the application only: to its address of
/// return, or to where that one sends the browser.
fn post_page(posted: &Posted) -> Response<Full<Bytes>> {
    let relay = posted.relay_state.as_deref().map_or_else(String::new, |r| {
        format!(
            r#"<input type="hidden" name="RelayState" value="{}">"#,
            escape(r)
        )
    });
    let page = format!(
        r#"<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>Ostena</title><link rel="icon" href="/favicon.svg" type="image/svg+xml"></head><body><form method="post" action="{}"><input type="hidden" name="SAMLResponse" value="{}">{relay}<button>Continuer / Continue</button></form><script>{POST_SCRIPT}</script></body></html>"#,
        escape(&posted.acs_url),
        STANDARD.encode(&posted.response),
    );
    let policy = format!(
        "default-src 'none'; script-src 'sha256-{}'; img-src 'self'; base-uri 'none'; form-action {} {}; \
         frame-ancestors 'none'",
        STANDARD.encode(sha256::digest(POST_SCRIPT.as_bytes())),
        origin(&posted.acs_url),
        origin(&posted.start_url),
    );
    let mut response = Response::new(Full::new(Bytes::from(page)));
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    if let Ok(policy) = HeaderValue::from_str(&policy) {
        headers.insert(CONTENT_SECURITY_POLICY, policy);
    }
    // The application sees which origin posts, not `null`.
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("strict-origin"));
    response
}

/// `GET` and `POST /api/v1/federation/saml/sso`: `303` to the portal, with
/// the identifier of the request or the code of a refusal; or the page that
/// takes the refusal of the protocol back to the application.
pub(super) async fn saml_sso<B: WebBackend>(
    c: &Context<'_, B>,
    posted: Option<&[u8]>,
) -> Result<Response<Full<Bytes>>, WebError> {
    let federation = provider(c)?;
    if let Err(e) = c.admit() {
        return Ok(see_other(&format!("/#federation_error={}", e.code())));
    }
    let received = match posted {
        None => Received::redirect(c.query.as_deref().unwrap_or("")),
        Some(body) => Received::post(std::str::from_utf8(body).unwrap_or("")),
    };
    Ok(match federation.begin_saml(received, c.peer).await {
        Ok(Landing::Portal(location)) => see_other(&location),
        Ok(Landing::Application(posted)) => post_page(&posted),
        Err(e) => see_other(&format!("/#federation_error={}", code(&e))),
    })
}

/// `GET /api/v1/federation/requests/{id}/response`: the answer decided,
/// once, for the browser of the person who gave it.
pub(super) async fn saml_response<B: WebBackend>(
    c: &Context<'_, B>,
) -> Result<Response<Full<Bytes>>, WebError> {
    let federation = provider(c)?;
    let id = c.params.id.ok_or(WebCode::NotFound)?;
    Ok(match federation.respond(c.session()?, id).await {
        Ok(posted) => post_page(&posted),
        Err(e) => see_other(&format!("/#federation_error={}", code(&e))),
    })
}

/// `GET /api/v1/federation/saml/metadata`, and `metadata-rsa`.
pub(super) fn saml_metadata<B: WebBackend>(
    c: &Context<'_, B>,
    rsa: bool,
) -> Result<Response<Full<Bytes>>, WebError> {
    let document = provider(c)?.saml_metadata(rsa).ok_or(WebCode::NotFound)?;
    let mut response = Response::new(Full::new(Bytes::from(document)));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml"),
    );
    Ok(response)
}

/// The code of a refusal that the portal shows.
fn code(e: &Refused) -> &'static str {
    match e {
        Refused::Federation(code, _) => code.as_str(),
        Refused::Core(e) => {
            tracing::error!(event = "federation.request_failed", code = e.code(), "{e}");
            "API-E001"
        }
        Refused::Access(_) | Refused::TooOld => FedCode::Request.as_str(),
    }
}

/// The routes of the servers of the applications: unknown here when they
/// have a listener of their own.
pub(super) async fn server<B: WebBackend>(
    route: ServerRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let federation = provider(c)?;
    if !federation.on_the_portal() {
        return Err(WebCode::NotFound.into());
    }
    Ok(federation.serve(route, c.headers, body, c.peer).await)
}

fn refused(session: &SessionRecord, e: Refused) -> WebError {
    match e {
        Refused::Federation(code, _) => {
            let status = match code {
                FedCode::Expired => StatusCode::NOT_FOUND,
                FedCode::Busy => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::FORBIDDEN,
            };
            WebError::refused(status, code.as_str(), code.label())
        }
        Refused::Access(refusal) => super::pg::access_refused(&refusal),
        // As the routes that need a fresh authentication.
        Refused::TooOld if session.identity_source.is_some() => {
            WebCode::SourceReauthenticate.into()
        }
        Refused::TooOld => WebCode::Reauthenticate.into(),
        Refused::Core(e) => {
            tracing::error!(event = "federation.failed", code = e.code(), "{e}");
            ApiError::unavailable().into()
        }
    }
}

/// `GET`, `POST` and `DELETE /api/v1/federation/requests/{id}`: what the
/// application asks, the account chosen, or the refusal of the person.
pub(super) async fn requests<B: WebBackend>(
    handler: Handler,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let federation = provider(c)?;
    let session = c.session()?;
    let id = c.params.id.ok_or(WebCode::NotFound)?;
    let refused = |e| refused(session, e);
    let redirect_url = match handler {
        Handler::FederationRequest => {
            let pending = federation
                .pending(session, id, Origin::Address(c.peer.ip()))
                .await
                .map_err(refused)?;
            return Ok(json(StatusCode::OK, &pending));
        }
        Handler::FederationAnswer => {
            let answer = FederationAnswer::parse(body).map_err(|e| WebError::body(&e))?;
            federation
                .answer(session, id, &answer.account, c.peer)
                .await
                .map_err(refused)?
        }
        _ => federation.decline(session, id).await.map_err(refused)?,
    };
    Ok(json(StatusCode::OK, &FederationRedirect { redirect_url }))
}
