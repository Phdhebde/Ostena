//! Ostena as an identity provider, on the listener of the portal
//! (ADR-0047): the authorization request that an application sends by the
//! browser, the choice of the person, and, without a listener of their own,
//! the routes of the servers of the applications.
//!
//! The session cookie is `SameSite=Strict`: it does not come with a
//! navigation from the application. The request is therefore kept by the
//! core, and the page of the portal asks for it by its identifier, with its
//! own cookie.

use std::sync::Arc;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{HeaderValue, LOCATION};
use hyper::{Response, StatusCode};
use ostena_common::api::federation::{FederationAnswer, FederationRedirect};

use super::routes::Handler;
use super::session::{SessionRecord, WebBackend};
use super::{Context, WebCode, WebError, empty, json};
use crate::api::ApiError;
use crate::federation::flow::Refused;
use crate::federation::listener::ServerRoute;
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
            .map_err(|e| match e {
                Refused::Federation(code, _) => code.as_str(),
                Refused::Core(e) => {
                    tracing::error!(event = "federation.request_failed", code = e.code(), "{e}");
                    "API-E001"
                }
                Refused::Access(_) | Refused::TooOld => FedCode::Request.as_str(),
            }),
        Err(e) => Err(e.code()),
    };
    Ok(match begun {
        Ok(location) => see_other(&location),
        Err(code) => see_other(&format!("/#federation_error={code}")),
    })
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
            let pending = federation.pending(session, id).await.map_err(refused)?;
            return Ok(json(StatusCode::OK, &pending));
        }
        Handler::FederationAnswer => {
            let answer = FederationAnswer::parse(body).map_err(|e| WebError::body(&e))?;
            federation
                .answer(session, id, &answer.account, c.peer)
                .await
                .map_err(refused)?
        }
        _ => federation.decline(id).await.map_err(refused)?,
    };
    Ok(json(StatusCode::OK, &FederationRedirect { redirect_url }))
}
