//! The security page (ADR-0060): from the routes to the store.

use ostena_common::api::security::{
    PastAccess, PastChoices, PastChoicesQuery, PastQuestion, SecurityState,
};
use ostena_common::api::web::WireError;

use super::routes::SecurityRoute;
use super::session::WebBackend;
use super::{Bytes, Context, Full, Response, StatusCode, WebError, json};

/// What the reader of the journal asks, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityRequest {
    /// How things stand.
    State,
    /// Who or what a question may be about.
    Choices(PastChoicesQuery),
    /// Who had access to what.
    Past(PastQuestion),
}

/// What the store answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityAnswer {
    /// How things stand.
    State(SecurityState),
    /// People or destinations.
    Choices(PastChoices),
    /// The accesses of the instant.
    Past(PastAccess),
}

/// `/api/v1/security…`.
pub(super) async fn respond<B: WebBackend>(
    route: SecurityRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let bad = |e: WireError| WebError::body(&e);
    let request = match route {
        SecurityRoute::State => SecurityRequest::State,
        SecurityRoute::Choices => {
            SecurityRequest::Choices(PastChoicesQuery::parse(c.query.as_deref()).map_err(bad)?)
        }
        SecurityRoute::Past => SecurityRequest::Past(PastQuestion::parse(body).map_err(bad)?),
    };
    let backend = &c.shared.backend;
    Ok(
        match backend.security(c.session()?, request, c.peer).await? {
            SecurityAnswer::State(state) => json(StatusCode::OK, &state),
            SecurityAnswer::Choices(choices) => json(StatusCode::OK, &choices),
            SecurityAnswer::Past(past) => json(StatusCode::OK, &past),
        },
    )
}
