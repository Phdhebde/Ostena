//! The administration of the alerts outside the portal (ADR-0066): from the
//! routes to the store.

use ostena_common::api::alerts::{
    AlertDestinationChange, AlertDestinationList, AlertTest, NewAlertDestination,
};
use ostena_common::api::portal::Created;
use ostena_common::api::web::WireError;
use ostena_tunnel::Uuid;

use super::routes::AlertsRoute;
use super::session::WebBackend;
use super::{Bytes, Context, Full, Response, StatusCode, WebCode, WebError, empty, json};

/// What a holder of `alerts.manage` asks, parsed.
///
/// No `Debug`: the address of a channel is a secret.
pub enum AlertsRequest {
    /// The destinations and how their last messages went.
    List,
    /// A destination to create.
    Create(Box<NewAlertDestination>),
    /// A destination as it is to be.
    Change(Uuid, Box<AlertDestinationChange>),
    /// A trial message.
    Test(Uuid),
    /// A destination to delete.
    Delete(Uuid),
}

/// What the store answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertsAnswer {
    /// The destinations.
    Destinations(AlertDestinationList),
    /// The destination created.
    Created(Created),
    /// How the trial went.
    Tested(AlertTest),
    /// Done, nothing to say.
    Done,
}

/// `/api/v1/admin/alerts…`.
pub(super) async fn respond<B: WebBackend>(
    route: AlertsRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let id = || c.params.id.ok_or_else(|| WebError::from(WebCode::NotFound));
    let bad = |e: WireError| WebError::body(&e);
    let request = match route {
        AlertsRoute::List => AlertsRequest::List,
        AlertsRoute::Create => {
            AlertsRequest::Create(Box::new(NewAlertDestination::parse(body).map_err(bad)?))
        }
        AlertsRoute::Change => AlertsRequest::Change(
            id()?,
            Box::new(AlertDestinationChange::parse(body).map_err(bad)?),
        ),
        AlertsRoute::Test => AlertsRequest::Test(id()?),
        AlertsRoute::Delete => AlertsRequest::Delete(id()?),
    };
    let answer = c.shared.backend.alerts(c.session()?, request).await?;
    Ok(match answer {
        AlertsAnswer::Destinations(list) => json(StatusCode::OK, &list),
        AlertsAnswer::Created(created) => json(StatusCode::CREATED, &created),
        AlertsAnswer::Tested(test) => json(StatusCode::OK, &test),
        AlertsAnswer::Done => empty(StatusCode::NO_CONTENT),
    })
}
