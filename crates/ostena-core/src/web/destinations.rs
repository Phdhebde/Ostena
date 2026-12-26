//! The administration of the destinations (ADR-0054): from the routes to
//! the store.

use ostena_common::api::destinations::{
    AccountState, CustodyChange, DestinationList, DestinationSettings, DestinationTest,
    NewDestination, TestReport,
};
use ostena_common::api::portal::Created;
use ostena_common::api::web::WireError;
use ostena_tunnel::Uuid;

use super::routes::DestinationsRoute;
use super::session::WebBackend;
use super::{Bytes, Context, Full, Response, StatusCode, WebCode, WebError, empty, json};

/// What a holder of the role `admin` asks about the destinations, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationsRequest {
    /// The destinations and the names of the gateway groups.
    List,
    /// A destination to create.
    Create(Box<NewDestination>),
    /// A target to try from the gateways of a group.
    Test(DestinationTest),
    /// What a destination is from now on.
    Change(Uuid, Box<DestinationSettings>),
    /// Whether a destination serves.
    Enabled(Uuid, bool),
    /// A destination that never served, to delete.
    Delete(Uuid),
    /// Whether one of its accounts serves.
    Account(Uuid, AccountState),
    /// Who keeps the password of one of its accounts.
    Custody(Uuid, CustodyChange),
}

/// What the store answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationsAnswer {
    /// The destinations.
    List(Box<DestinationList>),
    /// The destination created.
    Created(Created),
    /// What the gateways saw.
    Tested(TestReport),
    /// Done, nothing to say.
    Done,
}

/// `/api/v1/admin/destinations…`.
pub(super) async fn respond<B: WebBackend>(
    route: DestinationsRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    use DestinationsRequest as Asked;
    let id = || c.params.id.ok_or_else(|| WebError::from(WebCode::NotFound));
    let bad = |e: WireError| WebError::body(&e);
    let request = match route {
        DestinationsRoute::List => Asked::List,
        DestinationsRoute::Create => {
            Asked::Create(Box::new(NewDestination::parse(body).map_err(bad)?))
        }
        DestinationsRoute::Test => Asked::Test(DestinationTest::parse(body).map_err(bad)?),
        DestinationsRoute::Change => Asked::Change(
            id()?,
            Box::new(DestinationSettings::parse(body).map_err(bad)?),
        ),
        DestinationsRoute::Disable => Asked::Enabled(id()?, false),
        DestinationsRoute::Enable => Asked::Enabled(id()?, true),
        DestinationsRoute::Delete => Asked::Delete(id()?),
        DestinationsRoute::AccountState => {
            Asked::Account(id()?, AccountState::parse(body).map_err(bad)?)
        }
        DestinationsRoute::Custody => {
            Asked::Custody(id()?, CustodyChange::parse(body).map_err(bad)?)
        }
    };
    let answer = c.shared.backend.destinations(c.session()?, request).await?;
    Ok(match answer {
        DestinationsAnswer::List(list) => json(StatusCode::OK, &list),
        DestinationsAnswer::Created(created) => json(StatusCode::CREATED, &created),
        DestinationsAnswer::Tested(report) => json(StatusCode::OK, &report),
        DestinationsAnswer::Done => empty(StatusCode::NO_CONTENT),
    })
}
