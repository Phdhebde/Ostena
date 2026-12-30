//! The administration of the destinations (ADR-0054): from the routes to
//! the store.

use ostena_common::api::destinations::{
    AccountGroupDetail, AccountGroupList, AccountState, CustodyChange, DestinationDetail,
    DestinationList, DestinationNames, DestinationSettings, DestinationTest, DestinationsQuery,
    Farm, FarmInfo, FarmMemberChange, FarmMemberName, NewDestination, TestReport,
};
use ostena_common::api::listing::Part;
use ostena_common::api::portal::Created;
use ostena_common::api::web::WireError;
use ostena_tunnel::Uuid;

use super::routes::DestinationsRoute;
use super::session::WebBackend;
use super::{Bytes, Context, Full, Response, StatusCode, WebCode, WebError, empty, json};

/// What a holder of the role `admin` asks about the destinations, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationsRequest {
    /// The destinations that match and the names of the gateway groups.
    List(DestinationsQuery),
    /// One of them, and what changes it.
    Page(Uuid),
    /// Which names are taken.
    Known(DestinationNames),
    /// The groups of accounts that match.
    Groups(Part),
    /// One of them, and some of its accounts.
    Group(Uuid, Part),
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
    /// The RDS farm behind it.
    Farm(Uuid),
    /// What tells the broker of its farm the collection asked for.
    FarmInfo(Uuid, FarmInfo),
    /// A host of its farm to declare.
    FarmMember(Uuid, FarmMemberChange),
    /// A host of its farm to remove.
    FarmMemberDelete(Uuid, FarmMemberName),
}

/// What the store answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationsAnswer {
    /// The destinations.
    List(Box<DestinationList>),
    /// One of them.
    Page(Box<DestinationDetail>),
    /// The names taken.
    Known(DestinationNames),
    /// The groups of accounts.
    Groups(AccountGroupList),
    /// One of them.
    Group(AccountGroupDetail),
    /// The destination created.
    Created(Created),
    /// What the gateways saw.
    Tested(TestReport),
    /// The RDS farm behind one.
    Farm(Farm),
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
    let query = c.query.as_deref();
    let part = || Part::parse(query, []).map(|(part, [])| part).map_err(bad);
    let request = match route {
        DestinationsRoute::List => Asked::List(DestinationsQuery::parse(query).map_err(bad)?),
        DestinationsRoute::Page => Asked::Page(id()?),
        DestinationsRoute::Known => Asked::Known(DestinationNames::parse(body).map_err(bad)?),
        DestinationsRoute::Groups => Asked::Groups(part()?),
        DestinationsRoute::Group => Asked::Group(id()?, part()?),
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
        DestinationsRoute::Farm => Asked::Farm(id()?),
        DestinationsRoute::FarmInfo => Asked::FarmInfo(id()?, FarmInfo::parse(body).map_err(bad)?),
        DestinationsRoute::FarmMember => {
            Asked::FarmMember(id()?, FarmMemberChange::parse(body).map_err(bad)?)
        }
        DestinationsRoute::FarmMemberDelete => {
            Asked::FarmMemberDelete(id()?, FarmMemberName::parse(body).map_err(bad)?)
        }
    };
    let answer = c.shared.backend.destinations(c.session()?, request).await?;
    Ok(match answer {
        DestinationsAnswer::List(list) => json(StatusCode::OK, &list),
        DestinationsAnswer::Page(page) => json(StatusCode::OK, &page),
        DestinationsAnswer::Known(names) => json(StatusCode::OK, &names),
        DestinationsAnswer::Groups(list) => json(StatusCode::OK, &list),
        DestinationsAnswer::Group(group) => json(StatusCode::OK, &group),
        DestinationsAnswer::Created(created) => json(StatusCode::CREATED, &created),
        DestinationsAnswer::Tested(report) => json(StatusCode::OK, &report),
        DestinationsAnswer::Farm(farm) => json(StatusCode::OK, &farm),
        DestinationsAnswer::Done => empty(StatusCode::NO_CONTENT),
    })
}
