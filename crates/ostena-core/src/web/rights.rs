//! The administration of the rights (ADR-0052, section 5): from the routes
//! to the store.

use ostena_common::api::portal::Created;
use ostena_common::api::rights::{
    AccessAnswer, AccessQuestion, ChoicesQuery, NewRight, RightChoices, RightList, RightsBetween,
    RightsMap, RightsQuery,
};
use ostena_common::api::web::WireError;
use ostena_tunnel::Uuid;

use super::routes::RightsRoute;
use super::session::WebBackend;
use super::{Bytes, Context, Full, Response, StatusCode, WebCode, WebError, empty, json};

/// What a holder of the role `policy` asks about the rights, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RightsRequest {
    /// Who may go where.
    List(RightsQuery),
    /// The same, gathered.
    Map(RightsQuery),
    /// Those in place between some people and some accounts.
    InPlace(RightsBetween),
    /// What a right may be made of.
    Choices(ChoicesQuery),
    /// A right to give, or to put in the place of another one.
    Give(NewRight),
    /// A right to take back.
    TakeBack(Uuid),
    /// May this person go there?
    Check(AccessQuestion),
}

/// What the store answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RightsAnswer {
    /// The rights.
    Rights(RightList),
    /// Their map.
    Map(RightsMap),
    /// The choices.
    Choices(RightChoices),
    /// What the decision point answers.
    Checked(AccessAnswer),
    /// The right given.
    Created(Created),
    /// Done, nothing to say.
    Done,
}

/// `/api/v1/admin/rights…`.
pub(super) async fn respond<B: WebBackend>(
    route: RightsRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let query = c.query.as_deref();
    let bad = |e: WireError| WebError::body(&e);
    let request = match route {
        RightsRoute::List => RightsRequest::List(RightsQuery::parse(query).map_err(bad)?),
        RightsRoute::Map => RightsRequest::Map(RightsQuery::parse(query).map_err(bad)?),
        RightsRoute::InPlace => RightsRequest::InPlace(RightsBetween::parse(body).map_err(bad)?),
        RightsRoute::Choices => RightsRequest::Choices(ChoicesQuery::parse(query).map_err(bad)?),
        RightsRoute::Give => RightsRequest::Give(NewRight::parse(body).map_err(bad)?),
        RightsRoute::TakeBack => RightsRequest::TakeBack(
            c.params
                .id
                .ok_or_else(|| WebError::from(WebCode::NotFound))?,
        ),
        RightsRoute::Check => RightsRequest::Check(AccessQuestion::parse(body).map_err(bad)?),
    };
    let answer = c.shared.backend.rights(c.session()?, request).await?;
    Ok(match answer {
        RightsAnswer::Rights(list) => json(StatusCode::OK, &list),
        RightsAnswer::Map(map) => json(StatusCode::OK, &map),
        RightsAnswer::Choices(choices) => json(StatusCode::OK, &choices),
        RightsAnswer::Checked(answer) => json(StatusCode::OK, &answer),
        RightsAnswer::Created(created) => json(StatusCode::CREATED, &created),
        RightsAnswer::Done => empty(StatusCode::NO_CONTENT),
    })
}
