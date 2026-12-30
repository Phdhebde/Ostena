//! The administration of the requirements (ADR-0068): from the routes to
//! the store.

use ostena_common::api::listing::Part;
use ostena_common::api::requirements::{RequirementChange, RequirementList};
use ostena_common::api::web::WireError;

use super::routes::RequirementsRoute;
use super::session::WebBackend;
use super::{Bytes, Context, Full, Response, StatusCode, WebError, empty, json};

/// What a holder of `requirements.manage` asks, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequirementsRequest {
    /// Those that match.
    List(Part),
    /// What applies to one scope from now on.
    Set(RequirementChange),
}

/// What the store answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequirementsAnswer {
    /// What applies, and to what.
    List(RequirementList),
    /// Done, nothing to say.
    Done,
}

/// `/api/v1/admin/requirements`.
pub(super) async fn respond<B: WebBackend>(
    route: RequirementsRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let bad = |e: WireError| WebError::body(&e);
    let request = match route {
        RequirementsRoute::List => Part::parse(c.query.as_deref(), [])
            .map(|(part, [])| RequirementsRequest::List(part))
            .map_err(bad)?,
        RequirementsRoute::Set => {
            RequirementsRequest::Set(RequirementChange::parse(body).map_err(bad)?)
        }
    };
    let answer = c.shared.backend.requirements(c.session()?, request).await?;
    Ok(match answer {
        RequirementsAnswer::List(list) => json(StatusCode::OK, &list),
        RequirementsAnswer::Done => empty(StatusCode::NO_CONTENT),
    })
}
