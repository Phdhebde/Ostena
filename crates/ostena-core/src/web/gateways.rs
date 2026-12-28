//! The administration of the gateways (ADR-0053): from the routes to the
//! store.

use ostena_common::api::gateways::{
    EnrollmentSecret, GatewayGroupChange, GatewayList, GatewayScope, GatewaySetup, MachineName,
    NewAgentRelease, NewGatewayGroup, ReleaseDeposit, ReleasePiece, TokenRequest, UpdateCancel,
    UpdateRequest,
};
use ostena_common::api::portal::Created;
use ostena_common::api::web::WireError;
use ostena_tunnel::Uuid;

use super::routes::GatewaysRoute;
use super::session::WebBackend;
use super::{Bytes, Context, Full, Response, StatusCode, WebCode, WebError, empty, json};

/// What a holder of the role `admin` asks about the gateways, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewaysRequest {
    /// The groups, their machines and how they are linked now.
    List,
    /// What the command of a new machine is made of.
    Setup,
    /// A group to create.
    Create(NewGatewayGroup),
    /// The names of a group.
    Names(Uuid, GatewayGroupChange),
    /// What a group may reach.
    Scope(Uuid, GatewayScope),
    /// A token for one new machine of a group.
    Token(Uuid, TokenRequest),
    /// The name to read of a machine.
    NameMachine(Uuid, MachineName),
    /// A machine to revoke.
    RevokeMachine(Uuid),
    /// The start of a signed file of update (ADR-0063).
    Deposit(NewAgentRelease),
    /// A piece of it.
    Piece(Uuid, ReleasePiece),
    /// All of it was sent.
    Deposited(Uuid),
    /// Machines to update.
    Update(UpdateRequest),
    /// Orders to withdraw.
    CancelUpdate(UpdateCancel),
}

/// What the store answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewaysAnswer {
    /// The groups.
    Groups(GatewayList),
    /// What a new machine needs.
    Setup(GatewaySetup),
    /// The group created.
    Created(Created),
    /// The token, shown once.
    Token(EnrollmentSecret),
    /// What to send of the signed file.
    Deposit(ReleaseDeposit),
    /// Done, nothing to say.
    Done,
}

/// `/api/v1/admin/gateways…`.
pub(super) async fn respond<B: WebBackend>(
    route: GatewaysRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let id = || c.params.id.ok_or_else(|| WebError::from(WebCode::NotFound));
    let bad = |e: WireError| WebError::body(&e);
    let request = match route {
        GatewaysRoute::List => GatewaysRequest::List,
        GatewaysRoute::Setup => GatewaysRequest::Setup,
        GatewaysRoute::Create => {
            GatewaysRequest::Create(NewGatewayGroup::parse(body).map_err(bad)?)
        }
        GatewaysRoute::Names => {
            GatewaysRequest::Names(id()?, GatewayGroupChange::parse(body).map_err(bad)?)
        }
        GatewaysRoute::Scope => {
            GatewaysRequest::Scope(id()?, GatewayScope::parse(body).map_err(bad)?)
        }
        GatewaysRoute::Token => {
            GatewaysRequest::Token(id()?, TokenRequest::parse(body).map_err(bad)?)
        }
        GatewaysRoute::NameMachine => {
            GatewaysRequest::NameMachine(id()?, MachineName::parse(body).map_err(bad)?)
        }
        GatewaysRoute::RevokeMachine => GatewaysRequest::RevokeMachine(id()?),
        GatewaysRoute::Deposit => {
            GatewaysRequest::Deposit(NewAgentRelease::parse(body).map_err(bad)?)
        }
        GatewaysRoute::Piece => {
            GatewaysRequest::Piece(id()?, ReleasePiece::parse(body).map_err(bad)?)
        }
        GatewaysRoute::Deposited => GatewaysRequest::Deposited(id()?),
        GatewaysRoute::Update => GatewaysRequest::Update(UpdateRequest::parse(body).map_err(bad)?),
        GatewaysRoute::CancelUpdate => {
            GatewaysRequest::CancelUpdate(UpdateCancel::parse(body).map_err(bad)?)
        }
    };
    let answer = c.shared.backend.gateways(c.session()?, request).await?;
    Ok(match answer {
        GatewaysAnswer::Groups(list) => json(StatusCode::OK, &list),
        GatewaysAnswer::Setup(setup) => json(StatusCode::OK, &setup),
        GatewaysAnswer::Created(created) => json(StatusCode::CREATED, &created),
        GatewaysAnswer::Token(token) => json(StatusCode::CREATED, &token),
        GatewaysAnswer::Deposit(deposit) => json(StatusCode::CREATED, &deposit),
        GatewaysAnswer::Done => empty(StatusCode::NO_CONTENT),
    })
}
