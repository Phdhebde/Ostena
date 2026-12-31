//! The discovery of the machines of a directory (ADR-0067): from the
//! routes to the store.

use ostena_common::api::discovery::{
    DiscoveryRequest, DiscoverySources, MachineList, MachinesQuery,
};
use ostena_common::api::web::WireError;

use super::routes::DiscoveryRoute;
use super::session::WebBackend;
use super::{Bytes, Context, Full, Response, StatusCode, WebError, json};

/// What a holder of `machines.change` asks, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryAsked {
    /// The directories, and what was read of each.
    Sources,
    /// A directory to read now.
    Read(DiscoveryRequest),
    /// The machines that match.
    Machines(MachinesQuery),
}

/// What the store answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryAnswer {
    /// The directories.
    Sources(DiscoverySources),
    /// The machines.
    Machines(MachineList),
}

/// `/api/v1/admin/discovery…`.
pub(super) async fn respond<B: WebBackend>(
    route: DiscoveryRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let bad = |e: WireError| WebError::body(&e);
    let asked = match route {
        DiscoveryRoute::Sources => DiscoveryAsked::Sources,
        DiscoveryRoute::Read => DiscoveryAsked::Read(DiscoveryRequest::parse(body).map_err(bad)?),
        DiscoveryRoute::Machines => {
            DiscoveryAsked::Machines(MachinesQuery::parse(c.query.as_deref()).map_err(bad)?)
        }
    };
    let answer = c.shared.backend.discovery(c.session()?, asked).await?;
    Ok(match answer {
        DiscoveryAnswer::Sources(sources) => json(StatusCode::OK, &sources),
        DiscoveryAnswer::Machines(machines) => json(StatusCode::OK, &machines),
    })
}
