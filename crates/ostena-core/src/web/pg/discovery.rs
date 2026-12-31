//! The discovery of the machines of a directory in the `PostgreSQL` store
//! (ADR-0067): the portal side of [`crate::discovery`].

use std::time::Instant;

use hyper::StatusCode;

use super::{PgWebBackend, broken};
use crate::api::ApiError;
use crate::discovery::DiscoveryError;
use crate::error::CoreError;
use crate::inventory::Admin;
use crate::web::WebError;
use crate::web::discovery::{DiscoveryAnswer, DiscoveryAsked};
use crate::web::session::SessionRecord;
use crate::{access, rate};

fn refused(e: DiscoveryError) -> WebError {
    match e {
        DiscoveryError::Unread(source) => WebError::refused(
            StatusCode::NOT_FOUND,
            "CORE-E009",
            format!("source « {source} » inconnue, ou à lire de nouveau"),
        ),
        // The details name the servers: they are in the log.
        DiscoveryError::Directory(e) => {
            tracing::warn!(event = "identity.discovery_failed", code = e.code(), "{e}");
            WebError::refused(
                StatusCode::BAD_GATEWAY,
                e.code(),
                "l'annuaire n'a pas pu être lu ; la cause est au journal du core".to_owned(),
            )
        }
        DiscoveryError::Core(e @ CoreError::AuditWrite(_)) => WebError::refused(
            StatusCode::SERVICE_UNAVAILABLE,
            e.code(),
            "chaîne d'audit indisponible".to_owned(),
        ),
        DiscoveryError::Core(e) => WebError::from(broken(&e)),
    }
}

impl PgWebBackend {
    /// `/api/v1/admin/discovery…`, as the holder of `machines.change` of
    /// `session`.
    pub(super) async fn discovery_of(
        &self,
        session: &SessionRecord,
        asked: DiscoveryAsked,
    ) -> Result<DiscoveryAnswer, WebError> {
        let discovery =
            (self.discovery.as_ref()).ok_or_else(|| WebError::from(ApiError::unavailable()))?;
        let sources = async || {
            let sources = discovery.sources().await;
            sources
                .map(DiscoveryAnswer::Sources)
                .map_err(|e| refused(e.into()))
        };
        match asked {
            DiscoveryAsked::Sources => sources().await,
            DiscoveryAsked::Read(request) => {
                if let rate::Decision::Refused { log } =
                    self.tests.check(session.user, Instant::now())
                {
                    if let Some(refused) = log {
                        tracing::warn!(event = "identity.discovery_rate_limited", user = %session.user, refused);
                    }
                    return Err(WebError::refused(
                        StatusCode::TOO_MANY_REQUESTS,
                        access::RATE_LIMITED,
                        access::label(access::RATE_LIMITED),
                    ));
                }
                discovery
                    .read(Admin::Portal(session.user), &request.source)
                    .await
                    .map_err(refused)?;
                sources().await
            }
            DiscoveryAsked::Machines(query) => discovery
                .machines(&query)
                .await
                .map(DiscoveryAnswer::Machines)
                .map_err(refused),
        }
    }
}
