//! The destinations in the PostgreSQL store (ADR-0054): the portal side of
//! [`crate::destinations`].

use std::num::NonZeroU32;
use std::time::Instant;

use hyper::StatusCode;
use ostena_common::api::destinations::{DestinationList, DestinationTest, MAX_DESTINATIONS};
use ostena_common::api::portal::Created;

use super::{PgWebBackend, broken};
use crate::access;
use crate::api::ApiError;
use crate::destinations::{self, DestinationError};
use crate::error::CoreError;
use crate::inventory::{self, Admin};
use crate::rate;
use crate::web::WebError;
use crate::web::destinations::{DestinationsAnswer, DestinationsRequest};
use crate::web::session::SessionRecord;

/// The answer to a refusal: its code, its message and the field at fault.
fn refused(e: &DestinationError) -> WebError {
    let e = match e {
        DestinationError::Field(field, message) => {
            let status = match *field {
                "used" | "federated" => StatusCode::CONFLICT,
                _ => StatusCode::BAD_REQUEST,
            };
            return WebError::refused(status, "CORE-E012", message.clone()).about(Some(field));
        }
        DestinationError::Core(e) => e,
    };
    let (status, message) = match e {
        CoreError::NotFound(_) => (
            StatusCode::NOT_FOUND,
            "destination, groupe ou compte inconnu",
        ),
        CoreError::AuditWrite(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "chaîne d'audit indisponible",
        ),
        e => return WebError::from(broken(e)),
    };
    tracing::info!(event = "destinations.refused", code = e.code(), "{e}");
    WebError::refused(status, e.code(), message)
}

impl PgWebBackend {
    /// `/api/v1/admin/destinations…`, as the holder of the role `admin` of
    /// `session`.
    pub(super) async fn destinations_of(
        &self,
        session: &SessionRecord,
        request: DestinationsRequest,
    ) -> Result<DestinationsAnswer, WebError> {
        let (pool, admin) = (self.auth.pool(), Admin::Portal(session.user));
        let refused = |e: DestinationError| refused(&e);
        match request {
            DestinationsRequest::List => return self.destination_list().await,
            DestinationsRequest::Create(new) => {
                let id = destinations::create(pool, admin, &new)
                    .await
                    .map_err(refused)?;
                return Ok(DestinationsAnswer::Created(Created { id: id.to_string() }));
            }
            DestinationsRequest::Test(asked) => {
                return self.test_destination(session, &asked).await;
            }
            DestinationsRequest::Change(id, settings) => {
                destinations::change(pool, admin, id, &settings)
                    .await
                    .map_err(refused)?;
            }
            DestinationsRequest::Enabled(id, enabled) => {
                destinations::set_enabled(pool, admin, id, enabled)
                    .await
                    .map_err(refused)?;
            }
            DestinationsRequest::Delete(id) => {
                destinations::delete(pool, admin, id)
                    .await
                    .map_err(refused)?;
            }
            DestinationsRequest::Account(id, state) => {
                destinations::set_account_enabled(pool, admin, id, &state.account, state.enabled)
                    .await
                    .map_err(refused)?;
            }
            DestinationsRequest::Custody(id, change) => {
                destinations::set_custody(pool, admin, id, &change)
                    .await
                    .map_err(refused)?;
            }
        }
        Ok(DestinationsAnswer::Done)
    }

    async fn destination_list(&self) -> Result<DestinationsAnswer, WebError> {
        let pool = self.auth.pool();
        let fail = |e: CoreError| WebError::from(broken(&e));
        // One more than shown, to know whether there are.
        let limit = u32::try_from(MAX_DESTINATIONS + 1)
            .ok()
            .and_then(NonZeroU32::new)
            .unwrap_or(NonZeroU32::MIN);
        let mut destinations = destinations::list(pool, limit).await.map_err(fail)?;
        let truncated = destinations.len() > MAX_DESTINATIONS;
        destinations.truncate(MAX_DESTINATIONS);
        let groups = inventory::list_groups(pool).await.map_err(fail)?;
        Ok(DestinationsAnswer::List(Box::new(DestinationList {
            groups: groups.into_iter().map(|g| g.name).collect(),
            destinations,
            truncated,
        })))
    }

    async fn test_destination(
        &self,
        session: &SessionRecord,
        asked: &DestinationTest,
    ) -> Result<DestinationsAnswer, WebError> {
        if let rate::Decision::Refused { log } = self.tests.check(session.user, Instant::now()) {
            if let Some(refused) = log {
                tracing::warn!(event = "resource.test_rate_limited", user = %session.user, refused);
            }
            return Err(WebError::refused(
                StatusCode::TOO_MANY_REQUESTS,
                access::RATE_LIMITED,
                access::label(access::RATE_LIMITED),
            ));
        }
        let access = (self.access.as_ref()).ok_or_else(ApiError::unavailable)?;
        access
            .probes
            .test(
                self.auth.pool(),
                Admin::Portal(session.user),
                asked,
                |group| access.agents.group_tunnels(group),
            )
            .await
            .map(DestinationsAnswer::Tested)
            .map_err(|e| refused(&e))
    }
}
