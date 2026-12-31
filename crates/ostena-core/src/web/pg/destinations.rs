//! The destinations in the PostgreSQL store (ADR-0054): the portal side of
//! [`crate::destinations`].

use std::time::Instant;

use hyper::StatusCode;
use ostena_common::api::destinations::{
    DestinationDetail, DestinationList, DestinationNames, DestinationTest, DestinationsQuery,
};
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
            DestinationsRequest::List(query) => return self.destination_list(&query).await,
            DestinationsRequest::Page(id) => {
                let (destination, memberships) =
                    destinations::page(pool, id).await.map_err(refused)?;
                return Ok(DestinationsAnswer::Page(Box::new(DestinationDetail {
                    destination,
                    groups: self.gateway_names().await?,
                    memberships,
                })));
            }
            DestinationsRequest::Known(names) => {
                let names = destinations::taken(pool, &names.names)
                    .await
                    .map_err(|e| refused(e.into()))?;
                return Ok(DestinationsAnswer::Known(DestinationNames { names }));
            }
            DestinationsRequest::Groups(part) => {
                let list = destinations::groups::list(pool, &part)
                    .await
                    .map_err(|e| refused(e.into()))?;
                return Ok(DestinationsAnswer::Groups(list));
            }
            DestinationsRequest::Group(id, part) => {
                let group = destinations::groups::page(pool, id, &part)
                    .await
                    .map_err(|e| refused(e.into()))?;
                return Ok(DestinationsAnswer::Group(group));
            }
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
            DestinationsRequest::Farm(id) => {
                let farm = destinations::farm(pool, id).await.map_err(refused)?;
                return Ok(DestinationsAnswer::Farm(farm));
            }
            DestinationsRequest::FarmInfo(id, farm) => {
                let info = Some(farm.load_balance_info.as_str()).filter(|i| !i.is_empty());
                destinations::set_farm_info(pool, admin, id, info)
                    .await
                    .map_err(refused)?;
            }
            DestinationsRequest::FarmMember(id, member) => {
                destinations::set_farm_member(pool, admin, id, &member)
                    .await
                    .map_err(refused)?;
            }
            DestinationsRequest::FarmMemberDelete(id, member) => {
                destinations::remove_farm_member(pool, admin, id, &member.name)
                    .await
                    .map_err(refused)?;
            }
        }
        Ok(DestinationsAnswer::Done)
    }

    async fn gateway_names(&self) -> Result<Vec<String>, WebError> {
        let groups = inventory::list_groups(self.auth.pool())
            .await
            .map_err(|e| WebError::from(broken(&e)))?;
        Ok(groups.into_iter().map(|g| g.name).collect())
    }

    async fn destination_list(
        &self,
        query: &DestinationsQuery,
    ) -> Result<DestinationsAnswer, WebError> {
        let (destinations, total) = destinations::list(self.auth.pool(), query)
            .await
            .map_err(|e| WebError::from(broken(&e)))?;
        Ok(DestinationsAnswer::List(Box::new(DestinationList {
            groups: self.gateway_names().await?,
            truncated: query.part.goes_on(destinations.len(), total),
            destinations,
            total,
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
