//! The access requests and the access windows in the PostgreSQL store
//! (ADR-0031): the portal side of [`crate::approval`].

use hyper::StatusCode;
use ostena_common::api::approval::{
    AccessRequestList, NetworkItem, NetworkList, NewAccessRequest, RequestDecision, ScheduleItem,
    ScheduleList,
};
use ostena_common::api::portal::Created;
use ostena_common::api::web::WireError;
use ostena_policy::Prefix;
use ostena_tunnel::Uuid;

use super::views::inventory_refused;
use super::{PgWebBackend, broken};
use crate::approval::{ApprovalCode, ApprovalError, Approvals};
use crate::error::CoreError;
use crate::inventory::{self, Admin, NewNetwork, NewSchedule};
use crate::store::unix_now;
use crate::web::WebError;
use crate::web::session::SessionRecord;

/// The answer to a refused request or decision: its stable code and
/// message; a failure of the store is `503`.
fn approval_refused(e: &ApprovalError) -> WebError {
    match e {
        ApprovalError::Refused(code) => {
            tracing::info!(event = "access_request.refused", code = code.as_str());
            WebError::refused(code.status(), code.as_str(), code.message())
        }
        ApprovalError::Core(CoreError::Invalid(message)) => {
            WebError::refused(StatusCode::BAD_REQUEST, "CORE-E012", message.clone())
        }
        ApprovalError::Core(e) => WebError::from(broken(e)),
    }
}

impl PgWebBackend {
    fn approvals_or_refuse(&self) -> Result<&Approvals, WebError> {
        let code = ApprovalCode::Unavailable;
        self.approvals
            .as_ref()
            .ok_or_else(|| WebError::refused(code.status(), code.as_str(), code.message()))
    }

    /// `GET /api/v1/access-requests`.
    pub(super) async fn access_requests_of(
        &self,
        session: &SessionRecord,
    ) -> Result<AccessRequestList, WebError> {
        let Some(approvals) = &self.approvals else {
            return Ok(AccessRequestList {
                requests: vec![],
                ticket_formats: vec![],
            });
        };
        let requests = approvals
            .of_requester(session.user)
            .await
            .map_err(|e| WebError::from(broken(&e)))?;
        Ok(AccessRequestList {
            requests,
            ticket_formats: approvals.ticket_formats(),
        })
    }

    /// `POST /api/v1/access-requests`.
    pub(super) async fn create_request(
        &self,
        session: &SessionRecord,
        request: NewAccessRequest,
    ) -> Result<Created, WebError> {
        let id = self
            .approvals_or_refuse()?
            .create(session.user, &request, unix_now())
            .await
            .map_err(|e| approval_refused(&e))?;
        Ok(Created { id: id.to_string() })
    }

    /// `POST /api/v1/access-requests/{id}/cancel`.
    pub(super) async fn cancel_request(
        &self,
        session: &SessionRecord,
        id: Uuid,
    ) -> Result<(), WebError> {
        self.approvals_or_refuse()?
            .cancel(session.user, id, unix_now())
            .await
            .map_err(|e| approval_refused(&e))
    }

    /// `GET /api/v1/approvals`.
    pub(super) async fn approvals_of(
        &self,
        session: &SessionRecord,
    ) -> Result<AccessRequestList, WebError> {
        let Some(approvals) = &self.approvals else {
            return Ok(AccessRequestList {
                requests: vec![],
                ticket_formats: vec![],
            });
        };
        let requests = approvals
            .pending_for(session.user, unix_now())
            .await
            .map_err(|e| WebError::from(broken(&e)))?;
        Ok(AccessRequestList {
            requests,
            ticket_formats: vec![],
        })
    }

    /// `POST /api/v1/approvals/{id}/approve` and `…/deny`.
    pub(super) async fn decide_request(
        &self,
        session: &SessionRecord,
        id: Uuid,
        approve: bool,
        decision: RequestDecision,
    ) -> Result<(), WebError> {
        let approvals = self.approvals_or_refuse()?;
        let reason = decision.reason.as_deref();
        let now = unix_now();
        let result = if approve {
            approvals
                .approve(session.user, id, reason, now)
                .await
                .map(|_| ())
        } else {
            approvals.deny(session.user, id, reason, now).await
        };
        result.map_err(|e| approval_refused(&e))
    }

    /// `GET /api/v1/admin/schedules`.
    pub(super) async fn schedule_list(&self) -> Result<ScheduleList, WebError> {
        let rows = inventory::list_schedules(self.auth.pool())
            .await
            .map_err(|e| WebError::from(broken(&e)))?;
        Ok(ScheduleList {
            schedules: rows
                .into_iter()
                .take(ostena_common::api::approval::MAX_LISTED_SCHEDULES)
                .map(|r| ScheduleItem {
                    name: r.name,
                    time_zone: r.time_zone,
                    target_zone: r.target_zone,
                    slots: r.slots,
                })
                .collect(),
        })
    }

    /// `POST /api/v1/admin/schedules`.
    pub(super) async fn create_schedule(
        &self,
        session: &SessionRecord,
        schedule: ScheduleItem,
    ) -> Result<Created, WebError> {
        let slots = schedule
            .slots
            .iter()
            .map(|s| ostena_policy::schedule::parse_slot(s))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| WebError::body(&WireError::Field("slots", "plage mal formée")))?;
        let id = inventory::create_schedule_by(
            self.auth.pool(),
            Admin::Portal(session.user),
            &NewSchedule {
                name: &schedule.name,
                time_zone: &schedule.time_zone,
                target_zone: schedule.target_zone,
                slots,
            },
        )
        .await
        .map_err(|e| match &e {
            // The name taken, the zone unknown: said to the role policy.
            CoreError::Invalid(message) => {
                WebError::refused(StatusCode::CONFLICT, e.code(), message.clone())
            }
            _ => inventory_refused(&e),
        })?;
        Ok(Created { id: id.to_string() })
    }

    /// `GET /api/v1/admin/networks`.
    pub(super) async fn network_list(&self) -> Result<NetworkList, WebError> {
        let rows = inventory::list_networks(self.auth.pool())
            .await
            .map_err(|e| WebError::from(broken(&e)))?;
        Ok(NetworkList {
            networks: rows
                .into_iter()
                .take(ostena_common::api::approval::MAX_LISTED_NETWORKS)
                .map(|r| NetworkItem {
                    name: r.name,
                    prefixes: r.prefixes,
                })
                .collect(),
        })
    }

    /// `POST /api/v1/admin/networks`.
    pub(super) async fn create_network(
        &self,
        session: &SessionRecord,
        network: NetworkItem,
    ) -> Result<Created, WebError> {
        let prefixes = network
            .prefixes
            .iter()
            .map(|p| Prefix::parse(p))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                WebError::body(&WireError::Field(
                    "prefixes",
                    "préfixe mal formé : comme 10.2.0.0/16, sans bit après la longueur",
                ))
            })?;
        let id = inventory::create_network_by(
            self.auth.pool(),
            Admin::Portal(session.user),
            &NewNetwork {
                name: &network.name,
                prefixes,
            },
        )
        .await
        .map_err(|e| match &e {
            // The name taken, too many prefixes: said to who creates it.
            CoreError::Invalid(message) => {
                WebError::refused(StatusCode::CONFLICT, e.code(), message.clone())
            }
            _ => inventory_refused(&e),
        })?;
        Ok(Created { id: id.to_string() })
    }
}
