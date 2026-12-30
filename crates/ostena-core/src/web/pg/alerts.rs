//! The alerts outside the portal in the PostgreSQL store (ADR-0066): the
//! portal side of [`crate::alerts`].

use std::time::Instant;

use hyper::StatusCode;
use ostena_common::api::portal::Created;

use super::{PgWebBackend, broken};
use crate::alerts::AlertError;
use crate::api::ApiError;
use crate::error::CoreError;
use crate::inventory::Admin;
use crate::web::WebError;
use crate::web::alerts::{AlertsAnswer, AlertsRequest};
use crate::web::session::SessionRecord;
use crate::{access, rate};

/// The answer to a refusal: its code, its message and the field at fault.
fn refused(e: AlertError) -> WebError {
    let e = match e {
        AlertError::Field(field, message) => {
            return WebError::refused(StatusCode::BAD_REQUEST, "CORE-E012", message)
                .about(Some(field));
        }
        AlertError::Core(e) => e,
    };
    let (status, message, field) = match &e {
        CoreError::Exists(message) => (StatusCode::CONFLICT, message.clone(), Some("name")),
        CoreError::NotFound(_) => (
            StatusCode::NOT_FOUND,
            "destination inconnue ou supprimée".to_owned(),
            None,
        ),
        CoreError::AuditWrite(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "chaîne d'audit indisponible".to_owned(),
            None,
        ),
        _ => return WebError::from(broken(&e)),
    };
    WebError::refused(status, e.code(), message).about(field)
}

impl PgWebBackend {
    /// `/api/v1/admin/alerts…`, as the holder of `alerts.manage` of
    /// `session`.
    pub(super) async fn alerts_of(
        &self,
        session: &SessionRecord,
        request: AlertsRequest,
    ) -> Result<AlertsAnswer, WebError> {
        let alerts =
            (self.alerts.as_ref()).ok_or_else(|| WebError::from(ApiError::unavailable()))?;
        let by = Admin::Portal(session.user);
        Ok(match request {
            AlertsRequest::List => {
                AlertsAnswer::Destinations(alerts.list().await.map_err(|e| refused(e.into()))?)
            }
            AlertsRequest::Create(new) => {
                let id = alerts.create(by, &new).await.map_err(refused)?;
                AlertsAnswer::Created(Created { id: id.to_string() })
            }
            AlertsRequest::Change(id, change) => {
                alerts.change(by, id, &change).await.map_err(refused)?;
                AlertsAnswer::Done
            }
            AlertsRequest::Test(id) => {
                if let rate::Decision::Refused { log } =
                    self.tests.check(session.user, Instant::now())
                {
                    if let Some(refused) = log {
                        tracing::warn!(event = "alert.test_rate_limited", user = %session.user, refused);
                    }
                    return Err(WebError::refused(
                        StatusCode::TOO_MANY_REQUESTS,
                        access::RATE_LIMITED,
                        access::label(access::RATE_LIMITED),
                    ));
                }
                AlertsAnswer::Tested(alerts.test(by, id).await.map_err(refused)?)
            }
            AlertsRequest::Delete(id) => {
                alerts.delete(by, id).await.map_err(refused)?;
                AlertsAnswer::Done
            }
        })
    }
}
