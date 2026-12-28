//! The rights in the PostgreSQL store (ADR-0052, section 5): the portal
//! side of [`crate::rights`].

use hyper::StatusCode;
use ostena_common::api::administration::Permission;
use ostena_common::api::portal::Created;
use ostena_common::api::rights::NewRight;

use super::{PgWebBackend, broken};
use crate::access;
use crate::error::CoreError;
use crate::inventory::{Admin, MAX_RIGHT_SECS};
use crate::rights;
use crate::store::unix_now;
use crate::web::WebError;
use crate::web::rights::{RightsAnswer, RightsRequest};
use crate::web::session::SessionRecord;

/// The answer to a refusal: its code and message.
fn rights_refused(e: &CoreError) -> WebError {
    let (status, message) = match e {
        CoreError::Invalid(message) => (StatusCode::BAD_REQUEST, message.clone()),
        CoreError::NotFound(_) => (
            StatusCode::NOT_FOUND,
            "personne, groupe, destination ou droit inconnu, ou plus en vigueur".to_owned(),
        ),
        CoreError::AuditWrite(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "chaîne d'audit indisponible".to_owned(),
        ),
        e => return WebError::from(broken(e)),
    };
    tracing::info!(event = "rights.refused", code = e.code(), "{e}");
    WebError::refused(status, e.code(), message)
}

/// The end of `right` within its bounds: said about its field.
fn check_end(right: &NewRight, now: u64) -> Result<(), WebError> {
    match right.valid_until {
        Some(until) if until <= now || until > now + MAX_RIGHT_SECS => Err(WebError::refused(
            StatusCode::BAD_REQUEST,
            "CORE-E012",
            "fin du droit : dans le futur, à 366 jours au plus, ou aucune",
        )
        .about(Some("valid_until"))),
        _ => Ok(()),
    }
}

impl PgWebBackend {
    /// `/api/v1/admin/rights…`, as the holder of the role `policy` of
    /// `session`.
    pub(super) async fn rights_of(
        &self,
        session: &SessionRecord,
        request: RightsRequest,
    ) -> Result<RightsAnswer, WebError> {
        let (pool, admin, now) = (self.auth.pool(), Admin::Portal(session.user), unix_now());
        let refused = |e: CoreError| rights_refused(&e);
        // The same limit for every permission of the role (ADR-0057).
        let within = session.limit(Permission::AccessesView);
        Ok(match request {
            RightsRequest::List(query) => RightsAnswer::Rights(
                rights::list(pool, &query, within, now)
                    .await
                    .map_err(refused)?,
            ),
            RightsRequest::Map(query) => RightsAnswer::Map(
                rights::map(pool, &query, within, now)
                    .await
                    .map_err(refused)?,
            ),
            RightsRequest::InPlace(between) => RightsAnswer::Rights(
                rights::in_place(pool, &between, within, now)
                    .await
                    .map_err(refused)?,
            ),
            RightsRequest::Choices(query) => RightsAnswer::Choices(
                rights::choices(pool, &query, within)
                    .await
                    .map_err(refused)?,
            ),
            RightsRequest::Give(right) => {
                check_end(&right, now)?;
                if let Some(group) = within {
                    rights::check_target(pool, group, &right, now)
                        .await
                        .map_err(refused)?;
                }
                let id = rights::give(pool, admin, &right).await.map_err(refused)?;
                RightsAnswer::Created(Created { id: id.to_string() })
            }
            RightsRequest::TakeBack(id) => {
                if let Some(group) = within {
                    rights::check_right(pool, group, &id.to_string(), now)
                        .await
                        .map_err(refused)?;
                }
                rights::take_back(pool, admin, id).await.map_err(refused)?;
                RightsAnswer::Done
            }
            RightsRequest::Check(question) => {
                let web = self.access.as_ref().ok_or_else(|| {
                    WebError::refused(
                        StatusCode::SERVICE_UNAVAILABLE,
                        access::POLICY_UNAVAILABLE,
                        access::label(access::POLICY_UNAVAILABLE),
                    )
                })?;
                let answer = rights::check(
                    pool,
                    &question,
                    within,
                    |user, at| web.policies.decisions_of(user, at),
                    |group| web.agents.pick(group).is_some(),
                    now,
                )
                .await
                .map_err(refused)?;
                RightsAnswer::Checked(answer)
            }
        })
    }
}
