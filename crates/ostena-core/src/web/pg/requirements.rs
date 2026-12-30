//! The requirements in the PostgreSQL store (ADR-0068): the portal side of
//! [`crate::requirements`].

use hyper::StatusCode;

use super::{PgWebBackend, broken};
use crate::error::CoreError;
use crate::inventory::Admin;
use crate::requirements;
use crate::web::WebError;
use crate::web::requirements::{RequirementsAnswer, RequirementsRequest};
use crate::web::session::SessionRecord;

fn refused(e: &CoreError) -> WebError {
    match e {
        CoreError::NotFound(_) => WebError::refused(
            StatusCode::NOT_FOUND,
            e.code(),
            "destination ou groupe de comptes inconnu",
        ),
        CoreError::AuditWrite(_) => WebError::refused(
            StatusCode::SERVICE_UNAVAILABLE,
            e.code(),
            "chaîne d'audit indisponible",
        ),
        e => WebError::from(broken(e)),
    }
}

impl PgWebBackend {
    /// `/api/v1/admin/requirements`, as the holder of
    /// `requirements.manage` of `session`.
    pub(super) async fn requirements_of(
        &self,
        session: &SessionRecord,
        request: RequirementsRequest,
    ) -> Result<RequirementsAnswer, WebError> {
        let pool = self.auth.pool();
        match request {
            RequirementsRequest::List(part) => requirements::list(pool, &part)
                .await
                .map(RequirementsAnswer::List),
            RequirementsRequest::Set(change) => {
                requirements::set(pool, Admin::Portal(session.user), &change)
                    .await
                    .map(|()| RequirementsAnswer::Done)
            }
        }
        .map_err(|e| refused(&e))
    }
}
