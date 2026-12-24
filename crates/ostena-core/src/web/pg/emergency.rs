//! The emergency accesses in the PostgreSQL store (ADR-0039, section 11):
//! the portal side of [`crate::emergency`].

use ostena_common::api::emergency::{EmergencyList, EmergencyReview, NewEmergency};
use ostena_common::api::portal::Created;
use ostena_tunnel::Uuid;

use super::{PgWebBackend, broken};
use crate::api::{ApiCode, ApiError};
use crate::emergency::{Emergencies, EmergencyCode, EmergencyError, Whose, list};
use crate::rate;
use crate::store::unix_now;
use crate::web::WebError;
use crate::web::session::SessionRecord;

/// The answer to a refusal: its stable code and message; a failure of the
/// store is `503`.
fn emergency_refused(e: &EmergencyError) -> WebError {
    match e {
        EmergencyError::Refused(code) => {
            tracing::info!(event = "emergency.refused", code = code.as_str());
            WebError::refused(code.status(), code.as_str(), code.message())
        }
        EmergencyError::Core(e) => WebError::from(broken(e)),
    }
}

impl PgWebBackend {
    fn emergencies_or_refuse(&self) -> Result<&Emergencies, WebError> {
        self.emergencies
            .as_ref()
            .ok_or_else(|| emergency_refused(&EmergencyError::Refused(EmergencyCode::NotOffered)))
    }

    /// `GET /api/v1/emergency-accesses`, and `GET /api/v1/emergency-reviews`
    /// for those of the `others`. Read without `[core.approval.emergency]`
    /// too: what was opened before stays to be reviewed.
    pub(super) async fn emergencies_of(
        &self,
        session: &SessionRecord,
        others: bool,
    ) -> Result<EmergencyList, WebError> {
        let whose = if others {
            Whose::Others(session.user)
        } else {
            Whose::Person(session.user)
        };
        let accesses = list(self.auth.pool(), whose, unix_now())
            .await
            .map_err(|e| WebError::from(broken(&e)))?;
        Ok(EmergencyList { accesses })
    }

    /// `POST /api/v1/emergency-accesses`.
    pub(super) async fn emergency_opened(
        &self,
        session: &SessionRecord,
        request: NewEmergency,
    ) -> Result<Created, WebError> {
        let emergencies = self.emergencies_or_refuse()?;
        if let rate::Decision::Refused { log } = self
            .emergency_requests
            .check(session.user, std::time::Instant::now())
        {
            if let Some(refused) = log {
                tracing::warn!(
                    event = "emergency.rate_limited",
                    user = %session.user,
                    refused,
                    "accès d'urgence demandés au-delà de la limite"
                );
            }
            return Err(ApiError::new(
                ApiCode::RateLimited,
                "trop de demandes d'accès d'urgence : réessayez dans 30 s",
            )
            .into());
        }
        let opened = emergencies
            .open(session.user, &request, unix_now())
            .await
            .map_err(|e| emergency_refused(&e))?;
        Ok(Created {
            id: opened.id.to_string(),
        })
    }

    /// `POST /api/v1/emergency-accesses/{id}/end`.
    pub(super) async fn emergency_ended(
        &self,
        session: &SessionRecord,
        id: Uuid,
    ) -> Result<(), WebError> {
        self.emergencies_or_refuse()?
            .end(session.user, id, unix_now())
            .await
            .map_err(|e| emergency_refused(&e))
    }

    /// `POST /api/v1/emergency-reviews/{id}`.
    pub(super) async fn emergency_reviewed(
        &self,
        session: &SessionRecord,
        id: Uuid,
        review: EmergencyReview,
    ) -> Result<(), WebError> {
        self.emergencies_or_refuse()?
            .review(session.user, id, review.verdict, &review.note, unix_now())
            .await
            .map_err(|e| emergency_refused(&e))
    }
}
