//! The security page in the PostgreSQL store (ADR-0060): the portal side of
//! [`crate::security`].

use std::net::SocketAddr;

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::api::security::{PastAccess, PastQuestion};
use ostena_common::api::vault::VaultSummary;
use ostena_common::api::web::{Channel, Role, WireError};

use super::{PgWebBackend, broken};
use crate::api::{ApiCode, ApiError};
use crate::authn::user_event;
use crate::error::CoreError;
use crate::history::{self, Built};
use crate::store::unix_now;
use crate::web::security::{SecurityAnswer, SecurityRequest};
use crate::web::session::SessionRecord;
use crate::web::{WebCode, WebError};
use crate::{audit, security};

impl PgWebBackend {
    /// `/api/v1/security…`.
    pub(super) async fn security_of(
        &self,
        session: &SessionRecord,
        request: SecurityRequest,
        peer: SocketAddr,
    ) -> Result<SecurityAnswer, WebError> {
        let pool = self.auth.pool();
        Ok(match request {
            SecurityRequest::State => {
                let vault = match &self.checkouts {
                    Some(checkouts) => checkouts.summary().await.map_err(|e| broken(&e))?,
                    None => VaultSummary::default(),
                };
                let state = security::state(pool, &vault, unix_now()).await;
                SecurityAnswer::State(state.map_err(|e| broken(&e))?)
            }
            SecurityRequest::Choices(query) => {
                let found = security::choices(pool, &query).await;
                SecurityAnswer::Choices(found.map_err(|e| broken(&e))?)
            }
            SecurityRequest::Past(asked) => {
                SecurityAnswer::Past(self.past_access(session, &asked, peer).await?)
            }
        })
    }

    /// `POST /api/v1/security/access-at`: the question of `ostena audit
    /// access-at` (ADR-0040), and nothing is shown without its record.
    async fn past_access(
        &self,
        session: &SessionRecord,
        asked: &PastQuestion,
        peer: SocketAddr,
    ) -> Result<PastAccess, WebError> {
        let pool = self.auth.pool();
        let Some(question) = (security::question(pool, asked).await).map_err(|e| broken(&e))?
        else {
            return Err(WebCode::NotFound.into());
        };
        let answer =
            match (history::build(pool, &question, unix_now()).await).map_err(|e| broken(&e))? {
                Built::Done(answer) => answer,
                Built::Unknown(_) => return Err(WebCode::NotFound.into()),
                Built::Future => {
                    return Err(WebError::body(&WireError::Field("at", "instant à venir")));
                }
                Built::TooLarge => {
                    return Err(ApiError::new(
                        ApiCode::ExportTooLarge,
                        "réponse trop longue : précisez la question",
                    )
                    .into());
                }
            };
        let told = (security::told(pool, &answer.content).await).map_err(|e| broken(&e))?;
        let mut event = user_event(EventKind::AccessHistoryRead, Outcome::Success, session.user)
            .uuid(field::LOGIN_SESSION, session.login_session.to_bytes())
            .u64(field::AT, question.at)
            .u64(field::RESULTS, answer.content.total)
            .text(field::ROLE, Role::Audit.as_str())
            .text(field::CLIENT_ADDR, peer.to_string())
            .text(field::CHANNEL, Channel::Web.as_str());
        if let Some(user) = answer.user {
            event = event.uuid(field::USER_ID, user.to_bytes());
        }
        if let (Some(id), Some(name)) = (answer.resource, question.resource) {
            event = event
                .uuid(field::RESOURCE_ID, id.to_bytes())
                .text(field::RESOURCE, name);
        }
        let written = async {
            let mut tx = pool.begin().await?;
            let appended = audit::append(&mut tx, event).await?;
            tx.commit().await?;
            Ok::<_, CoreError>(appended)
        };
        let appended = written.await.map_err(|e| broken(&e))?;
        self.auth.recorder().critical(&[appended]);
        Ok(told)
    }
}
