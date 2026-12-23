//! `POST /v1/audit/access-at` (`ostena audit access-at`): who had access to
//! what at a past instant (ADR-0040).
//!
//! Signed by the key of the login session of the auditor, like `ostena
//! audit user-export`; only an active user of the `audit` role, on a valid
//! session, gets an answer, anyone else `AUTH-E001` after the refusal
//! floor. The answer is built in a read-only snapshot ([`crate::history`]),
//! then `access_history.read` is written (granting: nothing is served
//! unless it is recorded) with the question, the number of accesses, and
//! the SHA-256 and size of the document. The role is checked again in the
//! transaction of the record.

use std::net::SocketAddr;

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::api::history::{AccessAtRequest, MAX_ACCESS_AT, access_at_message};
use ostena_common::api::web::{Channel, Role};

use super::name_hmac::is_auditor;
use super::{Cause, Failure, PgAuthenticator, user_event};
use crate::api::{ApiCode, ApiError};
use crate::audit;
use crate::error::CoreError;
use crate::history::{self, Built};
use crate::store::unix_now;

impl PgAuthenticator {
    /// Checks the session and the role of `request`, builds the answer and
    /// records its reading. The inner error is a refusal to an auditor:
    /// unknown name, instant in the future, document too large.
    pub(super) async fn read_access_at(
        &self,
        request: &AccessAtRequest,
        peer: SocketAddr,
    ) -> Result<Result<Vec<u8>, ApiError>, Failure> {
        let question = &request.question;
        let (session, subject, sha256) = self.signed(
            &request.signed_part(),
            &access_at_message(&request.login_session, request.issued_at, question),
        )?;
        let mut conn = self.pool.acquire().await?;
        if !is_auditor(&mut conn, session, &sha256, subject, unix_now()).await? {
            return Err(Failure::Refused(Cause::NotAuditor, Some(subject)));
        }
        drop(conn);
        let refusal = match history::build(&self.pool, question, unix_now()).await? {
            Built::Done(answer) => {
                return self
                    .record_access_at(request, (session, subject, sha256), *answer, peer)
                    .await
                    .map(Ok);
            }
            Built::Unknown(what) => ApiError::new(
                ApiCode::UnknownPerson,
                format!("{what} : aucune de ce nom dans l'inventaire du core"),
            ),
            Built::Future => ApiError::new(ApiCode::BadRequest, "at : instant à venir"),
            Built::TooLarge => ApiError::new(
                ApiCode::ExportTooLarge,
                format!(
                    "réponse de plus de {} Mio : restreindre la question",
                    MAX_ACCESS_AT / (1024 * 1024)
                ),
            ),
        };
        tracing::info!(
            event = "audit.access_at_unanswered",
            user = %subject,
            client_addr = %peer,
            "consultation des accès passés sans réponse : {refusal}"
        );
        Ok(Err(refusal))
    }

    async fn record_access_at(
        &self,
        request: &AccessAtRequest,
        (session, subject, sha256): (ostena_tunnel::Uuid, ostena_tunnel::Uuid, [u8; 32]),
        answer: history::Answer,
        peer: SocketAddr,
    ) -> Result<Vec<u8>, Failure> {
        let question = &request.question;
        let mut tx = self.pool.begin().await?;
        // The role may have been revoked while the answer was built.
        if !is_auditor(&mut tx, session, &sha256, subject, unix_now()).await? {
            return Err(Failure::Refused(Cause::NotAuditor, Some(subject)));
        }
        let mut event = user_event(EventKind::AccessHistoryRead, Outcome::Success, subject)
            .uuid(field::LOGIN_SESSION, session.to_bytes())
            .u64(field::AT, question.at)
            .u64(field::RESULTS, answer.content.total)
            .bytes(field::SHA256, answer.sha256)
            .u64(field::SIZE, answer.document.len() as u64)
            .text(field::ROLE, Role::Audit.as_str())
            .text(field::CLIENT_ADDR, peer.to_string())
            .text(field::CHANNEL, Channel::Cli.as_str());
        if let Some(user) = answer.user {
            event = event.uuid(field::USER_ID, user.to_bytes());
        }
        if let (Some(id), Some(name)) = (answer.resource, &question.resource) {
            event = event
                .uuid(field::RESOURCE_ID, id.to_bytes())
                .text(field::RESOURCE, name.clone());
        }
        if let (Some(id), Some(name)) = (answer.account, &question.account) {
            event = event
                .uuid(field::ACCOUNT_ID, id.to_bytes())
                .text(field::ACCOUNT, name.clone());
        }
        // Granting, last statement before the commit.
        let appended = audit::append(&mut tx, event).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&[appended]);
        tracing::info!(
            event = "access_history.read",
            login_session = %session,
            user = %subject,
            at = question.at,
            results = answer.content.total,
            client_addr = %peer,
            "accès passés consultés pour le rôle audit"
        );
        Ok(answer.document)
    }
}
