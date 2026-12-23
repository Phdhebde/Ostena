//! `POST /v1/audit/user-export` (`ostena audit user-export`): the data the
//! core holds on a person (right of access, GDPR art. 15; plan M3, R6).
//!
//! Signed by the key of the login session of the auditor, like `ostena
//! audit hmac`; only an active user of the `audit` role, on a valid
//! session, gets an answer, anyone else `AUTH-E001` after the refusal
//! floor. The document is built in a read-only snapshot
//! ([`crate::user_export`]), then `user.data_exported` is written
//! (granting: nothing is served unless it is recorded) with the person,
//! the SHA-256 and size of the document, the number of events and the
//! range of the chain read. The role is checked again in the transaction
//! of the record.

use std::net::SocketAddr;

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::api::login::{self, MAX_USER_EXPORT, UserExportRequest};
use ostena_common::api::web::{Channel, Role};

use super::name_hmac::is_auditor;
use super::{Cause, Failure, PgAuthenticator, user_event};
use crate::api::{ApiCode, ApiError};
use crate::audit;
use crate::error::CoreError;
use crate::store::unix_now;
use crate::user_export::{self, Built};

impl PgAuthenticator {
    /// Checks the session and the role of `request`, builds the document
    /// of the person and records its export. The inner error is a refusal
    /// to an auditor: unknown person, document too large.
    pub(super) async fn export_user(
        &self,
        request: &UserExportRequest,
        peer: SocketAddr,
    ) -> Result<Result<Vec<u8>, ApiError>, Failure> {
        let (session, subject, sha256) = self.signed(
            &request.signed_part(),
            &login::user_export_message(
                &request.login_session,
                request.issued_at,
                request.since,
                &request.name,
            ),
        )?;
        let mut conn = self.pool.acquire().await?;
        if !is_auditor(&mut conn, session, &sha256, subject, unix_now()).await? {
            return Err(Failure::Refused(Cause::NotAuditor, Some(subject)));
        }
        drop(conn);
        let export =
            match user_export::build(&self.pool, &request.name, request.since, MAX_USER_EXPORT)
                .await?
            {
                Built::Done(export) => export,
                Built::Unknown => {
                    tracing::info!(
                        event = "audit.user_export_unknown",
                        user = %subject,
                        client_addr = %peer,
                        "export d'une personne : aucun compte de ce nom"
                    );
                    return Ok(Err(ApiError::new(
                        ApiCode::UnknownPerson,
                        "aucun compte de ce nom",
                    )));
                }
                Built::TooLarge => {
                    tracing::info!(
                        event = "audit.user_export_too_large",
                        user = %subject,
                        max = MAX_USER_EXPORT,
                        client_addr = %peer,
                        "export d'une personne trop grand"
                    );
                    return Ok(Err(ApiError::new(
                        ApiCode::ExportTooLarge,
                        format!(
                            "document de plus de {} Mio : restreindre les événements (--since)",
                            MAX_USER_EXPORT / (1024 * 1024)
                        ),
                    )));
                }
            };
        let mut tx = self.pool.begin().await?;
        // The role may have been revoked while the document was built.
        if !is_auditor(&mut tx, session, &sha256, subject, unix_now()).await? {
            return Err(Failure::Refused(Cause::NotAuditor, Some(subject)));
        }
        let mut event = user_event(EventKind::UserDataExported, Outcome::Success, subject)
            .uuid(field::USER_ID, export.user.to_bytes())
            .uuid(field::LOGIN_SESSION, session.to_bytes())
            .bytes(field::SHA256, export.sha256)
            .u64(field::SIZE, export.document.len() as u64)
            .u64(field::EVENTS, export.events)
            .text(field::ROLE, Role::Audit.as_str())
            .text(field::CLIENT_ADDR, peer.to_string())
            .text(field::CHANNEL, Channel::Cli.as_str());
        if let Some((first, last)) = export.range {
            event = event
                .u64(field::FIRST_SEQ, first)
                .u64(field::LAST_SEQ, last);
        }
        if let Some(since) = request.since {
            event = event.u64(field::VALID_FROM, since);
        }
        // Granting, last statement before the commit.
        let appended = audit::append(&mut tx, event).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&[appended]);
        tracing::info!(
            event = "user.data_exported",
            login_session = %session,
            user = %subject,
            person = %export.user,
            size = export.document.len(),
            events = export.events,
            client_addr = %peer,
            "données d'une personne exportées pour le rôle audit"
        );
        Ok(Ok(export.document))
    }
}
