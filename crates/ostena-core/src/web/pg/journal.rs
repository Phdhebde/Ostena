//! The journal in the PostgreSQL store (ADR-0055): the portal side of
//! [`crate::journal`].

use std::net::SocketAddr;
use std::time::Duration;

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::api::journal::{JournalAnswer, JournalRequest, JournalTopic};
use ostena_common::api::web::Channel;

use super::{PgWebBackend, broken};
use crate::api::ApiError;
use crate::authn::user_event;
use crate::error::CoreError;
use crate::web::WebError;
use crate::web::session::SessionRecord;
use crate::{audit, journal};

/// Longest reading of the journal.
const LONGEST: Duration = Duration::from_secs(15);

impl PgWebBackend {
    /// `POST /api/v1/audit/journal`: nothing is shown without its record.
    pub(super) async fn journal_of(
        &self,
        session: &SessionRecord,
        asked: &JournalRequest,
        peer: SocketAddr,
    ) -> Result<JournalAnswer, WebError> {
        let pool = self.auth.pool();
        let Ok(read) = tokio::time::timeout(LONGEST, journal::read(pool, asked)).await else {
            return Err(ApiError::unavailable().into());
        };
        let answer = read.map_err(|e| broken(&e))?;
        let mut event = user_event(EventKind::AuditJournalRead, Outcome::Success, session.user)
            .uuid(field::LOGIN_SESSION, session.login_session.to_bytes())
            .text(field::CHANNEL, Channel::Web.as_str())
            .text(field::CLIENT_ADDR, peer.to_string())
            .text(
                field::TOPIC,
                asked.topic.map_or("changes", JournalTopic::as_str),
            )
            .u64(field::RESULTS, answer.entries.len() as u64);
        if let Some(text) = &asked.query {
            event = event.text(field::LOOKED_FOR, text.clone());
        }
        if let (Some(last), Some(first)) = (answer.entries.first(), answer.entries.last()) {
            event = event
                .u64(field::FIRST_SEQ, first.seq)
                .u64(field::LAST_SEQ, last.seq);
        }
        let written = async {
            let mut tx = pool.begin().await?;
            let appended = audit::append(&mut tx, event).await?;
            tx.commit().await?;
            Ok::<_, CoreError>(appended)
        };
        let appended = written.await.map_err(|e| broken(&e))?;
        self.auth.recorder().critical(&[appended]);
        Ok(answer)
    }
}
