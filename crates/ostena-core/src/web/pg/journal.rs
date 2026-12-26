//! The journal in the PostgreSQL store (ADR-0055): the portal side of
//! [`crate::journal`].

use std::net::SocketAddr;
use std::time::Duration;

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::api::journal::{
    JournalAnswer, JournalFacet, JournalFilter, JournalRequest, JournalTopic,
};
use ostena_common::api::web::Channel;
use tokio::sync::Semaphore;

use super::{PgWebBackend, broken};
use crate::api::ApiError;
use crate::authn::user_event;
use crate::error::CoreError;
use crate::store::{truncate, unix_now};
use crate::web::WebError;
use crate::web::session::SessionRecord;
use crate::{audit, journal};

/// Longest reading of the journal.
const LONGEST: Duration = Duration::from_secs(15);

/// Readings at once: each may go through thousands of records.
static READINGS: Semaphore = Semaphore::const_new(2);

/// The topics asked for, none of which names anyone.
fn topics(asked: &JournalRequest) -> String {
    let known = |f: &&JournalFilter| {
        f.on == JournalFacet::Topic && JournalTopic::ALL.iter().any(|t| t.as_str() == f.value)
    };
    let named: Vec<String> = (asked.filters.iter().filter(known))
        .map(|f| format!("{}{}", if f.not { "-" } else { "" }, f.value))
        .collect();
    if named.is_empty() {
        "all".to_owned()
    } else {
        named.join(",")
    }
}

/// The text looked for, then the other filters: they may name people.
fn looked_for(asked: &JournalRequest) -> String {
    let filters = (asked.filters.iter())
        .filter(|f| f.on != JournalFacet::Topic)
        .map(|f| {
            let not = if f.not { "-" } else { "" };
            format!("{not}{}:{}", f.on.as_str(), f.value)
        });
    let parts: Vec<String> = asked.query.iter().cloned().chain(filters).collect();
    parts.join(" ")
}

/// Most records that following skips without a trace of its own.
const FOLLOWED: u64 = 1_000;

/// Whether `answer` tells nothing but that nothing happened lately: following
/// would otherwise fill the chain with its own readings. Counts, or a long
/// past where something is not, are told: they are recorded.
fn only_followed(asked: &JournalRequest, answer: &JournalAnswer) -> bool {
    answer.entries.is_empty()
        && !asked.summary
        && (asked.after).is_some_and(|after| answer.tip.saturating_sub(after) <= FOLLOWED)
}

impl PgWebBackend {
    /// `POST /api/v1/audit/journal`: nothing is shown without its record.
    pub(super) async fn journal_of(
        &self,
        session: &SessionRecord,
        asked: &JournalRequest,
        peer: SocketAddr,
    ) -> Result<JournalAnswer, WebError> {
        let pool = self.auth.pool();
        let reading = async {
            // Never closed.
            let _place = READINGS.acquire().await;
            journal::read(pool, asked, unix_now()).await
        };
        let Ok(read) = tokio::time::timeout(LONGEST, reading).await else {
            return Err(ApiError::unavailable().into());
        };
        let answer = read.map_err(|e| broken(&e))?;
        if only_followed(asked, &answer) {
            return Ok(answer);
        }
        let mut event = user_event(EventKind::AuditJournalRead, Outcome::Success, session.user)
            .uuid(field::LOGIN_SESSION, session.login_session.to_bytes())
            .text(field::CHANNEL, Channel::Web.as_str())
            .text(field::CLIENT_ADDR, peer.to_string())
            .text(field::TOPIC, topics(asked))
            .u64(field::RESULTS, answer.entries.len() as u64);
        let looked_for = looked_for(asked);
        if !looked_for.is_empty() {
            event = event.text(field::LOOKED_FOR, truncate(&looked_for));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_following_lately_leaves_no_trace() {
        let answer = |tip| JournalAnswer {
            entries: Vec::new(),
            next: None,
            reached: None,
            tip,
            summary: None,
        };
        let follow = JournalRequest {
            after: Some(10),
            ..JournalRequest::default()
        };
        assert!(only_followed(&follow, &answer(10)));
        assert!(only_followed(&follow, &answer(10 + FOLLOWED)));
        // That a name is nowhere in the past is something learnt.
        assert!(!only_followed(&follow, &answer(11 + FOLLOWED)));
        assert!(!only_followed(&JournalRequest::default(), &answer(0)));
        let counted = JournalRequest {
            summary: true,
            ..follow
        };
        assert!(!only_followed(&counted, &answer(10)));
    }
}
