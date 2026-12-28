//! The search in the history of the sessions in the PostgreSQL store
//! (ADR-0046): the portal side of [`crate::search`].

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::Duration;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::administration::Permission;
use ostena_common::api::search::{SearchAnswer, SearchHit, SearchRequest};
use ostena_common::api::web::{Channel, Role, WireError};
use ostena_recorder::search::{Query, QueryError};
use ostena_tunnel::Uuid;

use super::{PgWebBackend, broken};
use crate::audit;
use crate::error::CoreError;
use crate::search::{self, BUSY, DISABLED, FindError, Found, Search, TOO_LONG};
use crate::store::uuid;
use crate::transcripts::Transcripts;
use crate::web::session::SessionRecord;
use crate::web::{WebCode, WebError, search_refused};

/// Searches at the same time, for the whole core.
pub(super) const MAX_SEARCHES: usize = 4;
/// Longest wait for a place.
const PLACE_WAIT: Duration = Duration::from_secs(5);
/// Longest search, its checks in the recordings included.
const LONGEST: Duration = Duration::from_secs(15);

impl PgWebBackend {
    /// `POST /api/v1/search`.
    pub(super) async fn searched(
        &self,
        session: &SessionRecord,
        request: SearchRequest,
        peer: SocketAddr,
    ) -> Result<SearchAnswer, WebError> {
        let transcripts = self
            .transcripts
            .clone()
            .filter(|t| t.recording_kid().is_some());
        let (Some(places), Some(transcripts)) = (self.searches.clone(), transcripts) else {
            return Err(search_refused(DISABLED));
        };
        if request.everyone && !session.may(Permission::SessionsReplay) {
            return Err(WebCode::Role.into());
        }
        let reason = match (request.everyone, request.reason) {
            (true, None) => return Err(WebCode::ReplayReason.into()),
            (true, reason) => reason,
            (false, _) => None,
        };
        let query = Query::parse(&request.query).map_err(|e| {
            WebError::body(&WireError::Field(
                "query",
                match e {
                    QueryError::Empty => "au moins une lettre ou un chiffre",
                    QueryError::TooLong => "16 termes de 128 octets au plus",
                },
            ))
        })?;
        let Ok(Ok(_place)) = tokio::time::timeout(PLACE_WAIT, places.acquire_owned()).await else {
            return Err(search_refused(BUSY));
        };
        let asked = Search {
            query,
            user: (!request.everyone).then_some(session.user),
            filter: request.filter,
            from: request.from,
            until: request.until,
        };
        let found = search::find(self.auth.pool(), &transcripts, &asked);
        let found = match tokio::time::timeout(LONGEST, found).await {
            Ok(Ok(found)) => found,
            Ok(Err(FindError::Core(e))) => return Err(broken(&e).into()),
            Ok(Err(FindError::TooLong)) | Err(_) => return Err(search_refused(TOO_LONG)),
        };
        let ids: BTreeSet<String> = found.hits.iter().map(|h| h.session.to_string()).collect();
        let ids: Vec<String> = ids.into_iter().collect();
        let sessions = self.sessions_by_id(&ids, request.everyone).await?;
        let (more, pending) = (found.more, found.pending);
        self.search_recorded(
            session,
            &transcripts,
            (&request.query, reason.as_deref()),
            &found,
            peer,
        )
        .await?;
        let hits = found
            .hits
            .into_iter()
            .filter_map(|hit| {
                Some(SearchHit {
                    // Purged since: no longer shown.
                    session: sessions.get(&hit.session.to_string())?.clone(),
                    at: hit.at,
                    offset_ms: hit.offset_ms,
                    lines: hit.lines,
                    line: hit.line,
                })
            })
            .collect();
        Ok(SearchAnswer {
            hits,
            more,
            pending,
        })
    }

    /// Writes `recording.searched`, granting: nothing is shown if the search
    /// is not recorded. The audit role was shown lines of the sessions of
    /// others: each has its `recording.excerpt_shown`.
    async fn search_recorded(
        &self,
        session: &SessionRecord,
        transcripts: &Transcripts,
        (query, reason): (&str, Option<&str>),
        found: &Found,
        peer: SocketAddr,
    ) -> Result<(), WebError> {
        let event = |kind| {
            let event = Event::new(
                kind,
                Outcome::Success,
                ActorKind::User,
                session.user.to_string(),
            )
            .uuid(field::LOGIN_SESSION, session.login_session.to_bytes())
            .text(field::CHANNEL, Channel::Web.as_str())
            .text(field::CLIENT_ADDR, peer.to_string());
            match reason {
                Some(reason) => event
                    .text(field::ROLE, Role::Audit.as_str())
                    .text(field::REASON, reason),
                None => event,
            }
        };
        let mut events = vec![
            event(EventKind::RecordingSearched)
                .bytes(
                    field::QUERY_HMAC,
                    transcripts.query_tag(session.login_session, query),
                )
                .text(field::KID, transcripts.key_id())
                .u64(field::PASSAGES, found.hits.len() as u64),
        ];
        let written = async {
            if reason.is_some() {
                for (shown, user, passages) in self.owners(found).await? {
                    if user != session.user {
                        events.push(
                            event(EventKind::RecordingExcerptShown)
                                .uuid(field::ACCESS_SESSION, shown.to_bytes())
                                .uuid(field::USER_ID, user.to_bytes())
                                .u64(field::PASSAGES, passages),
                        );
                    }
                }
            }
            let mut tx = self.auth.pool().begin().await?;
            let mut appended = Vec::with_capacity(events.len());
            for event in events {
                appended.push(audit::append(&mut tx, event).await?);
            }
            tx.commit().await?;
            Ok::<_, CoreError>(appended)
        };
        let appended = written.await.map_err(|e| broken(&e))?;
        self.auth.recorder().critical(&appended);
        tracing::info!(
            event = "recording.searched",
            login_session = %session.login_session,
            passages = found.hits.len(),
            by_audit = reason.is_some(),
        );
        Ok(())
    }

    /// The sessions of `found`, their user and how many passages of each.
    async fn owners(&self, found: &Found) -> Result<Vec<(Uuid, Uuid, u64)>, CoreError> {
        let ids: Vec<String> = found.hits.iter().map(|h| h.session.to_string()).collect();
        let rows = sqlx::query!(
            r#"SELECT s.id::text AS "session!", l.user_id::text AS "user!", count(*) AS "n!"
               FROM unnest($1::text[]) AS hit (id)
               JOIN access_session s ON s.id = hit.id::uuid
               JOIN access_grant g ON g.jti = s.jti
               JOIN login_session l ON l.id = g.login_session_id
               GROUP BY s.id, l.user_id
               ORDER BY s.id"#,
            &ids,
        )
        .fetch_all(self.auth.pool())
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok((
                    uuid(&r.session)?,
                    uuid(&r.user)?,
                    u64::try_from(r.n).unwrap_or(0),
                ))
            })
            .collect()
    }
}
