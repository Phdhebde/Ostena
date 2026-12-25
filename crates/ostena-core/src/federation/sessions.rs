//! The end of the federated sessions (ADR-0047, section 5). No agent
//! reports it: the core closes them itself, then tells the application
//! (Back-Channel Logout 1.0). Those opened by an agent ([`super::carried`])
//! end with it, and the application is told too. An application that is not told, or does not
//! listen, keeps the person until its own delay: the inventory and the
//! portal say so, nothing claims otherwise.

use std::sync::Arc;
use std::time::Duration;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_authn::{form, provider};
use ostena_tunnel::Uuid;

use super::{Federation, new_id};
use crate::audit::{self, CORE_ACTOR};
use crate::error::CoreError;
use crate::identity::https::{Body, Endpoint};
use crate::store::{i64_of, truncate, unix_now, uuid};
use crate::web::session::IDLE_REASON;

/// How often the ended sessions are looked for.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// Longest call to an application.
pub const LOGOUT_TIMEOUT: Duration = Duration::from_secs(10);
/// Calls to an application that fail, before it is given up: about ten
/// minutes.
const MAX_ATTEMPTS: i32 = 8;
/// Sessions closed, or logouts sent, in one pass.
const BATCH: i64 = 64;
/// How long after the end of a session opened by an agent its application
/// is still told, seconds: a core that was stopped then says it late.
const CARRIED_SECS: u64 = 3600;
/// Longest answer read from an application.
const MAX_ANSWER: usize = 4096;

/// The `access.session_closed` record of a session without agent.
pub(super) fn closed_event(session: Uuid, client: Uuid, reason: &str) -> Event {
    Event::new(
        EventKind::AccessSessionClosed,
        Outcome::Success,
        ActorKind::Core,
        CORE_ACTOR,
    )
    .uuid(field::ACCESS_SESSION, session.to_bytes())
    .uuid(field::FEDERATION_CLIENT, client.to_bytes())
    .text(field::REASON, reason)
}

/// A logout to send.
struct Due {
    session: Uuid,
    client: Uuid,
    resource: String,
    sid: String,
    account: String,
    url: String,
    rsa: bool,
    attempts: i32,
}

impl Federation {
    /// One pass at `now`: the sessions over are closed, the applications
    /// told, what expired forgotten.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`], [`CoreError::AuditWrite`].
    pub async fn sweep(self: &Arc<Self>, now: u64) -> Result<(), CoreError> {
        self.close_ended(now).await?;
        self.carried_ended(now).await?;
        self.tell(now).await?;
        self.forget(now).await
    }

    /// Closes the sessions past their end, refused by the policy, cut by a
    /// supervisor, or whose person, login session or application is gone. A
    /// portal left idle does not close them: the person works at the
    /// application, and the end of the grant holds.
    async fn close_ended(&self, now: u64) -> Result<(), CoreError> {
        let mut tx = self.pool.begin().await?;
        let rows = sqlx::query!(
            r#"WITH over AS (
                   SELECT s.id, f.client_id, c.logout_url IS NOT NULL AND $3 AS told,
                          CASE WHEN s.cut_at IS NOT NULL THEN 'cut'
                               WHEN s.deadline_at <= $1 AND NOT s.deadline_refused THEN 'expired'
                               ELSE 'revoked' END AS reason
                   FROM access_session s
                   JOIN federation_session f ON f.session_id = s.id
                   JOIN federation_client c ON c.id = f.client_id
                   JOIN access_grant g ON g.jti = s.jti
                   JOIN login_session l ON l.id = g.login_session_id
                   JOIN app_user u ON u.id = l.user_id
                   WHERE s.closed_at IS NULL AND g.channel = 'federation'
                     AND (s.cut_at IS NOT NULL OR s.deadline_refused OR s.deadline_at <= $1
                          OR c.removed_at IS NOT NULL OR u.state <> 'active'
                          OR (l.revoked_at IS NOT NULL
                              AND l.revocation_reason IS DISTINCT FROM $2))
                   ORDER BY s.opened_at LIMIT $4
                   FOR UPDATE OF s
               ), told AS (
                   UPDATE federation_session f SET logout_at = $1 FROM over
                   WHERE f.session_id = over.id AND over.told
               )
               UPDATE access_session s SET closed_at = GREATEST(s.opened_at, $1),
                      close_reason = over.reason, bytes_to_target = 0, bytes_from_target = 0
               FROM over WHERE s.id = over.id
               RETURNING s.id::text AS "id!", over.client_id::text AS "client!",
                         over.reason AS "reason!""#,
            i64_of(now),
            IDLE_REASON,
            self.logout.is_some(),
            BATCH,
        )
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            return Ok(());
        }
        let events = rows
            .iter()
            .map(|r| Ok(closed_event(uuid(&r.id)?, uuid(&r.client)?, &r.reason)))
            .collect::<Result<Vec<_>, CoreError>>()?;
        let appended = audit::append_many(&mut tx, events).await?;
        tx.commit().await?;
        self.recorder.critical(&appended);
        Ok(())
    }

    /// The sessions whose assertion an agent carried end with it: only the
    /// application is left to tell.
    async fn carried_ended(&self, now: u64) -> Result<(), CoreError> {
        if self.logout.is_none() {
            return Ok(());
        }
        sqlx::query!(
            "UPDATE federation_session f SET logout_at = $1
             FROM access_session s, access_grant g, federation_client c
             WHERE s.id = f.session_id AND g.jti = s.jti AND c.id = f.client_id
               AND g.channel <> 'federation' AND c.logout_url IS NOT NULL
               AND s.closed_at > $2 AND f.logout_at IS NULL AND f.logout_attempts = 0",
            i64_of(now),
            i64_of(now.saturating_sub(CARRIED_SECS)),
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Sends the logouts due at `now`, all at once.
    async fn tell(self: &Arc<Self>, now: u64) -> Result<(), CoreError> {
        let rows = sqlx::query!(
            r#"SELECT f.session_id::text AS "session!", f.client_id::text AS "client!",
                      f.sid::text AS "sid!", f.logout_attempts, c.logout_url AS "url!", c.rsa,
                      g.account, r.name
               FROM federation_session f
               JOIN federation_client c ON c.id = f.client_id AND c.logout_url IS NOT NULL
               JOIN access_session s ON s.id = f.session_id
               JOIN access_grant g ON g.jti = s.jti
               JOIN resource r ON r.id = g.resource_id
               WHERE f.logout_at <= $1 ORDER BY f.logout_at LIMIT $2"#,
            i64_of(now),
            BATCH,
        )
        .fetch_all(&self.pool)
        .await?;
        let mut calls = tokio::task::JoinSet::new();
        for r in rows {
            let due = Due {
                session: uuid(&r.session)?,
                client: uuid(&r.client)?,
                resource: r.name,
                sid: r.sid,
                account: r.account,
                url: r.url,
                rsa: r.rsa,
                attempts: r.logout_attempts,
            };
            let federation = self.clone();
            calls.spawn(async move {
                let result = federation.call(&due).await;
                (due, result)
            });
        }
        while let Some(done) = calls.join_next().await {
            let (due, result) = done.map_err(|e| CoreError::Database(e.to_string()))?;
            self.told(&due, result).await?;
        }
        Ok(())
    }

    /// Tells one application; an error is a message for the logs.
    async fn call(&self, due: &Due) -> Result<(), String> {
        let client = self
            .logout
            .as_ref()
            .ok_or("core.federation.logout_ca_bundle absent")?;
        let signer = self.signer(due.rsa).ok_or("aucune clé RSA")?;
        let endpoint = Endpoint::parse(&due.url)?;
        let jti = new_id().map_err(|e| e.to_string())?.to_string();
        let token = provider::logout_token(
            signer,
            (&self.issuer, &due.client.to_string()),
            (&due.account, &due.sid),
            &jti,
            unix_now(),
        )
        .map_err(|e| e.to_string())?;
        let form = form::body(&[("logout_token", token.as_str())]);
        let body = Body::Form {
            form: &form,
            authorization: None,
        };
        match client.send(&endpoint, body, MAX_ANSWER).await? {
            (200 | 204, _) => Ok(()),
            (status, _) => Err(format!("réponse HTTP {status}")),
        }
    }

    async fn told(&self, due: &Due, result: Result<(), String>) -> Result<(), CoreError> {
        let attempts = due.attempts + 1;
        // 5 s, 10 s, 20 s…
        let again = (result.is_err() && attempts < MAX_ATTEMPTS)
            .then(|| i64_of(unix_now()) + (5_i64 << due.attempts.clamp(0, 16)));
        sqlx::query!(
            "UPDATE federation_session SET logout_at = $2, logout_attempts = $3
             WHERE session_id = $1::text::uuid",
            due.session.to_string(),
            again,
            attempts,
        )
        .execute(&self.pool)
        .await?;
        if let Err(e) = &result {
            tracing::warn!(
                event = "federation.logout_failed",
                client = %due.client,
                session = %due.session,
                attempts,
                "l'application n'a pas pris la déconnexion : {e}"
            );
        }
        if again.is_some() {
            return Ok(());
        }
        let (outcome, reason) = match result {
            Ok(()) => (Outcome::Success, None),
            Err(e) => (Outcome::Failure, Some(e)),
        };
        let mut event = Event::new(
            EventKind::FederationLogoutSent,
            outcome,
            ActorKind::Core,
            CORE_ACTOR,
        )
        .uuid(field::FEDERATION_CLIENT, due.client.to_bytes())
        .text(field::RESOURCE, truncate(&due.resource))
        .uuid(field::ACCESS_SESSION, due.session.to_bytes());
        if let Some(reason) = reason {
            event = event.text(field::REASON, truncate(&reason));
        }
        self.recorder.emit(event);
        Ok(())
    }

    /// Forgets the requests, codes and `private_key_jwt` expired. A code is
    /// kept a while, so that its second use is seen.
    async fn forget(&self, now: u64) -> Result<(), CoreError> {
        sqlx::query!(
            "DELETE FROM federation_request WHERE expires_at <= $1",
            i64_of(now)
        )
        .execute(&self.pool)
        .await?;
        sqlx::query!(
            "DELETE FROM federation_response WHERE expires_at <= $1",
            i64_of(now)
        )
        .execute(&self.pool)
        .await?;
        sqlx::query!(
            "DELETE FROM federation_assertion WHERE expires_at <= $1",
            i64_of(now)
        )
        .execute(&self.pool)
        .await?;
        sqlx::query!(
            "DELETE FROM federation_code WHERE expires_at <= $1",
            i64_of(now.saturating_sub(3600))
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
