//! Browser sessions opened by an identity provider (ADR-0021, sources
//! fédérées): the opening, the second factor that lifts its wait or
//! authenticates it again, with the TOTP checks, the lockout and the audit
//! records of a login by password.

use std::net::{IpAddr, SocketAddr};

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::api::web::{Channel, SecondProof};
use ostena_tunnel::Uuid;

use super::webauthn::Refusal;
use super::{
    Attempt, Cause, Failure, Opened, Opening, PgAuthenticator, Second, Success, enrolled,
    lock_user, user_event,
};
use crate::api::ApiError;
use crate::audit::Tx;
use crate::error::CoreError;
use crate::identity::federated::{SsoCode, SsoError};
use crate::login as sessions;
use crate::store::{i64_of, unix_now};

/// A browser session to open for a user that a provider authenticated.
#[derive(Debug)]
pub(crate) struct FederatedOpening<'a> {
    /// The user, provisioned.
    pub user: Uuid,
    /// The identity source.
    pub source: &'a str,
    /// The subject at the provider.
    pub subject: &'a str,
    /// The session at the provider (`sid`, `SessionIndex`), if given.
    pub idp_session: Option<&'a str>,
    /// The signature algorithm of the assertion.
    pub algorithm: &'a str,
    /// The provider attests a strong authentication: no second factor.
    pub strong: bool,
    /// The SHA-256 of the session cookie.
    pub cookie_sha256: [u8; 32],
    /// The source the session is bound to.
    pub client: IpAddr,
    /// Longest browser session, seconds.
    pub session_secs: u64,
    /// The peer.
    pub peer: SocketAddr,
}

/// A browser session authenticated again by its provider (`WEB-E007`):
/// the user it asserted, and the session to confirm.
#[derive(Debug)]
pub(crate) struct FederatedReauthentication<'a> {
    /// The user, provisioned again from the assertion.
    pub user: Uuid,
    /// The login session of the browser that asked.
    pub session: Uuid,
    /// The identity source.
    pub source: &'a str,
    /// The subject at the provider.
    pub subject: &'a str,
    /// The SHA-256 of the new session cookie.
    pub cookie_sha256: [u8; 32],
    /// The peer.
    pub peer: SocketAddr,
}

/// The second factor presented for an open browser session.
pub(crate) struct SecondFactor<'a> {
    pub session: Uuid,
    pub user: Uuid,
    pub name: &'a str,
    pub proof: SecondProof<'a>,
    pub cookie_sha256: [u8; 32],
    pub peer: SocketAddr,
}

impl PgAuthenticator {
    /// Opens the browser session of `o`, waiting for the second factor
    /// unless the provider attests a strong authentication. Refused
    /// (`SSO-E009`, `SSO-E010`) for a user disabled, locked, or without a
    /// second factor enrolled when one is due.
    ///
    /// # Errors
    ///
    /// [`CoreError`] for the database or the audit chain.
    pub(crate) async fn open_federated(
        &self,
        o: &FederatedOpening<'_>,
    ) -> Result<Result<(), SsoError>, CoreError> {
        let now = unix_now();
        let mut tx = self.pool.begin().await?;
        // `app_user` first (ADR-0014), shared: a disabling waits.
        let row = sqlx::query!(
            r#"SELECT state FROM app_user WHERE id = $1::text::uuid FOR SHARE"#,
            o.user.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?;
        if row.is_none_or(|r| r.state != "active") {
            return Ok(Err(SsoError::new(SsoCode::User, "utilisateur désactivé")));
        }
        let credential = sqlx::query!(
            r#"SELECT totp_secret IS NOT NULL AND NOT totp_pending AS "enrolled!",
                      coalesce(locked_until > $2, false) AS "locked!"
               FROM user_credential WHERE user_id = $1::text::uuid"#,
            o.user.to_string(),
            i64_of(now),
        )
        .fetch_optional(&mut *tx)
        .await?;
        let (enrolled, locked) = credential.map_or((false, false), |c| (c.enrolled, c.locked));
        if locked {
            return Ok(Err(SsoError::new(SsoCode::User, "compte verrouillé")));
        }
        if !o.strong && !enrolled {
            return Ok(Err(SsoError::new(
                SsoCode::NoSecondFactor,
                "second facteur exigé et non enrôlé",
            )));
        }
        let session = sessions::new_session_id()?;
        let expires_at = now + o.session_secs.clamp(60, sessions::MAX_LOGIN_SECS);
        sessions::open_web_session(&mut tx, session, o.user, now, expires_at).await?;
        sqlx::query!(
            "INSERT INTO web_session
                 (login_session_id, cookie_sha256, source, authenticated_at,
                  last_activity_at, second_factor_pending, identity_source, idp_subject,
                  idp_session)
             VALUES ($1::text::uuid, $2, $3, $4, $4, $5, $6, $7, $8)",
            session.to_string(),
            &o.cookie_sha256[..],
            o.client.to_string(),
            i64_of(now),
            !o.strong,
            o.source,
            o.subject,
            o.idp_session,
        )
        .execute(&mut *tx)
        .await?;
        let second_factor = if o.strong { "source" } else { "totp" };
        let base = |kind| {
            user_event(kind, Outcome::Success, o.user)
                .uuid(field::USER_ID, o.user.to_bytes())
                .uuid(field::LOGIN_SESSION, session.to_bytes())
                .u64(field::EXPIRES_AT, expires_at)
                .text(field::CLIENT_ADDR, o.peer.to_string())
                .text(field::SOURCE, o.client.to_string())
                .text(field::CHANNEL, Channel::Web.as_str())
                .text(field::IDENTITY_SOURCE, o.source)
        };
        let mut appended = vec![
            crate::audit::append(
                &mut tx,
                base(EventKind::LoginFederated)
                    .text(field::SIGNATURE_ALGORITHM, o.algorithm)
                    .text(field::SECOND_FACTOR, second_factor),
            )
            .await?,
        ];
        if o.strong {
            appended.push(crate::audit::append(&mut tx, base(EventKind::LoginSucceeded)).await?);
        }
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&appended);
        tracing::info!(
            event = "login.federated",
            channel = "web",
            user = %o.user,
            login_session = %session,
            identity_source = o.source,
            second_factor,
            client_addr = %o.peer,
            "session du portail ouverte par une source fédérée"
        );
        Ok(Ok(()))
    }

    /// Checks the second factor of `f` and gives its session the new
    /// cookie: the wait is lifted, or the authentication is fresh again.
    /// Every refusal is `AUTH-E001` after the refusal floor.
    pub(crate) async fn second_factor(
        &self,
        f: SecondFactor<'_>,
        start: tokio::time::Instant,
    ) -> Result<(), ApiError> {
        let (name, peer) = (f.name, f.peer);
        match self.decide_second_factor(f).await {
            Ok(_) => Ok(()),
            Err(Failure::Refused(cause, user)) => {
                self.refused(cause, user, (name, peer, Channel::Web), false);
                Err(self.invalid_credentials(start).await)
            }
            Err(Failure::Recorded(cause, user)) => {
                self.refused(cause, Some(user), (name, peer, Channel::Web), true);
                Err(self.invalid_credentials(start).await)
            }
            Err(Failure::Broken(e)) => Err(super::broken(&e)),
        }
    }

    async fn decide_second_factor(&self, f: SecondFactor<'_>) -> Result<Opened, Failure> {
        let attempt = Attempt {
            user: f.user,
            name: f.name,
            peer: f.peer,
            channel: Channel::Web,
        };
        let mut tx = self.pool.begin().await?;
        let (locked_user, active) = lock_user(&mut tx, f.name).await?.unwrap_or((f.user, false));
        if locked_user != f.user {
            return Err(self.refuse(tx, Cause::Changed, &attempt).await);
        }
        let row = sqlx::query!(
            r#"SELECT totp_secret, totp_algorithm, totp_pending, totp_last_step,
                      failed_attempts, last_failure_at, locked_until
               FROM user_credential WHERE user_id = $1::text::uuid
               FOR UPDATE"#,
            f.user.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?;
        let now = unix_now();
        let Some(row) = row else {
            return Err(self.refuse(tx, Cause::NotEnrolled, &attempt).await);
        };
        let locked = row
            .locked_until
            .is_some_and(|t| u64::try_from(t).unwrap_or(0) > now);
        // A federated user has no password: the TOTP alone, like the
        // second factor of a directory user.
        let enrolled = enrolled(
            f.user,
            true,
            None,
            None,
            (row.totp_secret, row.totp_algorithm, row.totp_pending),
        );
        let early = if locked {
            Some(Cause::Locked)
        } else if !active {
            Some(Cause::Disabled)
        } else {
            None
        };
        let (Some(second @ Second::Totp(..)), None) = (enrolled, early) else {
            let cause = early.unwrap_or(Cause::NotEnrolled);
            return Err(self.refuse(tx, cause, &attempt).await);
        };
        let last_step = u64::try_from(row.totp_last_step).unwrap_or(0);
        let checked = self
            .check_second(&mut tx, f.user, f.proof, (second, true), (last_step, now))
            .await?;
        let (step, second_factor) = match checked {
            Ok(done) => done,
            Err(Refusal::Cloned(credential)) => {
                return Err(self.disable_cloned(tx, &attempt, credential).await);
            }
            Err(Refusal::Count(cause)) => {
                let failures = self.failures_after(row.failed_attempts, row.last_failure_at, now);
                self.count_failure(tx, &attempt, cause, failures, now)
                    .await?;
                return Err(Failure::Recorded(cause, f.user));
            }
        };
        let success = Success {
            user: f.user,
            opening: Opening::SecondFactor {
                session: f.session,
                cookie_sha256: f.cookie_sha256,
            },
            step,
            second_factor,
            rehash: None,
            peer: f.peer,
            now,
        };
        self.succeed(tx, success).await
    }

    /// The second factor accepted: the session of a provider gets its new
    /// cookie, and is fully authenticated (`login.succeeded` when the wait
    /// is lifted, `web_session.reauthenticated` otherwise).
    pub(super) async fn lift_web(
        &self,
        mut tx: Tx<'_>,
        user: Uuid,
        (peer, now): (SocketAddr, u64),
        (session, cookie_sha256): (Uuid, [u8; 32]),
        second_factor: &'static str,
    ) -> Result<Opened, Failure> {
        let current = sqlx::query!(
            r#"SELECT w.second_factor_pending, w.identity_source AS "identity_source!",
                      w.source, s.expires_at
               FROM web_session w JOIN login_session s ON s.id = w.login_session_id
               WHERE w.login_session_id = $1::text::uuid AND s.user_id = $2::text::uuid
                 AND s.revoked_at IS NULL AND s.expires_at > $3
                 AND w.identity_source IS NOT NULL
               FOR UPDATE OF w"#,
            session.to_string(),
            user.to_string(),
            i64_of(now),
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(current) = current else {
            // Revoked or expired meanwhile: nothing is lifted.
            return Err(Failure::Refused(Cause::Changed, Some(user)));
        };
        sqlx::query!(
            "UPDATE web_session
             SET cookie_sha256 = $2, authenticated_at = $3, last_activity_at = $3,
                 second_factor_pending = false
             WHERE login_session_id = $1::text::uuid",
            session.to_string(),
            &cookie_sha256[..],
            i64_of(now),
        )
        .execute(&mut *tx)
        .await?;
        let (kind, log) = if current.second_factor_pending {
            (EventKind::LoginSucceeded, "login.succeeded")
        } else {
            (
                EventKind::WebSessionReauthenticated,
                "web_session.reauthenticated",
            )
        };
        let mut event = user_event(kind, Outcome::Success, user)
            .uuid(field::USER_ID, user.to_bytes())
            .uuid(field::LOGIN_SESSION, session.to_bytes())
            .text(field::CLIENT_ADDR, peer.to_string());
        if current.second_factor_pending {
            event = event
                .u64(
                    field::EXPIRES_AT,
                    u64::try_from(current.expires_at).unwrap_or(0),
                )
                .text(field::SOURCE, current.source)
                .text(field::CHANNEL, Channel::Web.as_str())
                .text(field::IDENTITY_SOURCE, current.identity_source.as_str())
                .text(field::SECOND_FACTOR, second_factor);
        }
        self.commit_granting(tx, event).await?;
        tracing::info!(
            event = log,
            channel = "web",
            user = %user,
            login_session = %session,
            identity_source = current.identity_source,
            client_addr = %peer,
            "second facteur accepté pour une session d'une source fédérée"
        );
        Ok(Opened::Web)
    }

    /// The provider authenticated the user of `r.session` again: the
    /// session, of the same source and subject, waiting for nothing, gets
    /// the new cookie and a fresh authentication
    /// (`web_session.reauthenticated`, factor `source`). Any other session
    /// is refused (`SSO-E009`).
    pub(crate) async fn reauthenticate_federated(
        &self,
        r: &FederatedReauthentication<'_>,
    ) -> Result<Result<(), SsoError>, CoreError> {
        let now = unix_now();
        let mut tx = self.pool.begin().await?;
        let found = sqlx::query_scalar!(
            r#"SELECT w.login_session_id::text AS "id!"
               FROM web_session w JOIN login_session s ON s.id = w.login_session_id
               WHERE w.login_session_id = $1::text::uuid AND s.user_id = $2::text::uuid
                 AND w.identity_source = $3 AND w.idp_subject = $4
                 AND NOT w.second_factor_pending
                 AND s.revoked_at IS NULL AND s.expires_at > $5
               FOR UPDATE OF w"#,
            r.session.to_string(),
            r.user.to_string(),
            r.source,
            r.subject,
            i64_of(now),
        )
        .fetch_optional(&mut *tx)
        .await?;
        if found.is_none() {
            return Ok(Err(SsoError::new(
                SsoCode::User,
                "ré-authentification d'un autre utilisateur ou d'une session close",
            )));
        }
        sqlx::query!(
            "UPDATE web_session
             SET cookie_sha256 = $2, authenticated_at = $3, last_activity_at = $3
             WHERE login_session_id = $1::text::uuid",
            r.session.to_string(),
            &r.cookie_sha256[..],
            i64_of(now),
        )
        .execute(&mut *tx)
        .await?;
        let event = user_event(
            EventKind::WebSessionReauthenticated,
            Outcome::Success,
            r.user,
        )
        .uuid(field::USER_ID, r.user.to_bytes())
        .uuid(field::LOGIN_SESSION, r.session.to_bytes())
        .text(field::CLIENT_ADDR, r.peer.to_string())
        .text(field::IDENTITY_SOURCE, r.source)
        .text(field::SECOND_FACTOR, "source");
        match self.commit_granting(tx, event).await {
            Ok(()) => {}
            Err(Failure::Broken(e)) => return Err(e),
            Err(_) => return Ok(Err(SsoError::new(SsoCode::User, "refusé"))),
        }
        tracing::info!(
            event = "web_session.reauthenticated",
            channel = "web",
            user = %r.user,
            login_session = %r.session,
            identity_source = r.source,
            client_addr = %r.peer,
            "session authentifiée de nouveau par sa source fédérée"
        );
        Ok(Ok(()))
    }
}
