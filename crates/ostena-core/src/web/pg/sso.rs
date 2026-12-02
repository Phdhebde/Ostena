//! The federated logins of the PostgreSQL store (ADR-0021, sources
//! fédérées): the flows, the provisioning of the user, the opening of the
//! session and the back-channel logout.

use std::net::SocketAddr;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::web::{ProviderItem, ProviderKind, ProviderList, SecondFactorRequest};
use ostena_common::secret::SecretBytes;
use ostena_tunnel::Uuid;

use super::{PgWebBackend, Revocation, broken};
use crate::api::ApiError;
use crate::audit::CORE_ACTOR;
use crate::authn::{FederatedOpening, FederatedReauthentication, SecondFactor};
use crate::error::CoreError;
use crate::identity::federated::{self, SsoCode, SsoError};
use crate::identity::oidc::{FLOW_SECS, OidcProvider, flow_secrets};
use crate::store::{i64_of, truncate, unix_now, uuid};
use crate::web::WebError;
use crate::web::session::SessionRecord;
use crate::web::sso::{self, Callback};

/// A consumed flow.
pub(super) struct Flow {
    /// Its source.
    pub source: String,
    /// Its start, Unix seconds.
    pub created_at: u64,
    /// The login session it authenticates again, if any.
    pub reauthenticate: Option<Uuid>,
}

/// Flows kept after their end, for the diagnosis of a late return.
pub(super) const FLOW_RETENTION_SECS: u64 = 3600;
/// Most flows purged at once.
pub(super) const PURGE_BATCH: i64 = 256;

fn sso(code: SsoCode, detail: impl Into<String>) -> SsoError {
    SsoError::new(code, detail)
}

/// A database failure in a federated login: `503`, never an `SSO-` code.
pub(super) fn unavailable(e: &CoreError) -> WebError {
    WebError::from(broken(e))
}

impl PgWebBackend {
    /// The providers of the login page: the OIDC ones, then the SAML ones,
    /// each in the order of the configuration.
    pub(super) fn providers(&self) -> ProviderList {
        let oidc = self.oidc.all().iter().map(|p| ProviderItem {
            source: p.name.clone(),
            label: p.label.clone(),
            kind: ProviderKind::Oidc,
        });
        let saml = self.saml.all().iter().map(|p| ProviderItem {
            source: p.name.clone(),
            label: p.label.clone(),
            kind: ProviderKind::Saml,
        });
        ProviderList {
            providers: oidc.chain(saml).collect(),
        }
    }

    fn provider(&self, source: &str) -> Result<&OidcProvider, SsoError> {
        self.oidc.get(source).map(AsRef::as_ref).ok_or_else(|| {
            sso(
                SsoCode::UnknownSource,
                format!("source « {} »", truncate(source)),
            )
        })
    }

    /// Records a refused federated login (at best) and answers it.
    pub(super) fn refuse_login(
        &self,
        source: Option<&str>,
        error: &SsoError,
        peer: SocketAddr,
    ) -> WebError {
        tracing::warn!(
            event = "login.refused",
            channel = "web",
            identity_source = source.unwrap_or(""),
            code = error.code.as_str(),
            client_addr = %peer,
            "connexion fédérée refusée : {}",
            error.detail
        );
        let mut event = Event::new(
            EventKind::LoginRefused,
            Outcome::Failure,
            ActorKind::Peer,
            peer.ip().to_string(),
        )
        .text(field::CODE, error.code.as_str())
        .text(field::REASON, truncate(&error.detail))
        .text(field::CLIENT_ADDR, peer.to_string())
        .text(field::CHANNEL, "web");
        if let Some(source) = source {
            event = event.text(field::IDENTITY_SOURCE, source);
        }
        self.auth.recorder().emit(event);
        sso::refused(error)
    }

    /// `GET /api/v1/sso/oidc/start`: a flow bound to `browser`, and the
    /// URL of the provider. With `reauthenticate`, the flow belongs to that
    /// login session and asks the provider for a new authentication.
    pub(super) async fn start(
        &self,
        source: &str,
        browser: &SecretBytes,
        origin: &str,
        reauthenticate: Option<Uuid>,
    ) -> Result<String, WebError> {
        let provider = self.provider(source).map_err(|e| sso::refused(&e))?;
        let now = unix_now();
        let id = Uuid::random().map_err(|_| WebError::from(ApiError::unavailable()))?;
        let secrets = flow_secrets(browser).map_err(|e| unavailable(&e))?;
        // SECRET-EXPOSURE: only the digest of the browser secret is kept.
        #[expect(clippy::disallowed_methods)]
        let browser_sha256 = ostena_crypto::sha256::digest(browser.expose_secret());
        let pool = self.auth.pool();
        sqlx::query!(
            "DELETE FROM federated_flow WHERE id IN
                 (SELECT id FROM federated_flow WHERE expires_at < $1 LIMIT $2)",
            i64_of(now.saturating_sub(FLOW_RETENTION_SECS)),
            PURGE_BATCH,
        )
        .execute(pool)
        .await
        .map_err(|e| unavailable(&e.into()))?;
        sqlx::query!(
            "INSERT INTO federated_flow
                 (id, source, kind, browser_sha256, created_at, expires_at, login_session_id)
             VALUES ($1::text::uuid, $2, 'oidc', $3, $4, $5, $6::text::uuid)",
            id.to_string(),
            provider.name,
            &browser_sha256[..],
            i64_of(now),
            i64_of(now + FLOW_SECS),
            reauthenticate.map(|s| s.to_string()),
        )
        .execute(pool)
        .await
        .map_err(|e| unavailable(&e.into()))?;
        tracing::info!(event = "login.federated_started", identity_source = %provider.name, flow = %id, "connexion envoyée à la source fédérée");
        Ok(provider.authorization_url(origin, &id.to_string(), &secrets, reauthenticate.is_some()))
    }

    /// Consumes the flow `state` of the browser `browser`.
    async fn consume(
        &self,
        state: &str,
        browser: Option<&SecretBytes>,
        now: u64,
    ) -> Result<Result<Flow, SsoError>, CoreError> {
        let flow_error = || {
            Ok(Err(sso(
                SsoCode::Flow,
                "flux inconnu, expiré, consommé ou d'un autre navigateur",
            )))
        };
        let (Some(id), Some(browser)) = (Uuid::parse(state), browser) else {
            return flow_error();
        };
        // SECRET-EXPOSURE: compared by its digest only.
        #[expect(clippy::disallowed_methods)]
        let browser_sha256 = ostena_crypto::sha256::digest(browser.expose_secret());
        let row = sqlx::query!(
            r#"UPDATE federated_flow SET consumed_at = $3
               WHERE id = $1::text::uuid AND kind = 'oidc' AND browser_sha256 = $2
                 AND consumed_at IS NULL AND expires_at > $3
               RETURNING source, created_at, login_session_id::text AS "login_session?""#,
            id.to_string(),
            &browser_sha256[..],
            i64_of(now),
        )
        .fetch_optional(self.auth.pool())
        .await?;
        let Some(row) = row else {
            return flow_error();
        };
        Ok(Ok(Flow {
            source: row.source,
            created_at: u64::try_from(row.created_at).unwrap_or(0),
            reauthenticate: row.login_session.as_deref().map(uuid).transpose()?,
        }))
    }

    /// `GET /api/v1/sso/oidc/callback`.
    pub(super) async fn callback(&self, c: Callback<'_>) -> Result<SessionRecord, WebError> {
        let now = unix_now();
        let flow = match self.consume(c.state, c.browser.as_ref(), now).await {
            Ok(Ok(flow)) => flow,
            Ok(Err(e)) => return Err(self.refuse_login(None, &e, c.peer)),
            Err(e) => return Err(unavailable(&e)),
        };
        let source = flow.source.as_str();
        match self.complete(&flow, &c, now).await {
            Ok(Ok(())) => self.opened(c.cookie_sha256).await.map_err(WebError::from),
            Ok(Err(e)) => Err(self.refuse_login(Some(source), &e, c.peer)),
            Err(e) => Err(unavailable(&e)),
        }
    }

    /// The flow consumed: the code exchanged, the ID token checked, the
    /// user provisioned and the session opened, or authenticated again.
    async fn complete(
        &self,
        flow: &Flow,
        c: &Callback<'_>,
        now: u64,
    ) -> Result<Result<(), SsoError>, CoreError> {
        let source = flow.source.as_str();
        if let Some(error) = c.error {
            return Ok(Err(sso(
                SsoCode::ProviderError,
                format!("erreur de la source : {}", truncate(error).escape_debug()),
            )));
        }
        let (Some(code), Some(browser)) = (c.code, c.browser.as_ref()) else {
            return Ok(Err(sso(SsoCode::Malformed, "code absent")));
        };
        let provider = match self.provider(source) {
            Ok(p) => p,
            Err(e) => return Ok(Err(e)),
        };
        let secrets = flow_secrets(browser)?;
        let checked = async {
            let token = provider.exchange(code, &secrets.verifier, c.origin).await?;
            // A re-authentication: authenticated after the flow started.
            let since = flow.reauthenticate.map(|_| flow.created_at);
            let id_token = provider
                .validate_since(&token, &secrets.nonce, now, since)
                .await?;
            let asserted = provider.asserted(&id_token)?;
            Ok::<_, SsoError>((id_token, asserted))
        }
        .await;
        let (id_token, asserted) = match checked {
            Ok(checked) => checked,
            Err(e) => return Ok(Err(e)),
        };
        let user =
            match federated::provision(self.auth.pool(), self.auth.recorder(), source, &asserted)
                .await?
            {
                Ok(user) => user,
                Err(e) => return Ok(Err(e)),
            };
        if let Some(session) = flow.reauthenticate {
            let again = FederatedReauthentication {
                user,
                session,
                source,
                subject: &id_token.subject,
                cookie_sha256: c.cookie_sha256,
                peer: c.peer,
            };
            return self.auth.reauthenticate_federated(&again).await;
        }
        let opening = FederatedOpening {
            user,
            source,
            subject: &id_token.subject,
            idp_session: id_token.sid.as_deref(),
            algorithm: id_token.algorithm.jose(),
            strong: provider.strong(&id_token),
            cookie_sha256: c.cookie_sha256,
            client: c.client,
            session_secs: c.session_secs,
            peer: c.peer,
        };
        self.auth.open_federated(&opening).await
    }

    /// `POST /api/v1/sso/oidc/backchannel-logout`.
    pub(super) async fn backchannel_logout(
        &self,
        source: &str,
        token: &str,
        peer: SocketAddr,
    ) -> Result<(), WebError> {
        let refuse = |e: &SsoError| {
            tracing::warn!(event = "identity.logout_refused", identity_source = %truncate(source), code = e.code.as_str(), client_addr = %peer, "déconnexion propagée refusée : {}", e.detail);
            sso::refused(e)
        };
        let provider = self.provider(source).map_err(|e| refuse(&e))?;
        let now = unix_now();
        let logout = provider
            .validate_logout(token, now)
            .await
            .map_err(|e| refuse(&e))?;
        let until = now + ostena_authn::oidc::MAX_TOKEN_AGE + 2 * 300;
        let fresh = self
            .remember(source, &logout.jti, now, until)
            .await
            .map_err(|e| unavailable(&e))?;
        if !fresh {
            return Err(refuse(&sso(SsoCode::Replay, "jti déjà vu")));
        }
        let sessions: Vec<String> = logout.sid.into_iter().collect();
        let revoked = self
            .revoke_idp_sessions(source, logout.subject.as_deref(), &sessions, peer)
            .await
            .map_err(|e| unavailable(&e))?;
        tracing::info!(
            event = "identity.logout_received",
            identity_source = source,
            revoked,
            "déconnexion propagée par la source fédérée"
        );
        Ok(())
    }

    /// Remembers the identifier `id` of `source` until `until`, when it
    /// could no longer be accepted; `false` if it was already seen (a
    /// replay).
    pub(super) async fn remember(
        &self,
        source: &str,
        id: &str,
        now: u64,
        until: u64,
    ) -> Result<bool, CoreError> {
        let pool = self.auth.pool();
        sqlx::query!(
            "DELETE FROM federated_replay WHERE source = $1 AND expires_at < $2",
            source,
            i64_of(now),
        )
        .execute(pool)
        .await?;
        let inserted = sqlx::query!(
            "INSERT INTO federated_replay (source, id_sha256, expires_at) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
            source,
            &ostena_crypto::sha256::digest(id.as_bytes())[..],
            i64_of(until.max(now + 1)),
        )
        .execute(pool)
        .await?;
        Ok(inserted.rows_affected() == 1)
    }

    /// Revokes the open browser sessions of `source` whose subject is
    /// `subject` (any if `None`) and, if `sessions` names any, whose session
    /// at the provider is one of them: how many.
    pub(super) async fn revoke_idp_sessions(
        &self,
        source: &str,
        subject: Option<&str>,
        sessions: &[String],
        peer: SocketAddr,
    ) -> Result<usize, CoreError> {
        let ids = sqlx::query_scalar!(
            r#"SELECT w.login_session_id::text AS "id!"
               FROM web_session w JOIN login_session s ON s.id = w.login_session_id
               WHERE w.identity_source = $1 AND s.revoked_at IS NULL
                 AND ($2::text IS NULL OR w.idp_subject = $2)
                 AND (cardinality($3::text[]) = 0 OR w.idp_session = ANY($3))"#,
            source,
            subject,
            sessions,
        )
        .fetch_all(self.auth.pool())
        .await?;
        let mut revoked = 0_usize;
        for id in ids {
            let revocation = Revocation {
                revoked_by: format!("idp:{source}"),
                reason: "déconnexion propagée par la source d'identité",
                event: Event::new(
                    EventKind::LoginSessionRevoked,
                    Outcome::Success,
                    ActorKind::Core,
                    CORE_ACTOR,
                )
                .text(field::IDENTITY_SOURCE, source)
                .text(field::CHANNEL, "web")
                .text(field::CLIENT_ADDR, peer.to_string()),
                log: "login_session.revoked",
            };
            if self.revoke_with(uuid(&id)?, revocation).await? {
                revoked += 1;
            }
        }
        Ok(revoked)
    }

    /// `POST /api/v1/session/second-factor`.
    pub(super) async fn check_second_factor(
        &self,
        session: &SessionRecord,
        request: &SecondFactorRequest,
        cookie_sha256: [u8; 32],
        peer: SocketAddr,
    ) -> Result<SessionRecord, ApiError> {
        let start = tokio::time::Instant::now();
        let proof = request.proof().ok_or_else(ApiError::invalid_credentials)?;
        self.auth
            .second_factor(
                SecondFactor {
                    session: session.login_session,
                    user: session.user,
                    name: &session.username,
                    proof,
                    cookie_sha256,
                    peer,
                },
                start,
            )
            .await?;
        self.opened(cookie_sha256).await
    }

    /// The logout URL of the provider of `session`, recorded at best.
    pub(super) fn provider_logout(&self, session: &SessionRecord, origin: &str) -> Option<String> {
        let source = session.identity_source.as_deref()?;
        let url = if let Some(oidc) = self.oidc.get(source) {
            oidc.logout_url(origin)?
        } else {
            let saml = self.saml.get(source)?;
            let id = crate::identity::saml::message_id().ok()?;
            saml.logout_url(
                origin,
                &id,
                session.idp_subject.as_deref()?,
                session.idp_session.as_deref(),
                unix_now(),
            )?
        };
        self.auth.recorder().emit(
            Event::new(
                EventKind::IdentityLogoutPropagated,
                Outcome::Success,
                ActorKind::User,
                session.user.to_string(),
            )
            .uuid(field::USER_ID, session.user.to_bytes())
            .uuid(field::LOGIN_SESSION, session.login_session.to_bytes())
            .text(field::IDENTITY_SOURCE, source),
        );
        tracing::info!(event = "identity.logout_propagated", identity_source = source, login_session = %session.login_session, "navigateur renvoyé vers la déconnexion de la source fédérée");
        Some(url)
    }
}
