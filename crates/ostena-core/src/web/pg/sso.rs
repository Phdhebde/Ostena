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
use crate::authn::{FederatedOpening, SecondFactor};
use crate::error::CoreError;
use crate::identity::federated::{self, SsoCode, SsoError};
use crate::identity::oidc::{FLOW_SECS, OidcProvider, flow_secrets};
use crate::store::{i64_of, truncate, unix_now, uuid};
use crate::web::WebError;
use crate::web::session::SessionRecord;
use crate::web::sso::{self, Callback};

/// Flows kept after their end, for the diagnosis of a late return.
const FLOW_RETENTION_SECS: u64 = 3600;
/// Most flows purged at once.
const PURGE_BATCH: i64 = 256;

fn sso(code: SsoCode, detail: impl Into<String>) -> SsoError {
    SsoError::new(code, detail)
}

/// A database failure in a federated login: `503`, never an `SSO-` code.
fn unavailable(e: &CoreError) -> WebError {
    WebError::from(broken(e))
}

impl PgWebBackend {
    /// The providers of the login page.
    pub(super) fn providers(&self) -> ProviderList {
        ProviderList {
            providers: self
                .oidc
                .all()
                .iter()
                .map(|p| ProviderItem {
                    source: p.name.clone(),
                    label: p.label.clone(),
                    kind: ProviderKind::Oidc,
                })
                .collect(),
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
    fn refuse_login(&self, source: Option<&str>, error: &SsoError, peer: SocketAddr) -> WebError {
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
    /// URL of the provider.
    pub(super) async fn start(
        &self,
        source: &str,
        browser: &SecretBytes,
        origin: &str,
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
            "INSERT INTO federated_flow (id, source, kind, browser_sha256, created_at, expires_at)
             VALUES ($1::text::uuid, $2, 'oidc', $3, $4, $5)",
            id.to_string(),
            provider.name,
            &browser_sha256[..],
            i64_of(now),
            i64_of(now + FLOW_SECS),
        )
        .execute(pool)
        .await
        .map_err(|e| unavailable(&e.into()))?;
        tracing::info!(event = "login.federated_started", identity_source = %provider.name, flow = %id, "connexion envoyée à la source fédérée");
        Ok(provider.authorization_url(origin, &id.to_string(), &secrets))
    }

    /// Consumes the flow `state` of the browser `browser`: its source.
    async fn consume(
        &self,
        state: &str,
        browser: Option<&SecretBytes>,
        now: u64,
    ) -> Result<Result<String, SsoError>, CoreError> {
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
        let source = sqlx::query_scalar!(
            "UPDATE federated_flow SET consumed_at = $3
             WHERE id = $1::text::uuid AND kind = 'oidc' AND browser_sha256 = $2
               AND consumed_at IS NULL AND expires_at > $3
             RETURNING source",
            id.to_string(),
            &browser_sha256[..],
            i64_of(now),
        )
        .fetch_optional(self.auth.pool())
        .await?;
        match source {
            Some(source) => Ok(Ok(source)),
            None => flow_error(),
        }
    }

    /// `GET /api/v1/sso/oidc/callback`.
    pub(super) async fn callback(&self, c: Callback<'_>) -> Result<SessionRecord, WebError> {
        let now = unix_now();
        let source = match self.consume(c.state, c.browser.as_ref(), now).await {
            Ok(Ok(source)) => source,
            Ok(Err(e)) => return Err(self.refuse_login(None, &e, c.peer)),
            Err(e) => return Err(unavailable(&e)),
        };
        match self.complete(&source, &c, now).await {
            Ok(Ok(())) => self.opened(c.cookie_sha256).await.map_err(WebError::from),
            Ok(Err(e)) => Err(self.refuse_login(Some(&source), &e, c.peer)),
            Err(e) => Err(unavailable(&e)),
        }
    }

    /// The flow consumed: the code exchanged, the ID token checked, the
    /// user provisioned and the session opened.
    async fn complete(
        &self,
        source: &str,
        c: &Callback<'_>,
        now: u64,
    ) -> Result<Result<(), SsoError>, CoreError> {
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
            let id_token = provider.validate(&token, &secrets.nonce, now).await?;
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
        let fresh = self
            .remember(source, &logout.jti, now)
            .await
            .map_err(|e| unavailable(&e))?;
        if !fresh {
            return Err(refuse(&sso(SsoCode::Replay, "jti déjà vu")));
        }
        let sessions = sqlx::query_scalar!(
            r#"SELECT w.login_session_id::text AS "id!"
               FROM web_session w JOIN login_session s ON s.id = w.login_session_id
               WHERE w.identity_source = $1 AND s.revoked_at IS NULL
                 AND ($2::text IS NULL OR w.idp_subject = $2)
                 AND ($3::text IS NULL OR w.idp_session = $3)"#,
            source,
            logout.subject,
            logout.sid,
        )
        .fetch_all(self.auth.pool())
        .await
        .map_err(|e| unavailable(&e.into()))?;
        let mut revoked = 0_usize;
        for id in sessions {
            let id = uuid(&id).map_err(|e| unavailable(&e))?;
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
            if self
                .revoke_with(id, revocation)
                .await
                .map_err(|e| unavailable(&e))?
            {
                revoked += 1;
            }
        }
        tracing::info!(
            event = "identity.logout_received",
            identity_source = source,
            revoked,
            "déconnexion propagée par la source fédérée"
        );
        Ok(())
    }

    /// Remembers the identifier `id` of `source` until it could no longer
    /// be accepted; `false` if it was already seen (a replay).
    async fn remember(&self, source: &str, id: &str, now: u64) -> Result<bool, CoreError> {
        let pool = self.auth.pool();
        sqlx::query!(
            "DELETE FROM federated_replay WHERE source = $1 AND expires_at < $2",
            source,
            i64_of(now),
        )
        .execute(pool)
        .await?;
        let lifetime = ostena_authn::oidc::MAX_TOKEN_AGE + 2 * 300;
        let inserted = sqlx::query!(
            "INSERT INTO federated_replay (source, id_sha256, expires_at) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
            source,
            &ostena_crypto::sha256::digest(id.as_bytes())[..],
            i64_of(now + lifetime),
        )
        .execute(pool)
        .await?;
        Ok(inserted.rows_affected() == 1)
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
        self.auth
            .second_factor(
                SecondFactor {
                    session: session.login_session,
                    user: session.user,
                    name: &session.username,
                    totp: &request.totp,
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
        let url = self.oidc.get(source)?.logout_url(origin)?;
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
