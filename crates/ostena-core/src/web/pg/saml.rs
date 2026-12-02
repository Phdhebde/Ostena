//! The SAML 2.0 logins of the PostgreSQL store (ADR-0021, sources
//! fédérées): the flows, the assertion consumer service and the logout
//! requests of the providers.

use ostena_authn::saml::{self, MessageKind};
use ostena_common::secret::SecretBytes;
use ostena_tunnel::Uuid;

use super::PgWebBackend;
use super::sso::{FLOW_RETENTION_SECS, Flow, PURGE_BATCH, unavailable};
use crate::api::ApiError;
use crate::authn::{FederatedOpening, FederatedReauthentication};
use crate::error::CoreError;
use crate::identity::federated::{self, SsoCode, SsoError};
use crate::identity::saml::{FLOW_SECS, SamlProvider, message_id, request_id};
use crate::store::{i64_of, truncate, unix_now, uuid};
use crate::web::WebError;
use crate::web::session::SessionRecord;
use crate::web::sso::{self, SamlPost};

fn sso(code: SsoCode, detail: impl Into<String>) -> SsoError {
    SsoError::new(code, detail)
}

impl PgWebBackend {
    fn saml_provider(&self, source: &str) -> Result<&SamlProvider, SsoError> {
        self.saml.get(source).map(AsRef::as_ref).ok_or_else(|| {
            sso(
                SsoCode::UnknownSource,
                format!("source « {} »", truncate(source)),
            )
        })
    }

    /// The provider of a message, by its `Issuer`, if the message is of
    /// the `expected` kind.
    fn issuer(&self, message: &[u8], expected: MessageKind) -> Result<&SamlProvider, SsoError> {
        let (kind, issuer) =
            saml::peek(message).map_err(|e| sso(SsoCode::Malformed, e.to_string()))?;
        if kind != expected {
            return Err(sso(SsoCode::Malformed, "message SAML inattendu"));
        }
        self.saml
            .by_issuer(&issuer)
            .map(AsRef::as_ref)
            .ok_or_else(|| {
                sso(
                    SsoCode::UnknownSource,
                    format!("émetteur « {} »", truncate(&issuer).escape_debug()),
                )
            })
    }

    /// `GET /api/v1/sso/saml/start`: a flow bound to `browser`, and the URL
    /// of the request at the provider. With `reauthenticate`, the flow
    /// belongs to that login session and the request is `ForceAuthn`.
    pub(super) async fn start_saml(
        &self,
        source: &str,
        browser: &SecretBytes,
        origin: &str,
        reauthenticate: Option<Uuid>,
    ) -> Result<String, WebError> {
        let provider = self.saml_provider(source).map_err(|e| sso::refused(&e))?;
        let now = unix_now();
        let id = Uuid::random().map_err(|_| WebError::from(ApiError::unavailable()))?;
        let request = request_id(browser).map_err(|e| unavailable(&e))?;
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
             VALUES ($1::text::uuid, $2, 'saml', $3, $4, $5, $6::text::uuid)",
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
        provider
            .authn_url(origin, &request, now, reauthenticate.is_some())
            .map_err(|e| unavailable(&e))
    }

    /// Consumes the SAML flow of the browser `browser`.
    async fn consume_saml(
        &self,
        browser: &SecretBytes,
        now: u64,
    ) -> Result<Option<Flow>, CoreError> {
        // SECRET-EXPOSURE: compared by its digest only.
        #[expect(clippy::disallowed_methods)]
        let browser_sha256 = ostena_crypto::sha256::digest(browser.expose_secret());
        let row = sqlx::query!(
            r#"UPDATE federated_flow SET consumed_at = $2
               WHERE id = (SELECT id FROM federated_flow
                           WHERE kind = 'saml' AND browser_sha256 = $1
                             AND consumed_at IS NULL AND expires_at > $2
                           LIMIT 1 FOR UPDATE)
               RETURNING source, created_at, login_session_id::text AS "login_session?""#,
            &browser_sha256[..],
            i64_of(now),
        )
        .fetch_optional(self.auth.pool())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(Flow {
            source: row.source,
            created_at: u64::try_from(row.created_at).unwrap_or(0),
            reauthenticate: row.login_session.as_deref().map(uuid).transpose()?,
        }))
    }

    /// `POST /api/v1/sso/saml/acs`.
    pub(super) async fn acs(&self, post: SamlPost<'_>) -> Result<SessionRecord, WebError> {
        let now = unix_now();
        let provider = match self.issuer(&post.message, MessageKind::Response) {
            Ok(p) => p,
            Err(e) => return Err(self.refuse_login(None, &e, post.peer)),
        };
        let source = provider.name.as_str();
        match self.complete_saml(provider, &post, now).await {
            Ok(Ok(())) => self
                .opened(post.cookie_sha256)
                .await
                .map_err(WebError::from),
            Ok(Err(e)) => Err(self.refuse_login(Some(source), &e, post.peer)),
            Err(e) => Err(unavailable(&e)),
        }
    }

    /// The response of `provider` checked against the flow of the browser,
    /// remembered against a replay, applied, and the session opened.
    async fn complete_saml(
        &self,
        provider: &SamlProvider,
        post: &SamlPost<'_>,
        now: u64,
    ) -> Result<Result<(), SsoError>, CoreError> {
        let source = provider.name.as_str();
        // The flow of this browser, if it holds one: the response must
        // answer its request. Without one, only an unsolicited response
        // may pass, if the provider allows them.
        let mut expected = None;
        let mut again = None;
        if let Some(browser) = &post.browser {
            match self.consume_saml(browser, now).await? {
                Some(flow) if flow.source == source => {
                    expected = Some(request_id(browser)?);
                    again = flow.reauthenticate.map(|s| (s, flow.created_at));
                }
                Some(_) => {
                    return Ok(Err(sso(SsoCode::Flow, "flux ouvert vers une autre source")));
                }
                None => {}
            }
        }
        let assertion =
            match provider.validate(&post.message, post.origin, expected.as_deref(), now) {
                Ok(a) => a,
                Err(e) => return Ok(Err(e)),
            };
        if !self
            .remember(source, &assertion.id, now, assertion.expires_at + 300)
            .await?
        {
            return Ok(Err(sso(SsoCode::Replay, "assertion déjà reçue")));
        }
        // A re-authentication: authenticated after the flow started.
        if let Some((_, since)) = again
            && !provider.authenticated_since(&assertion, since)
        {
            return Ok(Err(sso(
                SsoCode::Claims,
                "AuthnInstant absent ou antérieur à la demande de ré-authentification",
            )));
        }
        let asserted = match provider.asserted(&assertion) {
            Ok(a) => a,
            Err(e) => return Ok(Err(e)),
        };
        let user =
            match federated::provision(self.auth.pool(), self.auth.recorder(), source, &asserted)
                .await?
            {
                Ok(user) => user,
                Err(e) => return Ok(Err(e)),
            };
        if let Some((session, _)) = again {
            let again = FederatedReauthentication {
                user,
                session,
                source,
                subject: &assertion.name_id,
                cookie_sha256: post.cookie_sha256,
                peer: post.peer,
            };
            return self.auth.reauthenticate_federated(&again).await;
        }
        let opening = FederatedOpening {
            user,
            source,
            subject: &assertion.name_id,
            idp_session: assertion.session_index.as_deref(),
            algorithm: assertion.algorithm.jose(),
            strong: provider.strong(&assertion),
            cookie_sha256: post.cookie_sha256,
            client: post.client,
            session_secs: post.session_secs,
            peer: post.peer,
        };
        self.auth.open_federated(&opening).await
    }

    /// `POST /api/v1/sso/saml/slo` with a `SAMLRequest`: the sessions named
    /// revoked; the answer of the core to the provider.
    pub(super) async fn slo(&self, post: SamlPost<'_>) -> Result<String, WebError> {
        let refuse = |source: &str, e: &SsoError| {
            tracing::warn!(event = "identity.logout_refused", identity_source = source, code = e.code.as_str(), client_addr = %post.peer, "déconnexion propagée refusée : {}", e.detail);
            sso::refused(e)
        };
        let provider = self
            .issuer(&post.message, MessageKind::LogoutRequest)
            .map_err(|e| refuse("", &e))?;
        let source = provider.name.as_str();
        let now = unix_now();
        let request = provider
            .validate_logout(&post.message, post.origin, now)
            .map_err(|e| refuse(source, &e))?;
        let fresh = self
            .remember(source, &request.id, now, request.expires_at + 300)
            .await
            .map_err(|e| unavailable(&e))?;
        if !fresh {
            return Err(refuse(source, &sso(SsoCode::Replay, "demande déjà reçue")));
        }
        let revoked = self
            .revoke_idp_sessions(
                source,
                Some(&request.name_id),
                &request.session_indexes,
                post.peer,
            )
            .await
            .map_err(|e| unavailable(&e))?;
        tracing::info!(
            event = "identity.logout_received",
            identity_source = source,
            revoked,
            "déconnexion propagée par la source fédérée"
        );
        let id = message_id().map_err(|e| unavailable(&e))?;
        Ok(provider
            .logout_response_url(post.origin, &id, &request.id, post.relay_state, now)
            .unwrap_or_else(|| "/".to_owned()))
    }
}
