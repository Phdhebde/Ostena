//! The applications that an agent opens, by the proxy or the isolated
//! browser (ADR-0047, section 5). The agent stops the request that the
//! application makes to Ostena before the browser of the person sees it,
//! asks here, and takes the answer to the application itself: the
//! assertion is never on the workstation of the person, and an application
//! that only accepts its agent is not reached around Ostena.
//!
//! The session is already open, with its account: nobody chooses anything,
//! and no other grant is written.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_authn::{form, saml_provider::Received};
use ostena_tunnel::Uuid;

use super::flow::{From, Read, Refused, refused, too_old};
use super::saml::{Asked, Posted, SAML_SSO_PATH};
use super::{AUTHORIZE_PATH, FedCode, Federation, new_id};
use crate::audit;
use crate::error::CoreError;
use crate::store::{i64_of, truncate, unix_now, uuid};

/// Where an application that speaks `protocol` sends its browser.
pub fn path(protocol: &str) -> &'static str {
    if protocol == "saml" {
        SAML_SSO_PATH
    } else {
        AUTHORIZE_PATH
    }
}

/// What the agent takes to the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    /// The address of the application.
    pub url: String,
    /// The form to post there; `None`: the address is asked as it is.
    pub form: Option<String>,
}

impl std::convert::From<Posted> for Carried {
    fn from(posted: Posted) -> Self {
        let response = STANDARD.encode(&posted.response);
        let mut pairs = vec![("SAMLResponse", response.as_str())];
        if let Some(state) = &posted.relay_state {
            pairs.push(("RelayState", state));
        }
        Self {
            form: Some(form::body(&pairs)),
            url: posted.acs_url,
        }
    }
}

/// An open session of an application that trusts Ostena.
struct Open {
    client: Uuid,
    saml: bool,
    user: Uuid,
    login_session: Uuid,
    resource_id: Uuid,
    resource: String,
    account: String,
    jti: Vec<u8>,
    authenticated_at: u64,
}

impl Federation {
    async fn carried_session(&self, agent: Uuid, session: Uuid, now: u64) -> Result<Open, Refused> {
        let row = sqlx::query!(
            r#"SELECT c.id::text AS "client!", c.protocol, u.id::text AS "user!",
                      l.id::text AS "login!", r.id::text AS "resource!", r.name, g.account, g.jti,
                      COALESCE(w.authenticated_at, l.started_at) AS "authenticated_at!"
               FROM access_session s
               JOIN access_grant g ON g.jti = s.jti AND g.channel <> 'federation'
               JOIN resource r ON r.id = g.resource_id AND r.disabled_at IS NULL
                                  AND r.web_mode IS NOT NULL
               JOIN federation_client c ON c.resource_id = r.id AND c.removed_at IS NULL
               JOIN login_session l ON l.id = g.login_session_id
               JOIN app_user u ON u.id = l.user_id AND u.state = 'active'
               LEFT JOIN web_session w ON w.login_session_id = l.id
               WHERE s.id = $1::text::uuid AND s.agent_id = $2::text::uuid
                 AND s.closed_at IS NULL AND s.cut_at IS NULL AND NOT s.deadline_refused
                 AND s.deadline_at > $3"#,
            session.to_string(),
            agent.to_string(),
            i64_of(now),
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| {
            refused(
                FedCode::UnknownClient,
                "session terminée, ou application qui ne fait plus confiance à Ostena",
            )
        })?;
        Ok(Open {
            client: uuid(&row.client)?,
            saml: row.protocol == "saml",
            user: uuid(&row.user)?,
            login_session: uuid(&row.login)?,
            resource_id: uuid(&row.resource)?,
            resource: row.name,
            account: row.account,
            jti: row.jti,
            authenticated_at: u64::try_from(row.authenticated_at).unwrap_or(0),
        })
    }

    /// Answers the request that the application of `session` made through
    /// `agent`: `parameters` are its query, or its form when it came by
    /// `post`.
    ///
    /// # Errors
    ///
    /// [`Refused`], for the person: the session stays open.
    pub async fn carry(
        &self,
        agent: Uuid,
        session: Uuid,
        post: bool,
        parameters: &str,
    ) -> Result<Carried, Refused> {
        let now = unix_now();
        let from = From::Agent(agent);
        let open = self.carried_session(agent, session, now).await?;
        // The application of the session, and no other.
        let own = |client: Uuid| {
            if client == open.client {
                return Ok(());
            }
            let reason = "demande d'une autre application que celle de la session";
            self.refusal(None, FedCode::UnknownClient.as_str(), reason, from);
            Err(refused(FedCode::UnknownClient, reason))
        };
        let fresh = |max_age: Option<u64>| {
            if too_old(open.authenticated_at, max_age.map(i64_of), i64_of(now)) {
                return Err(Refused::TooOld);
            }
            Ok(())
        };
        if open.saml {
            let received = if post {
                Received::post(parameters)
            } else {
                Received::redirect(parameters)
            };
            let (app, request) = match self.read_saml(received, from).await? {
                Read::Back(posted) => return Ok(posted.into()),
                Read::Kept(kept) => kept,
            };
            own(app.client.id)?;
            fresh(request.max_age)?;
            let (saml_id, unspecified) = request.saml.unwrap_or_default();
            let asked = Asked {
                saml_id,
                relay_state: request.state,
                unspecified,
                auth_time: open.authenticated_at,
            };
            let mut tx = self.pool.begin().await?;
            self.carried(&mut tx, &open, session).await?;
            let posted = self.asserted(&mut tx, app, asked, session).await?;
            self.carried_out(tx, &open, agent, session).await?;
            return Ok(posted.into());
        }
        let (client, request) = match self.read(parameters, from).await? {
            Read::Back(url) => return Ok(Carried { url, form: None }),
            Read::Kept(kept) => kept,
        };
        own(client.id)?;
        fresh(request.max_age)?;
        let mut tx = self.pool.begin().await?;
        self.carried(&mut tx, &open, session).await?;
        let url = self
            .code(&mut tx, open.authenticated_at, session, &request, now)
            .await?;
        self.carried_out(tx, &open, agent, session).await?;
        Ok(Carried { url, form: None })
    }

    /// The application knows `session`; the same `sid` when it asks again.
    async fn carried(
        &self,
        tx: &mut audit::Tx<'_>,
        open: &Open,
        session: Uuid,
    ) -> Result<(), CoreError> {
        sqlx::query!(
            "INSERT INTO federation_session (session_id, client_id, sid)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid) ON CONFLICT DO NOTHING",
            session.to_string(),
            open.client.to_string(),
            new_id()?.to_string(),
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Writes the record of the assertion, then commits.
    async fn carried_out(
        &self,
        mut tx: audit::Tx<'_>,
        open: &Open,
        agent: Uuid,
        session: Uuid,
    ) -> Result<(), CoreError> {
        let event = Event::new(
            EventKind::FederationAsserted,
            Outcome::Success,
            ActorKind::User,
            open.user.to_string(),
        )
        .uuid(field::USER_ID, open.user.to_bytes())
        .uuid(field::LOGIN_SESSION, open.login_session.to_bytes())
        .uuid(field::ACCESS_SESSION, session.to_bytes())
        .bytes(field::JTI, open.jti.clone())
        .uuid(field::RESOURCE_ID, open.resource_id.to_bytes())
        .text(field::RESOURCE, truncate(&open.resource))
        .text(field::ACCOUNT, truncate(&open.account))
        .uuid(field::AGENT_ID, agent.to_bytes())
        .uuid(field::FEDERATION_CLIENT, open.client.to_bytes());
        // Granting, last statement before the commit.
        let appended = audit::append(&mut tx, event).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&[appended]);
        tracing::info!(
            event = "federation.carried",
            session = %session,
            agent = %agent,
            client = %open.client,
            "assertion portée par l'agent"
        );
        Ok(())
    }
}
