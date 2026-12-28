//! The supervision of the live sessions in the PostgreSQL store (ADR-0045):
//! the portal side of [`crate::supervision`].

use std::net::SocketAddr;

use hyper::StatusCode;
use ostena_common::api::administration::Permission;
use ostena_common::api::supervision::{CutAnswer, LiveSessionList, MessageRequest, ReasonRequest};
use ostena_tunnel::Uuid;
use ostena_tunnel::control::{CoreMessage, OBSERVATION_SINCE, SUPERVISION_SINCE};

use super::{PgWebBackend, broken};
use crate::observation::{self, Observation, Over};
use crate::store::{unix_now, uuid};
use crate::supervision::{self, NO_AGENT, NotSent, Supervisor};
use crate::transcripts::Cursor;
use crate::web::session::{RecordingFile, SessionRecord};
use crate::web::{WebCode, WebError, access_session_unknown};

fn refused(code: &'static str) -> WebError {
    let status = if code == NO_AGENT {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::CONFLICT
    };
    WebError::refused(status, code, supervision::label(code))
}

fn not_sent(e: NotSent) -> WebError {
    match e {
        NotSent::Unknown => access_session_unknown(),
        NotSent::Refused(code) => refused(code),
        NotSent::Core(e) => broken(&e).into(),
    }
}

impl PgWebBackend {
    /// Sends `message`, built for the messages its agent knows, to `agent`;
    /// whether it left.
    async fn send_to(&self, agent: Uuid, message: impl FnOnce(u16) -> CoreMessage) -> bool {
        let Some(tunnel) = self.access.as_ref().and_then(|a| a.agents.tunnel(agent)) else {
            return false;
        };
        match tunnel.send(&message(tunnel.peer_messages())).await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(event = "core.push_failed", agent = %agent, code = e.code(), "{e}");
                false
            }
        }
    }

    /// The version of the messages of `agent`, if it is connected.
    fn messages_of(&self, agent: Uuid) -> Option<u16> {
        let tunnel = self.access.as_ref()?.agents.tunnel(agent)?;
        Some(tunnel.peer_messages())
    }

    /// Refuses, as unknown, the session `id` on an account out of the group
    /// that limits `session` (ADR-0057).
    async fn in_sight(&self, session: &SessionRecord, id: Uuid) -> Result<(), WebError> {
        let Some(group) = session.limit(Permission::SessionsView) else {
            return Ok(());
        };
        if supervision::is_within(self.auth.pool(), group, id)
            .await
            .map_err(|e| broken(&e))?
        {
            Ok(())
        } else {
            Err(access_session_unknown())
        }
    }

    /// `GET /api/v1/supervision/sessions`.
    pub(super) async fn sessions_in_progress(
        &self,
        session: &SessionRecord,
        filter: Option<String>,
    ) -> Result<LiveSessionList, WebError> {
        let within = session.limit(Permission::SessionsView);
        let mut list = supervision::live(self.auth.pool(), filter.as_deref(), within, unix_now())
            .await
            .map_err(|e| broken(&e))?;
        for s in list.sessions.iter_mut().filter(|s| s.supervised && !s.cut) {
            s.waiting = uuid(&s.id).is_ok_and(|id| self.observations.observers(id) == 0);
        }
        list.sessions.sort_by_key(|s| !s.waiting);
        Ok(list)
    }

    /// `POST /api/v1/supervision/sessions/{id}/cut`.
    pub(super) async fn session_cut(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: &ReasonRequest,
        peer: SocketAddr,
    ) -> Result<CutAnswer, WebError> {
        self.in_sight(session, id).await?;
        let address = peer.to_string();
        let by = supervisor(session, &address);
        let connected = |agent| self.messages_of(agent).is_some();
        let cut = supervision::cut(
            self.auth.pool(),
            &by,
            id,
            &request.reason,
            unix_now(),
            connected,
        )
        .await
        .map_err(|e| broken(&e))?
        .ok_or_else(access_session_unknown)?;
        // The order first: signing the record can wait.
        let delivered = match cut.on.agent {
            Some(agent) => {
                self.send_to(agent, |version| supervision::cut_message(id, version))
                    .await
            }
            // Closed by the core itself, within seconds; the application is
            // told if it asked to be.
            None => supervision::application_is_told(self.auth.pool(), id)
                .await
                .map_err(|e| broken(&e))?,
        };
        if let Some(appended) = cut.appended {
            self.auth.recorder().critical(&[appended]);
        }
        Ok(CutAnswer { delivered })
    }

    /// `POST /api/v1/supervision/sessions/{id}/message`.
    pub(super) async fn session_told(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: &MessageRequest,
        peer: SocketAddr,
    ) -> Result<(), WebError> {
        self.in_sight(session, id).await?;
        let address = peer.to_string();
        let by = supervisor(session, &address);
        let reachable = |agent| {
            self.messages_of(agent)
                .is_some_and(|version| version >= SUPERVISION_SINCE)
        };
        let told = supervision::tell(
            self.auth.pool(),
            &by,
            id,
            &request.text,
            unix_now(),
            reachable,
        )
        .await;
        let (on, appended) = told.map_err(not_sent)?;
        self.auth.recorder().critical(&[appended]);
        let Some(agent) = on.agent else {
            return Err(refused(NO_AGENT));
        };
        let sent = self
            .send_to(agent, |_| CoreMessage::SessionMessage {
                session_id: id.to_string(),
                text: request.text.clone(),
            })
            .await;
        if sent { Ok(()) } else { Err(refused(NO_AGENT)) }
    }

    /// `POST /api/v1/supervision/sessions/{id}/watch`: recorded, then told
    /// to the user, before anything is shown.
    pub(super) async fn observation_started(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: &ReasonRequest,
        peer: SocketAddr,
    ) -> Result<(), WebError> {
        self.in_sight(session, id).await?;
        let key = (session.login_session, id);
        if self.observations.renew(key).is_some() {
            // Another page of the same supervisor.
            return Ok(());
        }
        let address = peer.to_string();
        let reachable = |agent| {
            self.messages_of(agent)
                .is_some_and(|version| version >= OBSERVATION_SINCE)
        };
        let (on, appended) = supervision::observe(
            self.auth.pool(),
            &supervisor(session, &address),
            id,
            &request.reason,
            unix_now(),
            reachable,
        )
        .await
        .map_err(not_sent)?;
        self.auth.recorder().critical(&[appended]);
        let Some(agent) = on.agent else {
            return Err(refused(NO_AGENT));
        };
        let observation = Observation {
            agent,
            user: on.user,
            supervisor: session.user,
            address,
            supervised: on.supervised,
        };
        let Some(observers) = self.observations.start(key, observation) else {
            return Err(WebCode::ReplayBusy.into());
        };
        let told = self
            .send_to(agent, |_| observation::message(id, observers))
            .await;
        if told {
            return Ok(());
        }
        if let Some(over) = self.observations.stop(key) {
            self.auth.recorder().emit(over.event());
        }
        Err(refused(NO_AGENT))
    }

    /// `GET /api/v1/supervision/sessions/{id}/watch`: what follows `from`.
    pub(super) async fn observation_window(
        &self,
        session: &SessionRecord,
        id: Uuid,
        from: Cursor,
    ) -> Result<RecordingFile, WebError> {
        let key = (session.login_session, id);
        let Some(wait) = self.observations.renew(key) else {
            return Err(access_session_unknown());
        };
        let window = self.growing_window(session, id, from, wait).await?;
        // The request may have waited longer than the role, or the login
        // session, lasted.
        if !supervision::still_supervises(
            self.auth.pool(),
            session.user,
            session.login_session,
            unix_now(),
        )
        .await
        .map_err(|e| broken(&e))?
        {
            self.observation_over(self.observations.stop(key)).await;
            return Err(WebCode::Role.into());
        }
        if window.next.is_none() {
            self.observation_over(self.observations.stop(key)).await;
        }
        Ok(window)
    }

    /// `DELETE /api/v1/supervision/sessions/{id}/watch`; nothing to do for
    /// an observation already over.
    pub(super) async fn observation_stopped(&self, session: &SessionRecord, id: Uuid) {
        let over = self.observations.stop((session.login_session, id));
        self.observation_over(over).await;
    }

    async fn observation_over(&self, over: Option<Over>) {
        let Some(over) = over else {
            return;
        };
        self.auth.recorder().emit(over.event());
        self.send_to(over.observation.agent, |_| {
            observation::message(over.key.1, over.left)
        })
        .await;
    }
}

const fn supervisor<'a>(session: &SessionRecord, address: &'a str) -> Supervisor<'a> {
    Supervisor {
        user: session.user,
        login_session: session.login_session,
        address,
    }
}
