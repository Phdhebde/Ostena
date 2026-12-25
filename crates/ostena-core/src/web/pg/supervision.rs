//! The supervision of the live sessions in the PostgreSQL store (ADR-0045):
//! the portal side of [`crate::supervision`].

use std::net::SocketAddr;

use hyper::StatusCode;
use ostena_common::api::supervision::{CutAnswer, CutRequest, LiveSessionList, MessageRequest};
use ostena_tunnel::Uuid;
use ostena_tunnel::control::{CoreMessage, SUPERVISION_SINCE};

use super::{PgWebBackend, broken};
use crate::store::unix_now;
use crate::supervision::{self, NO_AGENT, NOT_SHOWN, NotSent, Supervisor};
use crate::web::session::SessionRecord;
use crate::web::{WebError, access_session_unknown};

fn refused(code: &'static str) -> WebError {
    let status = if code == NOT_SHOWN {
        StatusCode::CONFLICT
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    WebError::refused(status, code, supervision::label(code))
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

    /// `GET /api/v1/supervision/sessions`.
    pub(super) async fn sessions_in_progress(
        &self,
        filter: Option<String>,
    ) -> Result<LiveSessionList, WebError> {
        supervision::live(self.auth.pool(), filter.as_deref(), unix_now())
            .await
            .map_err(|e| broken(&e).into())
    }

    /// `POST /api/v1/supervision/sessions/{id}/cut`.
    pub(super) async fn session_cut(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: &CutRequest,
        peer: SocketAddr,
    ) -> Result<CutAnswer, WebError> {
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
        let delivered = self
            .send_to(cut.on.agent, |version| {
                supervision::cut_message(id, version)
            })
            .await;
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
        let (on, appended) = told.map_err(|e| match e {
            NotSent::Unknown => access_session_unknown(),
            NotSent::Refused(code) => refused(code),
            NotSent::Core(e) => broken(&e).into(),
        })?;
        self.auth.recorder().critical(&[appended]);
        let sent = self
            .send_to(on.agent, |_| CoreMessage::SessionMessage {
                session_id: id.to_string(),
                text: request.text.clone(),
            })
            .await;
        if sent { Ok(()) } else { Err(refused(NO_AGENT)) }
    }
}

const fn supervisor<'a>(session: &SessionRecord, address: &'a str) -> Supervisor<'a> {
    Supervisor {
        user: session.user,
        login_session: session.login_session,
        address,
    }
}
