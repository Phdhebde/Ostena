//! The gateways in the PostgreSQL store (ADR-0053): the portal side of
//! [`crate::gateways`].

use hyper::StatusCode;
use ostena_common::api::portal::Created;

use super::{PgWebBackend, broken};
use crate::agent_updates;
use crate::api::ApiError;
use crate::error::CoreError;
use crate::gateways::{self, GatewayError};
use crate::inventory::Admin;
use crate::store;
use crate::web::WebError;
use crate::web::gateways::{GatewaysAnswer, GatewaysRequest};
use crate::web::session::SessionRecord;

/// The answer to a refusal: its code, its message and the field at fault.
fn gateways_refused(e: &GatewayError) -> WebError {
    let e = match e {
        GatewayError::Field(field, message) => {
            return WebError::refused(StatusCode::BAD_REQUEST, "CORE-E012", message.clone())
                .about(Some(field));
        }
        GatewayError::Changed => {
            return WebError::refused(
                StatusCode::CONFLICT,
                "CORE-E012",
                "les réseaux de ce groupe ont changé entre-temps : relisez-les",
            )
            .about(Some("from_version"));
        }
        GatewayError::Conflict(field, message) => {
            return WebError::refused(StatusCode::CONFLICT, "CORE-E012", message.clone())
                .about(Some(field));
        }
        GatewayError::Core(e) => e,
    };
    let (status, message, field) = match e {
        CoreError::Exists(message) => (StatusCode::CONFLICT, message.clone(), Some("name")),
        CoreError::NotFound(_) => (
            StatusCode::NOT_FOUND,
            "groupe ou passerelle inconnu, ou révoqué".to_owned(),
            None,
        ),
        CoreError::AuditWrite(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "chaîne d'audit indisponible".to_owned(),
            None,
        ),
        e => return WebError::from(broken(e)),
    };
    tracing::info!(event = "gateways.refused", code = e.code(), "{e}");
    WebError::refused(status, e.code(), message).about(field)
}

impl PgWebBackend {
    /// `/api/v1/admin/gateways…`, as the holder of the role `admin` of
    /// `session`.
    pub(super) async fn gateways_of(
        &self,
        session: &SessionRecord,
        request: GatewaysRequest,
    ) -> Result<GatewaysAnswer, WebError> {
        let (pool, admin) = (self.auth.pool(), Admin::Portal(session.user));
        let refused = |e: GatewayError| gateways_refused(&e);
        Ok(match request {
            GatewaysRequest::List => {
                let link = |agent| self.access.as_ref()?.agents.link(agent);
                GatewaysAnswer::Groups(
                    gateways::list(pool, link)
                        .await
                        .map_err(|e| refused(e.into()))?,
                )
            }
            GatewaysRequest::Setup => GatewaysAnswer::Setup(
                self.gateway_setup
                    .clone()
                    .ok_or_else(|| WebError::from(ApiError::unavailable()))?,
            ),
            GatewaysRequest::Create(new) => {
                let id = gateways::create(pool, admin, &new).await.map_err(refused)?;
                GatewaysAnswer::Created(Created { id: id.to_string() })
            }
            GatewaysRequest::Names(id, change) => {
                gateways::change(pool, admin, id, &change.name, &change.ssh_names)
                    .await
                    .map_err(refused)?;
                GatewaysAnswer::Done
            }
            GatewaysRequest::Scope(id, scope) => {
                gateways::set_scope(pool, admin, id, &scope)
                    .await
                    .map_err(refused)?;
                GatewaysAnswer::Done
            }
            GatewaysRequest::Token(id, asked) => GatewaysAnswer::Token(
                gateways::issue_token(pool, admin, id, asked.minutes)
                    .await
                    .map_err(refused)?,
            ),
            GatewaysRequest::NameMachine(id, name) => {
                gateways::rename(pool, admin, id, name.display_name.as_deref())
                    .await
                    .map_err(refused)?;
                GatewaysAnswer::Done
            }
            GatewaysRequest::RevokeMachine(id) => {
                store::revoke_agent_by(pool, admin, id)
                    .await
                    .map_err(|e| refused(e.into()))?;
                GatewaysAnswer::Done
            }
            GatewaysRequest::Deposit(new) => GatewaysAnswer::Deposit(
                agent_updates::deposit(pool, admin, &new)
                    .await
                    .map_err(refused)?,
            ),
            GatewaysRequest::Piece(id, piece) => {
                agent_updates::add_piece(pool, admin, id, &piece)
                    .await
                    .map_err(refused)?;
                GatewaysAnswer::Done
            }
            GatewaysRequest::Deposited(id) => {
                agent_updates::complete(pool, admin, id)
                    .await
                    .map_err(refused)?;
                GatewaysAnswer::Done
            }
            GatewaysRequest::Update(asked) => {
                agent_updates::order(pool, admin, &asked)
                    .await
                    .map_err(refused)?;
                GatewaysAnswer::Done
            }
            GatewaysRequest::CancelUpdate(asked) => {
                agent_updates::cancel(pool, admin, &asked.machines)
                    .await
                    .map_err(refused)?;
                GatewaysAnswer::Done
            }
        })
    }
}
