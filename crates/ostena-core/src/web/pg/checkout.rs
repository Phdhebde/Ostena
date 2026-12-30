//! The vault in the portal, over the PostgreSQL store (ADR-0038, section
//! 13): the portal side of [`crate::checkout`].

use std::net::SocketAddr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_common::api::approval::RequestDecision;
use ostena_common::api::checkout::{
    CheckoutList, NewCheckout, RequestableList, ShowCheckout, ShownPassword,
};
use ostena_common::api::portal::Created;
use ostena_common::api::vault::{VaultAccountList, VaultSummary};
use ostena_policy::Origin;
use ostena_tunnel::Uuid;

use super::{PgWebBackend, broken};
use crate::api::{ApiCode, ApiError};
use crate::checkout::{CheckoutCode, CheckoutError, Checkouts};
use crate::error::CoreError;
use crate::rate;
use crate::store::unix_now;
use crate::web::session::SessionRecord;
use crate::web::vault::{VaultAnswer, VaultRequest};
use crate::web::{WebCode, WebError};

/// The answer to a refusal: the stable code and message of the core or of
/// the vault; a failure of the store is `503`.
fn checkout_refused(e: &CheckoutError) -> WebError {
    match e {
        CheckoutError::Refused(code) => {
            tracing::info!(event = "checkout.refused", code = code.as_str());
            WebError::refused(code.status(), code.as_str(), code.message())
        }
        CheckoutError::Vault { code, message } => {
            tracing::info!(event = "checkout.refused", code);
            WebError::refused(
                hyper::StatusCode::CONFLICT,
                vault_code(code),
                message.clone(),
            )
        }
        CheckoutError::Core(e) => WebError::from(broken(e)),
    }
}

/// The codes of the vault that a person can do something about; the others
/// are for its administrator.
fn vault_code(code: &str) -> &'static str {
    match code {
        "VLT-E001" => "VLT-E001",
        "VLT-E005" => "VLT-E005",
        "VLT-E006" => "VLT-E006",
        "VLT-E007" => "VLT-E007",
        "VLT-E010" => "VLT-E010",
        "VLT-E035" => "VLT-E035",
        _ => CheckoutCode::VaultUnavailable.as_str(),
    }
}

fn store(e: &CoreError) -> WebError {
    WebError::from(broken(e))
}

impl PgWebBackend {
    fn checkouts_or_refuse(&self) -> Result<&Checkouts, WebError> {
        self.checkouts
            .as_ref()
            .ok_or_else(|| checkout_refused(&CheckoutError::Refused(CheckoutCode::Disabled)))
    }

    /// Requests and displays, refused ones included.
    fn checkout_rate(&self, session: &SessionRecord) -> Result<(), WebError> {
        let decision = self
            .checkout_requests
            .check(session.user, std::time::Instant::now());
        let rate::Decision::Refused { log } = decision else {
            return Ok(());
        };
        if let Some(refused) = log {
            tracing::warn!(event = "checkout.rate_limited", user = %session.user, refused,
                           "affichages de mots de passe demandés au-delà de la limite");
        }
        Err(ApiError::new(
            ApiCode::RateLimited,
            "trop de demandes : réessayez dans 30 s",
        )
        .into())
    }

    /// `/api/v1/vault/accounts…` and `/api/v1/vault/summary` (ADR-0059).
    pub(super) async fn vault_of(
        &self,
        session: &SessionRecord,
        request: VaultRequest,
    ) -> Result<VaultAnswer, WebError> {
        let Some(checkouts) = &self.checkouts else {
            return match request {
                VaultRequest::List(_) => Ok(VaultAnswer::Accounts(VaultAccountList::default())),
                VaultRequest::Summary => Ok(VaultAnswer::Summary(VaultSummary::default())),
                VaultRequest::Account(_) | VaultRequest::Change(_) => Err(WebCode::NotFound.into()),
            };
        };
        Ok(match request {
            VaultRequest::List(query) => {
                VaultAnswer::Accounts(checkouts.accounts(&query).await.map_err(|e| store(&e))?)
            }
            VaultRequest::Summary => {
                VaultAnswer::Summary(checkouts.summary().await.map_err(|e| store(&e))?)
            }
            VaultRequest::Account(id) => {
                VaultAnswer::Account(checkouts.account(id).await.map_err(|e| match e {
                    CoreError::NotFound(_) => WebCode::NotFound.into(),
                    e => store(&e),
                })?)
            }
            VaultRequest::Change(order) => VaultAnswer::Changes(
                checkouts
                    .change(session.user, &order)
                    .await
                    .map_err(|e| checkout_refused(&e))?,
            ),
        })
    }

    /// `GET /api/v1/vault/requestable`.
    pub(super) async fn requestable_of(
        &self,
        session: &SessionRecord,
        peer: SocketAddr,
    ) -> Result<RequestableList, WebError> {
        match &self.checkouts {
            Some(checkouts) => checkouts
                .requestable(session.user, Origin::Address(peer.ip()), unix_now())
                .await
                .map_err(|e| store(&e)),
            None => Ok(RequestableList {
                available: true,
                accounts: vec![],
                ticket_formats: vec![],
            }),
        }
    }

    /// `GET /api/v1/vault/checkouts`, and `GET
    /// /api/v1/vault/checkout-approvals` for those of the `others`.
    pub(super) async fn checkouts_of(
        &self,
        session: &SessionRecord,
        others: bool,
    ) -> Result<CheckoutList, WebError> {
        let Some(checkouts) = &self.checkouts else {
            return Ok(CheckoutList {
                enabled: false,
                checkouts: vec![],
            });
        };
        let list = if others {
            checkouts.pending_for(session.user, unix_now()).await
        } else {
            checkouts.of_person(session.user, unix_now()).await
        };
        Ok(CheckoutList {
            enabled: checkouts.enabled(),
            checkouts: list.map_err(|e| store(&e))?,
        })
    }

    /// `POST /api/v1/vault/checkouts`.
    pub(super) async fn checkout_created(
        &self,
        session: &SessionRecord,
        request: NewCheckout,
        peer: SocketAddr,
    ) -> Result<Created, WebError> {
        let checkouts = self.checkouts_or_refuse()?;
        self.checkout_rate(session)?;
        let id = checkouts
            .create(
                session.user,
                &request,
                Origin::Address(peer.ip()),
                unix_now(),
            )
            .await
            .map_err(|e| checkout_refused(&e))?;
        Ok(Created { id: id.to_string() })
    }

    /// `POST /api/v1/vault/checkouts/{id}/cancel`.
    pub(super) async fn checkout_cancelled(
        &self,
        session: &SessionRecord,
        id: Uuid,
    ) -> Result<(), WebError> {
        self.checkouts_or_refuse()?
            .cancel(session.user, id, unix_now())
            .await
            .map_err(|e| checkout_refused(&e))
    }

    /// `POST /api/v1/vault/checkout-approvals/{id}/approve` and `…/deny`.
    pub(super) async fn checkout_decided(
        &self,
        session: &SessionRecord,
        id: Uuid,
        approve: bool,
        decision: RequestDecision,
    ) -> Result<(), WebError> {
        let checkouts = self.checkouts_or_refuse()?;
        let (reason, now) = (decision.reason.as_deref(), unix_now());
        let result = if approve {
            let approved = checkouts.approve(session.user, id, reason, now).await;
            approved.map(|_| ())
        } else {
            checkouts.deny(session.user, id, reason, now).await
        };
        result.map_err(|e| checkout_refused(&e))
    }

    /// `POST /api/v1/vault/checkouts/{id}/show`.
    pub(super) async fn checkout_shown(
        &self,
        session: &SessionRecord,
        id: Uuid,
        request: ShowCheckout,
        peer: SocketAddr,
    ) -> Result<ShownPassword, WebError> {
        let checkouts = self.checkouts_or_refuse()?;
        self.checkout_rate(session)?;
        let key = URL_SAFE_NO_PAD
            .decode(&request.public_key)
            .ok()
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| checkout_refused(&CheckoutError::Refused(CheckoutCode::BadKey)))?;
        let shown = checkouts
            .show(
                session.user,
                id,
                key,
                Origin::Address(peer.ip()),
                unix_now(),
            )
            .await
            .map_err(|e| checkout_refused(&e))?;
        Ok(ShownPassword {
            secret: shown.sheet.to_string(),
            version: shown.version,
            rotates_at: shown.rotates_at,
            envelope: URL_SAFE_NO_PAD.encode(&shown.envelope),
        })
    }
}
