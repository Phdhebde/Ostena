//! The accounts of the vault in the administration (ADR-0059): from the
//! routes to the store.

use ostena_common::api::vault::{
    ChangeOrder, ChangeReport, VaultAccountDetail, VaultAccountList, VaultQuery, VaultSummary,
};
use ostena_common::api::web::WireError;
use ostena_tunnel::Uuid;

use super::routes::VaultRoute;
use super::session::WebBackend;
use super::{Bytes, Context, Full, Response, StatusCode, WebCode, WebError, json};

/// What an administrator asks about the vault, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultRequest {
    /// The accounts it keeps.
    List(VaultQuery),
    /// How they stand.
    Summary,
    /// One of them.
    Account(Uuid),
    /// Change their passwords.
    Change(ChangeOrder),
}

/// What the store answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultAnswer {
    /// The accounts.
    Accounts(VaultAccountList),
    /// Their counts.
    Summary(VaultSummary),
    /// One of them.
    Account(VaultAccountDetail),
    /// What became of the order.
    Changes(ChangeReport),
}

/// `/api/v1/vault/accounts…` and `/api/v1/vault/summary`.
pub(super) async fn respond<B: WebBackend>(
    route: VaultRoute,
    c: &Context<'_, B>,
    body: &[u8],
) -> Result<Response<Full<Bytes>>, WebError> {
    let bad = |e: WireError| WebError::body(&e);
    let request = match route {
        VaultRoute::List => VaultRequest::List(VaultQuery::parse(c.query.as_deref()).map_err(bad)?),
        VaultRoute::Summary => VaultRequest::Summary,
        VaultRoute::Account => VaultRequest::Account(
            c.params
                .id
                .ok_or_else(|| WebError::from(WebCode::NotFound))?,
        ),
        VaultRoute::Change => VaultRequest::Change(ChangeOrder::parse(body).map_err(bad)?),
    };
    Ok(match c.shared.backend.vault(c.session()?, request).await? {
        VaultAnswer::Accounts(list) => json(StatusCode::OK, &list),
        VaultAnswer::Summary(summary) => json(StatusCode::OK, &summary),
        VaultAnswer::Account(account) => json(StatusCode::OK, &account),
        VaultAnswer::Changes(report) => json(StatusCode::OK, &report),
    })
}
