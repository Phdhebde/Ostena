//! The views of the portal in the PostgreSQL store (ADR-0020, PR 16): the
//! catalogue of the user, decided by the access decision point and named
//! from the inventory, the sessions of the user, and the minimal
//! administration of the inventory (role `admin`).

use std::collections::BTreeMap;

use hyper::StatusCode;
use ostena_common::api::portal::{
    AccessSessionItem, AccessSessionList, AccountGroupItem, AccountRef, Catalog, CatalogAccess,
    CatalogItem, Created, InventoryView, MAX_ACCESS_SESSIONS, MAX_CATALOG_ITEMS,
    MAX_INVENTORY_ITEMS, Protocol, Recording, ResourceItem, SessionChannel, SessionEnd,
};
use ostena_common::api::web::WireError;
use ostena_policy::{CatalogEntry, Protocol as PolicyProtocol};

use super::{PgWebBackend, broken, u64_of};
use crate::access;
use crate::api::ApiError;
use crate::error::CoreError;
use crate::inventory::{self, Admin};
use crate::policy;
use crate::store::{i64_of, unix_now, uuid};
use crate::web::WebError;
use crate::web::session::{InventoryChange, SessionRecord};

const fn protocol_of(p: PolicyProtocol) -> Protocol {
    match p {
        PolicyProtocol::Ssh => Protocol::Ssh,
        PolicyProtocol::Rdp => Protocol::Rdp,
        PolicyProtocol::Vnc => Protocol::Vnc,
        PolicyProtocol::Web => Protocol::Web,
    }
}

/// One account of the catalogue, as the inventory names it.
struct Named {
    resource: String,
    account: String,
    /// The SSH host key of the target is pinned: the terminal can open.
    pinned: bool,
    /// The resource has RDP settings: the desktop can open (ADR-0019).
    rdp: bool,
}

impl PgWebBackend {
    /// `GET /api/v1/catalog`.
    pub(super) async fn catalog_of(
        &self,
        session: &SessionRecord,
        filter: Option<String>,
    ) -> Result<Catalog, WebError> {
        let Some(web) = &self.access else {
            return Ok(Catalog {
                items: vec![],
                truncated: false,
                policy_version: 0,
            });
        };
        let Some((version, entries)) = web.policies.catalog(session.user, unix_now()) else {
            return Err(WebError::refused(
                StatusCode::SERVICE_UNAVAILABLE,
                access::POLICY_UNAVAILABLE,
                access::label(access::POLICY_UNAVAILABLE),
            ));
        };
        let mut by_account: BTreeMap<u128, Vec<CatalogEntry>> = BTreeMap::new();
        for entry in entries {
            by_account.entry(entry.account.0).or_default().push(entry);
        }
        let ids: Vec<String> = by_account
            .keys()
            .map(|&a| policy::uuid_of(a).to_string())
            .collect();
        let named = self
            .named(&ids, filter.as_deref())
            .await
            .map_err(|e| WebError::from(broken(&e)))?;
        let truncated = named.len() > MAX_CATALOG_ITEMS;
        let items = named
            .into_iter()
            .take(MAX_CATALOG_ITEMS)
            .filter_map(|(id, n)| {
                let entries = by_account.get(&policy::id128(id))?;
                let accesses = entries
                    .iter()
                    .map(|e| {
                        let protocol = protocol_of(e.protocol);
                        CatalogAccess {
                            protocol,
                            // The browser serves the SSH terminal of a
                            // pinned target and the RDP desktop of a target
                            // with RDP settings (ADR-0019).
                            browser: match protocol {
                                Protocol::Ssh => n.pinned,
                                Protocol::Rdp => n.rdp,
                                Protocol::Vnc | Protocol::Web => false,
                            },
                            max_session_secs: e.max_session_secs,
                            valid_until: e.valid_until,
                        }
                    })
                    .collect();
                Some(CatalogItem {
                    resource: n.resource,
                    account: n.account,
                    accesses,
                })
            })
            .collect();
        Ok(Catalog {
            items,
            truncated,
            policy_version: version,
        })
    }

    /// The accounts `ids` still in the inventory (account and resource not
    /// disabled), matching `filter`, by resource then account name: one
    /// more than the catalogue holds, to tell it is truncated.
    async fn named(
        &self,
        ids: &[String],
        filter: Option<&str>,
    ) -> Result<Vec<(ostena_tunnel::Uuid, Named)>, CoreError> {
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let rows = sqlx::query!(
            r#"SELECT a.id::text AS "id!", a.name AS account, r.name AS resource,
                      r.ssh_host_p256_public IS NOT NULL AS "pinned!",
                      r.rdp_port IS NOT NULL AS "rdp!"
               FROM target_account a JOIN resource r ON r.id = a.resource_id
               WHERE a.id = ANY($1::text[]::uuid[])
                 AND a.disabled_at IS NULL AND r.disabled_at IS NULL
                 AND ($2::text IS NULL
                      OR strpos(lower(a.name || '@' || r.name), lower($2)) > 0)
               ORDER BY r.name, a.name
               LIMIT $3"#,
            ids,
            filter,
            i64_of(MAX_CATALOG_ITEMS as u64 + 1),
        )
        .fetch_all(self.auth.pool())
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok((
                    uuid(&r.id)?,
                    Named {
                        resource: r.resource,
                        account: r.account,
                        pinned: r.pinned,
                        rdp: r.rdp,
                    },
                ))
            })
            .collect()
    }

    /// `GET /api/v1/access-sessions`.
    pub(super) async fn access_sessions_of(
        &self,
        session: &SessionRecord,
    ) -> Result<AccessSessionList, ApiError> {
        let rows = sqlx::query!(
            r#"SELECT s.id::text AS "id!", r.name AS resource, g.account, g.protocol,
                      g.channel, s.opened_at, s.closed_at, s.close_reason,
                      t.state AS "recording?"
               FROM access_session s
               JOIN access_grant g ON g.jti = s.jti
               JOIN login_session l ON l.id = g.login_session_id
               JOIN resource r ON r.id = g.resource_id
               LEFT JOIN session_transcript t ON t.session_id = s.id
               WHERE l.user_id = $1::text::uuid
               ORDER BY s.opened_at DESC, s.id
               LIMIT $2"#,
            session.user.to_string(),
            i64_of(MAX_ACCESS_SESSIONS as u64),
        )
        .fetch_all(self.auth.pool())
        .await
        .map_err(|e| broken(&e.into()))?;
        let sessions = rows
            .into_iter()
            .map(|r| {
                let opened_at = u64_of(r.opened_at);
                let closed_at = r.closed_at.map(|c| u64_of(c).max(opened_at));
                Ok(AccessSessionItem {
                    id: uuid(&r.id)?.to_string(),
                    resource: r.resource,
                    account: r.account,
                    protocol: Protocol::parse(&r.protocol).unwrap_or(Protocol::Ssh),
                    channel: if r.channel == "web" {
                        SessionChannel::Web
                    } else {
                        SessionChannel::Cli
                    },
                    opened_at,
                    closed_at,
                    end: closed_at.map(|_| {
                        r.close_reason
                            .as_deref()
                            .map_or(SessionEnd::Other, SessionEnd::of_reason)
                    }),
                    recording: r.recording.as_deref().and_then(Recording::parse),
                })
            })
            .collect::<Result<Vec<_>, CoreError>>()
            .map_err(|e| broken(&e))?;
        Ok(AccessSessionList { sessions })
    }
}

/// A refusal of a change of the inventory: the code of the core, never its
/// message (the portal translates the code).
fn inventory_refused(e: &CoreError) -> WebError {
    let status = match e {
        CoreError::Invalid(_) => StatusCode::CONFLICT,
        CoreError::NotFound(_) => StatusCode::NOT_FOUND,
        CoreError::AuditWrite(_) => StatusCode::SERVICE_UNAVAILABLE,
        _ => return WebError::from(broken(e)),
    };
    tracing::warn!(event = "inventory.web_refused", code = e.code(), "{e}");
    let label = match e {
        CoreError::Invalid(_) => "demande refusée par l'inventaire",
        CoreError::NotFound(_) => "groupe, ressource ou compte inconnu",
        _ => "chaîne d'audit indisponible",
    };
    WebError::refused(status, e.code(), label)
}

impl PgWebBackend {
    /// `GET /api/v1/admin/inventory`.
    pub(super) async fn inventory_view(&self) -> Result<InventoryView, WebError> {
        let pool = self.auth.pool();
        let fail = |e: CoreError| WebError::from(broken(&e));
        let groups = inventory::list_groups(pool).await.map_err(fail)?;
        let resources = inventory::list_resources(pool).await.map_err(fail)?;
        let account_groups = inventory::list_account_groups(pool).await.map_err(fail)?;
        let truncated = groups.len() > MAX_INVENTORY_ITEMS
            || resources.len() > MAX_INVENTORY_ITEMS
            || account_groups.len() > MAX_INVENTORY_ITEMS;
        Ok(InventoryView {
            gateway_groups: groups
                .into_iter()
                .take(MAX_INVENTORY_ITEMS)
                .map(|g| g.name)
                .collect(),
            resources: resources
                .into_iter()
                .take(MAX_INVENTORY_ITEMS)
                .map(|r| ResourceItem {
                    name: r.name,
                    host: r.host,
                    port: r.port,
                    group: r.group,
                    host_key_pinned: r.host_key_pinned,
                    rdp: r.rdp,
                    accounts: r.accounts,
                })
                .collect(),
            account_groups: account_groups
                .into_iter()
                .take(MAX_INVENTORY_ITEMS)
                .map(|(name, members)| AccountGroupItem {
                    name,
                    // `account@resource`: a resource name has no `@`.
                    members: members
                        .into_iter()
                        .filter_map(|m| {
                            let (account, resource) = m.rsplit_once('@')?;
                            Some(AccountRef {
                                resource: resource.to_owned(),
                                account: account.to_owned(),
                            })
                        })
                        .collect(),
                })
                .collect(),
            truncated,
        })
    }

    /// The changes of the inventory from the portal: the functions of the
    /// administration commands, with the user as the actor.
    pub(super) async fn change(
        &self,
        session: &SessionRecord,
        change: InventoryChange,
    ) -> Result<Option<Created>, WebError> {
        let pool = self.auth.pool();
        let by = Admin::Portal(session.user);
        let created = |id: ostena_tunnel::Uuid| Some(Created { id: id.to_string() });
        let result = match change {
            InventoryChange::Resource(r) => {
                let bad = |field| {
                    WebError::body(&WireError::Field(field, "valeur refusée par l'inventaire"))
                };
                ostena_scope::parse_host(&r.host).map_err(|_| bad("host"))?;
                let key = r
                    .ssh_host_key
                    .as_deref()
                    .map(inventory::parse_host_key)
                    .transpose()
                    .map_err(|_| bad("ssh_host_key"))?;
                let rdp = r
                    .rdp
                    .as_ref()
                    .map(inventory::RdpSettings::of)
                    .transpose()
                    .map_err(|_| bad("rdp"))?;
                inventory::add_resource_by(
                    pool,
                    by,
                    &inventory::NewTarget {
                        name: &r.name,
                        host: &r.host,
                        port: r.port,
                        group: &r.group,
                        ssh_host_key: key.as_ref(),
                        rdp: rdp.as_ref(),
                    },
                )
                .await
                .map(created)
            }
            InventoryChange::Account(a) => {
                inventory::add_account_by(pool, by, &a.resource, &a.account)
                    .await
                    .map(created)
            }
            InventoryChange::AccountGroup(g) => {
                inventory::create_account_group_by(pool, by, &g.name)
                    .await
                    .map(created)
            }
            InventoryChange::AddMember(m) => {
                inventory::add_account_group_member_by(pool, by, &m.group, &m.resource, &m.account)
                    .await
                    .map(|_| None)
            }
            InventoryChange::RemoveMember(m) => inventory::remove_account_group_member_by(
                pool,
                by,
                &m.group,
                &m.resource,
                &m.account,
            )
            .await
            .map(|_| None),
        };
        result.map_err(|e| inventory_refused(&e))
    }
}
