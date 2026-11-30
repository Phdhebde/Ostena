//! The views of the portal in the PostgreSQL store (ADR-0020, PR 16): the
//! catalogue of the user, decided by the access decision point and named
//! from the inventory, and the sessions of the user.

use std::collections::BTreeMap;

use hyper::StatusCode;
use ostena_common::api::portal::{
    AccessSessionItem, AccessSessionList, Catalog, CatalogAccess, CatalogItem, MAX_ACCESS_SESSIONS,
    MAX_CATALOG_ITEMS, Protocol, Recording, SessionChannel, SessionEnd,
};
use ostena_policy::{CatalogEntry, Protocol as PolicyProtocol};

use super::{PgWebBackend, broken, u64_of};
use crate::access;
use crate::api::ApiError;
use crate::error::CoreError;
use crate::policy;
use crate::store::{i64_of, unix_now, uuid};
use crate::web::WebError;
use crate::web::session::SessionRecord;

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
                            // The browser serves the SSH terminal; RDP
                            // comes with its display (PR 13).
                            browser: protocol == Protocol::Ssh && n.pinned,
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
                      r.ssh_host_p256_public IS NOT NULL AS "pinned!"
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
