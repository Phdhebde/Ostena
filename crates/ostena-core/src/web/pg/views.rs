//! The views of the portal in the PostgreSQL store (ADR-0020, PR 16): the
//! catalogue of the user, decided by the access decision point and named
//! from the inventory, and the sessions of the user.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use hyper::StatusCode;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::portal::{
    AccessSessionItem, AccessSessionList, Catalog, CatalogAccess, CatalogItem, MAX_ACCESS_SESSIONS,
    MAX_CATALOG_ITEMS, Protocol, Recording, SessionChannel, SessionEnd,
};
use ostena_common::api::web::{Channel, Role};
use ostena_policy::{CatalogEntry, Protocol as PolicyProtocol};
use ostena_tunnel::Uuid;

use super::{PgWebBackend, broken, u64_of};
use crate::access;
use crate::api::ApiError;
use crate::audit;
use crate::error::CoreError;
use crate::policy;
use crate::store::{i64_of, unix_now, uuid};
use crate::transcripts::{Format, Served, Transcripts};
use crate::web::session::{RecordingFile, SessionRecord};
use crate::web::{WebCode, WebError, recording_unknown};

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
    ) -> Result<Vec<(Uuid, Named)>, CoreError> {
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

    /// `GET /api/v1/access-sessions/{id}/recording` (ADR-0023, § 7).
    pub(super) async fn recording_of(
        &self,
        session: &SessionRecord,
        id: Uuid,
        peer: SocketAddr,
    ) -> Result<RecordingFile, WebError> {
        let Some(transcripts) = self.transcripts.clone() else {
            return Err(recording_unknown());
        };
        let row = sqlx::query!(
            r#"SELECT l.user_id::text AS "owner!", t.format, t.sha256, t.size
               FROM session_transcript t
               JOIN access_session s ON s.id = t.session_id
               JOIN access_grant g ON g.jti = s.jti
               JOIN login_session l ON l.id = g.login_session_id
               WHERE t.session_id = $1::text::uuid AND t.state IN ('sealed', 'incomplete')"#,
            id.to_string(),
        )
        .fetch_optional(self.auth.pool())
        .await
        .map_err(|e| broken(&e.into()))?;
        let Some(row) = row else {
            return Err(recording_unknown());
        };
        let owner = uuid(&row.owner).map_err(|e| broken(&e))? == session.user;
        // Hidden as if absent: the session of another user, out of the
        // audit role.
        if !owner && !session.roles.contains(&Role::Audit) {
            return Err(recording_unknown());
        }
        let (Some(format), Some(sha256), Some(size)) = (
            Format::parse(&row.format),
            row.sha256.and_then(|d| <[u8; 32]>::try_from(d).ok()),
            row.size.and_then(|s| u64::try_from(s).ok()),
        ) else {
            // An incomplete recording without its file.
            return Err(recording_unknown());
        };
        let bytes = read_recording(transcripts, id, format, (sha256, size)).await?;
        // Granting: nothing is served if the consultation is not recorded.
        let mut event = Event::new(
            EventKind::RecordingViewed,
            Outcome::Success,
            ActorKind::User,
            session.user.to_string(),
        )
        .uuid(field::ACCESS_SESSION, id.to_bytes())
        .uuid(field::LOGIN_SESSION, session.login_session.to_bytes())
        .text(field::FORMAT, format.name())
        .u64(field::SIZE, size)
        .text(field::CHANNEL, Channel::Web.as_str())
        .text(field::CLIENT_ADDR, peer.to_string());
        if !owner {
            event = event.text(field::ROLE, Role::Audit.as_str());
        }
        let appended = async {
            let mut tx = self.auth.pool().begin().await?;
            let appended = audit::append(&mut tx, event).await?;
            tx.commit().await?;
            Ok::<_, CoreError>(appended)
        }
        .await
        .map_err(|e| broken(&e))?;
        self.auth.recorder().critical(&[appended]);
        tracing::info!(
            event = "recording.viewed",
            access_session = %id,
            login_session = %session.login_session,
            by_audit = !owner,
        );
        Ok(RecordingFile {
            content_type: match format {
                Format::Mkv => "video/x-matroska",
                Format::Asciicast => "application/x-asciicast",
            },
            bytes,
            by_audit: !owner,
        })
    }
}

/// The sealed file of `id`, read off the runtime and checked against its
/// seal (`WEB-E011` otherwise).
async fn read_recording(
    transcripts: Arc<Transcripts>,
    id: Uuid,
    format: Format,
    seal: ([u8; 32], u64),
) -> Result<Vec<u8>, WebError> {
    let read = tokio::task::spawn_blocking(move || {
        transcripts.read_sealed(id, format, seal, MAX_SERVED_RECORDING)
    })
    .await;
    match read {
        Ok(Ok(Served::Bytes(bytes))) => Ok(bytes),
        Ok(Ok(Served::TooLarge(size))) => {
            tracing::warn!(
                event = "web.recording_too_large",
                access_session = %id,
                size,
                max = MAX_SERVED_RECORDING,
                "enregistrement trop grand pour le lecteur du portail"
            );
            Err(WebCode::Recording.into())
        }
        Ok(Ok(Served::Altered)) => {
            tracing::error!(
                event = "web.recording_altered",
                code = WebCode::Recording.as_str(),
                access_session = %id,
                "enregistrement différent de son sceau : non servi (ostena audit verify)"
            );
            Err(WebCode::Recording.into())
        }
        Ok(Err(e)) => {
            tracing::error!(
                event = "web.recording_unreadable",
                access_session = %id,
                "enregistrement illisible : {e}"
            );
            Err(recording_unknown())
        }
        Err(e) => {
            tracing::error!(event = "web.unavailable", "lecture interrompue : {e}");
            Err(recording_unknown())
        }
    }
}

/// Largest recording the player of the portal is served: read whole in
/// the memory of the core (ADR-0023, § 7).
pub(super) const MAX_SERVED_RECORDING: u64 = 256 << 20;
