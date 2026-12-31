//! The views of the portal in the PostgreSQL store (ADR-0020, PR 16): the
//! catalogue of the user, decided by the access decision point and named
//! from the inventory, the sessions of the user, and the minimal
//! administration of the inventory (role `admin`).

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::StatusCode;
use hyper::body::Bytes;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::administration::Permission;
use ostena_common::api::portal::{
    AccessSessionItem, AccessSessionList, AccountGroupItem, AccountRef, Catalog, CatalogAccess,
    CatalogItem, Created, InventoryView, MAX_ACCESS_SESSIONS, MAX_CATALOG_ITEMS,
    MAX_INVENTORY_ITEMS, Protocol, Recording, ResourceItem, SessionChannel, SessionEnd,
};
use ostena_common::api::web::{Channel, Role, WireError};
use ostena_policy::{CatalogEntry, Origin, Protocol as PolicyProtocol};
use ostena_tunnel::Uuid;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{PgWebBackend, broken, u64_of};
use crate::access;
use crate::api::ApiError;
use crate::audit;
use crate::error::CoreError;
use crate::inventory::{self, Admin};
use crate::policy;
use crate::store::{i64_of, unix_now, uuid};
use crate::stored::{self, StoredFile, read_files};
use crate::transcripts::{Cursor, Format, Transcripts, Unreadable, WindowRead};
use crate::web::session::{InventoryChange, RecordingFile, SessionRecord};
use crate::web::{WebCode, WebError, recording_unknown};

pub(super) const fn protocol_of(p: PolicyProtocol) -> Protocol {
    match p {
        PolicyProtocol::Ssh => Protocol::Ssh,
        PolicyProtocol::Rdp => Protocol::Rdp,
        PolicyProtocol::Vnc => Protocol::Vnc,
        PolicyProtocol::Web => Protocol::Web,
    }
}

/// One account of the catalogue, as the inventory names it.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent flag per protocol the browser serves"
)]
struct Named {
    resource: String,
    account: String,
    /// The SSH host key of the target is pinned: the terminal can open.
    pinned: bool,
    /// The resource has RDP settings: the desktop can open (ADR-0019).
    rdp: bool,
    /// The machine is joined to Entra ID (ADR-0049, section 3).
    entra: bool,
    /// The resource is a web application the portal can open (ADR-0030).
    web: bool,
    /// It opens in the isolated browser (ADR-0013).
    isolated: bool,
    /// The resource has VNC settings: the desktop can open (ADR-0029).
    vnc: bool,
    display_name: Option<String>,
    /// Used under the eyes of a supervisor only (ADR-0045, section 7).
    supervised: bool,
    /// Where the application that trusts Ostena starts (ADR-0047).
    start_url: Option<String>,
}

impl PgWebBackend {
    /// `GET /api/v1/catalog`.
    pub(super) async fn catalog_of(
        &self,
        user: Uuid,
        peer: SocketAddr,
        filter: Option<String>,
    ) -> Result<Catalog, WebError> {
        let Some(web) = &self.access else {
            return Ok(Catalog {
                items: vec![],
                truncated: false,
                policy_version: 0,
            });
        };
        let Some((version, entries)) =
            web.policies
                .catalog(user, Origin::Address(peer.ip()), unix_now())
        else {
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
        let emergencies = self.emergencies_offered(user).await?;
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
                            // pinned target, the RDP desktop of a target
                            // with RDP settings (ADR-0019) and the VNC one
                            // of a target with VNC settings (ADR-0029).
                            browser: match protocol {
                                Protocol::Ssh => n.pinned,
                                Protocol::Rdp => n.rdp,
                                // Out of the isolated browser, nobody can
                                // watch it.
                                Protocol::Web => {
                                    (n.web && n.isolated)
                                        || ((n.web || n.start_url.is_some()) && !n.supervised)
                                }
                                Protocol::Vnc => n.vnc,
                            },
                            max_session_secs: e.max_session_secs,
                            valid_until: e.valid_until,
                            window_closed: e.window_closed,
                            elsewhere: e.elsewhere,
                            // Only for what the window alone refuses.
                            emergency_secs: emergencies
                                .get(&(id, e.protocol))
                                .copied()
                                .filter(|_| e.window_closed),
                            isolated: protocol == Protocol::Web && n.isolated,
                            entra: protocol == Protocol::Rdp && n.entra,
                        }
                    })
                    .collect();
                Some(CatalogItem {
                    resource: n.resource,
                    account: n.account,
                    accesses,
                    display_name: n.display_name,
                    supervised: n.supervised,
                    start_url: n.start_url,
                })
            })
            .collect();
        Ok(Catalog {
            items,
            truncated,
            policy_version: version,
        })
    }

    /// How long `user` may open each access in emergency now (ADR-0039).
    async fn emergencies_offered(
        &self,
        user: Uuid,
    ) -> Result<HashMap<(Uuid, PolicyProtocol), u32>, WebError> {
        let Some(emergencies) = &self.emergencies else {
            return Ok(HashMap::new());
        };
        emergencies
            .offered(user, unix_now())
            .await
            .map_err(|e| WebError::from(broken(&e)))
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
                      r.ssh_host_p256_public IS NOT NULL AS "pinned!",
                      r.rdp_port IS NOT NULL AS "rdp!",
                      coalesce(r.rdp_mode = 'entra', false) AS "entra!",
                      r.web_mode IS NOT NULL
                          AND (r.web_mode = 'proxy' OR r.web_auth = 'none') AS "web!",
                      coalesce(r.web_mode = 'isolated', false) AS "isolated!",
                      r.vnc_port IS NOT NULL AS "vnc!", r.display_name,
                      EXISTS (SELECT 1 FROM supervision_requirement q
                              WHERE (q.resource_id IS NULL AND q.account_group_id IS NULL)
                                 OR q.resource_id = r.id
                                 OR q.account_group_id IN
                                        (SELECT m.group_id FROM account_group_member m
                                         WHERE m.account_id = a.id)) AS "supervised!",
                      f.start_url AS "start_url?"
               FROM target_account a JOIN resource r ON r.id = a.resource_id
               LEFT JOIN federation_client f ON f.resource_id = r.id AND f.removed_at IS NULL
                    AND r.web_mode IS NULL
               WHERE a.id = ANY($1::text[]::uuid[])
                 AND a.disabled_at IS NULL AND r.disabled_at IS NULL
                 AND ($2::text IS NULL
                      OR strpos(lower(a.name || '@' || r.name), lower($2)) > 0
                      OR strpos(lower(r.display_name), lower($2)) > 0)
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
                        entra: r.entra,
                        web: r.web,
                        isolated: r.isolated,
                        vnc: r.vnc,
                        display_name: r.display_name,
                        supervised: r.supervised,
                        start_url: r.start_url,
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
            r#"SELECT s.id::text AS "id!", r.name AS resource, r.display_name,
                      g.account, g.protocol,
                      g.channel, s.opened_at, s.closed_at, s.close_reason,
                      CASE WHEN t.purged_at IS NULL THEN t.state END AS "recording?",
                      EXISTS (SELECT 1 FROM access_rule ar WHERE ar.id = g.rule_id
                                AND ar.emergency_id IS NOT NULL) AS "emergency!",
                      (g.channel = 'web' AND g.protocol = 'web' AND g.web_token IS NULL) AS "isolated!"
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
                SessionRow {
                    id: r.id,
                    resource: r.resource,
                    display_name: r.display_name,
                    account: r.account,
                    protocol: r.protocol,
                    channel: r.channel,
                    opened_at: r.opened_at,
                    closed_at: r.closed_at,
                    close_reason: r.close_reason,
                    recording: r.recording,
                    user: None,
                    emergency: r.emergency,
                    isolated: r.isolated,
                }
                .item()
            })
            .collect::<Result<Vec<_>, CoreError>>()
            .map_err(|e| broken(&e))?;
        Ok(AccessSessionList { sessions })
    }

    /// `GET /api/v1/audit/access-sessions` (role `audit`, plan M3, R8):
    /// the sessions of every user, most recent first, filtered by user
    /// name or `account@resource` (case ignored), each with its user.
    pub(super) async fn audit_sessions_of(
        &self,
        session: &SessionRecord,
        filter: Option<String>,
    ) -> Result<AccessSessionList, WebError> {
        let rows = sqlx::query!(
            r#"SELECT s.id::text AS "id!", r.name AS resource, r.display_name,
                      g.account, g.protocol,
                      g.channel, s.opened_at, s.closed_at, s.close_reason,
                      CASE WHEN t.purged_at IS NULL THEN t.state END AS "recording?",
                      u.name AS "user!",
                      EXISTS (SELECT 1 FROM access_rule ar WHERE ar.id = g.rule_id
                                AND ar.emergency_id IS NOT NULL) AS "emergency!",
                      (g.channel = 'web' AND g.protocol = 'web' AND g.web_token IS NULL) AS "isolated!"
               FROM access_session s
               JOIN access_grant g ON g.jti = s.jti
               JOIN login_session l ON l.id = g.login_session_id
               JOIN app_user u ON u.id = l.user_id
               JOIN resource r ON r.id = g.resource_id
               LEFT JOIN session_transcript t ON t.session_id = s.id
               WHERE $1::text IS NULL
                  OR strpos(lower(u.name), lower($1)) > 0
                  OR strpos(lower(g.account || '@' || r.name), lower($1)) > 0
                  OR strpos(lower(r.display_name), lower($1)) > 0
               ORDER BY s.opened_at DESC, s.id
               LIMIT $2"#,
            filter,
            i64_of(MAX_ACCESS_SESSIONS as u64),
        )
        .fetch_all(self.auth.pool())
        .await
        .map_err(|e| broken(&e.into()))?;
        let sessions = rows
            .into_iter()
            .map(|r| {
                SessionRow {
                    id: r.id,
                    resource: r.resource,
                    display_name: r.display_name,
                    account: r.account,
                    protocol: r.protocol,
                    channel: r.channel,
                    opened_at: r.opened_at,
                    closed_at: r.closed_at,
                    close_reason: r.close_reason,
                    recording: r.recording,
                    user: Some(r.user),
                    emergency: r.emergency,
                    isolated: r.isolated,
                }
                .item()
            })
            .collect::<Result<Vec<_>, CoreError>>()
            .map_err(|e| broken(&e))?;
        tracing::info!(
            event = "audit.sessions_listed",
            login_session = %session.login_session,
            count = sessions.len(),
        );
        Ok(AccessSessionList { sessions })
    }

    /// The sessions `ids`, for the results of a search (ADR-0046), each with
    /// its user if `named`.
    pub(super) async fn sessions_by_id(
        &self,
        ids: &[String],
        named: bool,
    ) -> Result<HashMap<String, AccessSessionItem>, WebError> {
        let rows = sqlx::query!(
            r#"SELECT s.id::text AS "id!", r.name AS resource, r.display_name,
                      g.account, g.protocol,
                      g.channel, s.opened_at, s.closed_at, s.close_reason,
                      t.state AS recording, u.name AS "user!",
                      EXISTS (SELECT 1 FROM access_rule ar WHERE ar.id = g.rule_id
                                AND ar.emergency_id IS NOT NULL) AS "emergency!",
                      (g.channel = 'web' AND g.protocol = 'web' AND g.web_token IS NULL) AS "isolated!"
               FROM access_session s
               JOIN access_grant g ON g.jti = s.jti
               JOIN login_session l ON l.id = g.login_session_id
               JOIN app_user u ON u.id = l.user_id
               JOIN resource r ON r.id = g.resource_id
               JOIN session_transcript t ON t.session_id = s.id AND t.purged_at IS NULL
               WHERE s.id = ANY ($1::text[]::uuid[])"#,
            ids,
        )
        .fetch_all(self.auth.pool())
        .await
        .map_err(|e| broken(&e.into()))?;
        rows.into_iter()
            .map(|r| {
                let id = r.id.clone();
                SessionRow {
                    id: r.id,
                    resource: r.resource,
                    display_name: r.display_name,
                    account: r.account,
                    protocol: r.protocol,
                    channel: r.channel,
                    opened_at: r.opened_at,
                    closed_at: r.closed_at,
                    close_reason: r.close_reason,
                    recording: Some(r.recording),
                    user: named.then_some(r.user),
                    emergency: r.emergency,
                    isolated: r.isolated,
                }
                .item()
                .map(|item| (id, item))
            })
            .collect::<Result<_, CoreError>>()
            .map_err(|e| broken(&e).into())
    }

    /// `GET /api/v1/access-sessions/{id}/recording` (ADR-0023, § 7). The
    /// session of another user, for the audit role, needs a reason, written
    /// in `recording.viewed` (plan M3, R8); the user's own needs none.
    ///
    /// With `from`, one window of [`WINDOW`] bytes (to the end of its last
    /// chunk) and the position of the next (plan M3, PR 14b): the replay of
    /// a recording of any size in bounded memory. Without `from`, the whole
    /// file if it holds in one window. The windows read or being sent at
    /// the same time are bounded ([`ReadSlots`], PT-M3-03). A replay by windows opens at `from = 0.0`, or when its
    /// opening is no longer known: the seal is then checked and
    /// `recording.viewed` written; the next windows of the same login
    /// session need neither.
    pub(super) async fn recording_of(
        &self,
        session: &SessionRecord,
        id: Uuid,
        reason: Option<String>,
        from: Option<Cursor>,
        peer: SocketAddr,
    ) -> Result<RecordingFile, WebError> {
        let Some(transcripts) = self.transcripts.clone() else {
            return Err(recording_unknown());
        };
        let row = sqlx::query!(
            r#"SELECT l.user_id::text AS "owner!", t.format, t.sha256, t.size, t.state,
                      t.wrapped_key, t.key_kid, t.segment
               FROM session_transcript t
               JOIN access_session s ON s.id = t.session_id
               JOIN access_grant g ON g.jti = s.jti
               JOIN login_session l ON l.id = g.login_session_id
               WHERE t.session_id = $1::text::uuid AND t.state IN ('sealed', 'incomplete')
                 AND t.purged_at IS NULL"#,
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
        if !owner && !session.may(Permission::SessionsReplay) {
            return Err(recording_unknown());
        }
        // Checked once the role is: to anyone else, the session stays
        // hidden.
        let reason = if owner {
            None
        } else {
            Some(reason.ok_or_else(|| WebError::from(WebCode::ReplayReason))?)
        };
        let Some(format) = Format::parse(&row.format) else {
            return Err(recording_unknown());
        };
        let mut files = if row.segment > 1 {
            stored::closed_files(self.auth.pool(), id)
                .await
                .map_err(|e| broken(&e))?
        } else {
            Vec::new()
        };
        let complete = row.state == "sealed";
        files.extend(StoredFile::of(
            row.segment,
            (row.sha256, row.size),
            (row.wrapped_key, row.key_kid),
            complete,
        ));
        if files.is_empty() {
            // An incomplete recording without its file.
            return Err(recording_unknown());
        }
        let size: u64 = files.iter().map(|f| f.size).sum();
        if from.is_none() && size > WINDOW as u64 {
            tracing::warn!(
                event = "web.recording_too_large",
                access_session = %id,
                size,
                max = WINDOW,
                "enregistrement trop grand pour être servi entier : à lire par fenêtres"
            );
            return Err(WebCode::Recording.into());
        }
        let opening = (session.login_session, id);
        // Held until the window is sent: what the core holds for the
        // replays is bounded, whatever the pace of the clients.
        let mut slot = self.reads.acquire(session.user).await?;
        let known = from.is_some_and(|c| c != Cursor::START)
            && self.openings.touch(opening, Instant::now());
        if !known {
            for file in &files {
                let sealed = (file.segment, file.sha256, file.size);
                slot = check_seal(transcripts.clone(), id, format, sealed, slot).await?;
            }
            self.viewed(session, id, format, size, reason.as_deref(), peer)
                .await?;
            if from.is_some() {
                self.openings.open(opening, Instant::now());
            }
        }
        let (bytes, next) = read_window(transcripts, id, format, files, from, slot).await?;
        Ok(RecordingFile {
            content_type: content_type(format),
            bytes,
            next: next.map(|c| (c.offset, c.index)),
            by_audit: !owner,
        })
    }

    /// What the recording of the session `id`, in progress, has from `from`
    /// on, for a supervisor who watches it (ADR-0045): waits for something to
    /// show, at most `wait`, then answers with nothing. No position
    /// follows once the recording is sealed and read to its end.
    pub(super) async fn growing_window(
        &self,
        session: &SessionRecord,
        id: Uuid,
        from: Cursor,
        wait: Duration,
    ) -> Result<RecordingFile, WebError> {
        let Some(transcripts) = self.transcripts.clone() else {
            return Err(recording_unknown());
        };
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            // Before the read: what is written after it wakes the wait.
            let mut growing = transcripts.growing(id);
            if let Some(growing) = &mut growing {
                growing.borrow_and_update();
            }
            let (format, files) = self.files_so_far(id).await?;
            let slot = self.reads.acquire(session.user).await?;
            let (bytes, next) =
                read_window(transcripts.clone(), id, format, files, Some(from), slot).await?;
            let now = tokio::time::Instant::now();
            if !bytes.is_empty() || next.is_none() || now >= deadline {
                return Ok(RecordingFile {
                    content_type: content_type(format),
                    bytes,
                    next: next.map(|c| (c.offset, c.index)),
                    by_audit: false,
                });
            }
            // Under a steady stream, the writer tells nothing before its
            // queue is empty, and nothing is told between the end of the
            // file and its seal.
            let step = (now + GROWING_STEP).min(deadline);
            match growing {
                Some(mut growing) => {
                    if let Ok(Err(_)) = tokio::time::timeout_at(step, growing.changed()).await {
                        tokio::time::sleep(SEAL_STEP).await;
                    }
                }
                None => tokio::time::sleep_until(step.min(now + SEAL_STEP)).await,
            }
        }
    }

    /// The files of the recording of `id`, the one being written included.
    async fn files_so_far(&self, id: Uuid) -> Result<(Format, Vec<StoredFile>), WebError> {
        let row = sqlx::query!(
            "SELECT format, sha256, size, state, wrapped_key, key_kid, segment
             FROM session_transcript
             WHERE session_id = $1::text::uuid AND purged_at IS NULL",
            id.to_string(),
        )
        .fetch_optional(self.auth.pool())
        .await
        .map_err(|e| broken(&e.into()))?
        .ok_or_else(recording_unknown)?;
        let format = Format::parse(&row.format).ok_or_else(recording_unknown)?;
        let mut files = if row.segment > 1 {
            stored::closed_files(self.auth.pool(), id)
                .await
                .map_err(|e| broken(&e))?
        } else {
            Vec::new()
        };
        let key = (row.wrapped_key, row.key_kid);
        files.extend(if row.state == "recording" {
            StoredFile::growing(row.segment, key)
        } else {
            let complete = row.state == "sealed";
            StoredFile::of(row.segment, (row.sha256, row.size), key, complete)
        });
        Ok((format, files))
    }

    /// Writes `recording.viewed`, granting: nothing is served if the
    /// consultation is not recorded.
    async fn viewed(
        &self,
        session: &SessionRecord,
        id: Uuid,
        format: Format,
        size: u64,
        reason: Option<&str>,
        peer: SocketAddr,
    ) -> Result<(), WebError> {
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
        if let Some(reason) = reason {
            event = event
                .text(field::ROLE, Role::Audit.as_str())
                .text(field::REASON, reason);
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
            by_audit = reason.is_some(),
        );
        Ok(())
    }
}

/// Largest window of a replay by windows (plan M3, PR 14b): what the core
/// holds for one request, and the browser for one step of its player.
pub(super) const WINDOW: usize = 4 << 20;

/// Replays by windows opened, by login session and access session: the
/// next windows need neither the check of the seal nor a new
/// `recording.viewed`. Bounded: past [`MAX_OPENINGS`], the oldest is
/// forgotten, and its next window opens the replay again.
#[derive(Debug, Default)]
pub(crate) struct Openings(Mutex<HashMap<(Uuid, Uuid), Instant>>);

/// Most replays by windows remembered.
const MAX_OPENINGS: usize = 1024;
/// A replay paused longer than this opens again (seal checked, consultation
/// recorded).
const OPENING_IDLE: Duration = Duration::from_mins(30);

impl Openings {
    /// Records the opening of `key` at `now`.
    pub(crate) fn open(&self, key: (Uuid, Uuid), now: Instant) {
        let Ok(mut map) = self.0.lock() else {
            return;
        };
        if map.len() >= MAX_OPENINGS {
            map.retain(|_, at| now.saturating_duration_since(*at) < OPENING_IDLE);
        }
        if map.len() >= MAX_OPENINGS
            && let Some(oldest) = map.iter().min_by_key(|(_, at)| **at).map(|(k, _)| *k)
        {
            map.remove(&oldest);
        }
        map.insert(key, now);
    }

    /// Whether `key` is open and recent; if so, it is renewed.
    pub(crate) fn touch(&self, key: (Uuid, Uuid), now: Instant) -> bool {
        let Ok(mut map) = self.0.lock() else {
            return false;
        };
        match map.get_mut(&key) {
            Some(at) if now.saturating_duration_since(*at) < OPENING_IDLE => {
                *at = now;
                true
            }
            Some(_) => {
                map.remove(&key);
                false
            }
            None => false,
        }
    }
}

/// Windows of recordings held at the same time by the core, from the check
/// of the seal to the last byte sent: 64 MiB with [`WINDOW`].
const MAX_READS: usize = 16;
/// Of which one user holds at most these: a client that reads slowly does
/// not keep the others from their replays.
const MAX_READS_PER_USER: usize = 4;
/// Longest wait for a slot, then `503` `WEB-E014`.
const READ_WAIT: Duration = Duration::from_secs(5);

/// The bound of the reads of recordings (PT-M3-03): each slot goes with
/// the read, off the runtime, then with the body of the response
/// ([`HeldWindow`]).
#[derive(Debug)]
pub(crate) struct ReadSlots {
    all: Arc<Semaphore>,
    users: Mutex<HashMap<Uuid, Arc<Semaphore>>>,
}

/// One read of a recording, released when dropped.
#[derive(Debug)]
struct ReadSlot {
    _user: OwnedSemaphorePermit,
    _all: OwnedSemaphorePermit,
}

impl Default for ReadSlots {
    fn default() -> Self {
        Self {
            all: Arc::new(Semaphore::new(MAX_READS)),
            users: Mutex::default(),
        }
    }
}

impl ReadSlots {
    /// The semaphore of `user`; those nobody holds nor waits for are
    /// forgotten.
    fn of(&self, user: Uuid) -> Option<Arc<Semaphore>> {
        let mut users = self.users.lock().ok()?;
        users.retain(|_, s| Arc::strong_count(s) > 1);
        Some(
            users
                .entry(user)
                .or_insert_with(|| Arc::new(Semaphore::new(MAX_READS_PER_USER)))
                .clone(),
        )
    }

    /// A slot for `user`, waited for at most [`READ_WAIT`] (`WEB-E014`).
    async fn acquire(&self, user: Uuid) -> Result<ReadSlot, WebError> {
        let busy = || WebError::from(WebCode::ReplayBusy);
        let of_user = self.of(user).ok_or_else(busy)?;
        let taken = tokio::time::timeout(READ_WAIT, async {
            // The user's first: waiting for it holds nothing of the others.
            let user = of_user.acquire_owned().await.ok()?;
            let all = self.all.clone().acquire_owned().await.ok()?;
            Some(ReadSlot {
                _user: user,
                _all: all,
            })
        })
        .await;
        if let Ok(Some(slot)) = taken {
            return Ok(slot);
        }
        tracing::warn!(
            event = "web.recording_busy",
            code = WebCode::ReplayBusy.as_str(),
            user = %user,
            max = MAX_READS,
            max_per_user = MAX_READS_PER_USER,
            "trop de lectures d'enregistrements en cours"
        );
        Err(busy())
    }
}

/// How often a file being written is looked at again, when nothing is told.
const GROWING_STEP: Duration = Duration::from_millis(500);
/// The same for a file written but not sealed yet.
const SEAL_STEP: Duration = Duration::from_millis(100);

/// The media type of the recordings of `format`.
const fn content_type(format: Format) -> &'static str {
    match format {
        Format::Mkv | Format::MkvWeb => "video/x-matroska",
        Format::Asciicast => "application/x-asciicast",
        Format::WebJsonl => "application/jsonl",
    }
}

/// The bytes of a window with the slot of their read: the slot is released
/// when the server drops the body, once sent or once the connection ends.
struct HeldWindow {
    plain: Vec<u8>,
    _slot: ReadSlot,
}

impl AsRef<[u8]> for HeldWindow {
    fn as_ref(&self) -> &[u8] {
        &self.plain
    }
}

/// Checks the stored file of `id` against its seal, off the runtime
/// (`WEB-E012` otherwise). The slot goes with the read, which goes on when
/// the client leaves, and comes back.
async fn check_seal(
    transcripts: Arc<Transcripts>,
    id: Uuid,
    format: Format,
    (segment, sha256, size): (u16, [u8; 32], u64),
    slot: ReadSlot,
) -> Result<ReadSlot, WebError> {
    let checked = tokio::task::spawn_blocking(move || {
        let matches = transcripts.matches_seal((id, segment), format, (sha256, size));
        (matches, slot)
    })
    .await;
    match checked {
        Ok((Ok(true), slot)) => Ok(slot),
        Ok((Ok(false), _)) => Err(altered(id)),
        Ok((Err(e), _)) => Err(unreadable(id, &e)),
        Err(e) => {
            tracing::error!(event = "web.unavailable", "lecture interrompue : {e}");
            Err(recording_unknown())
        }
    }
}

/// One window of the sealed files of `id`, off the runtime, holding `slot`
/// until it is sent.
async fn read_window(
    transcripts: Arc<Transcripts>,
    id: Uuid,
    format: Format,
    files: Vec<StoredFile>,
    from: Option<Cursor>,
    slot: ReadSlot,
) -> Result<(Bytes, Option<Cursor>), WebError> {
    let read = tokio::task::spawn_blocking(move || {
        let read = read_files(&transcripts, (id, format), &files, from, WINDOW);
        (read, slot)
    })
    .await;
    match read {
        Ok((Ok(WindowRead::Bytes { plain, next }), slot)) => {
            Ok((Bytes::from_owner(HeldWindow { plain, _slot: slot }), next))
        }
        Ok((Ok(WindowRead::Altered), _)) => Err(altered(id)),
        Ok((Ok(WindowRead::BadCursor), _)) => Err(WebError::body(&WireError::Field(
            "from",
            "position non donnée par le core",
        ))),
        Ok((Err(e), _)) => Err(unreadable(id, &e)),
        Err(e) => {
            tracing::error!(event = "web.unavailable", "lecture interrompue : {e}");
            Err(recording_unknown())
        }
    }
}

fn altered(id: Uuid) -> WebError {
    tracing::error!(
        event = "web.recording_altered",
        code = WebCode::Recording.as_str(),
        access_session = %id,
        "enregistrement différent de son sceau : non servi (ostena audit verify)"
    );
    WebCode::Recording.into()
}

fn unreadable(id: Uuid, e: &Unreadable) -> WebError {
    tracing::error!(
        event = "web.recording_unreadable",
        access_session = %id,
        "enregistrement illisible : {e}"
    );
    recording_unknown()
}

/// A row of the sessions of the portal, from either list.
struct SessionRow {
    id: String,
    resource: String,
    display_name: Option<String>,
    account: String,
    protocol: String,
    channel: String,
    opened_at: i64,
    closed_at: Option<i64>,
    close_reason: Option<String>,
    recording: Option<String>,
    user: Option<String>,
    emergency: bool,
    isolated: bool,
}

impl SessionRow {
    fn item(self) -> Result<AccessSessionItem, CoreError> {
        let opened_at = u64_of(self.opened_at);
        let closed_at = self.closed_at.map(|c| u64_of(c).max(opened_at));
        Ok(AccessSessionItem {
            id: uuid(&self.id)?.to_string(),
            resource: self.resource,
            account: self.account,
            protocol: Protocol::parse(&self.protocol).unwrap_or(Protocol::Ssh),
            channel: match self.channel.as_str() {
                "web" => SessionChannel::Web,
                "federation" => SessionChannel::Federation,
                _ => SessionChannel::Cli,
            },
            opened_at,
            closed_at,
            end: closed_at.map(|_| {
                self.close_reason
                    .as_deref()
                    .map_or(SessionEnd::Other, SessionEnd::of_reason)
            }),
            recording: self.recording.as_deref().and_then(Recording::parse),
            user: self.user,
            display_name: self.display_name,
            emergency: self.emergency,
            isolated: self.isolated,
        })
    }
}

/// A refusal of a change of the inventory: the code of the core, never its
/// message (the portal translates the code).
pub(super) fn inventory_refused(e: &CoreError) -> WebError {
    let status = match e {
        CoreError::Invalid(_) | CoreError::Exists(_) => StatusCode::CONFLICT,
        CoreError::NotFound(_) => StatusCode::NOT_FOUND,
        CoreError::AuditWrite(_) => StatusCode::SERVICE_UNAVAILABLE,
        _ => return WebError::from(broken(e)),
    };
    tracing::warn!(event = "inventory.web_refused", code = e.code(), "{e}");
    let label = match e {
        CoreError::Invalid(_) => "demande refusée par l'inventaire",
        CoreError::Exists(_) => "nom déjà pris",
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
                    web: r.web,
                    vnc: r.vnc,
                    accounts: r.accounts,
                    display_name: r.display_name,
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
        let created = |id: Uuid| Some(Created { id: id.to_string() });
        // The field that holds a name already taken.
        let named = match &change {
            InventoryChange::Resource(_) | InventoryChange::AccountGroup(_) => "name",
            InventoryChange::DisplayName(_) => "display_name",
            InventoryChange::Account(_)
            | InventoryChange::AddMember(_)
            | InventoryChange::RemoveMember(_) => "account",
        };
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
                let web = r
                    .web
                    .as_ref()
                    .map(inventory::WebSettings::of)
                    .transpose()
                    .map_err(|_| bad("web"))?;
                let vnc = r
                    .vnc
                    .as_ref()
                    .map(inventory::VncSettings::of)
                    .transpose()
                    .map_err(|_| bad("vnc"))?;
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
                        web: web.as_ref(),
                        vnc: vnc.as_ref(),
                    },
                )
                .await
                .map(created)
            }
            InventoryChange::DisplayName(d) => inventory::set_resource_display_name_by(
                pool,
                by,
                &d.resource,
                d.display_name.as_deref(),
            )
            .await
            .map(|_| None),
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
        result.map_err(|e| {
            let taken = matches!(e, CoreError::Exists(_)).then_some(named);
            inventory_refused(&e).about(taken)
        })
    }
}
