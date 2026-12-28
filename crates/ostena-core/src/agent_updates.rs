//! The update of the agents from the portal (ADR-0063): the signed file an
//! administrator deposits, the orders, and what the machines say of them.
//!
//! The core only carries: each machine checks the signature itself, with the
//! keys **it** trusts. What is checked here spares a mistake, nothing more.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_audit::record::{ActorKind, Outcome};
use ostena_audit::{Event, EventKind, field};
use ostena_common::api::gateways::{
    AgentRelease, MachineUpdate, NewAgentRelease, RELEASE_PIECE, ReleaseDeposit, ReleasePiece,
    UpdateOrder, UpdateReadiness, UpdateRequest, UpdateState,
};
use ostena_crypto::agent_release::{Head, Platform, Release};
use ostena_crypto::sha256::Hasher;
use ostena_tunnel::Uuid;
use ostena_tunnel::control::{CoreMessage, UPDATE_CHUNK, UpdateStatus, UpdateStep, encode_chunk};
use sqlx::PgPool;

use crate::audit::{self, Tx};
use crate::error::CoreError;
use crate::gateways::GatewayError;
use crate::inventory::{Admin, commit_granting, new_id};
use crate::store::{agent_event, i64_of, unix_now, uuid};

/// How often the orders are looked at.
pub(crate) const PERIOD: Duration = Duration::from_secs(5);
/// Without a sign of life for that long, an order sent has failed, seconds.
pub const SILENCE: u64 = 15 * 60;
/// The code of that failure; a later report of the machine replaces it.
pub const NO_NEWS: &str = "AGU-E013";
/// An offer is sent again to a machine that connects, but not to the one
/// that is receiving it, seconds.
const OFFER_AGAIN: i64 = 10;
/// The chunks between two signs of life written while a machine downloads:
/// 2 MiB.
const NEWS_CHUNKS: u64 = 64;
/// The chunks of a piece of the portal.
const PIECE_CHUNKS: usize = RELEASE_PIECE / UPDATE_CHUNK;

fn u64_of(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn unreadable(e: impl std::fmt::Display) -> CoreError {
    CoreError::Invalid(format!("mise à jour enregistrée illisible : {e}"))
}

// ----------------------------------------------------------- the deposit

/// Starts the deposit of a signed file, from its first bytes. A deposit not
/// finished is forgotten.
///
/// # Errors
///
/// [`GatewayError`]; nothing is written then.
pub async fn deposit(
    pool: &PgPool,
    by: Admin,
    new: &NewAgentRelease,
) -> Result<ReleaseDeposit, GatewayError> {
    let refused = |e: String| GatewayError::Field("head", e);
    let start = URL_SAFE_NO_PAD
        .decode(&new.head)
        .map_err(|e| refused(e.to_string()))?;
    let (head, len) = Head::decode(&start).map_err(|e| refused(e.to_string()))?;
    let known: Vec<_> = ostena_crypto::agent_release::published_keys()
        .map_err(|e| CoreError::Keys(e.to_string()))?
        .iter()
        .map(|k| k.key().clone())
        .collect();
    let (release, checked) = match head.verify(&known) {
        Ok(release) => (release, true),
        // Perhaps a key that the machines know and this core does not.
        Err(_) => (
            head.unverified().map_err(|e| refused(e.to_string()))?,
            false,
        ),
    };
    let described = release.description();
    let id = new_id()?;
    let platforms: Vec<String> = Platform::ALL
        .into_iter()
        .filter(|p| described.packages_for(*p).next().is_some())
        .map(|p| p.as_str().to_owned())
        .collect();
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    sqlx::query!("DELETE FROM agent_release WHERE NOT complete")
        .execute(&mut *tx)
        .await?;
    sqlx::query!(
        "INSERT INTO agent_release (id, version, serial, head, platforms, size, added_by,
                                    added_at, signature_checked)
         VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9)",
        id.to_string(),
        described.version(),
        i64_of(described.serial()),
        head.encode(),
        &platforms,
        i64_of(release.packages_len()),
        actor,
        i64_of(unix_now()),
        checked,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ReleaseDeposit {
        id: id.to_string(),
        start: u32::try_from(len).unwrap_or(u32::MAX),
        size: release.packages_len(),
    })
}

/// Adds a piece to the deposit `id`, by who started it.
///
/// # Errors
///
/// [`GatewayError`]; nothing is written then.
pub async fn add_piece(
    pool: &PgPool,
    by: Admin,
    id: Uuid,
    piece: &ReleasePiece,
) -> Result<(), GatewayError> {
    let data = URL_SAFE_NO_PAD
        .decode(&piece.data)
        .map_err(|e| GatewayError::Field("data", e.to_string()))?;
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let size = sqlx::query_scalar!(
        "SELECT size FROM agent_release
         WHERE id = $1::text::uuid AND NOT complete AND added_by = $2 FOR SHARE",
        id.to_string(),
        actor,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("dépôt {id}")))?;
    let left = u64_of(size).saturating_sub(piece.offset);
    if left == 0 || data.len() as u64 != left.min(RELEASE_PIECE as u64) {
        return Err(GatewayError::Field(
            "data",
            "morceau de taille inattendue".into(),
        ));
    }
    let first = piece.offset / UPDATE_CHUNK as u64;
    let chunks: Vec<Vec<u8>> = data.chunks(UPDATE_CHUNK).map(<[u8]>::to_vec).collect();
    let positions: Vec<i32> = (first..)
        .take(chunks.len())
        .map(|p| i32::try_from(p).unwrap_or(i32::MAX))
        .collect();
    sqlx::query!(
        "INSERT INTO agent_release_chunk (release_id, position, data)
         SELECT $1::text::uuid, p, d FROM unnest($2::int[], $3::bytea[]) AS c (p, d)
         ON CONFLICT (release_id, position) DO UPDATE SET data = excluded.data",
        id.to_string(),
        &positions,
        &chunks,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Checks the digest of every package of the deposit `id`.
async fn check_packages(tx: &mut Tx<'_>, id: Uuid, release: &Release) -> Result<(), GatewayError> {
    let altered =
        |name: &str| GatewayError::Field("file", format!("{name} : fichier tronqué ou modifié"));
    let mut packages = release.located();
    let mut current = packages.next();
    let mut hasher = Hasher::new();
    let mut position = 0;
    while let Some((package, digest, _)) = current {
        let rows = sqlx::query!(
            "SELECT position, data FROM agent_release_chunk
             WHERE release_id = $1::text::uuid AND position >= $2 AND position < $2 + $3
             ORDER BY position",
            id.to_string(),
            position,
            i32::try_from(PIECE_CHUNKS).unwrap_or(1),
        )
        .fetch_all(&mut **tx)
        .await?;
        if rows.is_empty() {
            return Err(altered(&package.name));
        }
        let mut expected = (package, digest);
        for row in rows {
            if row.position != position {
                return Err(altered(&expected.0.name));
            }
            position += 1;
            let mut data = row.data.as_slice();
            while !data.is_empty() {
                let left = expected.0.size - hasher.len();
                let take = usize::try_from(left).unwrap_or(usize::MAX).min(data.len());
                hasher.update(&data[..take]);
                data = &data[take..];
                if hasher.len() < expected.0.size {
                    continue;
                }
                if std::mem::replace(&mut hasher, Hasher::new()).finish() != *expected.1 {
                    return Err(altered(&expected.0.name));
                }
                current = packages.next();
                match current {
                    Some((package, digest, _)) => expected = (package, digest),
                    None if data.is_empty() => {}
                    None => return Err(altered(&expected.0.name)),
                }
            }
            if current.is_none() {
                break;
            }
        }
    }
    Ok(())
}

/// Ends the deposit `id`: every package is there, as signed. It replaces the
/// file offered until now.
///
/// # Errors
///
/// [`GatewayError`]; the file offered until now stays then.
pub async fn complete(pool: &PgPool, by: Admin, id: Uuid) -> Result<(), GatewayError> {
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let row = sqlx::query!(
        "SELECT head, version, size FROM agent_release
         WHERE id = $1::text::uuid AND NOT complete AND added_by = $2 FOR UPDATE",
        id.to_string(),
        actor,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("dépôt {id}")))?;
    let (head, _) = Head::decode(&row.head).map_err(unreadable)?;
    let release = head.unverified().map_err(unreadable)?;
    check_packages(&mut tx, id, &release).await?;
    // Nobody orders anything meanwhile.
    sqlx::query!("LOCK TABLE agent_update IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let busy = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM agent_update
                           WHERE state IN ('waiting', 'sent', 'installing')) AS "busy!""#
    )
    .fetch_one(&mut *tx)
    .await?;
    if busy {
        return Err(GatewayError::Conflict(
            "orders",
            "des mises à jour sont en cours : attendez leur fin, ou annulez celles qui attendent"
                .into(),
        ));
    }
    sqlx::query!("DELETE FROM agent_release WHERE complete")
        .execute(&mut *tx)
        .await?;
    sqlx::query!(
        "UPDATE agent_release SET complete = true WHERE id = $1::text::uuid",
        id.to_string(),
    )
    .execute(&mut *tx)
    .await?;
    let digest = ostena_crypto::sha256::digest(&head.manifest);
    let event = by
        .event(EventKind::AgentReleaseAdded, actor)
        .text(field::RELEASE, row.version.as_str())
        .text(field::SHA256, ostena_crypto::release::hex(&digest))
        .u64(field::SIZE, u64_of(row.size));
    commit_granting(tx, event).await?;
    tracing::info!(event = "agent.release_added", version = %row.version);
    Ok(())
}

/// The file offered to the machines.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn offered(pool: &PgPool) -> Result<Option<AgentRelease>, CoreError> {
    let row = sqlx::query!(
        "SELECT version, serial, platforms, size, added_at, signature_checked
         FROM agent_release WHERE complete"
    )
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|r| AgentRelease {
        version: r.version,
        serial: u64_of(r.serial),
        platforms: r.platforms,
        size: u64_of(r.size),
        added_at: u64_of(r.added_at),
        signature_checked: r.signature_checked,
    }))
}

// ------------------------------------------------------------ the orders

fn state_of(text: &str) -> Result<UpdateState, CoreError> {
    Ok(match text {
        "waiting" => UpdateState::Waiting,
        "sent" => UpdateState::Sent,
        "installing" => UpdateState::Installing,
        "done" => UpdateState::Done,
        "failed" => UpdateState::Failed,
        "cancelled" => UpdateState::Cancelled,
        _ => return Err(CoreError::Database(format!("état inconnu : {text}"))),
    })
}

/// What a machine says of itself, as stored.
struct Told {
    known: bool,
    serial: Option<i64>,
    platform: Option<String>,
    code: Option<String>,
    detail: Option<String>,
}

fn readiness(told: &Told, offered: Option<&AgentRelease>) -> UpdateReadiness {
    if !told.known {
        return UpdateReadiness::TooOld;
    }
    if told.code.is_some() {
        return UpdateReadiness::Refused;
    }
    let Some(offered) = offered else {
        return UpdateReadiness::NoRelease;
    };
    if !(told.platform.as_ref()).is_some_and(|p| offered.platforms.contains(p)) {
        UpdateReadiness::NoPackage
    } else if told.serial.map_or(0, u64_of) >= offered.serial {
        UpdateReadiness::Current
    } else {
        UpdateReadiness::Ready
    }
}

/// The updates of every machine, by its UUID in text.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn of_machines(
    pool: &PgPool,
    offered: Option<&AgentRelease>,
) -> Result<HashMap<String, MachineUpdate>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT a.id::text AS "id!", a.release_told_at, a.release_serial, a.release_platform,
                  a.update_code, a.update_detail,
                  (SELECT count(*) FROM access_session s
                    WHERE s.agent_id = a.id AND s.closed_at IS NULL) AS "sessions!",
                  u.version AS "version?", u.state AS "state?", u.code, u.detail,
                  u.when_idle AS "when_idle?", u.ordered_at AS "ordered_at?", u.finished_at
           FROM agent a LEFT JOIN agent_update u ON u.agent_id = a.id
           WHERE a.revoked_at IS NULL"#
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            let told = Told {
                known: r.release_told_at.is_some(),
                serial: r.release_serial,
                platform: r.release_platform,
                code: r.update_code,
                detail: r.update_detail,
            };
            let order = match (r.version, r.state, r.when_idle, r.ordered_at) {
                (Some(version), Some(state), Some(when_idle), Some(ordered_at)) => {
                    Some(UpdateOrder {
                        version,
                        state: state_of(&state)?,
                        code: r.code,
                        detail: r.detail.filter(|d| !d.is_empty()),
                        when_idle,
                        ordered_at: u64_of(ordered_at),
                        finished_at: r.finished_at.map(u64_of),
                    })
                }
                _ => None,
            };
            let update = MachineUpdate {
                readiness: readiness(&told, offered),
                code: told.code,
                detail: told.detail.filter(|d| !d.is_empty()),
                sessions: u32::try_from(r.sessions).unwrap_or(u32::MAX),
                order,
            };
            Ok((r.id, update))
        })
        .collect()
}

/// Why the update of a machine cannot be ordered, after its name.
fn unready(told: Told, release: &AgentRelease) -> Option<String> {
    match readiness(&told, Some(release)) {
        UpdateReadiness::Ready => None,
        UpdateReadiness::Current => Some("a déjà cette version".into()),
        UpdateReadiness::Refused => Some(format!(
            "ne peut pas se mettre à jour : {}",
            told.detail.unwrap_or_default()
        )),
        UpdateReadiness::NoPackage => Some("n'a aucun paquet pour son système".into()),
        UpdateReadiness::TooOld | UpdateReadiness::NoRelease => {
            Some("ne sait pas encore se mettre à jour depuis le portail".into())
        }
    }
}

/// Orders the update of machines: each goes when its turn comes, one at a
/// time per group ([`pass`]).
///
/// # Errors
///
/// [`GatewayError`]; nothing is ordered then.
pub async fn order(pool: &PgPool, by: Admin, asked: &UpdateRequest) -> Result<(), GatewayError> {
    let conflict = |message: String| GatewayError::Conflict("machines", message);
    let release = offered(pool)
        .await?
        .filter(|r| r.serial == asked.serial)
        .ok_or_else(|| {
            GatewayError::Conflict(
                "serial",
                "le fichier de mise à jour a changé entre-temps : relisez la page".into(),
            )
        })?;
    let batch = new_id()?;
    let now = i64_of(unix_now());
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    // The file stays as long as this is not written.
    let id = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM agent_release
           WHERE complete AND serial = $1 FOR SHARE"#,
        i64_of(release.serial),
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| conflict("le fichier de mise à jour a changé entre-temps".into()))?;
    let mut seen = HashSet::new();
    let machines = asked.machines.iter().filter(|m| seen.insert(m.as_str()));
    let mut events = Vec::new();
    for (position, machine) in machines.enumerate() {
        let row = sqlx::query!(
            "SELECT display_name, release_told_at, release_serial, release_platform,
                    update_code, update_detail
             FROM agent WHERE id = $1::text::uuid AND revoked_at IS NULL FOR UPDATE",
            machine,
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| CoreError::NotFound(format!("agent {machine}")))?;
        let name = row.display_name.unwrap_or_else(|| machine.clone());
        let told = Told {
            known: row.release_told_at.is_some(),
            serial: row.release_serial,
            platform: row.release_platform,
            code: row.update_code,
            detail: row.update_detail,
        };
        if let Some(why) = unready(told, &release) {
            return Err(conflict(format!("{name} {why}")));
        }
        let written = sqlx::query!(
            "INSERT INTO agent_update (agent_id, batch, position, release_id, version, serial,
                                       when_idle, ordered_by, ordered_at)
             VALUES ($1::text::uuid, $2::text::uuid, $3, $4::text::uuid, $5, $6, $7, $8, $9)
             ON CONFLICT (agent_id) DO UPDATE
                SET batch = excluded.batch, position = excluded.position,
                    release_id = excluded.release_id, version = excluded.version,
                    serial = excluded.serial, when_idle = excluded.when_idle,
                    ordered_by = excluded.ordered_by, ordered_at = excluded.ordered_at,
                    state = 'waiting', code = NULL, detail = NULL, news_at = NULL,
                    previous_run = NULL, finished_at = NULL
              WHERE agent_update.state IN ('done', 'failed', 'cancelled')",
            machine,
            batch.to_string(),
            i32::try_from(position).unwrap_or(i32::MAX),
            id,
            release.version,
            i64_of(release.serial),
            asked.when_idle,
            actor,
            now,
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if written == 0 {
            return Err(conflict(format!("{name} a déjà une mise à jour en cours")));
        }
        events.push(
            by.event(EventKind::AgentUpdateOrdered, actor.clone())
                .uuid(field::AGENT_ID, uuid(machine)?.to_bytes())
                .text(field::RELEASE, release.version.as_str())
                .bool(field::WHEN_IDLE, asked.when_idle),
        );
    }
    tracing::info!(event = "agent.update_ordered", machines = events.len(), version = %release.version);
    let last = events.pop();
    for event in events {
        audit::append(&mut tx, event).await?;
    }
    if let Some(event) = last {
        commit_granting(tx, event).await?;
    }
    Ok(())
}

/// Withdraws the orders of `machines` that have not left.
///
/// # Errors
///
/// [`GatewayError`]: one of them has left, or has none; nothing changes
/// then.
pub async fn cancel(pool: &PgPool, by: Admin, machines: &[String]) -> Result<(), GatewayError> {
    let mut tx = pool.begin().await?;
    let actor = by.actor(&mut tx).await?;
    let mut seen = HashSet::new();
    for machine in machines.iter().filter(|m| seen.insert(m.as_str())) {
        let version = sqlx::query_scalar!(
            "UPDATE agent_update SET state = 'cancelled', finished_at = $2
             WHERE agent_id = $1::text::uuid AND state = 'waiting' RETURNING version",
            machine,
            i64_of(unix_now()),
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            GatewayError::Conflict(
                "started",
                "cette mise à jour est déjà partie, ou terminée".into(),
            )
        })?;
        let event = by
            .event(EventKind::AgentUpdateCancelled, actor.clone())
            .uuid(field::AGENT_ID, uuid(machine)?.to_bytes())
            .text(field::RELEASE, version);
        // It only takes away: done even if its record cannot be written.
        audit::append_protective(&mut tx, event).await;
    }
    tx.commit().await?;
    tracing::info!(event = "agent.update_cancelled", machines = machines.len());
    Ok(())
}

// ------------------------------------------------- what the machines say

/// Ends the order of `agent`; a failure withdraws what was ordered with it.
/// Returns what to write in the audit chain.
async fn finish(
    tx: &mut Tx<'_>,
    agent: &str,
    failure: Option<(&str, &str)>,
) -> Result<Vec<Event>, CoreError> {
    let now = i64_of(unix_now());
    let ended = sqlx::query!(
        r#"UPDATE agent_update
           SET state = CASE WHEN $2::text IS NULL THEN 'done' ELSE 'failed' END,
               code = $2, detail = $3, finished_at = $4
           WHERE agent_id = $1::text::uuid RETURNING batch::text AS "batch!", version"#,
        agent,
        failure.map(|f| f.0),
        failure.map(|f| f.1),
        now,
    )
    .fetch_one(&mut **tx)
    .await?;
    let id = uuid(agent)?;
    let outcome = if failure.is_some() {
        Outcome::Failure
    } else {
        Outcome::Success
    };
    let mut event = agent_event(EventKind::AgentUpdateFinished, outcome, id)
        .text(field::RELEASE, ended.version.as_str());
    if let Some((code, _)) = failure {
        event = event.text(field::CODE, code);
    }
    let mut events = vec![event];
    if let Some((code, detail)) = failure {
        tracing::warn!(event = "agent.update_failed", agent, code, "{detail}");
        let rest = sqlx::query_scalar!(
            r#"UPDATE agent_update SET state = 'cancelled', finished_at = $2, code = $3
               WHERE batch = $1::text::uuid AND state = 'waiting'
               RETURNING agent_id::text AS "agent!""#,
            ended.batch,
            now,
            code,
        )
        .fetch_all(&mut **tx)
        .await?;
        for other in rest {
            events.push(
                Event::new(
                    EventKind::AgentUpdateCancelled,
                    Outcome::Success,
                    ActorKind::Core,
                    "core",
                )
                .uuid(field::AGENT_ID, uuid(&other)?.to_bytes())
                .text(field::RELEASE, ended.version.as_str())
                .text(field::CODE, code),
            );
        }
    } else {
        tracing::info!(event = "agent.update_finished", agent, version = %ended.version);
    }
    Ok(events)
}

/// What follows from a message of a machine.
#[derive(Debug, Default)]
pub struct Followed {
    /// To write in the audit chain.
    pub events: Vec<Event>,
    /// To send to this machine.
    pub offer: Option<CoreMessage>,
}

/// The offer of the file `release`.
async fn offer(tx: &mut Tx<'_>, release: &str, serial: i64) -> Result<CoreMessage, CoreError> {
    let head = sqlx::query_scalar!(
        "SELECT head FROM agent_release WHERE id = $1::text::uuid",
        release,
    )
    .fetch_one(&mut **tx)
    .await?;
    let (head, _) = Head::decode(&head).map_err(unreadable)?;
    Ok(CoreMessage::UpdateOffer {
        serial: u64_of(serial),
        manifest: String::from_utf8(head.manifest).map_err(unreadable)?,
        signature: head.signature,
        description: String::from_utf8(head.description).map_err(unreadable)?,
    })
}

/// Notes where `agent` stands, and what it says of the order it was given.
///
/// # Errors
///
/// [`CoreError`]; nothing is written then.
pub async fn told(
    pool: &PgPool,
    agent: Uuid,
    status: &UpdateStatus,
) -> Result<Followed, CoreError> {
    let id = agent.to_string();
    let now = i64_of(unix_now());
    let mut followed = Followed::default();
    let mut tx = pool.begin().await?;
    let run = status.last.as_ref().map(|l| i64_of(l.finished_at));
    sqlx::query!(
        "UPDATE agent SET release_told_at = $2, release_version = $3, release_serial = $4,
                release_platform = $5, update_code = $6, update_detail = $7,
                update_last_run = $8
         WHERE id = $1::text::uuid",
        id,
        now,
        status.version,
        status.serial.map(i64_of),
        status.platform,
        status.code,
        status.detail,
        run,
    )
    .execute(&mut *tx)
    .await?;
    let order = sqlx::query!(
        r#"SELECT serial, previous_run, state, news_at, release_id::text
           FROM agent_update WHERE agent_id = $1::text::uuid
            AND (state IN ('sent', 'installing') OR (state = 'failed' AND code = $2))
           FOR UPDATE"#,
        id,
        NO_NEWS,
    )
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(order) = order {
        let ended = (status.last.as_ref())
            .filter(|l| l.serial.map(i64_of) == Some(order.serial) && run != order.previous_run);
        if let Some(last) = ended {
            let failure = last.code.as_deref().map(|c| (c, last.detail.as_str()));
            followed.events = finish(&mut tx, &id, failure).await?;
        } else if order.state == "sent"
            && order.news_at.is_none_or(|t| t + OFFER_AGAIN <= now)
            && let Some(release) = &order.release_id
        {
            // It restarted before the installer had anything.
            followed.offer = Some(offer(&mut tx, release, order.serial).await?);
            heard(&mut tx, &id).await?;
        }
    }
    tx.commit().await?;
    Ok(followed)
}

/// Notes a sign of life of `agent` about its order.
async fn heard(tx: &mut Tx<'_>, agent: &str) -> Result<(), CoreError> {
    sqlx::query!(
        "UPDATE agent_update SET news_at = $2
         WHERE agent_id = $1::text::uuid AND state IN ('sent', 'installing')",
        agent,
        i64_of(unix_now()),
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Notes the progress `agent` tells about the order of `serial`.
///
/// # Errors
///
/// [`CoreError`]; nothing is written then.
pub async fn progress(
    pool: &PgPool,
    agent: Uuid,
    serial: u64,
    step: UpdateStep,
    refusal: Option<(&str, &str)>,
) -> Result<Vec<Event>, CoreError> {
    let id = agent.to_string();
    let mut tx = pool.begin().await?;
    let mut events = Vec::new();
    let known = sqlx::query_scalar!(
        r#"SELECT 1 AS "one!" FROM agent_update
           WHERE agent_id = $1::text::uuid AND serial = $2 AND state IN ('sent', 'installing')
           FOR UPDATE"#,
        id,
        i64_of(serial),
    )
    .fetch_optional(&mut *tx)
    .await?;
    if known.is_some() {
        match step {
            UpdateStep::Downloading => heard(&mut tx, &id).await?,
            UpdateStep::Installing => {
                sqlx::query!(
                    "UPDATE agent_update SET state = 'installing' WHERE agent_id = $1::text::uuid",
                    id,
                )
                .execute(&mut *tx)
                .await?;
                heard(&mut tx, &id).await?;
            }
            UpdateStep::Refused => {
                events = finish(&mut tx, &id, Some(refusal.unwrap_or(("AGU-E012", "")))).await?;
            }
        }
    }
    tx.commit().await?;
    Ok(events)
}

/// The piece of the package `name` that starts at `offset`, for the machine
/// that was ordered to take it; empty: refused.
///
/// # Errors
///
/// [`CoreError`].
pub async fn chunk(
    pool: &PgPool,
    agent: Uuid,
    serial: u64,
    name: &str,
    offset: u64,
) -> Result<CoreMessage, CoreError> {
    let bytes = piece_of(pool, agent, serial, name, offset).await?;
    Ok(CoreMessage::UpdateChunk {
        serial,
        name: name.to_owned(),
        offset,
        data: encode_chunk(&bytes.unwrap_or_default()),
    })
}

async fn piece_of(
    pool: &PgPool,
    agent: Uuid,
    serial: u64,
    name: &str,
    offset: u64,
) -> Result<Option<Vec<u8>>, CoreError> {
    let ordered = sqlx::query!(
        r#"SELECT r.id::text AS "id!", r.head FROM agent_update u
             JOIN agent_release r ON r.id = u.release_id
           WHERE u.agent_id = $1::text::uuid AND u.serial = $2 AND u.state = 'sent'"#,
        agent.to_string(),
        i64_of(serial),
    )
    .fetch_optional(pool)
    .await?;
    let Some(ordered) = ordered else {
        return Ok(None);
    };
    let (head, _) = Head::decode(&ordered.head).map_err(unreadable)?;
    let release = head.unverified().map_err(unreadable)?;
    let Some((size, start)) = release
        .located()
        .find(|(p, _, _)| p.name == name)
        .map(|(p, _, start)| (p.size, start))
        .filter(|(size, _)| offset < *size)
    else {
        return Ok(None);
    };
    if (offset / UPDATE_CHUNK as u64).is_multiple_of(NEWS_CHUNKS) {
        let mut tx = pool.begin().await?;
        heard(&mut tx, &agent.to_string()).await?;
        tx.commit().await?;
    }
    // The packages follow one another: a piece is on two rows at most.
    let whole = UPDATE_CHUNK as u64;
    let from = start + offset;
    let len = whole.min(size - offset);
    let first = i32::try_from(from / whole).map_err(unreadable)?;
    let last = i32::try_from((from + len - 1) / whole).map_err(unreadable)?;
    let rows = sqlx::query_scalar!(
        "SELECT data FROM agent_release_chunk
         WHERE release_id = $1::text::uuid AND position BETWEEN $2 AND $3 ORDER BY position",
        ordered.id,
        first,
        last,
    )
    .fetch_all(pool)
    .await?;
    let skipped = usize::try_from(from % whole).map_err(unreadable)?;
    let len = usize::try_from(len).map_err(unreadable)?;
    Ok(rows
        .concat()
        .get(skipped..skipped + len)
        .map(<[u8]>::to_vec))
}

// --------------------------------------------------------- whose turn it is

/// Ends the orders without news, then sends those whose turn has come: one
/// machine at a time per group. `busy` tells the streams open through a
/// machine, `None` if it cannot be told anything now.
///
/// # Errors
///
/// [`CoreError`]; what was done before stays.
pub async fn pass(
    pool: &PgPool,
    busy: impl Fn(Uuid) -> Option<usize>,
) -> Result<(Vec<Event>, Vec<(Uuid, CoreMessage)>), CoreError> {
    let mut events = expire(pool).await?;
    let waiting = sqlx::query!(
        r#"SELECT u.agent_id::text AS "agent!", a.gateway_group::text AS "group!", u.serial,
                  u.release_id::text AS "release!", u.when_idle, a.release_serial,
                  (SELECT count(*) FROM access_session s
                    WHERE s.agent_id = a.id AND s.closed_at IS NULL) AS "sessions!"
           FROM agent_update u JOIN agent a ON a.id = u.agent_id
           WHERE u.state = 'waiting' AND u.release_id IS NOT NULL
             AND NOT EXISTS (SELECT 1 FROM agent_update o JOIN agent b ON b.id = o.agent_id
                              WHERE b.gateway_group = a.gateway_group
                                AND o.state IN ('sent', 'installing'))
           ORDER BY u.ordered_at, u.position"#
    )
    .fetch_all(pool)
    .await?;
    let mut offers = Vec::new();
    let mut groups = HashSet::new();
    for next in waiting {
        if groups.contains(&next.group) {
            continue;
        }
        let agent = uuid(&next.agent)?;
        let Some(streams) = busy(agent) else { continue };
        let mut tx = pool.begin().await?;
        if next.release_serial.is_some_and(|s| s >= next.serial) {
            // Someone updated it by hand meanwhile.
            events.extend(finish(&mut tx, &next.agent, None).await?);
            tx.commit().await?;
            continue;
        }
        if next.when_idle && (streams > 0 || next.sessions > 0) {
            continue;
        }
        let sent = sqlx::query!(
            "UPDATE agent_update u SET state = 'sent', news_at = $2,
                    previous_run = (SELECT update_last_run FROM agent a WHERE a.id = u.agent_id)
             WHERE agent_id = $1::text::uuid AND state = 'waiting'",
            next.agent,
            i64_of(unix_now()),
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if sent == 1 {
            offers.push((agent, offer(&mut tx, &next.release, next.serial).await?));
            tx.commit().await?;
            tracing::info!(event = "agent.update_sent", agent = %agent);
            groups.insert(next.group);
        }
    }
    Ok((events, offers))
}

/// Ends the orders of the machines that say nothing any more, or that were
/// revoked.
async fn expire(pool: &PgPool) -> Result<Vec<Event>, CoreError> {
    let mut tx = pool.begin().await?;
    let mut events = Vec::new();
    sqlx::query!(
        "UPDATE agent_update u SET state = 'cancelled', finished_at = $1
         FROM agent a WHERE a.id = u.agent_id AND a.revoked_at IS NOT NULL
          AND u.state IN ('waiting', 'sent', 'installing')",
        i64_of(unix_now()),
    )
    .execute(&mut *tx)
    .await?;
    let silent = sqlx::query!(
        r#"SELECT u.agent_id::text AS "agent!", coalesce(a.release_serial >= u.serial, false)
                  AS "installed!"
           FROM agent_update u JOIN agent a ON a.id = u.agent_id
           WHERE u.state IN ('sent', 'installing') AND u.news_at < $1 FOR UPDATE OF u"#,
        i64_of(unix_now().saturating_sub(SILENCE)),
    )
    .fetch_all(&mut *tx)
    .await?;
    for order in silent {
        let failure = (!order.installed).then_some((
            NO_NEWS,
            "la machine n'a rien dit depuis 15 minutes : regardez son état sur place",
        ));
        events.extend(finish(&mut tx, &order.agent, failure).await?);
    }
    tx.commit().await?;
    Ok(events)
}
