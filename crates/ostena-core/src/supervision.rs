//! The supervision of the live sessions (ADR-0045): the role `supervisor`
//! sees the sessions in progress of every user, writes to their user and
//! cuts them.
//!
//! - A **cut** is written in `access_session.cut_at` with its protective
//!   record (`access.session_cut`), then sent to the agent
//!   ([`CoreMessage::SessionCut`]), which ends the session at once. Until
//!   the end is reported, it is sent again with the deadlines
//!   ([`crate::deadlines::pending`]); the session cannot be resumed
//!   ([`crate::web`]).
//! - A **message** is recorded first (`access.session_message_sent`,
//!   granting: not recorded, not sent), then sent once.
//! - An **observation** is recorded first (`access.session_observed`,
//!   granting), then told to the user; what is shown is the recording being
//!   written ([`crate::observation`], [`crate::transcripts`]).

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::portal::{Protocol, SessionChannel};
use ostena_common::api::supervision::{
    LiveSession, LiveSessionList, MAX_LIVE_SESSIONS, shows_messages,
};
use ostena_common::api::web::Role;
use ostena_grant::Rights;
use ostena_tunnel::Uuid;
use ostena_tunnel::control::{CoreMessage, SUPERVISION_SINCE};
use sqlx::PgPool;

use crate::audit::{self, Appended};
use crate::deadlines::OLDEST_SECS;
use crate::error::CoreError;
use crate::functions::stored_rights;
use crate::store::{i64_of, uuid};

/// `SUP-E001`: the agent of the session is not connected.
pub const NO_AGENT: &str = "SUP-E001";
/// `SUP-E002`: this kind of session cannot show a message.
pub const NOT_SHOWN: &str = "SUP-E002";

/// `SUP-E003`: nothing of the session is being recorded.
pub const NOT_RECORDED: &str = "SUP-E003";
/// `SUP-E004`: nobody is the supervisor of their own session, where one is
/// required.
pub const OWN_SESSION: &str = "SUP-E004";

/// The label of a `SUP-E…` code.
pub fn label(code: &str) -> &'static str {
    match code {
        NO_AGENT => "agent de cette session non connecté, ou trop ancien : rien n'est envoyé",
        NOT_SHOWN => "ce type de session ne peut rien afficher à la personne",
        NOT_RECORDED => "aucun enregistrement en cours à observer pour cette session",
        OWN_SESSION => "cette session attend une autre personne que son utilisateur",
        _ => "supervision refusée",
    }
}

/// The supervisor who acts, and from where.
#[derive(Debug, Clone, Copy)]
pub struct Supervisor<'a> {
    /// The user.
    pub user: Uuid,
    /// Their login session in the portal.
    pub login_session: Uuid,
    /// The address of the client.
    pub address: &'a str,
}

/// The sessions in progress at `now` whose user, resource, display name or
/// `account@resource` contains `filter` (case ignored), on the accounts of
/// the group `within` alone if given: those that need a
/// supervisor, then the others, most recent first. Whether one waits is
/// filled by the caller, who knows the observations.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn live(
    pool: &PgPool,
    filter: Option<&str>,
    within: Option<&str>,
    now: u64,
) -> Result<LiveSessionList, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT s.id::text AS "id!", u.name AS "user!", r.name AS resource, r.display_name,
                  g.account, g.protocol, g.channel, s.opened_at, s.deadline_at,
                  s.cut_at IS NOT NULL AS "cut!", g.rights,
                  (g.channel = 'web' AND g.protocol = 'web' AND g.web_token IS NULL) AS "isolated!",
                  EXISTS (SELECT 1 FROM access_rule ar WHERE ar.id = g.rule_id
                            AND ar.emergency_id IS NOT NULL) AS "emergency!"
           FROM access_session s
           JOIN access_grant g ON g.jti = s.jti
           JOIN login_session l ON l.id = g.login_session_id
           JOIN app_user u ON u.id = l.user_id
           JOIN resource r ON r.id = g.resource_id
           WHERE s.closed_at IS NULL AND s.opened_at > $1
             AND ($2::text IS NULL
                  OR strpos(lower(u.name), lower($2)) > 0
                  OR strpos(lower(g.account || '@' || r.name), lower($2)) > 0
                  OR strpos(lower(r.display_name), lower($2)) > 0)
             AND ($5::text IS NULL OR EXISTS (
                     SELECT 1 FROM target_account a
                     JOIN account_group_member w ON w.account_id = a.id
                      WHERE a.resource_id = g.resource_id AND a.name = g.account
                        AND w.group_id = $5::text::uuid))
           ORDER BY (g.rights & $4) <> 0 DESC, s.opened_at DESC, s.id
           LIMIT $3"#,
        i64_of(now.saturating_sub(OLDEST_SECS)),
        filter,
        i64_of(MAX_LIVE_SESSIONS as u64 + 1),
        // Never lost past the limit: they wait for a supervisor.
        i32::try_from(Rights::SUPERVISED.bits()).unwrap_or(0),
        within,
    )
    .fetch_all(pool)
    .await?;
    let truncated = rows.len() > MAX_LIVE_SESSIONS;
    let sessions = rows
        .into_iter()
        .take(MAX_LIVE_SESSIONS)
        .map(|r| {
            let (protocol, channel) = kind(&r.protocol, &r.channel)?;
            Ok(LiveSession {
                id: r.id,
                user: r.user,
                resource: r.resource,
                display_name: r.display_name,
                account: r.account,
                protocol,
                channel,
                opened_at: u64::try_from(r.opened_at).unwrap_or(0),
                ends_at: r.deadline_at.and_then(|d| u64::try_from(d).ok()),
                emergency: r.emergency,
                isolated: r.isolated,
                messages: shows_messages(protocol, channel, r.isolated),
                cut: r.cut,
                supervised: supervised(r.rights),
                waiting: false,
            })
        })
        .collect::<Result<Vec<_>, CoreError>>()?;
    Ok(LiveSessionList {
        sessions,
        truncated,
    })
}

/// Whether the session `id` is on an account of the group `group`.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn is_within(pool: &PgPool, group: &str, id: Uuid) -> Result<bool, CoreError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM access_session s
               JOIN access_grant g ON g.jti = s.jti
               JOIN target_account a ON a.resource_id = g.resource_id AND a.name = g.account
               JOIN account_group_member w ON w.account_id = a.id
               WHERE s.id = $1::text::uuid AND w.group_id = $2::text::uuid) AS "in!""#,
        id.to_string(),
        group,
    )
    .fetch_one(pool)
    .await?)
}

/// Whether the rights of a grant, as stored, ask for a supervisor.
fn supervised(rights: i32) -> bool {
    stored_rights(rights).contains(Rights::SUPERVISED)
}

/// The protocol and the channel of a grant, as stored.
fn kind(protocol: &str, channel: &str) -> Result<(Protocol, SessionChannel), CoreError> {
    let protocol = match protocol {
        "ssh" => Protocol::Ssh,
        "rdp" => Protocol::Rdp,
        "vnc" => Protocol::Vnc,
        "web" => Protocol::Web,
        _ => return Err(CoreError::Database("protocole de session inconnu".into())),
    };
    let channel = match channel {
        "web" => SessionChannel::Web,
        "federation" => SessionChannel::Federation,
        _ => SessionChannel::Cli,
    };
    Ok((protocol, channel))
}

/// An open session, as an act needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watched {
    /// The session.
    pub session: Uuid,
    /// The agent that opened it; `None`: the core, for an application that
    /// trusts it (ADR-0047).
    pub agent: Option<Uuid>,
    /// Its user.
    pub user: Uuid,
    /// Whether it can show a message.
    pub messages: bool,
    /// Already cut.
    pub cut: bool,
    /// Nothing typed reaches the target without a supervisor (section 7).
    pub supervised: bool,
}

/// Whether `user` still holds the role, in the login session `login`.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn still_supervises(
    pool: &PgPool,
    user: Uuid,
    login: Uuid,
    now: u64,
) -> Result<bool, CoreError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM login_session l
               JOIN app_user u ON u.id = l.user_id AND u.disabled_at IS NULL
               JOIN admin_permission r ON r.user_id = u.id AND r.permission = 'sessions.observe'
               WHERE l.id = $1::text::uuid AND l.user_id = $2::text::uuid
                 AND l.revoked_at IS NULL AND l.expires_at > $3) AS "holds!""#,
        login.to_string(),
        user.to_string(),
        i64_of(now),
    )
    .fetch_one(pool)
    .await?)
}

/// The session `id`, if it is in progress; locked until the end of `tx`:
/// its end, its resumption and an act come one after the other.
async fn watched(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: Uuid,
    now: u64,
) -> Result<Option<Watched>, CoreError> {
    let row = sqlx::query!(
        r#"SELECT s.agent_id::text AS "agent?", l.user_id::text AS "user!",
                  g.protocol, g.channel, g.rights, s.cut_at IS NOT NULL AS "cut!",
                  (g.channel = 'web' AND g.protocol = 'web' AND g.web_token IS NULL) AS "isolated!"
           FROM access_session s
           JOIN access_grant g ON g.jti = s.jti
           JOIN login_session l ON l.id = g.login_session_id
           WHERE s.id = $1::text::uuid AND s.closed_at IS NULL AND s.opened_at > $2
           FOR UPDATE OF s"#,
        id.to_string(),
        i64_of(now.saturating_sub(OLDEST_SECS)),
    )
    .fetch_optional(&mut **tx)
    .await?;
    row.map(|r| {
        let (protocol, channel) = kind(&r.protocol, &r.channel)?;
        Ok(Watched {
            session: id,
            agent: r.agent.as_deref().map(uuid).transpose()?,
            user: uuid(&r.user)?,
            messages: shows_messages(protocol, channel, r.isolated),
            cut: r.cut,
            supervised: supervised(r.rights),
        })
    })
    .transpose()
}

/// The record of an act of `by` on `on`.
fn event(kind: EventKind, by: &Supervisor<'_>, on: &Watched) -> Event {
    let event = Event::new(kind, Outcome::Success, ActorKind::User, by.user.to_string())
        .uuid(field::ACCESS_SESSION, on.session.to_bytes());
    match on.agent {
        Some(agent) => event.uuid(field::AGENT_ID, agent.to_bytes()),
        None => event,
    }
    .uuid(field::USER_ID, on.user.to_bytes())
    .uuid(field::LOGIN_SESSION, by.login_session.to_bytes())
    .text(field::ROLE, Role::Supervisor.as_str())
    .text(field::CHANNEL, "web")
    .text(field::CLIENT_ADDR, by.address)
}

/// A cut written, or already there.
#[derive(Debug)]
pub struct Cut {
    /// The session.
    pub on: Watched,
    /// The protective record; `None` if the session was already cut, or if
    /// it could not be written.
    pub appended: Option<Appended>,
}

/// Writes that `by` cuts session `id`, for `reason`; `connected` tells
/// whether its agent will be sent the order (the record says it). `None`:
/// no such session in progress.
///
/// # Errors
///
/// [`CoreError::Database`]: nothing is written.
pub async fn cut(
    pool: &PgPool,
    by: &Supervisor<'_>,
    id: Uuid,
    reason: &str,
    now: u64,
    connected: impl Fn(Uuid) -> bool,
) -> Result<Option<Cut>, CoreError> {
    let mut tx = pool.begin().await?;
    let Some(on) = watched(&mut tx, id, now).await? else {
        return Ok(None);
    };
    if on.cut {
        return Ok(Some(Cut { on, appended: None }));
    }
    sqlx::query!(
        "UPDATE access_session SET cut_at = $2 WHERE id = $1::text::uuid",
        id.to_string(),
        i64_of(now),
    )
    .execute(&mut *tx)
    .await?;
    let event = event(EventKind::AccessSessionCut, by, &on)
        .text(field::REASON, reason)
        .u64(
            field::NOTIFIED_AGENTS,
            u64::from(on.agent.is_some_and(connected)),
        );
    // Protective, last statement before the commit.
    let appended = audit::append_protective(&mut tx, event).await;
    tx.commit().await?;
    tracing::warn!(
        event = "access.session_cut",
        session = %id,
        agent = on.agent.map(tracing::field::display),
        supervisor = %by.user,
        "session coupée par un superviseur"
    );
    Ok(Some(Cut { on, appended }))
}

/// Whether the application that `session` opened with an assertion is told
/// of its end (ADR-0047).
///
/// # Errors
///
/// [`CoreError`] if the query fails.
pub async fn application_is_told(pool: &PgPool, session: Uuid) -> Result<bool, CoreError> {
    sqlx::query_scalar!(
        r#"SELECT EXISTS (
             SELECT 1 FROM federation_session f
             JOIN federation_client c ON c.id = f.client_id
             WHERE f.session_id = $1::text::uuid AND c.logout_url IS NOT NULL
           ) AS "told!""#,
        session.to_string(),
    )
    .fetch_one(pool)
    .await
    .map_err(CoreError::from)
}

/// Why a message is not sent.
#[derive(Debug)]
pub enum NotSent {
    /// No such session in progress.
    Unknown,
    /// [`NO_AGENT`] or [`NOT_SHOWN`].
    Refused(&'static str),
    /// The store failed.
    Core(CoreError),
}

impl From<CoreError> for NotSent {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<sqlx::Error> for NotSent {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

/// Records that `by` writes `text` to the user of session `id`, before it
/// is sent; `reachable` tells whether its agent is connected and knows the
/// messages.
///
/// # Errors
///
/// [`NotSent`]: nothing is written, nothing must be sent.
pub async fn tell(
    pool: &PgPool,
    by: &Supervisor<'_>,
    id: Uuid,
    text: &str,
    now: u64,
    reachable: impl Fn(Uuid) -> bool,
) -> Result<(Watched, Appended), NotSent> {
    let mut tx = pool.begin().await?;
    let on = watched(&mut tx, id, now).await?.ok_or(NotSent::Unknown)?;
    if on.cut {
        return Err(NotSent::Unknown);
    }
    if !on.messages {
        return Err(NotSent::Refused(NOT_SHOWN));
    }
    if !on.agent.is_some_and(reachable) {
        return Err(NotSent::Refused(NO_AGENT));
    }
    let event = event(EventKind::AccessSessionMessageSent, by, &on).text(field::MESSAGE, text);
    let appended = audit::append(&mut tx, event).await?;
    tx.commit().await?;
    Ok((on, appended))
}

/// Records that `by` starts to watch the session `id`, for `reason`, before
/// anything is shown; `reachable` tells whether its agent is connected and
/// can tell its user.
///
/// # Errors
///
/// [`NotSent`]: nothing is written, nothing must be shown.
pub async fn observe(
    pool: &PgPool,
    by: &Supervisor<'_>,
    id: Uuid,
    reason: &str,
    now: u64,
    reachable: impl Fn(Uuid) -> bool,
) -> Result<(Watched, Appended), NotSent> {
    let mut tx = pool.begin().await?;
    let on = watched(&mut tx, id, now).await?.ok_or(NotSent::Unknown)?;
    if on.cut {
        return Err(NotSent::Unknown);
    }
    if on.supervised && on.user == by.user {
        return Err(NotSent::Refused(OWN_SESSION));
    }
    // Never without the knowledge of the user.
    if !on.messages {
        return Err(NotSent::Refused(NOT_SHOWN));
    }
    if !on.agent.is_some_and(reachable) {
        return Err(NotSent::Refused(NO_AGENT));
    }
    let recorded = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM session_transcript
                          WHERE session_id = $1::text::uuid AND state = 'recording') AS "is!""#,
        id.to_string(),
    )
    .fetch_one(&mut *tx)
    .await?;
    if !recorded {
        return Err(NotSent::Refused(NOT_RECORDED));
    }
    let event = event(EventKind::AccessSessionObserved, by, &on).text(field::REASON, reason);
    let appended = audit::append(&mut tx, event).await?;
    tx.commit().await?;
    tracing::info!(
        event = "access.session_observed",
        session = %id,
        agent = on.agent.map(tracing::field::display),
        supervisor = %by.user,
        "session observée par un superviseur"
    );
    Ok((on, appended))
}

/// The order that cuts `session`, for an agent that knows the messages of
/// `version`: an older one is given a deadline of one second, which it
/// knows (ADR-0031).
pub fn cut_message(session: Uuid, version: u16) -> CoreMessage {
    if version >= SUPERVISION_SINCE {
        CoreMessage::SessionCut {
            session_id: session.to_string(),
        }
    } else {
        CoreMessage::SessionDeadline {
            session_id: session.to_string(),
            deadline_secs: 1,
            code: "POL-E001".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use ostena_tunnel::control::Message as _;

    use super::*;

    #[test]
    fn an_older_agent_is_given_a_deadline_it_knows() {
        let session = Uuid::from_bytes([7; 16]);
        for version in 0..=SUPERVISION_SINCE {
            let message = cut_message(session, version);
            assert!(message.since() <= version, "{version}");
            assert!(message.validate().is_ok());
        }
        assert!(matches!(
            cut_message(session, SUPERVISION_SINCE - 1),
            CoreMessage::SessionDeadline {
                deadline_secs: 1,
                ..
            }
        ));
    }
}
