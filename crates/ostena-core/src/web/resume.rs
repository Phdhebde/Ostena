//! The sessions of the portal taken over by a new connection (ADR-0041,
//! section 9): on the core that is active now, whether it opened them or
//! not.
//!
//! A terminal or a desktop is tied to the page that shows it by a *ticket*:
//! 256 random bits drawn by the page and kept in its memory, sent in a
//! sub-protocol of the WebSocket, never in the URL. The core keeps its
//! SHA-256. A resumption asks for the cookie of the same login session
//! **and** the ticket; it uses the ticket up, and leaves the next one, that
//! the page has drawn too. The page draws them, not the core: the answer to
//! a resumption can be lost with the connection, the next ticket cannot.
//!
//! A web application is tied to the cookies of its public hosts, whose
//! SHA-256 the core keeps.
//!
//! Every resumption is decided again as an opening: the login session (by
//! the caller), the access session still open, no deadline passed nor
//! refusal known, then the decision point. `gateway.resumed` is a granting
//! record: not written, not resumed.

use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_policy::{Code, Decision, Functions, Origin, Protocol};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::access::{self, NO_AGENT, Presenter, Refusal};
use crate::audit::{self, Appended};
use crate::deadlines::{self, Change, OpenSession};
use crate::error::CoreError;
use crate::functions::stored_rights;
use crate::policy::{self, Policies};
use crate::store::{i64_of, truncate, uuid};

/// A ticket unknown, already used, or of another login session.
pub const UNKNOWN_TICKET: &str = "GTW-E008";
/// The session to resume is over.
pub const SESSION_OVER: &str = ostena_tunnel::browser::NOT_HELD;
/// The core cannot resume it now: to be tried again.
pub const NOT_NOW: &str = "GTW-E010";

/// The SHA-256 of a ticket as the page sends it: 32 bytes in base64url
/// without padding. `None` for anything else.
pub fn ticket_digest(text: &str) -> Option<[u8; 32]> {
    if text.len() != 43 {
        return None;
    }
    let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(text).ok()?);
    (raw.len() == 32).then(|| ostena_crypto::sha256::digest(&raw))
}

/// A resumption refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// Its code and cause.
    pub refusal: Refusal,
    /// Nothing was used up, and a moment later the answer may differ: the
    /// agent is not back yet, the policy not loaded, the database away.
    pub again: bool,
}

impl Refused {
    fn over(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            refusal: Refusal {
                code,
                reason: reason.into(),
                pdp_version: None,
            },
            again: false,
        }
    }

    /// To be tried again.
    pub fn later(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            again: true,
            ..Self::over(code, reason)
        }
    }
}

impl From<CoreError> for Refused {
    fn from(e: CoreError) -> Self {
        Self::later(NOT_NOW, e.to_string())
    }
}

impl From<sqlx::Error> for Refused {
    fn from(e: sqlx::Error) -> Self {
        CoreError::from(e).into()
    }
}

/// A session that may go on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resumed {
    /// The session.
    pub session: Uuid,
    /// The jti of its grant.
    pub jti: Uuid,
    /// The agent that holds it.
    pub agent: Uuid,
    /// The `gateway.resumed` record, for the head signer.
    pub appended: Appended,
}

/// What a resumption is decided with.
pub struct Deciding<'a> {
    /// The database.
    pub pool: &'a PgPool,
    /// The access decision point.
    pub policies: &'a Policies,
    /// Whether an agent is connected.
    pub connected: &'a (dyn Fn(Uuid) -> bool + Send + Sync),
    /// Unix seconds.
    pub now: u64,
}

impl std::fmt::Debug for Deciding<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Deciding").finish_non_exhaustive()
    }
}

/// Ties `session` to the ticket of the page that opened it.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn keep_ticket(
    pool: &PgPool,
    session: Uuid,
    login_session: Uuid,
    ticket: [u8; 32],
) -> Result<(), CoreError> {
    sqlx::query!(
        "INSERT INTO gateway_ticket (session_id, login_session_id, ticket_sha256)
         VALUES ($1::text::uuid, $2::text::uuid, $3)",
        session.to_string(),
        login_session.to_string(),
        &ticket[..],
    )
    .execute(pool)
    .await?;
    Ok(())
}

type Tx<'a> = sqlx::Transaction<'a, sqlx::Postgres>;

/// The session, as the decision point sees it, if it is open.
struct Candidate {
    open: OpenSession,
    agent: Uuid,
    jti: Uuid,
    group: Uuid,
}

/// Reads an open session taken up from `origin`, locked until the end of `tx`: its end, a new
/// deadline and its resumption come one after the other.
async fn candidate(
    tx: &mut Tx<'_>,
    session: Uuid,
    origin: Origin,
    now: u64,
) -> Result<Candidate, Refused> {
    let row = sqlx::query!(
        r#"SELECT s.agent_id::text AS "agent!", encode(s.jti, 'hex') AS "jti!",
                  l.user_id::text AS "user!", a.id::text AS "account?",
                  g.gateway_group::text AS "group!",
                  g.protocol, g.rights, g.max_file_mib,
                  coalesce(g.right_id, g.rule_id)::text AS "rule?",
                  s.closed_at IS NOT NULL AS "closed!",
                  s.deadline_at, s.deadline_refused, s.deadline_code,
                  s.cut_at IS NOT NULL AS "cut!"
           FROM access_session s
           JOIN access_grant g ON g.jti = s.jti
           JOIN login_session l ON l.id = g.login_session_id
           LEFT JOIN target_account a ON a.resource_id = g.resource_id AND a.name = g.account
           WHERE s.id = $1::text::uuid AND s.agent_id IS NOT NULL
           FOR UPDATE OF s"#,
        session.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| Refused::over(SESSION_OVER, "session inconnue"))?;
    if row.closed {
        return Err(Refused::over(
            SESSION_OVER,
            format!("session {session} terminée"),
        ));
    }
    if row.cut {
        return Err(Refused::over(
            SESSION_OVER,
            format!("session {session} coupée par un superviseur"),
        ));
    }
    let deadline_at = row.deadline_at.and_then(|d| u64::try_from(d).ok());
    if row.deadline_refused || deadline_at.is_some_and(|d| d <= now) {
        let code = match row.deadline_code.as_deref() {
            Some("POL-E001") => "POL-E001",
            Some("POL-E002") => "POL-E002",
            Some("POL-E003") => "POL-E003",
            Some("POL-E007") => "POL-E007",
            _ => SESSION_OVER,
        };
        return Err(Refused::over(
            code,
            format!("échéance de la session {session} atteinte"),
        ));
    }
    let agent = uuid(&row.agent)?;
    Ok(Candidate {
        open: OpenSession {
            session,
            agent: Some(agent),
            user: uuid(&row.user)?,
            account: row.account.as_deref().map(uuid).transpose()?,
            protocol: Protocol::parse(&row.protocol),
            functions: Functions::from_bits(stored_rights(row.rights).functions().bits())
                .unwrap_or(Functions::NONE),
            max_file_mib: policy::stored_file_limit(row.max_file_mib)?,
            origin,
            rule: row.rule.as_deref().map(uuid).transpose()?,
            deadline_at,
            refused: false,
        },
        agent,
        jti: jti(&row.jti)?,
        group: uuid(&row.group)?,
    })
}

/// A jti read in hexadecimal.
fn jti(hex: &str) -> Result<Uuid, CoreError> {
    u128::from_str_radix(hex, 16)
        .map(|n| Uuid::from_bytes(n.to_be_bytes()))
        .map_err(|_| CoreError::Database("jti illisible".into()))
}

/// Decides, then records: the last checks before the commit of the caller.
async fn admit(
    tx: &mut Tx<'_>,
    with: &Deciding<'_>,
    by: &Presenter<'_>,
    found: &Candidate,
) -> Result<Appended, Refused> {
    let open = &found.open;
    if !(with.connected)(found.agent) {
        return Err(Refused::later(
            NO_AGENT,
            format!("agent {} de la session non connecté", found.agent),
        ));
    }
    let decision = deadlines::decide(with.policies, open, with.now);
    let version = with.policies.version();
    if let Decision::Deny(d) = decision
        && d.code == Code::OutsideNetwork
    {
        // Taken up from another network than those of its rule (ADR-0064).
        return Err(Refused::over(
            access::OUTSIDE_NETWORK,
            format!("session {} reprise hors du réseau autorisé", open.session),
        ));
    }
    if let Some(Change::Refused { code, .. }) = deadlines::change(open, decision, with.now) {
        let refused = Refused {
            refusal: Refusal {
                code,
                reason: format!("session {} refusée par la politique", open.session),
                pdp_version: version,
            },
            // No policy yet on a core that has just taken over.
            again: code == "POL-E003",
        };
        return Err(refused);
    }
    // Decided again from there from now on.
    sqlx::query!(
        "UPDATE access_grant SET client_addr = $2::text::inet WHERE jti = $1",
        &found.jti.to_bytes()[..],
        policy::stored_origin(open.origin),
    )
    .execute(&mut **tx)
    .await?;
    let mut event = Event::new(
        EventKind::GatewayResumed,
        Outcome::Success,
        ActorKind::User,
        by.subject.to_string(),
    )
    .uuid(field::USER_ID, by.subject.to_bytes())
    .uuid(field::LOGIN_SESSION, by.login_session.to_bytes())
    .text(field::CHANNEL, "web")
    .text(field::CLIENT_ADDR, truncate(by.client_address))
    .uuid(field::ACCESS_SESSION, open.session.to_bytes())
    .bytes(field::JTI, found.jti.to_bytes())
    .uuid(field::GROUP_ID, found.group.to_bytes())
    .uuid(field::AGENT_ID, found.agent.to_bytes());
    if let Some(version) = version {
        event = event.u64(field::PDP_VERSION, version);
    }
    Ok(audit::append(tx, event).await?)
}

/// Uses `ticket` up for its session, and leaves `next` for the one after.
///
/// # Errors
///
/// [`Refused`]: unknown, used or foreign ticket (`GTW-E008`), session over
/// (`GTW-E009`), refused by the policy (`POL-E…`), or to be tried again.
/// The ticket is then kept as it was.
pub async fn take_ticket(
    with: &Deciding<'_>,
    by: &Presenter<'_>,
    ticket: [u8; 32],
    next: [u8; 32],
) -> Result<Resumed, Refused> {
    let mut tx = with.pool.begin().await?;
    let row = sqlx::query!(
        r#"UPDATE gateway_ticket t
           SET ticket_sha256 = $3, resumptions = resumptions + 1
           FROM login_session l
           WHERE t.ticket_sha256 = $1 AND t.login_session_id = $2::text::uuid
                 AND l.id = t.login_session_id AND l.user_id = $4::text::uuid
                 AND l.revoked_at IS NULL AND l.expires_at > $5 AND $1 <> $3
           RETURNING t.session_id::text AS "session!""#,
        &ticket[..],
        by.login_session.to_string(),
        &next[..],
        by.subject.to_string(),
        i64_of(with.now),
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| {
        Refused::over(
            UNKNOWN_TICKET,
            "ticket inconnu, déjà utilisé ou d'une autre session de connexion",
        )
    })?;
    let session = uuid(&row.session)?;
    let origin = policy::origin_of(by.client_address);
    let found = candidate(&mut tx, session, origin, with.now).await?;
    let appended = admit(&mut tx, with, by, &found).await?;
    tx.commit().await?;
    Ok(Resumed {
        session,
        jti: found.jti,
        agent: found.agent,
        appended,
    })
}

/// A web application, as the core keeps it to go on relaying it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptApp {
    /// The label of its public hosts.
    pub label: String,
    /// Its number of public hosts.
    pub hosts: usize,
    /// Where its launch leads.
    pub entry: String,
    /// The source its cookies are bound to.
    pub source: IpAddr,
    /// When it ends at the latest, Unix seconds.
    pub ends_at: u64,
}

/// Keeps `app`, the application of `session`.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn keep_app(
    pool: &PgPool,
    session: Uuid,
    login_session: Uuid,
    app: &KeptApp,
) -> Result<(), CoreError> {
    sqlx::query!(
        "INSERT INTO web_app_session
             (session_id, login_session_id, label, hosts, entry, source, ends_at)
         VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7)",
        session.to_string(),
        login_session.to_string(),
        app.label,
        i16::try_from(app.hosts).unwrap_or(i16::MAX),
        app.entry,
        app.source.to_string(),
        i64_of(app.ends_at),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Keeps the digest of the cookie of host `index` of `session`.
///
/// # Errors
///
/// [`CoreError::Database`]: the application is over, or the database away.
pub async fn keep_cookie(
    pool: &PgPool,
    session: Uuid,
    index: usize,
    cookie: [u8; 32],
) -> Result<(), CoreError> {
    sqlx::query!(
        "INSERT INTO web_app_cookie (session_id, host, cookie_sha256)
         VALUES ($1::text::uuid, $2, $3)
         ON CONFLICT (session_id, host) DO UPDATE SET cookie_sha256 = EXCLUDED.cookie_sha256",
        session.to_string(),
        i16::try_from(index).unwrap_or(i16::MAX),
        &cookie[..],
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Forgets the application of `session`: its cookies open nothing more, on
/// any core.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn forget_app(pool: &PgPool, session: Uuid) -> Result<(), CoreError> {
    sqlx::query!(
        "DELETE FROM web_app_session WHERE session_id = $1::text::uuid",
        session.to_string(),
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// A web application a cookie belongs to, before the resumption is decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundApp {
    /// What was kept.
    pub app: KeptApp,
    /// Its session.
    pub session: Uuid,
    /// The digest of the cookie of its login session: the caller checks it
    /// as any request of the portal.
    pub login_cookie: [u8; 32],
    /// The digests of the cookies of its hosts, by index.
    pub cookies: Vec<(usize, [u8; 32])>,
}

/// The application of `label` whose host `index` has `cookie`, not past its
/// end.
///
/// # Errors
///
/// [`Refused`]: `GTW-E008` for an unknown label or another cookie.
pub async fn find_app(
    pool: &PgPool,
    label: &str,
    index: usize,
    cookie: [u8; 32],
    now: u64,
) -> Result<FoundApp, Refused> {
    let unknown = || Refused::over(UNKNOWN_TICKET, "application ou cookie inconnu");
    let row = sqlx::query!(
        r#"SELECT p.session_id::text AS "session!", p.hosts, p.entry, p.source, p.ends_at,
                  w.cookie_sha256
           FROM web_app_session p
           JOIN web_app_cookie c ON c.session_id = p.session_id AND c.host = $2
           JOIN web_session w ON w.login_session_id = p.login_session_id
           WHERE p.label = $1 AND c.cookie_sha256 = $3 AND p.ends_at > $4"#,
        label,
        i16::try_from(index).unwrap_or(i16::MAX),
        &cookie[..],
        i64_of(now),
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(unknown)?;
    let cookies = sqlx::query!(
        "SELECT host, cookie_sha256 FROM web_app_cookie WHERE session_id = $1::text::uuid",
        row.session,
    )
    .fetch_all(pool)
    .await?;
    let digest = |bytes: Vec<u8>| <[u8; 32]>::try_from(bytes).map_err(|_| unknown());
    Ok(FoundApp {
        app: KeptApp {
            label: label.to_owned(),
            hosts: usize::try_from(row.hosts).unwrap_or(1),
            entry: row.entry,
            source: row
                .source
                .parse()
                .map_err(|_| CoreError::Database(format!("source invalide : {}", row.source)))?,
            ends_at: u64::try_from(row.ends_at).unwrap_or(0),
        },
        session: uuid(&row.session)?,
        login_cookie: digest(row.cookie_sha256)?,
        cookies: cookies
            .into_iter()
            .filter_map(|c| Some((usize::try_from(c.host).ok()?, digest(c.cookie_sha256).ok()?)))
            .collect(),
    })
}

/// Decides and records the resumption of the application of `session`.
///
/// # Errors
///
/// [`Refused`], as [`take_ticket`].
pub async fn take_app(
    with: &Deciding<'_>,
    by: &Presenter<'_>,
    session: Uuid,
) -> Result<Resumed, Refused> {
    let mut tx = with.pool.begin().await?;
    let origin = policy::origin_of(by.client_address);
    let found = candidate(&mut tx, session, origin, with.now).await?;
    if found.open.user != by.subject {
        return Err(Refused::over(
            UNKNOWN_TICKET,
            "application d'un autre compte",
        ));
    }
    let appended = admit(&mut tx, with, by, &found).await?;
    tx.commit().await?;
    Ok(Resumed {
        session,
        jti: found.jti,
        agent: found.agent,
        appended,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_is_32_bytes_in_base64url() {
        let raw = [7u8; 32];
        let text = URL_SAFE_NO_PAD.encode(raw);
        assert_eq!(
            ticket_digest(&text),
            Some(ostena_crypto::sha256::digest(&raw))
        );
        for bad in ["", "A", &text[1..], &format!("{text}A"), &"=".repeat(43)] {
            assert_eq!(ticket_digest(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_jti_is_read_back() {
        let id = Uuid::from_bytes([0xab; 16]);
        assert_eq!(jti(&"ab".repeat(16)).unwrap(), id);
        assert!(jti("zz").is_err());
    }
}
