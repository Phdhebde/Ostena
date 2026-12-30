//! The access to an application that trusts Ostena (ADR-0047, section 1):
//! the decision and the grant of any other access, a grant the core
//! consumes itself in the same transaction. No right, no grant; no grant,
//! no assertion.

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::portal::Protocol as AccessProtocol;
use ostena_grant::{Binding, Claims, GatewayGroupId, Protocol, ResourceId, SubjectId};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::{
    Allowed, FUNCTIONS_REDUCED, Refusal, Target, UserLock, WEB_NOT_CONFIGURED, WEB_RIGHTS, allowed,
    functions_of, issue, login_session, session_secs,
};
use crate::audit::Tx;
use crate::grant_keys::GrantAuthority;
use crate::policy::{self, Policies};
use crate::store::{i64_of, truncate};

/// The channel of the grants the core consumes itself.
pub const CHANNEL: &str = "federation";

/// Who asks to enter which application, and as whom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// The user of the browser session.
    pub subject: Uuid,
    /// Its login session.
    pub login_session: Uuid,
    /// The resource of the application.
    pub resource: &'a str,
    /// The account of the application.
    pub account: &'a str,
    /// Address of the browser.
    pub client_address: &'a str,
}

/// A session opened by the core.
#[derive(Debug)]
pub struct Entered {
    /// The session.
    pub session: Uuid,
    /// The end of the session at the latest, Unix seconds.
    pub ends_at: u64,
    /// The `federation.asserted` record: the caller appends it, last
    /// statement before its commit.
    pub event: Event,
}

/// An application that nobody watches does what its account may: a rule
/// that lets less through would not be kept.
fn unrestricted(allowed: Allowed) -> Result<Allowed, Refusal> {
    if allowed.functions.rights().contains(WEB_RIGHTS) && allowed.max_file_mib.is_none() {
        return Ok(allowed);
    }
    Err(Refusal::new(
        FUNCTIONS_REDUCED,
        format!(
            "la règle {} limite l'écriture ou les fichiers ({}), ce qu'une application en accès \
             direct ne respecte pas : règle avec write, upload et download attendue",
            allowed.rule,
            allowed.functions.label()
        ),
    )
    .version(Some(allowed.pdp_version)))
}

/// Decides `entry` at `now` and, if it is allowed, writes in `tx` the grant,
/// consumed, and the session it opens.
///
/// # Errors
///
/// The refusal: nothing must be committed.
pub async fn enter(
    tx: &mut Tx<'_>,
    pool: &PgPool,
    policies: &Policies,
    authority: &GrantAuthority,
    entry: &Entry<'_>,
    now: u64,
) -> Result<Entered, Refusal> {
    // Lock order (ADR-0014): the user, then the login session.
    let user = UserLock::take(tx, entry.subject).await?;
    let login_expires = login_session(tx, entry.login_session, entry.subject, None, now).await?;
    user.active()?;
    let allowed = allowed(
        tx,
        policies,
        pool,
        entry.subject,
        entry.resource,
        entry.account,
        None,
        AccessProtocol::Web,
        (functions_of(WEB_RIGHTS), ostena_policy::file_reach(None)),
        policy::origin_of(entry.client_address),
        now,
    )
    .await?;
    if allowed.target != Target::Federated {
        return Err(Refusal::new(
            WEB_NOT_CONFIGURED,
            format!(
                "« {} » s'ouvre par l'agent : pas d'assertion en accès direct",
                entry.resource
            ),
        )
        .version(Some(allowed.pdp_version)));
    }
    let allowed = unrestricted(allowed.unsupervised("fédéré")?)?;
    let max_session_secs = session_secs(
        &[u64::from(allowed.max_session_secs)],
        login_expires.saturating_sub(now),
    );
    let claims = Claims {
        subject: SubjectId::from_bytes(entry.subject.to_bytes()),
        resource: ResourceId::from_bytes(allowed.resource.to_bytes()),
        audience: GatewayGroupId::from_bytes(allowed.group.to_bytes()),
        protocol: Protocol::Web,
        rights: WEB_RIGHTS,
        max_session_secs,
        max_file_mib: None,
        binding: Binding::of(entry.login_session.to_bytes(), entry.account),
    };
    let (content, _) = issue(authority, &claims, now, true)
        .map_err(|e| Refusal::new("CORE-E006", format!("signature du grant : {e}")))?;
    let session = Uuid::random().map_err(|e| Refusal::new("CORE-E006", e.to_string()))?;
    let ends_at = now.saturating_add(u64::from(max_session_secs));
    sqlx::query!(
        "INSERT INTO access_grant (jti, login_session_id, right_id, rule_id, gateway_group,
                                   resource_id, account, protocol, channel, max_session_secs,
                                   issued_at, expires_at, consumed_at, rights, client_addr)
         VALUES ($1, $2::text::uuid, $3::text::uuid, $4::text::uuid, $5::text::uuid,
                 $6::text::uuid, $7, 'web', 'federation', $8, $9, $10, $9, $11,
                 $12::text::inet)",
        &content.jti.to_bytes()[..],
        entry.login_session.to_string(),
        allowed.right.map(|r| r.to_string()),
        allowed.right.is_none().then(|| allowed.rule.to_string()),
        allowed.group.to_string(),
        allowed.resource.to_string(),
        entry.account,
        i32::try_from(max_session_secs).unwrap_or(i32::MAX),
        i64_of(content.issued_at),
        i64_of(content.expires_at),
        i32::try_from(WEB_RIGHTS.bits()).unwrap_or(0),
        policy::stored_origin(policy::origin_of(entry.client_address)),
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "INSERT INTO access_session (id, jti, opened_at, deadline_at)
         VALUES ($1::text::uuid, $2, $3, $4)",
        session.to_string(),
        &content.jti.to_bytes()[..],
        i64_of(now),
        i64_of(ends_at),
    )
    .execute(&mut **tx)
    .await?;
    let event = Event::new(
        EventKind::FederationAsserted,
        Outcome::Success,
        ActorKind::User,
        entry.subject.to_string(),
    )
    .uuid(field::USER_ID, entry.subject.to_bytes())
    .uuid(field::LOGIN_SESSION, entry.login_session.to_bytes())
    .uuid(field::ACCESS_SESSION, session.to_bytes())
    .bytes(field::JTI, content.jti.to_bytes())
    .uuid(field::RESOURCE_ID, allowed.resource.to_bytes())
    .text(field::RESOURCE, truncate(entry.resource))
    .text(field::ACCOUNT, truncate(entry.account))
    .text(field::CLIENT_ADDR, truncate(entry.client_address))
    .u64(field::MAX_SESSION_SECS, u64::from(max_session_secs));
    Ok(Entered {
        session,
        ends_at,
        event: allowed.record(event),
    })
}
