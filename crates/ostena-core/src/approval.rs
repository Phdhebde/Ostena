//! Access requests and their approval (ADR-0031, § 8).
//!
//! A user asks for an account, a protocol and a range, with a reason, when
//! the decision point would refuse out of the window (`POL-E007`) or for
//! lack of a rule (`POL-E001`); never against a refusal (`POL-E002`). A
//! second account with the role `policy`, never the requester, approves or
//! denies it. The approval creates, in its transaction, an allowing rule on
//! the user and the account for the range, which names the request: it is
//! decided by the same mechanism as any rule (validity, revocation, end of
//! session at the end of the range) and a refusal still wins over it. A
//! request not decided expires after `core.approval.request_ttl_secs`.
//!
//! Audit: `access_request.approved` is granting, written in the
//! transaction of the rule; the others are written at best. The reasons
//! stay in the database: the records carry their length and their keyed
//! hash (the command key of the transcripts, as the SSH commands,
//! ADR-0016).

use std::num::NonZeroU16;
use std::sync::Arc;

use hyper::StatusCode;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::approval::{
    AccessRequestItem, MAX_AHEAD_SECS, MAX_LISTED_REQUESTS, NewAccessRequest, RequestBasis,
    RequestState,
};
use ostena_common::api::portal::Protocol as WireProtocol;
use ostena_policy::{AccountId, Code, Decision, Protocol, Request, UserId};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::audit::{self, Recorder, Tx};
use crate::error::CoreError;
use crate::functions::Functions;
use crate::policy::{self, Policies, id128};
use crate::store::{i64_of, notify_audit, uuid};
use crate::transcripts::Transcripts;

/// Most pending requests of one user.
pub const MAX_PENDING_PER_USER: i64 = 20;
/// A range may start this long before the request reaches the core
/// (clocks of the browser and of the core).
pub const START_TOLERANCE_SECS: u64 = 60;
/// An approval needs at least this much of the range left.
pub const MIN_LEFT_SECS: u64 = 60;
/// Most requests expired by one sweep.
const EXPIRE_BATCH: i64 = 256;

/// Why a request or a decision is refused: stable codes (`APR-E…`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApprovalCode {
    /// Unknown request, or not one the caller may see.
    UnknownRequest,
    /// Unknown or disabled account or resource.
    UnknownAccount,
    /// A refusal applies (`POL-E002`): an approval never lifts it.
    Forbidden,
    /// The access is already allowed for that start.
    AlreadyAllowed,
    /// The start is in the past or more than 7 days ahead.
    BadRange,
    /// The approver is the requester.
    SelfDecision,
    /// The request is no longer pending (decided, expired, withdrawn, or
    /// its range passed).
    NotPending,
    /// Too many pending requests for this user.
    TooMany,
    /// No access policy in place (`POL-E003`) or no decision point.
    Unavailable,
    /// A denial without its reason.
    ReasonRequired,
    /// The caller does not hold the role `policy`, or is not active.
    NotApprover,
    /// A request for the same account and protocol is already pending.
    AlreadyPending,
}

impl ApprovalCode {
    /// Every code.
    pub const ALL: [Self; 12] = [
        Self::UnknownRequest,
        Self::UnknownAccount,
        Self::Forbidden,
        Self::AlreadyAllowed,
        Self::BadRange,
        Self::SelfDecision,
        Self::NotPending,
        Self::TooMany,
        Self::Unavailable,
        Self::ReasonRequired,
        Self::NotApprover,
        Self::AlreadyPending,
    ];

    /// The code, e.g. `APR-E001`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownRequest => "APR-E001",
            Self::UnknownAccount => "APR-E002",
            Self::Forbidden => "APR-E003",
            Self::AlreadyAllowed => "APR-E004",
            Self::BadRange => "APR-E005",
            Self::SelfDecision => "APR-E006",
            Self::NotPending => "APR-E007",
            Self::TooMany => "APR-E008",
            Self::Unavailable => "APR-E009",
            Self::ReasonRequired => "APR-E010",
            Self::NotApprover => "APR-E011",
            Self::AlreadyPending => "APR-E012",
        }
    }

    /// Its HTTP status.
    pub const fn status(self) -> StatusCode {
        match self {
            Self::UnknownRequest | Self::UnknownAccount => StatusCode::NOT_FOUND,
            Self::Forbidden | Self::SelfDecision | Self::NotApprover => StatusCode::FORBIDDEN,
            Self::AlreadyAllowed | Self::NotPending | Self::AlreadyPending => StatusCode::CONFLICT,
            Self::BadRange | Self::ReasonRequired => StatusCode::BAD_REQUEST,
            Self::TooMany => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// Its message, for the user.
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownRequest => "demande d'accès inconnue",
            Self::UnknownAccount => "compte ou ressource inconnu",
            Self::Forbidden => "une interdiction s'applique : une approbation ne la lève pas",
            Self::AlreadyAllowed => "accès déjà autorisé : aucune demande nécessaire",
            Self::BadRange => "début de la plage dans le passé ou à plus de 7 jours",
            Self::SelfDecision => "le demandeur ne décide pas de sa propre demande",
            Self::NotPending => "demande déjà décidée, expirée, annulée, ou plage passée",
            Self::TooMany => "trop de demandes en attente pour cet utilisateur (20 au plus)",
            Self::Unavailable => "décision d'accès indisponible",
            Self::ReasonRequired => "un refus est motivé (10 à 500 caractères)",
            Self::NotApprover => "approbation réservée au rôle policy",
            Self::AlreadyPending => {
                "une demande est déjà en attente pour ce compte et ce protocole"
            }
        }
    }
}

/// A refused request or decision, or a failure of the store.
#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    /// Refused, with its code.
    #[error("[{}] {}", .0.as_str(), .0.message())]
    Refused(ApprovalCode),
    /// The database, or the audit chain for an approval.
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl From<sqlx::Error> for ApprovalError {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

fn refused<T>(code: ApprovalCode) -> Result<T, ApprovalError> {
    Err(ApprovalError::Refused(code))
}

const fn protocol_of(p: WireProtocol) -> Protocol {
    match p {
        WireProtocol::Ssh => Protocol::Ssh,
        WireProtocol::Rdp => Protocol::Rdp,
        WireProtocol::Vnc => Protocol::Vnc,
        WireProtocol::Web => Protocol::Web,
    }
}

fn user_event(kind: EventKind, outcome: Outcome, user: Uuid) -> Event {
    Event::new(kind, outcome, ActorKind::User, user.to_string()).text(field::CHANNEL, "web")
}

/// The limit on the files that an approval keeps, from the decision taken
/// without it; or why it cannot be approved.
async fn kept_limit(
    tx: &mut Tx<'_>,
    decision: Decision,
) -> Result<Result<Option<NonZeroU16>, ApprovalCode>, CoreError> {
    Ok(match decision {
        Decision::Allow(a) => Ok(a.max_file_mib),
        Decision::Deny(d) => match (d.code, d.rule) {
            (Code::DeniedByRule, _) => Err(ApprovalCode::Forbidden),
            (Code::NoRule, _) | (Code::OutsideWindow, None) => Ok(None),
            (Code::OutsideWindow, Some(closed)) => {
                Ok(limit_of(tx, policy::uuid_of(closed.0)).await?)
            }
            _ => Err(ApprovalCode::Unavailable),
        },
    })
}

/// The limit on the files transferred of the rule or right `id`.
async fn limit_of(tx: &mut Tx<'_>, id: Uuid) -> Result<Option<NonZeroU16>, CoreError> {
    let stored = sqlx::query_scalar!(
        "SELECT max_file_mib FROM access_rule WHERE id = $1::text::uuid
         UNION ALL SELECT max_file_mib FROM access_right WHERE id = $1::text::uuid",
        id.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?;
    policy::stored_file_limit(stored.flatten())
}

/// The account of `r`, once the user `requester` may ask for it: account
/// known, no request pending for it, fewer than [`MAX_PENDING_PER_USER`]
/// pending.
async fn admit(
    tx: &mut Tx<'_>,
    requester: Uuid,
    r: &NewAccessRequest,
    protocol: Protocol,
    now: u64,
) -> Result<Uuid, ApprovalError> {
    let Some(account) = sqlx::query_scalar!(
        r#"SELECT a.id::text AS "id!" FROM target_account a
               JOIN resource r ON r.id = a.resource_id
               WHERE r.name = $1 AND a.name = $2
                 AND r.disabled_at IS NULL AND a.disabled_at IS NULL"#,
        r.resource,
        r.account,
    )
    .fetch_optional(&mut **tx)
    .await?
    else {
        return refused(ApprovalCode::UnknownAccount);
    };
    let account = uuid(&account)?;
    // One user at a time: the count and the insertion are serialised.
    sqlx::query!(
        "SELECT 1 AS one FROM app_user WHERE id = $1::text::uuid FOR UPDATE",
        requester.to_string()
    )
    .fetch_optional(&mut **tx)
    .await?;
    let pending = sqlx::query!(
        r#"SELECT count(*) AS "all!",
                      count(*) FILTER (WHERE account_id = $3::text::uuid
                                       AND protocol = $4) AS "same!"
               FROM access_request
               WHERE requester_id = $1::text::uuid AND state = 'pending'
                 AND expires_at > $2"#,
        requester.to_string(),
        i64_of(now),
        account.to_string(),
        protocol.name(),
    )
    .fetch_one(&mut **tx)
    .await?;
    if pending.same > 0 {
        return refused(ApprovalCode::AlreadyPending);
    }
    if pending.all >= MAX_PENDING_PER_USER {
        return refused(ApprovalCode::TooMany);
    }
    Ok(account)
}

/// The record of a new request (at best).
fn created_event(
    id: Uuid,
    requester: Uuid,
    account: Uuid,
    r: &NewAccessRequest,
    functions: Functions,
    expires_at: u64,
    code: &'static str,
) -> Event {
    let mut event = user_event(EventKind::AccessRequestCreated, Outcome::Success, requester)
        .uuid(field::ACCESS_REQUEST, id.to_bytes())
        .uuid(field::USER_ID, requester.to_bytes())
        .uuid(field::ACCOUNT_ID, account.to_bytes())
        .text(field::RESOURCE, r.resource.as_str())
        .text(field::ACCOUNT, r.account.as_str())
        .text(field::PROTOCOL, protocol_of(r.protocol).name())
        .text(field::FUNCTIONS, functions.label())
        .u64(field::DURATION_SECS, u64::from(r.duration_secs))
        .u64(field::EXPIRES_AT, expires_at)
        .text(field::CODE, code);
    if let Some(start) = r.starts_at {
        event = event.u64(field::VALID_FROM, start);
    }
    event
}

/// The access requests of the portal.
pub struct Approvals {
    pool: PgPool,
    recorder: Arc<Recorder>,
    policies: Arc<Policies>,
    /// The command key of the transcripts, for the keyed hash of the
    /// reasons; without `[core.ssh]`, the records carry their length only.
    tagger: Option<Arc<Transcripts>>,
    ttl_secs: u64,
}

impl std::fmt::Debug for Approvals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Approvals")
            .field("ttl_secs", &self.ttl_secs)
            .finish_non_exhaustive()
    }
}

/// A request as read for a decision.
struct Pending {
    requester: Uuid,
    account: Uuid,
    protocol: Protocol,
    functions: Functions,
    starts_at: Option<u64>,
    duration_secs: u32,
    state: String,
    expires_at: u64,
}

impl Approvals {
    /// The requests in `pool`, recorded by `recorder`, decided against
    /// `policies`; a request expires after `ttl_secs`.
    pub fn new(
        pool: PgPool,
        recorder: Arc<Recorder>,
        policies: Arc<Policies>,
        tagger: Option<Arc<Transcripts>>,
        ttl_secs: u64,
    ) -> Self {
        Self {
            pool,
            recorder,
            policies,
            tagger,
            ttl_secs,
        }
    }

    /// `event` with the length and the keyed hash of `reason`.
    fn with_reason(&self, event: Event, request: Uuid, reason: &str) -> Event {
        let event = event.u64(field::LENGTH, reason.chars().count() as u64);
        match &self.tagger {
            Some(t) => event
                .bytes(field::REASON_HMAC, t.reason_tag(request, reason))
                .text(field::KID, t.key_id()),
            None => event,
        }
    }

    /// Decides `request` with a policy no older than the database.
    async fn decide(&self, tx: &mut Tx<'_>, request: &Request) -> Result<Decision, ApprovalError> {
        let stored = policy::stored_version(tx).await?;
        if self.policies.version() != Some(stored)
            && self.policies.reload(&self.pool, request.now).await.is_err()
        {
            return refused(ApprovalCode::Unavailable);
        }
        Ok(self.policies.decide(request))
    }

    /// Creates the request `r` of `requester` at `now`; returns its
    /// identifier.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Refused`] (`APR-E002`, `-E003`, `-E004`, `-E005`,
    /// `-E008`, `-E009`, `-E012`), [`ApprovalError::Core`].
    pub async fn create(
        &self,
        requester: Uuid,
        r: &NewAccessRequest,
        now: u64,
    ) -> Result<Uuid, ApprovalError> {
        if let Some(start) = r.starts_at
            && (start.saturating_add(START_TOLERANCE_SECS) < now
                || start > now.saturating_add(MAX_AHEAD_SECS))
        {
            return refused(ApprovalCode::BadRange);
        }
        let functions = Functions::parse(&r.functions)?;
        let protocol = protocol_of(r.protocol);
        let mut tx = self.pool.begin().await?;
        let account = admit(&mut tx, requester, r, protocol, now).await?;
        let at = r.starts_at.map_or(now, |s| s.max(now));
        let decision = self
            .decide(
                &mut tx,
                &Request {
                    user: UserId(id128(requester)),
                    account: AccountId(id128(account)),
                    protocol,
                    wanted: policy::functions(functions),
                    wanted_file_mib: 0,
                    now: at,
                },
            )
            .await?;
        let basis = match decision {
            Decision::Allow(a) if a.missing.is_empty() => {
                return refused(ApprovalCode::AlreadyAllowed);
            }
            // Functions beyond the rule: out of any right for them.
            Decision::Allow(_) => RequestBasis::NoRule,
            Decision::Deny(d) => match d.code {
                Code::OutsideWindow => RequestBasis::OutsideWindow,
                Code::NoRule => RequestBasis::NoRule,
                Code::DeniedByRule => return refused(ApprovalCode::Forbidden),
                _ => return refused(ApprovalCode::Unavailable),
            },
        };
        let duration = u64::from(r.duration_secs);
        let mut expires_at = now.saturating_add(self.ttl_secs);
        if let Some(start) = r.starts_at {
            expires_at = expires_at.min(start.saturating_add(duration));
        }
        let id = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
        sqlx::query!(
            "INSERT INTO access_request (id, requester_id, account_id, protocol, functions,
                                         starts_at, duration_secs, reason, basis, created_at,
                                         expires_at)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6, $7, $8, $9,
                     $10, $11)",
            id.to_string(),
            requester.to_string(),
            account.to_string(),
            protocol.name(),
            &functions.names(),
            r.starts_at.map(i64_of),
            i32::try_from(r.duration_secs).unwrap_or(i32::MAX),
            r.reason,
            basis.as_str(),
            i64_of(now),
            i64_of(expires_at),
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let code = match basis {
            RequestBasis::OutsideWindow => "POL-E007",
            RequestBasis::NoRule => "POL-E001",
        };
        self.recorder.emit(self.with_reason(
            created_event(id, requester, account, r, functions, expires_at, code),
            id,
            &r.reason,
        ));
        tracing::info!(
            event = "access_request.created",
            access_request = %id,
            user = %requester,
            account = %account,
            protocol = protocol.name(),
            code,
        );
        Ok(id)
    }

    /// Checks that `approver` is active and holds the role `policy`, then
    /// reads and locks the pending request `id`.
    async fn lock_pending(
        &self,
        tx: &mut Tx<'_>,
        approver: Uuid,
        id: Uuid,
        now: u64,
    ) -> Result<Pending, ApprovalError> {
        let holds = sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT 1 FROM app_user u JOIN user_role r ON r.user_id = u.id
                              WHERE u.id = $1::text::uuid AND u.state = 'active'
                                AND r.role = 'policy') AS "holds!""#,
            approver.to_string()
        )
        .fetch_one(&mut **tx)
        .await?;
        if !holds {
            return refused(ApprovalCode::NotApprover);
        }
        let Some(row) = sqlx::query!(
            r#"SELECT q.requester_id::text AS "requester!", q.account_id::text AS "account!",
                      q.protocol, q.functions, q.starts_at, q.duration_secs, q.state,
                      q.expires_at, u.state = 'active' AS "active!"
               FROM access_request q JOIN app_user u ON u.id = q.requester_id
               WHERE q.id = $1::text::uuid FOR UPDATE OF q"#,
            id.to_string()
        )
        .fetch_optional(&mut **tx)
        .await?
        else {
            return refused(ApprovalCode::UnknownRequest);
        };
        let pending = Pending {
            requester: uuid(&row.requester)?,
            account: uuid(&row.account)?,
            protocol: Protocol::parse(&row.protocol).unwrap_or(Protocol::Ssh),
            functions: Functions::from_stored(&row.functions),
            starts_at: row.starts_at.and_then(|s| u64::try_from(s).ok()),
            duration_secs: u32::try_from(row.duration_secs).unwrap_or(0),
            state: row.state,
            expires_at: u64::try_from(row.expires_at).unwrap_or(0),
        };
        if pending.requester == approver {
            return refused(ApprovalCode::SelfDecision);
        }
        if pending.state != RequestState::Pending.as_str()
            || pending.expires_at <= now
            || !row.active
        {
            return refused(ApprovalCode::NotPending);
        }
        Ok(pending)
    }

    /// Approves the request `id` as `approver` at `now`, with `reason` if
    /// given: creates its rule and returns its identifier.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Refused`] (`APR-E001`, `-E003`, `-E006`, `-E007`,
    /// `-E009`, `-E011`), [`ApprovalError::Core`] (`CORE-E010` if the
    /// record cannot be written: no record, no approval).
    pub async fn approve(
        &self,
        approver: Uuid,
        id: Uuid,
        reason: Option<&str>,
        now: u64,
    ) -> Result<Uuid, ApprovalError> {
        let mut tx = self.pool.begin().await?;
        let p = self.lock_pending(&mut tx, approver, id, now).await?;
        let duration = u64::from(p.duration_secs);
        let valid_from = p.starts_at.map_or(now, |s| s.max(now));
        let valid_until = p.starts_at.unwrap_or(now).saturating_add(duration);
        if valid_until < valid_from.saturating_add(MIN_LEFT_SECS) {
            return refused(ApprovalCode::NotPending);
        }
        // An approval never lifts a refusal (POL-E002); the decision point
        // keeps it winning over the new rule afterwards.
        let decision = self
            .decide(
                &mut tx,
                &Request {
                    user: UserId(id128(p.requester)),
                    account: AccountId(id128(p.account)),
                    protocol: p.protocol,
                    wanted: policy::functions(p.functions),
                    wanted_file_mib: 0,
                    now: valid_from,
                },
            )
            .await?;
        // Nor does it lift a limit on the files transferred: the rule keeps
        // that of the one it extends, in its window or not.
        let max_file_mib = match kept_limit(&mut tx, decision).await? {
            Ok(limit) => limit.filter(|_| {
                !policy::functions(p.functions)
                    .intersection(ostena_policy::Functions::TRANSFER)
                    .is_empty()
            }),
            Err(code) => return refused(code),
        };
        let rule = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
        let max_session_secs = p.duration_secs.clamp(60, 43_200);
        let actor = format!("user:{approver}");
        sqlx::query!(
            "INSERT INTO access_rule (id, user_id, account_id, protocols, effect, functions,
                                      max_session_secs, valid_from, valid_until, created_by,
                                      request_id, max_file_mib)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, 'allow', $5, $6, $7,
                     $8, $9, $10::text::uuid, $11)",
            rule.to_string(),
            p.requester.to_string(),
            p.account.to_string(),
            &[p.protocol.name().to_owned()],
            &p.functions.names(),
            i32::try_from(max_session_secs).unwrap_or(43_200),
            i64_of(valid_from),
            i64_of(valid_until),
            actor,
            id.to_string(),
            max_file_mib.map(|m| i32::from(m.get())),
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "UPDATE access_request SET state = 'approved', decided_by = $2::text::uuid,
                    decided_at = $3, decision_reason = $4
             WHERE id = $1::text::uuid",
            id.to_string(),
            approver.to_string(),
            i64_of(now),
            reason,
        )
        .execute(&mut *tx)
        .await?;
        let mut event = user_event(EventKind::AccessRequestApproved, Outcome::Success, approver)
            .uuid(field::ACCESS_REQUEST, id.to_bytes())
            .uuid(field::USER_ID, p.requester.to_bytes())
            .uuid(field::ACCOUNT_ID, p.account.to_bytes())
            .uuid(field::RULE_ID, rule.to_bytes())
            .text(field::PROTOCOL, p.protocol.name())
            .text(field::FUNCTIONS, p.functions.label())
            .u64(field::MAX_SESSION_SECS, u64::from(max_session_secs))
            .u64(field::VALID_FROM, valid_from)
            .u64(field::VALID_UNTIL, valid_until);
        event = crate::inventory::with_file_limit(event, max_file_mib);
        if let Some(reason) = reason {
            event = self.with_reason(event, id, reason);
        }
        // Granting: no record, no approval; the record is the last
        // statement before the commit.
        notify_audit(&mut tx).await?;
        let appended = audit::append(&mut tx, event).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&[appended]);
        tracing::info!(
            event = "access_request.approved",
            access_request = %id,
            approver = %approver,
            rule = %rule,
            valid_from,
            valid_until,
        );
        Ok(rule)
    }

    /// Denies the request `id` as `approver` at `now`, for `reason`.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Refused`] (`APR-E001`, `-E006`, `-E007`, `-E010`,
    /// `-E011`), [`ApprovalError::Core`].
    pub async fn deny(
        &self,
        approver: Uuid,
        id: Uuid,
        reason: Option<&str>,
        now: u64,
    ) -> Result<(), ApprovalError> {
        let Some(reason) = reason else {
            return refused(ApprovalCode::ReasonRequired);
        };
        let mut tx = self.pool.begin().await?;
        let p = self.lock_pending(&mut tx, approver, id, now).await?;
        sqlx::query!(
            "UPDATE access_request SET state = 'denied', decided_by = $2::text::uuid,
                    decided_at = $3, decision_reason = $4
             WHERE id = $1::text::uuid",
            id.to_string(),
            approver.to_string(),
            i64_of(now),
            reason,
        )
        .execute(&mut *tx)
        .await?;
        let event = user_event(EventKind::AccessRequestDenied, Outcome::Failure, approver)
            .uuid(field::ACCESS_REQUEST, id.to_bytes())
            .uuid(field::USER_ID, p.requester.to_bytes())
            .uuid(field::ACCOUNT_ID, p.account.to_bytes())
            .text(field::PROTOCOL, p.protocol.name());
        notify_audit(&mut tx).await?;
        // Takes nothing away and grants nothing: written at best.
        audit::append_protective(&mut tx, self.with_reason(event, id, reason)).await;
        tx.commit().await?;
        tracing::info!(event = "access_request.denied", access_request = %id, approver = %approver);
        Ok(())
    }

    /// Withdraws the pending request `id` of `requester` at `now`.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Refused`] (`APR-E001` for a request of another
    /// user, `APR-E007`), [`ApprovalError::Core`].
    pub async fn cancel(&self, requester: Uuid, id: Uuid, now: u64) -> Result<(), ApprovalError> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query!(
            r#"SELECT state, expires_at, account_id::text AS "account!", protocol
               FROM access_request
               WHERE id = $1::text::uuid AND requester_id = $2::text::uuid FOR UPDATE"#,
            id.to_string(),
            requester.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?
        else {
            return refused(ApprovalCode::UnknownRequest);
        };
        if row.state != RequestState::Pending.as_str()
            || u64::try_from(row.expires_at).unwrap_or(0) <= now
        {
            return refused(ApprovalCode::NotPending);
        }
        sqlx::query!(
            "UPDATE access_request SET state = 'cancelled', ended_at = $2
             WHERE id = $1::text::uuid",
            id.to_string(),
            i64_of(now),
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let account = uuid(&row.account)?;
        self.recorder.emit(
            user_event(
                EventKind::AccessRequestCancelled,
                Outcome::Success,
                requester,
            )
            .uuid(field::ACCESS_REQUEST, id.to_bytes())
            .uuid(field::USER_ID, requester.to_bytes())
            .uuid(field::ACCOUNT_ID, account.to_bytes())
            .text(field::PROTOCOL, row.protocol),
        );
        tracing::info!(event = "access_request.cancelled", access_request = %id);
        Ok(())
    }

    /// Expires the pending requests due at `now`; returns how many.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`].
    pub async fn expire_due(&self, now: u64) -> Result<usize, CoreError> {
        let rows = sqlx::query!(
            r#"UPDATE access_request SET state = 'expired', ended_at = $1
               WHERE id IN (SELECT id FROM access_request
                            WHERE state = 'pending' AND expires_at <= $1
                            ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED)
               RETURNING id::text AS "id!", requester_id::text AS "requester!",
                         account_id::text AS "account!", protocol, expires_at"#,
            i64_of(now),
            EXPIRE_BATCH,
        )
        .fetch_all(&self.pool)
        .await?;
        for row in &rows {
            let (id, requester, account) =
                (uuid(&row.id)?, uuid(&row.requester)?, uuid(&row.account)?);
            self.recorder.emit(
                Event::new(
                    EventKind::AccessRequestExpired,
                    Outcome::Success,
                    ActorKind::Core,
                    "core",
                )
                .uuid(field::ACCESS_REQUEST, id.to_bytes())
                .uuid(field::USER_ID, requester.to_bytes())
                .uuid(field::ACCOUNT_ID, account.to_bytes())
                .text(field::PROTOCOL, row.protocol.as_str())
                .u64(
                    field::EXPIRES_AT,
                    u64::try_from(row.expires_at).unwrap_or(0),
                ),
            );
            tracing::info!(event = "access_request.expired", access_request = %id);
        }
        Ok(rows.len())
    }

    /// The requests of `requester`, most recent first.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`].
    pub async fn of_requester(&self, requester: Uuid) -> Result<Vec<AccessRequestItem>, CoreError> {
        list(&self.pool, Some(requester), None, 0).await
    }

    /// The pending requests that `approver` may decide at `now` (not its
    /// own), most recent first.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`].
    pub async fn pending_for(
        &self,
        approver: Uuid,
        now: u64,
    ) -> Result<Vec<AccessRequestItem>, CoreError> {
        list(&self.pool, None, Some(approver), now).await
    }
}

/// The requests of `requester`, or the pending ones not of `approver` at
/// `now`, or every pending one when both are absent (administration).
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(
    pool: &PgPool,
    requester: Option<Uuid>,
    approver: Option<Uuid>,
    now: u64,
) -> Result<Vec<AccessRequestItem>, CoreError> {
    select(pool, false, requester, approver, now).await
}

/// Every request, whatever its state, most recent first
/// (`ostena core access-request list`).
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list_all(pool: &PgPool) -> Result<Vec<AccessRequestItem>, CoreError> {
    select(pool, true, None, None, 0).await
}

async fn select(
    pool: &PgPool,
    all: bool,
    requester: Option<Uuid>,
    approver: Option<Uuid>,
    now: u64,
) -> Result<Vec<AccessRequestItem>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT q.id::text AS "id!", u.name AS requester, r.name AS resource,
                  r.display_name, a.name AS account, q.protocol, q.functions, q.starts_at, q.duration_secs,
                  q.reason, q.basis, q.state, q.created_at, q.expires_at,
                  d.name AS "decided_by?", q.decided_at, q.decision_reason,
                  ar.valid_from AS "valid_from?", ar.valid_until AS "valid_until?"
           FROM access_request q
           JOIN app_user u ON u.id = q.requester_id
           JOIN target_account a ON a.id = q.account_id
           JOIN resource r ON r.id = a.resource_id
           LEFT JOIN app_user d ON d.id = q.decided_by
           LEFT JOIN access_rule ar ON ar.request_id = q.id
           WHERE $5::bool OR CASE WHEN $1::text IS NOT NULL THEN q.requester_id = $1::text::uuid
                      ELSE q.state = 'pending' AND q.expires_at > $3
                           AND ($2::text IS NULL OR q.requester_id <> $2::text::uuid)
                 END
           ORDER BY q.created_at DESC, q.id
           LIMIT $4"#,
        requester.map(|u| u.to_string()),
        approver.map(|u| u.to_string()),
        i64_of(now),
        i64_of(MAX_LISTED_REQUESTS as u64),
        all,
    )
    .fetch_all(pool)
    .await?;
    let secs = |v: i64| u64::try_from(v).unwrap_or(0);
    rows.into_iter()
        .map(|r| {
            Ok(AccessRequestItem {
                id: uuid(&r.id)?.to_string(),
                requester: r.requester,
                resource: r.resource,
                display_name: r.display_name,
                account: r.account,
                protocol: WireProtocol::parse(&r.protocol).unwrap_or(WireProtocol::Ssh),
                functions: r.functions,
                starts_at: r.starts_at.map(secs),
                duration_secs: u32::try_from(r.duration_secs).unwrap_or(0),
                reason: r.reason,
                basis: RequestBasis::parse(&r.basis).unwrap_or(RequestBasis::NoRule),
                state: RequestState::parse(&r.state).unwrap_or(RequestState::Expired),
                created_at: secs(r.created_at),
                expires_at: secs(r.expires_at),
                decided_by: r.decided_by,
                decided_at: r.decided_at.map(secs),
                decision_reason: r.decision_reason,
                valid_from: r.valid_from.map(secs),
                valid_until: r.valid_until.map(secs),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_and_distinct() {
        let mut seen = std::collections::HashSet::new();
        for (i, code) in ApprovalCode::ALL.into_iter().enumerate() {
            assert_eq!(code.as_str(), format!("APR-E{:03}", i + 1));
            assert!(seen.insert(code.as_str()));
            assert_ne!(code.message(), "");
        }
        assert_eq!(ApprovalCode::Forbidden.status(), StatusCode::FORBIDDEN);
        assert_eq!(ApprovalCode::UnknownRequest.status(), StatusCode::NOT_FOUND);
    }
}
