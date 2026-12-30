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
//! Some accesses require two approvals, by different people, or a ticket
//! number (ADR-0039, [`crate::inventory::set_requirement`]). What a request
//! requires is set at its creation and read again at each approval, only to
//! raise it. The last approval creates the rule; the earlier ones count if
//! their authors are still active and still hold the role.
//!
//! Audit: `access_request.approved` is granting, written in the
//! transaction of the rule, and so is `access_request.approval_added`; the
//! others are written at best. The reasons and the ticket number stay in
//! the database: the records carry their length and their keyed hash (the
//! command key of the transcripts, as the SSH commands, ADR-0016).

use std::num::NonZeroU16;
use std::sync::Arc;

use hyper::StatusCode;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::approval::{
    AccessRequestItem, MAX_AHEAD_SECS, MAX_LISTED_APPROVALS, MAX_LISTED_REQUESTS, NewAccessRequest,
    RequestApproval, RequestBasis, RequestState,
};
use ostena_common::api::portal::Protocol as WireProtocol;
use ostena_common::ticket::TicketFormat;
use ostena_policy::{AccountId, Code, Decision, Origin, Protocol, Request, UserId};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::audit::{self, Recorder, Tx};
use crate::error::CoreError;
use crate::functions::Functions;
use crate::inventory::{Requirement, requirement_of};
use crate::policy::{self, Policies, id128};
use crate::store::{i64_of, notify_audit, uuid};
use crate::ticket_webhook::{Purpose, TicketAnswer, TicketQuestion, TicketWebhook};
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
    /// The access requires a ticket number, and the request has none.
    TicketRequired,
    /// The ticket number follows none of the formats of the core.
    BadTicket,
    /// The caller already approved this request: another person must.
    AlreadyApproved,
    /// The access requires a ticket number, but the core has no format to
    /// check it against.
    NoTicketFormat,
    /// The ticket system does not know this ticket for this access.
    TicketRefused,
    /// The ticket system did not answer: without it, nothing is created nor
    /// approved.
    TicketUnavailable,
}

impl ApprovalCode {
    /// Every code.
    pub const ALL: [Self; 18] = [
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
        Self::TicketRequired,
        Self::BadTicket,
        Self::AlreadyApproved,
        Self::NoTicketFormat,
        Self::TicketRefused,
        Self::TicketUnavailable,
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
            Self::TicketRequired => "APR-E013",
            Self::BadTicket => "APR-E014",
            Self::AlreadyApproved => "APR-E015",
            Self::NoTicketFormat => "APR-E016",
            Self::TicketRefused => "APR-E017",
            Self::TicketUnavailable => "APR-E018",
        }
    }

    /// Its HTTP status.
    pub const fn status(self) -> StatusCode {
        match self {
            Self::UnknownRequest | Self::UnknownAccount => StatusCode::NOT_FOUND,
            Self::Forbidden | Self::SelfDecision | Self::NotApprover => StatusCode::FORBIDDEN,
            Self::AlreadyAllowed
            | Self::NotPending
            | Self::AlreadyPending
            | Self::AlreadyApproved
            | Self::TicketRefused => StatusCode::CONFLICT,
            Self::BadRange | Self::ReasonRequired | Self::TicketRequired | Self::BadTicket => {
                StatusCode::BAD_REQUEST
            }
            Self::TooMany => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable | Self::NoTicketFormat | Self::TicketUnavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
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
            Self::TicketRequired => "cet accès exige un numéro de ticket",
            Self::BadTicket => "numéro de ticket hors des formats admis",
            Self::AlreadyApproved => {
                "vous avez déjà approuvé cette demande : une autre personne doit l'approuver"
            }
            Self::NoTicketFormat => {
                "cet accès exige un numéro de ticket, mais aucun format n'est configuré"
            }
            Self::TicketRefused => {
                "le système de tickets ne reconnaît pas ce ticket pour cet accès"
            }
            Self::TicketUnavailable => {
                "le système de tickets ne répond pas : la demande n'est pas prise en compte"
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

/// `event` with the length and the keyed hash of `reason`, about the
/// request or the emergency access `id`.
pub(crate) fn tag_reason(
    tagger: Option<&Transcripts>,
    event: Event,
    id: Uuid,
    reason: &str,
) -> Event {
    let event = event.u64(field::LENGTH, reason.chars().count() as u64);
    match tagger {
        Some(t) => event
            .bytes(field::REASON_HMAC, t.reason_tag(id, reason))
            .text(field::KID, t.key_id()),
        None => event,
    }
}

/// `event` with the length and the keyed hash of `ticket`, if any. The key
/// is named with the reason, always given with a ticket.
pub(crate) fn tag_ticket(
    tagger: Option<&Transcripts>,
    event: Event,
    id: Uuid,
    ticket: Option<&str>,
) -> Event {
    let Some(ticket) = ticket else { return event };
    let event = event.u64(field::TICKET_LENGTH, ticket.len() as u64);
    match tagger {
        Some(t) => event.bytes(field::TICKET_HMAC, t.ticket_tag(id, ticket)),
        None => event,
    }
}

/// Decides `request` with a policy no older than the database; `None`
/// without one.
pub(crate) async fn decide_fresh(
    policies: &Policies,
    pool: &PgPool,
    tx: &mut Tx<'_>,
    request: &Request,
) -> Result<Option<Decision>, CoreError> {
    let stored = policy::stored_version(tx).await?;
    if policies.version() != Some(stored) && policies.reload(pool, request.now).await.is_err() {
        return Ok(None);
    }
    Ok(Some(policies.decide(request)))
}

fn refused<T>(code: ApprovalCode) -> Result<T, ApprovalError> {
    Err(ApprovalError::Refused(code))
}

pub(crate) const fn protocol_of(p: WireProtocol) -> Protocol {
    match p {
        WireProtocol::Ssh => Protocol::Ssh,
        WireProtocol::Rdp => Protocol::Rdp,
        WireProtocol::Vnc => Protocol::Vnc,
        WireProtocol::Web => Protocol::Web,
    }
}

pub(crate) fn user_event(kind: EventKind, outcome: Outcome, user: Uuid) -> Event {
    Event::new(kind, outcome, ActorKind::User, user.to_string()).text(field::CHANNEL, "web")
}

/// What an approval keeps of the rule it extends.
#[derive(Default)]
struct Kept {
    /// The limit on the files transferred.
    max_file_mib: Option<NonZeroU16>,
    /// The network it may be used from, by identifier and name (ADR-0064).
    network: Option<(Uuid, String)>,
}

/// What an approval keeps, from the decision taken without it; or why it
/// cannot be approved.
async fn kept_terms(
    tx: &mut Tx<'_>,
    decision: Decision,
) -> Result<Result<Kept, ApprovalCode>, CoreError> {
    Ok(match decision {
        Decision::Allow(a) => {
            let of_rule = terms_of(tx, policy::uuid_of(a.rule.0)).await?;
            Ok(Kept {
                max_file_mib: a.max_file_mib,
                ..of_rule
            })
        }
        Decision::Deny(d) => match (d.code, d.rule) {
            (Code::DeniedByRule, _) => Err(ApprovalCode::Forbidden),
            (Code::NoRule | Code::OutsideWindow, None) => Ok(Kept::default()),
            // Out of its window, or suspended for the requester: an approval
            // gives no more than the rule did.
            (Code::NoRule | Code::OutsideWindow, Some(rule)) => {
                Ok(terms_of(tx, policy::uuid_of(rule.0)).await?)
            }
            _ => Err(ApprovalCode::Unavailable),
        },
    })
}

/// What an approval keeps of the rule or right `id`.
async fn terms_of(tx: &mut Tx<'_>, id: Uuid) -> Result<Kept, CoreError> {
    let Some(row) = sqlx::query!(
        r#"SELECT r.max_file_mib, n.id::text AS network_id, n.name AS "network?"
             FROM access_rule r LEFT JOIN source_network n ON n.id = r.network_id
            WHERE r.id = $1::text::uuid
           UNION ALL SELECT max_file_mib, NULL, NULL FROM access_right WHERE id = $1::text::uuid"#,
        id.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(Kept::default());
    };
    Ok(Kept {
        max_file_mib: policy::stored_file_limit(row.max_file_mib)?,
        network: row
            .network_id
            .zip(row.network)
            .map(|(id, name)| Ok::<_, CoreError>((uuid(&id)?, name)))
            .transpose()?,
    })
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

/// What an approval did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    /// It counts, and others are required: nothing is granted yet.
    Added {
        /// Approvals that count, this one included.
        given: u8,
        /// Approvals required.
        required: u8,
    },
    /// It was the last one required: the rule it created.
    Granted(Uuid),
}

/// Locks the accounts of `approver` and of the earlier approvers of the
/// request `id`, itself locked, and returns those whose approval counts:
/// active, with the role `policy`. A change of role or a disabling waits
/// for the lock, or was seen.
async fn counted_approvers(
    tx: &mut Tx<'_>,
    approver: Uuid,
    id: Uuid,
) -> Result<Vec<Uuid>, ApprovalError> {
    let mut people = sqlx::query_scalar!(
        r#"SELECT approver_id::text AS "id!" FROM access_request_approval
           WHERE request_id = $1::text::uuid"#,
        id.to_string(),
    )
    .fetch_all(&mut **tx)
    .await?;
    let me = approver.to_string();
    if people.contains(&me) {
        return refused(ApprovalCode::AlreadyApproved);
    }
    people.push(me);
    sqlx::query!(
        "SELECT 1 AS one FROM app_user WHERE id = ANY($1::text[]::uuid[])
         ORDER BY id FOR NO KEY UPDATE",
        &people,
    )
    .fetch_all(&mut **tx)
    .await?;
    let counted = sqlx::query_scalar!(
        r#"SELECT u.id::text AS "id!" FROM app_user u
           JOIN admin_permission r ON r.user_id = u.id AND r.permission = 'requests.answer'
           WHERE u.id = ANY($1::text[]::uuid[]) AND u.state = 'active'
           ORDER BY u.id"#,
        &people,
    )
    .fetch_all(&mut **tx)
    .await?
    .iter()
    .map(|u| uuid(u))
    .collect::<Result<Vec<_>, _>>()?;
    if !counted.contains(&approver) {
        return refused(ApprovalCode::NotApprover);
    }
    Ok(counted)
}

/// The record of a new request (at best).
#[expect(clippy::too_many_arguments, reason = "the fields of the record")]
fn created_event(
    id: Uuid,
    requester: Uuid,
    account: Uuid,
    r: &NewAccessRequest,
    functions: Functions,
    expires_at: u64,
    code: &'static str,
    approvals_required: u8,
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
        .text(field::CODE, code)
        .u64(field::APPROVALS_REQUIRED, u64::from(approvals_required));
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
    /// `core.approval.ticket_formats`.
    tickets: Vec<TicketFormat>,
    /// The ticket system asked about them, if any (ADR-0039, section 12).
    webhook: Option<Arc<TicketWebhook>>,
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
    /// What was required when it was created, or since.
    approvals_required: i16,
    ticket: Option<String>,
}

/// An approval checked and about to be written.
struct Accepted<'a> {
    id: Uuid,
    request: &'a Pending,
    approver: Uuid,
    reason: Option<&'a str>,
    /// The approvers that count, this one included.
    counted: &'a [Uuid],
    required: u8,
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
            tickets: Vec::new(),
            webhook: None,
        }
    }

    /// With the ticket system that says whether a ticket is valid, at the
    /// request and at each approval. Closed: without its answer, neither.
    #[must_use]
    pub fn with_ticket_webhook(mut self, webhook: Option<Arc<TicketWebhook>>) -> Self {
        self.webhook = webhook;
        self
    }

    /// With the formats of the ticket numbers (ADR-0039): without them, no
    /// request takes a ticket.
    #[must_use]
    pub fn with_ticket_formats(mut self, tickets: Vec<TicketFormat>) -> Self {
        self.tickets = tickets;
        self
    }

    /// The formats of the ticket numbers, as written.
    pub fn ticket_formats(&self) -> Vec<String> {
        self.tickets.iter().map(|t| t.text().to_owned()).collect()
    }

    /// Whether the `ticket` of a request does for `requirement`.
    fn check_ticket(&self, requirement: Requirement, ticket: Option<&str>) -> Option<ApprovalCode> {
        (requirement.ticket && ticket.is_none()).then_some(if self.tickets.is_empty() {
            ApprovalCode::NoTicketFormat
        } else {
            ApprovalCode::TicketRequired
        })
    }

    /// [`tag_ticket`].
    fn with_ticket(&self, event: Event, request: Uuid, ticket: Option<&str>) -> Event {
        tag_ticket(self.tagger.as_deref(), event, request, ticket)
    }

    /// [`tag_reason`].
    fn with_reason(&self, event: Event, request: Uuid, reason: &str) -> Event {
        tag_reason(self.tagger.as_deref(), event, request, reason)
    }

    /// Decides `request` with a policy no older than the database.
    async fn decide(&self, tx: &mut Tx<'_>, request: &Request) -> Result<Decision, ApprovalError> {
        match decide_fresh(&self.policies, &self.pool, tx, request).await? {
            Some(decision) => Ok(decision),
            None => refused(ApprovalCode::Unavailable),
        }
    }

    /// Why `r` is needed, once `requester` may make it: the account, what
    /// it requires, and the basis.
    async fn admissible(
        &self,
        tx: &mut Tx<'_>,
        requester: Uuid,
        r: &NewAccessRequest,
        functions: Functions,
        now: u64,
    ) -> Result<(Uuid, Requirement, RequestBasis), ApprovalError> {
        let protocol = protocol_of(r.protocol);
        let account = admit(tx, requester, r, protocol, now).await?;
        let requirement = requirement_of(tx, account).await?;
        if let Some(code) = self.check_ticket(requirement, r.ticket.as_deref()) {
            return refused(code);
        }
        let decision = self
            .decide(
                tx,
                &Request {
                    user: UserId(id128(requester)),
                    account: AccountId(id128(account)),
                    protocol,
                    wanted: policy::functions(functions),
                    wanted_file_mib: 0,
                    // Whoever asks comes from the right network when they use
                    // it: the rule keeps it.
                    origin: Origin::Any,
                    now: r.starts_at.map_or(now, |s| s.max(now)),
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
        Ok((account, requirement, basis))
    }

    /// Asks the ticket system, if any, about the ticket of a request that
    /// would be admitted. No transaction is held while it answers: what was
    /// checked is checked again afterwards.
    async fn ask_at_creation(
        &self,
        requester: Uuid,
        r: &NewAccessRequest,
        functions: Functions,
        now: u64,
    ) -> Result<(), ApprovalError> {
        let (Some(webhook), Some(ticket)) = (&self.webhook, r.ticket.as_deref()) else {
            return Ok(());
        };
        let mut tx = self.pool.begin().await?;
        self.admissible(&mut tx, requester, r, functions, now)
            .await?;
        let name = sqlx::query_scalar!(
            "SELECT name FROM app_user WHERE id = $1::text::uuid",
            requester.to_string(),
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.rollback().await?;
        let question = TicketQuestion {
            ticket,
            purpose: Purpose::Request,
            resource: &r.resource,
            account: &r.account,
            protocol: protocol_of(r.protocol).name(),
            requester: &name,
        };
        self.ask(webhook, &question, requester, None, now).await
    }

    /// Asks the ticket system, if any, about the ticket of the request `id`
    /// that `approver` could approve: a ticket closed since the request
    /// opens nothing.
    async fn ask_at_approval(
        &self,
        approver: Uuid,
        id: Uuid,
        now: u64,
    ) -> Result<(), ApprovalError> {
        let Some(webhook) = &self.webhook else {
            return Ok(());
        };
        let mut tx = self.pool.begin().await?;
        let p = self.lock_pending(&mut tx, approver, id, now).await?;
        counted_approvers(&mut tx, approver, id).await?;
        let Some(ticket) = p.ticket.as_deref() else {
            return Ok(());
        };
        let names = sqlx::query!(
            "SELECT u.name AS requester, r.name AS resource, a.name AS account
             FROM app_user u, target_account a JOIN resource r ON r.id = a.resource_id
             WHERE u.id = $1::text::uuid AND a.id = $2::text::uuid",
            p.requester.to_string(),
            p.account.to_string(),
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.rollback().await?;
        let question = TicketQuestion {
            ticket,
            purpose: Purpose::Approval,
            resource: &names.resource,
            account: &names.account,
            protocol: p.protocol.name(),
            requester: &names.requester,
        };
        self.ask(webhook, &question, approver, Some(id), now).await
    }

    /// The answer of the ticket system: anything but « valid » refuses, and
    /// is recorded (best effort).
    async fn ask(
        &self,
        webhook: &TicketWebhook,
        question: &TicketQuestion<'_>,
        by: Uuid,
        request: Option<Uuid>,
        now: u64,
    ) -> Result<(), ApprovalError> {
        let code = match webhook.check(question, now, None).await {
            TicketAnswer::Valid => return Ok(()),
            TicketAnswer::Refused => ApprovalCode::TicketRefused,
            TicketAnswer::Unavailable => ApprovalCode::TicketUnavailable,
        };
        let mut event = user_event(EventKind::TicketRefused, Outcome::Refused, by)
            .text(field::RESOURCE, question.resource)
            .text(field::ACCOUNT, question.account)
            .text(field::PROTOCOL, question.protocol)
            .text(field::CODE, code.as_str());
        if let Some(id) = request {
            event = event.uuid(field::ACCESS_REQUEST, id.to_bytes());
        }
        self.recorder.emit(event);
        refused(code)
    }

    /// Creates the request `r` of `requester` at `now`; returns its
    /// identifier.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Refused`] (`APR-E002`, `-E003`, `-E004`, `-E005`,
    /// `-E008`, `-E009`, `-E012`, `-E013`, `-E014`, `-E016` to `-E018`),
    /// [`ApprovalError::Core`].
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
        let ticket = r.ticket.as_deref();
        if ticket.is_some_and(|t| !self.tickets.iter().any(|f| f.accepts(t))) {
            return refused(ApprovalCode::BadTicket);
        }
        let functions = Functions::parse(&r.functions)?;
        let protocol = protocol_of(r.protocol);
        self.ask_at_creation(requester, r, functions, now).await?;
        let mut tx = self.pool.begin().await?;
        let (account, requirement, basis) = self
            .admissible(&mut tx, requester, r, functions, now)
            .await?;
        let duration = u64::from(r.duration_secs);
        let mut expires_at = now.saturating_add(self.ttl_secs);
        if let Some(start) = r.starts_at {
            expires_at = expires_at.min(start.saturating_add(duration));
        }
        let id = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
        sqlx::query!(
            "INSERT INTO access_request (id, requester_id, account_id, protocol, functions,
                                         starts_at, duration_secs, reason, basis, created_at,
                                         expires_at, approvals_required, ticket)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6, $7, $8, $9,
                     $10, $11, $12, $13)",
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
            i16::from(requirement.approvals),
            ticket,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let code = match basis {
            RequestBasis::OutsideWindow => "POL-E007",
            RequestBasis::NoRule => "POL-E001",
        };
        let event = created_event(
            id,
            requester,
            account,
            r,
            functions,
            expires_at,
            code,
            requirement.approvals,
        );
        self.recorder
            .emit(self.with_reason(self.with_ticket(event, id, ticket), id, &r.reason));
        tracing::info!(
            event = "access_request.created",
            access_request = %id,
            user = %requester,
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
            r#"SELECT EXISTS (SELECT 1 FROM app_user u JOIN admin_permission r ON r.user_id = u.id
                              WHERE u.id = $1::text::uuid AND u.state = 'active'
                                AND r.permission = 'requests.answer') AS "holds!""#,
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
                      q.expires_at, q.approvals_required, q.ticket,
                      u.state = 'active' AS "active!"
               FROM access_request q JOIN app_user u ON u.id = q.requester_id
               WHERE q.id = $1::text::uuid
                 -- Unknown to who is limited to other accounts (ADR-0057).
                 AND EXISTS (SELECT 1 FROM admin_permission h
                              WHERE h.user_id = $2::text::uuid
                                AND h.permission = 'requests.answer'
                                AND (h.account_group_id IS NULL
                                     OR (h.account_group_id, q.account_id) IN (
                                         SELECT group_id, account_id FROM account_group_member)))
               FOR UPDATE OF q"#,
            id.to_string(),
            approver.to_string(),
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
            approvals_required: row.approvals_required,
            ticket: row.ticket,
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
    /// given. The last approval required creates the rule; an earlier one is
    /// recorded and leaves the request pending.
    ///
    /// Approvals of one request wait for each other (its row is locked).
    /// What the access requires is read again: more than at the creation
    /// raises the request, less changes nothing.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Refused`] (`APR-E001`, `-E003`, `-E006`, `-E007`,
    /// `-E009`, `-E011`, `-E013`, `-E015` to `-E018`),
    /// [`ApprovalError::Core`] (`CORE-E010` if the record cannot be written:
    /// no record, no approval).
    pub async fn approve(
        &self,
        approver: Uuid,
        id: Uuid,
        reason: Option<&str>,
        now: u64,
    ) -> Result<Approval, ApprovalError> {
        self.ask_at_approval(approver, id, now).await?;
        let mut tx = self.pool.begin().await?;
        let p = self.lock_pending(&mut tx, approver, id, now).await?;
        let counted = counted_approvers(&mut tx, approver, id).await?;
        let current = requirement_of(&mut tx, p.account).await?;
        if let Some(code) = self.check_ticket(current, p.ticket.as_deref()) {
            return refused(code);
        }
        let stored = crate::inventory::requirement(p.approvals_required, false);
        let required = stored.approvals.max(current.approvals);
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
                    // Whoever asks comes from the right network when they use
                    // it: the rule keeps it.
                    origin: Origin::Any,
                    now: valid_from,
                },
            )
            .await?;
        // Nor does it lift a limit on the files transferred: the rule keeps
        // that of the one it extends, in its window or not, and its network.
        let kept = match kept_terms(&mut tx, decision).await? {
            Ok(kept) => Kept {
                max_file_mib: kept.max_file_mib.filter(|_| {
                    !policy::functions(p.functions)
                        .intersection(ostena_policy::Functions::TRANSFER)
                        .is_empty()
                }),
                ..kept
            },
            Err(code) => return refused(code),
        };
        sqlx::query!(
            "INSERT INTO access_request_approval (request_id, requester_id, approver_id,
                                                  approved_at, reason)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5)",
            id.to_string(),
            p.requester.to_string(),
            approver.to_string(),
            i64_of(now),
            reason,
        )
        .execute(&mut *tx)
        .await?;
        let accepted = Accepted {
            id,
            request: &p,
            approver,
            reason,
            counted: &counted,
            required,
        };
        if counted.len() < usize::from(required) {
            return self.add(tx, &accepted).await;
        }
        self.grant(tx, &accepted, (valid_from, valid_until), &kept, now)
            .await
    }

    /// The fields shared by the records of an approval.
    fn approval_event(kind: EventKind, a: &Accepted<'_>) -> Event {
        let p = a.request;
        user_event(kind, Outcome::Success, a.approver)
            .uuid(field::ACCESS_REQUEST, a.id.to_bytes())
            .uuid(field::USER_ID, p.requester.to_bytes())
            .uuid(field::ACCOUNT_ID, p.account.to_bytes())
            .text(field::PROTOCOL, p.protocol.name())
            .text(field::FUNCTIONS, p.functions.label())
            .u64(field::APPROVALS, a.counted.len() as u64)
            .u64(field::APPROVALS_REQUIRED, u64::from(a.required))
    }

    /// Writes the record of an approval, last statement before the commit:
    /// no record, no approval.
    async fn seal_approval(
        &self,
        mut tx: Tx<'_>,
        event: Event,
        a: &Accepted<'_>,
    ) -> Result<(), ApprovalError> {
        let event = match a.reason {
            Some(reason) => self.with_reason(event, a.id, reason),
            None => event,
        };
        notify_audit(&mut tx).await?;
        let appended = audit::append(&mut tx, event).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        self.recorder.critical(&[appended]);
        Ok(())
    }

    /// An approval that leaves others to come: the request stays pending,
    /// raised to what is required now.
    async fn add(&self, mut tx: Tx<'_>, a: &Accepted<'_>) -> Result<Approval, ApprovalError> {
        let required = i16::from(a.required);
        if a.request.approvals_required < required {
            sqlx::query!(
                "UPDATE access_request SET approvals_required = $2 WHERE id = $1::text::uuid",
                a.id.to_string(),
                required,
            )
            .execute(&mut *tx)
            .await?;
        }
        let event = Self::approval_event(EventKind::AccessRequestApprovalAdded, a);
        self.seal_approval(tx, event, a).await?;
        let given = u8::try_from(a.counted.len()).unwrap_or(u8::MAX);
        tracing::info!(
            event = "access_request.approval_added",
            access_request = %a.id,
            approver = %a.approver,
            given,
            required = a.required,
        );
        Ok(Approval::Added {
            given,
            required: a.required,
        })
    }

    /// The last approval: creates the rule for `range` and closes the
    /// request.
    async fn grant(
        &self,
        mut tx: Tx<'_>,
        a: &Accepted<'_>,
        range: (u64, u64),
        kept: &Kept,
        now: u64,
    ) -> Result<Approval, ApprovalError> {
        let (id, p) = (a.id, a.request);
        let (valid_from, valid_until) = range;
        let rule = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
        let max_session_secs = p.duration_secs.clamp(60, 43_200);
        let actor = format!("user:{}", a.approver);
        sqlx::query!(
            "INSERT INTO access_rule (id, user_id, account_id, protocols, effect, functions,
                                      max_session_secs, valid_from, valid_until, created_by,
                                      request_id, max_file_mib, network_id)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, 'allow', $5, $6, $7,
                     $8, $9, $10::text::uuid, $11, $12::text::uuid)",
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
            kept.max_file_mib.map(|m| i32::from(m.get())),
            kept.network.as_ref().map(|(id, _)| id.to_string()),
        )
        .execute(&mut *tx)
        .await?;
        // The database counts the approvals again (migration 34).
        sqlx::query!(
            "UPDATE access_request SET state = 'approved', decided_by = $2::text::uuid,
                    decided_at = $3, decision_reason = $4,
                    approvals_required = GREATEST(approvals_required, $5)
             WHERE id = $1::text::uuid",
            id.to_string(),
            a.approver.to_string(),
            i64_of(now),
            a.reason,
            i16::from(a.required),
        )
        .execute(&mut *tx)
        .await?;
        let mut event = Self::approval_event(EventKind::AccessRequestApproved, a)
            .uuid(field::RULE_ID, rule.to_bytes())
            .u64(field::MAX_SESSION_SECS, u64::from(max_session_secs))
            .u64(field::VALID_FROM, valid_from)
            .u64(field::VALID_UNTIL, valid_until);
        event = crate::inventory::with_file_limit(event, kept.max_file_mib);
        if let Some((network, name)) = &kept.network {
            event = event
                .uuid(field::NETWORK_ID, network.to_bytes())
                .text(field::NETWORK, name.as_str());
        }
        let earlier: Vec<String> = a
            .counted
            .iter()
            .filter(|u| **u != a.approver)
            .map(ToString::to_string)
            .collect();
        if !earlier.is_empty() {
            event = event.text(field::EARLIER_APPROVERS, earlier.join(","));
        }
        self.seal_approval(tx, event, a).await?;
        tracing::info!(
            event = "access_request.approved",
            access_request = %id,
            approver = %a.approver,
            rule = %rule,
            approvals = a.counted.len(),
            valid_from,
            valid_until,
        );
        Ok(Approval::Granted(rule))
    }

    /// Denies the request `id` as `approver` at `now`, for `reason`: one
    /// denial ends it, whatever the approvals given, even by the same
    /// person.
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

    /// The pending requests that wait for `approver` at `now` (neither its
    /// own nor those it approved), most recent first.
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

/// The requests of `requester`, or the pending ones that wait for
/// `approver` at `now`, or every pending one when both are absent (administration).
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
                  q.approvals_required, q.ticket,
                  COALESCE(p.names, '{}') AS "approvers!",
                  COALESCE(p.times, '{}') AS "approved_at!",
                  COALESCE(p.reasons, '{}') AS "approval_reasons!: Vec<Option<String>>",
                  ar.valid_from AS "valid_from?", ar.valid_until AS "valid_until?"
           FROM access_request q
           JOIN app_user u ON u.id = q.requester_id
           JOIN target_account a ON a.id = q.account_id
           JOIN resource r ON r.id = a.resource_id
           LEFT JOIN app_user d ON d.id = q.decided_by
           LEFT JOIN access_rule ar ON ar.request_id = q.id
           LEFT JOIN LATERAL (
               SELECT array_agg(l.name ORDER BY l.approved_at, l.name) AS names,
                      array_agg(l.approved_at ORDER BY l.approved_at, l.name) AS times,
                      array_agg(l.reason ORDER BY l.approved_at, l.name) AS reasons
               FROM (SELECT w.name, v.approved_at, v.reason
                     FROM access_request_approval v JOIN app_user w ON w.id = v.approver_id
                     WHERE v.request_id = q.id
                       AND (q.state <> 'pending'
                            OR (w.state = 'active'
                                AND EXISTS (SELECT 1 FROM admin_permission x
                                            WHERE x.user_id = w.id
                                              AND x.permission = 'requests.answer')))
                     ORDER BY v.approved_at DESC, w.name LIMIT $6) l) p ON true
           WHERE $5::bool OR CASE WHEN $1::text IS NOT NULL THEN q.requester_id = $1::text::uuid
                      ELSE q.state = 'pending' AND q.expires_at > $3
                           AND ($2::text IS NULL
                                OR (q.requester_id <> $2::text::uuid
                                    AND EXISTS (SELECT 1 FROM admin_permission h
                                                WHERE h.user_id = $2::text::uuid
                                                  AND h.permission = 'requests.answer'
                                                  AND (h.account_group_id IS NULL
                                                       OR (h.account_group_id, q.account_id) IN (
                                                           SELECT group_id, account_id
                                                             FROM account_group_member)))
                                    AND NOT EXISTS (SELECT 1 FROM access_request_approval m
                                                    WHERE m.request_id = q.id
                                                      AND m.approver_id = $2::text::uuid)))
                 END
           ORDER BY q.created_at DESC, q.id
           LIMIT $4"#,
        requester.map(|u| u.to_string()),
        approver.map(|u| u.to_string()),
        i64_of(now),
        i64_of(MAX_LISTED_REQUESTS as u64),
        all,
        i64_of(MAX_LISTED_APPROVALS as u64),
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
                approvals_required: crate::inventory::requirement(r.approvals_required, false)
                    .approvals,
                approvals: r
                    .approvers
                    .into_iter()
                    .zip(r.approved_at)
                    .zip(r.approval_reasons)
                    .map(|((approver, at), reason)| RequestApproval {
                        approver,
                        approved_at: secs(at),
                        reason,
                    })
                    .collect(),
                ticket: r.ticket,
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
