//! A password of the vault shown to a person (ADR-0038, section 13): the
//! core side.
//!
//! The person must already be allowed to use the account: a request gives no
//! new right, it only lets them see the password of an account they may
//! open a session with. Someone else approves it, as an access request
//! (ADR-0039, the requirements of the account hold: two people, a ticket).
//! Then, once, the page of the person makes a key, the core signs an order
//! that names it, and the vault encrypts the password to that key. **The
//! core only carries the envelope: it cannot read it, and keeps no copy.**
//!
//! Recorded in the chain of the core on each side of the vault:
//! `checkout.ordered` before the order leaves, `checkout.shown` before the
//! envelope goes to the page, both granting; the vault writes
//! `secret.shown` in its own. The vault decides last: it allows it sheet by
//! sheet, spends each request once and changes the password soon after.

use std::collections::BTreeSet;
use std::pin::Pin;
use std::sync::Arc;

use hyper::StatusCode;
use ostena_audit::{Event, EventKind, Outcome, field};
use ostena_common::api::approval::{MAX_LISTED_APPROVALS, RequestApproval};
use ostena_common::api::checkout::{
    CheckoutItem, CheckoutState, MAX_LISTED_CHECKOUTS, MAX_REQUESTABLE, MAX_VAULT_ACCOUNTS,
    NewCheckout, RequestableAccount, RequestableList, VaultAccount, VaultAccountList,
    VaultAccountState, VaultAccountStatus,
};
use ostena_common::ticket::TicketFormat;
use ostena_crypto::p256::PUBLIC_KEY_LEN;
use ostena_grant::{Checkout as Order, Issuer, ResourceId, SignedCheckout, SubjectId};
use ostena_policy::{AccountId, Code, Decision, Protocol, Request, UserId};
use ostena_tunnel::Uuid;
use ostena_vault_proto::checkout::{
    AccountRef, AccountState, AccountStatus, CheckoutOrder, MAX_ACCOUNTS, MAX_APPROVERS,
};
use ostena_vault_proto::message::{Answer, Blob, Bytes, PeerRequest};
use ostena_vault_proto::{Id, LinkError};
use sqlx::PgPool;

use crate::approval::{decide_fresh, tag_reason, tag_ticket, user_event};
use crate::audit::{self, Recorder, Tx};
use crate::error::CoreError;
use crate::inventory::{Requirement, requirement, requirement_of};
use crate::policy::{self, Policies, id128};
use crate::store::{i64_of, notify_audit, truncate, uuid};
use crate::ticket_webhook::{Purpose, TicketAnswer, TicketQuestion, TicketWebhook};
use crate::transcripts::Transcripts;

/// Once approved, the password can be shown for this long.
pub const USABLE_SECS: u64 = 3_600;
/// Life of an order: the vault answers at once.
const ORDER_SECS: u64 = 30;
/// Most open requests of one person.
pub const MAX_OPEN: i64 = 10;
/// Most requests expired, or deleted, by one sweep.
const SWEEP_BATCH: i64 = 256;
/// What the ticket system reads as the protocol.
const TICKET_PROTOCOL: &str = "password";

/// Why a request, a decision or a display is refused: stable codes
/// (`CKO-E…`). The refusals of the vault keep their own (`VLT-E…`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckoutCode {
    /// Not enabled on this core (`core.vault.checkout`).
    Disabled,
    /// Unknown or disabled account or resource.
    UnknownAccount,
    /// A refusal applies to the account (`POL-E002`).
    Forbidden,
    /// No rule lets the person use the account now.
    NotAllowed,
    /// The secret of the account is not at the vault.
    NotAtVault,
    /// The person has an open request for this account.
    AlreadyOpen,
    /// The person has too many open requests.
    TooMany,
    /// The ticket number follows none of the formats of the core.
    BadTicket,
    /// A ticket is required.
    TicketRequired,
    /// The ticket system does not know the ticket for this request.
    TicketRefused,
    /// The ticket system did not answer.
    TicketUnavailable,
    /// Unknown request, or not one the caller may see.
    UnknownRequest,
    /// The approver is the person who asked.
    SelfDecision,
    /// The caller does not hold the role `policy`, or is not active.
    NotApprover,
    /// Already decided, given up or expired.
    NotPending,
    /// A refusal needs a reason.
    ReasonRequired,
    /// This person approved it already.
    AlreadyApproved,
    /// Not approved, no longer usable, or already shown.
    NotUsable,
    /// Approvals no longer count, or more are required now.
    ApprovalsMissing,
    /// The key of the page is not one.
    BadKey,
    /// The vault did not answer.
    VaultUnavailable,
    /// No access policy in place (`POL-E003`).
    Unavailable,
    /// The account is only used under the eyes of a supervisor (ADR-0045).
    Supervised,
}

impl CheckoutCode {
    /// Every code.
    pub const ALL: [Self; 23] = [
        Self::Disabled,
        Self::UnknownAccount,
        Self::Forbidden,
        Self::NotAllowed,
        Self::NotAtVault,
        Self::AlreadyOpen,
        Self::TooMany,
        Self::BadTicket,
        Self::TicketRequired,
        Self::TicketRefused,
        Self::TicketUnavailable,
        Self::UnknownRequest,
        Self::SelfDecision,
        Self::NotApprover,
        Self::NotPending,
        Self::ReasonRequired,
        Self::AlreadyApproved,
        Self::NotUsable,
        Self::ApprovalsMissing,
        Self::BadKey,
        Self::VaultUnavailable,
        Self::Unavailable,
        Self::Supervised,
    ];

    /// The code, e.g. `CKO-E001`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "CKO-E001",
            Self::UnknownAccount => "CKO-E002",
            Self::Forbidden => "CKO-E003",
            Self::NotAllowed => "CKO-E004",
            Self::NotAtVault => "CKO-E005",
            Self::AlreadyOpen => "CKO-E006",
            Self::TooMany => "CKO-E007",
            Self::BadTicket => "CKO-E008",
            Self::TicketRequired => "CKO-E009",
            Self::TicketRefused => "CKO-E010",
            Self::TicketUnavailable => "CKO-E011",
            Self::UnknownRequest => "CKO-E012",
            Self::SelfDecision => "CKO-E013",
            Self::NotApprover => "CKO-E014",
            Self::NotPending => "CKO-E015",
            Self::ReasonRequired => "CKO-E016",
            Self::AlreadyApproved => "CKO-E017",
            Self::NotUsable => "CKO-E018",
            Self::ApprovalsMissing => "CKO-E019",
            Self::BadKey => "CKO-E020",
            Self::VaultUnavailable => "CKO-E021",
            Self::Unavailable => "CKO-E022",
            Self::Supervised => "CKO-E023",
        }
    }

    /// Its HTTP status.
    pub const fn status(self) -> StatusCode {
        match self {
            Self::UnknownAccount | Self::UnknownRequest => StatusCode::NOT_FOUND,
            Self::Disabled
            | Self::Forbidden
            | Self::Supervised
            | Self::NotAllowed
            | Self::TicketRefused
            | Self::SelfDecision
            | Self::NotApprover => StatusCode::FORBIDDEN,
            Self::NotAtVault
            | Self::AlreadyOpen
            | Self::NotPending
            | Self::AlreadyApproved
            | Self::NotUsable
            | Self::ApprovalsMissing => StatusCode::CONFLICT,
            Self::TooMany => StatusCode::TOO_MANY_REQUESTS,
            Self::BadTicket | Self::TicketRequired | Self::ReasonRequired | Self::BadKey => {
                StatusCode::BAD_REQUEST
            }
            Self::TicketUnavailable | Self::VaultUnavailable | Self::Unavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }
    }

    /// Its message, for the user.
    pub const fn message(self) -> &'static str {
        match self {
            Self::Disabled => "l'affichage des mots de passe n'est pas activé sur ce bastion",
            Self::UnknownAccount => "compte ou ressource inconnu",
            Self::Forbidden => "une interdiction s'applique à ce compte",
            Self::NotAllowed => "aucune règle ne vous donne accès à ce compte en ce moment",
            Self::NotAtVault => "le secret de ce compte n'est pas au coffre",
            Self::AlreadyOpen => "vous avez déjà une demande en cours pour ce compte",
            Self::TooMany => "trop de demandes en cours",
            Self::BadTicket => "numéro de ticket hors des formats admis",
            Self::TicketRequired => "un numéro de ticket est exigé pour ce compte",
            Self::TicketRefused => "le système de tickets refuse ce ticket pour cette demande",
            Self::TicketUnavailable => "le système de tickets ne répond pas : réessayez",
            Self::UnknownRequest => "demande inconnue",
            Self::SelfDecision => "personne n'approuve sa propre demande",
            Self::NotApprover => "décision réservée au rôle policy",
            Self::NotPending => "demande déjà décidée, annulée ou expirée",
            Self::ReasonRequired => "un refus demande un motif",
            Self::AlreadyApproved => "vous avez déjà approuvé cette demande",
            Self::NotUsable => "demande non approuvée, expirée ou déjà utilisée",
            Self::ApprovalsMissing => "il manque des approbations valables : refaites une demande",
            Self::BadKey => "clé de la page invalide",
            Self::VaultUnavailable => "le coffre ne répond pas : réessayez",
            Self::Unavailable => "décision d'accès indisponible",
            Self::Supervised => {
                "ce compte ne s'utilise que sous la surveillance d'un superviseur : son mot de passe ne s'affiche pas"
            }
        }
    }
}

/// A refusal, by the core or by the vault, or a failure of the store.
#[derive(Debug, thiserror::Error)]
pub enum CheckoutError {
    /// Refused by the core, with its code.
    #[error("[{}] {}", .0.as_str(), .0.message())]
    Refused(CheckoutCode),
    /// Refused by the vault.
    #[error("[{code}] {message}")]
    Vault {
        /// Its code, `VLT-E…`.
        code: String,
        /// Its explanation.
        message: String,
    },
    /// The database, or the audit chain.
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl From<sqlx::Error> for CheckoutError {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

impl CheckoutError {
    fn code(&self) -> Option<&str> {
        match self {
            Self::Refused(code) => Some(code.as_str()),
            Self::Vault { code, .. } => Some(code),
            Self::Core(_) => None,
        }
    }
}

fn refused<T>(code: CheckoutCode) -> Result<T, CheckoutError> {
    Err(CheckoutError::Refused(code))
}

fn secs(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn id_of(id: Uuid) -> Id {
    Id::from_bytes(id.to_bytes())
}

/// The answer of the vault to one request.
pub type VaultAnswer = Pin<Box<dyn Future<Output = Result<Answer, LinkError>> + Send>>;
/// The way to the vault ([`crate::vault_link::Relay`]).
pub type Door = Arc<dyn Fn(PeerRequest) -> VaultAnswer + Send + Sync>;

/// A password, encrypted by the vault to the page that asked.
#[derive(Clone, PartialEq, Eq)]
pub struct Shown {
    /// The sheet of the vault.
    pub sheet: Id,
    /// The version shown.
    pub version: u32,
    /// When the vault changes it, Unix seconds.
    pub rotates_at: u64,
    /// The envelope: unreadable here.
    pub envelope: Vec<u8>,
}

impl std::fmt::Debug for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shown")
            .field("sheet", &self.sheet)
            .field("version", &self.version)
            .field("rotates_at", &self.rotates_at)
            .finish_non_exhaustive()
    }
}

/// What the requests are decided with.
#[derive(Clone)]
pub struct Settings {
    /// Passwords can be shown (`core.vault.checkout`).
    pub enabled: bool,
    /// Life of a request nobody decides, seconds.
    pub ttl_secs: u64,
    /// The ended requests are kept this long, seconds.
    pub keep_secs: u64,
    /// The formats of the ticket numbers.
    pub tickets: Vec<TicketFormat>,
    /// The ticket system, if any.
    pub webhook: Option<Arc<TicketWebhook>>,
}

/// The accounts of the vault, and the display of their passwords.
pub struct Checkouts {
    pool: PgPool,
    recorder: Arc<Recorder>,
    policies: Arc<Policies>,
    /// The command key of the transcripts, for the keyed hashes.
    tagger: Option<Arc<Transcripts>>,
    issuer: Arc<Issuer>,
    vault: Door,
    settings: Settings,
}

impl std::fmt::Debug for Checkouts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checkouts")
            .field("enabled", &self.settings.enabled)
            .finish_non_exhaustive()
    }
}

/// A request, its row locked.
struct Open {
    person: Uuid,
    account: Uuid,
    state: CheckoutState,
    expires_at: u64,
    approvals_required: i16,
    ticket: Option<String>,
    active: bool,
}

async fn lock(tx: &mut Tx<'_>, id: Uuid) -> Result<Open, CheckoutError> {
    let Some(row) = sqlx::query!(
        r#"SELECT c.user_id::text AS "person!", c.account_id::text AS "account!", c.state,
                  c.expires_at, c.approvals_required, c.ticket, u.state = 'active' AS "active!"
             FROM password_checkout c JOIN app_user u ON u.id = c.user_id
            WHERE c.id = $1::text::uuid FOR UPDATE OF c"#,
        id.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?
    else {
        return refused(CheckoutCode::UnknownRequest);
    };
    Ok(Open {
        person: uuid(&row.person)?,
        account: uuid(&row.account)?,
        state: CheckoutState::parse(&row.state).unwrap_or(CheckoutState::Expired),
        expires_at: secs(row.expires_at),
        approvals_required: row.approvals_required,
        ticket: row.ticket,
        active: row.active,
    })
}

/// The approvers of `id` who still may approve, oldest first; their rows
/// are locked, so that a change of role waits.
async fn counted(tx: &mut Tx<'_>, id: Uuid) -> Result<Vec<Uuid>, CheckoutError> {
    sqlx::query!(
        "SELECT 1 AS one FROM app_user
          WHERE id IN (SELECT approver_id FROM password_checkout_approval
                        WHERE checkout_id = $1::text::uuid)
          ORDER BY id FOR NO KEY UPDATE",
        id.to_string(),
    )
    .fetch_all(&mut **tx)
    .await?;
    let people = sqlx::query_scalar!(
        r#"SELECT a.approver_id::text AS "id!" FROM password_checkout_approval a
             JOIN app_user u ON u.id = a.approver_id AND u.state = 'active'
             JOIN admin_permission r ON r.user_id = u.id AND r.permission = 'passwords.approve'
            WHERE a.checkout_id = $1::text::uuid ORDER BY a.approved_at, u.id"#,
        id.to_string(),
    )
    .fetch_all(&mut **tx)
    .await?;
    Ok(people
        .iter()
        .map(|p| uuid(p))
        .collect::<Result<Vec<_>, _>>()?)
}

async fn holds_policy(tx: &mut Tx<'_>, person: Uuid) -> Result<bool, CheckoutError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM app_user u JOIN admin_permission r ON r.user_id = u.id
                          WHERE u.id = $1::text::uuid AND u.state = 'active'
                            AND r.permission = 'passwords.approve') AS "holds!""#,
        person.to_string(),
    )
    .fetch_one(&mut **tx)
    .await?)
}

/// The account `id` as the vault and the person name it.
struct Target {
    resource: Uuid,
    resource_name: String,
    account: String,
}

/// The account `id`, if it is in use and its secret is at the vault.
async fn target(tx: &mut Tx<'_>, id: Uuid) -> Result<Target, CheckoutError> {
    let Some(row) = sqlx::query!(
        r#"SELECT r.id::text AS "resource!", r.name AS resource_name, a.name AS account,
                  a.secret_source = 'vault' AS "vault!"
             FROM target_account a JOIN resource r ON r.id = a.resource_id
            WHERE a.id = $1::text::uuid AND a.disabled_at IS NULL AND r.disabled_at IS NULL"#,
        id.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?
    else {
        return refused(CheckoutCode::UnknownAccount);
    };
    if !row.vault {
        return refused(CheckoutCode::NotAtVault);
    }
    Ok(Target {
        resource: uuid(&row.resource)?,
        resource_name: row.resource_name,
        account: row.account,
    })
}

/// Writes the granting record of a change, last statement before the
/// commit: no record, no change.
async fn seal(mut tx: Tx<'_>, event: Event) -> Result<audit::Appended, CoreError> {
    notify_audit(&mut tx).await?;
    let appended = audit::append(&mut tx, event).await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
    Ok(appended)
}

fn about(kind: EventKind, outcome: Outcome, by: Uuid, id: Uuid, person: Uuid) -> Event {
    user_event(kind, outcome, by)
        .uuid(field::CHECKOUT, id.to_bytes())
        .uuid(field::USER_ID, person.to_bytes())
}

fn named(event: Event, account: Uuid, target: &Target) -> Event {
    event
        .uuid(field::ACCOUNT_ID, account.to_bytes())
        .text(field::RESOURCE, target.resource_name.as_str())
        .text(field::ACCOUNT, target.account.as_str())
}

/// The order as the vault reads it.
fn on_the_wire(signed: &SignedCheckout) -> CheckoutOrder {
    let order = &signed.order;
    CheckoutOrder {
        request: Id::from_bytes(order.request),
        person: Id::from_bytes(order.person.to_bytes()),
        approvers: order
            .approvers
            .iter()
            .map(|a| Id::from_bytes(a.to_bytes()))
            .collect(),
        resource: Id::from_bytes(order.resource.to_bytes()),
        account: order.account.clone(),
        page_key: Bytes(order.page_key),
        issued_at: order.issued_at,
        expires_at: order.expires_at,
        kid: Bytes(signed.kid.to_bytes()),
        signature: Blob(signed.signature.clone()),
    }
}

fn state_of(state: &AccountState) -> VaultAccountState {
    VaultAccountState {
        status: match state.status {
            AccountStatus::Absent => VaultAccountStatus::Absent,
            AccountStatus::Altered => VaultAccountStatus::Altered,
            AccountStatus::Ready => VaultAccountStatus::Ready,
            AccountStatus::Rotating => VaultAccountStatus::Rotating,
            AccountStatus::Incident => VaultAccountStatus::Incident,
        },
        certificate: state.certificate,
        rotation: state.rotation,
        changed_at: state.changed_at,
        every_days: state.every_days,
        failures: state.failures,
        shown_for_mins: state.shown_for_mins,
        rotates_at: state.rotates_at,
    }
}

/// An account of the vault, named.
struct Kept {
    id: Uuid,
    resource: Uuid,
    resource_name: String,
    display_name: Option<String>,
    account: String,
}

impl Checkouts {
    /// The accounts in `pool`, decided against `policies`; the orders are
    /// signed by `issuer` and carried by `vault`.
    pub fn new(
        pool: PgPool,
        recorder: Arc<Recorder>,
        policies: Arc<Policies>,
        tagger: Option<Arc<Transcripts>>,
        issuer: Arc<Issuer>,
        vault: Door,
        settings: Settings,
    ) -> Self {
        Self {
            pool,
            recorder,
            policies,
            tagger,
            issuer,
            vault,
            settings,
        }
    }

    /// Passwords can be shown on this core.
    pub fn enabled(&self) -> bool {
        self.settings.enabled
    }

    /// The person may use `account` now, by one protocol at least, and no
    /// refusal applies to any.
    async fn entitled(
        &self,
        tx: &mut Tx<'_>,
        person: Uuid,
        account: Uuid,
        now: u64,
    ) -> Result<(), CheckoutError> {
        let mut allowed = false;
        for protocol in Protocol::ALL {
            let request = Request {
                user: UserId(id128(person)),
                account: AccountId(id128(account)),
                protocol,
                wanted: ostena_policy::Functions::NONE,
                wanted_file_mib: 0,
                now,
            };
            match decide_fresh(&self.policies, &self.pool, tx, &request).await? {
                Some(Decision::Allow(_)) => allowed = true,
                Some(Decision::Deny(d)) => match d.code {
                    Code::DeniedByRule => return refused(CheckoutCode::Forbidden),
                    Code::NoRule | Code::OutsideWindow => {}
                    _ => return refused(CheckoutCode::Unavailable),
                },
                None => return refused(CheckoutCode::Unavailable),
            }
        }
        if !allowed {
            return refused(CheckoutCode::NotAllowed);
        }
        // Known by the person, the password would open sessions nobody
        // watches (ADR-0045, section 7).
        if crate::inventory::supervision_required(tx, account).await? {
            return refused(CheckoutCode::Supervised);
        }
        Ok(())
    }

    fn check_ticket(needed: Requirement, ticket: Option<&str>) -> Result<(), CheckoutError> {
        if needed.ticket && ticket.is_none() {
            return refused(CheckoutCode::TicketRequired);
        }
        Ok(())
    }

    /// Asks the ticket system, if there is one, without any transaction.
    async fn ask_ticket(
        &self,
        (purpose, ticket): (Purpose, Option<&str>),
        target: &Target,
        person: Uuid,
        now: u64,
    ) -> Result<(), CheckoutError> {
        let (Some(webhook), Some(ticket)) = (&self.settings.webhook, ticket) else {
            return Ok(());
        };
        let requester = sqlx::query_scalar!(
            "SELECT name FROM app_user WHERE id = $1::text::uuid",
            person.to_string(),
        )
        .fetch_one(&self.pool)
        .await?;
        let question = TicketQuestion {
            ticket,
            purpose,
            resource: &target.resource_name,
            account: &target.account,
            protocol: TICKET_PROTOCOL,
            requester: &requester,
        };
        match webhook.check(&question, now, None).await {
            TicketAnswer::Valid => Ok(()),
            TicketAnswer::Refused => refused(CheckoutCode::TicketRefused),
            TicketAnswer::Unavailable => refused(CheckoutCode::TicketUnavailable),
        }
    }

    /// Records a refusal, at best.
    fn note_refusal(&self, by: Uuid, id: Option<Uuid>, target: Option<(&str, &str)>, code: &str) {
        let mut event = user_event(EventKind::CheckoutRefused, Outcome::Refused, by)
            .uuid(field::USER_ID, by.to_bytes())
            .text(field::CODE, code);
        if let Some(id) = id {
            event = event.uuid(field::CHECKOUT, id.to_bytes());
        }
        if let Some((resource, account)) = target {
            event = event
                .text(field::RESOURCE, resource)
                .text(field::ACCOUNT, account);
        }
        self.recorder.emit(event);
    }

    /// Asks to see the password of an account, for `person`, whose
    /// authentication is fresh (checked by the caller).
    ///
    /// # Errors
    ///
    /// [`CheckoutError`]; a refusal is recorded.
    pub async fn create(
        &self,
        person: Uuid,
        r: &NewCheckout,
        now: u64,
    ) -> Result<Uuid, CheckoutError> {
        let result = self.try_create(person, r, now).await;
        if let Some(code) = result.as_ref().err().and_then(CheckoutError::code) {
            self.note_refusal(person, None, Some((&r.resource, &r.account)), code);
        }
        result
    }

    /// What a request for `r` must meet.
    async fn admit(
        &self,
        tx: &mut Tx<'_>,
        person: Uuid,
        r: &NewCheckout,
        now: u64,
    ) -> Result<(Uuid, Target, Requirement), CheckoutError> {
        let Some(account) = sqlx::query_scalar!(
            r#"SELECT a.id::text AS "id!" FROM target_account a
                 JOIN resource r ON r.id = a.resource_id WHERE r.name = $1 AND a.name = $2"#,
            r.resource,
            r.account,
        )
        .fetch_optional(&mut **tx)
        .await?
        else {
            return refused(CheckoutCode::UnknownAccount);
        };
        let account = uuid(&account)?;
        // Whether it is allowed first: what the vault keeps is told to who
        // may use it only.
        self.entitled(tx, person, account, now).await?;
        let target = target(tx, account).await?;
        let needed = requirement_of(tx, account).await?;
        Self::check_ticket(needed, r.ticket.as_deref())?;
        Ok((account, target, needed))
    }

    async fn try_create(
        &self,
        person: Uuid,
        r: &NewCheckout,
        now: u64,
    ) -> Result<Uuid, CheckoutError> {
        if !self.settings.enabled {
            return refused(CheckoutCode::Disabled);
        }
        let ticket = r.ticket.as_deref();
        if ticket.is_some_and(|t| !self.settings.tickets.iter().any(|f| f.accepts(t))) {
            return refused(CheckoutCode::BadTicket);
        }
        if ticket.is_some() && self.settings.webhook.is_some() {
            let mut tx = self.pool.begin().await?;
            let (_, target, _) = self.admit(&mut tx, person, r, now).await?;
            tx.rollback().await?;
            self.ask_ticket((Purpose::Request, ticket), &target, person, now)
                .await?;
        }
        let mut tx = self.pool.begin().await?;
        let (account, target, needed) = self.admit(&mut tx, person, r, now).await?;
        // One request of a person at a time: counted, then inserted.
        sqlx::query!(
            "SELECT 1 AS one FROM app_user WHERE id = $1::text::uuid FOR UPDATE",
            person.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?;
        let open = sqlx::query!(
            r#"SELECT count(*) AS "all!",
                      count(*) FILTER (WHERE account_id = $2::text::uuid) AS "same!"
                 FROM password_checkout
                WHERE user_id = $1::text::uuid AND state IN ('pending', 'approved')
                  AND expires_at > $3"#,
            person.to_string(),
            account.to_string(),
            i64_of(now),
        )
        .fetch_one(&mut *tx)
        .await?;
        if open.same > 0 {
            return refused(CheckoutCode::AlreadyOpen);
        }
        if open.all >= MAX_OPEN {
            return refused(CheckoutCode::TooMany);
        }
        // One past its time, not swept yet, would hold the place.
        sqlx::query!(
            "UPDATE password_checkout SET state = 'expired', ended_at = $3
              WHERE user_id = $1::text::uuid AND account_id = $2::text::uuid
                AND state IN ('pending', 'approved')",
            person.to_string(),
            account.to_string(),
            i64_of(now),
        )
        .execute(&mut *tx)
        .await?;
        let id = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
        let expires_at = now.saturating_add(self.settings.ttl_secs);
        sqlx::query!(
            "INSERT INTO password_checkout (id, user_id, account_id, reason, ticket,
                                            approvals_required, created_at, expires_at)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5, $6, $7, $8)",
            id.to_string(),
            person.to_string(),
            account.to_string(),
            r.reason,
            ticket,
            i16::from(needed.approvals),
            i64_of(now),
            i64_of(expires_at),
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        let event = about(
            EventKind::CheckoutCreated,
            Outcome::Success,
            person,
            id,
            person,
        );
        let event = named(event, account, &target)
            .u64(field::EXPIRES_AT, expires_at)
            .u64(field::APPROVALS_REQUIRED, u64::from(needed.approvals));
        let event = tag_ticket(self.tagger.as_deref(), event, id, ticket);
        self.recorder
            .emit(tag_reason(self.tagger.as_deref(), event, id, &r.reason));
        tracing::info!(event = "checkout.created", checkout = %id, user = %person);
        Ok(id)
    }

    /// Gives up the request `id` of `person`.
    ///
    /// # Errors
    ///
    /// [`CheckoutError`].
    pub async fn cancel(&self, person: Uuid, id: Uuid, now: u64) -> Result<(), CheckoutError> {
        let mut tx = self.pool.begin().await?;
        let open = lock(&mut tx, id).await?;
        if open.person != person {
            return refused(CheckoutCode::UnknownRequest);
        }
        if !matches!(open.state, CheckoutState::Pending | CheckoutState::Approved)
            || open.expires_at <= now
        {
            return refused(CheckoutCode::NotPending);
        }
        sqlx::query!(
            "UPDATE password_checkout SET state = 'cancelled', ended_at = $2
              WHERE id = $1::text::uuid",
            id.to_string(),
            i64_of(now),
        )
        .execute(&mut *tx)
        .await?;
        let event = about(
            EventKind::CheckoutCancelled,
            Outcome::Success,
            person,
            id,
            person,
        )
        .uuid(field::ACCOUNT_ID, open.account.to_bytes());
        notify_audit(&mut tx).await?;
        audit::append_protective(&mut tx, event).await;
        tx.commit().await?;
        Ok(())
    }

    /// The pending request `id`, that `approver` may decide.
    async fn decidable(
        tx: &mut Tx<'_>,
        approver: Uuid,
        id: Uuid,
        now: u64,
    ) -> Result<Open, CheckoutError> {
        if !holds_policy(tx, approver).await? {
            return refused(CheckoutCode::NotApprover);
        }
        let open = lock(tx, id).await?;
        if open.person == approver {
            return refused(CheckoutCode::SelfDecision);
        }
        if open.state != CheckoutState::Pending || open.expires_at <= now || !open.active {
            return refused(CheckoutCode::NotPending);
        }
        Ok(open)
    }

    /// Approves the request `id`, as `approver`, whose authentication is
    /// fresh. Returns whether it was the last approval needed.
    ///
    /// # Errors
    ///
    /// [`CheckoutError`] (`CORE-E010` if the record cannot be written: no
    /// record, no approval).
    pub async fn approve(
        &self,
        approver: Uuid,
        id: Uuid,
        reason: Option<&str>,
        now: u64,
    ) -> Result<bool, CheckoutError> {
        if !self.settings.enabled {
            return refused(CheckoutCode::Disabled);
        }
        if self.settings.webhook.is_some() {
            let mut tx = self.pool.begin().await?;
            let open = Self::decidable(&mut tx, approver, id, now).await?;
            let target = target(&mut tx, open.account).await?;
            tx.rollback().await?;
            let about = (Purpose::Approval, open.ticket.as_deref());
            self.ask_ticket(about, &target, open.person, now).await?;
        }
        let mut tx = self.pool.begin().await?;
        let open = Self::decidable(&mut tx, approver, id, now).await?;
        let target = target(&mut tx, open.account).await?;
        // An approval gives no right: the person must still have it.
        self.entitled(&mut tx, open.person, open.account, now)
            .await?;
        let current = requirement_of(&mut tx, open.account).await?;
        Self::check_ticket(current, open.ticket.as_deref())?;
        let added = sqlx::query!(
            "INSERT INTO password_checkout_approval (checkout_id, user_id, approver_id,
                                                     approved_at, reason)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5)
             ON CONFLICT DO NOTHING",
            id.to_string(),
            open.person.to_string(),
            approver.to_string(),
            i64_of(now),
            reason,
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if added == 0 {
            return refused(CheckoutCode::AlreadyApproved);
        }
        let given = counted(&mut tx, id).await?;
        if !given.contains(&approver) {
            return refused(CheckoutCode::NotApprover);
        }
        let needed = requirement(open.approvals_required, false)
            .approvals
            .max(current.approvals);
        let done = given.len() >= usize::from(needed);
        let (state, expires_at) = if done {
            (CheckoutState::Approved, now.saturating_add(USABLE_SECS))
        } else {
            (CheckoutState::Pending, open.expires_at)
        };
        sqlx::query!(
            "UPDATE password_checkout SET state = $2, expires_at = $3, approvals_required = $4
              WHERE id = $1::text::uuid",
            id.to_string(),
            state.as_str(),
            i64_of(expires_at),
            i16::from(needed),
        )
        .execute(&mut *tx)
        .await?;
        let kind = if done {
            EventKind::CheckoutApproved
        } else {
            EventKind::CheckoutApprovalAdded
        };
        let event = about(kind, Outcome::Success, approver, id, open.person);
        let mut event = named(event, open.account, &target)
            .u64(field::APPROVALS, given.len() as u64)
            .u64(field::APPROVALS_REQUIRED, u64::from(needed))
            .u64(field::EXPIRES_AT, expires_at);
        if let Some(reason) = reason {
            event = tag_reason(self.tagger.as_deref(), event, id, reason);
        }
        let appended = seal(tx, event).await?;
        self.recorder.critical(&[appended]);
        tracing::info!(event = "checkout.approved", checkout = %id, approver = %approver,
                       given = given.len(), needed);
        Ok(done)
    }

    /// Refuses the request `id`, as `approver`.
    ///
    /// # Errors
    ///
    /// [`CheckoutError`].
    pub async fn deny(
        &self,
        approver: Uuid,
        id: Uuid,
        reason: Option<&str>,
        now: u64,
    ) -> Result<(), CheckoutError> {
        let Some(reason) = reason else {
            return refused(CheckoutCode::ReasonRequired);
        };
        let mut tx = self.pool.begin().await?;
        let open = Self::decidable(&mut tx, approver, id, now).await?;
        sqlx::query!(
            "UPDATE password_checkout SET state = 'denied', denied_by = $2::text::uuid,
                    denial_reason = $3, ended_at = $4
              WHERE id = $1::text::uuid",
            id.to_string(),
            approver.to_string(),
            reason,
            i64_of(now),
        )
        .execute(&mut *tx)
        .await?;
        let event = about(
            EventKind::CheckoutDenied,
            Outcome::Failure,
            approver,
            id,
            open.person,
        )
        .uuid(field::ACCOUNT_ID, open.account.to_bytes());
        notify_audit(&mut tx).await?;
        // Gives nothing: written at best.
        let event = tag_reason(self.tagger.as_deref(), event, id, reason);
        audit::append_protective(&mut tx, event).await;
        tx.commit().await?;
        Ok(())
    }

    /// Shows the password of the approved request `id` to `person`, whose
    /// authentication is very recent: encrypted by the vault to `page_key`,
    /// that the page made for this display. Once: if the answer is lost,
    /// the vault does not give it again, and changes the password anyway.
    ///
    /// # Errors
    ///
    /// [`CheckoutError`]; a refusal is recorded. When the vault did not
    /// answer, the request can still be used.
    pub async fn show(
        &self,
        person: Uuid,
        id: Uuid,
        page_key: [u8; PUBLIC_KEY_LEN],
        now: u64,
    ) -> Result<Shown, CheckoutError> {
        let result = self.try_show(person, id, page_key, now).await;
        if let Some(code) = result.as_ref().err().and_then(CheckoutError::code) {
            self.note_refusal(person, Some(id), None, code);
        }
        result
    }

    async fn try_show(
        &self,
        person: Uuid,
        id: Uuid,
        page_key: [u8; PUBLIC_KEY_LEN],
        now: u64,
    ) -> Result<Shown, CheckoutError> {
        let (order, account, target) = self.order(person, id, page_key, now).await?;
        let approvers = order.approvers.len();
        let signed = self
            .issuer
            .sign_checkout(order)
            .map_err(|e| CoreError::Keys(e.to_string()))?;
        let request = PeerRequest::Checkout {
            order: on_the_wire(&signed),
        };
        let shown = match self.ask(request).await? {
            Answer::Shown {
                secret,
                version,
                rotates_at,
                envelope,
            } => Shown {
                sheet: secret,
                version,
                rotates_at,
                envelope: envelope.0,
            },
            _ => return refused(CheckoutCode::VaultUnavailable),
        };
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query!(
            "UPDATE password_checkout
                SET state = 'shown', ended_at = $2, sheet_id = $3::text::uuid,
                    sheet_version = $4, rotates_at = $5
              WHERE id = $1::text::uuid AND state = 'approved'",
            id.to_string(),
            i64_of(now),
            shown.sheet.to_string(),
            i32::try_from(shown.version).unwrap_or(i32::MAX),
            i64_of(shown.rotates_at),
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated == 0 {
            // Given up while the vault answered.
            return refused(CheckoutCode::NotUsable);
        }
        let event = about(
            EventKind::CheckoutShown,
            Outcome::Success,
            person,
            id,
            person,
        );
        let event = named(event, account, &target)
            .u64(field::APPROVALS, approvers as u64)
            .uuid(field::SHEET_ID, shown.sheet.to_bytes())
            .u64(field::SHEET_VERSION, shown.version.into())
            .u64(field::VALID_UNTIL, shown.rotates_at);
        let appended = seal(tx, event).await?;
        self.recorder.critical(&[appended]);
        tracing::warn!(event = "checkout.shown", checkout = %id, user = %person,
                       rotates_at = shown.rotates_at,
                       "mot de passe du coffre affiché à une personne");
        Ok(shown)
    }

    /// Checks the request again, records `checkout.ordered`, and returns
    /// the order to sign.
    async fn order(
        &self,
        person: Uuid,
        id: Uuid,
        page_key: [u8; PUBLIC_KEY_LEN],
        now: u64,
    ) -> Result<(Order, Uuid, Target), CheckoutError> {
        if !self.settings.enabled {
            return refused(CheckoutCode::Disabled);
        }
        if ostena_crypto::browser_envelope::PageKey::from_bytes(&page_key).is_err() {
            return refused(CheckoutCode::BadKey);
        }
        let mut tx = self.pool.begin().await?;
        let open = lock(&mut tx, id).await?;
        if open.person != person {
            return refused(CheckoutCode::UnknownRequest);
        }
        if open.state != CheckoutState::Approved || open.expires_at <= now || !open.active {
            return refused(CheckoutCode::NotUsable);
        }
        let target = target(&mut tx, open.account).await?;
        self.entitled(&mut tx, person, open.account, now).await?;
        let mut approvers = counted(&mut tx, id).await?;
        let needed = requirement(open.approvals_required, false)
            .approvals
            .max(requirement_of(&mut tx, open.account).await?.approvals);
        if approvers.len() < usize::from(needed) {
            return refused(CheckoutCode::ApprovalsMissing);
        }
        approvers.truncate(MAX_APPROVERS);
        sqlx::query!(
            "UPDATE password_checkout SET ordered_at = $2 WHERE id = $1::text::uuid",
            id.to_string(),
            i64_of(now),
        )
        .execute(&mut *tx)
        .await?;
        let names: Vec<String> = approvers.iter().map(ToString::to_string).collect();
        let event = about(
            EventKind::CheckoutOrdered,
            Outcome::Success,
            person,
            id,
            person,
        );
        let event = named(event, open.account, &target).text(field::APPROVERS, names.join(","));
        let appended = seal(tx, event).await?;
        self.recorder.critical(&[appended]);
        let order = Order {
            request: id.to_bytes(),
            person: SubjectId::from_bytes(person.to_bytes()),
            approvers: approvers
                .iter()
                .map(|a| SubjectId::from_bytes(a.to_bytes()))
                .collect(),
            resource: ResourceId::from_bytes(target.resource.to_bytes()),
            account: target.account.clone(),
            page_key,
            issued_at: now,
            expires_at: now.saturating_add(ORDER_SECS),
        };
        Ok((order, open.account, target))
    }

    async fn ask(&self, request: PeerRequest) -> Result<Answer, CheckoutError> {
        let (code, message) = match (self.vault)(request).await {
            Ok(Answer::Refused { code, message }) | Err(LinkError::Refused { code, message }) => {
                (code, message)
            }
            Ok(answer) => return Ok(answer),
            Err(LinkError::Sealed) => ("VLT-E001".into(), "coffre scellé".into()),
            Err(e) => {
                tracing::warn!(event = "checkout.vault_unavailable", code = e.code(), "{e}");
                return refused(CheckoutCode::VaultUnavailable);
            }
        };
        // Shown as it is: nothing but a code of the vault.
        let known = code
            .strip_prefix("VLT-E")
            .is_some_and(|n| n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()));
        if !known {
            return refused(CheckoutCode::VaultUnavailable);
        }
        Err(CheckoutError::Vault {
            code,
            message: truncate(&message),
        })
    }

    /// What the vault says of `accounts`, in the same order.
    async fn states(&self, accounts: &[Kept]) -> Result<Vec<AccountState>, CheckoutError> {
        let mut all = Vec::with_capacity(accounts.len());
        for batch in accounts.chunks(MAX_ACCOUNTS) {
            let accounts = batch
                .iter()
                .map(|k| AccountRef {
                    resource: id_of(k.resource),
                    account: k.account.clone(),
                })
                .collect();
            match self.ask(PeerRequest::Accounts { accounts }).await? {
                Answer::Accounts { states } if states.len() == batch.len() => all.extend(states),
                _ => return refused(CheckoutCode::VaultUnavailable),
            }
        }
        Ok(all)
    }

    /// The accounts of the vault among `only`, or all, by name.
    async fn kept(&self, only: Option<&[String]>, limit: usize) -> Result<Vec<Kept>, CoreError> {
        sqlx::query!(
            r#"SELECT a.id::text AS "id!", r.id::text AS "resource!", r.name AS resource_name,
                      r.display_name, a.name AS account
                 FROM target_account a JOIN resource r ON r.id = a.resource_id
                WHERE a.secret_source = 'vault' AND a.disabled_at IS NULL
                  AND r.disabled_at IS NULL
                  AND ($1::text[] IS NULL OR a.id = ANY($1::text[]::uuid[]))
                ORDER BY r.name, a.name LIMIT $2"#,
            only,
            i64_of(limit as u64),
        )
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .map(|r| {
            Ok(Kept {
                id: uuid(&r.id)?,
                resource: uuid(&r.resource)?,
                resource_name: r.resource_name,
                display_name: r.display_name,
                account: r.account,
            })
        })
        .collect()
    }

    /// The accounts of the vault and where they stand, for the role
    /// `admin`. Without an answer of the vault, their names alone.
    ///
    /// # Errors
    ///
    /// [`CoreError`].
    pub async fn accounts(&self) -> Result<VaultAccountList, CoreError> {
        let mut kept = self.kept(None, MAX_VAULT_ACCOUNTS + 1).await?;
        let truncated = kept.len() > MAX_VAULT_ACCOUNTS;
        kept.truncate(MAX_VAULT_ACCOUNTS);
        let (states, unavailable) = match self.states(&kept).await {
            Ok(states) => (states.iter().map(|s| Some(state_of(s))).collect(), None),
            Err(CheckoutError::Core(e)) => return Err(e),
            Err(e) => (vec![None; kept.len()], e.code().map(str::to_owned)),
        };
        Ok(VaultAccountList {
            configured: true,
            unavailable,
            accounts: kept
                .into_iter()
                .zip(states)
                .map(|(k, state)| VaultAccount {
                    resource: k.resource_name,
                    display_name: k.display_name,
                    account: k.account,
                    state,
                })
                .collect(),
            truncated,
        })
    }

    /// The accounts whose password `person` may ask to see now: those they
    /// may use, and that the vault lets be shown.
    ///
    /// # Errors
    ///
    /// [`CoreError`].
    pub async fn requestable(&self, person: Uuid, now: u64) -> Result<RequestableList, CoreError> {
        let ticket_formats = self
            .settings
            .tickets
            .iter()
            .map(|t| t.text().to_owned())
            .collect();
        let mut list = RequestableList {
            available: true,
            accounts: Vec::new(),
            ticket_formats,
        };
        if !self.settings.enabled {
            return Ok(list);
        }
        let Some((_, entries)) = self.policies.catalog(person, now) else {
            list.available = false;
            return Ok(list);
        };
        let usable: BTreeSet<String> = entries
            .iter()
            .filter(|e| !e.window_closed)
            .map(|e| policy::uuid_of(e.account.0).to_string())
            .collect();
        let usable: Vec<String> = usable.into_iter().collect();
        let kept = self.kept(Some(&usable), MAX_REQUESTABLE).await?;
        let states = match self.states(&kept).await {
            Ok(states) => states,
            Err(CheckoutError::Core(e)) => return Err(e),
            Err(_) => {
                list.available = false;
                return Ok(list);
            }
        };
        let mut tx = self.pool.begin().await?;
        for (k, state) in kept.into_iter().zip(states) {
            let Some(shown_for_mins) = state.shown_for_mins else {
                continue;
            };
            let needed = requirement_of(&mut tx, k.id).await?;
            list.accounts.push(RequestableAccount {
                resource: k.resource_name,
                display_name: k.display_name,
                account: k.account,
                approvals_required: needed.approvals,
                ticket_required: needed.ticket,
                shown_for_mins,
            });
        }
        tx.rollback().await?;
        Ok(list)
    }

    /// The requests of `person`, most recent first.
    ///
    /// # Errors
    ///
    /// [`CoreError`].
    pub async fn of_person(&self, person: Uuid, now: u64) -> Result<Vec<CheckoutItem>, CoreError> {
        list(&self.pool, Some(person), None, now).await
    }

    /// The pending requests that `approver` may decide.
    ///
    /// # Errors
    ///
    /// [`CoreError`].
    pub async fn pending_for(
        &self,
        approver: Uuid,
        now: u64,
    ) -> Result<Vec<CheckoutItem>, CoreError> {
        if !self.settings.enabled {
            return Ok(Vec::new());
        }
        list(&self.pool, None, Some(approver), now).await
    }

    /// Ends the requests past their time, and deletes those ended for longer
    /// than the core keeps its sessions. Returns how many ended.
    ///
    /// # Errors
    ///
    /// [`CoreError`].
    pub async fn sweep(&self, now: u64) -> Result<u64, CoreError> {
        let ended = sqlx::query!(
            "UPDATE password_checkout SET state = 'expired', ended_at = $1
              WHERE id IN (SELECT id FROM password_checkout
                            WHERE state IN ('pending', 'approved') AND expires_at <= $1
                            ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED)",
            i64_of(now),
            SWEEP_BATCH,
        )
        .execute(&self.pool)
        .await?
        .rows_affected();
        sqlx::query!(
            "DELETE FROM password_checkout
              WHERE id IN (SELECT id FROM password_checkout WHERE ended_at < $1
                            ORDER BY ended_at LIMIT $2)",
            i64_of(now.saturating_sub(self.settings.keep_secs)),
            SWEEP_BATCH,
        )
        .execute(&self.pool)
        .await?;
        Ok(ended)
    }
}

/// The requests of `person`, or those that `approver` may decide.
async fn list(
    pool: &PgPool,
    person: Option<Uuid>,
    approver: Option<Uuid>,
    now: u64,
) -> Result<Vec<CheckoutItem>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT c.id::text AS "id!", u.name AS requester, r.name AS resource, r.display_name,
                  a.name AS account, c.reason, c.ticket, c.state, c.created_at, c.expires_at,
                  c.approvals_required, d.name AS "denied_by?", c.denial_reason, c.ended_at,
                  c.rotates_at,
                  COALESCE(p.names, '{}') AS "approvers!",
                  COALESCE(p.times, '{}') AS "approved_at!",
                  COALESCE(p.reasons, '{}') AS "approval_reasons!: Vec<Option<String>>"
             FROM password_checkout c
             JOIN app_user u ON u.id = c.user_id
             JOIN target_account a ON a.id = c.account_id
             JOIN resource r ON r.id = a.resource_id
             LEFT JOIN app_user d ON d.id = c.denied_by
             LEFT JOIN LATERAL (
                 SELECT array_agg(l.name ORDER BY l.approved_at, l.name) AS names,
                        array_agg(l.approved_at ORDER BY l.approved_at, l.name) AS times,
                        array_agg(l.reason ORDER BY l.approved_at, l.name) AS reasons
                   FROM (SELECT w.name, v.approved_at, v.reason
                           FROM password_checkout_approval v JOIN app_user w ON w.id = v.approver_id
                          WHERE v.checkout_id = c.id
                            AND (c.ended_at IS NOT NULL
                                 OR (w.state = 'active'
                                     AND EXISTS (SELECT 1 FROM admin_permission x
                                                  WHERE x.user_id = w.id
                                                    AND x.permission = 'passwords.approve')))
                          ORDER BY v.approved_at DESC, w.name LIMIT $5) l) p ON true
            WHERE CASE WHEN $1::text IS NOT NULL THEN c.user_id = $1::text::uuid
                       ELSE c.state = 'pending' AND c.expires_at > $3 AND u.state = 'active'
                            AND c.user_id <> $2::text::uuid
                            AND NOT EXISTS (SELECT 1 FROM password_checkout_approval m
                                             WHERE m.checkout_id = c.id
                                               AND m.approver_id = $2::text::uuid)
                  END
            ORDER BY c.created_at DESC, c.id LIMIT $4"#,
        person.map(|u| u.to_string()),
        approver.map(|u| u.to_string()),
        i64_of(now),
        i64_of(MAX_LISTED_CHECKOUTS as u64),
        i64_of(MAX_LISTED_APPROVALS as u64),
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            let state = CheckoutState::parse(&r.state).unwrap_or(CheckoutState::Expired);
            // Past its time, not swept yet.
            let over = matches!(state, CheckoutState::Pending | CheckoutState::Approved)
                && secs(r.expires_at) <= now;
            let state = if over { CheckoutState::Expired } else { state };
            Ok(CheckoutItem {
                id: uuid(&r.id)?.to_string(),
                requester: r.requester,
                resource: r.resource,
                display_name: r.display_name,
                account: r.account,
                reason: r.reason,
                ticket: r.ticket,
                state,
                created_at: secs(r.created_at),
                expires_at: secs(r.expires_at),
                approvals_required: requirement(r.approvals_required, false).approvals,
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
                denied_by: r.denied_by,
                denial_reason: r.denial_reason,
                shown_at: (state == CheckoutState::Shown)
                    .then_some(r.ended_at)
                    .flatten()
                    .map(secs),
                rotates_at: r.rotates_at.map(secs),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable_and_distinct() {
        for (i, code) in CheckoutCode::ALL.into_iter().enumerate() {
            assert_eq!(code.as_str(), format!("CKO-E{:03}", i + 1));
            assert_ne!(code.message(), "");
        }
        assert_eq!(CheckoutCode::Disabled.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn an_envelope_is_never_printed() {
        let shown = Shown {
            sheet: Id::from_bytes([1; 16]),
            version: 1,
            rotates_at: 2,
            envelope: vec![251, 252],
        };
        assert!(!format!("{shown:?}").contains("251"));
    }
}
