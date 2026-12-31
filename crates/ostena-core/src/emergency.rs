//! Emergency access (ADR-0039, section 11).
//!
//! A rule may let the people it covers in at once, out of its window and
//! without approver (`access_rule.emergency_secs`). The person gives a
//! reason, authenticates again, and gets for a short time what the rule
//! gives in its window, never more: an opening creates a rule on the person
//! and the account, as an approval does, which the decision point reads only
//! while the rule it comes from still covers both ([`crate::policy`]). A
//! refusal still wins.
//!
//! What replaces the approver: `emergency.opened`, granting, written in the
//! transaction, critical at the SIEM and sent ahead of the rest; limits per
//! person and in total over 24 hours; the recording of the sessions; and a
//! review by someone else with the role `policy`, reminded, then announced
//! late every day until it is made. A review is never closed for want of an
//! answer: meanwhile the sessions are kept, and the person opens no other
//! emergency access.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use hyper::StatusCode;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::emergency::{
    EmergencyItem, EmergencyReviewed, EmergencyState, MAX_LISTED_EMERGENCIES, NewEmergency,
    TicketCheck, Verdict,
};
use ostena_common::api::portal::Protocol as WireProtocol;
use ostena_common::config::CoreEmergencyConfig;
use ostena_common::ticket::TicketFormat;
use ostena_policy::{AccountId, Code, Decision, Origin, Protocol, Request, UserId};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::approval::{decide_fresh, protocol_of, tag_reason, tag_ticket, user_event};
use crate::audit::{self, Recorder, Tx};
use crate::error::CoreError;
use crate::functions::Functions;
use crate::policy::{self, Policies, id128};
use crate::store::{i64_of, notify_audit, uuid};
use crate::ticket_webhook::{Purpose, TicketAnswer, TicketQuestion, TicketWebhook};
use crate::transcripts::Transcripts;

/// Key of the transaction-level advisory lock of the openings: the limits
/// are counted and the row inserted one opening at a time. Above 2^62, as
/// [`crate::audit::AUDIT_LOCK_KEY`].
const OPENING_LOCK_KEY: i64 = 0x6f73_7465_6e61_454d;
/// The limits are counted over this long, seconds.
const DAY: u64 = 86_400;
/// An opening needs at least this much of the rule left.
const MIN_LEFT_SECS: u64 = 60;
/// Longest wait for the ticket system: its answer is recorded, never
/// required.
const TICKET_WAIT: Duration = Duration::from_secs(2);
/// Most reviews announced by one sweep.
const NOTICE_BATCH: usize = 64;

/// Why an emergency access or its review is refused: stable codes
/// (`EMG-E…`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmergencyCode {
    /// Unknown emergency access, or not one the caller may see.
    Unknown,
    /// Unknown or disabled account or resource.
    UnknownAccount,
    /// A refusal applies (`POL-E002`): nothing lifts it.
    Forbidden,
    /// The access is already allowed now.
    AlreadyAllowed,
    /// No rule that covers the person and the account allows an emergency
    /// access, or the core has none configured.
    NotOffered,
    /// The person opened as many as they may over 24 hours.
    PersonLimit,
    /// Everybody together did.
    TotalLimit,
    /// The review of an earlier one of this person is late.
    ReviewLate,
    /// The ticket number follows none of the formats of the core.
    BadTicket,
    /// The reviewer opened the access.
    SelfReview,
    /// The caller does not hold the role `policy`, or is not active.
    NotReviewer,
    /// Already reviewed.
    AlreadyReviewed,
    /// Reviewed once it has ended.
    StillActive,
    /// Already ended.
    Ended,
    /// No access policy in place (`POL-E003`).
    Unavailable,
}

impl EmergencyCode {
    /// Every code.
    pub const ALL: [Self; 15] = [
        Self::Unknown,
        Self::UnknownAccount,
        Self::Forbidden,
        Self::AlreadyAllowed,
        Self::NotOffered,
        Self::PersonLimit,
        Self::TotalLimit,
        Self::ReviewLate,
        Self::BadTicket,
        Self::SelfReview,
        Self::NotReviewer,
        Self::AlreadyReviewed,
        Self::StillActive,
        Self::Ended,
        Self::Unavailable,
    ];

    /// The code, e.g. `EMG-E001`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "EMG-E001",
            Self::UnknownAccount => "EMG-E002",
            Self::Forbidden => "EMG-E003",
            Self::AlreadyAllowed => "EMG-E004",
            Self::NotOffered => "EMG-E005",
            Self::PersonLimit => "EMG-E006",
            Self::TotalLimit => "EMG-E007",
            Self::ReviewLate => "EMG-E008",
            Self::BadTicket => "EMG-E009",
            Self::SelfReview => "EMG-E010",
            Self::NotReviewer => "EMG-E011",
            Self::AlreadyReviewed => "EMG-E012",
            Self::StillActive => "EMG-E013",
            Self::Ended => "EMG-E014",
            Self::Unavailable => "EMG-E015",
        }
    }

    /// Its HTTP status.
    pub const fn status(self) -> StatusCode {
        match self {
            Self::Unknown | Self::UnknownAccount => StatusCode::NOT_FOUND,
            Self::Forbidden | Self::NotOffered | Self::SelfReview | Self::NotReviewer => {
                StatusCode::FORBIDDEN
            }
            Self::AlreadyAllowed
            | Self::ReviewLate
            | Self::AlreadyReviewed
            | Self::StillActive
            | Self::Ended => StatusCode::CONFLICT,
            Self::PersonLimit | Self::TotalLimit => StatusCode::TOO_MANY_REQUESTS,
            Self::BadTicket => StatusCode::BAD_REQUEST,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// Its message, for the user.
    pub const fn message(self) -> &'static str {
        match self {
            Self::Unknown => "accès d'urgence inconnu",
            Self::UnknownAccount => "compte ou ressource inconnu",
            Self::Forbidden => "une interdiction s'applique : l'urgence ne la lève pas",
            Self::AlreadyAllowed => "accès déjà autorisé : aucune urgence à déclarer",
            Self::NotOffered => "aucune règle ne prévoit d'accès d'urgence à ce compte pour vous",
            Self::PersonLimit => {
                "vous avez déjà ouvert le nombre d'accès d'urgence permis sur 24 heures"
            }
            Self::TotalLimit => {
                "le nombre d'accès d'urgence permis à tous sur 24 heures est atteint"
            }
            Self::ReviewLate => {
                "la revue de votre accès d'urgence précédent est en retard : demandez-la à un \
                 responsable de la politique"
            }
            Self::BadTicket => "numéro de ticket hors des formats admis",
            Self::SelfReview => "personne ne revoit son propre accès d'urgence",
            Self::NotReviewer => "revue réservée au rôle policy",
            Self::AlreadyReviewed => "accès d'urgence déjà revu",
            Self::StillActive => "accès d'urgence encore ouvert : mettez-y fin avant de le revoir",
            Self::Ended => "accès d'urgence déjà terminé",
            Self::Unavailable => "décision d'accès indisponible",
        }
    }
}

/// A refusal, or a failure of the store.
#[derive(Debug, thiserror::Error)]
pub enum EmergencyError {
    /// Refused, with its code.
    #[error("[{}] {}", .0.as_str(), .0.message())]
    Refused(EmergencyCode),
    /// The database, or the audit chain.
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl From<sqlx::Error> for EmergencyError {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

fn refused<T>(code: EmergencyCode) -> Result<T, EmergencyError> {
    Err(EmergencyError::Refused(code))
}

fn secs(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// An emergency access opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    /// Its identifier.
    pub id: Uuid,
    /// The rule created.
    pub rule: Uuid,
    /// Its end, Unix seconds.
    pub valid_until: u64,
}

/// What a rule offers the person now.
struct Offer {
    account: Uuid,
    source: Uuid,
    functions: Vec<String>,
    max_session_secs: u32,
    max_file_mib: Option<i32>,
    /// The network the source may be used from (ADR-0064).
    network: Option<String>,
    valid_until: u64,
}

/// The emergency accesses of the portal.
pub struct Emergencies {
    pool: PgPool,
    recorder: Arc<Recorder>,
    policies: Arc<Policies>,
    /// The command key of the transcripts, for the keyed hashes.
    tagger: Option<Arc<Transcripts>>,
    /// None: nothing opens, and the reviews still due stay due.
    settings: Option<CoreEmergencyConfig>,
    tickets: Vec<TicketFormat>,
    webhook: Option<Arc<TicketWebhook>>,
    /// One opening at a time, before the lock of the database: those that
    /// wait hold no connection, which the one that decides may need.
    turn: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Emergencies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Emergencies")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// Whether `person` is active and holds the role `policy`; locks their row
/// until the end of the transaction, so that a change of role waits.
async fn holds_policy(tx: &mut Tx<'_>, person: Uuid) -> Result<bool, CoreError> {
    sqlx::query!(
        "SELECT 1 AS one FROM app_user WHERE id = $1::text::uuid FOR NO KEY UPDATE",
        person.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM app_user u JOIN admin_permission r ON r.user_id = u.id
                          WHERE u.id = $1::text::uuid AND u.state = 'active'
                            AND r.permission = 'emergency.review') AS "holds!""#,
        person.to_string(),
    )
    .fetch_one(&mut **tx)
    .await?)
}

/// The limits over 24 hours, and no review of `user` late.
async fn check_limits(
    tx: &mut Tx<'_>,
    settings: &CoreEmergencyConfig,
    user: Uuid,
    now: u64,
) -> Result<(), EmergencyError> {
    let counts = sqlx::query!(
        r#"SELECT (SELECT count(*) FROM emergency_access WHERE opened_at > $2) AS "total!",
                  (SELECT count(*) FROM emergency_access
                    WHERE opened_at > $2 AND user_id = $1::text::uuid) AS "person!",
                  EXISTS (SELECT 1 FROM emergency_access
                           WHERE user_id = $1::text::uuid AND reviewed_at IS NULL
                             AND review_due_at <= $3) AS "late!""#,
        user.to_string(),
        i64_of(now.saturating_sub(DAY)),
        i64_of(now),
    )
    .fetch_one(&mut **tx)
    .await?;
    if counts.late {
        return refused(EmergencyCode::ReviewLate);
    }
    if counts.person >= i64::from(settings.per_person_per_day) {
        return refused(EmergencyCode::PersonLimit);
    }
    if counts.total >= i64::from(settings.total_per_day) {
        return refused(EmergencyCode::TotalLimit);
    }
    Ok(())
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

impl Emergencies {
    /// The emergency accesses in `pool`, recorded by `recorder`, decided
    /// against `policies`, within `settings`; without them nothing opens
    /// any more, and what was opened before is still ended and reviewed.
    pub fn new(
        pool: PgPool,
        recorder: Arc<Recorder>,
        policies: Arc<Policies>,
        tagger: Option<Arc<Transcripts>>,
        settings: Option<CoreEmergencyConfig>,
    ) -> Self {
        Self {
            pool,
            recorder,
            policies,
            tagger,
            settings,
            tickets: Vec::new(),
            webhook: None,
            turn: tokio::sync::Mutex::new(()),
        }
    }

    /// With the formats of the ticket numbers and the ticket system, if any.
    #[must_use]
    pub fn with_tickets(
        mut self,
        formats: Vec<TicketFormat>,
        webhook: Option<Arc<TicketWebhook>>,
    ) -> Self {
        self.tickets = formats;
        self.webhook = webhook;
        self
    }

    /// Opens the access `r` for `user` at `now`, whose authentication is
    /// fresh (checked by the caller).
    ///
    /// # Errors
    ///
    /// [`EmergencyError::Refused`] (`EMG-E002` to `-E009`, `-E015`),
    /// [`EmergencyError::Core`] (`CORE-E010` if the record cannot be
    /// written: no record, no access).
    pub async fn open(
        &self,
        user: Uuid,
        r: &NewEmergency,
        now: u64,
    ) -> Result<Opened, EmergencyError> {
        let result = self.try_open(user, r, now).await;
        // The person goes through at once: this process does not wait for
        // the notification of the change. It comes anyway.
        if result.is_ok()
            && let Err(e) = self.policies.reload(&self.pool, now).await
        {
            tracing::warn!(event = "emergency.reload_failed", error = %e);
        }
        if let Err(EmergencyError::Refused(code)) = &result {
            self.recorder.emit(
                user_event(EventKind::EmergencyRefused, Outcome::Refused, user)
                    .uuid(field::USER_ID, user.to_bytes())
                    .text(field::RESOURCE, r.resource.as_str())
                    .text(field::ACCOUNT, r.account.as_str())
                    .text(field::PROTOCOL, protocol_of(r.protocol).name())
                    .text(field::CODE, code.as_str()),
            );
        }
        result
    }

    async fn try_open(
        &self,
        user: Uuid,
        r: &NewEmergency,
        now: u64,
    ) -> Result<Opened, EmergencyError> {
        let Some(settings) = &self.settings else {
            return refused(EmergencyCode::NotOffered);
        };
        let ticket = r.ticket.as_deref();
        if ticket.is_some_and(|t| !self.tickets.iter().any(|f| f.accepts(t))) {
            return refused(EmergencyCode::BadTicket);
        }
        let ticket_check = self.ask_ticket(settings, user, r, now).await?;
        let _turn = self.turn.lock().await;
        let mut tx = self.pool.begin().await?;
        sqlx::query!("SELECT pg_advisory_xact_lock($1)", OPENING_LOCK_KEY)
            .execute(&mut *tx)
            .await?;
        let offer = self.offer(&mut tx, settings, user, r, now).await?;
        check_limits(&mut tx, settings, user, now).await?;
        let id = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
        let rule = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
        let review = u64::from(settings.review_hours) * 3_600;
        let review_due_at = offer.valid_until.saturating_add(review);
        let protocol = protocol_of(r.protocol).name();
        sqlx::query!(
            "INSERT INTO emergency_access (id, user_id, account_id, protocol, source_rule_id,
                                           reason, ticket, ticket_check, opened_at, valid_until,
                                           review_due_at, next_notice_at)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, $5::text::uuid, $6, $7,
                     $8, $9, $10, $11, $12)",
            id.to_string(),
            user.to_string(),
            offer.account.to_string(),
            protocol,
            offer.source.to_string(),
            r.reason,
            ticket,
            ticket_check.as_str(),
            i64_of(now),
            i64_of(offer.valid_until),
            i64_of(review_due_at),
            i64_of(offer.valid_until.saturating_add(review / 2)),
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "INSERT INTO access_rule (id, user_id, account_id, protocols, effect, functions,
                                      max_session_secs, valid_from, valid_until, created_by,
                                      emergency_id, max_file_mib, network_id)
             VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, $4, 'allow', $5, $6, $7,
                     $8, $9, $10::text::uuid, $11, $12::text::uuid)",
            rule.to_string(),
            user.to_string(),
            offer.account.to_string(),
            &[protocol.to_owned()],
            &offer.functions,
            i32::try_from(offer.max_session_secs).unwrap_or(i32::MAX),
            i64_of(now),
            i64_of(offer.valid_until),
            format!("user:{user}"),
            id.to_string(),
            offer.max_file_mib,
            offer.network,
        )
        .execute(&mut *tx)
        .await?;
        let event = user_event(EventKind::EmergencyOpened, Outcome::Success, user)
            .uuid(field::EMERGENCY_ACCESS, id.to_bytes())
            .uuid(field::USER_ID, user.to_bytes())
            .uuid(field::ACCOUNT_ID, offer.account.to_bytes())
            .text(field::RESOURCE, r.resource.as_str())
            .text(field::ACCOUNT, r.account.as_str())
            .text(field::PROTOCOL, protocol)
            .text(
                field::FUNCTIONS,
                Functions::from_stored(&offer.functions).label(),
            )
            .uuid(field::RULE_ID, rule.to_bytes())
            .u64(field::VALID_UNTIL, offer.valid_until)
            .u64(field::REVIEW_DUE_AT, review_due_at)
            .text(field::TICKET_CHECK, ticket_check.as_str());
        let event = tag_ticket(self.tagger.as_deref(), event, id, ticket);
        let event = tag_reason(self.tagger.as_deref(), event, id, &r.reason);
        let appended = seal(tx, event).await?;
        self.recorder.alert(appended);
        tracing::warn!(
            event = "emergency.opened",
            emergency_access = %id,
            user = %user,
            protocol,
            valid_until = offer.valid_until,
            "accès d'urgence ouvert sans approbateur"
        );
        Ok(Opened {
            id,
            rule,
            valid_until: offer.valid_until,
        })
    }

    /// What the ticket system says of the ticket of `r`: asked only for an
    /// access that would open, before any lock is taken, and never waited
    /// for longer than [`TICKET_WAIT`].
    async fn ask_ticket(
        &self,
        settings: &CoreEmergencyConfig,
        user: Uuid,
        r: &NewEmergency,
        now: u64,
    ) -> Result<TicketCheck, EmergencyError> {
        let Some(ticket) = r.ticket.as_deref() else {
            return Ok(TicketCheck::None);
        };
        let Some(webhook) = &self.webhook else {
            return Ok(TicketCheck::Unchecked);
        };
        let mut tx = self.pool.begin().await?;
        self.offer(&mut tx, settings, user, r, now).await?;
        check_limits(&mut tx, settings, user, now).await?;
        let requester = sqlx::query_scalar!(
            "SELECT name FROM app_user WHERE id = $1::text::uuid",
            user.to_string(),
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.rollback().await?;
        let answer = webhook
            .check(
                &TicketQuestion {
                    ticket,
                    purpose: Purpose::Emergency,
                    resource: &r.resource,
                    account: &r.account,
                    protocol: protocol_of(r.protocol).name(),
                    requester: &requester,
                },
                now,
                Some(TICKET_WAIT),
            )
            .await;
        Ok(match answer {
            TicketAnswer::Valid => TicketCheck::Valid,
            TicketAnswer::Refused => TicketCheck::Refused,
            TicketAnswer::Unavailable => TicketCheck::Unavailable,
        })
    }

    /// The rule that lets `user` open `r` at `now`: the one that lasts the
    /// longest, if the access is neither allowed already nor refused.
    async fn offer(
        &self,
        tx: &mut Tx<'_>,
        settings: &CoreEmergencyConfig,
        user: Uuid,
        r: &NewEmergency,
        now: u64,
    ) -> Result<Offer, EmergencyError> {
        let protocol = protocol_of(r.protocol);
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
            return refused(EmergencyCode::UnknownAccount);
        };
        let account = uuid(&account)?;
        let request = Request {
            user: UserId(id128(user)),
            account: AccountId(id128(account)),
            protocol,
            wanted: policy::functions(Functions::NONE),
            wanted_file_mib: 0,
            // The rule keeps the network of its source.
            origin: Origin::Any,
            now,
        };
        match decide_fresh(&self.policies, &self.pool, tx, &request).await? {
            Some(Decision::Allow(_)) => return refused(EmergencyCode::AlreadyAllowed),
            Some(Decision::Deny(d)) => match d.code {
                Code::OutsideWindow | Code::NoRule => {}
                Code::DeniedByRule => return refused(EmergencyCode::Forbidden),
                _ => return refused(EmergencyCode::Unavailable),
            },
            None => return refused(EmergencyCode::Unavailable),
        }
        let Some(rule) = sqlx::query!(
            r#"SELECT r.id::text AS "id!", r.functions, r.max_file_mib,
                      r.network_id::text AS network,
                      r.max_session_secs AS "max_session_secs!",
                      LEAST($5::bigint + LEAST(r.emergency_secs, $6), r.valid_until) AS "until!"
               FROM access_rule r
               WHERE r.emergency_secs IS NOT NULL AND r.revoked_at IS NULL
                 AND emergency_covers(r.id, $1::text::uuid, $2::text::uuid, $3, $5)
                 AND r.valid_until >= $4
               ORDER BY 5 DESC, r.id LIMIT 1"#,
            user.to_string(),
            account.to_string(),
            protocol.name(),
            i64_of(now.saturating_add(MIN_LEFT_SECS)),
            i64_of(now),
            i32::try_from(settings.max_secs).unwrap_or(i32::MAX),
        )
        .fetch_optional(&mut **tx)
        .await?
        else {
            return refused(EmergencyCode::NotOffered);
        };
        let valid_until = secs(rule.until);
        let left = u32::try_from(valid_until.saturating_sub(now)).unwrap_or(u32::MAX);
        Ok(Offer {
            account,
            source: uuid(&rule.id)?,
            functions: rule.functions,
            max_session_secs: u32::try_from(rule.max_session_secs).unwrap_or(0).min(left),
            max_file_mib: rule.max_file_mib,
            network: rule.network,
            valid_until,
        })
    }

    /// Ends the access `id` before its time, by the person or by a holder of
    /// the role `policy`: its rule is revoked, and the decision point ends
    /// its sessions.
    ///
    /// # Errors
    ///
    /// [`EmergencyError::Refused`] (`EMG-E001`, `-E014`),
    /// [`EmergencyError::Core`].
    pub async fn end(&self, by: Uuid, id: Uuid, now: u64) -> Result<(), EmergencyError> {
        let mut tx = self.pool.begin().await?;
        let policy = holds_policy(&mut tx, by).await?;
        let Some(row) = sqlx::query!(
            r#"SELECT user_id::text AS "user!", valid_until, ended_at FROM emergency_access
               WHERE id = $1::text::uuid FOR UPDATE"#,
            id.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?
        else {
            return refused(EmergencyCode::Unknown);
        };
        let user = uuid(&row.user)?;
        if user != by && !policy {
            return refused(EmergencyCode::Unknown);
        }
        if row.ended_at.is_some() || secs(row.valid_until) <= now {
            return refused(EmergencyCode::Ended);
        }
        sqlx::query!(
            "UPDATE emergency_access SET ended_at = GREATEST($2, opened_at),
                    ended_by = $3::text::uuid
             WHERE id = $1::text::uuid",
            id.to_string(),
            i64_of(now),
            by.to_string(),
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "UPDATE access_rule SET revoked_at = now(), revoked_by = $2
             WHERE emergency_id = $1::text::uuid AND revoked_at IS NULL",
            id.to_string(),
            format!("user:{by}"),
        )
        .execute(&mut *tx)
        .await?;
        notify_audit(&mut tx).await?;
        // Only takes away: protective, last statement before the commit.
        audit::append_protective(
            &mut tx,
            user_event(EventKind::EmergencyEnded, Outcome::Success, by)
                .uuid(field::EMERGENCY_ACCESS, id.to_bytes())
                .uuid(field::USER_ID, user.to_bytes()),
        )
        .await;
        tx.commit().await?;
        tracing::warn!(event = "emergency.ended", emergency_access = %id, by = %by);
        Ok(())
    }

    /// Reviews the access `id` as `by`, for good.
    ///
    /// # Errors
    ///
    /// [`EmergencyError::Refused`] (`EMG-E001`, `-E010` to `-E013`),
    /// [`EmergencyError::Core`] (no record, no review).
    pub async fn review(
        &self,
        by: Uuid,
        id: Uuid,
        verdict: Verdict,
        note: &str,
        now: u64,
    ) -> Result<(), EmergencyError> {
        let mut tx = self.pool.begin().await?;
        if !holds_policy(&mut tx, by).await? {
            return refused(EmergencyCode::NotReviewer);
        }
        let Some(row) = sqlx::query!(
            r#"SELECT user_id::text AS "user!", LEAST(valid_until, ended_at) AS "until!",
                      review_due_at, reviewed_at
               FROM emergency_access WHERE id = $1::text::uuid FOR UPDATE"#,
            id.to_string(),
        )
        .fetch_optional(&mut *tx)
        .await?
        else {
            return refused(EmergencyCode::Unknown);
        };
        let user = uuid(&row.user)?;
        if user == by {
            return refused(EmergencyCode::SelfReview);
        }
        if row.reviewed_at.is_some() {
            return refused(EmergencyCode::AlreadyReviewed);
        }
        if secs(row.until) > now {
            return refused(EmergencyCode::StillActive);
        }
        sqlx::query!(
            "UPDATE emergency_access SET reviewed_by = $2::text::uuid, reviewed_at = $3,
                    verdict = $4, review_note = $5
             WHERE id = $1::text::uuid",
            id.to_string(),
            by.to_string(),
            i64_of(now),
            verdict.as_str(),
            note,
        )
        .execute(&mut *tx)
        .await?;
        let outcome = match verdict {
            Verdict::Justified => Outcome::Success,
            Verdict::NotJustified => Outcome::Failure,
        };
        let event = user_event(EventKind::EmergencyReviewed, outcome, by)
            .uuid(field::EMERGENCY_ACCESS, id.to_bytes())
            .uuid(field::USER_ID, user.to_bytes())
            .text(field::VERDICT, verdict.as_str())
            .u64(field::REVIEW_DUE_AT, secs(row.review_due_at));
        let appended = seal(tx, tag_reason(self.tagger.as_deref(), event, id, note)).await?;
        self.recorder.critical(&[appended]);
        tracing::info!(
            event = "emergency.reviewed",
            emergency_access = %id,
            by = %by,
            verdict = verdict.as_str(),
        );
        Ok(())
    }

    /// Announces the reviews still to be made at `now`: once at half of
    /// their time, then every day from the moment they are late. Returns how
    /// many were announced.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`], [`CoreError::AuditWrite`].
    pub async fn remind(&self, now: u64) -> Result<usize, CoreError> {
        let mut announced = 0;
        // One transaction each: a record goes with the notice it counts.
        while announced < NOTICE_BATCH && self.remind_one(now).await? {
            announced += 1;
        }
        Ok(announced)
    }

    async fn remind_one(&self, now: u64) -> Result<bool, CoreError> {
        let mut tx = self.pool.begin().await?;
        let Some(row) = sqlx::query!(
            r#"SELECT id::text AS "id!", user_id::text AS "user!", review_due_at, notices
               FROM emergency_access WHERE reviewed_at IS NULL AND next_notice_at <= $1
               ORDER BY next_notice_at, id LIMIT 1 FOR UPDATE SKIP LOCKED"#,
            i64_of(now),
        )
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(false);
        };
        let (id, user) = (uuid(&row.id)?, uuid(&row.user)?);
        let due = secs(row.review_due_at);
        let late = due <= now;
        let next = if late { now.saturating_add(DAY) } else { due };
        sqlx::query!(
            "UPDATE emergency_access SET next_notice_at = $2, notices = notices + 1
             WHERE id = $1::text::uuid",
            row.id,
            i64_of(next),
        )
        .execute(&mut *tx)
        .await?;
        let (kind, outcome) = if late {
            (EventKind::EmergencyReviewOverdue, Outcome::Failure)
        } else {
            (EventKind::EmergencyReviewReminder, Outcome::Success)
        };
        let event = Event::new(kind, outcome, ActorKind::Core, audit::CORE_ACTOR)
            .uuid(field::EMERGENCY_ACCESS, id.to_bytes())
            .uuid(field::USER_ID, user.to_bytes())
            .u64(field::REVIEW_DUE_AT, due)
            .u64(field::NOTICES, secs(i64::from(row.notices)) + 1);
        if late {
            let appended = seal(tx, event).await?;
            self.recorder.alert(appended);
            tracing::error!(
                event = "emergency.review_overdue",
                emergency_access = %id,
                due,
                "revue d'un accès d'urgence en retard : elle reste due"
            );
        } else {
            tx.commit().await?;
            self.recorder.emit(event);
            tracing::warn!(event = "emergency.review_reminder", emergency_access = %id, due);
        }
        Ok(true)
    }

    /// How long `user` may open each access in emergency now, by account and
    /// protocol: what their rules offer, whatever the windows.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`].
    pub async fn offered(
        &self,
        user: Uuid,
        now: u64,
    ) -> Result<HashMap<(Uuid, Protocol), u32>, CoreError> {
        let Some(settings) = &self.settings else {
            return Ok(HashMap::new());
        };
        let rows = sqlx::query!(
            r#"SELECT a.id::text AS "account!", p.name AS "protocol!",
                      LEAST(max(r.emergency_secs), $3) AS "secs!"
               FROM access_rule r
               CROSS JOIN LATERAL unnest(r.protocols) AS p (name)
               CROSS JOIN LATERAL (
                   SELECT r.account_id AS id WHERE r.account_id IS NOT NULL
                   UNION ALL SELECT m.account_id FROM account_group_member m
                              WHERE m.group_id = r.account_group_id) a
               WHERE r.emergency_secs IS NOT NULL AND r.revoked_at IS NULL
                 AND r.valid_until > $2
                 AND emergency_covers(r.id, $1::text::uuid, a.id, p.name, $2)
               GROUP BY a.id, p.name"#,
            user.to_string(),
            i64_of(now),
            i32::try_from(settings.max_secs).unwrap_or(i32::MAX),
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .filter_map(|r| {
                let protocol = Protocol::parse(&r.protocol)?;
                let secs = u32::try_from(r.secs).ok()?;
                Some(uuid(&r.account).map(|account| ((account, protocol), secs)))
            })
            .collect()
    }

    /// The accesses of `user`, most recent first.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`].
    pub async fn of_user(&self, user: Uuid, now: u64) -> Result<Vec<EmergencyItem>, CoreError> {
        list(&self.pool, Whose::Person(user), now).await
    }

    /// The accesses of everybody but `reviewer`: those to review first.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`].
    pub async fn of_others(
        &self,
        reviewer: Uuid,
        now: u64,
    ) -> Result<Vec<EmergencyItem>, CoreError> {
        list(&self.pool, Whose::Others(reviewer), now).await
    }
}

/// Whose emergency accesses are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    /// Those of one person.
    Person(Uuid),
    /// Those of everybody but one person.
    Others(Uuid),
    /// Those of everybody (administration).
    Everybody,
}

/// The emergency accesses of `whose` at `now`, at most
/// [`MAX_LISTED_EMERGENCIES`]: those not reviewed yet first, the review due
/// soonest first, then the most recent.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(pool: &PgPool, whose: Whose, now: u64) -> Result<Vec<EmergencyItem>, CoreError> {
    let (person, others) = match whose {
        Whose::Person(u) => (Some(u.to_string()), None),
        Whose::Others(u) => (None, Some(u.to_string())),
        Whose::Everybody => (None, None),
    };
    let rows = sqlx::query!(
        r#"SELECT e.id::text AS "id!", u.name AS "user", r.name AS resource, r.display_name,
                  a.name AS account, e.protocol, e.reason, e.ticket, e.ticket_check, e.opened_at,
                  LEAST(e.valid_until, e.ended_at) AS "until!", n.name AS "ended_by?",
                  e.review_due_at, v.name AS "reviewed_by?", e.reviewed_at, e.verdict,
                  e.review_note,
                  (SELECT count(*) FROM access_rule ar
                     JOIN access_grant g ON g.rule_id = ar.id
                     JOIN access_session s ON s.jti = g.jti
                    WHERE ar.emergency_id = e.id) AS "sessions!"
           FROM emergency_access e
           JOIN app_user u ON u.id = e.user_id
           JOIN target_account a ON a.id = e.account_id
           JOIN resource r ON r.id = a.resource_id
           LEFT JOIN app_user n ON n.id = e.ended_by
           LEFT JOIN app_user v ON v.id = e.reviewed_by
           WHERE ($1::text IS NULL OR e.user_id = $1::text::uuid)
             AND ($2::text IS NULL OR e.user_id <> $2::text::uuid)
           ORDER BY e.reviewed_at IS NOT NULL,
                    CASE WHEN e.reviewed_at IS NULL THEN e.review_due_at END,
                    e.opened_at DESC, e.id
           LIMIT $3"#,
        person,
        others,
        i64_of(MAX_LISTED_EMERGENCIES as u64),
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            let review = match (r.reviewed_by, r.reviewed_at, r.verdict, r.review_note) {
                (Some(by), Some(at), Some(verdict), Some(note)) => Some(EmergencyReviewed {
                    by,
                    at: secs(at),
                    // The CHECK constraint admits the two verdicts only.
                    verdict: Verdict::parse(&verdict).unwrap_or(Verdict::NotJustified),
                    note,
                }),
                _ => None,
            };
            let state = if review.is_some() {
                EmergencyState::Reviewed
            } else if secs(r.until) > now {
                EmergencyState::Active
            } else {
                EmergencyState::ToReview
            };
            Ok(EmergencyItem {
                id: uuid(&r.id)?.to_string(),
                user: r.user,
                resource: r.resource,
                display_name: r.display_name,
                account: r.account,
                protocol: WireProtocol::parse(&r.protocol).unwrap_or(WireProtocol::Ssh),
                reason: r.reason,
                ticket: r.ticket,
                ticket_check: TicketCheck::parse(&r.ticket_check)
                    .unwrap_or(TicketCheck::Unavailable),
                state,
                opened_at: secs(r.opened_at),
                until: secs(r.until),
                ended_by: r.ended_by,
                sessions: u32::try_from(r.sessions).unwrap_or(u32::MAX),
                review_due_at: secs(r.review_due_at),
                overdue: state == EmergencyState::ToReview && secs(r.review_due_at) <= now,
                review,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_numbered_without_a_gap() {
        for (i, code) in EmergencyCode::ALL.iter().enumerate() {
            assert_eq!(code.as_str(), format!("EMG-E{:03}", i + 1));
            assert!(code.status().is_client_error() || code.status().is_server_error());
            assert_ne!(code.message(), "");
        }
    }
}
