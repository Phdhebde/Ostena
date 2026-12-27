//! The review of the rights (ADR-0040, section 10): who confirms, and how
//! often, that a person still needs an access; and what becomes of a right
//! nobody uses.
//!
//! The unit is one person under one allowing rule, or one right of
//! ADR-0014. It is withdrawn by a **suspension** (`right_suspension`),
//! which the decision point reads: the rule goes on applying to everyone
//! else, no membership is touched, another rule or an approval may still
//! give the access, and removing the row gives the right back. An open
//! session ends as it does after any change of the policy
//! ([`crate::deadlines`]).
//!
//! - **Campaigns** ([`campaigns`]): opened by an administrator or on the
//!   dates of `[[core.rights_review.campaign]]`, on the rights held at the
//!   instant of the opening, rebuilt by [`crate::history`]. A holder of the
//!   role `policy` confirms or withdraws each of them, never their own.
//! - **Deadline** ([`deadline`]): what nobody confirmed is suspended, or
//!   kept if the administrator who opened the campaign chose so. A
//!   campaign too few people answered is first put off, once; it is
//!   announced three times before; the last administrators who have a
//!   right keep theirs.
//! - **Unused rights** ([`dormant`]): flagged after
//!   `dormant_after_days`, then suspended after `suspend_after_days` if the
//!   operator chose one, a few a day.
//!
//! What an approval gave (12 hours at most, ADR-0031) is never reviewed.
//! The roles are not rights: no campaign touches them.
//!
//! Audit: every decision, every suspension and every restoration has its
//! record. A reviewer's withdrawal is protective; everything else is
//! granting, the suspensions of the core included: without their record,
//! the rights stay.

use std::sync::Arc;
use std::time::Duration;

use hyper::StatusCode;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::review::SuspensionOrigin;
use ostena_common::config::CoreRightsReviewConfig;
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use tokio::task::JoinHandle;

use crate::audit::{self, Clock, Recorder, Tx};
use crate::error::CoreError;
use crate::store::{i64_of, notify_audit, uuid};

pub mod campaigns;
pub mod deadline;
pub mod dormant;
pub mod periods;
mod views;

pub use campaigns::{
    Choices, Opened, Opener, Scope, cancel, confirm, extend, open, open_chosen, withdraw,
};
pub use dormant::{Restored, restore, restore_campaign};
pub use views::{Line, all, lines, of_reviewer, reviewed_rights, suspended_rights};

/// Interval between two passes over the campaigns.
pub const PASS_INTERVAL: Duration = Duration::from_secs(60);
/// Interval between two passes over the unused rights, seconds.
const DORMANT_SECS: u64 = 3_600;
/// Between two tries of a periodic campaign refused, seconds.
const RETRY_SECS: u64 = 3_600;
/// Rights handled by one transaction.
pub(crate) const BATCH: usize = 500;
pub(crate) const DAY: u64 = 86_400;

/// Why a request about the reviews is refused: stable codes (`RVW-E…`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReviewCode {
    /// Unknown campaign, or not one the caller may see.
    UnknownCampaign,
    /// A right that is not in the campaign, or not suspended.
    UnknownRight,
    /// The caller is not a reviewer of the campaign.
    NotReviewer,
    /// The right is the caller's own.
    OwnRight,
    /// Nobody could decide on some of the rights.
    NoReviewer,
    /// A named reviewer is unknown, disabled, or without the role `policy`.
    BadReviewer,
    /// The campaign is over, or past its deadline.
    NotOpen,
    /// Already decided: a decision is final.
    AlreadyDecided,
    /// No right to review in the scope.
    NothingToReview,
    /// A campaign is already open on this scope.
    ScopeOpen,
    /// More rights than a campaign holds, or too many campaigns open.
    TooMany,
    /// The deadline would be more than 90 days ahead.
    TooFar,
    /// Unknown group.
    UnknownGroup,
}

impl ReviewCode {
    /// Every code.
    pub const ALL: [Self; 13] = [
        Self::UnknownCampaign,
        Self::UnknownRight,
        Self::NotReviewer,
        Self::OwnRight,
        Self::NoReviewer,
        Self::BadReviewer,
        Self::NotOpen,
        Self::AlreadyDecided,
        Self::NothingToReview,
        Self::ScopeOpen,
        Self::TooMany,
        Self::TooFar,
        Self::UnknownGroup,
    ];

    /// The code, e.g. `RVW-E001`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownCampaign => "RVW-E001",
            Self::UnknownRight => "RVW-E002",
            Self::NotReviewer => "RVW-E003",
            Self::OwnRight => "RVW-E004",
            Self::NoReviewer => "RVW-E005",
            Self::BadReviewer => "RVW-E006",
            Self::NotOpen => "RVW-E007",
            Self::AlreadyDecided => "RVW-E008",
            Self::NothingToReview => "RVW-E009",
            Self::ScopeOpen => "RVW-E010",
            Self::TooMany => "RVW-E011",
            Self::TooFar => "RVW-E012",
            Self::UnknownGroup => "RVW-E013",
        }
    }

    /// Its HTTP status.
    pub const fn status(self) -> StatusCode {
        match self {
            Self::UnknownCampaign | Self::UnknownRight | Self::UnknownGroup => {
                StatusCode::NOT_FOUND
            }
            Self::NotReviewer | Self::OwnRight => StatusCode::FORBIDDEN,
            Self::BadReviewer | Self::TooFar => StatusCode::BAD_REQUEST,
            Self::NoReviewer
            | Self::NotOpen
            | Self::AlreadyDecided
            | Self::NothingToReview
            | Self::ScopeOpen
            | Self::TooMany => StatusCode::CONFLICT,
        }
    }

    /// Its message, for the user.
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownCampaign => "campagne de revue inconnue",
            Self::UnknownRight => "droit absent de cette campagne, ou non suspendu",
            Self::NotReviewer => "vous n'êtes pas relecteur de cette campagne",
            Self::OwnRight => "personne ne décide de ses propres droits",
            Self::NoReviewer => {
                "aucun relecteur possible pour une partie des droits : il faut un autre compte \
                 actif avec le rôle policy"
            }
            Self::BadReviewer => "relecteur inconnu, désactivé ou sans le rôle policy",
            Self::NotOpen => "campagne terminée, annulée ou échue",
            Self::AlreadyDecided => {
                "droit déjà décidé : une décision est définitive ; un administrateur peut rétablir \
                 un droit suspendu"
            }
            Self::NothingToReview => "aucun droit à revoir dans ce périmètre",
            Self::ScopeOpen => "une campagne est déjà ouverte sur ce périmètre",
            Self::TooMany => {
                "trop de droits pour une campagne (200 000), ou trop de campagnes ouvertes (10) : \
                 choisissez un groupe"
            }
            Self::TooFar => "échéance à plus de 90 jours",
            Self::UnknownGroup => "groupe inconnu",
        }
    }
}

/// A refusal, or a failure of the store.
#[derive(Debug, thiserror::Error)]
pub enum ReviewError {
    /// Refused, with its code.
    #[error("[{}] {}", .0.as_str(), .0.message())]
    Refused(ReviewCode),
    /// The database, or the audit chain.
    #[error(transparent)]
    Core(#[from] CoreError),
}

impl From<sqlx::Error> for ReviewError {
    fn from(e: sqlx::Error) -> Self {
        Self::Core(e.into())
    }
}

pub(crate) fn refused<T>(code: ReviewCode) -> Result<T, ReviewError> {
    Err(ReviewError::Refused(code))
}

/// One right of one person, as the tables name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Held {
    /// The person.
    pub user: Uuid,
    /// The rule, or the right of ADR-0014.
    pub source: Uuid,
}

impl Held {
    /// `event` with the person and the right, named as elsewhere in the
    /// chain: `right_id` or `rule_id`.
    pub(crate) fn on(self, event: Event, rule: bool) -> Event {
        event.uuid(field::USER_ID, self.user.to_bytes()).uuid(
            if rule {
                field::RULE_ID
            } else {
                field::RIGHT_ID
            },
            self.source.to_bytes(),
        )
    }
}

/// The two columns of `rights`, for `unnest`.
pub(crate) fn columns(rights: &[Held]) -> (Vec<String>, Vec<String>) {
    rights
        .iter()
        .map(|r| (r.user.to_string(), r.source.to_string()))
        .unzip()
}

pub(crate) fn core_event(kind: EventKind) -> Event {
    Event::new(kind, Outcome::Success, ActorKind::Core, audit::CORE_ACTOR)
}

/// Writes the granting `events` and commits: without them, nothing changes.
pub(crate) async fn seal(mut tx: Tx<'_>, events: Vec<Event>) -> Result<(), CoreError> {
    if !events.is_empty() {
        notify_audit(&mut tx).await?;
        audit::append_many(&mut tx, events).await?;
    }
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))
}

/// Takes `rights` from their holders at `now`: those already suspended,
/// revoked or gone are left. Returns the ones it took, and whether each is
/// a rule.
pub(crate) async fn suspend(
    tx: &mut Tx<'_>,
    rights: &[Held],
    origin: SuspensionOrigin,
    campaign: Option<Uuid>,
    now: u64,
) -> Result<Vec<(Held, bool)>, CoreError> {
    if rights.is_empty() {
        // No statement: it would raise the version of the policy.
        return Ok(Vec::new());
    }
    let (users, sources) = columns(rights);
    sqlx::query!(
        r#"INSERT INTO right_suspension (user_id, right_id, rule_id, origin, campaign_id,
                                         suspended_at)
           SELECT w.user_id::uuid, d.id, r.id, $3, $4::text::uuid, $5
             FROM unnest($1::text[], $2::text[]) AS w (user_id, source)
             LEFT JOIN access_right d ON d.id = w.source::uuid AND d.revoked_at IS NULL
             LEFT JOIN access_rule r ON r.id = w.source::uuid AND r.revoked_at IS NULL
            WHERE d.id IS NOT NULL OR r.id IS NOT NULL
           ON CONFLICT DO NOTHING
           RETURNING user_id::text AS "user!", source::text AS "source!",
                     rule_id IS NOT NULL AS "rule!""#,
        &users,
        &sources,
        origin.as_str(),
        campaign.map(|c| c.to_string()),
        i64_of(now),
    )
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|r| {
        let held = Held {
            user: uuid(&r.user)?,
            source: uuid(&r.source)?,
        };
        Ok((held, r.rule))
    })
    .collect()
}

/// The `right.suspended` record of a right taken at `now` by `event`'s
/// author.
pub(crate) fn suspended_event(
    event: Event,
    (held, rule): (Held, bool),
    origin: SuspensionOrigin,
    campaign: Option<Uuid>,
) -> Event {
    let event = held.on(event, rule).text(field::ORIGIN, origin.as_str());
    match campaign {
        Some(c) => event.uuid(field::CAMPAIGN_ID, c.to_bytes()),
        None => event,
    }
}

/// The administrators to spare: the active users with the role `admin` who
/// have a right in force at `now`, if none of them would keep one without
/// `losing`, the rights about to be suspended; empty otherwise.
pub(crate) async fn last_administrators(
    tx: &mut Tx<'_>,
    losing: &[Held],
    now: u64,
) -> Result<Vec<Uuid>, CoreError> {
    let (users, sources) = columns(losing);
    let rows = sqlx::query!(
        r#"WITH losing AS (SELECT l.user_id::uuid AS user_id, l.source::uuid AS source
                             FROM unnest($1::text[], $2::text[]) AS l (user_id, source)),
                admins AS (SELECT u.id, count(h.source) AS has,
                                  count(h.source) FILTER (WHERE l.source IS NULL) AS keeps
                             FROM app_user u
                             JOIN admin_permission o ON o.user_id = u.id
                                                    AND o.permission = 'roles.give'
                             JOIN held_right h ON h.user_id = u.id AND h.valid_until > $3
                             LEFT JOIN losing l ON l.user_id = u.id AND l.source = h.source
                            WHERE u.state = 'active'
                              AND NOT EXISTS (SELECT 1 FROM right_suspension s
                                               WHERE s.user_id = u.id AND s.source = h.source)
                            GROUP BY u.id)
           SELECT id::text AS "id!", (SELECT sum(keeps) FROM admins)::bigint AS "kept!"
             FROM admins"#,
        &users,
        &sources,
        i64_of(now),
    )
    .fetch_all(&mut **tx)
    .await?;
    if rows.iter().any(|r| r.kept > 0) {
        return Ok(Vec::new());
    }
    rows.iter().map(|r| uuid(&r.id)).collect()
}

/// The background work of the reviews.
pub struct Reviews {
    pool: PgPool,
    recorder: Arc<Recorder>,
    settings: CoreRightsReviewConfig,
    clock: Arc<dyn Clock>,
    /// When the unused rights were last looked for, and each periodic
    /// campaign last refused, Unix seconds.
    last: tokio::sync::Mutex<Last>,
}

#[derive(Debug, Default)]
struct Last {
    dormant: u64,
    refused: std::collections::HashMap<String, u64>,
}

impl std::fmt::Debug for Reviews {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reviews")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl Reviews {
    /// The reviews of `pool`, under `settings`.
    pub fn new(
        pool: PgPool,
        recorder: Arc<Recorder>,
        settings: CoreRightsReviewConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            pool,
            recorder,
            settings,
            clock,
            last: tokio::sync::Mutex::default(),
        }
    }

    /// Runs a pass every [`PASS_INTERVAL`], from the start.
    pub fn spawn(self) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(PASS_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                self.pass().await;
            }
        })
    }

    /// One pass: the campaigns to open, those to announce, put off or
    /// close, then, once an hour, the unused rights. Each step is on its
    /// own: a failure is logged (`review.pass_failed`), and the next pass
    /// tries again.
    pub async fn pass(&self) {
        let now = self.clock.now_ms() / 1000;
        let mut last = self.last.lock().await;
        for periodic in &self.settings.campaign {
            let tried = last.refused.get(&periodic.name).copied().unwrap_or(0);
            if now < tried.saturating_add(RETRY_SECS) {
                continue;
            }
            match periods::open_due(&self.pool, periodic, now).await {
                Ok(periods::Due::Refused(code)) => {
                    last.refused.insert(periodic.name.clone(), now);
                    self.open_refused(&periodic.name, code);
                }
                Ok(periods::Due::Opened(_) | periods::Due::No) => {}
                Err(e) => failed(&e),
            }
        }
        if let Err(e) = deadline::pass(&self.pool, &self.recorder, &self.settings, now).await {
            failed(&e);
        }
        if now >= last.dormant.saturating_add(DORMANT_SECS) {
            match dormant::pass(&self.pool, &self.recorder, &self.settings, now).await {
                Ok(_) => last.dormant = now,
                Err(e) => failed(&e),
            }
        }
    }

    fn open_refused(&self, schedule: &str, code: ReviewCode) {
        self.recorder.emit(
            Event::new(
                EventKind::ReviewOpenRefused,
                Outcome::Refused,
                ActorKind::Core,
                audit::CORE_ACTOR,
            )
            .text(field::SCHEDULE, schedule)
            .text(field::CODE, code.as_str()),
        );
        tracing::error!(
            event = "recertification.open_refused",
            schedule,
            code = code.as_str(),
            "campagne périodique non ouverte : {}",
            code.message()
        );
    }
}

fn failed(e: &CoreError) {
    tracing::error!(
        event = "review.pass_failed",
        code = e.code(),
        "revue des droits : {e}"
    );
}
