//! A campaign: its opening, the decisions of its reviewers, its deadline
//! put off or its end by an administrator.

use std::collections::{BTreeSet, HashMap, HashSet};

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::history::StateAt;
use ostena_common::api::review::{
    MAX_CAMPAIGN_DAYS, MAX_REVIEWERS, MAX_RIGHTS, MIN_CAMPAIGN_DAYS, SuspensionOrigin,
};
use ostena_policy::{
    AccountGroupId, AccountId, Effect, Snapshot, Subject, Target, UserGroupId, UserId,
};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::{
    DAY, Held, ReviewCode, ReviewError, columns, core_event, dormant, periods, refused, seal,
    suspend, suspended_event,
};
use crate::audit::{self, Tx};
use crate::error::CoreError;
use crate::history;
use crate::inventory::Admin;
use crate::policy::{id128, uuid_of};
use crate::store::{i64_of, notify_audit, uuid};

/// Most rights in one campaign.
pub const MAX_ITEMS: usize = 200_000;
/// Most campaigns open at once.
pub const MAX_OPEN: i64 = 10;
/// Rights written by one statement.
const CHUNK: usize = 10_000;

/// What a campaign reviews.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope<'a> {
    /// Every right.
    Everything,
    /// The rules and rights that reach an account of this group. A rule
    /// reviewed is reviewed whole, even if it reaches other accounts.
    AccountGroup(&'a str),
    /// The rights of the members of this group.
    UserGroup(&'a str),
}

/// Who opens a campaign.
#[derive(Debug, Clone, Copy)]
pub enum Opener<'a> {
    /// An administrator.
    Admin(Admin),
    /// The core, on a day of the configuration.
    Schedule {
        /// `core.rights_review.campaign.name`.
        name: &'a str,
        /// The day it opens for, Unix seconds.
        opening: u64,
    },
}

/// A campaign just opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The campaign.
    pub id: Uuid,
    /// Rights to confirm.
    pub rights: usize,
    /// Its deadline, Unix seconds.
    pub deadline_at: u64,
}

/// The identifiers of a scope.
#[derive(Debug, Clone, Copy, Default)]
struct ScopeIds {
    account_group: Option<Uuid>,
    user_group: Option<Uuid>,
}

impl ScopeIds {
    fn texts(self) -> (Option<String>, Option<String>) {
        (
            self.account_group.map(|g| g.to_string()),
            self.user_group.map(|g| g.to_string()),
        )
    }
}

/// The rights in force in `policy` at `at`, one line per person and rule,
/// for the people `active` then: every allowing rule but those of
/// `approvals`, not already suspended for that person. The refusals are not
/// applied, nor the windows: a right they stop today is still a right.
fn held_in(
    policy: &Snapshot,
    active: &HashSet<UserId>,
    approvals: &HashSet<u128>,
    scope: ScopeIds,
    at: u64,
) -> BTreeSet<Held> {
    let mut members: HashMap<UserGroupId, Vec<UserId>> = HashMap::new();
    for (group, user) in &policy.user_groups {
        members.entry(*group).or_default().push(*user);
    }
    let people: Option<HashSet<UserId>> = scope.user_group.map(|g| {
        members
            .get(&UserGroupId(id128(g)))
            .into_iter()
            .flatten()
            .copied()
            .collect()
    });
    // The accounts of the scope, and the groups that share one with it.
    let reach = scope.account_group.map(|g| {
        let group = AccountGroupId(id128(g));
        let accounts: HashSet<AccountId> = policy
            .account_groups
            .iter()
            .filter_map(|(g, a)| (*g == group).then_some(*a))
            .collect();
        let mut groups: HashSet<AccountGroupId> = policy
            .account_groups
            .iter()
            .filter_map(|(g, a)| accounts.contains(a).then_some(*g))
            .collect();
        groups.insert(group);
        (accounts, groups)
    });
    let suspended: HashSet<_> = policy.suspended.iter().copied().collect();
    let mut held = BTreeSet::new();
    for rule in &policy.rules {
        if !matches!(rule.effect, Effect::Allow { .. })
            || rule.valid_from > at
            || approvals.contains(&rule.id.0)
        {
            continue;
        }
        if let Some((accounts, groups)) = &reach {
            let reached = match rule.target {
                Target::Account(a) => accounts.contains(&a),
                Target::AccountGroup(g) => groups.contains(&g),
            };
            if !reached {
                continue;
            }
        }
        let holders = match rule.subject {
            Subject::User(u) => vec![u],
            Subject::Group(g) => members.get(&g).cloned().unwrap_or_default(),
        };
        for user in holders {
            if active.contains(&user)
                && people.as_ref().is_none_or(|p| p.contains(&user))
                && !suspended.contains(&(rule.id, user))
            {
                held.insert(Held {
                    user: uuid_of(user.0),
                    source: uuid_of(rule.id.0),
                });
            }
        }
    }
    held
}

/// The identifiers of `scope`; [`ReviewCode::UnknownGroup`].
async fn scope_ids(
    conn: &mut sqlx::PgConnection,
    scope: Scope<'_>,
) -> Result<ScopeIds, ReviewError> {
    let id = match scope {
        Scope::Everything => return Ok(ScopeIds::default()),
        Scope::AccountGroup(name) => {
            sqlx::query_scalar!(
                r#"SELECT id::text AS "id!" FROM account_group WHERE name = $1"#,
                name
            )
            .fetch_optional(conn)
            .await?
        }
        Scope::UserGroup(name) => {
            sqlx::query_scalar!(
                r#"SELECT id::text AS "id!" FROM user_group WHERE name = $1"#,
                name
            )
            .fetch_optional(conn)
            .await?
        }
    };
    let Some(id) = id else {
        return refused(ReviewCode::UnknownGroup);
    };
    let id = Some(uuid(&id)?);
    Ok(match scope {
        Scope::AccountGroup(_) => ScopeIds {
            account_group: id,
            user_group: None,
        },
        _ => ScopeIds {
            account_group: None,
            user_group: id,
        },
    })
}

/// The rights of `scope` at the start of the second `at`: what
/// `ostena audit access-at` answers from the same history, one line per
/// person and rule.
///
/// # Errors
///
/// [`ReviewCode::UnknownGroup`]; [`ReviewError::Core`].
pub async fn rights_at(pool: &PgPool, scope: Scope<'_>, at: u64) -> Result<Vec<Held>, ReviewError> {
    let (_, held) = read(pool, scope, at).await?;
    Ok(held.into_iter().collect())
}

async fn read(
    pool: &PgPool,
    scope: Scope<'_>,
    at: u64,
) -> Result<(ScopeIds, BTreeSet<Held>), ReviewError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let ids = scope_ids(&mut tx, scope).await?;
    let policy = history::snapshot_at(&mut tx, at).await?;
    let active = history::people(&mut tx, None, at)
        .await?
        .into_iter()
        .filter_map(|(id, p)| (p.state == StateAt::Active).then_some(id))
        .collect();
    let approvals = sqlx::query_scalar!(
        r#"SELECT id::text AS "id!" FROM access_rule
           WHERE (request_id IS NOT NULL OR emergency_id IS NOT NULL) AND valid_until > $1"#,
        i64_of(at),
    )
    .fetch_all(&mut *tx)
    .await?
    .iter()
    .map(|id| uuid(id).map(id128))
    .collect::<Result<HashSet<_>, _>>()?;
    tx.commit().await?;
    let held = history::off_runtime(move || held_in(&policy, &active, &approvals, ids, at)).await?;
    Ok((ids, held))
}

/// The active holders of the role `policy` among `names`, or all of them
/// without names. With `strict`, each name must be one.
async fn eligible(
    tx: &mut Tx<'_>,
    names: &[String],
    strict: bool,
) -> Result<Vec<Uuid>, ReviewError> {
    let found = sqlx::query_scalar!(
        r#"SELECT u.id::text AS "id!" FROM app_user u
           JOIN admin_permission r ON r.user_id = u.id AND r.permission = 'reviews.answer'
           WHERE u.state = 'active' AND (cardinality($1::text[]) = 0 OR u.name = ANY($1))
           ORDER BY u.id"#,
        names,
    )
    .fetch_all(&mut **tx)
    .await?;
    if strict && !names.is_empty() && found.len() != names.len() {
        return refused(ReviewCode::BadReviewer);
    }
    Ok(found
        .iter()
        .map(|id| uuid(id))
        .collect::<Result<Vec<_>, _>>()?)
}

/// Writes the list of the campaign `id`.
async fn write_list(tx: &mut Tx<'_>, id: Uuid, held: &[Held]) -> Result<(), CoreError> {
    for chunk in held.chunks(CHUNK) {
        let (users, sources) = columns(chunk);
        let written = sqlx::query!(
            "INSERT INTO review_item (campaign_id, user_id, right_id, rule_id)
             SELECT $1::text::uuid, w.user_id::uuid, d.id, r.id
               FROM unnest($2::text[], $3::text[]) AS w (user_id, source)
               LEFT JOIN access_right d ON d.id = w.source::uuid
               LEFT JOIN access_rule r ON r.id = w.source::uuid",
            id.to_string(),
            &users,
            &sources,
        )
        .execute(&mut **tx)
        .await?
        .rows_affected();
        if written != chunk.len() as u64 {
            return Err(CoreError::Database("liste de campagne incomplète".into()));
        }
    }
    Ok(())
}

/// Checks that a campaign may open on a scope, given by its identifiers.
async fn admit_scope(
    tx: &mut Tx<'_>,
    account_group: Option<&str>,
    user_group: Option<&str>,
) -> Result<(), ReviewError> {
    // One opening at a time: the number of campaigns and their scopes.
    sqlx::query!("LOCK TABLE review_campaign IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut **tx)
        .await?;
    let current = sqlx::query!(
        r#"SELECT count(*) AS "all!",
                  count(*) FILTER (WHERE account_group_id IS NOT DISTINCT FROM $1::text::uuid
                                     AND user_group_id IS NOT DISTINCT FROM $2::text::uuid)
                      AS "same!"
           FROM review_campaign WHERE closed_at IS NULL"#,
        account_group,
        user_group,
    )
    .fetch_one(&mut **tx)
    .await?;
    if current.same > 0 {
        return refused(ReviewCode::ScopeOpen);
    }
    if current.all >= MAX_OPEN {
        return refused(ReviewCode::TooMany);
    }
    Ok(())
}

/// `event` with what the opening chose out of the ordinary.
fn with_choices(mut event: Event, self_review: bool, keep_unanswered: bool) -> Event {
    if self_review {
        event = event.text(field::ADVICE, ReviewCode::NoReviewer.as_str());
    }
    if keep_unanswered {
        event = event.bool(field::KEEP_UNANSWERED, true);
    }
    event
}

/// The `recertification.opened` record of a campaign on `scope`.
fn opened_event(opener: Opener<'_>, actor: String, scope: Scope<'_>, ids: ScopeIds) -> Event {
    let mut event = match opener {
        Opener::Admin(admin) => admin.event(EventKind::ReviewOpened, actor),
        Opener::Schedule { name, .. } => {
            core_event(EventKind::ReviewOpened).text(field::SCHEDULE, name)
        }
    };
    if let (Scope::AccountGroup(name), Some(g)) = (scope, ids.account_group) {
        event = event
            .uuid(field::ACCOUNT_GROUP_ID, g.to_bytes())
            .text(field::ACCOUNT_GROUP, name);
    }
    if let (Scope::UserGroup(name), Some(g)) = (scope, ids.user_group) {
        event = event
            .uuid(field::USER_GROUP_ID, g.to_bytes())
            .text(field::USER_GROUP, name);
    }
    event
}

/// Opens a campaign on the rights of `scope` in force at `now`, for
/// `duration_days`, decided by `reviewers` (user names; none: every holder
/// of the role `policy`). `recertification.opened` is granting.
///
/// A reviewer of the configuration who left since is ignored, as long as
/// one remains; a name given by an administrator must be right.
///
/// # Errors
///
/// [`ReviewError::Refused`] (`RVW-E005`, `-E006`, `-E009` to `-E011`,
/// `-E013`); [`CoreError::Invalid`] for a length or a number of reviewers
/// out of bounds; [`ReviewError::Core`].
pub async fn open(
    pool: &PgPool,
    opener: Opener<'_>,
    scope: Scope<'_>,
    duration_days: u32,
    reviewers: &[String],
    now: u64,
) -> Result<Opened, ReviewError> {
    let choices = Choices::default();
    open_with(
        pool,
        opener,
        scope,
        duration_days,
        (reviewers, choices),
        now,
    )
    .await
}

/// What an administrator chooses beyond the scope of a campaign.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Choices {
    /// Goes on although it is advised against (ADR-0052): the only
    /// reviewer also decides on their own rights. The campaign says so, and
    /// `recertification.opened` carries the advice. Nobody at all to review
    /// is still refused.
    pub despite_advice: bool,
    /// Keeps, at the deadline, the rights nobody answered about.
    pub keep_unanswered: bool,
}

/// [`open`], by an administrator who chooses.
///
/// # Errors
///
/// As [`open`].
pub async fn open_chosen(
    pool: &PgPool,
    admin: Admin,
    scope: Scope<'_>,
    duration_days: u32,
    (reviewers, choices): (&[String], Choices),
    now: u64,
) -> Result<Opened, ReviewError> {
    open_with(
        pool,
        Opener::Admin(admin),
        scope,
        duration_days,
        (reviewers, choices),
        now,
    )
    .await
}

async fn open_with(
    pool: &PgPool,
    opener: Opener<'_>,
    scope: Scope<'_>,
    duration_days: u32,
    (reviewers, choices): (&[String], Choices),
    now: u64,
) -> Result<Opened, ReviewError> {
    if !(MIN_CAMPAIGN_DAYS..=MAX_CAMPAIGN_DAYS).contains(&duration_days)
        || reviewers.len() > MAX_REVIEWERS
    {
        return Err(CoreError::Invalid(format!(
            "campagne : {MIN_CAMPAIGN_DAYS} à {MAX_CAMPAIGN_DAYS} jours, {MAX_REVIEWERS} \
             relecteurs nommés au plus"
        ))
        .into());
    }
    let (ids, held) = read(pool, scope, now).await?;
    if held.is_empty() {
        return refused(ReviewCode::NothingToReview);
    }
    if held.len() > MAX_ITEMS {
        return refused(ReviewCode::TooMany);
    }
    let held: Vec<Held> = held.into_iter().collect();
    let id = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
    let deadline_at = now + u64::from(duration_days) * DAY;
    let mut tx = pool.begin().await?;
    let (account_group, user_group) = ids.texts();
    admit_scope(&mut tx, account_group.as_deref(), user_group.as_deref()).await?;
    let named = eligible(&mut tx, reviewers, matches!(opener, Opener::Admin(_))).await?;
    // Everyone's rights need someone else to decide, unless who opens was
    // told that the only reviewer decides on theirs.
    let self_review = match named.as_slice() {
        [] => return refused(ReviewCode::NoReviewer),
        [one] => held.iter().any(|h| h.user == *one),
        _ => false,
    };
    if self_review && !choices.despite_advice {
        return refused(ReviewCode::NoReviewer);
    }
    let (actor, schedule) = match opener {
        Opener::Admin(admin) => (admin.actor(&mut tx).await?, None),
        Opener::Schedule { name, .. } => (audit::CORE_ACTOR.to_owned(), Some(name)),
    };
    sqlx::query!(
        "INSERT INTO review_campaign (id, schedule, account_group_id, user_group_id, opened_at,
                                      opened_by, deadline_at, named_reviewers, notice,
                                      self_review, keep_unanswered)
         VALUES ($1::text::uuid, $2, $3::text::uuid, $4::text::uuid, $5, $6, $7, $8, $9, $10,
                 $11)",
        id.to_string(),
        schedule,
        account_group,
        user_group,
        i64_of(now),
        actor,
        i64_of(deadline_at),
        !reviewers.is_empty(),
        // The opening itself announces the deadline.
        periods::notice(now, deadline_at, now),
        self_review,
        choices.keep_unanswered,
    )
    .execute(&mut *tx)
    .await?;
    if !reviewers.is_empty() {
        let named: Vec<String> = named.iter().map(Uuid::to_string).collect();
        sqlx::query!(
            "INSERT INTO review_reviewer (campaign_id, user_id)
             SELECT $1::text::uuid, u::uuid FROM unnest($2::text[]) AS u",
            id.to_string(),
            &named,
        )
        .execute(&mut *tx)
        .await?;
    }
    write_list(&mut tx, id, &held).await?;
    sqlx::query!(
        "UPDATE review_campaign SET state = 'open' WHERE id = $1::text::uuid",
        id.to_string(),
    )
    .execute(&mut *tx)
    .await?;
    if let Opener::Schedule { name, opening } = opener {
        handled(&mut tx, name, opening).await?;
    }
    let event = opened_event(opener, actor, scope, ids)
        .uuid(field::CAMPAIGN_ID, id.to_bytes())
        .u64(field::AT, now)
        .u64(field::DEADLINE_AT, deadline_at)
        .u64(field::REVIEWED_RIGHTS, held.len() as u64);
    let event = with_choices(event, self_review, choices.keep_unanswered);
    seal(tx, vec![event]).await?;
    tracing::info!(
        event = "recertification.opened",
        campaign = %id,
        rights = held.len(),
        deadline_at,
        "campagne de revue des droits ouverte"
    );
    Ok(Opened {
        id,
        rights: held.len(),
        deadline_at,
    })
}

/// The date `opening` of the schedule `name` has its campaign.
async fn handled(tx: &mut Tx<'_>, name: &str, opening: u64) -> Result<(), ReviewError> {
    sqlx::query!(
        "UPDATE review_schedule SET handled_at = $2 WHERE name = $1",
        name,
        i64_of(opening),
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Checks that `reviewer` decides on the campaign `id` at `now`; both rows
/// are locked until the end of the transaction, so that a decision and the
/// deadline never cross. Returns whether they also decide on their own
/// rights.
async fn admit(tx: &mut Tx<'_>, reviewer: Uuid, id: Uuid, now: u64) -> Result<bool, ReviewError> {
    let holds = sqlx::query_scalar!(
        r#"SELECT 1 AS "one!" FROM app_user u JOIN admin_permission r ON r.user_id = u.id
           WHERE u.id = $1::text::uuid AND u.state = 'active' AND r.permission = 'reviews.answer'
           FOR SHARE OF u"#,
        reviewer.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?;
    if holds.is_none() {
        return refused(ReviewCode::NotReviewer);
    }
    let Some(campaign) = sqlx::query!(
        r#"SELECT c.state, c.deadline_at, c.self_review,
                  NOT c.named_reviewers
                  OR EXISTS (SELECT 1 FROM review_reviewer w
                              WHERE w.campaign_id = c.id AND w.user_id = $2::text::uuid)
                      AS "reviewer!"
           FROM review_campaign c WHERE c.id = $1::text::uuid FOR SHARE OF c"#,
        id.to_string(),
        reviewer.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?
    else {
        return refused(ReviewCode::UnknownCampaign);
    };
    if !campaign.reviewer {
        return refused(ReviewCode::NotReviewer);
    }
    if campaign.state != "open" || campaign.deadline_at <= i64_of(now) {
        return refused(ReviewCode::NotOpen);
    }
    Ok(campaign.self_review)
}

/// Writes `decision` on `rights` of the campaign `id`: all of them, or
/// none. Returns whether each is a rule.
async fn decide(
    tx: &mut Tx<'_>,
    reviewer: Uuid,
    id: Uuid,
    rights: &[Held],
    decision: &str,
    now: u64,
) -> Result<Vec<(Held, bool)>, ReviewError> {
    if rights.is_empty() || rights.len() > MAX_RIGHTS {
        return Err(CoreError::Invalid(format!("1 à {MAX_RIGHTS} droits par décision")).into());
    }
    let self_review = admit(tx, reviewer, id, now).await?;
    if !self_review && rights.iter().any(|r| r.user == reviewer) {
        return refused(ReviewCode::OwnRight);
    }
    let (users, sources) = columns(rights);
    let rows = sqlx::query!(
        r#"SELECT i.user_id::text AS "user!", i.source::text AS "source!",
                  i.rule_id IS NOT NULL AS "rule!", i.decision IS NOT NULL AS "decided!"
           FROM review_item i
           WHERE i.campaign_id = $1::text::uuid
             AND (i.user_id, i.source) IN (SELECT u::uuid, s::uuid
                                             FROM unnest($2::text[], $3::text[]) AS w (u, s))
           ORDER BY i.user_id, i.source FOR UPDATE"#,
        id.to_string(),
        &users,
        &sources,
    )
    .fetch_all(&mut **tx)
    .await?;
    if rows.len() != rights.len() {
        return refused(ReviewCode::UnknownRight);
    }
    if rows.iter().any(|r| r.decided) {
        return refused(ReviewCode::AlreadyDecided);
    }
    sqlx::query!(
        "UPDATE review_item i SET decision = $4, decided_by = $5::text::uuid, decided_at = $6
         FROM unnest($2::text[], $3::text[]) AS w (u, s)
         WHERE i.campaign_id = $1::text::uuid AND i.user_id = w.u::uuid AND i.source = w.s::uuid",
        id.to_string(),
        &users,
        &sources,
        decision,
        reviewer.to_string(),
        i64_of(now),
    )
    .execute(&mut **tx)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let held = Held {
                user: uuid(&r.user)?,
                source: uuid(&r.source)?,
            };
            Ok((held, r.rule))
        })
        .collect::<Result<_, CoreError>>()?)
}

fn reviewer_event(kind: EventKind, reviewer: Uuid) -> Event {
    Event::new(
        kind,
        Outcome::Success,
        ActorKind::User,
        reviewer.to_string(),
    )
    .text(field::CHANNEL, "web")
}

/// `event`, with the advice given at the opening when `reviewer` decides
/// on their own right.
fn advised(event: Event, reviewer: Uuid, held: &Held) -> Event {
    if held.user == reviewer {
        event.text(field::ADVICE, ReviewCode::NoReviewer.as_str())
    } else {
        event
    }
}

/// Confirms `rights` as `reviewer` at `now`: they stay as they are, and
/// count as used today. One granting `right.confirmed` for each.
///
/// A right suspended since the opening (unused for long) stays suspended:
/// only an administrator gives it back.
///
/// # Errors
///
/// [`ReviewError::Refused`] (`RVW-E001` to `-E004`, `-E007`, `-E008`);
/// [`ReviewError::Core`].
pub async fn confirm(
    pool: &PgPool,
    reviewer: Uuid,
    id: Uuid,
    rights: &[Held],
    now: u64,
) -> Result<(), ReviewError> {
    let mut tx = pool.begin().await?;
    let decided = decide(&mut tx, reviewer, id, rights, "confirmed", now).await?;
    dormant::keep(&mut tx, rights, now).await?;
    let events = decided
        .iter()
        .map(|(held, rule)| {
            let event = held
                .on(reviewer_event(EventKind::RightConfirmed, reviewer), *rule)
                .uuid(field::CAMPAIGN_ID, id.to_bytes());
            advised(event, reviewer, held)
        })
        .collect();
    seal(tx, events).await?;
    tracing::info!(event = "right.confirmed", campaign = %id, reviewer = %reviewer, rights = rights.len());
    Ok(())
}

/// Withdraws `rights` as `reviewer` at `now`: each is suspended at once for
/// its holder, whose open sessions end. One protective `right.suspended`
/// for each.
///
/// # Errors
///
/// As [`confirm`].
pub async fn withdraw(
    pool: &PgPool,
    reviewer: Uuid,
    id: Uuid,
    rights: &[Held],
    now: u64,
) -> Result<(), ReviewError> {
    let origin = SuspensionOrigin::Review;
    let mut tx = pool.begin().await?;
    let decided = decide(&mut tx, reviewer, id, rights, "withdrawn", now).await?;
    suspend(&mut tx, rights, origin, Some(id), now).await?;
    dormant::unflag(&mut tx, rights).await?;
    notify_audit(&mut tx).await?;
    for right in decided {
        let event = reviewer_event(EventKind::RightSuspended, reviewer);
        let event = suspended_event(event, right, origin, Some(id));
        audit::append_protective(&mut tx, advised(event, reviewer, &right.0)).await;
    }
    tx.commit().await?;
    tracing::info!(event = "right.suspended", origin = "review", campaign = %id, reviewer = %reviewer, rights = rights.len());
    Ok(())
}

/// Locks the campaign `id`, still open: its opening and its deadline.
async fn lock_open(tx: &mut Tx<'_>, id: Uuid) -> Result<(u64, u64), ReviewError> {
    let Some(row) = sqlx::query!(
        "SELECT state, opened_at, deadline_at FROM review_campaign
         WHERE id = $1::text::uuid FOR UPDATE",
        id.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?
    else {
        return refused(ReviewCode::UnknownCampaign);
    };
    if row.state != "open" {
        return refused(ReviewCode::NotOpen);
    }
    Ok((
        u64::try_from(row.opened_at).unwrap_or(0),
        u64::try_from(row.deadline_at).unwrap_or(0),
    ))
}

/// Puts the deadline of the campaign `id` off by `days` as `admin`; at most
/// 90 days from `now`. `recertification.extended` is granting. Returns the
/// new deadline.
///
/// # Errors
///
/// [`ReviewError::Refused`] (`RVW-E001`, `-E007`, `-E012`);
/// [`ReviewError::Core`].
pub async fn extend(
    pool: &PgPool,
    admin: Admin,
    id: Uuid,
    days: u32,
    now: u64,
) -> Result<u64, ReviewError> {
    let mut tx = pool.begin().await?;
    let (opened_at, before) = lock_open(&mut tx, id).await?;
    let deadline_at = before.max(now) + u64::from(days) * DAY;
    if days == 0 || deadline_at > now + u64::from(MAX_CAMPAIGN_DAYS) * DAY {
        return refused(ReviewCode::TooFar);
    }
    sqlx::query!(
        "UPDATE review_campaign SET deadline_at = $2, notice = $3 WHERE id = $1::text::uuid",
        id.to_string(),
        i64_of(deadline_at),
        periods::notice(opened_at, deadline_at, now),
    )
    .execute(&mut *tx)
    .await?;
    let actor = admin.actor(&mut tx).await?;
    let event = admin
        .event(EventKind::ReviewExtended, actor)
        .uuid(field::CAMPAIGN_ID, id.to_bytes())
        .u64(field::DEADLINE_AT, deadline_at);
    seal(tx, vec![event]).await?;
    tracing::info!(event = "recertification.extended", campaign = %id, deadline_at);
    Ok(deadline_at)
}

/// Stops the campaign `id` as `admin`: nothing unanswered is suspended,
/// what was withdrawn stays so. `recertification.cancelled` is granting.
///
/// # Errors
///
/// [`ReviewError::Refused`] (`RVW-E001`, `-E007`); [`ReviewError::Core`].
pub async fn cancel(pool: &PgPool, admin: Admin, id: Uuid, now: u64) -> Result<(), ReviewError> {
    let mut tx = pool.begin().await?;
    lock_open(&mut tx, id).await?;
    sqlx::query!(
        "UPDATE review_campaign SET state = 'cancelled', closed_at = $2 WHERE id = $1::text::uuid",
        id.to_string(),
        i64_of(now),
    )
    .execute(&mut *tx)
    .await?;
    let undecided = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!" FROM review_item
           WHERE campaign_id = $1::text::uuid AND decision IS NULL"#,
        id.to_string(),
    )
    .fetch_one(&mut *tx)
    .await?;
    let actor = admin.actor(&mut tx).await?;
    let event = admin
        .event(EventKind::ReviewCancelled, actor)
        .uuid(field::CAMPAIGN_ID, id.to_bytes())
        .u64(field::UNDECIDED, u64::try_from(undecided).unwrap_or(0));
    seal(tx, vec![event]).await?;
    tracing::warn!(event = "recertification.cancelled", campaign = %id, "campagne annulée");
    Ok(())
}
