//! Who had access to what at a past instant (ADR-0040): `ostena audit
//! access-at`, for a user of the audit role.
//!
//! The policy of the instant is rebuilt as a [`Snapshot`], in one
//! repeatable-read transaction, then decided by the decision point itself
//! ([`CompiledPolicy`], ADR-0022): the rules are never evaluated by another
//! code. The rebuilding reads
//!
//! - the rights and rules, created then revoked, never changed;
//! - the memberships, the disablings, the time zones and the approval
//!   requirements, the rights suspended for one person (section 10), still
//!   in place, by the date they started;
//! - those that ended since, in `access_history` (migration 35).
//!
//! What the core checks before the decision point (user active, resource
//! and account enabled, protocol served by the resource) is checked here on
//! the state of the instant, in the same order and with the same codes as
//! [`crate::access`]. What is not a right is left out: whether the person
//! could log in, whether an agent was connected.
//!
//! Before `access_history_start.known_since`, the answer is that the core
//! does not know, never an empty list. An account erased since is missing
//! from the answer, which then says so (`erased_since`).
//!
//! An instant is a whole second; a change made in that second, after its
//! start, is not in the answer.
//!
//! One answer is built at a time, off the threads of the runtime, and holds
//! at most [`MAX_ACCESSES_AT`] accesses.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroU16;

use ostena_common::api::history::{
    ACCESS_AT_FORMAT, AccessAt, AccessQuestion, EntryAt, MAX_ACCESS_AT, MAX_ACCESSES_AT, PersonAt,
    RequestAt, ResourceAt, RuleAt, StateAt,
};
use ostena_policy::{
    AccountGroupId, AccountId, CompiledPolicy, Decision, NamedDecision, Protocol, Rule, RuleId,
    Snapshot, UserGroupId, UserId,
};
use ostena_tunnel::Uuid;
use sqlx::{PgConnection, PgPool};
use tokio::sync::Semaphore;

use crate::access;
use crate::error::CoreError;
use crate::inventory::{Requirement, requirement, strictest};
use crate::policy::{self, AccessRuleRow, RightRow, id128, uuid_of};
use crate::store::{i64_of, uuid};

/// One answer at a time: each holds the whole policy of its instant.
static ONE: Semaphore = Semaphore::const_new(1);

/// What [`build`] found.
#[derive(Debug)]
pub enum Built {
    /// No person, resource or account of that name: what is unknown.
    Unknown(&'static str),
    /// The instant is in the future.
    Future,
    /// The document would be larger than [`MAX_ACCESS_AT`].
    TooLarge,
    /// The answer.
    Done(Box<Answer>),
}

/// An answer and what the audit chain records of it.
#[derive(Debug)]
pub struct Answer {
    /// The answer.
    pub content: AccessAt,
    /// The same, as served: JSON.
    pub document: Vec<u8>,
    /// SHA-256 of [`Self::document`].
    pub sha256: [u8; 32],
    /// The person asked about.
    pub user: Option<Uuid>,
    /// The resource asked about.
    pub resource: Option<Uuid>,
    /// The account asked about.
    pub account: Option<Uuid>,
}

/// An account of the inventory, as it was.
struct Account {
    id: AccountId,
    name: String,
    state: StateAt,
    resource: String,
    resource_id: String,
    resource_state: StateAt,
    ssh: bool,
    rdp: bool,
    vnc: bool,
    web: Option<bool>,
}

/// A person, as they were.
pub(crate) struct Person {
    name: String,
    pub(crate) state: StateAt,
}

fn seconds(value: Option<i64>) -> u64 {
    value.and_then(|v| u64::try_from(v).ok()).unwrap_or(0)
}

const fn state(existed: bool, disabled: bool) -> StateAt {
    match (existed, disabled) {
        (false, _) => StateAt::Absent,
        (true, true) => StateAt::Disabled,
        (true, false) => StateAt::Active,
    }
}

/// Answers `question` at `now`.
///
/// # Errors
///
/// [`CoreError::Database`], [`CoreError::Policy`] (`POL-E004`) if the
/// policy of the instant does not compile.
pub async fn build(pool: &PgPool, question: &AccessQuestion, now: u64) -> Result<Built, CoreError> {
    if question.at > now {
        return Ok(Built::Future);
    }
    let _one = ONE
        .acquire()
        .await
        .map_err(|e| CoreError::Database(e.to_string()))?;
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let conn = &mut *tx;
    let at = i64_of(question.at);
    let start = sqlx::query!(
        r#"SELECT ceil(extract(epoch FROM known_since))::bigint AS "known_since!",
                  known_since <= to_timestamp($1::bigint) AS "known!",
                  CASE WHEN last_erasure > to_timestamp($1::bigint)
                       THEN ceil(extract(epoch FROM last_erasure))::bigint END AS erased
           FROM access_history_start"#,
        at,
    )
    .fetch_one(&mut *conn)
    .await?;
    let user = match &question.user {
        Some(name) => match person(conn, name, at).await? {
            Some(found) => Some(found),
            None => return Ok(Built::Unknown("personne")),
        },
        None => None,
    };
    let resource = match &question.resource {
        Some(name) => match resource(conn, name, at).await? {
            Some(found) => Some(found),
            None => return Ok(Built::Unknown("ressource")),
        },
        None => None,
    };
    let account = match (&resource, &question.account) {
        (Some(r), Some(name)) => {
            let id = sqlx::query_scalar!(
                r#"SELECT id::text AS "id!" FROM target_account
                   WHERE resource_id = $1::text::uuid AND name = $2"#,
                r.id,
                name,
            )
            .fetch_optional(&mut *conn)
            .await?;
            match id {
                Some(id) => Some(uuid(&id)?),
                None => return Ok(Built::Unknown("compte")),
            }
        }
        _ => None,
    };
    let ids = (
        user.as_ref().map(|u| uuid(&u.id)).transpose()?,
        resource.as_ref().map(|r| uuid(&r.id)).transpose()?,
        account,
    );
    let mut content = AccessAt {
        format: ACCESS_AT_FORMAT.into(),
        generated_at: now,
        question: question.clone(),
        known_since: seconds(Some(start.known_since)),
        known: start.known,
        erased_since: start.erased.and_then(|e| u64::try_from(e).ok()),
        user: None,
        resource: None,
        entries: Vec::new(),
        total: 0,
        truncated: false,
        rules: BTreeMap::new(),
    };
    if start.known {
        content.user = user;
        content.resource = resource;
        accesses(conn, &mut content, ids).await?;
    }
    tx.commit().await?;
    let document = serde_json::to_vec(&content).map_err(|e| CoreError::Database(e.to_string()))?;
    if document.len() > MAX_ACCESS_AT {
        return Ok(Built::TooLarge);
    }
    Ok(Built::Done(Box::new(Answer {
        sha256: ostena_crypto::sha256::digest(&document),
        document,
        content,
        user: ids.0,
        resource: ids.1,
        account: ids.2,
    })))
}

/// The person `name`, their groups and roles at `at`.
async fn person(
    conn: &mut PgConnection,
    name: &str,
    at: i64,
) -> Result<Option<PersonAt>, CoreError> {
    let Some(row) = sqlx::query!(
        r#"SELECT u.id::text AS "id!", u.created_at <= to_timestamp($2::bigint) AS "existed!",
                  (COALESCE(u.disabled_at <= to_timestamp($2::bigint), false)
                   OR EXISTS (SELECT 1 FROM access_history h
                               WHERE h.kind = 'user_disabled' AND h.subject = u.id
                                 AND h.started_at <= to_timestamp($2::bigint)
                                 AND h.ended_at > to_timestamp($2::bigint))) AS "disabled!"
           FROM app_user u WHERE u.name = $1 AND u.erased_at IS NULL"#,
        name,
        at,
    )
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let groups = sqlx::query_scalar!(
        r#"SELECT DISTINCT g.name FROM user_group g
           WHERE g.id IN (SELECT m.group_id FROM user_group_member m
                           WHERE m.user_id = $1::text::uuid
                             AND m.added_at <= to_timestamp($2::bigint)
                          UNION ALL
                          SELECT h.object FROM access_history h
                           WHERE h.kind = 'user_group_member' AND h.subject = $1::text::uuid
                             AND h.started_at <= to_timestamp($2::bigint)
                             AND h.ended_at > to_timestamp($2::bigint))
           ORDER BY g.name"#,
        row.id,
        at,
    )
    .fetch_all(&mut *conn)
    .await?;
    let roles = sqlx::query_scalar!(
        r#"SELECT role AS "role!" FROM user_role
            WHERE user_id = $1::text::uuid AND granted_at <= to_timestamp($2::bigint)
           UNION
           SELECT value FROM access_history
            WHERE kind = 'user_role' AND subject = $1::text::uuid
              AND started_at <= to_timestamp($2::bigint)
              AND ended_at > to_timestamp($2::bigint)
           ORDER BY 1"#,
        row.id,
        at,
    )
    .fetch_all(&mut *conn)
    .await?;
    Ok(Some(PersonAt {
        id: row.id,
        name: name.to_owned(),
        state: state(row.existed, row.disabled),
        groups,
        roles,
    }))
}

/// The resource `name` at `at`.
async fn resource(
    conn: &mut PgConnection,
    name: &str,
    at: i64,
) -> Result<Option<ResourceAt>, CoreError> {
    let Some(row) = sqlx::query!(
        r#"SELECT r.id::text AS "id!", r.created_at <= to_timestamp($2::bigint) AS "existed!",
                  (COALESCE(r.disabled_at <= to_timestamp($2::bigint), false)
                   OR EXISTS (SELECT 1 FROM access_history h
                               WHERE h.kind = 'resource_disabled' AND h.subject = r.id
                                 AND h.started_at <= to_timestamp($2::bigint)
                                 AND h.ended_at > to_timestamp($2::bigint))) AS "disabled!",
                  CASE WHEN z.subject IS NULL THEN r.time_zone ELSE z.value END AS time_zone
           FROM resource r
           LEFT JOIN LATERAL (SELECT h.subject, h.value FROM access_history h
                               WHERE h.kind = 'resource_time_zone' AND h.subject = r.id
                                 AND h.ended_at > to_timestamp($2::bigint)
                               ORDER BY h.ended_at, h.id LIMIT 1) z ON true
           WHERE r.name = $1"#,
        name,
        at,
    )
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(ResourceAt {
        id: row.id,
        name: name.to_owned(),
        state: state(row.existed, row.disabled),
        time_zone: row.time_zone,
    }))
}

/// Fills `content` with the accesses of its question, whose person,
/// resource and account are `ids`.
async fn accesses(
    conn: &mut PgConnection,
    content: &mut AccessAt,
    (user, resource, account): (Option<Uuid>, Option<Uuid>, Option<Uuid>),
) -> Result<(), CoreError> {
    let at = content.question.at;
    let snapshot = snapshot_at(conn, at).await?;
    let user = user.map(|u| UserId(id128(u)));
    let (policy, of_user, snapshot) = off_runtime(move || {
        let policy = CompiledPolicy::compile(&snapshot)?;
        let decisions = user.map(|u| policy.decisions_of_user(u, at));
        Ok::<_, CoreError>((policy, decisions, snapshot))
    })
    .await??;
    let accounts = if let Some(r) = resource {
        accounts_of(conn, r, account, at).await?
    } else {
        let mut ids: Vec<String> = of_user
            .iter()
            .flatten()
            .map(|d| uuid_of(d.account.0).to_string())
            .collect();
        ids.dedup();
        accounts_named(conn, &ids, at).await?
    };
    let people = people(conn, user, at).await?;
    let requirements = requirements_at(conn, &snapshot, at).await?;
    let refused = content.question.refused;
    let (entries, total, rules) = off_runtime(move || {
        let mut kept = Kept::new(refused);
        let of_user = of_user.map(|decisions| {
            let mut by_account: HashMap<AccountId, Vec<NamedDecision>> = HashMap::new();
            for d in decisions {
                by_account.entry(d.account).or_default().push(d);
            }
            by_account
        });
        for account in &accounts {
            let mut decisions = match &of_user {
                Some(by_account) => by_account.get(&account.id).cloned().unwrap_or_default(),
                None => policy.decisions_on_account(account.id, at),
            };
            decisions.sort_by(|a, b| {
                let name = |d: &NamedDecision| people.get(&d.user).map(|p| p.name.as_str());
                (name(a), a.protocol).cmp(&(name(b), b.protocol))
            });
            let required = requirements.of(account);
            for d in &decisions {
                // Not there at the instant, or erased since.
                if let Some(person) = people.get(&d.user) {
                    kept.add(d, person, account, required);
                }
            }
        }
        (kept.entries, kept.total, kept.rules)
    })
    .await?;
    content.truncated = total > entries.len() as u64;
    content.total = total;
    content.entries = entries;
    let ids: Vec<String> = rules.into_iter().map(|r| uuid_of(r).to_string()).collect();
    content.rules = rules_named(conn, &ids).await?;
    Ok(())
}

/// Runs `work`, long for a large policy, off the threads of the runtime.
pub(crate) async fn off_runtime<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, CoreError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| CoreError::Database(format!("calcul interrompu : {e}")))
}

/// The accesses kept for the answer.
struct Kept {
    refused: bool,
    entries: Vec<EntryAt>,
    total: u64,
    /// The rules they name.
    rules: HashSet<u128>,
}

impl Kept {
    fn new(refused: bool) -> Self {
        Self {
            refused,
            entries: Vec::new(),
            total: 0,
            rules: HashSet::new(),
        }
    }

    fn add(
        &mut self,
        d: &NamedDecision,
        person: &Person,
        account: &Account,
        required: Requirement,
    ) {
        let (allowed, code) = match (before_decision(person, account, d.protocol), &d.decision) {
            (Some(code), _) => (None, Some(code)),
            (None, Decision::Allow(a)) => (Some(a), None),
            (None, Decision::Deny(denied)) => (None, Some(denied.code.as_str())),
        };
        if allowed.is_none() && !self.refused {
            return;
        }
        self.total += 1;
        if self.entries.len() >= MAX_ACCESSES_AT {
            return;
        }
        let rule = match &d.decision {
            Decision::Allow(a) => Some(a.rule),
            Decision::Deny(denied) => denied.rule,
        };
        let restricted_by = allowed.and_then(|a| a.restricted_by);
        self.rules
            .extend(rule.iter().chain(&restricted_by).map(|r| r.0));
        self.entries.push(EntryAt {
            user_id: uuid_of(d.user.0).to_string(),
            user: person.name.clone(),
            resource: account.resource.clone(),
            account: account.name.clone(),
            protocol: d.protocol.name().into(),
            allowed: allowed.is_some(),
            code: code.map(str::to_owned),
            rule: rule.map(|r| uuid_of(r.0).to_string()),
            functions: allowed.map_or_else(Vec::new, |a| {
                a.functions.iter().map(|f| f.name().to_owned()).collect()
            }),
            max_session_secs: allowed.map(|a| a.max_session_secs),
            max_file_mib: allowed.and_then(|a| a.max_file_mib).map(NonZeroU16::get),
            window_until: allowed.and_then(|a| a.window_until),
            restricted_by: restricted_by.map(|r| uuid_of(r.0).to_string()),
            approvals_required: required.approvals,
            ticket_required: required.ticket,
        });
    }
}

/// What the core checks before the decision point ([`crate::access`]), on
/// the state of the instant: the code of the refusal, if any.
fn before_decision(person: &Person, account: &Account, protocol: Protocol) -> Option<&'static str> {
    if person.state != StateAt::Active {
        return Some(access::USER_INACTIVE);
    }
    if account.resource_state != StateAt::Active {
        return Some(access::RESOURCE_UNKNOWN);
    }
    let served = match protocol {
        Protocol::Ssh => (!account.ssh).then_some(access::HOST_KEY_MISSING),
        Protocol::Rdp => (!account.rdp).then_some(access::RDP_NOT_CONFIGURED),
        Protocol::Vnc => (!account.vnc).then_some(access::VNC_NOT_CONFIGURED),
        Protocol::Web => match account.web {
            None => Some(access::WEB_NOT_CONFIGURED),
            Some(false) => Some(access::WEB_ISOLATED),
            Some(true) => None,
        },
    };
    served.or_else(|| (account.state != StateAt::Active).then_some(access::ACCOUNT_UNKNOWN))
}

/// An account and its resource, as read.
#[expect(clippy::struct_excessive_bools, reason = "the columns of the query")]
struct AccountRow {
    id: String,
    name: String,
    existed: bool,
    disabled: bool,
    resource: String,
    resource_id: String,
    resource_existed: bool,
    resource_disabled: bool,
    ssh: bool,
    rdp: bool,
    vnc: bool,
    web: Option<bool>,
}

impl AccountRow {
    fn account(self) -> Result<Account, CoreError> {
        Ok(Account {
            id: AccountId(id128(uuid(&self.id)?)),
            name: self.name,
            state: state(self.existed, self.disabled),
            resource: self.resource,
            resource_id: self.resource_id,
            resource_state: state(self.resource_existed, self.resource_disabled),
            ssh: self.ssh,
            rdp: self.rdp,
            vnc: self.vnc,
            web: self.web,
        })
    }
}

/// The accounts of `resource`, or only `account`, by name.
async fn accounts_of(
    conn: &mut PgConnection,
    resource: Uuid,
    account: Option<Uuid>,
    at: u64,
) -> Result<Vec<Account>, CoreError> {
    let ids = match account {
        Some(a) => vec![a.to_string()],
        None => {
            sqlx::query_scalar!(
                r#"SELECT id::text AS "id!" FROM target_account
                   WHERE resource_id = $1::text::uuid"#,
                resource.to_string(),
            )
            .fetch_all(&mut *conn)
            .await?
        }
    };
    accounts_named(conn, &ids, at).await
}

/// The accounts `ids` at `at`, by resource then name. The settings of the
/// protocols are those of the creation of the resource: they never change.
async fn accounts_named(
    conn: &mut PgConnection,
    ids: &[String],
    at: u64,
) -> Result<Vec<Account>, CoreError> {
    sqlx::query_as!(
        AccountRow,
        r#"WITH lifted AS (SELECT kind, subject FROM access_history
                            WHERE kind IN ('account_disabled', 'resource_disabled')
                              AND started_at <= to_timestamp($2::bigint)
                              AND ended_at > to_timestamp($2::bigint))
           SELECT a.id::text AS "id!", a.name, r.name AS resource, r.id::text AS "resource_id!",
                  a.created_at <= to_timestamp($2::bigint) AS "existed!",
                  (COALESCE(a.disabled_at <= to_timestamp($2::bigint), false)
                   OR EXISTS (SELECT 1 FROM lifted l WHERE l.kind = 'account_disabled'
                                                       AND l.subject = a.id)) AS "disabled!",
                  r.created_at <= to_timestamp($2::bigint) AS "resource_existed!",
                  (COALESCE(r.disabled_at <= to_timestamp($2::bigint), false)
                   OR EXISTS (SELECT 1 FROM lifted l WHERE l.kind = 'resource_disabled'
                                                       AND l.subject = r.id))
                      AS "resource_disabled!",
                  r.ssh_host_p256_public IS NOT NULL AS "ssh!",
                  r.rdp_port IS NOT NULL AS "rdp!",
                  r.vnc_port IS NOT NULL AS "vnc!",
                  CASE WHEN r.web_mode IS NOT NULL
                       THEN r.web_mode = 'proxy' OR r.web_auth = 'none' END AS web
           FROM target_account a JOIN resource r ON r.id = a.resource_id
           WHERE a.id = ANY($1::text[]::uuid[])
           ORDER BY r.name, a.name"#,
        ids,
        i64_of(at),
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(AccountRow::account)
    .collect()
}

/// The people who existed at `at`, or only `user`.
pub(crate) async fn people(
    conn: &mut PgConnection,
    user: Option<UserId>,
    at: u64,
) -> Result<HashMap<UserId, Person>, CoreError> {
    sqlx::query!(
        r#"SELECT u.id::text AS "id!", u.name,
                  (COALESCE(u.disabled_at <= to_timestamp($2::bigint), false)
                   OR EXISTS (SELECT 1 FROM access_history h
                               WHERE h.kind = 'user_disabled' AND h.subject = u.id
                                 AND h.started_at <= to_timestamp($2::bigint)
                                 AND h.ended_at > to_timestamp($2::bigint))) AS "disabled!"
           FROM app_user u
           WHERE u.erased_at IS NULL AND u.created_at <= to_timestamp($2::bigint)
             AND ($1::text IS NULL OR u.id = $1::text::uuid)"#,
        user.map(|u| uuid_of(u.0).to_string()),
        i64_of(at),
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| {
        Ok((
            UserId(id128(uuid(&r.id)?)),
            Person {
                name: r.name,
                state: state(true, r.disabled),
            },
        ))
    })
    .collect()
}

/// What the access requests required at an instant (ADR-0039).
#[derive(Default)]
struct Requirements {
    everything: Vec<Requirement>,
    by_resource: HashMap<String, Requirement>,
    by_group: HashMap<AccountGroupId, Requirement>,
    /// The groups with a requirement, by account.
    groups_of: HashMap<AccountId, Vec<AccountGroupId>>,
}

impl Requirements {
    fn of(&self, account: &Account) -> Requirement {
        let groups = self.groups_of.get(&account.id);
        strictest(
            self.everything
                .iter()
                .chain(self.by_resource.get(&account.resource_id))
                .chain(
                    groups
                        .into_iter()
                        .flatten()
                        .filter_map(|g| self.by_group.get(g)),
                )
                .copied(),
        )
    }
}

/// The requirements in force at `at`, with the memberships of `snapshot`.
async fn requirements_at(
    conn: &mut PgConnection,
    snapshot: &Snapshot,
    at: u64,
) -> Result<Requirements, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT resource_id::text AS resource, account_group_id::text AS account_group,
                  approvals AS "approvals!", ticket_required AS "ticket!"
           FROM approval_requirement WHERE set_at <= to_timestamp($1::bigint)
           UNION ALL
           SELECT subject::text, object::text, split_part(value, ':', 1)::smallint,
                  split_part(value, ':', 2)::boolean
           FROM access_history
           WHERE kind = 'approval_requirement' AND started_at <= to_timestamp($1::bigint)
             AND ended_at > to_timestamp($1::bigint)"#,
        i64_of(at),
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut all = Requirements::default();
    for r in rows {
        let required = requirement(r.approvals, r.ticket);
        match (r.resource, r.account_group) {
            (Some(resource), _) => {
                all.by_resource.insert(resource, required);
            }
            (None, Some(group)) => {
                all.by_group
                    .insert(AccountGroupId(id128(uuid(&group)?)), required);
            }
            (None, None) => all.everything.push(required),
        }
    }
    if !all.by_group.is_empty() {
        for (group, account) in &snapshot.account_groups {
            if all.by_group.contains_key(group) {
                all.groups_of.entry(*account).or_default().push(*group);
            }
        }
    }
    Ok(all)
}

/// The policy as it was at the start of the second `at`: the rights and
/// rules created before and not revoked yet, the members of the groups and
/// the time zones of then. Its version is 0: it is only decided with, never
/// installed.
///
/// # Errors
///
/// [`CoreError::Database`].
#[allow(clippy::too_many_lines, reason = "one transaction, read in order")]
pub async fn snapshot_at(conn: &mut PgConnection, at: u64) -> Result<Snapshot, CoreError> {
    let instant = i64_of(at);
    let rights = sqlx::query_as!(
        RightRow,
        r#"SELECT id::text AS "id!", user_id::text AS "user!", account_id::text AS "account!",
                  protocol, valid_from, valid_until, max_session_secs, functions, max_file_mib
           FROM access_right
           WHERE created_at <= to_timestamp($1::bigint)
             AND (revoked_at IS NULL OR revoked_at > to_timestamp($1::bigint))
             AND valid_until > $1"#,
        instant,
    )
    .fetch_all(&mut *conn)
    .await?;
    let access_rules = sqlx::query_as!(
        AccessRuleRow,
        r#"SELECT r.id::text AS "id!", r.user_id::text AS "user?",
                  r.user_group_id::text AS "user_group?", r.account_id::text AS "account?",
                  r.account_group_id::text AS "account_group?", r.protocols AS "protocols!",
                  r.effect AS "effect!", r.functions AS "functions!", r.max_session_secs,
                  r.valid_from AS "valid_from!", r.valid_until,
                  r.schedule_id::text AS "schedule?", r.on_request AS "on_request!",
                  r.max_file_mib, r.network_id::text AS "network?",
                  e.source_rule_id::text AS "emergency_source?"
           FROM access_rule r LEFT JOIN emergency_access e ON e.id = r.emergency_id
           WHERE r.created_at <= to_timestamp($1::bigint)
             AND (r.revoked_at IS NULL OR r.revoked_at > to_timestamp($1::bigint))
             AND (r.valid_until IS NULL OR r.valid_until > $1)"#,
        instant,
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut rules = rights
        .iter()
        .map(RightRow::rule)
        .filter_map(Result::transpose)
        .collect::<Result<Vec<Rule>, CoreError>>()?;
    let user_groups = sqlx::query!(
        r#"SELECT group_id::text AS "group!", user_id::text AS "user!" FROM user_group_member
            WHERE added_at <= to_timestamp($1::bigint)
           UNION ALL
           SELECT object::text, subject::text FROM access_history
            WHERE kind = 'user_group_member' AND started_at <= to_timestamp($1::bigint)
              AND ended_at > to_timestamp($1::bigint)"#,
        instant,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| {
        Ok((
            UserGroupId(id128(uuid(&r.group)?)),
            UserId(id128(uuid(&r.user)?)),
        ))
    })
    .collect::<Result<Vec<_>, CoreError>>()?;
    let account_groups = sqlx::query!(
        r#"SELECT group_id::text AS "group!", account_id::text AS "account!"
            FROM account_group_member WHERE added_at <= to_timestamp($1::bigint)
           UNION ALL
           SELECT object::text, subject::text FROM access_history
            WHERE kind = 'account_group_member' AND started_at <= to_timestamp($1::bigint)
              AND ended_at > to_timestamp($1::bigint)"#,
        instant,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| {
        Ok((
            AccountGroupId(id128(uuid(&r.group)?)),
            AccountId(id128(uuid(&r.account)?)),
        ))
    })
    .collect::<Result<Vec<_>, CoreError>>()?;
    // The zone of then is the first one replaced since, or the one in place.
    let account_zones = sqlx::query!(
        r#"WITH replaced AS (SELECT DISTINCT ON (subject) subject, value FROM access_history
                              WHERE kind = 'resource_time_zone'
                                AND ended_at > to_timestamp($1::bigint)
                              ORDER BY subject, ended_at, id),
                zoned AS (SELECT r.id, CASE WHEN p.subject IS NULL THEN r.time_zone
                                            ELSE p.value END AS zone
                          FROM resource r LEFT JOIN replaced p ON p.subject = r.id)
           SELECT a.id::text AS "account!", z.zone AS "zone!"
           FROM target_account a JOIN zoned z ON z.id = a.resource_id
           WHERE z.zone IS NOT NULL"#,
        instant,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| Ok((AccountId(id128(uuid(&r.account)?)), r.zone)))
    .collect::<Result<Vec<_>, CoreError>>()?;
    let suspended = suspended_at(conn, instant).await?;
    rules.extend(policy::in_force(
        &access_rules,
        &user_groups,
        &account_groups,
        &suspended,
    )?);
    Ok(Snapshot {
        version: 0,
        user_groups,
        account_groups,
        rules,
        // They never change; one created since is named by no rule of then.
        schedules: policy::schedules(conn).await?,
        networks: policy::networks(conn).await?,
        account_zones,
        suspended,
    })
}

/// The rights suspended for one person at `instant` (section 10).
async fn suspended_at(
    conn: &mut PgConnection,
    instant: i64,
) -> Result<Vec<(RuleId, UserId)>, CoreError> {
    sqlx::query!(
        r#"SELECT source::text AS "source!", user_id::text AS "user!" FROM right_suspension
            WHERE created_at <= to_timestamp($1::bigint)
           UNION ALL
           SELECT object::text, subject::text FROM access_history
            WHERE kind = 'right_suspended' AND started_at <= to_timestamp($1::bigint)
              AND ended_at > to_timestamp($1::bigint)"#,
        instant,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|r| policy::suspended(&r.source, &r.user))
    .collect()
}

/// The rules and rights `ids`, as the answer shows them.
async fn rules_named(
    conn: &mut PgConnection,
    ids: &[String],
) -> Result<BTreeMap<String, RuleAt>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT ar.id::text AS "id!", 'rule' AS "kind!",
                  coalesce('user:' || u.name, 'group:' || ug.name) AS "subject!",
                  coalesce(a.name || '@' || r.name, 'group:' || ag.name) AS "target!",
                  ar.effect AS "effect!", ar.valid_from AS "valid_from!", ar.valid_until,
                  s.name AS "schedule?", n.name AS "network?", ar.created_by AS "created_by!",
                  extract(epoch FROM ar.revoked_at)::bigint AS revoked_at,
                  ar.request_id::text AS request, ar.emergency_id::text AS emergency,
                  ARRAY(SELECT p.name FROM access_request_approval q
                         JOIN app_user p ON p.id = q.approver_id
                         WHERE q.request_id = ar.request_id
                         ORDER BY q.approved_at, p.name) AS "approvers!"
           FROM access_rule ar
           LEFT JOIN access_schedule s ON s.id = ar.schedule_id
           LEFT JOIN source_network n ON n.id = ar.network_id
           LEFT JOIN app_user u ON u.id = ar.user_id
           LEFT JOIN user_group ug ON ug.id = ar.user_group_id
           LEFT JOIN target_account a ON a.id = ar.account_id
           LEFT JOIN resource r ON r.id = a.resource_id
           LEFT JOIN account_group ag ON ag.id = ar.account_group_id
           WHERE ar.id = ANY($1::text[]::uuid[])
           UNION ALL
           SELECT ar.id::text, 'right', 'user:' || u.name, a.name || '@' || r.name, 'allow',
                  ar.valid_from, ar.valid_until, NULL, NULL, ar.created_by,
                  extract(epoch FROM ar.revoked_at)::bigint, NULL, NULL, '{}'
           FROM access_right ar
           JOIN app_user u ON u.id = ar.user_id
           JOIN target_account a ON a.id = ar.account_id
           JOIN resource r ON r.id = a.resource_id
           WHERE ar.id = ANY($1::text[]::uuid[])"#,
        ids,
    )
    .fetch_all(&mut *conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let approvers = r.approvers;
            (
                r.id,
                RuleAt {
                    kind: r.kind,
                    subject: r.subject,
                    target: r.target,
                    effect: r.effect,
                    valid_from: r.valid_from,
                    valid_until: r.valid_until,
                    schedule: r.schedule,
                    network: r.network,
                    created_by: r.created_by,
                    revoked_at: r.revoked_at,
                    request: r.request.map(|id| RequestAt { id, approvers }),
                    emergency: r.emergency,
                },
            )
        })
        .collect())
}
