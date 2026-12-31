//! The access policy of the core in its decision point (ADR-0022).
//!
//! The policy is read from PostgreSQL as a whole, compiled and installed in
//! a [`Pdp`]. Its rules are the rights of ADR-0014 (one user, one account,
//! SSH, functions, until a date) and the access rules (users or groups of
//! users, accounts or groups of accounts, protocols, allowing or refusing).
//! Its version is the one of the database (`policy_version`), raised by
//! every change of what it reads. A reload is asked after each change
//! (notice `policy`), when lost notices are replayed, and when a decision
//! finds the policy behind the database ([`crate::access`]).
//! Reloads are serialized and merged: a reload asked while another one
//! reads the database runs once more after it, never in parallel, so a
//! slower reload never installs older rules.
//!
//! A reload that fails leaves the policy invalidated: every access is
//! refused (`POL-E003`) until the next reload succeeds.

use std::num::NonZeroU16;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_policy::roles::{self, AdminRole, Separation};
use ostena_policy::{
    AccountGroupId, AccountId, CompiledPolicy, Decision, Effect, Functions, Installed, NetworkId,
    Origin, Pdp, Prefix, Protocol, Protocols, Request, Rule, RuleId, Schedule, ScheduleId, Slot,
    Snapshot, SourceNetwork, Stats, Subject, Target, UserGroupId, UserId, Weekdays,
};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::audit::{self, Recorder};
use crate::error::CoreError;
use crate::store::{truncate, uuid};

/// The 128 bits of a UUID, as the decision point names it.
pub const fn id128(id: Uuid) -> u128 {
    u128::from_be_bytes(id.to_bytes())
}

/// The UUID of an identifier of the decision point.
pub const fn uuid_of(id: u128) -> Uuid {
    Uuid::from_bytes(id.to_be_bytes())
}

/// The functions of the decision point carried by the functions of a right.
pub fn functions(right: crate::functions::Functions) -> Functions {
    // Same bits (ADR-0004); an unknown bit cannot come from a right, and
    // would give no function.
    Functions::from_bits(right.rights().bits()).unwrap_or(Functions::NONE)
}

/// The version of the policy in the database (`policy_version`).
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn stored_version(conn: &mut sqlx::PgConnection) -> Result<u64, CoreError> {
    let version = sqlx::query_scalar!("SELECT version FROM policy_version")
        .fetch_one(&mut *conn)
        .await?;
    Ok(u64::try_from(version).unwrap_or(0))
}

/// The protocols named by a rule; an unknown name is left out.
fn protocols(names: &[String]) -> Protocols {
    names.iter().filter_map(|n| Protocol::parse(n)).collect()
}

/// The policy valid at `now` or later and its version, read in one
/// repeatable-read transaction: the rights neither revoked nor ended, the
/// access rules likewise, the members of the groups, the windows and the
/// time zones of the resources (ADR-0031), the rights taken from one person
/// (ADR-0040, section 10).
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn snapshot(pool: &PgPool, now: u64) -> Result<Snapshot, CoreError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let version = stored_version(&mut tx).await?;
    let mut rules = rights(&mut tx, now).await?;
    let access_rules = access_rules(&mut tx, now).await?;
    let user_groups = sqlx::query!(
        r#"SELECT group_id::text AS "group!", user_id::text AS "user!" FROM user_group_member"#
    )
    .fetch_all(&mut *tx)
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
           FROM account_group_member"#
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| {
        Ok((
            AccountGroupId(id128(uuid(&r.group)?)),
            AccountId(id128(uuid(&r.account)?)),
        ))
    })
    .collect::<Result<Vec<_>, CoreError>>()?;
    let schedules = schedules(&mut tx).await?;
    let networks = networks(&mut tx).await?;
    let account_zones = sqlx::query!(
        r#"SELECT a.id::text AS "account!", r.time_zone AS "zone!"
           FROM target_account a JOIN resource r ON r.id = a.resource_id
           WHERE r.time_zone IS NOT NULL"#
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| Ok((AccountId(id128(uuid(&r.account)?)), r.zone)))
    .collect::<Result<Vec<_>, CoreError>>()?;
    let suspended = sqlx::query!(
        r#"SELECT source::text AS "source!", user_id::text AS "user!" FROM right_suspension"#
    )
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| suspended(&r.source, &r.user))
    .collect::<Result<Vec<_>, CoreError>>()?;
    tx.commit().await?;
    rules.extend(in_force(
        &access_rules,
        &user_groups,
        &account_groups,
        &suspended,
    )?);
    Ok(Snapshot {
        version,
        user_groups,
        account_groups,
        rules,
        schedules,
        networks,
        account_zones,
        suspended,
    })
}

/// The rules of `rows`, all in force at one instant with these members and
/// suspensions. The rule of an emergency access counts only while the rule
/// it comes from is one of them and still covers the person and the account
/// (ADR-0039, section 11): revoked, suspended, or its groups changed, the
/// emergency access goes with it.
pub(crate) fn in_force(
    rows: &[AccessRuleRow],
    user_groups: &[(UserGroupId, UserId)],
    account_groups: &[(AccountGroupId, AccountId)],
    suspended: &[(RuleId, UserId)],
) -> Result<Vec<Rule>, CoreError> {
    let covered = |rule: &Rule, source: &str| -> Result<bool, CoreError> {
        let (Subject::User(user), Target::Account(account)) = (rule.subject, rule.target) else {
            return Ok(false);
        };
        let Some(source) = rows
            .iter()
            .find(|r| r.id == source)
            .map(AccessRuleRow::rule)
            .transpose()?
            .flatten()
        else {
            return Ok(false);
        };
        let person = match source.subject {
            Subject::User(u) => u == user,
            Subject::Group(g) => user_groups.contains(&(g, user)),
        };
        let target = match source.target {
            Target::Account(a) => a == account,
            Target::AccountGroup(g) => account_groups.contains(&(g, account)),
        };
        Ok(person && target && !suspended.contains(&(source.id, user)))
    };
    let mut rules = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(rule) = row.rule()? else { continue };
        if match &row.emergency_source {
            Some(source) => covered(&rule, source)?,
            None => true,
        } {
            rules.push(rule);
        }
    }
    Ok(rules)
}

/// A right or rule taken from one person, as stored.
pub(crate) fn suspended(source: &str, user: &str) -> Result<(RuleId, UserId), CoreError> {
    Ok((RuleId(id128(uuid(source)?)), UserId(id128(uuid(user)?))))
}

/// The windows and their ranges (ADR-0031). A range out of the CHECK
/// constraints is kept as read: the compilation refuses it (`POL-E004`),
/// never widens it.
pub(crate) async fn schedules(conn: &mut sqlx::PgConnection) -> Result<Vec<Schedule>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT s.id::text AS "id!", s.time_zone, s.target_zone,
                  coalesce(array_agg(l.days ORDER BY l.position)
                           FILTER (WHERE l.position IS NOT NULL), '{}') AS "days!",
                  coalesce(array_agg(l.start_minute ORDER BY l.position)
                           FILTER (WHERE l.position IS NOT NULL), '{}') AS "starts!",
                  coalesce(array_agg(l.end_minute ORDER BY l.position)
                           FILTER (WHERE l.position IS NOT NULL), '{}') AS "ends!"
           FROM access_schedule s
           LEFT JOIN access_schedule_slot l ON l.schedule_id = s.id
           GROUP BY s.id"#
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut schedules = Vec::with_capacity(rows.len());
    for r in rows {
        let slots = r
            .days
            .iter()
            .zip(&r.starts)
            .zip(&r.ends)
            .map(|((&days, &start), &end)| Slot {
                days: u8::try_from(days)
                    .ok()
                    .and_then(Weekdays::from_bits)
                    .unwrap_or(Weekdays::NONE),
                start: u16::try_from(start).unwrap_or(u16::MAX),
                end: u16::try_from(end).unwrap_or(0),
            })
            .collect();
        schedules.push(Schedule {
            id: ScheduleId(id128(uuid(&r.id)?)),
            time_zone: r.time_zone,
            target_zone: r.target_zone,
            slots,
        });
    }
    Ok(schedules)
}

/// The networks of origin (ADR-0064). A prefix that does not read back is an
/// error: the policy is then not installed, never wider.
pub(crate) async fn networks(
    conn: &mut sqlx::PgConnection,
) -> Result<Vec<SourceNetwork>, CoreError> {
    sqlx::query!(r#"SELECT id::text AS "id!", prefixes::text[] AS "prefixes!" FROM source_network"#)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|r| {
            Ok(SourceNetwork {
                id: NetworkId(id128(uuid(&r.id)?)),
                prefixes: r
                    .prefixes
                    .iter()
                    .map(|p| {
                        Prefix::parse(p).ok_or_else(|| {
                            CoreError::Database("préfixe de réseau illisible".into())
                        })
                    })
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect()
}

/// Where a request comes from, from the address the core recorded
/// (`ip:port` or `ip`): one that does not read is unknown, and reaches no
/// rule bound to a network.
pub fn origin_of(address: &str) -> Origin {
    address
        .parse::<std::net::SocketAddr>()
        .map(|a| a.ip())
        .or_else(|_| address.parse())
        .ok()
        .into()
}

/// The address of `origin` as `access_grant` keeps it while the session
/// lives.
pub(crate) fn stored_origin(origin: Origin) -> Option<String> {
    match origin {
        Origin::Address(address) => Some(address.to_string()),
        Origin::Any | Origin::Unknown => None,
    }
}

/// The limit on the files transferred, as stored: a value out of range is an
/// error, never "no limit".
pub(crate) fn stored_file_limit(mib: Option<i32>) -> Result<Option<NonZeroU16>, CoreError> {
    mib.map(|m| {
        u16::try_from(m)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or_else(|| CoreError::Database("max_file_mib hors bornes".into()))
    })
    .transpose()
}

/// A right, as stored.
pub(crate) struct RightRow {
    pub(crate) id: String,
    pub(crate) user: String,
    pub(crate) account: String,
    pub(crate) protocol: String,
    pub(crate) valid_from: i64,
    pub(crate) valid_until: i64,
    pub(crate) max_session_secs: i32,
    pub(crate) functions: Vec<String>,
    pub(crate) max_file_mib: Option<i32>,
}

impl RightRow {
    /// The right as a rule. The CHECK constraints keep the columns in
    /// range; a row that is not is left out (`None`), never widened.
    pub(crate) fn rule(&self) -> Result<Option<Rule>, CoreError> {
        let Some(protocol) = Protocol::parse(&self.protocol) else {
            return Ok(None);
        };
        let (Ok(valid_from), Ok(valid_until), Ok(max_session_secs), Ok(max_file_mib)) = (
            u64::try_from(self.valid_from),
            u64::try_from(self.valid_until),
            u32::try_from(self.max_session_secs),
            stored_file_limit(self.max_file_mib),
        ) else {
            return Ok(None);
        };
        Ok(Some(Rule {
            id: RuleId(id128(uuid(&self.id)?)),
            subject: Subject::User(UserId(id128(uuid(&self.user)?))),
            target: Target::Account(AccountId(id128(uuid(&self.account)?))),
            protocols: Protocols::NONE.with(protocol),
            effect: Effect::Allow {
                functions: functions(crate::functions::Functions::from_stored(&self.functions)),
                max_session_secs,
                max_file_mib,
            },
            valid_from,
            valid_until,
            schedule: None,
            network: None,
        }))
    }
}

/// An access rule, as stored.
pub(crate) struct AccessRuleRow {
    pub(crate) id: String,
    pub(crate) user: Option<String>,
    pub(crate) user_group: Option<String>,
    pub(crate) account: Option<String>,
    pub(crate) account_group: Option<String>,
    pub(crate) protocols: Vec<String>,
    pub(crate) effect: String,
    pub(crate) functions: Vec<String>,
    pub(crate) max_session_secs: Option<i32>,
    pub(crate) valid_from: i64,
    pub(crate) valid_until: Option<i64>,
    pub(crate) schedule: Option<String>,
    /// Someone agrees each time (ADR-0052).
    pub(crate) on_request: bool,
    pub(crate) max_file_mib: Option<i32>,
    /// The network it may be used from (ADR-0064).
    pub(crate) network: Option<String>,
    /// The rule an emergency access was opened under (ADR-0039).
    pub(crate) emergency_source: Option<String>,
}

impl AccessRuleRow {
    /// The rule of the decision point. A refusal without an end lasts until
    /// `u64::MAX`. `None` for an allowing rule out of the CHECK
    /// constraints: left out, never widened.
    pub(crate) fn rule(&self) -> Result<Option<Rule>, CoreError> {
        let subject = match (&self.user, &self.user_group) {
            (Some(u), None) => Subject::User(UserId(id128(uuid(u)?))),
            (None, Some(g)) => Subject::Group(UserGroupId(id128(uuid(g)?))),
            _ => return Ok(None),
        };
        let target = match (&self.account, &self.account_group) {
            (Some(a), None) => Target::Account(AccountId(id128(uuid(a)?))),
            (None, Some(g)) => Target::AccountGroup(AccountGroupId(id128(uuid(g)?))),
            _ => return Ok(None),
        };
        let named = functions(crate::functions::Functions::from_stored(&self.functions));
        let effect = match (self.effect.as_str(), self.max_session_secs) {
            ("allow", Some(secs)) => {
                let (Ok(max_session_secs), Ok(max_file_mib)) =
                    (u32::try_from(secs), stored_file_limit(self.max_file_mib))
                else {
                    return Ok(None);
                };
                Effect::Allow {
                    functions: named,
                    max_session_secs,
                    max_file_mib,
                }
            }
            ("deny_functions", None) => Effect::DenyFunctions(named),
            // Out of the CHECK constraints: an allowing rule is left out.
            ("allow", None) | ("deny" | "deny_functions", Some(_)) => return Ok(None),
            // `deny`, and a refusal of an unknown kind: refuses everything.
            _ => Effect::Deny,
        };
        let Ok(valid_from) = u64::try_from(self.valid_from) else {
            return Ok(None);
        };
        let valid_until = match self.valid_until {
            None => u64::MAX,
            Some(until) => u64::try_from(until).unwrap_or(0),
        };
        let schedule = match &self.schedule {
            _ if self.on_request => Some(ScheduleId::ON_REQUEST),
            Some(s) => Some(ScheduleId(id128(uuid(s)?))),
            None => None,
        };
        Ok(Some(Rule {
            id: RuleId(id128(uuid(&self.id)?)),
            subject,
            target,
            protocols: protocols(&self.protocols),
            effect,
            valid_from,
            valid_until,
            schedule,
            network: self
                .network
                .as_deref()
                .map(|n| Ok::<_, CoreError>(NetworkId(id128(uuid(n)?))))
                .transpose()?,
        }))
    }
}

/// The rights valid at `now` or later, as rules.
async fn rights(conn: &mut sqlx::PgConnection, now: u64) -> Result<Vec<Rule>, CoreError> {
    let rows = sqlx::query_as!(
        RightRow,
        r#"SELECT id::text AS "id!", user_id::text AS "user!", account_id::text AS "account!",
                  protocol, valid_from, valid_until, max_session_secs, functions,
                  max_file_mib
           FROM access_right WHERE revoked_at IS NULL AND valid_until > $1"#,
        crate::store::i64_of(now),
    )
    .fetch_all(&mut *conn)
    .await?;
    rows.iter().filter_map(|r| r.rule().transpose()).collect()
}

/// The access rules valid at `now` or later.
async fn access_rules(
    conn: &mut sqlx::PgConnection,
    now: u64,
) -> Result<Vec<AccessRuleRow>, CoreError> {
    Ok(sqlx::query_as!(
        AccessRuleRow,
        r#"SELECT r.id::text AS "id!", r.user_id::text AS "user?",
                  r.user_group_id::text AS "user_group?", r.account_id::text AS "account?",
                  r.account_group_id::text AS "account_group?", r.protocols, r.effect,
                  r.functions, r.max_session_secs, r.valid_from, r.valid_until,
                  r.schedule_id::text AS "schedule?", r.on_request, r.max_file_mib,
                  r.network_id::text AS "network?",
                  e.source_rule_id::text AS "emergency_source?"
           FROM access_rule r LEFT JOIN emergency_access e ON e.id = r.emergency_id
           WHERE r.revoked_at IS NULL AND (r.valid_until IS NULL OR r.valid_until > $1)"#,
        crate::store::i64_of(now),
    )
    .fetch_all(&mut *conn)
    .await?)
}

/// What a reload installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reloaded {
    /// The version installed and the one it replaced.
    pub installed: Installed,
    /// What the policy holds.
    pub stats: Stats,
    /// Compilation time, microseconds.
    pub compile_micros: u64,
}

/// The decision point of the core and its reloads.
#[derive(Debug, Default)]
pub struct Policies {
    pdp: Pdp,
    /// Reloads asked so far.
    asked: AtomicU64,
    /// Under the lock: the last reload asked that a finished reload covers.
    state: tokio::sync::Mutex<u64>,
    /// Where the installations and invalidations are recorded (the core);
    /// none for a dry run.
    recorder: Option<Arc<Recorder>>,
    /// Raised by every installation and invalidation: the open sessions are
    /// decided again after each (ADR-0031).
    changes: tokio::sync::watch::Sender<u64>,
}

impl Policies {
    /// No policy yet: every access is refused until the first reload.
    /// Reloads are not audited (a dry run).
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// [`Policies::new`] for the core: each installation is recorded
    /// (`policy.installed`), each failed reload too (`policy.invalidated`),
    /// at best.
    pub fn recorded(recorder: Arc<Recorder>) -> Arc<Self> {
        Arc::new(Self {
            recorder: Some(recorder),
            ..Self::default()
        })
    }

    /// Decides with the policy in place.
    pub fn decide(&self, request: &Request) -> Decision {
        self.pdp.decide(request)
    }

    /// The catalogue of `user` at `now`, from `origin`, with the policy in place, and its
    /// version; `None` without one (`POL-E003`). Not audited: listing opens
    /// nothing (ADR-0022).
    pub fn catalog(
        &self,
        user: Uuid,
        origin: Origin,
        now: u64,
    ) -> Option<(u64, Vec<ostena_policy::CatalogEntry>)> {
        self.pdp.catalog(UserId(id128(user)), origin, now)
    }

    /// Every decision about `user` at `at` that names a rule, with the
    /// policy in place; none without one. Not audited: asking opens
    /// nothing.
    pub(crate) fn decisions_of(&self, user: Uuid, at: u64) -> Vec<ostena_policy::NamedDecision> {
        self.pdp
            .current()
            .map(|p| p.decisions_of_user(UserId(id128(user)), at))
            .unwrap_or_default()
    }

    /// Follows the installations and invalidations of the policy: the
    /// value changes after each (ADR-0031, the open sessions are decided
    /// again).
    pub fn subscribe_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn changed(&self) {
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// The version in place, if any.
    pub fn version(&self) -> Option<u64> {
        self.pdp.current().map(|p| p.version())
    }

    /// Reads, compiles and installs the policy, unless a reload that
    /// started after this call already did. Returns what was installed
    /// (`None`: done by another reload). On failure, the policy is
    /// invalidated.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`], [`CoreError::Policy`] (`POL-E004`).
    pub async fn reload(&self, pool: &PgPool, now: u64) -> Result<Option<Reloaded>, CoreError> {
        let ticket = self.asked.fetch_add(1, Ordering::AcqRel) + 1;
        let mut state = self.state.lock().await;
        if *state >= ticket {
            return Ok(None);
        }
        // Every reload asked until now is covered by this one: they asked
        // before it reads.
        let covers = self.asked.load(Ordering::Acquire);
        let result = self.read_and_install(pool, now).await;
        match result {
            Ok(reloaded) => {
                *state = covers;
                tracing::info!(
                    event = "policy.installed",
                    pdp_version = reloaded.installed.version,
                    rules = reloaded.stats.rules,
                    compile_micros = reloaded.compile_micros,
                );
                if let Some(recorder) = &self.recorder {
                    recorder.emit(installed_event(&reloaded));
                }
                self.changed();
                Ok(Some(reloaded))
            }
            Err(e) => {
                let dropped = self.pdp.invalidate();
                tracing::error!(
                    event = "policy.invalidated",
                    code = e.code(),
                    dropped = ?dropped,
                    "{e}"
                );
                if let Some(recorder) = &self.recorder {
                    recorder.emit(invalidated_event(&e));
                }
                self.changed();
                Err(e)
            }
        }
    }

    async fn read_and_install(&self, pool: &PgPool, now: u64) -> Result<Reloaded, CoreError> {
        let snapshot = snapshot(pool, now).await?;
        let start = Instant::now();
        let compiled = CompiledPolicy::compile(&snapshot)?;
        let compile_micros = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let stats = compiled.stats();
        let installed = self.pdp.install(Arc::new(compiled))?;
        Ok(Reloaded {
            installed,
            stats,
            compile_micros,
        })
    }
}

/// Whether the configuration lets one account hold incompatible
/// administration roles (`core.admin.allow_role_cumulation`, ADR-0022).
/// In production the option only passes the validation with its
/// justification (`CFG-P023`).
pub fn separation(admin: &ostena_common::config::CoreAdminConfig) -> Separation {
    if admin.allow_role_cumulation {
        Separation::CumulationAllowed
    } else {
        Separation::Strict
    }
}

/// The administration roles of `user`, as the decision point names them
/// (a stored name it does not know is left out).
async fn admin_roles(
    conn: &mut sqlx::PgConnection,
    user: Uuid,
) -> Result<Vec<AdminRole>, CoreError> {
    let names: Vec<String> =
        sqlx::query_scalar("SELECT role FROM user_role WHERE user_id = $1::text::uuid")
            .bind(user.to_string())
            .fetch_all(&mut *conn)
            .await?;
    Ok(names.iter().filter_map(|n| AdminRole::parse(n)).collect())
}

/// Checks that `user`, who holds the roles stored, may also receive `role`
/// under `separation`.
///
/// # Errors
///
/// [`CoreError::Policy`] (`POL-E006`), [`CoreError::Database`].
pub async fn check_role_grant(
    conn: &mut sqlx::PgConnection,
    user: Uuid,
    role: &str,
    separation: Separation,
) -> Result<(), CoreError> {
    let Some(asked) = AdminRole::parse(role) else {
        return Ok(());
    };
    let held = admin_roles(conn, user).await?;
    roles::check_grant(&held, asked, separation).map_err(|c| CoreError::Policy {
        code: c.code().as_str(),
        message: format!("utilisateur {user} : {c}"),
    })
}

/// The accounts that hold incompatible administration roles, by their UUID
/// (the system journal names nobody, ADR-0036), with the first conflicting
/// pair, and whether an administrator accepted every such pair
/// (`user_role.accepted`, ADR-0052): checked at every start.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn role_cumulations(
    pool: &PgPool,
) -> Result<Vec<(String, roles::Cumulation, bool)>, CoreError> {
    let rows: Vec<(String, Vec<String>, Vec<String>)> = sqlx::query_as(
        "SELECT user_id::text, array_agg(role ORDER BY role),
                COALESCE(array_agg(role ORDER BY role) FILTER (WHERE NOT accepted), '{}')
         FROM user_role GROUP BY user_id ORDER BY user_id",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(user, names, plain)| {
            let of = |names: &[String]| -> Vec<AdminRole> {
                names.iter().filter_map(|n| AdminRole::parse(n)).collect()
            };
            // A pair is accepted if one of its roles was given despite the
            // advice: no conflict is left among the others.
            let accepted = roles::cumulation(&of(&plain)).is_none();
            roles::cumulation(&of(&names)).map(|c| (user, c, accepted))
        })
        .collect())
}

/// The start check of the separate administration roles: an account that
/// holds incompatible roles stops the core in production unless the
/// cumulation is allowed by `core.admin.allow_role_cumulation`, or was
/// accepted for this account (ADR-0052); each one is logged
/// (`admin.role_cumulation`).
///
/// # Errors
///
/// [`CoreError::Policy`] (`POL-E006`), [`CoreError::Database`].
pub async fn enforce_role_separation(
    pool: &PgPool,
    separation: Separation,
    mode: ostena_common::config::Mode,
) -> Result<(), CoreError> {
    let found = role_cumulations(pool).await?;
    for (user, cumulation, accepted) in &found {
        tracing::warn!(
            event = "admin.role_cumulation",
            user = %user,
            held = cumulation.held.name(),
            other = cumulation.asked.name(),
            allowed = separation == Separation::CumulationAllowed,
            accepted,
            "{cumulation}"
        );
    }
    let mut refused = found.iter().filter(|(_, _, accepted)| !accepted);
    match refused.next() {
        Some((user, cumulation, _))
            if separation == Separation::Strict
                && mode == ostena_common::config::Mode::Production =>
        {
            Err(CoreError::Policy {
                code: cumulation.code().as_str(),
                message: format!(
                    "{cumulation} (utilisateur {user}, {} compte(s) en tout) ; retirez un rôle \
                     ou acceptez le cumul (ostena core user role-grant --despite-advice, ADR-0052)",
                    1 + refused.count()
                ),
            })
        }
        _ => Ok(()),
    }
}

/// The `policy.installed` record of a reload (best effort).
pub fn installed_event(reloaded: &Reloaded) -> Event {
    let event = Event::new(
        EventKind::PolicyInstalled,
        Outcome::Success,
        ActorKind::Core,
        audit::CORE_ACTOR,
    )
    .u64(field::PDP_VERSION, reloaded.installed.version)
    .u64(field::RULES, reloaded.stats.rules as u64)
    .u64(field::COMPILE_MICROS, reloaded.compile_micros);
    match reloaded.installed.previous {
        Some(previous) => event.u64(field::PREVIOUS_VERSION, previous),
        None => event,
    }
}

/// The `policy.invalidated` record of a failed reload (best effort).
pub fn invalidated_event(error: &CoreError) -> Event {
    Event::new(
        EventKind::PolicyInvalidated,
        Outcome::Failure,
        ActorKind::Core,
        audit::CORE_ACTOR,
    )
    .text(field::CODE, error.code())
    .text(field::REASON, truncate(&error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::functions::{Function, Functions as RightFunctions};

    #[test]
    fn identifiers_and_functions_map_one_to_one() {
        let id = Uuid::from_bytes([7; 16]);
        assert_eq!(uuid_of(id128(id)), id);
        assert_eq!(functions(RightFunctions::NONE), Functions::NONE);
        assert_eq!(
            functions(RightFunctions::NONE.with(Function::Transfer)),
            Functions::TRANSFER
        );
        for f in Function::ALL {
            let one = RightFunctions::NONE.with(f);
            assert_eq!(functions(one).bits(), one.rights().bits(), "{f:?}");
        }
    }
}
