//! The administration of the rights from the portal (ADR-0052, section 5):
//! who may go where, a right given, changed or taken back, and what the
//! decision point answers about one person and one destination.
//!
//! The portal writes access rules (ADR-0022) and lists the rights of
//! ADR-0014 with them. A rule never changes: changing one creates its
//! successor and revokes it, in one transaction.

use std::collections::HashMap;

use ostena_common::api::portal::Protocol;
use ostena_common::api::rights::{
    AccessAnswer, AccessQuestion, AccessVerdict, AccountChoice, AccountGroupChoice, CheckedAccess,
    MAX_CHOICES, MAX_LISTED_RIGHTS, NamedChoice, NewRight, RightChoices, RightEffect, RightItem,
    RightList, RightSubject, RightSubjectKind, RightTarget, RightTargetKind,
};
use ostena_policy::{Code, Decision, NO_END, NamedDecision};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::error::CoreError;
use crate::functions::Functions;
use crate::inventory::{self, Admin, NewRule, RuleEffect, RuleSubject, RuleTarget};
use crate::policy::{id128, uuid_of};
use crate::store::{i64_of, uuid};

/// A very privileged account without an approval each time.
pub const PRIVILEGED: &str = "ADV-E002";
/// A right without end.
pub const ENDLESS: &str = "ADV-E003";

/// The longest session of a right given without one: eight hours.
const SESSION_SECS: u32 = 28_800;
const DAY: u64 = 86_400;

/// The usual names of the accounts that do everything on their machine.
const PRIVILEGED_NAMES: [&str; 8] = [
    "root",
    "admin",
    "administrator",
    "administrateur",
    "sa",
    "sysadmin",
    "superuser",
    "toor",
];

/// Whether `account` has the usual name of a very privileged one, whatever
/// its domain (`CORP\Administrator`, `administrator@corp`).
pub fn is_privileged(account: &str) -> bool {
    let name = account.rsplit('\\').next().unwrap_or(account);
    let name = name.split('@').next().unwrap_or(name).to_lowercase();
    PRIVILEGED_NAMES.contains(&name.as_str())
}

fn protocols(names: &[String]) -> Vec<Protocol> {
    Protocol::ALL
        .into_iter()
        .filter(|p| names.iter().any(|n| n == p.as_str()))
        .collect()
}

/// The end as the portal reads it: none for a refusal without one, and for
/// the reserved instant.
fn end(valid_until: Option<i64>) -> Option<u64> {
    valid_until
        .and_then(|u| u64::try_from(u).ok())
        .filter(|&u| u < NO_END)
}

/// The rights in force at `now` or later, among `only` if given and on the
/// group of accounts `within` or its accounts if given, at most `limit`: those neither revoked nor over, nor born of an approval or of
/// an emergency.
async fn read(
    pool: &PgPool,
    only: Option<&[String]>,
    within: Option<&str>,
    limit: usize,
    now: u64,
) -> Result<Vec<RightItem>, CoreError> {
    let rows = sqlx::query!(
        r#"WITH held AS (
               SELECT r.id, r.user_id, r.user_group_id, r.account_id, r.account_group_id,
                      r.protocols, r.effect, r.functions, r.schedule_id, r.on_request,
                      r.valid_until, r.max_session_secs
                 FROM access_rule r
                WHERE r.revoked_at IS NULL AND (r.valid_until IS NULL OR r.valid_until > $1)
                  AND r.request_id IS NULL AND r.emergency_id IS NULL
               UNION ALL
               SELECT d.id, d.user_id, NULL, d.account_id, NULL, ARRAY[d.protocol], 'allow',
                      d.functions, NULL, false, d.valid_until, d.max_session_secs
                 FROM access_right d
                WHERE d.revoked_at IS NULL AND d.valid_until > $1)
           SELECT h.id::text AS "id!",
                  u.id IS NOT NULL AS "person!",
                  COALESCE(u.id, ug.id)::text AS "subject_id!",
                  COALESCE(u.name, ug.name) AS "subject!",
                  COALESCE(u.display_name, ug.display_name, ug.name) AS "subject_name!",
                  a.id IS NOT NULL AS "one!",
                  COALESCE(a.id, ag.id)::text AS "target_id!",
                  COALESCE(t.name, ag.name) AS "target!",
                  t.display_name AS "target_name?", a.name AS "account?",
                  h.protocols AS "protocols!", h.effect AS "effect!",
                  h.functions AS "functions!", s.name AS "schedule?",
                  h.on_request AS "on_request!", h.valid_until, h.max_session_secs,
                  (SELECT max(v.last_used_day) FROM right_activity v
                    WHERE v.source = h.id) AS last_used_day
             FROM held h
             LEFT JOIN app_user u ON u.id = h.user_id
             LEFT JOIN user_group ug ON ug.id = h.user_group_id
             LEFT JOIN target_account a ON a.id = h.account_id
             LEFT JOIN resource t ON t.id = a.resource_id
             LEFT JOIN account_group ag ON ag.id = h.account_group_id
             LEFT JOIN access_schedule s ON s.id = h.schedule_id
            WHERE u.erased_at IS NULL AND ($2::text[] IS NULL OR h.id = ANY($2::text[]::uuid[]))
              AND ($4::text IS NULL OR h.account_group_id = $4::text::uuid
                   OR EXISTS (SELECT 1 FROM account_group_member w
                               WHERE w.group_id = $4::text::uuid AND w.account_id = h.account_id))
            ORDER BY lower(COALESCE(u.display_name, ug.display_name, ug.name)),
                     lower(COALESCE(t.display_name, t.name, ag.name)), a.name, h.id
            LIMIT $3"#,
        i64_of(now),
        only as Option<&[String]>,
        i64_of(limit as u64),
        within,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| RightItem {
            id: r.id,
            subject: RightSubject {
                kind: if r.person {
                    RightSubjectKind::User
                } else {
                    RightSubjectKind::Group
                },
                id: r.subject_id,
                name: r.subject,
                display_name: r.subject_name,
            },
            target: RightTarget {
                kind: if r.one {
                    RightTargetKind::Account
                } else {
                    RightTargetKind::Group
                },
                id: r.target_id,
                name: r.target,
                display_name: r.target_name,
                account: r.account,
            },
            protocols: protocols(&r.protocols),
            effect: match r.effect.as_str() {
                "allow" => RightEffect::Allow,
                "deny_functions" => RightEffect::DenyFunctions,
                _ => RightEffect::Deny,
            },
            functions: r.functions,
            schedule: r.schedule,
            on_request: r.on_request,
            valid_until: end(r.valid_until),
            max_session_secs: r.max_session_secs.and_then(|s| u32::try_from(s).ok()),
            last_used_at: r
                .last_used_day
                .and_then(|d| u64::try_from(d).ok())
                .map(|d| d * DAY),
        })
        .collect())
}

/// Every right, by subject then destination; on the group of accounts
/// `within` and its accounts alone, if given (ADR-0057).
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(pool: &PgPool, within: Option<&str>, now: u64) -> Result<RightList, CoreError> {
    let mut rights = read(pool, None, within, MAX_LISTED_RIGHTS + 1, now).await?;
    let truncated = rights.len() > MAX_LISTED_RIGHTS;
    rights.truncate(MAX_LISTED_RIGHTS);
    Ok(RightList { rights, truncated })
}

/// Cuts `list` at [`MAX_CHOICES`]; says so in `truncated`.
fn cut<T>(mut list: Vec<T>, truncated: &mut bool) -> Vec<T> {
    *truncated |= list.len() > MAX_CHOICES;
    list.truncate(MAX_CHOICES);
    list
}

/// What a right may be made of: the active people, the groups, the
/// accounts of the destinations and the windows; of the accounts, the group
/// `within` and its members alone, if given.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn choices(pool: &PgPool, within: Option<&str>) -> Result<RightChoices, CoreError> {
    let most = i64_of(MAX_CHOICES as u64 + 1);
    let mut truncated = false;
    let people = sqlx::query_as!(
        NamedChoice,
        r#"SELECT id::text AS "id!", name, display_name FROM app_user
           WHERE state = 'active' ORDER BY lower(display_name), name LIMIT $1"#,
        most,
    )
    .fetch_all(pool)
    .await?;
    let groups = sqlx::query_as!(
        NamedChoice,
        r#"SELECT id::text AS "id!", name, COALESCE(display_name, name) AS "display_name!"
           FROM user_group ORDER BY lower(COALESCE(display_name, name)), name LIMIT $1"#,
        most,
    )
    .fetch_all(pool)
    .await?;
    let account_groups = sqlx::query!(
        r#"SELECT g.id::text AS "id!", g.name,
                  ARRAY(SELECT DISTINCT a.name FROM account_group_member m
                         JOIN target_account a ON a.id = m.account_id
                         WHERE m.group_id = g.id) AS "accounts!"
           FROM account_group g
           WHERE $2::text IS NULL OR g.id = $2::text::uuid ORDER BY g.name LIMIT $1"#,
        most,
        within,
    )
    .fetch_all(pool)
    .await?
    .into_iter()
    .map(|g| AccountGroupChoice {
        id: g.id,
        name: g.name,
        privileged: g.accounts.iter().any(|a| is_privileged(a)),
    })
    .collect();
    let accounts = accounts(pool, None, within, most).await?;
    let schedules = sqlx::query_scalar!(
        "SELECT name FROM access_schedule ORDER BY name LIMIT $1",
        most
    )
    .fetch_all(pool)
    .await?;
    Ok(RightChoices {
        people: cut(people, &mut truncated),
        groups: cut(groups, &mut truncated),
        accounts: cut(accounts, &mut truncated),
        account_groups: cut(account_groups, &mut truncated),
        schedules: cut(schedules, &mut truncated),
        truncated,
    })
}

/// The accounts in service, of `resource` and in the group `within` if
/// given, by destination.
async fn accounts(
    pool: &PgPool,
    resource: Option<&str>,
    within: Option<&str>,
    most: i64,
) -> Result<Vec<AccountChoice>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT a.id::text AS "id!", r.name AS resource, r.display_name, a.name AS account,
                  r.ssh_host_p256_public IS NOT NULL
                  OR num_nonnulls(r.rdp_port, r.vnc_port, r.web_mode, f.id) = 0 AS "ssh!",
                  r.rdp_port IS NOT NULL AS "rdp!", r.vnc_port IS NOT NULL AS "vnc!",
                  num_nonnulls(r.web_mode, f.id) > 0 AS "web!"
           FROM target_account a JOIN resource r ON r.id = a.resource_id
           LEFT JOIN federation_client f ON f.resource_id = r.id AND f.removed_at IS NULL
           WHERE a.disabled_at IS NULL AND r.disabled_at IS NULL
             AND ($1::text IS NULL OR r.name = $1)
             AND ($3::text IS NULL OR EXISTS (SELECT 1 FROM account_group_member w
                                               WHERE w.group_id = $3::text::uuid
                                                 AND w.account_id = a.id))
           ORDER BY lower(COALESCE(r.display_name, r.name)), r.name, a.name LIMIT $2"#,
        resource,
        most,
        within,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| AccountChoice {
            id: r.id,
            resource: r.resource,
            display_name: r.display_name,
            privileged: is_privileged(&r.account),
            account: r.account,
            protocols: [
                (Protocol::Ssh, r.ssh),
                (Protocol::Rdp, r.rdp),
                (Protocol::Vnc, r.vnc),
                (Protocol::Web, r.web),
            ]
            .into_iter()
            .filter_map(|(p, answers)| answers.then_some(p))
            .collect(),
        })
        .collect())
}

/// The names of what a [`NewRight`] points at.
struct Named {
    /// The user or the group of users.
    subject: String,
    /// The account and its resource, or the group of accounts and nothing.
    target: (String, Option<String>),
    /// Whether one of the accounts is very privileged.
    privileged: bool,
}

async fn named(pool: &PgPool, right: &NewRight) -> Result<Named, CoreError> {
    let unknown = |what: &str| CoreError::NotFound(what.to_owned());
    let subject = sqlx::query_scalar!(
        r#"SELECT name AS "name!" FROM app_user WHERE id = $1::text::uuid
           UNION ALL SELECT name FROM user_group WHERE id = $2::text::uuid"#,
        right.user,
        right.user_group,
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| unknown("personne ou groupe"))?;
    let target = sqlx::query!(
        r#"SELECT a.name AS "name!", r.name AS "resource?" FROM target_account a
             JOIN resource r ON r.id = a.resource_id WHERE a.id = $1::text::uuid
           UNION ALL SELECT name, NULL FROM account_group WHERE id = $2::text::uuid"#,
        right.account,
        right.account_group,
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| unknown("compte ou groupe de comptes"))?;
    let accounts = sqlx::query_scalar!(
        r#"SELECT DISTINCT a.name AS "name!" FROM target_account a
         LEFT JOIN account_group_member m ON m.account_id = a.id
         WHERE a.id = $1::text::uuid OR m.group_id = $2::text::uuid"#,
        right.account,
        right.account_group,
    )
    .fetch_all(pool)
    .await?;
    Ok(Named {
        subject,
        target: (target.name, target.resource),
        privileged: accounts.iter().any(|a| is_privileged(a)),
    })
}

/// What the portal does not show of the right replaced, kept in its
/// successor.
#[derive(Default)]
struct Kept {
    max_session_secs: Option<u32>,
    max_file_mib: Option<std::num::NonZeroU16>,
    emergency_secs: Option<u32>,
}

async fn kept(pool: &PgPool, replaced: Uuid) -> Result<Kept, CoreError> {
    let row = sqlx::query!(
        r#"SELECT max_session_secs, max_file_mib, emergency_secs FROM access_rule
            WHERE id = $1::text::uuid
              AND request_id IS NULL AND emergency_id IS NULL
           UNION ALL
           SELECT max_session_secs, max_file_mib, NULL FROM access_right
            WHERE id = $1::text::uuid"#,
        replaced.to_string(),
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("droit {replaced}")))?;
    let secs = |s: Option<i32>| s.and_then(|s| u32::try_from(s).ok());
    Ok(Kept {
        max_session_secs: secs(row.max_session_secs),
        max_file_mib: crate::policy::stored_file_limit(row.max_file_mib)?,
        emergency_secs: secs(row.emergency_secs),
    })
}

/// Gives `right` as `by`, in the place of the one it replaces if any;
/// returns its identifier. What is advised against (a very privileged
/// account without approval, no end) was told by the portal: the record
/// carries it.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Invalid`],
/// [`CoreError::AuditWrite`].
pub async fn give(pool: &PgPool, by: Admin, right: &NewRight) -> Result<Uuid, CoreError> {
    let names = named(pool, right).await?;
    let replaced = right.replaces.as_deref().map(uuid).transpose()?;
    let kept = match replaced {
        Some(id) => kept(pool, id).await?,
        None => Kept::default(),
    };
    let mut advice = Vec::new();
    let (effect, valid_until) = if right.effect == RightEffect::Allow {
        if names.privileged && !right.on_request {
            advice.push(PRIVILEGED);
        }
        if right.valid_until.is_none() {
            advice.push(ENDLESS);
        }
        let functions = Functions::parse(&right.functions)?;
        (
            RuleEffect::Allow {
                functions,
                max_session_secs: right
                    .max_session_secs
                    .or(kept.max_session_secs)
                    .unwrap_or(SESSION_SECS),
                // A limit goes with a function that transfers files.
                max_file_mib: kept
                    .max_file_mib
                    .filter(|_| inventory::check_file_limit(functions, kept.max_file_mib).is_ok()),
                emergency_secs: kept.emergency_secs,
            },
            Some(right.valid_until.unwrap_or(NO_END)),
        )
    } else {
        (RuleEffect::Deny, right.valid_until)
    };
    let rule = NewRule {
        subject: if right.user.is_some() {
            RuleSubject::User(&names.subject)
        } else {
            RuleSubject::Group(&names.subject)
        },
        target: match &names.target {
            (account, Some(resource)) => RuleTarget::Account { resource, account },
            (group, None) => RuleTarget::Group(group),
        },
        protocols: right
            .protocols
            .iter()
            .filter_map(|p| ostena_policy::Protocol::parse(p.as_str()))
            .collect(),
        effect,
        valid_until,
        schedule: right.schedule.as_deref(),
        on_request: right.on_request,
    };
    inventory::put_rule(pool, by, &rule, &advice, replaced).await
}

/// Takes the right `id` back as `by`: no new session under it, and the
/// portal ends the open ones as for any change of the policy.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn take_back(pool: &PgPool, by: Admin, id: Uuid) -> Result<(), CoreError> {
    inventory::revoke_by(pool, by, id).await
}

/// Whether the account `account` is in the group of accounts `group`.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn holds_account(pool: &PgPool, group: &str, account: &str) -> Result<bool, CoreError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT 1 FROM account_group_member
                          WHERE group_id = $1::text::uuid
                            AND account_id = $2::text::uuid) AS "in!""#,
        group,
        account,
    )
    .fetch_one(pool)
    .await?)
}

/// Refuses, as unknown, a right on something else than the group of
/// accounts `group` and its accounts, or in the place of one.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn check_target(
    pool: &PgPool,
    group: &str,
    right: &NewRight,
    now: u64,
) -> Result<(), CoreError> {
    let inside = match (&right.account, &right.account_group) {
        (Some(account), _) => holds_account(pool, group, account).await?,
        (None, named) => named.as_deref() == Some(group),
    };
    if !inside {
        return Err(CoreError::NotFound("destination hors du périmètre".into()));
    }
    match &right.replaces {
        Some(id) => check_right(pool, group, id, now).await,
        None => Ok(()),
    }
}

/// Refuses, as unknown, the right `id` on something else than the group of
/// accounts `group` and its accounts.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn check_right(pool: &PgPool, group: &str, id: &str, now: u64) -> Result<(), CoreError> {
    let only = [id.to_owned()];
    if read(pool, Some(&only), Some(group), 1, now)
        .await?
        .is_empty()
    {
        return Err(CoreError::NotFound(format!("droit {id} hors du périmètre")));
    }
    Ok(())
}

/// The rule that `decision` names, and its verdict without looking at it.
fn verdict(decision: &Decision) -> (AccessVerdict, Option<u128>) {
    match decision {
        Decision::Allow(a) => (AccessVerdict::Allowed, Some(a.rule.0)),
        Decision::Deny(d) => (
            match (d.code, d.rule) {
                (Code::DeniedByRule, _) => AccessVerdict::Denied,
                (Code::OutsideWindow, _) => AccessVerdict::OutsideWindow,
                // The default refusal names the rule suspended for the
                // person.
                (_, Some(_)) => AccessVerdict::Suspended,
                (_, None) => AccessVerdict::None,
            },
            d.rule.map(|r| r.0),
        ),
    }
}

/// What the decision point answers for each account and protocol of the
/// destination of `question`: `decide` gives its decisions about a person
/// at an instant, `connected` whether an agent of a group is there. Of the
/// accounts, those of the group `within` alone, if given.
///
/// # Errors
///
/// [`CoreError::NotFound`] for an unknown person or destination,
/// [`CoreError::Database`].
pub async fn check(
    pool: &PgPool,
    question: &AccessQuestion,
    within: Option<&str>,
    decide: impl FnOnce(Uuid, u64) -> Vec<NamedDecision>,
    connected: impl FnOnce(Uuid) -> bool,
    now: u64,
) -> Result<AccessAnswer, CoreError> {
    let user = uuid(&question.user)?;
    let active = sqlx::query_scalar!(
        r#"SELECT state = 'active' AS "active!" FROM app_user WHERE id = $1::text::uuid"#,
        question.user,
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("personne {user}")))?;
    let group = sqlx::query_scalar!(
        r#"SELECT gateway_group::text AS "group!" FROM resource
           WHERE name = $1 AND disabled_at IS NULL"#,
        question.resource,
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("destination {}", question.resource)))?;
    let accounts = accounts(
        pool,
        Some(&question.resource),
        within,
        i64_of(MAX_CHOICES as u64),
    )
    .await?;
    if within.is_some() && accounts.is_empty() {
        return Err(CoreError::NotFound(format!(
            "destination {}",
            question.resource
        )));
    }
    let decisions: HashMap<(u128, &str), Decision> =
        decide(user, question.at.unwrap_or(now).max(now))
            .into_iter()
            .map(|d| ((d.account.0, d.protocol.name()), d.decision))
            .collect();
    let mut found = Vec::new();
    for account in &accounts {
        let id = id128(uuid(&account.id)?);
        for &protocol in &account.protocols {
            let (verdict, rule) = decisions
                .get(&(id, protocol.as_str()))
                .map_or((AccessVerdict::None, None), verdict);
            found.push((account.account.clone(), protocol, verdict, rule));
        }
    }
    let named: Vec<String> = found
        .iter()
        .filter_map(|&(_, _, _, rule)| rule.map(|r| uuid_of(r).to_string()))
        .collect();
    let rights: HashMap<String, RightItem> =
        read(pool, Some(&named), None, named.len().max(1), now)
            .await?
            .into_iter()
            .map(|r| (r.id.clone(), r))
            .collect();
    let accesses = found
        .into_iter()
        .map(|(account, protocol, verdict, rule)| {
            let right = rule.and_then(|r| rights.get(&uuid_of(r).to_string()).cloned());
            CheckedAccess {
                account,
                protocol,
                verdict: match (verdict, &right) {
                    (AccessVerdict::OutsideWindow, Some(r)) if r.on_request => {
                        AccessVerdict::OnRequest
                    }
                    (v, _) => v,
                },
                right,
            }
        })
        .collect();
    Ok(AccessAnswer {
        active,
        gateway: connected(uuid(&group)?),
        accesses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privileged_accounts_are_known_by_their_usual_names() {
        for name in [
            "root",
            "Administrator",
            "Administrateur",
            "CORP\\Administrator",
            "administrator@corp.example",
            "sa",
        ] {
            assert!(is_privileged(name), "{name}");
        }
        for name in ["lea", "rooted", "adm-paie", "root-readonly", ""] {
            assert!(!is_privileged(name), "{name}");
        }
    }

    #[test]
    fn the_reserved_end_reads_as_none() {
        assert_eq!(end(Some(i64_of(NO_END))), None);
        assert_eq!(end(None), None);
        assert_eq!(end(Some(1_900_000_000)), Some(1_900_000_000));
    }
}
