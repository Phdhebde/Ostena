//! The deadlines of the open sessions (ADR-0031, section 6).
//!
//! The end of a session at its window is armed by the agent at the opening
//! (its maximum length, ADR-0031 section 5). What remains is the
//! **revocation**: after every installation (or invalidation) of the
//! policy, the core decides again for each open session
//! ([`reevaluate`]). A session refused now, or whose end comes sooner,
//! gets a new deadline: written in `access_session`, only ever brought
//! forward, audited (`access.session_deadline_changed`, protective) and
//! sent to its agent ([`CoreMessage::SessionDeadline`]). Until the agent
//! reports the end, the deadline is sent again at every connection of the
//! agent and every [`REPEAT_INTERVAL`] ([`pending`]).
//!
//! - A **refusal** (`POL-E001`, `POL-E002`, `POL-E003`, `POL-E007`, or the
//!   loss of a function the grant carries, `POL-E002`) is sent with
//!   `deadline_secs = 0`: the agent ends the session after its warning
//!   (`agent.sessions.end_warning_secs`, at most 25 s), so within 30 s of
//!   the installation.
//! - A **shortened** session (the rule that allows it now ends sooner) is
//!   sent with the time left; its code is `POL-E007` when the window bounds
//!   it, `POL-E001` otherwise (no rule allows it longer).

use std::num::NonZeroU16;
use std::time::Duration;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_policy::{
    AccountId, Code, Decision, Functions, Origin, Protocol, Request, UserId, file_reach,
};
use ostena_tunnel::Uuid;
use ostena_tunnel::control::{CoreMessage, MAX_DEADLINE_SECS};
use sqlx::PgPool;

use crate::audit::{self, Appended};
use crate::error::CoreError;
use crate::functions::stored_rights;
use crate::policy::{self, Policies};
use crate::store::{i64_of, uuid};
use crate::supervision;

/// How often the deadlines not yet followed by a report of the end are
/// sent again to the connected agents.
pub const REPEAT_INTERVAL: Duration = Duration::from_secs(5);

/// Sessions opened longer ago than this are not decided again nor
/// repeated: the longest session lasts 12 h (ADR-0022), the agent has ended
/// them whatever the core says (a margin for the clocks).
pub(crate) const OLDEST_SECS: u64 = 43_200 + 600;

/// An open session, as the core decides it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSession {
    /// The session.
    pub session: Uuid,
    /// The agent that opened it; `None`: the core itself, which ends it
    /// too ([`crate::federation::sessions`]).
    pub agent: Option<Uuid>,
    /// The user of its grant.
    pub user: Uuid,
    /// The account on the target; `None` when it no longer exists or is
    /// disabled, itself or with its resource.
    pub account: Option<Uuid>,
    /// The protocol of its grant (`None`: unknown, refused).
    pub protocol: Option<Protocol>,
    /// The functions its grant carries (the agent enforces them).
    pub functions: Functions,
    /// The largest file its grant lets through, MiB (enforced by the agent).
    pub max_file_mib: Option<NonZeroU16>,
    /// Where the access was asked from, or the session last taken up from
    /// (ADR-0064).
    pub origin: Origin,
    /// The right or rule its grant was issued under.
    pub rule: Option<Uuid>,
    /// Its deadline as last set, Unix seconds (`None`: opened before the
    /// deadlines were recorded).
    pub deadline_at: Option<u64>,
    /// Already refused: nothing more to bring forward.
    pub refused: bool,
}

/// What the new decision changes for an open session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// The access is refused now: the session ends after the warning of
    /// the agent.
    Refused {
        /// `POL-E001`, `POL-E002`, `POL-E003` or `POL-E007`.
        code: &'static str,
        /// The rule in cause, if any.
        rule: Option<Uuid>,
        /// The version of the policy that decided.
        pdp_version: Option<u64>,
    },
    /// The access ends sooner than the deadline in place.
    Shortened {
        /// The new deadline, Unix seconds.
        at: u64,
        /// `POL-E007` (bounded by the window) or `POL-E001`.
        code: &'static str,
        /// The rule that allows the access now.
        rule: Uuid,
        /// The version of the policy that decided.
        pdp_version: u64,
    },
}

impl Change {
    fn code(self) -> &'static str {
        match self {
            Self::Refused { code, .. } | Self::Shortened { code, .. } => code,
        }
    }
}

/// The code of a refusal of the decision point, as the deadlines carry it.
fn refusal_code(code: Code) -> &'static str {
    match code {
        Code::DeniedByRule => "POL-E002",
        Code::OutsideWindow => "POL-E007",
        // From another network than those of its rule (ADR-0064): the agents
        // know four codes, and this one is not among them.
        Code::NoRule | Code::OutsideNetwork => "POL-E001",
        // Unavailable, and any code a decision does not give: no policy.
        _ => "POL-E003",
    }
}

/// What `decision`, taken at `now` for `session`, changes; `None`: nothing.
pub fn change(session: &OpenSession, decision: Decision, now: u64) -> Option<Change> {
    if session.refused {
        return None;
    }
    match decision {
        Decision::Deny(d) => Some(Change::Refused {
            code: refusal_code(d.code),
            rule: d.rule.map(|r| policy::uuid_of(r.0)),
            pdp_version: d.version,
        }),
        // A function the grant carries is refused now: the session cannot
        // lose it while it runs.
        Decision::Allow(a) if !a.missing.is_empty() => Some(Change::Refused {
            code: "POL-E002",
            rule: a.restricted_by.map(|r| policy::uuid_of(r.0)),
            pdp_version: Some(a.version),
        }),
        // The limit on the files is now under the one the agent enforces.
        Decision::Allow(a)
            if !session
                .functions
                .intersection(Functions::TRANSFER)
                .is_empty()
                && file_reach(a.max_file_mib) < file_reach(session.max_file_mib) =>
        {
            Some(Change::Refused {
                code: "POL-E002",
                rule: Some(policy::uuid_of(a.rule.0)),
                pdp_version: Some(a.version),
            })
        }
        Decision::Allow(a) => {
            let left = u64::from(a.max_session_secs);
            let at = now.saturating_add(left);
            if session.deadline_at.is_some_and(|current| at >= current) {
                return None;
            }
            let window = a
                .window_until
                .is_some_and(|w| w.saturating_sub(now) <= left);
            Some(Change::Shortened {
                at,
                code: if window { "POL-E007" } else { "POL-E001" },
                rule: policy::uuid_of(a.rule.0),
                pdp_version: a.version,
            })
        }
    }
}

/// What the decision point decides now for `session`.
pub fn decide(policies: &Policies, session: &OpenSession, now: u64) -> Decision {
    let (Some(account), Some(protocol)) = (session.account, session.protocol) else {
        return Decision::Deny(ostena_policy::Denied {
            version: policies.version(),
            code: Code::NoRule,
            rule: None,
        });
    };
    policies.decide(&Request {
        user: UserId(policy::id128(session.user)),
        account: AccountId(policy::id128(account)),
        protocol,
        wanted: session.functions,
        wanted_file_mib: file_reach(session.max_file_mib),
        origin: session.origin,
        now,
    })
}

/// The open sessions of the last [`OLDEST_SECS`] at `now`.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn open_sessions(pool: &PgPool, now: u64) -> Result<Vec<OpenSession>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT s.id::text AS "session!", s.agent_id::text AS "agent?",
                  l.user_id::text AS "user!", a.id::text AS "account?",
                  g.protocol, g.rights, g.max_file_mib, host(g.client_addr) AS client_addr,
                  coalesce(g.right_id, g.rule_id)::text AS "rule?",
                  s.deadline_at, s.deadline_refused
           FROM access_session s
           JOIN access_grant g ON g.jti = s.jti
           JOIN login_session l ON l.id = g.login_session_id
           LEFT JOIN resource r ON r.id = g.resource_id AND r.disabled_at IS NULL
           LEFT JOIN target_account a ON a.resource_id = r.id AND a.name = g.account
                                     AND a.disabled_at IS NULL
           WHERE s.closed_at IS NULL AND s.opened_at > $1"#,
        i64_of(now.saturating_sub(OLDEST_SECS)),
    )
    .fetch_all(pool)
    .await?;
    let mut sessions = Vec::with_capacity(rows.len());
    for r in rows {
        sessions.push(OpenSession {
            session: uuid(&r.session)?,
            agent: r.agent.as_deref().map(uuid).transpose()?,
            user: uuid(&r.user)?,
            account: r.account.as_deref().map(uuid).transpose()?,
            protocol: Protocol::parse(&r.protocol),
            // A bit the decision point does not know grants nothing: the
            // grant would not have been issued with it.
            functions: Functions::from_bits(stored_rights(r.rights).functions().bits())
                .unwrap_or(Functions::NONE),
            max_file_mib: policy::stored_file_limit(r.max_file_mib)?,
            origin: policy::origin_of(r.client_addr.as_deref().unwrap_or_default()),
            rule: r.rule.as_deref().map(uuid).transpose()?,
            deadline_at: r.deadline_at.and_then(|d| u64::try_from(d).ok()),
            refused: r.deadline_refused,
        });
    }
    Ok(sessions)
}

/// The message that tells the agent the deadline of `session`, sent at
/// `now`: 0 for a refusal, otherwise the seconds left (at least 1).
pub fn message(
    session: Uuid,
    deadline_at: u64,
    refused: bool,
    code: &str,
    now: u64,
) -> CoreMessage {
    let deadline_secs = if refused {
        0
    } else {
        u32::try_from(deadline_at.saturating_sub(now))
            .unwrap_or(u32::MAX)
            .clamp(1, MAX_DEADLINE_SECS)
    };
    CoreMessage::SessionDeadline {
        session_id: session.to_string(),
        deadline_secs,
        code: code.to_owned(),
    }
}

/// A deadline written: the message for its agent, and the audit record.
#[derive(Debug)]
pub struct Changed {
    /// The agent of the session, if it has one.
    pub agent: Option<Uuid>,
    /// What to send it.
    pub message: CoreMessage,
    /// The protective record, if it could be written.
    pub appended: Option<Appended>,
}

/// The `access.session_deadline_changed` record (protective).
fn changed_event(session: &OpenSession, change: Change, deadline_at: u64, notified: bool) -> Event {
    let (rule, pdp_version, refused) = match change {
        Change::Refused {
            rule, pdp_version, ..
        } => (rule.or(session.rule), pdp_version, true),
        Change::Shortened {
            rule, pdp_version, ..
        } => (Some(rule), Some(pdp_version), false),
    };
    let mut event = Event::new(
        EventKind::AccessSessionDeadlineChanged,
        Outcome::Success,
        ActorKind::Core,
        audit::CORE_ACTOR,
    )
    .uuid(field::ACCESS_SESSION, session.session.to_bytes())
    .uuid(field::USER_ID, session.user.to_bytes())
    .text(field::CODE, change.code())
    .bool(field::REFUSED, refused)
    .u64(field::DEADLINE_AT, deadline_at)
    .u64(field::NOTIFIED_AGENTS, u64::from(notified));
    if let Some(agent) = session.agent {
        event = event.uuid(field::AGENT_ID, agent.to_bytes());
    }
    if let Some(rule) = rule {
        event = event.uuid(field::RULE_ID, rule.to_bytes());
    }
    if let Some(version) = pdp_version {
        event = event.u64(field::PDP_VERSION, version);
    }
    event
}

/// Writes `change` for `session` at `now`, unless the deadline in place is
/// already as early (another core, or a concurrent pass): only ever
/// brought forward. `connected` tells whether its agent will be sent the
/// message (the record counts it). `None`: nothing written.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn write(
    pool: &PgPool,
    session: &OpenSession,
    change: Change,
    now: u64,
    connected: bool,
) -> Result<Option<Changed>, CoreError> {
    let (deadline_at, refused) = match change {
        Change::Refused { .. } => (now, true),
        Change::Shortened { at, .. } => (at, false),
    };
    let mut tx = pool.begin().await?;
    let written = sqlx::query!(
        "UPDATE access_session SET deadline_at = $2, deadline_code = $3, deadline_refused = $4
         WHERE id = $1::text::uuid AND closed_at IS NULL AND NOT deadline_refused
               AND ($4 OR deadline_at IS NULL OR deadline_at > $2)",
        session.session.to_string(),
        i64_of(deadline_at),
        change.code(),
        refused,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if written == 0 {
        return Ok(None);
    }
    let event = changed_event(session, change, deadline_at, connected);
    // Protective, last statement before the commit.
    let appended = audit::append_protective(&mut tx, event).await;
    tx.commit().await?;
    Ok(Some(Changed {
        agent: session.agent,
        message: message(session.session, deadline_at, refused, change.code(), now),
        appended,
    }))
}

/// Decides again every open session with the policy in place at `now`,
/// and writes the deadlines it brings forward; `connected` tells whether an
/// agent is connected. Returns what to send.
///
/// # Errors
///
/// [`CoreError::Database`]: the caller tries again.
pub async fn reevaluate(
    pool: &PgPool,
    policies: &Policies,
    now: u64,
    connected: impl Fn(Uuid) -> bool,
) -> Result<Vec<Changed>, CoreError> {
    let mut changed = Vec::new();
    for session in open_sessions(pool, now).await? {
        let decision = decide(policies, &session, now);
        let Some(change) = change(&session, decision, now) else {
            continue;
        };
        let connected = session.agent.is_some_and(&connected);
        if let Some(written) = write(pool, &session, change, now, connected).await? {
            tracing::warn!(
                event = "access.session_deadline_changed",
                session = %session.session,
                agent = session.agent.map(tracing::field::display),
                code = change.code(),
                refused = matches!(change, Change::Refused { .. }),
                "échéance de session avancée"
            );
            changed.push(written);
        }
    }
    Ok(changed)
}

/// The deadlines brought forward and the cuts of the supervisors
/// (ADR-0045) not yet followed by a report of the end, of `agent` (all
/// agents: `None`), as messages to send at `now`; `version` tells the version
/// of the messages an agent knows.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn pending(
    pool: &PgPool,
    agent: Option<Uuid>,
    now: u64,
    version: impl Fn(Uuid) -> u16,
) -> Result<Vec<(Uuid, CoreMessage)>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT id::text AS "session!", agent_id::text AS "agent!",
                  deadline_at, deadline_code, deadline_refused, cut_at IS NOT NULL AS "cut!"
           FROM access_session
           WHERE closed_at IS NULL AND agent_id IS NOT NULL AND (deadline_code IS NOT NULL OR cut_at IS NOT NULL)
                 AND opened_at > $1
                 AND ($2::text IS NULL OR agent_id = $2::text::uuid)"#,
        i64_of(now.saturating_sub(OLDEST_SECS)),
        agent.map(|a| a.to_string()),
    )
    .fetch_all(pool)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let (agent, session) = (uuid(&r.agent)?, uuid(&r.session)?);
        let message = match r.deadline_code {
            // Sooner than any deadline.
            _ if r.cut => supervision::cut_message(session, version(agent)),
            Some(code) => message(
                session,
                r.deadline_at
                    .and_then(|d| u64::try_from(d).ok())
                    .unwrap_or(0),
                r.deadline_refused,
                &code,
                now,
            ),
            None => continue,
        };
        out.push((agent, message));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use ostena_policy::{Allowed, Denied, RuleId};

    use super::*;

    fn session(deadline_at: Option<u64>, refused: bool) -> OpenSession {
        OpenSession {
            session: Uuid::from_bytes([1; 16]),
            agent: Some(Uuid::from_bytes([2; 16])),
            user: Uuid::from_bytes([3; 16]),
            account: Some(Uuid::from_bytes([4; 16])),
            protocol: Some(Protocol::Ssh),
            functions: Functions::NONE,
            max_file_mib: None,
            origin: Origin::Unknown,
            rule: Some(Uuid::from_bytes([5; 16])),
            deadline_at,
            refused,
        }
    }

    fn allowed(max: u32, window_until: Option<u64>) -> Allowed {
        Allowed {
            version: 7,
            rule: RuleId(9),
            functions: Functions::NONE,
            missing: Functions::NONE,
            restricted_by: None,
            max_session_secs: max,
            max_file_mib: None,
            valid_until: u64::MAX,
            window_until,
        }
    }

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn a_refusal_is_a_change_once() {
        for (code, expected) in [
            (Code::NoRule, "POL-E001"),
            (Code::DeniedByRule, "POL-E002"),
            (Code::Unavailable, "POL-E003"),
            (Code::OutsideWindow, "POL-E007"),
        ] {
            let deny = Decision::Deny(Denied {
                version: Some(7),
                code,
                rule: Some(RuleId(3)),
            });
            assert_eq!(
                change(&session(Some(NOW + 600), false), deny, NOW),
                Some(Change::Refused {
                    code: expected,
                    rule: Some(policy::uuid_of(3)),
                    pdp_version: Some(7),
                })
            );
            // Already refused: nothing more.
            assert_eq!(change(&session(Some(NOW), true), deny, NOW), None);
        }
    }

    #[test]
    fn a_lower_limit_on_the_files_refuses_the_session() {
        let mib = |m| NonZeroU16::new(m);
        let mut a = allowed(3600, None);
        a.functions = Functions::TRANSFER;
        let refused = Some(Change::Refused {
            code: "POL-E002",
            rule: Some(policy::uuid_of(9)),
            pdp_version: Some(7),
        });
        for (signed, now, expected) in [
            (None, None, None),
            (mib(10), None, None),
            (mib(10), mib(10), None),
            (mib(10), mib(11), None),
            (mib(10), mib(9), refused),
            (None, mib(65_535), refused),
        ] {
            let mut s = session(Some(NOW + 600), false);
            s.functions = Functions::TRANSFER;
            s.max_file_mib = signed;
            a.max_file_mib = now;
            assert_eq!(change(&s, Decision::Allow(a), NOW), expected);
            // Without a transfer in the grant, the limit says nothing.
            s.functions = Functions::NONE;
            assert_eq!(change(&s, Decision::Allow(a), NOW), None);
        }
    }

    #[test]
    fn a_function_refused_now_refuses_the_session() {
        let mut a = allowed(3600, None);
        a.missing = Functions::TRANSFER;
        a.restricted_by = Some(RuleId(11));
        assert_eq!(
            change(&session(Some(NOW + 600), false), Decision::Allow(a), NOW),
            Some(Change::Refused {
                code: "POL-E002",
                rule: Some(policy::uuid_of(11)),
                pdp_version: Some(7),
            })
        );
    }

    #[test]
    fn a_deadline_is_only_brought_forward() {
        let s = session(Some(NOW + 600), false);
        // Allowed as long or longer: nothing.
        assert_eq!(change(&s, Decision::Allow(allowed(600, None)), NOW), None);
        assert_eq!(change(&s, Decision::Allow(allowed(3600, None)), NOW), None);
        // Sooner: by the window, or by the rule.
        assert_eq!(
            change(&s, Decision::Allow(allowed(120, Some(NOW + 120))), NOW),
            Some(Change::Shortened {
                at: NOW + 120,
                code: "POL-E007",
                rule: policy::uuid_of(9),
                pdp_version: 7,
            })
        );
        assert_eq!(
            change(&s, Decision::Allow(allowed(300, Some(NOW + 3000))), NOW),
            Some(Change::Shortened {
                at: NOW + 300,
                code: "POL-E001",
                rule: policy::uuid_of(9),
                pdp_version: 7,
            })
        );
        // Without a recorded deadline (opened before them): told.
        assert!(matches!(
            change(
                &session(None, false),
                Decision::Allow(allowed(3600, None)),
                NOW
            ),
            Some(Change::Shortened { .. })
        ));
    }

    #[test]
    fn messages_carry_the_time_left_or_zero_for_a_refusal() {
        let id = Uuid::from_bytes([1; 16]);
        let secs = |m: CoreMessage| match m {
            CoreMessage::SessionDeadline { deadline_secs, .. } => deadline_secs,
            _ => unreachable!(),
        };
        assert_eq!(secs(message(id, NOW + 90, false, "POL-E007", NOW)), 90);
        assert_eq!(secs(message(id, NOW - 5, false, "POL-E007", NOW)), 1);
        assert_eq!(secs(message(id, NOW + 90, true, "POL-E001", NOW)), 0);
        assert_eq!(
            secs(message(id, u64::MAX, false, "POL-E001", NOW)),
            MAX_DEADLINE_SECS
        );
        message(id, NOW + 90, false, "POL-E007", NOW)
            .validate()
            .unwrap();
    }
}
