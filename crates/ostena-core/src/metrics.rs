//! The metrics of the core (ADR-0051): counts, never a name.

use ostena_common::metrics::{Durations, Kind, Text};
use sqlx::PgPool;

use crate::audit;
use crate::error::CoreError;

/// Time from the grant shown by the page to the session opened by the
/// agent, every step of it included.
pub static OPENINGS: Durations = Durations::new();

/// What the database counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counted {
    /// Sessions open now, by protocol.
    pub sessions: Vec<(String, i64)>,
    /// Access requests that wait for a decision.
    pub requests: i64,
    /// Records of the audit chain that no signed head covers yet.
    pub unsigned: i64,
    /// Agents enrolled and not revoked.
    pub agents: i64,
}

/// Counts now.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn count(pool: &PgPool, now: u64) -> Result<Counted, CoreError> {
    let failed = |e: sqlx::Error| CoreError::Database(e.to_string());
    let mut sessions: Vec<_> = ["ssh", "rdp", "vnc", "web"]
        .map(|protocol| (protocol.to_owned(), 0))
        .into();
    let open = sqlx::query!(
        r#"SELECT g.protocol, count(*) AS "count!"
             FROM access_session s JOIN access_grant g ON g.jti = s.jti
            WHERE s.closed_at IS NULL GROUP BY g.protocol"#
    )
    .fetch_all(pool)
    .await
    .map_err(failed)?;
    for row in open {
        match sessions.iter_mut().find(|(p, _)| *p == row.protocol) {
            Some(known) => known.1 = row.count,
            None => sessions.push((row.protocol, row.count)),
        }
    }
    let row = sqlx::query!(
        r#"SELECT
             (SELECT count(*) FROM access_request
               WHERE state = 'pending' AND expires_at > $1) AS "requests!",
             (SELECT coalesce(max(seq), 0) FROM audit_record)
               - (SELECT coalesce(max(record_seq), 0) FROM audit_head) AS "unsigned!",
             (SELECT count(*) FROM agent WHERE revoked_at IS NULL) AS "agents!""#,
        i64::try_from(now).unwrap_or(i64::MAX),
    )
    .fetch_one(pool)
    .await
    .map_err(failed)?;
    Ok(Counted {
        sessions,
        requests: row.requests,
        unsigned: row.unsigned,
        agents: row.agents,
    })
}

/// Writes what the active core says; `connected` agents.
pub fn write(text: &mut Text, counted: Result<&Counted, &CoreError>, connected: usize) {
    text.audit();
    text.single(
        "ostena_audit_protective_failures_total",
        Kind::Counter,
        "Enregistrements d'audit perdus, alors que le changement a été gardé.",
        audit::protective_failures(),
    );
    text.durations(
        "ostena_portal_session_opening_seconds",
        "Ouverture d'une session du portail, du grant présenté à la réponse de l'agent.",
        &OPENINGS,
    );
    text.single(
        "ostena_agents_connected",
        Kind::Gauge,
        "Agents reliés au core.",
        connected,
    );
    text.single(
        "ostena_database_up",
        Kind::Gauge,
        "1 si la base a répondu à cette lecture.",
        u8::from(counted.is_ok()),
    );
    let Ok(counted) = counted else { return };
    text.single(
        "ostena_agents_enrolled",
        Kind::Gauge,
        "Agents enrôlés et non révoqués.",
        counted.agents,
    );
    let name = "ostena_sessions_open";
    text.family(name, Kind::Gauge, "Sessions ouvertes, par protocole.");
    for (protocol, count) in &counted.sessions {
        text.sample(name, &[("protocol", protocol)], count);
    }
    text.single(
        "ostena_access_requests_pending",
        Kind::Gauge,
        "Demandes d'accès en attente d'une décision.",
        counted.requests,
    );
    text.single(
        "ostena_audit_records_unsigned",
        Kind::Gauge,
        "Enregistrements d'audit que la dernière tête signée ne couvre pas encore.",
        counted.unsigned,
    );
}
