//! The journal of the portal (ADR-0055): the audit chain, to read. Each
//! record with the names of today in place of its identifiers, by topic, by
//! period and by text.
//!
//! It proves nothing: the chain and its exports do (`ostena-verify`). A
//! record is shown as it is stored, whether or not its hash was checked.

use std::collections::HashMap;

use ostena_audit::names::{actor_reference, field_reference};
use ostena_audit::{ActorKind, EventKind, Outcome, Record, Value};
use ostena_common::api::journal::{
    JournalActor, JournalActorKind, JournalAnswer, JournalEntry, JournalField, JournalOutcome,
    JournalRequest, JournalTopic, MAX_ENTRIES,
};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use sqlx::postgres::PgConnection;

use crate::audit::chain_error;
use crate::audit_names::Texts;
use crate::error::CoreError;
use crate::inventory::hex_of;

/// Records read at once.
const BATCH: usize = 200;
/// Batches read for one answer: beyond, the reader goes on from there.
const MAX_BATCHES: usize = 20;

/// What the events named `event` are about.
#[must_use]
pub fn topic_of(event: &str) -> JournalTopic {
    use JournalTopic as T;
    match event {
        "access.session_observed"
        | "access.session_observation_ended"
        | "access_history.read"
        | "audit.exported"
        | "audit.journal_read"
        | "audit.name_hmac_computed"
        | "recording.excerpt_shown"
        | "recording.searched"
        | "recording.viewed"
        | "user.data_exported" => return T::Reads,
        "core.vault_paired" | "core.vault_renewed" => return T::Vault,
        "federation.client_changed" => return T::Destinations,
        "admin.role_cumulation_used" | "identity.logout_propagated" => return T::Logins,
        _ => {}
    }
    match event.split('.').next().unwrap_or(event) {
        "user" | "user_group" | "identity" | "scim" | "webauthn" => T::People,
        "right"
        | "access_rule"
        | "access_request"
        | "access_schedule"
        | "approval_requirement"
        | "supervision_requirement"
        | "recertification"
        | "emergency"
        | "policy" => T::Rights,
        "resource" | "target_account" | "account_group" | "rdp_farm" => T::Destinations,
        "enroll" | "agent" | "gateway_group" | "tunnel" | "ssh" | "rdp" => T::Gateways,
        "vault" | "secret" | "checkout" => T::Vault,
        "login" | "login_session" | "web_session" | "device" | "federation" => T::Logins,
        "access" | "gateway" | "transcript" | "web_app" => T::Sessions,
        // `core`, `config`, `grant`, `audit`, `recording.purged`,
        // `retention`, `backup`, and what a later version would add.
        _ => T::System,
    }
}

/// What the core and the gateways do by themselves, again and again: shown
/// under its topic, not among the changes.
const ROUTINE: &[EventKind] = &[
    EventKind::AuditHeadTimestamped,
    EventKind::AuditForwarded,
    EventKind::AgentCertificateRenewed,
    EventKind::AgentRevocationApplied,
    EventKind::CoreVaultRenewed,
    EventKind::IdentitySyncCompleted,
    EventKind::PolicyInstalled,
    EventKind::RdpListenerCertified,
    EventKind::RetentionPurged,
    EventKind::SshHostCertified,
    EventKind::TunnelAgentConnected,
];

/// The names of the events that `topic` asks for.
fn events_of(topic: Option<JournalTopic>) -> Vec<String> {
    EventKind::ALL
        .iter()
        .filter(|kind| {
            let its = topic_of(kind.name());
            match topic {
                Some(topic) => its == topic,
                None => JournalTopic::CHANGES.contains(&its) && !ROUTINE.contains(kind),
            }
        })
        .map(|kind| kind.name().to_owned())
        .collect()
}

/// The first record written from `at` on (Unix seconds), or the place of the
/// next one. The chain is contiguous and its times follow its order, so a
/// few reads of the primary key find it.
async fn first_since(conn: &mut PgConnection, at: u64) -> Result<i64, CoreError> {
    let at = i64::try_from(at).unwrap_or(i64::MAX);
    let ends = sqlx::query!(
        r#"SELECT coalesce(min(seq), 1) AS "first!", coalesce(max(seq), 0) + 1 AS "end!"
           FROM audit_record"#
    )
    .fetch_one(&mut *conn)
    .await?;
    let (mut low, mut high) = (ends.first, ends.end);
    while low < high {
        let middle = low + (high - low) / 2;
        let before = sqlx::query_scalar!(
            r#"SELECT extract(epoch FROM recorded_at)::float8 < $2::bigint AS "before!"
               FROM audit_record WHERE seq = $1"#,
            middle,
            at,
        )
        .fetch_optional(&mut *conn)
        .await?;
        // A record missing: retired meanwhile, so it is before.
        if before.unwrap_or(true) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    Ok(low)
}

/// The last `BATCH` records of `events` from `since` on and before `before`,
/// the last first. Each event has its own walk of the index: a rare one is
/// found without reading the sessions in between.
async fn batch(
    conn: &mut PgConnection,
    events: &[String],
    since: i64,
    before: i64,
) -> Result<Vec<Record>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT r.seq, r.body
           FROM (SELECT found.seq FROM unnest($1::text[]) AS asked (event)
                 CROSS JOIN LATERAL
                     (SELECT a.seq FROM audit_record a
                       WHERE a.event = asked.event AND a.seq >= $2 AND a.seq < $3
                       ORDER BY a.seq DESC LIMIT $4) AS found
                 ORDER BY found.seq DESC LIMIT $4) AS last
           JOIN audit_record r ON r.seq = last.seq
           ORDER BY r.seq DESC"#,
        events,
        since,
        before,
        i64::try_from(BATCH).unwrap_or(i64::MAX),
    )
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|row| {
            Record::decode(&row.body)
                .map_err(|e| chain_error(format!("enregistrement {} : {e}", row.seq)))
        })
        .collect()
}

/// The person that an administrator of the portal is: `user:<id>`.
fn person_of(record: &Record) -> Option<Uuid> {
    match record.actor_kind {
        ActorKind::User | ActorKind::Agent => Uuid::parse(&record.actor),
        ActorKind::Admin => Uuid::parse(record.actor.strip_prefix("user:")?),
        ActorKind::Core | ActorKind::Peer => None,
    }
}

/// What an identifier designates today.
struct Named {
    /// As the journal shows it.
    name: String,
    /// The name that people read elsewhere in the portal, to search by.
    display: Option<String>,
}

type Names = HashMap<String, Named>;

/// What the identifiers of `records` designate today.
async fn names(conn: &mut PgConnection, records: &[Record]) -> Result<Names, CoreError> {
    let mut ids: Vec<String> = records
        .iter()
        .flat_map(|r| {
            let fields = r.fields.iter().flat_map(|f| match &f.value {
                Value::Uuid(id) => vec![Uuid::from_bytes(*id).to_string()],
                // Several people, separated by spaces.
                Value::Text(text) => people_in(text),
                _ => Vec::new(),
            });
            person_of(r)
                .map(|id| id.to_string())
                .into_iter()
                .chain(fields)
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    let rows = sqlx::query!(
        r#"WITH asked AS (SELECT id::uuid AS id FROM unnest($1::text[]) AS a (id)),
                accounts AS (SELECT a.id, a.name || '@' || r.name AS name, r.display_name AS display
                             FROM target_account a JOIN resource r ON r.id = a.resource_id)
           SELECT id::text AS "id!", name AS "name!", display FROM (
               SELECT id, name, display_name AS display FROM app_user
               UNION ALL SELECT id, name, display FROM accounts
               UNION ALL SELECT id, name, display_name FROM resource
               UNION ALL SELECT id, name, NULL FROM gateway_group
               UNION ALL SELECT id, display_name, NULL FROM agent WHERE display_name IS NOT NULL
               UNION ALL SELECT id, name, NULL FROM user_group
               UNION ALL SELECT id, name, NULL FROM account_group
               UNION ALL SELECT id, name, NULL FROM access_schedule
               UNION ALL SELECT g.id, u.name || ', ' || a.name, concat_ws(', ', u.display_name, a.display)
                         FROM access_right g
                         JOIN app_user u ON u.id = g.user_id JOIN accounts a ON a.id = g.account_id
               UNION ALL SELECT g.id, coalesce(u.name, ug.name) || ', ' || coalesce(a.name, ag.name),
                                concat_ws(', ', u.display_name, a.display)
                         FROM access_rule g
                         LEFT JOIN app_user u ON u.id = g.user_id
                         LEFT JOIN user_group ug ON ug.id = g.user_group_id
                         LEFT JOIN accounts a ON a.id = g.account_id
                         LEFT JOIN account_group ag ON ag.id = g.account_group_id
           ) AS known (id, name, display)
           WHERE id IN (SELECT id FROM asked) AND name IS NOT NULL"#,
        &ids,
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let (name, display) = (r.name, r.display);
            (r.id, Named { name, display })
        })
        .collect())
}

/// The identifiers of `text`, if it holds nothing else.
fn people_in(text: &str) -> Vec<String> {
    let ids: Option<Vec<String>> = text
        .split([' ', ','])
        .filter(|part| !part.is_empty())
        .map(|part| Uuid::parse(part).map(|id| id.to_string()))
        .collect();
    ids.unwrap_or_default()
}

/// `record`, whose references `texts` opens and identifiers `names` names.
fn entry(record: &Record, texts: &Texts, names: &Names) -> JournalEntry {
    let opened = texts.resolve(record);
    let id = person_of(record).map(|id| id.to_string());
    let name = match &id {
        Some(id) => names.get(id).map(|n| n.name.clone()),
        // Still a reference: nothing opens it any more.
        None if actor_reference(&opened.actor).is_some() => None,
        None => Some(opened.actor.clone()).filter(|a| !a.is_empty()),
    };
    let fields = opened
        .fields
        .iter()
        .map(|f| {
            let plain = |value: String| (Some(value), None);
            let (value, id) = match &f.value {
                Value::Text(text) => match people_in(text) {
                    ids if ids.is_empty() => plain(text.clone()),
                    ids => plain(
                        ids.iter()
                            .map(|id| names.get(id).map_or(id.as_str(), |n| &n.name))
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                },
                Value::U64(n) => plain(n.to_string()),
                Value::Bool(b) => plain(b.to_string()),
                Value::Uuid(id) => {
                    let id = Uuid::from_bytes(*id).to_string();
                    match names.get(&id) {
                        Some(known) => (Some(known.name.clone()), Some(id)),
                        None => plain(id),
                    }
                }
                Value::Bytes(_) if field_reference(&opened.event, f).is_some() => (None, None),
                Value::Bytes(bytes) => plain(hex_of(bytes)),
            };
            JournalField {
                name: f.name.clone(),
                value,
                id,
            }
        })
        .collect();
    JournalEntry {
        seq: record.seq,
        at: record.time_ms / 1000,
        event: record.event.clone(),
        topic: topic_of(&record.event),
        outcome: match record.outcome {
            Outcome::Success => JournalOutcome::Success,
            Outcome::Refused => JournalOutcome::Refused,
            Outcome::Failure => JournalOutcome::Failure,
        },
        actor: JournalActor {
            kind: match record.actor_kind {
                ActorKind::Core => JournalActorKind::Core,
                ActorKind::Admin => JournalActorKind::Admin,
                ActorKind::Agent => JournalActorKind::Agent,
                ActorKind::Peer => JournalActorKind::Peer,
                ActorKind::User => JournalActorKind::User,
            },
            name,
            id,
        },
        fields,
    }
}

/// Whether something of `entry` holds `text`, already in lower case: what it
/// shows, or the display name of whom and what it names.
fn holds(entry: &JournalEntry, names: &Names, text: &str) -> bool {
    let has = |s: &str| s.to_lowercase().contains(text);
    let shown_as =
        |id: &str| (names.get(id)).is_some_and(|n| n.display.as_deref().is_some_and(has));
    has(&entry.event)
        || entry.actor.name.as_deref().is_some_and(has)
        || entry
            .actor
            .id
            .as_deref()
            .is_some_and(|id| has(id) || shown_as(id))
        || (entry.fields.iter()).any(|f| {
            f.value.as_deref().is_some_and(has)
                || f.id.as_deref().is_some_and(|id| has(id) || shown_as(id))
        })
}

/// The records that `asked` describes, the last first.
///
/// # Errors
///
/// [`CoreError::Database`], [`CoreError::AuditChain`] for a record that
/// cannot be read.
pub async fn read(pool: &PgPool, asked: &JournalRequest) -> Result<JournalAnswer, CoreError> {
    let mut conn = pool.acquire().await?;
    let events = events_of(asked.topic);
    let text = asked.query.as_deref().map(str::to_lowercase);
    let since = match asked.from {
        Some(at) => first_since(&mut conn, at).await?,
        None => 1,
    };
    let mut before = asked
        .before
        .map_or(i64::MAX, |b| i64::try_from(b).unwrap_or(i64::MAX));
    if let Some(at) = asked.until {
        before = before.min(first_since(&mut conn, at).await?);
    }
    let mut answer = JournalAnswer {
        entries: Vec::new(),
        next: None,
        reached: None,
    };
    for _ in 0..MAX_BATCHES {
        let records = batch(&mut conn, &events, since, before).await?;
        let texts = Texts::of(&mut conn, &records).await?;
        let names = names(&mut conn, &records).await?;
        for (i, record) in records.iter().enumerate() {
            let entry = entry(record, &texts, &names);
            answer.reached = Some(entry.at);
            answer.next = Some(record.seq);
            if text
                .as_deref()
                .is_none_or(|text| holds(&entry, &names, text))
            {
                answer.entries.push(entry);
            }
            if answer.entries.len() == MAX_ENTRIES {
                if i + 1 == records.len() && records.len() < BATCH {
                    answer.next = None;
                }
                return Ok(answer);
            }
        }
        if records.len() < BATCH {
            answer.next = None;
            return Ok(answer);
        }
        before = records
            .last()
            .map_or(since, |r| i64::try_from(r.seq).unwrap_or(since));
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_topic_says_what_an_event_is_about() {
        for (event, topic) in [
            ("user.role_granted", JournalTopic::People),
            ("right.granted", JournalTopic::Rights),
            ("resource.changed", JournalTopic::Destinations),
            ("agent.revoked", JournalTopic::Gateways),
            ("core.vault_paired", JournalTopic::Vault),
            ("target_account.custody_set", JournalTopic::Destinations),
            ("config.waiver", JournalTopic::System),
            ("login.refused", JournalTopic::Logins),
            ("access.session_opened", JournalTopic::Sessions),
            ("recording.viewed", JournalTopic::Reads),
            ("audit.journal_read", JournalTopic::Reads),
        ] {
            assert_eq!(topic_of(event), topic, "{event}");
        }
        // Each topic has events, and the changes hide the routine only.
        for topic in JournalTopic::ALL {
            assert!(!events_of(Some(topic)).is_empty(), "{topic:?}");
        }
        let changes = events_of(None);
        assert!(changes.contains(&"right.granted".to_owned()));
        assert!(!changes.contains(&"audit.head_timestamped".to_owned()));
        assert!(!changes.contains(&"access.session_opened".to_owned()));
    }

    /// Only the families named above, and those of the core itself, exist:
    /// a new one has its topic decided here.
    #[test]
    fn no_event_falls_into_system_by_default() {
        let system = [
            "audit",
            "backup",
            "config",
            "core",
            "grant",
            "recording",
            "retention",
        ];
        for kind in EventKind::ALL {
            let family = kind.name().split('.').next().unwrap();
            assert!(
                topic_of(kind.name()) != JournalTopic::System || system.contains(&family),
                "{}",
                kind.name()
            );
        }
    }

    /// A name erased from `audit_name` is absent, never its reference.
    #[test]
    fn a_name_erased_is_absent() {
        use ostena_audit::names::Memory;
        use ostena_audit::{ChainId, Event, field};
        let event = Event::new(
            EventKind::UserCreated,
            Outcome::Success,
            ActorKind::Admin,
            "operator",
        )
        .text(field::NAME, "alice")
        .bytes(field::FINGERPRINT, [7; 2]);
        let hidden = Memory::default().hide(event).unwrap();
        let record = hidden
            .into_record(ChainId::from_bytes([1; 16]), 1, [0; 32], 5_000)
            .unwrap();
        let entry = entry(&record, &Texts::default(), &HashMap::new());
        assert_eq!((entry.at, &entry.actor.name), (5, &None));
        let values: Vec<_> = (entry.fields.iter())
            .map(|f| (f.name.as_str(), f.value.as_deref()))
            .collect();
        assert_eq!(values, [("fingerprint", Some("0707")), ("name", None)]);
        assert!(!holds(&entry, &HashMap::new(), "alice"));
    }

    #[test]
    fn only_identifiers_are_people() {
        let (a, b) = (Uuid::from_bytes([1; 16]), Uuid::from_bytes([2; 16]));
        assert_eq!(people_in(&format!("{a} {b}")).len(), 2);
        assert_eq!(people_in(&format!("{a} et {b}")), [""; 0]);
        assert_eq!(people_in(""), [""; 0]);
    }
}
