//! The journal of the portal (ADR-0055): the audit chain, to read. Each
//! record with the names of today in place of its identifiers, by topic, by
//! period and by text.
//!
//! It proves nothing: the chain and its exports do (`ostena-verify`). A
//! record is shown as it is stored, whether or not its hash was checked.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;

use ostena_audit::names::{actor_reference, field_reference};
use ostena_audit::{ActorKind, EventKind, Outcome, Record, Value};
use ostena_common::api::journal::{
    JournalActor, JournalActorKind, JournalAnswer, JournalBucket, JournalCount, JournalCounts,
    JournalEntry, JournalFacet, JournalField, JournalFilter, JournalOutcome, JournalRequest,
    JournalSummary, JournalTopic, MAX_ENTRIES, MAX_FACET_VALUES,
};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use sqlx::postgres::PgConnection;

use crate::audit::chain_error;
use crate::audit_names::Texts;
use crate::error::CoreError;
use crate::inventory::hex_of;

/// Records read at once.
const BATCH: usize = 500;
/// Batches read for one answer: beyond, the reader goes on from there, and
/// the counts say how far back they go.
const MAX_BATCHES: usize = 40;
/// Lengths of a bucket of the chart, in seconds.
const WIDTHS: [u64; 13] = [
    10, 60, 300, 900, 1_800, 3_600, 10_800, 21_600, 43_200, 86_400, 604_800, 2_592_000, 31_536_000,
];
/// Most buckets of the chart.
const MAX_BUCKETS: u64 = 72;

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
        | "source_network"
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
        // `alert`, `alert_destination`, `core`, `config`, `grant`, `audit`,
        // `recording.purged`, `retention`, `backup`, and what a later version would add.
        _ => T::System,
    }
}

/// What the core and the gateways do by themselves, again and again, and the
/// readings of this journal: shown when asked for.
const BACKGROUND: &[EventKind] = &[
    EventKind::AuditJournalRead,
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

/// The filters of a request, by facet.
struct Filters<'a>(&'a [JournalFilter]);

impl Filters<'_> {
    /// Whether the filters on `on` let `value` through.
    fn admit(&self, on: JournalFacet, value: Option<&str>) -> bool {
        let mut mine = self.0.iter().filter(|f| f.on == on).peekable();
        let mut kept = mine.clone().all(|f| f.not);
        if mine.peek().is_none() {
            return true;
        }
        for filter in mine {
            if value == Some(filter.value.as_str()) {
                if filter.not {
                    return false;
                }
                kept = true;
            }
        }
        kept
    }

    /// Whether `value` is asked for by name.
    fn wants(&self, on: JournalFacet, value: &str) -> bool {
        (self.0.iter()).any(|f| f.on == on && !f.not && f.value == value)
    }
}

/// The names of the events that `asked` describes.
fn events_of(asked: &JournalRequest) -> Vec<String> {
    let filters = Filters(&asked.filters);
    EventKind::ALL
        .iter()
        .filter(|kind| {
            let name = kind.name();
            let follows = asked.after.is_none() || **kind != EventKind::AuditJournalRead;
            let shown = asked.background
                || !BACKGROUND.contains(kind)
                || filters.wants(JournalFacet::Event, name);
            follows
                && shown
                && filters.admit(JournalFacet::Topic, Some(topic_of(name).as_str()))
                && filters.admit(JournalFacet::Event, Some(name))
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
               UNION ALL SELECT id, name, NULL FROM source_network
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
    let fields: Vec<JournalField> = opened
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
        target: target_of(&fields),
        source: source_of(&fields),
        fields,
    }
}

/// The destination that `fields` name: a resource, or that of an account.
fn target_of(fields: &[JournalField]) -> Option<String> {
    let said = |name: &str| {
        let field = fields.iter().find(|f| f.name == name)?;
        let value = field.value.as_deref()?;
        // An identifier that nothing names any more.
        (!value.is_empty() && Uuid::parse(value).is_none()).then_some(value)
    };
    said("resource_id")
        .or_else(|| said("resource"))
        // `CORP\adm@srv`, and `alice, CORP\adm@srv` for a right.
        .or_else(|| {
            ["account_id", "right_id", "rule_id"]
                .into_iter()
                .find_map(|name| Some(said(name)?.rsplit_once('@')?.1))
        })
        .or_else(|| said("host"))
        .map(str::to_owned)
}

/// The address that `fields` come from.
fn source_of(fields: &[JournalField]) -> Option<String> {
    let said = |name: &str| fields.iter().find(|f| f.name == name)?.value.as_deref();
    let address = said("client_addr").or_else(|| said("peer_addr"))?;
    Some(match address.parse::<SocketAddr>() {
        Ok(address) => address.ip().to_canonical().to_string(),
        Err(_) => address.to_owned(),
    })
}

/// What `entry` says for `on`.
fn value_of(entry: &JournalEntry, on: JournalFacet) -> Option<&str> {
    match on {
        JournalFacet::Topic => Some(entry.topic.as_str()),
        JournalFacet::Event => Some(&entry.event),
        JournalFacet::Outcome => Some(entry.outcome.as_str()),
        JournalFacet::Actor => entry.actor.id.as_deref().or(entry.actor.name.as_deref()),
        JournalFacet::Target => entry.target.as_deref(),
        JournalFacet::Source => entry.source.as_deref(),
    }
}

/// The counts, while the records are read.
#[derive(Default)]
struct Tally {
    times: Vec<(u64, JournalOutcome)>,
    /// By place in [`JournalFacet::ALL`]: value, then its name and count.
    facets: [HashMap<String, (Option<String>, u32)>; JournalFacet::ALL.len()],
}

impl Tally {
    /// Counts `entry`, whose text matches: everywhere if it passes every
    /// filter, for one facet if only the filters of that one stop it, so that
    /// its other values can still be chosen.
    fn count(&mut self, entry: &JournalEntry, stopped: &[JournalFacet]) {
        if stopped.is_empty() {
            self.times.push((entry.at, entry.outcome));
        }
        for (on, values) in JournalFacet::ALL.into_iter().zip(&mut self.facets) {
            if stopped.iter().any(|s| *s != on) {
                continue;
            }
            let Some(value) = value_of(entry, on) else {
                continue;
            };
            if let Some((_, count)) = values.get_mut(value) {
                *count += 1;
            } else {
                let label = (on == JournalFacet::Actor && entry.actor.id.is_some())
                    .then(|| entry.actor.name.clone())
                    .flatten();
                values.insert(value.to_owned(), (label, 1));
            }
        }
    }

    /// The counts of what was read from `start` (the first entry if absent)
    /// to `end`.
    fn finish(self, start: Option<u64>, end: u64, complete: bool) -> JournalSummary {
        let first = self.times.iter().map(|t| t.0).min().unwrap_or(end);
        let begin = start.unwrap_or(first).min(first);
        let span = end.saturating_sub(begin).max(1);
        let width = WIDTHS
            .into_iter()
            .find(|w| span.div_ceil(*w) < MAX_BUCKETS)
            .unwrap_or(span);
        // A period keeps its start, a midnight for whoever asks; without
        // one, the buckets start on round times.
        let origin = start.map_or(begin - begin % width, |s| s.min(first));
        let mut buckets: BTreeMap<u64, JournalBucket> = BTreeMap::new();
        let total = u32::try_from(self.times.len()).unwrap_or(u32::MAX);
        for (at, outcome) in self.times {
            let at = origin + (at - origin) / width * width;
            let bucket = buckets.entry(at).or_insert(JournalBucket {
                at,
                success: 0,
                refused: 0,
                failure: 0,
            });
            match outcome {
                JournalOutcome::Success => bucket.success += 1,
                JournalOutcome::Refused => bucket.refused += 1,
                JournalOutcome::Failure => bucket.failure += 1,
            }
        }
        let facets = JournalFacet::ALL
            .into_iter()
            .zip(self.facets)
            .map(|(on, values)| {
                let mut values: Vec<_> = values
                    .into_iter()
                    .map(|(value, (label, count))| JournalCount {
                        value,
                        label,
                        count,
                    })
                    .collect();
                values.sort_unstable_by(|a, b| {
                    (b.count.cmp(&a.count)).then_with(|| a.value.cmp(&b.value))
                });
                let others = values.len().saturating_sub(MAX_FACET_VALUES);
                values.truncate(MAX_FACET_VALUES);
                let others = u32::try_from(others).ok().filter(|n| *n > 0);
                JournalCounts { on, values, others }
            })
            .collect();
        JournalSummary {
            total,
            complete,
            start: origin,
            end,
            width,
            buckets: buckets.into_values().collect(),
            facets,
        }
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

/// The records that `asked` describes, the last first, and their counts as
/// of `now` (Unix seconds).
///
/// # Errors
///
/// [`CoreError::Database`], [`CoreError::AuditChain`] for a record that
/// cannot be read.
pub async fn read(
    pool: &PgPool,
    asked: &JournalRequest,
    now: u64,
) -> Result<JournalAnswer, CoreError> {
    let signed = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    let mut conn = pool.acquire().await?;
    let tip = sqlx::query_scalar!(r#"SELECT coalesce(max(seq), 0) AS "tip!" FROM audit_record"#)
        .fetch_one(&mut *conn)
        .await?;
    let events = events_of(asked);
    let filters = Filters(&asked.filters);
    let text = asked.query.as_deref().map(str::to_lowercase);
    let mut since = match asked.from {
        Some(at) => first_since(&mut conn, at).await?,
        None => 1,
    };
    if let Some(after) = asked.after {
        since = since.max(signed(after).saturating_add(1));
    }
    let mut before = asked.before.map_or(i64::MAX, signed).min(tip + 1);
    if let Some(at) = asked.until {
        before = before.min(first_since(&mut conn, at).await?);
    }
    let mut answer = JournalAnswer {
        entries: Vec::new(),
        next: None,
        reached: None,
        tip: u64::try_from(tip).unwrap_or(0),
        summary: None,
    };
    let mut tally = asked.summary.then(Tally::default);
    let mut complete = false;
    'read: for _ in 0..MAX_BATCHES {
        let records = batch(&mut conn, &events, since, before).await?;
        let texts = Texts::of(&mut conn, &records).await?;
        let names = names(&mut conn, &records).await?;
        for record in &records {
            let full = answer.entries.len() == MAX_ENTRIES;
            if full && tally.is_none() {
                break 'read;
            }
            let entry = entry(record, &texts, &names);
            answer.reached = Some(entry.at);
            if !full {
                answer.next = Some(record.seq);
            }
            if (text.as_deref()).is_some_and(|text| !holds(&entry, &names, text)) {
                continue;
            }
            let stopped: Vec<_> = JournalFacet::ALL
                .into_iter()
                .filter(|on| !filters.admit(*on, value_of(&entry, *on)))
                .collect();
            if let Some(tally) = &mut tally {
                tally.count(&entry, &stopped);
            }
            if stopped.is_empty() && !full {
                answer.entries.push(entry);
            }
        }
        if records.len() < BATCH {
            complete = true;
            break;
        }
        before = records.last().map_or(since, |r| signed(r.seq));
    }
    // The end was reached, and the page holds everything.
    if complete && answer.entries.len() < MAX_ENTRIES {
        answer.next = None;
    }
    let reached = answer.reached;
    answer.summary = tally.map(|tally| {
        let start = if complete { asked.from } else { reached };
        let end = asked.until.map_or(now, |until| until.min(now));
        tally.finish(start, end, complete)
    });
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
        // Each topic has events; the background is shown when asked for.
        let of = |filters: Vec<JournalFilter>, background| {
            events_of(&JournalRequest {
                filters,
                background,
                ..JournalRequest::default()
            })
        };
        for topic in JournalTopic::ALL {
            let events = of(vec![filter(JournalFacet::Topic, topic.as_str())], false);
            assert_ne!(events, Vec::<String>::new(), "{topic:?}");
            assert!(events.iter().all(|e| topic_of(e) == topic));
        }
        let head = "audit.head_timestamped".to_owned();
        assert!(!of(Vec::new(), false).contains(&head));
        assert!(of(Vec::new(), true).contains(&head));
        assert_eq!(of(vec![filter(JournalFacet::Event, &head)], false), [head]);
    }

    fn filter(on: JournalFacet, value: &str) -> JournalFilter {
        JournalFilter {
            on,
            value: value.to_owned(),
            not: false,
        }
    }

    #[test]
    fn filters_add_up_on_a_facet_and_exclude() {
        use JournalFacet::{Actor, Source};
        let mut asked = vec![filter(Actor, "alice"), filter(Actor, "bob")];
        assert!(Filters(&asked).admit(Actor, Some("bob")));
        assert!(!Filters(&asked).admit(Actor, Some("carol")));
        assert!(!Filters(&asked).admit(Actor, None));
        assert!(Filters(&asked).admit(Source, None));
        for one in &mut asked {
            one.not = true;
        }
        assert!(!Filters(&asked).admit(Actor, Some("bob")));
        assert!(Filters(&asked).admit(Actor, Some("carol")));
        assert!(Filters(&asked).admit(Actor, None));
    }

    fn field(name: &str, value: &str) -> JournalField {
        JournalField {
            name: name.to_owned(),
            value: Some(value.to_owned()),
            id: None,
        }
    }

    #[test]
    fn an_entry_says_where_it_goes_and_comes_from() {
        for (name, value, target) in [
            ("resource", "srv-lab01", Some("srv-lab01")),
            ("account_id", "CORP\\adm@corp@win-01", Some("win-01")),
            ("right_id", "alice, root@srv-lab01", Some("srv-lab01")),
            ("rule_id", "ops, every server", None),
            ("host", "10.0.0.7", Some("10.0.0.7")),
            ("resource_id", "3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c", None),
        ] {
            assert_eq!(target_of(&[field(name, value)]).as_deref(), target);
        }
        for (address, source) in [
            ("192.0.2.7:51000", "192.0.2.7"),
            ("[::ffff:192.0.2.7]:51000", "192.0.2.7"),
            ("[2001:db8::1]:51000", "2001:db8::1"),
            ("192.0.2.7", "192.0.2.7"),
        ] {
            let fields = [field("client_addr", address)];
            assert_eq!(source_of(&fields).as_deref(), Some(source));
        }
        assert_eq!(source_of(&[]), None);
    }

    fn login(at: u64, outcome: JournalOutcome, source: &str) -> JournalEntry {
        JournalEntry {
            seq: at,
            at,
            event: "login.refused".into(),
            topic: JournalTopic::Logins,
            outcome,
            actor: JournalActor {
                kind: JournalActorKind::User,
                name: Some("alice".into()),
                id: Some("1".into()),
            },
            target: None,
            source: Some(source.to_owned()),
            fields: Vec::new(),
        }
    }

    #[test]
    fn the_counts_leave_the_other_values_of_a_facet() {
        use JournalOutcome::{Refused, Success};
        let mut tally = Tally::default();
        tally.count(&login(7_260, Refused, "192.0.2.1"), &[]);
        tally.count(&login(7_300, Success, "192.0.2.1"), &[]);
        tally.count(&login(7_900, Refused, "192.0.2.2"), &[JournalFacet::Source]);
        let summary = tally.finish(Some(7_200), 10_800, true);
        assert_eq!((summary.total, summary.width), (2, 60));
        let bars: Vec<_> = (summary.buckets.iter())
            .map(|b| (b.at, b.success, b.refused))
            .collect();
        assert_eq!(bars, [(7_260, 1, 1)]);
        let values = |on: JournalFacet| {
            let counts = summary.facets.iter().find(|f| f.on == on).unwrap();
            counts
                .values
                .iter()
                .map(|v| (v.label.as_deref().unwrap_or(&v.value), v.count))
                .collect::<Vec<_>>()
        };
        assert_eq!(values(JournalFacet::Actor), [("alice", 2)]);
        assert_eq!(
            values(JournalFacet::Source),
            [("192.0.2.1", 2), ("192.0.2.2", 1)]
        );
        assert_eq!(values(JournalFacet::Target), []);
    }

    proptest::proptest! {
        /// Whatever the times, few buckets, in order, that hold everything.
        #[test]
        fn the_chart_is_bounded(
            times in proptest::collection::vec(0u64..4_000_000_000, 0..50),
            start in proptest::option::of(0u64..4_000_000_000),
        ) {
            let mut tally = Tally::default();
            for at in &times {
                tally.count(&login(*at, JournalOutcome::Success, "a"), &[]);
            }
            let end = 4_000_000_000;
            let summary = tally.finish(start, end, true);
            let span = end - summary.start;
            proptest::prop_assert!(span.div_ceil(summary.width) <= MAX_BUCKETS);
            proptest::prop_assert!(summary.buckets.windows(2).all(|w| w[0].at < w[1].at));
            let held: usize = summary.buckets.iter().map(|b| b.success as usize).sum();
            proptest::prop_assert_eq!(held, times.len());
            let aligned = |b: &JournalBucket| {
                b.at >= summary.start && (b.at - summary.start).is_multiple_of(summary.width)
            };
            proptest::prop_assert!(summary.buckets.iter().all(aligned));
        }
    }

    /// Only the families named above, and those of the core itself, exist:
    /// a new one has its topic decided here.
    #[test]
    fn no_event_falls_into_system_by_default() {
        let system = [
            "alert",
            "alert_destination",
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
