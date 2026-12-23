//! What a pair of nodes changes in PostgreSQL (ADR-0041): the role, the
//! slot and the settings of the streaming replication, the requirement of
//! a synchronous standby and its declared absence, and their audit records.
//!
//! The replication itself is PostgreSQL's, through the relay of
//! `ostena-pair`. Nothing here promotes a standby: that needs the
//! activation barrier of the core (PR 12b).
//!
//! Every function runs as a PostgreSQL superuser, like `ostena core db
//! init`, but [`record_keys_exported`], run as the core.

use std::time::Duration;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
pub use ostena_common::config::pair::{PAIR_ACCOUNT, REPLICATION_ROLE, REPLICATION_SLOT};
use serde::Serialize;
use sqlx::{AssertSqlSafe, PgPool};

use crate::error::CoreError;

/// Longest wait for a setting to reach the sessions, and for a standby to
/// become synchronous.
const SETTLE: Duration = Duration::from_secs(10);
/// Longest wait for the first record that the standby must acknowledge.
const FIRST_COMMIT: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(100);
/// Most WAL kept for an absent standby: beyond, it is copied again rather
/// than fill the disk of the primary.
const SLOT_WAL: &str = "8GB";
/// Largest delay of a standby, in bytes, that may become synchronous: every
/// write waits until it has caught up.
const MAX_LAG: i64 = 16 * 1024 * 1024;

fn invalid(text: impl Into<String>) -> CoreError {
    CoreError::Invalid(text.into())
}

/// A standby connected to this primary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Standby {
    /// Its `application_name`: the name of its node.
    pub node: String,
    /// `streaming` once it has caught up.
    pub state: String,
    /// `sync` when the commits wait for it.
    pub sync_state: String,
    /// WAL it has not written to its disk yet, in bytes.
    pub lag_bytes: Option<i64>,
}

/// The state of the local PostgreSQL in the pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Database {
    /// Whether it is a standby.
    pub standby: bool,
    /// Its timeline: one more after each promotion.
    pub timeline: i32,
    /// `synchronous_standby_names`, empty when no standby is required.
    pub required: String,
    /// On a primary: the standbys connected.
    pub standbys: Vec<Standby>,
    /// On a standby: the state of its receiver, `None` when it receives
    /// nothing.
    pub receiver: Option<String>,
    /// On a standby: seconds since the last transaction replayed, which
    /// grow too while the primary writes nothing.
    pub last_replay_secs: Option<i64>,
    /// Whether the slot of the other node lost WAL it still needed: the
    /// standby must be copied again.
    pub slot_lost: bool,
}

/// How a node is written in `synchronous_standby_names`.
fn required(node: &str) -> String {
    format!("\"{node}\"")
}

impl Database {
    /// Whether the commits of this primary wait for `peer`.
    pub fn requires(&self, peer: &str) -> bool {
        self.required == required(peer)
    }

    /// The standby `peer`, if it is connected and has caught up.
    fn streaming(&self, peer: &str) -> Option<&Standby> {
        self.standbys
            .iter()
            .find(|s| s.node == peer && s.state == "streaming")
    }

    /// Whether what this node acknowledges, or receives, is on both disks.
    pub fn is_covered(&self, peer: &str) -> bool {
        if self.standby {
            self.receiver.as_deref() == Some("streaming")
        } else {
            self.requires(peer) && self.streaming(peer).is_some_and(|s| s.sync_state == "sync")
        }
    }
}

/// Reads the state of the pair.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn database(pool: &PgPool) -> Result<Database, CoreError> {
    let (standby, timeline, required): (bool, i32, String) = sqlx::query_as(
        "SELECT pg_is_in_recovery(), (SELECT timeline_id FROM pg_control_checkpoint()), \
         current_setting('synchronous_standby_names')",
    )
    .fetch_one(pool)
    .await?;
    let standbys: Vec<(String, String, String, Option<i64>)> = if standby {
        Vec::new()
    } else {
        sqlx::query_as(
            "SELECT application_name, state, sync_state, \
             pg_wal_lsn_diff(pg_current_wal_lsn(), flush_lsn)::bigint \
             FROM pg_stat_replication ORDER BY application_name, pid",
        )
        .fetch_all(pool)
        .await?
    };
    let receiver: Option<String> = sqlx::query_scalar("SELECT status FROM pg_stat_wal_receiver")
        .fetch_optional(pool)
        .await?;
    let last_replay_secs: Option<i64> = sqlx::query_scalar(
        "SELECT extract(epoch FROM now() - pg_last_xact_replay_timestamp())::bigint",
    )
    .fetch_one(pool)
    .await?;
    let slot_lost: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_replication_slots \
         WHERE slot_name = $1 AND wal_status = 'lost')",
    )
    .bind(REPLICATION_SLOT)
    .fetch_one(pool)
    .await?;
    Ok(Database {
        standby,
        timeline,
        required,
        standbys: standbys
            .into_iter()
            .map(|(node, state, sync_state, lag_bytes)| Standby {
                node,
                state,
                sync_state,
                lag_bytes,
            })
            .collect(),
        receiver,
        last_replay_secs,
        slot_lost,
    })
}

/// What `ostena core pair init` did, and what is left to the operator.
#[derive(Debug, Default)]
pub struct Prepared {
    /// Whether this node is the standby.
    pub standby: bool,
    /// Changes made.
    pub changes: Vec<String>,
    /// Settings that wait for a restart of PostgreSQL.
    pub restart: Vec<String>,
    /// What is missing in the files of PostgreSQL, never edited here.
    pub missing: Vec<String>,
}

async fn setting(pool: &PgPool, name: &str) -> Result<String, CoreError> {
    Ok(sqlx::query_scalar("SELECT current_setting($1)")
        .bind(name)
        .fetch_one(pool)
        .await?)
}

/// `ALTER SYSTEM SET`: `name` and `value` are ours, or a node name that the
/// configuration checked.
async fn alter_system(pool: &PgPool, name: &str, value: &str) -> Result<(), CoreError> {
    let value = value.replace('\'', "''");
    sqlx::raw_sql(AssertSqlSafe(format!(
        "ALTER SYSTEM SET {name} = '{value}'"
    )))
    .execute(pool)
    .await?;
    Ok(())
}

async fn reload(pool: &PgPool) -> Result<(), CoreError> {
    sqlx::query("SELECT pg_reload_conf()").execute(pool).await?;
    Ok(())
}

/// Requires `node` as synchronous standby, or none if empty, and waits
/// until the sessions see it.
async fn set_required(pool: &PgPool, node: &str) -> Result<(), CoreError> {
    let value = if node.is_empty() {
        String::new()
    } else {
        required(node)
    };
    alter_system(pool, "synchronous_standby_names", &value).await?;
    reload(pool).await?;
    let seen = async {
        while setting(pool, "synchronous_standby_names").await? != value {
            tokio::time::sleep(POLL).await;
        }
        Ok(())
    };
    tokio::time::timeout(SETTLE, seen).await.unwrap_or_else(|_| {
        Err(invalid(
            "synchronous_standby_names n'a pas pris la valeur posée par ALTER SYSTEM : une ligne \
             de commande de PostgreSQL l'impose-t-elle ?",
        ))
    })
}

/// Prepares the local PostgreSQL: the primary for its standby, or the
/// standby, once copied, for its own promotion. Idempotent. Requires no
/// standby yet on a primary ([`restore`]).
///
/// # Errors
///
/// [`CoreError::Invalid`] when PostgreSQL cannot be one of a pair safely.
pub async fn prepare(pool: &PgPool, node: &str, peer: &str) -> Result<Prepared, CoreError> {
    let state = database(pool).await?;
    durable(pool).await?;
    let mut done = Prepared {
        standby: state.standby,
        ..Prepared::default()
    };
    if state.standby {
        conninfo(pool, node, &mut done.missing).await?;
    } else {
        role(pool, &mut done.changes).await?;
    }
    slot(pool, &mut done.changes).await?;
    settings(pool, &mut done.changes).await?;
    if state.standby && !state.requires(peer) {
        // The value is the one of each instance: after a promotion, this one
        // must not acknowledge alone unless told to.
        set_required(pool, peer).await?;
        done.changes.push(format!(
            "synchronous_standby_names = {} (sert après une promotion)",
            required(peer)
        ));
    }
    reload(pool).await?;
    // The postmaster marks what waits for a restart when it reads the files.
    tokio::time::sleep(POLL * 5).await;
    done.restart =
        sqlx::query_scalar("SELECT name FROM pg_settings WHERE pending_restart ORDER BY name")
            .fetch_all(pool)
            .await?;
    authentication(pool, &mut done.missing).await?;
    Ok(done)
}

/// What no pair can do without: what PostgreSQL acknowledges is on its
/// disk, and a damaged page is seen.
async fn durable(pool: &PgPool) -> Result<(), CoreError> {
    if setting(pool, "data_checksums").await? != "on" {
        return Err(invalid(
            "sommes de contrôle de PostgreSQL désactivées : arrêtez-le, puis `pg_checksums \
             --enable` (PostgreSQL arrêté proprement) avant de former une paire",
        ));
    }
    for name in ["fsync", "full_page_writes"] {
        if setting(pool, name).await? != "on" {
            return Err(invalid(format!(
                "{name} désactivé : un enregistrement acquitté pourrait être perdu"
            )));
        }
    }
    let weaker: Vec<String> = sqlx::query_scalar(
        "SELECT coalesce(r.rolname, '(tous)') FROM pg_db_role_setting s \
         LEFT JOIN pg_roles r ON r.oid = s.setrole \
         WHERE EXISTS (SELECT 1 FROM unnest(s.setconfig) c WHERE c LIKE 'synchronous_commit=%' \
         AND c NOT IN ('synchronous_commit=on', 'synchronous_commit=remote_apply'))",
    )
    .fetch_all(pool)
    .await?;
    if weaker.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "synchronous_commit affaibli pour {} (ALTER ROLE ou ALTER DATABASE) : retirez ce \
             réglage",
            weaker.join(", ")
        )))
    }
}

/// The replication role: that attribute and nothing else.
async fn role(pool: &PgPool, changes: &mut Vec<String>) -> Result<(), CoreError> {
    let sound: Option<bool> = sqlx::query_scalar(
        "SELECT rolcanlogin AND rolreplication AND NOT (rolsuper OR rolcreaterole OR rolcreatedb \
         OR rolbypassrls) AND rolpassword IS NULL AND NOT EXISTS \
         (SELECT 1 FROM pg_auth_members m WHERE m.member = a.oid) \
         FROM pg_authid a WHERE rolname = $1",
    )
    .bind(REPLICATION_ROLE)
    .fetch_optional(pool)
    .await?;
    match sound {
        Some(true) => Ok(()),
        Some(false) => Err(invalid(format!(
            "le rôle {REPLICATION_ROLE} existe avec d'autres droits que LOGIN REPLICATION, un mot \
             de passe ou une appartenance : corrigez-le ou supprimez-le"
        ))),
        None => {
            sqlx::raw_sql(AssertSqlSafe(format!(
                "CREATE ROLE {REPLICATION_ROLE} LOGIN REPLICATION NOSUPERUSER NOCREATEDB \
                 NOCREATEROLE NOBYPASSRLS NOINHERIT"
            )))
            .execute(pool)
            .await?;
            changes.push(format!("rôle {REPLICATION_ROLE} créé (LOGIN REPLICATION)"));
            Ok(())
        }
    }
}

/// The slot of the other node. It keeps no WAL until its first use. One
/// that lost WAL is of no use any more: it is made again.
async fn slot(pool: &PgPool, changes: &mut Vec<String>) -> Result<(), CoreError> {
    let found: Option<(String, bool)> = sqlx::query_as(
        "SELECT slot_type, coalesce(wal_status = 'lost', false) AND NOT active \
         FROM pg_replication_slots WHERE slot_name = $1",
    )
    .bind(REPLICATION_SLOT)
    .fetch_optional(pool)
    .await?;
    match found {
        Some((kind, _)) if kind != "physical" => {
            return Err(invalid(format!(
                "l'emplacement de réplication {REPLICATION_SLOT} existe et n'est pas physique"
            )));
        }
        Some((_, false)) => return Ok(()),
        Some((_, true)) => {
            sqlx::query("SELECT pg_drop_replication_slot($1)")
                .bind(REPLICATION_SLOT)
                .execute(pool)
                .await?;
        }
        None => {}
    }
    sqlx::query("SELECT pg_create_physical_replication_slot($1)")
        .bind(REPLICATION_SLOT)
        .execute(pool)
        .await?;
    changes.push(format!(
        "emplacement de réplication {REPLICATION_SLOT} créé"
    ));
    Ok(())
}

/// Sets what a pair needs where the current value does less.
async fn settings(pool: &PgPool, changes: &mut Vec<String>) -> Result<(), CoreError> {
    let wanted: [(&str, &str, &[&str]); 5] = [
        ("wal_level", "replica", &["replica", "logical"]),
        ("wal_log_hints", "on", &["on"]),
        ("hot_standby", "on", &["on"]),
        ("synchronous_commit", "on", &["on", "remote_apply"]),
        ("max_slot_wal_keep_size", SLOT_WAL, &[]),
    ];
    for (name, value, enough) in wanted {
        // The file, not the running value: a restart may be pending.
        let current: String = sqlx::query_scalar(
            "SELECT coalesce((SELECT f.setting FROM pg_file_settings f WHERE f.name = $1 \
             AND f.error IS NULL ORDER BY f.seqno DESC LIMIT 1), current_setting($1))",
        )
        .bind(name)
        .fetch_one(pool)
        .await?;
        let is_enough = if name == "max_slot_wal_keep_size" {
            // Any bound chosen by the operator.
            current != "-1"
        } else {
            enough.contains(&current.as_str())
        };
        if !is_enough {
            alter_system(pool, name, value).await?;
            changes.push(format!("{name} = {value}"));
        }
    }
    Ok(())
}

/// The connection of the standby: under the name of its node, which the
/// primary requires, and to the relay only.
async fn conninfo(pool: &PgPool, node: &str, missing: &mut Vec<String>) -> Result<(), CoreError> {
    let conninfo = setting(pool, "primary_conninfo").await?;
    let has = |key: &str, value: Option<&str>| {
        conninfo.split_whitespace().any(|item| {
            item.split_once('=').is_some_and(|(k, v)| {
                k == key && value.is_none_or(|expected| v.trim_matches('\'') == expected)
            })
        })
    };
    if !has("application_name", Some(node)) {
        missing.push(format!(
            "primary_conninfo : application_name={node} (nom de ce nœud, attendu par l'autre)"
        ));
    }
    if !has("requirepeer", None) {
        missing.push(format!(
            "primary_conninfo : requirepeer={PAIR_ACCOUNT} (seul le relais reçoit la connexion)"
        ));
    }
    if setting(pool, "primary_slot_name").await? != REPLICATION_SLOT {
        missing.push(format!("primary_slot_name = '{REPLICATION_SLOT}'"));
    }
    Ok(())
}

/// Checks the two authentication files: the first rule that PostgreSQL
/// would apply to the replication role on its socket must be `peer` with a
/// map, and that map must give the role to the account of the relay alone.
async fn authentication(pool: &PgPool, missing: &mut Vec<String>) -> Result<(), CoreError> {
    let rule: Option<(String, Vec<String>)> = sqlx::query_as(
        "SELECT auth_method, coalesce(options, '{}') FROM pg_hba_file_rules \
         WHERE type = 'local' AND 'replication' = ANY (database) \
         AND (user_name && ARRAY['all', $1] OR EXISTS \
         (SELECT 1 FROM unnest(user_name) u WHERE u LIKE '+%' OR u LIKE '/%')) \
         ORDER BY rule_number LIMIT 1",
    )
    .bind(REPLICATION_ROLE)
    .fetch_optional(pool)
    .await?;
    let map = rule
        .filter(|(method, _)| method == "peer")
        .and_then(|(_, options)| {
            options
                .iter()
                .find_map(|o| o.strip_prefix("map=").map(str::to_owned))
        });
    let Some(map) = map else {
        missing.push(format!(
            "pg_hba.conf, avant toute autre règle « local replication » : \
             local replication {REPLICATION_ROLE} peer map={PAIR_ACCOUNT}"
        ));
        missing.push(format!(
            "pg_ident.conf : {PAIR_ACCOUNT} {PAIR_ACCOUNT} {REPLICATION_ROLE}"
        ));
        return Ok(());
    };
    let accounts: Vec<String> = sqlx::query_scalar(
        "SELECT sys_name FROM pg_ident_file_mappings WHERE map_name = $1 \
         AND (pg_username IN ($2, 'all') OR pg_username ~ '^[+/]')",
    )
    .bind(&map)
    .bind(REPLICATION_ROLE)
    .fetch_all(pool)
    .await?;
    if !accounts.iter().any(|a| a == PAIR_ACCOUNT) {
        missing.push(format!(
            "pg_ident.conf : {map} {PAIR_ACCOUNT} {REPLICATION_ROLE}"
        ));
    }
    for other in accounts.iter().filter(|a| *a != PAIR_ACCOUNT) {
        missing.push(format!(
            "pg_ident.conf : retirez la ligne qui donne {REPLICATION_ROLE} au compte « {} »",
            other.escape_debug()
        ));
    }
    Ok(())
}

/// Whether [`solo`] applies: this node is a primary whose commits wait for
/// `peer`, which is not there.
///
/// # Errors
///
/// [`CoreError::Invalid`] with the reason.
pub fn check_solo(state: &Database, peer: &str) -> Result<(), CoreError> {
    if state.standby {
        return Err(invalid(
            "ce nœud est la réplique : « solo » se lance sur le primaire resté sans réplique",
        ));
    }
    if state.required.is_empty() {
        return Err(invalid("ce nœud n'attend déjà aucune réplique"));
    }
    if state.streaming(peer).is_some() {
        return Err(invalid(format!(
            "la réplique {peer} suit : rien à lever (pour une maintenance, arrêtez d'abord son \
             PostgreSQL)"
        )));
    }
    Ok(())
}

/// Stops waiting for the standby, then records it with `reason`, the state
/// of the link. The commits that were waiting are acknowledged.
///
/// # Errors
///
/// [`CoreError::Invalid`] by [`check_solo`]; [`CoreError::AuditWrite`] if
/// the change is made but not recorded.
pub async fn solo(pool: &PgPool, peer: &str, reason: &str) -> Result<(), CoreError> {
    check_solo(&database(pool).await?, peer)?;
    set_required(pool, "").await?;
    record(pool, EventKind::CorePairSolo, peer, Some(reason)).await
}

/// Requires the standby `peer` again, once it follows, and records it: the
/// record is the first one both nodes acknowledge.
///
/// # Errors
///
/// [`CoreError::Invalid`] if the standby does not follow closely (nothing
/// is then required), or if it did not acknowledge the record in time (it
/// stays required: the writes wait).
pub async fn restore(pool: &PgPool, peer: &str) -> Result<(), CoreError> {
    let state = database(pool).await?;
    if state.standby {
        return Err(invalid(
            "ce nœud est la réplique : à lancer sur le primaire",
        ));
    }
    if state.is_covered(peer) {
        return Err(invalid(format!("la réplique {peer} est déjà synchrone")));
    }
    let lag = state
        .streaming(peer)
        .ok_or_else(|| {
            invalid(format!(
                "aucune réplique {peer} à jour ne suit ce primaire (ostena core pair status)"
            ))
        })?
        .lag_bytes;
    if lag.is_none_or(|l| l > MAX_LAG) {
        return Err(invalid(format!(
            "la réplique {peer} a encore du retard : toute écriture l'attendrait. Relancez dans \
             un instant"
        )));
    }
    set_required(pool, peer).await?;
    let synchronous = async {
        while !database(pool).await?.is_covered(peer) {
            tokio::time::sleep(POLL).await;
        }
        Ok::<_, CoreError>(())
    };
    if !matches!(tokio::time::timeout(SETTLE, synchronous).await, Ok(Ok(()))) {
        set_required(pool, "").await?;
        return Err(invalid(format!(
            "la réplique {peer} n'est pas devenue synchrone : elle n'est pas exigée, ce nœud \
             reste seul"
        )));
    }
    tokio::time::timeout(
        FIRST_COMMIT,
        record(pool, EventKind::CorePairRestored, peer, None),
    )
    .await
    .unwrap_or_else(|_| {
        Err(invalid(format!(
            "la réplique {peer} est exigée mais n'a pas confirmé l'écriture : toute écriture \
             l'attend. Voyez `ostena core pair status` ; si elle est perdue, `ostena core pair \
             solo`"
        )))
    })
}

async fn record(
    pool: &PgPool,
    kind: EventKind,
    peer: &str,
    reason: Option<&str>,
) -> Result<(), CoreError> {
    append(pool, kind, |event| {
        let event = event.text(field::NAME, peer);
        match reason {
            Some(reason) => event.text(field::REASON, reason),
            None => event,
        }
    })
    .await
}

async fn append(
    pool: &PgPool,
    kind: EventKind,
    fields: impl FnOnce(Event) -> Event,
) -> Result<(), CoreError> {
    crate::audit::ensure_genesis(pool).await?;
    let mut tx = pool.begin().await?;
    let actor = crate::audit::admin_actor(&mut tx).await?;
    crate::store::notify_audit(&mut tx).await?;
    let event = fields(Event::new(kind, Outcome::Success, ActorKind::Admin, actor));
    crate::audit::append(&mut tx, event).await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))
}

/// Records that the shared keys were sealed for `peer` (granting: the
/// caller writes the envelope afterwards): SHA-256 of its request and of
/// the envelope.
///
/// # Errors
///
/// [`CoreError`] if the record is not written.
pub async fn record_keys_exported(
    pool: &PgPool,
    peer: &str,
    request: [u8; 32],
    envelope: [u8; 32],
) -> Result<(), CoreError> {
    append(pool, EventKind::CorePairKeysExported, |event| {
        event
            .text(field::NAME, peer)
            .bytes(field::FINGERPRINT, request)
            .bytes(field::SHA256, envelope)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Database {
        Database {
            standby: false,
            timeline: 1,
            required: "\"b\"".into(),
            standbys: vec![Standby {
                node: "b".into(),
                state: "streaming".into(),
                sync_state: "sync".into(),
                lag_bytes: Some(0),
            }],
            receiver: None,
            last_replay_secs: None,
            slot_lost: false,
        }
    }

    #[test]
    fn covered_means_on_both_disks() {
        assert!(state().is_covered("b"));
        assert!(!state().is_covered("c"));
        let change = |f: fn(&mut Database)| {
            let mut s = state();
            f(&mut s);
            s
        };
        assert!(!change(|s| s.required.clear()).is_covered("b"));
        assert!(!change(|s| s.standbys[0].sync_state = "async".into()).is_covered("b"));
        assert!(!change(|s| s.standbys[0].state = "catchup".into()).is_covered("b"));
        assert!(!change(|s| s.standbys.clear()).is_covered("b"));
        let standby = change(|s| s.standby = true);
        assert!(!standby.is_covered("a"));
        let standby = Database {
            receiver: Some("streaming".into()),
            ..standby
        };
        assert!(standby.is_covered("a"));
    }

    #[test]
    fn solo_only_without_a_standby_that_follows() {
        assert!(check_solo(&state(), "b").is_err());
        let mut alone = state();
        alone.standbys.clear();
        check_solo(&alone, "b").unwrap();
        // Another name does not count as the other node.
        let mut other = state();
        other.standbys[0].node = "x".into();
        check_solo(&other, "b").unwrap();
        alone.required.clear();
        assert!(check_solo(&alone, "b").is_err());
        let mut standby = state();
        standby.standby = true;
        standby.standbys.clear();
        assert!(check_solo(&standby, "b").is_err());
    }
}
