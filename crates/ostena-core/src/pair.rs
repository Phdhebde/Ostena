//! What a pair of nodes changes in PostgreSQL (ADR-0041): the role, the
//! slot and the settings of the streaming replication, the requirement of
//! a synchronous standby and its declared absence, and their audit records.
//!
//! The replication itself is PostgreSQL's, through the relay of
//! `ostena-pair`. [`promote`] makes a standby the primary; whether the core
//! beside it may then serve is decided by [`crate::node`].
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
    /// Whether the primary writes alone, as declared. On a standby, what it
    /// last received. `None` if never declared (`ostena core pair init`).
    pub solo: Option<bool>,
    /// Number of the last change of `solo`, 0 for none.
    pub generation: i64,
    /// The last core that became active, as this node knows it.
    pub activation: Option<Activation>,
    /// Sealed recordings that the other node does not have yet, on a
    /// primary.
    pub recordings_behind: Option<i64>,
}

/// The last activation of a core (`core.node_activated`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Activation {
    /// Its node; `None` before the pair.
    pub node: Option<String>,
    /// Its term, sent to the agents.
    pub term: i64,
    /// Whether that core stopped in order since.
    pub stopped: bool,
}

/// How a node is written in `synchronous_standby_names`.
pub(crate) fn required(node: &str) -> String {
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

    /// Whether the mode in force is not the one declared, on a primary whose
    /// failover a witness decides: `Some(true)` if it writes alone without
    /// having declared it, `Some(false)` if its standby is required again.
    /// A pair never declared waits for `ostena core pair init`.
    pub fn undeclared(&self) -> Option<bool> {
        if self.standby {
            return None;
        }
        let alone = self.required.is_empty();
        self.solo.filter(|solo| *solo != alone).map(|_| alone)
    }

    /// Whether PostgreSQL was promoted here since a core was last active on
    /// this database.
    pub fn is_promoted_since(&self) -> bool {
        self.activation
            .as_ref()
            .is_none_or(|a| crate::node::timeline_of(a.term) < i64::from(self.timeline))
    }

    /// [`Self::is_covered`] when a witness decides: it names the only
    /// standby as it likes.
    pub fn is_covered_with_witness(&self) -> bool {
        if self.standby {
            self.receiver.as_deref() == Some("streaming")
        } else {
            !self.required.is_empty()
                && self.standbys.iter().any(|s| {
                    s.state == "streaming" && matches!(s.sync_state.as_str(), "sync" | "quorum")
                })
        }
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
        // On a primary, the timeline it writes: the control file keeps the
        // former one until the first checkpoint after a promotion.
        "SELECT pg_is_in_recovery(), CASE WHEN pg_is_in_recovery() \
         THEN (SELECT timeline_id FROM pg_control_checkpoint()) \
         ELSE ('x' || left(pg_walfile_name(pg_current_wal_lsn()), 8))::bit(32)::int END, \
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
    let declared = mode(pool).await?;
    // Made by the same migration.
    let activation: Option<(Option<String>, i64, bool)> = if has_mode(pool).await? {
        sqlx::query_as("SELECT node, term, stopped FROM core_activation")
            .fetch_optional(pool)
            .await?
    } else {
        None
    };
    // Made by a later migration.
    let recordings_behind = if standby
        || !sqlx::query_scalar::<_, bool>("SELECT to_regclass('public.recording_peer') IS NOT NULL")
            .fetch_one(pool)
            .await?
    {
        None
    } else {
        Some(
            sqlx::query_scalar(RECORDINGS_BEHIND)
                .fetch_one(pool)
                .await?,
        )
    };
    Ok(Database {
        recordings_behind,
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
        solo: declared.map(|(_, solo)| solo),
        generation: declared.map_or(0, |(generation, _)| generation),
        activation: activation.map(|(node, term, stopped)| Activation {
            node,
            term,
            stopped,
        }),
    })
}

/// The sealed recordings to copy to the storage last joined
/// ([`crate::copies`]).
const RECORDINGS_BEHIND: &str = "SELECT count(*) FROM ( \
         SELECT sha256, wrapped_key, copied_to FROM session_transcript \
         WHERE state <> 'recording' AND purged_at IS NULL \
         UNION ALL \
         SELECT s.sha256, s.wrapped_key, s.copied_to FROM transcript_segment s \
         JOIN session_transcript t USING (session_id) WHERE t.purged_at IS NULL) f \
     WHERE sha256 IS NOT NULL AND wrapped_key IS NOT NULL \
       AND copied_to IS DISTINCT FROM (SELECT store FROM recording_peer)";

/// The row of `pair_mode`: (generation, solo). `None` too without the
/// table, in a schema not migrated yet.
async fn mode(pool: &PgPool) -> Result<Option<(i64, bool)>, CoreError> {
    if !has_mode(pool).await? {
        return Ok(None);
    }
    Ok(sqlx::query_as("SELECT generation, solo FROM pair_mode")
        .fetch_optional(pool)
        .await?)
}

async fn has_mode(pool: &PgPool) -> Result<bool, CoreError> {
    Ok(
        sqlx::query_scalar("SELECT to_regclass('public.pair_mode') IS NOT NULL")
            .fetch_one(pool)
            .await?,
    )
}

/// Declares whether this primary writes alone, as the next generation.
async fn declare(conn: &mut sqlx::PgConnection, solo: bool) -> Result<(), CoreError> {
    sqlx::query(
        "INSERT INTO pair_mode (generation, solo) VALUES (1, $1) \
         ON CONFLICT (id) DO UPDATE SET generation = pair_mode.generation + 1, solo = $1, \
             changed_at = now()",
    )
    .bind(solo)
    .execute(conn)
    .await?;
    Ok(())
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
        born(pool, &state, peer, &mut done).await?;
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

/// Declares the mode of a pair that never had one: alone until its standby
/// is required. Never again afterwards: a requirement lifted by hand is
/// not made regular by `init`.
async fn born(
    pool: &PgPool,
    state: &Database,
    peer: &str,
    done: &mut Prepared,
) -> Result<(), CoreError> {
    if state.solo.is_some() {
        return Ok(());
    }
    if !has_mode(pool).await? {
        done.missing
            .push("schéma de la base du core : `ostena core migrate`, puis `init`".into());
        return Ok(());
    }
    let solo = state.required.is_empty();
    if !solo && !state.requires(peer) {
        return Err(invalid(format!(
            "synchronous_standby_names = {} : vide ou {} attendu",
            state.required,
            required(peer)
        )));
    }
    let mut conn = pool.acquire().await?;
    declare(&mut conn, solo).await?;
    done.changes.push(if solo {
        "nœud déclaré « seul » jusqu'à ce que la réplique suive".into()
    } else {
        format!("réplique {peer} déclarée exigée")
    });
    Ok(())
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
/// `peer`, which is not there; or one that waits for nobody, without having
/// declared it.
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
    if state.solo.is_none() {
        return Err(invalid(
            "paire jamais déclarée dans cette base : `ostena core pair init` d'abord",
        ));
    }
    if state.required.is_empty() && state.solo == Some(true) {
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

/// The number of the passage alone that [`solo`] would declare: the mark
/// left on the other node before it (`ostena_pair::mark`).
pub fn next_generation(state: &Database) -> u64 {
    crate::audit::u64_of(state.generation.saturating_add(1))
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
    alone(pool, peer, reason).await
}

async fn alone(pool: &PgPool, peer: &str, reason: &str) -> Result<(), CoreError> {
    set_required(pool, "").await?;
    record(pool, EventKind::CorePairSolo, peer, Some(reason), true).await
}

/// Records what a witness decided on this primary, and declares it: alone,
/// with `reason`, or its standby `peer` required again. The setting itself
/// is already changed; a core serves alone only once this is declared.
///
/// # Errors
///
/// [`CoreError::Invalid`] if [`Database::undeclared`] says otherwise by now;
/// [`CoreError::AuditWrite`] if it is not recorded.
pub async fn declare_decided(
    pool: &PgPool,
    peer: &str,
    alone: bool,
    reason: &str,
) -> Result<(), CoreError> {
    if database(pool).await?.undeclared() != Some(alone) {
        return Err(invalid("l'état a changé entre-temps"));
    }
    if alone {
        record(pool, EventKind::CorePairSolo, peer, Some(reason), true).await
    } else {
        record(pool, EventKind::CorePairRestored, peer, None, false).await
    }
}

/// A login role of a program that administers PostgreSQL beside this
/// product, never a superuser: created, or corrected. Returns whether it
/// changed.
///
/// # Errors
///
/// [`CoreError`].
pub async fn restrict_role(
    pool: &PgPool,
    role: &str,
    replication: bool,
) -> Result<bool, CoreError> {
    if role.is_empty() || !role.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
        return Err(invalid("nom de rôle inattendu"));
    }
    let superuser: Option<bool> =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = $1")
            .bind(role)
            .fetch_optional(pool)
            .await?;
    let statement = match superuser {
        Some(false) => return Ok(false),
        Some(true) => format!("ALTER ROLE {role} NOSUPERUSER"),
        None => format!(
            "CREATE ROLE {role} LOGIN NOINHERIT {}",
            if replication {
                "REPLICATION"
            } else {
                "CONNECTION LIMIT 2"
            }
        ),
    };
    sqlx::raw_sql(AssertSqlSafe(statement))
        .execute(pool)
        .await?;
    Ok(true)
}

/// Lets `role`, which already copies the whole database, copy only what
/// differs (`pg_rewind`), in the database of `pool`. Without the role
/// `pg_read_server_files`, these functions read nothing outside of the data
/// and log directories.
///
/// # Errors
///
/// [`CoreError`].
pub async fn allow_rewind(pool: &PgPool, role: &str) -> Result<(), CoreError> {
    if role.is_empty() || !role.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
        return Err(invalid("nom de rôle inattendu"));
    }
    sqlx::raw_sql(AssertSqlSafe(format!(
        "GRANT EXECUTE ON FUNCTION pg_catalog.pg_ls_dir(text, boolean, boolean), \
         pg_catalog.pg_stat_file(text, boolean), pg_catalog.pg_read_binary_file(text), \
         pg_catalog.pg_read_binary_file(text, bigint, bigint, boolean) TO {role}"
    )))
    .execute(pool)
    .await?;
    Ok(())
}

/// Drops the slot of the manual mode, if nothing uses it: it would keep the
/// WAL for ever.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn drop_slot(pool: &PgPool) -> Result<(), CoreError> {
    sqlx::query(
        "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots \
         WHERE slot_name = $1 AND NOT active",
    )
    .bind(REPLICATION_SLOT)
    .execute(pool)
    .await?;
    Ok(())
}

/// Least time between the two looks at the other node before a promotion:
/// the core of a node whose PostgreSQL did not answer at the first one is
/// stopped at the second ([`crate::node::LOSS_BOUND`]).
pub const PROMOTE_PAUSE: Duration = Duration::from_secs(3);

/// Whether this standby may be promoted: it follows no primary any more,
/// it was synchronous as far as it knows, and `left_behind`, the mark that
/// the relay keeps, does not say otherwise.
///
/// # Errors
///
/// [`CoreError::Invalid`] with the reason.
pub fn check_promote(
    state: &Database,
    peer: &str,
    left_behind: Option<u64>,
) -> Result<(), CoreError> {
    if !state.standby {
        return Err(invalid(format!(
            "ce nœud est déjà primaire ; si ses écritures attendent {peer}, éteint : `ostena core \
             pair solo`"
        )));
    }
    if state.receiver.as_deref() == Some("streaming") {
        return Err(invalid(format!(
            "ce nœud reçoit encore le journal de {peer}, qui est donc vivant"
        )));
    }
    if left_behind.is_some_and(|mark| mark >= crate::audit::u64_of(state.generation)) {
        return Err(invalid(format!(
            "{peer} a prévenu ce nœud qu'il continuait seul : des enregistrements acquittés \
             manquent ici. Réparez {peer} ; ce nœud ne peut pas le remplacer"
        )));
    }
    match state.solo {
        Some(false) => {}
        Some(true) => {
            return Err(invalid(format!(
                "la dernière copie reçue dit que {peer} écrivait seul : des enregistrements \
                 acquittés peuvent manquer ici. Réparez {peer} ; ce nœud ne peut pas le remplacer"
            )));
        }
        None => {
            return Err(invalid(format!(
                "la copie reçue ne dit pas que ce nœud était exigé par {peer} : rien ne prouve \
                 qu'il ait tout reçu"
            )));
        }
    }
    if !state.requires(peer) {
        return Err(invalid(format!(
            "cette réplique n'exige pas {peer} : `ostena core pair init` ici d'abord"
        )));
    }
    Ok(())
}

/// Promotes this standby, then declares it alone, with `reason`: its
/// commits waited for the other node until then. The caller made sure that
/// the other node is off.
///
/// # Errors
///
/// [`CoreError::Invalid`] by [`check_promote`] or if PostgreSQL does not
/// become a primary; [`CoreError::AuditWrite`] if the promotion is made but
/// not recorded.
pub async fn promote(
    pool: &PgPool,
    peer: &str,
    left_behind: Option<u64>,
    reason: &str,
) -> Result<(), CoreError> {
    check_promote(&database(pool).await?, peer, left_behind)?;
    let promoted: bool = sqlx::query_scalar("SELECT pg_promote(true, 60)")
        .fetch_one(pool)
        .await?;
    if !promoted {
        return Err(invalid(
            "PostgreSQL n'est pas devenu primaire en 60 s : voyez son journal, puis `ostena core \
             pair status`",
        ));
    }
    alone(pool, peer, reason).await
}

/// Where the local PostgreSQL is, and which cluster it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cluster {
    /// Shared by the copies of one cluster.
    pub system: String,
    /// Its data directory.
    pub data: std::path::PathBuf,
    /// Where its programs are.
    pub programs: std::path::PathBuf,
    /// Tablespaces outside the data directory.
    pub tablespaces: i64,
}

/// Reads [`Cluster`], as a superuser.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn cluster(pool: &PgPool) -> Result<Cluster, CoreError> {
    let (system, data, programs, tablespaces): (String, String, String, i64) = sqlx::query_as(
        "SELECT (SELECT system_identifier::text FROM pg_control_system()), \
         current_setting('data_directory'), \
         (SELECT setting FROM pg_config WHERE name = 'BINDIR'), \
         (SELECT count(*) FROM pg_tablespace WHERE spcname NOT IN ('pg_default', 'pg_global'))",
    )
    .fetch_one(pool)
    .await?;
    Ok(Cluster {
        system,
        data: data.into(),
        programs: programs.into(),
        tablespaces,
    })
}

/// The other node, as its PostgreSQL describes itself to a replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Other {
    /// As [`Cluster::system`].
    pub system: String,
    /// Its timeline.
    pub timeline: i32,
    /// Whether it is a standby.
    pub standby: bool,
    /// The timelines it comes from.
    pub history: Vec<i32>,
}

/// Whether this node may become the standby of `other` again, its own data
/// set aside.
///
/// # Errors
///
/// [`CoreError::Invalid`] with the reason.
pub fn check_rejoin(
    state: &Database,
    cluster: &Cluster,
    peer: &str,
    other: &Other,
) -> Result<(), CoreError> {
    if other.standby {
        return Err(invalid(format!(
            "{peer} est une réplique, pas le primaire : rien à rejoindre"
        )));
    }
    if other.system != cluster.system {
        return Err(invalid(format!(
            "{peer} porte une autre base que ce nœud (identifiants {} et {})",
            other.system, cluster.system
        )));
    }
    if cluster.tablespaces > 0 {
        return Err(invalid(
            "des tablespaces hors du dossier de données : copie à faire à la main",
        ));
    }
    if state.standby {
        return if state.receiver.as_deref() == Some("streaming") {
            Err(invalid(format!("ce nœud suit déjà {peer}")))
        } else {
            // It never acknowledged anything itself.
            Ok(())
        };
    }
    if other.timeline <= state.timeline || !other.history.contains(&state.timeline) {
        return Err(invalid(format!(
            "{peer} (ligne de temps {}) n'a pas été promu depuis ce primaire (ligne de temps {})",
            other.timeline, state.timeline
        )));
    }
    if state.solo != Some(false) || !state.requires(peer) {
        return Err(invalid(format!(
            "ce nœud a écrit seul : il a pu acquitter des enregistrements que {peer} n'a pas. \
             Exportez d'abord sa chaîne (docs/exploitation/paire-de-noeuds.md)"
        )));
    }
    Ok(())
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
        record(pool, EventKind::CorePairRestored, peer, None, false),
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

/// Declares the mode and records it, in one transaction.
async fn record(
    pool: &PgPool,
    kind: EventKind,
    peer: &str,
    reason: Option<&str>,
    solo: bool,
) -> Result<(), CoreError> {
    append(pool, kind, Some(solo), |event| {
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
    solo: Option<bool>,
    fields: impl FnOnce(Event) -> Event,
) -> Result<(), CoreError> {
    crate::audit::ensure_genesis(pool).await?;
    let mut tx = pool.begin().await?;
    let actor = crate::audit::admin_actor(&mut tx).await?;
    if let Some(solo) = solo {
        declare(&mut tx, solo).await?;
    }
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
    append(pool, EventKind::CorePairKeysExported, None, |event| {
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
            solo: Some(false),
            generation: 2,
            activation: None,
            recordings_behind: Some(0),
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
        // Lifted by hand: `solo` makes it regular, after its own checks.
        check_solo(&alone, "b").unwrap();
        alone.solo = Some(true);
        assert!(check_solo(&alone, "b").is_err());
        alone.solo = None;
        assert!(check_solo(&alone, "b").is_err());
        let mut standby = state();
        standby.standby = true;
        standby.standbys.clear();
        assert!(check_solo(&standby, "b").is_err());
    }

    fn standby() -> Database {
        Database {
            standby: true,
            required: "\"a\"".into(),
            standbys: Vec::new(),
            ..state()
        }
    }

    #[test]
    fn a_standby_left_behind_is_not_promoted() {
        check_promote(&standby(), "a", None).unwrap();
        // The end of that passage was received since.
        check_promote(&standby(), "a", Some(1)).unwrap();
        for mark in [2, 3, u64::MAX] {
            assert!(check_promote(&standby(), "a", Some(mark)).is_err());
        }
        for change in [
            (|s: &mut Database| s.solo = Some(true)) as fn(&mut Database),
            |s| s.solo = None,
            |s| s.standby = false,
            |s| s.receiver = Some("streaming".into()),
            |s| s.required.clear(),
        ] {
            let mut s = standby();
            change(&mut s);
            assert!(check_promote(&s, "a", None).is_err(), "{s:?}");
        }
    }

    #[test]
    fn only_a_former_primary_without_records_of_its_own_rejoins() {
        let cluster = Cluster {
            system: "7".into(),
            data: "/data".into(),
            programs: "/bin".into(),
            tablespaces: 0,
        };
        let other = Other {
            system: "7".into(),
            timeline: 2,
            standby: false,
            history: vec![1],
        };
        let check = |s: &Database, c: &Cluster, o: &Other| check_rejoin(s, c, "b", o).is_ok();
        assert!(check(&state(), &cluster, &other));
        let mut lagging = standby();
        assert!(check(&lagging, &cluster, &other));
        lagging.receiver = Some("streaming".into());
        assert!(!check(&lagging, &cluster, &other));
        for change in [
            (|o: &mut Other| o.standby = true) as fn(&mut Other),
            |o| o.system = "8".into(),
            // Both primaries on one timeline, or from another branch.
            |o| o.timeline = 1,
            |o| o.history.clear(),
        ] {
            let mut o = other.clone();
            change(&mut o);
            assert!(!check(&state(), &cluster, &o), "{o:?}");
        }
        for change in [
            (|s: &mut Database| s.solo = Some(true)) as fn(&mut Database),
            |s| s.solo = None,
            |s| s.required.clear(),
        ] {
            let mut s = state();
            change(&mut s);
            assert!(!check(&s, &cluster, &other), "{s:?}");
        }
        let elsewhere = Cluster {
            tablespaces: 1,
            ..cluster
        };
        assert!(!check(&state(), &elsewhere, &other));
    }
}
