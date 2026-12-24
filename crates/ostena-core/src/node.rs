//! Active or passive (ADR-0041, sections 1 and 4): the role of the core is
//! the one of its **local** PostgreSQL, primary or standby, and nothing
//! else. No failover tool is known here.
//!
//! # Before anything is served
//!
//! 1. [`readiness`]: PostgreSQL is a primary, and what it acknowledges is
//!    on both nodes, or this node is declared alone (`ostena core pair
//!    solo`).
//! 2. [`activate`]: a session-level advisory lock ([`ACTIVE_LOCK_KEY`]), one
//!    core per database; then `core.node_activated`, the first record of
//!    this core, with a new term. Its `COMMIT` returns only once the
//!    standby has all the WAL before it: a record that a former active node
//!    wrote alone, visible after a restart, is thus never signed, exported
//!    nor acknowledged.
//!
//! # Stopping before another node can be active
//!
//! [`Lease`] watches PostgreSQL on the connection that holds the lock.
//!
//! - PostgreSQL stopped, crashed or restarted as a standby: the connection
//!   is closed by the kernel, seen at the next look ([`POLL`], 250 ms). The
//!   core is halted within [`LOSS_BOUND`], one second.
//! - PostgreSQL frozen: nothing more can be acknowledged from then on; the
//!   core is halted after [`ANSWER_WAITS`] seconds without an answer.
//!
//! On the other side, no node becomes active sooner: `ostena core pair
//! promote` looks at the other node twice, `PROMOTE_PAUSE` apart (longer
//! than [`LOSS_BOUND`]), and promotes only if it answered neither time;
//! then the activation of a core after one that did not stop in order waits
//! [`SETTLE`], with the lock held. What no clock can cover, a machine cut
//! off or suspended whose PostgreSQL still runs, is covered by the
//! synchronous replication: it acknowledges nothing, thus grants nothing.
//!
//! # A single node
//!
//! Without `[pair]`, only the lock and the record. One database has one
//! chain, whoever writes to it: a lost connection is no reason to cut the
//! sessions. The lock is taken again, and the core stops only if another
//! one was activated meanwhile.

use std::time::Duration;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use sqlx::postgres::PgConnection;
use sqlx::{Connection as _, PgPool};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::audit::{self, AUDIT_LOCK_KEY, Appended};
use crate::error::CoreError;
use crate::pair::{REPLICATION_SLOT, required};

/// Key of the session-level advisory lock of the active core. Above 2^62,
/// like the one of the chain, and distinct from it.
pub const ACTIVE_LOCK_KEY: i64 = 0x6f73_7465_6e61_4143;
/// Interval between two looks at PostgreSQL, in a pair.
pub const POLL: Duration = Duration::from_millis(250);
/// Longest time between the end of PostgreSQL and the end of the service.
pub const LOSS_BOUND: Duration = Duration::from_secs(1);
/// Waits of one second for one answer of PostgreSQL. Several, so that a
/// machine suspended for a moment does not find them all expired at once.
pub const ANSWER_WAITS: u32 = 3;
/// Pause before an activation, in a pair, when the previous core did not
/// stop in order: twice [`LOSS_BOUND`].
pub const SETTLE: Duration = Duration::from_secs(2);
/// Interval between two looks on a single node.
const SINGLE_POLL: Duration = Duration::from_secs(5);
/// A write that waits this long for the standby is reported.
const STALLED: Duration = Duration::from_secs(10);
/// The synchronous replication lifted without `ostena core pair solo`: the
/// command changes the setting, then declares it; longer, it was lifted by
/// hand.
const UNDECLARED: Duration = Duration::from_secs(5);
/// Interval between two attempts to take the lock.
const LOCK_RETRY: Duration = Duration::from_millis(500);
/// Attempts of a single node to take its lock again.
const RELOCK_ATTEMPTS: u32 = 5;
/// Bits of a term below the timeline.
const TERM_SHIFT: u32 = 40;

/// The names of the pair this core belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    /// This node.
    pub node: String,
    /// The other one.
    pub peer_node: String,
    /// Whether a witness decides the failover (`[pair.witness]`). It then
    /// requires the standby under a name of its own.
    pub witness: bool,
}

impl Pair {
    /// Whether `names` (`synchronous_standby_names`) requires the other
    /// node. With a witness, any requirement is one: the pair has a single
    /// standby. That nothing is required must be declared either way.
    fn is_required(&self, names: &str) -> bool {
        if self.witness {
            !names.trim().is_empty()
        } else {
            names == required(&self.peer_node)
        }
    }
}

/// Whether a core may become active on this database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Readiness {
    /// It may ask for the lock.
    Ready,
    /// PostgreSQL is a standby.
    Passive,
    /// PostgreSQL is a primary, but activity would not be safe: why.
    Blocked(String),
}

/// What decides [`Readiness`], as PostgreSQL gives it.
#[derive(Debug, Clone, Default)]
struct Seen {
    standby: bool,
    /// `synchronous_standby_names`.
    required: String,
    /// `synchronous_commit` of the sessions of the core.
    commit: String,
    fsync: String,
    /// The slot of a pair exists.
    slot: bool,
    /// `pair_mode.solo`, if declared.
    solo: Option<bool>,
}

fn decide(seen: &Seen, pair: Option<&Pair>) -> Result<Readiness, CoreError> {
    let Some(pair) = pair else {
        // A node taken out of its pair by its configuration alone would be
        // active without any of the checks below.
        return if seen.standby || seen.slot {
            Err(CoreError::NotActive(format!(
                "ce PostgreSQL appartient à une paire ({}), mais la section [pair] manque ; pour \
                 revenir à un nœud seul, voir docs/exploitation/paire-de-noeuds.md",
                if seen.standby {
                    "réplique"
                } else {
                    "emplacement de réplication présent"
                }
            )))
        } else {
            Ok(Readiness::Ready)
        };
    };
    if seen.standby {
        return Ok(Readiness::Passive);
    }
    if seen.fsync != "on" || !matches!(seen.commit.as_str(), "on" | "remote_apply") {
        return Ok(Readiness::Blocked(format!(
            "fsync = {}, synchronous_commit = {} : un enregistrement acquitté pourrait être perdu",
            seen.fsync, seen.commit
        )));
    }
    if pair.is_required(&seen.required) {
        return Ok(Readiness::Ready);
    }
    Ok(match (seen.required.is_empty(), seen.solo) {
        (true, Some(true)) => Readiness::Ready,
        (true, _) if pair.witness => Readiness::Blocked(
            "aucune réplique n'est exigée et le passage « seul » n'est pas encore déclaré \
             (ostena-witness-follow.service)"
                .into(),
        ),
        (true, _) => Readiness::Blocked(format!(
            "aucune réplique n'est exigée et ce nœud n'est pas déclaré « seul » : si {} n'est pas \
             primaire, `ostena core pair solo`",
            pair.peer_node
        )),
        (false, _) => Readiness::Blocked(format!(
            "synchronous_standby_names = {} : {} attendu (ostena core pair init)",
            seen.required,
            required(&pair.peer_node)
        )),
    })
}

/// Reads the role of the local PostgreSQL and what an activation requires.
///
/// # Errors
///
/// [`CoreError::NotActive`] for the PostgreSQL of a pair without `[pair]`,
/// [`CoreError::Database`].
pub async fn readiness(pool: &PgPool, pair: Option<&Pair>) -> Result<Readiness, CoreError> {
    let mut conn = pool.acquire().await?;
    readiness_of(&mut conn, pair).await
}

async fn readiness_of(
    conn: &mut PgConnection,
    pair: Option<&Pair>,
) -> Result<Readiness, CoreError> {
    let (standby, required, commit, fsync, slot): (bool, String, String, String, bool) =
        sqlx::query_as(
            "SELECT pg_is_in_recovery(), current_setting('synchronous_standby_names'), \
             current_setting('synchronous_commit'), current_setting('fsync'), \
             EXISTS (SELECT 1 FROM pg_replication_slots WHERE slot_name = $1)",
        )
        .bind(REPLICATION_SLOT)
        .fetch_one(&mut *conn)
        .await?;
    // Not read on a standby, whose schema may be older.
    let solo = if standby || pair.is_none() {
        None
    } else {
        sqlx::query_scalar!("SELECT solo FROM pair_mode")
            .fetch_optional(&mut *conn)
            .await?
    };
    decide(
        &Seen {
            standby,
            required,
            commit,
            fsync,
            slot,
            solo,
        },
        pair,
    )
}

/// The term of number `number` on `timeline`.
fn term_of(timeline: i32, number: i64) -> Option<i64> {
    let (timeline, number) = (i64::from(timeline), number);
    let fits = (1..1 << (63 - TERM_SHIFT)).contains(&timeline)
        && (1..1i64 << TERM_SHIFT).contains(&number);
    fits.then_some((timeline << TERM_SHIFT) | number)
}

/// The timeline of a term.
pub(crate) const fn timeline_of(term: i64) -> i64 {
    term >> TERM_SHIFT
}

/// A connection of its own, outside the pool, under the role of the
/// service.
async fn connect(pool: &PgPool) -> Result<PgConnection, CoreError> {
    let mut conn = PgConnection::connect_with(&pool.connect_options()).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET ROLE {}",
        crate::db::APP_ROLE
    )))
    .execute(&mut conn)
    .await?;
    Ok(conn)
}

async fn try_lock(conn: &mut PgConnection) -> Result<bool, CoreError> {
    Ok(sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(ACTIVE_LOCK_KEY)
        .fetch_one(conn)
        .await?)
}

/// The active core: its lock, its term, and who watches both.
pub struct Lease {
    term: u64,
    lost: watch::Receiver<Option<String>>,
    stalled: watch::Receiver<bool>,
    alone: watch::Receiver<bool>,
    release: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease")
            .field("term", &self.term)
            .finish_non_exhaustive()
    }
}

/// Waits for the lock of the active core, then writes `core.node_activated`
/// with a new term. Waits as long as another core is active, or as the
/// standby does not confirm: nothing is served meanwhile, and dropping the
/// future gives everything up.
///
/// # Errors
///
/// [`CoreError::NotActive`] if [`readiness`] is no longer met with the lock
/// held, [`CoreError::AuditWrite`], [`CoreError::AuditChain`],
/// [`CoreError::Database`].
pub async fn activate(pool: &PgPool, pair: Option<Pair>) -> Result<(Lease, Appended), CoreError> {
    let mut conn = connect(pool).await?;
    let mut waiting = false;
    while !try_lock(&mut conn).await? {
        if !waiting {
            waiting = true;
            tracing::warn!(
                event = "core.activation_waiting",
                "un autre core est actif sur cette base : attente de son arrêt"
            );
        }
        tokio::time::sleep(LOCK_RETRY).await;
    }
    match readiness_of(&mut conn, pair.as_ref()).await? {
        Readiness::Ready => {}
        Readiness::Passive => {
            return Err(CoreError::NotActive(
                "PostgreSQL est redevenu réplique".into(),
            ));
        }
        Readiness::Blocked(reason) => return Err(CoreError::NotActive(reason)),
    }
    let previous = sqlx::query!("SELECT timeline, stopped FROM core_activation")
        .fetch_optional(&mut conn)
        .await?;
    let clean = previous.as_ref().is_none_or(|p| p.stopped);
    if pair.is_some() && !clean {
        tokio::time::sleep(SETTLE).await;
    }
    audit::ensure_genesis(pool).await?;
    let (term, appended) = recorded(record(
        pool,
        pair.as_ref(),
        previous.map(|p| p.timeline),
        clean,
    ))
    .await?;
    let (lost_tx, lost) = watch::channel(None);
    let (stalled_tx, stalled) = watch::channel(false);
    let (release, released) = oneshot::channel();
    let (alone_tx, alone) = watch::channel(false);
    let told = (lost_tx, stalled_tx, alone_tx);
    let task = tokio::spawn(hold(conn, pool.clone(), pair, term, told, released));
    let term = audit::u64_of(term);
    Ok((
        Lease {
            term,
            lost,
            stalled,
            alone,
            release,
            task,
        },
        appended,
    ))
}

/// Waits for `write` without ever cancelling it: a commit that waits for
/// the standby is already in the local WAL, and PostgreSQL would call a
/// cancelled wait a success.
async fn recorded<T>(write: impl Future<Output = T>) -> T {
    let mut write = std::pin::pin!(write);
    loop {
        if let Ok(written) = tokio::time::timeout(STALLED, &mut write).await {
            return written;
        }
        tracing::warn!(
            event = "core.activation_waiting",
            "core.node_activated attend la confirmation de la réplique : rien n'est servi. Si \
             l'autre nœud a été promu, `ostena core pair rejoin` ici"
        );
    }
}

/// Draws the term, replaces the row and writes the record, in one
/// transaction.
async fn record(
    pool: &PgPool,
    pair: Option<&Pair>,
    previous: Option<i32>,
    clean: bool,
) -> Result<(i64, Appended), CoreError> {
    let write = |e: sqlx::Error| CoreError::AuditWrite(e.to_string());
    let mut tx = pool.begin().await.map_err(write)?;
    // Not pg_control_checkpoint(): still the former timeline until the
    // first checkpoint after a promotion.
    let (timeline, number): (i32, i64) = sqlx::query_as(
        "SELECT ('x' || left(pg_walfile_name(pg_current_wal_lsn()), 8))::bit(32)::int, \
         nextval('push_version')",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(write)?;
    let term = term_of(timeline, number).ok_or_else(|| {
        CoreError::NotActive(format!(
            "mandat hors bornes (ligne de temps {timeline}, numéro {number})"
        ))
    })?;
    let node = pair.map(|p| p.node.as_str());
    sqlx::query!(
        "INSERT INTO core_activation (term, node, timeline) VALUES ($1, $2, $3)
         ON CONFLICT (id) DO UPDATE SET term = $1, node = $2, timeline = $3,
             activated_at = now(), stopped = false",
        term,
        node,
        timeline,
    )
    .execute(&mut *tx)
    .await
    .map_err(write)?;
    let reason = match previous {
        None => "first_start",
        Some(former) if former != timeline => "promotion",
        Some(_) => "restart",
    };
    let mut event = Event::new(
        EventKind::CoreNodeActivated,
        Outcome::Success,
        ActorKind::Core,
        audit::CORE_ACTOR,
    )
    .u64(field::TERM, audit::u64_of(term))
    .u64(field::TIMELINE, u64::try_from(timeline).unwrap_or(0))
    .bool(field::CLEAN, clean)
    .text(field::REASON, reason);
    if let Some(node) = node {
        event = event.text(field::NODE, node);
    }
    let appended = audit::append(&mut tx, event).await?;
    tx.commit().await.map_err(write)?;
    tracing::info!(
        event = "core.node_activated",
        node,
        term,
        timeline,
        clean,
        reason,
        "ce core est actif"
    );
    Ok((term, appended))
}

impl Lease {
    /// The term of this activation, above every former one.
    pub fn term(&self) -> u64 {
        self.term
    }

    /// Tells, once, why this core must stop at once.
    pub fn watch(&self) -> watch::Receiver<Option<String>> {
        self.lost.clone()
    }

    /// Whether a write has been waiting for the standby for [`STALLED`]:
    /// this core is active, but opens nothing.
    pub fn stalled(&self) -> watch::Receiver<bool> {
        self.stalled.clone()
    }

    /// Whether this node of a pair is declared alone: what it writes is on
    /// one disk.
    pub fn alone(&self) -> watch::Receiver<bool> {
        self.alone.clone()
    }

    /// Gives the lock back, after a stop in order.
    pub async fn release(self) {
        let _ = self.release.send(());
        let _ = tokio::time::timeout(LOSS_BOUND, self.task).await;
    }
}

/// Watches until the lock is lost or released, then closes the connection.
async fn hold(
    mut conn: PgConnection,
    pool: PgPool,
    pair: Option<Pair>,
    term: i64,
    (lost_tx, stalled_tx, alone_tx): (
        watch::Sender<Option<String>>,
        watch::Sender<bool>,
        watch::Sender<bool>,
    ),
    released: oneshot::Receiver<()>,
) {
    let reason = {
        let watching = async {
            match &pair {
                Some(pair) => watch_pair(&mut conn, pair, &stalled_tx, &alone_tx).await,
                None => watch_single(&mut conn, &pool, term).await,
            }
        };
        tokio::select! {
            reason = watching => Some(reason),
            _ = released => None,
        }
    };
    if let Some(reason) = reason {
        // The connection closes at the end: never before the core is told.
        let _ = lost_tx.send(Some(reason));
    } else {
        let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(ACTIVE_LOCK_KEY)
            .execute(&mut conn)
            .await;
        let _ = conn.close().await;
    }
}

/// What a look at PostgreSQL gives, in a pair.
struct Look {
    standby: bool,
    required: String,
    solo: bool,
    /// The transaction that holds the lock of the audit chain.
    writer: Option<String>,
}

async fn look(conn: &mut PgConnection) -> Result<Look, sqlx::Error> {
    let (standby, required, solo, writer) = sqlx::query_as(
        "SELECT pg_is_in_recovery(), current_setting('synchronous_standby_names'), \
         coalesce((SELECT solo FROM pair_mode), false), \
         (SELECT min(virtualtransaction) FROM pg_locks WHERE locktype = 'advisory' AND granted \
          AND objsubid = 1 AND classid::bigint = $1 >> 32 AND objid::bigint = $1 & 4294967295 \
          AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))",
    )
    .bind(AUDIT_LOCK_KEY)
    .fetch_one(conn)
    .await?;
    Ok(Look {
        standby,
        required,
        solo,
        writer,
    })
}

/// Waits for `answer` during [`ANSWER_WAITS`] waits.
async fn answered<T>(answer: impl Future<Output = T>) -> Option<T> {
    let mut answer = std::pin::pin!(answer);
    for _ in 0..ANSWER_WAITS {
        if let Ok(value) = tokio::time::timeout(Duration::from_secs(1), &mut answer).await {
            return Some(value);
        }
    }
    None
}

/// How long the same condition has held.
#[derive(Debug, Default)]
struct Since<T>(Option<(T, Instant)>);

impl<T: PartialEq> Since<T> {
    fn update(&mut self, now: Instant, value: Option<T>) -> Duration {
        match (value, &self.0) {
            (None, _) => self.0 = None,
            (Some(v), Some((held, _))) if *held == v => {}
            (Some(v), _) => self.0 = Some((v, now)),
        }
        self.0
            .as_ref()
            .map_or(Duration::ZERO, |(_, at)| now.duration_since(*at))
    }
}

async fn watch_pair(
    conn: &mut PgConnection,
    pair: &Pair,
    stalled_tx: &watch::Sender<bool>,
    alone_tx: &watch::Sender<bool>,
) -> String {
    let mut stalled = false;
    let mut writer = Since::<String>(None);
    let mut undeclared = Since::<()>(None);
    loop {
        let seen = match answered(look(conn)).await {
            Some(Ok(seen)) => seen,
            Some(Err(e)) => return format!("PostgreSQL perdu : {e}"),
            None => return format!("PostgreSQL ne répond plus depuis {ANSWER_WAITS} s"),
        };
        if seen.standby {
            return "PostgreSQL est redevenu réplique".into();
        }
        let now = Instant::now();
        let alone = seen.solo && !pair.is_required(&seen.required);
        alone_tx.send_if_modified(|told| std::mem::replace(told, alone) != alone);
        let lifted = !pair.is_required(&seen.required) && !seen.solo;
        if undeclared.update(now, lifted.then_some(())) >= UNDECLARED {
            return format!(
                "la réplique {} n'est plus exigée, sans passage « seul » déclaré",
                pair.peer_node
            );
        }
        // Nothing is closed: the link between the nodes may be the only
        // one at fault. A new access waits for its own record anyway.
        let waits = writer.update(now, seen.writer) >= STALLED;
        if waits && !stalled {
            tracing::error!(
                event = "pair.replication_stalled",
                peer_node = %pair.peer_node,
                "une écriture attend la réplique depuis {} s : aucun nouvel accès. Voir `ostena \
                 core pair status`",
                STALLED.as_secs()
            );
        } else if !waits && stalled {
            tracing::info!(
                event = "pair.replication_resumed",
                peer_node = %pair.peer_node,
                "la réplique confirme de nouveau les écritures"
            );
        }
        stalled = waits;
        stalled_tx.send_if_modified(|told| std::mem::replace(told, waits) != waits);
        tokio::time::sleep(POLL).await;
    }
}

async fn watch_single(conn: &mut PgConnection, pool: &PgPool, term: i64) -> String {
    loop {
        tokio::time::sleep(SINGLE_POLL).await;
        // On error, PostgreSQL gives the lock back: take it again.
        if !matches!(answered(conn.ping()).await, Some(Ok(())))
            && let Err(reason) = relock(conn, pool, term).await
        {
            return reason;
        }
    }
}

/// Takes the lock of a single node again, once PostgreSQL is back.
async fn relock(conn: &mut PgConnection, pool: &PgPool, term: i64) -> Result<(), String> {
    tracing::warn!(
        event = "core.activation_interrupted",
        "connexion du verrou d'activation perdue"
    );
    let mut refused = 0;
    loop {
        if let Some(Ok((held, same))) = answered(take_again(conn, pool, term)).await {
            if held && same {
                tracing::info!(event = "core.activation_resumed");
                return Ok(());
            }
            // Its own former session may still end.
            refused += 1;
            if held || refused >= RELOCK_ATTEMPTS {
                return Err("un autre core est devenu actif sur cette base".into());
            }
        }
        tokio::time::sleep(LOSS_BOUND).await;
    }
}

/// Whether the lock is held again, and by the same activation.
async fn take_again(
    conn: &mut PgConnection,
    pool: &PgPool,
    term: i64,
) -> Result<(bool, bool), CoreError> {
    *conn = connect(pool).await?;
    let held = try_lock(conn).await?;
    let current = sqlx::query_scalar!("SELECT term FROM core_activation")
        .fetch_optional(&mut *conn)
        .await?;
    Ok((held, current == Some(term)))
}

/// Marks the activation `term` as stopped in order, in the transaction of
/// `core.stopped`: the next one is then `clean`.
pub(crate) async fn stopped(tx: &mut audit::Tx<'_>, term: u64) -> Result<(), CoreError> {
    sqlx::query!(
        "UPDATE core_activation SET stopped = true WHERE term = $1",
        audit::i64_of(term)
    )
    .execute(&mut **tx)
    .await
    .map(|_| ())
    .map_err(audit::write_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> Pair {
        Pair {
            node: "a".into(),
            peer_node: "b".into(),
            witness: false,
        }
    }

    fn primary() -> Seen {
        Seen {
            required: "\"b\"".into(),
            commit: "on".into(),
            fsync: "on".into(),
            slot: true,
            solo: Some(false),
            ..Seen::default()
        }
    }

    #[test]
    fn active_only_with_a_standby_or_declared_alone() {
        let pair = pair();
        let of = |change: fn(&mut Seen)| {
            let mut seen = primary();
            change(&mut seen);
            decide(&seen, Some(&pair)).unwrap()
        };
        assert_eq!(of(|_| ()), Readiness::Ready);
        assert_eq!(of(|s| s.standby = true), Readiness::Passive);
        let alone = |s: &mut Seen| {
            s.required.clear();
            s.solo = Some(true);
        };
        assert_eq!(of(alone), Readiness::Ready);
        // Lifted by hand, or never declared.
        for change in [
            (|s: &mut Seen| s.required.clear()) as fn(&mut Seen),
            |s| {
                s.required.clear();
                s.solo = None;
            },
            |s| s.required = "\"c\"".into(),
            |s| s.required = "ANY 1 (b, c)".into(),
            |s| s.commit = "local".into(),
            |s| s.commit = "remote_write".into(),
            |s| s.fsync = "off".into(),
        ] {
            assert!(matches!(of(change), Readiness::Blocked(_)));
        }
    }

    #[test]
    fn with_a_witness_alone_is_still_declared() {
        let pair = Pair {
            witness: true,
            ..pair()
        };
        let of = |required: &str, solo| {
            let seen = Seen {
                required: required.into(),
                solo,
                ..primary()
            };
            decide(&seen, Some(&pair)).unwrap()
        };
        assert_eq!(of("ANY 1 (standby_2)", Some(false)), Readiness::Ready);
        assert_eq!(of("\"b\"", Some(false)), Readiness::Ready);
        assert_eq!(of("", Some(true)), Readiness::Ready);
        for solo in [Some(false), None] {
            assert!(matches!(of("", solo), Readiness::Blocked(_)));
        }
    }

    #[test]
    fn the_postgresql_of_a_pair_is_refused_without_its_section() {
        let single = Seen {
            commit: "off".into(),
            ..Seen::default()
        };
        assert_eq!(decide(&single, None).unwrap(), Readiness::Ready);
        for seen in [
            Seen {
                standby: true,
                ..Seen::default()
            },
            primary(),
        ] {
            assert_eq!(decide(&seen, None).unwrap_err().code(), "CORE-E016");
        }
    }

    #[test]
    fn a_later_timeline_is_always_above() {
        let last = (1i64 << TERM_SHIFT) - 1;
        assert!(term_of(2, 1).unwrap() > term_of(1, last).unwrap());
        assert!(term_of(1, 2).unwrap() > term_of(1, 1).unwrap());
        assert!(term_of((1 << 23) - 1, last).unwrap() > 0);
        assert_eq!(timeline_of(term_of(3, last).unwrap()), 3);
        for (timeline, number) in [(0, 1), (-1, 1), (1 << 23, 1), (1, 0), (1, last + 1)] {
            assert_eq!(term_of(timeline, number), None);
        }
    }

    #[test]
    fn a_condition_is_timed_from_its_start() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut since = Since(None);
        assert_eq!(since.update(at(0), Some("1/2")), Duration::ZERO);
        assert_eq!(since.update(at(9), Some("1/2")), Duration::from_secs(9));
        // Another transaction: progress.
        assert_eq!(since.update(at(10), Some("1/3")), Duration::ZERO);
        assert_eq!(since.update(at(11), None), Duration::ZERO);
        assert_eq!(since.update(at(30), Some("1/3")), Duration::ZERO);
    }

    #[test]
    fn the_locks_of_the_core_are_distinct() {
        assert_ne!(ACTIVE_LOCK_KEY, AUDIT_LOCK_KEY);
        const { assert!(ACTIVE_LOCK_KEY > 1 << 62) };
        assert!(SETTLE > LOSS_BOUND + POLL);
    }
}
