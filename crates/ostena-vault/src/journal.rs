//! The sealed journal of the vault (ADR-0038, section 9): a chain of its
//! own in its own database, in the format of ADR-0012 (`ostena-audit`).
//!
//! # Two classes of acts
//!
//! - **Granting** ([`Journal::commit`]): the record is written in the
//!   transaction of the act. No record, no act (`VLT-E028`).
//! - **Protective** ([`Journal::commit_protective`]): what closes, refuses
//!   or gives up is done even if it cannot be recorded; the failure is
//!   logged (`vault.journal_failed`).
//!
//! Both end the transaction themselves, so that nothing is written after
//! the record. The class of each act is in the table of ADR-0038.
//!
//! # Heads
//!
//! The signing key is sealed under the master key: it is in memory only
//! while the vault is open. Every record written then is covered by a head
//! signed **in the same transaction**. While the vault is sealed, the
//! records (start, shares given or refused, stop) are chained but not
//! signed; the first head after the unsealing covers them, once
//! [`Segment`] has checked them.
//!
//! # One writer
//!
//! One service holds the database ([`crate::db::hold`]) and every record
//! goes through one [`Journal`]. It remembers the tip and the head it wrote
//! last: a database that holds something else was changed behind it
//! (`VLT-E029`), and nothing more is granted until an administrator
//! acknowledges the break.

pub mod export;
pub mod names;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ostena_audit::store::{Breaks, Segment, acknowledges, stored_head, stored_tip};
use ostena_audit::{
    ActorKind, ChainId, ChainTip, Event, EventKind, Head, HeadSigningKey, HeadVerifyingKey,
    Outcome, TrustedKeys, UnsignedHead, field, unix_now_ms,
};
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::vault::{Binding, MasterKey, kid};
use sqlx::{Acquire, PgConnection, Postgres, Transaction};
use tokio::sync::Mutex;

use crate::db::Pool;
use crate::error::VaultError;
use crate::id::Id;
use crate::vault::Keyring;

/// Longest interval between two heads of an open vault, written in them.
pub const HEARTBEAT: Duration = Duration::from_hours(1);
/// Rows read at once.
const PAGE: i64 = 500;
/// Type of the signing key in the binding of its sealed form: never the one
/// of a sheet ([`crate::sheet::Kind`]).
const SIGNING_KEY_KIND: u8 = 0xff;
/// Actor of what the vault does by itself.
const SERVICE_ACTOR: &str = "vault";

pub(crate) type Tx<'c> = Transaction<'c, Postgres>;

/// Who does something to the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// The service itself.
    Service,
    /// The caller of the local socket: its uid, told by the kernel.
    Admin(u32),
    /// Who holds a pairing token, or pretends to: its address.
    Address(IpAddr),
    /// A paired core.
    Core(Id),
    /// An enrolled agent.
    Agent(Id),
}

/// An event of `by`.
pub(crate) fn event(kind: EventKind, by: Actor, outcome: Outcome) -> Event {
    match by {
        Actor::Service => Event::new(kind, outcome, ActorKind::Core, SERVICE_ACTOR),
        Actor::Admin(uid) => Event::new(kind, outcome, ActorKind::Admin, format!("uid:{uid}")),
        Actor::Address(from) => Event::new(kind, outcome, ActorKind::Peer, from.to_string()),
        Actor::Core(id) => Event::new(kind, outcome, ActorKind::Core, format!("core:{id}")),
        Actor::Agent(id) => Event::new(kind, outcome, ActorKind::Agent, id.to_string()),
    }
}

/// An act of `by` that succeeded.
pub(crate) fn done(kind: EventKind, by: Actor) -> Event {
    event(kind, by, Outcome::Success)
}

fn u64_of(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn i64_of(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn refused(e: impl std::fmt::Display) -> VaultError {
    VaultError::Journal(e.to_string())
}

// ---------------------------------------------------------- signing key

/// The key that signs the heads, in memory while the vault is open.
pub(crate) struct Signer {
    key: HeadSigningKey,
    /// The key it replaces, whose last head it follows: only while the
    /// replacement is being committed.
    former: Option<HeadVerifyingKey>,
}

/// Its sealed form is bound to its kind: one never passes for the other.
fn signing_key_binding(vault: [u8; 16], hybrid: bool) -> Binding {
    Binding {
        vault,
        secret: [0; 16],
        version: if hybrid { 2 } else { 1 },
        kind: SIGNING_KEY_KIND,
    }
}

/// Whether a public key, as stored, is hybrid (ADR-0044).
fn is_hybrid(public: &[u8]) -> bool {
    public.len() == hybrid::PUBLIC_KEY_LEN
}

impl Signer {
    fn new(key: HeadSigningKey) -> Self {
        Self { key, former: None }
    }

    /// Whether its heads are in double signature.
    pub(crate) fn is_hybrid(&self) -> bool {
        self.key.is_hybrid()
    }

    fn altered() -> VaultError {
        VaultError::Altered("clé de signature du journal".into())
    }

    /// The key of the database, opened with `keys`; `None` before the first
    /// unsealing.
    pub(crate) async fn load(
        conn: &mut PgConnection,
        keys: &Keyring,
    ) -> Result<Option<Self>, VaultError> {
        let Some(row) = sqlx::query!("SELECT public, sealed FROM audit_signing_key")
            .fetch_optional(conn)
            .await?
        else {
            return Ok(None);
        };
        let double = is_hybrid(&row.public);
        let secret = kid(&row.sealed)
            .and_then(|kid| keys.get(kid))
            .and_then(|k| {
                k.open_secret(&row.sealed, &signing_key_binding(keys.vault, double))
                    .ok()
            })
            .ok_or_else(Self::altered)?;
        // The half shown to the auditor is the one that signs.
        let key: HeadSigningKey = if double {
            hybrid::SigningKey::from_bytes(&secret)
                .ok()
                .filter(|key| key.verifying_key().to_bytes() == row.public)
                .map(|key| Arc::new(key).into())
        } else {
            SigningKey::from_pkcs8(&secret)
                .ok()
                .filter(|key| key.verifying_key().to_bytes()[..] == row.public)
                .map(|key| Arc::new(key).into())
        }
        .ok_or_else(Self::altered)?;
        Ok(Some(Self::new(key)))
    }

    /// Draws the key, at the first unsealing. Refused if heads exist: the
    /// key that signed them was removed from the database.
    pub(crate) async fn create(
        conn: &mut PgConnection,
        keys: &Keyring,
    ) -> Result<Self, VaultError> {
        if read_head(conn).await?.is_some() {
            return Err(Self::altered());
        }
        let (key, secret) = hybrid::SigningKey::generate()?;
        let sealed = keys
            .active
            .seal(&secret, &signing_key_binding(keys.vault, true))?;
        sqlx::query!(
            "INSERT INTO audit_signing_key (public, kid, sealed) VALUES ($1, $2, $3)",
            key.verifying_key().to_bytes(),
            &keys.active.kid()[..],
            sealed
        )
        .execute(conn)
        .await?;
        Ok(Self::new(Arc::new(key).into()))
    }

    /// Draws a hybrid key in place of this P-256 one (ADR-0044).
    pub(crate) async fn upgrade(
        &self,
        conn: &mut PgConnection,
        keys: &Keyring,
    ) -> Result<Self, VaultError> {
        let (key, secret) = hybrid::SigningKey::generate()?;
        let sealed = keys
            .active
            .seal(&secret, &signing_key_binding(keys.vault, true))?;
        sqlx::query!(
            "UPDATE audit_signing_key SET public = $1, kid = $2, sealed = $3",
            key.verifying_key().to_bytes(),
            &keys.active.kid()[..],
            sealed
        )
        .execute(conn)
        .await?;
        Ok(Self {
            key: Arc::new(key).into(),
            former: Some(self.key.verifying_key()),
        })
    }

    /// The replacement is committed: the former key vouches for nothing.
    pub(crate) fn settled(mut self) -> Self {
        self.former = None;
        self
    }

    /// Seals the stored key under the master key `to`: a rotation. Nothing
    /// before the first unsealing.
    pub(crate) async fn rewrap(
        conn: &mut PgConnection,
        keys: &Keyring,
        to: &MasterKey,
    ) -> Result<(), VaultError> {
        let Some(row) = sqlx::query!("SELECT public, sealed FROM audit_signing_key FOR UPDATE")
            .fetch_optional(&mut *conn)
            .await?
        else {
            return Ok(());
        };
        let binding = signing_key_binding(keys.vault, is_hybrid(&row.public));
        let sealed = kid(&row.sealed)
            .and_then(|kid| keys.get(kid))
            .ok_or_else(Self::altered)?
            .rewrap(to, &row.sealed, &binding)
            .map_err(|_| Self::altered())?;
        sqlx::query!(
            "UPDATE audit_signing_key SET kid = $1, sealed = $2",
            &to.kid()[..],
            sealed
        )
        .execute(conn)
        .await?;
        Ok(())
    }

    /// `audit.signing_started`: the public half, for the auditor.
    pub(crate) fn announce(&self, by: Actor, heartbeat: Duration) -> Event {
        self.key
            .verifying_key()
            .announce(done(EventKind::AuditSigningStarted, by))
            .u64(field::HEARTBEAT_SECS, heartbeat.as_secs())
    }
}

// --------------------------------------------------------------- queries

async fn read_tip(conn: &mut PgConnection) -> Result<Option<ChainTip>, VaultError> {
    sqlx::query!("SELECT seq, body, hash FROM audit_record ORDER BY seq DESC LIMIT 1")
        .fetch_optional(conn)
        .await
        .map_err(refused)?
        .map(|r| stored_tip(u64_of(r.seq), &r.body, &r.hash).map_err(VaultError::JournalBroken))
        .transpose()
}

async fn read_head(conn: &mut PgConnection) -> Result<Option<Head>, VaultError> {
    sqlx::query!("SELECT head_no, record_seq, body FROM audit_head ORDER BY head_no DESC LIMIT 1")
        .fetch_optional(conn)
        .await
        .map_err(refused)?
        .map(|r| {
            stored_head(u64_of(r.head_no), u64_of(r.record_seq), &r.body)
                .map_err(VaultError::JournalBroken)
        })
        .transpose()
}

pub(crate) async fn insert(
    conn: &mut PgConnection,
    tip: &mut ChainTip,
    event: Event,
) -> Result<(), VaultError> {
    let name = event.kind().name();
    let event = names::hide(conn, event, tip.seq.saturating_add(1)).await?;
    let encoded = tip.append(event, unix_now_ms()).map_err(refused)?;
    sqlx::query!(
        "INSERT INTO audit_record (seq, body, hash, event) VALUES ($1, $2, $3, $4)",
        i64_of(encoded.seq),
        encoded.body,
        &encoded.hash[..],
        name
    )
    .execute(conn)
    .await
    .map_err(refused)?;
    ostena_common::metrics::audited(name);
    Ok(())
}

/// Checks the records since `last`, then signs the head that covers `tip`.
async fn sign(
    conn: &mut PgConnection,
    signer: &Signer,
    last: Option<&Head>,
    tip: ChainTip,
    heartbeat: Duration,
) -> Result<Head, VaultError> {
    if !signer.key.may_follow(last) {
        return Err(VaultError::JournalBroken(
            "la clé de signature du journal est une clé P-256, alors que la dernière tête est en \
             double signature : la clé hybride a été remplacée dans la base"
                .into(),
        ));
    }
    let (end, breaks) = check_segment(conn, signer, last).await?;
    settle(conn, &breaks).await?;
    if end != Some(tip) {
        return Err(VaultError::JournalBroken(format!(
            "la chaîne ne finit pas à l'enregistrement n° {} qui vient d'être écrit",
            tip.seq
        )));
    }
    let head = UnsignedHead::after(
        last,
        tip.chain_id,
        tip.seq,
        tip.hash,
        unix_now_ms(),
        u32::try_from(heartbeat.as_secs())
            .unwrap_or(u32::MAX)
            .max(1),
    )
    .sign_with(&signer.key)
    .map_err(refused)?;
    sqlx::query!(
        "INSERT INTO audit_head (head_no, record_seq, body, hash) VALUES ($1, $2, $3, $4)",
        i64_of(head.head_no()),
        i64_of(head.record_seq()),
        head.encode(),
        &head.hash()[..]
    )
    .execute(conn)
    .await
    .map_err(refused)?;
    Ok(head)
}

async fn check_segment(
    conn: &mut PgConnection,
    signer: &Signer,
    last: Option<&Head>,
) -> Result<(Option<ChainTip>, Breaks), VaultError> {
    let mut keys = TrustedKeys::new();
    keys.insert(signer.key.verifying_key()).map_err(refused)?;
    if let Some(former) = &signer.former {
        keys.insert(former.clone()).map_err(refused)?;
    }
    let mut after = last.map_or(0, Head::record_seq);
    let mut segment = match last {
        None => Segment::new(keys, None),
        Some(head) => {
            let covered = sqlx::query!(
                "SELECT body, hash FROM audit_record WHERE seq = $1",
                i64_of(head.record_seq())
            )
            .fetch_optional(&mut *conn)
            .await
            .map_err(refused)?;
            let row = covered.as_ref().map(|r| (&r.body[..], &r.hash[..]));
            Segment::new(keys, Some((head, row)))
        }
    };
    loop {
        let page = sqlx::query!(
            "SELECT seq, body, hash FROM audit_record WHERE seq > $1 ORDER BY seq LIMIT $2",
            i64_of(after),
            PAGE
        )
        .fetch_all(&mut *conn)
        .await
        .map_err(refused)?;
        if page.is_empty() {
            return Ok(segment.finish());
        }
        for row in page {
            after = u64_of(row.seq);
            segment.record(after, &row.body, &row.hash);
        }
    }
}

/// Accepts breaks that an administrator acknowledged, refuses the others.
async fn settle(conn: &mut PgConnection, breaks: &Breaks) -> Result<(), VaultError> {
    let Some(range) = breaks.range() else {
        return Ok(());
    };
    let row = sqlx::query!(
        "SELECT seq, body FROM audit_record WHERE event = $1 ORDER BY seq DESC LIMIT 1",
        EventKind::AuditBreakAcknowledged.name()
    )
    .fetch_optional(conn)
    .await
    .map_err(refused)?;
    if !row.is_some_and(|r| acknowledges(u64_of(r.seq), &r.body, range)) {
        return Err(VaultError::JournalBroken(breaks.to_string()));
    }
    tracing::warn!(
        event = "vault.journal_break_accepted",
        first_seq = range.0,
        last_seq = range.1,
        "rupture du journal reconnue par un administrateur : signature reprise"
    );
    Ok(())
}

// --------------------------------------------------------------- journal

/// Where the chain ends: its last record and its last head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct End {
    tip: Option<ChainTip>,
    head: Option<Head>,
}

impl End {
    async fn read(conn: &mut PgConnection) -> Result<Self, VaultError> {
        Ok(Self {
            tip: read_tip(conn).await?,
            head: read_head(conn).await?,
        })
    }

    fn seq(&self) -> u64 {
        self.tip.map_or(0, |t| t.seq)
    }
}

/// The writer of the chain.
pub(crate) struct Journal {
    heartbeat: Duration,
    /// Where the chain may end, as far as this process knows: nothing
    /// before its first record, one end after a commit, two (before and
    /// after) when the answer of a commit was lost.
    known: Mutex<Vec<End>>,
}

impl Journal {
    pub(crate) fn new(heartbeat: Duration) -> Self {
        Self {
            heartbeat,
            known: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn heartbeat(&self) -> Duration {
        self.heartbeat
    }

    /// The end of the chain in the database, if it is one this process
    /// knows.
    async fn end(conn: &mut PgConnection, known: &[End]) -> Result<End, VaultError> {
        let end = End::read(conn).await?;
        let Some(last) = known.last().filter(|_| !known.contains(&end)) else {
            return Ok(end);
        };
        Err(VaultError::JournalBroken(format!(
            "la base finit à l'enregistrement n° {} et à la tête n° {}, et non au n° {} et à la \
             tête n° {} que le service y a écrits",
            end.seq(),
            end.head.as_ref().map_or(0, Head::head_no),
            last.seq(),
            last.head.as_ref().map_or(0, Head::head_no),
        )))
    }

    /// Appends `events`, and with a signer the head that covers them.
    /// Returns the end of the chain before and after.
    async fn append(
        &self,
        conn: &mut PgConnection,
        known: &[End],
        signer: Option<&Signer>,
        events: Vec<Event>,
    ) -> Result<(End, End), VaultError> {
        let before = Self::end(conn, known).await?;
        // Only the start of the service begins a chain: emptied tables are
        // never replaced in silence.
        let mut tip = before
            .tip
            .ok_or_else(|| refused("chaîne non commencée : démarrez le service du coffre"))?;
        for event in events {
            insert(conn, &mut tip, event).await?;
        }
        let head = match signer {
            None => before.head.clone(),
            Some(s) => Some(sign(conn, s, before.head.as_ref(), tip, self.heartbeat).await?),
        };
        let after = End {
            tip: Some(tip),
            head,
        };
        Ok((before, after))
    }

    /// Records `events` and commits `tx`, whose changes they describe: all
    /// of it, or nothing.
    ///
    /// [`VaultError::Journal`] and [`VaultError::JournalBroken`] say that
    /// nothing was committed; [`VaultError::Database`], that the answer of
    /// the commit was lost.
    pub(crate) async fn commit(
        &self,
        mut tx: Tx<'_>,
        signer: Option<&Signer>,
        events: Vec<Event>,
    ) -> Result<End, VaultError> {
        let mut known = self.known.lock().await;
        let (before, after) = self.append(&mut tx, &known, signer, events).await?;
        *known = vec![before, after.clone()];
        tx.commit().await?;
        *known = vec![after.clone()];
        Ok(after)
    }

    /// As [`Journal::append`], in a savepoint; without a head if the break
    /// of the chain forbids to sign one. Whether a head was signed is in
    /// the result.
    async fn append_apart(
        &self,
        tx: &mut Tx<'_>,
        known: &[End],
        signer: Option<&Signer>,
        event: &Event,
    ) -> Result<(End, End, bool), VaultError> {
        let mut signer = signer;
        loop {
            let mut savepoint = tx.begin().await.map_err(refused)?;
            let appended = self
                .append(&mut savepoint, known, signer, vec![event.clone()])
                .await;
            match appended {
                Ok((before, after)) => {
                    savepoint.commit().await.map_err(refused)?;
                    return Ok((before, after, signer.is_some()));
                }
                Err(e) => {
                    let _ = savepoint.rollback().await;
                    if signer.take().is_none() || !matches!(e, VaultError::JournalBroken(_)) {
                        return Err(e);
                    }
                    log_failure(&e, event.kind(), "enregistré sans tête signée");
                }
            }
        }
    }

    /// Commits `tx` whether or not `event` can be recorded; a failure to
    /// record is logged.
    pub(crate) async fn commit_protective(
        &self,
        mut tx: Tx<'_>,
        signer: Option<&Signer>,
        event: Event,
    ) -> Result<(), VaultError> {
        let mut known = self.known.lock().await;
        let appended = self.append_apart(&mut tx, &known, signer, &event).await;
        match &appended {
            Ok((before, after, _)) => *known = vec![before.clone(), after.clone()],
            Err(e) => log_failure(e, event.kind(), "acte fait sans enregistrement"),
        }
        tx.commit().await?;
        if let Ok((_, after, _)) = appended {
            *known = vec![after];
        }
        Ok(())
    }

    /// Records a protective act that changes nothing in the database. Never
    /// fails: a failure is logged.
    pub(crate) async fn note(&self, pool: &Pool, signer: Option<&Signer>, event: Event) {
        let kind = event.kind();
        let result = match pool.begin().await {
            Ok(tx) => self.commit_protective(tx, signer, event).await,
            Err(e) => Err(e.into()),
        };
        if let Err(e) = result {
            log_failure(&e, kind, "acte fait, enregistrement incertain");
        }
    }

    /// Records the start of the service, which alone begins a chain.
    pub(crate) async fn start(&self, pool: &Pool, event: Event) -> Result<(), VaultError> {
        let mut tx = pool.begin().await?;
        if read_tip(&mut tx).await?.is_none() {
            let traces = sqlx::query_scalar!(
                r#"SELECT EXISTS (SELECT FROM audit_head)
                       OR EXISTS (SELECT FROM audit_signing_key) AS "traces!""#
            )
            .fetch_one(&mut *tx)
            .await?;
            if traces {
                return Err(VaultError::JournalBroken(
                    "tous les enregistrements ont été supprimés, aucune nouvelle chaîne n'est \
                     créée ; restaurez la base"
                        .into(),
                ));
            }
            let chain = ChainId::random().map_err(refused)?;
            let started = done(EventKind::AuditChainStarted, Actor::Service)
                .text(field::VERSION, ostena_common::VERSION);
            insert(&mut tx, &mut ChainTip::empty(chain), started).await?;
            tracing::warn!(
                event = "vault.journal_created",
                chain = %chain,
                "nouvelle chaîne du journal : attendu à la première installation seulement"
            );
        }
        self.commit(tx, None, vec![event]).await.map(|_| ())
    }

    /// Records that an administrator accepts what broke the chain from
    /// `first_seq` on. Whether a head could be signed over it.
    pub(crate) async fn acknowledge(
        &self,
        pool: &Pool,
        signer: Option<&Signer>,
        by: Actor,
        first_seq: u64,
    ) -> Result<bool, VaultError> {
        let mut tx = pool.begin().await?;
        let mut known = self.known.lock().await;
        let event = done(EventKind::AuditBreakAcknowledged, by).u64(field::FIRST_SEQ, first_seq);
        // Against nothing known: what the database holds is accepted.
        let (before, after, covered) = self.append_apart(&mut tx, &[], signer, &event).await?;
        *known = vec![before, after.clone()];
        tx.commit().await?;
        *known = vec![after];
        Ok(covered)
    }

    /// Signs a head if the last one is about to be older than the
    /// heartbeat, or does not cover the last record. Returns when to come
    /// back.
    pub(crate) async fn beat(&self, pool: &Pool, signer: &Signer) -> Result<Duration, VaultError> {
        // Before the promise written in the heads.
        let period = self.heartbeat * 9 / 10;
        let mut tx = pool.begin().await?;
        let mut known = self.known.lock().await;
        let before = Self::end(&mut tx, &known).await?;
        let Some(tip) = before.tip else {
            return Ok(period);
        };
        if let Some(head) = before.head.as_ref().filter(|h| h.record_seq() == tip.seq) {
            let age = Duration::from_millis(unix_now_ms().saturating_sub(head.time_ms()));
            if let Some(left) = period.checked_sub(age).filter(|d| !d.is_zero()) {
                return Ok(left);
            }
        }
        let head = sign(&mut tx, signer, before.head.as_ref(), tip, self.heartbeat).await?;
        let after = End {
            head: Some(head),
            ..before
        };
        *known = vec![before, after.clone()];
        tx.commit().await?;
        *known = vec![after];
        Ok(period)
    }
}

fn log_failure(e: &VaultError, kind: EventKind, what: &str) {
    tracing::error!(
        event = "vault.journal_failed",
        audited = kind.name(),
        code = e.code(),
        "{what} : {e}"
    );
}
