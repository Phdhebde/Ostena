//! The keys of the vault (ADR-0038, section 7): unsealing by the
//! custodians, master keys, their rotation, change of custodians.
//!
//! A vault starts **sealed**: the database holds the master keys only
//! sealed under the unseal secret, which exists nowhere but in the shares.
//! Each operation that needs it asks for a quorum of shares, given one by
//! one ([`Vault::submit`]) and erased after [`Options::share_ttl`]. Once
//! unsealed, the master keys stay in memory until [`Vault::seal`] or the
//! end of the process.
//!
//! **Crash safety.** Every change is one transaction. A change of
//! custodians has two steps: `Rekey` draws the new shares and writes the
//! master keys sealed under both secrets; the former shares keep working
//! until a quorum of the new ones, typed back, has opened them
//! (`RekeyConfirm`). An answer lost on its way to the operator, or a share
//! badly copied, loses nothing.
//!
//! **Locks.** `entry` before `keys`, always. An operation on the secrets
//! holds `keys` for reading until its transaction ends: a rotation, which
//! writes it, never lets one finish under a key it is about to retire.

use std::time::Duration;

use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::sealed::{RootSecret, SealError, Share, Sharing};
use ostena_crypto::vault::{Kid, MasterKey};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, RwLock};
use tokio::time::Instant;

use crate::db::Pool;
use crate::error::VaultError;
use crate::id::Id;

/// Shares made by default.
pub const DEFAULT_SHARES: u8 = 5;
/// Shares needed by default.
pub const DEFAULT_THRESHOLD: u8 = 3;

/// Settings of the engine that are not in the configuration.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Life of an incomplete entry of shares, from its first share.
    pub share_ttl: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            share_ttl: Duration::from_mins(15),
        }
    }
}

/// What a quorum of shares is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "for", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Purpose {
    /// Open the vault.
    Unseal {},
    /// Draw new shares; the current ones stay valid until confirmed.
    Rekey {
        /// New shares to make.
        shares: u8,
        /// New shares needed.
        threshold: u8,
    },
    /// Put the new shares into use: a quorum of them.
    RekeyConfirm {},
    /// Draw a new master key.
    RotateKey {},
}

impl Purpose {
    /// Name of the entry, for the operator.
    pub fn name(self) -> &'static str {
        match self {
            Self::Unseal {} => "descellement",
            Self::Rekey { .. } => "changement de dépositaires",
            Self::RekeyConfirm {} => "confirmation des nouvelles parts",
            Self::RotateKey {} => "rotation de la clé maîtresse",
        }
    }
}

/// Result of [`Vault::submit`].
pub enum Outcome {
    /// More shares are needed.
    Waiting {
        /// Shares given.
        given: usize,
        /// Shares needed.
        needed: usize,
    },
    /// The vault is open.
    Unsealed,
    /// The new shares, to show once.
    NewShares(Vec<SecretString>),
    /// The new shares are in use, the former ones open nothing.
    Rekeyed,
    /// The new master key is in use.
    Rotated(Kid),
}

/// Shares being given.
struct Entry {
    purpose: Purpose,
    /// The sharing they belong to (`unseal_set.id`).
    set: i64,
    sharing: Sharing,
    shares: Vec<Share>,
    deadline: Instant,
}

/// The keys of an unsealed vault.
pub(crate) struct Keyring {
    pub(crate) vault: [u8; 16],
    pub(crate) active: MasterKey,
    retiring: Vec<MasterKey>,
}

impl Keyring {
    /// The key named `kid`, active or still retiring.
    pub(crate) fn get(&self, kid: Kid) -> Option<&MasterKey> {
        std::iter::once(&self.active)
            .chain(&self.retiring)
            .find(|k| k.kid() == kid)
    }

    pub(crate) fn has_retiring(&self) -> bool {
        !self.retiring.is_empty()
    }
}

/// State shown to the operator; nothing secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    /// `uninitialised`, `sealed` or `unsealed`.
    pub state: String,
    /// Identifier of the vault.
    pub vault: Option<Id>,
    /// Shares made and needed.
    pub shares: Option<(i32, i32)>,
    /// New shares wait for their confirmation.
    pub rekey_pending: bool,
    /// Entry in progress: purpose, shares given, shares needed.
    pub entry: Option<(String, usize, usize)>,
    /// Identifier of the master key in use.
    pub master_key: Option<String>,
    /// Former master keys not destroyed yet: a rewrapping is in progress, or
    /// an altered sheet blocks it.
    pub retiring_keys: i64,
    /// Sheets, disabled ones included.
    pub secrets: i64,
}

/// The vault.
pub struct Vault {
    pub(crate) pool: Pool,
    options: Options,
    entry: Mutex<Option<Entry>>,
    pub(crate) keys: RwLock<Option<Keyring>>,
    /// Wakes [`Vault::maintain`]: new deadline, or data keys to rewrap.
    pub(crate) wake: Notify,
}

pub(crate) fn hex(kid: Kid) -> String {
    kid.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn share_error(e: SealError) -> VaultError {
    match e {
        SealError::Share => VaultError::Share(
            "mal recopiée, ou d'un autre usage : 56 caractères base32 attendus, somme de \
             contrôle fausse",
        ),
        SealError::Random => VaultError::Crypto(ostena_crypto::CryptoError::Random),
        SealError::NotEnoughShares | SealError::Format | SealError::Open => VaultError::WrongShares,
    }
}

fn sharing(shares: i64, threshold: i64) -> Result<Sharing, VaultError> {
    usize::try_from(shares)
        .ok()
        .zip(usize::try_from(threshold).ok())
        .and_then(|(s, t)| Sharing::vault(s, t))
        .ok_or_else(|| {
            VaultError::Invalid(format!(
                "partage de {threshold} parts sur {shares} : au moins 2 parts nécessaires, 16 \
                 parts au plus"
            ))
        })
}

fn texts(shares: &[Share]) -> Vec<SecretString> {
    shares
        .iter()
        .map(|s| SecretString::from(s.to_text()))
        .collect()
}

/// The master keys sealed for one sharing.
struct SealedKey {
    kid: Kid,
    active: bool,
    sealed: Vec<u8>,
}

/// The master keys as sealed for sharing `set`: exactly one active, none
/// missing.
async fn sealed_keys(
    conn: &mut sqlx::PgConnection,
    set: i64,
) -> Result<Vec<SealedKey>, VaultError> {
    let rows = sqlx::query!(
        r#"SELECT m.kid, m.state = 'active' AS "active!", s.sealed AS "sealed?"
             FROM master_key m
             LEFT JOIN sealed_master_key s ON s.kid = m.kid AND s.unseal_set = $1
            ORDER BY m.created_at"#,
        set
    )
    .fetch_all(conn)
    .await?;
    let altered = || VaultError::Altered("jeu de clés maîtresses".into());
    let keys = rows
        .into_iter()
        .map(|r| {
            Some(SealedKey {
                kid: r.kid.try_into().ok()?,
                active: r.active,
                sealed: r.sealed?,
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(altered)?;
    if keys.iter().filter(|k| k.active).count() == 1 {
        Ok(keys)
    } else {
        Err(altered())
    }
}

/// Opens every key with `secret`: none opens, the shares are wrong; some
/// do not, the database is altered.
fn open_keys(
    keys: &[SealedKey],
    secret: &RootSecret,
    vault: [u8; 16],
) -> Result<Keyring, VaultError> {
    let mut active = None;
    let mut retiring = Vec::new();
    let mut failed = None;
    for key in keys {
        match MasterKey::open(&key.sealed, secret, vault) {
            Ok(opened) if opened.kid() == key.kid && key.active => active = Some(opened),
            Ok(opened) if opened.kid() == key.kid => retiring.push(opened),
            _ => failed = Some(key.kid),
        }
    }
    match (active, failed) {
        (Some(active), None) => Ok(Keyring {
            vault,
            active,
            retiring,
        }),
        (None, Some(_)) if retiring.is_empty() => Err(VaultError::WrongShares),
        (_, Some(kid)) => Err(VaultError::Altered(format!("clé maîtresse {}", hex(kid)))),
        (None, None) => Err(VaultError::Altered("jeu de clés maîtresses".into())),
    }
}

impl Vault {
    /// A sealed vault on a database whose schema is up to date.
    pub fn new(pool: Pool, options: Options) -> Self {
        Self {
            pool,
            options,
            entry: Mutex::new(None),
            keys: RwLock::new(None),
            wake: Notify::new(),
        }
    }

    async fn vault_id(&self) -> Result<Id, VaultError> {
        let id = sqlx::query_scalar!(r#"SELECT id::text AS "id!" FROM vault"#)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(VaultError::NotInitialised)?;
        Id::parse(&id).ok_or_else(|| VaultError::Altered("identifiant du coffre".into()))
    }

    /// Creates the vault: identifier, unseal secret, first master key.
    /// Returns the shares, to show once, and leaves the vault sealed: the
    /// first unsealing proves that they were well copied. Until then,
    /// `restart` makes everything again (shares lost on their way).
    ///
    /// # Errors
    ///
    /// [`VaultError::AlreadyInitialised`], [`VaultError::Invalid`] for the
    /// sharing, [`VaultError::Database`].
    pub async fn init(
        &self,
        shares: u8,
        threshold: u8,
        restart: bool,
    ) -> Result<(Id, Vec<SecretString>), VaultError> {
        let sharing = sharing(shares.into(), threshold.into())?;
        let mut entry = self.entry.lock().await;
        let id = Id::random()?;
        let (secret, parts) = RootSecret::generate_shared(sharing).map_err(share_error)?;
        let (key, sealed) = MasterKey::generate(&secret, id.to_bytes())?;

        let mut tx = self.pool.begin().await?;
        let created = sqlx::query!(
            "INSERT INTO vault (id) VALUES ($1::text::uuid) ON CONFLICT DO NOTHING",
            id.to_string()
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if created == 0 {
            let used = sqlx::query_scalar!(
                r#"SELECT first_unsealed_at IS NOT NULL AS "used!" FROM vault FOR UPDATE"#
            )
            .fetch_one(&mut *tx)
            .await?;
            if used {
                return Err(VaultError::AlreadyInitialised(""));
            }
            if !restart {
                return Err(VaultError::AlreadyInitialised(
                    ", jamais descellé : --restart recommence avec de nouvelles parts",
                ));
            }
            sqlx::query!("DELETE FROM unseal_set")
                .execute(&mut *tx)
                .await?;
            // Refused by the database if a sheet still depends on one.
            sqlx::query!("DELETE FROM master_key")
                .execute(&mut *tx)
                .await?;
            sqlx::query!(
                "UPDATE vault SET id = $1::text::uuid, created_at = now()",
                id.to_string()
            )
            .execute(&mut *tx)
            .await?;
        }
        let set = insert_set(&mut tx, "current", sharing).await?;
        insert_active_key(&mut tx, set, key.kid(), &sealed).await?;
        tx.commit().await?;
        *entry = None;
        Ok((id, texts(&parts)))
    }

    /// The sharing in `state`, if any.
    async fn set(&self, state: &str) -> Result<Option<(i64, Sharing)>, VaultError> {
        let row = sqlx::query!(
            "SELECT id, shares, threshold FROM unseal_set WHERE state = $1",
            state
        )
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| Ok((r.id, sharing(r.shares.into(), r.threshold.into())?)))
            .transpose()
    }

    /// Takes one share for `purpose`; with the last one needed, does it.
    /// Shares that open nothing are all erased.
    ///
    /// # Errors
    ///
    /// [`VaultError::Share`] (the entry goes on without it),
    /// [`VaultError::WrongShares`], [`VaultError::Invalid`] if another entry
    /// is in progress or the state does not allow `purpose`.
    pub async fn submit(
        &self,
        purpose: Purpose,
        text: &SecretBytes,
    ) -> Result<Outcome, VaultError> {
        let mut entry = self.entry.lock().await;
        if entry.as_ref().is_some_and(|e| e.deadline <= Instant::now()) {
            *entry = None;
        }
        let vault = self.vault_id().await?;
        self.check_purpose(purpose).await?;
        let state = match purpose {
            Purpose::RekeyConfirm {} => "pending",
            _ => "current",
        };
        let (set, sharing) = self.set(state).await?.ok_or_else(|| {
            VaultError::Invalid("aucun changement de dépositaires à confirmer".into())
        })?;
        let share = sharing.parse(text).map_err(share_error)?;
        // A share given for one purpose never serves another.
        if let Some(e) = entry.as_ref().filter(|e| e.purpose != purpose) {
            return Err(VaultError::Invalid(format!(
                "une autre saisie est en cours ({}) : terminez-la ou annulez-la (ostena vault \
                 cancel)",
                e.purpose.name()
            )));
        }
        if entry.as_ref().is_some_and(|e| e.set != set) {
            *entry = None;
        }
        let current = entry.get_or_insert_with(|| {
            self.wake.notify_one();
            Entry {
                purpose,
                set,
                sharing,
                shares: Vec::with_capacity(sharing.threshold()),
                deadline: Instant::now() + self.options.share_ttl,
            }
        });
        if current.shares.iter().any(|s| s.id() == share.id()) {
            return Err(VaultError::Share("déjà donnée dans cette saisie"));
        }
        current.shares.push(share);
        let (given, needed) = (current.shares.len(), current.sharing.threshold());
        if given < needed {
            return Ok(Outcome::Waiting { given, needed });
        }
        let Some(complete) = entry.take() else {
            return Err(VaultError::WrongShares);
        };
        let secret =
            RootSecret::combine_shared(complete.sharing, &complete.shares).map_err(share_error)?;
        drop(complete);
        match purpose {
            Purpose::Unseal {} => self.unseal(set, &secret, vault).await,
            Purpose::Rekey { shares, threshold } => {
                self.rekey(set, &secret, vault, shares, threshold).await
            }
            Purpose::RekeyConfirm {} => self.confirm(set, &secret, vault).await,
            Purpose::RotateKey {} => self.rotate(set, &secret, vault).await,
        }
    }

    /// Refuses `purpose` before any share is taken for it.
    async fn check_purpose(&self, purpose: Purpose) -> Result<(), VaultError> {
        let unsealed = self.keys.read().await.is_some();
        match purpose {
            Purpose::Unseal {} if unsealed => {
                Err(VaultError::Invalid("coffre déjà descellé".into()))
            }
            Purpose::Rekey { shares, threshold } => {
                sharing(shares.into(), threshold.into()).map(|_| ())
            }
            Purpose::RotateKey {} if !unsealed => Err(VaultError::Sealed),
            Purpose::RotateKey {} if self.set("pending").await?.is_some() => {
                Err(VaultError::Invalid(
                    "un changement de dépositaires attend sa confirmation : confirmez-le ou \
                     annulez-le (ostena vault rekey cancel) d'abord"
                        .into(),
                ))
            }
            _ => Ok(()),
        }
    }

    async fn unseal(
        &self,
        set: i64,
        secret: &RootSecret,
        vault: Id,
    ) -> Result<Outcome, VaultError> {
        let mut keys = self.keys.write().await;
        let mut tx = self.pool.begin().await?;
        let sealed = sealed_keys(&mut tx, set).await?;
        let opened = open_keys(&sealed, secret, vault.to_bytes())?;
        sqlx::query!("UPDATE vault SET first_unsealed_at = now() WHERE first_unsealed_at IS NULL")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        *keys = Some(opened);
        // A rewrapping interrupted by the last stop goes on.
        self.wake.notify_one();
        Ok(Outcome::Unsealed)
    }

    async fn rekey(
        &self,
        set: i64,
        secret: &RootSecret,
        vault: Id,
        shares: u8,
        threshold: u8,
    ) -> Result<Outcome, VaultError> {
        let sharing = sharing(shares.into(), threshold.into())?;
        let mut tx = self.pool.begin().await?;
        let sealed = sealed_keys(&mut tx, set).await?;
        // Tells wrong shares from an altered key.
        open_keys(&sealed, secret, vault.to_bytes())?;
        let (new, parts) = RootSecret::generate_shared(sharing).map_err(share_error)?;
        sqlx::query!("DELETE FROM unseal_set WHERE state = 'pending'")
            .execute(&mut *tx)
            .await?;
        let next = insert_set(&mut tx, "pending", sharing).await?;
        for key in &sealed {
            let resealed = MasterKey::reseal(&key.sealed, secret, &new, vault.to_bytes())?;
            insert_sealed(&mut tx, next, key.kid, &resealed).await?;
        }
        tx.commit().await?;
        Ok(Outcome::NewShares(texts(&parts)))
    }

    async fn confirm(
        &self,
        set: i64,
        secret: &RootSecret,
        vault: Id,
    ) -> Result<Outcome, VaultError> {
        let mut tx = self.pool.begin().await?;
        let sealed = sealed_keys(&mut tx, set).await?;
        open_keys(&sealed, secret, vault.to_bytes())?;
        sqlx::query!("DELETE FROM unseal_set WHERE state = 'current'")
            .execute(&mut *tx)
            .await?;
        sqlx::query!("UPDATE unseal_set SET state = 'current' WHERE id = $1", set)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Outcome::Rekeyed)
    }

    async fn rotate(
        &self,
        set: i64,
        secret: &RootSecret,
        vault: Id,
    ) -> Result<Outcome, VaultError> {
        let mut keys = self.keys.write().await;
        if keys.is_none() {
            return Err(VaultError::Sealed);
        }
        let mut tx = self.pool.begin().await?;
        let sealed = sealed_keys(&mut tx, set).await?;
        // The whole set is opened again: what is in memory afterwards is
        // what the database holds.
        let former = open_keys(&sealed, secret, vault.to_bytes())?;
        let (key, sealed) = MasterKey::generate(secret, vault.to_bytes())?;
        let kid = key.kid();
        sqlx::query!("UPDATE master_key SET state = 'retiring' WHERE state = 'active'")
            .execute(&mut *tx)
            .await?;
        insert_active_key(&mut tx, set, kid, &sealed).await?;
        if let Err(e) = tx.commit().await {
            // Committed or not: unknown. Sealing is the safe answer, the
            // next unsealing reads what the database says.
            *keys = None;
            return Err(e.into());
        }
        let mut retiring = former.retiring;
        retiring.push(former.active);
        *keys = Some(Keyring {
            vault: vault.to_bytes(),
            active: key,
            retiring,
        });
        self.wake.notify_one();
        Ok(Outcome::Rotated(kid))
    }

    /// Gives up a change of custodians not confirmed: the new shares open
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] if there is none.
    pub async fn rekey_cancel(&self) -> Result<(), VaultError> {
        let mut entry = self.entry.lock().await;
        let deleted = sqlx::query!("DELETE FROM unseal_set WHERE state = 'pending'")
            .execute(&self.pool)
            .await?
            .rows_affected();
        if entry
            .as_ref()
            .is_some_and(|e| e.purpose == Purpose::RekeyConfirm {})
        {
            *entry = None;
        }
        if deleted == 0 {
            return Err(VaultError::Invalid(
                "aucun changement de dépositaires en attente".into(),
            ));
        }
        Ok(())
    }

    /// Erases the shares given so far. Whether there were any.
    pub async fn cancel_entry(&self) -> bool {
        self.entry.lock().await.take().is_some()
    }

    /// Erases the keys from memory, and the shares given so far. Waits for
    /// the operations in progress. Whether the vault was open.
    pub async fn seal(&self) -> bool {
        self.entry.lock().await.take();
        self.keys.write().await.take().is_some()
    }

    /// The state shown to the operator.
    ///
    /// # Errors
    ///
    /// [`VaultError::Database`].
    pub async fn status(&self) -> Result<Status, VaultError> {
        self.expire().await;
        let vault = match self.vault_id().await {
            Ok(id) => Some(id),
            Err(VaultError::NotInitialised) => None,
            Err(e) => return Err(e),
        };
        let unsealed = self.keys.read().await.is_some();
        let set = sqlx::query!("SELECT shares, threshold FROM unseal_set WHERE state = 'current'")
            .fetch_optional(&self.pool)
            .await?;
        let counts = sqlx::query!(
            r#"SELECT (SELECT count(*) FROM secret) AS "secrets!",
                      (SELECT count(*) FROM master_key WHERE state = 'retiring') AS "retiring!",
                      (SELECT encode(kid, 'hex') FROM master_key WHERE state = 'active') AS active,
                      EXISTS (SELECT FROM unseal_set WHERE state = 'pending') AS "pending!""#
        )
        .fetch_one(&self.pool)
        .await?;
        let entry = self.entry.lock().await;
        Ok(Status {
            state: match (vault, unsealed) {
                (None, _) => "uninitialised",
                (Some(_), false) => "sealed",
                (Some(_), true) => "unsealed",
            }
            .into(),
            vault,
            shares: set.map(|s| (s.shares, s.threshold)),
            rekey_pending: counts.pending,
            entry: entry.as_ref().map(|e| {
                (
                    e.purpose.name().to_owned(),
                    e.shares.len(),
                    e.sharing.threshold(),
                )
            }),
            master_key: counts.active,
            retiring_keys: counts.retiring,
            secrets: counts.secrets,
        })
    }

    /// Erases an entry of shares past its deadline.
    pub(crate) async fn expire(&self) {
        let mut entry = self.entry.lock().await;
        if let Some(e) = entry.take_if(|e| e.deadline <= Instant::now()) {
            tracing::warn!(
                event = "vault.shares_expired",
                purpose = e.purpose.name(),
                given = e.shares.len(),
                "saisie de parts incomplète effacée"
            );
        }
    }

    /// Removes from memory the retired keys the database no longer holds.
    pub(crate) async fn forget_keys(&self, destroyed: &[Kid]) {
        if let Some(keys) = self.keys.write().await.as_mut() {
            keys.retiring.retain(|k| !destroyed.contains(&k.kid()));
        }
    }

    /// Runs until dropped: erases the entries of shares past their
    /// deadline, and rewraps the data keys after a rotation or an
    /// unsealing. A failure of the database is tried again every minute.
    pub async fn maintain(&self) {
        const RETRY: Duration = Duration::from_mins(1);
        // One failure that lasts is logged once.
        let mut last = None;
        loop {
            self.expire().await;
            let failed = self.rewrap_all().await.err();
            let code = failed.as_ref().map(VaultError::code);
            if let Some(e) = failed.as_ref().filter(|_| last != code) {
                tracing::error!(event = "vault.rewrap_failed", code, "{e}");
            }
            last = code;
            let deadline = self.entry.lock().await.as_ref().map(|e| e.deadline);
            let retry = failed.map(|_| Instant::now() + RETRY);
            match deadline.into_iter().chain(retry).min() {
                Some(at) => {
                    let _ = tokio::time::timeout_at(at, self.wake.notified()).await;
                }
                None => self.wake.notified().await,
            }
        }
    }
}

async fn insert_set(
    conn: &mut sqlx::PgConnection,
    state: &str,
    sharing: Sharing,
) -> Result<i64, VaultError> {
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    Ok(sqlx::query_scalar!(
        "INSERT INTO unseal_set (state, shares, threshold) VALUES ($1, $2, $3) RETURNING id",
        state,
        count(sharing.shares()),
        count(sharing.threshold())
    )
    .fetch_one(conn)
    .await?)
}

async fn insert_active_key(
    conn: &mut sqlx::PgConnection,
    set: i64,
    kid: Kid,
    sealed: &[u8],
) -> Result<(), VaultError> {
    sqlx::query!(
        "INSERT INTO master_key (kid, state) VALUES ($1, 'active')",
        &kid[..]
    )
    .execute(&mut *conn)
    .await?;
    insert_sealed(conn, set, kid, sealed).await
}

async fn insert_sealed(
    conn: &mut sqlx::PgConnection,
    set: i64,
    kid: Kid,
    sealed: &[u8],
) -> Result<(), VaultError> {
    sqlx::query!(
        "INSERT INTO sealed_master_key (unseal_set, kid, sealed) VALUES ($1, $2, $3)",
        set,
        &kid[..],
        sealed
    )
    .execute(conn)
    .await?;
    Ok(())
}
