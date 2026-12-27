//! The rotation of the passwords (ADR-0038, section 12): planned, after the
//! last session, or ordered.
//!
//! **Never without a valid password.** The next one is sealed and committed
//! ([`Stage::Prepared`]) before anything is sent; that it is about to be
//! sent is committed too ([`Stage::Applying`]) before it is. From there on
//! either may be the valid one, both are kept, and only a proof on the
//! target ends the doubt: the next one is tried, then the one in use.
//! Stopped anywhere, the vault finds the stage in the authenticated sheet
//! and goes on from there.
//!
//! **Never two passwords in flight.** An answer lost says nothing: the
//! request may still arrive. So the same password is sent again until it is
//! proved, never another one in its place.
//!
//! **No account locked.** One round tries two passwords at most, rounds are
//! further and further apart, and when the target refuses both the vault
//! stops: [`Stage::Incident`], until an administrator acts.
//!
//! The vault opens no connection from here: [`Targets`] does, for each
//! [`Method`]. No lock is held meanwhile, neither on the keys nor in the
//! database.

mod password;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_grant::Grant;
use ostena_ssh::{keys as ssh_keys, target_cert};
use ostena_vault_proto::checkout::{AccountRef, ChangeOutcome};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::checkout;
use crate::error::VaultError;
use crate::id::Id;
use crate::journal::{Actor, Tx, event};
use crate::peers::now;
use crate::secrets::{
    altered, authentic, covering, insert_version, lock_row, read_sheet, row_id, sheet_record,
    update_sheet, value_of,
};
use crate::sheet::{Change, Destination, Kind, Method, Rotation, Sheet, Stage};
use crate::ssh::{self, replacement::Probe};
use crate::vault::{Keyring, RotationOptions, Vault, signer};

/// How long after an order of a core, or after a change, another order of a
/// core on the same sheet does nothing.
const ORDER_PAUSE: Duration = Duration::from_mins(1);

/// Why nothing is released while a password is being changed.
pub(crate) const IN_PROGRESS: &str =
    "rotation du mot de passe en cours sur la cible : réessayez dans un instant";
/// The same, in an incident.
pub(crate) const IN_INCIDENT: &str = "incident de rotation : la cible refuse les mots de passe du coffre, un administrateur doit \
     intervenir (ostena vault rotation status)";
/// Why a password already seen is not shown again.
pub(crate) const ALREADY_SHOWN: &str =
    "mot de passe déjà consulté : il change bientôt, redemandez-le ensuite";
/// Longest wait of a release for the end of a rotation: less than the time
/// that the agent gives to each of its attempts.
pub(crate) const RELEASE_WAITS: Duration = Duration::from_millis(1500);

/// Time between two looks at what is due, without any news.
const LOOK: Duration = Duration::from_secs(15);
/// Added to a wait, so that it is over at the next look.
const SOON: Duration = Duration::from_millis(50);
/// Time between two destructions of former versions.
const CLEANING: Duration = Duration::from_hours(1);
/// A session that nobody declares ended is believed to last this much
/// longer than it may.
const SESSION_MARGIN_SECS: u64 = 60;
/// Waits after each failure, in number of [`RotationOptions::retry`].
const WAITS: [u32; 5] = [1, 5, 15, 60, 360];
/// The same while the valid password is not known: nothing is released
/// until it is.
const WAITS_IN_DOUBT: [u32; 2] = [1, 5];
/// Most lines of one page of [`Vault::rotation_status`].
const PAGE: i64 = 100;

/// Why something could not be done on a target. Its text never quotes a
/// password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetError {
    /// The stable code, e.g. `SCP-E016`.
    pub code: String,
    /// For the operator.
    pub text: String,
}

impl From<VaultError> for TargetError {
    fn from(e: VaultError) -> Self {
        Self {
            code: e.code().into(),
            text: e.to_string(),
        }
    }
}

/// An operation on a target, bounded in time by who implements it.
pub type Step<'a, T> = Pin<Box<dyn Future<Output = Result<T, TargetError>> + Send + 'a>>;

/// What a rotation needs from the outside.
pub trait Targets: Send + Sync {
    /// Joins the server of `job` with the account that changes the
    /// password, and checks that the change could be proved. An error says
    /// that nothing was changed.
    fn open<'a>(&'a self, job: &'a Job) -> Step<'a, Box<dyn Access + 'a>>;

    /// Whether the account of `job` opens with `password` on the same
    /// server, tried once. An error says that the server did not judge it.
    fn verify<'a>(&'a self, job: &'a Job, password: &'a SecretString) -> Step<'a, bool>;

    /// Whether the machine of `probe` opens its account with its
    /// certificate; nothing is run there. An error says that the machine
    /// did not judge it.
    fn admits<'a>(&'a self, probe: &'a Probe) -> Step<'a, bool>;
}

/// A server ready to change a password.
pub trait Access: Send {
    /// Sets `password`. After an error, it may be set or not.
    fn set<'a>(&'a mut self, password: &'a SecretString) -> Step<'a, ()>;
}

/// The account to change, and the means to do it. No `Debug`.
pub struct Job {
    /// Its sheet.
    pub sheet: Id,
    /// The account, as the core names it.
    pub account: String,
    /// The server and who changes the password there.
    pub means: Means,
}

/// The means of a [`Method`]. No `Debug`.
pub enum Means {
    /// The reset of `unicodePwd`.
    ActiveDirectory {
        /// The domain controller.
        server: Destination,
        /// Distinguished name of the account to change.
        dn: String,
        /// The account that resets it.
        bind: String,
        /// Its password.
        password: SecretString,
    },
    /// `chpasswd` over SSH.
    Linux {
        /// The machine.
        server: Destination,
        /// The account that may run it.
        user: String,
        /// A key drawn for this job, as an OpenSSH file.
        key: SecretBytes,
        /// Its certificate, which lets it run that command only.
        certificate: Vec<u8>,
    },
}

/// What an administrator does to the rotations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "kebab-case", deny_unknown_fields)]
pub enum RotationAction {
    /// Set how the password of a sheet is rotated.
    Set {
        /// Sheet.
        id: Id,
        /// How.
        rotation: Rotation,
    },
    /// No longer rotate it.
    Unset {
        /// Sheet.
        id: Id,
    },
    /// Do something as soon as possible.
    Order {
        /// Sheet.
        id: Id,
        /// What.
        order: Order,
    },
    /// One page of the rotations.
    Status {
        /// Last identifier of the page before.
        after: Option<Id>,
    },
}

/// What an administrator may order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Order {
    /// Change the password once no session uses it; try again both
    /// passwords of an incident.
    Rotate,
    /// The same, without waiting for the sessions.
    Force,
    /// Try the password in use, change nothing.
    Check,
}

impl Order {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rotate => "rotate",
            Self::Force => "force",
            Self::Check => "check",
        }
    }
}

/// One line of [`Vault::rotation_status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationLine {
    /// Sheet.
    pub id: Id,
    /// Its account and its method; none when it does not authenticate.
    pub sheet: Option<(String, String)>,
    /// Where it stands, from the sheet; none: nothing in progress.
    pub stage: Option<Stage>,
    /// Since when the password in use is in use.
    pub changed_at: String,
    /// At this age, in days.
    pub every_days: Option<i32>,
    /// After the last session.
    pub after_session: bool,
    /// Sessions that may be using the password.
    pub sessions: i64,
    /// An order not carried out yet.
    pub ordered: Option<String>,
    /// Failures in a row, and the code of the last one.
    pub failures: i32,
    /// Code of the last failure.
    pub last_code: Option<String>,
    /// No attempt before this date.
    pub not_before: String,
    /// A person saw the password in use: changed at this date.
    pub rotates_at: Option<String>,
}

/// The rotation side of [`Vault`].
#[derive(Default)]
pub(crate) struct Rotations {
    /// The sheet that [`Vault::run_rotations`] is working on.
    working: Mutex<Option<Id>>,
    /// Something may be due.
    pub(crate) wake: Notify,
    /// The work on a sheet ended.
    pub(crate) ended: Notify,
    /// When a core last ordered to change a sheet, for [`ORDER_PAUSE`].
    ordered: Mutex<HashMap<Id, Instant>>,
}

impl Rotations {
    /// Whether the target of `id` is being worked on. Set before the row of
    /// the sheet is locked, so whoever holds that lock may rely on it.
    pub(crate) fn works_on(&self, id: Id) -> bool {
        *self.working.lock().unwrap_or_else(PoisonError::into_inner) == Some(id)
    }

    /// Whether a core may order `id` now; if so, the order counts.
    fn may_order(&self, id: Id) -> bool {
        let mut ordered = self.ordered.lock().unwrap_or_else(PoisonError::into_inner);
        ordered.retain(|_, at| at.elapsed() < ORDER_PAUSE);
        if ordered.contains_key(&id) {
            return false;
        }
        ordered.insert(id, Instant::now());
        true
    }

    fn begin(&self, id: Id) -> Working<'_> {
        *self.working.lock().unwrap_or_else(PoisonError::into_inner) = Some(id);
        Working(self)
    }
}

/// Until it is dropped, a sheet is worked on.
struct Working<'a>(&'a Rotations);

impl Drop for Working<'_> {
    fn drop(&mut self) {
        *self
            .0
            .working
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
        self.0.ended.notify_waiters();
    }
}

/// The row of a sheet in `rotation`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts read from the row, one column each"
)]
struct Due {
    /// At the age planned.
    old: bool,
    /// Used since the last change, and to be changed after a session.
    used: bool,
    ordered: Option<String>,
    failures: i32,
    open_sessions: bool,
    /// A person saw the password in use, and their time is over.
    seen: bool,
    /// The same, and their time is not over.
    held: bool,
}

impl Due {
    /// Changed whatever uses it.
    fn is_forced(&self) -> bool {
        self.seen || self.ordered.as_deref() == Some("force")
    }

    /// Whether a change waits: for the sessions, or for the person who has
    /// just been shown the password.
    fn waits(&self) -> bool {
        (self.open_sessions || self.held) && !self.is_forced()
    }

    /// Why the password is to be changed now.
    fn reason(&self) -> Option<&'static str> {
        match self.ordered.as_deref() {
            Some("force") => Some("force"),
            _ if self.seen => Some("checkout"),
            _ if self.waits() => None,
            Some("rotate") => Some("order"),
            _ if self.old => Some("age"),
            _ if self.used => Some("session"),
            _ => None,
        }
    }
}

/// What to do on the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    /// Put this version into use.
    Change(u32),
    /// Find out which password is valid: this next version, or the one in
    /// use (the same one, if no change was under way).
    Settle(Change),
    /// Try the password in use.
    Try,
}

/// Work decided under the lock of the sheet.
struct Plan {
    act: Act,
    job: Job,
    current: SecretString,
    /// The next password; none if there is no change.
    next: Option<SecretString>,
    failures: i32,
}

/// What the target said of the passwords.
enum Verdict {
    /// It accepts the next one.
    Next,
    /// It accepts the one in use, not the next one.
    Current,
    /// It accepts neither.
    Neither,
    /// It did not say.
    Unknown(TargetError),
}

fn number(version: u32) -> u64 {
    version.into()
}

fn invalid(text: impl Into<String>) -> VaultError {
    VaultError::Invalid(text.into())
}

/// The value of a version, which is a text.
async fn text_of(
    conn: &mut PgConnection,
    keys: &Keyring,
    id: Id,
    version: (&Sheet, u32),
) -> Result<SecretString, VaultError> {
    let value = value_of(conn, keys, id, version).await?;
    // SECRET-EXPOSURE: copied to the type of what is sent to the target.
    #[expect(clippy::disallowed_methods)]
    std::str::from_utf8(value.expose_secret())
        .map(|text| SecretString::from(text.to_owned()))
        .map_err(|_| {
            invalid(format!(
                "mot de passe de la fiche {id} : pas un texte UTF-8"
            ))
        })
}

/// The sheet of a rotation account in use.
async fn rotation_account(
    conn: &mut PgConnection,
    keys: &Keyring,
    id: Id,
) -> Result<Sheet, VaultError> {
    let sheet = read_sheet(conn, keys, id).await?;
    if sheet.scope.kind != Kind::RotationAccount || sheet.disabled {
        return Err(invalid(format!(
            "la fiche {id} n'est pas celle d'un compte de rotation en service (type \
             rotation-account)"
        )));
    }
    Ok(sheet)
}

impl Job {
    /// The job of `sheet`, with the secrets it needs.
    async fn new(
        conn: &mut PgConnection,
        keys: &Keyring,
        id: Id,
        sheet: &Sheet,
        method: &Method,
    ) -> Result<Self, VaultError> {
        let means = match method {
            Method::ActiveDirectory { credential, dn } => {
                let account = rotation_account(conn, keys, *credential).await?;
                let password =
                    text_of(conn, keys, *credential, (&account, account.current_version)).await?;
                let server = account.scope.destinations.into_iter().next();
                Means::ActiveDirectory {
                    server: server.ok_or_else(|| altered(*credential))?,
                    dn: dn.clone(),
                    bind: account.scope.account,
                    password,
                }
            }
            Method::Linux { server, user } => {
                let refused = |e: String| VaultError::Certificate(e);
                let authority = ssh::in_use(conn, keys).await?;
                let key = ssh_keys::generate("rotation").map_err(|e| refused(e.to_string()))?;
                let public = ssh_keys::parse_public_line(&key.public)
                    .ok_or_else(|| refused("clé illisible".into()))?;
                let certificate =
                    target_cert::issue_rotation(&public, user, id.to_bytes(), now(), &authority)
                        .map_err(|e| refused(e.to_string()))?;
                Means::Linux {
                    server: server.clone(),
                    user: user.clone(),
                    key: key.private,
                    certificate,
                }
            }
        };
        Ok(Self {
            sheet: id,
            account: sheet.scope.account.clone(),
            means,
        })
    }
}

/// Notes that the session of `grant` uses the password of `sheet`.
pub(crate) async fn note_use(tx: &mut Tx<'_>, grant: &Grant, sheet: Id) -> Result<(), VaultError> {
    sqlx::query!("DELETE FROM secret_use WHERE ends_at < clock_timestamp()")
        .execute(&mut **tx)
        .await?;
    // It starts at the latest when the grant ends.
    let ends_at = grant
        .expires_at
        .saturating_add(grant.claims.max_session_secs.into())
        .saturating_add(SESSION_MARGIN_SECS);
    sqlx::query!(
        "INSERT INTO secret_use (jti, secret, ends_at)
         VALUES ($1::text::uuid, $2::text::uuid, to_timestamp($3::bigint::float8))",
        grant.jti.to_string(),
        sheet.to_string(),
        i64::try_from(ends_at).unwrap_or(i64::MAX)
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "UPDATE rotation SET used = true WHERE secret = $1::text::uuid AND NOT used",
        sheet.to_string()
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Notes that a new version of `sheet` is in use, and nothing in progress.
pub(crate) async fn in_use(conn: &mut PgConnection, sheet: Id) -> Result<(), VaultError> {
    sqlx::query!(
        "UPDATE rotation SET stage = NULL, changed_at = now(), used = false, ordered = NULL,
                failures = 0, not_before = now(), last_code = NULL, rotates_at = NULL
          WHERE secret = $1::text::uuid",
        sheet.to_string()
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// No more rotation for `sheet`.
pub(crate) async fn forget(conn: &mut PgConnection, sheet: Id) -> Result<(), VaultError> {
    sqlx::query!(
        "DELETE FROM rotation WHERE secret = $1::text::uuid",
        sheet.to_string()
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// What `rotation` says of `sheet`; none without a rotation.
async fn due(conn: &mut PgConnection, sheet: Id) -> Result<Option<Due>, VaultError> {
    Ok(sqlx::query_as!(
        Due,
        r#"SELECT ordered, failures, after_session AND used AS "used!",
                  coalesce(changed_at + make_interval(days => every_days) <= now(), false)
                      AS "old!",
                  EXISTS (SELECT FROM secret_use u
                           WHERE u.secret = r.secret AND u.ends_at > now()) AS "open_sessions!",
                  coalesce(rotates_at <= now(), false) AS "seen!",
                  coalesce(rotates_at > now(), false) AS "held!"
             FROM rotation r WHERE secret = $1::text::uuid"#,
        sheet.to_string()
    )
    .fetch_optional(conn)
    .await?)
}

/// Writes `sheet` and its stage. Returns the bytes stored.
async fn store(
    conn: &mut PgConnection,
    keys: &Keyring,
    id: Id,
    sheet: &Sheet,
) -> Result<Vec<u8>, VaultError> {
    let bytes = sheet.encode()?;
    update_sheet(&mut *conn, keys, id, &bytes).await?;
    sqlx::query!(
        "UPDATE rotation SET stage = $2 WHERE secret = $1::text::uuid",
        id.to_string(),
        sheet.change.map(|c| c.stage.as_str())
    )
    .execute(conn)
    .await?;
    Ok(bytes)
}

/// The next attempt, after `failures` in a row.
async fn postpone(
    conn: &mut PgConnection,
    id: Id,
    after: Duration,
    failures: i32,
    code: Option<&str>,
) -> Result<(), VaultError> {
    sqlx::query!(
        "UPDATE rotation SET failures = $2, last_code = $3,
                not_before = now() + make_interval(secs => $4::float8)
          WHERE secret = $1::text::uuid",
        id.to_string(),
        failures,
        code,
        after.as_secs_f64()
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// An order is carried out, or given up.
async fn clear_order(conn: &mut PgConnection, id: Id) -> Result<(), VaultError> {
    sqlx::query!(
        "UPDATE rotation SET ordered = NULL WHERE secret = $1::text::uuid",
        id.to_string()
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Draws version `version` and seals it; the sheet is to be stored.
async fn prepare(
    tx: &mut Tx<'_>,
    keys: &Keyring,
    id: Id,
    sheet: &mut Sheet,
    version: u32,
    rotation: &Rotation,
) -> Result<(), VaultError> {
    let drawn = password::draw(rotation)?;
    // SECRET-EXPOSURE: sealed at once, its copy erased.
    #[expect(clippy::disallowed_methods)]
    let value = SecretBytes::from(drawn.expose_secret().as_bytes().to_vec());
    insert_version(tx, keys, id, (sheet, version), &value).await?;
    sheet.change = Some(Change {
        stage: Stage::Prepared,
        version,
    });
    Ok(())
}

impl RotationOptions {
    fn wait(&self, failures: i32, in_doubt: bool) -> Duration {
        let waits: &[u32] = if in_doubt { &WAITS_IN_DOUBT } else { &WAITS };
        let rank = usize::try_from(failures.saturating_sub(1)).unwrap_or(0);
        self.retry * waits[rank.min(waits.len() - 1)]
    }
}

impl Vault {
    /// Whether a rotation is possible at all.
    pub(crate) fn rotation_options(&self) -> Result<RotationOptions, VaultError> {
        self.options.rotation.ok_or_else(|| {
            invalid("rotation éteinte sur ce coffre : section [vault.rotation] absente")
        })
    }

    // -------------------------------------------------------- administration

    /// Sets how the password of `id` is rotated. A next password already
    /// drawn, and not being sent, is drawn again under the new settings.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::Invalid`],
    /// [`VaultError::NotFound`], [`VaultError::Altered`],
    /// [`VaultError::Rotating`].
    pub async fn rotation_set(
        &self,
        by: Actor,
        id: Id,
        rotation: Rotation,
    ) -> Result<(), VaultError> {
        self.rotation_options()?;
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let mut sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        if sheet.disabled {
            return Err(invalid(format!("fiche {id} désactivée")));
        }
        let method = rotation.method.name();
        let (every_days, after_session) =
            (rotation.every_days.map(i32::from), rotation.after_session);
        sheet.scope.settings.rotation = Some(rotation.clone());
        sheet.scope.check()?;
        // Read once, so that an administrator learns of a mistake now.
        Job::new(&mut tx, keys, id, &sheet, &rotation.method).await?;
        let mut records = Vec::new();
        match sheet.change {
            None => {}
            Some(Change {
                stage: Stage::Prepared,
                version,
            }) => {
                let version = version.saturating_add(1);
                prepare(&mut tx, keys, id, &mut sheet, version, &rotation).await?;
            }
            Some(_) => return Err(unfinished(id)),
        }
        sqlx::query!(
            "INSERT INTO rotation (secret, every_days, after_session, changed_at, used)
             VALUES ($1::text::uuid, $2, $3,
                     (SELECT created_at FROM secret_version
                       WHERE secret = $1::text::uuid AND version = $4),
                     EXISTS (SELECT FROM secret_use WHERE secret = $1::text::uuid))
             ON CONFLICT (secret) DO UPDATE
                SET every_days = excluded.every_days, after_session = excluded.after_session",
            id.to_string(),
            every_days,
            after_session,
            i32::try_from(sheet.current_version).unwrap_or(i32::MAX)
        )
        .execute(&mut *tx)
        .await?;
        let bytes = store(&mut tx, keys, id, &sheet).await?;
        records.push(
            sheet_record(EventKind::VaultRotationSet, by, id, &sheet, &bytes)
                .text(field::METHOD, method),
        );
        if let Some(change) = sheet.change {
            records.push(
                sheet_record(EventKind::SecretRotationPrepared, by, id, &sheet, &bytes)
                    .u64(field::NEXT_VERSION, number(change.version))
                    .text(field::REASON, "settings"),
            );
        }
        self.journal
            .commit(tx, signer(guard.as_ref()), records)
            .await?;
        self.rotations.wake.notify_one();
        Ok(())
    }

    /// Stops rotating the password of `id`.
    ///
    /// # Errors
    ///
    /// As [`Vault::rotation_set`]; refused while a change is not concluded.
    pub async fn rotation_unset(&self, by: Actor, id: Id) -> Result<(), VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let mut sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        if sheet.change.is_some() {
            return Err(unfinished(id));
        }
        if sheet.scope.settings.checkout.is_some() || checkout::is_shown(&mut tx, id).await? {
            return Err(invalid(format!(
                "le mot de passe de la fiche {id} peut être consulté, ou l'a été : il doit \
                 pouvoir changer (ostena vault checkout forbid {id})"
            )));
        }
        if sheet.scope.settings.rotation.take().is_none() {
            return Err(invalid(format!("fiche {id} sans rotation")));
        }
        let bytes = store(&mut tx, keys, id, &sheet).await?;
        forget(&mut tx, id).await?;
        let record = sheet_record(EventKind::VaultRotationSet, by, id, &sheet, &bytes)
            .text(field::METHOD, "none");
        self.journal
            .commit(tx, signer(guard.as_ref()), vec![record])
            .await?;
        Ok(())
    }

    /// Orders a rotation or a check of `id`, done in the background.
    ///
    /// # Errors
    ///
    /// As [`Vault::rotation_set`].
    pub async fn rotation_order(&self, by: Actor, id: Id, order: Order) -> Result<(), VaultError> {
        self.rotation_options()?;
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let row = lock_row(&mut tx, id).await?;
        let sheet = authentic(keys, id, &row)?;
        if sheet.disabled || sheet.scope.settings.rotation.is_none() {
            return Err(invalid(format!(
                "fiche {id} désactivée ou sans rotation : ostena vault rotation set"
            )));
        }
        let found = sqlx::query!(
            "UPDATE rotation SET ordered = $2, not_before = now() WHERE secret = $1::text::uuid",
            id.to_string(),
            order.as_str()
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if found == 0 {
            return Err(altered(id));
        }
        let bytes = sheet.encode()?;
        let record = sheet_record(EventKind::VaultRotationOrdered, by, id, &sheet, &bytes)
            .text(field::REASON, order.as_str());
        self.journal
            .commit(tx, signer(guard.as_ref()), vec![record])
            .await?;
        self.rotations.wake.notify_one();
        Ok(())
    }

    /// Orders, for a core, to change the passwords of `accounts` once no
    /// session uses them (ADR-0059). A core may lie: an order never forces a
    /// session, never touches an incident, and counts once per
    /// [`ORDER_PAUSE`], so that it cannot lock an account.
    ///
    /// # Errors
    ///
    /// [`VaultError::Database`], [`VaultError::Journal`].
    pub(crate) async fn order_changes(
        &self,
        keys: &Keyring,
        by: Actor,
        accounts: &[AccountRef],
    ) -> Result<Vec<ChangeOutcome>, VaultError> {
        let mut outcomes = Vec::with_capacity(accounts.len());
        for account in accounts {
            outcomes.push(self.order_change(keys, by, account).await?);
        }
        if outcomes.contains(&ChangeOutcome::Ordered) {
            self.rotations.wake.notify_one();
        }
        Ok(outcomes)
    }

    async fn order_change(
        &self,
        keys: &Keyring,
        by: Actor,
        account: &AccountRef,
    ) -> Result<ChangeOutcome, VaultError> {
        let mut tx = self.pool.begin().await?;
        let found = covering(
            &mut tx,
            keys,
            Kind::Password,
            account.resource,
            &account.account,
        )
        .await;
        let id = match found {
            Ok((id, _)) => id,
            Err(VaultError::NoSecret) => {
                return match covering(
                    &mut tx,
                    keys,
                    Kind::SshCertificate,
                    account.resource,
                    &account.account,
                )
                .await
                {
                    Ok(_) => Ok(ChangeOutcome::NoRotation),
                    Err(VaultError::NoSecret) => Ok(ChangeOutcome::Absent),
                    Err(VaultError::Altered(_)) => Ok(ChangeOutcome::Blocked),
                    Err(e) => Err(e),
                };
            }
            Err(VaultError::Altered(_)) => return Ok(ChangeOutcome::Blocked),
            Err(e) => return Err(e),
        };
        // Locked for writing, in a transaction of its own: two orders of the
        // same sheet would wait for each other otherwise.
        drop(tx);
        let mut tx = self.pool.begin().await?;
        let sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        if sheet.disabled
            || sheet.scope.settings.rotation.is_none()
            || self.options.rotation.is_none()
        {
            return Ok(ChangeOutcome::NoRotation);
        }
        match sheet.change.map(|c| c.stage) {
            Some(Stage::Incident) => return Ok(ChangeOutcome::Blocked),
            Some(Stage::Applying) => return Ok(ChangeOutcome::Underway),
            Some(Stage::Prepared) | None => {}
        }
        // Seen by someone, it already changes at its time.
        let wanted = sqlx::query_scalar!(
            r#"SELECT (ordered IS NULL OR failures > 0) AND rotates_at IS NULL
                      AND (failures > 0 OR changed_at < now() - make_interval(secs => $2))
                      AS "wanted!"
                 FROM rotation WHERE secret = $1::text::uuid"#,
            id.to_string(),
            ORDER_PAUSE.as_secs_f64()
        )
        .fetch_optional(&mut *tx)
        .await?;
        match wanted {
            None => return Ok(ChangeOutcome::Blocked),
            Some(true) if self.rotations.may_order(id) => {}
            Some(_) => return Ok(ChangeOutcome::Underway),
        }
        sqlx::query!(
            "UPDATE rotation SET ordered = $2, not_before = now() WHERE secret = $1::text::uuid",
            id.to_string(),
            Order::Rotate.as_str()
        )
        .execute(&mut *tx)
        .await?;
        let bytes = sheet.encode()?;
        let record = sheet_record(EventKind::VaultRotationOrdered, by, id, &sheet, &bytes)
            .text(field::REASON, Order::Rotate.as_str());
        self.journal
            .commit(tx, signer(Some(keys)), vec![record])
            .await?;
        Ok(ChangeOutcome::Ordered)
    }

    /// At most 100 rotations after the sheet `after`.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::Database`].
    pub async fn rotation_status(
        &self,
        after: Option<Id>,
    ) -> Result<Vec<RotationLine>, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let rows = sqlx::query!(
            r#"SELECT r.secret::text AS "id!", r.every_days, r.after_session, r.ordered,
                      r.failures, r.last_code,
                      to_char(r.changed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
                          AS "changed_at!",
                      to_char(r.not_before AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
                          AS "not_before!",
                      to_char(r.rotates_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
                          AS "rotates_at",
                      (SELECT count(*) FROM secret_use u
                        WHERE u.secret = r.secret AND u.ends_at > now()) AS "sessions!"
                 FROM rotation r
                WHERE $1::text IS NULL OR r.secret > $1::text::uuid
                ORDER BY r.secret LIMIT $2"#,
            after.map(|id| id.to_string()),
            PAGE
        )
        .fetch_all(&self.pool)
        .await?;
        let mut conn = self.pool.acquire().await?;
        let mut lines = Vec::with_capacity(rows.len());
        for row in rows {
            let id = row_id(&row.id)?;
            let sheet = match read_sheet(&mut conn, keys, id).await {
                Ok(sheet) => Some(sheet),
                Err(VaultError::Altered(_)) => None,
                Err(e) => return Err(e),
            };
            lines.push(RotationLine {
                id,
                stage: sheet.as_ref().and_then(|s| s.change).map(|c| c.stage),
                sheet: sheet.and_then(|s| {
                    let method = s.scope.settings.rotation?.method.name().to_owned();
                    Some((s.scope.account, method))
                }),
                changed_at: row.changed_at,
                every_days: row.every_days,
                after_session: row.after_session,
                sessions: row.sessions,
                ordered: row.ordered,
                failures: row.failures,
                last_code: row.last_code,
                not_before: row.not_before,
                rotates_at: row.rotates_at,
            });
        }
        Ok(lines)
    }

    /// The core says that the sessions of these grants ended.
    pub(crate) async fn sessions_ended(&self, grants: &[Id]) -> Result<(), VaultError> {
        let grants: Vec<String> = grants.iter().map(Id::to_string).collect();
        let ended = sqlx::query!(
            "DELETE FROM secret_use WHERE jti IN (SELECT g::uuid FROM unnest($1::text[]) g)",
            &grants
        )
        .execute(&self.pool)
        .await?
        .rows_affected();
        if ended > 0 {
            self.rotations.wake.notify_one();
        }
        Ok(())
    }

    // ------------------------------------------------------------ the work

    /// Rotates what is due, one sheet at a time, forever; destroys the
    /// former versions once their delay is over.
    pub async fn run_rotations(&self, targets: &dyn Targets) {
        let mut cleaned: Option<Instant> = None;
        // One failure that lasts is logged once.
        let mut last = None;
        loop {
            let mut result = self.rotate_due(targets).await;
            if result.is_ok() && cleaned.is_none_or(|at| at.elapsed() >= CLEANING) {
                result = self.destroy_former_versions().await.map(|_| ());
                cleaned = Some(Instant::now());
            }
            let failed = result.err().filter(|e| *e != VaultError::Sealed);
            let code = failed.as_ref().map(VaultError::code);
            if let Some(e) = failed.as_ref().filter(|_| last != code) {
                tracing::error!(event = "vault.rotation_error", code, "{e}");
            }
            last = code;
            let wait = match self.next_try().await {
                Ok(Some(wait)) if last.is_none() => wait.min(LOOK),
                _ => LOOK,
            };
            let _ = tokio::time::timeout(wait, self.rotations.wake.notified()).await;
        }
    }

    /// Does what is due now.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::Database`],
    /// [`VaultError::Journal`]: the work goes on from its last stage at the
    /// next call. What a target refuses is recorded, and is no error.
    pub async fn rotate_due(&self, targets: &dyn Targets) -> Result<(), VaultError> {
        let options = self.rotation_options()?;
        while let Some(id) = self.next_due().await? {
            let working = self.rotations.begin(id);
            let result = self.work(id, targets, &options).await;
            drop(working);
            result?;
        }
        Ok(())
    }

    /// The next sheet to work on. The database only suggests it: what to do
    /// is read in the sheet.
    async fn next_due(&self) -> Result<Option<Id>, VaultError> {
        if self.keys.read().await.is_none() {
            return Err(VaultError::Sealed);
        }
        sqlx::query_scalar!(
            r#"SELECT r.secret::text AS "id!" FROM rotation r
                WHERE r.not_before <= now()
                  AND (r.ordered IN ('force', 'check')
                       OR r.stage = 'applying'
                       OR (r.stage = 'incident' AND r.ordered IS NOT NULL)
                       OR (r.stage IS DISTINCT FROM 'incident' AND r.rotates_at <= now())
                       OR (r.stage IS DISTINCT FROM 'incident'
                           AND r.rotates_at IS NULL
                           AND (r.stage = 'prepared'
                                OR r.ordered IS NOT NULL
                                OR r.changed_at + make_interval(days => r.every_days) <= now()
                                OR (r.after_session AND r.used))
                           AND NOT EXISTS (SELECT FROM secret_use u
                                            WHERE u.secret = r.secret AND u.ends_at > now())))
                ORDER BY r.not_before LIMIT 1"#
        )
        .fetch_optional(&self.pool)
        .await?
        .map(|id| row_id(&id))
        .transpose()
    }

    /// How long until the next attempt of a change not concluded.
    async fn next_try(&self) -> Result<Option<Duration>, VaultError> {
        let secs = sqlx::query_scalar!(
            r#"SELECT extract(epoch FROM min(at) - now())::float8 AS "secs"
                 FROM (SELECT not_before AS at FROM rotation
                        WHERE stage IN ('prepared', 'applying') OR ordered IS NOT NULL
                       UNION ALL SELECT greatest(rotates_at, not_before) FROM rotation
                        WHERE rotates_at IS NOT NULL) t
                WHERE at > now()"#
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(secs.map(|s| Duration::try_from_secs_f64(s).unwrap_or(LOOK) + SOON))
    }

    /// One round on `id`.
    async fn work(
        &self,
        id: Id,
        targets: &dyn Targets,
        options: &RotationOptions,
    ) -> Result<(), VaultError> {
        let plan = match self.plan(id).await {
            Ok(Some(plan)) => plan,
            Ok(None) => return Ok(()),
            // The fault of this sheet: the others go on.
            Err(
                e @ (VaultError::Altered(_)
                | VaultError::Invalid(_)
                | VaultError::NotFound(_)
                | VaultError::Certificate(_)
                | VaultError::Crypto(_)),
            ) => return self.not_planned(id, options, e).await,
            Err(e) => return Err(e),
        };
        match plan.act {
            Act::Try => {
                let verdict = match targets.verify(&plan.job, &plan.current).await {
                    Ok(true) => Verdict::Current,
                    Ok(false) => Verdict::Neither,
                    Err(e) => Verdict::Unknown(e),
                };
                self.conclude(id, options, &plan, None, verdict, None).await
            }
            Act::Settle(change) => {
                let verdict = settle(targets, &plan).await;
                self.conclude(id, options, &plan, Some(change), verdict, None)
                    .await
            }
            Act::Change(version) => {
                let mut access = match targets.open(&plan.job).await {
                    Ok(access) => access,
                    // Nothing was sent: the password in use is not in doubt.
                    Err(e) => {
                        let prepared = Change {
                            stage: Stage::Prepared,
                            version,
                        };
                        return self
                            .failed(id, options, plan.failures, Some(prepared), &e)
                            .await;
                    }
                };
                let Some(change) = self.begin_change(id, options, version).await? else {
                    return Ok(());
                };
                let next = plan.next.as_ref().ok_or_else(|| altered(id))?;
                // Whatever it answers, the proof decides.
                let sent = access.set(next).await;
                drop(access);
                let verdict = settle(targets, &plan).await;
                self.conclude(id, options, &plan, Some(change), verdict, sent.err())
                    .await
            }
        }
    }

    /// Decides what to do on `id`, and draws the next password if one is
    /// needed; none when nothing is due any more.
    async fn plan(&self, id: Id) -> Result<Option<Plan>, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let mut sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        let Some(due) = due(&mut tx, id).await? else {
            return Ok(None);
        };
        let rotation = match &sheet.scope.settings.rotation {
            Some(rotation) if !sheet.disabled => rotation.clone(),
            _ => return Err(altered(id)),
        };
        let act = match sheet.change {
            Some(change) if change.stage == Stage::Prepared => {
                if due.ordered.as_deref() == Some("check") {
                    // The one in use, then the next one: a request believed
                    // lost may have arrived.
                    Act::Settle(change)
                } else if due.waits() {
                    return Ok(None);
                } else {
                    Act::Change(change.version)
                }
            }
            Some(change) if change.stage == Stage::Incident && due.ordered.is_none() => {
                // The copy of the stage was wrong.
                store(&mut tx, keys, id, &sheet).await?;
                tx.commit().await?;
                return Ok(None);
            }
            Some(change) => Act::Settle(change),
            None if due.ordered.as_deref() == Some("check") => Act::Try,
            None if due.reason().is_some() => Act::Change(sheet.last_version().saturating_add(1)),
            None => {
                store(&mut tx, keys, id, &sheet).await?;
                tx.commit().await?;
                return Ok(None);
            }
        };
        let job = Job::new(&mut tx, keys, id, &sheet, &rotation.method).await?;
        let current = text_of(&mut tx, keys, id, (&sheet, sheet.current_version)).await?;
        if let (Act::Change(version), None) = (act, sheet.change) {
            prepare(&mut tx, keys, id, &mut sheet, version, &rotation).await?;
            let bytes = store(&mut tx, keys, id, &sheet).await?;
            let record = sheet_record(
                EventKind::SecretRotationPrepared,
                Actor::Service,
                id,
                &sheet,
                &bytes,
            )
            .u64(field::NEXT_VERSION, number(version))
            .text(field::REASON, due.reason().unwrap_or_default());
            let next = text_of(&mut tx, keys, id, (&sheet, version)).await?;
            self.journal
                .commit(tx, signer(guard.as_ref()), vec![record])
                .await?;
            return Ok(Some(Plan {
                act,
                job,
                current,
                next: Some(next),
                failures: due.failures,
            }));
        }
        let next = match act {
            Act::Change(version) => Some(version),
            Act::Settle(change) => Some(change.version).filter(|v| *v != sheet.current_version),
            Act::Try => None,
        };
        let next = match next {
            Some(version) => Some(text_of(&mut tx, keys, id, (&sheet, version)).await?),
            None => None,
        };
        Ok(Some(Plan {
            act,
            job,
            current,
            next,
            failures: due.failures,
        }))
    }

    /// Commits that version `version` is about to be sent; none if it no
    /// longer is to be.
    async fn begin_change(
        &self,
        id: Id,
        options: &RotationOptions,
        version: u32,
    ) -> Result<Option<Change>, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let mut sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        let Some(due) = due(&mut tx, id).await? else {
            return Ok(None);
        };
        let prepared = Change {
            stage: Stage::Prepared,
            version,
        };
        if sheet.disabled
            || sheet.change != Some(prepared)
            // A session began since, or the password was shown: after it.
            || due.waits()
        {
            return Ok(None);
        }
        let change = Change {
            stage: Stage::Applying,
            version,
        };
        sheet.change = Some(change);
        let bytes = store(&mut tx, keys, id, &sheet).await?;
        // If the vault stops here: time for a request on its way to arrive,
        // and no password tried at every start.
        postpone(&mut tx, id, options.retry, due.failures, None).await?;
        let record = sheet_record(
            EventKind::SecretRotationStarted,
            Actor::Service,
            id,
            &sheet,
            &bytes,
        )
        .u64(field::NEXT_VERSION, number(version));
        self.journal
            .commit(tx, signer(guard.as_ref()), vec![record])
            .await?;
        Ok(Some(change))
    }

    /// Writes what the target said. `change` is the one the sheet must
    /// still hold.
    async fn conclude(
        &self,
        id: Id,
        options: &RotationOptions,
        plan: &Plan,
        change: Option<Change>,
        verdict: Verdict,
        sent: Option<TargetError>,
    ) -> Result<(), VaultError> {
        let refused = || {
            TargetError::from(VaultError::Target(
                "elle garde l'ancien mot de passe".into(),
            ))
        };
        // Without a next password, there is none to put into use.
        match (verdict, change.filter(|_| plan.next.is_some())) {
            (Verdict::Unknown(e), _) => self.failed(id, options, plan.failures, change, &e).await,
            // Only a check: the next one waits as before.
            (Verdict::Current, Some(c)) if c.stage == Stage::Prepared => {
                self.end(id, change, EventKind::SecretRotationChecked, |_| {})
                    .await
            }
            (Verdict::Current | Verdict::Next, None) => {
                self.end(id, change, EventKind::SecretRotationChecked, |sheet| {
                    sheet.change = None;
                })
                .await
            }
            (Verdict::Next, Some(c)) => {
                self.end(id, change, EventKind::SecretRotated, |sheet| {
                    sheet.current_version = c.version;
                    sheet.change = None;
                })
                .await
            }
            // Sent again later: the request may still arrive.
            (Verdict::Current, Some(c)) => {
                let prepared = Change {
                    stage: Stage::Prepared,
                    ..c
                };
                self.move_to(id, change, prepared).await?;
                let e = sent.unwrap_or_else(refused);
                self.failed(id, options, plan.failures, Some(prepared), &e)
                    .await
            }
            (Verdict::Neither, _) => self.incident(id, change).await,
        }
    }

    /// Ends a round that found the valid password.
    async fn end(
        &self,
        id: Id,
        change: Option<Change>,
        kind: EventKind,
        apply: impl FnOnce(&mut Sheet) + Send,
    ) -> Result<(), VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let mut sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        if sheet.change != change {
            return Ok(());
        }
        let before = sheet.current_version;
        apply(&mut sheet);
        let bytes = store(&mut tx, keys, id, &sheet).await?;
        if sheet.current_version == before {
            postpone(&mut tx, id, Duration::ZERO, 0, None).await?;
            clear_order(&mut tx, id).await?;
        } else {
            in_use(&mut tx, id).await?;
        }
        let record = sheet_record(kind, Actor::Service, id, &sheet, &bytes);
        self.journal
            .commit(tx, signer(guard.as_ref()), vec![record])
            .await?;
        tracing::info!(
            event = "vault.rotation_done",
            sheet = %id,
            version = sheet.current_version,
            changed = sheet.current_version != before,
        );
        Ok(())
    }

    /// Changes the stage of a change.
    async fn move_to(&self, id: Id, change: Option<Change>, to: Change) -> Result<(), VaultError> {
        if change == Some(to) {
            return Ok(());
        }
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let mut sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        if sheet.change == change {
            sheet.change = Some(to);
            store(&mut tx, keys, id, &sheet).await?;
            tx.commit().await?;
        }
        Ok(())
    }

    /// Records a round that did not conclude, and when the next one is.
    /// `at` is where the change stands, if there is one.
    async fn failed(
        &self,
        id: Id,
        options: &RotationOptions,
        failures: i32,
        at: Option<Change>,
        e: &TargetError,
    ) -> Result<(), VaultError> {
        let failures = failures.saturating_add(1);
        let wait = options.wait(failures, at.is_some_and(|c| c.stage == Stage::Applying));
        let stage = at.map_or("none", |c| c.stage.as_str());
        tracing::warn!(
            event = "vault.rotation_failed",
            sheet = %id,
            stage,
            code = %e.code,
            retry_secs = wait.as_secs(),
            "{}",
            e.text
        );
        let guard = self.keys.read().await;
        let mut tx = self.pool.begin().await?;
        postpone(&mut tx, id, wait, failures, Some(&e.code)).await?;
        // Neither a check nor a second look at an incident goes on by
        // itself.
        sqlx::query!(
            "UPDATE rotation SET ordered = NULL
              WHERE secret = $1::text::uuid AND (ordered = 'check' OR stage = 'incident')",
            id.to_string()
        )
        .execute(&mut *tx)
        .await?;
        let record = event(
            EventKind::SecretRotationFailed,
            Actor::Service,
            Outcome::Failure,
        )
        .uuid(field::SHEET_ID, id.to_bytes())
        .text(field::REASON, stage)
        .text(field::CODE, e.code.clone());
        let record = match at {
            Some(change) => record.u64(field::NEXT_VERSION, number(change.version)),
            None => record,
        };
        self.journal
            .commit_protective(tx, signer(guard.as_ref()), record)
            .await
    }

    /// A round that did not begin.
    async fn not_planned(
        &self,
        id: Id,
        options: &RotationOptions,
        e: VaultError,
    ) -> Result<(), VaultError> {
        let failures = sqlx::query_scalar!(
            "SELECT failures FROM rotation WHERE secret = $1::text::uuid",
            id.to_string()
        )
        .fetch_optional(&self.pool)
        .await?;
        let e = TargetError::from(e);
        self.failed(id, options, failures.unwrap_or(0), None, &e)
            .await
    }

    /// The target refuses every password kept: nothing more is released nor
    /// tried.
    async fn incident(&self, id: Id, change: Option<Change>) -> Result<(), VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let mut sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        if sheet.change != change {
            return Ok(());
        }
        sheet.change = Some(Change {
            stage: Stage::Incident,
            version: sheet.last_version(),
        });
        store(&mut tx, keys, id, &sheet).await?;
        clear_order(&mut tx, id).await?;
        tracing::error!(
            event = "vault.rotation_incident",
            sheet = %id,
            account = %sheet.scope.account,
            version = sheet.current_version,
            next_version = sheet.last_version(),
            "la cible refuse les mots de passe du coffre : plus de libération ni de tentative \
             avant l'action d'un administrateur"
        );
        let record = event(
            EventKind::SecretRotationIncident,
            Actor::Service,
            Outcome::Failure,
        )
        .uuid(field::SHEET_ID, id.to_bytes())
        .text(field::ACCOUNT, sheet.scope.account.clone())
        .u64(field::SHEET_VERSION, number(sheet.current_version))
        .u64(field::NEXT_VERSION, number(sheet.last_version()));
        self.journal
            .commit_protective(tx, signer(guard.as_ref()), record)
            .await
    }

    // --------------------------------------------------------- former versions

    /// Destroys the versions out of use for longer than
    /// [`RotationOptions::keep`]. Never the one in use, nor anything while a
    /// change is not concluded. Returns how many.
    ///
    /// # Errors
    ///
    /// As [`Vault::rotate_due`].
    pub async fn destroy_former_versions(&self) -> Result<u64, VaultError> {
        let keep = self.rotation_options()?.keep.as_secs_f64();
        let mut destroyed = 0;
        let mut after: Option<Id> = None;
        loop {
            let next = sqlx::query_scalar!(
                r#"SELECT v.secret::text AS "id!" FROM secret_version v
                    WHERE ($1::text IS NULL OR v.secret > $1::text::uuid)
                      AND EXISTS (SELECT FROM secret_version n
                                   WHERE n.secret = v.secret AND n.version > v.version
                                     AND n.created_at < now() - make_interval(secs => $2::float8))
                      AND NOT EXISTS (SELECT FROM rotation r
                                       WHERE r.secret = v.secret
                                         AND (r.stage IS NOT NULL OR r.changed_at
                                              >= now() - make_interval(secs => $2::float8)))
                    ORDER BY v.secret LIMIT 1"#,
                after.map(|id| id.to_string()),
                keep
            )
            .fetch_optional(&self.pool)
            .await?;
            let Some(next) = next else {
                return Ok(destroyed);
            };
            let id = row_id(&next)?;
            after = Some(id);
            match self.destroy_versions_of(id, keep).await {
                Ok(count) => destroyed += count,
                Err(e @ VaultError::Altered(_)) => {
                    tracing::error!(event = "vault.cleaning_refused", code = e.code(), "{e}");
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn destroy_versions_of(&self, id: Id, keep: f64) -> Result<u64, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let row = lock_row(&mut tx, id).await?;
        let sheet = authentic(keys, id, &row)?;
        if sheet.change.is_some() {
            return Ok(0);
        }
        // The last valid one opens, before any other goes.
        drop(value_of(&mut tx, keys, id, (&sheet, sheet.current_version)).await?);
        let count = sqlx::query!(
            "DELETE FROM secret_version v
              WHERE v.secret = $1::text::uuid AND v.version < $2
                AND EXISTS (SELECT FROM secret_version n
                             WHERE n.secret = v.secret AND n.version > v.version
                               AND n.version <= $2
                               AND n.created_at < now() - make_interval(secs => $3::float8))",
            id.to_string(),
            i32::try_from(sheet.current_version).map_err(|_| altered(id))?,
            keep
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if count == 0 {
            return Ok(0);
        }
        let record = sheet_record(
            EventKind::SecretVersionsDestroyed,
            Actor::Service,
            id,
            &sheet,
            &sheet.encode()?,
        )
        .u64(field::VERSIONS, count);
        self.journal
            .commit(tx, signer(guard.as_ref()), vec![record])
            .await?;
        Ok(count)
    }
}

fn unfinished(id: Id) -> VaultError {
    invalid(format!(
        "une rotation de la fiche {id} n'est pas terminée : ostena vault rotation run {id}, ou \
         donnez le mot de passe valide avec ostena vault secret new-version"
    ))
}

/// Tries the next password, then the one in use.
async fn settle(targets: &dyn Targets, plan: &Plan) -> Verdict {
    if let Some(next) = &plan.next {
        match targets.verify(&plan.job, next).await {
            Ok(true) => return Verdict::Next,
            Ok(false) => {}
            Err(e) => return Verdict::Unknown(e),
        }
    }
    match targets.verify(&plan.job, &plan.current).await {
        Ok(true) => Verdict::Current,
        Ok(false) => Verdict::Neither,
        Err(e) => Verdict::Unknown(e),
    }
}
