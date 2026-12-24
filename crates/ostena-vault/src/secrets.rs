//! The secrets (ADR-0038, sections 5 and 8): one sheet each, and versions.
//!
//! A sheet is read only through [`authentic`]: its tag is checked under the
//! master key that made it before anything in it is believed. A version is
//! bound to its sheet, its number and its type. What a database
//! administrator changes by hand is refused (`VLT-E009`), never repaired.
//! A **whole** former state put back (a restored backup) is authentic: it
//! is not detected here (ADR-0038, section 14).
//!
//! No public function returns the value of a secret. [`Vault::check`] opens
//! each version and drops it at once; [`crate::release`] encrypts it for one
//! agent.

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::secret::SecretBytes;
use ostena_crypto::vault::{Binding, Kid, MAX_SECRET, kid};
use serde::{Deserialize, Serialize};

use crate::db::is_duplicate;
use crate::error::VaultError;
use crate::id::Id;
use crate::journal::{Actor, done, event};
use crate::sheet::{Kind, Scope, Sheet, Stage};
use crate::vault::{Keyring, Vault, hex, signer};

/// Most sheets of one page of [`Vault::list`].
pub const PAGE: i64 = 100;
/// Most versions shown by [`Vault::show`], and altered sheets named by
/// [`Vault::check`].
const SHOWN: i64 = 100;
/// What is said of a value given for an SSH certificate.
const NO_VALUE: &str = "une fiche ssh-certificate n'a pas de secret : le coffre émet un \
                        certificat à chaque session";

/// One line of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    /// Identifier of the sheet.
    pub id: Id,
    /// Its content; none when it does not authenticate.
    pub sheet: Option<SummarySheet>,
}

/// The part of a sheet shown in a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SummarySheet {
    /// Type of the secret.
    pub kind: Kind,
    /// The account.
    pub account: String,
    /// Shown to the administrator.
    pub label: String,
    /// Version in use.
    pub current_version: u32,
    /// No longer usable.
    pub disabled: bool,
}

/// One version, without its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionInfo {
    /// Number.
    pub version: i32,
    /// Date of writing (not authenticated).
    pub created_at: String,
    /// Master key that protects it.
    pub master_key: String,
}

/// A sheet and its versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Details {
    /// Identifier of the sheet.
    pub id: Id,
    /// The sheet.
    pub sheet: Sheet,
    /// Its last versions, newest first.
    pub versions: Vec<VersionInfo>,
}

/// Result of [`Vault::check`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checked {
    /// Sheets read.
    pub secrets: u64,
    /// Versions opened.
    pub versions: u64,
    /// Sheets altered, or with an altered or missing version.
    pub altered: u64,
    /// The first of them.
    pub first_altered: Vec<Id>,
}

/// A row of `secret`.
pub(crate) struct Row {
    id: String,
    sheet: Vec<u8>,
    kid: Vec<u8>,
    tag: Vec<u8>,
}

pub(crate) fn altered(id: Id) -> VaultError {
    VaultError::Altered(format!("fiche {id}"))
}

pub(crate) fn row_id(id: &str) -> Result<Id, VaultError> {
    Id::parse(id).ok_or_else(|| VaultError::Database(format!("identifiant de fiche « {id} »")))
}

/// The sheet of `row`, once authenticated.
pub(crate) fn authentic(keys: &Keyring, id: Id, row: &Row) -> Result<Sheet, VaultError> {
    let kid: Kid = row.kid.as_slice().try_into().map_err(|_| altered(id))?;
    keys.get(kid)
        .filter(|k| k.verify_tag(keys.vault, id.to_bytes(), &row.sheet, &row.tag))
        .and_then(|_| Sheet::decode(&row.sheet))
        .ok_or_else(|| altered(id))
}

fn binding(keys: &Keyring, id: Id, sheet: &Sheet, version: u32) -> Binding {
    Binding {
        vault: keys.vault,
        secret: id.to_bytes(),
        version,
        kind: sheet.scope.kind as u8,
    }
}

fn number(version: u32) -> Result<i32, VaultError> {
    i32::try_from(version).map_err(|_| VaultError::Invalid("trop de versions".into()))
}

/// Encrypts and writes version `version` of `sheet`.
pub(crate) async fn insert_version(
    conn: &mut sqlx::PgConnection,
    keys: &Keyring,
    id: Id,
    (sheet, version): (&Sheet, u32),
    value: &SecretBytes,
) -> Result<(), VaultError> {
    let sealed = keys
        .active
        .seal(value, &binding(keys, id, sheet, version))
        .map_err(|e| match e {
            ostena_crypto::CryptoError::Encrypt => {
                VaultError::Invalid(format!("secret vide ou de plus de {MAX_SECRET} octets"))
            }
            e => e.into(),
        })?;
    sqlx::query!(
        "INSERT INTO secret_version (secret, version, kid, sealed)
         VALUES ($1::text::uuid, $2, $3, $4)",
        id.to_string(),
        number(version)?,
        &keys.active.kid()[..],
        sealed
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// Writes `sheet` over the stored one, with its tag under the active key.
pub(crate) async fn update_sheet(
    conn: &mut sqlx::PgConnection,
    keys: &Keyring,
    id: Id,
    bytes: &[u8],
) -> Result<(), VaultError> {
    sqlx::query!(
        "UPDATE secret SET sheet = $2, kid = $3, tag = $4 WHERE id = $1::text::uuid",
        id.to_string(),
        bytes,
        &keys.active.kid()[..],
        &keys.active.tag(keys.vault, id.to_bytes(), bytes)[..]
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// The row of `id`, locked until the end of the transaction.
pub(crate) async fn lock_row(conn: &mut sqlx::PgConnection, id: Id) -> Result<Row, VaultError> {
    sqlx::query_as!(
        Row,
        r#"SELECT id::text AS "id!", sheet, kid, tag FROM secret
            WHERE id = $1::text::uuid FOR UPDATE"#,
        id.to_string()
    )
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| VaultError::NotFound(id.to_string()))
}

/// The sheet of `id` as it is, not locked.
pub(crate) async fn read_sheet(
    conn: &mut sqlx::PgConnection,
    keys: &Keyring,
    id: Id,
) -> Result<Sheet, VaultError> {
    let row = sqlx::query_as!(
        Row,
        r#"SELECT id::text AS "id!", sheet, kid, tag FROM secret WHERE id = $1::text::uuid"#,
        id.to_string()
    )
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| VaultError::NotFound(id.to_string()))?;
    authentic(keys, id, &row)
}

/// Every sheet, disabled ones included; `None` for one that does not
/// authenticate.
pub(crate) async fn every_sheet(
    conn: &mut sqlx::PgConnection,
    keys: &Keyring,
) -> Result<Vec<Option<Sheet>>, VaultError> {
    let rows = sqlx::query_as!(
        Row,
        r#"SELECT id::text AS "id!", sheet, kid, tag FROM secret"#
    )
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| Ok(authentic(keys, row_id(&row.id)?, row).ok()))
        .collect()
}

/// The sheet of type `kind` in use that covers `account` on `resource`, kept as it is until
/// the end of the transaction.
pub(crate) async fn covering(
    conn: &mut sqlx::PgConnection,
    keys: &Keyring,
    kind: Kind,
    resource: Id,
    account: &str,
) -> Result<(Id, Sheet), VaultError> {
    let row = sqlx::query_as!(
        Row,
        r#"SELECT s.id::text AS "id!", s.sheet, s.kid, s.tag
             FROM secret_account a JOIN secret s ON s.id = a.secret
            WHERE a.resource = $1::text::uuid AND a.account = $2 AND a.kind = $3
              FOR SHARE OF s"#,
        resource.to_string(),
        account,
        i16::from(kind as u8)
    )
    .fetch_optional(conn)
    .await?
    .ok_or(VaultError::NoSecret)?;
    let id = row_id(&row.id)?;
    let sheet = authentic(keys, id, &row)?;
    // The index is not authenticated, the sheet is: it decides.
    let covers = sheet.scope.kind == kind
        && sheet.scope.account == account
        && sheet.scope.resources.contains(&resource);
    if covers && !sheet.disabled {
        Ok((id, sheet))
    } else {
        Err(altered(id))
    }
}

/// The value of a version of `sheet`: only for a release, which encrypts it
/// again at once, and for a rotation, which tries it on its target.
pub(crate) async fn value_of(
    conn: &mut sqlx::PgConnection,
    keys: &Keyring,
    id: Id,
    (sheet, version): (&Sheet, u32),
) -> Result<SecretBytes, VaultError> {
    let sealed = sqlx::query_scalar!(
        "SELECT sealed FROM secret_version WHERE secret = $1::text::uuid AND version = $2",
        id.to_string(),
        number(version)?
    )
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| altered(id))?;
    kid(&sealed)
        .and_then(|kid| keys.get(kid))
        .and_then(|k| {
            k.open_secret(&sealed, &binding(keys, id, sheet, version))
                .ok()
        })
        .ok_or_else(|| altered(id))
}

/// The record of a change of a sheet: its account and the SHA-256 of what
/// is stored of it (resources, groups, destinations, version in use), never
/// anything of the value of the secret.
pub(crate) fn sheet_record(
    kind: EventKind,
    by: Actor,
    id: Id,
    sheet: &Sheet,
    bytes: &[u8],
) -> ostena_audit::Event {
    done(kind, by)
        .uuid(field::SHEET_ID, id.to_bytes())
        .text(field::ACCOUNT, sheet.scope.account.clone())
        .u64(field::SHEET_VERSION, sheet.current_version.into())
        .bytes(field::SHA256, ostena_crypto::sha256::digest(bytes))
}

impl Vault {
    /// Creates a sheet and its first version. One sheet in use of each type
    /// per account of a resource. The value of an SSH certificate is empty:
    /// there is none.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::Invalid`],
    /// [`VaultError::Duplicate`], [`VaultError::Database`].
    pub async fn create(
        &self,
        by: Actor,
        scope: Scope,
        value: &SecretBytes,
    ) -> Result<Id, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let sheet = Sheet::new(scope)?;
        let valued = sheet.scope.kind != Kind::SshCertificate;
        // SECRET-EXPOSURE: only its length is read.
        #[expect(clippy::disallowed_methods)]
        if !valued && !value.expose_secret().is_empty() {
            return Err(VaultError::Invalid(NO_VALUE.into()));
        }
        let bytes = sheet.encode()?;
        let id = Id::random()?;
        let mut tx = self.pool.begin().await?;
        sqlx::query!(
            "INSERT INTO secret (id, sheet, kid, tag) VALUES ($1::text::uuid, $2, $3, $4)",
            id.to_string(),
            bytes,
            &keys.active.kid()[..],
            &keys.active.tag(keys.vault, id.to_bytes(), &bytes)[..]
        )
        .execute(&mut *tx)
        .await?;
        let resources: Vec<String> = sheet.scope.resources.iter().map(Id::to_string).collect();
        sqlx::query!(
            "INSERT INTO secret_account (resource, account, secret, kind)
             SELECT r::uuid, $2, $3::text::uuid, $4 FROM unnest($1::text[]) r",
            &resources,
            sheet.scope.account,
            id.to_string(),
            i16::from(sheet.scope.kind as u8)
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if is_duplicate(&e) {
                VaultError::Duplicate
            } else {
                e.into()
            }
        })?;
        if valued {
            insert_version(&mut tx, keys, id, (&sheet, sheet.current_version), value).await?;
        }
        let record = sheet_record(EventKind::VaultSheetCreated, by, id, &sheet, &bytes);
        self.journal
            .commit(tx, signer(guard.as_ref()), vec![record])
            .await?;
        Ok(id)
    }

    /// Adds a version and puts it into use; the former ones stay. Returns
    /// its number. It ends a rotation that is not being done right now: the
    /// administrator knows the password, and answers for it.
    ///
    /// # Errors
    ///
    /// As [`Vault::create`], [`VaultError::NotFound`],
    /// [`VaultError::Altered`].
    pub async fn add_version(
        &self,
        by: Actor,
        id: Id,
        value: &SecretBytes,
    ) -> Result<u32, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let mut sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        if sheet.disabled {
            return Err(VaultError::Invalid(format!("fiche {id} désactivée")));
        }
        if sheet.scope.kind == Kind::SshCertificate {
            return Err(VaultError::Invalid(NO_VALUE.into()));
        }
        if sheet.change.is_some_and(|c| c.stage == Stage::Applying) && self.rotations.works_on(id) {
            return Err(VaultError::Rotating(crate::rotation::IN_PROGRESS));
        }
        sheet.current_version = sheet.last_version().saturating_add(1);
        sheet.change = None;
        insert_version(&mut tx, keys, id, (&sheet, sheet.current_version), value).await?;
        crate::rotation::in_use(&mut tx, id).await?;
        let bytes = sheet.encode()?;
        update_sheet(&mut tx, keys, id, &bytes).await?;
        let record = sheet_record(EventKind::VaultVersionAdded, by, id, &sheet, &bytes);
        self.journal
            .commit(tx, signer(guard.as_ref()), vec![record])
            .await?;
        Ok(sheet.current_version)
    }

    /// Disables a sheet for good. Its versions are kept; its accounts may
    /// be covered by a new sheet.
    ///
    /// # Errors
    ///
    /// As [`Vault::add_version`].
    pub async fn disable(&self, by: Actor, id: Id) -> Result<(), VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let mut sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        if sheet.disabled {
            return Err(VaultError::Invalid(format!("fiche {id} déjà désactivée")));
        }
        sheet.disabled = true;
        let bytes = sheet.encode()?;
        update_sheet(&mut tx, keys, id, &bytes).await?;
        sqlx::query!(
            "DELETE FROM secret_account WHERE secret = $1::text::uuid",
            id.to_string()
        )
        .execute(&mut *tx)
        .await?;
        crate::rotation::forget(&mut tx, id).await?;
        let record = sheet_record(EventKind::VaultSheetDisabled, by, id, &sheet, &bytes);
        self.journal
            .commit_protective(tx, signer(guard.as_ref()), record)
            .await
    }

    /// A sheet and its versions, without any value.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::NotFound`],
    /// [`VaultError::Altered`], [`VaultError::Database`].
    pub async fn show(&self, id: Id) -> Result<Details, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        // One snapshot for both reads: a change committed in between would
        // make a healthy sheet look altered.
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await?;
        let sheet = read_sheet(&mut tx, keys, id).await?;
        let versions = sqlx::query!(
            r#"SELECT version, kid,
                      to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
                          AS "created_at!"
                 FROM secret_version WHERE secret = $1::text::uuid
                ORDER BY version DESC LIMIT $2"#,
            id.to_string(),
            SHOWN
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let last = versions.first().map_or(0, |v| v.version);
        if last != number(sheet.last_version())? {
            return Err(altered(id));
        }
        let versions = versions
            .into_iter()
            .map(|v| {
                Ok(VersionInfo {
                    version: v.version,
                    created_at: v.created_at,
                    master_key: hex(v.kid.try_into().map_err(|_| altered(id))?),
                })
            })
            .collect::<Result<_, VaultError>>()?;
        Ok(Details {
            id,
            sheet,
            versions,
        })
    }

    /// At most [`PAGE`] sheets after `after`, in the order of their
    /// identifiers. An altered sheet is listed without content.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::Database`].
    pub async fn list(&self, after: Option<Id>) -> Result<Vec<Summary>, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let rows = sqlx::query_as!(
            Row,
            r#"SELECT id::text AS "id!", sheet, kid, tag FROM secret
                WHERE $1::text IS NULL OR id > $1::text::uuid ORDER BY id LIMIT $2"#,
            after.map(|id| id.to_string()),
            PAGE
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let id = row_id(&row.id)?;
                let sheet = authentic(keys, id, row).ok().map(|s| SummarySheet {
                    kind: s.scope.kind,
                    account: s.scope.account,
                    label: s.scope.settings.label,
                    current_version: s.current_version,
                    disabled: s.disabled,
                });
                Ok(Summary { id, sheet })
            })
            .collect()
    }

    /// Opens every version of every sheet and checks the index of the
    /// accounts: what an administrator runs after a restoration or a doubt.
    /// The vault stays usable meanwhile. The result is recorded before it is
    /// given.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::Database`],
    /// [`VaultError::Journal`].
    pub async fn check(&self, by: Actor) -> Result<Checked, VaultError> {
        let checked = self.check_all().await?;
        let outcome = if checked.altered == 0 {
            Outcome::Success
        } else {
            Outcome::Failure
        };
        let record = event(EventKind::VaultChecked, by, outcome)
            .u64(field::SHEETS, checked.secrets)
            .u64(field::VERSIONS, checked.versions)
            .u64(field::ALTERED, checked.altered);
        let guard = self.keys.read().await;
        let tx = self.pool.begin().await?;
        self.journal
            .commit(tx, signer(guard.as_ref()), vec![record])
            .await?;
        Ok(checked)
    }

    async fn check_all(&self) -> Result<Checked, VaultError> {
        let mut out = Checked::default();
        let mut after = None;
        loop {
            let page = self.list(after).await?;
            let Some(last) = page.last() else {
                return Ok(out);
            };
            after = Some(last.id);
            for summary in &page {
                out.secrets += 1;
                match self.check_one(summary.id).await {
                    Ok(versions) => out.versions += versions,
                    Err(VaultError::Altered(_)) => {
                        out.altered += 1;
                        if out.altered <= SHOWN.unsigned_abs() {
                            out.first_altered.push(summary.id);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }

    async fn check_one(&self, id: Id) -> Result<u64, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        // Locked: a new version does not slip in between the two readings.
        let mut tx = self.pool.begin().await?;
        let sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        let versions = sqlx::query!(
            "SELECT version, sealed FROM secret_version WHERE secret = $1::text::uuid
              ORDER BY version",
            id.to_string()
        )
        .fetch_all(&mut *tx)
        .await?;
        let current = number(sheet.current_version)?;
        // The former ones may have been destroyed, never these.
        if versions.last().map_or(0, |v| v.version) != number(sheet.last_version())?
            || (current > 0 && !versions.iter().any(|v| v.version == current))
        {
            return Err(altered(id));
        }
        for v in &versions {
            let version = u32::try_from(v.version).map_err(|_| altered(id))?;
            kid(&v.sealed)
                .and_then(|kid| keys.get(kid))
                .and_then(|k| {
                    k.open_secret(&v.sealed, &binding(keys, id, &sheet, version))
                        .ok()
                })
                .ok_or_else(|| altered(id))?;
        }
        let mut indexed: Vec<(String, String, i16)> = sqlx::query!(
            r#"SELECT resource::text AS "resource!", account, kind FROM secret_account
                WHERE secret = $1::text::uuid"#,
            id.to_string()
        )
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|r| (r.resource, r.account, r.kind))
        .collect();
        let mut expected: Vec<(String, String, i16)> = if sheet.disabled {
            Vec::new()
        } else {
            let account = &sheet.scope.account;
            let kind = i16::from(sheet.scope.kind as u8);
            let resources = sheet.scope.resources.iter();
            resources
                .map(|r| (r.to_string(), account.clone(), kind))
                .collect()
        };
        indexed.sort_unstable();
        expected.sort_unstable();
        if indexed != expected {
            return Err(altered(id));
        }
        Ok(versions.len() as u64)
    }

    // ------------------------------------------------------------ rewrapping

    /// Moves everything to the active master key, one sheet per
    /// transaction, then destroys the former keys nothing depends on any
    /// more. Stopped anywhere, it goes on where it was. An altered sheet is
    /// left as it is, and keeps its key from being destroyed.
    ///
    /// # Errors
    ///
    /// [`VaultError::Database`].
    pub async fn rewrap_all(&self) -> Result<(), VaultError> {
        let (mut after, mut moved, mut left) = (None, 0u64, 0u64);
        while let Some((id, result)) = self.rewrap_next(after).await? {
            after = Some(id);
            match result {
                Ok(()) => moved += 1,
                Err(e) => {
                    left += 1;
                    tracing::error!(event = "vault.rewrap_refused", code = e.code(), "{e}");
                }
            }
        }
        let destroyed = self.destroy_retired_keys().await?;
        if moved + left > 0 || !destroyed.is_empty() {
            tracing::info!(
                event = "vault.rewrapped",
                moved,
                left,
                destroyed = %destroyed.iter().map(|k| hex(*k)).collect::<Vec<_>>().join(","),
                "clés de données ré-enveloppées"
            );
        }
        Ok(())
    }

    /// Rewraps the next sheet after `after` that still depends on a former
    /// key. `None` when there is none, or when the vault is sealed.
    ///
    /// # Errors
    ///
    /// [`VaultError::Database`]; an altered sheet is in the result.
    pub async fn rewrap_next(
        &self,
        after: Option<Id>,
    ) -> Result<Option<(Id, Result<(), VaultError>)>, VaultError> {
        let guard = self.keys.read().await;
        let Some(keys) = guard.as_ref().filter(|k| k.has_retiring()) else {
            return Ok(None);
        };
        let next = sqlx::query_scalar!(
            r#"SELECT s.id::text AS "id!" FROM secret s
                WHERE ($1::text IS NULL OR s.id > $1::text::uuid)
                  AND (s.kid <> $2 OR EXISTS (
                      SELECT FROM secret_version v WHERE v.secret = s.id AND v.kid <> $2))
                ORDER BY s.id LIMIT 1"#,
            after.map(|id| id.to_string()),
            &keys.active.kid()[..]
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(next) = next else {
            return Ok(None);
        };
        let id = row_id(&next)?;
        match self.rewrap_one(keys, id).await {
            Ok(()) => Ok(Some((id, Ok(())))),
            Err(e @ VaultError::Altered(_)) => Ok(Some((id, Err(e)))),
            Err(e) => Err(e),
        }
    }

    async fn rewrap_one(&self, keys: &Keyring, id: Id) -> Result<(), VaultError> {
        let mut tx = self.pool.begin().await?;
        let row = lock_row(&mut tx, id).await?;
        let sheet = authentic(keys, id, &row)?;
        update_sheet(&mut tx, keys, id, &row.sheet).await?;
        let versions = sqlx::query!(
            "SELECT version, sealed FROM secret_version
              WHERE secret = $1::text::uuid AND kid <> $2",
            id.to_string(),
            &keys.active.kid()[..]
        )
        .fetch_all(&mut *tx)
        .await?;
        for v in versions {
            let version = u32::try_from(v.version).map_err(|_| altered(id))?;
            let sealed = kid(&v.sealed)
                .and_then(|kid| keys.get(kid))
                .ok_or_else(|| altered(id))?
                .rewrap(&keys.active, &v.sealed, &binding(keys, id, &sheet, version))
                .map_err(|e| match e {
                    ostena_crypto::CryptoError::Decrypt => altered(id),
                    e => e.into(),
                })?;
            sqlx::query!(
                "UPDATE secret_version SET kid = $3, sealed = $4
                  WHERE secret = $1::text::uuid AND version = $2",
                id.to_string(),
                v.version,
                &keys.active.kid()[..],
                sealed
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Deletes the former keys nothing depends on, from the database then
    /// from memory. The foreign keys refuse any other.
    async fn destroy_retired_keys(&self) -> Result<Vec<Kid>, VaultError> {
        let guard = self.keys.read().await;
        if !guard.as_ref().is_some_and(Keyring::has_retiring) {
            return Ok(Vec::new());
        }
        let mut tx = self.pool.begin().await?;
        let destroyed: Vec<Kid> = sqlx::query_scalar!(
            "DELETE FROM master_key m
              WHERE state = 'retiring'
                AND NOT EXISTS (SELECT FROM secret s WHERE s.kid = m.kid)
                AND NOT EXISTS (SELECT FROM secret_version v WHERE v.kid = m.kid)
                AND NOT EXISTS (SELECT FROM audit_signing_key a WHERE a.kid = m.kid)
                AND NOT EXISTS (SELECT FROM authority c WHERE c.kid = m.kid)
                AND NOT EXISTS (SELECT FROM ssh_authority c WHERE c.kid = m.kid)
                AND NOT EXISTS (SELECT FROM ssh_replacement r WHERE r.kid = m.kid)
                AND NOT EXISTS (SELECT FROM ssh_confirmation c WHERE c.kid = m.kid)
              RETURNING kid"
        )
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .filter_map(|kid| kid.try_into().ok())
        .collect();
        if destroyed.is_empty() {
            return Ok(destroyed);
        }
        let records = destroyed
            .iter()
            .map(|kid| {
                done(EventKind::VaultMasterDestroyed, Actor::Service).bytes(field::KID, *kid)
            })
            .collect();
        self.journal
            .commit(tx, signer(guard.as_ref()), records)
            .await?;
        // Taken again for writing.
        drop(guard);
        self.forget_keys(&destroyed).await;
        Ok(destroyed)
    }
}
