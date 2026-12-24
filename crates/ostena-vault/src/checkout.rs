//! A password shown to a person (ADR-0038, section 13), and the state of
//! the accounts that the core keeps here.
//!
//! The core orders the display; the vault believes it on the approval only.
//! What the vault decides by itself: its administrator allowed it for this
//! sheet, it can change the password afterwards, few left lately, and the
//! order never served. In **one transaction** it spends the order, sets
//! when the password changes and writes `secret.shown`; only then is the
//! password, encrypted to the page of the person, sent to the core.
//!
//! One person at a time: a password already seen is shown to nobody else
//! before it changes.

use std::time::Duration;

use ostena_audit::{Event, EventKind, Outcome, field};
use ostena_crypto::browser_envelope::PageKey;
use ostena_grant::{Checkout as Order, Kid, ResourceId, SignedCheckout, SubjectId};
use ostena_vault_proto::checkout::{
    AccountRef, AccountState, AccountStatus, CheckoutOrder, Display,
};
use ostena_vault_proto::message::Answer;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use crate::error::VaultError;
use crate::id::Id;
use crate::journal::{Actor, Tx, done, event};
use crate::peers::now;
use crate::release::SKEW_SECS;
use crate::rotation::{ALREADY_SHOWN, IN_INCIDENT, IN_PROGRESS};
use crate::secrets::{authentic, covering, lock_row, sheet_record, update_sheet, value_of};
use crate::sheet::{Checkout, Kind, Sheet, Stage};
use crate::vault::{Keyring, Vault, signer};

/// An order carried out is remembered this long: far longer than the core
/// keeps an approval usable.
const KEPT: Duration = Duration::from_hours(24 * 30);

/// What an administrator does to the display of a password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CheckoutAction {
    /// Let it be shown, against an approval of the core.
    Allow {
        /// Sheet.
        id: Id,
        /// How.
        checkout: Checkout,
    },
    /// No longer.
    Forbid {
        /// Sheet.
        id: Id,
    },
}

/// Whether a person has seen the password in use of `id`.
pub(crate) async fn is_shown(conn: &mut PgConnection, id: Id) -> Result<bool, VaultError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT FROM rotation
                           WHERE secret = $1::text::uuid AND rotates_at IS NOT NULL) AS "shown!""#,
        id.to_string()
    )
    .fetch_one(conn)
    .await?)
}

/// What the order says, for the journal; believed once signed only.
fn about(record: Event, core: Id, order: &CheckoutOrder) -> Event {
    let approvers: Vec<String> = order.approvers.iter().map(Id::to_string).collect();
    record
        .uuid(field::PEER_ID, core.to_bytes())
        .uuid(field::CHECKOUT, order.request.to_bytes())
        .uuid(field::USER_ID, order.person.to_bytes())
        .text(field::APPROVERS, approvers.join(","))
        .uuid(field::RESOURCE_ID, order.resource.to_bytes())
}

fn signed(order: &CheckoutOrder) -> SignedCheckout {
    SignedCheckout {
        order: Order {
            request: order.request.to_bytes(),
            person: SubjectId::from_bytes(order.person.to_bytes()),
            approvers: order
                .approvers
                .iter()
                .map(|a| SubjectId::from_bytes(a.to_bytes()))
                .collect(),
            resource: ResourceId::from_bytes(order.resource.to_bytes()),
            account: order.account.clone(),
            page_key: order.page_key.0,
            issued_at: order.issued_at,
            expires_at: order.expires_at,
        },
        kid: Kid::from_bytes(order.kid.0),
        signature: order.signature.0.clone(),
    }
}

impl Vault {
    /// Lets the password of a sheet be shown to a person, or no longer. A
    /// password already seen still changes.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::Invalid`] (no rotation, or out
    /// of bounds), [`VaultError::NotFound`], [`VaultError::Altered`].
    pub async fn checkout_set(&self, by: Actor, action: CheckoutAction) -> Result<(), VaultError> {
        let (id, checkout) = match action {
            CheckoutAction::Allow { id, checkout } => {
                self.rotation_options()?;
                (id, Some(checkout))
            }
            CheckoutAction::Forbid { id } => (id, None),
        };
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let mut sheet = authentic(keys, id, &lock_row(&mut tx, id).await?)?;
        if sheet.disabled {
            return Err(VaultError::Invalid(format!("fiche {id} désactivée")));
        }
        sheet.scope.settings.checkout = checkout;
        sheet.scope.check()?;
        let bytes = sheet.encode()?;
        update_sheet(&mut tx, keys, id, &bytes).await?;
        let record = sheet_record(EventKind::VaultCheckoutSet, by, id, &sheet, &bytes);
        let record = match checkout {
            Some(c) => record.u64(field::DURATION_SECS, u64::from(c.minutes) * 60),
            None => record,
        };
        self.journal
            .commit(tx, signer(guard.as_ref()), vec![record])
            .await?;
        Ok(())
    }

    /// Carries out `order`, given by the confirmed core `core`.
    ///
    /// # Errors
    ///
    /// The first check that fails, recorded.
    pub(crate) async fn show_password(
        &self,
        tx: Tx<'_>,
        keys: &Keyring,
        core: Id,
        order: &CheckoutOrder,
    ) -> Result<Answer, VaultError> {
        let result = self.checked_show(tx, keys, core, order).await;
        if let Err(e) = &result {
            tracing::warn!(event = "vault.show_refused", %core, request = %order.request,
                           code = e.code(), "{e}");
            if self.releases.records(core) {
                let record = event(
                    EventKind::SecretShowRefused,
                    Actor::Core(core),
                    Outcome::Refused,
                );
                let record = about(record, core, order).text(field::CODE, e.code());
                self.journal
                    .note(&self.pool, signer(Some(keys)), record)
                    .await;
            }
        }
        result
    }

    async fn checked_show(
        &self,
        mut tx: Tx<'_>,
        keys: &Keyring,
        core: Id,
        order: &CheckoutOrder,
    ) -> Result<Answer, VaultError> {
        let trusted = self.trusted_keys(&mut tx, keys).await?;
        signed(order)
            .verify(&trusted, now(), SKEW_SECS)
            .map_err(VaultError::Grant)?;
        let page = PageKey::from_bytes(&order.page_key.0)
            .map_err(|_| VaultError::Invalid("clé de la page invalide".into()))?;
        let (id, sheet) = covering(
            &mut tx,
            keys,
            Kind::Password,
            order.resource,
            &order.account,
        )
        .await?;
        let checkout = sheet
            .scope
            .settings
            .checkout
            .filter(|_| self.options.rotation.is_some())
            .ok_or(VaultError::NotShown)?;
        match sheet.change.map(|c| c.stage) {
            Some(Stage::Applying) => return Err(VaultError::Rotating(IN_PROGRESS)),
            Some(Stage::Incident) => return Err(VaultError::Rotating(IN_INCIDENT)),
            Some(Stage::Prepared) | None => {}
        }
        // As a release: one at a time from here on, and nothing older than
        // the unsealing, which a restored database may have forgotten.
        let gate = self.releases.gate.lock().await;
        self.few_shown(&mut tx).await?;
        if order.issued_at < keys.unsealed_at.saturating_add(SKEW_SECS) {
            return Err(VaultError::Spent(
                "ordre émis avant le dernier descellement du coffre : réessayez",
            ));
        }
        spend(&mut tx, order.request, id).await?;
        let rotates_at = schedule(&mut tx, id, checkout).await?;
        let value = value_of(&mut tx, keys, id, (&sheet, sheet.current_version)).await?;
        let display = Display {
            request: order.request,
            secret: id,
            version: sheet.current_version,
            rotates_at,
        };
        let answer = display.seal(&page, &value).map_err(|e| match e {
            ostena_crypto::CryptoError::Encrypt => {
                VaultError::Invalid("mot de passe trop long pour être affiché".into())
            }
            e => e.into(),
        })?;
        drop(value);
        let record = about(done(EventKind::SecretShown, Actor::Core(core)), core, order)
            .text(field::ACCOUNT, sheet.scope.account.clone())
            .uuid(field::SHEET_ID, id.to_bytes())
            .u64(field::SHEET_VERSION, sheet.current_version.into())
            .u64(field::VALID_UNTIL, rotates_at);
        self.journal
            .commit(tx, signer(Some(keys)), vec![record])
            .await?;
        drop(gate);
        self.rotations.wake.notify_one();
        tracing::warn!(event = "vault.shown", %core, request = %order.request, sheet = %id,
                       rotates_at, "mot de passe affiché à une personne");
        Ok(answer)
    }

    async fn few_shown(&self, tx: &mut Tx<'_>) -> Result<(), VaultError> {
        let shown = sqlx::query_scalar!(
            r#"SELECT count(*) AS "shown!" FROM shown_secret
                WHERE shown_at > clock_timestamp() - interval '1 hour'"#
        )
        .fetch_one(&mut **tx)
        .await?;
        if shown < i64::from(self.options.limits.shown_per_hour) {
            return Ok(());
        }
        tracing::error!(
            event = "vault.show_limit",
            shown,
            "core compromis, ou plafond trop bas (vault.limits.shown_per_hour)"
        );
        Err(VaultError::Limit("shown_per_hour"))
    }

    /// Where each of `accounts` stands, in the same order.
    ///
    /// # Errors
    ///
    /// [`VaultError::Database`].
    pub(crate) async fn account_states(
        &self,
        mut tx: Tx<'_>,
        keys: &Keyring,
        accounts: &[AccountRef],
    ) -> Result<Vec<AccountState>, VaultError> {
        let mut states = Vec::with_capacity(accounts.len());
        for account in accounts {
            let mut state = AccountState::bare(AccountStatus::Absent);
            for kind in [Kind::Password, Kind::SshCertificate] {
                match covering(&mut tx, keys, kind, account.resource, &account.account).await {
                    Ok((id, sheet)) => state = self.state_of(&mut tx, id, &sheet).await?,
                    Err(VaultError::NoSecret) => continue,
                    Err(VaultError::Altered(_)) => {
                        state = AccountState::bare(AccountStatus::Altered);
                    }
                    Err(e) => return Err(e),
                }
                break;
            }
            states.push(state);
        }
        Ok(states)
    }

    async fn state_of(
        &self,
        conn: &mut PgConnection,
        id: Id,
        sheet: &Sheet,
    ) -> Result<AccountState, VaultError> {
        let status = match sheet.change.map(|c| c.stage) {
            Some(Stage::Applying) => AccountStatus::Rotating,
            Some(Stage::Incident) => AccountStatus::Incident,
            Some(Stage::Prepared) | None => AccountStatus::Ready,
        };
        let mut state = AccountState {
            certificate: sheet.scope.kind == Kind::SshCertificate,
            ..AccountState::bare(status)
        };
        let rotating = self.options.rotation.is_some();
        let row = sqlx::query!(
            r#"SELECT extract(epoch FROM changed_at)::bigint AS "changed_at!", every_days,
                      failures, extract(epoch FROM rotates_at)::bigint AS rotates_at
                 FROM rotation WHERE secret = $1::text::uuid"#,
            id.to_string()
        )
        .fetch_optional(conn)
        .await?;
        if let Some(row) = row.filter(|_| rotating) {
            state.rotation = true;
            state.changed_at = u64::try_from(row.changed_at).ok();
            state.every_days = row.every_days.and_then(|d| u32::try_from(d).ok());
            state.failures = u32::try_from(row.failures).unwrap_or(0);
            state.rotates_at = row.rotates_at.and_then(|at| u64::try_from(at).ok());
            state.shown_for_mins = sheet.scope.settings.checkout.map(|c| c.minutes.into());
        }
        Ok(state)
    }
}

/// Spends the order `request`.
async fn spend(tx: &mut Tx<'_>, request: Id, secret: Id) -> Result<(), VaultError> {
    sqlx::query!(
        "DELETE FROM shown_secret
          WHERE shown_at < clock_timestamp() - make_interval(secs => $1::float8)",
        KEPT.as_secs_f64()
    )
    .execute(&mut **tx)
    .await?;
    let added = sqlx::query!(
        "INSERT INTO shown_secret (request, secret) VALUES ($1::text::uuid, $2::text::uuid)
         ON CONFLICT DO NOTHING",
        request.to_string(),
        secret.to_string()
    )
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if added == 1 {
        Ok(())
    } else {
        Err(VaultError::Spent("ce mot de passe a déjà été affiché"))
    }
}

/// Sets when the password of `secret` changes; refused if someone saw it
/// already. Returns that time, Unix seconds.
async fn schedule(tx: &mut Tx<'_>, secret: Id, checkout: Checkout) -> Result<u64, VaultError> {
    // Whole seconds: the page authenticates this time.
    let at = sqlx::query_scalar!(
        r#"UPDATE rotation
              SET rotates_at = date_trunc('second', clock_timestamp())
                               + make_interval(mins => $2)
            WHERE secret = $1::text::uuid AND rotates_at IS NULL
        RETURNING extract(epoch FROM rotates_at)::bigint AS "at!""#,
        secret.to_string(),
        i32::from(checkout.minutes)
    )
    .fetch_optional(&mut **tx)
    .await?;
    match at {
        Some(at) => Ok(u64::try_from(at).unwrap_or(0)),
        None if is_shown(tx, secret).await? => Err(VaultError::Rotating(ALREADY_SHOWN)),
        // No row: nothing would ever change it.
        None => Err(VaultError::NotShown),
    }
}
