//! The grant signing keys (ADR-0004, ADR-0014): the key named by
//! `core.grant_signing_key` signs; the key set pushed to the agents holds it
//! and the keys it replaced until the grants they signed have expired.
//!
//! At start, a key not yet active is activated: the previous active key is
//! retired after the longest grant lifetime plus the clock skew, and the key
//! set gets a new version (`grant.key_activated`, granting). The set pushed
//! changes only then, so that one version always has one content.
//!
//! `core.grant_hybrid_key`, if set, signs every grant in double signature
//! but those that travel in a password field. It is activated the same way;
//! removed from the configuration, it is withdrawn (`grant.key_withdrawn`).

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::VerifyingKey;
use ostena_grant::{Issuer, KeySet, Kid};
use ostena_tunnel::control::{
    CoreMessage, GrantKey, HYBRID_GRANTS_SINCE, MAX_HYBRID_KEYS, MAX_KEYS,
};
use sqlx::{PgConnection, PgPool};

use crate::audit::{self, Appended};
use crate::error::CoreError;
use crate::store::{i64_of, unix_now};

/// The signing side and the key set of the core.
pub struct GrantAuthority {
    issuer: Arc<Issuer>,
    keys: KeySet,
    version: u64,
    pushed: Vec<GrantKey>,
    pushed_hybrid: Vec<GrantKey>,
}

/// Makes the hybrid key of `issuer` the active one, or none if it has none:
/// what is to be recorded.
async fn activate_hybrid(
    tx: &mut PgConnection,
    issuer: &Issuer,
    now: u64,
) -> Result<Vec<(EventKind, [u8; 8])>, CoreError> {
    let active = sqlx::query_scalar!("SELECT kid FROM grant_hybrid_key WHERE retire_at IS NULL")
        .fetch_optional(&mut *tx)
        .await?;
    let wanted = issuer.hybrid_key();
    let kid = wanted.map(|(kid, _)| kid.to_bytes());
    if active.as_deref() == kid.as_ref().map(|k| &k[..]) {
        return Ok(Vec::new());
    }
    sqlx::query!(
        "UPDATE grant_hybrid_key SET retire_at = $1 WHERE retire_at IS NULL",
        i64_of(now + retirement_delay()),
    )
    .execute(&mut *tx)
    .await?;
    let Some((kid, key)) = wanted else {
        let kid = active.and_then(|k| k.try_into().ok()).unwrap_or_default();
        return Ok(vec![(EventKind::GrantKeyWithdrawn, kid)]);
    };
    let kid = kid.to_bytes();
    sqlx::query!(
        "INSERT INTO grant_hybrid_key (kid, public, activated_at) VALUES ($1, $2, $3)
         ON CONFLICT (kid) DO UPDATE SET activated_at = $3, retire_at = NULL",
        &kid[..],
        key.to_bytes(),
        i64_of(now),
    )
    .execute(&mut *tx)
    .await?;
    Ok(vec![(EventKind::GrantKeyActivated, kid)])
}

/// The hybrid keys that verify, the active one first, with their retirement
/// dates. A replaced one stays until the set changes again after its date.
pub(crate) async fn hybrid_rows(
    tx: &mut PgConnection,
) -> Result<Vec<(Vec<u8>, Option<i64>)>, CoreError> {
    let rows = sqlx::query!(
        "SELECT public, retire_at FROM grant_hybrid_key
         WHERE retire_at IS NULL
            OR retire_at > (SELECT max(activated_at) FROM
                            (SELECT activated_at FROM grant_key
                             UNION ALL SELECT activated_at FROM grant_hybrid_key) k)
         ORDER BY retire_at IS NULL DESC, activated_at DESC, kid LIMIT $1",
        i64_of(MAX_HYBRID_KEYS as u64),
    )
    .fetch_all(&mut *tx)
    .await?;
    Ok(rows.into_iter().map(|r| (r.public, r.retire_at)).collect())
}

/// The key `kid` of `keys` as pushed, once its retirement date is set.
fn pushed_key(
    keys: &mut KeySet,
    kid: Kid,
    public: &[u8],
    retire_at: Option<i64>,
) -> Result<GrantKey, CoreError> {
    let retire_at = retire_at.and_then(|r| u64::try_from(r).ok());
    if let Some(at) = retire_at {
        keys.retire_at(kid, at)
            .map_err(|e| CoreError::Database(e.to_string()))?;
    }
    Ok(GrantKey {
        kid: kid.to_string(),
        public_key: URL_SAFE_NO_PAD.encode(public),
        retire_at,
    })
}

impl std::fmt::Debug for GrantAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantAuthority")
            .field("kid", &self.issuer.kid())
            .field("version", &self.version)
            .field("keys", &self.pushed.len())
            .field("hybrid_keys", &self.pushed_hybrid.len())
            .finish_non_exhaustive()
    }
}

/// After this delay, a replaced key no longer verifies: the longest grant
/// lifetime accepted by the agents plus the clock skew.
pub fn retirement_delay() -> u64 {
    let policy = ostena_grant::Policy::default();
    policy.max_ttl_secs + policy.clock_skew_secs
}

impl GrantAuthority {
    /// Activates the keys of `issuer` if needed and loads the key set.
    /// Returns the authority and the audit record of an activation, for the
    /// head signer.
    ///
    /// # Errors
    ///
    /// [`CoreError::AuditWrite`] if the activation record cannot be
    /// written (nothing changes), [`CoreError::Database`] otherwise.
    pub async fn load(
        pool: &PgPool,
        issuer: Arc<Issuer>,
    ) -> Result<(Self, Option<Appended>), CoreError> {
        let now = unix_now();
        let public = issuer.verifying_key().to_bytes();
        let kid = issuer.kid().to_bytes();
        let mut tx = pool.begin().await?;
        // One core at a time decides an activation.
        sqlx::query!("LOCK TABLE grant_key IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
        let mut events = Vec::new();
        let active = sqlx::query_scalar!(
            r#"SELECT retire_at IS NULL AS "active!" FROM grant_key WHERE kid = $1"#,
            &kid[..]
        )
        .fetch_optional(&mut *tx)
        .await?;
        if active != Some(true) {
            sqlx::query!(
                "UPDATE grant_key SET retire_at = $2 WHERE retire_at IS NULL AND kid <> $1",
                &kid[..],
                i64_of(now + retirement_delay()),
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query!(
                "INSERT INTO grant_key (kid, p256_public, activated_at) VALUES ($1, $2, $3)
                 ON CONFLICT (kid) DO UPDATE SET activated_at = $3, retire_at = NULL",
                &kid[..],
                &public[..],
                i64_of(now),
            )
            .execute(&mut *tx)
            .await?;
            events.push((EventKind::GrantKeyActivated, kid));
        }
        events.extend(activate_hybrid(&mut tx, &issuer, now).await?);
        let mut appended = None;
        if !events.is_empty() {
            let version = sqlx::query_scalar!(
                r#"INSERT INTO grant_key_set (id, version) VALUES (true, nextval('push_version'))
                   ON CONFLICT (id) DO UPDATE SET version = nextval('push_version')
                   RETURNING version"#
            )
            .fetch_one(&mut *tx)
            .await?;
            for (kind, kid) in events {
                let event = Event::new(kind, Outcome::Success, ActorKind::Core, audit::CORE_ACTOR)
                    .bytes(field::KID, kid)
                    .u64(field::VERSION, u64::try_from(version).unwrap_or(0));
                appended = Some(audit::append(&mut tx, event).await?);
                tracing::info!(event = kind.name(), kid = %Kid::from_bytes(kid), version);
            }
        }
        let version = sqlx::query_scalar!("SELECT version FROM grant_key_set")
            .fetch_one(&mut *tx)
            .await?;
        // The active key and those it replaced, still verifying.
        let rows = sqlx::query!(
            "SELECT p256_public, retire_at FROM grant_key
             WHERE retire_at IS NULL
                OR retire_at > (SELECT activated_at FROM grant_key WHERE kid = $1)
             ORDER BY retire_at IS NULL DESC, activated_at DESC, kid LIMIT $2",
            &kid[..],
            i64_of(MAX_KEYS as u64),
        )
        .fetch_all(&mut *tx)
        .await?;
        let hybrid_rows = hybrid_rows(&mut tx).await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        let mut keys = KeySet::new();
        let mut pushed = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: [u8; 65] = row
                .p256_public
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::Database("clé de grant de taille invalide".into()))?;
            let key = VerifyingKey::from_bytes(&bytes)
                .map_err(|_| CoreError::Database("clé de grant hors de la courbe".into()))?;
            let kid = keys.insert(key);
            pushed.push(pushed_key(&mut keys, kid, &bytes, row.retire_at)?);
        }
        let mut pushed_hybrid = Vec::with_capacity(hybrid_rows.len());
        for (bytes, retire_at) in hybrid_rows {
            let key = hybrid::VerifyingKey::from_bytes(&bytes)
                .map_err(|_| CoreError::Database("clé de grant hybride invalide".into()))?;
            let kid = keys.insert_hybrid(key);
            pushed_hybrid.push(pushed_key(&mut keys, kid, &bytes, retire_at)?);
        }
        Ok((
            Self {
                issuer,
                keys,
                version: u64::try_from(version).unwrap_or(0),
                pushed,
                pushed_hybrid,
            },
            appended,
        ))
    }

    /// The signing side.
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// The keys that verify grants (with their retirement dates).
    pub fn keys(&self) -> &KeySet {
        &self.keys
    }

    /// The identifier of the signing key.
    pub fn kid(&self) -> Kid {
        self.issuer.kid()
    }

    /// The `key_set` message for an agent that knows the messages of
    /// `version` ([`HYBRID_GRANTS_SINCE`]): the hybrid keys only for one that
    /// verifies them.
    pub fn key_set_message(&self, version: u16) -> CoreMessage {
        CoreMessage::KeySet {
            version: self.version,
            keys: self.pushed.clone(),
            hybrid_keys: if version >= HYBRID_GRANTS_SINCE {
                self.pushed_hybrid.clone()
            } else {
                Vec::new()
            },
        }
    }
}
