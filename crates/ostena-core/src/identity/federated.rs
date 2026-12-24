//! What the federated sources (OIDC providers, SAML identity providers)
//! assert, applied to the users of the core (ADR-0021, sources fédérées).
//!
//! A provider says nothing between two logins: the user is created at the
//! first login (`identity.user_provisioned`), then renamed, updated,
//! enabled again (`identity.user_reenabled`) or disabled out of the ruled
//! groups (`user.disabled`, its sessions revoked, its factors deleted three
//! days later: see [`crate::erasure`]) at each login, and its
//! group memberships are set to the ones the assertion gives. A user
//! disabled by an administrator stays disabled.
//!
//! A user their provider announces through SCIM (ADR-0040, section 9) is an
//! exception: SCIM alone names, enables, disables and puts them in groups. A
//! login of theirs changes nothing, and is refused as soon as SCIM says that
//! they left.

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use super::sync::{
    Origin, disable, gone_at, is_unique_violation, reenable, revoked_by, set_groups,
};
use crate::audit::{self, Recorder, Tx};
use crate::error::CoreError;
use crate::store::{i64_of, notify_audit, truncate, unix_now, uuid};

/// The stable codes of the federated logins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsoCode {
    /// Unknown source, or not a federated one.
    UnknownSource,
    /// Flow unknown, expired, consumed or bound to another browser.
    Flow,
    /// The provider answered an error.
    ProviderError,
    /// An endpoint of the provider is unreachable or failed.
    Unreachable,
    /// Malformed assertion.
    Malformed,
    /// Signature, key or algorithm refused.
    Signature,
    /// A claim refused: issuer, audience, nonce, time, recipient.
    Claims,
    /// An identifier already used.
    Replay,
    /// User refused: out of the groups, disabled, name.
    User,
    /// The second factor is due and the user has none enrolled.
    NoSecondFactor,
}

impl SsoCode {
    /// The code, e.g. `SSO-E001`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownSource => "SSO-E001",
            Self::Flow => "SSO-E002",
            Self::ProviderError => "SSO-E003",
            Self::Unreachable => "SSO-E004",
            Self::Malformed => "SSO-E005",
            Self::Signature => "SSO-E006",
            Self::Claims => "SSO-E007",
            Self::Replay => "SSO-E008",
            Self::User => "SSO-E009",
            Self::NoSecondFactor => "SSO-E010",
        }
    }
}

/// A refused federated login: the code (told to the browser) and the
/// detail (audit and logs only).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{} : {detail}", code.as_str())]
pub struct SsoError {
    /// The stable code.
    pub code: SsoCode,
    /// What failed, in French.
    pub detail: String,
}

impl SsoError {
    /// A refusal.
    pub fn new(code: SsoCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

/// What a provider asserts of a user, after the checks of its assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asserted {
    /// The stable identifier at the provider (`sub`, persistent `NameID`).
    pub external_id: String,
    /// The login name, lower case, `[a-z0-9][a-z0-9._-]{0,63}`.
    pub login: String,
    /// The display name.
    pub display_name: String,
    /// The groups of the core given by the rules of the source.
    pub groups: Vec<String>,
    /// At least one rule admits the user (or the source requires none).
    pub admitted: bool,
}

/// The login name of a claim: the part before `@` of an address (`upn`,
/// `email`), lower case; `None` if it is not a valid name of the core.
pub fn login_of(claim: &str) -> Option<String> {
    let name = claim.split('@').next()?.to_ascii_lowercase();
    let b = name.as_bytes();
    let ok = (1..=64).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        });
    ok.then_some(name)
}

/// A display name: 1 to 128 characters without control characters, or the
/// login name.
pub fn display_of(claim: Option<&str>, login: &str) -> String {
    claim
        .map(str::trim)
        .filter(|d| !d.is_empty() && !d.chars().any(char::is_control))
        .map_or_else(|| login.to_owned(), |d| d.chars().take(128).collect())
}

fn core_event(kind: EventKind, outcome: Outcome, source: &str) -> Event {
    Event::new(kind, outcome, ActorKind::Core, audit::CORE_ACTOR)
        .text(field::IDENTITY_SOURCE, source)
}

/// The reason written when no ruled group admits the user any more.
const OUT_OF_GROUPS: &str = "hors des groupes autorisés de la source";

/// Applies `asserted` (from `source`) to the core and returns the user, if
/// admitted and active.
///
/// # Errors
///
/// [`SsoError`] (`SSO-E009`) for a user not admitted, disabled, or whose
/// name is taken; [`CoreError`] for the database.
#[allow(
    clippy::too_many_lines,
    reason = "one transaction: the row, then what the provider says of it"
)]
pub async fn provision(
    pool: &PgPool,
    recorder: &Recorder,
    source: &str,
    asserted: &Asserted,
) -> Result<Result<Uuid, SsoError>, CoreError> {
    let now = unix_now();
    let name = format!("{source}/{}", asserted.login);
    let refused = |detail: &str| Ok(Err(SsoError::new(SsoCode::User, detail)));
    let mut tx = pool.begin().await?;
    let row = sqlx::query!(
        r#"SELECT id::text AS "id!", name, display_name, state, directory_disabled
           FROM app_user WHERE source = $1 AND external_id = $2 FOR UPDATE"#,
        source,
        asserted.external_id,
    )
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        if !asserted.admitted {
            return refused("hors des groupes autorisés de la source");
        }
        let id = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
        let inserted = sqlx::query!(
            "INSERT INTO app_user (id, name, display_name, source, external_id, synced_at)
             VALUES ($1::text::uuid, $2, $3, $4, $5, $6)",
            id.to_string(),
            name,
            asserted.display_name,
            source,
            asserted.external_id,
            i64_of(now),
        )
        .execute(&mut *tx)
        .await;
        if let Err(e) = inserted {
            if is_unique_violation(&e) {
                return refused("nom déjà pris par un autre utilisateur");
            }
            return Err(e.into());
        }
        notify_audit(&mut tx).await?;
        let appended = audit::append(
            &mut tx,
            core_event(EventKind::IdentityUserProvisioned, Outcome::Success, source)
                .uuid(field::USER_ID, id.to_bytes())
                .text(field::NAME, name.as_str())
                .text(field::DISPLAY_NAME, truncate(&asserted.display_name)),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
        recorder.critical(&[appended]);
        tracing::info!(event = "identity.user_provisioned", user = %id, name, "utilisateur créé depuis sa source fédérée");
        set_groups(pool, recorder, source, id, &asserted.groups).await?;
        return Ok(Ok(id));
    };
    let id = uuid(&row.id)?;
    if let Some(departed) = scim_departed(&mut tx, id, now).await? {
        tx.commit().await?;
        return if departed || row.state != "active" {
            refused("utilisateur désactivé")
        } else {
            Ok(Ok(id))
        };
    }
    let updated = sqlx::query!(
        "UPDATE app_user SET name = $2, display_name = $3, synced_at = $4,
                source_gone_at = CASE WHEN $5::bigint IS NULL THEN NULL
                                      ELSE LEAST(source_gone_at, $5) END
         WHERE id = $1::text::uuid",
        id.to_string(),
        name,
        asserted.display_name,
        i64_of(now),
        (!asserted.admitted).then(|| i64_of(gone_at(OUT_OF_GROUPS, now))),
    )
    .execute(&mut *tx)
    .await;
    if let Err(e) = updated {
        if is_unique_violation(&e) {
            return refused("nom déjà pris par un autre utilisateur");
        }
        return Err(e.into());
    }
    let active = row.state == "active";
    let revoked_by = revoked_by(source);
    let origin = Origin {
        source,
        actor: audit::CORE_ACTOR,
        revoked_by: &revoked_by,
    };
    let mut appended = Vec::new();
    let result = match (active, asserted.admitted) {
        (true, false) => {
            let revoked = disable(&mut tx, id, &name, origin, OUT_OF_GROUPS, &mut appended).await?;
            tracing::warn!(event = "user.disabled", user = %id, source, reason = OUT_OF_GROUPS, revoked_sessions = revoked, "utilisateur désactivé par sa source fédérée");
            Err(SsoError::new(SsoCode::User, OUT_OF_GROUPS))
        }
        (false, true) if row.directory_disabled => {
            appended.push(reenable(&mut tx, id, &name, origin).await?);
            Ok(id)
        }
        (false, _) => Err(SsoError::new(SsoCode::User, "utilisateur désactivé")),
        (true, true) => Ok(id),
    };
    tx.commit().await?;
    if !appended.is_empty() {
        recorder.critical(&appended);
    }
    let groups: &[String] = if result.is_ok() {
        &asserted.groups
    } else {
        &[]
    };
    set_groups(pool, recorder, source, id, groups).await?;
    Ok(result)
}

/// Whether SCIM says that `id`, locked by the caller, left; `None` if SCIM
/// does not know them. Their login is noted (`synced_at`).
async fn scim_departed(tx: &mut Tx<'_>, id: Uuid, now: u64) -> Result<Option<bool>, CoreError> {
    let departed = sqlx::query_scalar!(
        r#"SELECT departed_at IS NOT NULL AS "departed!" FROM scim_user
           WHERE user_id = $1::text::uuid"#,
        id.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?;
    if departed == Some(false) {
        sqlx::query!(
            "UPDATE app_user SET synced_at = $2 WHERE id = $1::text::uuid",
            id.to_string(),
            i64_of(now),
        )
        .execute(&mut **tx)
        .await?;
    }
    Ok(departed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_names() {
        assert_eq!(login_of("JDupont@corp.example").as_deref(), Some("jdupont"));
        assert_eq!(login_of("j.dupont").as_deref(), Some("j.dupont"));
        assert_eq!(login_of("-x"), None);
        assert_eq!(login_of("jean dupont"), None);
        assert_eq!(login_of("@corp"), None);
        assert_eq!(login_of(&"a".repeat(65)), None);
        assert_eq!(display_of(Some(" Jean "), "j"), "Jean");
        assert_eq!(display_of(Some("a\u{7}"), "j"), "j");
        assert_eq!(display_of(None, "j"), "j");
    }

    #[test]
    fn codes_are_stable() {
        let all = [
            SsoCode::UnknownSource,
            SsoCode::Flow,
            SsoCode::ProviderError,
            SsoCode::Unreachable,
            SsoCode::Malformed,
            SsoCode::Signature,
            SsoCode::Claims,
            SsoCode::Replay,
            SsoCode::User,
            SsoCode::NoSecondFactor,
        ];
        for (i, code) in all.iter().enumerate() {
            assert_eq!(code.as_str(), format!("SSO-E{:03}", i + 1));
        }
    }
}
