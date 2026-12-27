//! The link by which a person chooses their password and pairs their
//! authenticator application (ADR-0052, section 2).
//!
//! The token has 256 random bits; the database keeps its SHA-256 only. The
//! TOTP secret is born with the invitation, sealed under
//! `core.login.totp_key`, and is shown to whoever holds the link. The
//! factors of the account change only when the link is used: a new link
//! made by mistake locks nobody out.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::api::people::NewPerson;
use ostena_common::secret::SecretString;
use ostena_crypto::totp::{TotpAlgorithm, TotpSecret};
use ostena_policy::roles::Separation;
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use zeroize::Zeroizing;

use super::{PeopleCode, PeopleError, groups, refused};
use crate::audit::{self, Tx};
use crate::credential::{self, TotpKey};
use crate::erasure;
use crate::error::CoreError;
use crate::inventory::{self, Admin, RoleGrant};
use crate::store::{i64_of, notify_audit, truncate, uuid};

/// How long a link works, seconds: three days.
pub const LINK_SECS: u64 = 3 * 86_400;
/// Bytes of a token.
const TOKEN_BYTES: usize = 32;

/// What new TOTP secrets are made with.
#[derive(Debug, Clone, Copy)]
pub struct Factors<'a> {
    /// `core.login.totp_key`.
    pub key: &'a TotpKey,
    /// `core.login.totp_algorithm`.
    pub algorithm: TotpAlgorithm,
}

/// A new link. No `Debug`: whoever has the token takes the account.
pub struct Issued {
    /// The person.
    pub user: Uuid,
    /// The token, shown once.
    pub token: SecretString,
    /// End of the link, Unix seconds.
    pub expires_at: u64,
}

/// The SHA-256 of `token`, as the database keeps it; `None` if it is not
/// 32 bytes in base64url.
fn digest_of(token: &SecretString) -> Option<[u8; 32]> {
    // SECRET-EXPOSURE: decoded to be hashed, the bytes are erased.
    #[expect(clippy::disallowed_methods)]
    let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(token.expose_secret()).ok()?);
    (raw.len() == TOKEN_BYTES).then(|| ostena_crypto::sha256::digest(&raw))
}

/// Writes the invitation of `user`, which replaces the one before, and
/// returns the link and its record.
async fn issue(
    tx: &mut Tx<'_>,
    admin: Admin,
    actor: &str,
    user: Uuid,
    name: &str,
    factors: Factors<'_>,
    now: u64,
) -> Result<(Issued, Event), CoreError> {
    let keys = |e: &dyn std::fmt::Display| CoreError::Keys(e.to_string());
    let raw = Zeroizing::new(ostena_crypto::rand::array::<TOKEN_BYTES>().map_err(|e| keys(&e))?);
    let secret = TotpSecret::generate(factors.algorithm).map_err(|e| keys(&e))?;
    let sealed = factors.key.seal(user, &secret)?;
    let expires_at = now.saturating_add(LINK_SECS);
    sqlx::query!(
        "INSERT INTO user_invitation
             (user_id, token_sha256, totp_secret, totp_algorithm, created_by, expires_at)
         VALUES ($1::text::uuid, $2, $3, $4, $5, $6)
         ON CONFLICT (user_id) DO UPDATE
         SET token_sha256 = EXCLUDED.token_sha256, totp_secret = EXCLUDED.totp_secret,
             totp_algorithm = EXCLUDED.totp_algorithm, created_by = EXCLUDED.created_by,
             created_at = now(), expires_at = EXCLUDED.expires_at",
        user.to_string(),
        &ostena_crypto::sha256::digest(&raw[..])[..],
        sealed,
        factors.algorithm.as_str(),
        actor,
        i64_of(expires_at),
    )
    .execute(&mut **tx)
    .await?;
    let event = admin
        .event(EventKind::UserInvited, actor.to_owned())
        .uuid(field::USER_ID, user.to_bytes())
        .text(field::NAME, name)
        .u64(field::EXPIRES_AT, expires_at);
    let issued = Issued {
        user,
        token: SecretString::from(URL_SAFE_NO_PAD.encode(&raw[..])),
        expires_at,
    };
    Ok((issued, event))
}

/// Creates the account of `person` (checked by the parser), with their
/// groups and roles, and their link: all of it, or nothing.
///
/// # Errors
///
/// [`PeopleError::Advice`] (`POL-E006`) for incompatible roles without
/// `despite_advice`, [`PeopleError::Refused`] (`PPL-E005`),
/// [`PeopleError::Core`] ([`CoreError::Exists`] for a name taken).
pub async fn invite(
    pool: &PgPool,
    admin: Admin,
    person: &NewPerson,
    separation: Separation,
    factors: Factors<'_>,
    now: u64,
) -> Result<Issued, PeopleError> {
    let id = inventory::new_id()?;
    let mut tx = pool.begin().await?;
    let actor = admin.actor(&mut tx).await?;
    sqlx::query!(
        "INSERT INTO app_user (id, name, display_name) VALUES ($1::text::uuid, $2, $3)",
        id.to_string(),
        person.name,
        person.display_name,
    )
    .execute(&mut *tx)
    .await
    .map_err(inventory::unique("cet utilisateur"))?;
    let mut events = vec![
        admin
            .event(EventKind::UserCreated, actor.clone())
            .uuid(field::USER_ID, id.to_bytes())
            .text(field::NAME, person.name.as_str())
            .text(field::DISPLAY_NAME, truncate(&person.display_name)),
    ];
    for group in &person.groups {
        events.extend(groups::join(&mut tx, admin, &actor, uuid(group)?, id).await?);
    }
    let roles = RoleGrant {
        admin,
        actor: actor.clone(),
        separation,
        despite_advice: person.despite_advice,
    };
    super::administration::check_ends(&person.administration, now)?;
    for role in &person.administration {
        events.extend(roles.insert(&mut tx, id, &person.name, role).await?);
    }
    let (issued, event) = issue(&mut tx, admin, &actor, id, &person.name, factors, now).await?;
    events.push(event);
    commit(tx, events).await?;
    tracing::info!(event = "user.invited", user = %id);
    Ok(issued)
}

/// A new link for the person `id`, who keeps their factors until they use
/// it.
///
/// # Errors
///
/// [`PeopleError::Refused`] (`PPL-E004`, `PPL-E006`), [`PeopleError::Core`].
pub async fn renew(
    pool: &PgPool,
    admin: Admin,
    id: Uuid,
    factors: Factors<'_>,
    now: u64,
) -> Result<Issued, PeopleError> {
    let mut tx = pool.begin().await?;
    let actor = admin.actor(&mut tx).await?;
    let user = sqlx::query!(
        r#"SELECT name, state = 'active' AS "active!", source = 'local' AS "local!"
           FROM app_user WHERE id = $1::text::uuid AND erased_at IS NULL FOR SHARE"#,
        id.to_string(),
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("utilisateur {id}")))?;
    if !user.local {
        return refused(PeopleCode::SourceAccount);
    }
    if !user.active {
        return refused(PeopleCode::DisabledAccount);
    }
    let (issued, event) = issue(&mut tx, admin, &actor, id, &user.name, factors, now).await?;
    commit(tx, vec![event]).await?;
    tracing::info!(event = "user.invited", user = %id);
    Ok(issued)
}

/// Writes granting records, then commits: all or nothing.
async fn commit(mut tx: Tx<'_>, events: Vec<Event>) -> Result<(), CoreError> {
    notify_audit(&mut tx).await?;
    audit::append_many(&mut tx, events).await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))
}

/// An open invitation. No `Debug`: it holds the TOTP secret.
pub struct Invited {
    /// The person.
    pub user: Uuid,
    /// Login name.
    pub name: String,
    /// Name to read.
    pub display_name: String,
    /// End of the link, Unix seconds.
    pub expires_at: u64,
    /// The TOTP secret to pair.
    pub secret: TotpSecret,
}

/// The invitation of `token`, if it works at `now`.
///
/// # Errors
///
/// [`PeopleError::Refused`] (`PPL-E001`), always the same for a token
/// unknown, used, replaced or too old; [`PeopleError::Core`].
pub async fn open(
    pool: &PgPool,
    key: &TotpKey,
    token: &SecretString,
    now: u64,
) -> Result<Invited, PeopleError> {
    let Some(digest) = digest_of(token) else {
        return refused(PeopleCode::InvalidLink);
    };
    let row = sqlx::query!(
        r#"SELECT u.id::text AS "id!", u.name, u.display_name, i.expires_at, i.totp_secret,
                  i.totp_algorithm
           FROM user_invitation i JOIN app_user u ON u.id = i.user_id
           WHERE i.token_sha256 = $1 AND i.expires_at > $2 AND u.state = 'active'"#,
        &digest[..],
        i64_of(now),
    )
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return refused(PeopleCode::InvalidLink);
    };
    let user = uuid(&row.id)?;
    let algorithm = TotpAlgorithm::parse(&row.totp_algorithm).ok_or_else(|| {
        CoreError::Database(format!("algorithme TOTP inconnu : {}", row.totp_algorithm))
    })?;
    Ok(Invited {
        user,
        name: row.name,
        display_name: row.display_name,
        expires_at: u64::try_from(row.expires_at).unwrap_or(0),
        secret: key.open(user, algorithm, &row.totp_secret)?,
    })
}

/// What a person chose, checked: see [`check`].
pub struct Chosen {
    invited: Invited,
    /// The TOTP step of the code.
    step: u64,
}

/// Checks what the holder of `token` chose, before the password is hashed.
///
/// # Errors
///
/// [`PeopleError::Refused`] (`PPL-E001` to `PPL-E003`),
/// [`PeopleError::Core`].
pub async fn check(
    pool: &PgPool,
    key: &TotpKey,
    token: &SecretString,
    password: &SecretString,
    code: &SecretString,
    now: u64,
) -> Result<Chosen, PeopleError> {
    let invited = open(pool, key, token, now).await?;
    if credential::check_password(password).is_err() {
        return refused(PeopleCode::WeakPassword);
    }
    let Ok(step) = invited.secret.verify(code, now, 0) else {
        return refused(PeopleCode::WrongCode);
    };
    Ok(Chosen { invited, step })
}

/// Uses the link of `token`: the account gets the password of digest
/// `password_hash` and the TOTP secret of the invitation, in place of
/// every factor it had, and its open login sessions are revoked. The step
/// of the code stays usable once more, for the login that follows.
/// Returns the login name.
///
/// # Errors
///
/// [`PeopleError::Refused`] (`PPL-E001`) if the link was used meanwhile,
/// [`PeopleError::Core`].
pub async fn accept(
    pool: &PgPool,
    key: &TotpKey,
    token: &SecretString,
    chosen: Chosen,
    password_hash: &str,
    client: &str,
) -> Result<String, PeopleError> {
    let Chosen { invited, step } = chosen;
    let (Some(digest), user) = (digest_of(token), invited.user) else {
        return refused(PeopleCode::InvalidLink);
    };
    let mut tx = pool.begin().await?;
    // Lock order (ADR-0014): the user, then their login sessions.
    let active = sqlx::query_scalar!(
        r#"SELECT state = 'active' AS "active!" FROM app_user
           WHERE id = $1::text::uuid FOR UPDATE"#,
        user.to_string(),
    )
    .fetch_optional(&mut *tx)
    .await?;
    let consumed = sqlx::query!(
        "DELETE FROM user_invitation WHERE user_id = $1::text::uuid AND token_sha256 = $2",
        user.to_string(),
        &digest[..],
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if active != Some(true) || consumed != 1 {
        return refused(PeopleCode::InvalidLink);
    }
    let erased = erasure::erase_factors(&mut tx, user).await?;
    let algorithm = invited.secret.algorithm();
    sqlx::query!(
        "INSERT INTO user_credential
             (user_id, password_hash, password_changed_at, totp_secret, totp_algorithm,
              totp_pending, totp_enrolled_at, totp_last_step)
         VALUES ($1::text::uuid, $2, now(), $3, $4, false, now(), $5)
         ON CONFLICT (user_id) DO UPDATE
         SET password_hash = EXCLUDED.password_hash, password_changed_at = now(),
             totp_secret = EXCLUDED.totp_secret, totp_algorithm = EXCLUDED.totp_algorithm,
             totp_pending = false, totp_enrolled_at = now(),
             totp_last_step = EXCLUDED.totp_last_step,
             failed_attempts = 0, last_failure_at = NULL, locked_until = NULL",
        user.to_string(),
        password_hash,
        key.seal(user, &invited.secret)?,
        algorithm.as_str(),
        i64_of(step.saturating_sub(1)),
    )
    .execute(&mut *tx)
    .await?;
    let by = format!("user:{user}");
    let revoked = inventory::revoke_logins(&mut tx, user, &by, NEW_FACTORS).await?;
    let own = |kind| {
        Event::new(kind, Outcome::Success, ActorKind::User, user.to_string())
            .uuid(field::USER_ID, user.to_bytes())
            .text(field::CHANNEL, "web")
    };
    let mut events = vec![own(EventKind::UserInvitationUsed).text(field::CLIENT_ADDR, client)];
    events.extend(revoked.iter().map(|session| {
        own(EventKind::LoginSessionRevoked)
            .uuid(field::LOGIN_SESSION, session.to_bytes())
            .text(field::REASON, NEW_FACTORS)
    }));
    events.extend(
        erased.map(|factors| own(EventKind::UserFactorsErased).text(field::FACTORS, factors)),
    );
    events.push(own(EventKind::UserPasswordSet).text(field::NAME, invited.name.as_str()));
    events.push(
        own(EventKind::UserTotpEnrolled)
            .text(field::NAME, invited.name.as_str())
            .text(field::HMAC, algorithm.as_str()),
    );
    commit(tx, events).await?;
    tracing::info!(event = "user.invitation_used", user = %user, revoked_sessions = revoked.len());
    Ok(invited.name)
}

const NEW_FACTORS: &str = "nouveau mot de passe choisi par un lien de connexion";

/// Deletes the links too old to work. Returns how many.
pub(crate) async fn purge(tx: &mut Tx<'_>, now: u64) -> Result<u64, CoreError> {
    Ok(sqlx::query!(
        "DELETE FROM user_invitation WHERE expires_at <= $1",
        i64_of(now)
    )
    .execute(&mut **tx)
    .await?
    .rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_whole_token_has_a_digest() {
        let raw = [7_u8; TOKEN_BYTES];
        let token = |s: String| SecretString::from(s);
        assert_eq!(
            digest_of(&token(URL_SAFE_NO_PAD.encode(raw))),
            Some(ostena_crypto::sha256::digest(&raw))
        );
        for bad in [
            String::new(),
            URL_SAFE_NO_PAD.encode(&raw[1..]),
            format!("{}=", URL_SAFE_NO_PAD.encode(raw)),
            "é".repeat(20),
        ] {
            assert_eq!(digest_of(&token(bad)), None);
        }
    }
}
