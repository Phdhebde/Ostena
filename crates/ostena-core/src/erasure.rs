//! Erasure of the accounts (ADR-0033, section 7): what a person who left
//! leaves in the database of the core.
//!
//! - **At the disabling**, the factors go ([`erase_factors`]): password
//!   digest, TOTP secret, `WebAuthn` keys, in the transaction of the
//!   disabling (`user.factors_erased`). An account enabled again by its
//!   source has no second factor left: its logins are refused until a new
//!   enrolment. When the source only stopped showing the account (absent,
//!   locked, out of the ruled groups), which an incident of the directory
//!   also does to everyone at once and which the source lifts by itself,
//!   the account is disabled at once but its factors go [`DOUBT_SECS`]
//!   later, at the hourly pass, unless the source shows it again.
//! - **Past `core.retention.accounts_days`**, or on `ostena core user
//!   erase` ([`erase_user`]), the account is erased (`user.erased`): its
//!   row keeps its UUID and nothing else; its roles, memberships, rights,
//!   rules and requests are deleted, except those a grant still kept was
//!   issued under, revoked and without reason. The row goes once nothing
//!   refers to it ([`remove_emptied`]). What opened their names in the
//!   audit chain is destroyed ([`crate::audit_names`], ADR-0036): the
//!   records stay, and name nobody any more.
//!
//! An account is not erased while it is active, while a litigation hold
//! needs it, nor while its source may still present it as active: the next
//! synchronisation, or login, would create it again, active, although an
//! administrator disabled it. The proof is in the database
//! (`source_gone_at`), written by the synchronisation. A source that is not
//! a configured directory (an identity provider, a source removed) says
//! nothing between two logins: its silence for `accounts_days` is the
//! proof. An identity provider that announces the person through SCIM does
//! say it (ADR-0040, section 9): as long as it presents them, no erasure.
//!
//! The database enforces the essential on its side (migration 31): the
//! service role can empty only a disabled account that is not held, and
//! delete only an emptied row.

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::config::CoreConfig;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

use crate::audit::{self, Tx};
use crate::error::CoreError;
use crate::name_mac::NameMac;
use crate::retention::{BATCH, commit_granting, lock, reason_of};
use crate::store::{i64_of, uuid};

/// How long the absence of an account in its source stays in doubt, in
/// seconds: three days, a weekend included.
pub const DOUBT_SECS: u64 = 3 * 86_400;
const DAY: u64 = 86_400;
/// The display name of an erased account (checked by the database).
pub const ERASED_DISPLAY_NAME: &str = "compte effacé";
/// What replaces the reasons of an erased account (checked by the
/// database).
pub const ERASED_REASON: &str = "motif effacé avec le compte";

/// The names of the LDAPS directories of `config`: the sources whose
/// synchronisation says when an account is gone.
pub fn directories(config: &CoreConfig) -> Vec<String> {
    config.identity.as_ref().map_or_else(Vec::new, |identity| {
        identity.ldap.iter().map(|s| s.name.clone()).collect()
    })
}

/// Deletes the password digest, the TOTP secret and the `WebAuthn` keys of
/// `id`, locked by the caller and no longer active. The failure counters
/// and the lockout stay until the erasure. Returns what was deleted, comma
/// separated, or `None` if there was nothing.
///
/// # Errors
///
/// [`CoreError::Database`].
pub(crate) async fn erase_factors(tx: &mut Tx<'_>, id: Uuid) -> Result<Option<String>, CoreError> {
    // The link to choose new ones goes too (ADR-0052).
    sqlx::query!(
        "DELETE FROM user_invitation WHERE user_id = $1::text::uuid",
        id.to_string(),
    )
    .execute(&mut **tx)
    .await?;
    let held = sqlx::query!(
        r#"SELECT password_hash IS NOT NULL AS "password!", totp_secret IS NOT NULL AS "totp!"
           FROM user_credential WHERE user_id = $1::text::uuid FOR UPDATE"#,
        id.to_string(),
    )
    .fetch_optional(&mut **tx)
    .await?;
    let (password, totp) = held.map_or((false, false), |h| (h.password, h.totp));
    if password || totp {
        sqlx::query!(
            "UPDATE user_credential
             SET password_hash = NULL, password_changed_at = NULL, totp_secret = NULL,
                 totp_algorithm = NULL, totp_pending = false, totp_enrolled_at = NULL,
                 totp_last_step = 0
             WHERE user_id = $1::text::uuid",
            id.to_string(),
        )
        .execute(&mut **tx)
        .await?;
    }
    let webauthn = sqlx::query!(
        "DELETE FROM webauthn_credential WHERE user_id = $1::text::uuid",
        id.to_string(),
    )
    .execute(&mut **tx)
    .await?
    .rows_affected()
        > 0;
    let factors: Vec<&str> = [
        (password, "password"),
        (totp, "totp"),
        (webauthn, "webauthn"),
    ]
    .into_iter()
    .filter_map(|(deleted, name)| deleted.then_some(name))
    .collect();
    Ok((!factors.is_empty()).then(|| factors.join(",")))
}

/// `event` (`user.factors_erased`) for the `factors` of `id`.
pub(crate) fn factors_event(event: Event, id: Uuid, factors: &str) -> Event {
    event
        .uuid(field::USER_ID, id.to_bytes())
        .text(field::FACTORS, factors)
}

/// One batch of disabled accounts that still have factors: those disabled
/// before the update, and those whose absence from their source is
/// established at `now`. Returns the accounts and what was deleted.
pub(crate) async fn erase_due_factors(
    tx: &mut Tx<'_>,
    now: u64,
) -> Result<Vec<(Uuid, String)>, CoreError> {
    let due = sqlx::query_scalar!(
        r#"SELECT u.id::text AS "id!" FROM app_user u
           WHERE u.state = 'disabled'
             AND (NOT u.directory_disabled OR COALESCE(u.source_gone_at, 0) <= $1)
             AND (EXISTS (SELECT 1 FROM user_credential c
                          WHERE c.user_id = u.id
                            AND (c.password_hash IS NOT NULL OR c.totp_secret IS NOT NULL))
                  OR EXISTS (SELECT 1 FROM webauthn_credential w WHERE w.user_id = u.id))
           ORDER BY u.disabled_at, u.id
           LIMIT $2
           FOR UPDATE OF u"#,
        i64_of(now),
        i64_of(BATCH as u64),
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut erased = Vec::with_capacity(due.len());
    for id in &due {
        let id = uuid(id)?;
        if let Some(factors) = erase_factors(tx, id).await? {
            erased.push((id, factors));
        }
    }
    Ok(erased)
}

/// One batch of accounts disabled before `limit` that may be erased at
/// `now`, locked: neither held nor possibly still active in their source
/// (`directories`: the sources that are synchronised).
pub(crate) async fn due_accounts(
    tx: &mut Tx<'_>,
    limit: u64,
    now: u64,
    directories: &[String],
) -> Result<Vec<String>, CoreError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT u.id::text AS "id!" FROM app_user u
           WHERE u.state = 'disabled' AND u.erased_at IS NULL
             AND u.disabled_at < to_timestamp($1::bigint)
             AND (u.source = 'local'
                  OR u.source_gone_at <= $2
                  OR (u.source <> ALL($3::text[]) AND COALESCE(u.synced_at, 0) < $1
                      AND NOT scim_presents(u.id)))
             AND NOT account_held(u.id)
           ORDER BY u.disabled_at, u.id
           LIMIT $4
           FOR UPDATE OF u"#,
        i64_of(limit),
        i64_of(now),
        directories,
        i64_of(BATCH as u64),
    )
    .fetch_all(&mut **tx)
    .await?)
}

/// Empties the accounts `ids`, locked by the caller: each row keeps its
/// UUID only, what depends on it goes.
pub(crate) async fn erase(tx: &mut Tx<'_>, ids: &[String], now: u64) -> Result<(), CoreError> {
    sqlx::query!(
        "UPDATE app_user
         SET name = id::text, display_name = $2, source = 'local', external_id = NULL,
             directory_dn = NULL, directory_disabled = false, synced_at = NULL,
             source_gone_at = NULL, disabled_reason = NULL, created_at = to_timestamp($3::bigint),
             disabled_at = to_timestamp($3::bigint), erased_at = $3
         WHERE id = ANY($1::text[]::uuid[])",
        ids,
        ERASED_DISPLAY_NAME,
        i64_of(now),
    )
    .execute(&mut **tx)
    .await?;
    strip(tx, ids).await?;
    // What names them in the audit chain (ADR-0036).
    crate::audit_names::forget(tx, ids).await
}

/// Deletes what depends on the erased accounts `ids`. A right, a rule or a
/// request that a kept grant was issued under stays, revoked, without its
/// reason.
async fn strip(tx: &mut Tx<'_>, ids: &[String]) -> Result<(), CoreError> {
    macro_rules! run {
        ($($sql:literal),+ $(,)?) => {
            $(sqlx::query!($sql, ids).execute(&mut **tx).await?;)+
        };
    }
    run!(
        "DELETE FROM webauthn_credential WHERE user_id = ANY($1::text[]::uuid[])",
        "DELETE FROM user_invitation WHERE user_id = ANY($1::text[]::uuid[])",
        "DELETE FROM user_credential WHERE user_id = ANY($1::text[]::uuid[])",
        "DELETE FROM user_role WHERE user_id = ANY($1::text[]::uuid[])",
        // The name at the identity provider (ADR-0040, section 9).
        "DELETE FROM scim_user WHERE user_id = ANY($1::text[]::uuid[])",
        "DELETE FROM user_group_member WHERE user_id = ANY($1::text[]::uuid[])",
        "DELETE FROM device_authorization WHERE user_id = ANY($1::text[]::uuid[])",
        // The review of their rights (ADR-0040, section 10), before the
        // rights themselves. Their own decisions keep the UUID.
        "DELETE FROM dormant_right WHERE user_id = ANY($1::text[]::uuid[])",
        "DELETE FROM right_activity WHERE user_id = ANY($1::text[]::uuid[])",
        "DELETE FROM right_suspension WHERE user_id = ANY($1::text[]::uuid[])",
        "DELETE FROM review_item WHERE user_id = ANY($1::text[]::uuid[])",
        "DELETE FROM review_reviewer WHERE user_id = ANY($1::text[]::uuid[])",
        // The flows and the portal sessions hold the subject at the provider
        // and the address of the workstation.
        "DELETE FROM federated_flow WHERE user_id = ANY($1::text[]::uuid[])
            OR login_session_id IN (SELECT id FROM login_session
                                    WHERE user_id = ANY($1::text[]::uuid[]))",
        "DELETE FROM web_session WHERE login_session_id IN
             (SELECT id FROM login_session WHERE user_id = ANY($1::text[]::uuid[]))",
        // Free text of an administrator.
        "UPDATE login_session SET revocation_reason = NULL
         WHERE user_id = ANY($1::text[]::uuid[]) AND revocation_reason IS NOT NULL",
        "DELETE FROM access_right r WHERE r.user_id = ANY($1::text[]::uuid[])
            AND NOT EXISTS (SELECT 1 FROM access_grant g WHERE g.right_id = r.id)",
        "UPDATE access_right SET revoked_at = now(), revoked_by = 'core'
         WHERE user_id = ANY($1::text[]::uuid[]) AND revoked_at IS NULL",
        // The emergency accesses, reviewed all (`account_held`): their rules
        // first, and before the rules they were opened under (ADR-0039).
        "DELETE FROM access_rule r WHERE r.user_id = ANY($1::text[]::uuid[])
            AND r.emergency_id IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM access_grant g WHERE g.rule_id = r.id)",
        "DELETE FROM emergency_access e WHERE e.user_id = ANY($1::text[]::uuid[])
            AND NOT EXISTS (SELECT 1 FROM access_rule r WHERE r.emergency_id = e.id)",
        "DELETE FROM access_rule r WHERE r.user_id = ANY($1::text[]::uuid[])
            AND NOT EXISTS (SELECT 1 FROM access_grant g WHERE g.rule_id = r.id)
            AND NOT EXISTS (SELECT 1 FROM emergency_access e WHERE e.source_rule_id = r.id)",
        "UPDATE access_rule SET revoked_at = now(), revoked_by = 'core'
         WHERE user_id = ANY($1::text[]::uuid[]) AND revoked_at IS NULL",
        "DELETE FROM access_request q WHERE q.requester_id = ANY($1::text[]::uuid[])
            AND NOT EXISTS (SELECT 1 FROM access_rule r WHERE r.request_id = q.id)",
        // The passwords of the vault they asked to see (ADR-0038): the vault
        // changes by itself those it showed.
        "DELETE FROM password_checkout WHERE user_id = ANY($1::text[]::uuid[])",
    );
    strip_texts(tx, ids).await
}

/// Empties the free texts written by the erased accounts `ids`, or about
/// them, in the rows that stay.
async fn strip_texts(tx: &mut Tx<'_>, ids: &[String]) -> Result<(), CoreError> {
    // Written by the person about someone else.
    sqlx::query!(
        "UPDATE password_checkout SET denial_reason = $2
         WHERE denied_by = ANY($1::text[]::uuid[]) AND denial_reason <> $2",
        ids,
        ERASED_REASON,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "UPDATE password_checkout_approval SET reason = $2
         WHERE approver_id = ANY($1::text[]::uuid[]) AND reason <> $2",
        ids,
        ERASED_REASON,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "UPDATE access_request SET reason = $2
         WHERE requester_id = ANY($1::text[]::uuid[]) AND reason <> $2",
        ids,
        ERASED_REASON,
    )
    .execute(&mut **tx)
    .await?;
    // Written about the person, or by them.
    sqlx::query!(
        "UPDATE access_request SET decision_reason = $2
         WHERE (requester_id = ANY($1::text[]::uuid[]) OR decided_by = ANY($1::text[]::uuid[]))
           AND decision_reason <> $2",
        ids,
        ERASED_REASON,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "UPDATE access_request_approval SET reason = $2
         WHERE (requester_id = ANY($1::text[]::uuid[]) OR approver_id = ANY($1::text[]::uuid[]))
           AND reason <> $2",
        ids,
        ERASED_REASON,
    )
    .execute(&mut **tx)
    .await?;
    // Another system may tie the number to the person.
    sqlx::query!(
        "UPDATE access_request SET ticket = NULL
         WHERE requester_id = ANY($1::text[]::uuid[]) AND ticket IS NOT NULL",
        ids,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "UPDATE emergency_access SET reason = $2, ticket = NULL
         WHERE user_id = ANY($1::text[]::uuid[]) AND (reason <> $2 OR ticket IS NOT NULL)",
        ids,
        ERASED_REASON,
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query!(
        "UPDATE emergency_access SET review_note = $2
         WHERE (user_id = ANY($1::text[]::uuid[]) OR reviewed_by = ANY($1::text[]::uuid[]))
           AND review_note <> $2",
        ids,
        ERASED_REASON,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// One batch of emptied rows that nothing kept refers to any more (no
/// login session, so no grant nor access session; no request decided nor
/// approved, no right nor emergency access reviewed for someone else): deleted, with what the
/// kept grants held back. Returns how many.
pub(crate) async fn remove_emptied(tx: &mut Tx<'_>) -> Result<usize, CoreError> {
    let free = sqlx::query_scalar!(
        r#"SELECT u.id::text AS "id!" FROM app_user u
           WHERE u.erased_at IS NOT NULL
             AND NOT EXISTS (SELECT 1 FROM login_session l WHERE l.user_id = u.id)
             AND NOT EXISTS (SELECT 1 FROM access_request q WHERE q.decided_by = u.id)
             AND NOT EXISTS (SELECT 1 FROM access_request_approval a WHERE a.approver_id = u.id)
             AND NOT EXISTS (SELECT 1 FROM review_item i WHERE i.decided_by = u.id)
             AND NOT EXISTS (SELECT 1 FROM password_checkout c WHERE c.denied_by = u.id)
             AND NOT EXISTS (SELECT 1 FROM password_checkout_approval a
                              WHERE a.approver_id = u.id)
             AND NOT EXISTS (SELECT 1 FROM emergency_access e
                              WHERE e.reviewed_by = u.id OR e.ended_by = u.id)
           ORDER BY u.erased_at, u.id
           LIMIT $1
           FOR UPDATE OF u"#,
        i64_of(BATCH as u64),
    )
    .fetch_all(&mut **tx)
    .await?;
    if free.is_empty() {
        // No statement on the rights nor the rules: it would raise the
        // policy version.
        return Ok(0);
    }
    strip(tx, &free).await?;
    crate::audit_names::forget(tx, &free).await?;
    sqlx::query!(
        "DELETE FROM app_user WHERE id = ANY($1::text[]::uuid[])",
        &free,
    )
    .execute(&mut **tx)
    .await?;
    Ok(free.len())
}

/// Erases the disabled account `name` now, for `reason` (required, as for a
/// hold). `user.erased` is written in the transaction, with the length of
/// the reason and its keyed hash (`mac`), never its text nor the name: the
/// reason is not kept anywhere. `accounts_days` and `directories` are those
/// of the configuration. Returns the UUID of the account.
///
/// # Errors
///
/// [`CoreError::Invalid`] for a reason too short or too long, an active
/// account, one held for a litigation or with an emergency access not
/// reviewed, or one its source may still present
/// as active; [`CoreError::NotFound`]; [`CoreError::Database`] or
/// [`CoreError::AuditWrite`].
pub async fn erase_user(
    pool: &PgPool,
    name: &str,
    reason: &str,
    mac: Option<&NameMac>,
    accounts_days: u32,
    directories: &[String],
    now: u64,
) -> Result<Uuid, CoreError> {
    let reason = reason_of(reason)?;
    let refused = |why: &str| Err(CoreError::Invalid(format!("effacement de {name} : {why}")));
    let mut tx = pool.begin().await?;
    lock(&mut tx).await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let user = sqlx::query!(
        r#"SELECT id::text AS "id!", state, source, source_gone_at, synced_at,
                  account_held(id) AS "held!", scim_presents(id) AS "presented!"
           FROM app_user WHERE name = $1 AND erased_at IS NULL FOR UPDATE"#,
        name,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("utilisateur {name}")))?;
    if user.state != "disabled" {
        return refused("compte actif ; désactivez-le d'abord (ostena core user disable)");
    }
    if user.held {
        return refused(
            "une session gelée pour contentieux s'y rattache (ostena core retention hold list), \
             ou l'un de ses accès d'urgence n'est pas revu (ostena core emergency list)",
        );
    }
    if user.source != "local" {
        let gone = user.source_gone_at;
        let synchronised = directories.contains(&user.source);
        let silent = now.saturating_sub(u64::from(accounts_days) * DAY);
        if gone.is_some_and(|at| at <= i64_of(now)) {
            // Established.
        } else if gone.is_some() {
            return refused(
                "sa source ne le présente plus depuis moins de trois jours ; un incident \
                 d'annuaire aurait le même effet : recommencez passé ce délai",
            );
        } else if synchronised || user.presented {
            return refused(
                "sa source le présente encore comme actif et le recréerait ; désactivez-le ou \
                 retirez-le de l'annuaire, puis attendez la synchronisation suivante",
            );
        } else if user.synced_at.unwrap_or(0) >= i64_of(silent) {
            return refused(&format!(
                "son fournisseur d'identité l'a présenté il y a moins de {accounts_days} jours \
                 (accounts_days) et peut le recréer à la prochaine connexion ; la purge \
                 l'effacera passé ce délai"
            ));
        }
    }
    let id = uuid(&user.id)?;
    erase(&mut tx, std::slice::from_ref(&user.id), now).await?;
    let mut event = Event::new(
        EventKind::UserErased,
        Outcome::Success,
        ActorKind::Admin,
        actor,
    )
    .uuid(field::USER_ID, id.to_bytes())
    .text(field::ORIGIN, "command")
    .u64(field::LENGTH, reason.chars().count() as u64);
    if let Some(mac) = mac {
        event = event
            .bytes(
                field::REASON_HMAC,
                mac.erasure_reason_tag(&id.to_bytes(), reason),
            )
            .text(field::KID, mac.kid());
    }
    commit_granting(tx, event).await?;
    tracing::warn!(event = "user.erased", user = %id, origin = "command", "compte effacé");
    Ok(id)
}
