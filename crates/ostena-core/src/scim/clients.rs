//! The SCIM clients and their tokens (ADR-0040, section 9), managed by
//! `ostena core scim`.
//!
//! A token is `ostena-scim-` and 256 random bits in base64url. The core
//! shows it once and keeps its SHA-256 only: with that much entropy, there
//! is nothing to guess, so nothing a slow hash would protect. It is looked
//! up at each request: a revocation holds from the next one.

use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::secret::SecretString;
use ostena_crypto::sha256;
use ostena_scope::{Network, normalize};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::audit::{self, Tx};
use crate::error::CoreError;
use crate::identity::sync::is_unique_violation;
use crate::store::{i64_of, notify_audit, unix_now, uuid};

/// What a token starts with: found by the scanners of leaked secrets.
pub const TOKEN_PREFIX: &str = "ostena-scim-";
/// Longest life of a token, days.
pub const MAX_TOKEN_DAYS: u32 = 365;
/// Life of a token when none is asked, days.
pub const DEFAULT_TOKEN_DAYS: u32 = 180;
/// Longest overlap of two tokens, hours.
pub const MAX_OVERLAP_HOURS: u32 = 168;
/// Longest time an announced departure in number is admitted, hours.
pub const MAX_ALLOWANCE_HOURS: u32 = 168;
/// Most networks a client may be bound to.
const MAX_ADDRESSES: usize = 16;

/// An authenticated client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// Its identifier.
    pub id: Uuid,
    /// Its name, in the audit chain.
    pub name: String,
    /// The only source it may change.
    pub source: String,
    /// When the token it presented expires, Unix seconds.
    pub expires_at: u64,
}

/// One client, for `ostena core scim list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRow {
    /// Its name.
    pub name: String,
    /// Its source.
    pub source: String,
    /// The networks it may call from; empty: any.
    pub addresses: Vec<String>,
    /// Whether it is revoked.
    pub revoked: bool,
    /// The expiries of its tokens still valid, Unix seconds.
    pub tokens: Vec<u64>,
    /// People it announced and still presents.
    pub people: u64,
}

fn invalid(message: impl Into<String>) -> CoreError {
    CoreError::Invalid(message.into())
}

fn check_days(days: u32) -> Result<(), CoreError> {
    if (1..=MAX_TOKEN_DAYS).contains(&days) {
        Ok(())
    } else {
        Err(invalid(format!(
            "durée du jeton : de 1 à {MAX_TOKEN_DAYS} jours attendus"
        )))
    }
}

fn admin_event(kind: EventKind, actor: &str, name: &str, source: &str) -> Event {
    Event::new(kind, Outcome::Success, ActorKind::Admin, actor)
        .text(field::SCIM_CLIENT, name)
        .text(field::IDENTITY_SOURCE, source)
}

/// Draws a token for `client` and stores its digest.
async fn issue(
    tx: &mut Tx<'_>,
    client: Uuid,
    days: u32,
    now: u64,
) -> Result<(SecretString, u64), CoreError> {
    let random = |e: ostena_crypto::CryptoError| CoreError::Keys(format!("aléa : {e}"));
    let secret = Zeroizing::new(ostena_crypto::rand::array::<32>().map_err(random)?);
    let mut text = String::with_capacity(TOKEN_PREFIX.len() + 43);
    text.push_str(TOKEN_PREFIX);
    URL_SAFE_NO_PAD.encode_string(secret.as_slice(), &mut text);
    let digest = sha256::digest(text.as_bytes());
    let token = SecretString::from(text);
    let expires_at = now + u64::from(days) * 86_400;
    sqlx::query!(
        "INSERT INTO scim_token (digest, client_id, issued_at, expires_at)
         VALUES ($1, $2::text::uuid, $3, $4)",
        &digest[..],
        client.to_string(),
        i64_of(now),
        i64_of(expires_at),
    )
    .execute(&mut **tx)
    .await?;
    Ok((token, expires_at))
}

/// Creates the client `name` of `source`, one of `sources` (the federated
/// ones of the configuration), and its first token.
///
/// # Errors
///
/// [`CoreError::Invalid`] for a name, a source, an address or a life
/// refused, or if the source already has a client; [`CoreError::AuditWrite`],
/// [`CoreError::Database`].
pub async fn create(
    pool: &PgPool,
    name: &str,
    source: &str,
    sources: &[&str],
    addresses: &[String],
    days: u32,
) -> Result<SecretString, CoreError> {
    let name_ok = (1..=32).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !name_ok {
        return Err(invalid(
            "nom du client : de 1 à 32 minuscules, chiffres et tirets attendus, sans tiret en tête",
        ));
    }
    if !sources.contains(&source) {
        return Err(invalid(format!(
            "source {source} : une source OIDC ou SAML de la configuration est attendue ; le core \
             lit lui-même les annuaires, et les comptes locaux ne se provisionnent pas"
        )));
    }
    check_days(days)?;
    if addresses.len() > MAX_ADDRESSES {
        return Err(invalid(format!("{MAX_ADDRESSES} adresses au plus")));
    }
    let addresses = addresses
        .iter()
        .map(|a| {
            Network::parse(a)
                .map(|n| n.to_string())
                .map_err(|e| invalid(format!("adresse {a} : {}", e.message())))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let id = Uuid::random().map_err(|e| CoreError::Keys(format!("aléa : {e}")))?;
    let now = unix_now();
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let inserted = sqlx::query!(
        "INSERT INTO scim_client (id, name, source, addresses, created_by)
         VALUES ($1::text::uuid, $2, $3, $4, $5)",
        id.to_string(),
        name,
        source,
        &addresses,
        actor,
    )
    .execute(&mut *tx)
    .await;
    if let Err(e) = inserted {
        if is_unique_violation(&e) {
            return Err(invalid(format!(
                "le nom {name} a déjà servi, ou la source {source} a déjà un client actif \
                 (ostena core scim list)"
            )));
        }
        return Err(e.into());
    }
    let (token, expires_at) = issue(&mut tx, id, days, now).await?;
    notify_audit(&mut tx).await?;
    let mut created = admin_event(EventKind::ScimClientCreated, &actor, name, source);
    if !addresses.is_empty() {
        created = created.text(
            field::ADDRESSES,
            crate::store::truncate(&addresses.join(",")),
        );
    }
    audit::append_many(
        &mut tx,
        vec![
            created,
            admin_event(EventKind::ScimTokenIssued, &actor, name, source)
                .u64(field::EXPIRES_AT, expires_at),
        ],
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
    Ok(token)
}

struct Active {
    id: Uuid,
    source: String,
}

async fn active(tx: &mut Tx<'_>, name: &str) -> Result<Active, CoreError> {
    let row = sqlx::query!(
        r#"SELECT id::text AS "id!", source FROM scim_client
           WHERE name = $1 AND revoked_at IS NULL FOR UPDATE"#,
        name,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| CoreError::NotFound(format!("client SCIM actif {name}")))?;
    Ok(Active {
        id: uuid(&row.id)?,
        source: row.source,
    })
}

/// A new token for `name`; the former one stays valid `overlap_hours` at
/// most (0: refused at once), any older one no longer.
///
/// # Errors
///
/// [`CoreError::Invalid`], [`CoreError::NotFound`],
/// [`CoreError::AuditWrite`], [`CoreError::Database`].
pub async fn rotate(
    pool: &PgPool,
    name: &str,
    days: u32,
    overlap_hours: u32,
) -> Result<SecretString, CoreError> {
    check_days(days)?;
    if overlap_hours > MAX_OVERLAP_HOURS {
        return Err(invalid(format!(
            "recouvrement : {MAX_OVERLAP_HOURS} heures au plus"
        )));
    }
    let now = unix_now();
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let client = active(&mut tx, name).await?;
    sqlx::query!(
        "DELETE FROM scim_token
         WHERE client_id = $1::text::uuid
           AND ($2 OR expires_at <= $3
                OR digest <> (SELECT digest FROM scim_token WHERE client_id = $1::text::uuid
                              ORDER BY issued_at DESC, expires_at DESC, digest LIMIT 1))",
        client.id.to_string(),
        overlap_hours == 0,
        i64_of(now),
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        "UPDATE scim_token SET expires_at = LEAST(expires_at, $2)
         WHERE client_id = $1::text::uuid",
        client.id.to_string(),
        i64_of(now + u64::from(overlap_hours) * 3_600),
    )
    .execute(&mut *tx)
    .await?;
    let (token, expires_at) = issue(&mut tx, client.id, days, now).await?;
    notify_audit(&mut tx).await?;
    audit::append(
        &mut tx,
        admin_event(EventKind::ScimTokenIssued, &actor, name, &client.source)
            .u64(field::EXPIRES_AT, expires_at),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))?;
    Ok(token)
}

/// Revokes `name` for good: its next request is refused. What it announced
/// stays as it is: people active, disabled, in their groups. With
/// `release`, the people it still presents go back to what their provider
/// asserts at their logins; those it declared gone stay refused.
///
/// # Errors
///
/// [`CoreError::NotFound`], [`CoreError::Database`].
pub async fn revoke(pool: &PgPool, name: &str, release: bool) -> Result<(), CoreError> {
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let client = active(&mut tx, name).await?;
    sqlx::query!(
        "DELETE FROM scim_token WHERE client_id = $1::text::uuid",
        client.id.to_string(),
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        "UPDATE scim_client SET revoked_at = now(), revoked_by = $2 WHERE id = $1::text::uuid",
        client.id.to_string(),
        actor,
    )
    .execute(&mut *tx)
    .await?;
    if release {
        sqlx::query!(
            "DELETE FROM scim_user s USING app_user u
             WHERE u.id = s.user_id AND u.source = $1 AND s.departed_at IS NULL",
            client.source,
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!("DELETE FROM scim_group WHERE source = $1", client.source)
            .execute(&mut *tx)
            .await?;
    }
    notify_audit(&mut tx).await?;
    audit::append_protective(
        &mut tx,
        admin_event(EventKind::ScimClientRevoked, &actor, name, &client.source)
            .bool(field::RELEASED, release),
    )
    .await;
    tx.commit().await?;
    Ok(())
}

/// Admits `count` people more than the guard for `hours`: a departure in
/// number the administrator knows of.
///
/// # Errors
///
/// [`CoreError::Invalid`], [`CoreError::NotFound`],
/// [`CoreError::AuditWrite`], [`CoreError::Database`].
pub async fn allow_departures(
    pool: &PgPool,
    name: &str,
    count: u32,
    hours: u32,
) -> Result<(), CoreError> {
    if !(1..=100_000).contains(&count) || !(1..=MAX_ALLOWANCE_HOURS).contains(&hours) {
        return Err(invalid(format!(
            "de 1 à 100000 personnes et de 1 à {MAX_ALLOWANCE_HOURS} heures attendues"
        )));
    }
    let until = unix_now() + u64::from(hours) * 3_600;
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let client = active(&mut tx, name).await?;
    sqlx::query!(
        "UPDATE scim_client SET extra_departures = $2, extra_until = $3
         WHERE id = $1::text::uuid",
        client.id.to_string(),
        i32::try_from(count).unwrap_or(i32::MAX),
        i64_of(until),
    )
    .execute(&mut *tx)
    .await?;
    notify_audit(&mut tx).await?;
    audit::append(
        &mut tx,
        admin_event(
            EventKind::ScimDeparturesAllowed,
            &actor,
            name,
            &client.source,
        )
        .u64(field::DEPARTURES_LIMIT, u64::from(count))
        .u64(field::EXPIRES_AT, until),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))
}

/// Every client, the active ones first.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn list(pool: &PgPool) -> Result<Vec<ClientRow>, CoreError> {
    let rows = sqlx::query!(
        r#"SELECT c.name, c.source, c.addresses, c.revoked_at IS NOT NULL AS "revoked!",
                  ARRAY(SELECT t.expires_at FROM scim_token t
                        WHERE t.client_id = c.id AND t.expires_at > $1
                        ORDER BY t.expires_at DESC) AS "tokens!",
                  (SELECT count(*) FROM scim_user s JOIN app_user u ON u.id = s.user_id
                   WHERE u.source = c.source AND s.departed_at IS NULL) AS "people!"
           FROM scim_client c ORDER BY c.revoked_at IS NOT NULL, c.name"#,
        i64_of(unix_now()),
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| ClientRow {
            name: r.name,
            source: r.source,
            addresses: r.addresses,
            revoked: r.revoked,
            tokens: r.tokens.into_iter().map(audit::u64_of).collect(),
            people: audit::u64_of(r.people),
        })
        .collect())
}

/// Whether `ip` is in `network`, written by [`Network`].
fn contains(network: &str, ip: IpAddr) -> bool {
    let parsed = network
        .split_once('/')
        .and_then(|(a, p)| Some((a.parse::<IpAddr>().ok()?, p.parse::<u32>().ok()?)));
    let bits = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => (u128::from(v4.to_bits()), 32),
        IpAddr::V6(v6) => (v6.to_bits(), 128),
    };
    let Some((address, prefix)) = parsed else {
        return false;
    };
    let ((a, width), (b, other)) = (bits(address), bits(ip));
    width == other
        && prefix <= width
        // A shift by the whole width of the type: every address.
        && (a ^ b).checked_shr(width - prefix).unwrap_or(0) == 0
}

/// The client whose token is `presented`, if it is valid at `now` and may
/// call from `peer`.
///
/// # Errors
///
/// [`CoreError::Database`].
pub async fn authenticate(
    pool: &PgPool,
    presented: &str,
    peer: IpAddr,
    now: u64,
) -> Result<Option<Client>, CoreError> {
    if presented.len() != TOKEN_PREFIX.len() + 43 || !presented.starts_with(TOKEN_PREFIX) {
        return Ok(None);
    }
    let digest = sha256::digest(presented.as_bytes());
    let Some(row) = sqlx::query!(
        r#"SELECT c.id::text AS "id!", c.name, c.source, c.addresses, t.expires_at
           FROM scim_token t JOIN scim_client c ON c.id = t.client_id
           WHERE t.digest = $1 AND t.expires_at > $2 AND c.revoked_at IS NULL"#,
        &digest[..],
        i64_of(now),
    )
    .fetch_optional(pool)
    .await?
    else {
        return Ok(None);
    };
    let (peer, _) = normalize(peer);
    if !row.addresses.is_empty() && !row.addresses.iter().any(|n| contains(n, peer)) {
        return Ok(None);
    }
    Ok(Some(Client {
        id: uuid(&row.id)?,
        name: row.name,
        source: row.source,
        expires_at: audit::u64_of(row.expires_at),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_contain_their_addresses_only() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for (network, address, inside) in [
            ("10.0.0.0/8", "10.255.0.1", true),
            ("10.0.0.0/8", "11.0.0.1", false),
            ("10.0.0.5/32", "10.0.0.5", true),
            ("10.0.0.5/32", "10.0.0.4", false),
            ("0.0.0.0/0", "192.0.2.1", true),
            ("0.0.0.0/0", "2001:db8::1", false),
            ("::/0", "2001:db8::1", true),
            ("2001:db8::/32", "2001:db8:1::1", true),
            ("2001:db8::/32", "2001:db9::1", false),
            ("", "10.0.0.1", false),
            ("10.0.0.0/33", "10.0.0.1", false),
        ] {
            assert_eq!(
                contains(network, ip(address)),
                inside,
                "{network} {address}"
            );
        }
    }
}
