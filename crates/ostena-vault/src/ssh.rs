//! The authority of the SSH certificates (ADR-0038, section 11): drawn by
//! the first unsealing that finds none, sealed under the master key, never
//! replaced yet. The SSH targets trust it (`TrustedUserCAKeys`), so its
//! private half never leaves the memory of an open vault.
//!
//! Its public half is shown by an **open** vault only: read from the
//! database of a sealed one, it could be the one of whoever writes there,
//! and an administrator would have every target trust it.

use ostena_audit::{Event, EventKind, field};
use ostena_crypto::p256::SigningKey;
use ostena_crypto::vault::{Binding, MasterKey, kid};
use ostena_grant::Grant;
use ostena_ssh::keys;
use ostena_ssh::target_cert::{self, Issued, Session, Source};
use ostena_vault_proto::release::SessionKey;
use sqlx::PgConnection;

use crate::error::VaultError;
use crate::id::Id;
use crate::journal::{Actor, done};
use crate::peers::now;
use crate::sheet::Kind;
use crate::vault::{Keyring, Vault};

/// Type of this key in the binding of its sealed form: never the one of a
/// sheet, nor of the other keys of the vault.
const SSH_AUTHORITY_KIND: u8 = 0xfd;

fn binding(vault: [u8; 16]) -> Binding {
    Binding {
        vault,
        secret: [0; 16],
        version: 1,
        kind: SSH_AUTHORITY_KIND,
    }
}

fn altered() -> VaultError {
    VaultError::Altered("autorité des certificats SSH".into())
}

/// The authority of the database, or a new one with the record of its
/// creation. Refused if sheets need it: it was removed.
pub(crate) async fn load_authority(
    conn: &mut PgConnection,
    keys: &Keyring,
) -> Result<(SigningKey, Option<Event>), VaultError> {
    let binding = binding(keys.vault);
    if let Some(row) = sqlx::query!("SELECT public, sealed FROM ssh_authority")
        .fetch_optional(&mut *conn)
        .await?
    {
        let key = kid(&row.sealed)
            .and_then(|kid| keys.get(kid))
            .and_then(|k| k.open_secret(&row.sealed, &binding).ok())
            .and_then(|pkcs8| SigningKey::from_pkcs8(&pkcs8).ok())
            .filter(|key| key.verifying_key().to_bytes()[..] == row.public)
            .ok_or_else(altered)?;
        return Ok((key, None));
    }
    let needed = sqlx::query_scalar!(
        r#"SELECT EXISTS (SELECT FROM secret_account WHERE kind = $1) AS "needed!""#,
        i16::from(Kind::SshCertificate as u8)
    )
    .fetch_one(&mut *conn)
    .await?;
    if needed {
        return Err(altered());
    }
    let (key, pkcs8) = SigningKey::generate()?;
    let public = key.verifying_key();
    sqlx::query!(
        "INSERT INTO ssh_authority (public, kid, sealed) VALUES ($1, $2, $3)",
        &public.to_bytes()[..],
        &keys.active.kid()[..],
        keys.active.seal(&pkcs8, &binding)?
    )
    .execute(conn)
    .await?;
    let record = done(EventKind::VaultSshAuthorityCreated, Actor::Service)
        .bytes(field::P256_PUBLIC, public.to_bytes())
        .bytes(field::FINGERPRINT, keys::fingerprint_sha256(&public));
    Ok((key, Some(record)))
}

/// Seals the authority under the master key `to`: a rotation.
pub(crate) async fn rewrap(
    conn: &mut PgConnection,
    keys: &Keyring,
    to: &MasterKey,
) -> Result<(), VaultError> {
    let Some(sealed) = sqlx::query_scalar!("SELECT sealed FROM ssh_authority FOR UPDATE")
        .fetch_optional(&mut *conn)
        .await?
    else {
        return Ok(());
    };
    let sealed = kid(&sealed)
        .and_then(|kid| keys.get(kid))
        .ok_or_else(altered)?
        .rewrap(to, &sealed, &binding(keys.vault))
        .map_err(|_| altered())?;
    sqlx::query!(
        "UPDATE ssh_authority SET kid = $1, sealed = $2",
        &to.kid()[..],
        sealed
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// The certificate of the session that `grant` opens, for the key that the
/// agent proved, of use from `sources` only.
pub(crate) fn certify(
    keys: &Keyring,
    grant: &Grant,
    account: &str,
    key: &SessionKey,
    sources: &[Source],
) -> Result<Issued, VaultError> {
    let session = Session {
        key: &key.public_key.0,
        account,
        jti: grant.jti.to_bytes(),
        rights: grant.claims.rights,
        now: now(),
    };
    let authority = keys.ssh_authority.as_ref().ok_or_else(altered)?;
    target_cert::issue(&session, sources, authority)
        .map_err(|e| VaultError::Certificate(e.to_string()))
}

impl Vault {
    /// The line that an SSH target must have in the file of its
    /// `TrustedUserCAKeys`.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`].
    pub async fn ssh_authority(&self) -> Result<String, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let key = keys.ssh_authority.as_ref().ok_or_else(altered)?;
        let comment = format!("ostena-vault-{}", Id::from_bytes(keys.vault));
        Ok(keys::public_line(&key.verifying_key(), &comment))
    }
}
