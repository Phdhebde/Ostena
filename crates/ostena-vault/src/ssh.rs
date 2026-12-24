//! The authority of the SSH certificates (ADR-0038, section 11): drawn by
//! the first unsealing that finds none, sealed under the master key,
//! replaced step by step ([`replacement`]). The SSH targets trust it
//! (`TrustedUserCAKeys`), so its private half never leaves the memory of an
//! open vault.
//!
//! Its public half is shown by an **open** vault only: read from the
//! database of a sealed one, it could be the one of whoever writes there,
//! and an administrator would have every target trust it.
//!
//! It is read from the database at each use, never kept with the other
//! keys: whatever step a stop or a lost answer interrupts, the vault signs
//! with what is committed.

pub mod replacement;

use ostena_audit::{Event, EventKind, field};
use ostena_crypto::p256::{SigningKey, VerifyingKey};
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
use replacement::State;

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

/// An authority as stored.
struct Stored {
    public: VerifyingKey,
    sealed: Vec<u8>,
}

impl Stored {
    fn new(public: &[u8], sealed: Vec<u8>) -> Option<Self> {
        let public = VerifyingKey::from_bytes(public.try_into().ok()?).ok()?;
        Some(Self { public, sealed })
    }

    fn fingerprint(&self) -> String {
        keys::fingerprint(&self.public)
    }

    /// The key, if the vault sealed it.
    fn open(&self, keys: &Keyring) -> Result<SigningKey, VaultError> {
        kid(&self.sealed)
            .and_then(|kid| keys.get(kid))
            .and_then(|k| k.open_secret(&self.sealed, &binding(keys.vault)).ok())
            .and_then(|pkcs8| SigningKey::from_pkcs8(&pkcs8).ok())
            .filter(|key| key.verifying_key().to_bytes() == self.public.to_bytes())
            .ok_or_else(altered)
    }
}

/// The authorities of the database: the one in use, and the other one
/// during a replacement.
struct Authorities {
    in_use: Stored,
    other: Option<(Stored, State)>,
}

impl Authorities {
    /// `None` if there is none.
    async fn read(conn: &mut PgConnection, keys: &Keyring) -> Result<Option<Self>, VaultError> {
        // One statement, so one snapshot of both tables.
        let rows = sqlx::query!(
            r#"SELECT a.public, a.sealed, r.kid AS "kid?", r.state AS "state?", r.tag AS "tag?"
                 FROM ssh_authority a FULL JOIN ssh_replacement r ON true
                WHERE a.public IS NOT NULL OR r.state IS NOT NULL"#
        )
        .fetch_all(conn)
        .await?;
        let mut state = None;
        let mut stored = Vec::with_capacity(2);
        for row in rows {
            if let (Some(kid), Some(text), Some(tag)) = (row.kid, row.state, row.tag) {
                state = Some(State::open(keys, &kid, &text, &tag).ok_or_else(altered)?);
            }
            // None: a replacement without any authority.
            let (public, sealed) = row.public.zip(row.sealed).ok_or_else(altered)?;
            stored.push(Stored::new(&public, sealed).ok_or_else(altered)?);
        }
        let (last, first) = (stored.pop(), stored.pop());
        match (first, last, state) {
            (None, None, None) => Ok(None),
            (None, Some(only), None) => Ok(Some(Self {
                in_use: only,
                other: None,
            })),
            (Some(one), Some(two), Some(state)) if stored.is_empty() => {
                let names = (one.fingerprint(), two.fingerprint());
                let (in_use, other) = if (&names.0, &names.1) == state.in_use_and_other() {
                    (one, two)
                } else if (&names.1, &names.0) == state.in_use_and_other() {
                    (two, one)
                } else {
                    return Err(altered());
                };
                Ok(Some(Self {
                    in_use,
                    other: Some((other, state)),
                }))
            }
            _ => Err(altered()),
        }
    }

    /// The same, when there must be one.
    async fn expected(conn: &mut PgConnection, keys: &Keyring) -> Result<Self, VaultError> {
        Self::read(conn, keys).await?.ok_or_else(altered)
    }
}

/// The authority that signs.
pub(crate) async fn in_use(
    conn: &mut PgConnection,
    keys: &Keyring,
) -> Result<SigningKey, VaultError> {
    Authorities::expected(conn, keys).await?.in_use.open(keys)
}

/// Draws an authority and writes it.
async fn draw(conn: &mut PgConnection, keys: &Keyring) -> Result<VerifyingKey, VaultError> {
    let (key, pkcs8) = SigningKey::generate()?;
    let public = key.verifying_key();
    sqlx::query!(
        "INSERT INTO ssh_authority (public, kid, sealed) VALUES ($1, $2, $3)",
        &public.to_bytes()[..],
        &keys.active.kid()[..],
        keys.active.seal(&pkcs8, &binding(keys.vault))?
    )
    .execute(conn)
    .await?;
    Ok(public)
}

fn named(record: Event, public: &VerifyingKey) -> Event {
    record.bytes(field::FINGERPRINT, keys::fingerprint_sha256(public))
}

/// At an unsealing: checks the authority of the database, or draws one and
/// returns the record of its creation. Refused if sheets need it: it was
/// removed.
pub(crate) async fn check_or_draw(
    conn: &mut PgConnection,
    keys: &Keyring,
) -> Result<Option<Event>, VaultError> {
    if let Some(found) = Authorities::read(conn, keys).await? {
        found.in_use.open(keys)?;
        if let Some((other, _)) = &found.other {
            other.open(keys)?;
        }
        return Ok(None);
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
    let public = draw(conn, keys).await?;
    let record = done(EventKind::VaultSshAuthorityCreated, Actor::Service)
        .bytes(field::P256_PUBLIC, public.to_bytes());
    Ok(Some(named(record, &public)))
}

/// Seals the authorities under the master key `to`: a rotation.
pub(crate) async fn rewrap(
    conn: &mut PgConnection,
    keys: &Keyring,
    to: &MasterKey,
) -> Result<(), VaultError> {
    let rows = sqlx::query!("SELECT public, sealed FROM ssh_authority FOR UPDATE")
        .fetch_all(&mut *conn)
        .await?;
    for row in rows {
        let sealed = kid(&row.sealed)
            .and_then(|kid| keys.get(kid))
            .ok_or_else(altered)?
            .rewrap(to, &row.sealed, &binding(keys.vault))
            .map_err(|_| altered())?;
        sqlx::query!(
            "UPDATE ssh_authority SET kid = $2, sealed = $3 WHERE public = $1",
            row.public,
            &to.kid()[..],
            sealed
        )
        .execute(&mut *conn)
        .await?;
    }
    replacement::rewrap(conn, keys, to).await
}

/// The certificate of the session that `grant` opens, for the key that the
/// agent proved, of use from `sources` only.
pub(crate) async fn certify(
    conn: &mut PgConnection,
    keys: &Keyring,
    grant: &Grant,
    account: &str,
    (key, sources): (&SessionKey, &[Source]),
) -> Result<Issued, VaultError> {
    let session = Session {
        key: &key.public_key.0,
        account,
        jti: grant.jti.to_bytes(),
        rights: grant.claims.rights,
        now: now(),
    };
    let authority = in_use(conn, keys).await?;
    target_cert::issue(&session, sources, &authority)
        .map_err(|e| VaultError::Certificate(e.to_string()))
}

impl Vault {
    /// What an SSH target must have in the file of its `TrustedUserCAKeys`:
    /// one line, or two during a replacement, the authority in use first.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`].
    pub async fn ssh_authority(&self) -> Result<String, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut conn = self.pool.acquire().await?;
        let found = Authorities::expected(&mut conn, keys).await?;
        let comment = format!("ostena-vault-{}", Id::from_bytes(keys.vault));
        let mut lines = Vec::with_capacity(2);
        for stored in [Some(&found.in_use), found.other.as_ref().map(|(o, _)| o)]
            .into_iter()
            .flatten()
        {
            // Opened, so that nothing the vault did not draw is shown.
            let key = stored.open(keys)?;
            lines.push(keys::public_line(&key.verifying_key(), &comment));
        }
        Ok(lines.join("\n"))
    }
}
