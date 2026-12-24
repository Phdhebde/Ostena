//! The replacement of the authority of the SSH certificates, without any
//! access lost (ADR-0038, section 11).
//!
//! | step | signs | targets must trust |
//! |---|---|---|
//! | [`Vault::ssh_prepare`] | the former one | the former one, soon both |
//! | [`Vault::ssh_switch`] | the new one | both |
//! | [`Vault::ssh_withdraw`] | the new one | the new one |
//!
//! [`Vault::ssh_cancel`] undoes the first, [`Vault::ssh_revert`] the
//! second; nothing undoes the withdrawal, which destroys the former key.
//!
//! **No step cuts an access.** An access is a machine and an account that a
//! sheet has the vault certify, for a session or for a rotation. Each must
//! have been seen to trust the authority that the step puts, or leaves,
//! alone in charge: by a real login with a certificate of each authority
//! ([`Vault::ssh_probe`]), or else by the content of its file, brought by an
//! administrator ([`Vault::ssh_confirm`]). An altered sheet opens nothing
//! any more, so it holds nothing back.
//!
//! **Interrupted anywhere.** Each step is one transaction, with its record in
//! the journal, and nothing of it is kept in memory: the vault is before the
//! step or after it. The steps hold the lock of the keys for writing, so no
//! certificate is being signed, and no sheet created, meanwhile.

use std::collections::{BTreeMap, BTreeSet};

use ostena_audit::{EventKind, Outcome, field};
use ostena_common::secret::SecretBytes;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::vault::{Kid, MasterKey};
use ostena_ssh::cert::{self, Template};
use ostena_ssh::keys as ssh_keys;
use ostena_ssh::target_cert::{BACKDATED_SECS, VALIDITY_SECS};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::{Authorities, altered, draw, named};
use crate::error::VaultError;
use crate::journal::{Actor, done, event};
use crate::peers::now;
use crate::rotation::Targets;
use crate::secrets::every_sheet;
use crate::sheet::{Destination, Kind, Method, Sheet};
use crate::vault::{Keyring, Vault, signer};

/// Version of the JSON of both tables.
const FORMAT: u8 = 1;
/// What a tag covers besides the JSON: never read as the one of a sheet, nor
/// of the other table.
const STATE: &[u8] = b"ostena/vault/ssh-replacement/v1\0";
const CONFIRMATION: &[u8] = b"ostena/vault/ssh-confirmation/v1\0";
/// Most accesses named in a refusal.
const NAMED: usize = 5;
/// Most lines of one page of [`Vault::ssh_replacement`].
const PAGE: usize = 200;
/// Largest file of `TrustedUserCAKeys` read, in lines.
const MAX_LINES: usize = 1000;
/// What the certificate of a probe may run: nothing.
const PROBE_COMMAND: &str = "/bin/false";

fn invalid(text: impl Into<String>) -> VaultError {
    VaultError::Invalid(text.into())
}

fn tagged(domain: &[u8], json: &[u8]) -> Vec<u8> {
    [domain, json].concat()
}

/// `json` as T, if the tag is the one of a master key of the vault.
fn authentic<T: for<'a> Deserialize<'a>>(
    keys: &Keyring,
    domain: &[u8],
    (kid, json, tag): (&[u8], &[u8], &[u8]),
) -> Option<T> {
    let kid: Kid = kid.try_into().ok()?;
    keys.get(kid)
        .filter(|k| k.verify_tag(keys.vault, [0; 16], &tagged(domain, json), tag))?;
    serde_json::from_slice(json).ok()
}

/// The JSON of `value` and its tag under `key`.
fn seal(
    key: &MasterKey,
    vault: [u8; 16],
    domain: &[u8],
    value: &impl Serialize,
) -> Result<(Vec<u8>, [u8; 32]), VaultError> {
    let json = serde_json::to_vec(value).map_err(|e| invalid(e.to_string()))?;
    let tag = key.tag(vault, [0; 16], &tagged(domain, &json));
    Ok((json, tag))
}

/// The replacement in progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    format: u8,
    /// Fingerprint of the authority to withdraw.
    former: String,
    /// Fingerprint of the one that takes its place.
    new: String,
    /// The new one signs.
    switched: bool,
    /// When the one that signs last changed (Unix seconds).
    changed_at: Option<u64>,
}

impl State {
    pub(super) fn open(keys: &Keyring, kid: &[u8], json: &[u8], tag: &[u8]) -> Option<Self> {
        authentic(keys, STATE, (kid, json, tag)).filter(|s: &Self| s.format == FORMAT)
    }

    pub(super) fn in_use_and_other(&self) -> (&String, &String) {
        if self.switched {
            (&self.new, &self.former)
        } else {
            (&self.former, &self.new)
        }
    }

    async fn write(&self, conn: &mut PgConnection, keys: &Keyring) -> Result<(), VaultError> {
        let (json, tag) = seal(&keys.active, keys.vault, STATE, self)?;
        sqlx::query!(
            "INSERT INTO ssh_replacement (kid, state, tag) VALUES ($1, $2, $3)
             ON CONFLICT (singleton) DO UPDATE SET kid = $1, state = $2, tag = $3",
            &keys.active.kid()[..],
            json,
            &tag[..]
        )
        .execute(conn)
        .await?;
        Ok(())
    }
}

/// A machine and an account that the vault certifies keys for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    /// The machine, by its host key.
    pub server: Destination,
    /// The account.
    pub account: String,
}

impl std::fmt::Display for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.account, address(&self.server))
    }
}

fn address(server: &Destination) -> String {
    if server.host.contains(':') {
        format!("[{}]:{}", server.host, server.port)
    } else {
        format!("{}:{}", server.host, server.port)
    }
}

impl Access {
    fn digest(&self) -> Result<[u8; 32], VaultError> {
        let json = serde_json::to_vec(self).map_err(|e| invalid(e.to_string()))?;
        Ok(ostena_crypto::sha256::digest(&json))
    }
}

/// How an access was looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Means {
    /// The vault logged in with a certificate of each authority.
    Probe,
    /// An administrator gave the content of the file of the machine.
    File,
}

impl Means {
    fn as_str(self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::File => "file",
        }
    }
}

/// What was seen of an access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seen {
    /// It trusts the authority to withdraw.
    pub former: bool,
    /// It trusts the new one.
    pub new: bool,
    /// How that is known.
    pub by: Means,
    /// When (Unix seconds).
    pub at: u64,
}

impl Seen {
    fn both(&self) -> bool {
        self.former && self.new
    }
}

/// A row of `ssh_confirmation`: of one replacement only.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    format: u8,
    /// Fingerprint of the new authority.
    new: String,
    access: Access,
    seen: Seen,
}

/// Where a replacement stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Step {
    /// None in progress.
    None,
    /// The new authority is drawn, the former one signs.
    Prepared,
    /// The new one signs, the former one can take over again.
    Switched,
}

/// One page of [`Vault::ssh_replacement`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    /// Where it stands.
    pub step: Step,
    /// Fingerprint of the authority that signs.
    pub in_use: String,
    /// Fingerprint of the other one, during a replacement.
    pub other: Option<String>,
    /// Seconds before the last certificate of the authority that signed
    /// before is over; 0: none is left.
    pub wait_secs: u64,
    /// Accesses in all.
    pub total: usize,
    /// Those of this page, and what was seen of each during this
    /// replacement.
    pub accesses: Vec<(Access, Option<Seen>)>,
    /// Sheets that do not authenticate: they open nothing, and hold nothing
    /// back.
    pub altered: u64,
}

/// What an administrator does to the authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "kebab-case", deny_unknown_fields)]
pub enum SshCaAction {
    /// One page of the progress.
    Status {
        /// Accesses already read.
        skip: usize,
    },
    /// Draw the new authority.
    Prepare {},
    /// Log in to an access with a certificate of each authority.
    Probe {
        /// Which one.
        access: Access,
    },
    /// Take the content of the file of a machine.
    Confirm {
        /// The machine: `host:port`.
        server: String,
        /// The content of its `TrustedUserCAKeys`.
        file: String,
    },
    /// Sign with the new authority.
    Switch {},
    /// Sign with the former one again.
    Revert {},
    /// Destroy the former one.
    Withdraw {
        /// Its fingerprint.
        fingerprint: String,
    },
    /// Destroy the new one, before a switch or after a return.
    Cancel {},
}

/// A login that proves an authority, and does nothing. No `Debug`.
pub struct Probe {
    /// The access.
    pub access: Access,
    /// A key drawn for it, as an OpenSSH file.
    pub key: SecretBytes,
    /// Its certificate: no terminal, no forwarding, and [`PROBE_COMMAND`]
    /// whatever is asked for.
    pub certificate: Vec<u8>,
}

impl Probe {
    fn new(access: &Access, authority: &SigningKey) -> Result<Self, VaultError> {
        let refused = |e: String| VaultError::Certificate(e);
        let key = ssh_keys::generate("probe").map_err(|e| refused(e.to_string()))?;
        let public = ssh_keys::parse_public_line(&key.public)
            .ok_or_else(|| refused("clé illisible".into()))?;
        let length = u32::try_from(PROBE_COMMAND.len()).unwrap_or(0);
        let command = [&length.to_be_bytes()[..], PROBE_COMMAND.as_bytes()].concat();
        let serial = u64::from_be_bytes(ostena_crypto::rand::array::<8>()?) >> 11;
        let now = now();
        let template = Template {
            kind: cert::Kind::User,
            public,
            serial,
            key_id: "ssh-ca probe".into(),
            principals: vec![access.account.clone()],
            valid_after: now.saturating_sub(BACKDATED_SECS),
            valid_before: now.saturating_add(VALIDITY_SECS),
            critical_options: vec![("force-command".into(), command)],
            extensions: Vec::new(),
        };
        Ok(Self {
            access: access.clone(),
            key: key.private,
            certificate: cert::issue(&template, authority).map_err(|e| refused(e.to_string()))?,
        })
    }
}

/// The accesses that `sheet` needs the authority for.
fn accesses_of(sheet: Sheet, into: &mut BTreeSet<Access>) {
    if sheet.disabled {
        return;
    }
    let scope = sheet.scope;
    if scope.kind == Kind::SshCertificate {
        for server in scope.destinations {
            into.insert(Access {
                server,
                account: scope.account.clone(),
            });
        }
    }
    if let Some(Method::Linux { server, user }) = scope.settings.rotation.map(|r| r.method) {
        into.insert(Access {
            server,
            account: user,
        });
    }
}

/// Every access, and how many sheets are altered.
async fn accesses(
    conn: &mut PgConnection,
    keys: &Keyring,
) -> Result<(BTreeSet<Access>, u64), VaultError> {
    let (mut all, mut altered) = (BTreeSet::new(), 0);
    for sheet in every_sheet(conn, keys).await? {
        match sheet {
            Some(sheet) => accesses_of(sheet, &mut all),
            None => altered += 1,
        }
    }
    Ok((all, altered))
}

/// What was seen during the replacement by `new`. An altered row counts for
/// nothing: its access has to be looked at again.
async fn seen(
    conn: &mut PgConnection,
    keys: &Keyring,
    new: &str,
) -> Result<BTreeMap<Access, Seen>, VaultError> {
    let rows = sqlx::query!("SELECT kid, confirmation, tag FROM ssh_confirmation")
        .fetch_all(conn)
        .await?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            authentic::<Confirmation>(keys, CONFIRMATION, (&r.kid, &r.confirmation, &r.tag))
        })
        .filter(|c| c.format == FORMAT && c.new == new)
        .map(|c| (c.access, c.seen))
        .collect())
}

/// Refuses a step while an access is not known to be `ready` for it.
async fn require(
    conn: &mut PgConnection,
    keys: &Keyring,
    state: &State,
    ready: impl Fn(&Seen) -> bool,
) -> Result<(), VaultError> {
    let (all, _) = accesses(conn, keys).await?;
    let seen = seen(conn, keys, &state.new).await?;
    let missing: Vec<&Access> = all
        .iter()
        .filter(|access| !seen.get(access).is_some_and(&ready))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let first: Vec<String> = missing
        .iter()
        .take(NAMED)
        .map(ToString::to_string)
        .collect();
    let more = if missing.len() > NAMED { ", …" } else { "" };
    Err(VaultError::AccessAtRisk(format!(
        "{} accès sur {} pas confirmé(s) : {}{more} (ostena vault ssh-ca check)",
        missing.len(),
        all.len(),
        first.join(", ")
    )))
}

/// Seconds before the last certificate signed before `changed_at` is over.
/// The releases of passwords count too: the table does not tell them apart.
async fn left(conn: &mut PgConnection, changed_at: Option<u64>) -> Result<u64, VaultError> {
    let Some(changed_at) = changed_at else {
        return Ok(0);
    };
    let life = i64::try_from(VALIDITY_SECS + BACKDATED_SECS).unwrap_or(i64::MAX);
    let left = sqlx::query_scalar!(
        r#"SELECT ceil(extract(epoch FROM
                    max(released_at) + make_interval(secs => $2::bigint::float8)
                    - clock_timestamp()))::bigint AS "left"
             FROM released_grant WHERE released_at <= to_timestamp($1::bigint::float8)"#,
        i64::try_from(changed_at).unwrap_or(i64::MAX),
        life
    )
    .fetch_one(conn)
    .await?;
    Ok(left.and_then(|s| u64::try_from(s).ok()).unwrap_or(0))
}

async fn require_no_certificate(
    conn: &mut PgConnection,
    changed_at: Option<u64>,
) -> Result<(), VaultError> {
    match left(conn, changed_at).await? {
        0 => Ok(()),
        secs => Err(VaultError::AccessAtRisk(format!(
            "un certificat signé avant la dernière bascule peut encore servir : réessayez dans \
             {secs} s"
        ))),
    }
}

/// Tags the state and the confirmations under the master key `to`: a
/// rotation. An altered confirmation is dropped: it counts for nothing.
pub(super) async fn rewrap(
    conn: &mut PgConnection,
    keys: &Keyring,
    to: &MasterKey,
) -> Result<(), VaultError> {
    if let Some(row) = sqlx::query!("SELECT kid, state, tag FROM ssh_replacement FOR UPDATE")
        .fetch_optional(&mut *conn)
        .await?
    {
        let state = State::open(keys, &row.kid, &row.state, &row.tag).ok_or_else(altered)?;
        let (json, tag) = seal(to, keys.vault, STATE, &state)?;
        sqlx::query!(
            "UPDATE ssh_replacement SET kid = $1, state = $2, tag = $3",
            &to.kid()[..],
            json,
            &tag[..]
        )
        .execute(&mut *conn)
        .await?;
    }
    let rows = sqlx::query!("SELECT access, kid, confirmation, tag FROM ssh_confirmation")
        .fetch_all(&mut *conn)
        .await?;
    for row in rows {
        let read = (&row.kid[..], &row.confirmation[..], &row.tag[..]);
        if let Some(confirmation) = authentic::<Confirmation>(keys, CONFIRMATION, read) {
            let (json, tag) = seal(to, keys.vault, CONFIRMATION, &confirmation)?;
            sqlx::query!(
                "UPDATE ssh_confirmation SET kid = $2, confirmation = $3, tag = $4
                  WHERE access = $1",
                row.access,
                &to.kid()[..],
                json,
                &tag[..]
            )
            .execute(&mut *conn)
            .await?;
        } else {
            sqlx::query!("DELETE FROM ssh_confirmation WHERE access = $1", row.access)
                .execute(&mut *conn)
                .await?;
        }
    }
    Ok(())
}

/// Ends a replacement: `gone` is destroyed, the other one stays.
async fn end(conn: &mut PgConnection, gone: &super::Stored) -> Result<(), VaultError> {
    sqlx::query!("DELETE FROM ssh_confirmation")
        .execute(&mut *conn)
        .await?;
    sqlx::query!("DELETE FROM ssh_replacement")
        .execute(&mut *conn)
        .await?;
    sqlx::query!(
        "DELETE FROM ssh_authority WHERE public = $1",
        &gone.public.to_bytes()[..]
    )
    .execute(conn)
    .await?;
    Ok(())
}

impl Authorities {
    /// The other authority and the state of the replacement in progress.
    fn replacement(self) -> Result<(super::Stored, super::Stored, State), VaultError> {
        let (other, state) = self.other.ok_or_else(|| {
            invalid("aucun remplacement de l'autorité SSH en cours (ostena vault ssh-ca prepare)")
        })?;
        Ok((self.in_use, other, state))
    }
}

impl Vault {
    /// Where the replacement stands, `skip` accesses left out.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::Altered`],
    /// [`VaultError::Database`].
    pub async fn ssh_replacement(&self, skip: usize) -> Result<Progress, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut conn = self.pool.acquire().await?;
        let found = Authorities::expected(&mut conn, keys).await?;
        let (all, altered) = accesses(&mut conn, keys).await?;
        let (step, wait_secs, seen) = match &found.other {
            None => (Step::None, 0, BTreeMap::new()),
            Some((_, state)) => (
                if state.switched {
                    Step::Switched
                } else {
                    Step::Prepared
                },
                left(&mut conn, state.changed_at).await?,
                seen(&mut conn, keys, &state.new).await?,
            ),
        };
        Ok(Progress {
            step,
            in_use: found.in_use.fingerprint(),
            other: found.other.as_ref().map(|(o, _)| o.fingerprint()),
            wait_secs,
            total: all.len(),
            accesses: all
                .into_iter()
                .skip(skip)
                .take(PAGE)
                .map(|access| {
                    let seen = seen.get(&access).cloned();
                    (access, seen)
                })
                .collect(),
            altered,
        })
    }

    /// Draws the new authority, which signs nothing yet. Returns its
    /// fingerprint.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] if a replacement is in progress,
    /// [`VaultError::Sealed`], [`VaultError::Journal`].
    pub async fn ssh_prepare(&self, by: Actor) -> Result<String, VaultError> {
        let guard = self.keys.write().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let found = Authorities::expected(&mut tx, keys).await?;
        if found.other.is_some() {
            return Err(invalid(
                "un remplacement de l'autorité SSH est déjà en cours (ostena vault ssh-ca status)",
            ));
        }
        let public = draw(&mut tx, keys).await?;
        let state = State {
            format: FORMAT,
            former: found.in_use.fingerprint(),
            new: ssh_keys::fingerprint(&public),
            switched: false,
            changed_at: None,
        };
        state.write(&mut tx, keys).await?;
        let record = done(EventKind::VaultSshAuthorityPrepared, by)
            .bytes(field::P256_PUBLIC, public.to_bytes());
        self.journal
            .commit(tx, signer(Some(keys)), vec![named(record, &public)])
            .await?;
        Ok(state.new)
    }

    /// Logs in to `access` with a certificate of each authority, and keeps
    /// what was seen. No lock is held meanwhile.
    ///
    /// # Errors
    ///
    /// [`VaultError::Target`] if the machine did not judge a certificate:
    /// what was known of it is kept. [`VaultError::Invalid`] without a
    /// replacement or for an access that no sheet has.
    pub async fn ssh_probe(
        &self,
        by: Actor,
        targets: &dyn Targets,
        access: Access,
    ) -> Result<Seen, VaultError> {
        let (new, probes) = {
            let guard = self.keys.read().await;
            let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
            let mut conn = self.pool.acquire().await?;
            let found = Authorities::expected(&mut conn, keys).await?;
            if !accesses(&mut conn, keys).await?.0.contains(&access) {
                return Err(invalid(format!("aucune fiche en service pour {access}")));
            }
            let (in_use, other, state) = found.replacement()?;
            let (former, new) = if state.switched {
                (other, in_use)
            } else {
                (in_use, other)
            };
            let former = Probe::new(&access, &former.open(keys)?)?;
            (state.new, [former, Probe::new(&access, &new.open(keys)?)?])
        };
        let mut trusts = [false; 2];
        for (trusts, probe) in trusts.iter_mut().zip(&probes) {
            *trusts = targets
                .admits(probe)
                .await
                .map_err(|e| VaultError::Target(format!("{access} : {} ({})", e.text, e.code)))?;
        }
        let seen = Seen {
            former: trusts[0],
            new: trusts[1],
            by: Means::Probe,
            at: now(),
        };
        self.note_seen(by, &new, vec![access], &seen).await?;
        Ok(seen)
    }

    /// Keeps what the file of `TrustedUserCAKeys` of the machine `server`
    /// (`host:port`) says, for each of its accesses.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] without a replacement, for a machine that no
    /// sheet has, or for a file without any public key.
    pub async fn ssh_confirm(
        &self,
        by: Actor,
        server: &str,
        file: &str,
    ) -> Result<Seen, VaultError> {
        let (state, of_server) = {
            let guard = self.keys.read().await;
            let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
            let mut conn = self.pool.acquire().await?;
            let (_, _, state) = Authorities::expected(&mut conn, keys)
                .await?
                .replacement()?;
            let mut all = accesses(&mut conn, keys).await?.0;
            all.retain(|a| address(&a.server) == server);
            (state, all)
        };
        if of_server.is_empty() {
            return Err(invalid(format!("aucune fiche en service pour {server}")));
        }
        let trusted: BTreeSet<String> = file
            .lines()
            .take(MAX_LINES)
            .filter_map(ssh_keys::parse_public_line)
            .map(|key| ssh_keys::fingerprint(&key))
            .collect();
        if trusted.is_empty() {
            return Err(invalid(
                "aucune clé publique ECDSA P-256 dans ce fichier : contenu de TrustedUserCAKeys \
                 attendu",
            ));
        }
        let seen = Seen {
            former: trusted.contains(&state.former),
            new: trusted.contains(&state.new),
            by: Means::File,
            at: now(),
        };
        self.note_seen(by, &state.new, of_server.into_iter().collect(), &seen)
            .await?;
        Ok(seen)
    }

    /// Writes what was seen of `accesses` during the replacement by `new`.
    async fn note_seen(
        &self,
        by: Actor,
        new: &str,
        accesses: Vec<Access>,
        seen: &Seen,
    ) -> Result<(), VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let (in_use, other, state) = Authorities::expected(&mut tx, keys).await?.replacement()?;
        if state.new != new {
            return Err(invalid("un autre remplacement a commencé entre-temps"));
        }
        let public = if state.switched { in_use } else { other }.public;
        let mut records = Vec::with_capacity(accesses.len());
        for access in accesses {
            let digest = access.digest()?;
            let outcome = if seen.both() {
                Outcome::Success
            } else {
                Outcome::Refused
            };
            let mut record = event(EventKind::VaultSshAccessChecked, by, outcome)
                .text(field::ACCOUNT, access.account.clone())
                .text(field::DESTINATIONS, address(&access.server))
                .text(field::METHOD, seen.by.as_str());
            if !seen.both() {
                let reason = match (seen.former, seen.new) {
                    (true, _) => "new_not_trusted",
                    (_, true) => "former_not_trusted",
                    _ => "none_trusted",
                };
                record = record.text(field::REASON, reason);
            }
            records.push(named(record, &public));
            let confirmation = Confirmation {
                format: FORMAT,
                new: new.to_owned(),
                access,
                seen: seen.clone(),
            };
            let (json, tag) = seal(&keys.active, keys.vault, CONFIRMATION, &confirmation)?;
            sqlx::query!(
                "INSERT INTO ssh_confirmation (access, kid, confirmation, tag)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (access) DO UPDATE SET kid = $2, confirmation = $3, tag = $4",
                &digest[..],
                &keys.active.kid()[..],
                json,
                &tag[..]
            )
            .execute(&mut *tx)
            .await?;
        }
        self.journal.commit(tx, signer(Some(keys)), records).await?;
        Ok(())
    }

    /// Signs with the new authority from now on.
    ///
    /// # Errors
    ///
    /// [`VaultError::AccessAtRisk`] while an access is not known to trust
    /// **both** authorities: it would be cut now, or by a return.
    /// [`VaultError::Invalid`] in another step.
    pub async fn ssh_switch(&self, by: Actor) -> Result<(), VaultError> {
        self.turn(by, true).await
    }

    /// Signs with the former authority again.
    ///
    /// # Errors
    ///
    /// [`VaultError::AccessAtRisk`] while an access, of a sheet created since
    /// the switch, is not known to trust it. [`VaultError::Invalid`] in
    /// another step.
    pub async fn ssh_revert(&self, by: Actor) -> Result<(), VaultError> {
        self.turn(by, false).await
    }

    async fn turn(&self, by: Actor, switched: bool) -> Result<(), VaultError> {
        let guard = self.keys.write().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let (_, other, mut state) = Authorities::expected(&mut tx, keys).await?.replacement()?;
        if state.switched == switched {
            return Err(invalid(if switched {
                "la nouvelle autorité SSH signe déjà"
            } else {
                "l'ancienne autorité SSH signe toujours : rien à défaire (ostena vault ssh-ca \
                 cancel abandonne la nouvelle)"
            }));
        }
        let ready = if switched {
            Seen::both
        } else {
            |s: &Seen| s.former
        };
        require(&mut tx, keys, &state, ready).await?;
        // Read before it signs.
        other.open(keys)?;
        // The clock that dates the releases; the next second, so that all
        // those of before are before.
        let at = sqlx::query_scalar!(
            r#"SELECT ceil(extract(epoch FROM clock_timestamp()))::bigint AS "at!""#
        )
        .fetch_one(&mut *tx)
        .await?;
        state.changed_at = Some(at.unsigned_abs());
        state.switched = switched;
        state.write(&mut tx, keys).await?;
        let record = done(EventKind::VaultSshAuthoritySwitched, by)
            .text(field::REASON, if switched { "switch" } else { "revert" });
        self.journal
            .commit(tx, signer(Some(keys)), vec![named(record, &other.public)])
            .await?;
        Ok(())
    }

    /// Destroys the former authority, for good; `fingerprint` names it.
    ///
    /// # Errors
    ///
    /// [`VaultError::AccessAtRisk`] while an access is not known to trust the
    /// new one, or a certificate of the former one may still serve.
    /// [`VaultError::Invalid`] before the switch, or for another
    /// fingerprint.
    pub async fn ssh_withdraw(&self, by: Actor, fingerprint: &str) -> Result<(), VaultError> {
        let guard = self.keys.write().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let (_, former, state) = Authorities::expected(&mut tx, keys).await?.replacement()?;
        if !state.switched {
            return Err(invalid(
                "l'autorité à retirer signe encore : basculez d'abord (ostena vault ssh-ca switch)",
            ));
        }
        if fingerprint != state.former {
            return Err(invalid(format!(
                "l'autorité à retirer est {}, pas {fingerprint}",
                state.former
            )));
        }
        require(&mut tx, keys, &state, |s| s.new).await?;
        require_no_certificate(&mut tx, state.changed_at).await?;
        end(&mut tx, &former).await?;
        let record =
            done(EventKind::VaultSshAuthorityDestroyed, by).text(field::REASON, "withdraw");
        self.journal
            .commit(tx, signer(Some(keys)), vec![named(record, &former.public)])
            .await?;
        Ok(())
    }

    /// Destroys the new authority, which does not sign. Returns its
    /// fingerprint.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] once it signs, [`VaultError::AccessAtRisk`]
    /// after a return, while one of its certificates may still serve.
    pub async fn ssh_cancel(&self, by: Actor) -> Result<String, VaultError> {
        let guard = self.keys.write().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let (_, new, state) = Authorities::expected(&mut tx, keys).await?.replacement()?;
        if state.switched {
            return Err(invalid(
                "la nouvelle autorité SSH signe : revenez d'abord à l'ancienne (ostena vault \
                 ssh-ca revert)",
            ));
        }
        require_no_certificate(&mut tx, state.changed_at).await?;
        end(&mut tx, &new).await?;
        let record = done(EventKind::VaultSshAuthorityDestroyed, by).text(field::REASON, "cancel");
        self.journal
            .commit(tx, signer(Some(keys)), vec![named(record, &new.public)])
            .await?;
        Ok(state.new)
    }
}
