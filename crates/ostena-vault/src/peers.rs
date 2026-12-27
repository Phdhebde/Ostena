//! The clients of the vault, core and agents (ADR-0038, sections 3 and 4):
//! the authority that certifies them, their pairing by a single-use token,
//! renewal, revocation.
//!
//! **Tokens** live in memory only, while the vault is open: sealing or
//! stopping the vault makes them void, and the database holds nothing to
//! steal.
//!
//! **Rows.** A client is a row authenticated by a master key. Each request
//! reads its row again, checks it, and checks that the certificate of the
//! connection is still one of its two. The [`Registry`] in memory only
//! refuses early, and closes the connections of who is revoked.
//!
//! **Revocation** works on a sealed vault: memory first, then the database,
//! where the tag is erased.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use ostena_audit::{Event, EventKind, Outcome, field};
use ostena_common::secret::SecretBytes;
use ostena_crypto::p256::{SigningKey, VerifyingKey};
use ostena_crypto::pki::vault::{VaultAuthority, VaultClient};
use ostena_crypto::pki::{self, Validity};
use ostena_crypto::tls::{self, ClientAuthorizer, ClientRefusal, Identity};
use ostena_crypto::vault::{Binding, Kid, MasterKey, kid};
use ostena_ssh::target_cert::{MAX_SOURCES, Source};
use ostena_vault_proto::message::{
    Answer, Bytes, Claim, EnvelopeKey, GrantKeys, KeySetState, PairRequest, PeerRequest, Role,
    pair_transcript, renew_transcript, verify,
};
use ostena_vault_proto::release::{Carried, NO_CONNECTION, ReleaseRequest};
use ostena_vault_proto::store::IdentityStore;
use ostena_vault_proto::token::PairingToken;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::error::VaultError;
use crate::id::Id;
use crate::journal::{Actor, Tx, done, event};
use crate::net::refusal;
use crate::release::Path;
use crate::rotation;
use crate::vault::{Keyring, Vault, signer};

/// Life of a pairing token.
pub const TOKEN_TTL: Duration = Duration::from_mins(15);
/// Failures after which a token is of no more use.
pub const MAX_FAILURES: u8 = 3;
/// Most tokens at once.
const MAX_TOKENS: usize = 64;
/// Clients listed at once.
pub const PAGE: i64 = 100;

const DAY: u64 = 86_400;
/// Validity of the authority; it is not replaced yet.
const AUTHORITY_DAYS: u64 = 20 * 365;
/// Validity of the certificate of the listener.
const SERVER_DAYS: u64 = 365;
/// Validity of the certificate of a client.
pub const CLIENT_DAYS: u64 = 90;
/// Certificates start in the past: clocks differ.
const BACKDATED: u64 = 3600;

/// Type of the key of the authority in the binding of its sealed form:
/// never the one of a sheet, nor of the signing key of the journal.
const AUTHORITY_KIND: u8 = 0xfe;
/// Before the bytes of a row in its tag: a sheet is JSON, and never starts
/// so.
const PEER_DOMAIN: &[u8] = b"ostena/vault/peer/v1\0";

/// Unix time, seconds.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn validity(days: u64) -> Validity {
    let now = now();
    Validity {
        not_before: now.saturating_sub(BACKDATED),
        not_after: now + days * DAY,
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing panics while it is held; its content stays coherent anyway.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn pki_failed(e: impl std::fmt::Display) -> VaultError {
    VaultError::Certificate(e.to_string())
}

// ------------------------------------------------------------ authority

fn authority_binding(vault: [u8; 16]) -> Binding {
    Binding {
        vault,
        secret: [0; 16],
        version: 1,
        kind: AUTHORITY_KIND,
    }
}

fn authority_altered() -> VaultError {
    VaultError::Altered("autorité de certification du coffre".into())
}

/// The authority of the database, or a new one with the record of its
/// creation. Refused if clients exist without it: it was removed.
pub(crate) async fn load_authority(
    conn: &mut PgConnection,
    keys: &Keyring,
) -> Result<(VaultAuthority, Option<Event>), VaultError> {
    let binding = authority_binding(keys.vault);
    if let Some(row) = sqlx::query!("SELECT certificate, sealed FROM authority")
        .fetch_optional(&mut *conn)
        .await?
    {
        let authority = kid(&row.sealed)
            .and_then(|kid| keys.get(kid))
            .and_then(|k| k.open_secret(&row.sealed, &binding).ok())
            .and_then(|pkcs8| VaultAuthority::from_parts(&pkcs8, row.certificate).ok())
            .ok_or_else(authority_altered)?;
        return Ok((authority, None));
    }
    let clients = sqlx::query_scalar!(r#"SELECT EXISTS (SELECT FROM peer) AS "clients!""#)
        .fetch_one(&mut *conn)
        .await?;
    if clients {
        return Err(authority_altered());
    }
    let name = format!("Ostena Vault CA {}", Id::from_bytes(keys.vault));
    let (authority, pkcs8) =
        VaultAuthority::generate(&name, validity(AUTHORITY_DAYS)).map_err(pki_failed)?;
    let sealed = keys.active.seal(&pkcs8, &binding)?;
    let certificate = authority.certificate();
    sqlx::query!(
        "INSERT INTO authority (certificate, kid, sealed) VALUES ($1, $2, $3)",
        certificate.as_ref(),
        &keys.active.kid()[..],
        sealed
    )
    .execute(conn)
    .await?;
    let record = done(EventKind::VaultAuthorityCreated, Actor::Service)
        .bytes(field::FINGERPRINT, tls::fingerprint(certificate));
    Ok((authority, Some(record)))
}

/// Seals the authority and authenticates the clients under the master key
/// `to`: a rotation. An altered client stays under its former key, so
/// refused.
pub(crate) async fn rewrap(
    conn: &mut PgConnection,
    keys: &Keyring,
    to: &MasterKey,
) -> Result<(), VaultError> {
    if let Some(sealed) = sqlx::query_scalar!("SELECT sealed FROM authority FOR UPDATE")
        .fetch_optional(&mut *conn)
        .await?
    {
        let sealed = kid(&sealed)
            .and_then(|kid| keys.get(kid))
            .ok_or_else(authority_altered)?
            .rewrap(to, &sealed, &authority_binding(keys.vault))
            .map_err(|_| authority_altered())?;
        sqlx::query!(
            "UPDATE authority SET kid = $1, sealed = $2",
            &to.kid()[..],
            sealed
        )
        .execute(&mut *conn)
        .await?;
    }
    let rows = sqlx::query_as!(
        Row,
        r#"SELECT id::text AS "id!", body, kid, tag, revoked_at IS NOT NULL AS "revoked!"
             FROM peer WHERE revoked_at IS NULL ORDER BY id FOR UPDATE"#
    )
    .fetch_all(&mut *conn)
    .await?;
    for row in rows {
        match row.authentic(keys) {
            Ok(body) => write(conn, to, keys.vault, &body).await?,
            Err(e) => tracing::error!(event = "vault.altered", code = e.code(), "{e}"),
        }
    }
    Ok(())
}

// ----------------------------------------------------------------- rows

/// A certificate given to a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Certificate {
    sha256: Bytes<32>,
    not_after: u64,
}

/// A client, as authenticated in the database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Body {
    pub(crate) id: Id,
    role: Role,
    label: String,
    /// Gateway group; an agent only.
    pub(crate) group: Option<Id>,
    /// What its secrets are encrypted to; an agent only, given with its
    /// token and never changed since.
    pub(crate) envelope_key: Option<EnvelopeKey>,
    /// What verifies its grants; a core only.
    grant_keys: Option<GrantKeys>,
    /// An administrator compared these keys; always true for an agent.
    confirmed: bool,
    enrolled_at: u64,
    current: Certificate,
    /// Given by a renewal, not used yet.
    next: Option<Certificate>,
    /// Where an agent opens its SSH sessions from, as an administrator said.
    /// Absent from the rows of a former version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<String>,
}

impl Body {
    /// Where its SSH certificates are of use from; none: it gets none.
    pub(crate) fn sources(&self) -> Result<Vec<Source>, VaultError> {
        let sources: Option<Vec<_>> = self.addresses.iter().map(|a| Source::parse(a)).collect();
        sources
            .filter(|s| !s.is_empty())
            .ok_or(VaultError::NoAddress)
    }
}

struct Row {
    id: String,
    body: Vec<u8>,
    kid: Vec<u8>,
    tag: Option<Vec<u8>>,
    revoked: bool,
}

fn signed(body: &[u8]) -> Vec<u8> {
    [PEER_DOMAIN, body].concat()
}

impl Row {
    fn id(&self) -> Result<Id, VaultError> {
        Id::parse(&self.id).ok_or_else(|| self.altered())
    }

    fn altered(&self) -> VaultError {
        VaultError::Altered(format!("pair {}", self.id))
    }

    /// What it says, authenticated or not: to show it, or to refuse.
    fn unchecked(&self) -> Option<Body> {
        let body: Body = serde_json::from_slice(&self.body).ok()?;
        (body.id.to_string() == self.id).then_some(body)
    }

    /// The client, if the row is the one the vault wrote.
    fn authentic(&self, keys: &Keyring) -> Result<Body, VaultError> {
        let id = self.id()?;
        let valid = Kid::try_from(&self.kid[..])
            .ok()
            .and_then(|kid| keys.get(kid))
            .zip(self.tag.as_deref())
            .is_some_and(|(key, tag)| {
                key.verify_tag(keys.vault, id.to_bytes(), &signed(&self.body), tag)
            });
        self.unchecked()
            .filter(|_| valid && !self.revoked)
            .ok_or_else(|| self.altered())
    }
}

async fn read(conn: &mut PgConnection, id: Id) -> Result<Option<Row>, VaultError> {
    Ok(sqlx::query_as!(
        Row,
        r#"SELECT id::text AS "id!", body, kid, tag, revoked_at IS NOT NULL AS "revoked!"
             FROM peer WHERE id = $1::text::uuid FOR UPDATE"#,
        id.to_string()
    )
    .fetch_optional(conn)
    .await?)
}

/// Writes a client, in place of the former one with this identifier.
async fn write(
    conn: &mut PgConnection,
    key: &MasterKey,
    vault: [u8; 16],
    body: &Body,
) -> Result<(), VaultError> {
    let bytes = serde_json::to_vec(body).map_err(|e| VaultError::Invalid(e.to_string()))?;
    let tag = key.tag(vault, body.id.to_bytes(), &signed(&bytes));
    sqlx::query!(
        "INSERT INTO peer (id, body, kid, tag) VALUES ($1::text::uuid, $2, $3, $4)
         ON CONFLICT (id) DO UPDATE SET body = $2, kid = $3, tag = $4, revoked_at = NULL",
        body.id.to_string(),
        bytes,
        &key.kid()[..],
        &tag[..]
    )
    .execute(conn)
    .await?;
    Ok(())
}

// ------------------------------------------------------------- registry

#[derive(Debug, Default)]
struct Known {
    certificates: HashMap<[u8; 32], Id>,
    /// Those that are cores.
    cores: BTreeSet<Id>,
    revoked: HashSet<Id>,
}

/// Who may connect, in memory.
#[derive(Debug)]
pub(crate) struct Registry {
    known: RwLock<Known>,
    /// Changes whenever a connection may have to be closed.
    changes: watch::Sender<()>,
}

impl Registry {
    fn new() -> Self {
        Self {
            known: RwLock::default(),
            changes: watch::Sender::new(()),
        }
    }

    fn change(&self, f: impl FnOnce(&mut Known)) {
        f(&mut self.known.write().unwrap_or_else(PoisonError::into_inner));
        self.changes.send_replace(());
    }

    /// Exactly these certificates for this client.
    fn set(&self, body: &Body) {
        self.change(|known| {
            known.certificates.retain(|_, id| *id != body.id);
            if body.role == Role::Core {
                known.cores.insert(body.id);
            }
            let given = std::iter::once(&body.current).chain(&body.next);
            known
                .certificates
                .extend(given.map(|c| (c.sha256.0, body.id)));
        });
    }

    fn revoke(&self, id: Id) {
        self.change(|known| {
            known.revoked.insert(id);
        });
    }

    fn peer(&self, certificate: &[u8; 32]) -> Result<Id, ClientRefusal> {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        let id = *known
            .certificates
            .get(certificate)
            .ok_or(ClientRefusal::Unknown)?;
        if known.revoked.contains(&id) {
            return Err(ClientRefusal::Revoked);
        }
        Ok(id)
    }

    /// The cores not revoked.
    fn cores(&self) -> Vec<Id> {
        let known = self.known.read().unwrap_or_else(PoisonError::into_inner);
        let active = known.cores.iter().filter(|id| !known.revoked.contains(id));
        active.copied().collect()
    }

    /// To be told of the changes; [`ClientAuthorizer::authorize`] says who
    /// is still accepted.
    pub(crate) fn subscribe(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }
}

impl ClientAuthorizer for Registry {
    fn authorize(&self, fingerprint: &[u8; 32]) -> Result<(), ClientRefusal> {
        self.peer(fingerprint).map(|_| ())
    }
}

// --------------------------------------------------------------- tokens

/// Whom a token is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Invited {
    /// A core.
    Core {},
    /// One agent, in one gateway group.
    Agent {
        /// Its identifier at the core.
        agent: Id,
        /// Its group.
        group: Id,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    Open { failures: u8 },
    Spent,
    Burnt,
}

struct Pending {
    token: PairingToken,
    whom: Invited,
    /// Identifier of the client to come.
    peer: Id,
    label: String,
    deadline: Instant,
    state: Use,
    /// A use after the end was recorded: once is enough.
    reused: bool,
}

/// The clients side of [`Vault`].
pub(crate) struct Peers {
    pub(crate) registry: std::sync::Arc<Registry>,
    tokens: Mutex<Vec<Pending>>,
    /// The vault was opened: the listener may need a certificate.
    opened: watch::Sender<()>,
}

/// Why a token does not do.
struct Refusal {
    reason: &'static str,
    burned: bool,
    peer: Id,
    recorded: bool,
}

/// What a token gives.
struct Admitted {
    whom: Invited,
    peer: Id,
    label: String,
}

impl Peers {
    pub(crate) fn new() -> Self {
        Self {
            registry: std::sync::Arc::new(Registry::new()),
            tokens: Mutex::new(Vec::new()),
            opened: watch::Sender::new(()),
        }
    }

    /// The vault is closed: no token is worth anything.
    pub(crate) fn void_tokens(&self) {
        lock(&self.tokens).clear();
    }

    /// Whether the pairing exchange is served: a token not expired, even
    /// used, so that its second use is seen.
    pub(crate) fn expects(&self) -> bool {
        let mut tokens = lock(&self.tokens);
        tokens.retain(|t| t.deadline > Instant::now());
        !tokens.is_empty()
    }

    pub(crate) fn announce_opening(&self) {
        self.opened.send_replace(());
    }

    pub(crate) fn openings(&self) -> watch::Receiver<()> {
        self.opened.subscribe()
    }

    fn invite(
        &self,
        whom: Invited,
        label: String,
        ttl: Duration,
    ) -> Result<(SecretBytes, [u8; 16], Id), VaultError> {
        let token = PairingToken::generate()?;
        let (text, id) = (token.to_text(), token.id());
        let peer = match whom {
            Invited::Core {} => Id::random()?,
            Invited::Agent { agent, .. } => agent,
        };
        let mut tokens = lock(&self.tokens);
        tokens.retain(|t| {
            t.deadline > Instant::now()
                // The last token for an agent is the only one.
                && (t.peer != peer || !matches!(t.state, Use::Open { .. }))
        });
        if tokens.len() >= MAX_TOKENS {
            return Err(VaultError::Invalid(format!(
                "déjà {MAX_TOKENS} jetons émis depuis moins de 15 minutes"
            )));
        }
        tokens.push(Pending {
            token,
            whom,
            peer,
            label,
            deadline: Instant::now() + ttl,
            state: Use::Open { failures: 0 },
            reused: false,
        });
        Ok((text, id, peer))
    }

    /// Forgets a token that could not be recorded.
    fn withdraw(&self, id: [u8; 16]) {
        lock(&self.tokens).retain(|t| t.token.id() != id);
    }

    /// Spends the token of `request` if everything is right; counts a
    /// failure otherwise. `None`: no such token.
    fn spend(
        &self,
        nonce: &[u8; 32],
        certificate: &[u8; 32],
        request: &PairRequest,
    ) -> Option<Result<Admitted, Refusal>> {
        let PairRequest::Pair {
            token_id,
            claim,
            public_key,
            proof,
            signature,
            ..
        } = request;
        let mut tokens = lock(&self.tokens);
        tokens.retain(|t| t.deadline > Instant::now());
        let pending = tokens.iter_mut().find(|t| t.token.id() == token_id.0)?;
        let Use::Open { failures } = pending.state else {
            let recorded = std::mem::replace(&mut pending.reused, true);
            return Some(Err(Refusal {
                reason: match pending.state {
                    Use::Burnt => "jeton brûlé",
                    _ => "jeton déjà utilisé",
                },
                burned: true,
                peer: pending.peer,
                recorded,
            }));
        };
        let transcript = pair_transcript(nonce, certificate, &token_id.0, claim, &public_key.0);
        let same = match (claim, pending.whom) {
            (Claim::Core { .. }, Invited::Core {}) => true,
            (Claim::Agent { agent, group, .. }, Invited::Agent { agent: a, group: g }) => {
                (*agent, *group) == (a, g)
            }
            _ => false,
        };
        let reason = if !pending.token.proves(&transcript, proof) {
            "preuve du jeton fausse"
        } else if !same {
            "jeton destiné à un autre pair"
        } else if !verify(&public_key.0, &transcript, signature) {
            "preuve de possession de la clé fausse"
        } else {
            pending.state = Use::Spent;
            return Some(Ok(Admitted {
                whom: pending.whom,
                peer: pending.peer,
                label: pending.label.clone(),
            }));
        };
        let failures = failures + 1;
        let burned = failures >= MAX_FAILURES;
        pending.state = if burned {
            Use::Burnt
        } else {
            Use::Open { failures }
        };
        Some(Err(Refusal {
            reason,
            burned,
            peer: pending.peer,
            recorded: false,
        }))
    }
}

/// A token just made.
pub struct Invitation {
    /// Its text, to show once.
    pub token: SecretBytes,
    /// Identifier of the client to come.
    pub peer: Id,
    /// Seconds it lives.
    pub ttl_secs: u64,
}

/// A client, as listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSummary {
    /// Its identifier.
    pub id: Id,
    /// `active`, `unconfirmed` (a core to validate), `expired`, `revoked` or
    /// `altered`; `unverified` on a sealed vault.
    pub state: String,
    /// Its role, `core` or `agent`.
    pub role: Option<String>,
    /// Name given by the administrator.
    pub label: String,
    /// Gateway group of an agent.
    pub group: Option<Id>,
    /// End of validity of its last certificate (Unix seconds).
    pub not_after: Option<u64>,
    /// Version and fingerprint of the grant keys of a core.
    pub grant_keys: Option<(u64, String)>,
    /// Fingerprint of the envelope key of an agent.
    pub envelope_sha256: Option<String>,
    /// Where an agent opens its SSH sessions from.
    pub addresses: Vec<String>,
}

fn about(record: Event, body: &Body) -> Event {
    let record = record
        .uuid(field::PEER_ID, body.id.to_bytes())
        .text(field::ROLE, body.role.as_str());
    match body.group {
        Some(group) => record.uuid(field::GROUP_ID, group.to_bytes()),
        None => record,
    }
}

fn with_grant_keys(record: Event, body: &Body) -> Event {
    match &body.grant_keys {
        None => record,
        Some(keys) => record
            .u64(field::GRANT_SET_VERSION, keys.version)
            .bytes(field::GRANT_SET_SHA256, keys.fingerprint()),
    }
}

impl Vault {
    /// Reads who may connect. Rows are authenticated when they are used.
    pub(crate) async fn load_registry(&self) -> Result<(), VaultError> {
        let rows = sqlx::query_as!(
            Row,
            r#"SELECT id::text AS "id!", body, kid, tag, revoked_at IS NOT NULL AS "revoked!"
                 FROM peer WHERE revoked_at IS NULL"#
        )
        .fetch_all(&self.pool)
        .await?;
        for body in rows.iter().filter_map(Row::unchecked) {
            self.peers.registry.set(&body);
        }
        Ok(())
    }

    /// SHA-256 of the certificate of the authority, once there is one.
    pub(crate) async fn authority_fingerprint(&self) -> Result<Option<[u8; 32]>, VaultError> {
        let der = sqlx::query_scalar!("SELECT certificate FROM authority")
            .fetch_optional(&self.pool)
            .await?;
        Ok(der.map(|der| ostena_crypto::sha256::digest(&der)))
    }

    /// Makes a pairing token.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::Invalid`],
    /// [`VaultError::Journal`]: no token is given without its record.
    pub async fn peer_invite(
        &self,
        by: Actor,
        whom: Invited,
        label: String,
    ) -> Result<Invitation, VaultError> {
        if label.chars().count() > 128 || label.chars().any(char::is_control) {
            return Err(VaultError::Invalid(
                "libellé de 128 caractères au plus, sans caractère de contrôle".into(),
            ));
        }
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        if let Invited::Agent { agent, .. } = whom
            && let Some(row) = read(&mut tx, agent).await?
            && row.unchecked().is_none_or(|b| b.role != Role::Agent)
        {
            return Err(VaultError::Invalid(format!(
                "{agent} n'est pas l'identifiant d'un agent"
            )));
        }
        let ttl = self.options.token_ttl;
        let (token, id, peer) = self.peers.invite(whom, label, ttl)?;
        let record = done(EventKind::VaultPeerInvited, by)
            .uuid(field::ENROLLMENT_ID, id)
            .uuid(field::PEER_ID, peer.to_bytes())
            .u64(field::TTL_SECS, ttl.as_secs());
        let record = match whom {
            Invited::Core {} => record.text(field::ROLE, Role::Core.as_str()),
            Invited::Agent { group, .. } => record
                .text(field::ROLE, Role::Agent.as_str())
                .uuid(field::GROUP_ID, group.to_bytes()),
        };
        if let Err(e) = self
            .journal
            .commit(tx, signer(Some(keys)), vec![record])
            .await
        {
            self.peers.withdraw(id);
            return Err(e);
        }
        Ok(Invitation {
            token,
            peer,
            ttl_secs: ttl.as_secs(),
        })
    }

    /// The pairing request of a client at `from`, on the connection of
    /// `nonce` and of the certificate `certificate` of the vault.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::Token`]: the client is not told
    /// why, the journal is.
    pub async fn peer_enrol(
        &self,
        from: IpAddr,
        nonce: &[u8; 32],
        certificate: &[u8; 32],
        request: PairRequest,
    ) -> Result<Answer, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        self.enrol(keys, Actor::Address(from), nonce, certificate, request)
            .await
    }

    /// [`Vault::peer_enrol`], asked by `from`: an address, or the core that
    /// carries the request.
    async fn enrol(
        &self,
        keys: &Keyring,
        from: Actor,
        nonce: &[u8; 32],
        certificate: &[u8; 32],
        request: PairRequest,
    ) -> Result<Answer, VaultError> {
        let authority = keys.authority.as_ref().ok_or_else(authority_altered)?;
        // Spent here, whatever happens next.
        let admitted = match self.peers.spend(nonce, certificate, &request) {
            None => {
                // Not in the journal: anyone could fill it.
                tracing::warn!(
                    event = "vault.peer_refused",
                    ?from,
                    "jeton inconnu ou expiré"
                );
                return Err(VaultError::Token);
            }
            Some(Err(refusal)) => {
                self.refuse(keys, from, &request, &refusal).await;
                return Err(VaultError::Token);
            }
            Some(Ok(admitted)) => admitted,
        };
        let PairRequest::Pair {
            token_id,
            claim,
            public_key,
            ..
        } = request;
        let (role, group) = match admitted.whom {
            Invited::Core {} => (Role::Core, None),
            Invited::Agent { group, .. } => (Role::Agent, Some(group)),
        };
        let (envelope_key, grant_keys) = match claim {
            Claim::Core { grant_keys } => (None, Some(grant_keys)),
            Claim::Agent { envelope_key, .. } => (Some(envelope_key), None),
        };
        let (current, given) = issue(authority, role, admitted.peer, &public_key.0)?;
        let mut tx = self.pool.begin().await?;
        // An agent paired again is where it was; a revoked one is told again.
        let addresses = read(&mut tx, admitted.peer)
            .await?
            .and_then(|row| row.authentic(keys).ok())
            .map(|former| former.addresses)
            .unwrap_or_default();
        let body = Body {
            id: admitted.peer,
            role,
            label: admitted.label,
            group,
            envelope_key,
            grant_keys,
            confirmed: role == Role::Agent,
            enrolled_at: now(),
            current,
            next: None,
            addresses,
        };
        write(&mut tx, &keys.active, keys.vault, &body).await?;
        let record = about(done(EventKind::VaultPeerEnrolled, from), &body)
            .uuid(field::ENROLLMENT_ID, token_id.0)
            .bytes(field::CERTIFICATE_SHA256, current.sha256.0)
            .u64(field::NOT_AFTER, current.not_after);
        let record = match &body.envelope_key {
            Some(key) => record.bytes(field::ENVELOPE_SHA256, key.sha256()),
            None => with_grant_keys(record, &body),
        };
        self.journal
            .commit(tx, signer(Some(keys)), vec![record])
            .await?;
        // Its former certificates are refused from here on.
        self.peers.registry.set(&body);
        self.peers.registry.change(|known| {
            known.revoked.remove(&body.id);
        });
        tracing::info!(event = "vault.peer_enrolled", peer = %body.id, role = role.as_str(), ?from);
        Ok(Answer::Paired {
            id: body.id,
            certificate: given.certificate,
            not_before: given.not_before,
            not_after: given.not_after,
        })
    }

    async fn refuse(&self, keys: &Keyring, from: Actor, request: &PairRequest, refusal: &Refusal) {
        let PairRequest::Pair { token_id, .. } = request;
        tracing::warn!(
            event = "vault.peer_refused",
            ?from,
            peer = %refusal.peer,
            burned = refusal.burned,
            "{}",
            refusal.reason
        );
        if refusal.recorded {
            return;
        }
        let record = event(EventKind::VaultPeerRefused, from, Outcome::Refused)
            .uuid(field::ENROLLMENT_ID, token_id.0)
            .uuid(field::PEER_ID, refusal.peer.to_bytes())
            .text(field::CODE, VaultError::Token.code())
            .text(field::REASON, refusal.reason)
            .bool(field::BURNED, refusal.burned);
        self.journal
            .note(&self.pool, signer(Some(keys)), record)
            .await;
    }

    /// The client of `certificate`, its row locked in `tx`.
    async fn authenticated(
        &self,
        tx: &mut Tx<'_>,
        keys: &Keyring,
        certificate: &[u8; 32],
    ) -> Result<Body, VaultError> {
        let id = self
            .peers
            .registry
            .peer(certificate)
            .map_err(|_| VaultError::UnknownPeer)?;
        let row = read(tx, id).await?.ok_or(VaultError::UnknownPeer)?;
        if row.revoked {
            return Err(VaultError::UnknownPeer);
        }
        let body = row.authentic(keys)?;
        let valid = std::iter::once(&body.current)
            .chain(&body.next)
            .any(|c| c.sha256.0 == *certificate && now() < c.not_after);
        if valid {
            Ok(body)
        } else {
            Err(VaultError::UnknownPeer)
        }
    }

    /// Runs one request of the client of `certificate`, on the connection of
    /// `nonce` to the certificate `ours` of the vault.
    ///
    /// # Errors
    ///
    /// [`VaultError::Sealed`], [`VaultError::UnknownPeer`],
    /// [`VaultError::Invalid`] for a request this client may not make.
    pub async fn peer_request(
        &self,
        certificate: &[u8; 32],
        nonce: &[u8; 32],
        ours: &[u8; 32],
        request: PeerRequest,
    ) -> Result<Answer, VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let (tx, body) = self.client(keys, certificate).await?;
        match request {
            PeerRequest::Release { request } => {
                // One certificate: the one of the connection.
                if body.role != Role::Agent || request.certificate_sha256() != *certificate {
                    return Err(VaultError::UnknownPeer);
                }
                let released = self
                    .release_in_time(tx, keys, &body, Path::Direct, &request)
                    .await;
                match released {
                    Err(e) if kept_open(&e) => Ok(refusal(&e)),
                    other => other,
                }
            }
            PeerRequest::Relay { carried } => {
                require_confirmed(&body)?;
                drop(tx);
                match self.relayed(keys, body.id, carried).await {
                    Err(VaultError::Sealed) => Err(VaultError::Sealed),
                    // About the agent, not about this core: its connection
                    // goes on.
                    Err(e) => Ok(refusal(&e)),
                    ok => ok,
                }
            }
            PeerRequest::Status {} => Ok(Answer::State {
                id: body.id,
                role: body.role,
                confirmed: body.confirmed,
                not_after: body.current.not_after,
                grant_keys: body.grant_keys.as_ref().map(|k| KeySetState {
                    version: k.version,
                    fingerprint: Bytes(k.fingerprint()),
                }),
            }),
            PeerRequest::Renew {
                public_key,
                signature,
            } => {
                let transcript = renew_transcript(nonce, ours, certificate, &public_key.0);
                if !verify(&public_key.0, &transcript, &signature) {
                    return Err(VaultError::Invalid(
                        "preuve de possession de la nouvelle clé fausse".into(),
                    ));
                }
                self.renew(tx, keys, body, &public_key.0).await
            }
            PeerRequest::GrantKeys { grant_keys } => {
                self.change_grant_keys(tx, keys, body, grant_keys).await
            }
            PeerRequest::RevokeAgents { agents } => {
                require_confirmed(&body)?;
                drop(tx);
                for agent in agents {
                    self.revoke_agent(keys, actor(&body), agent).await?;
                }
                Ok(Answer::Done {})
            }
            PeerRequest::SessionsEnded { grants } => {
                require_confirmed(&body)?;
                drop(tx);
                self.sessions_ended(&grants).await?;
                Ok(Answer::Done {})
            }
            PeerRequest::Checkout { order } => {
                require_confirmed(&body)?;
                match self.show_password(tx, keys, body.id, &order).await {
                    Err(e) if kept_open(&e) => Ok(refusal(&e)),
                    other => other,
                }
            }
            PeerRequest::Accounts { accounts } => {
                require_confirmed(&body)?;
                let states = self.account_states(tx, keys, &accounts).await?;
                Ok(Answer::Accounts { states })
            }
            PeerRequest::Change { accounts } => {
                require_confirmed(&body)?;
                drop(tx);
                let outcomes = self.order_changes(keys, actor(&body), &accounts).await?;
                Ok(Answer::Changes { outcomes })
            }
        }
    }

    /// [`Vault::release`]; while the password is being changed, it waits
    /// for the end of it, for less than the agent waits for its answer.
    async fn release_in_time(
        &self,
        mut tx: Tx<'_>,
        keys: &Keyring,
        body: &Body,
        path: Path,
        request: &ReleaseRequest,
    ) -> Result<Answer, VaultError> {
        let deadline = Instant::now() + rotation::RELEASE_WAITS;
        loop {
            // Before the refusal: no end is missed.
            let ended = self.rotations.ended.notified();
            let mut ended = std::pin::pin!(ended);
            ended.as_mut().enable();
            let patient = Instant::now() < deadline;
            let answer = self.release(tx, keys, body, path, request, patient).await;
            if !patient || answer != Err(VaultError::Rotating(rotation::IN_PROGRESS)) {
                return answer;
            }
            let _ = tokio::time::timeout_at(deadline, ended).await;
            tx = self.pool.begin().await?;
        }
    }

    /// The client of `certificate`, its row locked. The first use of a new
    /// certificate retires the former one.
    async fn client(
        &self,
        keys: &Keyring,
        certificate: &[u8; 32],
    ) -> Result<(Tx<'_>, Body), VaultError> {
        let mut tx = self.pool.begin().await?;
        let mut body = self.authenticated(&mut tx, keys, certificate).await?;
        if let Some(next) = body.next.filter(|n| n.sha256.0 == *certificate) {
            // Its first use: the former certificate is refused from here on.
            let retired = std::mem::replace(&mut body.current, next);
            body.next = None;
            write(&mut tx, &keys.active, keys.vault, &body).await?;
            let record = about(
                done(EventKind::VaultPeerCertificateRetired, actor(&body)),
                &body,
            )
            .bytes(field::CERTIFICATE_SHA256, retired.sha256.0);
            self.journal
                .commit_protective(tx, signer(Some(keys)), record)
                .await?;
            self.peers.registry.set(&body);
            tx = self.pool.begin().await?;
            body = self.authenticated(&mut tx, keys, certificate).await?;
        }
        Ok((tx, body))
    }

    /// Runs the request of an agent, carried by the confirmed core `core`.
    /// The core is believed on nothing: the agent signed what it asks.
    async fn relayed(
        &self,
        keys: &Keyring,
        core: Id,
        carried: Carried,
    ) -> Result<Answer, VaultError> {
        let authority = keys.authority.as_ref().ok_or_else(authority_altered)?;
        let authority = tls::fingerprint(authority.certificate());
        let certificate = carried.certificate_sha256();
        let signed = carried.renewal_is_signed(&authority);
        let (request, certificate) = match (carried, certificate) {
            (Carried::Pair { request }, _) => {
                return self
                    .enrol(
                        keys,
                        Actor::Core(core),
                        &NO_CONNECTION,
                        &authority,
                        *request,
                    )
                    .await;
            }
            (_, None) => return Err(VaultError::UnknownPeer),
            (request, Some(certificate)) => (request, certificate),
        };
        // Before anything is written for this agent.
        if !signed {
            return Err(VaultError::UnknownPeer);
        }
        let (tx, body) = self.client(keys, &certificate).await?;
        if body.role != Role::Agent {
            return Err(VaultError::UnknownPeer);
        }
        match request {
            Carried::Release { request } => {
                self.release_in_time(tx, keys, &body, Path::Relayed(core), &request)
                    .await
            }
            Carried::Renew { public_key, .. } => self.renew(tx, keys, body, &public_key.0).await,
            Carried::Pair { .. } => Err(VaultError::UnknownPeer),
        }
    }

    /// The keys that verify the grants: the last set announced by the cores
    /// that an administrator confirmed. Two cores of a pair have the same
    /// one. None: no grant is worth anything.
    pub(crate) async fn grant_keys(
        &self,
        tx: &mut Tx<'_>,
        keys: &Keyring,
    ) -> Result<Option<GrantKeys>, VaultError> {
        let mut trusted: Option<GrantKeys> = None;
        for id in self.peers.registry.cores() {
            let row = sqlx::query_as!(
                Row,
                r#"SELECT id::text AS "id!", body, kid, tag, revoked_at IS NOT NULL AS "revoked!"
                     FROM peer WHERE id = $1::text::uuid"#,
                id.to_string()
            )
            .fetch_optional(&mut **tx)
            .await?;
            let Some(row) = row.filter(|r| !r.revoked) else {
                continue;
            };
            let body = row.authentic(keys)?;
            let Some(set) = body
                .grant_keys
                .filter(|_| body.confirmed && body.role == Role::Core)
            else {
                continue;
            };
            match &mut trusted {
                Some(last) if set.version < last.version => {}
                Some(last) if set.version == last.version => {
                    for key in set.keys {
                        if !last.keys.contains(&key) {
                            last.keys.push(key);
                        }
                    }
                    for key in set.hybrid_keys {
                        if !last.hybrid_keys.contains(&key) {
                            last.hybrid_keys.push(key);
                        }
                    }
                }
                _ => trusted = Some(set),
            }
        }
        Ok(trusted)
    }

    async fn renew(
        &self,
        mut tx: Tx<'_>,
        keys: &Keyring,
        mut body: Body,
        key: &VerifyingKey,
    ) -> Result<Answer, VaultError> {
        let authority = keys.authority.as_ref().ok_or_else(authority_altered)?;
        let (next, given) = issue(authority, body.role, body.id, key)?;
        body.next = Some(next);
        write(&mut tx, &keys.active, keys.vault, &body).await?;
        let record = about(done(EventKind::VaultPeerRenewed, actor(&body)), &body)
            .bytes(field::CERTIFICATE_SHA256, next.sha256.0)
            .u64(field::NOT_AFTER, next.not_after);
        self.journal
            .commit(tx, signer(Some(keys)), vec![record])
            .await?;
        self.peers.registry.set(&body);
        Ok(Answer::Renewed {
            certificate: given.certificate,
            not_before: given.not_before,
            not_after: given.not_after,
        })
    }

    async fn change_grant_keys(
        &self,
        mut tx: Tx<'_>,
        keys: &Keyring,
        mut body: Body,
        new: GrantKeys,
    ) -> Result<Answer, VaultError> {
        require_core(&body)?;
        if let Some(present) = &body.grant_keys {
            if *present == new {
                return Ok(Answer::Done {});
            }
            if new.version <= present.version {
                return Err(VaultError::Invalid(format!(
                    "jeu de clés de vérification n° {} alors que le n° {} est enregistré",
                    new.version, present.version
                )));
            }
        }
        body.grant_keys = Some(new);
        write(&mut tx, &keys.active, keys.vault, &body).await?;
        let record = with_grant_keys(
            about(done(EventKind::VaultGrantKeysChanged, actor(&body)), &body),
            &body,
        );
        self.journal
            .commit(tx, signer(Some(keys)), vec![record])
            .await?;
        tracing::warn!(
            event = "vault.grant_keys_changed",
            peer = %body.id,
            "le core a annoncé d'autres clés de vérification des grants"
        );
        Ok(Answer::Done {})
    }

    /// Validates a core, whose grant keys have the fingerprint read on the
    /// core itself.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] if they do not, or if it is not a core;
    /// [`VaultError::NoPeer`], [`VaultError::Sealed`].
    pub async fn peer_confirm(
        &self,
        by: Actor,
        id: Id,
        fingerprint: [u8; 32],
    ) -> Result<(), VaultError> {
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let row = read(&mut tx, id)
            .await?
            .filter(|r| !r.revoked)
            .ok_or_else(|| VaultError::NoPeer(id.to_string()))?;
        let mut body = row.authentic(keys)?;
        require_core(&body)?;
        if body.grant_keys.as_ref().map(GrantKeys::fingerprint) != Some(fingerprint) {
            return Err(VaultError::Invalid(
                "ce n'est pas l'empreinte des clés reçues de ce core : relisez-la sur le core \
                 (ostena core vault status) ; si elle diffère vraiment, un autre que lui a \
                 utilisé le jeton, révoquez ce pair"
                    .into(),
            ));
        }
        body.confirmed = true;
        write(&mut tx, &keys.active, keys.vault, &body).await?;
        let record = with_grant_keys(about(done(EventKind::VaultPeerConfirmed, by), &body), &body);
        self.journal
            .commit(tx, signer(Some(keys)), vec![record])
            .await?;
        Ok(())
    }

    /// Says from which addresses or networks an agent opens its SSH
    /// sessions, in place of those said before: its certificates are of use
    /// from there only. None: it gets no certificate.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] for an address, or if it is not an agent;
    /// [`VaultError::NoPeer`], [`VaultError::Sealed`].
    pub async fn peer_addresses(
        &self,
        by: Actor,
        id: Id,
        addresses: &[String],
    ) -> Result<(), VaultError> {
        if addresses.len() > MAX_SOURCES {
            return Err(VaultError::Invalid(format!(
                "{MAX_SOURCES} adresses au plus"
            )));
        }
        let mut sources = BTreeSet::new();
        for text in addresses {
            let source = Source::parse(text).ok_or_else(|| {
                VaultError::Invalid(format!(
                    "adresse « {} » : adresse IP ou réseau (10.0.0.0/24, bits d'hôte à zéro) \
                     attendu",
                    text.escape_debug()
                ))
            })?;
            sources.insert(source);
        }
        let guard = self.keys.read().await;
        let keys = guard.as_ref().ok_or(VaultError::Sealed)?;
        let mut tx = self.pool.begin().await?;
        let row = read(&mut tx, id)
            .await?
            .filter(|r| !r.revoked)
            .ok_or_else(|| VaultError::NoPeer(id.to_string()))?;
        let mut body = row.authentic(keys)?;
        if body.role != Role::Agent {
            return Err(VaultError::Invalid("réservé à un agent".into()));
        }
        body.addresses = sources.iter().map(Source::to_string).collect();
        write(&mut tx, &keys.active, keys.vault, &body).await?;
        let record = about(done(EventKind::VaultPeerAddressesSet, by), &body)
            .text(field::ADDRESSES, body.addresses.join(","));
        self.journal
            .commit(tx, signer(Some(keys)), vec![record])
            .await?;
        Ok(())
    }

    /// Refuses a client from now on and closes its connections; also on a
    /// sealed vault. Whether it was not revoked yet.
    ///
    /// # Errors
    ///
    /// [`VaultError::NoPeer`]; [`VaultError::Database`]: refused in memory,
    /// to do again.
    pub async fn peer_revoke(&self, by: Actor, id: Id) -> Result<bool, VaultError> {
        let guard = self.keys.read().await;
        self.revoke_row(guard.as_ref(), by, id, None).await
    }

    /// An agent revoked by its core; one that the vault does not know is
    /// ignored.
    async fn revoke_agent(&self, keys: &Keyring, by: Actor, id: Id) -> Result<(), VaultError> {
        match self.revoke_row(Some(keys), by, id, Some(Role::Agent)).await {
            Ok(_) | Err(VaultError::NoPeer(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn revoke_row(
        &self,
        keys: Option<&Keyring>,
        by: Actor,
        id: Id,
        only: Option<Role>,
    ) -> Result<bool, VaultError> {
        if only.is_none() {
            self.peers.registry.revoke(id);
        }
        let mut tx = self.pool.begin().await?;
        let row = read(&mut tx, id).await?;
        // Altered or not: refusing it is safe.
        let body = row.as_ref().and_then(Row::unchecked);
        let Some(row) =
            row.filter(|_| only.is_none_or(|role| body.as_ref().is_some_and(|b| b.role == role)))
        else {
            return Err(VaultError::NoPeer(id.to_string()));
        };
        self.peers.registry.revoke(id);
        if row.revoked {
            return Ok(false);
        }
        sqlx::query!(
            "UPDATE peer SET revoked_at = now(), tag = NULL WHERE id = $1::text::uuid",
            id.to_string()
        )
        .execute(&mut *tx)
        .await?;
        let record = done(EventKind::VaultPeerRevoked, by);
        let record = match &body {
            Some(body) => about(record, body),
            None => record.uuid(field::PEER_ID, id.to_bytes()),
        };
        self.journal
            .commit_protective(tx, signer(keys), record)
            .await?;
        tracing::warn!(event = "vault.peer_revoked", peer = %id);
        Ok(true)
    }

    /// One page of clients, revoked ones included, after `after`.
    ///
    /// # Errors
    ///
    /// [`VaultError::Database`].
    pub async fn peer_list(&self, after: Option<Id>) -> Result<Vec<PeerSummary>, VaultError> {
        let guard = self.keys.read().await;
        let rows = sqlx::query_as!(
            Row,
            r#"SELECT id::text AS "id!", body, kid, tag, revoked_at IS NOT NULL AS "revoked!"
                 FROM peer WHERE $1::text IS NULL OR id > $1::text::uuid ORDER BY id LIMIT $2"#,
            after.map(|id| id.to_string()),
            PAGE
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| summary(row, guard.as_ref()))
            .collect()
    }

    /// The identity of the listener: the stored one, or a new one if it is
    /// absent, of another authority, or past two thirds of its validity.
    /// `None` when the vault is sealed and has none that is valid.
    ///
    /// # Errors
    ///
    /// [`VaultError::Journal`], [`VaultError::Certificate`] if it cannot be
    /// written.
    pub async fn server_identity(
        &self,
        store: &IdentityStore,
    ) -> Result<Option<Identity>, VaultError> {
        let now = now();
        let stored = store.exists().then(|| store.load());
        let stored = match stored {
            Some(Err(e)) => {
                tracing::warn!(event = "vault.server_certificate_unreadable", "{e}");
                None
            }
            Some(Ok(stored)) => Some(stored).filter(|s| now < s.not_after),
            None => None,
        };
        let guard = self.keys.read().await;
        let Some((keys, authority)) = guard
            .as_ref()
            .and_then(|k| Some((k, k.authority.as_ref()?)))
        else {
            return Ok(stored.map(|s| s.identity));
        };
        if let Some(stored) = stored
            && tls::vault::authority_of(&stored.identity) == Some(authority.certificate())
            && now < ostena_vault_proto::upkeep::due_at(stored.not_before, stored.not_after)
        {
            return Ok(Some(stored.identity));
        }
        let (key, pkcs8) = SigningKey::generate()?;
        let validity = validity(SERVER_DAYS);
        let certificate = authority
            .issue_server(&key.verifying_key(), validity)
            .map_err(pki_failed)?;
        let record = done(EventKind::VaultServerCertified, Actor::Service)
            .bytes(field::CERTIFICATE_SHA256, tls::fingerprint(&certificate))
            .u64(field::NOT_AFTER, validity.not_after);
        let tx = self.pool.begin().await?;
        self.journal
            .commit(tx, signer(Some(keys)), vec![record])
            .await?;
        let chain =
            pki::pem_certificate(&certificate) + &pki::pem_certificate(authority.certificate());
        store
            .save(&chain, &pkcs8, None)
            .and_then(|()| store.load())
            .map(|s| Some(s.identity))
            .map_err(pki_failed)
    }
}

fn summary(row: &Row, keys: Option<&Keyring>) -> Result<PeerSummary, VaultError> {
    let body = row.unchecked();
    let last = body.as_ref().map(|b| b.next.unwrap_or(b.current).not_after);
    let state = match (keys, &body) {
        _ if row.revoked => "revoked",
        (None, _) => "unverified",
        (Some(keys), Some(body)) if row.authentic(keys).is_ok() => {
            if last.is_none_or(|at| at <= now()) {
                "expired"
            } else if body.confirmed {
                "active"
            } else {
                "unconfirmed"
            }
        }
        _ => "altered",
    };
    Ok(PeerSummary {
        id: row.id()?,
        state: state.into(),
        role: body.as_ref().map(|b| b.role.as_str().into()),
        label: body.as_ref().map(|b| b.label.clone()).unwrap_or_default(),
        group: body.as_ref().and_then(|b| b.group),
        not_after: last,
        grant_keys: body
            .as_ref()
            .and_then(|b| b.grant_keys.as_ref())
            .map(|k| (k.version, hex(&k.fingerprint()))),
        envelope_sha256: body
            .as_ref()
            .and_then(|b| b.envelope_key.as_ref())
            .map(|k| hex(&k.sha256())),
        addresses: body.map(|b| b.addresses).unwrap_or_default(),
    })
}

fn actor(body: &Body) -> Actor {
    match body.role {
        Role::Core => Actor::Core(body.id),
        Role::Agent => Actor::Agent(body.id),
    }
}

fn require_core(body: &Body) -> Result<(), VaultError> {
    if body.role == Role::Core {
        Ok(())
    } else {
        Err(VaultError::Invalid("réservé à un core".into()))
    }
}

fn require_confirmed(body: &Body) -> Result<(), VaultError> {
    require_core(body)?;
    if body.confirmed {
        Ok(())
    } else {
        Err(VaultError::Invalid(
            "appairage de ce core non validé (ostena vault peer confirm)".into(),
        ))
    }
}

/// Whether a release refused for `e` leaves the connection of the agent
/// open.
fn kept_open(e: &VaultError) -> bool {
    !matches!(e, VaultError::Sealed | VaultError::UnknownPeer)
}

/// A certificate as given to a client.
struct Given {
    certificate: String,
    not_before: u64,
    not_after: u64,
}

fn issue(
    authority: &VaultAuthority,
    role: Role,
    id: Id,
    key: &VerifyingKey,
) -> Result<(Certificate, Given), VaultError> {
    let role = match role {
        Role::Core => VaultClient::Core,
        Role::Agent => VaultClient::Agent,
    };
    let validity = validity(CLIENT_DAYS);
    let der = authority
        .issue_client(key, role, &id.to_string(), validity)
        .map_err(pki_failed)?;
    Ok((
        Certificate {
            sha256: Bytes(tls::fingerprint(&der)),
            not_after: validity.not_after,
        },
        Given {
            certificate: pki::pem_certificate(&der),
            not_before: validity.not_before,
            not_after: validity.not_after,
        },
    ))
}
