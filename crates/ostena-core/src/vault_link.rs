//! The core as a client of its vault (ADR-0038, sections 3 and 4): pairing,
//! then what keeps it up. The vault never connects to the core.
//!
//! The core holds one certificate of the vault, with its key, in a private
//! file of its state directory (`core.vault.state_dir`): a renewal rewrites
//! it, which a systemd credential does not allow. Nothing is in the
//! database: a copy of it does not speak to the vault.
//!
//! The core gives the vault its grant **verification** keys, the agents it
//! revoked and the sessions that ended (their password may be changed,
//! ADR-0038, section 12), nothing else: no message of the protocol lets it choose what
//! the secrets of an agent are encrypted to.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ostena_audit::{ActorKind, Event, EventKind, Outcome, field};
use ostena_common::config::{CoreConfig, CoreVaultConfig};
use ostena_crypto::hybrid::signature as hybrid;
use ostena_crypto::p256::VerifyingKey;
use ostena_platform::private_file::Reader;
use ostena_vault_proto::client::{self, DEFAULT_TIMEOUT, Endpoint, Session, State};
use ostena_vault_proto::line::Line;
use ostena_vault_proto::message::{
    Answer, Claim, GrantKey, GrantKeys, HybridGrantKey, HybridPublicKey, PeerRequest, PublicKey,
    decode, encode,
};
use ostena_vault_proto::release::Carried;
use ostena_vault_proto::store::IdentityStore;
use ostena_vault_proto::token::PairingToken;
use ostena_vault_proto::upkeep::{self, Client, Duties, Report};
use ostena_vault_proto::{Id, LinkError};
use sqlx::PgPool;
use tokio::task::JoinHandle;

use crate::audit::{self, Recorder};
use crate::error::CoreError;
use crate::store::PgStore;

/// How often the core tells the vault what changed: the delay of a
/// revocation of an agent, and of a new grant key.
const PERIOD: Duration = Duration::from_mins(1);
/// An ended session is told for this long: after a longer absence, the
/// vault waits for the longest end of the session instead.
const ENDED_FOR: Duration = Duration::from_hours(24);
/// Most ended sessions told in one pass.
const MAX_ENDED: i64 = 4096;

/// Why the core cannot do something with its vault.
#[derive(Debug, thiserror::Error)]
pub enum VaultLinkError {
    /// The vault, or the identity of the core there.
    #[error("{0}")]
    Link(#[from] LinkError),
    /// The core itself.
    #[error("{0}")]
    Core(#[from] CoreError),
}

/// A pairing done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Paired {
    /// Identifier of this core at the vault.
    pub id: Id,
    /// End of validity of its certificate (Unix seconds).
    pub not_after: u64,
    /// What the administrator of the vault compares: the fingerprint of the
    /// grant keys given.
    pub grant_keys: [u8; 32],
}

fn endpoint(config: &CoreVaultConfig) -> Result<Endpoint, LinkError> {
    let authority = config
        .link()
        .authority()
        .ok_or_else(|| LinkError::Store("core.vault.authority_fingerprint invalide".into()))?;
    Ok(Endpoint {
        address: config.address.clone(),
        authority,
        timeout: DEFAULT_TIMEOUT,
    })
}

fn store(config: &CoreVaultConfig) -> IdentityStore {
    IdentityStore::new(
        config.state_dir.join("identity.pem"),
        Reader::CurrentProcess,
    )
}

/// Creates the state directory, private.
fn prepare(dir: &Path) -> Result<(), LinkError> {
    if dir.exists() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .map_err(|e| LinkError::Store(format!("{} : {e}", dir.display())))
}

/// The keys that verify the grants, as pushed to the agents
/// ([`crate::grant_keys`]).
///
/// # Errors
///
/// [`CoreError::Invalid`] if the core never started, [`CoreError::Database`].
pub async fn grant_keys(pool: &PgPool) -> Result<GrantKeys, CoreError> {
    let mut tx = pool.begin().await?;
    // One version always has one content.
    let version: Option<i64> = sqlx::query_scalar("SELECT version FROM grant_key_set FOR SHARE")
        .fetch_optional(&mut *tx)
        .await?;
    let version = version.ok_or_else(|| {
        CoreError::Invalid("aucune clé de grant active : démarrez d'abord le core".into())
    })?;
    let rows: Vec<(Vec<u8>, Option<i64>)> = sqlx::query_as(
        "SELECT p256_public, retire_at FROM grant_key
          WHERE retire_at IS NULL
             OR retire_at > (SELECT activated_at FROM grant_key WHERE retire_at IS NULL)
          ORDER BY retire_at IS NULL DESC, activated_at DESC, kid LIMIT $1",
    )
    .bind(audit::i64_of(
        ostena_vault_proto::message::MAX_GRANT_KEYS as u64,
    ))
    .fetch_all(&mut *tx)
    .await?;
    let hybrid_rows = crate::grant_keys::hybrid_rows(&mut tx).await?;
    tx.commit().await?;
    let keys = rows
        .into_iter()
        .map(|(key, retire_at)| {
            let key = key.as_slice().try_into().ok()?;
            Some(GrantKey {
                public_key: PublicKey(VerifyingKey::from_bytes(key).ok()?),
                retire_at: retire_at.map(audit::u64_of),
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| CoreError::Database("clé de grant invalide".into()))?;
    let hybrid_keys = hybrid_rows
        .into_iter()
        .map(|(key, retire_at)| {
            Some(HybridGrantKey {
                public_key: HybridPublicKey(hybrid::VerifyingKey::from_bytes(&key).ok()?),
                retire_at: retire_at.map(audit::u64_of),
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| CoreError::Database("clé de grant hybride invalide".into()))?;
    Ok(GrantKeys {
        version: audit::u64_of(version),
        keys,
        hybrid_keys,
    })
}

/// `core.vault_paired`, by the administrator who runs the command.
async fn record(
    pool: &PgPool,
    outcome: Outcome,
    fill: impl FnOnce(Event) -> Event,
) -> Result<(), CoreError> {
    let mut tx = pool.begin().await?;
    let actor = audit::admin_actor(&mut tx).await?;
    let event = Event::new(EventKind::CoreVaultPaired, outcome, ActorKind::Admin, actor);
    audit::append(&mut tx, fill(event)).await?;
    tx.commit()
        .await
        .map_err(|e| CoreError::AuditWrite(e.to_string()))
}

/// Pairs this core with its vault: spends `token`, records the pairing,
/// then installs the identity. Run as the service account.
///
/// # Errors
///
/// [`VaultLinkError`]: nothing is installed, and a token already sent is
/// spent. An identity already there is replaced only with `replace`.
pub async fn pair(
    pool: &PgPool,
    config: &CoreVaultConfig,
    token: &PairingToken,
    replace: bool,
) -> Result<Paired, VaultLinkError> {
    let endpoint = endpoint(config)?;
    let store = store(config);
    if store.exists() && !replace {
        return Err(LinkError::Store(format!(
            "{} existe déjà : ce core est appairé (--replace pour recommencer, puis révoquez \
             l'ancien pair sur le coffre)",
            store.path().display()
        ))
        .into());
    }
    prepare(&config.state_dir)?;
    // Before the token is spent for nothing.
    store.check_writable()?;
    let keys = grant_keys(pool).await?;
    let fingerprint = keys.fingerprint();
    let (key, pkcs8) = client::new_key()?;
    let claim = Claim::Core { grant_keys: keys };
    let (id, issued) = match client::pair(&endpoint, token, claim, &key).await {
        Ok(paired) => paired,
        Err(e) => {
            let code = e.code().to_owned();
            record(pool, Outcome::Failure, |event| {
                event
                    .bytes(field::FINGERPRINT, endpoint.authority)
                    .text(field::CODE, code)
            })
            .await?;
            return Err(e.into());
        }
    };
    record(pool, Outcome::Success, |event| {
        event
            .bytes(field::FINGERPRINT, endpoint.authority)
            .uuid(field::PEER_ID, id.to_bytes())
            .u64(field::NOT_AFTER, issued.not_after)
            .bytes(field::GRANT_SET_SHA256, fingerprint)
    })
    .await?;
    store.save(&issued.certificate, &pkcs8, None)?;
    Ok(Paired {
        id,
        not_after: issued.not_after,
        grant_keys: fingerprint,
    })
}

/// What the vault knows of this core, and the fingerprint of the grant keys
/// of the core itself.
///
/// # Errors
///
/// [`VaultLinkError`].
pub async fn status(
    pool: &PgPool,
    config: &CoreVaultConfig,
) -> Result<(State, [u8; 32]), VaultLinkError> {
    let ours = grant_keys(pool).await?.fingerprint();
    let stored = store(config).load()?;
    let mut session = Session::open(&endpoint(config)?, &stored.identity).await?;
    Ok((session.status().await?, ours))
}

/// Carries to the vault the requests of the agents that cannot reach it
/// (ADR-0038, section 6). The core reads what it knows already: the grant,
/// the account, the destinations. A secret goes through encrypted to the
/// agent, and the vault believes the core on nothing.
pub struct Relay(Line);

impl Relay {
    /// The relay of `core`, if it has a vault.
    pub fn new(core: &CoreConfig) -> Option<Self> {
        let config = core.vault.as_ref()?;
        // Refused by CFG-V028 before.
        Some(Self(Line::new(endpoint(config).ok()?, store(config))))
    }

    /// The answer of the vault to a request of the core itself (ADR-0038,
    /// section 13).
    ///
    /// # Errors
    ///
    /// [`LinkError`]: nothing was answered.
    pub async fn ask(&self, request: PeerRequest) -> Result<Answer, LinkError> {
        self.0
            .ask(|_| Ok((request.clone(), ())))
            .await
            .map(|(answer, ..)| answer)
    }

    /// The answer to `request`, a refusal included, and its code if it is
    /// one. Never logged whole.
    pub async fn carry(&self, request: &str) -> (String, Option<String>) {
        let answer = match decode::<Carried>(request.as_bytes()) {
            Err(e) => Err(("VLT-E021".to_owned(), e)),
            Ok(carried) => self
                .0
                .ask(|_| {
                    let carried = carried.clone();
                    Ok((PeerRequest::Relay { carried }, ()))
                })
                .await
                .map(|(answer, ..)| answer)
                // The agent must not take the trouble of the core for its own.
                .map_err(|e| match e {
                    LinkError::Sealed => (e.code().to_owned(), "coffre scellé".to_owned()),
                    e => (
                        "VLT-E012".to_owned(),
                        format!("coffre injoignable par le core ({})", e.code()),
                    ),
                }),
        };
        let answer = answer.unwrap_or_else(|(code, message)| Answer::Refused { code, message });
        written(&answer)
    }

    /// The answer of a core that carries nothing: no `[core.vault]`, or too
    /// many requests.
    pub fn refusal(reason: &str) -> String {
        written(&Answer::Refused {
            code: "VLT-E012".into(),
            message: reason.into(),
        })
        .0
    }
}

fn written(answer: &Answer) -> (String, Option<String>) {
    let code = match answer {
        Answer::Refused { code, .. } => Some(code.clone()),
        _ => None,
    };
    let text = encode(answer)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok());
    // Read from the vault or written above: it can be written again. An
    // empty text would only be refused by the tunnel.
    (text.unwrap_or_default(), code)
}

struct Link {
    pool: PgPool,
    recorder: Arc<Recorder>,
    /// Agents already told since the start: telling one again is harmless.
    told: Mutex<HashSet<Id>>,
    /// Ended sessions already told, with when they ended; forgotten once
    /// older than [`ENDED_FOR`].
    ended: Mutex<HashMap<Id, i64>>,
}

/// The grants, and the end (Unix seconds), of the sessions ended since
/// `since` with a password of the vault.
async fn ended_sessions(pool: &PgPool, since: i64) -> Result<Vec<(Id, i64)>, sqlx::Error> {
    let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT s.jti, s.closed_at
           FROM access_session s
           JOIN access_grant g ON g.jti = s.jti
           JOIN target_account a ON a.resource_id = g.resource_id AND a.name = g.account
          WHERE s.closed_at >= $1 AND a.secret_source = 'vault' AND g.protocol <> 'ssh'
          ORDER BY s.closed_at DESC LIMIT $2",
    )
    .bind(since)
    .bind(MAX_ENDED)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(jti, at)| Some((Id::from_bytes(jti.try_into().ok()?), at)))
        .collect())
}

impl Client for Link {
    async fn duties(&self) -> Result<Duties, LinkError> {
        let failed = |e: String| LinkError::Store(format!("base du core : {e}"));
        let grant_keys = grant_keys(&self.pool)
            .await
            .map_err(|e| failed(e.to_string()))?;
        let revoked: Vec<String> =
            sqlx::query_scalar("SELECT id::text FROM agent WHERE revoked_at IS NOT NULL")
                .fetch_all(&self.pool)
                .await
                .map_err(|e| failed(e.to_string()))?;
        let since = audit::i64_of(ostena_audit::unix_now_ms() / 1000)
            .saturating_sub(audit::i64_of(ENDED_FOR.as_secs()));
        let over = ended_sessions(&self.pool, since)
            .await
            .map_err(|e| failed(e.to_string()))?;
        let told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        ended.retain(|_, at| *at >= since);
        Ok(Duties {
            grant_keys: Some(grant_keys),
            revoked_agents: revoked
                .iter()
                .filter_map(|id| Id::parse(id))
                .filter(|id| !told.contains(id))
                .collect(),
            ended_sessions: over
                .iter()
                .map(|(grant, _)| *grant)
                .filter(|grant| !ended.contains_key(grant))
                .collect(),
        })
    }

    fn passed(&self, duties: &Duties, report: &Report) {
        if report.revocations_sent {
            self.told
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(&duties.revoked_agents);
            // Later than their end: they are forgotten a little later.
            let now = audit::i64_of(ostena_audit::unix_now_ms() / 1000);
            self.ended
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(duties.ended_sessions.iter().map(|grant| (*grant, now)));
        }
        if let Some(not_after) = report.renewed {
            tracing::info!(event = "vault_link.renewed", not_after);
            self.recorder.emit(
                Event::new(
                    EventKind::CoreVaultRenewed,
                    Outcome::Success,
                    ActorKind::Core,
                    audit::CORE_ACTOR,
                )
                .uuid(field::PEER_ID, report.state.id.to_bytes())
                .u64(field::NOT_AFTER, not_after),
            );
        }
    }
}

/// Keeps the pairing up, if there is a vault. An unreachable vault never
/// stops the core.
pub fn spawn(
    core: &CoreConfig,
    database: &PgStore,
    recorder: &Arc<Recorder>,
) -> Option<JoinHandle<()>> {
    let config = core.vault.as_ref()?;
    let endpoint = match endpoint(config) {
        Ok(endpoint) => endpoint,
        // Refused by CFG-V028 before.
        Err(e) => {
            tracing::error!(event = "vault_link.down", code = e.code(), "{e}");
            return None;
        }
    };
    let link = Link {
        pool: database.pool().clone(),
        recorder: Arc::clone(recorder),
        told: Mutex::default(),
        ended: Mutex::default(),
    };
    Some(tokio::spawn(upkeep::run(
        endpoint,
        store(config),
        PERIOD,
        link,
    )))
}
