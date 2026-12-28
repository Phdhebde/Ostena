//! What the agent holds from the core (ADR-0008), and the session requests.
//!
//! - **Policy**: the scope policy pushed for the gateway group is
//!   intersected with the local one: a target passes only if both allow it,
//!   the floor and the Ostena components being refused by both. The local
//!   configuration is a ceiling the core cannot widen. Until the core has
//!   pushed a policy, nothing passes (`TUN-E026`); an empty local policy lets
//!   nothing pass either. A lower version is refused (`TUN-E025`).
//! - **Grant keys**: the key set pushed by the core replaces the previous
//!   one; its version only increases (`TUN-E024`). The last version accepted
//!   is kept in a state file, written atomically with private rights, so that
//!   the refusal survives a restart of the agent.
//! - **Session requests**: the agent verifies the grant with the pushed keys
//!   and consumes its jti in its own store, then asks the core, which
//!   verifies it again and consumes the jti in its store (ADR-0004); the
//!   target the core answers is pinned by the agent scope control.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ostena_common::config::Mode;
use ostena_crypto::p256::VerifyingKey;
use ostena_grant::{GatewayGroupId, Grant, GrantError, KeySet, ReplayStore, SignedGrant, Verifier};
use ostena_scope::{
    CompiledPolicy, InfrastructureSpec, PinnedTarget, PolicySpec, Scope, ScopeError,
    SharedLocalAddresses, SystemResolver,
};
use serde::Serialize;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::control::{
    AgentMessage, CoreMessage, GrantKey, Probe, ProbeReport, SessionProtocol, p256_point,
};
use crate::error::TunnelError;
use crate::ids::Uuid;
use crate::link::{AgentLink, KeyWriter};
use crate::reports::ReportQueue;
use crate::ssh::SshTrust;

/// How long the agent waits for the core to answer a session request.
pub const SESSION_ANSWER_TIMEOUT: Duration = Duration::from_secs(5);

/// The agent's parameters.
#[derive(Debug, Clone)]
pub struct GatewayParams {
    /// Gateway group of the agent (the grant audience).
    pub gateway_group: Uuid,
    /// Development or production (a pushed policy is compiled in it).
    pub mode: Mode,
    /// Local scope policy: the ceiling.
    pub local_policy: PolicySpec,
    /// Ostena components resolved by the agent (`CFG-P010`), refused as
    /// targets whatever the policies.
    pub infrastructure: Arc<Mutex<Vec<InfrastructureSpec>>>,
    /// Addresses of the agent itself, refused as targets unless both
    /// policies say `own_host`.
    pub local_addresses: SharedLocalAddresses,
    /// The last key set version accepted.
    pub keyset_state: PathBuf,
    /// Writes the state file with private rights.
    pub write_private: KeyWriter,
    /// Grant verification limits.
    pub grant_policy: ostena_grant::Policy,
}

/// Versions applied, for `ostena agent status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Versions {
    /// Policy applied.
    pub policy: Option<u64>,
    /// Key set loaded.
    pub keyset: Option<u64>,
    /// Last key set version accepted, possibly before a restart.
    pub keyset_floor: Option<u64>,
    /// SSH trust applied.
    pub ssh_trust: Option<u64>,
}

/// What a push changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// Applied.
    Applied,
    /// The same version again: nothing to do.
    Unchanged,
}

struct Applies {
    version: u64,
    local: Arc<CompiledPolicy>,
    pushed: Arc<CompiledPolicy>,
}

#[derive(Default)]
struct Inner {
    policy: Option<Applies>,
    keys: Option<(u64, Verifier)>,
    keyset_floor: Option<u64>,
}

/// Policy, keys and SSH trust pushed by the core.
pub struct GatewayState {
    params: GatewayParams,
    audience: GatewayGroupId,
    inner: Mutex<Inner>,
    ssh_trust: watch::Sender<Option<Arc<SshTrust>>>,
    notice: watch::Sender<Option<Arc<str>>>,
}

impl std::fmt::Debug for GatewayState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayState")
            .field("versions", &self.versions())
            .finish_non_exhaustive()
    }
}

/// The last key set version accepted, from the state file; `None` if there
/// is none.
///
/// # Errors
///
/// [`TunnelError::Config`] if the file exists but cannot be read.
pub fn read_floor(path: &Path) -> Result<Option<u64>, TunnelError> {
    match std::fs::read_to_string(path) {
        Ok(text) => text.trim().parse().map(Some).map_err(|_| {
            TunnelError::Config(format!(
                "{} : version du jeu de clés illisible ; l'interdiction de revenir en arrière ne \
                 peut pas être garantie. Reprise, agent arrêté : `ostena agent keyset-state repair`",
                path.display()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(TunnelError::Config(format!("{} : {e}", path.display()))),
    }
}

/// Replaces `path` atomically: a new file with private rights, synced, then
/// renamed over the old one.
pub(crate) fn write_floor(path: &Path, version: u64, write: KeyWriter) -> std::io::Result<()> {
    let mut name = path.as_os_str().to_owned();
    name.push(".new");
    let next = PathBuf::from(name);
    let _ = std::fs::remove_file(&next);
    write(&next, format!("{version}\n").as_bytes())?;
    std::fs::rename(&next, path)?;
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn key_set(keys: &[GrantKey], hybrid: &[GrantKey]) -> Result<KeySet, TunnelError> {
    let mut set = KeySet::new();
    for key in keys {
        let kid = set.insert(key.verifying_key()?);
        if let Some(at) = key.retire_at {
            set.retire_at(kid, at)
                .map_err(|e| TunnelError::Protocol(e.to_string()))?;
        }
    }
    for key in hybrid {
        let kid = set.insert_hybrid(key.hybrid_verifying_key()?);
        if let Some(at) = key.retire_at {
            set.retire_at(kid, at)
                .map_err(|e| TunnelError::Protocol(e.to_string()))?;
        }
    }
    Ok(set)
}

impl GatewayState {
    /// Reads the last key set version accepted.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Config`] if the state file exists but cannot be read:
    /// the rollback protection could not be guaranteed.
    pub fn open(params: GatewayParams) -> Result<Self, TunnelError> {
        let keyset_floor = read_floor(&params.keyset_state)?;
        let audience = GatewayGroupId::from_bytes(params.gateway_group.to_bytes());
        Ok(Self {
            params,
            audience,
            inner: Mutex::new(Inner {
                keyset_floor,
                ..Inner::default()
            }),
            ssh_trust: watch::Sender::new(None),
            notice: watch::Sender::new(None),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Versions applied.
    pub fn versions(&self) -> Versions {
        let inner = self.lock();
        Versions {
            policy: inner.policy.as_ref().map(|p| p.version),
            keyset: inner.keys.as_ref().map(|k| k.0),
            keyset_floor: inner.keyset_floor,
            ssh_trust: self.ssh_trust.borrow().as_ref().map(|t| t.version),
        }
    }

    /// The SSH trust applied, if the core has pushed one.
    pub fn ssh_trust(&self) -> Option<Arc<SshTrust>> {
        self.ssh_trust.borrow().clone()
    }

    /// Follows the SSH trust: the agent SSH server rebuilds its identity
    /// from it (ADR-0010).
    pub fn subscribe_ssh_trust(&self) -> watch::Receiver<Option<Arc<SshTrust>>> {
        self.ssh_trust.subscribe()
    }

    /// Follows the information notice pushed by the core: the agent SSH
    /// server sends it as its authentication banner.
    pub fn subscribe_notice(&self) -> watch::Receiver<Option<Arc<str>>> {
        self.notice.subscribe()
    }

    /// Applies the information notice pushed by the core (checked by
    /// [`CoreMessage::validate`]); the same text again is ignored.
    pub fn apply_notice(&self, banner: &str) -> Applied {
        let mut applied = Applied::Unchanged;
        self.notice.send_if_modified(|current| {
            if current.as_deref() == Some(banner) {
                return false;
            }
            *current = Some(Arc::from(banner));
            applied = Applied::Applied;
            true
        });
        applied
    }

    /// Applies the SSH trust pushed by the core: the user and host
    /// certificate authorities and the host certificate of the agent. The
    /// host certificate, its signature by a host authority included, is
    /// checked by the SSH server before use (`SSH-E018`).
    ///
    /// # Errors
    ///
    /// [`TunnelError::SshTrust`] for a version lower than the one applied, or
    /// the same version with another content (the same push again is
    /// ignored);
    /// [`TunnelError::Protocol`] for an invalid value. The previous trust
    /// stays.
    pub fn apply_ssh_trust(
        &self,
        version: u64,
        user_cas: &[String],
        host_cas: &[String],
        host_certificate: Option<&str>,
    ) -> Result<Applied, TunnelError> {
        let trust = SshTrust::decode(version, user_cas, host_cas, host_certificate)?;
        let mut outcome = Ok(Applied::Applied);
        self.ssh_trust
            .send_if_modified(|current| match current.as_ref().map(|c| c.version) {
                Some(applied) if version < applied => {
                    outcome = Err(TunnelError::SshTrust(format!(
                        "version {version} inférieure à la version {applied} appliquée"
                    )));
                    false
                }
                Some(applied) if version == applied => {
                    outcome = if current.as_deref() == Some(&trust) {
                        Ok(Applied::Unchanged)
                    } else {
                        Err(TunnelError::SshTrust(format!(
                            "version {version} déjà appliquée avec un autre contenu"
                        )))
                    };
                    false
                }
                _ => {
                    *current = Some(Arc::new(trust));
                    true
                }
            });
        outcome
    }

    fn compile(&self, spec: &PolicySpec) -> Result<Arc<CompiledPolicy>, TunnelError> {
        let mut spec = spec.clone();
        spec.gateway_group = self.params.gateway_group.to_string();
        if let Ok(infrastructure) = self.params.infrastructure.lock() {
            spec.infrastructure.extend(infrastructure.iter().cloned());
        }
        CompiledPolicy::compile(&spec, self.params.mode)
            .map(Arc::new)
            .map_err(|e| TunnelError::PolicyInvalid(e.to_string()))
    }

    /// Applies a policy pushed by the core.
    ///
    /// # Errors
    ///
    /// [`TunnelError::PolicyRollback`] for a lower version,
    /// [`TunnelError::PolicyInvalid`] for another gateway group or if it does
    /// not compile here (a
    /// weakening refused in production, for example). The previous policy
    /// stays.
    pub fn apply_policy(&self, version: u64, policy: &PolicySpec) -> Result<Applied, TunnelError> {
        if policy.gateway_group != self.params.gateway_group.to_string() {
            return Err(TunnelError::PolicyInvalid(format!(
                "politique du groupe « {} », pas de celui de l'agent",
                policy.gateway_group
            )));
        }
        if let Some(current) = self.lock().policy.as_ref().map(|p| p.version) {
            if version < current {
                return Err(TunnelError::PolicyRollback {
                    got: version,
                    current,
                });
            }
            if version == current {
                return Ok(Applied::Unchanged);
            }
        }
        let pushed = self.compile(policy)?;
        let local = self.compile(&self.params.local_policy)?;
        let mut inner = self.lock();
        if inner.policy.as_ref().is_some_and(|p| p.version >= version) {
            return Ok(Applied::Unchanged);
        }
        for policy in [&local, &pushed] {
            policy.log_weakenings();
        }
        inner.policy = Some(Applies {
            version,
            local,
            pushed,
        });
        Ok(Applied::Applied)
    }

    /// Applies a key set pushed by the core. A higher version is written to
    /// the state file before it is used.
    ///
    /// # Errors
    ///
    /// [`TunnelError::KeySetRollback`] below the last version accepted, even
    /// before a restart; [`TunnelError::Protocol`] for an invalid key;
    /// [`TunnelError::Io`] if the version cannot be persisted (refused: the
    /// rollback protection would not survive a restart).
    pub fn apply_keyset(
        &self,
        version: u64,
        keys: &[GrantKey],
        hybrid: &[GrantKey],
    ) -> Result<Applied, TunnelError> {
        let (loaded, floor) = {
            let inner = self.lock();
            (inner.keys.as_ref().map(|k| k.0), inner.keyset_floor)
        };
        let current = loaded.max(floor);
        if let Some(current) = current
            && version < current
        {
            return Err(TunnelError::KeySetRollback {
                got: version,
                current,
            });
        }
        if loaded == Some(version) {
            return Ok(Applied::Unchanged);
        }
        let verifier = Verifier::new(
            key_set(keys, hybrid)?,
            self.audience,
            self.params.grant_policy,
        );
        if floor.is_none_or(|f| version > f) {
            write_floor(
                &self.params.keyset_state,
                version,
                self.params.write_private,
            )
            .map_err(|e| {
                TunnelError::Io(format!("{} : {e}", self.params.keyset_state.display()))
            })?;
        }
        let mut inner = self.lock();
        inner.keyset_floor = Some(inner.keyset_floor.map_or(version, |f| f.max(version)));
        inner.keys = Some((version, verifier));
        Ok(Applied::Applied)
    }

    /// Verifies a grant with the pushed keys and consumes its jti in
    /// `store`. `door` tells whether a grant v2 is accepted from a core that
    /// signs in double signature.
    ///
    /// # Errors
    ///
    /// [`SessionError::Tunnel`] (`TUN-E026`) before the first key set,
    /// [`SessionError::Grant`] otherwise.
    pub async fn verify_grant<S: ReplayStore>(
        &self,
        grant: &str,
        door: Door,
        now: u64,
        store: &S,
    ) -> Result<Grant, SessionError> {
        let verifier =
            self.lock()
                .keys
                .as_ref()
                .map(|k| k.1.clone())
                .ok_or(SessionError::Tunnel(TunnelError::NotReady(
                    "les clés de vérification des grants",
                )))?;
        let signed = SignedGrant::from_text(grant).map_err(SessionError::Grant)?;
        match door {
            Door::PasswordField => verifier.verify_compact(signed.as_bytes(), now, store).await,
            Door::Other => verifier.verify(signed.as_bytes(), now, store).await,
        }
        .map_err(SessionError::Grant)
    }

    /// Pins `host:port` through the effective policy: resolved once, every
    /// address allowed by the local policy and by the pushed one.
    ///
    /// # Errors
    ///
    /// [`SessionError::Tunnel`] (`TUN-E026`) before the first policy,
    /// [`SessionError::Scope`] for a refusal.
    pub async fn pin(&self, host: &str, port: u16) -> Result<PinnedTarget, SessionError> {
        let (local, pushed) = self
            .lock()
            .policy
            .as_ref()
            .map(|p| (p.local.clone(), p.pushed.clone()))
            .ok_or(SessionError::Tunnel(TunnelError::NotReady(
                "de politique de périmètre",
            )))?;
        let scope = Scope::new(
            local,
            self.params.local_addresses.clone(),
            SystemResolver::new(Duration::from_secs(5), 8),
        );
        let pinned = scope
            .pin(host, port)
            .await
            .map_err(|e| SessionError::Scope(Box::new(e)))?;
        let addresses = self.params.local_addresses.snapshot();
        for addr in pinned.addrs() {
            pushed.check(*addr, &addresses).map_err(|refusal| {
                SessionError::Scope(Box::new(ScopeError::Refused {
                    requested: format!("{host}:{port}"),
                    rule: format!("politique du core : {}", pushed.describe(refusal.rule)),
                    via_name: false,
                    address: addr.to_string(),
                    refusal,
                }))
            })?;
        }
        Ok(pinned)
    }
}

/// How a grant reached the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// Typed or pasted in a native RDP or VNC client: only a grant v2 fits
    /// (ADR-0004).
    PasswordField,
    /// Brought by the core: SSH and the portal.
    Other,
}

/// Tests of a destination waiting to be started: the agent runs a few at a
/// time and refuses the others at once.
const PROBES: usize = 16;
/// Offers and pieces of an update waiting to be read: more than the agent
/// asks for in advance.
const UPDATES: usize = 16;

/// Why a session cannot open. Each variant has a stable code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// Refused by the agent's grant verification (`GRT-E…`).
    #[error("{0}")]
    Grant(GrantError),
    /// Refused by the scope control (`SCP-E…`).
    #[error("{0}")]
    Scope(Box<ScopeError>),
    /// Tunnel or push state (`TUN-E…`).
    #[error("{0}")]
    Tunnel(TunnelError),
    /// Refused by the core, with its code.
    #[error("[{code}] refusé par le core : {message}")]
    Core {
        /// Stable code given by the core.
        code: String,
        /// Explanation.
        message: String,
    },
    /// The core answered parameters that do not match the grant.
    #[error("[TUN-E010] réponse du core incohérente avec le grant : {0}")]
    Mismatch(&'static str),
    /// A browser session of a protocol that this agent does not serve in
    /// the browser (ADR-0020).
    #[error("[GTW-E006] protocole non servi dans le navigateur par cet agent")]
    Unsupported,
}

impl SessionError {
    /// The stable code.
    pub fn code(&self) -> String {
        match self {
            Self::Grant(e) => e.code().to_owned(),
            Self::Scope(e) => e.code().as_str().to_owned(),
            Self::Tunnel(e) => e.code().to_owned(),
            Self::Core { code, .. } => code.clone(),
            Self::Mismatch(_) => "TUN-E010".to_owned(),
            Self::Unsupported => "GTW-E006".to_owned(),
        }
    }
}

/// A session the agent may open.
#[derive(Debug, Clone)]
pub struct Session {
    /// Session identifier given by the core.
    pub session_id: Uuid,
    /// The grant, verified.
    pub grant: Grant,
    /// The target, pinned.
    pub target: PinnedTarget,
    /// Maximum length, in seconds.
    pub max_session_secs: u32,
    /// Account on the target, as the core answered it: for SSH only.
    pub account: Option<String>,
    /// Host key of the target, pinned in the inventory of the core: for
    /// SSH only (the browser terminal joins the target with it, as the
    /// native access does).
    pub target_host_key: Option<VerifyingKey>,
    /// RDP parameters as the core answered them (ADR-0019): for RDP only,
    /// checked by the RDP driver.
    pub rdp: Option<serde_json::Value>,
    /// The portal session the grant is bound to, sent by the core for a
    /// grant of the direct door of the native RDP server (ADR-0028), whose
    /// binding the agent checks itself.
    pub login_session: Option<Uuid>,
    /// Web application parameters as the core answered them (ADR-0030):
    /// for web only, checked by the web driver.
    pub web: Option<serde_json::Value>,
    /// VNC parameters as the core answered them (ADR-0029): for VNC only,
    /// read as [`crate::control::VncTargetParams`] by the agent.
    pub vnc: Option<serde_json::Value>,
    /// The secret of the account comes from the vault, never from this
    /// agent (ADR-0038): the login session is then given.
    pub vault: bool,
    /// The grant as signed, or as the core signed it again for the vault:
    /// what the vault verifies.
    pub signed: SignedGrant,
}

/// A native SSH access, as the agent SSH server authenticated it
/// (ADR-0010).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshAccess {
    /// The user, principal of the certificate.
    pub subject: Uuid,
    /// The `ostena login` session, key identifier of the certificate.
    pub login_session: Uuid,
    /// SHA-256 of the user certificate.
    pub certificate_sha256: [u8; 32],
    /// Account on the target.
    pub account: String,
    /// Resource name, mapped by the core.
    pub resource: String,
    /// Address of the SSH client.
    pub client_address: std::net::SocketAddr,
}

/// An SSH session the agent may open: the common session, the account,
/// the pinned host key of the target and the stream of its transcript.
#[derive(Debug)]
pub struct SshSession {
    /// Grant verified, jti consumed on both sides, target pinned.
    pub session: Session,
    /// Account on the target, as asked and as answered by the core.
    pub account: String,
    /// Host key of the target, pinned in the inventory of the core.
    pub target_host_key: VerifyingKey,
    /// The transcript stream to the core (ADR-0016), opened before the
    /// session: without it, no session ([`crate::recording`]).
    pub recording: crate::Channel,
}

fn same_protocol(answer: SessionProtocol, grant: ostena_grant::Protocol) -> bool {
    matches!(
        (answer, grant),
        (SessionProtocol::Ssh, ostena_grant::Protocol::Ssh)
            | (SessionProtocol::Rdp, ostena_grant::Protocol::Rdp)
            | (SessionProtocol::Vnc, ostena_grant::Protocol::Vnc)
            | (SessionProtocol::Web, ostena_grant::Protocol::Web)
    )
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<CoreMessage>>>>;

/// What the core pushes for the native RDP server (ADR-0028).
#[derive(Debug, Clone)]
struct RdpPushes {
    grants: broadcast::Sender<crate::rdp::DirectGrant>,
    certificate: watch::Sender<Option<crate::rdp::ListenerCertificate>>,
}

/// Direct grants buffered for a slow listener (one per issuance).
const DIRECT_GRANTS: usize = 256;

/// A deadline the core set for an open session (ADR-0031,
/// [`CoreMessage::SessionDeadline`]), as received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDeadline {
    /// The session.
    pub session_id: Uuid,
    /// Time left from [`SessionDeadline::received`]; `None`: the access is
    /// refused, the session ends after the warning of the agent.
    pub after: Option<Duration>,
    /// Why (`POL-E001`, `POL-E002`, `POL-E003`, `POL-E007`).
    pub code: &'static str,
    /// When the message arrived (monotonic clock of the agent).
    pub received: tokio::time::Instant,
}

impl SessionDeadline {
    /// The deadline of a decoded message; `None` for another message, or a
    /// value the decoding would have refused.
    pub fn of(message: &CoreMessage, received: tokio::time::Instant) -> Option<Self> {
        let CoreMessage::SessionDeadline {
            session_id,
            deadline_secs,
            code,
        } = message
        else {
            return None;
        };
        let code = crate::control::DEADLINE_CODES
            .into_iter()
            .find(|c| c == code)?;
        Some(Self {
            session_id: Uuid::parse(session_id)?,
            after: (*deadline_secs > 0).then(|| Duration::from_secs(u64::from(*deadline_secs))),
            code,
            received,
        })
    }
}

/// An order of a supervisor for an open session (ADR-0045).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisorOrder {
    /// End it at once.
    Cut {
        /// The session.
        session_id: Uuid,
    },
    /// Show `text` to its user.
    Tell {
        /// The session.
        session_id: Uuid,
        /// One line, checked at the decoding.
        text: Arc<str>,
    },
    /// Tell its user how many supervisors watch it.
    Observed {
        /// The session.
        session_id: Uuid,
        /// Supervisors; 0 once the last one left.
        observers: u16,
    },
}

impl SupervisorOrder {
    /// The order of a decoded message; `None` for another message.
    pub fn of(message: &CoreMessage) -> Option<Self> {
        match message {
            CoreMessage::SessionCut { session_id } => Some(Self::Cut {
                session_id: Uuid::parse(session_id)?,
            }),
            CoreMessage::SessionMessage { session_id, text } => Some(Self::Tell {
                session_id: Uuid::parse(session_id)?,
                text: text.as_str().into(),
            }),
            CoreMessage::SessionObserved {
                session_id,
                observers,
            } => Some(Self::Observed {
                session_id: Uuid::parse(session_id)?,
                observers: *observers,
            }),
            _ => None,
        }
    }
}

/// What the core answered to a session request, after the common checks.
struct Answer {
    session: Session,
    account: Option<String>,
    target_p256_public: Option<String>,
}

/// Applies the pushes of the core and opens sessions through it.
#[derive(Debug)]
pub struct Gateway {
    state: Arc<GatewayState>,
    link: Arc<AgentLink>,
    pending: Pending,
    next_request: AtomicU64,
    revocations: broadcast::Sender<Uuid>,
    rdp: RdpPushes,
    deadlines: broadcast::Sender<SessionDeadline>,
    orders: broadcast::Sender<SupervisorOrder>,
    probes: broadcast::Sender<(u64, Probe)>,
    updates: broadcast::Sender<CoreMessage>,
    reports: Option<Arc<ReportQueue>>,
    holds: Arc<crate::held::Holds>,
    task: JoinHandle<()>,
    queue_task: Option<JoinHandle<()>>,
}

impl Gateway {
    /// The link to the core.
    pub fn link(&self) -> &Arc<AgentLink> {
        &self.link
    }

    /// The browser sessions kept across the connections.
    pub fn holds(&self) -> &Arc<crate::held::Holds> {
        &self.holds
    }

    /// Starts applying what the core pushes on `link`.
    ///
    /// # Errors
    ///
    /// The pushes of `link` were already taken.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    pub fn start(state: Arc<GatewayState>, link: Arc<AgentLink>) -> Result<Self, TunnelError> {
        Self::start_with(state, link, None)
    }

    /// The same, with the encrypted queue of the session reports: they are
    /// queued, sent at every connection and dropped once acknowledged
    /// (ADR-0012). Without it, a report is sent once, lost with the link.
    ///
    /// # Errors
    ///
    /// The pushes of `link` were already taken.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime.
    pub fn start_with(
        state: Arc<GatewayState>,
        link: Arc<AgentLink>,
        reports: Option<Arc<ReportQueue>>,
    ) -> Result<Self, TunnelError> {
        let pushes = link
            .take_pushes()
            .ok_or_else(|| TunnelError::Config("messages du core déjà pris".into()))?;
        let pending = Pending::default();
        let (revocations, _) = broadcast::channel(64);
        let rdp = RdpPushes {
            grants: broadcast::channel(DIRECT_GRANTS).0,
            certificate: watch::channel(None).0,
        };
        let (deadlines, _) = broadcast::channel(256);
        let (orders, _) = broadcast::channel(256);
        let (probes, _) = broadcast::channel(PROBES);
        let (updates, _) = broadcast::channel(UPDATES);
        let task = tokio::spawn(dispatch(
            pushes,
            state.clone(),
            pending.clone(),
            Told {
                revocations: revocations.clone(),
                deadlines: deadlines.clone(),
                orders: orders.clone(),
                probes: probes.clone(),
                updates: updates.clone(),
                rdp: rdp.clone(),
            },
            reports.clone(),
        ));
        let queue_task = reports
            .clone()
            .map(|queue| tokio::spawn(queue.run(link.clone())));
        Ok(Self {
            state,
            link,
            pending,
            next_request: AtomicU64::new(1),
            revocations,
            rdp,
            deadlines,
            orders,
            probes,
            updates,
            reports,
            holds: Arc::default(),
            task,
            queue_task,
        })
    }

    /// The direct grants the core pushes for the native RDP server
    /// (ADR-0028), from now on.
    pub fn subscribe_direct_grants(&self) -> broadcast::Receiver<crate::rdp::DirectGrant> {
        self.rdp.grants.subscribe()
    }

    /// The certificate of the native RDP listener, as the core last pushed
    /// it.
    pub fn subscribe_listener_certificate(
        &self,
    ) -> watch::Receiver<Option<crate::rdp::ListenerCertificate>> {
        self.rdp.certificate.subscribe()
    }

    /// The state the core pushed.
    pub fn state(&self) -> &GatewayState {
        &self.state
    }

    /// The `ostena login` sessions the core revokes, for the SSH server to
    /// cut the sessions that depend on them.
    pub fn subscribe_login_revocations(&self) -> broadcast::Receiver<Uuid> {
        self.revocations.subscribe()
    }

    /// The deadlines the core sets for open sessions (ADR-0031), for the
    /// session manager to bring their end forward. A lagging receiver loses
    /// some: the core repeats them every 5 s until the session ends.
    pub fn subscribe_session_deadlines(&self) -> broadcast::Receiver<SessionDeadline> {
        self.deadlines.subscribe()
    }

    /// The orders of the supervisors (ADR-0045), for the session manager. A
    /// lagging receiver loses some: the core repeats the cuts every 5 s
    /// until the session ends, never the messages to the user.
    pub fn subscribe_supervisor_orders(&self) -> broadcast::Receiver<SupervisorOrder> {
        self.orders.subscribe()
    }

    /// The tests of a destination the core asks for (ADR-0054), each to be
    /// answered with [`Self::report_probe`]. A lagging receiver loses some:
    /// the core stops waiting for them.
    pub fn subscribe_probes(&self) -> broadcast::Receiver<(u64, Probe)> {
        self.probes.subscribe()
    }

    /// Answers the test `request_id`; lost with the link, like the core
    /// that waits for it.
    pub async fn report_probe(&self, request_id: u64, report: ProbeReport) {
        let message = AgentMessage::ProbeReport { request_id, report };
        if let Err(e) = self.link.send(&message).await {
            tracing::debug!(event = "agent.probe_report_lost", code = e.code(), "{e}");
        }
    }

    /// What the core sends about the updates of this agent (ADR-0063):
    /// [`CoreMessage::UpdateOffer`] and [`CoreMessage::UpdateChunk`]. The
    /// agent only asks for a few pieces ahead: a receiver that follows
    /// loses none.
    pub fn subscribe_updates(&self) -> broadcast::Receiver<CoreMessage> {
        self.updates.subscribe()
    }

    /// Sends the message built for a fresh request id and waits for the
    /// answer to that id.
    async fn ask(
        &self,
        message: impl FnOnce(u64) -> AgentMessage,
    ) -> Result<CoreMessage, SessionError> {
        let request_id = self.next_request.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut pending) = self.pending.lock() {
            pending.insert(request_id, tx);
        }
        let forget = || {
            if let Ok(mut pending) = self.pending.lock() {
                pending.remove(&request_id);
            }
        };
        if let Err(e) = self.link.send(&message(request_id)).await {
            forget();
            return Err(SessionError::Tunnel(e));
        }
        let Ok(Ok(answer)) = tokio::time::timeout(SESSION_ANSWER_TIMEOUT, rx).await else {
            forget();
            return Err(SessionError::Tunnel(TunnelError::NoAnswer));
        };
        Ok(answer)
    }

    /// Has the core carry `request` to the vault (ADR-0038, section 6):
    /// both are messages of `ostena-vault-proto`, that the caller signs and
    /// opens.
    ///
    /// # Errors
    ///
    /// [`SessionError::Tunnel`]: no answer, or a core that does not carry.
    pub async fn carry_to_vault(&self, request: String) -> Result<String, SessionError> {
        let answer = self
            .ask(|request_id| AgentMessage::VaultRequest {
                request_id,
                request,
            })
            .await?;
        match answer {
            CoreMessage::VaultAnswer { answer, .. } => Ok(answer),
            _ => Err(SessionError::Mismatch("type de réponse")),
        }
    }

    /// Has the core answer the request that the application of `session`
    /// made to Ostena, its identity provider (ADR-0047): the address that
    /// takes the answer, and the form to post there, if any.
    ///
    /// # Errors
    ///
    /// [`SessionError::Core`] for a refusal, which leaves the session open;
    /// [`SessionError::Tunnel`]: no answer.
    pub async fn assertion(
        &self,
        session: Uuid,
        post: bool,
        parameters: String,
    ) -> Result<(String, Option<String>), SessionError> {
        let answer = self
            .ask(|request_id| AgentMessage::AssertionRequest {
                request_id,
                session_id: session.to_string(),
                post,
                parameters,
            })
            .await?;
        match answer {
            CoreMessage::AssertionAnswer { url, form, .. } => Ok((url, form)),
            CoreMessage::SessionRefused { code, message, .. } => {
                Err(SessionError::Core { code, message })
            }
            _ => Err(SessionError::Mismatch("type de réponse")),
        }
    }

    fn refused(code: String, message: String) -> SessionError {
        tracing::warn!(event = "agent.session_refused", code = %code, "{message}");
        SessionError::Core { code, message }
    }

    /// `session_request` for a grant already verified (jti consumed here),
    /// then the common checks of the answer and the scope control.
    async fn request(&self, grant: &str, verified: Grant) -> Result<Answer, SessionError> {
        let answer = self
            .ask(|request_id| AgentMessage::SessionRequest {
                request_id,
                grant: grant.to_owned(),
            })
            .await?;
        match answer {
            CoreMessage::SessionParams {
                session_id,
                protocol,
                host,
                port,
                max_session_secs,
                account,
                target_p256_public,
                rdp,
                login_session,
                web,
                vnc,
                vault,
                vault_grant,
                ..
            } => {
                if !same_protocol(protocol, verified.claims.protocol) {
                    return Err(SessionError::Mismatch("protocole"));
                }
                if max_session_secs > verified.claims.max_session_secs {
                    return Err(SessionError::Mismatch("durée de session"));
                }
                let session_id =
                    Uuid::parse(&session_id).ok_or(SessionError::Mismatch("session"))?;
                // Checked by the decoding of the message: present and valid
                // for SSH.
                let target_host_key = match target_p256_public.as_deref() {
                    Some(key) => Some(
                        p256_point("target_p256_public", key)
                            .map_err(|_| SessionError::Mismatch("clé d'hôte de la cible"))?,
                    ),
                    None => None,
                };
                let target = self.state.pin(&host, port).await?;
                tracing::info!(
                    event = "agent.session_granted",
                    session = %session_id,
                    jti = %verified.jti,
                    target = %format_args!("{host}:{port}"),
                );
                Ok(Answer {
                    session: Session {
                        session_id,
                        grant: verified,
                        target,
                        max_session_secs,
                        account: account.clone(),
                        target_host_key,
                        rdp,
                        login_session: match login_session.as_deref() {
                            Some(login) => Some(
                                Uuid::parse(login)
                                    .ok_or(SessionError::Mismatch("session de connexion"))?,
                            ),
                            None => None,
                        },
                        web,
                        vnc,
                        vault,
                        signed: SignedGrant::from_text(vault_grant.as_deref().unwrap_or(grant))
                            .map_err(SessionError::Grant)?,
                    },
                    account,
                    target_p256_public,
                })
            }
            CoreMessage::SessionRefused { code, message, .. } => Err(Self::refused(code, message)),
            _ => Err(SessionError::Mismatch("type de réponse")),
        }
    }

    fn ready(&self) -> Result<(), SessionError> {
        // Nothing passes before the core has pushed a policy.
        if self.state.versions().policy.is_none() {
            return Err(SessionError::Tunnel(TunnelError::NotReady(
                "de politique de périmètre",
            )));
        }
        Ok(())
    }

    /// Opens a session for `grant`, that a native client carried in a
    /// password field ([`Door::PasswordField`]): verified here and its jti consumed in
    /// `store`, then verified and consumed by the core, whose answer gives the
    /// target, pinned here through the effective policy.
    ///
    /// # Errors
    ///
    /// The first refusal, see [`SessionError`].
    pub async fn open_session<S: ReplayStore>(
        &self,
        grant: &str,
        now: u64,
        store: &S,
    ) -> Result<Session, SessionError> {
        self.ready()?;
        let verified = self
            .state
            .verify_grant(grant, Door::PasswordField, now, store)
            .await?;
        Ok(self.request(grant, verified).await?.session)
    }

    /// Opens a browser session (ADR-0020, § 4) for `grant`, presented by the
    /// core on a browser stream: verified here and its jti consumed in
    /// `store`; a protocol that `serves` refuses stops there (`GTW-E006`),
    /// before the core is asked; then the common path of
    /// [`Gateway::open_session`].
    ///
    /// # Errors
    ///
    /// The first refusal, see [`SessionError`].
    pub async fn open_browser_session<S: ReplayStore>(
        &self,
        grant: &str,
        now: u64,
        store: &S,
        serves: impl Fn(ostena_grant::Protocol) -> bool,
    ) -> Result<Session, SessionError> {
        self.ready()?;
        // Verified and consumed even if the protocol is not served: a grant
        // presented once is burned.
        let verified = self
            .state
            .verify_grant(grant, Door::Other, now, store)
            .await?;
        if !serves(verified.claims.protocol) {
            return Err(SessionError::Unsupported);
        }
        Ok(self.request(grant, verified).await?.session)
    }

    /// Opens a native SSH session (ADR-0010): asks the core for a grant for
    /// `access` (`ssh_grant_request`), which must name the subject of the
    /// certificate and SSH and be bound to its login session and the account
    /// asked; then the common path ([`Gateway::open_session`]:
    /// jti consumed here, then by the core); the answer must give the account
    /// asked and the pinned host key of the target. Last, the transcript
    /// stream of the session is opened on the connection in use (ADR-0016).
    ///
    /// # Errors
    ///
    /// The first refusal, see [`SessionError`]: `TUN-E026` before the policy,
    /// the keys or the SSH trust, `TUN-E027` without an answer, `TUN-E010`
    /// for a grant or an answer that does not match `access`.
    pub async fn open_ssh_session<S: ReplayStore>(
        &self,
        access: &SshAccess,
        now: u64,
        store: &S,
    ) -> Result<SshSession, SessionError> {
        self.ready()?;
        if self.state.ssh_trust().is_none() {
            return Err(SessionError::Tunnel(TunnelError::NotReady(
                "de confiance SSH",
            )));
        }
        let answer = self
            .ask(|request_id| AgentMessage::SshGrantRequest {
                request_id,
                subject: access.subject.to_string(),
                login_session: access.login_session.to_string(),
                certificate_sha256: hex(&access.certificate_sha256),
                account: access.account.clone(),
                resource: access.resource.clone(),
                client_address: access.client_address.to_string(),
            })
            .await?;
        let grant = match answer {
            CoreMessage::SshGrant { grant, .. } => grant,
            CoreMessage::SessionRefused { code, message, .. } => {
                return Err(Self::refused(code, message));
            }
            _ => return Err(SessionError::Mismatch("type de réponse")),
        };
        // Verified and consumed here even if it does not match: a grant
        // that does not fit is burned.
        let verified = self
            .state
            .verify_grant(&grant, Door::Other, now, store)
            .await?;
        if verified.claims.subject.to_bytes() != access.subject.to_bytes() {
            return Err(SessionError::Mismatch("sujet du grant"));
        }
        if verified.claims.protocol != ostena_grant::Protocol::Ssh {
            return Err(SessionError::Mismatch("protocole du grant"));
        }
        // The grant signs the login session and the account (format v2).
        let binding = ostena_grant::Binding::of(access.login_session.to_bytes(), &access.account);
        if verified.claims.binding != binding {
            return Err(SessionError::Mismatch(
                "liaison du grant (session de connexion, compte)",
            ));
        }
        let answer = self.request(&grant, verified).await?;
        // The core opened the session: past here, a failure closes it there.
        let opened = async {
            if answer.account.as_deref() != Some(access.account.as_str()) {
                return Err(SessionError::Mismatch("compte"));
            }
            let target_host_key = answer
                .target_p256_public
                .as_deref()
                .and_then(|k| p256_point("target_p256_public", k).ok())
                .ok_or(SessionError::Mismatch("clé d'hôte de la cible"))?;
            let recording = self
                .link
                .open_channel(answer.session.session_id, crate::StreamClass::Recording)
                .await
                .map_err(SessionError::Tunnel)?;
            Ok((target_host_key, recording))
        }
        .await;
        match opened {
            Ok((target_host_key, recording)) => Ok(SshSession {
                session: answer.session,
                account: access.account.clone(),
                target_host_key,
                recording,
            }),
            Err(e) => {
                self.abandon(answer.session.session_id, &e).await;
                Err(e)
            }
        }
    }

    /// Opens the transcript stream of session `session_id` (ADR-0016) on
    /// the connection in use: the browser terminal records its session as
    /// the native SSH access does ([`Gateway::open_ssh_session`]).
    ///
    /// # Errors
    ///
    /// [`SessionError::Tunnel`] when the stream cannot be opened: the
    /// session must not start.
    pub async fn open_recording(&self, session_id: Uuid) -> Result<crate::Channel, SessionError> {
        self.link
            .open_channel(session_id, crate::StreamClass::Recording)
            .await
            .map_err(SessionError::Tunnel)
    }

    /// Reports to the core that session `session_id`, which it opened, ends
    /// before it started (best effort: on a lost tunnel, the report is lost too).
    async fn abandon(&self, session_id: Uuid, error: &SessionError) {
        self.report_closed(session_id, format!("ouverture interrompue : {error}"), 0, 0)
            .await;
    }

    /// The queue of the session reports, if the gateway has one.
    #[must_use]
    pub fn reports(&self) -> Option<&Arc<ReportQueue>> {
        self.reports.as_ref()
    }

    /// Queues the report of the end of session `session_id` if the gateway
    /// has a queue; `false` without one (the caller sends it itself).
    /// `redirected_to`: the host of the farm it lived on (ADR-0042). It is
    /// on the disk once [`ReportQueue::saved`] returns.
    pub fn queue_closed(
        &self,
        session_id: Uuid,
        reason: &str,
        bytes_to_target: u64,
        bytes_from_target: u64,
        redirected_to: Option<&str>,
    ) -> bool {
        let Some(queue) = &self.reports else {
            return false;
        };
        queue.push(
            session_id,
            reason,
            bytes_to_target,
            bytes_from_target,
            redirected_to,
        );
        true
    }

    /// Reports to the core the end of session `session_id`, with its reason
    /// and the bytes sent to and received from the target: through the
    /// queue if the gateway has one, otherwise sent once (lost with the
    /// tunnel).
    pub async fn report_closed(
        &self,
        session_id: Uuid,
        reason: String,
        bytes_to_target: u64,
        bytes_from_target: u64,
    ) {
        self.report_closed_on(session_id, reason, bytes_to_target, bytes_from_target, None)
            .await;
    }

    /// [`Self::report_closed`], for a session the target redirected to the
    /// host `redirected_to` of its farm (ADR-0042).
    pub async fn report_closed_on(
        &self,
        session_id: Uuid,
        reason: String,
        bytes_to_target: u64,
        bytes_from_target: u64,
        redirected_to: Option<&str>,
    ) {
        if self.queue_closed(
            session_id,
            &reason,
            bytes_to_target,
            bytes_from_target,
            redirected_to,
        ) {
            if let Some(queue) = &self.reports {
                queue.saved().await;
            }
            return;
        }
        let message = AgentMessage::SessionClosed {
            report_id: 0,
            session_id: session_id.to_string(),
            reason,
            bytes_to_target,
            bytes_from_target,
            closed_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
            redirected_to: redirected_to.and_then(crate::reports::fit_host),
        };
        if let Err(e) = self.link.send(&message).await {
            tracing::warn!(
                event = "agent.session_report_lost",
                session = %session_id,
                code = e.code(),
                "bilan de session non transmis au core : {e}"
            );
        }
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(task) = &self.queue_task {
            task.abort();
        }
    }
}

impl RdpPushes {
    /// A push of the native RDP server (ADR-0028), handed to its listener.
    fn apply(&self, message: CoreMessage) {
        match message {
            CoreMessage::RdpDirectGrant {
                account,
                target,
                grant,
                expires_at,
            } => {
                tracing::debug!(event = "agent.rdp_direct_grant", %account, %target, expires_at);
                let _ = self.grants.send(crate::rdp::DirectGrant {
                    account,
                    target,
                    grant: Arc::new(ostena_common::secret::SecretString::from(grant)),
                    expires_at,
                });
            }
            CoreMessage::RdpListenerCertificate {
                certificate,
                not_after,
            } => {
                tracing::info!(event = "agent.rdp_listener_certificate", not_after);
                self.certificate
                    .send_replace(Some(crate::rdp::ListenerCertificate {
                        pem: certificate,
                        not_after,
                    }));
            }
            _ => {}
        }
    }
}

/// Where the dispatch tells what concerns open sessions.
struct Told {
    revocations: broadcast::Sender<Uuid>,
    deadlines: broadcast::Sender<SessionDeadline>,
    orders: broadcast::Sender<SupervisorOrder>,
    probes: broadcast::Sender<(u64, Probe)>,
    updates: broadcast::Sender<CoreMessage>,
    rdp: RdpPushes,
}

impl Told {
    /// Passes what the core decides for an open session.
    fn of_session(&self, message: &CoreMessage) {
        if let Some(deadline) = SessionDeadline::of(message, tokio::time::Instant::now()) {
            tracing::debug!(
                event = "agent.session_deadline",
                session = %deadline.session_id,
                after_secs = deadline.after.map(|d| d.as_secs()),
                code = deadline.code,
            );
            let _ = self.deadlines.send(deadline);
        } else if let Some(order) = SupervisorOrder::of(message) {
            let _ = self.orders.send(order);
        }
    }
}

/// Applies a pushed `ssh_trust` and logs the outcome.
fn apply_ssh_trust(
    state: &GatewayState,
    version: u64,
    user_ca_p256_public: &[String],
    host_ca_p256_public: &[String],
    host_certificate: Option<&str>,
) {
    match state.apply_ssh_trust(
        version,
        user_ca_p256_public,
        host_ca_p256_public,
        host_certificate,
    ) {
        Ok(Applied::Applied) => tracing::info!(
            event = "agent.ssh_trust_applied",
            version,
            authorities = user_ca_p256_public.len(),
            host_authorities = host_ca_p256_public.len(),
            host_certificate = host_certificate.is_some(),
        ),
        Ok(Applied::Unchanged) => {}
        Err(e) => tracing::warn!(
            event = "agent.ssh_trust_refused",
            version,
            code = e.code(),
            "{e}"
        ),
    }
}

async fn dispatch(
    mut pushes: mpsc::Receiver<CoreMessage>,
    state: Arc<GatewayState>,
    pending: Pending,
    told: Told,
    reports: Option<Arc<ReportQueue>>,
) {
    while let Some(message) = pushes.recv().await {
        match message {
            CoreMessage::Policy { version, policy } => match state.apply_policy(version, &policy) {
                Ok(Applied::Applied) => {
                    tracing::info!(event = "agent.policy_applied", version);
                }
                Ok(Applied::Unchanged) => {}
                Err(e) => tracing::warn!(
                    event = "agent.policy_refused",
                    version,
                    code = e.code(),
                    "{e}"
                ),
            },
            CoreMessage::KeySet {
                version,
                keys,
                hybrid_keys,
            } => {
                // No version accepted before (first start, or after a repair of
                // the state file): this one sets the reference.
                let initial = state.versions().keyset_floor.is_none();
                match state.apply_keyset(version, &keys, &hybrid_keys) {
                    Ok(Applied::Applied) => tracing::info!(
                        event = "agent.keyset_applied",
                        version,
                        keys = keys.len(),
                        hybrid_keys = hybrid_keys.len(),
                        initial
                    ),
                    Ok(Applied::Unchanged) => {}
                    Err(e) => tracing::warn!(
                        event = "agent.keyset_refused",
                        version,
                        code = e.code(),
                        "{e}"
                    ),
                }
            }
            CoreMessage::SshTrust {
                version,
                user_ca_p256_public,
                host_ca_p256_public,
                host_certificate,
            } => apply_ssh_trust(
                &state,
                version,
                &user_ca_p256_public,
                &host_ca_p256_public,
                host_certificate.as_deref(),
            ),
            CoreMessage::Notice { banner } => {
                if state.apply_notice(&banner) == Applied::Applied {
                    tracing::info!(event = "agent.notice_applied", bytes = banner.len());
                }
            }
            CoreMessage::ReportAck { report_id } => {
                if let Some(queue) = &reports {
                    queue.ack(report_id);
                }
            }
            CoreMessage::LoginRevoked { login_session } => {
                if let Some(login) = Uuid::parse(&login_session) {
                    tracing::info!(event = "agent.login_revoked", login_session = %login);
                    let _ = told.revocations.send(login);
                }
            }
            CoreMessage::SessionDeadline { .. }
            | CoreMessage::SessionCut { .. }
            | CoreMessage::SessionMessage { .. }
            | CoreMessage::SessionObserved { .. } => told.of_session(&message),
            CoreMessage::TargetProbe { request_id, probe } => {
                let _ = told.probes.send((request_id, probe));
            }
            message @ (CoreMessage::UpdateOffer { .. } | CoreMessage::UpdateChunk { .. }) => {
                let _ = told.updates.send(message);
            }
            message @ (CoreMessage::RdpDirectGrant { .. }
            | CoreMessage::RdpListenerCertificate { .. }) => told.rdp.apply(message),
            CoreMessage::SessionParams { request_id, .. }
            | CoreMessage::SshGrant { request_id, .. }
            | CoreMessage::VaultAnswer { request_id, .. }
            | CoreMessage::AssertionAnswer { request_id, .. }
            | CoreMessage::SessionRefused { request_id, .. } => {
                let waiter = pending.lock().ok().and_then(|mut p| p.remove(&request_id));
                if let Some(waiter) = waiter {
                    let _ = waiter.send(message);
                } else {
                    tracing::warn!(
                        event = "agent.session_answer_unexpected",
                        request_id,
                        "réponse du core sans demande en attente, ignorée"
                    );
                }
            }
            _ => {}
        }
    }
}
