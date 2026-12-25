//! The native RDP server of the Windows agent, direct door `account#target`
//! (ADR-0028): the administrator's own client (`mstsc`, `xfreerdp`) with
//! the grant of the portal as password.
//!
//! - **Listener certificate.** Shared with the native VNC listener
//!   ([`crate::listener_cert`]): before the first certificate, a connection
//!   is closed at once (nothing to present).
//! - **Pending grants.** The grants of the direct door pushed by the core
//!   wait in memory ([`PendingGrants`]) until their end of validity, one per
//!   pair `(account, target)`; nothing is written on disk.
//! - **Accept.** The bounds of `[agent.rdp_native]` ([`Admission`]), then
//!   [`accept`]: TLS, CredSSP (NTLM against the pending grant, then
//!   `TSCredentials`), and the full verification of the grant: verified
//!   here, jti consumed in the journal, then by the core, whose answer must
//!   name RDP, the account typed and the binding of the grant to the portal
//!   session it sends back.
//! - **Session.** The session of the driver ([`WebRdp::run_native`]): the
//!   same manager, recording and logoff as for the portal; the graphics of
//!   the target relayed as they came (ADR-0028 section 4); cut when the
//!   core revokes the portal session of the grant.
//! - **Events.** `rdp.native_session_opened` (door, client, protocol, TLS
//!   version, address) and `rdp.native_session_closed` (reason, bytes,
//!   duration) in the logs; the core writes `access.session_opened` and
//!   `access.session_closed` in the audit chain from the report.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ostena_common::config::AgentConfig;
use ostena_common::config::agent::AgentRdpNativeConfig;
use ostena_common::secret::SecretString;
use ostena_crypto::tls::Identity;
use ostena_crypto::tls::native::{NativeVersions, listener_public_key, native_listener_config};
use ostena_grant::{Binding, FileReplayStore};
use ostena_rdp::RdpError;
use ostena_rdp::driver::RdpSessionParams;
use ostena_rdp::server::accept::{GrantCheck, ListenerSettings, accept};
use ostena_rdp::server::admission::{Admission, AdmissionBounds};
use ostena_rdp::server::login::{self, DirectLogin};
use ostena_rdp::server::pending::{MAX_TTL, PendingGrants};
use ostena_tunnel::gateway::{Gateway, Session};
use ostena_tunnel::rdp::DirectGrant;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

use crate::listener_cert::Certified;
use crate::web_rdp::WebRdp;

/// `AGT-E018`: the native RDP listener cannot be used.
pub(crate) const NATIVE_UNUSABLE: &str = "AGT-E018";
/// The settings of the listeners for the certified `identity`.
fn settings(
    identity: &Identity,
    versions: NativeVersions,
    login_grace: Duration,
) -> Result<Arc<ListenerSettings>, String> {
    let public_key = listener_public_key(identity).ok_or("clé publique illisible")?;
    let tls = native_listener_config(identity, versions).map_err(|e| e.to_string())?;
    Ok(Arc::new(ListenerSettings {
        tls,
        public_key,
        login_grace,
    }))
}

/// Builds the settings of the listeners from each certified identity.
pub(crate) fn follow_certificate(
    mut certified: Certified,
    (versions, login_grace): (NativeVersions, Duration),
    out: watch::Sender<Option<Arc<ListenerSettings>>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let identity = certified.borrow_and_update().clone();
            if let Some(identity) = identity {
                match settings(&identity, versions, login_grace) {
                    Ok(settings) => {
                        out.send_replace(Some(settings));
                    }
                    Err(e) => tracing::warn!(
                        event = "agent.rdp_listener_certificate_refused",
                        code = NATIVE_UNUSABLE,
                        "certificat d'écoute RDP inutilisable : {e}"
                    ),
                }
            }
            if certified.changed().await.is_err() {
                return;
            }
        }
    })
}

/// Keeps the grants of the direct door pushed by the core until their end
/// of validity.
fn follow_grants(
    mut grants: broadcast::Receiver<DirectGrant>,
    pending: Arc<PendingGrants>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut purge = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                received = grants.recv() => match received {
                    Ok(grant) => keep(&pending, &grant),
                    Err(broadcast::error::RecvError::Lagged(lost)) => tracing::warn!(
                        event = "agent.rdp_direct_grants_lost",
                        lost,
                        "grants de la porte directe perdus : l'utilisateur en demande un autre"
                    ),
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                _ = purge.tick() => {
                    pending.purge(Instant::now());
                }
            }
        }
    })
}

fn keep(pending: &PendingGrants, grant: &DirectGrant) {
    let key = match login::parse(&format!("{}#{}", grant.account, grant.target), None) {
        Ok(login) => login.key(),
        Err(e) => {
            tracing::warn!(
                event = "agent.rdp_direct_grant_refused",
                code = e.code(),
                "{e}"
            );
            return;
        }
    };
    let ttl =
        Duration::from_secs(grant.expires_at.saturating_sub(ostena_grant::unix_now())).min(MAX_TTL);
    // SECRET-EXPOSURE: copied into the table, wiped with it.
    #[expect(clippy::disallowed_methods)]
    let secret = SecretString::from(grant.grant.expose_secret().to_owned());
    match pending.push(key, secret, ttl, Instant::now()) {
        Ok(pushed) => tracing::debug!(event = "agent.rdp_direct_grant_kept", pushed = ?pushed),
        Err(e) => tracing::warn!(
            event = "agent.rdp_direct_grant_refused",
            refused = ?e,
            "grant de la porte directe non gardé"
        ),
    }
}

/// The verification of a grant presented on the direct door.
struct Check {
    gateway: Arc<OnceLock<Gateway>>,
    journal: Arc<FileReplayStore>,
}

fn grant_refused(code: impl Into<String>, why: impl Into<String>) -> RdpError {
    RdpError::NativeGrant {
        code: code.into(),
        why: why.into(),
    }
}

/// What the core answered must be an RDP session for the account typed,
/// bound to the portal session it names.
fn check_session(session: &Session, login: &DirectLogin) -> Result<(), RdpError> {
    let mismatch = |what: &str| grant_refused("TUN-E010", format!("{what} ne correspond pas"));
    if session.grant.claims.protocol != ostena_grant::Protocol::Rdp {
        return Err(mismatch("protocole"));
    }
    if crate::web_ssh::must_be_watched(session) {
        return Err(grant_refused("ACC-E012", crate::web_ssh::PORTAL_ONLY));
    }
    let portal = session
        .login_session
        .ok_or_else(|| mismatch("session du portail"))?;
    let params: RdpSessionParams = session
        .rdp
        .clone()
        .map(serde_json::from_value)
        .and_then(Result::ok)
        .ok_or_else(|| mismatch("paramètres RDP"))?;
    if !params.account.eq_ignore_ascii_case(login.account()) {
        return Err(mismatch("compte"));
    }
    if session.grant.claims.binding != Binding::of(portal.to_bytes(), &params.account) {
        return Err(mismatch("liaison du grant"));
    }
    Ok(())
}

impl GrantCheck for Check {
    type Verified = Session;

    fn rights(&self, verified: &Session) -> ostena_grant::Rights {
        verified.grant.claims.rights
    }

    fn verify<'a>(
        &'a self,
        login: &'a DirectLogin,
        grant: &'a SecretString,
        _client: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<Session, RdpError>> + Send + 'a>> {
        Box::pin(async move {
            let gateway = self
                .gateway
                .get()
                .ok_or_else(|| grant_refused("TUN-E026", "pas de lien avec le core"))?;
            // SECRET-EXPOSURE: the grant is the authorization presented to
            // the core, as for every door; never a secret of the target.
            #[expect(clippy::disallowed_methods)]
            let text = grant.expose_secret();
            let session = gateway
                .open_session(text, ostena_grant::unix_now(), &*self.journal)
                .await
                .map_err(|e| grant_refused(e.code(), e.to_string()))?;
            if let Err(e) = check_session(&session, login) {
                // Opened by the core: reported closed at once.
                gateway
                    .report_closed(session.session_id, format!("{} : {e}", e.code()), 0, 0)
                    .await;
                return Err(e);
            }
            Ok(session)
        })
    }
}

/// What the listeners share.
struct Listener {
    settings: watch::Receiver<Option<Arc<ListenerSettings>>>,
    admission: Admission,
    pending: Arc<PendingGrants>,
    check: Check,
    rdp: WebRdp,
}

impl Listener {
    async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(event = "rdp.native_accept_failed", "{e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Some(settings) = self.settings.borrow().clone() else {
                tracing::warn!(
                    event = "rdp.native_refused",
                    code = NATIVE_UNUSABLE,
                    peer = %peer,
                    "connexion fermée : pas encore de certificat d'écoute émis par le core"
                );
                continue;
            };
            let slot = match self.admission.admit(peer.ip()) {
                Ok(slot) => slot,
                Err(limited) => {
                    tracing::warn!(
                        event = "rdp.native_connection_limited",
                        code = "RDP-E034",
                        peer = %peer,
                        limited = ?limited,
                    );
                    continue;
                }
            };
            let this = self.clone();
            tokio::spawn(async move {
                let _ = tcp.set_nodelay(true);
                let accepted = match accept(tcp, slot, &settings, &this.pending, &this.check).await
                {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        tracing::warn!(event = e.event(), code = e.code(), peer = %peer, "{e}");
                        return;
                    }
                };
                // Boxed: the session of the driver is a large future.
                Box::pin(this.session(accepted)).await;
            });
        }
    }

    async fn session(&self, accepted: ostena_rdp::server::accept::Accepted<Session>) {
        run_session(&self.rdp, &self.check.gateway, accepted, "direct").await;
    }
}

/// Runs the session of an accepted native connection on the driver of the
/// portal, then reports it closed (`door`: `direct` or `gateway`).
pub(crate) async fn run_session(
    rdp: &WebRdp,
    gateway: &OnceLock<Gateway>,
    accepted: ostena_rdp::server::accept::Accepted<Session>,
    door: &'static str,
) {
    let session = accepted.verified.clone();
    let session_id = session.session_id;
    tracing::info!(
        event = "rdp.native_session_opened",
        session = %session_id,
        door,
        client_build = accepted.client.build,
        protocol = ?accepted.protocol,
        tls_version = %accepted.tls_version,
        credssp_rounds = accepted.credssp_rounds,
    );
    let started = Instant::now();
    let ended = Box::pin(rdp.run_native(&session, accepted)).await;
    tracing::info!(
        event = "rdp.native_session_closed",
        session = %session_id,
        door,
        reason = %ended.reason,
        bytes_to_client = ended.bytes_to_client,
        inputs = ended.inputs,
        latency_p99_us = ended.latency_p99_us,
        redirected_to = ended.redirected_to,
        duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    );
    if let Some(gateway) = gateway.get() {
        gateway
            .report_closed_on(
                session_id,
                ended.reason,
                0,
                ended.bytes_to_client,
                ended.redirected_to.as_deref(),
            )
            .await;
    }
}

/// The running native server: its tasks, aborted when dropped.
pub(crate) struct NativeRdp {
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for NativeRdp {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub(crate) async fn bind(listen: &[String]) -> Result<Vec<TcpListener>, String> {
    let mut out = Vec::with_capacity(listen.len());
    for address in listen {
        let addr: SocketAddr = address
            .parse()
            .map_err(|e| format!("adresse d'écoute {address} : {e}"))?;
        out.push(
            TcpListener::bind(addr)
                .await
                .map_err(|e| format!("écoute sur {addr} : {e}"))?,
        );
    }
    Ok(out)
}

/// Starts the native server when `[agent.rdp_native]` is configured; its
/// sessions are those of `rdp` (`[agent.rdp]`).
///
/// # Errors
///
/// `AGT-E018`: no `[agent.rdp]`, no link to the core, no listener
/// certificate followed, address that cannot be bound.
pub(crate) async fn start(
    agent: &AgentConfig,
    rdp: Option<&WebRdp>,
    gateway: Arc<OnceLock<Gateway>>,
    journal: Arc<FileReplayStore>,
    certified: Option<Certified>,
) -> Result<Option<NativeRdp>, String> {
    let Some(native) = &agent.rdp_native else {
        return Ok(None);
    };
    let failed = |e: String| format!("[{NATIVE_UNUSABLE}] {e}");
    let rdp = rdp.ok_or_else(|| failed("[agent.rdp_native] demande [agent.rdp]".into()))?;
    let core = gateway
        .get()
        .ok_or_else(|| failed("[agent.rdp_native] demande le lien avec le core".into()))?;
    let certified = certified
        .ok_or_else(|| failed("[agent.rdp_native] sans certificat d'écoute suivi".into()))?;
    let bound = bind(&native.listen).await.map_err(failed)?;
    let (settings_tx, settings) = watch::channel(None);
    let pending = Arc::new(PendingGrants::new());
    let mut tasks = vec![
        follow_certificate(certified, options(native), settings_tx),
        follow_grants(core.subscribe_direct_grants(), pending.clone()),
    ];
    let listener = Arc::new(Listener {
        settings,
        admission: Admission::new(AdmissionBounds {
            max_unauthenticated: native.max_unauthenticated as usize,
            max_unauthenticated_per_source: native.max_unauthenticated_per_source as usize,
        }),
        pending,
        check: Check {
            gateway: gateway.clone(),
            journal,
        },
        rdp: rdp.clone(),
    });
    let mut listen = Vec::with_capacity(bound.len());
    for socket in bound {
        if let Ok(addr) = socket.local_addr() {
            listen.push(addr);
        }
        tasks.push(tokio::spawn(listener.clone().serve(socket)));
    }
    tasks.push(tokio::spawn(follow_revocations(
        core.subscribe_login_revocations(),
        rdp.clone(),
    )));
    tracing::info!(
        event = "agent.rdp_native_started",
        listen = ?listen,
        names = ?native.names,
        "serveur RDP natif à l'écoute (porte directe compte#cible)"
    );
    Ok(Some(NativeRdp { tasks }))
}

fn options(native: &AgentRdpNativeConfig) -> (NativeVersions, Duration) {
    (
        if native.tls12_clients {
            NativeVersions::Tls13AndTls12
        } else {
            NativeVersions::Tls13
        },
        Duration::from_secs(native.login_grace_secs),
    )
}

/// Cuts the native sessions of a portal session the core revokes (the
/// SSH server cuts them too when it shares their manager).
pub(crate) async fn follow_revocations(
    mut revocations: broadcast::Receiver<ostena_tunnel::Uuid>,
    rdp: WebRdp,
) {
    loop {
        match revocations.recv().await {
            Ok(login) => {
                rdp.revoke_login(login.to_bytes());
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                rdp.revoke_all();
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}
