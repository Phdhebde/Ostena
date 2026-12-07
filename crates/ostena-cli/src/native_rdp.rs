//! The native RDP server of the Windows agent, direct door `account#target`
//! (ADR-0028): the administrator's own client (`mstsc`, `xfreerdp`) with
//! the grant of the portal as password.
//!
//! - **Listener certificate.** The listener key (ECDSA P-256) is created at
//!   the first start, private file `rdp_listener_key` of the state
//!   directory. It is sent with the names of `[agent.rdp_native]` and its
//!   proof of possession (bound to the tunnel certificate) on every
//!   connection to the core, and again at two thirds of the validity of the
//!   certificate; the core answers with the certificate of its listener
//!   authority. Before the first certificate, a connection is closed at
//!   once (nothing to present).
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
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::p256::SigningKey;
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
use ostena_tunnel::link::AgentLink;
use ostena_tunnel::rdp::{DirectGrant, ListenerCertificate};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

use crate::web_rdp::WebRdp;

/// `AGT-E018`: the native RDP listener cannot be used.
pub(crate) const NATIVE_UNUSABLE: &str = "AGT-E018";
/// File of the listener key, in the state directory.
const LISTENER_KEY: &str = "rdp_listener_key";
/// Delay before the listener key is sent again when no certificate came.
const CERTIFICATE_RETRY: Duration = Duration::from_secs(300);

fn unix_now() -> u64 {
    ostena_grant::unix_now()
}

/// Reads the listener key, created at the first start (private file).
fn listener_key(agent: &AgentConfig) -> Result<(SigningKey, SecretBytes), String> {
    let path = agent.state_dir().join(LISTENER_KEY);
    if !path.exists() {
        let (_, pkcs8) = SigningKey::generate().map_err(|e| e.to_string())?;
        let pem = ostena_crypto::pki::pem_private_key(&pkcs8);
        // SECRET-EXPOSURE: written once, to a file created with its final rights.
        #[expect(clippy::disallowed_methods)]
        ostena_platform::private_file::create(
            &path,
            pem.expose_secret(),
            ostena_platform::private_file::Reader::CurrentProcess,
        )
        .map_err(|e| format!("{} : {e}", path.display()))?;
        tracing::info!(event = "agent.rdp_listener_key_created", path = %path.display());
    }
    let unreadable = |e: &dyn std::fmt::Display| format!("{} : {e}", path.display());
    let pem = SecretBytes::from(std::fs::read(&path).map_err(|e| unreadable(&e))?);
    let pkcs8 = ostena_crypto::pki::pkcs8_from_pem(&pem).map_err(|e| unreadable(&e))?;
    let key = SigningKey::from_pkcs8(&pkcs8).map_err(|e| unreadable(&e))?;
    Ok((key, pem))
}

/// The settings of the listeners for `certificate`, `None` if it cannot
/// be used with the key.
fn settings(
    certificate: &ListenerCertificate,
    key_pem: &SecretBytes,
    versions: NativeVersions,
    login_grace: Duration,
) -> Result<Arc<ListenerSettings>, String> {
    let identity =
        Identity::from_pem(certificate.pem.as_bytes(), key_pem).map_err(|e| e.to_string())?;
    let public_key = listener_public_key(&identity).ok_or("clé publique illisible")?;
    let tls = native_listener_config(&identity, versions).map_err(|e| e.to_string())?;
    Ok(Arc::new(ListenerSettings {
        tls,
        public_key,
        login_grace,
    }))
}

/// When to ask again: at two thirds of the validity left.
fn renewal_at(not_after: u64, now: u64) -> u64 {
    now + not_after.saturating_sub(now) * 2 / 3
}

/// Sends the listener key on every connection to the core and at two
/// thirds of the validity of its certificate; builds the settings of the
/// listeners from each certificate received.
fn follow_certificate(
    link: Arc<AgentLink>,
    mut certificates: watch::Receiver<Option<ListenerCertificate>>,
    (key, key_pem): (SigningKey, SecretBytes),
    names: Vec<String>,
    (versions, login_grace): (NativeVersions, Duration),
    out: watch::Sender<Option<Arc<ListenerSettings>>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut connected = link.subscribe_connected();
        let mut next = 0u64;
        loop {
            let connection = *connected.borrow_and_update();
            if let Some(connection) = connection
                && unix_now() >= next
            {
                let sent = match ostena_tunnel::rdp::listener_key_message(
                    &key,
                    &names,
                    &connection.certificate_sha256,
                ) {
                    Ok(message) => link.send(&message).await,
                    Err(e) => Err(e),
                };
                match sent {
                    Ok(()) => {
                        tracing::info!(event = "agent.rdp_listener_key_sent", names = ?names);
                    }
                    Err(e) => tracing::warn!(
                        event = "agent.rdp_listener_key_unsent",
                        code = e.code(),
                        "clé d'écoute RDP non transmise au core : {e}"
                    ),
                }
                next = unix_now() + CERTIFICATE_RETRY.as_secs();
            }
            let wait = Duration::from_secs(next.saturating_sub(unix_now()).clamp(1, 3600));
            tokio::select! {
                changed = connected.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    // A new connection: a new tunnel certificate to bind.
                    next = 0;
                }
                changed = certificates.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let Some(certificate) = certificates.borrow_and_update().clone() else {
                        continue;
                    };
                    match settings(&certificate, &key_pem, versions, login_grace) {
                        Ok(settings) => {
                            tracing::info!(
                                event = "agent.rdp_listener_certified",
                                not_after = certificate.not_after,
                                "certificat d'écoute RDP en place"
                            );
                            out.send_replace(Some(settings));
                            next = renewal_at(certificate.not_after, unix_now());
                        }
                        Err(e) => tracing::warn!(
                            event = "agent.rdp_listener_certificate_refused",
                            code = NATIVE_UNUSABLE,
                            "certificat d'écoute RDP inutilisable : {e}"
                        ),
                    }
                }
                () = tokio::time::sleep(wait) => {}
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
    let ttl = Duration::from_secs(grant.expires_at.saturating_sub(unix_now())).min(MAX_TTL);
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
                .open_session(text, unix_now(), &*self.journal)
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
        let session = accepted.verified.clone();
        let session_id = session.session_id;
        tracing::info!(
            event = "rdp.native_session_opened",
            session = %session_id,
            door = "direct",
            client_name = %accepted.client.name,
            client_build = accepted.client.build,
            protocol = ?accepted.protocol,
            tls_version = %accepted.tls_version,
            peer = %accepted.peer,
            credssp_rounds = accepted.credssp_rounds,
        );
        let started = Instant::now();
        let ended = Box::pin(self.rdp.run_native(&session, accepted)).await;
        tracing::info!(
            event = "rdp.native_session_closed",
            session = %session_id,
            reason = %ended.reason,
            bytes_to_client = ended.bytes_to_client,
            inputs = ended.inputs,
            latency_p99_us = ended.latency_p99_us,
            duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        if let Some(gateway) = self.check.gateway.get() {
            gateway
                .report_closed(session_id, ended.reason, 0, ended.bytes_to_client)
                .await;
        }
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

async fn bind(listen: &[String]) -> Result<Vec<TcpListener>, String> {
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
/// `AGT-E018`: no `[agent.rdp]`, no link to the core, listener key
/// unreadable, address that cannot be bound.
pub(crate) async fn start(
    agent: &AgentConfig,
    rdp: Option<&WebRdp>,
    gateway: Arc<OnceLock<Gateway>>,
    journal: Arc<FileReplayStore>,
) -> Result<Option<NativeRdp>, String> {
    let Some(native) = &agent.rdp_native else {
        return Ok(None);
    };
    let failed = |e: String| format!("[{NATIVE_UNUSABLE}] {e}");
    let rdp = rdp.ok_or_else(|| failed("[agent.rdp_native] demande [agent.rdp]".into()))?;
    let core = gateway
        .get()
        .ok_or_else(|| failed("[agent.rdp_native] demande le lien avec le core".into()))?;
    let key = listener_key(agent).map_err(failed)?;
    let bound = bind(&native.listen).await.map_err(failed)?;
    let (settings_tx, settings) = watch::channel(None);
    let pending = Arc::new(PendingGrants::new());
    let mut tasks = vec![
        follow_certificate(
            core.link().clone(),
            core.subscribe_listener_certificate(),
            key,
            native.names.clone(),
            options(native),
            settings_tx,
        ),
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
async fn follow_revocations(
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

#[cfg(test)]
mod tests {
    #[test]
    fn the_listener_key_is_sent_again_at_two_thirds() {
        assert_eq!(super::renewal_at(3_000 + 1_000, 1_000), 3_000);
        assert_eq!(super::renewal_at(500, 1_000), 1_000);
    }
}
