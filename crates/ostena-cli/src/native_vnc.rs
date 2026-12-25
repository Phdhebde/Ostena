//! The native VNC listener of the agent (ADR-0029, section 8): the
//! administrator's own VNC client, RFB 3.7 or 3.8 with VeNCrypt X509Plain
//! only, the grant of the portal as the password.
//!
//! - **Listener certificate.** Shared with the native RDP server
//!   ([`crate::listener_cert`]); before the first certificate, a connection
//!   is closed at once.
//! - **Accept.** The bounds of `[agent.vnc_native]` ([`Admission`]), then,
//!   within `login_grace_secs`: RFB, TLS, the user name and the grant
//!   ([`ostena_rfb::server::accept`]), and the full verification of the
//!   grant: verified here, jti consumed in the journal, then by the core,
//!   whose answer must name VNC, carry the VNC parameters, and bind the
//!   grant to the login session it sends back. A user name, when the
//!   client sends one, must designate the resource of the grant
//!   (`resource` or `account#resource`).
//! - **Session.** The VNC driver ([`VncDriver`]) joins the target, with
//!   the secret of the account read now from the store of `[agent.vnc]`;
//!   the session is held by the shared manager (quotas, deadlines of the
//!   core, revocation of the login session), then relayed
//!   ([`ostena_rfb::relay`]). The rights of the grant decide the clipboard.
//! - **Events.** `vnc.native_session_opened` (client version, security of
//!   the target, address) and `vnc.native_session_closed` (reason, cause,
//!   updates, bytes, latency, duration) in the logs; the core writes
//!   `access.session_opened` and `access.session_closed` in the audit
//!   chain from the report.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ostena_common::api::portal::{VncCredentials, VncLegacy, VncSecurity};
use ostena_common::config::agent::AgentVncNativeConfig;
use ostena_common::config::{AgentConfig, Mode, SecretStorage};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::tls::Identity;
use ostena_crypto::tls::TrustAnchor;
use ostena_crypto::tls::target::TargetTrust;
use ostena_crypto::tls::vnc_listener::vnc_listener_config;
use ostena_grant::{Binding, FileReplayStore, Rights};
use ostena_platform::account_secrets::{self, Protection};
use ostena_rfb::handshake::{Credentials, Legacy};
use ostena_rfb::relay::{RelayPolicy, relay};
use ostena_rfb::server::{Pending, accept};
use ostena_rfb::{Limits, RfbError, TargetParams, VncDriver, VncPolicy};
use ostena_session::{Claim, EndReason, SessionManager};
use ostena_tunnel::control::VncTargetParams;
use ostena_tunnel::gateway::{Gateway, Session};

use crate::vnc_recording::{LOST, VncRecording};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tokio_rustls::rustls::ServerConfig;

use crate::agent_vault::{self, AgentVault};
use crate::listener_cert::Certified;

/// `AGT-E019`: the native VNC listener cannot be used.
pub(crate) const NATIVE_UNUSABLE: &str = "AGT-E019";

fn unix_now() -> u64 {
    ostena_grant::unix_now()
}

/// The bounds of the connections not yet authenticated.
#[derive(Debug)]
struct Admission {
    max: usize,
    per_source: usize,
    open: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

/// A connection admitted, released when dropped.
struct Slot<'a> {
    admission: &'a Admission,
    source: IpAddr,
}

impl Admission {
    fn new(max: usize, per_source: usize) -> Self {
        Self {
            max,
            per_source,
            open: Mutex::new((0, HashMap::new())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (usize, HashMap<IpAddr, usize>)> {
        self.open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A slot for `source`, `None` beyond a bound.
    fn admit(&self, source: IpAddr) -> Option<Slot<'_>> {
        let mut open = self.lock();
        let (total, by_source) = &mut *open;
        let from = by_source.entry(source).or_insert(0);
        if *total >= self.max || *from >= self.per_source {
            if *from == 0 {
                by_source.remove(&source);
            }
            return None;
        }
        *total += 1;
        *from += 1;
        Some(Slot {
            admission: self,
            source,
        })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut open = self.admission.lock();
        let (total, by_source) = &mut *open;
        *total = total.saturating_sub(1);
        if let Some(from) = by_source.get_mut(&self.source) {
            *from = from.saturating_sub(1);
            if *from == 0 {
                by_source.remove(&self.source);
            }
        }
    }
}

/// The desktop name sent to the client, which viewers show as the title of
/// their window: the resource, and that the session is recorded. RFB has no
/// message for the whole information notice; ASCII only (RFC 6143, section
/// 7.3.2).
fn desktop_name(resource: &str) -> String {
    format!("{resource} - session enregistree / recorded session")
}

/// Whether the user name sent by the client designates the resource of
/// the grant: none, `resource`, or `account#resource` (case ignored).
fn designates(username: &str, params: &VncTargetParams) -> bool {
    if username.is_empty() || username.eq_ignore_ascii_case(&params.resource) {
        return true;
    }
    username
        .rsplit_once('#')
        .is_some_and(|(account, resource)| {
            account.eq_ignore_ascii_case(&params.account)
                && resource.eq_ignore_ascii_case(&params.resource)
        })
}

/// What the core answered must be a VNC session with its parameters,
/// bound to the login session it names; returns the parameters.
fn check_session(session: &Session) -> Result<VncTargetParams, String> {
    let mismatch = |what: &str| format!("[TUN-E010] {what} ne correspond pas");
    if session.grant.claims.protocol != ostena_grant::Protocol::Vnc {
        return Err(mismatch("protocole"));
    }
    if crate::web_ssh::must_be_watched(session) {
        return Err(crate::web_ssh::PORTAL_ONLY.to_owned());
    }
    let login = session
        .login_session
        .ok_or_else(|| mismatch("session de connexion"))?;
    let params: VncTargetParams = session
        .vnc
        .clone()
        .map(serde_json::from_value)
        .and_then(Result::ok)
        .ok_or_else(|| mismatch("paramètres VNC"))?;
    if session.grant.claims.binding != Binding::of(login.to_bytes(), &params.account) {
        return Err(mismatch("liaison du grant"));
    }
    Ok(params)
}

/// 32 bytes written in lower-case hex.
fn sha256_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// Where the secrets of the accounts are read.
#[derive(Debug, Clone)]
pub(crate) struct Secrets {
    dir: PathBuf,
    credentials: Option<PathBuf>,
    protection: Protection,
}

impl Secrets {
    fn read(&self, account: &str) -> Result<SecretString, String> {
        account_secrets::read(
            &self.dir,
            self.credentials.as_deref(),
            account,
            self.protection,
        )
        .map_err(|e| e.to_string())
    }
}

/// Who has the secret of a session: the core says it, and there is no
/// fallback from one to the other (ADR-0038, section 10).
pub(crate) enum SecretFrom<'a> {
    /// The store of this agent, if it has one.
    Agent(Option<&'a Secrets>),
    /// The vault, which released it for this session.
    Vault(SecretString),
}

/// Why a session has no target: a code for the journal, a text for the
/// user, which starts with it.
pub(crate) struct NoTarget {
    pub code: String,
    pub text: String,
}

impl From<RfbError> for NoTarget {
    fn from(e: RfbError) -> Self {
        Self {
            code: e.code().to_owned(),
            text: e.to_string(),
        }
    }
}

/// The parameters of the driver for `session`, checked by `driver`: as [`target_params`], the
/// secret asked to the vault when it has it.
pub(crate) async fn session_target(
    driver: &VncDriver,
    (session, params): (&Session, &VncTargetParams),
    anchors: Option<&Arc<Vec<TrustAnchor>>>,
    secrets: Option<&Secrets>,
    vault: Option<&AgentVault>,
) -> Result<TargetParams, NoTarget> {
    let from = if session.vault && params.credentials != VncCredentials::None {
        let secret = agent_vault::vnc_secret(vault, session, params).await;
        SecretFrom::Vault(secret.map_err(|e| {
            let e = e.logged(session.session_id);
            NoTarget {
                text: e.to_string(),
                code: e.code,
            }
        })?)
    } else {
        SecretFrom::Agent(secrets)
    };
    let target = target_params(params, anchors, from).map_err(RfbError::Params)?;
    driver.check(&target)?;
    Ok(target)
}

/// The parameters of the driver for `params`: the trust of a VeNCrypt
/// target (its pin, else the PKI of `[agent.vnc]`), the legacy types
/// declared, the secret read now.
fn target_params(
    params: &VncTargetParams,
    anchors: Option<&Arc<Vec<TrustAnchor>>>,
    from: SecretFrom<'_>,
) -> Result<TargetParams, String> {
    let vencrypt = match params.security {
        VncSecurity::Legacy => None,
        VncSecurity::Vencrypt => Some(match &params.certificate_sha256 {
            Some(hex) => {
                TargetTrust::Pinned(sha256_hex(hex).ok_or("empreinte de la cible illisible")?)
            }
            None => TargetTrust::Pki(
                anchors
                    .ok_or("cible VeNCrypt non épinglée et vnc.pki_ca_bundle absent")?
                    .as_ref()
                    .clone(),
            ),
        }),
    };
    let declared = |l| params.legacy.contains(&l);
    let legacy = Legacy {
        none: declared(VncLegacy::None),
        vnc_auth: declared(VncLegacy::VncAuth),
        ard: declared(VncLegacy::Ard),
        plain: declared(VncLegacy::Plain),
    };
    let secret = || match from {
        SecretFrom::Vault(secret) => Ok(secret),
        SecretFrom::Agent(secrets) => secrets
            .ok_or("vnc.accounts_dir absent : pas de secret de compte")?
            .read(&params.account),
    };
    let credentials = match params.credentials {
        VncCredentials::None => Credentials::None,
        VncCredentials::Password => {
            let password = secret()?;
            // SECRET-EXPOSURE: copied into the bytes the driver plays,
            // erased when dropped.
            #[expect(clippy::disallowed_methods)]
            let bytes = SecretBytes::from(password.expose_secret().as_bytes().to_vec());
            Credentials::Password(bytes)
        }
        VncCredentials::Account => Credentials::Account {
            username: params.account.clone(),
            password: secret()?,
        },
    };
    Ok(TargetParams {
        label: params.resource.clone(),
        vencrypt,
        legacy,
        credentials,
        // Other viewers of the target stay connected.
        shared: true,
    })
}

/// The clipboard as the rights of the grant say.
pub(crate) fn relay_policy(rights: Rights) -> RelayPolicy {
    RelayPolicy {
        clipboard_to_target: rights.contains(Rights::CLIPBOARD_TO_TARGET),
        clipboard_to_client: rights.contains(Rights::CLIPBOARD_FROM_TARGET),
    }
}

pub(crate) fn end_reason(reason: EndReason) -> &'static str {
    match reason {
        EndReason::Closed => "session fermée",
        EndReason::Revoked => "session révoquée",
        EndReason::Cut => "coupée par un superviseur",
        EndReason::Expired => "durée maximale atteinte",
        EndReason::Idle => "inactivité",
        EndReason::Shutdown => "arrêt de l'agent",
        EndReason::Error => "erreur",
    }
}

/// What the listeners share.
struct Listener {
    tls: watch::Receiver<Option<Arc<ServerConfig>>>,
    admission: Admission,
    login_grace: Duration,
    /// How long a session survives the loss of the core.
    grace: Duration,
    connect_timeout: Duration,
    gateway: Arc<OnceLock<Gateway>>,
    journal: Arc<FileReplayStore>,
    driver: VncDriver,
    anchors: Option<Arc<Vec<TrustAnchor>>>,
    secrets: Option<Secrets>,
    vault: Option<Arc<AgentVault>>,
    sessions: SessionManager,
}

/// A client authenticated by its grant, the core session opened.
struct Authenticated {
    pending: Pending<TcpStream>,
    session: Session,
    params: VncTargetParams,
}

impl Listener {
    async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(event = "vnc.native_accept_failed", "{e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Some(tls) = self.tls.borrow().clone() else {
                tracing::warn!(
                    event = "vnc.native_refused",
                    code = NATIVE_UNUSABLE,
                    peer = %peer,
                    "connexion fermée : pas encore de certificat d'écoute émis par le core"
                );
                continue;
            };
            let this = self.clone();
            tokio::spawn(async move {
                let Some(slot) = this.admission.admit(peer.ip()) else {
                    tracing::warn!(
                        event = "vnc.native_connection_limited",
                        code = "RFB-E012",
                        peer = %peer,
                    );
                    return;
                };
                let _ = tcp.set_nodelay(true);
                let authenticated =
                    tokio::time::timeout(this.login_grace, this.authenticate(tcp, tls, peer)).await;
                drop(slot);
                match authenticated {
                    Ok(Some(authenticated)) => Box::pin(this.session(authenticated)).await,
                    Ok(None) => {}
                    Err(_) => tracing::warn!(
                        event = "vnc.native_refused",
                        code = "RFB-E012",
                        peer = %peer,
                        "connexion fermée : délai de connexion dépassé"
                    ),
                }
            });
        }
    }

    /// RFB, TLS and the grant; `None` after a refusal (logged, answered).
    async fn authenticate(
        &self,
        tcp: TcpStream,
        tls: Arc<ServerConfig>,
        peer: SocketAddr,
    ) -> Option<Authenticated> {
        let pending = match accept(tcp, tls).await {
            Ok(pending) => pending,
            Err(e) => {
                tracing::warn!(event = "vnc.native_refused", code = e.code(), peer = %peer, "{e}");
                return None;
            }
        };
        match self.verify(&pending).await {
            Ok((session, params)) => Some(Authenticated {
                pending,
                session,
                params,
            }),
            Err(e) => {
                let denied = RfbError::Denied(e);
                tracing::warn!(
                    event = "vnc.native_refused",
                    code = denied.code(),
                    peer = %peer,
                    "{denied}"
                );
                pending.refuse().await;
                None
            }
        }
    }

    /// The grant, verified here then by the core; the user name.
    async fn verify(
        &self,
        pending: &Pending<TcpStream>,
    ) -> Result<(Session, VncTargetParams), String> {
        let gateway = self
            .gateway
            .get()
            .ok_or("[TUN-E026] pas de lien avec le core")?;
        // SECRET-EXPOSURE: the grant is the authorization presented to the
        // core, as for every door; never a secret of the target.
        #[expect(clippy::disallowed_methods)]
        let text = pending.login.password.expose_secret();
        let session = gateway
            .open_session(text, unix_now(), &*self.journal)
            .await
            .map_err(|e| e.to_string())?;
        let checked = check_session(&session).and_then(|params| {
            if designates(&pending.login.username, &params) {
                Ok(params)
            } else {
                Err("le nom d'utilisateur ne désigne pas la cible du grant".into())
            }
        });
        match checked {
            Ok(params) => Ok((session, params)),
            Err(e) => {
                // Opened by the core: reported closed at once.
                gateway
                    .report_closed(session.session_id, e.clone(), 0, 0)
                    .await;
                Err(e)
            }
        }
    }

    async fn session(&self, authenticated: Authenticated) {
        let Authenticated {
            pending,
            session,
            params,
        } = authenticated;
        let session_id = session.session_id;
        let started = Instant::now();
        let (reason, bytes) = self.run(pending, &session, &params).await;
        tracing::info!(
            event = "vnc.native_session_closed",
            session = %session_id,
            reason = %reason,
            bytes_to_client = bytes,
            duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        if let Some(gateway) = self.gateway.get() {
            gateway.report_closed(session_id, reason, 0, bytes).await;
        }
    }

    /// The session itself: target, manager, relay. Returns the reason of
    /// its end and the bytes written to the client.
    async fn run(
        &self,
        pending: Pending<TcpStream>,
        session: &Session,
        params: &VncTargetParams,
    ) -> (String, u64) {
        let session_id = session.session_id;
        let target = match session_target(
            &self.driver,
            (session, params),
            self.anchors.as_ref(),
            self.secrets.as_ref(),
            self.vault.as_deref(),
        )
        .await
        {
            Ok(target) => target,
            Err(NoTarget { code, text }) => {
                tracing::warn!(event = "vnc.native_target_refused", code = %code, session = %session_id, "{text}");
                pending.refuse().await;
                return (text, 0);
            }
        };
        let claim = Claim {
            protocol: ostena_session::Protocol::Vnc,
            subject: session.grant.claims.subject.to_bytes(),
            login_session: session
                .login_session
                .map_or([0; 16], ostena_tunnel::Uuid::to_bytes),
            target: Arc::from(params.resource.as_str()),
        };
        let max = Duration::from_secs(session.max_session_secs.into());
        let mut managed = match self.sessions.open(claim, session_id.to_bytes(), max) {
            Ok(managed) => managed,
            Err(e) => {
                tracing::warn!(event = "vnc.native_session_refused", cause = e.code(), session = %session_id, "limite des sessions de l'agent atteinte : {e}");
                pending.refuse().await;
                return (format!("limite atteinte ({})", e.code()), 0);
            }
        };
        let Some(gateway) = self.gateway.get() else {
            pending.refuse().await;
            managed.finish(EndReason::Error);
            return ("pas de lien avec le core".to_owned(), 0);
        };
        // The recording first (ADR-0029, section 10): without it, nothing
        // reaches the target.
        let mut recording = match VncRecording::open(gateway, session_id, self.grace).await {
            Ok(recording) => recording,
            Err(e) => {
                tracing::warn!(event = "vnc.native_target_refused", code = LOST, session = %session_id, "{e}");
                pending.refuse().await;
                managed.finish(EndReason::Error);
                return (e, 0);
            }
        };
        let (reason, bytes, end) = self
            .joined(
                pending,
                session,
                params,
                target,
                (&mut managed, &mut recording),
            )
            .await;
        // Before the session leaves the manager: a stop of the agent waits
        // for the recording before closing the link.
        recording.end(session_id, end).await;
        managed.finish(end);
        (reason, bytes)
    }

    /// The target joined, then the relay: the reason of the end, the bytes
    /// written to the client, the end.
    async fn joined(
        &self,
        pending: Pending<TcpStream>,
        session: &Session,
        params: &VncTargetParams,
        target: TargetParams,
        (managed, recording): (&mut ostena_session::Session, &mut VncRecording),
    ) -> (String, u64, EndReason) {
        let session_id = session.session_id;
        if let Err(e) = recording.refused().await {
            tracing::warn!(event = "vnc.native_target_refused", code = LOST, session = %session_id, "{e}");
            pending.refuse().await;
            return (e, 0, EndReason::Error);
        }
        let connected = tokio::select! {
            connected = ostena_session::Driver::connect(
                &self.driver,
                &session.target,
                target,
                self.connect_timeout,
            ) => connected,
            reason = managed.ended() => {
                pending.refuse().await;
                return (end_reason(reason).to_owned(), 0, reason);
            }
        };
        let vnc = match connected {
            Ok(vnc) => Arc::new(vnc),
            Err(e) => {
                tracing::warn!(event = "vnc.native_target_failed", code = e.code(), session = %session_id, "{e}");
                pending.refuse().await;
                return (e.to_string(), 0, EndReason::Error);
            }
        };
        let (width, height) = (vnc.init().width, vnc.init().height);
        let client = match pending
            .accept(width, height, &desktop_name(&params.resource))
            .await
        {
            Ok(client) => client,
            Err(e) => {
                vnc.shutdown().await;
                return (e.to_string(), 0, EndReason::Error);
            }
        };
        tracing::info!(
            event = "vnc.native_session_opened",
            session = %session_id,
            client_version = client.version.as_str(),
            target_security = vnc.security().as_str(),
            resource = %params.resource,
        );
        let activity = managed.activity();
        let policy = relay_policy(session.grant.claims.rights);
        let relayed = relay(
            client,
            vnc.clone(),
            policy,
            Some(recording.screen()),
            move || activity.touch(),
        );
        let ended = tokio::select! {
            end = relayed => {
                let reason = match &end.result {
                    Ok(()) => end.cause.as_str().to_owned(),
                    Err(e) => e.to_string(),
                };
                tracing::info!(
                    event = "vnc.native_relay_ended",
                    session = %session_id,
                    cause = end.cause.as_str(),
                    updates = end.updates,
                    latency_p99_us = end.latency.percentile(99),
                );
                let how = if end.result.is_ok() { EndReason::Closed } else { EndReason::Error };
                (reason, end.bytes_to_client, how)
            }
            reason = managed.ended() => (end_reason(reason).to_owned(), 0, reason),
            e = recording.lost() => {
                tracing::warn!(event = "vnc.native_relay_ended", code = LOST, session = %session_id, "{e} : session coupée");
                (e, 0, EndReason::Error)
            }
        };
        vnc.shutdown().await;
        ended
    }
}

/// The running listener: its tasks, aborted when dropped.
pub(crate) struct NativeVnc {
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for NativeVnc {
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

/// Builds the TLS configuration of the listener from each certified
/// identity.
fn follow_certificate(
    mut certified: Certified,
    out: watch::Sender<Option<Arc<ServerConfig>>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let identity: Option<Arc<Identity>> = certified.borrow_and_update().clone();
            if let Some(identity) = identity {
                match vnc_listener_config(&identity) {
                    Ok(tls) => {
                        out.send_replace(Some(tls));
                    }
                    Err(e) => tracing::warn!(
                        event = "agent.vnc_listener_certificate_refused",
                        code = NATIVE_UNUSABLE,
                        "certificat d'écoute VNC inutilisable : {e}"
                    ),
                }
            }
            if certified.changed().await.is_err() {
                return;
            }
        }
    })
}

/// Cuts the native VNC sessions of a login session the core revokes.
async fn follow_revocations(
    mut revocations: broadcast::Receiver<ostena_tunnel::Uuid>,
    sessions: SessionManager,
) {
    let vnc =
        |info: &ostena_session::SessionInfo| info.claim.protocol == ostena_session::Protocol::Vnc;
    loop {
        match revocations.recv().await {
            Ok(login) => {
                let login = login.to_bytes();
                sessions.cut_where(
                    |info| vnc(info) && info.claim.login_session == login,
                    EndReason::Revoked,
                );
            }
            Err(broadcast::error::RecvError::Lagged(_)) => {
                sessions.cut_where(vnc, EndReason::Revoked);
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

/// The store of the secrets of `[agent.vnc]`, if any.
pub(crate) fn secrets(agent: &AgentConfig) -> Option<Secrets> {
    let vnc = agent.vnc.as_ref()?;
    Some(Secrets {
        dir: vnc.accounts_dir.clone()?,
        // systemd decrypts the credentials of the unit (Linux).
        credentials: std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from),
        protection: match vnc.secret_storage {
            SecretStorage::Platform => Protection::Platform,
            SecretStorage::Plain => Protection::Plain,
        },
    })
}

/// Starts the native listener when `[agent.vnc_native]` is configured; its
/// sessions are held by `sessions`, its certificate is `certified`.
///
/// # Errors
///
/// `AGT-E019`: no `[agent.vnc]`, no link to the core, no listener
/// certificate followed, CA bundle unreadable, address that cannot be
/// bound.
pub(crate) async fn start(
    agent: &AgentConfig,
    mode: Mode,
    gateway: Arc<OnceLock<Gateway>>,
    journal: Arc<FileReplayStore>,
    sessions: SessionManager,
    certified: Option<Certified>,
    vault: Option<Arc<AgentVault>>,
) -> Result<Option<NativeVnc>, String> {
    let Some(native) = &agent.vnc_native else {
        return Ok(None);
    };
    let failed = |e: String| format!("[{NATIVE_UNUSABLE}] {e}");
    let vnc = agent
        .vnc
        .as_ref()
        .ok_or_else(|| failed("[agent.vnc_native] demande [agent.vnc]".into()))?;
    let core = gateway
        .get()
        .ok_or_else(|| failed("[agent.vnc_native] demande le lien avec le core".into()))?;
    let certified = certified
        .ok_or_else(|| failed("[agent.vnc_native] sans certificat d'écoute suivi".into()))?;
    let anchors = match &vnc.pki_ca_bundle {
        None => None,
        Some(path) => {
            let pem = std::fs::read(path)
                .map_err(|e| failed(format!("vnc.pki_ca_bundle {} : {e}", path.display())))?;
            Some(Arc::new(
                ostena_crypto::tls::target::anchors_from_pem(&pem)
                    .map_err(|e| failed(format!("vnc.pki_ca_bundle {} : {e}", path.display())))?,
            ))
        }
    };
    let bound = bind(&native.listen).await.map_err(failed)?;
    let (tls_tx, tls) = watch::channel(None);
    let mut tasks = vec![
        follow_certificate(certified, tls_tx),
        tokio::spawn(follow_revocations(
            core.subscribe_login_revocations(),
            sessions.clone(),
        )),
    ];
    let listener = Arc::new(listener_of(
        native,
        tls,
        (gateway.clone(), journal),
        VncDriver::new(VncPolicy {
            production: mode == Mode::Production,
            limits: Limits::default(),
        }),
        (
            anchors,
            secrets(agent),
            vault,
            Duration::from_secs(vnc.connect_timeout_secs),
            Duration::from_secs(agent.sessions.desktop_grace_secs),
        ),
        sessions,
    ));
    let mut listen = Vec::with_capacity(bound.len());
    for socket in bound {
        if let Ok(addr) = socket.local_addr() {
            listen.push(addr);
        }
        tasks.push(tokio::spawn(listener.clone().serve(socket)));
    }
    tracing::info!(
        event = "agent.vnc_native_started",
        listen = ?listen,
        names = ?native.names,
        "écoute VNC native (VeNCrypt X509Plain, grant en mot de passe)"
    );
    Ok(Some(NativeVnc { tasks }))
}

type Target = (
    Option<Arc<Vec<TrustAnchor>>>,
    Option<Secrets>,
    Option<Arc<AgentVault>>,
    Duration,
    Duration,
);

fn listener_of(
    native: &AgentVncNativeConfig,
    tls: watch::Receiver<Option<Arc<ServerConfig>>>,
    (gateway, journal): (Arc<OnceLock<Gateway>>, Arc<FileReplayStore>),
    driver: VncDriver,
    (anchors, secrets, vault, connect_timeout, grace): Target,
    sessions: SessionManager,
) -> Listener {
    Listener {
        tls,
        admission: Admission::new(
            native.max_unauthenticated as usize,
            native.max_unauthenticated_per_source as usize,
        ),
        login_grace: Duration::from_secs(native.login_grace_secs),
        grace,
        connect_timeout,
        gateway,
        journal,
        driver,
        anchors,
        secrets,
        vault,
        sessions,
    }
}

#[cfg(test)]
mod grace_tests;

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const NOWHERE: SecretFrom<'static> = SecretFrom::Agent(None);

    fn params() -> VncTargetParams {
        VncTargetParams {
            account: "admin".into(),
            resource: "kvm01".into(),
            security: VncSecurity::Vencrypt,
            target_name: None,
            certificate_sha256: Some("ab".repeat(32)),
            legacy: Vec::new(),
            credentials: VncCredentials::None,
        }
    }

    #[test]
    fn the_user_name_designates_the_resource_or_nothing() {
        let p = params();
        assert!(designates("", &p));
        assert!(designates("KVM01", &p));
        assert!(designates("admin#kvm01", &p));
        assert!(!designates("kvm02", &p));
        assert!(!designates("root#kvm01", &p));
        assert!(!designates("admin#kvm02", &p));
    }

    #[test]
    fn the_admission_bounds_the_total_and_each_source() {
        let admission = Admission::new(3, 2);
        let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let first = admission.admit(a);
        let second = admission.admit(a);
        assert!(first.is_some() && second.is_some());
        assert!(admission.admit(a).is_none());
        let third = admission.admit(b);
        assert!(third.is_some());
        assert!(admission.admit(b).is_none());
        drop(first);
        assert!(admission.admit(a).is_some());
        drop((second, third));
        assert_eq!(admission.lock().0, 0);
        assert!(admission.lock().1.is_empty());
    }

    #[test]
    fn a_vencrypt_target_is_pinned_or_trusted_by_the_pki_never_nothing() {
        let pinned = target_params(&params(), None, NOWHERE).unwrap();
        assert!(matches!(pinned.vencrypt, Some(TargetTrust::Pinned(p)) if p == [0xab; 32]));
        let mut pki = params();
        pki.certificate_sha256 = None;
        assert!(target_params(&pki, None, NOWHERE).is_err());
        let anchors = Arc::new(Vec::new());
        assert!(matches!(
            target_params(&pki, Some(&anchors), NOWHERE)
                .unwrap()
                .vencrypt,
            Some(TargetTrust::Pki(_))
        ));
        let mut bad = params();
        bad.certificate_sha256 = Some("zz".repeat(32));
        assert!(target_params(&bad, None, NOWHERE).is_err());
    }

    #[test]
    fn legacy_types_and_secrets_follow_the_inventory() {
        let dir = std::env::temp_dir().join(format!("ostena-vnc-secrets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("admin.cred"), b"s3cret").unwrap();
        let secrets = Secrets {
            dir: dir.clone(),
            credentials: None,
            protection: Protection::Plain,
        };
        let mut legacy = params();
        legacy.security = VncSecurity::Legacy;
        legacy.certificate_sha256 = None;
        legacy.legacy = vec![VncLegacy::Ard, VncLegacy::Plain];
        legacy.credentials = VncCredentials::Account;
        let t = target_params(&legacy, None, SecretFrom::Agent(Some(&secrets))).unwrap();
        assert!(t.vencrypt.is_none());
        assert!(t.legacy.ard && t.legacy.plain && !t.legacy.none && !t.legacy.vnc_auth);
        assert!(
            matches!(&t.credentials, Credentials::Account { username, .. } if username == "admin")
        );
        legacy.credentials = VncCredentials::Password;
        legacy.legacy = vec![VncLegacy::VncAuth];
        let t = target_params(&legacy, None, SecretFrom::Agent(Some(&secrets))).unwrap();
        assert!(matches!(t.credentials, Credentials::Password(_)));
        // No store: no secret.
        assert!(target_params(&legacy, None, NOWHERE).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_clipboard_follows_the_rights() {
        let none = relay_policy(Rights::NONE);
        assert!(!none.clipboard_to_target && !none.clipboard_to_client);
        let both = relay_policy(Rights::CLIPBOARD_TO_TARGET.with(Rights::CLIPBOARD_FROM_TARGET));
        assert!(both.clipboard_to_target && both.clipboard_to_client);
    }
}
