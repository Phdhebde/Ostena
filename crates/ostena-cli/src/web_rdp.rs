//! The RDP sessions of the portal on the agent (ADR-0019, ADR-0020): a
//! browser stream that the core opened for an RDP grant becomes an RDP
//! session towards the target, its graphics pipeline relayed to the
//! browser.
//!
//! - The RDP part of `session_params` (account, DNS name, pinned
//!   fingerprint, mode, desktop size) comes from the core; the agent adds
//!   what it alone holds: the `[rdp]` bounds, the KDCs of `[agent.rdp]`
//!   pinned by the scope control at each session, the key of the client
//!   identity, the RDS licences kept for each farm (ADR-0042) and the
//!   secrets of the accounts
//!   ([`ostena_platform::account_secrets`]).
//! - A session is one of the agent's sessions, in the manager shared with
//!   SSH: the same quotas, the same idle delay (the inputs of the browser
//!   are the activity), its maximum length from the core, the stop of the
//!   agent.
//! - The Windows session of the account is logged off at the end
//!   (ADR-0026): `close()` of the connection waits for it.
//! - In front of a machine joined to Entra ID (ADR-0049, section 3), the
//!   user signs in through the portal before the target is joined; the agent
//!   changes the code against a token, bound to a key that lives as long as
//!   the session.
//! - Windows agent only (decision of the project lead, 2026-11-30): the
//!   Debian agent does not link the driver and refuses `[agent.rdp]`
//!   (`AGT-E016`).
//! - The clipboard (ADR-0019, section 11) follows the functions of the
//!   verified grant, bounded by `[rdp] clipboard_max_size`: without a
//!   clipboard function, the channel is not declared to the target.
//! - Every session is recorded (ADR-0023): its `Recording` stream to the
//!   core is opened before the browser is answered and before anything
//!   reaches the target, the observer of the graphics pipeline writes the
//!   Matroska stream, and the transcript pump of the tunnel sends it, as
//!   for SSH (ADR-0016). A recording that cannot start refuses the
//!   session, one lost on the way cuts it (`RDP-E026`,
//!   `rdp.recording_unavailable`). Nothing of it exists before a session.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use crate::agent_vault::{self, AgentVault};
use crate::entra::Authority;
use crate::laps::{LapsReader, Pinned, Scoped};
use crate::upstream_gateway::{Route, Routes};
use ostena_common::config::{self, AgentConfig, CertificateValidation, SecretStorage};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::hmac::HmacKey;
use ostena_platform::account_secrets::{self, Protection};
use ostena_rdp::RdpError;
use ostena_rdp::browser::{Bridge, BridgeCause, BridgeClipboard, BridgeLink, Negotiated};
use ostena_rdp::cliprdr::ClipboardPolicy;
use ostena_rdp::credssp::Kdcs;
use ostena_rdp::driver::{
    Graphics, RdpDriver, RdpMode, RdpPolicy, RdpSessionParams, SecretSource, TargetParams,
    Validation, kdcs_of,
};
use ostena_rdp::egfx::GraphicsObserver;
use ostena_rdp::entra::{Application, EntraLogon, Fresh, Nonces, SignIn, form_of_nonce, nonce_of};
use ostena_rdp::keyboard::KeyboardLayout;
use ostena_rdp::license::LicenseFiles;
use ostena_rdp::recording::{self as rdp_recording, Recording};
use ostena_rdp::server::drive::DrivePolicy;
use ostena_rdp::session::{BrowserLink, ClipboardLink, DriveLink};
use ostena_rdp::target_sessions::TargetNames;
use ostena_rdp::upstream::{GatewayAccount, Joining, Link, Upstream, kerberos_authorization};
use ostena_session::{
    Claim, Driver as _, DriverConnection as _, EndReason, MAX_MESSAGES, SessionManager,
};
use ostena_tunnel::browser::Ended;
use ostena_tunnel::gateway::{Gateway, Session};
use ostena_tunnel::recording;
use ostena_tunnel::{Channel, TunnelError, Uuid};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

/// `AGT-E017`: the RDP service cannot start (identity key, CA bundle).
pub(crate) const RDP_START_FAILED: &str = "AGT-E017";
/// File of the key of the client identity, in the state directory.
const IDENTITY_KEY: &str = "rdp_identity_key";
/// Directory of the RDS licences, in the state directory.
const LICENSES_DIR: &str = "rdp_licenses";
/// Buffer between the tunnel stream and the bridge.
const PIPE: usize = 256 * 1024;
/// Frames of the pipeline queued towards the browser, and acknowledgements.
const QUEUE: usize = 64;
/// Clipboard texts queued in each direction.
const CLIPBOARD_QUEUE: usize = 4;

/// The tunnel stream as the byte stream of the bridge: the bridge side,
/// the copy towards it and the copy towards the browser (bytes sent).
fn pipe(
    channel: Channel,
) -> (
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<u64>,
) {
    let Channel {
        mut send, mut recv, ..
    } = channel;
    let (bridge_side, pipe_side) = tokio::io::duplex(PIPE);
    let (mut pipe_read, mut pipe_write) = tokio::io::split(pipe_side);
    let inbound = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(Some(n)) = recv.read(&mut buf).await {
            if pipe_write.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
        let _ = pipe_write.shutdown().await;
    });
    let outbound = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        let mut sent = 0u64;
        loop {
            match pipe_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    sent += u64::try_from(n).unwrap_or(0);
                }
            }
        }
        let _ = send.finish();
        sent
    });
    (bridge_side, inbound, outbound)
}

/// The clipboard texts between the session loop and the bridge, only when
/// a direction is allowed.
fn clipboard_links(policy: ClipboardPolicy) -> (Option<ClipboardLink>, Option<BridgeClipboard>) {
    if !policy.any() {
        return (None, None);
    }
    let (copied_tx, copied_rx) = mpsc::channel(CLIPBOARD_QUEUE);
    let (pasted_tx, pasted_rx) = mpsc::channel(CLIPBOARD_QUEUE);
    (
        Some(ClipboardLink {
            to_browser: copied_tx,
            from_browser: pasted_rx,
        }),
        Some(BridgeClipboard {
            to_session: pasted_tx,
            from_session: copied_rx,
        }),
    )
}

/// The secrets of the accounts, read at each use.
struct AccountSecrets {
    dir: PathBuf,
    protection: Protection,
    /// The accounts of the agent itself (reading of LAPS, RD Gateways of the
    /// customer): they open no session.
    own: Vec<String>,
}

impl AccountSecrets {
    fn read(&self, account: &str) -> Result<SecretString, String> {
        // DPAPI: no systemd credentials on Windows.
        account_secrets::read(&self.dir, None, account, self.protection).map_err(|e| e.to_string())
    }
}

impl SecretSource for AccountSecrets {
    fn password(&self, account: &str) -> Result<SecretString, RdpError> {
        if self.own.iter().any(|own| own.eq_ignore_ascii_case(account)) {
            return Err(RdpError::Secret(
                "compte de l'agent (lecture de LAPS ou passerelle en amont) : il n'ouvre aucune \
                 session"
                    .into(),
            ));
        }
        self.read(account).map_err(RdpError::Secret)
    }
}

/// The secret the vault released, or the password read in LAPS, for one
/// session. It is kept until its end,
/// not only until the authentication: a redirection to a host of the farm
/// authenticates again, and the Windows session is logged off at the end
/// with the same account (ADR-0026). Erased with the session.
struct Released {
    account: String,
    secret: SecretString,
}

impl SecretSource for Released {
    fn password(&self, account: &str) -> Result<SecretString, RdpError> {
        if account != self.account {
            return Err(RdpError::Secret("compte d'une autre session".into()));
        }
        // SECRET-EXPOSURE: a copy for one authentication, erased when
        // dropped.
        #[expect(clippy::disallowed_methods)]
        Ok(SecretString::from(self.secret.expose_secret().to_owned()))
    }
}

/// No secret at all: the user signs in to Entra ID.
struct NoSecret;

impl SecretSource for NoSecret {
    fn password(&self, _: &str) -> Result<SecretString, RdpError> {
        Err(RdpError::Secret("la cible s'ouvre avec Entra ID".into()))
    }
}

/// The names of the targets, resolved through the scope control of the
/// gateway group (local policy and the policy of the core).
struct GatewayNames(Arc<OnceLock<Gateway>>);

impl TargetNames for GatewayNames {
    fn resolve<'a>(
        &'a self,
        name: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(async move {
            let gateway = self.0.get().ok_or("pas de lien avec le core")?;
            let pinned = gateway
                .state()
                .pin(name, port)
                .await
                .map_err(|e| e.to_string())?;
            Ok(pinned.addrs().iter().map(SocketAddr::ip).collect())
        })
    }
}

impl Scoped for Gateway {
    fn pin<'a>(&'a self, host: &'a str, port: u16) -> Pinned<'a> {
        Box::pin(async move {
            let pinned = self.state().pin(host, port).await;
            pinned.map_err(|e| e.to_string())
        })
    }
}

/// The RD Gateways of the customer, for one session (ADR-0049, section 2).
struct Upstreams {
    routes: Arc<Routes>,
    gateway: Arc<OnceLock<Gateway>>,
    secrets: Arc<AccountSecrets>,
    /// Pinned for this session.
    realms: Vec<Kdcs>,
    workstation: String,
}

impl Upstreams {
    async fn join(&self, route: &Route, addr: SocketAddr, name: &str) -> Result<Link, RdpError> {
        let failed = |why: String| RdpError::UpstreamGateway(format!("{} : {why}", route.host()));
        let gateway = self.gateway.get().ok_or("pas de lien avec le core");
        let gateway = gateway.map_err(|e| failed(e.into()))?;
        let kdcs = kdcs_of(&self.realms, route.account());
        let kdcs = kdcs.ok_or_else(|| failed("domaine du compte sans KDC".into()))?;
        let authorize = async |binding: Vec<u8>| {
            let password = self.secrets.read(route.account())?;
            let account = GatewayAccount {
                username: route.account(),
                password,
                workstation: &self.workstation,
            };
            kerberos_authorization(account, route.host(), kdcs, &binding)
                .await
                .map_err(|e| format!("compte « {} » : {e}", route.account()))
        };
        let joined = route
            .join(gateway, (addr, name), &self.workstation, authorize)
            .await
            .map_err(failed)?;
        Ok(Link {
            stream: joined.stream,
            clipboard: !joined.forbidden.clipboard,
            drives: !joined.forbidden.drives,
        })
    }
}

impl Upstream for Upstreams {
    fn join<'a>(&'a self, addr: SocketAddr, name: &'a str) -> Option<Joining<'a>> {
        let route = self.routes.to(addr.ip())?;
        Some(Box::pin(Self::join(self, route, addr, name)))
    }
}

/// How long the user has to sign in to Entra ID.
const SIGN_IN_DELAY: Duration = Duration::from_secs(180);

/// Entra ID, as `[agent.rdp.entra]` says (ADR-0049, section 3).
struct Entra {
    application: Application,
    authority: Authority,
}

impl Entra {
    fn load(config: &config::AgentEntraConfig) -> Result<Self, String> {
        Ok(Self {
            application: Application {
                authority: config.authority.clone(),
                tenant: config.tenant.clone(),
                client_id: config.client_id.clone(),
                redirect_uri: config.redirect_uri.clone(),
            },
            authority: Authority::load(
                &config.ca_bundle,
                config.tls_min_version,
                Duration::from_secs(config.timeout_secs),
            )?,
        })
    }

    /// Has the user of `bridge` sign in as `account` for the machine
    /// `target`.
    async fn sign_in<R, W>(
        self: &Arc<Self>,
        (bridge, negotiated): (&mut Bridge<R, W>, &Negotiated),
        (account, target): (&str, &str),
        session: Uuid,
    ) -> Result<EntraLogon, RdpError>
    where
        R: tokio::io::AsyncRead + Unpin + Send,
        W: tokio::io::AsyncWrite + Unpin + Send,
    {
        let sign_in = SignIn::new(self.application.clone(), account, target)?;
        let answer = bridge
            .sign_in(negotiated, &sign_in.address(), SIGN_IN_DELAY)
            .await?;
        // SECRET-EXPOSURE: read to build the request of the token, in a
        // secret again.
        #[expect(clippy::disallowed_methods)]
        let form = sign_in.token_form(answer.expose_secret())?;
        let url = self.application.token_url();
        let (status, body) = self
            .authority
            .post(&url, &form)
            .await
            .map_err(RdpError::Entra)?;
        let body = zeroize::Zeroizing::new(body);
        let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
        let (logon, person) = sign_in.accept((status, &body), now, self.clone())?;
        tracing::info!(
            event = "rdp.entra_signed_in",
            session = %session,
            account = %logon.username,
            person = person.object.as_deref(),
            target = %target,
        );
        Ok(logon)
    }
}

impl Nonces for Entra {
    fn fresh(&self) -> Fresh<'_> {
        Box::pin(async {
            let form = SecretString::from(form_of_nonce().to_owned());
            let url = self.application.nonce_url();
            let (status, body) = self
                .authority
                .post(&url, &form)
                .await
                .map_err(RdpError::Entra)?;
            nonce_of((status, &body))
        })
    }
}

/// What every RDP session of the agent shares.
struct Shared {
    production: bool,
    validation: Validation,
    password_delegation: bool,
    ntlm_fallback: bool,
    disconnected_sessions: config::DisconnectedSessions,
    realms: Vec<config::RdpKerberosRealm>,
    identity_key: SecretBytes,
    licenses: Arc<LicenseFiles>,
    workstation: String,
    secrets: Arc<AccountSecrets>,
    vault: Option<Arc<AgentVault>>,
    laps: Option<LapsReader>,
    entra: Option<Arc<Entra>>,
    upstream: Arc<Routes>,
    names: Arc<GatewayNames>,
    gateway: Arc<OnceLock<Gateway>>,
    sessions: SessionManager,
    connect_timeout: Duration,
    /// How long a session survives the loss of the core.
    grace: Duration,
    clipboard_max_size: u32,
}

/// The RDP sessions of the portal on this agent.
#[derive(Clone)]
pub(crate) struct WebRdp(Arc<Shared>);

/// Reads the key of the client identity, created at the first start
/// (private file in the state directory).
fn identity_key(agent: &AgentConfig) -> Result<SecretBytes, String> {
    let path = agent.state_dir().join(IDENTITY_KEY);
    if !path.exists() {
        let key = HmacKey::generate().map_err(|e| e.to_string())?;
        // SECRET-EXPOSURE: written once, to a file created with its final rights.
        #[expect(clippy::disallowed_methods)]
        ostena_platform::private_file::create(
            &path,
            key.expose_secret(),
            ostena_platform::private_file::Reader::CurrentProcess,
        )
        .map_err(|e| format!("{} : {e}", path.display()))?;
    }
    let bytes = std::fs::read(&path).map_err(|e| format!("{} : {e}", path.display()))?;
    let key = SecretBytes::from(bytes);
    HmacKey::new(&key).map_err(|e| format!("{} : {e}", path.display()))?;
    Ok(key)
}

/// Starts the RDP service when `[agent.rdp]` is configured, its sessions in
/// `sessions`.
///
/// # Errors
///
/// `AGT-E016` (Debian), `AGT-E017` (identity key, CA bundle, validation
/// `none` that the driver does not offer).
pub(crate) fn start(
    loaded: &config::Config,
    agent: &AgentConfig,
    gateway: Arc<OnceLock<Gateway>>,
    sessions: SessionManager,
    vault: Option<Arc<AgentVault>>,
) -> Result<Option<WebRdp>, String> {
    let Some(rdp) = &agent.rdp else {
        return Ok(None);
    };
    let bounds = &loaded.rdp;
    let failed = |e: String| format!("[{RDP_START_FAILED}] {e}");
    let validation = match bounds.certificate_validation {
        CertificateValidation::Pinned => Validation::Pinned,
        CertificateValidation::Pki => {
            let path = bounds
                .pki_ca_bundle
                .as_ref()
                .ok_or_else(|| failed("rdp.pki_ca_bundle absent".into()))?;
            let pem = std::fs::read(path)
                .map_err(|e| failed(format!("rdp.pki_ca_bundle {} : {e}", path.display())))?;
            Validation::Pki(
                ostena_crypto::tls::target::anchors_from_pem(&pem)
                    .map_err(|e| failed(format!("rdp.pki_ca_bundle {} : {e}", path.display())))?,
            )
        }
        CertificateValidation::Disabled => {
            return Err(failed(
                "rdp.certificate_validation = \"none\" n'est pas offert par le driver RDP : \
                 épinglez l'empreinte du certificat de la cible (pinned) ou utilisez une PKI"
                    .into(),
            ));
        }
    };
    let identity_key = identity_key(agent).map_err(failed)?;
    let licenses = LicenseFiles::new(
        agent.state_dir().join(LICENSES_DIR),
        HmacKey::new(&identity_key).map_err(|e| failed(e.to_string()))?,
    );
    let laps = rdp
        .laps
        .as_ref()
        .map(LapsReader::load)
        .transpose()
        .map_err(|e| failed(format!("agent.rdp.laps.ca_bundle {e}")))?;
    let entra = rdp.entra.as_ref().map(Entra::load).transpose();
    let entra = entra.map_err(|e| failed(format!("agent.rdp.entra.ca_bundle {e}")))?;
    let protection = match rdp.secret_storage {
        SecretStorage::Platform => Protection::Platform,
        SecretStorage::Plain => Protection::Plain,
    };
    let upstream = Routes::load(&rdp.gateways).map_err(failed)?;
    let own = rdp.laps.iter().map(|laps| laps.bind.clone());
    let own = own.chain(rdp.gateways.iter().map(|g| g.account.clone()));
    let names = Arc::new(GatewayNames(gateway.clone()));
    let shared = Shared {
        production: loaded.mode == config::Mode::Production,
        validation,
        password_delegation: bounds.password_delegation,
        ntlm_fallback: bounds.ntlm_fallback,
        disconnected_sessions: bounds.disconnected_sessions,
        realms: rdp.kerberos.clone(),
        identity_key,
        licenses: Arc::new(licenses),
        workstation: rdp.workstation().to_owned(),
        secrets: Arc::new(AccountSecrets {
            dir: rdp.accounts_dir.clone(),
            protection,
            own: own.collect(),
        }),
        vault,
        laps,
        entra: entra.map(Arc::new),
        upstream: Arc::new(upstream),
        names,
        gateway,
        sessions,
        connect_timeout: Duration::from_secs(rdp.connect_timeout_secs),
        grace: Duration::from_secs(agent.sessions.desktop_grace_secs),
        clipboard_max_size: bounds.clipboard_max_size,
    };
    tracing::info!(
        event = "agent.rdp_started",
        accounts_dir = %rdp.accounts_dir.display(),
        secret_storage = ?rdp.secret_storage,
        realms = rdp.kerberos.len(),
        laps = rdp.laps.is_some(),
        entra = rdp.entra.is_some(),
        upstream_gateways = rdp.gateways.len(),
        "sessions RDP du portail servies"
    );
    Ok(Some(WebRdp(Arc::new(shared))))
}

/// `host:port`, `[v6]:port` or `v4:port`, already checked by the
/// configuration.
fn split_host_port(text: &str) -> Option<(&str, u16)> {
    let (host, port) = text.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Some((host, port.parse().ok()?))
}

fn ended(reason: impl Into<String>) -> Ended {
    Ended {
        reason: reason.into(),
        bytes_to_target: 0,
        bytes_from_target: 0,
        redirected_to: None,
    }
}

/// The host of the farm the session is on, when the target redirected it
/// (ADR-0042): the last one, by its name in the inventory.
fn final_host(report: &ostena_rdp::connect::ConnectReport) -> Option<String> {
    report.redirected_to.last().cloned()
}

/// The end of a session as the recording writes it.
fn recorded_end(end: EndReason) -> rdp_recording::EndReason {
    match end {
        EndReason::Closed => rdp_recording::EndReason::Closed,
        // The transcript has no reason of its own for a cut (ADR-0045).
        EndReason::Revoked | EndReason::Cut => rdp_recording::EndReason::Revoked,
        EndReason::Expired | EndReason::Idle => rdp_recording::EndReason::Expired,
        EndReason::Shutdown => rdp_recording::EndReason::Shutdown,
        EndReason::Error => rdp_recording::EndReason::Error,
    }
}

/// The transcript pump of a recording (ADR-0016), in a task of its own.
struct Pump {
    task: tokio::task::JoinHandle<Result<(), TunnelError>>,
    /// Its result, once it returned: `Err` with what was lost.
    result: Option<Result<(), String>>,
}

impl Pump {
    /// Sends what `feed` takes from the observer on `channel`, the
    /// recording stream of the session.
    fn start(feed: rdp_recording::Feed, channel: Channel, options: recording::Options) -> Self {
        let (to_pump, pieces) = mpsc::channel(recording::QUEUE);
        tokio::spawn(feed.forward(to_pump));
        let task = tokio::spawn(recording::run(pieces, channel, options));
        Self { task, result: None }
    }

    /// Waits for the end of the pump: every byte acknowledged by the core
    /// once the recording is finished, or the loss.
    async fn wait(&mut self) -> &Result<(), String> {
        if self.result.is_none() {
            let result = match (&mut self.task).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(format!("{} : {e}", e.code())),
                Err(_) => Err("pompe de l'enregistrement arrêtée".to_owned()),
            };
            self.result = Some(result);
        }
        self.result.get_or_insert(Ok(()))
    }

    /// Resolves only when the recording is lost while the session runs.
    async fn lost(&mut self) -> RdpError {
        if let Err(e) = self.wait().await {
            return RdpError::Recording(e.clone());
        }
        std::future::pending().await
    }
}

/// The recording of one session: the handle that ends it, and its pump.
struct SessionRecording {
    handle: Recording,
    pump: Pump,
}

impl SessionRecording {
    /// Writes the end block, then waits until the core acknowledged every
    /// byte (bounded by the pump, ADR-0016).
    async fn end(&mut self, session_id: Uuid, end: EndReason) {
        self.handle.finish(recorded_end(end));
        let counters = self.handle.counters();
        if let Err(e) = self.pump.wait().await {
            tracing::warn!(
                event = "agent.transcript_lost",
                session = %session_id,
                code = "RDP-E026",
                "enregistrement incomplet : {e}"
            );
        }
        tracing::info!(
            event = "rdp.recording_ended",
            session = %session_id,
            pdus = counters.pdus,
            spliced = counters.spliced,
            bitmaps = counters.bitmaps,
            bytes = counters.bytes,
            peak_queued = counters.peak_queued,
        );
    }
}

impl WebRdp {
    /// How long a desktop waits for its browser.
    pub(crate) fn grace(&self) -> Duration {
        self.0.grace
    }

    /// The KDCs of every configured realm, pinned now by the scope control
    /// (a KDC refused by the scope is left out, logged).
    async fn realms(&self, gateway: &Gateway) -> Vec<Kdcs> {
        let mut out = Vec::with_capacity(self.0.realms.len());
        for realm in &self.0.realms {
            let mut servers = Vec::with_capacity(realm.kdcs.len());
            for kdc in &realm.kdcs {
                let Some((host, port)) = split_host_port(kdc) else {
                    continue;
                };
                match gateway.state().pin(host, port).await {
                    Ok(pinned) => servers.push((host.to_owned(), pinned)),
                    Err(e) => tracing::warn!(
                        event = "rdp.kdc_refused",
                        realm = %realm.realm,
                        kdc = %kdc,
                        code = %e.code(),
                        "KDC refusé par le contrôle de périmètre : {e}"
                    ),
                }
            }
            out.push(Kdcs {
                realm: realm.realm.to_ascii_uppercase(),
                servers,
            });
        }
        out
    }

    /// Where the secret of `session` comes from: the core says it, and
    /// there is no fallback from one to the other (ADR-0038, section 10).
    async fn secrets_of(
        &self,
        session: &Session,
        params: &RdpSessionParams,
    ) -> Result<Arc<dyn SecretSource>, RdpError> {
        let s = &self.0;
        if params.mode == RdpMode::Entra {
            // The user signs in: no secret is looked for, whatever the core
            // says.
            if params.laps || session.vault {
                return Err(RdpError::Params("mode entra".into()));
            }
            return Ok(Arc::new(NoSecret));
        }
        if params.laps {
            // One source: the core never says both.
            if session.vault {
                return Err(RdpError::Params("laps".into()));
            }
            let secret = self.laps_password(params).await.map_err(|e| {
                RdpError::Secret(format!("compte « {} », LAPS : {e}", params.account))
            })?;
            let account = params.account.clone();
            return Ok(Arc::new(Released { account, secret }));
        }
        if !session.vault {
            return Ok(s.secrets.clone());
        }
        let pinned = matches!(s.validation, Validation::Pinned);
        let (account, secret) = agent_vault::rdp_secret(s.vault.as_deref(), session, pinned)
            .await
            .map_err(|e| RdpError::Secret(e.logged(session.session_id).to_string()))?;
        Ok(Arc::new(Released { account, secret }))
    }

    /// The password that LAPS keeps now for the account of `params`.
    async fn laps_password(&self, params: &RdpSessionParams) -> Result<SecretString, String> {
        let s = &self.0;
        let laps = s
            .laps
            .as_ref()
            .ok_or("[agent.rdp.laps] absent de la configuration de l'agent")?;
        let gateway = s.gateway.get().ok_or("pas de lien avec le core")?;
        let computer = params.target_name.as_deref().ok_or("cible sans nom DNS")?;
        let password = s.secrets.read(laps.reader())?;
        laps.password(gateway, &password, (computer, &params.account), |sealed| {
            ostena_platform::protected_secret::unprotect(sealed).map_err(|e| e.to_string())
        })
        .await
    }

    fn driver(
        &self,
        realms: Vec<Kdcs>,
        secrets: Arc<dyn SecretSource>,
    ) -> Result<RdpDriver, RdpError> {
        let s = &self.0;
        let identity_key = HmacKey::new(&s.identity_key).map_err(|_| RdpError::Internal)?;
        let policy = RdpPolicy {
            production: s.production,
            validation: s.validation.clone(),
            password_delegation: s.password_delegation,
            ntlm_fallback: s.ntlm_fallback,
            realms,
            identity_key,
            workstation: s.workstation.clone(),
            disconnected_sessions: s.disconnected_sessions,
        };
        let upstream = Upstreams {
            routes: Arc::clone(&s.upstream),
            gateway: Arc::clone(&s.gateway),
            secrets: Arc::clone(&s.secrets),
            realms: policy.realms.clone(),
            workstation: s.workstation.clone(),
        };
        Ok(RdpDriver::new(Arc::new(policy), secrets, s.names.clone())
            .with_license_files(s.licenses.clone())
            .with_upstream(Arc::new(upstream)))
    }

    /// Runs the browser session `session` on `channel`.
    pub(crate) async fn run(&self, session: Session, channel: Channel) -> Ended {
        let session_id = session.session_id;
        let params: RdpSessionParams = match session
            .rdp
            .clone()
            .map(serde_json::from_value::<RdpSessionParams>)
        {
            Some(Ok(p)) if p.validate().is_ok() => p,
            Some(Err(e)) => return refused(session_id, &RdpError::Params(e.to_string())),
            _ => {
                return refused(
                    session_id,
                    &RdpError::Params("paramètres RDP absents ou invalides".into()),
                );
            }
        };
        // While the grant is fresh: the vault refuses an expired one.
        let secrets = match self.secrets_of(&session, &params).await {
            Ok(secrets) => secrets,
            Err(e) => return refused(session_id, &e),
        };
        let resource = Uuid::from_bytes(session.grant.claims.resource.to_bytes()).to_string();
        let label = format!(
            "{}@{resource}",
            params.account.chars().take(64).collect::<String>()
        );
        let claim = Claim {
            protocol: ostena_session::Protocol::Rdp,
            subject: session.grant.claims.subject.to_bytes(),
            // The core cuts the stream of a revoked login session.
            login_session: session_id.to_bytes(),
            target: Arc::from(resource.as_str()),
        };
        let max = Duration::from_secs(session.max_session_secs.into());
        let mut managed = match self.0.sessions.open(claim, session_id.to_bytes(), max) {
            Ok(managed) => managed,
            Err(e) => {
                tracing::warn!(
                    event = "rdp.web_refused",
                    code = e.code(),
                    session = %session_id,
                    "limite des sessions de l'agent atteinte : {e}"
                );
                return ended(format!("limite atteinte ({})", e.code()));
            }
        };
        crate::web_ssh::supervise(&session, &managed);
        let Some(gateway) = self.0.gateway.get() else {
            managed.finish(EndReason::Error);
            return ended("pas de lien avec le core");
        };
        // The recording first (ADR-0023): without it, nothing reaches the
        // target nor the browser.
        // With the grace of the browser stream: both survive the loss of
        // the connection (ADR-0041, sections 8 and 9).
        let opened = open_recording(gateway, session_id, &params, self.0.grace).await;
        let (mut recorder, observer) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                managed.finish(EndReason::Error);
                return refused(session_id, &e);
            }
        };

        let (bridge_side, inbound, outbound) = pipe(channel);
        let (reader, writer) = tokio::io::split(bridge_side);
        let clipboard =
            ClipboardPolicy::new(session.grant.claims.rights, self.0.clipboard_max_size);
        let bridge = Bridge::new(reader, writer)
            .with_clipboard(clipboard)
            .with_gate(managed.gate());

        let mut reached = None;
        let outcome = self
            .session(
                gateway,
                &session,
                (params, label, observer, secrets),
                (bridge, clipboard),
                (&mut managed, &mut reached),
                &mut recorder.pump,
            )
            .await;
        inbound.abort();
        let to_browser = outbound.await.unwrap_or(0);
        let (reason, end) = match outcome {
            Ok((reason, end)) => (reason, end),
            Err(e) => {
                if matches!(e, RdpError::Recording(_)) {
                    tracing::warn!(
                        event = e.event(),
                        code = e.code(),
                        session = %session_id,
                        "{e} : session coupée"
                    );
                }
                (format!("{} : {e}", e.code()), EndReason::Error)
            }
        };
        // Before the session leaves the manager: a stop of the agent waits
        // for the recording before closing the link.
        recorder.end(session_id, end).await;
        managed.finish(end);
        Ended {
            reason,
            bytes_to_target: 0,
            bytes_from_target: to_browser,
            redirected_to: reached,
        }
    }

    /// Has the user of the portal sign in to Entra ID, for a target joined
    /// to it.
    async fn sign_in<R, W>(
        &self,
        browser: (&mut Bridge<R, W>, &Negotiated),
        params: &RdpSessionParams,
        session: Uuid,
    ) -> Result<EntraLogon, RdpError>
    where
        R: tokio::io::AsyncRead + Unpin + Send,
        W: tokio::io::AsyncWrite + Unpin + Send,
    {
        let signed = async {
            let entra = self.0.entra.as_ref().ok_or_else(|| {
                RdpError::Entra("[agent.rdp.entra] absent de la configuration de l'agent".into())
            })?;
            let target = params.target_name.as_deref();
            let target = target.ok_or_else(|| RdpError::Params("mode entra".into()))?;
            entra
                .sign_in(browser, (&params.account, target), session)
                .await
        };
        signed.await.inspect_err(
            |e| tracing::warn!(event = e.event(), code = e.code(), session = %session, "{e}"),
        )
    }

    /// Negotiates with the browser, connects to the target, then relays
    /// until the browser, the target or the manager ends the session.
    /// `reached`: the host of the farm the session is on, if redirected.
    async fn session<R, W>(
        &self,
        gateway: &Gateway,
        session: &Session,
        (params, label, observer, secrets): (
            RdpSessionParams,
            String,
            Box<dyn GraphicsObserver>,
            Arc<dyn SecretSource>,
        ),
        (mut bridge, clipboard): (Bridge<R, W>, ClipboardPolicy),
        (managed, reached): (&mut ostena_session::Session, &mut Option<String>),
        pump: &mut Pump,
    ) -> Result<(String, EndReason), RdpError>
    where
        R: tokio::io::AsyncRead + Unpin + Send,
        W: tokio::io::AsyncWrite + Unpin + Send,
    {
        let negotiated = bridge.negotiate().await?;
        let keyboard = bridge.keyboard_layout(&negotiated).await?;
        // The messages of a supervisor, then why the session ends.
        let (words, heard) = mpsc::channel(MAX_MESSAGES + 1);
        let mut entra = None;
        if params.mode == RdpMode::Entra {
            tokio::select! {
                logon = self.sign_in((&mut bridge, &negotiated), &params, session.session_id) => {
                    entra = Some(Arc::new(logon?));
                }
                reason = managed.follow(&words) => {
                    return Ok((format!("coupée ({})", reason.as_str()), reason));
                }
                lost = pump.lost() => return Err(lost),
            }
        }
        let driver = self.driver(self.realms(gateway).await, secrets)?;
        let (to_browser, relayed) = mpsc::channel(QUEUE);
        let (acks_tx, acks) = mpsc::channel(QUEUE);
        let (width, height) = (params.width, params.height);
        let (session_clipboard, bridge_clipboard) = clipboard_links(clipboard);
        let target = TargetParams {
            session: params,
            keyboard,
            label,
            graphics: Some(Graphics {
                decoder: negotiated.decoder,
                // AVC444 is not decoded by the portal yet (ADR-0019, 13b).
                avc444: false,
                link: BrowserLink {
                    to_browser,
                    acks,
                    clipboard: session_clipboard,
                    drives: None,
                },
                observer: Some(observer),
                clipboard,
                native: None,
            }),
            entra,
        };
        // A recording already refused by the core: nothing reaches the
        // target.
        if pump.task.is_finished()
            && let Err(e) = pump.wait().await
        {
            return Err(RdpError::Recording(e.clone()));
        }
        // Bounded by its delay; a recording lost meanwhile cuts the
        // session right after, once the connection can be closed cleanly.
        let connection = driver
            .connect(&session.target, target, self.0.connect_timeout)
            .await?;
        *reached = final_host(connection.report());
        let activity = managed.activity();
        connection.set_activity(activity.clone());
        // The inputs of the browser are the activity of the session.
        let (inputs, mut inputs_rx) = mpsc::channel::<Vec<u8>>(QUEUE);
        let towards_target = connection.inputs();
        let forward = tokio::spawn(async move {
            while let Some(frame) = inputs_rx.recv().await {
                activity.touch();
                if towards_target.send(frame).await.is_err() {
                    break;
                }
            }
        });
        let link = BridgeLink {
            inputs,
            relayed,
            acks: acks_tx,
            clipboard: bridge_clipboard,
        };
        let running = bridge.with_words(heard).run(link, width, height);
        tokio::pin!(running);
        let result = tokio::select! {
            end = &mut running => {
                let p99 = end.latency.percentile(99).unwrap_or(0);
                tracing::info!(
                    event = "rdp.web_ended",
                    session = %session.session_id,
                    cause = end.cause.as_str(),
                    close_reason = match end.cause {
                        BridgeCause::BrowserClosed(reason) => Some(reason),
                        _ => None,
                    },
                    relayed = end.relayed,
                    bytes_to_browser = end.bytes_to_browser,
                    latency_p99_us = p99,
                    latency_max_us = end.latency.percentile(100).unwrap_or(0),
                );
                match end.result {
                    Ok(()) => Ok(("fermée".to_owned(), EndReason::Closed)),
                    Err(e) => Err(e),
                }
            }
            reason = managed.follow(&words) => {
                let _ = tokio::time::timeout(CLOSE_GRACE, &mut running).await;
                Ok((format!("coupée ({})", reason.as_str()), reason))
            }
            lost = pump.lost() => Err(lost),
        };
        forward.abort();
        // Logs the Windows session off (ADR-0026) before the report.
        connection.close().await;
        result
    }
}

/// How long the browser may take to read why its session ends, before the
/// target is closed.
const CLOSE_GRACE: Duration = Duration::from_millis(300);

/// The end of a session of the native server (ADR-0028), for its report
/// and `rdp.native_session_closed`.
pub(crate) struct NativeEnded {
    /// The reason, as reported to the core.
    pub reason: String,
    /// Bytes written to the native client.
    pub bytes_to_client: u64,
    /// Inputs of the client forwarded to the target.
    pub inputs: u64,
    /// Added latency of the relay, p99, microseconds.
    pub latency_p99_us: u64,
    /// The member of the farm the session was redirected to (ADR-0042).
    pub redirected_to: Option<String>,
}

impl NativeEnded {
    fn refused(session: Uuid, e: &RdpError) -> Self {
        tracing::warn!(event = e.event(), code = e.code(), session = %session, "{e}");
        Self {
            reason: format!("{} : {e}", e.code()),
            bytes_to_client: 0,
            inputs: 0,
            latency_p99_us: 0,
            redirected_to: None,
        }
    }
}

/// The parameters of the core for a native session: the desktop of the
/// native client, which the grant of the direct door does not carry,
/// bounded to what the driver admits.
fn native_params(session: &Session, desktop: (u16, u16)) -> Result<RdpSessionParams, RdpError> {
    let mut params = session
        .rdp
        .clone()
        .map(serde_json::from_value::<RdpSessionParams>)
        .ok_or_else(|| RdpError::Params("paramètres RDP absents".into()))?
        .map_err(|e| RdpError::Params(e.to_string()))?;
    params.width = desktop.0.clamp(NATIVE_DESKTOP.0, NATIVE_DESKTOP.1);
    params.height = desktop.1.clamp(NATIVE_DESKTOP.0, NATIVE_DESKTOP.1);
    params.validate()?;
    Ok(params)
}

/// Bounds of a desktop the driver admits (ADR-0019).
const NATIVE_DESKTOP: (u16, u16) = (200, 8192);

impl WebRdp {
    /// Cuts the sessions bound to the portal session `login`; returns how
    /// many.
    pub(crate) fn revoke_login(&self, login: [u8; 16]) -> usize {
        self.0
            .sessions
            .cut_where(|s| s.claim.login_session == login, EndReason::Revoked)
    }

    /// Cuts every RDP session (revocations lost); returns how many.
    pub(crate) fn revoke_all(&self) -> usize {
        self.0.sessions.cut_where(
            |s| s.claim.protocol == ostena_session::Protocol::Rdp,
            EndReason::Revoked,
        )
    }

    /// Runs the session of a native client accepted on the direct door
    /// (ADR-0028): `session` is what the core answered for its grant. As
    /// for the portal: the manager of the sessions, the recording opened
    /// before the target is joined, the Windows session logged off at the
    /// end; the graphics of the target relayed as they came.
    pub(crate) async fn run_native(
        &self,
        session: &Session,
        accepted: ostena_rdp::server::accept::Accepted<Session>,
    ) -> NativeEnded {
        use ostena_rdp::server::relay::NativeClient;
        let session_id = session.session_id;
        let keyboard = KeyboardLayout::from_native(accepted.client.keyboard_layout);
        let mut client = match NativeClient::open(accepted.transport, &accepted.result).await {
            Ok(client) => client,
            Err(e) => return NativeEnded::refused(session_id, &e),
        };
        let params = match native_params(session, client.desktop()) {
            // The core gives no native grant for such a machine: only the
            // portal has the user sign in.
            Ok(params) if params.mode == RdpMode::Entra => {
                let e = RdpError::Entra("portail seulement".into());
                return NativeEnded::refused(session_id, &e);
            }
            Ok(params) => params,
            Err(e) => return NativeEnded::refused(session_id, &e),
        };
        let secrets = match self.secrets_of(session, &params).await {
            Ok(secrets) => secrets,
            Err(e) => return NativeEnded::refused(session_id, &e),
        };
        let resource = Uuid::from_bytes(session.grant.claims.resource.to_bytes()).to_string();
        let label = format!(
            "{}@{resource}",
            params.account.chars().take(64).collect::<String>()
        );
        // The channels the grant allows and the client joined (ADR-0028
        // section 4): the clipboard under the policy of the portal, the
        // drives filtered by the relay.
        let rights = session.grant.claims.rights;
        let channels = client.serve_channels(
            ClipboardPolicy::new(rights, self.0.clipboard_max_size),
            DrivePolicy::new(rights, session.grant.claims.max_file_bytes()),
            &label,
        );
        let claim = Claim {
            protocol: ostena_session::Protocol::Rdp,
            subject: session.grant.claims.subject.to_bytes(),
            // Cut when the core revokes the portal session of the grant.
            login_session: session.login_session.unwrap_or(session_id).to_bytes(),
            target: Arc::from(resource.as_str()),
        };
        let max = Duration::from_secs(session.max_session_secs.into());
        let mut managed = match self.0.sessions.open(claim, session_id.to_bytes(), max) {
            Ok(managed) => managed,
            Err(e) => {
                tracing::warn!(
                    event = "rdp.native_refused",
                    code = e.code(),
                    session = %session_id,
                    "limite des sessions de l'agent atteinte : {e}"
                );
                return NativeEnded {
                    reason: format!("limite atteinte ({})", e.code()),
                    bytes_to_client: 0,
                    inputs: 0,
                    latency_p99_us: 0,
                    redirected_to: None,
                };
            }
        };
        let Some(gateway) = self.0.gateway.get() else {
            managed.finish(EndReason::Error);
            return NativeEnded::refused(session_id, &RdpError::Unreachable("core".into()));
        };
        let opened = open_recording(gateway, session_id, &params, self.0.grace).await;
        let (mut recorder, observer) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                managed.finish(EndReason::Error);
                return NativeEnded::refused(session_id, &e);
            }
        };
        let mut reached = None;
        let outcome = self
            .native_session(
                gateway,
                session,
                (params, keyboard, label, observer, secrets),
                (client, channels),
                (&mut managed, &mut reached),
                &mut recorder.pump,
            )
            .await;
        let (mut ended, end) = match outcome {
            Ok(pair) => pair,
            Err(e) => (NativeEnded::refused(session_id, &e), EndReason::Error),
        };
        ended.redirected_to = reached;
        recorder.end(session_id, end).await;
        managed.finish(end);
        ended
    }

    /// Joins the target with the graphics the native client takes, then
    /// relays until the client, the target or the manager ends the session.
    /// `reached`: as for the portal.
    async fn native_session(
        &self,
        gateway: &Gateway,
        session: &Session,
        (params, keyboard, label, observer, secrets): (
            RdpSessionParams,
            KeyboardLayout,
            String,
            Box<dyn GraphicsObserver>,
            Arc<dyn SecretSource>,
        ),
        (client, (serve_clipboard, serve_drives)): (
            ostena_rdp::server::relay::NativeClient,
            (bool, bool),
        ),
        (managed, reached): (&mut ostena_session::Session, &mut Option<String>),
        pump: &mut Pump,
    ) -> Result<(NativeEnded, EndReason), RdpError> {
        use ostena_rdp::server::relay::{RelayCause, RelayLink};
        let (decoder, avc444, native) = client.graphics()?;
        let rights = session.grant.claims.rights;
        let ChannelLinks {
            session_clipboard,
            relay_clipboard,
            session_drives,
            relay_drives,
        } = ChannelLinks::new(serve_clipboard, serve_drives);
        let driver = self.driver(self.realms(gateway).await, secrets)?;
        let (to_client, relayed) = mpsc::channel(QUEUE);
        let (acks_tx, acks) = mpsc::channel(QUEUE);
        let target = TargetParams {
            session: params,
            keyboard,
            label,
            graphics: Some(Graphics {
                decoder,
                avc444,
                link: BrowserLink {
                    to_browser: to_client,
                    acks,
                    clipboard: session_clipboard,
                    drives: session_drives,
                },
                observer: Some(observer),
                clipboard: ClipboardPolicy::new(rights, self.0.clipboard_max_size),
                native: Some(native),
            }),
            entra: None,
        };
        if pump.task.is_finished()
            && let Err(e) = pump.wait().await
        {
            return Err(RdpError::Recording(e.clone()));
        }
        let connection = driver
            .connect(&session.target, target, self.0.connect_timeout)
            .await?;
        *reached = final_host(connection.report());
        let activity = managed.activity();
        connection.set_activity(activity.clone());
        let (inputs, mut inputs_rx) = mpsc::channel::<Vec<u8>>(QUEUE);
        let towards_target = connection.inputs();
        let forward = tokio::spawn(async move {
            while let Some(frame) = inputs_rx.recv().await {
                activity.touch();
                if towards_target.send(frame).await.is_err() {
                    break;
                }
            }
        });
        let link = RelayLink {
            relayed,
            acks: acks_tx,
            inputs,
            clipboard: relay_clipboard,
            drives: relay_drives,
        };
        let result = tokio::select! {
            end = client.relay(link) => {
                let ended = NativeEnded {
                    reason: match (&end.error, &end.cause) {
                        (Some(e), _) => format!("{} : {e}", e.code()),
                        (None, RelayCause::ClientClosed) => "fermée par le client".to_owned(),
                        (None, RelayCause::SessionEnded) => "fermée par la cible".to_owned(),
                    },
                    bytes_to_client: end.bytes_to_client,
                    inputs: end.inputs,
                    latency_p99_us: end.latency_p99_us,
                    redirected_to: None,
                };
                let reason = if end.error.is_some() { EndReason::Error } else { EndReason::Closed };
                Ok((ended, reason))
            }
            reason = managed.ended() => Ok((
                NativeEnded {
                    reason: format!("coupée ({})", reason.as_str()),
                    bytes_to_client: 0,
                    inputs: 0,
                    latency_p99_us: 0,
                    redirected_to: None,
                },
                reason,
            )),
            lost = pump.lost() => Err(lost),
        };
        forward.abort();
        // Logs the Windows session off (ADR-0026) before the report.
        connection.close().await;
        result
    }
}

/// The channel links of a native session, between the session loop and
/// the relay, for the channels served.
struct ChannelLinks {
    session_clipboard: Option<ClipboardLink>,
    relay_clipboard: Option<ostena_rdp::server::relay::NativeClipLink>,
    session_drives: Option<DriveLink>,
    relay_drives: Option<ostena_rdp::server::relay::NativeDriveLink>,
}

impl ChannelLinks {
    fn new(clipboard: bool, drives: bool) -> Self {
        use ostena_rdp::server::relay::{NativeClipLink, NativeDriveLink};
        let mut links = Self {
            session_clipboard: None,
            relay_clipboard: None,
            session_drives: None,
            relay_drives: None,
        };
        if clipboard {
            let (to_browser, from_target) = mpsc::channel(CLIPBOARD_QUEUE);
            let (to_target, from_browser) = mpsc::channel(CLIPBOARD_QUEUE);
            links.session_clipboard = Some(ClipboardLink {
                to_browser,
                from_browser,
            });
            links.relay_clipboard = Some(NativeClipLink {
                to_target,
                from_target,
            });
        }
        if drives {
            let (to_client, from_target) = mpsc::channel(QUEUE);
            let (to_target, from_client) = mpsc::channel(QUEUE);
            links.session_drives = Some(DriveLink {
                to_client,
                from_client,
            });
            links.relay_drives = Some(NativeDriveLink {
                to_target,
                from_target,
            });
        }
        links
    }
}

/// Opens the recording stream of `session_id` and starts its recording:
/// the handle and the pump, and the observer for the graphics pipeline. A
/// lost connection to the core is survived for `grace`
/// ([`crate::native_grace`]).
async fn open_recording(
    gateway: &Gateway,
    session_id: Uuid,
    params: &RdpSessionParams,
    grace: Duration,
) -> Result<(SessionRecording, Box<dyn GraphicsObserver>), RdpError> {
    let channel = gateway
        .open_recording(session_id)
        .await
        .map_err(|e| RdpError::Recording(format!("flux refusé ({}) : {e}", e.code())))?;
    let started_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let (handle, observer, feed) = Recording::start(rdp_recording::Options {
        session: session_id.to_bytes(),
        started_ms,
        width: params.width,
        height: params.height,
        budget: rdp_recording::BUDGET,
        freeze: rdp_recording::FREEZE,
    });
    let pump = Pump::start(
        feed,
        channel,
        crate::native_grace::pump(gateway, session_id, grace),
    );
    Ok((SessionRecording { handle, pump }, observer))
}

fn refused(session: Uuid, e: &RdpError) -> Ended {
    tracing::warn!(
        event = e.event(),
        code = e.code(),
        session = %session,
        "{e}"
    );
    ended(format!("{} : {e}", e.code()))
}

#[cfg(test)]
mod tests {
    use ostena_common::api::portal::RdpMode as CoreMode;
    use ostena_rdp::driver::{RdpMode, RdpSessionParams};
    use ostena_tunnel::control::{
        MAX_FARM_MEMBERS, MAX_LOAD_BALANCE_INFO, RdpFarmMemberParams, RdpFarmParams,
        RdpTargetParams,
    };

    /// Every end of a session has its reason in the recording; an idle
    /// session is written as expired, as for SSH.
    #[test]
    fn every_end_is_written_in_the_recording() {
        use ostena_rdp::recording::EndReason as Recorded;
        use ostena_session::EndReason;
        for (end, recorded) in [
            (EndReason::Closed, Recorded::Closed),
            (EndReason::Revoked, Recorded::Revoked),
            (EndReason::Expired, Recorded::Expired),
            (EndReason::Idle, Recorded::Expired),
            (EndReason::Shutdown, Recorded::Shutdown),
            (EndReason::Error, Recorded::Error),
        ] {
            assert_eq!(super::recorded_end(end), recorded);
        }
    }

    /// What the core sends (its own form, without the driver) is what the
    /// driver reads, field for field.
    #[test]
    fn the_parameters_of_the_core_are_those_of_the_driver() {
        for (mode, expected) in [
            (CoreMode::Delegation, RdpMode::Delegation),
            (CoreMode::RestrictedAdmin, RdpMode::RestrictedAdmin),
            (CoreMode::Entra, RdpMode::Entra),
        ] {
            // A machine joined to Entra ID: the name of a person, and a
            // target that ends its sessions itself.
            let entra = mode == CoreMode::Entra;
            let core = RdpTargetParams {
                account: if entra {
                    "adm@corp.example".into()
                } else {
                    r"CORP\adm".into()
                },
                target_name: Some("win01.corp.example".into()),
                certificate_sha256: Some("ab".repeat(32)),
                mode,
                width: 1280,
                height: 720,
                farm: None,
                laps: false,
                remote_app: None,
                target_ends_sessions: entra,
            };
            let read: RdpSessionParams = serde_json::from_value(core.to_value()).unwrap();
            read.validate().unwrap();
            assert_eq!(read.account, core.account);
            assert_eq!(read.target_name, core.target_name);
            assert_eq!(read.certificate_sha256, core.certificate_sha256);
            assert_eq!(read.mode, expected);
            assert_eq!((read.width, read.height), (1280, 720));
            assert!(read.profile.is_none());
            assert_eq!(read.farm, None);
        }
        // Without the optional fields (PKI, target known by its address).
        let core = RdpTargetParams {
            account: "adm".into(),
            target_name: None,
            certificate_sha256: None,
            mode: CoreMode::RestrictedAdmin,
            width: 200,
            height: 8192,
            farm: None,
            laps: false,
            remote_app: None,
            target_ends_sessions: false,
        };
        let read: RdpSessionParams = serde_json::from_value(core.to_value()).unwrap();
        read.validate().unwrap();
        // With the largest farm (ADR-0042): the same names, fingerprints
        // and load balancing information, all of them kept, within the
        // bound of the tunnel.
        let core = RdpTargetParams {
            farm: Some(RdpFarmParams {
                members: (0..MAX_FARM_MEMBERS)
                    .map(|n| RdpFarmMemberParams {
                        name: format!("rdsh{n}.corp.example"),
                        certificate_sha256: (n % 2 == 0).then(|| format!("{n:064x}")),
                    })
                    .collect(),
                load_balance_info: Some("x".repeat(MAX_LOAD_BALANCE_INFO)),
            }),
            ..core
        };
        let read: RdpSessionParams = serde_json::from_value(core.to_value()).unwrap();
        read.validate().unwrap();
        let (sent, read) = (core.farm.unwrap(), read.farm.unwrap());
        assert_eq!(MAX_FARM_MEMBERS, ostena_rdp::farm::MAX_MEMBERS);
        assert_eq!(read.load_balance_info, sent.load_balance_info);
        assert_eq!(read.members.len(), sent.members.len());
        for (read, sent) in read.members.iter().zip(&sent.members) {
            assert_eq!(read.name, sent.name);
            assert_eq!(read.certificate_sha256, sent.certificate_sha256);
        }
    }
}
