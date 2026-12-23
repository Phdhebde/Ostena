//! The RD Gateway of the Windows agent ([MS-TSGU], ADR-0028, door 3): the
//! administrator's own client (`mstsc`, Windows App) reaches the agent
//! with the grant of a `.rdp` file of the portal as PAA cookie
//! (`gatewayaccesstoken`), or as HTTP Basic password with `basic = true`.
//!
//! - **Listener certificate.** The one of the native listeners
//!   ([`crate::listener_cert`]), for the TLS of the gateway and for the TLS
//!   of the inner connection alike; before the first certificate, a
//!   connection is closed at once.
//! - **Bounds.** At most `max_unauthenticated` connections (and
//!   `max_unauthenticated_per_source` from one address) between the TCP
//!   accept and the verified grant; the TLS must end within
//!   `login_grace_secs`, then the tunnel up to the open channel too
//!   ([`ostena_tsgu::serve`]); at most `max_parked` connections of the HTTP
//!   transport wait for their other half.
//! - **Grant.** Verified as on every door: here, jti consumed in the
//!   journal, then by the core through the tunnel; the answer must name
//!   RDP, a portal session and the binding of the grant to it and to the
//!   account. A session opened by the core and refused here, or whose
//!   tunnel ends without a channel, is reported closed at once.
//! - **Notice.** The information notice pushed by the core
//!   (`[core.notice]`) goes to the client as the consent message of the
//!   tunnel, before the channel: `mstsc` shows it and waits for the user
//!   ([`ostena_tsgu::serve::CONSENT_GRACE`]). A portal session revoked
//!   meanwhile opens no channel.
//! - **Channel.** Its resource must be the target of the grant or a name of
//!   the gateway ([`ostena_tsgu::resource_allowed`]); the connection goes,
//!   in memory, to the native RDP server of the agent (TLS alone, the grant
//!   being already verified), never to the host the client names.
//! - **Events.** Those of [`ostena_tsgu::serve`] (`tsg.*`), then
//!   `rdp.native_session_opened` with `door = "gateway"` and
//!   `rdp.native_session_closed`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ostena_common::config::agent::AgentRdGatewayConfig;
use ostena_common::secret::SecretString;
use ostena_grant::{Binding, FileReplayStore, Rights};
use ostena_tsgu::TsgError;
use ostena_tsgu::http::HttpPolicy;
use ostena_tsgu::packet::{ChannelCreate, redirect};
use ostena_tsgu::serve::{Authorization, Backend, BoxFuture, Pairing, Served, Settings, serve};
use ostena_tsgu::tunnel::Credential;
use ostena_tunnel::Uuid;
use ostena_tunnel::gateway::{Gateway, Session};
use tokio::io::DuplexStream;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::server::TlsStream;

/// `AGT-E018`: the RD Gateway cannot be used (as the native RDP server).
pub(crate) const GATEWAY_UNUSABLE: &str = "AGT-E018";
/// Buffer of the in-memory connection between a channel and the native
/// RDP server, each way: four data packets of the gateway.
pub(crate) const INNER_BUFFER: usize = 4 * ostena_tsgu::serve::READ_CHUNK;

/// The settings of the gateway from `[agent.rd_gateway]`.
pub(crate) fn settings(config: &AgentRdGatewayConfig) -> Settings {
    Settings {
        policy: HttpPolicy {
            websocket: config.websocket,
            basic: config.basic,
        },
        login_grace: Duration::from_secs(config.login_grace_secs),
        max_parked: config.max_parked as usize,
    }
}

/// The redirection flags announced to the client for `rights`: printers,
/// ports and Plug and Play devices never, the clipboard and the drives as
/// the grant allows them. Advisory: the native server applies the rights.
pub(crate) fn redirect_flags(rights: Rights) -> u32 {
    let mut flags = redirect::DISABLE_PRINTER | redirect::DISABLE_PORT | redirect::DISABLE_PNP;
    if !rights.contains(Rights::CLIPBOARD_TO_TARGET)
        && !rights.contains(Rights::CLIPBOARD_FROM_TARGET)
    {
        flags |= redirect::DISABLE_CLIPBOARD;
    }
    if !rights.contains(Rights::DRIVE_REDIRECTION) {
        flags |= redirect::DISABLE_DRIVE;
    }
    if flags
        == redirect::DISABLE_PRINTER
            | redirect::DISABLE_PORT
            | redirect::DISABLE_PNP
            | redirect::DISABLE_CLIPBOARD
            | redirect::DISABLE_DRIVE
    {
        redirect::DISABLE_ALL
    } else {
        flags
    }
}

/// What the gateway knows of a session the core opened for a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Admitted {
    /// Label of the session in the events: its identifier.
    pub(crate) label: String,
    /// Rights of the grant.
    pub(crate) rights: Rights,
    /// Account on the target.
    pub(crate) account: String,
    /// DNS name of the target in the inventory, if any.
    pub(crate) target_name: Option<String>,
    /// The portal session of the grant.
    pub(crate) login_session: Uuid,
}

/// The verification of a grant by the core, and the report of a session
/// that ends without a channel.
pub(crate) trait Core: Send + Sync + 'static {
    /// What the core opened.
    type Opened: Send + 'static;

    /// Verifies `grant` and opens its session.
    fn open<'a>(
        &'a self,
        grant: &'a SecretString,
    ) -> BoxFuture<'a, Result<(Self::Opened, Admitted), TsgError>>;

    /// Reports `opened` closed for `reason` (no channel, or refused here).
    fn closed(&self, opened: &Self::Opened, reason: String) -> BoxFuture<'static, ()>;
}

/// What a channel hands to the native server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Channel {
    /// The verified session.
    pub(crate) admitted: Admitted,
    /// The resource the client asked for (the target of the grant or a
    /// name of the gateway).
    pub(crate) resource: String,
    /// The name of the workstation, as the client gave it.
    pub(crate) client_name: String,
    /// The address of the client.
    pub(crate) peer: SocketAddr,
}

/// The native RDP server behind the gateway.
pub(crate) trait Inner<O>: Send + Sync + 'static {
    /// Accepts the inner connection of `channel` on `stream` and runs its
    /// session to its end, then reports it closed.
    fn run(&self, opened: O, channel: Channel, stream: DuplexStream) -> BoxFuture<'static, ()>;
}

/// A verified tunnel: reported closed if it ends before its channel.
pub(crate) struct Tunnel<C: Core> {
    core: Arc<C>,
    opened: Option<C::Opened>,
    admitted: Admitted,
    peer: SocketAddr,
    /// The portal sessions revoked since before the grant was verified:
    /// the session is not yet in the manager that cuts it.
    revocations: broadcast::Receiver<Uuid>,
}

impl<C: Core> Tunnel<C> {
    /// Whether the portal session of the grant was revoked while the
    /// client had no channel yet (or revocations were lost).
    fn revoked(&mut self) -> bool {
        loop {
            match self.revocations.try_recv() {
                Ok(login) if login != self.admitted.login_session => {}
                Ok(_) | Err(broadcast::error::TryRecvError::Lagged(_)) => return true,
                Err(
                    broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed,
                ) => return false,
            }
        }
    }
}

impl<C: Core> Drop for Tunnel<C> {
    fn drop(&mut self) {
        if let Some(opened) = self.opened.take() {
            let report = self
                .core
                .closed(&opened, "TSG-E005 : aucun canal ouvert".into());
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(report);
            }
        }
    }
}

/// The bounds of the connections not yet authenticated.
#[derive(Debug)]
pub(crate) struct Admission {
    max: usize,
    per_source: usize,
    open: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

/// A connection admitted, released when dropped (or once authenticated).
#[derive(Debug)]
pub(crate) struct Slot {
    admission: Arc<Admission>,
    source: IpAddr,
}

impl Admission {
    pub(crate) fn new(max: usize, per_source: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            per_source,
            open: Mutex::new((0, HashMap::new())),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (usize, HashMap<IpAddr, usize>)> {
        self.open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A slot for `source`, `None` beyond a bound.
    pub(crate) fn admit(self: &Arc<Self>, source: IpAddr) -> Option<Slot> {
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
            admission: self.clone(),
            source,
        })
    }

    /// Connections held.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.lock().0
    }
}

impl Drop for Slot {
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

/// What the gateway follows of the core.
pub(crate) struct CoreSide {
    /// The information notice (`[core.notice]`).
    pub(crate) notice: watch::Receiver<Option<Arc<str>>>,
    /// The portal sessions revoked.
    pub(crate) revocations: broadcast::Receiver<Uuid>,
}

/// What the connections of the gateway share.
pub(crate) struct RdGateway<C: Core, I> {
    core: Arc<C>,
    inner: I,
    names: Vec<String>,
    core_side: CoreSide,
    settings: Settings,
    admission: Arc<Admission>,
    pairing: Pairing<TlsStream<TcpStream>>,
}

/// The backend of one connection: the shared gateway, and the slot of the
/// connection, released once its grant is verified.
struct Connection<'a, C: Core, I> {
    gateway: &'a RdGateway<C, I>,
    slot: Mutex<Option<Slot>>,
}

impl<C: Core, I: Inner<C::Opened>> Backend for Connection<'_, C, I> {
    type Authorized = Tunnel<C>;
    type Inner = DuplexStream;

    fn authorize(
        &self,
        credential: Credential,
        peer: SocketAddr,
    ) -> BoxFuture<'_, Result<Authorization<Tunnel<C>>, TsgError>> {
        Box::pin(async move {
            let revocations = self.gateway.core_side.revocations.resubscribe();
            let (opened, admitted) = self.gateway.core.open(&credential.grant).await?;
            drop(credential);
            // Authenticated: no longer within the bounds of the others.
            if let Ok(mut slot) = self.slot.lock() {
                slot.take();
            }
            Ok(Authorization {
                redirect: redirect_flags(admitted.rights),
                label: admitted.label.clone(),
                notice: self.gateway.core_side.notice.borrow().clone(),
                authorized: Tunnel {
                    core: self.gateway.core.clone(),
                    opened: Some(opened),
                    admitted,
                    peer,
                    revocations,
                },
            })
        })
    }

    fn open_channel<'a>(
        &'a self,
        mut tunnel: Tunnel<C>,
        client_name: &'a str,
        channel: &'a ChannelCreate,
    ) -> BoxFuture<'a, Result<DuplexStream, TsgError>> {
        Box::pin(async move {
            ostena_tsgu::resource_allowed(
                channel,
                tunnel.admitted.target_name.as_deref().unwrap_or_default(),
                &self.gateway.names,
            )?;
            if tunnel.revoked() {
                return Err(TsgError::Resource("session du portail révoquée".into()));
            }
            let opened = tunnel
                .opened
                .take()
                .ok_or_else(|| TsgError::Resource("tunnel sans session".into()))?;
            let (ours, theirs) = tokio::io::duplex(INNER_BUFFER);
            let handed = Channel {
                admitted: tunnel.admitted.clone(),
                resource: channel.resources.first().cloned().unwrap_or_default(),
                client_name: client_name.to_owned(),
                peer: tunnel.peer,
            };
            tokio::spawn(self.gateway.inner.run(opened, handed, theirs));
            Ok(ours)
        })
    }
}

impl<C: Core, I: Inner<C::Opened>> RdGateway<C, I> {
    pub(crate) fn new(
        core: Arc<C>,
        inner: I,
        core_side: CoreSide,
        config: &AgentRdGatewayConfig,
        admission: Arc<Admission>,
    ) -> Self {
        Self {
            core,
            inner,
            names: config.names.clone(),
            core_side,
            settings: settings(config),
            admission,
            pairing: Pairing::new(),
        }
    }

    /// Accepts the connections of `listener`, in TLS with the configuration
    /// `tls` gives (none before the first listener certificate).
    pub(crate) async fn serve(
        self: Arc<Self>,
        listener: TcpListener,
        tls: Arc<dyn Fn() -> Option<Arc<ServerConfig>> + Send + Sync>,
    ) {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(event = "tsg.accept_failed", "{e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Some(config) = tls() else {
                tracing::warn!(
                    event = "tsg.tunnel_refused",
                    code = GATEWAY_UNUSABLE,
                    peer = %peer,
                    "connexion fermée : pas encore de certificat d'écoute émis par le core"
                );
                continue;
            };
            let Some(slot) = self.admission.admit(peer.ip()) else {
                tracing::warn!(
                    event = "tsg.connection_limited",
                    code = "TSG-E006",
                    peer = %peer,
                    "trop de connexions non authentifiées"
                );
                continue;
            };
            let this = self.clone();
            tokio::spawn(async move {
                let _ = tcp.set_nodelay(true);
                let handshake = TlsAcceptor::from(config).accept(tcp);
                let io = match tokio::time::timeout(this.settings.login_grace, handshake).await {
                    Ok(Ok(io)) => io,
                    Ok(Err(e)) => {
                        tracing::warn!(event = "tsg.tunnel_refused", code = "TSG-E001", peer = %peer, "TLS : {e}");
                        return;
                    }
                    Err(_) => {
                        tracing::warn!(event = "tsg.tunnel_refused", code = "TSG-E006", peer = %peer, "délai du TLS dépassé");
                        return;
                    }
                };
                this.connection(io, peer, slot).await;
            });
        }
    }

    /// Serves one connection in TLS; the refusals are logged by
    /// [`serve`].
    pub(crate) async fn connection(&self, io: TlsStream<TcpStream>, peer: SocketAddr, slot: Slot) {
        let backend = Connection {
            gateway: self,
            slot: Mutex::new(Some(slot)),
        };
        match serve(io, peer, &self.settings, &backend, &self.pairing).await {
            Ok(Served::Closed(summary)) => tracing::debug!(
                event = "tsg.served",
                session = %summary.label,
                reason = summary.reason,
            ),
            Ok(Served::Parked) | Err(_) => {}
        }
    }
}

/// The verification by the core, through the tunnel.
#[cfg_attr(
    not(all(windows, feature = "rdp")),
    allow(
        dead_code,
        reason = "used by the Windows agent; the rest is tested on Linux"
    )
)]
pub(crate) struct GatewayCore {
    pub(crate) gateway: Arc<OnceLock<Gateway>>,
    pub(crate) journal: Arc<FileReplayStore>,
}

fn grant_refused(code: impl Into<String>, why: impl Into<String>) -> TsgError {
    TsgError::Grant {
        code: code.into(),
        why: why.into(),
    }
}

/// The RDP part of the parameters the core sends, as far as the gateway
/// reads it (the driver checks the whole).
#[derive(serde::Deserialize)]
#[cfg_attr(
    not(all(windows, feature = "rdp")),
    allow(
        dead_code,
        reason = "used by the Windows agent; the rest is tested on Linux"
    )
)]
struct RdpTarget {
    account: String,
    #[serde(default)]
    target_name: Option<String>,
}

/// What the core answered must be an RDP session bound to the portal
/// session it names and to the account of its parameters.
#[cfg_attr(
    not(all(windows, feature = "rdp")),
    allow(
        dead_code,
        reason = "used by the Windows agent; the rest is tested on Linux"
    )
)]
fn check_session(session: &Session) -> Result<Admitted, TsgError> {
    let mismatch = |what: &str| grant_refused("TUN-E010", format!("{what} ne correspond pas"));
    if session.grant.claims.protocol != ostena_grant::Protocol::Rdp {
        return Err(mismatch("protocole"));
    }
    let portal = session
        .login_session
        .ok_or_else(|| mismatch("session du portail"))?;
    let target: RdpTarget = session
        .rdp
        .clone()
        .map(serde_json::from_value)
        .and_then(Result::ok)
        .ok_or_else(|| mismatch("paramètres RDP"))?;
    check_binding(
        session.grant.claims.binding,
        portal.to_bytes(),
        &target.account,
    )?;
    Ok(Admitted {
        label: session.session_id.to_string(),
        rights: session.grant.claims.rights,
        account: target.account,
        target_name: target.target_name,
        login_session: portal,
    })
}

fn check_binding(binding: Binding, portal: [u8; 16], account: &str) -> Result<(), TsgError> {
    if binding == Binding::of(portal, account) {
        Ok(())
    } else {
        Err(grant_refused(
            "TUN-E010",
            "liaison du grant ne correspond pas",
        ))
    }
}

impl Core for GatewayCore {
    type Opened = Session;

    fn open<'a>(
        &'a self,
        grant: &'a SecretString,
    ) -> BoxFuture<'a, Result<(Session, Admitted), TsgError>> {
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
            match check_session(&session) {
                Ok(admitted) => Ok((session, admitted)),
                Err(e) => {
                    gateway
                        .report_closed(session.session_id, format!("{} : {e}", e.code()), 0, 0)
                        .await;
                    Err(e)
                }
            }
        })
    }

    fn closed(&self, opened: &Session, reason: String) -> BoxFuture<'static, ()> {
        let gateway = self.gateway.clone();
        let session_id = opened.session_id;
        Box::pin(async move {
            if let Some(gateway) = gateway.get() {
                gateway.report_closed(session_id, reason, 0, 0).await;
            }
        })
    }
}

/// The native RDP server behind the gateway (Windows agent).
#[cfg(all(windows, feature = "rdp"))]
pub(crate) mod native {
    use std::sync::{Arc, OnceLock};

    use ostena_rdp::server::accept::{ListenerSettings, accept_inner};
    use ostena_rdp::server::login;
    use ostena_rdp::transport::Transport;
    use ostena_tsgu::serve::BoxFuture;
    use ostena_tunnel::gateway::{Gateway, Session};
    use tokio::io::DuplexStream;
    use tokio::sync::watch;

    use std::time::Duration;

    use ostena_common::config::AgentConfig;
    use ostena_crypto::tls::native::NativeVersions;
    use ostena_grant::FileReplayStore;
    use tokio::task::JoinHandle;

    use super::{Admission, Channel, CoreSide, GATEWAY_UNUSABLE, GatewayCore, Inner, RdGateway};
    use crate::listener_cert::Certified;
    use crate::web_rdp::WebRdp;

    /// The running gateway: its tasks, aborted when dropped.
    pub(crate) struct RunningGateway {
        tasks: Vec<JoinHandle<()>>,
    }

    impl Drop for RunningGateway {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    /// Starts the RD Gateway when `[agent.rd_gateway]` is configured; its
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
    ) -> Result<Option<RunningGateway>, String> {
        let Some(config) = &agent.rd_gateway else {
            return Ok(None);
        };
        let failed = |e: String| format!("[{GATEWAY_UNUSABLE}] {e}");
        let rdp = rdp.ok_or_else(|| failed("[agent.rd_gateway] demande [agent.rdp]".into()))?;
        let core = gateway
            .get()
            .ok_or_else(|| failed("[agent.rd_gateway] demande le lien avec le core".into()))?;
        let certified = certified
            .ok_or_else(|| failed("[agent.rd_gateway] sans certificat d'écoute suivi".into()))?;
        let bound = crate::native_rdp::bind(&config.listen)
            .await
            .map_err(failed)?;
        let versions = if config.tls12_clients {
            NativeVersions::Tls13AndTls12
        } else {
            NativeVersions::Tls13
        };
        let (settings_tx, settings) = watch::channel(None);
        let mut tasks = vec![
            crate::native_rdp::follow_certificate(
                certified,
                (versions, Duration::from_secs(config.login_grace_secs)),
                settings_tx,
            ),
            tokio::spawn(crate::native_rdp::follow_revocations(
                core.subscribe_login_revocations(),
                rdp.clone(),
            )),
        ];
        let core_side = CoreSide {
            notice: core.state().subscribe_notice(),
            revocations: core.subscribe_login_revocations(),
        };
        let served = Arc::new(RdGateway::new(
            Arc::new(GatewayCore {
                gateway: gateway.clone(),
                journal,
            }),
            NativeInner {
                settings: settings.clone(),
                rdp: rdp.clone(),
                gateway,
            },
            core_side,
            config,
            Admission::new(
                config.max_unauthenticated as usize,
                config.max_unauthenticated_per_source as usize,
            ),
        ));
        let tls: Arc<dyn Fn() -> Option<Arc<tokio_rustls::rustls::ServerConfig>> + Send + Sync> =
            Arc::new(move || settings.borrow().as_ref().map(|s| s.tls.clone()));
        let mut listen = Vec::with_capacity(bound.len());
        for socket in bound {
            if let Ok(addr) = socket.local_addr() {
                listen.push(addr);
            }
            tasks.push(tokio::spawn(served.clone().serve(socket, tls.clone())));
        }
        tracing::info!(
            event = "agent.rd_gateway_started",
            listen = ?listen,
            names = ?config.names,
            websocket = config.websocket,
            basic = config.basic,
            "RD Gateway à l'écoute"
        );
        Ok(Some(RunningGateway { tasks }))
    }

    /// The sessions of the channels, on the driver of the portal.
    pub(crate) struct NativeInner {
        pub(crate) settings: watch::Receiver<Option<Arc<ListenerSettings>>>,
        pub(crate) rdp: WebRdp,
        pub(crate) gateway: Arc<OnceLock<Gateway>>,
    }

    impl Inner<Session> for NativeInner {
        fn run(
            &self,
            session: Session,
            channel: Channel,
            stream: DuplexStream,
        ) -> BoxFuture<'static, ()> {
            let settings = self.settings.borrow().clone();
            let rdp = self.rdp.clone();
            let gateway = self.gateway.clone();
            Box::pin(async move {
                let session_id = session.session_id;
                let refused = |reason: String| {
                    let gateway = gateway.clone();
                    async move {
                        tracing::warn!(
                            event = "rdp.native_refused",
                            session = %session_id,
                            door = "gateway",
                            peer = %channel.peer,
                            "{reason}"
                        );
                        if let Some(gateway) = gateway.get() {
                            gateway.report_closed(session_id, reason, 0, 0).await;
                        }
                    }
                };
                let Some(settings) = settings else {
                    refused(format!("[{GATEWAY_UNUSABLE}] pas de certificat d'écoute")).await;
                    return;
                };
                let login = match login::parse(
                    &format!("{}#{}", channel.admitted.account, channel.resource),
                    None,
                ) {
                    Ok(login) => login,
                    Err(e) => {
                        refused(format!("{} : {e}", e.code())).await;
                        return;
                    }
                };
                let rights = channel.admitted.rights;
                let transport = Transport::memory(stream, channel.peer);
                let accepted =
                    match accept_inner(transport, &settings, login, session, rights).await {
                        Ok(accepted) => accepted,
                        Err(e) => {
                            refused(format!("{} : {e}", e.code())).await;
                            return;
                        }
                    };
                Box::pin(crate::native_rdp::run_session(
                    &rdp, &gateway, accepted, "gateway",
                ))
                .await;
            })
        }
    }
}

#[cfg(test)]
mod tests;
