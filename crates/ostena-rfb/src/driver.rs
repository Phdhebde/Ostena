//! The VNC [`Driver`] of the session manager (ADR-0018, ADR-0029).
//!
//! The core sends, for each session, how the target is joined
//! ([`TargetParams`]): VeNCrypt X.509 and its trust (pin or PKI), or the
//! legacy security types declared for the target in the inventory, and
//! the credentials to play. The agent adds its own policy ([`VncPolicy`]):
//! the mode and the bounds of the screen.
//!
//! Only a [`PinnedTarget`] can be dialled: its addresses passed the scope
//! control (anti-SSRF by type). They are tried in order within the delay.
//!
//! Events: `vnc.target_connected` (version, security, size),
//! `vnc.legacy_security` (warning at every session that uses a legacy
//! security type: None, VNC Authentication, ARD, Plain),
//! `vnc.target_refused` (the code and reason of a failed connection).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ostena_crypto::tls::target::TargetTrust;
use ostena_scope::PinnedTarget;
use ostena_session::{Driver, DriverConnection, Protocol};
use tokio::net::TcpStream;
use tokio_rustls::rustls::pki_types::ServerName;

use crate::RfbError;
use crate::framebuffer::Limits;
use crate::handshake::{Credentials, HandshakeConfig, Legacy, handshake};
use crate::session::Session;

/// The policy of the agent for the VNC sessions.
#[derive(Debug, Clone, Copy)]
pub struct VncPolicy {
    /// Production mode: VeNCrypt Plain without TLS (an account in clear)
    /// is refused.
    pub production: bool,
    /// Bounds of the screen of a target.
    pub limits: Limits,
}

/// How one session joins its target (from the core).
#[derive(Debug)]
pub struct TargetParams {
    /// Label of the target, for the events.
    pub label: String,
    /// VeNCrypt X.509 and its trust; `None`: legacy types only.
    pub vencrypt: Option<TargetTrust>,
    /// Legacy types declared for the target.
    pub legacy: Legacy,
    /// What to play.
    pub credentials: Credentials,
    /// Share the desktop with the other clients of the target.
    pub shared: bool,
}

/// The VNC driver.
#[derive(Debug, Clone)]
pub struct VncDriver {
    policy: VncPolicy,
}

impl VncDriver {
    /// A driver under `policy`.
    pub fn new(policy: VncPolicy) -> Self {
        Self { policy }
    }

    /// Checks the parameters against the policy, before any connection.
    ///
    /// # Errors
    ///
    /// [`RfbError::Params`] for VeNCrypt Plain without TLS in production.
    pub fn check(&self, params: &TargetParams) -> Result<(), RfbError> {
        if self.policy.production && params.vencrypt.is_none() && params.legacy.plain {
            return Err(RfbError::Params(
                "VeNCrypt Plain sans TLS (compte en clair) refusé en production".into(),
            ));
        }
        Ok(())
    }
}

/// An open VNC connection.
pub type VncConnection = Session<TcpStream>;

async fn dial(addrs: &[SocketAddr]) -> Result<TcpStream, RfbError> {
    let mut last = String::from("aucune adresse");
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Err(e) => last = format!("{addr} : {e}"),
        }
    }
    Err(RfbError::Unreachable(last))
}

/// The name checked in the certificate: the DNS name of the target, else
/// its first address.
fn server_name(target: &PinnedTarget) -> Result<ServerName<'static>, RfbError> {
    if let Some(name) = target.name() {
        return ServerName::try_from(name.as_str().to_owned())
            .map_err(|_| RfbError::Params("nom de la cible invalide pour TLS".into()));
    }
    target
        .addrs()
        .first()
        .map(|a| ServerName::IpAddress(a.ip().into()))
        .ok_or_else(|| RfbError::Unreachable("aucune adresse".into()))
}

/// Connects to `target` and opens the session.
async fn open(
    policy: VncPolicy,
    target: PinnedTarget,
    params: TargetParams,
) -> Result<VncConnection, RfbError> {
    let config = HandshakeConfig {
        vencrypt: params.vencrypt,
        legacy: params.legacy,
        credentials: params.credentials,
        server_name: server_name(&target)?,
        shared: params.shared,
        limits: policy.limits,
    };
    let tcp = dial(target.addrs()).await?;
    let established = handshake(tcp, &config).await?;
    let security = established.security;
    if security.is_legacy() {
        tracing::warn!(
            event = "vnc.legacy_security",
            target = params.label,
            security = security.as_str(),
            "sécurité VNC héritée déclarée pour la cible, utilisée (ADR-0029)"
        );
    }
    tracing::info!(
        event = "vnc.target_connected",
        target = params.label,
        version = established.version.as_str(),
        security = security.as_str(),
        width = established.init.width,
        height = established.init.height,
        "session VNC ouverte vers la cible"
    );
    Session::start(established, policy.limits).await
}

impl Driver for VncDriver {
    type Params = TargetParams;
    type Connection = VncConnection;
    type Error = RfbError;

    const PROTOCOL: Protocol = Protocol::Vnc;

    fn connect(
        &self,
        target: &PinnedTarget,
        params: TargetParams,
        timeout: Duration,
    ) -> impl Future<Output = Result<VncConnection, RfbError>> + Send {
        let policy = self.policy;
        let checked = self.check(&params);
        let target = target.clone();
        let label: Arc<str> = Arc::from(params.label.as_str());
        async move {
            let result = match checked {
                Ok(()) => tokio::time::timeout(timeout, open(policy, target, params))
                    .await
                    .unwrap_or(Err(RfbError::Timeout)),
                Err(e) => Err(e),
            };
            if let Err(e) = &result {
                tracing::warn!(
                    event = "vnc.target_refused",
                    target = &*label,
                    error = %e,
                    "connexion VNC à la cible refusée"
                );
            }
            result
        }
    }
}

impl DriverConnection for VncConnection {
    #[allow(clippy::manual_async_fn, reason = "the trait asks for a Send future")]
    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let _ = tokio::time::timeout(Duration::from_secs(2), self.shutdown()).await;
        }
    }

    fn is_closed(&self) -> bool {
        self.closed()
    }
}
