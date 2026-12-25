//! The browser streams of the agent (ADR-0020, § 4): the SSH terminal of
//! the portal when `[agent.ssh]` is configured, the RDP sessions when
//! `[agent.rdp]` is ([`crate::web_rdp`]), the web applications when
//! `[agent.web]` is ([`crate::web_apps`]), the VNC desktops when
//! `[agent.vnc]` is ([`crate::web_vnc`]), nothing otherwise (`GTW-E006`
//! once the grant is consumed).
//!
//! A terminal session is one of the agent's sessions, in the manager shared
//! with the native SSH server: the same quotas (the user is the subject of
//! the grant, the target its resource), the same idle delay, its maximum
//! length from the core, a stop of the agent. Its transcript goes to the
//! core as for the native access (ADR-0016). A revoked login session is cut
//! by the core, which closes the WebSocket and the tunnel stream.

use std::sync::Arc;
use std::time::Duration;

use ostena_grant::Protocol;
use ostena_session::{Claim, SessionManager};
use ostena_ssh::driver::{Credentials, SshDriver};
use ostena_ssh::web::{self, BrowserRecv, BrowserSend, WebTerminal};
use ostena_tunnel::browser::{BrowserDriver, Ended};
use ostena_tunnel::gateway::Session;
use ostena_tunnel::transport::{ChannelRecv, ChannelSend};
use ostena_tunnel::{Channel, Uuid};

use crate::agent_vault::{AgentVault, SshCredentials};
use crate::ssh::{CoreSide, Reports, record};

/// The stream from the browser.
struct Recv(ChannelRecv);

impl BrowserRecv for Recv {
    async fn read(&mut self, buf: &mut [u8]) -> Option<usize> {
        self.0.read(buf).await.ok().flatten()
    }
}

/// The stream towards the browser.
struct Send(ChannelSend);

impl BrowserSend for Send {
    async fn write(&mut self, bytes: &[u8]) -> bool {
        self.0.write_all(bytes).await.is_ok()
    }

    fn finish(&mut self) {
        let _ = self.0.finish();
    }
}

/// The SSH terminal of the portal on this agent.
#[derive(Clone)]
pub(crate) struct WebSsh {
    pub driver: SshDriver,
    pub sessions: SessionManager,
    pub core: CoreSide,
    pub reports: Reports,
    /// How long a transcript survives a lost link (ADR-0016).
    pub grace: Duration,
    /// How long a target may take to accept the agent.
    pub connect_timeout: Duration,
    /// Certifies the sessions of the accounts it serves (ADR-0038).
    pub vault: Option<Arc<AgentVault>>,
}

/// Shuts the inputs of `managed` while nobody watches it, when its grant
/// asks for a supervisor (ADR-0045, section 7).
pub(crate) fn supervise(session: &Session, managed: &ostena_session::Session) {
    if must_be_watched(session) {
        managed.supervise();
        tracing::info!(event = "agent.session_supervised", session = %session.session_id);
    }
}

/// Whether the grant asks for a supervisor: only the sessions of the portal
/// can wait for one, the other doors refuse it. The core never gives them
/// such a grant.
pub(crate) fn must_be_watched(session: &Session) -> bool {
    let rights = session.grant.claims.rights;
    rights.contains(ostena_grant::Rights::SUPERVISED)
}

/// Why a door other than the portal refuses a session.
pub(crate) const PORTAL_ONLY: &str =
    "[ACC-E012] accès sous la surveillance d'un superviseur : par le portail seulement";

fn ended(reason: impl Into<String>) -> Ended {
    Ended {
        reason: reason.into(),
        bytes_to_target: 0,
        bytes_from_target: 0,
        redirected_to: None,
    }
}

impl WebSsh {
    async fn run(&self, session: Session, channel: Channel) -> Ended {
        let (Some(account), Some(host_key)) = (session.account.clone(), session.target_host_key)
        else {
            return ended("paramètres SSH absents de la réponse du core");
        };
        let session_id = session.session_id;
        let resource = Uuid::from_bytes(session.grant.claims.resource.to_bytes()).to_string();
        let claim = Claim {
            protocol: ostena_session::Protocol::Ssh,
            subject: session.grant.claims.subject.to_bytes(),
            // The core cuts the stream of a revoked login session: the
            // identifier of the session never matches a revocation here.
            login_session: session_id.to_bytes(),
            target: Arc::from(resource.as_str()),
        };
        let max = Duration::from_secs(session.max_session_secs.into());
        let managed = match self.sessions.open(claim, session_id.to_bytes(), max) {
            Ok(managed) => managed,
            Err(e) => {
                tracing::warn!(
                    event = "ssh.web_refused",
                    code = "SSH-E019",
                    cause = e.code(),
                    session = %session_id,
                    "limite des sessions de l'agent atteinte : {e}"
                );
                return ended(format!("limite atteinte ({})", e.code()));
            }
        };
        supervise(&session, &managed);
        let Some(gateway) = self.core.gateway.get() else {
            return ended("pas de lien avec le core");
        };
        let recording = match gateway.open_recording(session_id).await {
            Ok(recording) => recording,
            Err(e) => {
                tracing::warn!(
                    event = "ssh.transcript_lost",
                    code = "SSH-E021",
                    cause = %e.code(),
                    session = %session_id,
                    channel = "web",
                    "flux du transcript impossible à ouvrir : {e}"
                );
                return ended("transcript impossible");
            }
        };
        let transcript = record(&self.core, &self.reports, self.grace, session_id, recording);
        let credentials = SshCredentials::of(self.vault.as_ref(), &session, &account, &host_key);
        let params = WebTerminal {
            credentials: credentials.clone().map(|c| c as Arc<dyn Credentials>),
            session_id: session_id.to_bytes(),
            target: session.target,
            host_key,
            label: format!("{account}@{resource}"),
            account,
            transcript,
            connect_timeout: self.connect_timeout,
        };
        let Channel { send, recv, .. } = channel;
        let end = web::run(&self.driver, params, managed, Recv(recv), Send(send)).await;
        Ended {
            // The code of the vault, as for the other protocols.
            reason: credentials
                .as_ref()
                .and_then(|c| c.failure())
                .unwrap_or(end.reason)
                .into(),
            bytes_to_target: end.bytes_to_target,
            bytes_from_target: end.bytes_from_target,
            redirected_to: None,
        }
    }
}

/// The browser drivers of the agent: the SSH terminal, and the RDP
/// sessions (ADR-0019) when `[agent.rdp]` is configured.
#[derive(Clone, Default)]
pub(crate) struct Drivers {
    pub ssh: Option<WebSsh>,
    #[cfg(all(windows, feature = "rdp"))]
    pub rdp: Option<crate::web_rdp::WebRdp>,
    /// The web applications (ADR-0030), when `[agent.web]` is configured.
    #[cfg(feature = "web")]
    pub web: Option<crate::web_apps::WebApps>,
    /// The VNC desktops (ADR-0029), when `[agent.vnc]` is configured.
    #[cfg(feature = "vnc")]
    pub vnc: Option<crate::web_vnc::WebVnc>,
}

impl BrowserDriver for Drivers {
    fn serves(&self, protocol: Protocol) -> bool {
        match protocol {
            Protocol::Ssh => self.ssh.is_some(),
            #[cfg(all(windows, feature = "rdp"))]
            Protocol::Rdp => self.rdp.is_some(),
            #[cfg(feature = "web")]
            Protocol::Web => self.web.is_some(),
            #[cfg(feature = "vnc")]
            Protocol::Vnc => self.vnc.is_some(),
            #[allow(
                unreachable_patterns,
                reason = "reachable only when a protocol is compiled out"
            )]
            _ => false,
        }
    }

    fn grace(&self, session: &Session) -> Duration {
        match session.grant.claims.protocol {
            Protocol::Ssh => self.ssh.as_ref().map(|s| s.grace),
            #[cfg(all(windows, feature = "rdp"))]
            Protocol::Rdp => self.rdp.as_ref().map(crate::web_rdp::WebRdp::grace),
            #[cfg(feature = "vnc")]
            Protocol::Vnc => self.vnc.as_ref().map(crate::web_vnc::WebVnc::grace),
            #[cfg(feature = "web")]
            Protocol::Web => self.web.as_ref().map(|web| web.stream_grace(session)),
            #[allow(
                unreachable_patterns,
                reason = "reachable only when a protocol is compiled out"
            )]
            _ => None,
        }
        .unwrap_or_default()
    }

    async fn run(&self, session: Session, channel: Channel) -> Ended {
        match session.grant.claims.protocol {
            Protocol::Ssh => match &self.ssh {
                Some(ssh) => ssh.run(session, channel).await,
                None => ended("protocole non servi dans le navigateur"),
            },
            #[cfg(all(windows, feature = "rdp"))]
            Protocol::Rdp => match &self.rdp {
                Some(rdp) => rdp.run(session, channel).await,
                None => ended("protocole non servi dans le navigateur"),
            },
            #[cfg(feature = "web")]
            Protocol::Web => match &self.web {
                Some(web) => web.run(session, channel).await,
                None => ended("protocole non servi dans le navigateur"),
            },
            #[cfg(feature = "vnc")]
            Protocol::Vnc => match &self.vnc {
                Some(vnc) => vnc.run(session, channel).await,
                None => ended("protocole non servi dans le navigateur"),
            },
            #[allow(
                unreachable_patterns,
                reason = "reachable only when a protocol is compiled out"
            )]
            _ => ended("protocole non servi dans le navigateur"),
        }
    }
}
