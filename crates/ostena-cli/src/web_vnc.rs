//! The VNC desktops of the portal on the agent (ADR-0029, section 9): a
//! browser stream that the core opened for a VNC grant becomes a session
//! towards the target, its screen relayed to the browser by the bridge of
//! `ostena-rfb` ([`ostena_rfb::browser`]).
//!
//! - The VNC part of `session_params` (account, resource, security,
//!   name, pin, legacy types, secret kind) comes from the core; the agent
//!   adds what it alone holds: the PKI of the targets and the secrets of
//!   the accounts (`[agent.vnc]`), as for its native listener
//!   ([`crate::native_vnc`]).
//! - A session is one of the agent's sessions, in the shared manager:
//!   quotas, idle delay (the inputs of the browser are the activity), its
//!   maximum length and the deadlines from the core, the stop of the agent.
//!   The core cuts the browser stream of a revoked login session itself.
//! - The clipboard follows the functions of the grant (without one:
//!   refused, `vnc.clipboard_refused`).
//! - Every session is recorded (ADR-0029, section 10,
//!   [`crate::vnc_recording`]): the recording stream is opened before the
//!   target is joined; a recording refused or lost ends the session
//!   (`RFB-E016`).
//! - Events: `vnc.web_session_opened` (security of the target, size of the
//!   screen) and `vnc.web_session_closed` (reason, cause, updates, inputs,
//!   bytes, latency, duration) in the journal; the core writes
//!   `access.session_opened` and `access.session_closed` in the audit
//!   chain.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use ostena_common::config::{AgentConfig, Mode};
use ostena_crypto::tls::TrustAnchor;
use ostena_grant::Rights;
use ostena_rfb::browser::{Bridge, ClipboardPolicy};
use ostena_rfb::{Limits, RfbError, VncDriver, VncPolicy};
use ostena_session::{Claim, EndReason, MAX_MESSAGES, SessionManager};
use ostena_tunnel::Channel;
use ostena_tunnel::browser::Ended;
use ostena_tunnel::control::VncTargetParams;
use ostena_tunnel::gateway::{Gateway, Session};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;

use crate::agent_vault::AgentVault;
use crate::native_vnc::{NoTarget, Secrets, end_reason, secrets, session_target};
use crate::vnc_recording::{LOST, VncRecording};

/// Buffer between the tunnel stream and the bridge.
const PIPE: usize = 256 * 1024;

/// Largest clipboard text either way (the bound of the portal module).
const CLIPBOARD_MAX: usize = 256 * 1024;

/// What every VNC desktop of the portal shares.
struct Shared {
    driver: VncDriver,
    anchors: Option<Arc<Vec<TrustAnchor>>>,
    secrets: Option<Secrets>,
    vault: Option<Arc<AgentVault>>,
    connect_timeout: Duration,
    /// `agent.sessions.desktop_grace_secs`.
    grace: Duration,
    gateway: Arc<OnceLock<Gateway>>,
    sessions: SessionManager,
}

/// The VNC desktops of the portal on this agent.
#[derive(Clone)]
pub(crate) struct WebVnc(Arc<Shared>);

/// Starts the VNC desktops of the portal when `[agent.vnc]` is
/// configured, their sessions in `sessions`; `None` without it.
///
/// # Errors
///
/// `AGT-E019`: the CA bundle of the targets cannot be read.
pub(crate) fn start(
    agent: &AgentConfig,
    mode: Mode,
    gateway: Arc<OnceLock<Gateway>>,
    sessions: SessionManager,
    vault: Option<Arc<AgentVault>>,
) -> Result<Option<WebVnc>, String> {
    let Some(vnc) = &agent.vnc else {
        return Ok(None);
    };
    let failed = |e: String| format!("[{}] {e}", crate::native_vnc::NATIVE_UNUSABLE);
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
    tracing::info!(
        event = "agent.vnc_web_started",
        "bureaux VNC du portail servis"
    );
    Ok(Some(WebVnc(Arc::new(Shared {
        driver: VncDriver::new(VncPolicy {
            production: mode == Mode::Production,
            limits: Limits::default(),
        }),
        anchors,
        secrets: secrets(agent),
        vault,
        connect_timeout: Duration::from_secs(vnc.connect_timeout_secs),
        grace: Duration::from_secs(agent.sessions.desktop_grace_secs),
        gateway,
        sessions,
    }))))
}

/// The tunnel stream as a byte stream for the bridge: the bridge side and
/// the two copies.
fn pipe(
    channel: Channel,
) -> (
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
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
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match pipe_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = send.finish();
    });
    (bridge_side, inbound, outbound)
}

/// The VNC parameters of a session the core opened for the portal.
fn params_of(session: &Session) -> Result<VncTargetParams, RfbError> {
    if session.grant.claims.protocol != ostena_grant::Protocol::Vnc {
        return Err(RfbError::Params("grant d'un autre protocole".into()));
    }
    session
        .vnc
        .clone()
        .map(serde_json::from_value)
        .and_then(Result::ok)
        .ok_or_else(|| RfbError::Params("paramètres VNC absents ou invalides".into()))
}

/// The clipboard the rights of the grant allow.
fn clipboard_of(rights: Rights) -> ClipboardPolicy {
    ClipboardPolicy {
        to_target: rights.contains(Rights::CLIPBOARD_TO_TARGET),
        from_target: rights.contains(Rights::CLIPBOARD_FROM_TARGET),
        max_size: CLIPBOARD_MAX,
    }
}

fn ended(reason: impl Into<String>, bytes: u64) -> Ended {
    Ended {
        reason: reason.into(),
        bytes_to_target: 0,
        bytes_from_target: bytes,
        redirected_to: None,
    }
}

/// How long the browser may take to read why its session ends, before the
/// target is closed.
const CLOSE_GRACE: Duration = Duration::from_millis(300);

impl WebVnc {
    /// How long a desktop waits for its browser.
    pub(crate) fn grace(&self) -> Duration {
        self.0.grace
    }

    /// Runs the browser session `session` on `channel`.
    pub(crate) async fn run(&self, session: Session, channel: Channel) -> Ended {
        let session_id = session.session_id;
        let started = Instant::now();
        let refused = |NoTarget { code, text }| {
            tracing::warn!(event = "vnc.web_refused", code = %code, session = %session_id, "{text}");
            ended(text, 0)
        };
        let s = &self.0;
        let params = match params_of(&session) {
            Ok(params) => params,
            Err(e) => return refused(e.into()),
        };
        let target = match session_target(
            &s.driver,
            (&session, &params),
            s.anchors.as_ref(),
            s.secrets.as_ref(),
            s.vault.as_deref(),
        )
        .await
        {
            Ok(target) => target,
            Err(e) => return refused(e),
        };
        let claim = Claim {
            protocol: ostena_session::Protocol::Vnc,
            subject: session.grant.claims.subject.to_bytes(),
            // The core cuts the stream of a revoked login session.
            login_session: session_id.to_bytes(),
            target: Arc::from(params.resource.as_str()),
        };
        let max = Duration::from_secs(session.max_session_secs.into());
        let mut managed = match s.sessions.open(claim, session_id.to_bytes(), max) {
            Ok(managed) => managed,
            Err(e) => {
                tracing::warn!(event = "vnc.web_refused", code = e.code(), session = %session_id, "limite des sessions de l'agent atteinte : {e}");
                return ended(format!("limite atteinte ({})", e.code()), 0);
            }
        };
        crate::web_ssh::supervise(&session, &managed);
        let Some(gateway) = s.gateway.get() else {
            managed.finish(EndReason::Error);
            return ended("pas de lien avec le core", 0);
        };
        // The recording first: without it, nothing reaches the target.
        // With the grace of the browser stream: both survive the loss of
        // the connection (ADR-0041, sections 8 and 9).
        let opened = VncRecording::open(gateway, session_id, s.grace).await;
        let mut recording = match opened {
            Ok(recording) => recording,
            Err(e) => {
                tracing::warn!(event = "vnc.web_refused", code = LOST, session = %session_id, "{e}");
                managed.finish(EndReason::Error);
                return ended(e, 0);
            }
        };
        let (bridge_side, inbound, outbound) = pipe(channel);
        let (reader, writer) = tokio::io::split(bridge_side);
        let bridge = Bridge::new(reader, writer)
            .with_clipboard(clipboard_of(session.grant.claims.rights))
            .with_recording(recording.screen())
            .with_gate(managed.gate());
        let (reason, end, bytes) = self
            .session(
                bridge,
                &session,
                &params,
                target,
                (&mut managed, &mut recording),
            )
            .await;
        inbound.abort();
        let _ = outbound.await;
        // Before the session leaves the manager: a stop of the agent waits
        // for the recording before closing the link.
        recording.end(session_id, end).await;
        managed.finish(end);
        tracing::info!(
            event = "vnc.web_session_closed",
            session = %session_id,
            reason = %reason,
            bytes_to_browser = bytes,
            duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        );
        ended(reason, bytes)
    }

    /// Negotiates with the browser, joins the target, then bridges until
    /// the browser, the target or the manager ends the session: the reason,
    /// the end and the bytes written to the browser.
    async fn session<R, W>(
        &self,
        mut bridge: Bridge<R, W>,
        session: &Session,
        params: &VncTargetParams,
        target: ostena_rfb::TargetParams,
        (managed, recording): (&mut ostena_session::Session, &mut VncRecording),
    ) -> (String, EndReason, u64)
    where
        R: tokio::io::AsyncRead + Unpin + Send,
        W: tokio::io::AsyncWrite + Unpin + Send,
    {
        let session_id = session.session_id;
        let s = &self.0;
        if let Err(e) = bridge.negotiate().await {
            tracing::warn!(event = "vnc.web_refused", code = e.code(), session = %session_id, "{e}");
            return (e.to_string(), EndReason::Error, 0);
        }
        if let Err(e) = recording.refused().await {
            tracing::warn!(event = "vnc.web_refused", code = LOST, session = %session_id, "{e}");
            return (e, EndReason::Error, 0);
        }
        let connected = tokio::select! {
            connected = ostena_session::Driver::connect(
                &s.driver,
                &session.target,
                target,
                s.connect_timeout,
            ) => connected,
            reason = managed.ended() => return (end_reason(reason).to_owned(), reason, 0),
        };
        let vnc = match connected {
            Ok(vnc) => vnc,
            Err(e) => {
                tracing::warn!(event = "vnc.web_target_failed", code = e.code(), session = %session_id, "{e}");
                return (e.to_string(), EndReason::Error, 0);
            }
        };
        tracing::info!(
            event = "vnc.web_session_opened",
            session = %session_id,
            target_security = vnc.security().as_str(),
            resource = %params.resource,
            width = vnc.init().width,
            height = vnc.init().height,
        );
        let activity = managed.activity();
        // The messages of a supervisor, then why the session ends.
        let (words, heard) = mpsc::channel(MAX_MESSAGES + 1);
        let running = bridge.with_words(heard).run(&vnc, move || activity.touch());
        tokio::pin!(running);
        let (reason, end, bytes) = tokio::select! {
            end = &mut running => {
                tracing::info!(
                    event = "vnc.web_bridge_ended",
                    session = %session_id,
                    cause = end.cause.as_str(),
                    updates = end.updates,
                    inputs = end.inputs,
                    latency_p99_us = end.latency.percentile(99),
                );
                match end.result {
                    Ok(()) => ("fermée".to_owned(), EndReason::Closed, end.bytes_to_browser),
                    Err(e) => (e.to_string(), EndReason::Error, end.bytes_to_browser),
                }
            }
            reason = managed.follow(&words) => {
                let end = tokio::time::timeout(CLOSE_GRACE, &mut running).await;
                let bytes = end.map_or(0, |e| e.bytes_to_browser);
                (format!("coupée ({})", reason.as_str()), reason, bytes)
            }
            e = recording.lost() => {
                tracing::warn!(event = "vnc.web_bridge_ended", code = LOST, session = %session_id, "{e} : session coupée");
                (e, EndReason::Error, 0)
            }
        };
        vnc.shutdown().await;
        (reason, end, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clipboard_follows_the_rights() {
        let none = clipboard_of(Rights::NONE);
        assert!(!none.to_target && !none.from_target);
        let both = clipboard_of(Rights::CLIPBOARD_TO_TARGET.with(Rights::CLIPBOARD_FROM_TARGET));
        assert!(both.to_target && both.from_target);
        assert_eq!(both.max_size, CLIPBOARD_MAX);
    }
}
