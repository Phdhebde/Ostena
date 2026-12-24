//! Control plane protocol (ADR-0007): one JSON request, one JSON answer.
//! Read-only commands only: `status`, `version`, `config_fingerprint`. A
//! command that changes the agent state will require local authentication.
//!
//! `vault_pair` changes nothing in the agent: it carries a pairing to the
//! vault through the core (`ostena agent vault-enroll`, ADR-0038), which
//! proves its own origin by its token.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ostena_platform::PlatformError;
use ostena_platform::control::{
    ControlListener, ExpectedServer, connect, read_message, read_message_within, write_message,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::sessions::Sessions;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    command: String,
}

/// The one request with an argument.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, tag = "command", rename_all = "snake_case")]
enum Carry {
    VaultPair { request: String },
}

/// Time given to the agent, the core and the vault for a pairing.
const CARRY_TIMEOUT: Duration = Duration::from_secs(10);

/// What the control plane reports.
pub(crate) struct AgentInfo {
    pub started: Instant,
    pub gateway_group: String,
    pub config_fingerprint: String,
    pub sessions: Arc<Sessions>,
    /// The link to the core, once started.
    pub link: Arc<std::sync::OnceLock<Arc<ostena_tunnel::link::AgentLink>>>,
    /// What the core pushed, once the link is started.
    pub gateway: Arc<std::sync::OnceLock<ostena_tunnel::gateway::Gateway>>,
    /// The native SSH server, once started (`[agent.ssh]`).
    #[cfg(feature = "ssh")]
    pub ssh: std::sync::OnceLock<Arc<crate::ssh::Report>>,
}

impl AgentInfo {
    /// The `ssh` block of the status and its sessions.
    #[cfg_attr(not(feature = "ssh"), expect(clippy::unused_self, reason = "SSH only"))]
    fn ssh(&self) -> (Value, usize) {
        #[cfg(feature = "ssh")]
        if let Some(report) = self.ssh.get() {
            return (report.status(), report.sessions());
        }
        (Value::Null, 0)
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Answer to one request (never fails: errors are answers too).
pub(crate) fn answer(info: &AgentInfo, request: &[u8]) -> Value {
    let Ok(request) = serde_json::from_slice::<Request>(request) else {
        return json!({ "error": "requête invalide" });
    };
    let (ssh, ssh_sessions) = info.ssh();
    match request.command.as_str() {
        "status" => json!({
            "state": "running",
            "version": ostena_common::VERSION,
            "uptime_secs": info.started.elapsed().as_secs(),
            "gateway_group": info.gateway_group,
            "core": info.link.get().map_or_else(
                || "lien désactivé (configuration)".to_owned(),
                |l| l.status().summary(unix_now()),
            ),
            "core_link": info.link.get().map(|l| l.status()),
            "pushes": info.gateway.get().map(|g| g.state().versions()),
            "sessions": info.sessions.active() + ssh_sessions,
            "ssh": ssh,
            "resident_bytes": ostena_platform::memory::resident_bytes(),
            "config_fingerprint": info.config_fingerprint,
        }),
        "version" => json!({ "version": ostena_common::VERSION }),
        "config_fingerprint" => json!({ "config_fingerprint": info.config_fingerprint }),
        _ => {
            json!({ "error": "commande inconnue (lecture seule : status, version, config_fingerprint)" })
        }
    }
}

/// Serves the control plane until the task is aborted.
pub(crate) async fn serve(listener: Arc<ControlListener>, info: Arc<AgentInfo>) {
    loop {
        let mut stream = match listener.accept().await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(event = "agent.control_error", code = e.code.as_str(), "{e}");
                continue;
            }
        };
        let info = Arc::clone(&info);
        tokio::spawn(async move {
            let result = async {
                let request = read_message(&mut *stream).await?;
                let answer = match serde_json::from_slice(&request) {
                    Ok(Carry::VaultPair { request }) => {
                        match crate::agent_vault::carry_pairing(&info.gateway, &request).await {
                            Ok(answer) => json!({ "answer": answer }),
                            Err(e) => json!({ "error": e }),
                        }
                    }
                    Err(_) => answer(&info, &request),
                };
                let reply = serde_json::to_vec(&answer).unwrap_or_default();
                write_message(&mut *stream, &reply).await
            }
            .await;
            if let Err(e) = result {
                tracing::warn!(event = "agent.control_error", code = e.code.as_str(), "{e}");
            }
        });
    }
}

/// Sends `command` and returns the answer.
///
/// # Errors
///
/// `AGT-E006`–`E009` from the transport, or an unreadable answer (`AGT-E008`).
pub(crate) async fn query(
    endpoint: &str,
    expected: ExpectedServer,
    command: &str,
) -> Result<Value, PlatformError> {
    let request = json!({ "command": command });
    ask(
        endpoint,
        expected,
        &request,
        ostena_platform::control::IO_TIMEOUT,
    )
    .await
}

/// Has the agent carry a pairing `request` to the vault.
///
/// # Errors
///
/// As [`query`].
pub(crate) async fn carry(
    endpoint: &str,
    expected: ExpectedServer,
    request: &str,
) -> Result<Value, PlatformError> {
    let request = json!({ "command": "vault_pair", "request": request });
    ask(endpoint, expected, &request, CARRY_TIMEOUT).await
}

async fn ask(
    endpoint: &str,
    expected: ExpectedServer,
    request: &Value,
    limit: Duration,
) -> Result<Value, PlatformError> {
    let mut stream = connect(endpoint, expected).await?;
    let request = serde_json::to_vec(request).unwrap_or_default();
    write_message(&mut *stream, &request).await?;
    let reply = read_message_within(&mut *stream, limit).await?;
    serde_json::from_slice(&reply).map_err(|e| {
        PlatformError::new(
            ostena_platform::Code::ControlIo,
            format!("réponse illisible : {e}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> AgentInfo {
        AgentInfo {
            started: Instant::now(),
            gateway_group: "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6".into(),
            config_fingerprint: "sha256:abcd".into(),
            sessions: Arc::new(Sessions::new()),
            link: Arc::default(),
            gateway: Arc::default(),
            #[cfg(feature = "ssh")]
            ssh: std::sync::OnceLock::new(),
        }
    }

    #[test]
    fn read_only_commands() {
        let i = info();
        let status = answer(&i, br#"{"command":"status"}"#);
        assert_eq!(status["state"], "running");
        assert_eq!(status["sessions"], 0);
        assert_eq!(status["config_fingerprint"], "sha256:abcd");
        assert_eq!(
            answer(&i, br#"{"command":"version"}"#)["version"],
            ostena_common::VERSION
        );
        assert_eq!(
            answer(&i, br#"{"command":"config_fingerprint"}"#)["config_fingerprint"],
            "sha256:abcd"
        );
    }

    #[test]
    fn anything_else_is_refused() {
        let i = info();
        for request in [
            &br#"{"command":"stop"}"#[..],
            br#"{"command":"status","x":1}"#,
            br#"{"command":"vault_pair"}"#,
            br#"{"command":"vault_pair","request":"x","y":1}"#,
            b"not json",
            b"",
        ] {
            assert!(
                answer(&i, request)["error"].is_string(),
                "{}",
                String::from_utf8_lossy(request)
            );
        }
    }
}
