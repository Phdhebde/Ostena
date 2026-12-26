//! The test of a destination (ADR-0054): what the core asks an agent to
//! try, and how far it went. No session is opened, no secret leaves the
//! agent, and what the target presents is only reported.

use ostena_common::api::portal::is_sha256_hex;
use serde::{Deserialize, Serialize};

use super::{SessionProtocol, account, dns_name, invalid, p256_point, text};
use crate::error::TunnelError;

/// Longest detail of a report, in bytes.
pub const MAX_PROBE_DETAIL: usize = 300;

/// What to try.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    /// The protocol of the target.
    pub protocol: SessionProtocol,
    /// Its host, through the scope control of the agent.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The name its certificate must bear, when it is not `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
    /// The identity it must present: a P-256 point (base64url) for SSH, the
    /// SHA-256 of the certificate (RDP, VNC) or of its key (web) otherwise.
    /// Absent: whatever it presents, checked by the PKI of the agent if it
    /// has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    /// SSH: the account that the key of the agent must open, once the host
    /// key is the expected one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Web: TLS 1.2 admitted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls12: bool,
    /// VNC: expects VeNCrypt, and not a legacy security type.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vencrypt: bool,
}

/// The step at which a test stopped, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStep {
    /// This agent tries nothing: too many tests at once.
    Busy,
    /// This agent does not serve the protocol.
    Served,
    /// The name of the target does not resolve.
    Name,
    /// The networks of the gateway do not admit it.
    Scope,
    /// Nothing answers at this address and port.
    Connect,
    /// Something answers, that does not speak the protocol as required.
    Protocol,
    /// The target is not the expected one, or nothing vouches for it.
    Identity,
    /// The account refuses the key of the agent.
    Account,
    /// Every step went through.
    Done,
}

/// How far a test went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeReport {
    /// Where it stopped.
    pub step: ProbeStep,
    /// What the agent saw, for the administrator; empty once done.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// What the target presented, in the form of [`Probe::expected`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presented: Option<String>,
    /// SSH: the public key of the agent (P-256 point, base64url), to be
    /// admitted by the accounts of the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_key: Option<String>,
}

impl ProbeReport {
    /// A test stopped at `step`; `detail` is cut and stripped of its
    /// control characters.
    #[must_use]
    pub fn stopped(step: ProbeStep, detail: &str) -> Self {
        let mut clean = String::new();
        for c in detail.chars().filter(|c| !c.is_control()) {
            if clean.len() + c.len_utf8() > MAX_PROBE_DETAIL {
                break;
            }
            clean.push(c);
        }
        Self {
            step,
            detail: clean,
            presented: None,
            agent_key: None,
        }
    }
}

fn identity(protocol: SessionProtocol, value: &str) -> Result<(), TunnelError> {
    match protocol {
        SessionProtocol::Ssh => p256_point("expected", value).map(|_| ()),
        _ if is_sha256_hex(value) => Ok(()),
        _ => Err(invalid("expected n'est pas 64 hex")),
    }
}

pub(super) fn check(probe: &Probe) -> Result<(), TunnelError> {
    ostena_scope::parse_host(&probe.host).map_err(|e| invalid(format!("host : {e}")))?;
    if probe.port == 0 {
        return Err(invalid("port nul"));
    }
    if let Some(name) = &probe.tls_name {
        dns_name(name)?;
    }
    if let Some(expected) = &probe.expected {
        identity(probe.protocol, expected)?;
    }
    if let Some(name) = &probe.account {
        if probe.protocol != SessionProtocol::Ssh || probe.expected.is_none() {
            return Err(invalid("account sans SSH ni clé d'hôte attendue"));
        }
        account(name)?;
    }
    Ok(())
}

pub(super) fn check_report(report: &ProbeReport) -> Result<(), TunnelError> {
    text("detail", &report.detail, MAX_PROBE_DETAIL)?;
    if let Some(presented) = &report.presented
        && !is_sha256_hex(presented)
    {
        p256_point("presented", presented)?;
    }
    if let Some(key) = &report.agent_key {
        p256_point("agent_key", key)?;
    }
    Ok(())
}
