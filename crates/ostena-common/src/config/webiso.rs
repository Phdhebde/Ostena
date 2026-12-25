//! `[webiso]`: the service of the isolated browser (`ostena webiso run`,
//! ADR-0013), beside a Debian agent. A file of its own, `webiso.toml`: this
//! service reads neither the configuration of the agent nor its keys. Rules:
//! `CFG-V031` (consistency) and `CFG-P041` (JavaScript compiled on the fly).

use std::path::PathBuf;

use serde::Deserialize;

use super::agent::{AgentIsolatedConfig, path_rule};
use super::validation::{Code, Violation};

/// System account of the service, distinct from the one of the agent.
pub const WEBISO_ACCOUNT: &str = "ostena-web";

/// The isolated browser service.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebisoConfig {
    /// Directory of the socket where the agent asks for a browser.
    #[serde(default = "default_socket_dir")]
    pub socket_dir: PathBuf,
    /// System account of the agent: the only one that is served.
    #[serde(default = "default_agent_account")]
    pub agent_account: String,
    /// The browser itself, not the script that Debian puts in `/usr/bin`,
    /// which reads options outside our control.
    #[serde(default = "default_browser_path")]
    pub browser_path: PathBuf,
    /// Lowest major version accepted.
    #[serde(default = "default_min_browser_version")]
    pub min_browser_version: u32,
    /// Age of the browser that is reported at each start and session, in
    /// days, 1 to 365: it is what reads the pages.
    #[serde(default = "default_max_browser_age_days")]
    pub max_browser_age_days: u32,
    /// Sessions at once, 1 to 64.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: u32,
    /// Memory of one session, in MiB, 512 to 16384.
    #[serde(default = "default_memory_max_mib")]
    pub memory_max_mib: u32,
    /// CPU of one session, in percent of one core, 10 to 1600.
    #[serde(default = "default_cpu_max_percent")]
    pub cpu_max_percent: u32,
    /// Compiles the JavaScript of the pages on the fly: faster, and most of
    /// the known attacks on browsers (`CFG-P041`, refused in production).
    #[serde(default)]
    pub allow_jit: bool,
}

fn default_socket_dir() -> PathBuf {
    PathBuf::from("/run/ostena-webiso")
}

fn default_agent_account() -> String {
    "ostena".into()
}

fn default_browser_path() -> PathBuf {
    PathBuf::from("/usr/lib/chromium/chromium")
}

const fn default_min_browser_version() -> u32 {
    140
}

const fn default_max_browser_age_days() -> u32 {
    60
}

const fn default_max_sessions() -> u32 {
    2
}

const fn default_memory_max_mib() -> u32 {
    1536
}

const fn default_cpu_max_percent() -> u32 {
    100
}

/// `CFG-V031`. `other` names a role of the same configuration.
pub(super) fn consistency(webiso: &WebisoConfig, other: Option<&str>, out: &mut Vec<Violation>) {
    path_rule(out, "webiso.socket_dir", &webiso.socket_dir);
    path_rule(out, "webiso.browser_path", &webiso.browser_path);
    let mut refuse = |message: String| out.push(Violation::new(Code::Webiso, message));
    if !cfg!(target_os = "linux") {
        refuse("[webiso] : le navigateur isolé n'existe que sur un agent Debian.".into());
    }
    if let Some(other) = other {
        refuse(format!(
            "[webiso] et [{other}] dans la même configuration : le service du navigateur a la \
             sienne, sans rien des autres rôles."
        ));
    }
    if webiso.agent_account.is_empty() || webiso.agent_account.contains([':', '\n']) {
        refuse("webiso.agent_account : nom de compte attendu.".into());
    }
    for (field, value, low, high) in [
        ("max_browser_age_days", webiso.max_browser_age_days, 1, 365),
        ("max_sessions", webiso.max_sessions, 1, 64),
        ("memory_max_mib", webiso.memory_max_mib, 512, 16_384),
        ("cpu_max_percent", webiso.cpu_max_percent, 10, 1600),
    ] {
        if !(low..=high).contains(&value) {
            refuse(format!("webiso.{field} = {value} : de {low} à {high}."));
        }
    }
}

/// `CFG-V031`, on the side of the agent (`[agent.web.isolated]`).
pub(super) fn agent_consistency(isolated: &AgentIsolatedConfig, out: &mut Vec<Violation>) {
    path_rule(out, "agent.web.isolated.service_dir", &isolated.service_dir);
    path_rule(out, "agent.web.isolated.egress_dir", &isolated.egress_dir);
    if !cfg!(target_os = "linux") {
        out.push(Violation::new(
            Code::Webiso,
            "[agent.web.isolated] : le navigateur isolé n'existe que sur un agent Debian.",
        ));
    }
    if isolated.service_dir == isolated.egress_dir {
        out.push(Violation::new(
            Code::Webiso,
            "agent.web.isolated : service_dir appartient au service du navigateur, egress_dir à \
             l'agent ; deux dossiers distincts.",
        ));
    }
}

/// `CFG-P041`.
pub(super) fn weakenings(webiso: &WebisoConfig, out: &mut Vec<Violation>) {
    if webiso.allow_jit {
        out.push(Violation::new(
            Code::WebisoJit,
            "webiso.allow_jit = true laisse la mémoire du navigateur inscriptible et exécutable ; \
             refusé en production.",
        ));
    }
}
