//! `[metrics]`: the counts of the program for Prometheus (ADR-0051). Rule:
//! `CFG-V032`.

use std::net::SocketAddr;

use serde::Deserialize;

use super::validation::{Code, Violation};

/// Where the metrics are read.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Address of this machine only: they are served in clear, to whoever
    /// asks.
    pub listen: SocketAddr,
}

/// `CFG-V032`. `other` names a role that has none.
pub(super) fn consistency(metrics: &MetricsConfig, other: Option<&str>, out: &mut Vec<Violation>) {
    let mut refuse = |message: String| out.push(Violation::new(Code::Metrics, message));
    if !metrics.listen.ip().is_loopback() {
        refuse(format!(
            "metrics.listen = {} : adresse de la boucle locale attendue ; les métriques sont \
             servies en clair et sans authentification.",
            metrics.listen
        ));
    }
    if metrics.listen.port() == 0 {
        refuse("metrics.listen : port attendu.".into());
    }
    if let Some(other) = other {
        refuse(format!("[metrics] : [{other}] n'en a pas."));
    }
}
