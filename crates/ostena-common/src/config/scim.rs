//! `[core.scim]`: inbound SCIM 2.0 (ADR-0040, section 9). Rules:
//! `CFG-V030`.

use std::net::SocketAddr;

use serde::Deserialize;

use super::core::{CoreConfig, is_web_origin};
use super::identity::ClaimGroupRule;
use super::validation::{Code, Violation};

/// `[core.scim]`: the listener through which the identity providers of the
/// federated sources announce arrivals, changes and departures. Absent,
/// nothing listens.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreScimConfig {
    /// Address of its own HTTPS listener.
    pub listen: SocketAddr,
    /// What the providers call it, `https://<host>` or
    /// `https://<host>:<port>`: only written in the answers
    /// (`meta.location`).
    pub url: String,
    /// Requests per minute and per address, 60 to 6 000.
    #[serde(default = "default_requests_per_minute")]
    pub requests_per_minute: u32,
    /// Most people of one source, 1 to 100 000.
    #[serde(default = "default_max_users")]
    pub max_users: u32,
    /// Share of the people of a source that may lose something (their
    /// account, a group) in 24 hours, 1 to 50 %.
    #[serde(default = "default_departures_percent")]
    pub departures_percent: u32,
    /// How many may in any case, 1 to 100: a percentage of a small source
    /// would stop every departure.
    #[serde(default = "default_departures_floor")]
    pub departures_floor: u32,
}

const fn default_requests_per_minute() -> u32 {
    1_200
}

const fn default_max_users() -> u32 {
    10_000
}

const fn default_departures_percent() -> u32 {
    10
}

const fn default_departures_floor() -> u32 {
    5
}

impl CoreConfig {
    /// The federated sources (OIDC, SAML), with their group rules: the ones
    /// a SCIM client may be bound to. The core reads the LDAPS directories
    /// itself.
    pub fn federated_sources(&self) -> Vec<(&str, &[ClaimGroupRule])> {
        self.identity.as_ref().map_or_else(Vec::new, |identity| {
            let oidc = identity
                .oidc
                .iter()
                .map(|s| (s.name.as_str(), s.groups.as_slice()));
            let saml = identity
                .saml
                .iter()
                .map(|s| (s.name.as_str(), s.groups.as_slice()));
            oidc.chain(saml).collect()
        })
    }
}

/// Rules of `[core.scim]` (`CFG-V030`).
pub(crate) fn consistency(core: &CoreConfig, out: &mut Vec<Violation>) {
    let Some(scim) = &core.scim else {
        return;
    };
    let mut refuse = |message: String| out.push(Violation::new(Code::CoreScim, message));
    let taken = [
        ("core.tunnel_listen", Some(core.tunnel_listen)),
        ("core.enrollment_listen", Some(core.enrollment_listen())),
        ("core.login.listen", core.login.as_ref().map(|l| l.listen)),
        ("core.web.listen", core.web.as_ref().map(|w| w.listen)),
    ];
    for (field, address) in taken {
        if address == Some(scim.listen) {
            refuse(format!("core.scim.listen doit différer de {field}."));
        }
    }
    if !is_web_origin(&scim.url) {
        refuse(format!(
            "core.scim.url = « {} » : https://<hôte> ou https://<hôte>:<port> attendu, en \
             minuscules, sans chemin ni barre finale.",
            scim.url.escape_debug()
        ));
    }
    if core.federated_sources().is_empty() {
        refuse(
            "[core.scim] exige une source [[core.identity.oidc]] ou [[core.identity.saml]] : un \
             client SCIM est lié à l'une d'elles."
                .into(),
        );
    }
    for (field, value, min, max) in [
        ("requests_per_minute", scim.requests_per_minute, 60, 6_000),
        ("max_users", scim.max_users, 1, 100_000),
        ("departures_percent", scim.departures_percent, 1, 50),
        ("departures_floor", scim.departures_floor, 1, 100),
    ] {
        if !(min..=max).contains(&value) {
            refuse(format!(
                "core.scim.{field} = {value} : attendu de {min} à {max}."
            ));
        }
    }
}
