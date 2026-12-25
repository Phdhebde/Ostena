//! `[core.federation]`: Ostena as the identity provider of web applications
//! (ADR-0047). Rules: `CFG-V033`.

use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

use super::core::{CoreConfig, KeySource, is_web_origin};
use super::validation::{Code, Violation};

/// Most keys published without signing.
const MAX_PUBLISHED_KEYS: usize = 4;

/// `[core.federation]`: absent, Ostena is the provider of nobody.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreFederationConfig {
    /// The ECDSA P-256 key that signs the assertions, and nothing else.
    pub signing_key: KeySource,
    /// The RSA key (3072 to 4096 bits) for the applications that verify
    /// nothing else: an accepted deviation, admitted application by
    /// application (ADR-0009). Absent, no application can be given RSA.
    #[serde(default)]
    pub rsa_key: Option<KeySource>,
    /// Keys published without signing: the next one before its use, the
    /// former one until its last token has expired.
    #[serde(default)]
    pub published_keys: Vec<KeySource>,
    /// Address of a listener of its own for the servers of the applications,
    /// with classical TLS groups as a fallback: an accepted deviation
    /// (ADR-0009). Absent, they call the listener of the portal, whose
    /// groups are hybrid.
    #[serde(default)]
    pub listen: Option<SocketAddr>,
    /// What the applications call it, `https://<host>` or
    /// `https://<host>:<port>`: the issuer of the assertions. Set with
    /// `listen`; without, the issuer is `core.web.origin`.
    #[serde(default)]
    pub issuer: Option<String>,
    /// The authorities of the applications told that a session has ended.
    /// Absent, none is told.
    #[serde(default)]
    pub logout_ca_bundle: Option<PathBuf>,
}

/// Rules of `[core.federation]` (`CFG-V033`).
pub(crate) fn consistency(core: &CoreConfig, out: &mut Vec<Violation>) {
    let Some(federation) = &core.federation else {
        return;
    };
    let mut refuse = |message: String| out.push(Violation::new(Code::CoreFederation, message));
    let Some(web) = &core.web else {
        refuse(
            "[core.federation] exige le portail ([core.web]) : une personne s'y connecte.".into(),
        );
        return;
    };
    if federation.listen.is_some() != federation.issuer.is_some() {
        refuse("core.federation.listen et core.federation.issuer vont ensemble.".into());
    }
    if let Some(listen) = federation.listen {
        let taken = [
            ("core.tunnel_listen", Some(core.tunnel_listen)),
            ("core.enrollment_listen", Some(core.enrollment_listen())),
            ("core.login.listen", core.login.as_ref().map(|l| l.listen)),
            ("core.web.listen", Some(web.listen)),
            ("core.scim.listen", core.scim.as_ref().map(|s| s.listen)),
        ];
        for (field, _) in taken.iter().filter(|(_, a)| *a == Some(listen)) {
            refuse(format!("core.federation.listen doit différer de {field}."));
        }
    }
    if let Some(issuer) = &federation.issuer {
        if !is_web_origin(issuer) {
            refuse(format!(
                "core.federation.issuer = « {} » : https://<hôte> ou https://<hôte>:<port> \
                 attendu, en minuscules, sans chemin ni barre finale.",
                issuer.escape_debug()
            ));
        }
        if *issuer == web.origin {
            refuse("core.federation.issuer doit différer de core.web.origin.".into());
        }
    }
    if federation.published_keys.len() > MAX_PUBLISHED_KEYS {
        refuse(format!(
            "core.federation.published_keys : {MAX_PUBLISHED_KEYS} clés au plus."
        ));
    }
    if let Some(path) = &federation.logout_ca_bundle {
        super::agent::path_rule(out, "core.federation.logout_ca_bundle", path);
    }
}
