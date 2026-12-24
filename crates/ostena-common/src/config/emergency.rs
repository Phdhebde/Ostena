//! `[core.approval.emergency]` and `[core.approval.ticket_webhook]`: the
//! emergency accesses and the check of the tickets by an outgoing webhook
//! (ADR-0039, sections 11 and 12). Bounds: `CFG-V012`; production refusal:
//! `CFG-P040`.

use std::path::PathBuf;

use serde::Deserialize;

use super::agent::path_rule;
use super::core::{CoreConfig, KeySource};
use super::identity::parse_https_url;
use super::validation::{Code, Violation};
use super::{Config, Output, Transport};

/// Bounds of the length of an emergency access, seconds: those of
/// `access_rule.emergency_secs`.
pub const EMERGENCY_SECS: (u32, u32) = (300, 14_400);

/// `[core.approval.emergency]`: absent, no rule can allow an emergency
/// access and none is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreEmergencyConfig {
    /// The longest emergency access, whatever the rule allows, 300 to
    /// 14 400 seconds.
    #[serde(default = "default_max_secs")]
    pub max_secs: u32,
    /// Accesses that one person opens over 24 hours, 1 to 10.
    #[serde(default = "default_per_person")]
    pub per_person_per_day: u32,
    /// Accesses opened by everybody over 24 hours, from
    /// `per_person_per_day` to 100.
    #[serde(default = "default_total")]
    pub total_per_day: u32,
    /// Time left to review an access once it can no longer be used, 1 to
    /// 168 hours.
    #[serde(default = "default_review_hours")]
    pub review_hours: u32,
}

const fn default_max_secs() -> u32 {
    3_600
}

const fn default_per_person() -> u32 {
    2
}

const fn default_total() -> u32 {
    10
}

const fn default_review_hours() -> u32 {
    72
}

impl Default for CoreEmergencyConfig {
    fn default() -> Self {
        Self {
            max_secs: default_max_secs(),
            per_person_per_day: default_per_person(),
            total_per_day: default_total(),
            review_hours: default_review_hours(),
        }
    }
}

/// `[core.approval.ticket_webhook]`: the ticket system asked whether a
/// ticket is one that justifies the access. Absent, nothing is sent and the
/// format alone is checked.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketWebhookConfig {
    /// Where the question is posted, `https://…`.
    pub url: String,
    /// CA bundle (PEM) of the certificate of the ticket system: the only
    /// trust.
    pub ca: PathBuf,
    /// The networks it may be in; its resolved address must be in one of
    /// them, and never a local nor a metadata address (ADR-0005).
    pub networks: Vec<String>,
    /// The key of the HMAC-SHA-256 of the question (32 random bytes).
    #[serde(default)]
    pub hmac_key: Option<KeySource>,
    /// The client certificate of the core (mTLS), with
    /// [`Self::private_key`].
    #[serde(default)]
    pub certificate: Option<PathBuf>,
    /// Its private key.
    #[serde(default)]
    pub private_key: Option<KeySource>,
    /// Time for the whole exchange, 500 to 10 000 ms.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    /// The login name of the requester goes with the question. False: the
    /// ticket system learns the ticket, the resource, the account and the
    /// protocol only.
    #[serde(default)]
    pub send_requester: bool,
}

const fn default_timeout_ms() -> u32 {
    5_000
}

/// Bounds of both sections (`CFG-V012`).
pub(crate) fn consistency(core: &CoreConfig, out: &mut Vec<Violation>) {
    let mut refuse = |message: String| out.push(Violation::new(Code::CoreBounds, message));
    if let Some(e) = &core.approval.emergency {
        for (field, value, min, max) in [
            ("max_secs", e.max_secs, EMERGENCY_SECS.0, EMERGENCY_SECS.1),
            ("per_person_per_day", e.per_person_per_day, 1, 10),
            ("total_per_day", e.total_per_day, e.per_person_per_day, 100),
            ("review_hours", e.review_hours, 1, 168),
        ] {
            if !(min..=max).contains(&value) {
                refuse(format!(
                    "core.approval.emergency.{field} = {value} : attendu de {min} à {max}."
                ));
            }
        }
        if core.web.is_none() {
            refuse(
                "[core.approval.emergency] exige [core.web] : un accès d'urgence s'ouvre et se \
                 revoit au portail."
                    .into(),
            );
        }
    }
    let Some(webhook) = &core.approval.ticket_webhook else {
        return;
    };
    let field = "core.approval.ticket_webhook";
    if let Err(e) = parse_https_url(&webhook.url) {
        refuse(format!("{field}.url : {e}."));
    }
    if webhook.networks.is_empty() || webhook.networks.len() > 16 {
        refuse(format!("{field}.networks : 1 à 16 réseaux attendus."));
    }
    if core.approval.ticket_formats.is_empty() {
        refuse(format!(
            "[{field}] sans core.approval.ticket_formats : aucune demande ne porterait de ticket."
        ));
    }
    if webhook.certificate.is_some() != webhook.private_key.is_some() {
        refuse(format!(
            "{field} : certificate et private_key vont ensemble."
        ));
    }
    if webhook.hmac_key.is_none() && webhook.certificate.is_none() {
        refuse(format!(
            "{field} : hmac_key, ou certificate et private_key : le système de tickets doit \
             pouvoir authentifier le core."
        ));
    }
    if !(500..=10_000).contains(&webhook.timeout_ms) {
        refuse(format!(
            "{field}.timeout_ms = {} : attendu de 500 à 10000.",
            webhook.timeout_ms
        ));
    }
    path_rule(out, "core.approval.ticket_webhook.ca", &webhook.ca);
    if let Some(certificate) = &webhook.certificate {
        path_rule(out, "core.approval.ticket_webhook.certificate", certificate);
    }
}

/// `CFG-P040`: an emergency access nobody is told about, or that leaves no
/// recording.
pub(crate) fn weakenings(config: &Config, out: &mut Vec<Violation>) {
    let Some(core) = &config.core else { return };
    if core.approval.emergency.is_none() {
        return;
    }
    let mut refuse = |message: &str| out.push(Violation::new(Code::EmergencyUnwatched, message));
    let watched = config.audit.outputs.iter().any(|o| {
        matches!(
            o,
            Output::Syslog {
                transport: Transport::Tls,
                tls: Some(_),
                ..
            }
        )
    });
    if !watched {
        refuse(
            "[core.approval.emergency] sans collecteur syslog TLS dans [[audit.outputs]] : un \
             accès ouvert sans approbateur n'alerterait personne (ADR-0039).",
        );
    }
    if core.ssh.is_none() {
        refuse(
            "[core.approval.emergency] sans [core.ssh] : ni enregistrement des sessions, ni \
             empreinte des motifs (ADR-0039).",
        );
    }
}
