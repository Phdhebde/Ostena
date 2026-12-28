//! What `ostena agent status --json` says, as a page.

use ostena_platform::window::{Item, Tone, local_time};
use serde::Deserialize;

/// The state of the agent.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Status {
    pub service: String,
    pub enrolled: bool,
    pub agent: Option<Answer>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct Answer {
    version: String,
    sessions: u64,
    core_link: Option<Link>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct Link {
    state: String,
    since: u64,
    transport: String,
    code: String,
    error: String,
    core_address: Option<String>,
    rtt_micros: Option<u64>,
    certificate_not_after: Option<u64>,
    renewal_overdue: bool,
}

/// How the machine is, for the title of the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Health {
    Linked,
    /// Running, not linked.
    Unlinked,
    /// The service does not run.
    Stopped,
}

impl Status {
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        serde_json::from_str(text).map_err(|e| format!("état de l'agent illisible : {e}"))
    }

    fn link(&self) -> Option<&Link> {
        self.agent.as_ref()?.core_link.as_ref()
    }

    pub(crate) fn health(&self) -> Health {
        match (self.service.as_str(), self.link()) {
            ("running", Some(link)) if link.state == "connected" => Health::Linked,
            ("running" | "starting", _) => Health::Unlinked,
            _ => Health::Stopped,
        }
    }

    /// Whether this machine knows an Ostena.
    pub(crate) fn joined(&self) -> bool {
        self.enrolled && self.service != "not_installed"
    }

    /// Why the last attempt to link failed.
    pub(crate) fn trouble(&self) -> Option<(String, String)> {
        let link = self.link().filter(|l| l.state == "reconnecting")?;
        Some((explain(&format!("[{}]", link.code)), link.error.clone()))
    }

    pub(crate) fn items(&self) -> Vec<Item> {
        let mut items = Vec::new();
        let notice = |tone, text: &str| Item::Notice(tone, text.to_owned());
        match self.health() {
            Health::Linked => items.push(notice(Tone::Good, "Reliée à Ostena")),
            Health::Unlinked => match self.trouble() {
                Some((why, _)) => items.push(Item::Notice(
                    Tone::Bad,
                    format!("Pas de liaison avec Ostena. {why}"),
                )),
                None => items.push(notice(Tone::Wait, "Liaison avec Ostena en cours…")),
            },
            Health::Stopped => items.push(notice(
                Tone::Bad,
                "Le service est arrêté : cette passerelle n'ouvre plus rien.",
            )),
        }
        let mut row = |name: &str, value: String| items.push(Item::Row(name.into(), value));
        if let Some(link) = self.link() {
            if let Some(address) = &link.core_address {
                row("Adresse d'Ostena", address.clone());
            }
            if link.state == "connected" {
                let (date, time) = local_time(link.since);
                row("Reliée depuis", format!("le {date} à {time}"));
                let delay = link.rtt_micros.map_or_else(String::new, |r| {
                    // Rounded: the page does not flicker with each measure.
                    format!(", aller et retour en {} ms", r.div_ceil(1000))
                });
                row(
                    "Liaison",
                    format!("{}{delay}", link.transport.to_uppercase()),
                );
            }
        }
        if let Some(agent) = &self.agent {
            row("Sessions ouvertes", agent.sessions.to_string());
            if let Some(end) = self.link().and_then(|l| l.certificate_not_after) {
                let overdue = self.link().is_some_and(|l| l.renewal_overdue);
                row(
                    "Certificat",
                    format!(
                        "valable jusqu'au {}, {}",
                        local_time(end).0,
                        if overdue {
                            "renouvellement en retard"
                        } else {
                            "renouvelé seul"
                        }
                    ),
                );
            }
            row("Version", agent.version.clone());
        }
        let details = self
            .trouble()
            .map(|(_, details)| details)
            .or_else(|| self.error.clone());
        items.extend(details.map(Item::Details));
        items
    }
}

/// What to do about an error of the agent, from its stable code.
pub(crate) fn explain(error: &str) -> String {
    let code = error
        .find('[')
        .and_then(|start| error[start + 1..].split(']').next())
        .unwrap_or("");
    match code {
        "TUN-E012" | "TUN-E013" | "TUN-E014" => {
            "Cette machine n'arrive pas à joindre Ostena : vérifiez l'adresse, et que les ports de \
             liaison et d'inscription sont ouverts vers Ostena."
        }
        "TUN-E004" => {
            "Un certificat n'est pas encore valable, ou ne l'est plus : vérifiez la date et l'heure \
             de cette machine."
        }
        "TUN-E005" | "TUN-E006" => {
            "Cette machine a été retirée d'Ostena. Pour la relier à nouveau, voyez le guide de \
             l'agent, « Relier à nouveau une machine »."
        }
        "TUN-E003" | "TUN-E009" | "TUN-E017" => {
            "Le serveur qui répond n'est pas l'Ostena de l'invitation, ou son certificat ne porte \
             pas cette adresse. Vérifiez l'adresse donnée dans le portail."
        }
        "TUN-E018" | "TUN-E019" | "TUN-E020" | "TUN-E021" | "TUN-E023" => {
            "L'invitation ne sert plus : elle est expirée ou a déjà servi. Enregistrez-en une \
             nouvelle depuis le portail."
        }
        "AGT-E001" => "Il faut les droits d'administrateur sur cette machine.",
        "AGT-E011" => {
            "Le certificat de cette invitation n'est pas celui qui est attendu ici. La machine est \
             peut-être déjà reliée à un autre Ostena."
        }
        "AGT-E012" => {
            "Cette machine a déjà une configuration, pour une autre passerelle ou un autre Ostena. \
             Rien n'a été modifié."
        }
        "AGT-E020" => "Ce fichier n'est pas une invitation que cet agent peut utiliser.",
        _ => "L'agent a rencontré une erreur.",
    }
    .to_owned()
}
