//! The sheet of a secret (ADR-0038, section 5): what it opens, for which
//! gateway groups, and where it may be presented.
//!
//! A sheet is stored as JSON, and its tag covers the exact bytes stored
//! ([`ostena_crypto::vault::MasterKey::tag`]): it is decoded only once
//! authenticated, and strictly.

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::error::VaultError;
use crate::id::Id;

/// Version of the JSON of a sheet.
const FORMAT: u8 = 1;
/// Most resources, and most groups, of a sheet.
pub const MAX_IDS: usize = 64;
/// Most destinations of a sheet.
pub const MAX_DESTINATIONS: usize = 32;
/// Longest account, in characters.
const MAX_ACCOUNT: usize = 256;
/// Longest label, in characters.
const MAX_LABEL: usize = 128;

/// Type of a secret. The SSH certificates (ADR-0038, section 11) will be a
/// second one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum Kind {
    /// A password: RDP, VNC, web application.
    Password = 1,
}

/// How the target of a destination proves its identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum Identity {
    /// SHA-256 of its certificate, 64 hexadecimal digits in lower case.
    CertificateSha256(String),
    /// Name in its certificate, issued by a PKI the gateway trusts.
    PkiName(String),
    /// SSH host key, `SHA256:` and 43 base64 characters.
    SshHostKey(String),
}

/// Where a secret may be presented.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    /// IP address or DNS name, in lower case.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Proof of identity of the target.
    pub identity: Identity,
}

/// Settings of a sheet. The later functions (rotation, consultation) add
/// theirs with a safe default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Shown to the administrator of the vault.
    pub label: String,
}

/// What the administrator chooses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// Type of the secret.
    pub kind: Kind,
    /// Resources of the core on which the account exists.
    pub resources: Vec<Id>,
    /// The account, as the core names it.
    pub account: String,
    /// Gateway groups that may receive the secret.
    pub groups: Vec<Id>,
    /// Where it may be presented.
    pub destinations: Vec<Destination>,
    /// Settings.
    pub settings: Settings,
}

/// A sheet, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sheet {
    format: u8,
    /// What the administrator chose.
    pub scope: Scope,
    /// The version in use: a former version, or a deleted last one, does
    /// not pass for it.
    pub current_version: u32,
    /// No longer usable, for good.
    pub disabled: bool,
}

impl Sheet {
    /// The sheet of a new secret, at version 1.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] naming the field.
    pub fn new(scope: Scope) -> Result<Self, VaultError> {
        scope.check()?;
        Ok(Self {
            format: FORMAT,
            scope,
            current_version: 1,
            disabled: false,
        })
    }

    /// The bytes stored and authenticated.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`]; never for a sheet built here.
    pub fn encode(&self) -> Result<Vec<u8>, VaultError> {
        serde_json::to_vec(self).map_err(|e| VaultError::Invalid(e.to_string()))
    }

    /// Decodes authenticated bytes. `None` for another format.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let sheet: Self = serde_json::from_slice(bytes).ok()?;
        (sheet.format == FORMAT && sheet.current_version > 0 && sheet.scope.check().is_ok())
            .then_some(sheet)
    }
}

fn invalid(text: impl Into<String>) -> VaultError {
    VaultError::Invalid(text.into())
}

/// From 1 to `max` elements, all different.
fn distinct<T: Ord>(what: &str, list: &[T], max: usize) -> Result<(), VaultError> {
    if list.is_empty() || list.len() > max {
        return Err(invalid(format!("{what} : de 1 à {max} attendus")));
    }
    if list.iter().collect::<BTreeSet<_>>().len() != list.len() {
        return Err(invalid(format!("{what} : doublon")));
    }
    Ok(())
}

fn is_text(s: &str, max: usize) -> bool {
    s.chars().count() <= max && !s.chars().any(char::is_control) && s.trim() == s
}

/// A DNS name in lower case, not a number that could be read as an address.
fn is_dns_name(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && s.rsplit('.')
            .next()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
}

impl Scope {
    /// Bounds and forms.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] naming the field.
    pub fn check(&self) -> Result<(), VaultError> {
        distinct("ressources", &self.resources, MAX_IDS)?;
        distinct("groupes de passerelles", &self.groups, MAX_IDS)?;
        distinct("destinations", &self.destinations, MAX_DESTINATIONS)?;
        if self.account.is_empty() || !is_text(&self.account, MAX_ACCOUNT) {
            return Err(invalid(format!(
                "compte : de 1 à {MAX_ACCOUNT} caractères, sans caractère de contrôle ni blanc \
                 aux extrémités"
            )));
        }
        if !is_text(&self.settings.label, MAX_LABEL) {
            return Err(invalid(format!(
                "libellé : {MAX_LABEL} caractères au plus, sans caractère de contrôle ni blanc \
                 aux extrémités"
            )));
        }
        self.destinations.iter().try_for_each(Destination::check)
    }
}

impl Destination {
    fn check(&self) -> Result<(), VaultError> {
        // An address in its canonical form only: compared as text later.
        let address = self
            .host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_string() == self.host);
        if !address && !is_dns_name(&self.host) {
            return Err(invalid(format!(
                "destination « {} » : adresse IP ou nom DNS en minuscules attendu",
                self.host
            )));
        }
        if self.port == 0 {
            return Err(invalid(format!("destination « {} » : port 0", self.host)));
        }
        let ok = match &self.identity {
            Identity::CertificateSha256(v) => {
                v.len() == 64
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            }
            Identity::PkiName(v) => is_dns_name(v),
            Identity::SshHostKey(v) => v.strip_prefix("SHA256:").is_some_and(|d| {
                d.len() == 43
                    && d.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
            }),
        };
        if ok {
            Ok(())
        } else {
            Err(invalid(format!(
                "destination « {} » : preuve d'identité mal formée",
                self.host
            )))
        }
    }

    /// Parses `host:port,kind=value`, the form of the command line; an
    /// IPv6 address is between brackets.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`].
    pub fn parse(text: &str) -> Result<Self, VaultError> {
        let form = || {
            invalid(format!(
                "destination « {text} » : attendu hôte:port,certificate-sha256=…, \
                 hôte:port,pki-name=… ou hôte:port,ssh-host-key=SHA256:…"
            ))
        };
        let (address, identity) = text.split_once(',').ok_or_else(form)?;
        let (host, port) = address.rsplit_once(':').ok_or_else(form)?;
        let host = match host.strip_prefix('[') {
            Some(inner) => inner.strip_suffix(']').ok_or_else(form)?,
            None if host.contains(':') => return Err(form()),
            None => host,
        };
        let (kind, value) = identity.split_once('=').ok_or_else(form)?;
        let value = value.to_owned();
        let destination = Self {
            host: host.to_owned(),
            port: port.parse().map_err(|_| form())?,
            identity: match kind {
                "certificate-sha256" => Identity::CertificateSha256(value),
                "pki-name" => Identity::PkiName(value),
                "ssh-host-key" => Identity::SshHostKey(value),
                _ => return Err(form()),
            },
        };
        destination.check()?;
        Ok(destination)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn scope() -> Scope {
        Scope {
            kind: Kind::Password,
            resources: vec![Id::from_bytes([1; 16])],
            account: "CORP\\svc-backup".into(),
            groups: vec![Id::from_bytes([2; 16])],
            destinations: vec![
                Destination::parse("srv1.corp.example:3389,pki-name=srv1.corp.example").unwrap(),
            ],
            settings: Settings::default(),
        }
    }

    #[test]
    fn a_sheet_round_trips_and_is_strict() {
        let sheet = Sheet::new(scope()).unwrap();
        let bytes = sheet.encode().unwrap();
        assert_eq!(Sheet::decode(&bytes), Some(sheet));
        let text = String::from_utf8(bytes).unwrap();
        for (from, to) in [
            ("\"format\":1", "\"format\":2"),
            ("\"disabled\":false", "\"disabled\":false,\"x\":1"),
            ("\"current_version\":1", "\"current_version\":0"),
            ("\"kind\":\"password\"", "\"kind\":\"ssh-key\""),
            ("\"port\":3389", "\"port\":0"),
        ] {
            assert!(text.contains(from), "{from}");
            assert!(
                Sheet::decode(text.replace(from, to).as_bytes()).is_none(),
                "{to}"
            );
        }
    }

    #[test]
    fn bounds_of_a_sheet() {
        let refused = |change: fn(&mut Scope)| {
            let mut s = scope();
            change(&mut s);
            assert_eq!(s.check().unwrap_err().code(), "VLT-E021", "{s:?}");
        };
        refused(|s| s.resources.clear());
        refused(|s| s.resources.push(s.resources[0]));
        refused(|s| s.groups.clear());
        refused(|s| s.groups = (0..65).map(|i| Id::from_bytes([i; 16])).collect());
        refused(|s| s.destinations.clear());
        refused(|s| s.destinations.push(s.destinations[0].clone()));
        refused(|s| s.account.clear());
        refused(|s| s.account = " a".into());
        refused(|s| s.account = "a\nb".into());
        refused(|s| s.settings.label = "x".repeat(129));
    }

    #[test]
    fn destinations() {
        let sha = "ab".repeat(32);
        let key = format!("SHA256:{}", "A".repeat(43));
        for ok in [
            format!("10.0.0.1:3389,certificate-sha256={sha}"),
            format!("[2001:db8::1]:5900,certificate-sha256={sha}"),
            format!("srv-1:22,ssh-host-key={key}"),
        ] {
            assert!(Destination::parse(&ok).is_ok(), "{ok}");
        }
        for bad in [
            String::new(),
            "srv:22".into(),
            format!("SRV:22,ssh-host-key={key}"),
            format!("2001:db8::1:22,ssh-host-key={key}"),
            format!("[2001:DB8::1]:22,ssh-host-key={key}"),
            format!("010.0.0.1:22,ssh-host-key={key}"),
            format!("srv:0,ssh-host-key={key}"),
            format!("srv:99999,ssh-host-key={key}"),
            format!("srv:3389,certificate-sha256={}", sha.to_uppercase()),
            "srv:22,ssh-host-key=SHA256:abc".into(),
            "srv:3389,pki-name=*.corp".into(),
            "srv:3389,none=".into(),
        ] {
            assert!(Destination::parse(&bad).is_err(), "{bad}");
        }
    }

    proptest! {
        #[test]
        fn decoding_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            prop_assert!(Sheet::decode(&bytes).is_none());
        }

        #[test]
        fn any_accepted_destination_has_a_canonical_host(text in "[a-z0-9.:\\[\\]-]{1,20},pki-name=[a-z.]{1,8}") {
            if let Ok(d) = Destination::parse(&text) {
                prop_assert_eq!(d.host.to_lowercase(), d.host.clone());
                prop_assert!(!d.host.contains(['[', ']']));
            }
        }
    }
}
