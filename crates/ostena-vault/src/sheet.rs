//! The sheet of a secret (ADR-0038, section 5): what it opens, for which
//! gateway groups, and where it may be presented.
//!
//! A sheet is stored as JSON, and its tag covers the exact bytes stored
//! ([`ostena_crypto::vault::MasterKey::tag`]): it is decoded only once
//! authenticated, and strictly.

use std::collections::BTreeSet;

pub use ostena_vault_proto::destination::{Destination, Identity, MAX_DESTINATIONS};
use serde::{Deserialize, Serialize};

use crate::error::VaultError;
use crate::id::Id;

/// Version of the JSON of a sheet.
const FORMAT: u8 = 1;
/// Most resources, and most groups, of a sheet.
pub const MAX_IDS: usize = 64;
/// Longest account, in characters.
const MAX_ACCOUNT: usize = 256;
/// Longest label, in characters.
const MAX_LABEL: usize = 128;

/// Type of a secret. Its number is in the binding of the versions and in the
/// index of the accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum Kind {
    /// A password: RDP, VNC, web application.
    Password = 1,
    /// No secret: a certificate for each SSH session (ADR-0038, section 11).
    SshCertificate = 2,
}

impl Kind {
    /// The version of a new sheet: 0 when there is nothing to keep.
    fn first_version(self) -> u32 {
        match self {
            Self::Password => 1,
            Self::SshCertificate => 0,
        }
    }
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
    /// not pass for it. Always 0 for an SSH certificate.
    pub current_version: u32,
    /// No longer usable, for good.
    pub disabled: bool,
}

impl Sheet {
    /// The sheet of a new secret, at its first version.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] naming the field.
    pub fn new(scope: Scope) -> Result<Self, VaultError> {
        scope.check()?;
        Ok(Self {
            format: FORMAT,
            current_version: scope.kind.first_version(),
            scope,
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
        let version = match sheet.scope.kind {
            Kind::Password => sheet.current_version > 0,
            Kind::SshCertificate => sheet.current_version == 0,
        };
        (sheet.format == FORMAT && version && sheet.scope.check().is_ok()).then_some(sheet)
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
        let ssh = self.kind == Kind::SshCertificate;
        if ssh && self.account.len() > MAX_ACCOUNT {
            return Err(invalid(format!(
                "compte : {MAX_ACCOUNT} octets au plus dans un certificat SSH"
            )));
        }
        for d in &self.destinations {
            d.check().map_err(invalid)?;
            if matches!(d.identity, Identity::SshHostKey(_)) != ssh {
                return Err(invalid(format!(
                    "destination « {} » : ssh-host-key pour un certificat SSH, et pour lui seul",
                    d.host
                )));
            }
        }
        Ok(())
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
    fn an_ssh_sheet_has_no_version_and_names_host_keys() {
        let key = format!("ssh-host-key=SHA256:{}", "A".repeat(43));
        let mut ssh = scope();
        ssh.kind = Kind::SshCertificate;
        assert_eq!(ssh.check().unwrap_err().code(), "VLT-E021");
        ssh.destinations = vec![Destination::parse(&format!("srv1:22,{key}")).unwrap()];
        let sheet = Sheet::new(ssh.clone()).unwrap();
        assert_eq!(sheet.current_version, 0);
        let text = String::from_utf8(sheet.encode().unwrap()).unwrap();
        assert_eq!(Sheet::decode(text.as_bytes()), Some(sheet));
        assert!(text.contains("\"kind\":\"ssh-certificate\""));
        let other = text.replace("\"current_version\":0", "\"current_version\":1");
        assert!(Sheet::decode(other.as_bytes()).is_none());
        // 129 characters, 258 bytes: too long for a certificate only.
        ssh.account = "é".repeat(129);
        assert_eq!(ssh.check().unwrap_err().code(), "VLT-E021");
        let mut password = scope();
        password.account = "é".repeat(129);
        assert!(password.check().is_ok());
        password.destinations.extend(ssh.destinations);
        assert_eq!(password.check().unwrap_err().code(), "VLT-E021");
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
