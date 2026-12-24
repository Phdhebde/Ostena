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
    /// The password of the account that resets those of a directory
    /// (ADR-0038, section 12): used by the vault itself, never released.
    RotationAccount = 3,
}

impl Kind {
    /// The version of a new sheet: 0 when there is nothing to keep.
    fn first_version(self) -> u32 {
        match self {
            Self::Password | Self::RotationAccount => 1,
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
    /// How its password is rotated; none: by hand only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotation: Option<Rotation>,
    /// Whether a person may see the password (ADR-0038, section 13);
    /// absent: nobody.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkout: Option<Checkout>,
}

/// Minutes between the display of a password and its change.
pub const CHECKOUT_MINS: std::ops::RangeInclusive<u16> = 5..=60;

/// How a password is shown to a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkout {
    /// It is changed this long after, in minutes, whatever uses it.
    pub minutes: u16,
}

/// Shortest and longest password drawn, in characters.
pub const PASSWORD_LENGTH: std::ops::RangeInclusive<u8> = 24..=127;
/// Longest distinguished name.
const MAX_DN: usize = 1024;
/// Longest name of a Linux account.
const MAX_UNIX_NAME: usize = 32;

/// How the password of a sheet is rotated (ADR-0038, section 12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotation {
    /// Through what.
    pub method: Method,
    /// At this age, in days; none: never for its age.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every_days: Option<u16>,
    /// Once the last session that uses it is over.
    pub after_session: bool,
    /// Characters of the passwords drawn.
    pub length: u8,
    /// Without punctuation.
    pub alphanumeric: bool,
}

/// Who changes a password, and where. One server: the one where both
/// passwords are tried when an answer is lost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Method {
    /// The reset of `unicodePwd`, over LDAPS.
    ActiveDirectory {
        /// The sheet of the account that resets it, whose only destination
        /// is the domain controller.
        credential: Id,
        /// Distinguished name of the account to change.
        dn: String,
    },
    /// `chpasswd` over SSH, with a certificate of the vault.
    Linux {
        /// The machine, by its host key.
        server: Destination,
        /// The account of the machine that may run it.
        user: String,
    },
}

impl Method {
    /// Its name in the journal.
    pub fn name(&self) -> &'static str {
        match self {
            Self::ActiveDirectory { .. } => "active-directory",
            Self::Linux { .. } => "linux",
        }
    }
}

/// A name that `useradd` accepts: neither `:` nor an end of line, which
/// `chpasswd` would read as another account.
fn is_unix_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= MAX_UNIX_NAME
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.".contains(&b))
}

impl Rotation {
    fn check(&self, scope: &Scope) -> Result<(), VaultError> {
        if scope.kind != Kind::Password {
            return Err(invalid(
                "rotation : pour une fiche de type password seulement",
            ));
        }
        if !PASSWORD_LENGTH.contains(&self.length) {
            return Err(invalid(format!(
                "longueur des mots de passe : de {} à {} caractères",
                PASSWORD_LENGTH.start(),
                PASSWORD_LENGTH.end()
            )));
        }
        if self.every_days.is_some_and(|d| !(1..=3650).contains(&d)) {
            return Err(invalid("rotation planifiée : de 1 à 3650 jours"));
        }
        match &self.method {
            Method::ActiveDirectory { dn, .. } => {
                if dn.is_empty() || !is_text(dn, MAX_DN) || !dn.contains('=') {
                    return Err(invalid("nom distinctif du compte attendu (CN=…,OU=…,DC=…)"));
                }
            }
            Method::Linux { server, user } => {
                server.check().map_err(invalid)?;
                if !matches!(server.identity, Identity::SshHostKey(_)) {
                    return Err(invalid("machine de la rotation : ssh-host-key attendu"));
                }
                if !is_unix_name(user) || !is_unix_name(&scope.account) {
                    return Err(invalid(
                        "rotation Linux : comptes en minuscules, chiffres, « _ », « - » et « . », \
                         32 caractères au plus",
                    ));
                }
                if *user == scope.account {
                    return Err(invalid(
                        "le compte de rotation ne change pas son propre mot de passe",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Where a rotation stands. Written, and committed, before what it
/// announces is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    /// The next password is sealed and recorded. The one in use is still
    /// valid, or a request that was believed lost made the next one valid:
    /// the same is sent again, never another.
    Prepared,
    /// It may have been sent: either may be valid.
    Applying,
    /// The target accepts neither.
    Incident,
}

impl Stage {
    /// Its name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Applying => "applying",
            Self::Incident => "incident",
        }
    }
}

/// A rotation not concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// Where it stands.
    pub stage: Stage,
    /// The next version. In an incident, the one in use if no change was
    /// under way when the target refused it.
    pub version: u32,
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
    /// The rotation in progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Change>,
}

impl Sheet {
    /// The last version there may be.
    pub fn last_version(&self) -> u32 {
        self.change.map_or(self.current_version, |c| c.version)
    }

    fn change_is_possible(&self) -> bool {
        self.change.is_none_or(|c| {
            self.scope.settings.rotation.is_some()
                && (c.version > self.current_version
                    || (c.stage == Stage::Incident && c.version == self.current_version))
        })
    }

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
            change: None,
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
            Kind::Password | Kind::RotationAccount => sheet.current_version > 0,
            Kind::SshCertificate => sheet.current_version == 0,
        };
        (sheet.format == FORMAT
            && version
            && sheet.change_is_possible()
            && sheet.scope.check().is_ok())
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

impl Scope {
    /// Bounds and forms.
    ///
    /// # Errors
    ///
    /// [`VaultError::Invalid`] naming the field.
    pub fn check(&self) -> Result<(), VaultError> {
        if self.kind == Kind::RotationAccount {
            if !self.resources.is_empty() || !self.groups.is_empty() {
                return Err(invalid(
                    "compte de rotation : ni ressource ni groupe, il n'est jamais libéré",
                ));
            }
            if !matches!(&self.destinations[..], [d] if matches!(d.identity, Identity::PkiName(_)))
            {
                return Err(invalid(
                    "compte de rotation : une destination, le contrôleur de domaine, avec pki-name",
                ));
            }
        } else {
            distinct("ressources", &self.resources, MAX_IDS)?;
            distinct("groupes de passerelles", &self.groups, MAX_IDS)?;
        }
        distinct("destinations", &self.destinations, MAX_DESTINATIONS)?;
        if let Some(rotation) = &self.settings.rotation {
            rotation.check(self)?;
        }
        if let Some(checkout) = self.settings.checkout {
            if !CHECKOUT_MINS.contains(&checkout.minutes) {
                return Err(invalid(format!(
                    "consultation : changement du mot de passe de {} à {} minutes après",
                    CHECKOUT_MINS.start(),
                    CHECKOUT_MINS.end()
                )));
            }
            if self.settings.rotation.is_none() {
                return Err(invalid(
                    "consultation sans rotation : le mot de passe vu resterait en service \
                     (ostena vault rotation set)",
                ));
            }
        }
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

    fn linux() -> Scope {
        let mut s = scope();
        s.account = "svc".into();
        s.settings.rotation = Some(Rotation {
            method: Method::Linux {
                server: Destination::parse(&format!(
                    "srv1:22,ssh-host-key=SHA256:{}",
                    "A".repeat(43)
                ))
                .unwrap(),
                user: "ostena-rotation".into(),
            },
            every_days: Some(30),
            after_session: true,
            length: 24,
            alphanumeric: false,
        });
        s
    }

    #[test]
    fn bounds_of_a_rotation() {
        assert!(linux().check().is_ok());
        let refused = |change: fn(&mut Scope, &mut Rotation)| {
            let mut s = linux();
            let mut r = s.settings.rotation.take().unwrap();
            change(&mut s, &mut r);
            s.settings.rotation = Some(r);
            assert_eq!(s.check().unwrap_err().code(), "VLT-E021", "{s:?}");
        };
        refused(|_, r| r.length = 23);
        refused(|_, r| r.length = 128);
        refused(|_, r| r.every_days = Some(0));
        // `chpasswd` would read two accounts.
        refused(|s, _| s.account = "svc:x".into());
        refused(|s, _| s.account = "CORP\\svc".into());
        refused(|s, _| s.account = "ostena-rotation".into());
        refused(|_, r| {
            r.method = Method::ActiveDirectory {
                credential: Id::from_bytes([3; 16]),
                dn: "svc".into(),
            };
        });
        refused(|s, _| {
            s.kind = Kind::RotationAccount;
            (s.resources, s.groups) = (vec![], vec![]);
        });
    }

    #[test]
    fn a_password_is_shown_only_if_it_changes_after() {
        let mut s = linux();
        for (minutes, admitted) in [(4, false), (5, true), (60, true), (61, false)] {
            s.settings.checkout = Some(Checkout { minutes });
            assert_eq!(s.check().is_ok(), admitted, "{minutes}");
        }
        s.settings.checkout = Some(Checkout { minutes: 15 });
        s.settings.rotation = None;
        assert_eq!(s.check().unwrap_err().code(), "VLT-E021");
    }

    #[test]
    fn a_rotation_account_is_for_the_vault_alone() {
        let mut s = scope();
        s.kind = Kind::RotationAccount;
        assert_eq!(s.check().unwrap_err().code(), "VLT-E021");
        (s.resources, s.groups) = (vec![], vec![]);
        assert!(s.check().is_ok());
        s.destinations
            .push(Destination::parse("dc2:636,pki-name=dc2").unwrap());
        assert_eq!(s.check().unwrap_err().code(), "VLT-E021");
    }

    #[test]
    fn a_change_in_progress_is_after_the_version_in_use() {
        let sheet = |stage, version| {
            let mut sheet = Sheet::new(linux()).unwrap();
            sheet.change = Some(Change { stage, version });
            sheet
        };
        for (stage, version, possible) in [
            (Stage::Prepared, 2, true),
            (Stage::Applying, 7, true),
            (Stage::Applying, 1, false),
            (Stage::Incident, 1, true),
            (Stage::Incident, 0, false),
        ] {
            let sheet = sheet(stage, version);
            let read = Sheet::decode(&sheet.encode().unwrap());
            assert_eq!(read, possible.then_some(sheet));
        }
        // None without the method that could conclude it.
        let mut orphan = sheet(Stage::Applying, 2);
        orphan.scope.settings.rotation = None;
        assert_eq!(Sheet::decode(&orphan.encode().unwrap()), None);
        // Nothing of all this in the bytes of a sheet without rotation.
        let plain = String::from_utf8(Sheet::new(scope()).unwrap().encode().unwrap()).unwrap();
        assert!(!plain.contains("rotation") && !plain.contains("change"));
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
