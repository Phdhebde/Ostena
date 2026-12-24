//! Where a secret may be presented (ADR-0038, section 5): declared at the
//! vault, given to the agent with the secret, compared by the agent with
//! the target it is about to authenticate to.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Most destinations of a sheet, so of an answer.
pub const MAX_DESTINATIONS: usize = 32;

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
    /// SHA-256 of the public key of its certificate (`SubjectPublicKeyInfo`),
    /// 64 hexadecimal digits in lower case: what the gateway pins for a web
    /// application (ADR-0030).
    SpkiSha256(String),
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

/// What a gateway demands of the target it is about to open a session to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Demanded<'a> {
    /// The certificate with this SHA-256, and no other.
    CertificateSha256(&'a [u8; 32]),
    /// A certificate whose public key has this SHA-256, and no other.
    SpkiSha256(&'a [u8; 32]),
    /// A certificate for this name, issued by a PKI the gateway trusts.
    PkiName(&'a str),
    /// The SSH host key with this fingerprint (`SHA256:…`), and no other.
    SshHostKey(&'a str),
    /// Nothing that a sheet can name: no destination covers it.
    Nothing,
}

/// The target of a session, as the gateway resolved and pinned it.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// The name the core gave, if it is not an address.
    pub name: Option<&'a str>,
    /// Every address the gateway may connect to.
    pub addresses: &'a [IpAddr],
    /// TCP port.
    pub port: u16,
    /// What the gateway demands of it.
    pub identity: Demanded<'a>,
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

/// `a` and `b` are the same name, whatever their case and a final dot.
fn same_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

impl Destination {
    /// Bounds and forms.
    ///
    /// # Errors
    ///
    /// What is wrong, in French.
    pub fn check(&self) -> Result<(), String> {
        // An address in its canonical form only: compared as text later.
        let address = self
            .host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_string() == self.host);
        if !address && !is_dns_name(&self.host) {
            return Err(format!(
                "destination « {} » : adresse IP ou nom DNS en minuscules attendu",
                self.host.escape_debug()
            ));
        }
        if self.port == 0 {
            return Err(format!("destination « {} » : port 0", self.host));
        }
        let ok = match &self.identity {
            Identity::CertificateSha256(v) | Identity::SpkiSha256(v) => {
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
            Err(format!(
                "destination « {} » : preuve d'identité mal formée",
                self.host
            ))
        }
    }

    /// Parses `host:port,kind=value`, the form of the command line; an
    /// IPv6 address is between brackets.
    ///
    /// # Errors
    ///
    /// The expected form, in French.
    pub fn parse(text: &str) -> Result<Self, String> {
        let form = || {
            format!(
                "destination « {text} » : attendu hôte:port,certificate-sha256=…, \
                 hôte:port,spki-sha256=…, hôte:port,pki-name=… ou \
                 hôte:port,ssh-host-key=SHA256:…"
            )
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
                "spki-sha256" => Identity::SpkiSha256(value),
                "pki-name" => Identity::PkiName(value),
                "ssh-host-key" => Identity::SshHostKey(value),
                _ => return Err(form()),
            },
        };
        destination.check()?;
        Ok(destination)
    }

    /// Whether the secret may be presented to `target`: same port, same
    /// place, same proof of identity.
    ///
    /// A destination by name covers the target the core gave by that name,
    /// whatever its addresses: its identity is what tells it from another.
    /// A destination by address covers a target only if it is its single
    /// address: the gateway may connect to any of them.
    pub fn covers(&self, target: &Target<'_>) -> bool {
        let place = match self.host.parse::<IpAddr>() {
            Ok(ip) => {
                !target.addresses.is_empty()
                    && target
                        .addresses
                        .iter()
                        .all(|a| a.to_canonical() == ip.to_canonical())
            }
            Err(_) => target.name.is_some_and(|name| same_name(name, &self.host)),
        };
        let identity = match (&self.identity, target.identity) {
            (Identity::CertificateSha256(declared), Demanded::CertificateSha256(pinned))
            | (Identity::SpkiSha256(declared), Demanded::SpkiSha256(pinned)) => {
                pinned.map(|b| format!("{b:02x}")).concat() == *declared
            }
            (Identity::PkiName(declared), Demanded::PkiName(checked)) => {
                same_name(declared, checked)
            }
            (Identity::SshHostKey(declared), Demanded::SshHostKey(pinned)) => declared == pinned,
            _ => false,
        };
        self.port == target.port && place && identity
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn covers(declared: &str, target: &Target<'_>) -> bool {
        Destination::parse(declared).unwrap().covers(target)
    }

    #[test]
    fn a_target_is_covered_by_its_place_its_port_and_its_proof() {
        let one: [IpAddr; 1] = ["10.0.0.7".parse().unwrap()];
        let two: [IpAddr; 2] = ["10.0.0.7".parse().unwrap(), "10.0.0.8".parse().unwrap()];
        let pki = Target {
            name: Some("SRV1.corp.example"),
            addresses: &one,
            port: 3389,
            identity: Demanded::PkiName("srv1.corp.example"),
        };
        assert!(covers(
            "srv1.corp.example:3389,pki-name=srv1.corp.example",
            &pki
        ));
        assert!(covers("10.0.0.7:3389,pki-name=srv1.corp.example", &pki));
        for other in [
            "srv2.corp.example:3389,pki-name=srv1.corp.example",
            "srv1.corp.example:3390,pki-name=srv1.corp.example",
            "srv1.corp.example:3389,pki-name=srv2.corp.example",
            "10.0.0.8:3389,pki-name=srv1.corp.example",
        ] {
            assert!(!covers(other, &pki), "{other}");
        }
        let pin = [0xab; 32];
        let hex = "ab".repeat(32);
        let pinned = Target {
            identity: Demanded::CertificateSha256(&pin),
            ..pki
        };
        assert!(covers(
            &format!("10.0.0.7:3389,certificate-sha256={hex}"),
            &pinned
        ));
        assert!(!covers("10.0.0.7:3389,pki-name=srv1.corp.example", &pinned));
        let other = "cd".repeat(32);
        assert!(!covers(
            &format!("10.0.0.7:3389,certificate-sha256={other}"),
            &pinned
        ));
        // The key of a certificate is not the certificate.
        let spki = Target {
            identity: Demanded::SpkiSha256(&pin),
            ..pki
        };
        assert!(covers(&format!("10.0.0.7:3389,spki-sha256={hex}"), &spki));
        assert!(!covers(
            &format!("10.0.0.7:3389,spki-sha256={hex}"),
            &pinned
        ));
        assert!(!covers(
            &format!("10.0.0.7:3389,certificate-sha256={hex}"),
            &spki
        ));
        assert!(!covers(
            &format!("10.0.0.7:3389,spki-sha256={other}"),
            &spki
        ));
        // One declared address of a target that has two: not enough.
        let both = Target {
            addresses: &two,
            ..pinned
        };
        assert!(!covers(
            &format!("10.0.0.7:3389,certificate-sha256={hex}"),
            &both
        ));
        assert!(!covers(
            &format!("10.0.0.7:3389,certificate-sha256={hex}"),
            &Target {
                addresses: &[],
                ..pinned
            }
        ));
        // An SSH target is known by its host key, and by nothing else.
        let key = format!("SHA256:{}", "a".repeat(43));
        let ssh = Target {
            port: 22,
            identity: Demanded::SshHostKey(&key),
            ..pki
        };
        assert!(covers(&format!("10.0.0.7:22,ssh-host-key={key}"), &ssh));
        let other = format!("SHA256:{}b", "a".repeat(42));
        for other in [
            format!("10.0.0.7:22,ssh-host-key={other}"),
            format!("10.0.0.7:2222,ssh-host-key={key}"),
            format!("10.0.0.8:22,ssh-host-key={key}"),
            "10.0.0.7:22,pki-name=srv1.corp.example".to_owned(),
        ] {
            assert!(!covers(&other, &ssh), "{other}");
        }
        // Nothing proves the target: never covered.
        let blind = Target {
            identity: Demanded::Nothing,
            ..pki
        };
        assert!(!covers(
            "srv1.corp.example:3389,pki-name=srv1.corp.example",
            &blind
        ));
        // A target given by address is not one given by name.
        let nameless = Target { name: None, ..pki };
        assert!(!covers(
            "srv1.corp.example:3389,pki-name=srv1.corp.example",
            &nameless
        ));
    }
}
