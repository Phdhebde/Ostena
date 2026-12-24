//! The certificate that opens one session on an SSH target (ADR-0038,
//! section 11): issued by the vault for a key that the agent made for this
//! session, checked by the agent before it is used.
//!
//! It names one account, lives five minutes and serves from the addresses of
//! the agent only (`source-address`). Its extensions are what the grant
//! allows, plus a terminal. Its key identifier is the one of the grant: the
//! log of `sshd` (`ID <jti> (serial <n>) CA …`) leads to the session.
//!
//! Without the SSH library, as [`crate::cert`]: the vault links no other
//! cryptography than `ostena-crypto`.

use std::fmt::Write as _;
use std::net::IpAddr;

use ostena_crypto::p256::{SigningKey, VerifyingKey};
use ostena_grant::Rights;

use crate::cert::{
    self, CertError, Certificate, Kind, MAX_TEXT, PERMIT_PTY, Template, format_uuid, issue as sign,
};

/// Validity of a certificate, from its issue.
pub const VALIDITY_SECS: u64 = 5 * 60;
/// It starts this long in the past: the clock of the target may be late.
pub const BACKDATED_SECS: u64 = 60;
/// Most networks of a `source-address`.
pub const MAX_SOURCES: usize = 8;
/// The only critical option.
const SOURCE_ADDRESS: &str = "source-address";
/// Largest serial number: exact in a JSON number too.
const SERIAL_MASK: u64 = (1 << 53) - 1;

/// The extension that `sshd` asks for each function that a grant allows.
/// Never `permit-user-rc`, which runs a file of the account.
const FUNCTIONS: [(Rights, &str); 3] = [
    (Rights::SSH_PORT_FORWARDING, "permit-port-forwarding"),
    (Rights::SSH_AGENT_FORWARDING, "permit-agent-forwarding"),
    (Rights::SSH_X11_FORWARDING, "permit-X11-forwarding"),
];

/// An address or a network that an agent connects from, in the only form
/// `sshd` accepts: canonical, host bits at zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    address: IpAddr,
    prefix: u8,
}

impl Source {
    /// Parses `address` or `address/prefix`. Refuses everything (`/0`), an
    /// address written in a form that is not the canonical one, and host
    /// bits that are not zero.
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let ip: IpAddr = address.parse().ok()?;
        if ip.to_canonical().to_string() != address || ip.is_unspecified() || ip.is_multicast() {
            return None;
        }
        let (bits, width) = match ip {
            IpAddr::V4(v4) => (u128::from(v4.to_bits()), 32u8),
            IpAddr::V6(v6) => (v6.to_bits(), 128),
        };
        let prefix = match prefix {
            None => width,
            Some(text) => {
                let prefix: u8 = text.parse().ok()?;
                (prefix.to_string() == text).then_some(prefix)?
            }
        };
        if !(1..=width).contains(&prefix) {
            return None;
        }
        let host = u32::from(width - prefix);
        let host_bits = 1u128.checked_shl(host).map_or(u128::MAX, |b| b - 1);
        (bits & host_bits == 0).then_some(Self {
            address: ip,
            prefix,
        })
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let width = if self.address.is_ipv4() { 32 } else { 128 };
        if self.prefix == width {
            write!(f, "{}", self.address)
        } else {
            write!(f, "{}/{}", self.address, self.prefix)
        }
    }
}

/// What a certificate is for.
#[derive(Debug, Clone, Copy)]
pub struct Session<'a> {
    /// The key made for the session.
    pub key: &'a VerifyingKey,
    /// The account on the target.
    pub account: &'a str,
    /// Identifier of the grant.
    pub jti: [u8; 16],
    /// What the grant allows.
    pub rights: Rights,
    /// Unix time, seconds.
    pub now: u64,
}

impl Session<'_> {
    fn extensions(&self) -> impl Iterator<Item = &'static str> {
        let rights = self.rights;
        FUNCTIONS
            .into_iter()
            .filter(move |(right, _)| rights.contains(*right))
            .map(|(_, name)| name)
            .chain([PERMIT_PTY])
    }
}

/// A certificate just issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    /// Its binary form.
    pub blob: Vec<u8>,
    /// Its serial number, random.
    pub serial: u64,
    /// End of its validity (Unix seconds).
    pub valid_before: u64,
}

/// Issues the certificate of `session`, of use from `sources` only.
///
/// # Errors
///
/// [`CertError::Refused`] without a source, with too many, or for an account
/// that is empty or of more than 256 bytes; [`CertError::Issue`].
pub fn issue(
    session: &Session<'_>,
    sources: &[Source],
    authority: &SigningKey,
) -> Result<Issued, CertError> {
    if !(1..=MAX_SOURCES).contains(&sources.len()) {
        return Err(CertError::Refused("de 1 à 8 adresses d'origine attendues"));
    }
    if session.account.is_empty() || session.account.len() > MAX_TEXT {
        return Err(CertError::Refused("compte vide ou de plus de 256 octets"));
    }
    let mut list = String::new();
    for source in sources {
        let separator = if list.is_empty() { "" } else { "," };
        let _ = write!(list, "{separator}{source}");
    }
    let mut option = Vec::with_capacity(4 + list.len());
    cert::put_string(&mut option, list.as_bytes());
    let serial = ostena_crypto::rand::array::<8>().map_err(|_| CertError::Issue("aléa"))?;
    let serial = u64::from_be_bytes(serial) & SERIAL_MASK;
    let valid_before = session.now.saturating_add(VALIDITY_SECS);
    let template = Template {
        kind: Kind::User,
        public: *session.key,
        serial,
        key_id: format_uuid(&session.jti),
        principals: vec![session.account.to_owned()],
        valid_after: session.now.saturating_sub(BACKDATED_SECS),
        valid_before,
        critical_options: vec![(SOURCE_ADDRESS.to_owned(), option)],
        extensions: session
            .extensions()
            .map(|name| (name.to_owned(), Vec::new()))
            .collect(),
    };
    Ok(Issued {
        blob: sign(&template, authority)?,
        serial,
        valid_before,
    })
}

/// The only command that a rotation runs on a machine (ADR-0038, section
/// 12). It reads `account:password` on its standard input.
pub const ROTATION_COMMAND: &str = "/usr/bin/sudo -n /usr/sbin/chpasswd";
const FORCE_COMMAND: &str = "force-command";

/// Issues the certificate that lets the vault itself change passwords as
/// `user`, for a key that never leaves it: [`ROTATION_COMMAND`] and nothing
/// else, neither terminal nor forwarding. No `source-address`: the vault
/// does not know how the machine sees it. `sheet` is in the key identifier.
///
/// # Errors
///
/// [`CertError::Refused`] for a `user` that is empty or too long;
/// [`CertError::Issue`].
pub fn issue_rotation(
    key: &VerifyingKey,
    user: &str,
    sheet: [u8; 16],
    now: u64,
    authority: &SigningKey,
) -> Result<Vec<u8>, CertError> {
    if user.is_empty() || user.len() > MAX_TEXT {
        return Err(CertError::Refused("compte vide ou de plus de 256 octets"));
    }
    let mut command = Vec::with_capacity(4 + ROTATION_COMMAND.len());
    cert::put_string(&mut command, ROTATION_COMMAND.as_bytes());
    let serial = ostena_crypto::rand::array::<8>().map_err(|_| CertError::Issue("aléa"))?;
    let template = Template {
        kind: Kind::User,
        public: *key,
        serial: u64::from_be_bytes(serial) & SERIAL_MASK,
        key_id: format!("rotation {}", format_uuid(&sheet)),
        principals: vec![user.to_owned()],
        valid_after: now.saturating_sub(BACKDATED_SECS),
        valid_before: now.saturating_add(VALIDITY_SECS),
        critical_options: vec![(FORCE_COMMAND.to_owned(), command)],
        extensions: Vec::new(),
    };
    sign(&template, authority)
}

/// Checks that `blob` is the certificate of `session`, and nothing wider: a
/// relay that put one of its own in the answer is told here. The authority
/// is not known to the agent, `sshd` judges it.
///
/// # Errors
///
/// [`CertError`], for what differs.
pub fn check<'a>(blob: &'a [u8], session: &Session<'_>) -> Result<Certificate<'a>, CertError> {
    let read = cert::parse(blob)?;
    read.verify(&[read.authority])?;
    if read.kind != Kind::User || read.public != *session.key {
        return Err(CertError::Refused(
            "il n'est pas pour la clé de cette session",
        ));
    }
    if read.principals != [session.account] || read.key_id != format_uuid(&session.jti) {
        return Err(CertError::Refused(
            "il est pour un autre compte ou un autre accès",
        ));
    }
    if !matches!(&read.critical_options[..], [(name, _)] if *name == SOURCE_ADDRESS) {
        return Err(CertError::Refused("option critique inattendue"));
    }
    let allowed = |name: &str| session.extensions().any(|e| e == name);
    if !read
        .extensions
        .iter()
        .all(|(name, data)| allowed(name) && data.is_empty())
    {
        return Err(CertError::Refused("extension que l'accès ne permet pas"));
    }
    cert::check_dates(&read, session.now)?;
    if read.valid_before - read.valid_after > VALIDITY_SECS + BACKDATED_SECS {
        return Err(CertError::Refused("validité trop longue"));
    }
    Ok(read)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn key() -> SigningKey {
        SigningKey::generate().unwrap().0
    }

    fn sources(list: &[&str]) -> Vec<Source> {
        list.iter().map(|s| Source::parse(s).unwrap()).collect()
    }

    #[test]
    fn sources_have_one_form() {
        for ok in ["10.0.0.7", "10.0.0.0/24", "2001:db8::/64", "2001:db8::7"] {
            assert_eq!(Source::parse(ok).unwrap().to_string(), ok);
        }
        assert_eq!(
            Source::parse("10.0.0.7/32").unwrap().to_string(),
            "10.0.0.7"
        );
        for bad in [
            "",
            "0.0.0.0/0",
            "::/0",
            "0.0.0.0",
            "10.0.0.7/24",
            "10.0.0.0/33",
            "10.0.0.0/08",
            "10.0.0.0/+8",
            "010.0.0.7",
            "2001:DB8::7",
            "::ffff:10.0.0.7",
            "10.0.0.7,10.0.0.8",
            "srv",
            "10.0.0.7 ",
            "224.0.0.1",
            "!10.0.0.7",
        ] {
            assert_eq!(Source::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_certificate_holds_what_the_grant_allows() {
        let (authority, own) = (key(), key());
        let public = own.verifying_key();
        let mut session = Session {
            key: &public,
            account: "CORP\\svc",
            jti: [7; 16],
            rights: Rights::NONE,
            now: NOW,
        };
        let from = sources(&["10.0.0.7", "2001:db8::/64"]);
        let issued = issue(&session, &from, &authority).unwrap();
        let read = check(&issued.blob, &session).unwrap();
        assert_eq!(read.key_id, "07070707-0707-0707-0707-070707070707");
        assert_eq!(read.principals, ["CORP\\svc"]);
        assert_eq!((read.valid_after, read.valid_before), (NOW - 60, NOW + 300));
        assert_eq!(read.serial, issued.serial);
        assert_eq!(read.extensions, [("permit-pty", &b""[..])]);
        assert_eq!(read.authority, authority.verifying_key());
        let option = b"\x00\x00\x00\x16".iter().chain(b"10.0.0.7,2001:db8::/64");
        assert_eq!(
            read.critical_options,
            [("source-address", &option.copied().collect::<Vec<u8>>()[..])]
        );

        session.rights = Rights::SSH_PORT_FORWARDING
            .with(Rights::SSH_AGENT_FORWARDING)
            .with(Rights::SSH_X11_FORWARDING);
        let wide = issue(&session, &from, &authority).unwrap();
        let read = check(&wide.blob, &session).unwrap();
        let names: Vec<_> = read.extensions.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            [
                "permit-X11-forwarding",
                "permit-agent-forwarding",
                "permit-port-forwarding",
                "permit-pty"
            ]
        );
        // More than the grant of the session allows.
        session.rights = Rights::SSH_PORT_FORWARDING;
        assert!(check(&wide.blob, &session).is_err());
        assert!(check(&issued.blob, &session).is_ok());
    }

    #[test]
    fn another_certificate_is_refused() {
        let (authority, own, other) = (key(), key(), key());
        let (public, stranger) = (own.verifying_key(), other.verifying_key());
        let session = Session {
            key: &public,
            account: "svc",
            jti: [7; 16],
            rights: Rights::NONE,
            now: NOW,
        };
        let from = sources(&["10.0.0.7"]);
        let blob = issue(&session, &from, &authority).unwrap().blob;
        for wrong in [
            Session {
                key: &stranger,
                ..session
            },
            Session {
                account: "root",
                ..session
            },
            Session {
                jti: [8; 16],
                ..session
            },
            Session {
                now: NOW + 300,
                ..session
            },
            Session {
                now: NOW - 121,
                ..session
            },
        ] {
            assert!(check(&blob, &wrong).is_err(), "{wrong:?}");
        }
        let template = |change: fn(&mut Template)| {
            let mut t = Template {
                kind: Kind::User,
                public,
                serial: 1,
                key_id: format_uuid(&[7; 16]),
                principals: vec!["svc".into()],
                valid_after: NOW - 60,
                valid_before: NOW + 300,
                critical_options: vec![(SOURCE_ADDRESS.into(), vec![])],
                extensions: vec![],
            };
            change(&mut t);
            sign(&t, &authority).unwrap()
        };
        assert!(check(&template(|_| ()), &session).is_ok());
        for change in [
            (|t| t.kind = Kind::Host) as fn(&mut Template),
            |t| t.principals.push("root".into()),
            |t| t.principals.clear(),
            |t| t.critical_options.clear(),
            |t| t.critical_options.push(("force-command".into(), vec![])),
            |t| t.extensions.push(("permit-user-rc".into(), vec![])),
            |t| t.valid_before = NOW + 301,
        ] {
            assert!(check(&template(change), &session).is_err());
        }
        assert!(issue(&session, &[], &authority).is_err());
        assert!(issue(&session, &[from[0]; 9], &authority).is_err());
        for account in ["", &"x".repeat(257)] {
            assert!(issue(&Session { account, ..session }, &from, &authority).is_err());
        }
    }

    #[test]
    fn a_rotation_certificate_runs_one_command() {
        let (authority, own) = (key(), key());
        let public = own.verifying_key();
        let blob = issue_rotation(&public, "ostena-rotation", [7; 16], NOW, &authority).unwrap();
        let read = cert::parse(&blob).unwrap();
        read.verify(&[authority.verifying_key()]).unwrap();
        assert_eq!(read.principals, ["ostena-rotation"]);
        assert_eq!(read.key_id, "rotation 07070707-0707-0707-0707-070707070707");
        assert_eq!(read.extensions, []);
        let (name, data) = read.critical_options[0];
        assert_eq!((name, read.critical_options.len()), ("force-command", 1));
        assert_eq!(data[4..], *ROTATION_COMMAND.as_bytes());
        assert_eq!((read.valid_after, read.valid_before), (NOW - 60, NOW + 300));
        // An agent never takes it for the one of a session.
        let session = Session {
            key: &public,
            account: "ostena-rotation",
            jti: [7; 16],
            rights: Rights::NONE,
            now: NOW,
        };
        assert!(check(&blob, &session).is_err());
        assert!(issue_rotation(&public, "", [7; 16], NOW, &authority).is_err());
    }

    proptest! {
        #[test]
        fn a_source_reads_back(text in "[0-9a-f.:/]{1,24}") {
            if let Some(source) = Source::parse(&text) {
                prop_assert_eq!(Source::parse(&source.to_string()), Some(source));
            }
        }
    }
}
