//! The user name of the direct door: `account#target` (ADR-0028 section 2).
//!
//! The client types `account#target`, the last `#` separating the account
//! of the resource from the name of the target in the inventory. The NTLM
//! domain, when the client sends one (`CORP\admin#srv01`), belongs to the
//! account: `CORP\admin`. A UPN stays whole (`admin@corp.example#srv01`).
//!
//! The key of the table of the pending grants is the pair, compared without
//! ASCII case, as Windows compares account names.

use crate::error::RdpError;

/// Longest account name kept (domain included).
pub const MAX_ACCOUNT: usize = 256;
/// Longest target name (a DNS name).
pub const MAX_TARGET: usize = 253;

/// `account#target`, parsed and checked.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DirectLogin {
    account: String,
    target: String,
}

impl DirectLogin {
    /// The account of the resource, `DOMAIN\account`, `account@realm` or
    /// `account`, as typed.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// The name of the target, as typed.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The key of the pending grants: both names in ASCII lower case.
    pub fn key(&self) -> LoginKey {
        LoginKey {
            account: self.account.to_ascii_lowercase(),
            target: self.target.to_ascii_lowercase(),
        }
    }
}

/// The key of a pending direct grant: `(account, target)` without case.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LoginKey {
    /// Account, lower case.
    pub account: String,
    /// Target, lower case.
    pub target: String,
}

fn refused(why: &str) -> RdpError {
    RdpError::NativeLogin(why.to_owned())
}

fn valid_account(account: &str) -> bool {
    !account.is_empty()
        && account.len() <= MAX_ACCOUNT
        && account.chars().all(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '#' | '"'
                        | '/'
                        | '['
                        | ']'
                        | ':'
                        | ';'
                        | '|'
                        | '='
                        | ','
                        | '+'
                        | '*'
                        | '?'
                        | '<'
                        | '>'
                )
        })
        && account.matches('\\').count() <= 1
        && !account.starts_with('\\')
        && !account.ends_with('\\')
        && !account.starts_with('@')
        && !account.ends_with('@')
}

fn valid_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= MAX_TARGET
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !target.starts_with(['.', '-'])
        && !target.ends_with(['.', '-'])
}

/// Parses the user name of NTLM (or of `TSCredentials`) and its domain.
///
/// # Errors
///
/// `RDP-E028` ([`RdpError::NativeLogin`]): no `#`, empty or invalid
/// account or target.
pub fn parse(user: &str, domain: Option<&str>) -> Result<DirectLogin, RdpError> {
    let (account, target) = user
        .rsplit_once('#')
        .ok_or_else(|| refused("nom attendu : compte#cible"))?;
    let domain = domain.filter(|d| !d.is_empty());
    let account = match domain {
        Some(_) if account.contains('\\') || account.contains('@') => {
            return Err(refused("domaine en double avec le compte"));
        }
        Some(domain) => format!("{domain}\\{account}"),
        None => account.to_owned(),
    };
    if !valid_account(&account) {
        return Err(refused("compte invalide"));
    }
    if !valid_target(target) {
        return Err(refused("cible invalide"));
    }
    Ok(DirectLogin {
        account,
        target: target.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn forms_of_the_name() {
        let l = parse("admin#srv01", None).unwrap();
        assert_eq!((l.account(), l.target()), ("admin", "srv01"));
        let l = parse("admin#srv01", Some("CORP")).unwrap();
        assert_eq!((l.account(), l.target()), ("CORP\\admin", "srv01"));
        let l = parse("CORP\\admin#srv01.corp.example.test", Some("")).unwrap();
        assert_eq!(l.account(), "CORP\\admin");
        let l = parse("admin@corp.example#srv_01", None).unwrap();
        assert_eq!((l.account(), l.target()), ("admin@corp.example", "srv_01"));
        // The last `#` separates.
        assert!(parse("ad#min#srv01", None).is_err());
        assert_eq!(
            parse("Admin#SRV01", Some("corp")).unwrap().key(),
            parse("ADMIN#srv01", Some("CORP")).unwrap().key()
        );
    }

    #[test]
    fn refusals() {
        for (user, domain) in [
            ("admin", None),
            ("#srv01", None),
            ("admin#", None),
            ("admin#srv 01", None),
            ("admin#-srv", None),
            ("admin#srv01.", None),
            ("ad\u{0}min#srv01", None),
            ("a\\b\\c#srv01", None),
            ("CORP\\admin#srv01", Some("CORP")),
            ("\\admin#srv01", None),
            ("admin@#srv01", None),
            ("admin:x#srv01", None),
        ] {
            let e = parse(user, domain).unwrap_err();
            assert_eq!(e.code(), "RDP-E028", "{user:?} {domain:?}");
        }
        let long = format!("{}#srv01", "a".repeat(MAX_ACCOUNT + 1));
        assert!(parse(&long, None).is_err());
        let long = format!("admin#{}", "s".repeat(MAX_TARGET + 1));
        assert!(parse(&long, None).is_err());
    }

    proptest! {
        #[test]
        fn never_panics_and_round_trips(user in "\\PC{0,80}", domain in proptest::option::of("[A-Za-z0-9-]{0,15}")) {
            if let Ok(l) = parse(&user, domain.as_deref()) {
                prop_assert!(!l.account().contains('#'));
                let suffix = format!("#{}", l.target());
                prop_assert!(user.ends_with(&suffix));
                let again = parse(&format!("{}#{}", l.account(), l.target()), None).unwrap();
                prop_assert_eq!(again.key(), l.key());
            }
        }

        #[test]
        fn valid_pairs_parse(account in "[a-z][a-z0-9._-]{0,30}", target in "[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?") {
            let l = parse(&format!("{account}#{target}"), None).unwrap();
            prop_assert_eq!(l.account(), account.as_str());
            prop_assert_eq!(l.target(), target.as_str());
        }
    }
}
