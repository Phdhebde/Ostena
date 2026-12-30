//! What a directory knows of the machines and of its privileged accounts
//! (ADR-0067): read by the same service account as the users, never
//! written.
//!
//! - Active Directory: the computers that are not disabled, and the
//!   accounts it protects (`adminCount = 1`), those of the groups that
//!   administer the domain.
//! - `FreeIPA`: the hosts, and the members of `admins`.
//! - `OpenLDAP` has no common schema for either: nothing is read there.

use ostena_common::api::discovery::MachineKind;
use ostena_common::config::DirectoryKind;
use ostena_ldap::{Entry, Filter, Scope, SearchRequest};

use super::{DirectorySource, IdentityError, clean_display, filetime, generalized_time};

/// A machine account that is not disabled.
const AD_MACHINES: &str =
    "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))";
/// An account in a group that administers the domain, not disabled.
const AD_ACCOUNTS: &str = "(&(objectCategory=person)(objectClass=user)(adminCount=1)\
                           (!(userAccountControl:1.2.840.113556.1.4.803:=2)))";
/// `userAccountControl`: a domain controller, writable or read-only.
const CONTROLLER: u64 = 0x2000 | 0x0400_0000;
/// `userAccountControl`: the password never expires.
const NEVER_EXPIRES: u64 = 0x1_0000;
/// Most groups said of an account.
const MAX_GROUPS: usize = 8;

/// A machine of a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// Its short name, lower case.
    pub name: String,
    /// Its DNS name, lower case.
    pub host: String,
    /// What it is.
    pub kind: MachineKind,
    /// Its system, as it says itself.
    pub system: Option<String>,
    /// Where it is in the directory, from the top (`Serveurs / Paris`).
    pub place: String,
    /// When it was last seen, Unix seconds, to about two weeks.
    pub seen_at: Option<u64>,
}

/// An account that administers the directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Privileged {
    /// Its login name in the directory.
    pub login: String,
    /// Its name as a destination takes it (`login@domain`).
    pub account: String,
    /// The name to read.
    pub display_name: String,
    /// The groups it is directly in.
    pub groups: Vec<String>,
    /// Its last sign-in, Unix seconds, to about two weeks.
    pub seen_at: Option<u64>,
    /// When its password was changed.
    pub password_changed_at: Option<u64>,
    /// Whether its password never expires.
    pub never_expires: bool,
}

/// What a reading found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovered {
    /// By name.
    pub machines: Vec<Machine>,
    /// By login name.
    pub accounts: Vec<Privileged>,
    /// Entries without a usable name.
    pub skipped: usize,
}

/// The components of a DN, separated by the commas that are not escaped,
/// with their attribute in lower case and their value read.
fn components(dn: &str) -> Vec<(String, String)> {
    let mut parts = vec![String::new()];
    let mut chars = dn.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let (Some(last), Some(next)) = (parts.last_mut(), chars.next()) {
                    // Of a hexadecimal pair, the first digit: only shown.
                    last.push(next);
                }
            }
            ',' => parts.push(String::new()),
            c => {
                if let Some(last) = parts.last_mut() {
                    last.push(c);
                }
            }
        }
    }
    parts
        .iter()
        .filter_map(|p| p.split_once('='))
        .map(|(a, v)| (a.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect()
}

/// The root of the domain of `base`: its DN and its DNS name.
fn domain(base: &str) -> (String, String) {
    let labels: Vec<String> = components(base)
        .into_iter()
        .filter(|(a, _)| a == "dc")
        .map(|(_, v)| v)
        .collect();
    let dn: Vec<String> = labels.iter().map(|l| format!("DC={l}")).collect();
    (dn.join(","), labels.join(".").to_lowercase())
}

/// Where an entry is, from the top, without the domain nor itself.
fn place(dn: &str) -> String {
    let mut path: Vec<String> = components(dn)
        .into_iter()
        .skip(1)
        .filter(|(a, _)| a != "dc")
        .map(|(_, v)| v)
        .collect();
    path.reverse();
    clean_display(&path.join(" / ")).unwrap_or_default()
}

fn kind_of(system: Option<&str>, controller: bool) -> MachineKind {
    let system = system.unwrap_or_default().to_lowercase();
    if controller {
        MachineKind::Controller
    } else if system.contains("server") && system.contains("windows") {
        MachineKind::Server
    } else if system.contains("windows") {
        MachineKind::Workstation
    } else {
        MachineKind::Other
    }
}

fn control_bits(entry: &Entry) -> u64 {
    entry
        .first("userAccountControl")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

/// The machine of an entry; `None` without a usable name.
fn machine(kind: DirectoryKind, entry: &Entry, domain: &str) -> Option<Machine> {
    let ad = kind == DirectoryKind::ActiveDirectory;
    let dns = entry
        .first(if ad { "dNSHostName" } else { "fqdn" })
        .map(|h| h.trim().trim_end_matches('.').to_lowercase())
        .filter(|h| !h.is_empty());
    let name = match (ad, &dns) {
        (true, _) => entry.first("cn").map(str::to_lowercase),
        (false, Some(dns)) => dns.split('.').next().map(str::to_owned),
        (false, None) => None,
    }?;
    let host = dns.unwrap_or_else(|| format!("{name}.{domain}"));
    // What the inventory would refuse is not proposed.
    ostena_scope::parse_host(&host).ok()?;
    let system = entry
        .first(if ad { "operatingSystem" } else { "nsOsVersion" })
        .and_then(clean_display);
    let controller = ad && control_bits(entry) & CONTROLLER != 0;
    Some(Machine {
        name: clean_display(&name)?,
        host,
        kind: kind_of(system.as_deref(), controller),
        system,
        place: if ad { place(&entry.dn) } else { String::new() },
        seen_at: entry.first("lastLogonTimestamp").and_then(filetime),
    })
}

/// The account of an entry; `None` without a usable name.
fn privileged(
    kind: DirectoryKind,
    entry: &Entry,
    login_attr: &str,
    domain: &str,
) -> Option<Privileged> {
    let ad = kind == DirectoryKind::ActiveDirectory;
    let login = entry.first(login_attr)?.to_owned();
    let account = if ad {
        format!("{login}@{domain}")
    } else {
        login.clone()
    };
    if login.len() > 128 || !crate::inventory::is_account(&account) {
        return None;
    }
    let mut groups: Vec<String> = entry
        .values("memberOf")
        .filter_map(|v| std::str::from_utf8(v).ok())
        .filter_map(|dn| components(dn).into_iter().next())
        .filter_map(|(_, name)| clean_display(&name))
        .collect();
    groups.sort();
    groups.truncate(MAX_GROUPS);
    Some(Privileged {
        display_name: entry
            .first("displayName")
            .and_then(clean_display)
            .unwrap_or_else(|| login.clone()),
        login,
        account,
        groups,
        seen_at: entry.first("lastLogonTimestamp").and_then(filetime),
        password_changed_at: if ad {
            entry.first("pwdLastSet").and_then(filetime)
        } else {
            entry.first("krbLastPwdChange").and_then(generalized_time)
        },
        never_expires: ad && control_bits(entry) & NEVER_EXPIRES != 0,
    })
}

impl DirectorySource {
    /// Whether its machines can be read.
    pub fn discovers(&self) -> bool {
        self.kind != DirectoryKind::Openldap
    }

    /// Reads the machines and the privileged accounts.
    ///
    /// # Errors
    ///
    /// [`IdentityError`] if the source cannot be read.
    pub async fn discover(&self) -> Result<Discovered, IdentityError> {
        if !self.discovers() {
            return Ok(Discovered::default());
        }
        let ad = self.kind == DirectoryKind::ActiveDirectory;
        let (root, dns) = domain(&self.user_base);
        let bad = |e: ostena_ldap::LdapError| IdentityError::Config {
            source_name: self.name.clone(),
            detail: e.to_string(),
        };
        let (machine_base, machine_filter, account_base, account_filter) = if ad {
            (
                root.clone(),
                Filter::parse(AD_MACHINES).map_err(bad)?,
                root,
                Filter::parse(AD_ACCOUNTS).map_err(bad)?,
            )
        } else {
            (
                format!("cn=computers,cn=accounts,{root}"),
                Filter::equal("objectClass", "ipaHost"),
                self.user_base.clone(),
                Filter::And(vec![
                    Filter::equal(
                        "memberOf",
                        format!("cn=admins,cn=groups,cn=accounts,{root}"),
                    ),
                    Filter::Not(Box::new(Filter::equal("nsAccountLock", "TRUE"))),
                ]),
            )
        };
        let request = |base, filter, attributes: &[&str]| SearchRequest {
            base,
            scope: Scope::Subtree,
            size_limit: 0,
            time_limit: u32::try_from(self.operation_timeout.as_secs()).unwrap_or(0),
            filter,
            attributes: attributes.iter().map(|a| (*a).to_owned()).collect(),
        };
        let mut conn = self.open().await?;
        let machines = self
            .timed(conn.search(&request(
                self.computer_base.clone().unwrap_or(machine_base),
                machine_filter,
                &[
                    "cn",
                    "dNSHostName",
                    "operatingSystem",
                    "userAccountControl",
                    "lastLogonTimestamp",
                    "fqdn",
                    "nsOsVersion",
                ],
            )))
            .await
            .map_err(|e| self.search_error(&e))?;
        let accounts = self
            .timed(conn.search(&request(
                account_base,
                account_filter,
                &[
                    &self.login_attr,
                    "displayName",
                    "memberOf",
                    "userAccountControl",
                    "lastLogonTimestamp",
                    "pwdLastSet",
                    "krbLastPwdChange",
                ],
            )))
            .await
            .map_err(|e| self.search_error(&e))?;
        let _ = conn.unbind().await;
        let read = machines.entries.len() + accounts.entries.len();
        let mut found = Discovered {
            machines: (machines.entries.iter())
                .filter_map(|e| machine(self.kind, e, &dns))
                .collect(),
            accounts: (accounts.entries.iter())
                .filter_map(|e| privileged(self.kind, e, &self.login_attr, &dns))
                .collect(),
            skipped: 0,
        };
        found.skipped = read - found.machines.len() - found.accounts.len();
        found
            .machines
            .sort_by(|a, b| (&a.name, &a.host).cmp(&(&b.name, &b.host)));
        found.accounts.sort_by_key(|a| a.login.to_lowercase());
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_places() {
        assert_eq!(
            domain("OU=Users,DC=Corp,dc=Test"),
            ("DC=Corp,DC=Test".to_owned(), "corp.test".to_owned())
        );
        assert_eq!(
            place("CN=SRV1,OU=Paris\\, Lyon,OU=Serveurs,DC=corp,DC=test"),
            "Serveurs / Paris, Lyon"
        );
        assert_eq!(place(""), "");
    }

    #[test]
    fn what_a_machine_is() {
        let kind = |s| kind_of(Some(s), false);
        assert_eq!(kind("Windows Server 2022 Standard"), MachineKind::Server);
        assert_eq!(kind("Windows 11 Entreprise"), MachineKind::Workstation);
        assert_eq!(kind("Ubuntu Server"), MachineKind::Other);
        assert_eq!(kind_of(None, false), MachineKind::Other);
        assert_eq!(
            kind_of(Some("Windows Server 2022"), true),
            MachineKind::Controller
        );
    }

    proptest::proptest! {
        /// A name of the directory is anything.
        #[test]
        fn a_dn_is_never_a_panic(dn in "\\PC{0,80}") {
            let _ = (domain(&dn), place(&dn));
        }
    }
}
