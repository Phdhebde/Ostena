//! The hosts of an RDS farm (ADR-0042): which redirections of a target the
//! agent follows, and where.
//!
//! A redirection is data from a target: it never designates by itself
//! where the password goes. The agent follows it only
//!
//! - to a **member declared** in the inventory for that target, named by
//!   the PDU (or, without a name, by an address only one member has);
//! - at an address the **scope control** gives for the name of the member,
//!   resolved once and pinned, and that the PDU designates when it gives
//!   addresses;
//! - at most [`MAX_REDIRECTIONS`] times, never twice the same.
//!
//! The certificate of the member is then checked like that of any target,
//! against its own fingerprint or its own name.

use std::net::{IpAddr, SocketAddr};

use ostena_scope::{Host, parse_host};
use serde::{Deserialize, Serialize};

use crate::error::RdpError;
use crate::profile::from_hex;
use crate::redirect::{Redirection, RoutingToken};
use crate::target_sessions::TargetNames;

/// Most hosts in a farm.
pub const MAX_MEMBERS: usize = 64;
/// Most redirections followed for one session: the broker, then a host
/// that knows better, and one more.
pub const MAX_REDIRECTIONS: usize = 3;

/// The farm of a target, in the RDP part of `session_params`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Farm {
    /// The hosts a redirection may designate, on the port of the target.
    pub members: Vec<FarmMember>,
    /// Load balancing information presented in the first connection, when
    /// the broker needs it to know the collection
    /// (`tsv://MS Terminal Services Plugin.1.<collection>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_balance_info: Option<String>,
}

/// One host of a farm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FarmMember {
    /// Its DNS name (SNI, SPN `TERMSRV/…`, name in its certificate).
    pub name: String,
    /// SHA-256 of its DER certificate, hexadecimal (`pinned`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
}

/// Where a redirection leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination<'a> {
    /// The member designated.
    pub member: &'a FarmMember,
    /// Its address, admitted by the scope control.
    pub address: IpAddr,
    /// The address to connect to: that of the member, or the one just left
    /// when a load balancer routes by the token.
    pub connect: SocketAddr,
}

fn first_label(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

impl Farm {
    /// Checks the fields on their own.
    ///
    /// # Errors
    ///
    /// [`RdpError::Params`] naming the field.
    pub fn validate(&self) -> Result<(), RdpError> {
        let bad = |m: &str| Err(RdpError::Params(m.to_owned()));
        if self.members.is_empty() || self.members.len() > MAX_MEMBERS {
            return bad("farm.members");
        }
        let mut hosts = Vec::with_capacity(self.members.len());
        for m in &self.members {
            // A DNS name: Kerberos and the PKI need it.
            let Ok(host @ Host::Name(_)) = parse_host(&m.name) else {
                return bad("farm.members.name");
            };
            if hosts.contains(&host) {
                return bad("farm.members.name (en double)");
            }
            hosts.push(host);
            if let Some(fp) = &m.certificate_sha256
                && (fp.len() != 64 || from_hex(fp).is_none())
            {
                return bad("farm.members.certificate_sha256");
            }
        }
        if self.load_balance_info.is_some() && self.first_token().is_none() {
            return bad("farm.load_balance_info");
        }
        Ok(())
    }

    /// The token of the first connection.
    pub fn first_token(&self) -> Option<RoutingToken> {
        RoutingToken::parse(self.load_balance_info.as_deref()?.as_bytes())
    }

    /// The members `matches` holds for: exactly one, or a refusal.
    fn only(
        &self,
        designated: &str,
        matches: impl Fn(&FarmMember) -> bool,
    ) -> Result<&FarmMember, RdpError> {
        let mut found = self.members.iter().filter(|m| matches(m));
        match (found.next(), found.next()) {
            (Some(m), None) => Ok(m),
            (None, _) => Err(RdpError::NotFarmMember(designated.to_owned())),
            (Some(_), Some(_)) => Err(RdpError::NotFarmMember(format!(
                "{designated} désigne plusieurs membres"
            ))),
        }
    }

    /// The member a redirection names; `None` when it names no host.
    fn named(&self, r: &Redirection) -> Result<Option<&FarmMember>, RdpError> {
        let by_label = |label: &str| {
            // `{:?}`: a NetBIOS name is free text of the target.
            self.only(&format!("{label:?}"), |m| {
                first_label(&m.name).eq_ignore_ascii_case(label)
            })
        };
        match (&r.fqdn, &r.netbios) {
            (Some(Host::Name(n)), _) if n.is_short() => by_label(n.as_str()).map(Some),
            (Some(host @ Host::Name(_)), _) => self
                .only(&host.to_string(), |m| {
                    parse_host(&m.name).is_ok_and(|h| h == *host)
                })
                .map(Some),
            (_, Some(label)) => by_label(label).map(Some),
            _ => Ok(None),
        }
    }

    /// Decides where `redirection`, received from `from`, leads.
    ///
    /// # Errors
    ///
    /// [`RdpError::NotFarmMember`] if the host is not exactly one declared
    /// member, [`RdpError::RedirectionScope`] if the scope control refuses
    /// the member or its addresses are not those designated.
    pub async fn designate(
        &self,
        names: &dyn TargetNames,
        redirection: &Redirection,
        from: SocketAddr,
    ) -> Result<Destination<'_>, RdpError> {
        // `TargetFQDN` may hold an address.
        let mut designated = redirection.addresses.clone();
        if let Some(Host::Ip(ip)) = redirection.fqdn {
            designated.push(ip.to_canonical());
        }
        let (member, resolved) = if let Some(member) = self.named(redirection)? {
            let resolved = resolve(names, member, from.port()).await?;
            (member, resolved)
        } else if designated.is_empty() {
            return Err(RdpError::NotFarmMember(
                "la cible ne désigne aucun hôte".into(),
            ));
        } else {
            self.by_address(names, &designated, from.port()).await?
        };
        let address = resolved
            .iter()
            .find(|ip| designated.is_empty() || designated.contains(&ip.to_canonical()))
            .copied()
            .ok_or_else(|| {
                RdpError::RedirectionScope(format!(
                    "{} résout vers {resolved:?}, la cible désigne {designated:?}",
                    member.name
                ))
            })?;
        // No address but a token: back to the same server, which routes
        // the connection ([MS-RDPBCGR] 1.3.8 and 2.2.13.1).
        let connect = if designated.is_empty() && redirection.token.is_some() {
            from
        } else {
            SocketAddr::new(address, from.port())
        };
        Ok(Destination {
            member,
            address,
            connect,
        })
    }

    /// The only member with one of the `designated` addresses.
    async fn by_address(
        &self,
        names: &dyn TargetNames,
        designated: &[IpAddr],
        port: u16,
    ) -> Result<(&FarmMember, Vec<IpAddr>), RdpError> {
        let mut found = None;
        for member in &self.members {
            // A member out of scope, or unknown to the DNS, is not the one.
            let Ok(resolved) = names.resolve(&member.name, port).await else {
                continue;
            };
            if !resolved
                .iter()
                .any(|ip| designated.contains(&ip.to_canonical()))
            {
                continue;
            }
            if found.is_some() {
                return Err(RdpError::NotFarmMember(format!(
                    "{designated:?} désigne plusieurs membres"
                )));
            }
            found = Some((member, resolved));
        }
        found.ok_or_else(|| RdpError::NotFarmMember(format!("{designated:?}")))
    }
}

async fn resolve(
    names: &dyn TargetNames,
    member: &FarmMember,
    port: u16,
) -> Result<Vec<IpAddr>, RdpError> {
    names
        .resolve(&member.name, port)
        .await
        .map_err(|e| RdpError::RedirectionScope(format!("{} : {e}", member.name)))
}

/// The redirections followed for one session.
#[derive(Debug, Default)]
pub struct Trail(Vec<(SocketAddr, String, u32, Option<RoutingToken>)>);

impl Trail {
    /// Records the next redirection.
    ///
    /// # Errors
    ///
    /// [`RdpError::RedirectionLoop`] if it was already followed, or beyond
    /// [`MAX_REDIRECTIONS`].
    pub fn follow(&mut self, to: &Destination<'_>, r: &Redirection) -> Result<(), RdpError> {
        let step = (
            to.connect,
            to.member.name.clone(),
            r.session_id,
            r.token.clone(),
        );
        if self.0.contains(&step) {
            return Err(RdpError::RedirectionLoop(format!(
                "{} déjà désigné pour la même session",
                to.member.name
            )));
        }
        if self.0.len() >= MAX_REDIRECTIONS {
            return Err(RdpError::RedirectionLoop(format!(
                "plus de {MAX_REDIRECTIONS} redirections"
            )));
        }
        self.0.push(step);
        Ok(())
    }

    /// The members designated, in order.
    pub fn members(self) -> Vec<String> {
        self.0.into_iter().map(|(_, name, _, _)| name).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;

    use super::*;

    struct Names;

    impl TargetNames for Names {
        fn resolve<'a>(
            &'a self,
            name: &'a str,
            port: u16,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
            assert_eq!(port, 3389);
            let answer = match name {
                "a.example.test" => Ok(vec![ip(1), ip(11)]),
                "b.example.test" | "twin.example.test" => Ok(vec![ip(2)]),
                _ => Err("hors du périmètre".to_owned()),
            };
            Box::pin(async move { answer })
        }
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    fn farm(names: &[&str]) -> Farm {
        Farm {
            members: names
                .iter()
                .map(|n| FarmMember {
                    name: (*n).into(),
                    certificate_sha256: None,
                })
                .collect(),
            load_balance_info: None,
        }
    }

    fn redirection(fqdn: Option<&str>, addresses: &[IpAddr]) -> Redirection {
        Redirection {
            session_id: 3,
            informational: false,
            addresses: addresses.to_vec(),
            fqdn: fqdn.map(|n| parse_host(n).unwrap()),
            netbios: None,
            token: None,
            password_ignored: false,
        }
    }

    const FROM: ([u8; 4], u16) = ([192, 0, 2, 9], 3389);

    async fn lead(farm: &Farm, r: &Redirection) -> Result<(String, IpAddr, SocketAddr), RdpError> {
        farm.designate(&Names, r, FROM.into())
            .await
            .map(|d| (d.member.name.clone(), d.address, d.connect))
    }

    #[tokio::test]
    async fn a_member_is_designated_by_name_label_or_address() {
        let farm = farm(&["a.example.test", "B.example.test", "gone.example.test"]);
        let at = |n: u8| SocketAddr::new(ip(n), 3389);
        let a = ("a.example.test".to_owned(), ip(1), at(1));
        for r in [
            redirection(Some("A.example.test."), &[]),
            redirection(Some("a.example.test"), &[ip(7), ip(1)]),
            redirection(Some("A"), &[]),
            Redirection {
                netbios: Some("A".into()),
                ..redirection(None, &[])
            },
            redirection(None, &[ip(1)]),
            redirection(Some("192.0.2.1"), &[]),
        ] {
            assert_eq!(lead(&farm, &r).await.as_ref(), Ok(&a), "{r:?}");
        }
        // The designated address among those of the member.
        let r = redirection(Some("a.example.test"), &[ip(11)]);
        assert_eq!(lead(&farm, &r).await.unwrap().2, at(11));
        // A token without address goes back to the same server.
        let mut r = redirection(Some("a.example.test"), &[]);
        r.token = RoutingToken::parse(b"Cookie: msts=1.2.0000");
        assert_eq!(
            lead(&farm, &r).await.unwrap(),
            ("a.example.test".to_owned(), ip(1), SocketAddr::from(FROM))
        );
    }

    #[tokio::test]
    async fn anything_else_is_refused() {
        let declared = farm(&["a.example.test", "gone.example.test"]);
        let mut token_only = redirection(None, &[]);
        token_only.token = RoutingToken::parse(b"Cookie: msts=1.2.0000");
        for r in [
            // The name decides, even with the address of a member.
            redirection(Some("evil.example.test"), &[ip(1)]),
            redirection(Some("a.example.org"), &[]),
            redirection(None, &[ip(2)]),
            redirection(None, &[]),
            token_only,
        ] {
            assert_eq!(lead(&declared, &r).await.unwrap_err().code(), "RDP-E036");
        }
        for r in [
            redirection(Some("gone.example.test"), &[]),
            redirection(Some("a.example.test"), &[ip(66)]),
        ] {
            assert_eq!(lead(&declared, &r).await.unwrap_err().code(), "RDP-E037");
        }
        // Two members for one label or one address.
        let twins = farm(&["b.example.test", "twin.example.test", "b.other.test"]);
        for r in [redirection(Some("b"), &[]), redirection(None, &[ip(2)])] {
            assert_eq!(lead(&twins, &r).await.unwrap_err().code(), "RDP-E036");
        }
    }

    #[tokio::test]
    async fn the_trail_is_bounded_and_never_repeats() {
        let farm = farm(&["a.example.test"]);
        let mut trail = Trail::default();
        let mut r = redirection(Some("a.example.test"), &[]);
        let to = farm.designate(&Names, &r, FROM.into()).await.unwrap();
        trail.follow(&to, &r).unwrap();
        assert_eq!(trail.follow(&to, &r).unwrap_err().code(), "RDP-E038");
        for id in 4..6 {
            r.session_id = id;
            trail.follow(&to, &r).unwrap();
        }
        r.session_id = 6;
        assert_eq!(trail.follow(&to, &r).unwrap_err().code(), "RDP-E038");
        assert_eq!(trail.members().len(), MAX_REDIRECTIONS);
    }

    #[test]
    fn a_farm_is_checked() {
        assert!(farm(&["a.example.test"]).validate().is_ok());
        assert!(farm(&[]).validate().is_err());
        assert!(farm(&["192.0.2.1"]).validate().is_err());
        assert!(
            farm(&["a.example.test", "A.example.test"])
                .validate()
                .is_err()
        );
        assert!(
            farm(&["a.example.test"; MAX_MEMBERS + 1])
                .validate()
                .is_err()
        );
        let mut f = farm(&["a.example.test"]);
        f.load_balance_info = Some("tsv://MS Terminal Services Plugin.1.Admins".into());
        assert!(f.validate().is_ok());
        f.load_balance_info = Some("a\r\nb".into());
        assert!(f.validate().is_err());
        f.load_balance_info = None;
        f.members[0].certificate_sha256 = Some("ab".into());
        assert!(f.validate().is_err());
    }
}
