//! Networks of origin (ADR-0064): the addresses an allowing rule may be
//! used from.

use std::net::IpAddr;

/// Prefixes of a network of origin, at most.
pub const MAX_PREFIXES: usize = 32;

/// Where the request comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The address does not matter: what a rule gives whoever comes from the
    /// right place (views of the administrators, approvals).
    Any,
    /// The address matters and is not known: a rule bound to a network does
    /// not apply.
    Unknown,
    /// The request comes from this address.
    Address(IpAddr),
}

impl From<Option<IpAddr>> for Origin {
    fn from(address: Option<IpAddr>) -> Self {
        address.map_or(Self::Unknown, Self::Address)
    }
}

/// The addresses that share their first `length` bits with `address`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix {
    address: IpAddr,
    length: u8,
}

/// `address`, an IPv4 one written in IPv6 (`::ffff:a.b.c.d`) as IPv4.
const fn plain(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => address,
        },
        IpAddr::V4(_) => address,
    }
}

/// `bits`, `width` of them, with those after the first `length` at zero.
const fn masked(bits: u128, width: u8, length: u8) -> u128 {
    let host = width - length;
    if host >= 128 { 0 } else { bits >> host << host }
}

impl Prefix {
    /// The prefix of `length` bits of `address`. `None` when it is longer
    /// than an address, when bits are set after it (`10.0.0.1/8`: a typing
    /// error is refused, not guessed), or for an IPv4 address written in
    /// IPv6.
    pub fn new(address: IpAddr, length: u8) -> Option<Self> {
        if plain(address) != address {
            return None;
        }
        let (bits, width) = bits(address);
        (length <= width && masked(bits, width, length) == bits).then_some(Self { address, length })
    }

    /// The prefix written `text`: `10.20.0.0/16`, `2001:db8::/32`, or an
    /// address alone. `None` when it is malformed.
    pub fn parse(text: &str) -> Option<Self> {
        let Some((address, length)) = text.split_once('/') else {
            let address: IpAddr = text.parse().ok()?;
            return Self::new(address, bits(address).1);
        };
        // `u8::from_str` takes a sign and leading zeros: one way to write it.
        if length.is_empty()
            || !length.bytes().all(|b| b.is_ascii_digit())
            || (length.len() > 1 && length.starts_with('0'))
        {
            return None;
        }
        Self::new(address.parse().ok()?, length.parse().ok()?)
    }

    /// Whether `address` is in it. An IPv4 address written in IPv6 is the
    /// IPv4 one.
    pub fn contains(&self, address: IpAddr) -> bool {
        let address = plain(address);
        let ((own, width), (other, other_width)) = (bits(self.address), bits(address));
        width == other_width && masked(other, width, self.length) == own
    }
}

impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.address, self.length)
    }
}

/// The bits of `address` and how many there are.
fn bits(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn prefix(text: &str) -> Prefix {
        Prefix::parse(text).unwrap()
    }

    #[test]
    fn a_prefix_holds_its_addresses() {
        for (text, inside, outside) in [
            ("10.20.0.0/16", "10.20.255.255", "10.21.0.0"),
            ("192.0.2.7", "192.0.2.7", "192.0.2.8"),
            ("0.0.0.0/0", "203.0.113.9", "2001:db8::1"),
            ("::/0", "2001:db8::1", "203.0.113.9"),
            ("2001:db8::/32", "2001:db8:ffff::1", "2001:db9::"),
            ("10.20.0.0/16", "::ffff:10.20.1.1", "::10.20.1.1"),
        ] {
            assert!(prefix(text).contains(inside.parse().unwrap()), "{text}");
            assert!(!prefix(text).contains(outside.parse().unwrap()), "{text}");
        }
    }

    #[test]
    fn malformed_prefixes_are_refused() {
        for text in [
            "",
            "10.0.0.1/8",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.0/08",
            "10.0.0/8",
            "::ffff:10.0.0.0/104",
            "fe80::1%eth0",
            " 10.0.0.0/8",
            "intranet",
        ] {
            assert_eq!(Prefix::parse(text), None, "{text}");
        }
    }

    proptest! {
        #[test]
        fn text_reads_back(address: IpAddr, length in 0u8..=128) {
            let (b, width) = bits(plain(address));
            let length = length.min(width);
            let cut = masked(b, width, length);
            let base = match plain(address) {
                IpAddr::V4(_) => IpAddr::V4(u32::try_from(cut).unwrap().into()),
                IpAddr::V6(_) => IpAddr::V6(cut.into()),
            };
            // Cutting an IPv6 address may give an IPv4 one written in IPv6.
            prop_assume!(plain(base) == base);
            let p = Prefix::new(base, length).unwrap();
            prop_assert_eq!(Prefix::parse(&p.to_string()), Some(p));
            prop_assert!(p.contains(address));
        }

        #[test]
        fn any_text_is_read_or_refused(text in "[0-9a-f:./%+ ]{0,48}") {
            if let Some(p) = Prefix::parse(&text) {
                prop_assert_eq!(Prefix::parse(&p.to_string()), Some(p));
            }
        }
    }
}
