//! The Server Redirection PDU ([MS-RDPBCGR] 2.2.13, ADR-0042): how a
//! Connection Broker, or a host of a farm, sends the client to another
//! host.
//!
//! The decoder is ours, although `ironrdp-pdu` has one: it reads the bytes
//! in place and never copies the `Password` field, which the agent has no
//! use for; the PDU is taken before the connector sees it (the connector
//! keeps a copy and logs the other fields). It is strict: every length is
//! bounded, every string ends with its only null character, and the fields
//! must fill the length the packet declares, its padding aside.
//!
//! What it gives only says where the target *wants* the client to go:
//! [`crate::farm`] decides whether the agent goes there.

use std::net::IpAddr;

use ironrdp_pdu::nego::MAX_ROUTING_TOKEN_LENGTH;
use ostena_scope::Host;

use crate::error::RdpError;

/// `SEC_REDIRECTION_PKT`: the flag of the security header (standard form)
/// and the `Flags` field of the packet.
const SEC_REDIRECTION_PKT: u16 = 0x0400;
/// `SEC_ENCRYPT`: a standard form still encrypted.
const SEC_ENCRYPT: u16 = 0x0008;
/// `PDUTYPE_SERVER_REDIR_PKT`, in the low four bits of `pduType`.
const PDUTYPE_SERVER_REDIR_PKT: u16 = 0x000A;
const PDU_TYPE_MASK: u16 = 0x000F;
/// Share Control Header and `pad2Octets` (enhanced form).
const ENHANCED_HEADER: usize = 6 + 2;
/// Basic security header (standard form).
const STANDARD_HEADER: usize = 4;
/// The optional `Pad` of the packet.
const PAD: usize = 8;

const LB_TARGET_NET_ADDRESS: u32 = 0x0000_0001;
const LB_LOAD_BALANCE_INFO: u32 = 0x0000_0002;
const LB_USERNAME: u32 = 0x0000_0004;
const LB_DOMAIN: u32 = 0x0000_0008;
const LB_PASSWORD: u32 = 0x0000_0010;
const LB_NOREDIRECT: u32 = 0x0000_0080;
const LB_TARGET_FQDN: u32 = 0x0000_0100;
const LB_TARGET_NETBIOS_NAME: u32 = 0x0000_0200;
const LB_TARGET_NET_ADDRESSES: u32 = 0x0000_0800;
const LB_CLIENT_TSV_URL: u32 = 0x0000_1000;
const LB_REDIRECTION_GUID: u32 = 0x0000_8000;
const LB_TARGET_CERTIFICATE: u32 = 0x0001_0000;

/// Longest name, in UTF-16 units: 253 characters and a trailing dot.
const MAX_NAME: usize = 254;
/// Longest address text: an IPv6 address and its zone.
const MAX_ADDRESS_TEXT: usize = 80;
/// Most addresses in one PDU (the bound of a DNS answer, ADR-0005).
const MAX_ADDRESSES: usize = 32;

/// A routing token, or load balancing information, for the X.224
/// Connection Request: 1 to 238 printable ASCII characters, without the
/// final CR LF. Opaque otherwise.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingToken(String);

impl RoutingToken {
    /// Checks `bytes`; one final CR LF is removed.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes = bytes.strip_suffix(b"\r\n").unwrap_or(bytes);
        let printable = bytes.iter().all(|b| (0x20..=0x7E).contains(b));
        if bytes.is_empty() || bytes.len() > MAX_ROUTING_TOKEN_LENGTH || !printable {
            return None;
        }
        String::from_utf8(bytes.to_vec()).ok().map(Self)
    }

    /// The token, without CR LF.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a Server Redirection PDU asks, reduced to what the agent uses. The
/// account, the password, the certificate and the GUID of the PDU are
/// skipped: the account is that of the grant, its secret that of the agent,
/// and the certificate is checked against the inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirection {
    /// The session to join on the designated host.
    pub session_id: u32,
    /// `LB_NOREDIRECT`: for information, nothing to follow.
    pub informational: bool,
    /// Addresses of the designated host, without duplicate.
    pub addresses: Vec<IpAddr>,
    /// Its fully qualified name (or address), normalised.
    pub fqdn: Option<Host>,
    /// Its NetBIOS name, as received.
    pub netbios: Option<String>,
    /// The routing token to present.
    pub token: Option<RoutingToken>,
    /// The PDU carried a password: neither read nor used.
    pub password_ignored: bool,
}

fn malformed(why: &str) -> RdpError {
    RdpError::Protocol(format!("PDU de redirection : {why}"))
}

/// A bounded little-endian reader.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], RdpError> {
        let (head, tail) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| malformed("tronquée"))?;
        self.0 = tail;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16, RdpError> {
        let mut v = [0; 2];
        v.copy_from_slice(self.take(2)?);
        Ok(u16::from_le_bytes(v))
    }

    fn u32(&mut self) -> Result<u32, RdpError> {
        let mut v = [0; 4];
        v.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(v))
    }

    /// A field: its length on four bytes, then its bytes.
    fn field(&mut self) -> Result<&'a [u8], RdpError> {
        let n = usize::try_from(self.u32()?).map_err(|_| malformed("longueur hors bornes"))?;
        self.take(n)
    }

    /// A UTF-16 string of at most `max` units, ended by its only null.
    fn string(&mut self, max: usize) -> Result<String, RdpError> {
        let bytes = self.field()?;
        if bytes.len() % 2 != 0 || bytes.len() / 2 > max + 1 {
            return Err(malformed("chaîne de longueur invalide"));
        }
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        match units.split_last() {
            Some((0, text)) if !text.contains(&0) => {
                String::from_utf16(text).map_err(|_| malformed("chaîne UTF-16 invalide"))
            }
            _ => Err(malformed("chaîne sans caractère nul final unique")),
        }
    }

    /// The text of an address, added to `out`. A zone (`fe80::1%4`) only
    /// has a meaning on the host that wrote it: removed.
    fn address(&mut self, out: &mut Vec<IpAddr>) -> Result<(), RdpError> {
        let text = self.string(MAX_ADDRESS_TEXT)?;
        let text = text.split_once('%').map_or(text.as_str(), |(a, _)| a);
        let ip = text
            .parse::<IpAddr>()
            .map_err(|_| malformed("adresse invalide"))?
            .to_canonical();
        if !out.contains(&ip) {
            out.push(ip);
        }
        Ok(())
    }
}

/// Decodes the user data of an MCS Send Data Indication of the I/O channel
/// if it is a Server Redirection PDU, enhanced (2.2.13.3.1, behind a Share
/// Control Header) or standard (2.2.13.2.1, behind a security header);
/// `None` for any other PDU.
///
/// # Errors
///
/// [`RdpError::Protocol`] for a malformed or encrypted redirection.
pub fn decode(user_data: &[u8]) -> Result<Option<Redirection>, RdpError> {
    let Some(&[a, b, c, d]) = user_data.first_chunk::<4>() else {
        return Ok(None);
    };
    let (first, second) = (u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d]));
    // A Share Control Header has a type where `flagsHi` of a security
    // header is zero.
    let header = if second == 0 {
        if first & SEC_REDIRECTION_PKT == 0 {
            return Ok(None);
        }
        if first & SEC_ENCRYPT != 0 {
            return Err(malformed("chiffrée par la sécurité RDP standard"));
        }
        STANDARD_HEADER
    } else {
        if second & PDU_TYPE_MASK != PDUTYPE_SERVER_REDIR_PKT {
            return Ok(None);
        }
        // `PDUVersion` is zero in this PDU, unlike the others.
        if second != PDUTYPE_SERVER_REDIR_PKT {
            return Err(malformed("version inattendue"));
        }
        if usize::from(first) != user_data.len() {
            return Err(malformed("longueur totale incohérente"));
        }
        ENHANCED_HEADER
    };
    let packet = user_data
        .get(header..)
        .ok_or_else(|| malformed("tronquée"))?;
    // `pad1Octet` only exists in the enhanced form.
    let trailing = PAD + usize::from(header == ENHANCED_HEADER);
    decode_packet(packet, trailing).map(Some)
}

/// Decodes the `RDP_SERVER_REDIRECTION_PACKET` (2.2.13.1), followed by at
/// most `trailing` bytes of padding.
fn decode_packet(packet: &[u8], trailing: usize) -> Result<Redirection, RdpError> {
    let mut r = Reader(packet);
    if r.u16()? != SEC_REDIRECTION_PKT {
        return Err(malformed("identifiant inattendu"));
    }
    let length = usize::from(r.u16()?);
    let session_id = r.u32()?;
    let flags = r.u32()?;
    let has = |flag: u32| flags & flag != 0;

    let mut addresses = Vec::new();
    if has(LB_TARGET_NET_ADDRESS) {
        r.address(&mut addresses)?;
    }
    let mut token = None;
    if has(LB_LOAD_BALANCE_INFO) {
        let info = RoutingToken::parse(r.field()?);
        token = Some(info.ok_or_else(|| malformed("jeton de routage invalide"))?);
    }
    for skipped in [LB_USERNAME, LB_DOMAIN, LB_PASSWORD] {
        if has(skipped) {
            r.field()?;
        }
    }
    let mut fqdn = None;
    if has(LB_TARGET_FQDN) {
        let name = r.string(MAX_NAME)?;
        let host =
            ostena_scope::parse_host(&name).map_err(|_| malformed("nom de l'hôte invalide"))?;
        fqdn = Some(host);
    }
    let mut netbios = None;
    if has(LB_TARGET_NETBIOS_NAME) {
        netbios = Some(r.string(MAX_NAME)?);
    }
    for skipped in [
        LB_CLIENT_TSV_URL,
        LB_REDIRECTION_GUID,
        LB_TARGET_CERTIFICATE,
    ] {
        if has(skipped) {
            r.field()?;
        }
    }
    if has(LB_TARGET_NET_ADDRESSES) {
        let mut list = Reader(r.field()?);
        let count = usize::try_from(list.u32()?).unwrap_or(usize::MAX);
        if count > MAX_ADDRESSES {
            return Err(malformed("trop d'adresses"));
        }
        for _ in 0..count {
            list.address(&mut addresses)?;
        }
        if !list.0.is_empty() {
            return Err(malformed("liste d'adresses de longueur incohérente"));
        }
    }
    // The declared length covers the fields and `Pad`, which some targets
    // count without sending it. An unknown field would break this.
    let consumed = packet.len() - r.0.len();
    if !(consumed..=consumed + PAD).contains(&length) || r.0.len() > trailing {
        return Err(malformed("longueur incohérente avec les champs"));
    }
    Ok(Redirection {
        session_id,
        informational: has(LB_NOREDIRECT),
        addresses,
        fqdn,
        netbios,
        token,
        password_ignored: has(LB_PASSWORD),
    })
}

#[cfg(test)]
mod tests {
    use ironrdp_core::encode_vec;
    use ironrdp_pdu::rdp::server_redirection::{
        ServerRedirectionFlags, ServerRedirectionPdu, StandardSecurityServerRedirection,
        TargetCertificateContainer,
    };
    use proptest::prelude::*;

    use super::*;

    /// The user data of the annotated dump of [MS-RDPBCGR] 4.6, rebuilt
    /// from its fields.
    fn sample() -> Vec<u8> {
        crate::testing::redirect::enhanced(&ServerRedirectionPdu {
            session_id: 2,
            target_net_address: Some("2001:4898:2b:2:9de7:4569:fb39:ef29".into()),
            username: Some("administrator".into()),
            domain: Some("TS-STRESS1".into()),
            password: Some(vec![0x5a; 120]),
            target_fqdn: Some("jiazou-test2.ts-stress1.nttest.microsoft.com".into()),
            target_netbios_name: Some("JIAZOU-TEST2".into()),
            target_net_addresses: Some(vec![
                "2001:4898:2b:2:9de7:4569:fb39:ef29".into(),
                "157.59.240.144".into(),
            ]),
            ..ServerRedirectionPdu::default()
        })
    }

    #[test]
    fn the_annotated_pdu_of_the_specification_is_read() {
        let data = sample();
        // The lengths of the dump: 525 bytes, the packet 516.
        assert_eq!(data.len(), 525);
        assert_eq!(&data[..4], &[0x0d, 0x02, 0x0a, 0x00]);
        assert_eq!(&data[8..12], &[0x00, 0x04, 0x04, 0x02]);
        assert_eq!(&data[16..20], &[0x1d, 0x0b, 0x00, 0x00]);
        let r = decode(&data).unwrap().unwrap();
        assert_eq!(r.session_id, 2);
        assert!(!r.informational);
        assert!(r.password_ignored);
        assert_eq!(r.netbios.as_deref(), Some("JIAZOU-TEST2"));
        assert_eq!(
            r.fqdn.unwrap().to_string(),
            "jiazou-test2.ts-stress1.nttest.microsoft.com"
        );
        assert_eq!(r.token, None);
        assert_eq!(
            r.addresses,
            [
                "2001:4898:2b:2:9de7:4569:fb39:ef29"
                    .parse::<IpAddr>()
                    .unwrap(),
                "157.59.240.144".parse().unwrap()
            ]
        );
    }

    #[test]
    fn both_forms_give_the_same_and_encrypted_is_refused() {
        let pdu = ServerRedirectionPdu {
            session_id: 9,
            load_balance_info: Some(b"Cookie: msts=1.2.0000\r\n".to_vec()),
            ..ServerRedirectionPdu::default()
        };
        let enhanced = decode(&crate::testing::redirect::enhanced(&pdu)).unwrap();
        let mut standard = encode_vec(&StandardSecurityServerRedirection { redirection: pdu })
            .expect("standard form");
        assert_eq!(decode(&standard).unwrap(), enhanced);
        assert_eq!(
            enhanced.unwrap().token.unwrap().as_str(),
            "Cookie: msts=1.2.0000"
        );
        standard[0] |= 0x08;
        assert!(decode(&standard).is_err());
    }

    #[test]
    fn other_pdus_are_not_redirections() {
        for data in [
            &[][..],
            &[0x00, 0x04],
            // Licence (SEC_LICENSE_PKT), Demand Active.
            &[0x80, 0x00, 0x00, 0x00, 1, 2],
            &[0x06, 0x00, 0x11, 0x00, 0xea, 0x03],
        ] {
            assert_eq!(decode(data).unwrap(), None);
        }
    }

    #[test]
    fn malformed_packets_are_refused() {
        let good = sample();
        // Every truncation, whatever the total length says.
        for n in 4..good.len() {
            let mut cut = good[..n].to_vec();
            cut[..2].copy_from_slice(&u16::try_from(n).unwrap().to_le_bytes());
            // Only the padding can miss.
            assert_eq!(decode(&cut).is_ok(), n >= good.len() - 9, "{n}");
        }
        let pdu = |f: fn(&mut ServerRedirectionPdu)| {
            let mut p = ServerRedirectionPdu::default();
            f(&mut p);
            decode(&crate::testing::redirect::enhanced(&p))
        };
        let bad: [fn(&mut ServerRedirectionPdu); 9] = [
            |p| p.target_net_address = Some("broker".into()),
            |p| p.target_net_address = Some("1".repeat(200)),
            |p| p.target_fqdn = Some("host\0evil".into()),
            |p| p.target_fqdn = Some("a b".into()),
            |p| p.target_fqdn = Some("a".repeat(400)),
            |p| p.load_balance_info = Some(b"Cookie: msts=1\r\nX: y\r\n".to_vec()),
            |p| p.load_balance_info = Some(Vec::new()),
            |p| p.load_balance_info = Some(vec![b'a'; 239]),
            |p| p.target_net_addresses = Some(vec!["192.0.2.1".into(); 33]),
        ];
        for (i, f) in bad.into_iter().enumerate() {
            assert!(pdu(f).is_err(), "{i}");
        }
        assert!(pdu(|_| ()).is_ok());
        let zone = pdu(|p| p.target_net_address = Some("fe80::1%7".into()));
        assert_eq!(
            zone.unwrap().unwrap().addresses,
            ["fe80::1".parse::<IpAddr>().unwrap()]
        );
    }

    proptest! {
        #[test]
        fn never_panics(data in proptest::collection::vec(any::<u8>(), 0..600)) {
            let _ = decode(&data);
        }

        /// Arbitrary bytes behind valid headers reach the packet.
        #[test]
        fn never_panics_behind_the_headers(
            flags in any::<u32>(),
            body in proptest::collection::vec(any::<u8>(), 0..300),
        ) {
            let total = u16::try_from(20 + body.len()).unwrap().to_le_bytes();
            let length = u16::try_from(12 + body.len()).unwrap().to_le_bytes();
            let mut data = vec![total[0], total[1], 0x0a, 0, 0xea, 3, 0, 0, 0, 4];
            data.extend_from_slice(&length);
            data.extend_from_slice(&[1, 0, 0, 0]);
            data.extend_from_slice(&flags.to_le_bytes());
            data.extend_from_slice(&body);
            let _ = decode(&data);
        }

        /// What the independent encoder of `ironrdp-pdu` writes is read
        /// back, field for field, whatever fields are present.
        #[test]
        fn agrees_with_an_independent_encoder(
            session_id in any::<u32>(),
            informational in any::<bool>(),
            address in proptest::option::of(any::<IpAddr>()),
            token in proptest::option::of("[ -~]{1,238}"),
            fqdn in proptest::option::of("[a-z]{1,20}(\\.[a-z]{2,20}){0,3}\\.test"),
            netbios in proptest::option::of("[A-Z0-9-]{1,15}"),
            secrets in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..200)),
            addresses in proptest::option::of(
                proptest::collection::vec(any::<IpAddr>(), 0..8)
            ),
        ) {
            let pdu = ServerRedirectionPdu {
                session_id,
                flags: if informational {
                    ServerRedirectionFlags::NO_REDIRECT
                } else {
                    ServerRedirectionFlags::empty()
                },
                target_net_address: address.map(|a| a.to_string()),
                load_balance_info: token.clone().map(String::into_bytes),
                username: secrets.as_ref().map(|_| "someone".to_owned()),
                domain: secrets.as_ref().map(|_| "CORP".to_owned()),
                password: secrets.clone(),
                target_fqdn: fqdn.clone(),
                target_netbios_name: netbios.clone(),
                tsv_url: secrets.clone(),
                redirection_guid: secrets.clone(),
                target_certificate: secrets
                    .clone()
                    .map(TargetCertificateContainer::from_certificate_der),
                target_net_addresses: addresses
                    .clone()
                    .map(|l| l.iter().map(ToString::to_string).collect()),
            };
            let r = decode(&crate::testing::redirect::enhanced(&pdu)).unwrap().unwrap();
            let mut expected = Vec::new();
            for a in address.into_iter().chain(addresses.unwrap_or_default()) {
                let a = a.to_canonical();
                if !expected.contains(&a) {
                    expected.push(a);
                }
            }
            prop_assert_eq!(r.session_id, session_id);
            prop_assert_eq!(r.informational, informational);
            prop_assert_eq!(r.addresses, expected);
            prop_assert_eq!(r.fqdn.map(|f| f.to_string()), fqdn);
            prop_assert_eq!(r.netbios, netbios);
            prop_assert_eq!(r.token.map(|t| t.0), token);
            prop_assert_eq!(r.password_ignored, secrets.is_some());
        }
    }
}
