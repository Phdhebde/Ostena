//! The Kerberos messages of an AP exchange (RFC 4120 § 5.3, 5.5): what the
//! acceptor reads (`AP-REQ`, `Ticket`, `EncTicketPart`, `Authenticator`)
//! and writes (`AP-REP`). Fields the acceptor does not use (transited
//! realms, addresses, authorization data) are checked for their tag only.

use ostena_common::secret::SecretBytes;

use crate::KerberosError;
use crate::der::{
    self, Der, GENERAL_STRING, SEQUENCE, app, constructed, ctx, fields, required, tlv,
    write_integer, write_time,
};

type Result<T> = std::result::Result<T, KerberosError>;

/// Protocol version.
pub(crate) const PVNO: i64 = 5;
/// `KRB_AP_REQ`.
pub(crate) const AP_REQ: i64 = 14;
/// `KRB_AP_REP`.
pub(crate) const AP_REP: i64 = 15;
/// Components of a principal name, at most.
const MAX_COMPONENTS: usize = 8;

/// Key usages (RFC 4120 § 7.5.1).
pub(crate) mod usage {
    /// `Ticket.enc-part`, under the service key.
    pub(crate) const TICKET: u32 = 2;
    /// `Authenticator`, under the session key.
    pub(crate) const AUTHENTICATOR: u32 = 11;
    /// `EncAPRepPart`, under the session key.
    pub(crate) const AP_REP: u32 = 12;
}

/// A `PrincipalName`: its components (the name type is not trusted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalName {
    /// `name-type`.
    pub name_type: i32,
    /// `name-string`, 1 to 8 components.
    pub components: Vec<String>,
}

impl PrincipalName {
    fn parse(data: &[u8]) -> Result<Self> {
        let content = der::single(data, SEQUENCE)?;
        let [t, s] = fields::<2>(content)?;
        let name_type = der::int32(required(t, "type de nom absent")?)?;
        let mut list = Der::new(der::single(required(s, "nom absent")?, SEQUENCE)?);
        let mut components = Vec::new();
        while !list.is_empty() {
            let (tag, value) = list.tlv()?;
            if tag != GENERAL_STRING || components.len() == MAX_COMPONENTS {
                return Err(KerberosError::Malformed("nom de principal invalide"));
            }
            components.push(der::kerberos_string(&tlv(tag, value))?);
        }
        if components.is_empty() {
            return Err(KerberosError::Malformed("nom de principal vide"));
        }
        Ok(Self {
            name_type,
            components,
        })
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn encode(&self) -> Vec<u8> {
        let names: Vec<Vec<u8>> = self
            .components
            .iter()
            .map(|c| tlv(GENERAL_STRING, c.as_bytes()))
            .collect();
        let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
        constructed(
            SEQUENCE,
            &[
                &tlv(ctx(0), &write_integer(i64::from(self.name_type))),
                &tlv(ctx(1), &constructed(SEQUENCE, &names)),
            ],
        )
    }
}

/// An `EncryptedData`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptedData<'a> {
    /// `etype`.
    pub etype: i32,
    /// `kvno`.
    pub kvno: Option<u32>,
    /// `cipher`.
    pub cipher: &'a [u8],
}

impl<'a> EncryptedData<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        let [e, k, c] = fields::<3>(der::single(data, SEQUENCE)?)?;
        Ok(Self {
            etype: der::int32(required(e, "type de chiffrement absent")?)?,
            kvno: k.map(der::uint32).transpose()?,
            cipher: der::octets(required(c, "chiffré absent")?)?,
        })
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut parts = vec![tlv(ctx(0), &write_integer(i64::from(self.etype)))];
        if let Some(kvno) = self.kvno {
            parts.push(tlv(ctx(1), &write_integer(i64::from(kvno))));
        }
        parts.push(tlv(ctx(2), &tlv(der::OCTET_STRING, self.cipher)));
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        constructed(SEQUENCE, &parts)
    }
}

/// A `Ticket`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket<'a> {
    /// `realm` of the service.
    pub realm: String,
    /// `sname`.
    pub sname: PrincipalName,
    /// `enc-part`, under the service key.
    pub enc_part: EncryptedData<'a>,
}

impl<'a> Ticket<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        let seq = der::single(der::single(data, app(1))?, SEQUENCE)?;
        let [v, r, s, e] = fields::<4>(seq)?;
        if der::integer(required(v, "version absente")?)? != PVNO {
            return Err(KerberosError::Malformed("version de ticket"));
        }
        Ok(Self {
            realm: der::kerberos_string(required(r, "royaume absent")?)?,
            sname: PrincipalName::parse(required(s, "service absent")?)?,
            enc_part: EncryptedData::parse(required(e, "partie chiffrée absente")?)?,
        })
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn encode(&self) -> Vec<u8> {
        tlv(
            app(1),
            &constructed(
                SEQUENCE,
                &[
                    &tlv(ctx(0), &write_integer(PVNO)),
                    &tlv(ctx(1), &tlv(GENERAL_STRING, self.realm.as_bytes())),
                    &tlv(ctx(2), &self.sname.encode()),
                    &tlv(ctx(3), &self.enc_part.encode()),
                ],
            ),
        )
    }
}

/// An `AP-REQ`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApReq<'a> {
    /// `ap-options` (bit 2: mutual required).
    pub options: u32,
    /// `ticket`.
    pub ticket: Ticket<'a>,
    /// `authenticator`, under the session key.
    pub authenticator: EncryptedData<'a>,
}

/// `mutual-required` in `ap-options`.
pub(crate) const MUTUAL_REQUIRED: u32 = 0x2000_0000;

impl<'a> ApReq<'a> {
    /// Parses the DER of an `AP-REQ`.
    ///
    /// # Errors
    ///
    /// [`KerberosError::Malformed`].
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let seq = der::single(der::single(data, app(14))?, SEQUENCE)?;
        let [version, kind, options, ticket, authenticator] = fields::<5>(seq)?;
        if der::integer(required(version, "version absente")?)? != PVNO
            || der::integer(required(kind, "type absent")?)? != AP_REQ
        {
            return Err(KerberosError::Malformed("pas un AP-REQ"));
        }
        Ok(Self {
            options: der::flags(required(options, "options absentes")?)?,
            ticket: Ticket::parse(required(ticket, "ticket absent")?)?,
            authenticator: EncryptedData::parse(required(authenticator, "authentifiant absent")?)?,
        })
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn encode(&self) -> Vec<u8> {
        tlv(
            app(14),
            &constructed(
                SEQUENCE,
                &[
                    &tlv(ctx(0), &write_integer(PVNO)),
                    &tlv(ctx(1), &write_integer(AP_REQ)),
                    &tlv(ctx(2), &write_flags(self.options)),
                    &tlv(ctx(3), &self.ticket.encode()),
                    &tlv(ctx(4), &self.authenticator.encode()),
                ],
            ),
        )
    }
}

/// A 32-bit `BIT STRING`.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn write_flags(flags: u32) -> Vec<u8> {
    let mut content = vec![0u8];
    content.extend_from_slice(&flags.to_be_bytes());
    tlv(der::BIT_STRING, &content)
}

/// An `EncryptionKey`.
pub(crate) struct EncryptionKey {
    pub(crate) etype: i32,
    pub(crate) value: SecretBytes,
}

impl EncryptionKey {
    fn parse(data: &[u8]) -> Result<Self> {
        let [t, v] = fields::<2>(der::single(data, SEQUENCE)?)?;
        Ok(Self {
            etype: der::int32(required(t, "type de clé absent")?)?,
            value: SecretBytes::from(der::octets(required(v, "clé absente")?)?.to_vec()),
        })
    }

    #[cfg(feature = "testing")]
    pub(crate) fn encode(etype: i32, value: &[u8]) -> Vec<u8> {
        constructed(
            SEQUENCE,
            &[
                &tlv(ctx(0), &write_integer(i64::from(etype))),
                &tlv(ctx(1), &tlv(der::OCTET_STRING, value)),
            ],
        )
    }
}

/// `invalid` in the ticket flags.
pub(crate) const TICKET_INVALID: u32 = 0x0100_0000;

/// The fields of an `EncTicketPart` the acceptor uses.
pub(crate) struct EncTicketPart {
    pub(crate) flags: u32,
    pub(crate) key: EncryptionKey,
    pub(crate) crealm: String,
    pub(crate) cname: PrincipalName,
    pub(crate) authtime: u64,
    pub(crate) starttime: Option<u64>,
    pub(crate) endtime: u64,
}

impl EncTicketPart {
    pub(crate) fn parse(data: &[u8]) -> Result<Self> {
        let seq = der::single(der::single(data, app(3))?, SEQUENCE)?;
        let f = fields::<11>(seq)?;
        // transited [4] is mandatory; renew-till [8], caddr [9] and
        // authorization-data [10] are not used.
        required(f[4], "transit absent")?;
        Ok(Self {
            flags: der::flags(required(f[0], "drapeaux absents")?)?,
            key: EncryptionKey::parse(required(f[1], "clé de session absente")?)?,
            crealm: der::kerberos_string(required(f[2], "royaume du client absent")?)?,
            cname: PrincipalName::parse(required(f[3], "nom du client absent")?)?,
            authtime: der::time(required(f[5], "authtime absent")?)?,
            starttime: f[6].map(der::time).transpose()?,
            endtime: der::time(required(f[7], "endtime absent")?)?,
        })
    }
}

/// A `Checksum`.
pub(crate) struct Checksum {
    pub(crate) ctype: i32,
    pub(crate) value: Vec<u8>,
}

/// The fields of an `Authenticator` the acceptor uses.
pub(crate) struct Authenticator {
    pub(crate) crealm: String,
    pub(crate) cname: PrincipalName,
    pub(crate) cksum: Option<Checksum>,
    pub(crate) cusec: u32,
    pub(crate) ctime: u64,
}

impl Authenticator {
    pub(crate) fn parse(data: &[u8]) -> Result<Self> {
        let seq = der::single(der::single(data, app(2))?, SEQUENCE)?;
        let f = fields::<9>(seq)?;
        if der::integer(required(f[0], "version absente")?)? != PVNO {
            return Err(KerberosError::Malformed("version d'authentifiant"));
        }
        let cksum = match f[3] {
            Some(c) => {
                let [t, v] = fields::<2>(der::single(c, SEQUENCE)?)?;
                Some(Checksum {
                    ctype: der::int32(required(t, "type de somme absent")?)?,
                    value: der::octets(required(v, "somme absente")?)?.to_vec(),
                })
            }
            None => None,
        };
        let cusec = der::uint32(required(f[4], "cusec absent")?)?;
        if cusec > 999_999 {
            return Err(KerberosError::Malformed("cusec hors bornes"));
        }
        // subkey [6], seq-number [7], authorization-data [8]: their tags only.
        if let Some(subkey) = f[6] {
            EncryptionKey::parse(subkey)?;
        }
        if let Some(seq) = f[7] {
            der::uint32(seq)?;
        }
        Ok(Self {
            crealm: der::kerberos_string(required(f[1], "royaume du client absent")?)?,
            cname: PrincipalName::parse(required(f[2], "nom du client absent")?)?,
            cksum,
            cusec,
            ctime: der::time(required(f[5], "ctime absent")?)?,
        })
    }
}

/// An `EncAPRepPart`: `ctime`, `cusec` and the acceptor's sequence number.
pub(crate) fn enc_ap_rep_part(ctime: u64, cusec: u32, seq: u32) -> Vec<u8> {
    tlv(
        app(27),
        &constructed(
            SEQUENCE,
            &[
                &tlv(ctx(0), &write_time(ctime)),
                &tlv(ctx(1), &write_integer(i64::from(cusec))),
                &tlv(ctx(3), &write_integer(i64::from(seq))),
            ],
        ),
    )
}

/// An `AP-REP` around its encrypted part.
pub(crate) fn ap_rep(enc_part: &EncryptedData<'_>) -> Vec<u8> {
    tlv(
        app(15),
        &constructed(
            SEQUENCE,
            &[
                &tlv(ctx(0), &write_integer(PVNO)),
                &tlv(ctx(1), &write_integer(AP_REP)),
                &tlv(ctx(2), &enc_part.encode()),
            ],
        ),
    )
}

/// The encrypted part of an `AP-REP` (tests).
#[cfg(feature = "testing")]
pub(crate) fn parse_ap_rep(data: &[u8]) -> Result<EncryptedData<'_>> {
    let seq = der::single(der::single(data, app(15))?, SEQUENCE)?;
    let [v, t, e] = fields::<3>(seq)?;
    if der::integer(required(v, "version absente")?)? != PVNO
        || der::integer(required(t, "type absent")?)? != AP_REP
    {
        return Err(KerberosError::Malformed("pas un AP-REP"));
    }
    EncryptedData::parse(required(e, "partie chiffrée absente")?)
}

/// `ctime` and `cusec` of an `EncAPRepPart` (tests).
#[cfg(feature = "testing")]
pub(crate) fn parse_enc_ap_rep_part(data: &[u8]) -> Result<(u64, u32)> {
    let seq = der::single(der::single(data, app(27))?, SEQUENCE)?;
    let [c, u, _, _] = fields::<4>(seq)?;
    Ok((
        der::time(required(c, "ctime absent")?)?,
        der::uint32(required(u, "cusec absent")?)?,
    ))
}
