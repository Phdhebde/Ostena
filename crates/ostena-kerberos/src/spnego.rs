//! The tokens of HTTP `Negotiate` (RFC 4559): SPNEGO (RFC 4178) around the
//! Kerberos GSS-API mechanism (RFC 4121), and nothing else.
//!
//! - an initial token is a SPNEGO `NegTokenInit` whose **first** mechanism
//!   is Kerberos (the standard OID or the legacy one of Windows clients),
//!   with its optimistic token; a bare Kerberos GSS token is accepted too;
//! - NTLM, raw (`NTLMSSP`) or offered first in SPNEGO, is refused
//!   (`KRB-E002`), as is any token that offers no Kerberos mechanism first:
//!   the acceptor never asks for another round trip;
//! - the answer is a `NegTokenResp` `accept-completed`, with the `AP-REP`
//!   when the client asked for mutual authentication.

use crate::KerberosError;
use crate::der::{self, Der, ENUMERATED, OCTET_STRING, OID, SEQUENCE, app, constructed, ctx, tlv};

type Result<T> = std::result::Result<T, KerberosError>;

/// SPNEGO, 1.3.6.1.5.5.2.
pub(crate) const SPNEGO_OID: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
/// Kerberos V5, 1.2.840.113554.1.2.2.
pub(crate) const KRB5_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];
/// Kerberos V5 as some Windows clients name it, 1.2.840.48018.1.2.2.
pub(crate) const MS_KRB5_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02];
/// NTLM, 1.3.6.1.4.1.311.2.2.10.
#[cfg(any(test, feature = "testing"))]
pub(crate) const NTLM_OID: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];
/// `TOK_ID` of an `AP-REQ` (RFC 4121 § 4.1).
const TOK_AP_REQ: [u8; 2] = [0x01, 0x00];
/// `TOK_ID` of an `AP-REP`.
const TOK_AP_REP: [u8; 2] = [0x02, 0x00];
/// Largest token: Windows tickets with their PAC stay under 48 000 bytes.
pub const MAX_TOKEN: usize = 64 * 1024;
/// Mechanisms listed in a `NegTokenInit`, at most.
const MAX_MECHS: usize = 16;

/// An initial token, parsed down to its `AP-REQ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitialToken<'a> {
    /// The DER of the `AP-REQ`.
    pub ap_req: &'a [u8],
    /// The mechanism to name in the answer; `None` for a bare Kerberos
    /// token, answered without SPNEGO.
    pub spnego_mech: Option<&'static [u8]>,
}

fn kerberos_oid(oid: &[u8]) -> Option<&'static [u8]> {
    if oid == KRB5_OID {
        Some(KRB5_OID)
    } else if oid == MS_KRB5_OID {
        Some(MS_KRB5_OID)
    } else {
        None
    }
}

/// The content of a GSS `InitialContextToken` (`[APPLICATION 0]`): its
/// mechanism and what follows it.
fn gss_wrapper(token: &[u8]) -> Result<(&[u8], &[u8])> {
    let content = der::single(token, app(0))?;
    let mut d = Der::new(content);
    let oid = d.expect(OID)?;
    Ok((oid, d.rest()))
}

/// The `AP-REQ` of a Kerberos GSS token (mechanism, `TOK_ID`, `AP-REQ`).
fn krb5_ap_req(token: &[u8]) -> Result<&[u8]> {
    let (oid, inner) = gss_wrapper(token)?;
    if kerberos_oid(oid).is_none() {
        return Err(KerberosError::Ntlm);
    }
    match inner.split_at_checked(2) {
        Some((id, ap_req)) if id == TOK_AP_REQ => Ok(ap_req),
        _ => Err(KerberosError::Malformed("jeton Kerberos sans AP-REQ")),
    }
}

/// Parses the token of an `Authorization: Negotiate` header (decoded).
///
/// # Errors
///
/// [`KerberosError::Ntlm`] for NTLM or a token that offers no Kerberos
/// mechanism first, [`KerberosError::Malformed`] otherwise.
pub fn parse_initial(token: &[u8]) -> Result<InitialToken<'_>> {
    if token.starts_with(b"NTLMSSP\0") {
        return Err(KerberosError::Ntlm);
    }
    if token.len() > MAX_TOKEN {
        return Err(KerberosError::Malformed("jeton trop long"));
    }
    let (oid, inner) = gss_wrapper(token)?;
    if kerberos_oid(oid).is_some() {
        return Ok(InitialToken {
            ap_req: krb5_ap_req(token)?,
            spnego_mech: None,
        });
    }
    if oid != SPNEGO_OID {
        return Err(KerberosError::Ntlm);
    }
    // NegotiationToken ::= CHOICE { negTokenInit [0] NegTokenInit, … }
    let init = der::single(der::single(inner, ctx(0))?, SEQUENCE)?;
    let [mechs, _flags, mech_token, _mic] = der::fields::<4>(init)?;
    let mut list = Der::new(der::single(
        der::required(mechs, "liste des mécanismes absente")?,
        SEQUENCE,
    )?);
    let mut first = None;
    let mut count = 0;
    while !list.is_empty() {
        let oid = list.expect(OID)?;
        count += 1;
        if count > MAX_MECHS {
            return Err(KerberosError::Malformed("trop de mécanismes"));
        }
        if first.is_none() {
            first = Some(oid);
        }
    }
    let first = first.ok_or(KerberosError::Malformed("aucun mécanisme"))?;
    let Some(mech) = kerberos_oid(first) else {
        return Err(KerberosError::Ntlm);
    };
    let Some(mech_token) = mech_token else {
        return Err(KerberosError::Malformed("jeton optimiste absent"));
    };
    let mech_token = der::single(mech_token, OCTET_STRING)?;
    Ok(InitialToken {
        ap_req: krb5_ap_req(mech_token)?,
        spnego_mech: Some(mech),
    })
}

/// A Kerberos GSS token around an `AP-REP`.
pub(crate) fn krb5_ap_rep_token(ap_rep: &[u8]) -> Vec<u8> {
    constructed(app(0), &[&tlv(OID, KRB5_OID), &TOK_AP_REP, ap_rep])
}

/// The answer to an accepted initial token: a `NegTokenResp`
/// `accept-completed` naming `mech`, with the `AP-REP` token if any; for
/// a bare Kerberos token, the `AP-REP` token alone.
pub(crate) fn accept_completed(mech: Option<&[u8]>, ap_rep: Option<&[u8]>) -> Option<Vec<u8>> {
    let token = ap_rep.map(krb5_ap_rep_token);
    let Some(mech) = mech else {
        return token;
    };
    let mut parts = vec![
        tlv(ctx(0), &tlv(ENUMERATED, &[0])),
        tlv(ctx(1), &tlv(OID, mech)),
    ];
    if let Some(token) = &token {
        parts.push(tlv(ctx(2), &tlv(OCTET_STRING, token)));
    }
    let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    Some(tlv(ctx(1), &constructed(SEQUENCE, &parts)))
}

/// The `AP-REP` of an answer: from a `NegTokenResp` or a bare token
/// (tests and clients).
///
/// # Errors
///
/// [`KerberosError::Malformed`].
pub fn response_ap_rep(token: &[u8]) -> Result<Option<&[u8]>> {
    let inner_token = if token.first() == Some(&ctx(1)) {
        let resp = der::single(der::single(token, ctx(1))?, SEQUENCE)?;
        let [state, _mech, response, _mic] = der::fields::<4>(resp)?;
        let state = der::single(der::required(state, "état absent")?, ENUMERATED)?;
        if state != [0] {
            return Err(KerberosError::Malformed("négociation non terminée"));
        }
        match response {
            Some(r) => der::single(r, OCTET_STRING)?,
            None => return Ok(None),
        }
    } else {
        token
    };
    let (oid, inner) = gss_wrapper(inner_token)?;
    if kerberos_oid(oid).is_none() {
        return Err(KerberosError::Malformed("mécanisme inattendu"));
    }
    match inner.split_at_checked(2) {
        Some((id, rep)) if id == TOK_AP_REP => Ok(Some(rep)),
        _ => Err(KerberosError::Malformed("jeton sans AP-REP")),
    }
}

/// A SPNEGO `NegTokenInit` offering `mechs`, with `mech_token` (tests).
#[cfg(feature = "testing")]
pub(crate) fn neg_token_init(mechs: &[&[u8]], mech_token: &[u8]) -> Vec<u8> {
    let oids: Vec<Vec<u8>> = mechs.iter().map(|m| tlv(OID, m)).collect();
    let oids: Vec<&[u8]> = oids.iter().map(Vec::as_slice).collect();
    let init = constructed(
        SEQUENCE,
        &[
            &tlv(ctx(0), &constructed(SEQUENCE, &oids)),
            &tlv(ctx(2), &tlv(OCTET_STRING, mech_token)),
        ],
    );
    constructed(app(0), &[&tlv(OID, SPNEGO_OID), &tlv(ctx(0), &init)])
}

/// A Kerberos GSS token around an `AP-REQ` (tests).
#[cfg(feature = "testing")]
pub(crate) fn krb5_ap_req_token(oid: &[u8], ap_req: &[u8]) -> Vec<u8> {
    constructed(app(0), &[&tlv(OID, oid), &TOK_AP_REQ, ap_req])
}
