//! The sequence guard (ADR-0019 section 4): checks, and rewrites where the
//! connector gives no setting, the PDUs of the connection sequence that
//! carry security decisions.
//!
//! - **X.224 Connection Request** (sent): only `PROTOCOL_HYBRID` and
//!   `PROTOCOL_HYBRID_EX`, or `PROTOCOL_RDSAAD` alone for a machine joined to
//!   Entra ID (ADR-0049) (no standard RDP security, no TLS alone), no
//!   `mstshash` cookie (the account never travels in clear), the
//!   `RESTRICTED_ADMIN_MODE_REQUIRED` flag in Restricted Admin, and the
//!   routing token of a farm, if any (ADR-0042).
//! - **X.224 Connection Confirm** (received): the target selected NLA, and
//!   announces `RESTRICTED_ADMIN_MODE_SUPPORTED` when it is required;
//!   otherwise the connection stops before CredSSP, with no fallback to a
//!   delegation of the password.
//! - **MCS Connect Initial** (sent): the `earlyCapabilityFlags` of the
//!   `TS_UD_CS_CORE` block are compared with a closed table « flag →
//!   module that handles it »; any other flag is removed before sending.

use ironrdp_core::{decode, encode_vec};
use ironrdp_pdu::gcc::{ClientEarlyCapabilityFlags, ConferenceCreateRequest};
use ironrdp_pdu::mcs::ConnectInitial;
use ironrdp_pdu::nego::{
    ConnectionConfirm, ConnectionRequest, ConnectionRequestWithOpaqueRoutingToken, FailureCode,
    OpaqueRoutingToken, RequestFlags, ResponseFlags, SecurityProtocol,
};
use ironrdp_pdu::x224::{X224, X224Data};

use crate::error::RdpError;
use crate::redirect::RoutingToken;

/// The `earlyCapabilityFlags` the agent may announce, each with the module
/// that honours it (REG-RDP-03: a flag announced without its module makes
/// the target wait for an answer that never comes).
pub const EARLY_CAPABILITIES: &[(ClientEarlyCapabilityFlags, &str)] = &[
    (
        ClientEarlyCapabilityFlags::SUPPORT_ERR_INFO_PDU,
        "session::error_info",
    ),
    (
        ClientEarlyCapabilityFlags::VALID_CONNECTION_TYPE,
        "connect::config (LAN)",
    ),
    (
        ClientEarlyCapabilityFlags::SUPPORT_NET_CHAR_AUTODETECT,
        "session::autodetect",
    ),
    (
        ClientEarlyCapabilityFlags::STRONG_ASYMMETRIC_KEYS,
        "ironrdp-pdu (licences)",
    ),
    (
        ClientEarlyCapabilityFlags::SUPPORT_SKIP_CHANNELJOIN,
        "ironrdp-connector (channel join)",
    ),
    (
        ClientEarlyCapabilityFlags::SUPPORT_MONITOR_LAYOUT_PDU,
        "session::monitor_layout",
    ),
];

/// The flags of [`EARLY_CAPABILITIES`].
pub fn allowed_early_capabilities() -> ClientEarlyCapabilityFlags {
    EARLY_CAPABILITIES
        .iter()
        .fold(ClientEarlyCapabilityFlags::empty(), |acc, (flag, _)| {
            acc | *flag
        })
}

/// The flag of the graphics pipeline, announced only when the session
/// relays EGFX to a browser (module `egfx`, PR 13).
pub const GRAPHICS_CAPABILITY: (ClientEarlyCapabilityFlags, &str) = (
    ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL,
    "egfx (passthrough to the browser)",
);

/// [`allowed_early_capabilities`], plus the graphics pipeline when
/// `graphics` (a browser session that decodes it).
pub fn allowed_early_capabilities_for(graphics: bool) -> ClientEarlyCapabilityFlags {
    if graphics {
        allowed_early_capabilities() | GRAPHICS_CAPABILITY.0
    } else {
        allowed_early_capabilities()
    }
}

/// The security protocols the agent offers for a password or a ticket.
pub fn nla_protocols() -> SecurityProtocol {
    SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX
}

/// What the connection requires of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Required {
    /// NLA (CredSSP).
    Nla,
    /// NLA in Restricted Admin.
    RestrictedAdmin,
    /// RDS AAD Auth alone, without fallback (ADR-0049, section 3).
    Entra,
}

fn protocol(context: &str, e: impl std::fmt::Display) -> RdpError {
    RdpError::Protocol(format!("{context} : {e}"))
}

/// Rewrites the X.224 Connection Request built by the connector.
///
/// # Errors
///
/// [`RdpError::Protocol`] if the bytes are not a Connection Request (a bug
/// of the connector, never data from the target).
pub fn rewrite_connection_request(
    sent: &[u8],
    required: Required,
    token: Option<&RoutingToken>,
) -> Result<Vec<u8>, RdpError> {
    let X224(mut request) = decode::<X224<ConnectionRequest>>(sent)
        .map_err(|e| protocol("requête X.224 du connecteur", e))?;
    request.nego_data = None;
    request.correlation_info = None;
    request.protocol = match required {
        Required::Nla | Required::RestrictedAdmin => nla_protocols(),
        Required::Entra => SecurityProtocol::RDSAAD,
    };
    request.flags = if required == Required::RestrictedAdmin {
        RequestFlags::RESTRICTED_ADMIN_MODE_REQUIRED
    } else {
        RequestFlags::empty()
    };
    match token {
        None => encode_vec(&X224(request)),
        Some(token) => encode_vec(&X224(ConnectionRequestWithOpaqueRoutingToken {
            request,
            routing_token: OpaqueRoutingToken(token.as_str().to_owned()),
        })),
    }
    .map_err(|e| protocol("requête X.224", e))
}

/// The X.224 Connection Request of a test (ADR-0054), as the agent sends it
/// for a session that requires `required`.
///
/// # Errors
///
/// [`RdpError::Protocol`]: never for these fields.
pub fn connection_request(required: Required) -> Result<Vec<u8>, RdpError> {
    let request = encode_vec(&X224(ConnectionRequest {
        nego_data: None,
        flags: RequestFlags::empty(),
        protocol: nla_protocols(),
        correlation_info: None,
    }))
    .map_err(|e| protocol("requête X.224", e))?;
    rewrite_connection_request(&request, required, None)
}

/// What the target confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confirmed {
    /// The selected security protocol (`HYBRID` or `HYBRID_EX`).
    pub protocol: SecurityProtocol,
    /// The response flags.
    pub flags: ResponseFlags,
}

/// The target does not offer what is required.
fn refused(required: Required) -> RdpError {
    match required {
        Required::Entra => {
            RdpError::Entra("la cible ne propose pas l'authentification Entra ID".into())
        }
        Required::Nla | Required::RestrictedAdmin => RdpError::NoNla,
    }
}

/// Checks the X.224 Connection Confirm of the target.
///
/// # Errors
///
/// [`RdpError::NoNla`] (or [`RdpError::Entra`]) if the target refuses what is
/// required or selects another protocol, [`RdpError::RestrictedAdminUnsupported`] if Restricted Admin is
/// required and not announced, [`RdpError::Protocol`] if malformed.
pub fn check_connection_confirm(
    received: &[u8],
    required: Required,
) -> Result<Confirmed, RdpError> {
    let X224(confirm) = decode::<X224<ConnectionConfirm>>(received)
        .map_err(|e| protocol("confirmation X.224", e))?;
    match confirm {
        ConnectionConfirm::Failure { code } => Err(
            if code == FailureCode::SSL_NOT_ALLOWED_BY_SERVER
                || code == FailureCode::SSL_REQUIRED_BY_SERVER
                || code == FailureCode::SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER
                || code == FailureCode::HYBRID_REQUIRED_BY_SERVER && required == Required::Entra
                || code == FailureCode::ENTRA_AUTH_REQUIRED_BY_SERVER
            {
                refused(required)
            } else {
                RdpError::Protocol(format!(
                    "négociation refusée par la cible (code {})",
                    u32::from(code)
                ))
            },
        ),
        ConnectionConfirm::Response { flags, protocol } => {
            // Exactly one of the offered protocols.
            let offered = match required {
                Required::Entra => protocol == SecurityProtocol::RDSAAD,
                Required::Nla | Required::RestrictedAdmin => {
                    protocol == SecurityProtocol::HYBRID || protocol == SecurityProtocol::HYBRID_EX
                }
            };
            if !offered {
                return Err(refused(required));
            }
            if required == Required::RestrictedAdmin
                && !flags.contains(ResponseFlags::RESTRICTED_ADMIN_MODE_SUPPORTED)
            {
                return Err(RdpError::RestrictedAdminUnsupported);
            }
            Ok(Confirmed { protocol, flags })
        }
    }
}

/// Removes from the MCS Connect Initial built by the connector every
/// `earlyCapabilityFlags` bit outside `allowed`; returns the PDU to send and
/// the bits removed.
///
/// # Errors
///
/// [`RdpError::Protocol`] if the bytes are not a Connect Initial.
pub fn rewrite_connect_initial(
    sent: &[u8],
    allowed: ClientEarlyCapabilityFlags,
) -> Result<(Vec<u8>, ClientEarlyCapabilityFlags), RdpError> {
    let X224(data) =
        decode::<X224<X224Data<'_>>>(sent).map_err(|e| protocol("MCS du connecteur", e))?;
    let mut initial = decode::<ConnectInitial>(data.data.as_ref())
        .map_err(|e| protocol("MCS Connect Initial du connecteur", e))?;
    let mut blocks = initial.conference_create_request.into_gcc_blocks();
    let flags = blocks
        .core
        .optional_data
        .early_capability_flags
        .unwrap_or_else(ClientEarlyCapabilityFlags::empty);
    let removed = flags.difference(allowed);
    blocks.core.optional_data.early_capability_flags = Some(flags.intersection(allowed));
    initial.conference_create_request =
        ConferenceCreateRequest::new(blocks).map_err(|e| protocol("blocs GCC", e))?;
    let inner = encode_vec(&initial).map_err(|e| protocol("MCS Connect Initial", e))?;
    let pdu = X224(X224Data {
        data: std::borrow::Cow::Owned(inner),
    });
    let out = encode_vec(&pdu).map_err(|e| protocol("MCS Connect Initial", e))?;
    Ok((out, removed))
}

/// The `earlyCapabilityFlags` of a Connect Initial, for the tests and the
/// test target.
pub fn early_capabilities_of(sent: &[u8]) -> Option<ClientEarlyCapabilityFlags> {
    let X224(data) = decode::<X224<X224Data<'_>>>(sent).ok()?;
    let initial = decode::<ConnectInitial>(data.data.as_ref()).ok()?;
    initial
        .conference_create_request
        .gcc_blocks()
        .core
        .optional_data
        .early_capability_flags
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(flags: RequestFlags, protocol: SecurityProtocol, cookie: bool) -> Vec<u8> {
        encode_vec(&X224(ConnectionRequest {
            nego_data: cookie
                .then(|| ironrdp_pdu::nego::NegoRequestData::cookie("admin".to_owned())),
            flags,
            protocol,
            correlation_info: None,
        }))
        .unwrap()
    }

    #[test]
    fn connection_request_is_nla_only_without_cookie() {
        let sent = request(
            RequestFlags::empty(),
            SecurityProtocol::SSL | SecurityProtocol::HYBRID,
            true,
        );
        for required in [Required::Nla, Required::RestrictedAdmin] {
            let out = rewrite_connection_request(&sent, required, None).unwrap();
            let X224(r) = decode::<X224<ConnectionRequest>>(&out).unwrap();
            assert_eq!(r.protocol, nla_protocols());
            assert_eq!(r.nego_data, None);
            assert_eq!(
                r.flags
                    .contains(RequestFlags::RESTRICTED_ADMIN_MODE_REQUIRED),
                required == Required::RestrictedAdmin
            );
            // The account never travels in clear.
            assert!(!out.windows(5).any(|w| w == b"admin"));
        }
    }

    /// The routing token replaces the cookie, and nothing else changes;
    /// the longest one still fits the X.224 length.
    #[test]
    fn a_routing_token_is_presented_as_received() {
        let sent = request(RequestFlags::empty(), SecurityProtocol::HYBRID, true);
        let longest = "x".repeat(ironrdp_pdu::nego::MAX_ROUTING_TOKEN_LENGTH);
        for text in [
            "Cookie: msts=3640205228.15629.0000",
            "tsv://MS Terminal Services Plugin.1.Admins",
            &longest,
        ] {
            let token = RoutingToken::parse(text.as_bytes()).unwrap();
            let out =
                rewrite_connection_request(&sent, Required::RestrictedAdmin, Some(&token)).unwrap();
            assert_eq!(usize::from(u16::from_be_bytes([out[2], out[3]])), out.len());
            assert_eq!(usize::from(out[4]), out.len() - 5);
            let line = format!("{text}\r\n");
            assert_eq!(&out[11..11 + line.len()], line.as_bytes());
            // RDP_NEG_REQ: Restricted Admin, NLA only.
            assert_eq!(&out[11 + line.len()..], &[1, 1, 8, 0, 0x0a, 0, 0, 0]);
        }
    }

    fn confirm(c: ConnectionConfirm) -> Vec<u8> {
        encode_vec(&X224(c)).unwrap()
    }

    #[test]
    fn confirm_requires_nla_and_restricted_admin_when_asked() {
        let hybrid = confirm(ConnectionConfirm::Response {
            flags: ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED,
            protocol: SecurityProtocol::HYBRID_EX,
        });
        assert!(check_connection_confirm(&hybrid, Required::Nla).is_ok());
        assert_eq!(
            check_connection_confirm(&hybrid, Required::RestrictedAdmin),
            Err(RdpError::RestrictedAdminUnsupported)
        );
        let restricted = confirm(ConnectionConfirm::Response {
            flags: ResponseFlags::RESTRICTED_ADMIN_MODE_SUPPORTED,
            protocol: SecurityProtocol::HYBRID,
        });
        assert!(check_connection_confirm(&restricted, Required::RestrictedAdmin).is_ok());
        for protocol in [SecurityProtocol::SSL, SecurityProtocol::empty()] {
            let tls = confirm(ConnectionConfirm::Response {
                flags: ResponseFlags::all(),
                protocol,
            });
            assert_eq!(
                check_connection_confirm(&tls, Required::Nla),
                Err(RdpError::NoNla)
            );
        }
        let refused = confirm(ConnectionConfirm::Failure {
            code: FailureCode::SSL_NOT_ALLOWED_BY_SERVER,
        });
        assert_eq!(
            check_connection_confirm(&refused, Required::Nla),
            Err(RdpError::NoNla)
        );
        assert!(matches!(
            check_connection_confirm(b"\x03\x00", Required::Nla),
            Err(RdpError::Protocol(_))
        ));
    }

    /// Entra ID is asked for alone, and nothing else is taken instead.
    #[test]
    fn entra_id_has_no_fallback() {
        let sent = request(RequestFlags::empty(), SecurityProtocol::RDSAAD, true);
        let out = rewrite_connection_request(&sent, Required::Entra, None).unwrap();
        let X224(r) = decode::<X224<ConnectionRequest>>(&out).unwrap();
        assert_eq!(r.protocol, SecurityProtocol::RDSAAD);
        assert_eq!((r.nego_data, r.flags), (None, RequestFlags::empty()));
        let answer = |protocol| {
            confirm(ConnectionConfirm::Response {
                flags: ResponseFlags::all(),
                protocol,
            })
        };
        let check = |protocol| check_connection_confirm(&answer(protocol), Required::Entra);
        assert!(check(SecurityProtocol::RDSAAD).is_ok());
        for protocol in [
            SecurityProtocol::SSL,
            SecurityProtocol::HYBRID,
            SecurityProtocol::HYBRID_EX,
            SecurityProtocol::empty(),
        ] {
            assert!(matches!(check(protocol), Err(RdpError::Entra(_))));
        }
        assert_eq!(
            check_connection_confirm(&answer(SecurityProtocol::RDSAAD), Required::Nla),
            Err(RdpError::NoNla)
        );
    }

    #[test]
    fn the_table_has_one_module_per_flag() {
        let mut seen = ClientEarlyCapabilityFlags::empty();
        for (flag, module) in EARLY_CAPABILITIES {
            assert_eq!(flag.bits().count_ones(), 1);
            assert!(!seen.intersects(*flag));
            assert_ne!(*module, "");
            seen |= *flag;
        }
        assert!(!seen.intersects(GRAPHICS_CAPABILITY.0));
        assert!(allowed_early_capabilities_for(true).contains(GRAPHICS_CAPABILITY.0));
        assert_eq!(
            allowed_early_capabilities_for(false),
            allowed_early_capabilities()
        );
        // Never announced at M2 (ADR-0019), the graphics pipeline only with a
        // browser that decodes it.
        for never in [
            ClientEarlyCapabilityFlags::WANT_32_BPP_SESSION,
            ClientEarlyCapabilityFlags::SUPPORT_STATUS_INFO_PDU,
            ClientEarlyCapabilityFlags::SUPPORT_HEART_BEAT_PDU,
            ClientEarlyCapabilityFlags::RELATIVE_MOUSE_INPUT,
            ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL,
            ClientEarlyCapabilityFlags::SUPPORT_DYNAMIC_TIME_ZONE,
        ] {
            assert!(!allowed_early_capabilities().intersects(never));
        }
    }
}
