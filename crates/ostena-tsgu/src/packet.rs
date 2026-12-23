//! The packets of the HTTP transport of [MS-TSGU] (section 2.2.10), carried
//! as they are by the HTTP and WebSocket transports.
//!
//! Every packet starts with `HTTP_PACKET_HEADER`: type (16 bits), reserved
//! (16 bits, ignored on receipt), length of the whole packet (32 bits), all
//! little-endian. [`decode`] reads exactly one packet and refuses any byte
//! beyond its fields; [`Packet::encode`] writes one. Both directions are
//! coded, so that the test client and the property tests use the same
//! code; the tunnel only accepts what a client may send.
//!
//! The PAA cookie is a credential (the grant): it is held in a
//! [`Cookie`], never formatted, and the buffers it went through are wiped
//! ([`PacketReader`]).

use std::fmt;

use ostena_common::secret::{SecretBytes, SecretString};
use zeroize::Zeroize;

use crate::TsgError;

/// Length of `HTTP_PACKET_HEADER`.
pub const HEADER: usize = 8;
/// Largest packet accepted: a data packet (`cbDataLen` is 16 bits) or a
/// tunnel creation with the largest cookie, with room for their fixed
/// fields.
pub const MAX_PACKET: usize = 0x1_0000 + 32;
/// Largest data a [`Packet::Data`] carries (`cbDataLen`, 16 bits).
pub const MAX_DATA: usize = 0xffff;
/// Largest `HTTP_UNICODE_STRING` accepted (resource and client names), in
/// bytes: 255 UTF-16 code units and the terminating zero.
pub const MAX_STRING: usize = 512;
/// Largest consent message accepted (`HTTP_UNICODE_STRING`), in bytes: the
/// information notice of the core in both languages (8 194 bytes of UTF-8
/// at most, so as many UTF-16 code units, every line feed doubled) and the
/// terminating zero.
pub const MAX_CONSENT: usize = 32 * 1024 + 16;
/// Most resources (main and alternate) a channel creation may name.
pub const MAX_RESOURCES: usize = 16;
/// Largest statement of health accepted (and ignored) in a tunnel
/// authentication.
pub const MAX_SOH: usize = 8 * 1024;

/// Packet types (`HTTP_PACKET_TYPE_E`).
pub mod kind {
    /// `PKT_TYPE_HANDSHAKE_REQUEST`.
    pub const HANDSHAKE_REQUEST: u16 = 0x1;
    /// `PKT_TYPE_HANDSHAKE_RESPONSE`.
    pub const HANDSHAKE_RESPONSE: u16 = 0x2;
    /// `PKT_TYPE_EXTENDED_AUTH_MSG`.
    pub const EXTENDED_AUTH: u16 = 0x3;
    /// `PKT_TYPE_TUNNEL_CREATE`.
    pub const TUNNEL_CREATE: u16 = 0x4;
    /// `PKT_TYPE_TUNNEL_RESPONSE`.
    pub const TUNNEL_RESPONSE: u16 = 0x5;
    /// `PKT_TYPE_TUNNEL_AUTH`.
    pub const TUNNEL_AUTH: u16 = 0x6;
    /// `PKT_TYPE_TUNNEL_AUTH_RESPONSE`.
    pub const TUNNEL_AUTH_RESPONSE: u16 = 0x7;
    /// `PKT_TYPE_CHANNEL_CREATE`.
    pub const CHANNEL_CREATE: u16 = 0x8;
    /// `PKT_TYPE_CHANNEL_RESPONSE`.
    pub const CHANNEL_RESPONSE: u16 = 0x9;
    /// `PKT_TYPE_DATA`.
    pub const DATA: u16 = 0xa;
    /// `PKT_TYPE_SERVICE_MESSAGE`.
    pub const SERVICE_MESSAGE: u16 = 0xb;
    /// `PKT_TYPE_REAUTH_MESSAGE`.
    pub const REAUTH: u16 = 0xc;
    /// `PKT_TYPE_KEEPALIVE`.
    pub const KEEPALIVE: u16 = 0xd;
    /// `PKT_TYPE_CLOSE_CHANNEL`.
    pub const CLOSE_CHANNEL: u16 = 0x10;
    /// `PKT_TYPE_CLOSE_CHANNEL_RESPONSE`.
    pub const CLOSE_CHANNEL_RESPONSE: u16 = 0x11;
}

/// Extended authentication methods (`HTTP_EXTENDED_AUTH`).
pub mod auth {
    /// No extended authentication: HTTP authentication only.
    pub const NONE: u16 = 0x0;
    /// Smart card: refused.
    pub const SC: u16 = 0x1;
    /// Pluggable authentication and authorization: the cookie.
    pub const PAA: u16 = 0x2;
    /// SSPI NTLM in the tunnel: refused.
    pub const SSPI_NTLM: u16 = 0x4;
}

/// Capabilities of the tunnel (`HTTP_CAPABILITY_TYPE`). The gateway
/// announces the consent message only, when it sends one.
pub mod caps {
    /// Statement of health.
    pub const QUAR_SOH: u32 = 0x1;
    /// Idle timeout.
    pub const IDLE_TIMEOUT: u32 = 0x2;
    /// Consent message.
    pub const MESSAGING_CONSENT_SIGN: u32 = 0x4;
    /// Service messages.
    pub const MESSAGING_SERVICE_MSG: u32 = 0x8;
    /// Reauthentication.
    pub const REAUTH: u32 = 0x10;
    /// UDP transport: never.
    pub const UDP_TRANSPORT: u32 = 0x20;
}

/// Redirection flags of the tunnel authentication response
/// (`HTTP_TUNNEL_REDIR_FLAGS`): what the client should not redirect.
/// Advisory only: the agent applies the rights of the grant whatever the
/// client does (ADR-0028, section 4).
pub mod redirect {
    /// Everything enabled.
    pub const ENABLE_ALL: u32 = 0x8000_0000;
    /// Everything disabled.
    pub const DISABLE_ALL: u32 = 0x4000_0000;
    /// Drives disabled.
    pub const DISABLE_DRIVE: u32 = 0x1;
    /// Printers disabled.
    pub const DISABLE_PRINTER: u32 = 0x2;
    /// Serial and parallel ports disabled.
    pub const DISABLE_PORT: u32 = 0x4;
    /// Clipboard disabled.
    pub const DISABLE_CLIPBOARD: u32 = 0x8;
    /// Plug and Play devices disabled.
    pub const DISABLE_PNP: u32 = 0x10;
}

/// `HRESULT` values of [MS-TSGU] sent in the response packets. To be
/// checked against the clients in the laboratory (ADR-0028, section 8).
pub mod hresult {
    /// Success.
    pub const S_OK: u32 = 0;
    /// Internal error.
    pub const E_PROXY_INTERNALERROR: u32 = 0x8007_59d8;
    /// Resource authorization refused.
    pub const E_PROXY_RAP_ACCESSDENIED: u32 = 0x8007_59da;
    /// The connection to the remote desktop failed.
    pub const E_PROXY_TS_CONNECTFAILED: u32 = 0x8007_59dd;
    /// Capabilities do not match.
    pub const E_PROXY_CAPABILITYMISMATCH: u32 = 0x8007_59e9;
    /// Session timeout.
    pub const E_PROXY_SESSIONTIMEOUT: u32 = 0x0000_59f6;
    /// Cookie authentication refused.
    pub const E_PROXY_COOKIE_AUTHENTICATION_ACCESS_DENIED: u32 = 0x8007_59f8;
    /// Authentication method not supported.
    pub const E_PROXY_UNSUPPORTED_AUTHENTICATION_METHOD: u32 = 0x8007_59f9;
}

/// The protocol of a channel: RDP is the only one.
pub const PROTOCOL_RDP: u16 = 3;

const TUNNEL_FIELD_PAA_COOKIE: u16 = 0x1;
const TUNNEL_FIELD_REAUTH: u16 = 0x2;
const TUNNEL_RESPONSE_FIELD_TUNNEL_ID: u16 = 0x1;
const TUNNEL_RESPONSE_FIELD_CAPS: u16 = 0x2;
const TUNNEL_RESPONSE_FIELD_CONSENT_MSG: u16 = 0x10;
const TUNNEL_AUTH_FIELD_SOH: u16 = 0x1;
const TUNNEL_AUTH_RESPONSE_FIELD_REDIR_FLAGS: u16 = 0x1;
const TUNNEL_AUTH_RESPONSE_FIELD_IDLE_TIMEOUT: u16 = 0x2;
const CHANNEL_RESPONSE_FIELD_CHANNEL_ID: u16 = 0x1;

/// The PAA cookie of a tunnel creation: the grant, as the client sent it.
pub struct Cookie(SecretBytes);

impl Cookie {
    /// A cookie of `bytes` (the source is wiped).
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(SecretBytes::from(bytes))
    }

    /// The grant text: UTF-16LE (the form of the string properties of the
    /// clients), with or without its terminating zero, or ASCII. Only
    /// printable ASCII is a grant.
    ///
    /// # Errors
    ///
    /// `TSG-E004` if the cookie is empty or not printable ASCII.
    pub fn grant(&self) -> Result<SecretString, TsgError> {
        // SECRET-EXPOSURE: decoded into the grant text, wiped with it.
        #[expect(clippy::disallowed_methods)]
        let raw = self.0.expose_secret();
        let utf16 = raw.len().is_multiple_of(2) && raw.chunks(2).all(|c| c[1] == 0);
        let mut text: Vec<u8> = if utf16 {
            raw.chunks(2).map(|c| c[0]).collect()
        } else {
            raw.to_vec()
        };
        if text.last() == Some(&0) {
            text.pop();
        }
        if text.is_empty() || !text.iter().all(u8::is_ascii_graphic) {
            text.zeroize();
            return Err(TsgError::Grant {
                code: "TSG-E004".into(),
                why: "cookie PAA vide ou illisible".into(),
            });
        }
        // Printable ASCII: valid UTF-8.
        let grant = String::from_utf8(text).map_err(|e| {
            let mut bytes = e.into_bytes();
            bytes.zeroize();
            TsgError::Grant {
                code: "TSG-E004".into(),
                why: "cookie PAA illisible".into(),
            }
        })?;
        Ok(SecretString::from(grant))
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        // SECRET-EXPOSURE: length only.
        #[expect(clippy::disallowed_methods)]
        self.0.expose_secret().len()
    }

    /// Whether it is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn encode(&self, out: &mut Vec<u8>) {
        // SECRET-EXPOSURE: written into a packet by the test client only
        // (the gateway never sends a cookie).
        #[expect(clippy::disallowed_methods)]
        let raw = self.0.expose_secret();
        put_blob(out, raw);
    }
}

impl fmt::Debug for Cookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cookie({} octets, {})", self.len(), self.0.redacted())
    }
}

/// A tunnel creation (`HTTP_TUNNEL_PACKET`).
#[derive(Debug)]
pub struct TunnelCreate {
    /// Capabilities of the client.
    pub caps: u32,
    /// Context of a reauthentication: refused by the tunnel.
    pub reauth: Option<u64>,
    /// The PAA cookie.
    pub cookie: Option<Cookie>,
}

/// A channel creation (`HTTP_CHANNEL_PACKET`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelCreate {
    /// The resources asked for, in order.
    pub resources: Vec<String>,
    /// The alternate resources.
    pub alt_resources: Vec<String>,
    /// The port asked for: ignored, the connection goes to the RDP server
    /// of the agent.
    pub port: u16,
    /// The protocol: [`PROTOCOL_RDP`].
    pub protocol: u16,
}

/// A packet of [MS-TSGU].
#[derive(Debug)]
pub enum Packet<'a> {
    /// `HTTP_HANDSHAKE_REQUEST_PACKET`.
    HandshakeRequest {
        /// Major version, 1.
        ver_major: u8,
        /// Minor version, 0.
        ver_minor: u8,
        /// Client version.
        client_version: u16,
        /// Extended authentication methods offered ([`auth`]).
        extended_auth: u16,
    },
    /// `HTTP_HANDSHAKE_RESPONSE_PACKET`.
    HandshakeResponse {
        /// `HRESULT`.
        error: u32,
        /// Major version.
        ver_major: u8,
        /// Minor version.
        ver_minor: u8,
        /// Server version.
        server_version: u16,
        /// Extended authentication method chosen.
        extended_auth: u16,
    },
    /// `HTTP_EXTENDED_AUTH_PACKET`: refused by the tunnel.
    ExtendedAuth(&'a [u8]),
    /// `HTTP_TUNNEL_PACKET`.
    TunnelCreate(TunnelCreate),
    /// `HTTP_TUNNEL_RESPONSE`.
    TunnelResponse {
        /// Server version.
        server_version: u16,
        /// `HRESULT`.
        status: u32,
        /// Tunnel identifier.
        tunnel_id: Option<u32>,
        /// Capabilities of the server.
        caps: Option<u32>,
        /// The consent message, shown by the client before it goes on.
        consent: Option<String>,
    },
    /// `HTTP_TUNNEL_AUTH_PACKET`.
    TunnelAuth {
        /// Name of the client computer.
        client_name: String,
        /// Length of the statement of health, if any (ignored).
        soh: Option<usize>,
    },
    /// `HTTP_TUNNEL_AUTH_RESPONSE`.
    TunnelAuthResponse {
        /// `HRESULT`.
        error: u32,
        /// Redirection flags ([`redirect`]).
        redirect: Option<u32>,
        /// Idle timeout, in minutes.
        idle_timeout: Option<u32>,
    },
    /// `HTTP_CHANNEL_PACKET`.
    ChannelCreate(ChannelCreate),
    /// `HTTP_CHANNEL_RESPONSE`.
    ChannelResponse {
        /// `HRESULT`.
        error: u32,
        /// Channel identifier.
        channel_id: Option<u32>,
    },
    /// `HTTP_DATA_PACKET`.
    Data(&'a [u8]),
    /// `HTTP_SERVICE_MESSAGE`: never sent by the gateway.
    ServiceMessage(String),
    /// `HTTP_REAUTH_MESSAGE`: never sent by the gateway.
    Reauth(u64),
    /// `PKT_TYPE_KEEPALIVE`.
    Keepalive,
    /// `HTTP_CLOSE_PACKET` (close channel).
    CloseChannel(u32),
    /// `HTTP_CLOSE_PACKET` (close channel response).
    CloseChannelResponse(u32),
}

impl Packet<'_> {
    /// The packet type.
    pub fn kind(&self) -> u16 {
        match self {
            Self::HandshakeRequest { .. } => kind::HANDSHAKE_REQUEST,
            Self::HandshakeResponse { .. } => kind::HANDSHAKE_RESPONSE,
            Self::ExtendedAuth(_) => kind::EXTENDED_AUTH,
            Self::TunnelCreate(_) => kind::TUNNEL_CREATE,
            Self::TunnelResponse { .. } => kind::TUNNEL_RESPONSE,
            Self::TunnelAuth { .. } => kind::TUNNEL_AUTH,
            Self::TunnelAuthResponse { .. } => kind::TUNNEL_AUTH_RESPONSE,
            Self::ChannelCreate(_) => kind::CHANNEL_CREATE,
            Self::ChannelResponse { .. } => kind::CHANNEL_RESPONSE,
            Self::Data(_) => kind::DATA,
            Self::ServiceMessage(_) => kind::SERVICE_MESSAGE,
            Self::Reauth(_) => kind::REAUTH,
            Self::Keepalive => kind::KEEPALIVE,
            Self::CloseChannel(_) => kind::CLOSE_CHANNEL,
            Self::CloseChannelResponse(_) => kind::CLOSE_CHANNEL_RESPONSE,
        }
    }

    /// Appends the packet to `out`.
    ///
    /// # Errors
    ///
    /// `TSG-E003` if a field does not fit its encoding (data, string or
    /// blob too long, too many resources).
    #[allow(clippy::too_many_lines, reason = "one arm per packet type")]
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), TsgError> {
        let start = out.len();
        out.extend_from_slice(&self.kind().to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        match self {
            Self::HandshakeRequest {
                ver_major,
                ver_minor,
                client_version,
                extended_auth,
            } => {
                out.extend_from_slice(&[*ver_major, *ver_minor]);
                put16(out, *client_version);
                put16(out, *extended_auth);
            }
            Self::HandshakeResponse {
                error,
                ver_major,
                ver_minor,
                server_version,
                extended_auth,
            } => {
                put32(out, *error);
                out.extend_from_slice(&[*ver_major, *ver_minor]);
                put16(out, *server_version);
                put16(out, *extended_auth);
            }
            Self::ExtendedAuth(blob) => {
                check_blob(blob.len())?;
                put_blob(out, blob);
            }
            Self::TunnelCreate(t) => {
                put32(out, t.caps);
                let fields = if t.cookie.is_some() {
                    TUNNEL_FIELD_PAA_COOKIE
                } else {
                    0
                } | if t.reauth.is_some() {
                    TUNNEL_FIELD_REAUTH
                } else {
                    0
                };
                put16(out, fields);
                put16(out, 0);
                if let Some(context) = t.reauth {
                    out.extend_from_slice(&context.to_le_bytes());
                }
                if let Some(cookie) = &t.cookie {
                    check_blob(cookie.len())?;
                    cookie.encode(out);
                }
            }
            Self::TunnelResponse {
                server_version,
                status,
                tunnel_id,
                caps,
                consent,
            } => {
                put16(out, *server_version);
                put32(out, *status);
                let fields = tunnel_id.map_or(0, |_| TUNNEL_RESPONSE_FIELD_TUNNEL_ID)
                    | caps.map_or(0, |_| TUNNEL_RESPONSE_FIELD_CAPS)
                    | consent
                        .as_ref()
                        .map_or(0, |_| TUNNEL_RESPONSE_FIELD_CONSENT_MSG);
                put16(out, fields);
                put16(out, 0);
                if let Some(id) = tunnel_id {
                    put32(out, *id);
                }
                if let Some(caps) = caps {
                    put32(out, *caps);
                }
                if let Some(text) = consent {
                    put_blob(out, &utf16z_within(text, MAX_CONSENT)?);
                }
            }
            Self::TunnelAuth { client_name, soh } => {
                put16(out, soh.map_or(0, |_| TUNNEL_AUTH_FIELD_SOH));
                let name = utf16z(client_name)?;
                // cbClientName then the name, not an HTTP_UNICODE_STRING
                // but the same layout.
                put_blob(out, &name);
                if let Some(len) = soh {
                    if *len > MAX_SOH {
                        return Err(TsgError::packet("état de santé trop long"));
                    }
                    put_blob(out, &vec![0; *len]);
                }
            }
            Self::TunnelAuthResponse {
                error,
                redirect,
                idle_timeout,
            } => {
                put32(out, *error);
                let fields = redirect.map_or(0, |_| TUNNEL_AUTH_RESPONSE_FIELD_REDIR_FLAGS)
                    | idle_timeout.map_or(0, |_| TUNNEL_AUTH_RESPONSE_FIELD_IDLE_TIMEOUT);
                put16(out, fields);
                put16(out, 0);
                if let Some(flags) = redirect {
                    put32(out, *flags);
                }
                if let Some(minutes) = idle_timeout {
                    put32(out, *minutes);
                }
            }
            Self::ChannelCreate(c) => {
                let main = u8::try_from(c.resources.len())
                    .map_err(|_| TsgError::packet("trop de ressources"))?;
                let alt = u8::try_from(c.alt_resources.len())
                    .map_err(|_| TsgError::packet("trop de ressources"))?;
                out.extend_from_slice(&[main, alt]);
                put16(out, c.port);
                put16(out, c.protocol);
                for name in c.resources.iter().chain(&c.alt_resources) {
                    put_blob(out, &utf16z(name)?);
                }
            }
            Self::ChannelResponse { error, channel_id } => {
                put32(out, *error);
                put16(
                    out,
                    channel_id.map_or(0, |_| CHANNEL_RESPONSE_FIELD_CHANNEL_ID),
                );
                put16(out, 0);
                if let Some(id) = channel_id {
                    put32(out, *id);
                }
            }
            Self::Data(data) => {
                let len = u16::try_from(data.len())
                    .map_err(|_| TsgError::packet("données trop longues"))?;
                put16(out, len);
                out.extend_from_slice(data);
            }
            Self::ServiceMessage(message) => put_blob(out, &utf16z(message)?),
            Self::Reauth(context) => out.extend_from_slice(&context.to_le_bytes()),
            Self::Keepalive => {}
            Self::CloseChannel(status) | Self::CloseChannelResponse(status) => put32(out, *status),
        }
        let len = out.len() - start;
        if len > MAX_PACKET {
            out.truncate(start);
            return Err(TsgError::packet("paquet trop long"));
        }
        // At most MAX_PACKET: fits in 32 bits.
        let len = u32::try_from(len).unwrap_or(u32::MAX);
        out[start + 4..start + 8].copy_from_slice(&len.to_le_bytes());
        Ok(())
    }
}

fn put16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn check_blob(len: usize) -> Result<(), TsgError> {
    if len > usize::from(u16::MAX) {
        return Err(TsgError::packet("bloc trop long"));
    }
    Ok(())
}

/// `HTTP_BYTE_BLOB`: 16-bit length, then the bytes (length checked by the
/// caller).
fn put_blob(out: &mut Vec<u8>, blob: &[u8]) {
    put16(out, u16::try_from(blob.len()).unwrap_or(u16::MAX));
    out.extend_from_slice(blob);
}

/// `text` in UTF-16LE with its terminating zero, within [`MAX_STRING`].
fn utf16z(text: &str) -> Result<Vec<u8>, TsgError> {
    utf16z_within(text, MAX_STRING)
}

/// `text` in UTF-16LE with its terminating zero, within `max` bytes.
fn utf16z_within(text: &str, max: usize) -> Result<Vec<u8>, TsgError> {
    let mut out = Vec::with_capacity(2 * text.len() + 2);
    for unit in text.encode_utf16().chain([0]) {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    if out.len() > max {
        return Err(TsgError::packet("chaîne trop longue"));
    }
    Ok(out)
}

/// A cursor over the fields of one packet.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TsgError> {
        if self.data.len() < n {
            return Err(TsgError::packet("paquet tronqué"));
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, TsgError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, TsgError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, TsgError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, TsgError> {
        let b = self.take(8)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(b);
        Ok(u64::from_le_bytes(raw))
    }

    fn blob(&mut self) -> Result<&'a [u8], TsgError> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    /// An `HTTP_UNICODE_STRING`: UTF-16LE, an optional terminating zero,
    /// no other control character.
    fn string(&mut self) -> Result<String, TsgError> {
        let text = self.text(MAX_STRING)?;
        if text.chars().any(char::is_control) {
            return Err(TsgError::packet("caractère de contrôle dans une chaîne"));
        }
        Ok(text)
    }

    /// The consent message: as [`string`](Self::string), longer, over
    /// several lines.
    fn consent(&mut self) -> Result<String, TsgError> {
        let text = self.text(MAX_CONSENT)?;
        if text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n'))
        {
            return Err(TsgError::packet("caractère de contrôle dans une chaîne"));
        }
        Ok(text)
    }

    /// An `HTTP_UNICODE_STRING` of at most `max` bytes with its
    /// terminating zero.
    fn text(&mut self, max: usize) -> Result<String, TsgError> {
        let raw = self.blob()?;
        if raw.len() > max || !raw.len().is_multiple_of(2) {
            return Err(TsgError::packet("chaîne invalide"));
        }
        let mut units: Vec<u16> = raw
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if units.last() == Some(&0) {
            units.pop();
        }
        // Room for the terminating zero when it is encoded again.
        if 2 * (units.len() + 1) > max {
            return Err(TsgError::packet("chaîne trop longue"));
        }
        String::from_utf16(&units).map_err(|_| TsgError::packet("chaîne invalide"))
    }

    fn end(&self) -> Result<(), TsgError> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(TsgError::packet("octets en trop après les champs"))
        }
    }
}

/// The type and length of the packet that starts `input`, once its header
/// is there.
///
/// # Errors
///
/// `TSG-E003` if the length is below the header or above [`MAX_PACKET`].
pub fn header(input: &[u8]) -> Result<Option<(u16, usize)>, TsgError> {
    let Some(h) = input.get(..HEADER) else {
        return Ok(None);
    };
    let kind = u16::from_le_bytes([h[0], h[1]]);
    let len = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    if !(HEADER..=MAX_PACKET).contains(&len) {
        return Err(TsgError::packet(format!(
            "longueur de paquet {len} hors bornes"
        )));
    }
    Ok(Some((kind, len)))
}

/// Decodes exactly one packet: `input` is the whole packet, its length
/// field included.
///
/// # Errors
///
/// `TSG-E003`: unknown type, length that is not that of `input`, truncated
/// field, field beyond the bounds, optional field this gateway never uses,
/// or bytes after the fields.
#[allow(clippy::too_many_lines, reason = "one arm per packet type")]
pub fn decode(input: &[u8]) -> Result<Packet<'_>, TsgError> {
    let Some((kind, len)) = header(input)? else {
        return Err(TsgError::packet("en-tête tronqué"));
    };
    if len != input.len() {
        return Err(TsgError::packet("longueur de paquet incohérente"));
    }
    let mut r = Reader {
        data: &input[HEADER..],
    };
    let packet = match kind {
        kind::HANDSHAKE_REQUEST => Packet::HandshakeRequest {
            ver_major: r.u8()?,
            ver_minor: r.u8()?,
            client_version: r.u16()?,
            extended_auth: r.u16()?,
        },
        kind::HANDSHAKE_RESPONSE => Packet::HandshakeResponse {
            error: r.u32()?,
            ver_major: r.u8()?,
            ver_minor: r.u8()?,
            server_version: r.u16()?,
            extended_auth: r.u16()?,
        },
        kind::EXTENDED_AUTH => Packet::ExtendedAuth(r.blob()?),
        kind::TUNNEL_CREATE => {
            let caps = r.u32()?;
            let fields = r.u16()?;
            r.u16()?;
            if fields & !(TUNNEL_FIELD_PAA_COOKIE | TUNNEL_FIELD_REAUTH) != 0 {
                return Err(TsgError::packet("champ inconnu dans la création du tunnel"));
            }
            let reauth = if fields & TUNNEL_FIELD_REAUTH != 0 {
                Some(r.u64()?)
            } else {
                None
            };
            let cookie = if fields & TUNNEL_FIELD_PAA_COOKIE != 0 {
                Some(Cookie::new(r.blob()?.to_vec()))
            } else {
                None
            };
            Packet::TunnelCreate(TunnelCreate {
                caps,
                reauth,
                cookie,
            })
        }
        kind::TUNNEL_RESPONSE => {
            let server_version = r.u16()?;
            let status = r.u32()?;
            let fields = r.u16()?;
            r.u16()?;
            if fields
                & !(TUNNEL_RESPONSE_FIELD_TUNNEL_ID
                    | TUNNEL_RESPONSE_FIELD_CAPS
                    | TUNNEL_RESPONSE_FIELD_CONSENT_MSG)
                != 0
            {
                return Err(TsgError::packet(
                    "champ non pris en charge (réponse du tunnel)",
                ));
            }
            let tunnel_id = if fields & TUNNEL_RESPONSE_FIELD_TUNNEL_ID != 0 {
                Some(r.u32()?)
            } else {
                None
            };
            let caps = if fields & TUNNEL_RESPONSE_FIELD_CAPS != 0 {
                Some(r.u32()?)
            } else {
                None
            };
            let consent = if fields & TUNNEL_RESPONSE_FIELD_CONSENT_MSG != 0 {
                Some(r.consent()?)
            } else {
                None
            };
            Packet::TunnelResponse {
                server_version,
                status,
                tunnel_id,
                caps,
                consent,
            }
        }
        kind::TUNNEL_AUTH => {
            let fields = r.u16()?;
            if fields & !TUNNEL_AUTH_FIELD_SOH != 0 {
                return Err(TsgError::packet(
                    "champ inconnu (authentification du tunnel)",
                ));
            }
            let client_name = r.string()?;
            let soh = if fields & TUNNEL_AUTH_FIELD_SOH != 0 {
                let blob = r.blob()?;
                if blob.len() > MAX_SOH {
                    return Err(TsgError::packet("état de santé trop long"));
                }
                Some(blob.len())
            } else {
                None
            };
            Packet::TunnelAuth { client_name, soh }
        }
        kind::TUNNEL_AUTH_RESPONSE => {
            let error = r.u32()?;
            let fields = r.u16()?;
            r.u16()?;
            if fields
                & !(TUNNEL_AUTH_RESPONSE_FIELD_REDIR_FLAGS
                    | TUNNEL_AUTH_RESPONSE_FIELD_IDLE_TIMEOUT)
                != 0
            {
                return Err(TsgError::packet(
                    "champ non pris en charge (réponse d'authentification)",
                ));
            }
            let redirect = if fields & TUNNEL_AUTH_RESPONSE_FIELD_REDIR_FLAGS != 0 {
                Some(r.u32()?)
            } else {
                None
            };
            let idle_timeout = if fields & TUNNEL_AUTH_RESPONSE_FIELD_IDLE_TIMEOUT != 0 {
                Some(r.u32()?)
            } else {
                None
            };
            Packet::TunnelAuthResponse {
                error,
                redirect,
                idle_timeout,
            }
        }
        kind::CHANNEL_CREATE => {
            let main = usize::from(r.u8()?);
            let alt = usize::from(r.u8()?);
            if main == 0 || main + alt > MAX_RESOURCES {
                return Err(TsgError::packet("nombre de ressources hors bornes"));
            }
            let port = r.u16()?;
            let protocol = r.u16()?;
            let mut resources = Vec::with_capacity(main);
            for _ in 0..main {
                resources.push(r.string()?);
            }
            let mut alt_resources = Vec::with_capacity(alt);
            for _ in 0..alt {
                alt_resources.push(r.string()?);
            }
            Packet::ChannelCreate(ChannelCreate {
                resources,
                alt_resources,
                port,
                protocol,
            })
        }
        kind::CHANNEL_RESPONSE => {
            let error = r.u32()?;
            let fields = r.u16()?;
            r.u16()?;
            if fields & !CHANNEL_RESPONSE_FIELD_CHANNEL_ID != 0 {
                return Err(TsgError::packet(
                    "champ non pris en charge (réponse du canal)",
                ));
            }
            let channel_id = if fields & CHANNEL_RESPONSE_FIELD_CHANNEL_ID != 0 {
                Some(r.u32()?)
            } else {
                None
            };
            Packet::ChannelResponse { error, channel_id }
        }
        kind::DATA => Packet::Data(r.blob()?),
        kind::SERVICE_MESSAGE => Packet::ServiceMessage(r.string()?),
        kind::REAUTH => Packet::Reauth(r.u64()?),
        kind::KEEPALIVE => Packet::Keepalive,
        kind::CLOSE_CHANNEL => Packet::CloseChannel(r.u32()?),
        kind::CLOSE_CHANNEL_RESPONSE => Packet::CloseChannelResponse(r.u32()?),
        other => {
            return Err(TsgError::packet(format!(
                "type de paquet inconnu {other:#x}"
            )));
        }
    };
    r.end()?;
    Ok(packet)
}

/// Reassembles packets from a byte stream (the body of the IN channel, or
/// the payloads of WebSocket messages): bytes are pushed as they come,
/// packets are taken out whole. The bytes consumed are wiped when the
/// buffer is compacted, so that a cookie does not stay in memory.
#[derive(Debug, Default)]
pub struct PacketReader {
    buf: Vec<u8>,
    start: usize,
}

impl PacketReader {
    /// An empty reader.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes buffered and not yet taken.
    pub fn pending(&self) -> usize {
        self.buf.len() - self.start
    }

    /// Appends received bytes.
    ///
    /// # Errors
    ///
    /// `TSG-E003` if more than three packets would be waiting: the caller
    /// takes the packets after each push (a WebSocket message may carry two
    /// of them after the start of a third).
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), TsgError> {
        self.compact();
        if self.buf.len() + bytes.len() > 3 * MAX_PACKET {
            return Err(TsgError::packet("trop d'octets en attente"));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// The next whole packet, if any.
    ///
    /// # Errors
    ///
    /// `TSG-E003`: see [`header`] and [`decode`].
    pub fn next_packet(&mut self) -> Result<Option<Packet<'_>>, TsgError> {
        let rest = &self.buf[self.start..];
        let Some((_, len)) = header(rest)? else {
            return Ok(None);
        };
        if rest.len() < len {
            return Ok(None);
        }
        let at = self.start;
        self.start += len;
        decode(&self.buf[at..at + len]).map(Some)
    }

    /// Wipes everything, consumed or not.
    pub fn wipe(&mut self) {
        self.buf.zeroize();
        self.start = 0;
    }

    fn compact(&mut self) {
        if self.start == 0 {
            return;
        }
        let old = self.buf.len();
        self.buf.copy_within(self.start.., 0);
        let kept = old - self.start;
        self.buf[kept..].zeroize();
        self.buf.truncate(kept);
        self.start = 0;
    }
}

impl Drop for PacketReader {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

#[cfg(test)]
mod tests;
