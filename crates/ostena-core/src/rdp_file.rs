//! The single-use signed `.rdp` files of the portal (ADR-0028, section 3).
//!
//! A file names the agent and the account; it carries no secret but, in
//! RD Gateway mode, the grant (a bearer authorization valid once, 60 s by
//! default, `gatewayaccesstoken`). On the direct door, the file names
//! `account#resource` and the portal shows the grant to paste as password.
//!
//! - **Properties**: the public properties of the `.rdp` files, one per
//!   line, `name:type:value`, CRLF. Redirections follow the functions of
//!   the grant (clipboard with bits 0 or 1, drives with bit 4); printers,
//!   ports, smart cards, devices, cameras, audio are disabled. The file is
//!   only a convenience: the agent enforces the rights whatever the client
//!   asks.
//! - **Signature**: `signscope` lists every property (scope names of the
//!   signing tool of the clients), the signed text is the scoped lines
//!   then the `signscope` line, CRLF each, a final NUL, in UTF-16LE; the
//!   `signature` property carries the detached CMS of
//!   [`ostena_crypto::rdp_file`]. Exact form validated in the laboratory.

use std::fmt::Write as _;

use ostena_crypto::rdp_file::{Algorithm, Publisher, RdpFileError};
use ostena_grant::Rights;

/// The settings and the publisher of `[core.rdp_files]`.
pub struct RdpFiles {
    /// The publisher; none when the files are not signed (development
    /// only, `CFG-P032`).
    pub publisher: Option<Publisher>,
    /// Life of the grant of a file, seconds (30 to 300).
    pub ttl_secs: u32,
    /// Port of the direct door of the agents.
    pub direct_port: u16,
    /// Port of the RD Gateway of the agents when the files name it
    /// (`mode = "gateway"`); none: the direct door.
    pub gateway_port: Option<u16>,
}

impl std::fmt::Debug for RdpFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpFiles")
            .field("algorithm", &self.algorithm())
            .field("ttl_secs", &self.ttl_secs)
            .field("direct_port", &self.direct_port)
            .field("gateway_port", &self.gateway_port)
            .finish_non_exhaustive()
    }
}

impl RdpFiles {
    /// The name of the signature algorithm in the audit chain, `none`
    /// without publisher.
    pub fn algorithm(&self) -> &'static str {
        self.publisher
            .as_ref()
            .map_or("none", |p| p.algorithm().as_str())
    }

    /// The door of the files for the agents named `host`.
    pub fn mode<'a>(&self, host: &'a str) -> Mode<'a> {
        match self.gateway_port {
            Some(port) => Mode::Gateway { host, port },
            None => Mode::Direct {
                host,
                port: self.direct_port,
            },
        }
    }

    /// Whether the agents keep the grant of a file for the direct door.
    pub fn direct(&self) -> bool {
        self.gateway_port.is_none()
    }

    /// The algorithm of the publisher, if any.
    pub fn publisher_algorithm(&self) -> Option<Algorithm> {
        self.publisher.as_ref().map(Publisher::algorithm)
    }
}

/// Where the client goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode<'a> {
    /// The direct door of the native RDP server: `account#resource`, the
    /// grant pasted as password (NLA).
    Direct {
        /// DNS name of the agents of the group.
        host: &'a str,
        /// Port of their direct door.
        port: u16,
    },
    /// The RD Gateway of the agents: the grant in the file as PAA cookie
    /// (`gatewayaccesstoken`), TLS alone inside the channel.
    Gateway {
        /// DNS name of the agents of the group, the gateway and the
        /// resource of the channel alike (the name of the listener
        /// certificate the client checks inside).
        host: &'a str,
        /// Port of their RD Gateway.
        port: u16,
    },
}

impl Mode<'_> {
    /// `direct` or `gateway`, as the audit chain names it.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Direct { .. } => "direct",
            Self::Gateway { .. } => "gateway",
        }
    }
}

/// A value of a property.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Int(u32),
    Str(String),
}

/// One property: its name in the file and in `signscope`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Property {
    name: &'static str,
    scope: &'static str,
    value: Value,
}

const fn int(name: &'static str, scope: &'static str, value: u32) -> Property {
    Property {
        name,
        scope,
        value: Value::Int(value),
    }
}

fn text(name: &'static str, scope: &'static str, value: impl Into<String>) -> Property {
    Property {
        name,
        scope,
        value: Value::Str(value.into()),
    }
}

impl Property {
    fn line(&self) -> String {
        match &self.value {
            Value::Int(v) => format!("{}:i:{v}", self.name),
            Value::Str(v) => format!("{}:s:{v}", self.name),
        }
    }
}

/// The redirections, after the functions of the grant.
fn redirections(rights: Rights) -> Vec<Property> {
    let clipboard = rights.contains(Rights::CLIPBOARD_TO_TARGET)
        || rights.contains(Rights::CLIPBOARD_FROM_TARGET);
    let drives = if rights.contains(Rights::DRIVE_REDIRECTION) {
        "*"
    } else {
        ""
    };
    vec![
        int(
            "redirectclipboard",
            "RedirectClipboard",
            u32::from(clipboard),
        ),
        text("drivestoredirect", "DrivesToRedirect", drives),
        int("redirectprinters", "RedirectPrinters", 0),
        int("redirectcomports", "RedirectCOMPorts", 0),
        int("redirectsmartcards", "RedirectSmartCards", 0),
        int("redirectposdevices", "RedirectPOSDevices", 0),
        text("devicestoredirect", "DevicesToRedirect", ""),
        text("camerastoredirect", "CamerasToRedirect", ""),
        text("usbdevicestoredirect", "UsbDevicesToRedirect", ""),
        int("redirectlocation", "RedirectLocation", 0),
        int("redirectwebauthn", "RedirectWebAuthn", 0),
        // Audio: neither played nor captured (bit 6 is refused, ADR-0028).
        int("audiomode", "AudioMode", 2),
        int("audiocapturemode", "AudioCaptureMode", 0),
    ]
}

/// The properties of the file of `account@resource` in `mode`; `grant`
/// goes into the file of the gateway mode only.
fn properties(
    account: &str,
    resource: &str,
    rights: Rights,
    mode: Mode<'_>,
    grant: &str,
) -> Vec<Property> {
    let mut out = match mode {
        Mode::Direct { host, port } => vec![
            text("full address", "Full Address", format!("{host}:{port}")),
            text("username", "Username", format!("{account}#{resource}")),
            // NLA on the direct door, the grant typed as password.
            int("enablecredsspsupport", "EnableCredSspSupport", 1),
            int("prompt for credentials", "Prompt For Credentials", 1),
            int("gatewayusagemethod", "GatewayUsageMethod", 0),
        ],
        Mode::Gateway { host, port } => vec![
            // The channel goes to the native server of the agent whatever
            // it names: the name of the listener certificate.
            text("full address", "Full Address", host),
            text(
                "gatewayhostname",
                "GatewayHostname",
                format!("{host}:{port}"),
            ),
            int("gatewayusagemethod", "GatewayUsageMethod", 1),
            int("gatewayprofileusagemethod", "GatewayProfileUsageMethod", 1),
            // Cookie: the grant, verified when the tunnel is created.
            int("gatewaycredentialssource", "GatewayCredentialsSource", 5),
            text("gatewayaccesstoken", "GatewayAccessToken", grant),
            // TLS alone inside: no credentials to type.
            int("enablecredsspsupport", "EnableCredSspSupport", 0),
            int("prompt for credentials", "Prompt For Credentials", 0),
        ],
    };
    out.extend([
        // Never connect to an unverified listener.
        int("authentication level", "Authentication Level", 1),
        int("negotiate security layer", "Negotiate Security Layer", 1),
        // No automatic reconnection cookie (ADR-0028): a new grant.
        int("autoreconnection enabled", "AutoReconnection Enabled", 0),
        int(
            "use redirection server name",
            "Use Redirection Server Name",
            0,
        ),
    ]);
    out.extend(redirections(rights));
    out
}

/// UTF-16LE, as the signed text is.
fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// The text of the file: the properties, then `signscope` and `signature`
/// with a publisher.
///
/// # Errors
///
/// [`RdpFileError::Signing`] if a value has a control character or the
/// signature fails.
fn render(props: &[Property], publisher: Option<&Publisher>) -> Result<String, RdpFileError> {
    let mut lines = Vec::with_capacity(props.len() + 2);
    for p in props {
        let line = p.line();
        if line.chars().any(char::is_control) {
            return Err(RdpFileError::Signing);
        }
        lines.push(line);
    }
    let mut out = String::new();
    for line in &lines {
        let _ = write!(out, "{line}\r\n");
    }
    if let Some(publisher) = publisher {
        let scope = props.iter().map(|p| p.scope).collect::<Vec<_>>().join(",");
        let scope_line = format!("signscope:s:{scope}");
        let mut signed = String::new();
        for line in &lines {
            let _ = write!(signed, "{line}\r\n");
        }
        let _ = write!(signed, "{scope_line}\r\n\0");
        let signature = publisher.sign(&utf16le(&signed))?;
        let _ = write!(out, "{scope_line}\r\nsignature:s:{signature}\r\n");
    }
    Ok(out)
}

/// The file of `account@resource` in `mode`, for `grant` of `rights`,
/// signed by `files`' publisher if any. The direct mode never writes the
/// grant.
///
/// # Errors
///
/// [`RdpFileError::Signing`].
pub fn file(
    files: &RdpFiles,
    account: &str,
    resource: &str,
    rights: Rights,
    mode: Mode<'_>,
    grant: &str,
) -> Result<String, RdpFileError> {
    render(
        &properties(account, resource, rights, mode, grant),
        files.publisher.as_ref(),
    )
}

#[cfg(test)]
mod tests;
