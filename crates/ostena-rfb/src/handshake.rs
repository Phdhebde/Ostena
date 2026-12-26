//! The client handshake (RFC 6143, § 7.1 and 7.3): protocol version,
//! security, authentication, initialisation.
//!
//! The security is decided by rule, never by the target:
//!
//! - when the target is declared with VeNCrypt (a [`TargetTrust`]), only
//!   VeNCrypt with an X.509 subtype is accepted: X509Plain with an account,
//!   X509Vnc with a password, X509None without credentials. The TLS (1.3,
//!   `ostena_crypto::tls::target::vnc_client_config`) is verified, by pin
//!   or PKI, before any credential is sent. A target that does not offer
//!   it is refused: no fallback that an attacker on the path could force
//!   by removing VeNCrypt from the list;
//! - otherwise, only the legacy types declared for the target
//!   ([`Legacy`]) are accepted, in this order: Apple Remote Desktop (an
//!   account), VNC Authentication (a password), None, and VeNCrypt Plain
//!   (an account sent in clear, development only: the driver refuses it in
//!   production).
//!
//! The anonymous TLS subtypes (TLSNone, TLSVnc, TLSPlain) are never
//! accepted: they authenticate no target, and the TLS profile has no
//! anonymous suite. SASL subtypes are not offered.

use std::pin::Pin;
use std::task::{Context, Poll};

use ostena_common::secret::{SecretBytes, SecretString};
use ostena_crypto::legacy_vnc;
use ostena_crypto::tls::target::{
    PresentedCertificate, TargetTrust, is_pin_mismatch, vnc_client_config,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use zeroize::Zeroizing;

use crate::RfbError;
use crate::framebuffer::Limits;
use crate::wire::{PIXEL_FORMAT_LEN, PixelFormat, Reader};

/// Largest reason text read from a target.
const MAX_REASON: usize = 64 * 1024;

/// Largest desktop name read from a target.
const MAX_NAME: usize = 64 * 1024;

/// Reason texts are cut to this length in errors and logs.
const REASON_SHOWN: usize = 200;

/// The protocol version agreed with the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Version {
    /// RFB 3.3: the server imposes the security type.
    V3_3,
    /// RFB 3.7.
    V3_7,
    /// RFB 3.8 (and the 3.889 of Apple servers).
    V3_8,
}

impl Version {
    fn wire(self) -> &'static [u8; 12] {
        match self {
            Self::V3_3 => b"RFB 003.003\n",
            Self::V3_7 => b"RFB 003.007\n",
            Self::V3_8 => b"RFB 003.008\n",
        }
    }

    /// Name in events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V3_3 => "3.3",
            Self::V3_7 => "3.7",
            Self::V3_8 => "3.8",
        }
    }
}

/// Reads the version a server announces: `RFB xxx.yyy\n`, major 3. A
/// minor of 8 or more is 3.8, 7 is 3.7, 3 to 6 are 3.3 (RFC 6143, § 7.1.1).
///
/// # Errors
///
/// [`RfbError::Version`] for anything else.
pub fn parse_version(wire: &[u8; 12]) -> Result<Version, RfbError> {
    let shown = || sanitize(wire);
    let digits = |b: &[u8]| -> Option<u16> {
        b.iter().try_fold(0u16, |acc, d| {
            d.is_ascii_digit().then(|| acc * 10 + u16::from(d - b'0'))
        })
    };
    if &wire[..4] != b"RFB " || wire[7] != b'.' || wire[11] != b'\n' {
        return Err(RfbError::Version(shown()));
    }
    let major = digits(&wire[4..7]).ok_or_else(|| RfbError::Version(shown()))?;
    let minor = digits(&wire[8..11]).ok_or_else(|| RfbError::Version(shown()))?;
    match (major, minor) {
        (3, 8..) => Ok(Version::V3_8),
        (3, 7) => Ok(Version::V3_7),
        (3, 3..=6) => Ok(Version::V3_3),
        _ => Err(RfbError::Version(shown())),
    }
}

/// Security types (RFC 6143, § 7.2, and the IANA registry).
pub mod security_type {
    /// Invalid: the connection failed.
    pub const INVALID: u8 = 0;
    /// None.
    pub const NONE: u8 = 1;
    /// VNC Authentication.
    pub const VNC_AUTH: u8 = 2;
    /// VeNCrypt.
    pub const VENCRYPT: u8 = 19;
    /// Apple Remote Desktop (Diffie-Hellman).
    pub const ARD: u8 = 30;
}

/// VeNCrypt subtypes.
pub mod vencrypt {
    /// Plain: user name and password in clear, without TLS.
    pub const PLAIN: u32 = 256;
    /// Anonymous TLS, never accepted.
    pub const TLS_NONE: u32 = 257;
    /// Anonymous TLS with VNC Authentication, never accepted.
    pub const TLS_VNC: u32 = 258;
    /// Anonymous TLS with Plain, never accepted.
    pub const TLS_PLAIN: u32 = 259;
    /// X.509 TLS, no authentication inside.
    pub const X509_NONE: u32 = 260;
    /// X.509 TLS, VNC Authentication inside.
    pub const X509_VNC: u32 = 261;
    /// X.509 TLS, Plain inside.
    pub const X509_PLAIN: u32 = 262;
}

/// The legacy security types declared for a target (inventory), each
/// logged at every session that uses it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent declarations of the inventory, one per security type"
)]
pub struct Legacy {
    /// None: the target asks for no authentication.
    pub none: bool,
    /// VNC Authentication (DES).
    pub vnc_auth: bool,
    /// Apple Remote Desktop (Diffie-Hellman, MD5, AES-128-ECB).
    pub ard: bool,
    /// VeNCrypt Plain without TLS: the account in clear. Refused in
    /// production by the driver.
    pub plain: bool,
}

/// What the agent plays towards the target.
pub enum Credentials {
    /// Nothing (None, X509None).
    None,
    /// A password (VNC Authentication, X509Vnc).
    Password(SecretBytes),
    /// An account (ARD, X509Plain, Plain).
    Account {
        /// User name.
        username: String,
        /// Password.
        password: SecretString,
    },
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Password(_) => f.write_str("Password(***)"),
            Self::Account { username, .. } => f
                .debug_struct("Account")
                .field("username", username)
                .finish_non_exhaustive(),
        }
    }
}

/// How the client joins one target.
#[derive(Debug)]
pub struct HandshakeConfig {
    /// VeNCrypt X.509 and how the certificate is trusted; `None`: legacy
    /// types only.
    pub vencrypt: Option<TargetTrust>,
    /// Legacy types declared for the target (ignored with VeNCrypt).
    pub legacy: Legacy,
    /// What to play.
    pub credentials: Credentials,
    /// Name checked in the certificate (PKI) and sent as SNI: the DNS name
    /// of the target, else its address.
    pub server_name: ServerName<'static>,
    /// Share the desktop with the other clients of the target (else the
    /// target may disconnect them).
    pub shared: bool,
    /// Bounds of the screen.
    pub limits: Limits,
}

/// The security used for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// None (legacy).
    None,
    /// VNC Authentication (legacy).
    VncAuth,
    /// Apple Remote Desktop (legacy).
    Ard,
    /// VeNCrypt Plain, without TLS (legacy, development).
    Plain,
    /// VeNCrypt X509None.
    X509None,
    /// VeNCrypt X509Vnc.
    X509Vnc,
    /// VeNCrypt X509Plain.
    X509Plain,
}

impl Security {
    /// Name in events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::VncAuth => "vnc-auth",
            Self::Ard => "ard",
            Self::Plain => "vencrypt-plain",
            Self::X509None => "vencrypt-x509-none",
            Self::X509Vnc => "vencrypt-x509-vnc",
            Self::X509Plain => "vencrypt-x509-plain",
        }
    }

    /// Whether the security is one of the legacy types (logged as such).
    pub fn is_legacy(self) -> bool {
        matches!(self, Self::None | Self::VncAuth | Self::Ard | Self::Plain)
    }
}

/// The server initialisation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInit {
    /// Width of the screen.
    pub width: u16,
    /// Height of the screen.
    pub height: u16,
    /// The format of the server (informative: the client imposes its own).
    pub pixel_format: PixelFormat,
    /// Desktop name, sanitized (printable characters, cut).
    pub name: String,
}

/// The stream to the target, in clear or inside the VeNCrypt TLS.
#[derive(Debug)]
pub enum RfbStream<S> {
    /// In clear.
    Plain(S),
    /// Inside TLS.
    Tls(Box<TlsStream<S>>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RfbStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RfbStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A handshake that went through.
#[derive(Debug)]
pub struct Established<S> {
    /// The stream, ready for the session messages.
    pub stream: RfbStream<S>,
    /// The version agreed.
    pub version: Version,
    /// The security used.
    pub security: Security,
    /// The server initialisation.
    pub init: ServerInit,
}

/// Printable ASCII only, cut: a target's text goes to the logs.
pub(crate) fn sanitize(text: &[u8]) -> String {
    sanitize_long(text, REASON_SHOWN)
}

/// Printable ASCII only (others replaced by `?`), cut at `max` bytes.
pub(crate) fn sanitize_long(text: &[u8], max: usize) -> String {
    text.iter()
        .take(max)
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                char::from(*b)
            } else {
                '?'
            }
        })
        .collect()
}

async fn read<S: AsyncRead + Unpin, const N: usize>(s: &mut S) -> Result<[u8; N], RfbError> {
    let mut b = [0u8; N];
    s.read_exact(&mut b).await.map_err(|e| RfbError::io(&e))?;
    Ok(b)
}

async fn read_vec<S: AsyncRead + Unpin>(s: &mut S, n: usize) -> Result<Vec<u8>, RfbError> {
    let mut b = vec![0u8; n];
    s.read_exact(&mut b).await.map_err(|e| RfbError::io(&e))?;
    Ok(b)
}

async fn write<S: AsyncWrite + Unpin>(s: &mut S, data: &[u8]) -> Result<(), RfbError> {
    s.write_all(data).await.map_err(|e| RfbError::io(&e))?;
    s.flush().await.map_err(|e| RfbError::io(&e))
}

async fn u32_of<S: AsyncRead + Unpin>(s: &mut S) -> Result<u32, RfbError> {
    Ok(u32::from_be_bytes(read::<S, 4>(s).await?))
}

/// A reason text: `u32` length then the text, bounded.
async fn reason<S: AsyncRead + Unpin>(s: &mut S) -> Result<String, RfbError> {
    let len = usize::try_from(u32_of(s).await?).unwrap_or(usize::MAX);
    if len > MAX_REASON {
        return Err(RfbError::protocol("texte de la cible au-delà de la borne"));
    }
    Ok(sanitize(&read_vec(s, len).await?))
}

/// Joins a target over `stream`: version, security, authentication,
/// initialisation.
///
/// # Errors
///
/// The [`RfbError`] of the step that failed; no credential is sent before
/// the security is decided and, with VeNCrypt, the TLS verified.
pub async fn handshake<S>(
    mut stream: S,
    config: &HandshakeConfig,
) -> Result<Established<S>, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let offered = parse_version(&read::<S, 12>(&mut stream).await?)?;
    write(&mut stream, offered.wire()).await?;
    let version = offered;

    let chosen = if version == Version::V3_3 {
        let ty = u32_of(&mut stream).await?;
        if ty == 0 {
            return Err(RfbError::Refused(reason(&mut stream).await?));
        }
        let ty = u8::try_from(ty).map_err(|_| RfbError::NoSecurity(ty.to_string()))?;
        choose(config, &[ty])?
    } else {
        let count = read::<S, 1>(&mut stream).await?[0];
        if count == 0 {
            return Err(RfbError::Refused(reason(&mut stream).await?));
        }
        let types = read_vec(&mut stream, usize::from(count)).await?;
        let chosen = choose(config, &types)?;
        write(&mut stream, &[chosen]).await?;
        chosen
    };

    let (mut stream, security) = match chosen {
        security_type::NONE => (RfbStream::Plain(stream), Security::None),
        security_type::VNC_AUTH => {
            vnc_auth(&mut stream, &config.credentials).await?;
            (RfbStream::Plain(stream), Security::VncAuth)
        }
        security_type::ARD => {
            ard(&mut stream, &config.credentials).await?;
            (RfbStream::Plain(stream), Security::Ard)
        }
        _ => vencrypt(stream, config).await?,
    };

    // SecurityResult: always, except None before 3.8.
    if !(security == Security::None && version < Version::V3_8) {
        let result = u32_of(&mut stream).await?;
        if result != 0 {
            let why = if version == Version::V3_8 {
                reason(&mut stream).await?
            } else {
                format!("code {result}")
            };
            return Err(RfbError::Authentication(why));
        }
    }

    write(&mut stream, &[u8::from(config.shared)]).await?;
    let head = read::<_, { 4 + PIXEL_FORMAT_LEN + 4 }>(&mut stream).await?;
    let mut r = Reader::new(&head);
    // The head is read whole: none of these reads can fall short.
    let (Ok(width), Ok(height), Ok(pixel_format), Ok(name_len)) =
        (r.u16(), r.u16(), PixelFormat::read(&mut r), r.u32())
    else {
        return Err(RfbError::protocol("initialisation du serveur"));
    };
    let name_len = usize::try_from(name_len).unwrap_or(usize::MAX);
    if name_len > MAX_NAME {
        return Err(RfbError::protocol("nom du bureau au-delà de la borne"));
    }
    let name = sanitize(&read_vec(&mut stream, name_len).await?);
    config.limits.check(width, height)?;
    Ok(Established {
        stream,
        version,
        security,
        init: ServerInit {
            width,
            height,
            pixel_format,
            name,
        },
    })
}

/// What a VNC target presents to a test (ADR-0054).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// Its security types, by number.
    pub types: Vec<u8>,
    /// Its certificate, when `VeNCrypt` X.509 was asked and offered.
    pub certificate: Option<PresentedCertificate>,
}

/// Reads what the target over `stream` offers and, with `vencrypt`, the
/// certificate it presents, whether the trust admits it or not. Nobody is
/// authenticated and no session is opened.
///
/// # Errors
///
/// The [`RfbError`] of the step that failed.
pub async fn offer<S>(
    mut stream: S,
    vencrypt: Option<(&TargetTrust, ServerName<'static>)>,
) -> Result<Offer, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let version = parse_version(&read::<S, 12>(&mut stream).await?)?;
    write(&mut stream, version.wire()).await?;
    let types = if version == Version::V3_3 {
        let ty = u32_of(&mut stream).await?;
        if ty == 0 {
            return Err(RfbError::Refused(reason(&mut stream).await?));
        }
        vec![u8::try_from(ty).map_err(|_| RfbError::NoSecurity(ty.to_string()))?]
    } else {
        let count = read::<S, 1>(&mut stream).await?[0];
        if count == 0 {
            return Err(RfbError::Refused(reason(&mut stream).await?));
        }
        read_vec(&mut stream, usize::from(count)).await?
    };
    let Some((trust, name)) = vencrypt else {
        return Ok(Offer {
            types,
            certificate: None,
        });
    };
    if !types.contains(&security_type::VENCRYPT) {
        let list: Vec<String> = types.iter().map(u8::to_string).collect();
        return Err(RfbError::NoSecurity(list.join(",")));
    }
    if version != Version::V3_3 {
        write(&mut stream, &[security_type::VENCRYPT]).await?;
    }
    let subtypes = vencrypt_subtypes(&mut stream).await?;
    let wanted = [
        vencrypt::X509_NONE,
        vencrypt::X509_VNC,
        vencrypt::X509_PLAIN,
    ]
    .into_iter()
    .find(|t| subtypes.contains(t))
    .ok_or_else(|| no_subtype(&subtypes))?;
    write(&mut stream, &wanted.to_be_bytes()).await?;
    if read::<S, 1>(&mut stream).await?[0] != 1 {
        return Err(RfbError::Refused("sous-type VeNCrypt refusé".into()));
    }
    let (tls, check) = vnc_client_config(trust).map_err(|e| RfbError::Tls(e.to_string()))?;
    let shaken = TlsConnector::from(tls).connect(name, stream).await;
    match (check.presented(), shaken) {
        (None, Err(e)) => Err(RfbError::Tls(e.to_string())),
        (certificate, _) => Ok(Offer { types, certificate }),
    }
}

/// The security type to select among `offered`, by the rules of the
/// module.
///
/// # Errors
///
/// [`RfbError::NoSecurity`] if none is admitted.
pub fn choose(config: &HandshakeConfig, offered: &[u8]) -> Result<u8, RfbError> {
    let has = |t| offered.contains(&t);
    let creds = &config.credentials;
    let legacy = &config.legacy;
    let pick = if config.vencrypt.is_some() {
        has(security_type::VENCRYPT).then_some(security_type::VENCRYPT)
    } else if legacy.ard && has(security_type::ARD) && matches!(creds, Credentials::Account { .. })
    {
        Some(security_type::ARD)
    } else if legacy.vnc_auth
        && has(security_type::VNC_AUTH)
        && matches!(creds, Credentials::Password(_))
    {
        Some(security_type::VNC_AUTH)
    } else if legacy.none && has(security_type::NONE) && matches!(creds, Credentials::None) {
        Some(security_type::NONE)
    } else if legacy.plain
        && has(security_type::VENCRYPT)
        && matches!(creds, Credentials::Account { .. })
    {
        Some(security_type::VENCRYPT)
    } else {
        None
    };
    pick.ok_or_else(|| {
        let list: Vec<String> = offered.iter().map(u8::to_string).collect();
        RfbError::NoSecurity(list.join(","))
    })
}

/// VNC Authentication: the response to the challenge.
async fn vnc_auth<S>(stream: &mut S, credentials: &Credentials) -> Result<(), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Credentials::Password(password) = credentials else {
        return Err(RfbError::Params(
            "authentification VNC sans mot de passe".into(),
        ));
    };
    let challenge = read::<S, { legacy_vnc::VNC_CHALLENGE_LEN }>(stream).await?;
    // SECRET-EXPOSURE: the password keys the DES response the target demands.
    #[expect(clippy::disallowed_methods)]
    let response = legacy_vnc::vnc_auth_response(password.expose_secret(), &challenge);
    write(stream, &response).await
}

/// Apple Remote Desktop: the Diffie-Hellman group of the target, then the
/// encrypted credentials and the public value of the client.
async fn ard<S>(stream: &mut S, credentials: &Credentials) -> Result<(), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Credentials::Account { username, password } = credentials else {
        return Err(RfbError::Params("ARD sans compte".into()));
    };
    let head = read::<S, 4>(stream).await?;
    let generator = u16::from_be_bytes([head[0], head[1]]);
    let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
    if !(legacy_vnc::ARD_MIN_KEY_LEN..=legacy_vnc::ARD_MAX_KEY_LEN).contains(&len) {
        return Err(RfbError::Legacy("groupe ARD hors des bornes"));
    }
    let prime = read_vec(stream, len).await?;
    let server = read_vec(stream, len).await?;
    // SECRET-EXPOSURE: the password is encrypted for the target (ARD).
    #[expect(clippy::disallowed_methods)]
    let response = legacy_vnc::ard_response(
        generator,
        &prime,
        &server,
        username.as_bytes(),
        password.expose_secret().as_bytes(),
    )
    .map_err(|_| RfbError::Legacy("groupe ARD ou identifiants refusés"))?;
    let mut out = Vec::with_capacity(legacy_vnc::ARD_CREDENTIALS_LEN + len);
    out.extend_from_slice(&response.credentials);
    out.extend_from_slice(&response.public);
    write(stream, &out).await
}

/// The Plain credentials: lengths then user name and password.
async fn plain<S>(stream: &mut S, credentials: &Credentials) -> Result<(), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Credentials::Account { username, password } = credentials else {
        return Err(RfbError::Params("Plain sans compte".into()));
    };
    // SECRET-EXPOSURE: Plain sends the password to the target (inside the
    // verified TLS, or in clear in development).
    #[expect(clippy::disallowed_methods)]
    let password = password.expose_secret().as_bytes();
    let user = username.as_bytes();
    let (Ok(ul), Ok(pl)) = (u32::try_from(user.len()), u32::try_from(password.len())) else {
        return Err(RfbError::Params("identifiants trop longs".into()));
    };
    let mut out = Zeroizing::new(Vec::with_capacity(8 + user.len() + password.len()));
    out.extend_from_slice(&ul.to_be_bytes());
    out.extend_from_slice(&pl.to_be_bytes());
    out.extend_from_slice(user);
    out.extend_from_slice(password);
    write(stream, &out).await
}

/// The version of `VeNCrypt` agreed (0.2), the subtypes the target offers.
async fn vencrypt_subtypes<S>(stream: &mut S) -> Result<Vec<u32>, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let [major, minor] = read::<S, 2>(stream).await?;
    if (major, minor) < (0, 2) || major != 0 {
        return Err(RfbError::protocol(format!("VeNCrypt {major}.{minor}")));
    }
    write(stream, &[0, 2]).await?;
    if read::<S, 1>(stream).await?[0] != 0 {
        return Err(RfbError::Refused("version VeNCrypt refusée".into()));
    }
    let count = usize::from(read::<S, 1>(stream).await?[0]);
    let raw = read_vec(stream, count * 4).await?;
    Ok(raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| u32::from_be_bytes(*b))
        .collect())
}

fn no_subtype(subtypes: &[u32]) -> RfbError {
    let list: Vec<String> = subtypes.iter().map(u32::to_string).collect();
    RfbError::NoSecurity(format!("VeNCrypt {}", list.join(",")))
}

/// VeNCrypt 0.2: version, subtype, TLS for the X.509 subtypes, then the
/// authentication inside.
async fn vencrypt<S>(
    mut stream: S,
    config: &HandshakeConfig,
) -> Result<(RfbStream<S>, Security), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let subtypes = vencrypt_subtypes(&mut stream).await?;
    let (wanted, security) = match (&config.vencrypt, &config.credentials) {
        (Some(_), Credentials::Account { .. }) => (vencrypt::X509_PLAIN, Security::X509Plain),
        (Some(_), Credentials::Password(_)) => (vencrypt::X509_VNC, Security::X509Vnc),
        (Some(_), Credentials::None) => (vencrypt::X509_NONE, Security::X509None),
        (None, _) => (vencrypt::PLAIN, Security::Plain),
    };
    if !subtypes.contains(&wanted) {
        return Err(no_subtype(&subtypes));
    }
    write(&mut stream, &wanted.to_be_bytes()).await?;
    let Some(trust) = &config.vencrypt else {
        plain(&mut stream, &config.credentials).await?;
        return Ok((RfbStream::Plain(stream), security));
    };
    if read::<S, 1>(&mut stream).await?[0] != 1 {
        return Err(RfbError::Refused("sous-type VeNCrypt refusé".into()));
    }
    let (tls, check) = vnc_client_config(trust).map_err(|e| RfbError::Tls(e.to_string()))?;
    let mut tls = TlsConnector::from(tls)
        .connect(config.server_name.clone(), stream)
        .await
        .map_err(|e| {
            let pin = e
                .get_ref()
                .and_then(|i| i.downcast_ref::<tokio_rustls::rustls::Error>())
                .is_some_and(is_pin_mismatch);
            if pin {
                RfbError::Tls("certificat différent de l'empreinte épinglée".into())
            } else {
                RfbError::Tls(e.to_string())
            }
        })?;
    // The verifier ran: refuse anything it did not verify (defence in
    // depth, the handshake would have failed).
    if !check.presented().is_some_and(|p| p.verified) {
        return Err(RfbError::Tls("certificat de la cible non vérifié".into()));
    }
    match security {
        Security::X509Vnc => vnc_auth(&mut tls, &config.credentials).await?,
        Security::X509Plain => plain(&mut tls, &config.credentials).await?,
        _ => {}
    }
    Ok((RfbStream::Tls(Box::new(tls)), security))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        let v = |s: &[u8; 12]| parse_version(s);
        assert_eq!(v(b"RFB 003.008\n"), Ok(Version::V3_8));
        assert_eq!(v(b"RFB 003.889\n"), Ok(Version::V3_8));
        assert_eq!(v(b"RFB 003.007\n"), Ok(Version::V3_7));
        assert_eq!(v(b"RFB 003.005\n"), Ok(Version::V3_3));
        assert_eq!(v(b"RFB 003.003\n"), Ok(Version::V3_3));
        for bad in [
            b"RFB 003.002\n",
            b"RFB 004.000\n",
            b"RFB 00a.008\n",
            b"SSH-2.0-x\r\n\0",
            b"RFB 003.008\r",
        ] {
            assert!(v(bad).is_err(), "{bad:?}");
        }
    }

    fn config(vencrypt: bool, legacy: Legacy, credentials: Credentials) -> HandshakeConfig {
        HandshakeConfig {
            vencrypt: vencrypt.then_some(TargetTrust::Pinned([0; 32])),
            legacy,
            credentials,
            server_name: ServerName::try_from("vnc.example.test").unwrap(),
            shared: true,
            limits: Limits::default(),
        }
    }

    fn account() -> Credentials {
        Credentials::Account {
            username: "u".into(),
            password: SecretString::from(String::from("p")),
        }
    }

    #[test]
    fn choice_by_rule() {
        let all = Legacy {
            none: true,
            vnc_auth: true,
            ard: true,
            plain: true,
        };
        // VeNCrypt declared: VeNCrypt or nothing.
        let c = config(true, all, account());
        assert_eq!(choose(&c, &[1, 2, 19, 30]), Ok(19));
        assert!(choose(&c, &[1, 2, 30]).is_err());
        // Legacy, by credentials.
        let c = config(false, all, account());
        assert_eq!(choose(&c, &[1, 2, 19, 30]), Ok(30));
        assert_eq!(choose(&c, &[1, 2, 19]), Ok(19));
        let c = config(
            false,
            all,
            Credentials::Password(SecretBytes::from(vec![1])),
        );
        assert_eq!(choose(&c, &[1, 2, 30]), Ok(2));
        let c = config(false, all, Credentials::None);
        assert_eq!(choose(&c, &[2, 1]), Ok(1));
        // Nothing declared: nothing accepted.
        let c = config(false, Legacy::default(), Credentials::None);
        assert!(choose(&c, &[1, 2, 19, 30]).is_err());
        let c = config(
            false,
            Legacy {
                none: true,
                ..Legacy::default()
            },
            account(),
        );
        assert!(choose(&c, &[1]).is_err());
    }

    #[test]
    fn sanitize_strips_controls() {
        assert_eq!(sanitize(b"a\x1b[31mb\n"), "a?[31mb?");
        assert_eq!(sanitize(&[b'x'; 500]).len(), REASON_SHOWN);
    }
}
