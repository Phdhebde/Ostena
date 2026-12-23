//! The native listener side (ADR-0029, section 8): the administrator's
//! usual VNC client joins the agent in **RFB 3.8 (or 3.7) with VeNCrypt
//! X509Plain only**, the TLS 1.3 of the native listener profile
//! (`ostena_crypto::tls::vnc_listener`), and sends the grant as the
//! password, the user name naming the target when the client sends one.
//!
//! - **Handshake** ([`negotiate`], then [`accept`]): the server offers
//!   only VeNCrypt (19), version 0.2, and only the X509Plain subtype
//!   (262). No legacy type is offered to a user: not VNC Authentication,
//!   whose DES challenge cannot carry a grant and would expose it to an
//!   offline attack, not the anonymous TLS subtypes, not Plain without
//!   TLS. The credentials are read inside the TLS, bounded
//!   ([`MAX_USERNAME`], [`MAX_PASSWORD`]), the password straight into a
//!   [`SecretString`].
//! - **Decision**: the caller verifies the grant, then either refuses
//!   ([`Pending::refuse`]: `SecurityResult` failed, a fixed reason) or
//!   accepts ([`Pending::accept`]: `ServerInit` with the screen of the
//!   target and the pixel format of the agent).
//! - **Client messages** ([`parse_client_message`]): one at a time, every
//!   length bounded before it is awaited; only the six messages of
//!   RFC 6143 (§ 7.5) are known, anything else ends the session
//!   (`RFB-E012`). A pixel format must be true colour, of 8, 16 or 32 bits.
//! - **Updates** ([`encode_raw`]): raw rectangles in the pixel format of
//!   the client, converted from the `0x00RRGGBB` framebuffer.

use std::sync::Arc;

use ostena_common::secret::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::server::TlsStream;
use zeroize::Zeroizing;

use crate::RfbError;
use crate::framebuffer::{Framebuffer, Rect};
use crate::handshake::{security_type, vencrypt};
use crate::wire::{PIXEL_FORMAT_LEN, PixelFormat, Reader, Short};

/// Largest user name read from a client (a resource name, or a target
/// written as the client allows).
pub const MAX_USERNAME: usize = 255;

/// Largest password read from a client: a grant (246 characters,
/// ADR-0004), with room for a larger signature later.
pub const MAX_PASSWORD: usize = 4096;

/// Largest number of encodings a client may announce.
pub const MAX_ENCODINGS: usize = 1024;

/// Largest clipboard text accepted from a client at once.
pub const MAX_CLIENT_CUT_TEXT: usize = crate::messages::MAX_CUT_TEXT;

/// The DesktopSize pseudo-encoding (RFC 6143, § 7.8.2).
pub const DESKTOP_SIZE: i32 = -223;

/// The raw encoding.
const RAW: i32 = 0;

/// The version the server announces.
const SERVER_VERSION: &[u8; 12] = b"RFB 003.008\n";

/// The version a client answered: 3.7 or 3.8, the two that negotiate the
/// security type from a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientVersion {
    /// RFB 3.7: no reason after a failed `SecurityResult`.
    V3_7,
    /// RFB 3.8.
    V3_8,
}

impl ClientVersion {
    /// Name in events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V3_7 => "3.7",
            Self::V3_8 => "3.8",
        }
    }
}

/// What a client sent to log in, read inside the TLS.
pub struct Login {
    /// The user name, printable ASCII (others replaced), at most
    /// [`MAX_USERNAME`] bytes; empty when the client sends none.
    pub username: String,
    /// The password: the grant.
    pub password: SecretString,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

async fn read<S: AsyncRead + Unpin, const N: usize>(s: &mut S) -> Result<[u8; N], RfbError> {
    let mut b = [0u8; N];
    s.read_exact(&mut b)
        .await
        .map_err(|e| RfbError::client(format!("lecture : {}", e.kind())))?;
    Ok(b)
}

async fn write<S: AsyncWrite + Unpin>(s: &mut S, data: &[u8]) -> Result<(), RfbError> {
    s.write_all(data)
        .await
        .map_err(|e| RfbError::client(format!("écriture : {}", e.kind())))?;
    s.flush()
        .await
        .map_err(|e| RfbError::client(format!("écriture : {}", e.kind())))
}

/// The version of a client: `RFB 003.007` or `RFB 003.008` exactly.
///
/// # Errors
///
/// [`RfbError::Client`] for anything else.
pub fn parse_client_version(wire: &[u8; 12]) -> Result<ClientVersion, RfbError> {
    match wire {
        b"RFB 003.008\n" => Ok(ClientVersion::V3_8),
        b"RFB 003.007\n" => Ok(ClientVersion::V3_7),
        _ => Err(RfbError::client(format!(
            "version {}",
            crate::handshake::sanitize(wire)
        ))),
    }
}

/// The part before the TLS: versions, the security type VeNCrypt, the
/// VeNCrypt version 0.2 and the X509Plain subtype. The stream is then
/// ready for the TLS of the listener.
///
/// # Errors
///
/// [`RfbError::Client`] when the client asks for anything else; it is
/// told so (failure byte, or a reason in 3.8) before the error returns.
pub async fn negotiate<S>(stream: &mut S) -> Result<ClientVersion, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write(stream, SERVER_VERSION).await?;
    let version = match parse_client_version(&read::<S, 12>(stream).await?) {
        Ok(v) => v,
        Err(e) => {
            // RFB 3.3 has no list: refused with a reason (§ 7.1.2).
            let reason = b"version RFB 3.7 ou 3.8 requise";
            let mut out = vec![0, 0, 0, 0];
            out.extend_from_slice(&u32::try_from(reason.len()).unwrap_or(0).to_be_bytes());
            out.extend_from_slice(reason);
            let _ = write(stream, &out).await;
            return Err(e);
        }
    };
    write(stream, &[1, security_type::VENCRYPT]).await?;
    let chosen = read::<S, 1>(stream).await?[0];
    if chosen != security_type::VENCRYPT {
        if version == ClientVersion::V3_8 {
            let _ = write(stream, &failure_with_reason(b"VeNCrypt X509Plain requis")).await;
        }
        return Err(RfbError::client(format!("type de sécurité {chosen}")));
    }
    write(stream, &[0, 2]).await?;
    let [major, minor] = read::<S, 2>(stream).await?;
    if (major, minor) != (0, 2) {
        let _ = write(stream, &[0xff]).await;
        return Err(RfbError::client(format!("VeNCrypt {major}.{minor}")));
    }
    let mut out = vec![0, 1];
    out.extend_from_slice(&vencrypt::X509_PLAIN.to_be_bytes());
    write(stream, &out).await?;
    let subtype = u32::from_be_bytes(read::<S, 4>(stream).await?);
    if subtype != vencrypt::X509_PLAIN {
        let _ = write(stream, &[0]).await;
        return Err(RfbError::client(format!("sous-type VeNCrypt {subtype}")));
    }
    write(stream, &[1]).await?;
    Ok(version)
}

/// The Plain authentication of VeNCrypt: user name and password lengths,
/// then both, bounded before they are read.
///
/// # Errors
///
/// [`RfbError::Client`] for a length above its bound.
pub async fn read_login<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Login, RfbError> {
    let head = read::<S, 8>(stream).await?;
    let user_len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    let password_len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    let user_len = usize::try_from(user_len).unwrap_or(usize::MAX);
    let password_len = usize::try_from(password_len).unwrap_or(usize::MAX);
    if user_len > MAX_USERNAME || password_len > MAX_PASSWORD {
        return Err(RfbError::client("identifiants au-delà des bornes"));
    }
    let mut user = vec![0u8; user_len];
    stream
        .read_exact(&mut user)
        .await
        .map_err(|e| RfbError::client(format!("lecture : {}", e.kind())))?;
    let mut password = Zeroizing::new(vec![0u8; password_len]);
    stream
        .read_exact(&mut password)
        .await
        .map_err(|e| RfbError::client(format!("lecture : {}", e.kind())))?;
    let password = String::from_utf8(std::mem::take(&mut *password)).map_err(|e| {
        // The bytes of the refused password are wiped too.
        drop(Zeroizing::new(e.into_bytes()));
        RfbError::client("mot de passe non UTF-8")
    })?;
    Ok(Login {
        username: crate::handshake::sanitize_long(&user, MAX_USERNAME),
        password: SecretString::from(password),
    })
}

fn failure_with_reason(reason: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 1];
    out.extend_from_slice(&u32::try_from(reason.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(reason);
    out
}

/// A client authenticated by its TLS and its login, waiting for the
/// decision of the caller.
pub struct Pending<S> {
    stream: TlsStream<S>,
    version: ClientVersion,
    /// What the client sent.
    pub login: Login,
}

impl<S> std::fmt::Debug for Pending<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending")
            .field("version", &self.version)
            .field("login", &self.login)
            .finish_non_exhaustive()
    }
}

/// Runs the whole login of a native client on `stream`: [`negotiate`],
/// the TLS of the listener with `tls`, then [`read_login`].
///
/// # Errors
///
/// [`RfbError::Client`] or [`RfbError::ListenerTls`].
pub async fn accept<S>(mut stream: S, tls: Arc<ServerConfig>) -> Result<Pending<S>, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let version = negotiate(&mut stream).await?;
    let mut stream = TlsAcceptor::from(tls)
        .accept(stream)
        .await
        .map_err(|e| RfbError::ListenerTls(e.to_string()))?;
    let login = read_login(&mut stream).await?;
    Ok(Pending {
        stream,
        version,
        login,
    })
}

impl<S> Pending<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// The version of the client.
    pub fn version(&self) -> ClientVersion {
        self.version
    }

    /// Refuses the login: `SecurityResult` failed, with a fixed reason in
    /// 3.8 (never the cause, which goes to the logs), then closes.
    pub async fn refuse(mut self) {
        let out = match self.version {
            ClientVersion::V3_8 => failure_with_reason(b"acces refuse"),
            ClientVersion::V3_7 => vec![0, 0, 0, 1],
        };
        let _ = write(&mut self.stream, &out).await;
        let _ = self.stream.shutdown().await;
    }

    /// Accepts the login: `SecurityResult` OK, reads `ClientInit` (the
    /// shared flag is ignored: the agent always shares the target), then
    /// sends `ServerInit` for a screen of `width` × `height` named `name`
    /// in the pixel format of the agent ([`PixelFormat::CLIENT`]).
    ///
    /// # Errors
    ///
    /// [`RfbError::Client`] for an I/O error.
    pub async fn accept(
        mut self,
        width: u16,
        height: u16,
        name: &str,
    ) -> Result<NativeClient<S>, RfbError> {
        write(&mut self.stream, &[0, 0, 0, 0]).await?;
        let _shared = read::<_, 1>(&mut self.stream).await?;
        let name: Vec<u8> = name
            .bytes()
            .filter(|b| b.is_ascii_graphic() || *b == b' ')
            .take(255)
            .collect();
        let mut out = Vec::with_capacity(24 + name.len());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&PixelFormat::CLIENT.encode());
        out.extend_from_slice(&u32::try_from(name.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&name);
        write(&mut self.stream, &out).await?;
        Ok(NativeClient {
            stream: self.stream,
            version: self.version,
        })
    }
}

/// A native client after `ServerInit`.
pub struct NativeClient<S> {
    /// The TLS stream of the client.
    pub stream: TlsStream<S>,
    /// Its version.
    pub version: ClientVersion,
}

impl<S> std::fmt::Debug for NativeClient<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeClient")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// A message of a native client (RFC 6143, § 7.5).
#[derive(Clone, PartialEq, Eq)]
pub enum ClientMessage {
    /// The format of the pixels the client wants (checked: true colour,
    /// 8, 16 or 32 bits).
    SetPixelFormat(PixelFormat),
    /// The encodings the client decodes, in its order of preference.
    SetEncodings(Vec<i32>),
    /// A request for an update.
    UpdateRequest {
        /// Only what changed.
        incremental: bool,
        /// The area asked.
        rect: Rect,
    },
    /// A key (X keysym).
    Key {
        /// Pressed or released.
        down: bool,
        /// The keysym.
        keysym: u32,
    },
    /// The pointer.
    Pointer {
        /// Buttons, bit 0 left.
        buttons: u8,
        /// Column.
        x: u16,
        /// Row.
        y: u16,
    },
    /// The clipboard of the client (Latin-1, at most
    /// [`MAX_CLIENT_CUT_TEXT`]).
    CutText(Vec<u8>),
}

impl std::fmt::Debug for ClientMessage {
    /// The keys and the clipboard are user data: their content is not
    /// shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SetPixelFormat(p) => f.debug_tuple("SetPixelFormat").field(p).finish(),
            Self::SetEncodings(e) => f.debug_tuple("SetEncodings").field(e).finish(),
            Self::UpdateRequest { incremental, rect } => f
                .debug_struct("UpdateRequest")
                .field("incremental", incremental)
                .field("rect", rect)
                .finish(),
            Self::Key { down, .. } => f.debug_struct("Key").field("down", down).finish(),
            Self::Pointer { buttons, x, y } => f
                .debug_struct("Pointer")
                .field("buttons", buttons)
                .field("x", x)
                .field("y", y)
                .finish(),
            Self::CutText(t) => write!(f, "CutText({} octets)", t.len()),
        }
    }
}

/// What a parsing step gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientProgress {
    /// At least this many more bytes are needed; nothing was consumed.
    More(usize),
    /// A message, from that many bytes at the start of the buffer.
    Message(usize, ClientMessage),
}

/// Checks a pixel format asked by a client.
fn check_format(p: &PixelFormat) -> Result<(), RfbError> {
    if !p.true_colour {
        return Err(RfbError::client("table de couleurs non prise en charge"));
    }
    if !matches!(p.bits_per_pixel, 8 | 16 | 32) {
        return Err(RfbError::client(format!(
            "{} bits par pixel",
            p.bits_per_pixel
        )));
    }
    let bits = u32::from(p.bits_per_pixel);
    for (max, shift) in [
        (p.red_max, p.red_shift),
        (p.green_max, p.green_shift),
        (p.blue_max, p.blue_shift),
    ] {
        // Each component fits in the pixel at its shift.
        let width = u32::from(max).bit_width();
        if max == 0 || u32::from(shift) + width > bits {
            return Err(RfbError::client("format de pixel incohérent"));
        }
    }
    Ok(())
}

fn short(s: Short) -> Result<ClientProgress, RfbError> {
    match s {
        Short::More(n) => Ok(ClientProgress::More(n)),
        Short::Error(e) => Err(e),
    }
}

/// Parses the next client message from the start of `buf`. Nothing is
/// consumed until the whole message is in `buf`; every length is bounded
/// before it is awaited.
///
/// # Errors
///
/// [`RfbError::Client`] for an unknown message, a length above its bound
/// or a pixel format refused: the session must end.
pub fn parse_client_message(buf: &[u8]) -> Result<ClientProgress, RfbError> {
    let mut r = Reader::new(buf);
    match parse(&mut r) {
        Ok(message) => Ok(ClientProgress::Message(r.position(), message)),
        Err(s) => short(s),
    }
}

fn parse(r: &mut Reader<'_>) -> Result<ClientMessage, Short> {
    let kind = r.u8()?;
    Ok(match kind {
        0 => {
            r.bytes(3)?;
            let format = PixelFormat::read(r)?;
            check_format(&format)?;
            ClientMessage::SetPixelFormat(format)
        }
        2 => {
            r.u8()?;
            let count = usize::from(r.u16()?);
            if count > MAX_ENCODINGS {
                return Err(RfbError::client("trop d'encodages annoncés").into());
            }
            // The whole list is needed before anything is read.
            if r.remaining() < count * 4 {
                return Err(Short::More(count * 4 - r.remaining()));
            }
            let mut list = Vec::with_capacity(count);
            for _ in 0..count {
                list.push(r.i32()?);
            }
            ClientMessage::SetEncodings(list)
        }
        3 => {
            let incremental = r.u8()? != 0;
            let (x, y, width, height) = (r.u16()?, r.u16()?, r.u16()?, r.u16()?);
            ClientMessage::UpdateRequest {
                incremental,
                rect: Rect {
                    x,
                    y,
                    width,
                    height,
                },
            }
        }
        4 => {
            let down = r.u8()? != 0;
            r.bytes(2)?;
            ClientMessage::Key {
                down,
                keysym: r.u32()?,
            }
        }
        5 => ClientMessage::Pointer {
            buttons: r.u8()?,
            x: r.u16()?,
            y: r.u16()?,
        },
        6 => {
            r.bytes(3)?;
            // A negative length is the extended clipboard, never announced.
            let len = usize::try_from(r.u32()?).unwrap_or(usize::MAX);
            if len > MAX_CLIENT_CUT_TEXT {
                return Err(RfbError::client("presse-papiers au-delà de la borne").into());
            }
            ClientMessage::CutText(r.bytes(len)?.to_vec())
        }
        other => return Err(RfbError::client(format!("message {other}")).into()),
    })
}

/// Converts a `0x00RRGGBB` pixel into `format` and appends it.
#[inline]
fn put_pixel(out: &mut Vec<u8>, pixel: u32, f: &PixelFormat) {
    let scale = |component: u32, max: u16| (component * u32::from(max) + 127) / 255;
    let red = scale((pixel >> 16) & 0xff, f.red_max);
    let green = scale((pixel >> 8) & 0xff, f.green_max);
    let blue = scale(pixel & 0xff, f.blue_max);
    let value = (red << f.red_shift) | (green << f.green_shift) | (blue << f.blue_shift);
    let bytes = if f.big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    };
    // The format was checked: the value fits in the pixel, whose bytes
    // are the low ones of `value`.
    match (f.bits_per_pixel, f.big_endian) {
        (32, _) => out.extend_from_slice(&bytes),
        (16, false) => out.extend_from_slice(&bytes[..2]),
        (16, true) => out.extend_from_slice(&bytes[2..]),
        (_, false) => out.push(bytes[0]),
        (_, true) => out.push(bytes[3]),
    }
}

/// Bytes of one pixel in `format`.
pub fn pixel_bytes(format: &PixelFormat) -> usize {
    usize::from(format.bits_per_pixel / 8)
}

/// Appends the header of a `FramebufferUpdate` of `count` rectangles.
pub fn update_header(out: &mut Vec<u8>, count: u16) {
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&count.to_be_bytes());
}

/// Appends a DesktopSize pseudo-rectangle (the new size of the screen).
pub fn desktop_size(out: &mut Vec<u8>, width: u16, height: u16) {
    for v in [0u16, 0, width, height] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&DESKTOP_SIZE.to_be_bytes());
}

/// Appends `rect` of `fb` as a raw rectangle in `format`. The rectangle
/// is clipped to the screen; `false` (nothing appended) when nothing is
/// left of it.
pub fn encode_raw(out: &mut Vec<u8>, fb: &Framebuffer, rect: &Rect, format: &PixelFormat) -> bool {
    let Some(rect) = clip(rect, fb.width(), fb.height()) else {
        return false;
    };
    for v in [rect.x, rect.y, rect.width, rect.height] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&RAW.to_be_bytes());
    out.reserve(rect.area() * pixel_bytes(format));
    let stride = usize::from(fb.width());
    let pixels = fb.pixels();
    let fast = *format == PixelFormat::CLIENT;
    for row in rect.y..rect.y + rect.height {
        let start = usize::from(row) * stride + usize::from(rect.x);
        let line = &pixels[start..start + usize::from(rect.width)];
        if fast {
            for p in line {
                out.extend_from_slice(&p.to_le_bytes());
            }
        } else {
            for p in line {
                put_pixel(out, *p, format);
            }
        }
    }
    true
}

/// `rect` clipped to a screen of `width` × `height`; `None` when empty.
pub fn clip(rect: &Rect, width: u16, height: u16) -> Option<Rect> {
    let x1 = rect.x.saturating_add(rect.width).min(width);
    let y1 = rect.y.saturating_add(rect.height).min(height);
    (rect.x < x1 && rect.y < y1).then(|| Rect {
        x: rect.x,
        y: rect.y,
        width: x1 - rect.x,
        height: y1 - rect.y,
    })
}

/// A `Bell` message.
pub const BELL: [u8; 1] = [2];

/// A `ServerCutText` message; `None` above the bound.
pub fn server_cut_text(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() > MAX_CLIENT_CUT_TEXT {
        return None;
    }
    let mut out = vec![3, 0, 0, 0];
    out.extend_from_slice(&u32::try_from(text.len()).ok()?.to_be_bytes());
    out.extend_from_slice(text);
    Some(out)
}

/// The wire length of a pixel format, for the tests.
#[doc(hidden)]
pub const PIXEL_FORMAT_WIRE: usize = PIXEL_FORMAT_LEN;

/// Builders shared by the tests and the seeds of the fuzz corpus.
#[cfg(test)]
pub(crate) mod tests_support {
    use crate::wire::PixelFormat;

    /// `SetPixelFormat` with RGB565.
    pub(crate) fn pixel_format_message() -> Vec<u8> {
        let f = PixelFormat {
            bits_per_pixel: 16,
            depth: 16,
            big_endian: false,
            true_colour: true,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            blue_shift: 0,
        };
        let mut out = vec![0, 0, 0, 0];
        out.extend_from_slice(&f.encode());
        out
    }
}

#[cfg(test)]
mod tests;
