//! A published application instead of the whole desktop ([MS-RDPERP],
//! ADR-0048).
//!
//! The agent is the `RemoteApp` client: it announces the capability, asks for
//! the program on the `rail` channel once the target says it is ready, and
//! follows the windows the target describes. The browser and the native
//! client see one image, the size of the session, where only the windows of
//! the application are drawn:
//!
//! - a main window is maximised once, so that the application fills it;
//! - a minimised window is restored: there is no taskbar to find it again;
//! - moving and resizing stay on the target (the local move is not
//!   announced).
//!
//! The session ends when the target says so, after the last window closed.
//! What the target sends is parsed with bounds; a malformed message ends
//! the session.

use std::collections::HashMap;

use ironrdp_core::{ReadCursor, decode_cursor};
use ironrdp_pdu::fast_path::{FastPathHeader, FastPathUpdatePdu, Fragmentation, UpdateCode};
use serde::{Deserialize, Serialize};

use crate::error::RdpError;

/// Name of the static channel ([MS-RDPERP] 2.1).
pub const CHANNEL: &str = "rail";

/// Longest program and working directory, in UTF-16 units ([MS-RDPERP]
/// 2.2.2.3.1: 520 bytes).
pub const MAX_PROGRAM: usize = 260;
/// Longest arguments accepted here, in UTF-16 units; the protocol admits
/// 16,000 bytes.
pub const MAX_ARGUMENTS: usize = 2048;

/// Windows followed at once; the ones beyond are drawn, not managed.
const MAX_WINDOWS: usize = 1024;
/// Largest update of orders after reassembly (it may carry icons).
const MAX_ORDERS: usize = 1024 * 1024;

/// Types of the messages of the channel ([MS-RDPERP] 2.2.2.1).
mod order {
    pub(super) const EXEC: u16 = 0x0001;
    pub(super) const SYSPARAM: u16 = 0x0003;
    pub(super) const SYSCOMMAND: u16 = 0x0004;
    pub(super) const HANDSHAKE: u16 = 0x0005;
    pub(super) const CLIENTSTATUS: u16 = 0x000b;
    pub(super) const HANDSHAKE_EX: u16 = 0x0013;
    pub(super) const EXEC_RESULT: u16 = 0x0080;
}

/// The build announced in the handshake: the first one that speaks this
/// protocol as described (Windows 7).
const CLIENT_BUILD: u32 = 7600;
/// The size of the work area ([MS-RDPERP] 2.2.2.4.1).
const SPI_SETWORKAREA: u32 = 0x0000_002f;
/// System commands ([MS-RDPERP] 2.2.2.6.3).
const SC_MAXIMIZE: u16 = 0xf030;
const SC_RESTORE: u16 = 0xf120;

/// The header of a window order: `TS_SECONDARY`, type `TS_ALTSEC_WINDOW`
/// ([MS-RDPERP] 2.2.1.3.1.1).
const ALTSEC_WINDOW: u8 = 0x2e;

/// `FieldsPresentFlags` of the window orders.
mod field {
    pub(super) const OWNER: u32 = 0x0000_0002;
    pub(super) const STYLE: u32 = 0x0000_0008;
    pub(super) const SHOW: u32 = 0x0000_0010;
    pub(super) const WINDOW: u32 = 0x0100_0000;
    pub(super) const DELETED: u32 = 0x2000_0000;
    pub(super) const ICON: u32 = 0x4000_0000;
    pub(super) const CACHED_ICON: u32 = 0x8000_0000;
}

/// `ShowState` of a window.
mod show {
    pub(super) const HIDDEN: u8 = 0x00;
    pub(super) const MINIMIZED: u8 = 0x02;
}

/// Window styles: it can be maximised; it is a floating tool.
const WS_MAXIMIZEBOX: u32 = 0x0001_0000;
const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;

fn refused(why: impl std::fmt::Display) -> RdpError {
    RdpError::Protocol(format!("RemoteApp : {why}"))
}

/// The application to open, from the inventory of the core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteApp {
    /// `||alias` of a published application, or a path on the target.
    pub program: String,
    /// Its arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
}

impl RemoteApp {
    /// Checks the fields.
    ///
    /// # Errors
    ///
    /// [`RdpError::Params`].
    pub fn validate(&self) -> Result<(), RdpError> {
        let fits = |text: &str, max: usize| {
            !text.trim().is_empty()
                && text.encode_utf16().count() <= max
                && !text.chars().any(char::is_control)
        };
        let arguments = self.arguments.as_deref();
        if fits(&self.program, MAX_PROGRAM) && arguments.is_none_or(|a| fits(a, MAX_ARGUMENTS)) {
            Ok(())
        } else {
            Err(RdpError::Params("remote_app".into()))
        }
    }
}

/// What is known of a window.
#[derive(Debug, Clone, Copy)]
struct Window {
    /// It has no owner: not a dialog of another one.
    main: bool,
    show: u8,
    maximized: bool,
}

/// The client of one session, without I/O.
#[derive(Debug)]
pub struct RemoteAppClient {
    app: RemoteApp,
    width: u16,
    height: u16,
    asked: bool,
    windows: HashMap<u32, Window>,
    pending: Option<Vec<u8>>,
}

impl RemoteAppClient {
    /// Opens `app` in a session of `width` × `height`.
    #[must_use]
    pub fn new(app: RemoteApp, width: u16, height: u16) -> Self {
        Self {
            app,
            width,
            height,
            asked: false,
            windows: HashMap::new(),
            pending: None,
        }
    }

    /// Handles a complete message of the channel; what is to be sent goes
    /// to `out`.
    ///
    /// # Errors
    ///
    /// [`RdpError::RemoteApp`] when the target does not open the program,
    /// [`RdpError::Protocol`] for a malformed message.
    pub fn message(&mut self, message: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), RdpError> {
        let mut body = Bytes(message);
        let kind = body.u16()?;
        if usize::from(body.u16()?) != message.len() {
            return Err(refused("longueur d'un message"));
        }
        match kind {
            order::HANDSHAKE | order::HANDSHAKE_EX if !self.asked => {
                self.asked = true;
                self.open(out)
            }
            order::EXEC_RESULT => {
                let _flags = body.u16()?;
                let result = body.u16()?;
                let raw = body.u32()?;
                if result == 0 {
                    tracing::info!(
                        event = "rdp.remote_app_opened",
                        program = self.app.program,
                        "application ouverte sur la cible"
                    );
                    return Ok(());
                }
                Err(RdpError::RemoteApp(format!(
                    "« {} » : {} (code {result}, Windows {raw:#010x})",
                    self.app.program,
                    match result {
                        1 => "la session de la cible n'est pas prête",
                        3 => "application non publiée ou interdite par la stratégie de la cible",
                        5 => "application introuvable sur la cible",
                        7 => "session verrouillée sur la cible",
                        _ => "refus de la cible",
                    }
                )))
            }
            _ => Ok(()),
        }
    }

    /// Handshake, state and work area, then the program ([MS-RDPERP]
    /// 1.3.2.1).
    fn open(&self, out: &mut Vec<Vec<u8>>) -> Result<(), RdpError> {
        out.push(message(order::HANDSHAKE, &[&CLIENT_BUILD.to_le_bytes()])?);
        // No optional feature.
        out.push(message(order::CLIENTSTATUS, &[&0u32.to_le_bytes()])?);
        out.push(message(
            order::SYSPARAM,
            &[
                &SPI_SETWORKAREA.to_le_bytes(),
                &[0; 4],
                &self.width.to_le_bytes(),
                &self.height.to_le_bytes(),
            ],
        )?);
        let program = utf16(&self.app.program);
        let arguments = utf16(self.app.arguments.as_deref().unwrap_or_default());
        let length = |field: &[u8]| u16::try_from(field.len()).map_err(refused);
        out.push(message(
            order::EXEC,
            &[
                &[0; 2],
                &length(&program)?.to_le_bytes(),
                &[0; 2],
                &length(&arguments)?.to_le_bytes(),
                &program,
                &arguments,
            ],
        )?);
        Ok(())
    }

    /// Reads the window orders of a fast-path output frame; what is to be
    /// sent goes to `out`.
    ///
    /// # Errors
    ///
    /// [`RdpError::Protocol`] for a malformed or too long update.
    pub fn frame(&mut self, frame: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), RdpError> {
        let mut cursor = ReadCursor::new(frame);
        let _: FastPathHeader = decode_cursor(&mut cursor).map_err(refused)?;
        while !cursor.is_empty() {
            let update: FastPathUpdatePdu<'_> = decode_cursor(&mut cursor).map_err(refused)?;
            if update.update_code != UpdateCode::Orders {
                continue;
            }
            if update.compression_flags.is_some() {
                return Err(refused("compression non négociée"));
            }
            let data = match (update.fragmentation, self.pending.take()) {
                (Fragmentation::Single, None) => {
                    self.orders(update.data, out)?;
                    continue;
                }
                (Fragmentation::First, None) => update.data.to_vec(),
                (Fragmentation::Next | Fragmentation::Last, Some(mut data)) => {
                    data.extend_from_slice(update.data);
                    data
                }
                _ => return Err(refused("fragments hors séquence")),
            };
            if data.len() > MAX_ORDERS {
                return Err(refused("ordres trop longs"));
            }
            if update.fragmentation == Fragmentation::Last {
                self.orders(&data, out)?;
            } else {
                self.pending = Some(data);
            }
        }
        Ok(())
    }

    /// Reads the orders of a complete update.
    pub(crate) fn orders(&mut self, update: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), RdpError> {
        let mut update = Bytes(update);
        for _ in 0..update.u16()? {
            if update.u8()? != ALTSEC_WINDOW {
                // A drawing order, never negotiated: its length is unknown,
                // nothing after it can be read.
                return Ok(());
            }
            let size = usize::from(update.u16()?);
            let order = size
                .checked_sub(3)
                .ok_or_else(|| refused("taille d'un ordre"))?;
            self.window_order(update.take(order)?, out)?;
        }
        Ok(())
    }

    fn window_order(&mut self, order: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), RdpError> {
        let mut order = Bytes(order);
        let flags = order.u32()?;
        let has = |flag: u32| flags & flag != 0;
        // The notification icons and the desktop are not shown.
        if !has(field::WINDOW) || has(field::ICON | field::CACHED_ICON) {
            return Ok(());
        }
        let id = order.u32()?;
        if has(field::DELETED) {
            self.windows.remove(&id);
            return Ok(());
        }
        let owner = has(field::OWNER).then(|| order.u32()).transpose()?;
        let style = if has(field::STYLE) {
            Some((order.u32()?, order.u32()?))
        } else {
            None
        };
        // The title and the rest of the fields come after: not needed.
        let show = has(field::SHOW).then(|| order.u8()).transpose()?;
        if self.windows.len() >= MAX_WINDOWS && !self.windows.contains_key(&id) {
            return Ok(());
        }
        let window = self.windows.entry(id).or_insert(Window {
            main: false,
            show: show::HIDDEN,
            maximized: false,
        });
        if let Some((style, extended)) = style {
            window.main = style & WS_MAXIMIZEBOX != 0 && extended & WS_EX_TOOLWINDOW == 0;
        }
        if owner.is_some_and(|owner| owner != 0) {
            window.main = false;
        }
        let was = window.show;
        window.show = show.unwrap_or(was);
        if window.show == show::MINIMIZED {
            if was != show::MINIMIZED {
                out.push(command(id, SC_RESTORE)?);
            }
        } else if window.main && window.show != show::HIDDEN && !window.maximized {
            window.maximized = true;
            out.push(command(id, SC_MAXIMIZE)?);
        }
        Ok(())
    }
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn command(window: u32, command: u16) -> Result<Vec<u8>, RdpError> {
    message(
        order::SYSCOMMAND,
        &[&window.to_le_bytes(), &command.to_le_bytes()],
    )
}

/// A message of the channel: its type, its whole length, its fields.
fn message(kind: u16, fields: &[&[u8]]) -> Result<Vec<u8>, RdpError> {
    let body = fields.concat();
    let length = u16::try_from(body.len() + 4).map_err(refused)?;
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// The bytes left to read.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], RdpError> {
        let (taken, rest) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| refused("message tronqué"))?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], RdpError> {
        self.take(N)?.try_into().map_err(refused)
    }

    fn u8(&mut self) -> Result<u8, RdpError> {
        self.array().map(u8::from_le_bytes)
    }

    fn u16(&mut self) -> Result<u16, RdpError> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, RdpError> {
        self.array().map(u32::from_le_bytes)
    }
}

#[cfg(test)]
mod tests;
