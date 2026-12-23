//! The messages of a session after the handshake (RFC 6143, § 7.5 and
//! 7.6): the server messages decoded one event at a time into the
//! framebuffer, with every length bounded before it is awaited, and the
//! client messages.

use crate::RfbError;
use crate::decode::{tight, zlib::ZlibStream, zrle};
use crate::framebuffer::{Framebuffer, Limits, Rect};
use crate::wire::{PixelFormat, Reader, Short};

/// Encodings and pseudo-encodings (RFC 6143, § 7.7 and 7.8).
pub mod encoding {
    /// Raw.
    pub const RAW: i32 = 0;
    /// CopyRect.
    pub const COPY_RECT: i32 = 1;
    /// Tight.
    pub const TIGHT: i32 = 7;
    /// ZRLE.
    pub const ZRLE: i32 = 16;
    /// DesktopSize pseudo-encoding.
    pub const DESKTOP_SIZE: i32 = -223;
    /// LastRect pseudo-encoding (ends an update of unknown length).
    pub const LAST_RECT: i32 = -224;
    /// ExtendedDesktopSize pseudo-encoding.
    pub const EXTENDED_DESKTOP_SIZE: i32 = -308;
}

/// What the client announces, in its order of preference. No JPEG quality
/// level (Tight then never sends JPEG), no cursor, no clipboard extension.
pub const ANNOUNCED: [i32; 7] = [
    encoding::ZRLE,
    encoding::TIGHT,
    encoding::COPY_RECT,
    encoding::RAW,
    encoding::DESKTOP_SIZE,
    encoding::EXTENDED_DESKTOP_SIZE,
    encoding::LAST_RECT,
];

/// Largest text of the clipboard of the target accepted at once.
pub const MAX_CUT_TEXT: usize = 1024 * 1024;

/// Largest number of screens of ExtendedDesktopSize.
const MAX_SCREENS: usize = 16;

/// What the decoder yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A framebuffer update starts; its rectangles follow.
    UpdateBegin,
    /// A rectangle of the framebuffer changed.
    Region(Rect),
    /// The screen changed size (and became black until redrawn); the same
    /// size announced again keeps the screen and gives [`Event::Ignored`].
    Resized {
        /// New width.
        width: u16,
        /// New height.
        height: u16,
    },
    /// The end of a framebuffer update.
    UpdateEnd,
    /// The target rang the bell.
    Bell,
    /// The clipboard of the target (Latin-1, at most [`MAX_CUT_TEXT`]).
    CutText(Vec<u8>),
    /// A message without effect for the client (colour map entries).
    Ignored,
}

/// What a decoding step gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// At least this many more bytes are needed; nothing was consumed.
    More(usize),
    /// An event, from that many bytes at the start of the buffer.
    Event(usize, Event),
}

/// The decoder of the server messages, and the framebuffer it updates.
#[derive(Debug)]
pub struct Decoder {
    framebuffer: Framebuffer,
    limits: Limits,
    /// Rectangles left in the current update (`None`: between updates).
    remaining: Option<u16>,
    zrle: ZlibStream,
    tight: [ZlibStream; 4],
    scratch: Vec<u8>,
    pixels: Vec<u32>,
}

fn short(s: Short) -> Result<Progress, RfbError> {
    match s {
        Short::More(n) => Ok(Progress::More(n)),
        Short::Error(e) => Err(e),
    }
}

impl Decoder {
    /// A decoder for a screen of `width` × `height` (from the server
    /// initialisation).
    ///
    /// # Errors
    ///
    /// [`RfbError::Bounds`] above `limits`.
    pub fn new(width: u16, height: u16, limits: Limits) -> Result<Self, RfbError> {
        Ok(Self {
            framebuffer: Framebuffer::new(width, height, &limits)?,
            limits,
            remaining: None,
            zrle: ZlibStream::default(),
            tight: Default::default(),
            scratch: Vec::new(),
            pixels: Vec::new(),
        })
    }

    /// The framebuffer as decoded so far.
    pub fn framebuffer(&self) -> &Framebuffer {
        &self.framebuffer
    }

    /// Decodes the next event from the start of `buf`. Nothing changes
    /// until a whole message (or rectangle) is in `buf`.
    ///
    /// # Errors
    ///
    /// [`RfbError::Protocol`] or [`RfbError::Bounds`] for a message
    /// refused; the session must end.
    pub fn decode(&mut self, buf: &[u8]) -> Result<Progress, RfbError> {
        let mut r = Reader::new(buf);
        let event = match self.remaining {
            Some(0) => {
                self.remaining = None;
                return Ok(Progress::Event(0, Event::UpdateEnd));
            }
            Some(n) => match self.rectangle(&mut r) {
                Ok(Some(event)) => {
                    self.remaining = Some(n - 1);
                    event
                }
                Ok(None) => {
                    self.remaining = None;
                    Event::UpdateEnd
                }
                Err(s) => return short(s),
            },
            None => match self.message(&mut r) {
                Ok(event) => event,
                Err(s) => return short(s),
            },
        };
        Ok(Progress::Event(r.position(), event))
    }

    fn message(&mut self, r: &mut Reader<'_>) -> Result<Event, Short> {
        match r.u8()? {
            0 => {
                r.skip(1)?;
                let count = r.u16()?;
                self.remaining = Some(count);
                if count == 0 {
                    self.remaining = None;
                    return Ok(Event::UpdateEnd);
                }
                Ok(Event::UpdateBegin)
            }
            1 => {
                r.skip(1)?;
                let _first = r.u16()?;
                let count = r.u16()?;
                r.skip(usize::from(count) * 6)?;
                Ok(Event::Ignored)
            }
            2 => Ok(Event::Bell),
            3 => {
                r.skip(3)?;
                let len = r.u32()?;
                let len = usize::try_from(len).unwrap_or(usize::MAX);
                if len > MAX_CUT_TEXT {
                    return Err(RfbError::protocol(format!(
                        "presse-papiers de la cible de {len} octets, au-delà de la borne"
                    ))
                    .into());
                }
                Ok(Event::CutText(r.bytes(len)?.to_vec()))
            }
            other => Err(RfbError::protocol(format!("message du serveur {other} inconnu")).into()),
        }
    }

    /// One rectangle; `None` for LastRect.
    fn rectangle(&mut self, r: &mut Reader<'_>) -> Result<Option<Event>, Short> {
        let rect = Rect {
            x: r.u16()?,
            y: r.u16()?,
            width: r.u16()?,
            height: r.u16()?,
        };
        let encoding = r.i32()?;
        let pixel = matches!(
            encoding,
            encoding::RAW | encoding::COPY_RECT | encoding::ZRLE | encoding::TIGHT
        );
        if pixel && !self.framebuffer.contains(&rect) {
            return Err(RfbError::protocol(format!(
                "rectangle {}×{} en ({}, {}) hors de l'écran {}×{}",
                rect.width,
                rect.height,
                rect.x,
                rect.y,
                self.framebuffer.width(),
                self.framebuffer.height()
            ))
            .into());
        }
        let fb = &mut self.framebuffer;
        match encoding {
            encoding::RAW => {
                let data = r.bytes(rect.area() * 4)?;
                self.pixels.clear();
                self.pixels.extend(
                    data.as_chunks::<4>()
                        .0
                        .iter()
                        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], 0])),
                );
                fb.put(&rect, &self.pixels)?;
            }
            encoding::COPY_RECT => {
                let (sx, sy) = (r.u16()?, r.u16()?);
                fb.copy(&rect, sx, sy)?;
            }
            encoding::ZRLE => {
                let len = usize::try_from(r.u32()?).unwrap_or(usize::MAX);
                if len > zrle::compressed_bound(rect) {
                    return Err(RfbError::protocol("ZRLE : longueur au-delà de la borne").into());
                }
                let data = r.bytes(len)?;
                self.zrle
                    .inflate(data, &mut self.scratch, zrle::inflated_bound(rect))?;
                zrle::decode(&self.scratch, rect, fb, &mut self.pixels)?;
            }
            encoding::TIGHT => {
                let t = tight::parse(r, rect)?;
                t.apply(
                    rect,
                    &mut self.tight,
                    fb,
                    &mut self.scratch,
                    &mut self.pixels,
                )?;
            }
            encoding::DESKTOP_SIZE => {
                if (rect.width, rect.height) == (fb.width(), fb.height()) {
                    return Ok(Some(Event::Ignored));
                }
                fb.resize(rect.width, rect.height, &self.limits)?;
                return Ok(Some(Event::Resized {
                    width: rect.width,
                    height: rect.height,
                }));
            }
            encoding::EXTENDED_DESKTOP_SIZE => {
                let screens = usize::from(r.u8()?);
                if screens > MAX_SCREENS {
                    return Err(RfbError::protocol(format!("{screens} écrans")).into());
                }
                r.skip(3 + screens * 16)?;
                // A non-zero status answers a request the client never
                // makes: no change.
                if rect.y != 0 {
                    return Ok(Some(Event::Ignored));
                }
                // The same size is no change: QEMU announces it at each
                // non-incremental request and redraws only the rectangle
                // asked for, so the screen is kept.
                if (rect.width, rect.height) == (fb.width(), fb.height()) {
                    return Ok(Some(Event::Ignored));
                }
                fb.resize(rect.width, rect.height, &self.limits)?;
                return Ok(Some(Event::Resized {
                    width: rect.width,
                    height: rect.height,
                }));
            }
            encoding::LAST_RECT => return Ok(None),
            other => {
                return Err(RfbError::protocol(format!("encodage {other} non annoncé")).into());
            }
        }
        Ok(Some(Event::Region(rect)))
    }
}

/// The client messages (RFC 6143, § 7.5).
pub mod client {
    use super::{ANNOUNCED, PixelFormat};
    use crate::framebuffer::Rect;

    /// `SetPixelFormat` with [`PixelFormat::CLIENT`].
    pub fn set_pixel_format() -> [u8; 20] {
        let mut out = [0u8; 20];
        out[4..].copy_from_slice(&PixelFormat::CLIENT.encode());
        out
    }

    /// `SetEncodings` with [`ANNOUNCED`].
    pub fn set_encodings() -> Vec<u8> {
        set_encodings_of(&ANNOUNCED)
    }

    /// `SetEncodings` with `list`, a subset of [`ANNOUNCED`] (checked by
    /// the caller).
    pub fn set_encodings_of(list: &[i32]) -> Vec<u8> {
        let mut out = vec![2, 0];
        out.extend_from_slice(&u16::try_from(list.len()).unwrap_or(u16::MAX).to_be_bytes());
        for e in list.iter().take(usize::from(u16::MAX)) {
            out.extend_from_slice(&e.to_be_bytes());
        }
        out
    }

    /// `FramebufferUpdateRequest`.
    pub fn update_request(incremental: bool, rect: &Rect) -> [u8; 10] {
        let mut out = [3, u8::from(incremental), 0, 0, 0, 0, 0, 0, 0, 0];
        out[2..4].copy_from_slice(&rect.x.to_be_bytes());
        out[4..6].copy_from_slice(&rect.y.to_be_bytes());
        out[6..8].copy_from_slice(&rect.width.to_be_bytes());
        out[8..10].copy_from_slice(&rect.height.to_be_bytes());
        out
    }

    /// `KeyEvent` (`key` is an X keysym).
    pub fn key(down: bool, key: u32) -> [u8; 8] {
        let mut out = [4, u8::from(down), 0, 0, 0, 0, 0, 0];
        out[4..].copy_from_slice(&key.to_be_bytes());
        out
    }

    /// `PointerEvent` (`buttons`: bit 0 left … bit 7).
    pub fn pointer(buttons: u8, x: u16, y: u16) -> [u8; 6] {
        let [x0, x1] = x.to_be_bytes();
        let [y0, y1] = y.to_be_bytes();
        [5, buttons, x0, x1, y0, y1]
    }

    /// `ClientCutText` (Latin-1); `None` above the bound.
    pub fn cut_text(text: &[u8]) -> Option<Vec<u8>> {
        if text.len() > super::MAX_CUT_TEXT {
            return None;
        }
        let len = u32::try_from(text.len()).ok()?;
        let mut out = vec![6, 0, 0, 0];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(text);
        Some(out)
    }
}

#[cfg(test)]
mod tests;
