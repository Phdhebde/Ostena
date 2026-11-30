//! Interleaved RLE of the RDP bitmaps ([MS-RDPBCGR] 2.2.9.1.1.3.1.2.4 and
//! its decompression pseudo-code, 3.1.9): orders of background, foreground,
//! foreground/background masks, colour runs, colour images, dithered runs,
//! white and black pixels, for 15, 16, 24 and 32 bits per pixel.
//!
//! The rows come bottom-up, as the target sends them; the first row
//! decoded has no row above it (black background, plain foreground), and
//! an order keeps the « first row » rule it started with even when it runs
//! past the end of the row (REG-RDP-02: 1-pixel lines).
//!
//! Every read and write is bounded: a malformed stream is refused, never
//! read or written out of its buffers.

/// Why a stream was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RleError {
    /// Truncated order or pixel.
    Truncated,
    /// An order code the specification does not define.
    UnknownOrder(u8),
    /// The orders write past the bitmap.
    Overflow,
    /// The stream ends before the bitmap is complete.
    Incomplete,
    /// A depth other than 15, 16, 24 or 32 bits per pixel.
    Depth,
}

const WHITE_32: u32 = 0x00FF_FFFF;

/// Bytes per pixel of a depth.
///
/// # Errors
///
/// [`RleError::Depth`] for a depth other than 15, 16, 24 or 32.
pub fn bytes_per_pixel(bpp: u16) -> Result<usize, RleError> {
    match bpp {
        15 | 16 => Ok(2),
        24 => Ok(3),
        32 => Ok(4),
        _ => Err(RleError::Depth),
    }
}

struct Reader<'a> {
    src: &'a [u8],
    pos: usize,
    bpp: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, RleError> {
        let b = *self.src.get(self.pos).ok_or(RleError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn u16(&mut self) -> Result<usize, RleError> {
        let lo = self.byte()?;
        let hi = self.byte()?;
        Ok(usize::from(u16::from_le_bytes([lo, hi])))
    }

    fn pixel(&mut self) -> Result<u32, RleError> {
        let mut v = 0u32;
        for i in 0..self.bpp {
            v |= u32::from(self.byte()?) << (8 * i);
        }
        Ok(v)
    }
}

struct Writer<'a> {
    dst: &'a mut [u32],
    pos: usize,
    row: usize,
}

impl Writer<'_> {
    fn put(&mut self, v: u32) -> Result<(), RleError> {
        let slot = self.dst.get_mut(self.pos).ok_or(RleError::Overflow)?;
        *slot = v;
        self.pos += 1;
        Ok(())
    }

    /// The pixel one row above the next one written.
    fn above(&self) -> u32 {
        self.pos
            .checked_sub(self.row)
            .and_then(|i| self.dst.get(i))
            .copied()
            .unwrap_or(0)
    }
}

/// Decodes `src` into `width` × `height` pixel values (bottom-up rows,
/// little-endian values of `bpp` bits).
///
/// # Errors
///
/// [`RleError`] for a malformed or incomplete stream.
pub fn decode(src: &[u8], width: usize, height: usize, bpp: u16) -> Result<Vec<u32>, RleError> {
    let bytes = bytes_per_pixel(bpp)?;
    let white = match bpp {
        15 => 0x7FFF,
        16 => 0xFFFF,
        _ => WHITE_32,
    };
    let total = width.checked_mul(height).ok_or(RleError::Overflow)?;
    let mut dst = vec![0u32; total];
    let mut r = Reader {
        src,
        pos: 0,
        bpp: bytes,
    };
    let mut w = Writer {
        dst: &mut dst,
        pos: 0,
        row: width,
    };
    let mut fg = white;
    let mut insert_fg = false;
    let mut first_line = true;
    while r.pos < src.len() {
        if first_line && w.pos >= width {
            first_line = false;
            insert_fg = false;
        }
        let header = r.byte()?;
        let (code, low) = order(header)?;
        let length = run_length(code, low, &mut r)?;
        if matches!(code, Order::Bg) {
            let mut n = length;
            if insert_fg && n > 0 {
                let v = if first_line { fg } else { w.above() ^ fg };
                w.put(v)?;
                n -= 1;
            }
            for _ in 0..n {
                let v = if first_line { 0 } else { w.above() };
                w.put(v)?;
            }
            insert_fg = true;
            continue;
        }
        insert_fg = false;
        match code {
            Order::Bg => {}
            Order::Fg | Order::SetFgFg => {
                if matches!(code, Order::SetFgFg) {
                    fg = r.pixel()?;
                }
                for _ in 0..length {
                    let v = if first_line { fg } else { w.above() ^ fg };
                    w.put(v)?;
                }
            }
            Order::Dithered => {
                let a = r.pixel()?;
                let b = r.pixel()?;
                for _ in 0..length {
                    w.put(a)?;
                    w.put(b)?;
                }
            }
            Order::Color => {
                let v = r.pixel()?;
                for _ in 0..length {
                    w.put(v)?;
                }
            }
            Order::FgBg | Order::SetFgFgBg => {
                if matches!(code, Order::SetFgFgBg) {
                    fg = r.pixel()?;
                }
                let mut left = length;
                while left > 0 {
                    let mask = r.byte()?;
                    let n = left.min(8);
                    masked(&mut w, mask, n, fg, first_line)?;
                    left -= n;
                }
            }
            Order::Image => {
                for _ in 0..length {
                    let v = r.pixel()?;
                    w.put(v)?;
                }
            }
            Order::Special(mask) => masked(&mut w, mask, 8, fg, first_line)?,
            Order::White => w.put(white)?,
            Order::Black => w.put(0)?,
        }
    }
    if w.pos != total {
        return Err(RleError::Incomplete);
    }
    Ok(dst)
}

fn masked(
    w: &mut Writer<'_>,
    mask: u8,
    n: usize,
    fg: u32,
    first_line: bool,
) -> Result<(), RleError> {
    for bit in 0..n {
        let set = mask >> bit & 1 == 1;
        let above = if first_line { 0 } else { w.above() };
        w.put(if set { above ^ fg } else { above })?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum Order {
    Bg,
    Fg,
    FgBg,
    Color,
    Image,
    SetFgFg,
    SetFgFgBg,
    Dithered,
    Special(u8),
    White,
    Black,
}

/// The order of a header byte and its embedded length (`None` for the
/// mega-mega orders, whose length follows on two bytes).
fn order(header: u8) -> Result<(Order, Option<u8>), RleError> {
    Ok(match header {
        0xF0 => (Order::Bg, None),
        0xF1 => (Order::Fg, None),
        0xF2 => (Order::FgBg, None),
        0xF3 => (Order::Color, None),
        0xF4 => (Order::Image, None),
        0xF6 => (Order::SetFgFg, None),
        0xF7 => (Order::SetFgFgBg, None),
        0xF8 => (Order::Dithered, None),
        0xF9 => (Order::Special(0x03), Some(0)),
        0xFA => (Order::Special(0x05), Some(0)),
        0xFD => (Order::White, Some(0)),
        0xFE => (Order::Black, Some(0)),
        0xF5 | 0xFB | 0xFC | 0xFF => return Err(RleError::UnknownOrder(header)),
        _ => match header >> 4 {
            0xC => (Order::SetFgFg, Some(header & 0x0F)),
            0xD => (Order::SetFgFgBg, Some(header & 0x0F)),
            0xE => (Order::Dithered, Some(header & 0x0F)),
            _ => match header >> 5 {
                0 => (Order::Bg, Some(header & 0x1F)),
                1 => (Order::Fg, Some(header & 0x1F)),
                2 => (Order::FgBg, Some(header & 0x1F)),
                3 => (Order::Color, Some(header & 0x1F)),
                4 => (Order::Image, Some(header & 0x1F)),
                _ => return Err(RleError::UnknownOrder(header)),
            },
        },
    })
}

/// The run length of an order (in pixels; pairs of pixels for a dithered
/// run).
fn run_length(code: Order, low: Option<u8>, r: &mut Reader<'_>) -> Result<usize, RleError> {
    let Some(low) = low else {
        return r.u16();
    };
    let low = usize::from(low);
    Ok(match code {
        Order::Special(_) | Order::White | Order::Black => 1,
        // Masks: 8 pixels per unit, or the next byte plus one.
        Order::FgBg | Order::SetFgFgBg => {
            if low == 0 {
                usize::from(r.byte()?) + 1
            } else {
                low * 8
            }
        }
        // Lite orders: 4 bits, or the next byte plus 16.
        Order::SetFgFg | Order::Dithered => {
            if low == 0 {
                usize::from(r.byte()?) + 16
            } else {
                low
            }
        }
        // Regular orders: 5 bits, or the next byte plus 32.
        Order::Bg | Order::Fg | Order::Color | Order::Image => {
            if low == 0 {
                usize::from(r.byte()?) + 32
            } else {
                low
            }
        }
    })
}
