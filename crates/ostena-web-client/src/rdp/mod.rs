//! The RDP screen of a browser session when the target paints with bitmaps
//! (the tile fallback, ADR-0019 section 5): the agent relays each bitmap
//! update as the target sent it (`GraphicsKind::Bitmap`), decoded here
//! into an RGBA image the portal draws on its canvas.
//!
//! Written for this client, with no RDP library: the decoders stay small,
//! bounded and free of the cryptography the RDP libraries carry.

pub mod egfx;
pub mod rle;

use rle::RleError;

/// `BITMAP_COMPRESSION`: the data is interleaved RLE.
const COMPRESSED: u16 = 0x0001;
/// `NO_BITMAP_COMPRESSION_HDR`: no `TS_CD_HEADER` before the data.
const NO_HEADER: u16 = 0x0400;
/// `UPDATETYPE_BITMAP`.
const UPDATE_BITMAP: u16 = 0x0001;

/// Why an update was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitmapError {
    /// Truncated or inconsistent structure.
    Malformed,
    /// A rectangle out of the screen.
    OutOfScreen,
    /// The RLE stream.
    Rle(RleError),
}

impl From<RleError> for BitmapError {
    fn from(e: RleError) -> Self {
        Self::Rle(e)
    }
}

/// A rectangle of the screen that changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dirty {
    /// Left column.
    pub x: u16,
    /// Top row.
    pub y: u16,
    /// Width.
    pub width: u16,
    /// Height.
    pub height: u16,
}

/// The image of the remote desktop, RGBA, top-down.
#[derive(Debug, Clone)]
pub struct Screen {
    width: u16,
    height: u16,
    rgba: Vec<u8>,
    /// What changed since [`Screen::take_changed`].
    changed: Option<Dirty>,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn u16(&mut self) -> Result<u16, BitmapError> {
        let b = self
            .data
            .get(self.pos..self.pos + 2)
            .ok_or(BitmapError::Malformed)?;
        self.pos += 2;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], BitmapError> {
        let b = self
            .data
            .get(self.pos..self.pos + n)
            .ok_or(BitmapError::Malformed)?;
        self.pos += n;
        Ok(b)
    }
}

/// An RGBA pixel from a value of `bpp` bits.
fn rgba(v: u32, bpp: u16) -> [u8; 4] {
    let expand5 = |c: u32| u8::try_from((c << 3) | (c >> 2)).unwrap_or(0);
    match bpp {
        15 => [
            expand5((v >> 10) & 0x1F),
            expand5((v >> 5) & 0x1F),
            expand5(v & 0x1F),
            255,
        ],
        16 => {
            let g = (v >> 5) & 0x3F;
            [
                expand5((v >> 11) & 0x1F),
                u8::try_from((g << 2) | (g >> 4)).unwrap_or(0),
                expand5(v & 0x1F),
                255,
            ]
        }
        _ => {
            let [b, g, r, _] = v.to_le_bytes();
            [r, g, b, 255]
        }
    }
}

impl Dirty {
    /// The smallest rectangle that holds both.
    fn union(self, other: Self) -> Self {
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        let right = (self.x + self.width).max(other.x + other.width);
        let bottom = (self.y + self.height).max(other.y + other.height);
        Self {
            x,
            y,
            width: right - x,
            height: bottom - y,
        }
    }
}

impl Screen {
    /// A black screen of `width` × `height`.
    pub fn new(width: u16, height: u16) -> Self {
        Self {
            width,
            height,
            rgba: vec![0; usize::from(width) * usize::from(height) * 4],
            changed: None,
        }
    }

    /// The smallest rectangle that holds everything painted since the last
    /// call: the portal draws it, not the whole screen (docs/bancs.md).
    pub fn take_changed(&mut self) -> Option<Dirty> {
        self.changed.take()
    }

    /// The RGBA pixels of a rectangle, top-down.
    ///
    /// # Errors
    ///
    /// [`BitmapError::OutOfScreen`].
    pub fn region(&self, rect: Dirty) -> Result<Vec<u8>, BitmapError> {
        let (x, y) = (usize::from(rect.x), usize::from(rect.y));
        let (width, height) = (usize::from(rect.width), usize::from(rect.height));
        let stride = usize::from(self.width);
        if x + width > stride || y + height > usize::from(self.height) {
            return Err(BitmapError::OutOfScreen);
        }
        let mut out = Vec::with_capacity(width * height * 4);
        for row in y..y + height {
            let start = (row * stride + x) * 4;
            out.extend_from_slice(&self.rgba[start..start + width * 4]);
        }
        Ok(out)
    }

    /// Width in pixels.
    pub fn width(&self) -> u16 {
        self.width
    }

    /// Height in pixels.
    pub fn height(&self) -> u16 {
        self.height
    }

    /// The RGBA pixel at `(x, y)`.
    pub fn pixel(&self, x: u16, y: u16) -> [u8; 4] {
        let i = (usize::from(y) * usize::from(self.width) + usize::from(x)) * 4;
        self.rgba
            .get(i..i + 4)
            .and_then(|p| p.try_into().ok())
            .unwrap_or([0; 4])
    }

    /// Applies one bitmap update (`TS_UPDATE_BITMAP_DATA`); returns the
    /// rectangles that changed.
    ///
    /// # Errors
    ///
    /// [`BitmapError`]: the update is dropped as a whole and the session
    /// closed by the caller (the agent validated it already).
    pub fn apply_update(&mut self, update: &[u8]) -> Result<Vec<Dirty>, BitmapError> {
        let mut cur = Cursor {
            data: update,
            pos: 0,
        };
        if cur.u16()? != UPDATE_BITMAP {
            return Err(BitmapError::Malformed);
        }
        let count = cur.u16()?;
        let mut dirty = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let (left, top, right, bottom) = (cur.u16()?, cur.u16()?, cur.u16()?, cur.u16()?);
            let (width, height, bpp, flags) = (cur.u16()?, cur.u16()?, cur.u16()?, cur.u16()?);
            let length = usize::from(cur.u16()?);
            let mut data = cur.bytes(length)?;
            if right < left || bottom < top || right >= self.width || bottom >= self.height {
                return Err(BitmapError::OutOfScreen);
            }
            let (rect_w, rect_h) = (right - left + 1, bottom - top + 1);
            // As the agent: the bitmap covers the rectangle, its rows padded
            // to four pixels at most, and never exceeds the screen (the
            // decoded pixels are allocated before the stream is read).
            if width < rect_w
                || height < rect_h
                || width > self.width.saturating_add(3)
                || height > self.height
            {
                return Err(BitmapError::Malformed);
            }
            let (cols, rows) = (usize::from(width), usize::from(height));
            let pixels = if flags & COMPRESSED != 0 {
                if flags & NO_HEADER == 0 {
                    // TS_CD_HEADER: first row size (0), body size, scan
                    // width, uncompressed size.
                    data = data.get(8..).ok_or(BitmapError::Malformed)?;
                }
                rle::decode(data, cols, rows, bpp)?
            } else {
                raw(data, cols, rows, bpp)?
            };
            for y in 0..usize::from(rect_h) {
                // Bottom-up rows.
                let src_row = rows - 1 - y;
                for x in 0..usize::from(rect_w) {
                    let v = pixels[src_row * cols + x];
                    let i =
                        ((usize::from(top) + y) * usize::from(self.width) + usize::from(left) + x)
                            * 4;
                    self.rgba[i..i + 4].copy_from_slice(&rgba(v, bpp));
                }
            }
            let rect = Dirty {
                x: left,
                y: top,
                width: rect_w,
                height: rect_h,
            };
            self.changed = Some(self.changed.map_or(rect, |c| c.union(rect)));
            dirty.push(rect);
        }
        if cur.pos != update.len() {
            return Err(BitmapError::Malformed);
        }
        Ok(dirty)
    }
}

/// An uncompressed bitmap: bottom-up rows, each padded to four bytes.
fn raw(data: &[u8], cols: usize, rows: usize, bpp: u16) -> Result<Vec<u32>, BitmapError> {
    let bytes = rle::bytes_per_pixel(bpp)?;
    let stride = (cols * bytes).div_ceil(4) * 4;
    if data.len() < stride * rows {
        return Err(BitmapError::Malformed);
    }
    let mut out = Vec::with_capacity(cols * rows);
    for row in 0..rows {
        for col in 0..cols {
            let at = row * stride + col * bytes;
            let mut v = 0u32;
            for (i, b) in data[at..at + bytes].iter().enumerate() {
                v |= u32::from(*b) << (8 * i);
            }
            out.push(v);
        }
    }
    Ok(out)
}

/// Entry point of the `web_rdp_bitmap` fuzz target: arbitrary bytes as a
/// bitmap update and as an RLE stream; must never panic.
pub fn fuzz(data: &[u8]) {
    let _ = Screen::new(64, 64).apply_update(data);
    for bpp in [15, 16, 24, 32] {
        let _ = rle::decode(data, 16, 8, bpp);
    }
}

#[cfg(test)]
mod tests;
