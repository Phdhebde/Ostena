//! The framebuffer of a session: the screen of the target as the client
//! decoded it, `0x00RRGGBB` per pixel, within fixed bounds.

use crate::RfbError;

/// Bounds of the screen of a target, checked before any allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest width or height, in pixels.
    pub max_side: u16,
    /// Largest number of pixels (width × height).
    pub max_pixels: u32,
}

impl Default for Limits {
    /// 8 192 pixels per side, 16 Mi pixels (64 Mio): a 4096 × 4096
    /// screen, or two 4K screens side by side.
    fn default() -> Self {
        Self {
            max_side: 8192,
            max_pixels: 16 * 1024 * 1024,
        }
    }
}

impl Limits {
    /// Checks a screen size.
    ///
    /// # Errors
    ///
    /// [`RfbError::Bounds`] if a side is zero or above the bounds.
    pub fn check(&self, width: u16, height: u16) -> Result<(), RfbError> {
        if width == 0
            || height == 0
            || width > self.max_side
            || height > self.max_side
            || u32::from(width) * u32::from(height) > self.max_pixels
        {
            return Err(RfbError::Bounds(format!("{width}×{height}")));
        }
        Ok(())
    }
}

/// A rectangle of the screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rect {
    /// Left edge.
    pub x: u16,
    /// Top edge.
    pub y: u16,
    /// Width.
    pub width: u16,
    /// Height.
    pub height: u16,
}

impl Rect {
    /// Number of pixels.
    pub fn area(&self) -> usize {
        usize::from(self.width) * usize::from(self.height)
    }
}

/// The decoded screen.
#[derive(Clone, PartialEq, Eq)]
pub struct Framebuffer {
    width: u16,
    height: u16,
    pixels: Vec<u32>,
}

impl std::fmt::Debug for Framebuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Framebuffer")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

impl Framebuffer {
    /// A black screen of `width` × `height`, within `limits`.
    ///
    /// # Errors
    ///
    /// [`RfbError::Bounds`] above the bounds.
    pub fn new(width: u16, height: u16, limits: &Limits) -> Result<Self, RfbError> {
        limits.check(width, height)?;
        Ok(Self {
            width,
            height,
            pixels: vec![0; usize::from(width) * usize::from(height)],
        })
    }

    /// Width.
    pub fn width(&self) -> u16 {
        self.width
    }

    /// Height.
    pub fn height(&self) -> u16 {
        self.height
    }

    /// Every pixel, row after row.
    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    /// One pixel (black outside the screen).
    pub fn pixel(&self, x: u16, y: u16) -> u32 {
        if x >= self.width || y >= self.height {
            return 0;
        }
        self.pixels[usize::from(y) * usize::from(self.width) + usize::from(x)]
    }

    /// Changes the size: the screen becomes black.
    ///
    /// # Errors
    ///
    /// [`RfbError::Bounds`] above the bounds.
    pub fn resize(&mut self, width: u16, height: u16, limits: &Limits) -> Result<(), RfbError> {
        limits.check(width, height)?;
        self.width = width;
        self.height = height;
        self.pixels.clear();
        self.pixels
            .shrink_to(usize::from(width) * usize::from(height));
        self.pixels
            .resize(usize::from(width) * usize::from(height), 0);
        Ok(())
    }

    /// Whether `rect` lies within the screen.
    pub fn contains(&self, rect: &Rect) -> bool {
        u32::from(rect.x) + u32::from(rect.width) <= u32::from(self.width)
            && u32::from(rect.y) + u32::from(rect.height) <= u32::from(self.height)
    }

    fn check(&self, rect: Rect) -> Result<(), RfbError> {
        if self.contains(&rect) {
            Ok(())
        } else {
            Err(RfbError::protocol(format!(
                "rectangle {}×{} en ({}, {}) hors de l'écran {}×{}",
                rect.width, rect.height, rect.x, rect.y, self.width, self.height
            )))
        }
    }

    /// The pixels of one row of `rect`.
    fn row_mut(&mut self, rect: Rect, row: u16) -> &mut [u32] {
        let start = (usize::from(rect.y) + usize::from(row)) * usize::from(self.width)
            + usize::from(rect.x);
        &mut self.pixels[start..start + usize::from(rect.width)]
    }

    /// Fills `rect` with one colour.
    ///
    /// # Errors
    ///
    /// [`RfbError::Protocol`] if `rect` leaves the screen.
    pub fn fill(&mut self, rect: &Rect, colour: u32) -> Result<(), RfbError> {
        self.check(*rect)?;
        for row in 0..rect.height {
            self.row_mut(*rect, row).fill(colour);
        }
        Ok(())
    }

    /// Writes `rect` from `pixels`, row after row (exactly its area).
    ///
    /// # Errors
    ///
    /// [`RfbError::Protocol`] if `rect` leaves the screen or `pixels` is
    /// not its area.
    pub fn put(&mut self, rect: &Rect, pixels: &[u32]) -> Result<(), RfbError> {
        self.check(*rect)?;
        if pixels.len() != rect.area() {
            return Err(RfbError::protocol("nombre de pixels du rectangle"));
        }
        if rect.width == 0 {
            return Ok(());
        }
        for (row, src) in (0..rect.height).zip(pixels.chunks_exact(usize::from(rect.width))) {
            self.row_mut(*rect, row).copy_from_slice(src);
        }
        Ok(())
    }

    /// Copies the rectangle of the size of `rect` at (`src_x`, `src_y`)
    /// to `rect` (CopyRect; the areas may overlap).
    ///
    /// # Errors
    ///
    /// [`RfbError::Protocol`] if either rectangle leaves the screen.
    pub fn copy(&mut self, rect: &Rect, src_x: u16, src_y: u16) -> Result<(), RfbError> {
        let source = Rect {
            x: src_x,
            y: src_y,
            ..*rect
        };
        self.check(*rect)?;
        self.check(source)?;
        let stride = usize::from(self.width);
        let width = usize::from(rect.width);
        let rows: Box<dyn Iterator<Item = usize>> = if rect.y > src_y {
            Box::new((0..usize::from(rect.height)).rev())
        } else {
            Box::new(0..usize::from(rect.height))
        };
        for row in rows {
            let from = (usize::from(src_y) + row) * stride + usize::from(src_x);
            let to = (usize::from(rect.y) + row) * stride + usize::from(rect.x);
            self.pixels.copy_within(from..from + width, to);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn rect(x: u16, y: u16, width: u16, height: u16) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn bounds() {
        let limits = Limits::default();
        assert!(Framebuffer::new(0, 10, &limits).is_err());
        assert!(Framebuffer::new(8193, 10, &limits).is_err());
        assert!(Framebuffer::new(8192, 8192, &limits).is_err());
        assert!(Framebuffer::new(4096, 4096, &limits).is_ok());
        let mut fb = Framebuffer::new(4, 4, &limits).unwrap();
        assert!(fb.fill(&rect(3, 3, 2, 1), 1).is_err());
        assert!(fb.fill(&rect(65535, 0, 2, 1), 1).is_err());
        assert!(fb.put(&rect(0, 0, 2, 2), &[0; 3]).is_err());
        assert!(fb.copy(&rect(0, 0, 2, 2), 3, 3).is_err());
        assert!(fb.resize(9000, 1, &limits).is_err());
        fb.resize(2, 3, &limits).unwrap();
        assert_eq!(fb.pixels().len(), 6);
    }

    #[test]
    fn copy_overlapping_down_and_right() {
        let limits = Limits::default();
        let mut fb = Framebuffer::new(4, 4, &limits).unwrap();
        let pixels: Vec<u32> = (0..16).collect();
        fb.put(&rect(0, 0, 4, 4), &pixels).unwrap();
        fb.copy(&rect(1, 1, 3, 3), 0, 0).unwrap();
        assert_eq!(
            fb.pixels(),
            &[0, 1, 2, 3, 4, 0, 1, 2, 8, 4, 5, 6, 12, 8, 9, 10]
        );
    }

    proptest! {
        /// CopyRect gives what a copy through a temporary buffer gives,
        /// whatever the overlap.
        #[test]
        fn copy_is_a_copy(
            w in 1u16..12, h in 1u16..12,
            rx in 0u16..12, ry in 0u16..12, rw in 0u16..12, rh in 0u16..12,
            sx in 0u16..12, sy in 0u16..12,
        ) {
            let limits = Limits::default();
            let mut fb = Framebuffer::new(w, h, &limits).unwrap();
            let all: Vec<u32> = (0..u32::from(w) * u32::from(h)).collect();
            fb.put(&rect(0, 0, w, h), &all).unwrap();
            let before = fb.clone();
            let r = rect(rx, ry, rw, rh);
            let ok = fb.copy(&r, sx, sy).is_ok();
            let source = rect(sx, sy, rw, rh);
            prop_assert_eq!(ok, before.contains(&r) && before.contains(&source));
            if ok {
                for row in 0..rh {
                    for col in 0..rw {
                        prop_assert_eq!(
                            fb.pixel(rx + col, ry + row),
                            before.pixel(sx + col, sy + row)
                        );
                    }
                }
            } else {
                prop_assert_eq!(&fb, &before);
            }
        }
    }
}
