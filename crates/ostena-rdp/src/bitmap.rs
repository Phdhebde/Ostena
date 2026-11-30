//! Bitmap updates of the target without graphics pipeline ([MS-RDPBCGR]
//! 2.2.9.1.2.1.2, fast-path): a target where EGFX is disabled, or before
//! it opens, paints with bitmaps, raw or in interleaved RLE. For a browser
//! session the agent reassembles the fragments, validates each rectangle
//! and relays the update as it is (`GraphicsKind::Bitmap`); the browser
//! decodes it in WebAssembly (the tile fallback, REG-RDP-02).
//!
//! Validation: no bulk compression (never negotiated), at most
//! [`MAX_UPDATE`] bytes, rectangles inside the desktop, bitmap sizes
//! consistent with their rectangle, 15, 16, 24 or 32 bits per pixel.
//! Other fast-path updates (pointer, palette, orders, surface commands)
//! are not relayed.

use ironrdp_core::{ReadCursor, decode, decode_cursor};
use ironrdp_pdu::bitmap::BitmapUpdateData;
use ironrdp_pdu::fast_path::{FastPathHeader, FastPathUpdatePdu, Fragmentation, UpdateCode};

use crate::error::RdpError;

/// Largest bitmap update after reassembly.
pub const MAX_UPDATE: usize = 4 * 1024 * 1024;

fn refused(m: impl std::fmt::Display) -> RdpError {
    RdpError::Graphics(format!("mise à jour bitmap : {m}"))
}

/// The bitmap updates of one session.
#[derive(Debug)]
pub struct Bitmaps {
    width: u16,
    height: u16,
    pending: Option<Vec<u8>>,
}

impl Bitmaps {
    /// For a desktop of `width` × `height`.
    pub fn new(width: u16, height: u16) -> Self {
        Self {
            width,
            height,
            pending: None,
        }
    }

    /// Follows a new desktop size (reactivation).
    pub fn resize(&mut self, width: u16, height: u16) {
        self.width = width;
        self.height = height;
    }

    /// Handles one fast-path output frame; the complete, validated bitmap
    /// updates (`TS_UPDATE_BITMAP_DATA`) go to `out`.
    ///
    /// # Errors
    ///
    /// [`RdpError::Graphics`] for a malformed frame, compressed data,
    /// fragments out of order, an update too large or a rectangle out of
    /// the desktop: the session ends.
    pub fn feed(&mut self, frame: &[u8], out: &mut Vec<Vec<u8>>) -> Result<(), RdpError> {
        let mut cursor = ReadCursor::new(frame);
        let _: FastPathHeader = decode_cursor(&mut cursor).map_err(refused)?;
        while !cursor.is_empty() {
            let update: FastPathUpdatePdu<'_> = decode_cursor(&mut cursor).map_err(refused)?;
            if update.compression_flags.is_some() {
                return Err(refused("compression non négociée"));
            }
            if update.update_code != UpdateCode::Bitmap {
                if self.pending.is_some() && update.fragmentation != Fragmentation::Single {
                    return Err(refused("fragments entrelacés"));
                }
                continue;
            }
            let complete = match (update.fragmentation, self.pending.take()) {
                (Fragmentation::Single, None) => Some(update.data.to_vec()),
                (Fragmentation::First, None) => {
                    self.pending = Some(update.data.to_vec());
                    None
                }
                (Fragmentation::Next, Some(mut data)) => {
                    data.extend_from_slice(update.data);
                    self.pending = Some(data);
                    None
                }
                (Fragmentation::Last, Some(mut data)) => {
                    data.extend_from_slice(update.data);
                    Some(data)
                }
                _ => return Err(refused("fragments hors séquence")),
            };
            if self.pending.as_ref().is_some_and(|p| p.len() > MAX_UPDATE) {
                return Err(refused("trop longue"));
            }
            if let Some(data) = complete {
                if data.len() > MAX_UPDATE {
                    return Err(refused("trop longue"));
                }
                self.validate(&data)?;
                out.push(data);
            }
        }
        Ok(())
    }

    fn validate(&self, data: &[u8]) -> Result<(), RdpError> {
        let update: BitmapUpdateData<'_> = decode(data).map_err(refused)?;
        for b in &update.rectangles {
            let r = &b.rectangle;
            if r.left > r.right
                || r.top > r.bottom
                || r.right >= self.width
                || r.bottom >= self.height
            {
                return Err(refused("rectangle hors du bureau"));
            }
            if !matches!(b.bits_per_pixel, 15 | 16 | 24 | 32) {
                return Err(refused("profondeur de couleur"));
            }
            let (w, h) = (r.right - r.left + 1, r.bottom - r.top + 1);
            if b.width < w || b.height < h || b.width == 0 || b.height == 0 {
                return Err(refused("taille incohérente avec le rectangle"));
            }
            // A bitmap is never larger than the desktop plus the padding to
            // a multiple of four pixels.
            if b.width > self.width.saturating_add(3) || b.height > self.height {
                return Err(refused("bitmap plus grand que le bureau"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_core::encode_vec;
    use ironrdp_pdu::bitmap::{BitmapData, Compression};
    use ironrdp_pdu::fast_path::EncryptionFlags;
    use ironrdp_pdu::geometry::InclusiveRectangle;

    use super::*;

    pub(crate) fn update(left: u16, top: u16, width: u16, height: u16, data: &[u8]) -> Vec<u8> {
        encode_vec(&BitmapUpdateData {
            rectangles: vec![BitmapData {
                rectangle: InclusiveRectangle {
                    left,
                    top,
                    right: left + width - 1,
                    bottom: top + height - 1,
                },
                width,
                height,
                bits_per_pixel: 16,
                compression_flags: Compression::empty(),
                compressed_data_header: None,
                bitmap_data: data,
            }],
        })
        .unwrap()
    }

    fn frame(parts: &[(Fragmentation, UpdateCode, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (fragmentation, code, data) in parts {
            body.extend_from_slice(
                &encode_vec(&FastPathUpdatePdu {
                    fragmentation: *fragmentation,
                    update_code: *code,
                    compression_flags: None,
                    compression_type: None,
                    data,
                })
                .unwrap(),
            );
        }
        let mut out =
            encode_vec(&FastPathHeader::new(EncryptionFlags::empty(), body.len())).unwrap();
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn updates_are_reassembled_and_validated() {
        let mut b = Bitmaps::new(64, 32);
        let one = update(
            0,
            0,
            4,
            1,
            &[0x1F, 0x00, 0xE0, 0x07, 0x00, 0xF8, 0xFF, 0xFF],
        );
        let mut out = Vec::new();
        b.feed(
            &frame(&[(Fragmentation::Single, UpdateCode::Bitmap, &one)]),
            &mut out,
        )
        .unwrap();
        assert_eq!(out, std::slice::from_ref(&one));
        // In two fragments, a pointer update between frames.
        let (a, c) = one.split_at(5);
        out.clear();
        b.feed(
            &frame(&[(Fragmentation::First, UpdateCode::Bitmap, a)]),
            &mut out,
        )
        .unwrap();
        assert_eq!(out, Vec::<Vec<u8>>::new());
        b.feed(
            &frame(&[(Fragmentation::Last, UpdateCode::Bitmap, c)]),
            &mut out,
        )
        .unwrap();
        assert_eq!(out, [one]);
        b.feed(
            &frame(&[(Fragmentation::Single, UpdateCode::PositionPointer, &[0; 4])]),
            &mut out,
        )
        .unwrap();
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn bad_updates_are_refused() {
        let mut out = Vec::new();
        let outside = update(62, 0, 4, 1, &[0; 8]);
        assert!(
            Bitmaps::new(64, 32)
                .feed(
                    &frame(&[(Fragmentation::Single, UpdateCode::Bitmap, &outside)]),
                    &mut out
                )
                .is_err()
        );
        let one = update(0, 0, 4, 1, &[0; 8]);
        assert!(
            Bitmaps::new(64, 32)
                .feed(
                    &frame(&[(Fragmentation::Last, UpdateCode::Bitmap, &one)]),
                    &mut out
                )
                .is_err()
        );
        assert!(
            Bitmaps::new(64, 32)
                .feed(&[0x00, 0x05, 0xff], &mut out)
                .is_err()
        );
    }
}
