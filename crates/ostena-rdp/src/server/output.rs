//! The fast-path output of the target towards a native client (ADR-0028
//! section 4): each frame is checked, then relayed **as it is**, without
//! decoding any image.
//!
//! - bitmap updates: reassembled and validated by [`Bitmaps`] (no bulk
//!   compression, rectangles inside the desktop, sizes consistent), shown
//!   to the recording, and the frame relayed;
//! - pointer updates (hidden, default, position, colour, new, cached):
//!   decoded, cache index below the size the client announced;
//! - synchronize: relayed;
//! - drawing orders, palette, surface commands and large pointers are never
//!   negotiated with the target: a frame that carries one is dropped and
//!   counted, as a pointer update the client could not take.
//!
//! The frame keeps its header: both connections run in TLS without RDP
//! encryption, the fast-path header means the same on each side.

use ironrdp_core::{ReadCursor, decode_cursor};
use ironrdp_pdu::fast_path::{
    FastPathHeader, FastPathUpdate, FastPathUpdatePdu, Fragmentation, UpdateCode,
};
use ironrdp_pdu::pointer::PointerUpdateData;

use crate::bitmap::Bitmaps;
use crate::error::RdpError;

/// Pointer cache size the driver announces to the target (the default of
/// `ironrdp-connector`) and the native server to the client.
pub const POINTER_CACHE: u16 = 32;

/// What [`NativeOutput::check`] decided for one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Relay the frame as it is.
    Relay,
    /// Drop it (counted): an update the client could not take.
    Drop,
}

/// The checks of the fast-path output of one native session.
#[derive(Debug)]
pub struct NativeOutput {
    bitmaps: Bitmaps,
    pointer_cache: u16,
    dropped: u64,
}

fn refused(m: impl std::fmt::Display) -> RdpError {
    RdpError::Graphics(format!("sortie fast-path : {m}"))
}

impl NativeOutput {
    /// For a desktop of `width` × `height`, the client keeping
    /// `pointer_cache` pointers (bounded by [`POINTER_CACHE`]).
    pub fn new(width: u16, height: u16, pointer_cache: u16) -> Self {
        Self {
            bitmaps: Bitmaps::new(width, height),
            pointer_cache: pointer_cache.min(POINTER_CACHE),
            dropped: 0,
        }
    }

    /// Frames dropped so far.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Follows a new desktop size.
    pub fn resize(&mut self, width: u16, height: u16) {
        self.bitmaps.resize(width, height);
    }

    /// Checks one fast-path output frame of the target; the complete
    /// bitmap updates go to `bitmaps` (for the recording).
    ///
    /// # Errors
    ///
    /// [`RdpError::Graphics`] for a malformed frame or an invalid bitmap
    /// update: the session ends.
    pub fn check(&mut self, frame: &[u8], bitmaps: &mut Vec<Vec<u8>>) -> Result<Verdict, RdpError> {
        self.bitmaps.feed(frame, bitmaps)?;
        let mut cursor = ReadCursor::new(frame);
        let _: FastPathHeader = decode_cursor(&mut cursor).map_err(refused)?;
        let mut verdict = Verdict::Relay;
        while !cursor.is_empty() {
            let update: FastPathUpdatePdu<'_> = decode_cursor(&mut cursor).map_err(refused)?;
            if !self.relayable(&update)? {
                verdict = Verdict::Drop;
            }
        }
        if verdict == Verdict::Drop {
            self.dropped += 1;
        }
        Ok(verdict)
    }

    fn relayable(&self, update: &FastPathUpdatePdu<'_>) -> Result<bool, RdpError> {
        Ok(match update.update_code {
            UpdateCode::Bitmap | UpdateCode::Synchronize => true,
            UpdateCode::HiddenPointer
            | UpdateCode::DefaultPointer
            | UpdateCode::PositionPointer
            | UpdateCode::ColorPointer
            | UpdateCode::NewPointer
            | UpdateCode::CachedPointer => {
                if update.fragmentation != Fragmentation::Single {
                    return Ok(false);
                }
                let Ok(FastPathUpdate::Pointer(pointer)) =
                    FastPathUpdate::decode_with_code(update.data, update.update_code)
                else {
                    return Ok(false);
                };
                match pointer {
                    PointerUpdateData::SetHidden
                    | PointerUpdateData::SetDefault
                    | PointerUpdateData::SetPosition(_) => true,
                    PointerUpdateData::Color(c) => c.cache_index < self.pointer_cache,
                    PointerUpdateData::New(n) => n.color_pointer.cache_index < self.pointer_cache,
                    PointerUpdateData::Cached(c) => c.cache_index < self.pointer_cache,
                    PointerUpdateData::Large(_) => false,
                }
            }
            UpdateCode::Orders
            | UpdateCode::Palette
            | UpdateCode::SurfaceCommands
            | UpdateCode::LargePointer => false,
        })
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_core::encode_vec;
    use ironrdp_pdu::fast_path::{EncryptionFlags, FastPathHeader};

    use super::*;

    /// A fast-path frame of one update `code` carrying `data`.
    fn frame(code: UpdateCode, data: &[u8]) -> Vec<u8> {
        let update = FastPathUpdatePdu {
            fragmentation: Fragmentation::Single,
            update_code: code,
            compression_flags: None,
            compression_type: None,
            data,
        };
        let body = encode_vec(&update).unwrap();
        let mut out =
            encode_vec(&FastPathHeader::new(EncryptionFlags::empty(), body.len())).unwrap();
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn pointers_within_the_cache_are_relayed() {
        let mut out = NativeOutput::new(1024, 768, 25);
        let mut bitmaps = Vec::new();
        for code in [
            UpdateCode::HiddenPointer,
            UpdateCode::DefaultPointer,
            UpdateCode::Synchronize,
        ] {
            assert_eq!(
                out.check(&frame(code, &[]), &mut bitmaps).unwrap(),
                Verdict::Relay
            );
        }
        let position = [10u8, 0, 20, 0];
        assert_eq!(
            out.check(&frame(UpdateCode::PositionPointer, &position), &mut bitmaps)
                .unwrap(),
            Verdict::Relay
        );
        assert_eq!(
            out.check(
                &frame(UpdateCode::CachedPointer, &3u16.to_le_bytes()),
                &mut bitmaps
            )
            .unwrap(),
            Verdict::Relay
        );
        // The client keeps 25 pointers: index 30 is dropped, not fatal.
        assert_eq!(
            out.check(
                &frame(UpdateCode::CachedPointer, &30u16.to_le_bytes()),
                &mut bitmaps
            )
            .unwrap(),
            Verdict::Drop
        );
        assert_eq!(out.dropped(), 1);
        assert_eq!(bitmaps.len(), 0);
    }

    #[test]
    fn what_is_never_negotiated_is_dropped() {
        let mut out = NativeOutput::new(1024, 768, 25);
        let mut bitmaps = Vec::new();
        for code in [
            UpdateCode::Orders,
            UpdateCode::Palette,
            UpdateCode::SurfaceCommands,
        ] {
            assert_eq!(
                out.check(&frame(code, &[0; 4]), &mut bitmaps).unwrap(),
                Verdict::Drop
            );
        }
        assert_eq!(out.dropped(), 3);
    }

    #[test]
    fn a_malformed_frame_ends_the_session() {
        let mut out = NativeOutput::new(1024, 768, 25);
        assert!(out.check(&[0x00, 0x05, 0x01], &mut Vec::new()).is_err());
    }
}
