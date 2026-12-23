//! The surfaces of the graphics pipeline when the target paints with tiles
//! (the tile fallback, ADR-0019 section 5): a target without H.264 (no
//! encoder, or AVC disabled) paints with `ClearCodec`, `Planar`, `RemoteFX`
//! progressive (`WireToSurface2`), uncompressed pixels, solid fills, copies between surfaces and its cache of surfaces
//! ([MS-RDPEGFX] 2.2.2). The agent validated and relayed each PDU as the
//! target sent it; this module keeps an RGBA image of each surface and the
//! cache slots, and tells the portal which rectangles of the output
//! changed. H.264 stays with `WebCodecs` in the portal, which writes the
//! decoded pictures back here ([`Graphics::blit`]) so that a later copy or
//! cache entry reads them.
//!
//! The codecs come from `ironrdp-graphics` (`ClearCodec`, RDP6 planar,
//! alpha, `RemoteFX` progressive); `RemoteFX` (`CAVIDEO`) is counted and
//! skipped ([`Graphics::skipped`]).
//!
//! **Bounds**, before any allocation: at most [`MAX_SURFACES`] surfaces of
//! at most [`MAX_SIDE`] pixels a side and [`MAX_SURFACE_BYTES`] in all;
//! cache slots 1 to [`CACHE_SLOTS`] (the small cache the agent announces)
//! holding [`MAX_CACHE_BYTES`] in all; surfaces painted with `RemoteFX`
//! progressive of at most [`MAX_PROGRESSIVE_TILES`] tiles in all; every rectangle and point inside its
//! surface; every PDU consuming exactly its header length. A refusal is an
//! error: the portal closes the session.

use ironrdp_graphics::alpha::{self, AlphaRun};
use ironrdp_graphics::clearcodec::ClearCodecDecoder;
use ironrdp_graphics::progressive::{ProgressiveDecoder, TILE_DIM};
use ironrdp_graphics::rdp6::BitmapStreamDecoder;

/// Surfaces at once, at most (as the agent).
pub const MAX_SURFACES: usize = 16;

/// Largest side of a surface or of the output, in pixels (as the agent).
pub const MAX_SIDE: u16 = 8192;

/// RGBA bytes of all the surfaces together: four 4K outputs.
pub const MAX_SURFACE_BYTES: usize = 4 * 3840 * 2160 * 4;

/// Cache slots of a client with the small cache ([MS-RDPEGFX] 2.2.3).
pub const CACHE_SLOTS: u16 = 4096;

/// RGBA bytes of the cache, at most: the 16 MiB of the small cache.
pub const MAX_CACHE_BYTES: usize = 16 * 1024 * 1024;

/// 64 × 64 tiles of the surfaces painted with `RemoteFX` progressive, at
/// most: the coefficients of a tile are kept for its refinements, about
/// 37 KiB once it is painted. Four 4K outputs.
pub const MAX_PROGRESSIVE_TILES: usize = 4 * 60 * 34;

/// Changed rectangles kept before they are merged, per surface.
pub const MAX_DIRTY: usize = 64;

const HEADER: usize = 8;

const WIRE_TO_SURFACE_1: u16 = 0x0001;
const WIRE_TO_SURFACE_2: u16 = 0x0002;
const DELETE_ENCODING_CONTEXT: u16 = 0x0003;
const SOLID_FILL: u16 = 0x0004;
const SURFACE_TO_SURFACE: u16 = 0x0005;
const SURFACE_TO_CACHE: u16 = 0x0006;
const CACHE_TO_SURFACE: u16 = 0x0007;
const EVICT_CACHE_ENTRY: u16 = 0x0008;
const CREATE_SURFACE: u16 = 0x0009;
const DELETE_SURFACE: u16 = 0x000A;
const START_FRAME: u16 = 0x000B;
const END_FRAME: u16 = 0x000C;
const RESET_GRAPHICS: u16 = 0x000E;
const MAP_SURFACE_TO_OUTPUT: u16 = 0x000F;
const CACHE_IMPORT_REPLY: u16 = 0x0011;
const CAPS_CONFIRM: u16 = 0x0013;
const MAP_SURFACE_TO_WINDOW: u16 = 0x0015;
const MAP_SURFACE_TO_SCALED_OUTPUT: u16 = 0x0017;
const MAP_SURFACE_TO_SCALED_WINDOW: u16 = 0x0018;

/// `RDPGFX_CODECID_*`.
const CODEC_UNCOMPRESSED: u16 = 0x0000;
const CODEC_CAVIDEO: u16 = 0x0003;
const CODEC_CAPROGRESSIVE: u16 = 0x0009;
const CODEC_CLEARCODEC: u16 = 0x0008;
const CODEC_PLANAR: u16 = 0x000A;
const CODEC_AVC420: u16 = 0x000B;
const CODEC_ALPHA: u16 = 0x000C;
const CODEC_AVC444: u16 = 0x000E;
const CODEC_AVC444V2: u16 = 0x000F;

/// `PIXEL_FORMAT_XRGB_8888` and `PIXEL_FORMAT_ARGB_8888`.
const XRGB: u8 = 0x20;
const ARGB: u8 = 0x21;

/// Why a PDU was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgfxError {
    /// Truncated or inconsistent structure, or an unknown command.
    Malformed,
    /// A surface that does not exist.
    UnknownSurface,
    /// A surface created twice.
    SurfaceExists,
    /// More than [`MAX_SURFACES`] surfaces or [`MAX_SURFACE_BYTES`].
    TooManySurfaces,
    /// A side of 0 or over [`MAX_SIDE`].
    Size,
    /// A rectangle or a point out of its surface.
    OutOfSurface,
    /// A cache slot out of 1 to [`CACHE_SLOTS`], or empty when read.
    CacheSlot,
    /// The cache over [`MAX_CACHE_BYTES`].
    CacheFull,
    /// A pixel format or a codec this client does not take.
    Unsupported,
    /// The bitmap of a codec did not decode.
    Codec(&'static str),
}

/// A rectangle of a surface mapped to the output that changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Changed {
    /// The surface.
    pub surface: u16,
    /// Left column, in the surface.
    pub x: u16,
    /// Top row, in the surface.
    pub y: u16,
    /// Width.
    pub width: u16,
    /// Height.
    pub height: u16,
    /// Where the surface starts in the output.
    pub origin: (u16, u16),
}

/// A rectangle, right and bottom excluded, already inside its surface.
#[derive(Debug, Clone, Copy)]
struct Rect {
    x: u16,
    y: u16,
    w: u16,
    h: u16,
}

struct Surface {
    id: u16,
    width: u16,
    height: u16,
    rgba: Vec<u8>,
    origin: Option<(u16, u16)>,
    dirty: Vec<Rect>,
    /// Painted with `RemoteFX` progressive: its tiles are kept.
    progressive: bool,
}

impl Surface {
    /// `(left, top, right, bottom)`, right and bottom excluded, inside.
    fn rect(&self, left: u16, top: u16, right: u16, bottom: u16) -> Result<Rect, EgfxError> {
        if left > right || top > bottom || right > self.width || bottom > self.height {
            return Err(EgfxError::OutOfSurface);
        }
        Ok(Rect {
            x: left,
            y: top,
            w: right - left,
            h: bottom - top,
        })
    }

    /// A `w` × `h` rectangle at a destination point, inside.
    fn at(&self, x: u16, y: u16, w: u16, h: u16) -> Result<Rect, EgfxError> {
        let right = x.checked_add(w).ok_or(EgfxError::OutOfSurface)?;
        let bottom = y.checked_add(h).ok_or(EgfxError::OutOfSurface)?;
        self.rect(x, y, right, bottom)
    }

    /// 64 × 64 tiles covering the surface.
    fn tiles(&self) -> usize {
        usize::from(self.width.div_ceil(TILE_DIM)) * usize::from(self.height.div_ceil(TILE_DIM))
    }

    fn changed(&mut self, r: Rect) {
        if r.w == 0 || r.h == 0 || self.origin.is_none() {
            return;
        }
        if self.dirty.len() >= MAX_DIRTY {
            let mut all = r;
            for d in self.dirty.drain(..) {
                all = union(all, d);
            }
            self.dirty.push(all);
        } else {
            self.dirty.push(r);
        }
    }

    /// The RGBA pixels of `r`, row after row.
    fn read(&self, r: Rect) -> Vec<u8> {
        let stride = usize::from(self.width) * 4;
        let row = usize::from(r.w) * 4;
        let mut out = Vec::with_capacity(row * usize::from(r.h));
        for y in 0..usize::from(r.h) {
            let at = (usize::from(r.y) + y) * stride + usize::from(r.x) * 4;
            out.extend_from_slice(&self.rgba[at..at + row]);
        }
        out
    }

    /// Writes `pixels` (RGBA, `r.w` × `r.h`) at `r`.
    fn write(&mut self, r: Rect, pixels: &[u8]) {
        let stride = usize::from(self.width) * 4;
        let row = usize::from(r.w) * 4;
        for (y, src) in pixels
            .chunks_exact(row.max(1))
            .take(usize::from(r.h))
            .enumerate()
        {
            let at = (usize::from(r.y) + y) * stride + usize::from(r.x) * 4;
            self.rgba[at..at + row].copy_from_slice(src);
        }
        self.changed(r);
    }
}

fn union(a: Rect, b: Rect) -> Rect {
    let (x, y) = (a.x.min(b.x), a.y.min(b.y));
    let right = (u32::from(a.x) + u32::from(a.w)).max(u32::from(b.x) + u32::from(b.w));
    let bottom = (u32::from(a.y) + u32::from(a.h)).max(u32::from(b.y) + u32::from(b.h));
    Rect {
        x,
        y,
        w: u16::try_from(right - u32::from(x)).unwrap_or(u16::MAX),
        h: u16::try_from(bottom - u32::from(y)).unwrap_or(u16::MAX),
    }
}

struct Slot {
    width: u16,
    height: u16,
    rgba: Vec<u8>,
}

/// The surfaces, the cache and the codecs of one session.
pub struct Graphics {
    surfaces: Vec<Surface>,
    surface_bytes: usize,
    cache: Vec<Option<Slot>>,
    cache_bytes: usize,
    output: (u16, u16),
    clear: ClearCodecDecoder,
    planar: BitmapStreamDecoder,
    progressive: ProgressiveDecoder,
    scratch: Vec<u8>,
    skipped: u32,
}

impl std::fmt::Debug for Graphics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Graphics")
            .field("surfaces", &self.surfaces.len())
            .field("surface_bytes", &self.surface_bytes)
            .field("cache_bytes", &self.cache_bytes)
            .field("output", &self.output)
            .field("skipped", &self.skipped)
            .finish_non_exhaustive()
    }
}

impl Default for Graphics {
    fn default() -> Self {
        Self::new()
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], EgfxError> {
        let end = self.pos.checked_add(n).ok_or(EgfxError::Malformed)?;
        let b = self.data.get(self.pos..end).ok_or(EgfxError::Malformed)?;
        self.pos = end;
        Ok(b)
    }

    fn u8(&mut self) -> Result<u8, EgfxError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, EgfxError> {
        let b = self.bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, EgfxError> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `(left, top, right, bottom)`.
    fn rect16(&mut self) -> Result<(u16, u16, u16, u16), EgfxError> {
        Ok((self.u16()?, self.u16()?, self.u16()?, self.u16()?))
    }

    fn end(&self) -> Result<(), EgfxError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(EgfxError::Malformed)
        }
    }
}

fn side(v: u32) -> Result<u16, EgfxError> {
    u16::try_from(v)
        .ok()
        .filter(|s| (1..=MAX_SIDE).contains(s))
        .ok_or(EgfxError::Size)
}

fn slot_index(slot: u16) -> Result<usize, EgfxError> {
    if slot == 0 || slot > CACHE_SLOTS {
        return Err(EgfxError::CacheSlot);
    }
    Ok(usize::from(slot - 1))
}

impl Graphics {
    /// No surface, an empty cache.
    pub fn new() -> Self {
        Self {
            surfaces: Vec::new(),
            surface_bytes: 0,
            cache: (0..CACHE_SLOTS).map(|_| None).collect(),
            cache_bytes: 0,
            output: (0, 0),
            clear: ClearCodecDecoder::new(),
            planar: BitmapStreamDecoder::default(),
            progressive: ProgressiveDecoder::new(),
            scratch: Vec::new(),
            skipped: 0,
        }
    }

    /// The size of the output (`ResetGraphics`), `(0, 0)` before.
    pub fn output(&self) -> (u16, u16) {
        self.output
    }

    /// Bitmaps of the codec this client does not decode (`RemoteFX`),
    /// skipped.
    pub fn skipped(&self) -> u32 {
        self.skipped
    }

    /// Where `surface` starts in the output, if mapped.
    pub fn origin(&self, surface: u16) -> Option<(u16, u16)> {
        self.surfaces
            .iter()
            .find(|s| s.id == surface)
            .and_then(|s| s.origin)
    }

    fn surface(&self, id: u16) -> Result<&Surface, EgfxError> {
        self.surfaces
            .iter()
            .find(|s| s.id == id)
            .ok_or(EgfxError::UnknownSurface)
    }

    fn surface_mut(&mut self, id: u16) -> Result<&mut Surface, EgfxError> {
        self.surfaces
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(EgfxError::UnknownSurface)
    }

    /// Applies PDUs, concatenated as the agent relays them, in order.
    /// H.264 bitmaps are left to the portal.
    ///
    /// # Errors
    ///
    /// [`EgfxError`]: the session is closed by the caller. The PDUs before
    /// the refused one are applied.
    pub fn apply(&mut self, pdus: &[u8]) -> Result<(), EgfxError> {
        let mut rest = pdus;
        while !rest.is_empty() {
            let header = rest.get(..HEADER).ok_or(EgfxError::Malformed)?;
            let length = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            let length = usize::try_from(length).map_err(|_| EgfxError::Malformed)?;
            if length < HEADER || length > rest.len() {
                return Err(EgfxError::Malformed);
            }
            let (pdu, next) = rest.split_at(length);
            self.apply_one(pdu)?;
            rest = next;
        }
        Ok(())
    }

    fn apply_one(&mut self, pdu: &[u8]) -> Result<(), EgfxError> {
        let cmd = u16::from_le_bytes([pdu[0], pdu[1]]);
        let mut cur = Cursor {
            data: &pdu[HEADER..],
            pos: 0,
        };
        match cmd {
            WIRE_TO_SURFACE_1 => self.wire_to_surface(&mut cur)?,
            WIRE_TO_SURFACE_2 => self.wire_to_surface_2(&mut cur)?,
            SOLID_FILL => self.solid_fill(&mut cur)?,
            SURFACE_TO_SURFACE => self.surface_to_surface(&mut cur)?,
            SURFACE_TO_CACHE => self.surface_to_cache(&mut cur)?,
            CACHE_TO_SURFACE => self.cache_to_surface(&mut cur)?,
            EVICT_CACHE_ENTRY => {
                let slot = slot_index(cur.u16()?)?;
                if let Some(old) = self.cache[slot].take() {
                    self.cache_bytes -= old.rgba.len();
                }
            }
            CREATE_SURFACE => self.create_surface(&mut cur)?,
            DELETE_SURFACE => {
                let id = cur.u16()?;
                let i = self
                    .surfaces
                    .iter()
                    .position(|s| s.id == id)
                    .ok_or(EgfxError::UnknownSurface)?;
                let gone = self.surfaces.swap_remove(i);
                self.surface_bytes -= gone.rgba.len();
                self.progressive.delete_surface(id);
            }
            RESET_GRAPHICS => {
                let (w, h) = (side(cur.u32()?)?, side(cur.u32()?)?);
                self.output = (w, h);
                // Monitors and padding: the PDU is 340 bytes long.
                return Ok(());
            }
            MAP_SURFACE_TO_OUTPUT => {
                let id = cur.u16()?;
                let _reserved = cur.u16()?;
                let x = u16::try_from(cur.u32()?).map_err(|_| EgfxError::OutOfSurface)?;
                let y = u16::try_from(cur.u32()?).map_err(|_| EgfxError::OutOfSurface)?;
                if x > MAX_SIDE || y > MAX_SIDE {
                    return Err(EgfxError::OutOfSurface);
                }
                let surf = self.surface_mut(id)?;
                surf.origin = Some((x, y));
                surf.dirty.clear();
                let all = Rect {
                    x: 0,
                    y: 0,
                    w: surf.width,
                    h: surf.height,
                };
                surf.changed(all);
            }
            // The regions of a frame may show tiles sent earlier in it.
            START_FRAME => {
                self.progressive.begin_frame();
                return Ok(());
            }
            END_FRAME => {
                self.progressive.end_frame();
                return Ok(());
            }
            // The tiles belong to the surface, not to the context
            // ([MS-RDPEGFX] 3.3.1.2): Windows deletes a context after it
            // has opened the next one, which refines the same tiles.
            DELETE_ENCODING_CONTEXT
            | CACHE_IMPORT_REPLY
            | CAPS_CONFIRM
            | MAP_SURFACE_TO_WINDOW
            | MAP_SURFACE_TO_SCALED_OUTPUT
            | MAP_SURFACE_TO_SCALED_WINDOW => return Ok(()),
            _ => return Err(EgfxError::Malformed),
        }
        cur.end()
    }

    fn create_surface(&mut self, cur: &mut Cursor<'_>) -> Result<(), EgfxError> {
        let id = cur.u16()?;
        let (w, h) = (side(u32::from(cur.u16()?))?, side(u32::from(cur.u16()?))?);
        let format = cur.u8()?;
        if format != XRGB && format != ARGB {
            return Err(EgfxError::Unsupported);
        }
        if self.surfaces.iter().any(|s| s.id == id) {
            return Err(EgfxError::SurfaceExists);
        }
        let bytes = usize::from(w) * usize::from(h) * 4;
        if self.surfaces.len() >= MAX_SURFACES || self.surface_bytes + bytes > MAX_SURFACE_BYTES {
            return Err(EgfxError::TooManySurfaces);
        }
        // Opaque black until painted.
        let mut rgba = vec![0u8; bytes];
        for px in rgba.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        self.surface_bytes += bytes;
        self.surfaces.push(Surface {
            id,
            width: w,
            height: h,
            rgba,
            origin: None,
            dirty: Vec::new(),
            progressive: false,
        });
        Ok(())
    }

    fn solid_fill(&mut self, cur: &mut Cursor<'_>) -> Result<(), EgfxError> {
        let id = cur.u16()?;
        let pixel = cur.bytes(4)?;
        let rgba = [pixel[2], pixel[1], pixel[0], 255];
        let count = cur.u16()?;
        let surf = self.surface_mut(id)?;
        for _ in 0..count {
            let (left, top, right, bottom) = cur.rect16()?;
            let rect = surf.rect(left, top, right, bottom)?;
            let stride = usize::from(surf.width) * 4;
            for y in 0..usize::from(rect.h) {
                let at = (usize::from(rect.y) + y) * stride + usize::from(rect.x) * 4;
                for px in surf.rgba[at..at + usize::from(rect.w) * 4]
                    .as_chunks_mut::<4>()
                    .0
                {
                    px.copy_from_slice(&rgba);
                }
            }
            surf.changed(rect);
        }
        Ok(())
    }

    fn surface_to_surface(&mut self, cur: &mut Cursor<'_>) -> Result<(), EgfxError> {
        let (from, to) = (cur.u16()?, cur.u16()?);
        let (left, top, right, bottom) = cur.rect16()?;
        let source = self.surface(from)?;
        let rect = source.rect(left, top, right, bottom)?;
        let pixels = source.read(rect);
        self.surface(to)?;
        let count = cur.u16()?;
        for _ in 0..count {
            let (x, y) = (cur.u16()?, cur.u16()?);
            let dest = self.surface_mut(to)?;
            let at = dest.at(x, y, rect.w, rect.h)?;
            dest.write(at, &pixels);
        }
        Ok(())
    }

    fn surface_to_cache(&mut self, cur: &mut Cursor<'_>) -> Result<(), EgfxError> {
        let id = cur.u16()?;
        let _key = cur.bytes(8)?;
        let slot = slot_index(cur.u16()?)?;
        let (left, top, right, bottom) = cur.rect16()?;
        let source = self.surface(id)?;
        let rect = source.rect(left, top, right, bottom)?;
        let rgba = source.read(rect);
        let freed = self.cache[slot].as_ref().map_or(0, |s| s.rgba.len());
        if self.cache_bytes - freed + rgba.len() > MAX_CACHE_BYTES {
            return Err(EgfxError::CacheFull);
        }
        self.cache_bytes = self.cache_bytes - freed + rgba.len();
        self.cache[slot] = Some(Slot {
            width: rect.w,
            height: rect.h,
            rgba,
        });
        Ok(())
    }

    fn cache_to_surface(&mut self, cur: &mut Cursor<'_>) -> Result<(), EgfxError> {
        let slot = slot_index(cur.u16()?)?;
        let id = cur.u16()?;
        let count = cur.u16()?;
        let Some(entry) = self.cache[slot].as_ref() else {
            return Err(EgfxError::CacheSlot);
        };
        let surf = self
            .surfaces
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or(EgfxError::UnknownSurface)?;
        for _ in 0..count {
            let (x, y) = (cur.u16()?, cur.u16()?);
            let at = surf.at(x, y, entry.width, entry.height)?;
            surf.write(at, &entry.rgba);
        }
        Ok(())
    }

    fn wire_to_surface(&mut self, cur: &mut Cursor<'_>) -> Result<(), EgfxError> {
        let id = cur.u16()?;
        let codec = cur.u16()?;
        let _format = cur.u8()?;
        let (left, top, right, bottom) = cur.rect16()?;
        let length = usize::try_from(cur.u32()?).map_err(|_| EgfxError::Malformed)?;
        let data = cur.bytes(length)?;
        let rect = self.surface(id)?.rect(left, top, right, bottom)?;
        let (w, h) = (usize::from(rect.w), usize::from(rect.h));
        let pixels = match codec {
            CODEC_AVC420 | CODEC_AVC444 | CODEC_AVC444V2 => return Ok(()),
            CODEC_CAVIDEO => {
                self.skipped = self.skipped.saturating_add(1);
                return Ok(());
            }
            _ if w == 0 || h == 0 => return Ok(()),
            CODEC_UNCOMPRESSED => {
                if data.len() != w * h * 4 {
                    return Err(EgfxError::Codec("non compressé"));
                }
                bgra_to_rgba(data)
            }
            CODEC_CLEARCODEC => {
                let bgra = self
                    .clear
                    .decode(data, rect.w, rect.h)
                    .map_err(|_| EgfxError::Codec("ClearCodec"))?;
                if bgra.len() != w * h * 4 {
                    return Err(EgfxError::Codec("ClearCodec"));
                }
                bgra_to_rgba(&bgra)
            }
            CODEC_PLANAR => {
                self.scratch.clear();
                self.planar
                    .decode_bitmap_stream_to_rgb24(data, &mut self.scratch, w, h)
                    .map_err(|_| EgfxError::Codec("Planar"))?;
                if self.scratch.len() != w * h * 3 {
                    return Err(EgfxError::Codec("Planar"));
                }
                let mut out = Vec::with_capacity(w * h * 4);
                for px in self.scratch.as_chunks::<3>().0 {
                    out.extend_from_slice(&[px[0], px[1], px[2], 255]);
                }
                out
            }
            CODEC_ALPHA => {
                let surf = self.surface_mut(id)?;
                let stride = usize::from(surf.width) * 4;
                let (x0, y0) = (usize::from(rect.x), usize::from(rect.y));
                let rgba = &mut surf.rgba;
                alpha::decode(data, rect.w, rect.h, |start, run| {
                    let mut put = |i: usize, a: u8| {
                        let (y, x) = (i / w, i % w);
                        if let Some(px) = rgba.get_mut((y0 + y) * stride + (x0 + x) * 4 + 3) {
                            *px = a;
                        }
                    };
                    match run {
                        AlphaRun::Values(v) => {
                            for (k, a) in v.iter().enumerate() {
                                put(start + k, *a);
                            }
                        }
                        AlphaRun::Fill { value, len } => {
                            for k in 0..len {
                                put(start + k, value);
                            }
                        }
                    }
                })
                .map_err(|_| EgfxError::Codec("Alpha"))?;
                surf.changed(rect);
                return Ok(());
            }
            _ => return Err(EgfxError::Unsupported),
        };
        self.surface_mut(id)?.write(rect, &pixels);
        Ok(())
    }

    /// `RemoteFX` progressive ([MS-RDPEGFX] 2.2.2.2 and 2.2.4.2): tiles of
    /// 64 × 64 pixels, sent coarse then refined.
    fn wire_to_surface_2(&mut self, cur: &mut Cursor<'_>) -> Result<(), EgfxError> {
        let id = cur.u16()?;
        let codec = cur.u16()?;
        let context = cur.u32()?;
        let _format = cur.u8()?;
        let length = usize::try_from(cur.u32()?).map_err(|_| EgfxError::Malformed)?;
        let data = cur.bytes(length)?;
        if codec != CODEC_CAPROGRESSIVE {
            return Err(EgfxError::Unsupported);
        }
        let surf = self.surface(id)?;
        let (width, height) = (surf.width, surf.height);
        let kept: usize = self
            .surfaces
            .iter()
            .filter(|s| s.progressive || s.id == id)
            .map(Surface::tiles)
            .sum();
        if kept > MAX_PROGRESSIVE_TILES {
            return Err(EgfxError::TooManySurfaces);
        }
        self.surface_mut(id)?.progressive = true;
        let tiles = self
            .progressive
            .decode_bitmap(id, context, width, height, data)
            .map_err(|_| EgfxError::Codec("RemoteFX progressif"))?;
        let surf = self.surface_mut(id)?;
        let tile_row = usize::from(TILE_DIM) * 4;
        for tile in &tiles {
            let (left, top) = (tile.x_idx * TILE_DIM, tile.y_idx * TILE_DIM);
            for part in &tile.update_rectangles {
                let rect = surf.rect(part.left, part.top, part.right, part.bottom)?;
                let mut pixels = Vec::with_capacity(usize::from(rect.w) * usize::from(rect.h) * 4);
                for y in 0..usize::from(rect.h) {
                    let at =
                        (usize::from(rect.y - top) + y) * tile_row + usize::from(rect.x - left) * 4;
                    let row = tile
                        .pixels
                        .get(at..at + usize::from(rect.w) * 4)
                        .ok_or(EgfxError::Codec("RemoteFX progressif"))?;
                    pixels.extend_from_slice(row);
                }
                surf.write(rect, &pixels);
            }
        }
        Ok(())
    }

    /// Writes a picture the portal decoded (H.264) at `x`, `y` of
    /// `surface`, so that later copies read it; nothing is reported as
    /// changed (the portal drew it already).
    ///
    /// # Errors
    ///
    /// [`EgfxError::OutOfSurface`] or [`EgfxError::Malformed`] for a
    /// rectangle out of the surface or pixels of another size.
    pub fn blit(
        &mut self,
        surface: u16,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        rgba: &[u8],
    ) -> Result<(), EgfxError> {
        let surf = self.surface_mut(surface)?;
        let rect = surf.at(x, y, width, height)?;
        if rgba.len() != usize::from(width) * usize::from(height) * 4 {
            return Err(EgfxError::Malformed);
        }
        let dirty = std::mem::take(&mut surf.dirty);
        surf.write(rect, rgba);
        surf.dirty = dirty;
        Ok(())
    }

    /// The rectangles of the surfaces mapped to the output that changed
    /// since the last call.
    pub fn take_changed(&mut self) -> Vec<Changed> {
        let mut out = Vec::new();
        for surf in &mut self.surfaces {
            let Some(origin) = surf.origin else {
                surf.dirty.clear();
                continue;
            };
            for d in surf.dirty.drain(..) {
                out.push(Changed {
                    surface: surf.id,
                    x: d.x,
                    y: d.y,
                    width: d.w,
                    height: d.h,
                    origin,
                });
            }
        }
        out
    }

    /// The RGBA pixels of a rectangle of `surface`, opaque, for an
    /// `ImageData`.
    ///
    /// # Errors
    ///
    /// [`EgfxError::UnknownSurface`] or [`EgfxError::OutOfSurface`].
    pub fn region(
        &self,
        surface: u16,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    ) -> Result<Vec<u8>, EgfxError> {
        let surf = self.surface(surface)?;
        let rect = surf.at(x, y, width, height)?;
        let mut out = surf.read(rect);
        for px in out.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
        Ok(out)
    }
}

fn bgra_to_rgba(bgra: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bgra.len());
    for px in bgra.as_chunks::<4>().0 {
        out.extend_from_slice(&[px[2], px[1], px[0], 255]);
    }
    out
}

/// Entry point of the `web_rdp_egfx` fuzz target: arbitrary bytes as
/// graphics PDUs, after a surface and a cache entry; must never panic.
pub fn fuzz(data: &[u8]) {
    let mut g = Graphics::new();
    let mut setup = Vec::new();
    // CreateSurface 1 (64 × 32), mapped at (0, 0), one cache entry.
    setup.extend_from_slice(&pdu(CREATE_SURFACE, &[1, 0, 64, 0, 32, 0, XRGB]));
    setup.extend_from_slice(&pdu(
        MAP_SURFACE_TO_OUTPUT,
        &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ));
    let mut to_cache = vec![1, 0];
    to_cache.extend_from_slice(&[0; 8]);
    to_cache.extend_from_slice(&[1, 0, 0, 0, 0, 0, 8, 0, 8, 0]);
    setup.extend_from_slice(&pdu(SURFACE_TO_CACHE, &to_cache));
    let _ = g.apply(&setup);
    let _ = g.apply(data);
    for c in g.take_changed() {
        let _ = g.region(c.surface, c.x, c.y, c.width, c.height);
    }
}

/// A PDU with its header (tests, fuzzing).
pub fn pdu(cmd: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + body.len());
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let length = u32::try_from(HEADER + body.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests;
