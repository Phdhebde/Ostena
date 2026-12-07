//! ZRLE (RFC 6143, § 7.7.6): tiles of 64 × 64, each raw, solid, packed
//! palette, plain RLE or palette RLE, in one zlib stream per connection.
//! Compressed pixels are 3 bytes (`CPIXEL` of the client format: blue,
//! green, red).

use crate::RfbError;
use crate::framebuffer::{Framebuffer, Rect};
use crate::wire::{Reader, Short};

/// Side of a tile.
const TILE: u16 = 64;

/// The most bytes the inflated data of `rect` may take: per tile, the
/// subencoding and a palette of 127 colours; per pixel, 4 bytes (a run of
/// one pixel in plain RLE).
pub(crate) fn inflated_bound(rect: Rect) -> usize {
    let tiles = usize::from(rect.width.div_ceil(TILE)) * usize::from(rect.height.div_ceil(TILE));
    tiles * (1 + 127 * 3) + rect.area() * 4
}

/// The most compressed bytes `rect` may take (zlib of incompressible
/// data grows by a few bytes per 64 Kio).
pub(crate) fn compressed_bound(rect: Rect) -> usize {
    let raw = inflated_bound(rect);
    raw + raw / 1024 + 64
}

fn cpixel(b: [u8; 3]) -> u32 {
    u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2]) << 16
}

fn err(what: &str) -> RfbError {
    RfbError::protocol(format!("ZRLE : {what}"))
}

fn short(s: Short) -> RfbError {
    match s {
        Short::More(_) => err("données tronquées"),
        Short::Error(e) => e,
    }
}

/// Decodes the inflated data of `rect` into `fb`; the data must be used
/// exactly.
pub(crate) fn decode(
    data: &[u8],
    rect: Rect,
    fb: &mut Framebuffer,
    tile: &mut Vec<u32>,
) -> Result<(), RfbError> {
    if !fb.contains(&rect) {
        return Err(err("rectangle hors de l'écran"));
    }
    let mut r = Reader::new(data);
    let mut ty = 0;
    while ty < rect.height {
        let th = TILE.min(rect.height - ty);
        let mut tx = 0;
        while tx < rect.width {
            let tw = TILE.min(rect.width - tx);
            let t = Rect {
                x: rect.x + tx,
                y: rect.y + ty,
                width: tw,
                height: th,
            };
            decode_tile(&mut r, t, fb, tile).map_err(short)?;
            tx += tw;
        }
        ty += th;
    }
    if r.remaining() != 0 {
        return Err(err("données en trop"));
    }
    Ok(())
}

fn decode_tile(
    r: &mut Reader<'_>,
    t: Rect,
    fb: &mut Framebuffer,
    tile: &mut Vec<u32>,
) -> Result<(), Short> {
    let area = t.area();
    let sub = r.u8()?;
    tile.clear();
    match sub {
        0 => {
            let raw = r.bytes(area * 3)?;
            tile.extend(raw.as_chunks::<3>().0.iter().map(|b| cpixel(*b)));
        }
        1 => {
            let colour = cpixel(r.bytes(3)?.as_chunks::<3>().0[0]);
            fb.fill(&t, colour)?;
            return Ok(());
        }
        2..=16 => {
            let palette: Vec<u32> = r
                .bytes(usize::from(sub) * 3)?
                .as_chunks::<3>()
                .0
                .iter()
                .map(|b| cpixel(*b))
                .collect();
            let bits: usize = match sub {
                2 => 1,
                3 | 4 => 2,
                _ => 4,
            };
            let width = usize::from(t.width);
            let row_bytes = (width * bits).div_ceil(8);
            let packed = r.bytes(row_bytes * usize::from(t.height))?;
            let mask = (1u8 << bits) - 1;
            for row in packed.chunks_exact(row_bytes) {
                for x in 0..width {
                    let bit = x * bits;
                    let shift = 8 - bits - (bit % 8);
                    let index = (row[bit / 8] >> shift) & mask;
                    let colour = palette
                        .get(usize::from(index))
                        .copied()
                        .ok_or_else(|| err("indice hors de la palette"))?;
                    tile.push(colour);
                }
            }
        }
        128 => {
            while tile.len() < area {
                let colour = cpixel(r.bytes(3)?.as_chunks::<3>().0[0]);
                let run = run_length(r)?;
                push_run(tile, colour, run, area)?;
            }
        }
        130..=255 => {
            let size = usize::from(sub - 128);
            let palette: Vec<u32> = r
                .bytes(size * 3)?
                .as_chunks::<3>()
                .0
                .iter()
                .map(|b| cpixel(*b))
                .collect();
            while tile.len() < area {
                let b = r.u8()?;
                let colour = palette
                    .get(usize::from(b & 0x7f))
                    .copied()
                    .ok_or_else(|| err("indice hors de la palette"))?;
                let run = if b & 0x80 == 0 { 1 } else { run_length(r)? };
                push_run(tile, colour, run, area)?;
            }
        }
        _ => return Err(err(&format!("sous-encodage {sub}")).into()),
    }
    fb.put(&t, tile)?;
    Ok(())
}

/// A run length: 1 plus the sum of bytes, each 255 continuing.
fn run_length(r: &mut Reader<'_>) -> Result<usize, Short> {
    let mut run = 1usize;
    loop {
        let b = r.u8()?;
        run += usize::from(b);
        // A tile holds 4 096 pixels: a longer run is refused as soon as
        // it is seen, so that the sum stays small.
        if run > usize::from(TILE) * usize::from(TILE) {
            return Err(err("plage plus longue que la tuile").into());
        }
        if b != 255 {
            return Ok(run);
        }
    }
}

fn push_run(tile: &mut Vec<u32>, colour: u32, run: usize, area: usize) -> Result<(), Short> {
    if tile.len() + run > area {
        return Err(err("plage au-delà de la tuile").into());
    }
    tile.extend(std::iter::repeat_n(colour, run));
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::framebuffer::Limits;

    fn fb(w: u16, h: u16) -> Framebuffer {
        Framebuffer::new(w, h, &Limits::default()).unwrap()
    }

    fn rect(w: u16, h: u16) -> Rect {
        Rect {
            x: 0,
            y: 0,
            width: w,
            height: h,
        }
    }

    #[test]
    fn every_subencoding() {
        let mut tile = Vec::new();
        // Solid.
        let mut f = fb(3, 2);
        decode(&[1, 0x30, 0x20, 0x10], rect(3, 2), &mut f, &mut tile).unwrap();
        assert!(f.pixels().iter().all(|p| *p == 0x10_2030));
        // Raw.
        let mut f = fb(2, 1);
        decode(&[0, 1, 2, 3, 4, 5, 6], rect(2, 1), &mut f, &mut tile).unwrap();
        assert_eq!(f.pixels(), &[0x03_0201, 0x06_0504]);
        // Packed palette of 2 (1 bit per pixel), row of 3 pixels padded.
        let mut f = fb(3, 2);
        let data = [2, 0, 0, 0, 0xff, 0xff, 0xff, 0b1010_0000, 0b0100_0000];
        decode(&data, rect(3, 2), &mut f, &mut tile).unwrap();
        assert_eq!(f.pixels(), &[0xff_ffff, 0, 0xff_ffff, 0, 0xff_ffff, 0]);
        // Plain RLE in a 64 × 5 tile: 2 pixels then 318 (1 + 255 + 62),
        // then a solid tile of 1 × 5.
        let mut f = fb(65, 5);
        let data = [128, 1, 0, 0, 1, 2, 0, 0, 255, 62, 1, 3, 0, 0];
        decode(&data, rect(65, 5), &mut f, &mut tile).unwrap();
        assert_eq!(f.pixel(1, 0), 1);
        assert_eq!(f.pixel(2, 0), 2);
        assert_eq!(f.pixel(63, 4), 2);
        assert_eq!(f.pixel(64, 4), 3);
        // Palette RLE: a single pixel of index 1, then a run of index 0.
        let mut f = fb(4, 1);
        let data = [130, 9, 0, 0, 8, 0, 0, 0x01, 0x80, 2];
        decode(&data, rect(4, 1), &mut f, &mut tile).unwrap();
        assert_eq!(f.pixels(), &[8, 9, 9, 9]);
    }

    #[test]
    fn refusals() {
        let mut tile = Vec::new();
        let mut f = fb(4, 1);
        // Subencoding 17 and 129.
        assert!(decode(&[17], rect(4, 1), &mut f, &mut tile).is_err());
        assert!(decode(&[129], rect(4, 1), &mut f, &mut tile).is_err());
        // Run beyond the tile.
        assert!(decode(&[128, 1, 0, 0, 4], rect(4, 1), &mut f, &mut tile).is_err());
        // Palette index out of range.
        assert!(decode(&[130, 1, 0, 0, 2, 0, 0, 5], rect(4, 1), &mut f, &mut tile).is_err());
        // Truncated, and data left over.
        assert!(decode(&[1, 0], rect(4, 1), &mut f, &mut tile).is_err());
        assert!(decode(&[1, 0, 0, 0, 0], rect(4, 1), &mut f, &mut tile).is_err());
        // Rectangle outside.
        assert!(decode(&[1, 0, 0, 0], rect(5, 1), &mut f, &mut tile).is_err());
        // A run of 255s never ending is refused early.
        let mut endless = vec![128, 1, 0, 0];
        endless.extend(std::iter::repeat_n(255, 100));
        assert!(decode(&endless, rect(4, 1), &mut f, &mut tile).is_err());
    }

    proptest! {
        /// Any input: no panic, no write outside the rectangle, and the
        /// inflated bound holds for what decodes.
        #[test]
        fn never_panics(data in proptest::collection::vec(any::<u8>(), 0..600),
                        w in 1u16..100, h in 1u16..80) {
            let mut f = fb(120, 90);
            let mut tile = Vec::new();
            let r = Rect { x: 3, y: 2, width: w.min(117), height: h.min(88) };
            if decode(&data, r, &mut f, &mut tile).is_ok() {
                prop_assert!(data.len() <= inflated_bound(r));
            }
            for y in 0..90 {
                for x in 0..120 {
                    let inside = x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height;
                    if !inside {
                        prop_assert_eq!(f.pixel(x, y), 0);
                    }
                }
            }
        }

        /// Raw tiles give back their pixels.
        #[test]
        fn raw_round_trip(pixels in proptest::collection::vec(0u32..0x100_0000, 1..200)) {
            let w = u16::try_from(pixels.len()).unwrap().min(64);
            let pixels = &pixels[..usize::from(w)];
            let mut data = vec![0];
            for p in pixels {
                data.extend_from_slice(&p.to_le_bytes()[..3]);
            }
            let mut f = fb(w, 1);
            let mut tile = Vec::new();
            decode(&data, rect(w, 1), &mut f, &mut tile).unwrap();
            prop_assert_eq!(f.pixels(), pixels);
        }
    }
}
