//! Tight (encoding 7, as described by the RFB community specification):
//! fill, or basic compression with the copy, palette or gradient filter,
//! over four persistent zlib streams. Compressed pixels (`TPIXEL`) are 3
//! bytes, red, green, blue.
//!
//! JPEG is never announced (no quality pseudo-encoding), so a target never
//! has a reason to send it: a JPEG rectangle is refused. A rectangle is
//! first [read](parse) without any state change (it may still be
//! incomplete), then [applied](TightRect::apply).

use crate::RfbError;
use crate::decode::zlib::ZlibStream;
use crate::framebuffer::{Framebuffer, Rect};
use crate::wire::{Reader, Short};

/// Data shorter than this is sent as is, without zlib.
const MIN_TO_COMPRESS: usize = 12;

/// Largest compact length: 22 bits.
const MAX_COMPACT: usize = (1 << 22) - 1;

/// What the pixels of a basic rectangle go through.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Filter<'a> {
    Copy,
    /// The palette, `TPIXEL`s, 1 to 256 colours.
    Palette(&'a [u8]),
    Gradient,
}

/// A Tight rectangle read whole, not yet applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TightRect<'a> {
    resets: u8,
    body: Body<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Body<'a> {
    Fill(u32),
    Basic {
        stream: usize,
        filter: Filter<'a>,
        /// The data, raw when shorter than 12 bytes, else zlib.
        data: &'a [u8],
        compressed: bool,
        /// Length of the data once inflated.
        len: usize,
    },
}

fn tpixel(b: [u8; 3]) -> u32 {
    u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2])
}

fn err(what: &str) -> Short {
    Short::Error(RfbError::protocol(format!("Tight : {what}")))
}

fn compact_length(r: &mut Reader<'_>) -> Result<usize, Short> {
    let b0 = r.u8()?;
    let mut len = usize::from(b0 & 0x7f);
    if b0 & 0x80 != 0 {
        let b1 = r.u8()?;
        len |= usize::from(b1 & 0x7f) << 7;
        if b1 & 0x80 != 0 {
            len |= usize::from(r.u8()?) << 14;
        }
    }
    Ok(len)
}

/// Reads the Tight rectangle `rect` from `r` (positioned after its
/// header), without changing any state.
pub(crate) fn parse<'a>(r: &mut Reader<'a>, rect: Rect) -> Result<TightRect<'a>, Short> {
    let control = r.u8()?;
    let resets = control & 0x0f;
    let kind = control >> 4;
    let body = match kind {
        0x08 => Body::Fill(tpixel(r.bytes(3)?.as_chunks::<3>().0[0])),
        0x09 => return Err(err("JPEG non annoncé")),
        0x0a..=0x0f => return Err(err(&format!("compression {kind:#x}"))),
        _ => {
            let stream = usize::from(kind & 0x03);
            let filter = if kind & 0x04 == 0 {
                Filter::Copy
            } else {
                match r.u8()? {
                    0 => Filter::Copy,
                    1 => {
                        let colours = usize::from(r.u8()?) + 1;
                        Filter::Palette(r.bytes(colours * 3)?)
                    }
                    2 => Filter::Gradient,
                    other => return Err(err(&format!("filtre {other}"))),
                }
            };
            let len = match &filter {
                Filter::Copy | Filter::Gradient => rect.area() * 3,
                Filter::Palette(p) if p.len() == 6 => {
                    usize::from(rect.width).div_ceil(8) * usize::from(rect.height)
                }
                Filter::Palette(_) => rect.area(),
            };
            let (data, compressed) = if len < MIN_TO_COMPRESS {
                (r.bytes(len)?, false)
            } else {
                let n = compact_length(r)?;
                if n > MAX_COMPACT.min(len + len / 1024 + 64) {
                    return Err(err("longueur zlib au-delà de la borne"));
                }
                (r.bytes(n)?, true)
            };
            Body::Basic {
                stream,
                filter,
                data,
                compressed,
                len,
            }
        }
    };
    Ok(TightRect { resets, body })
}

impl TightRect<'_> {
    /// Applies the rectangle: resets the streams it names, inflates its
    /// data and writes its pixels.
    pub(crate) fn apply(
        &self,
        rect: Rect,
        streams: &mut [ZlibStream; 4],
        fb: &mut Framebuffer,
        scratch: &mut Vec<u8>,
        pixels: &mut Vec<u32>,
    ) -> Result<(), RfbError> {
        for (i, s) in streams.iter_mut().enumerate() {
            if self.resets & (1 << i) != 0 {
                s.reset();
            }
        }
        let (stream, filter, data, compressed, len) = match &self.body {
            Body::Fill(colour) => return fb.fill(&rect, *colour),
            Body::Basic {
                stream,
                filter,
                data,
                compressed,
                len,
            } => (*stream, filter, *data, *compressed, *len),
        };
        if !fb.contains(&rect) {
            return Err(RfbError::protocol("Tight : rectangle hors de l'écran"));
        }
        let data: &[u8] = if compressed {
            streams[stream].inflate(data, scratch, len)?;
            if scratch.len() != len {
                return Err(RfbError::protocol("Tight : données zlib tronquées"));
            }
            scratch
        } else {
            data
        };
        pixels.clear();
        let width = usize::from(rect.width);
        match filter {
            Filter::Copy => pixels.extend(data.as_chunks::<3>().0.iter().map(|b| tpixel(*b))),
            Filter::Palette(p) => {
                let palette: Vec<u32> = p.as_chunks::<3>().0.iter().map(|b| tpixel(*b)).collect();
                let colour = |i: u8| {
                    palette
                        .get(usize::from(i))
                        .copied()
                        .ok_or_else(|| RfbError::protocol("Tight : indice hors de la palette"))
                };
                if palette.len() == 2 {
                    let row_bytes = width.div_ceil(8);
                    if row_bytes > 0 {
                        for row in data.chunks_exact(row_bytes) {
                            for x in 0..width {
                                pixels.push(colour((row[x / 8] >> (7 - x % 8)) & 1)?);
                            }
                        }
                    }
                } else {
                    for i in data {
                        pixels.push(colour(*i)?);
                    }
                }
            }
            Filter::Gradient => gradient(data, width, pixels),
        }
        fb.put(&rect, pixels)
    }
}

/// The gradient filter: each component is the prediction
/// `left + up − up-left`, clamped to 0..=255, plus the data, modulo 256.
fn gradient(data: &[u8], width: usize, pixels: &mut Vec<u32>) {
    let mut above = vec![[0u8; 3]; width];
    let mut row = vec![[0u8; 3]; width];
    if width == 0 {
        return;
    }
    for line in data.chunks_exact(width * 3) {
        for x in 0..width {
            for c in 0..3 {
                let left = if x == 0 { 0 } else { i16::from(row[x - 1][c]) };
                let up = i16::from(above[x][c]);
                let up_left = if x == 0 {
                    0
                } else {
                    i16::from(above[x - 1][c])
                };
                let predicted = (left + up - up_left).clamp(0, 255);
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let predicted = predicted as u8;
                row[x][c] = predicted.wrapping_add(line[x * 3 + c]);
            }
        }
        pixels.extend(row.iter().map(|b| tpixel(*b)));
        std::mem::swap(&mut above, &mut row);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::decode::zlib::tests::stored_stream;
    use crate::framebuffer::Limits;

    fn rect(w: u16, h: u16) -> Rect {
        Rect {
            x: 0,
            y: 0,
            width: w,
            height: h,
        }
    }

    fn run(
        data: &[u8],
        r: Rect,
        fb: &mut Framebuffer,
        streams: &mut [ZlibStream; 4],
    ) -> Result<usize, RfbError> {
        let mut reader = Reader::new(data);
        let t = parse(&mut reader, r).map_err(|e| match e {
            Short::More(n) => RfbError::protocol(format!("more {n}")),
            Short::Error(e) => e,
        })?;
        t.apply(r, streams, fb, &mut Vec::new(), &mut Vec::new())?;
        Ok(reader.position())
    }

    fn fb(w: u16, h: u16) -> Framebuffer {
        Framebuffer::new(w, h, &Limits::default()).unwrap()
    }

    #[test]
    fn fill_palette_and_short_copy() {
        let mut streams = Default::default();
        let mut f = fb(4, 2);
        assert_eq!(
            run(&[0x80, 1, 2, 3], rect(4, 2), &mut f, &mut streams),
            Ok(4)
        );
        assert!(f.pixels().iter().all(|p| *p == 0x01_0203));
        // Palette of 2 colours, 4 × 2: 1 byte per row, raw (2 < 12).
        let data = [
            0x40,
            1,
            1,
            0,
            0,
            0,
            0xff,
            0xff,
            0xff,
            0b1001_0000,
            0b0110_0000,
        ];
        run(&data, rect(4, 2), &mut f, &mut streams).unwrap();
        assert_eq!(
            f.pixels(),
            &[0xff_ffff, 0, 0, 0xff_ffff, 0, 0xff_ffff, 0xff_ffff, 0]
        );
        // Copy of 3 pixels: 9 bytes, raw.
        let mut f = fb(3, 1);
        let data = [0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        run(&data, rect(3, 1), &mut f, &mut streams).unwrap();
        assert_eq!(f.pixels(), &[0x01_0203, 0x04_0506, 0x07_0809]);
    }

    #[test]
    fn compressed_copy_on_two_streams_and_reset() {
        let mut streams = Default::default();
        let mut f = fb(4, 1);
        let pixels: Vec<u8> = (1..=12).collect();
        let z = stored_stream(&[&pixels, &pixels]);
        let mut data = vec![0x10, u8::try_from(z[0].len()).unwrap()];
        data.extend_from_slice(&z[0]);
        run(&data, rect(4, 1), &mut f, &mut streams).unwrap();
        assert_eq!(f.pixel(3, 0), 0x0a_0b0c);
        // The second chunk continues stream 1.
        let mut data = vec![0x10, u8::try_from(z[1].len()).unwrap()];
        data.extend_from_slice(&z[1]);
        run(&data, rect(4, 1), &mut f, &mut streams).unwrap();
        // With a reset of stream 1, the continuation is refused.
        let mut data = vec![0x12, u8::try_from(z[1].len()).unwrap()];
        data.extend_from_slice(&z[1]);
        assert!(run(&data, rect(4, 1), &mut f, &mut streams).is_err());
    }

    #[test]
    fn gradient_filter() {
        // 2 × 2, data differences: the first pixel (10, 20, 30), then
        // zeros: every pixel predicts its neighbours.
        let mut streams = Default::default();
        let mut f = fb(2, 2);
        let mut data = vec![0x40, 2];
        let mut raw = vec![0u8; 12];
        raw[..3].copy_from_slice(&[10, 20, 30]);
        let z = stored_stream(&[&raw]);
        data.push(u8::try_from(z[0].len()).unwrap());
        data.extend_from_slice(&z[0]);
        run(&data, rect(2, 2), &mut f, &mut streams).unwrap();
        assert!(
            f.pixels().iter().all(|p| *p == 0x0a_141e),
            "{:x?}",
            f.pixels()
        );
    }

    #[test]
    fn refusals() {
        let mut streams = Default::default();
        let mut f = fb(4, 4);
        for data in [
            &[0x90, 0][..],                // JPEG
            &[0xa0][..],                   // invalid
            &[0x40, 3][..],                // unknown filter
            &[0x00, 0xff, 0xff, 0xff][..], // compact length beyond the bound
        ] {
            assert!(
                run(data, rect(4, 4), &mut f, &mut streams).is_err(),
                "{data:x?}"
            );
        }
        // Palette index out of range (palette of 3, 1 byte per pixel).
        let data = [0x40, 1, 2, 0, 0, 0, 1, 1, 1, 2, 2, 2, 3];
        assert!(run(&data, rect(1, 1), &mut f, &mut streams).is_err());
    }

    #[test]
    fn incomplete_asks_for_more() {
        let data = [
            0x40,
            1,
            1,
            0,
            0,
            0,
            0xff,
            0xff,
            0xff,
            0b1001_0000,
            0b0110_0000,
        ];
        for cut in 0..data.len() {
            let mut r = Reader::new(&data[..cut]);
            assert!(
                matches!(parse(&mut r, rect(4, 2)), Err(Short::More(_))),
                "{cut}"
            );
        }
    }

    proptest! {
        #[test]
        fn never_panics(data in proptest::collection::vec(any::<u8>(), 0..400),
                        w in 0u16..40, h in 0u16..40) {
            let mut streams = Default::default();
            let mut f = fb(40, 40);
            let _ = run(&data, rect(w, h), &mut f, &mut streams);
        }
    }
}
