//! Tests of the bitmap screen and of the interleaved RLE, with REG-RDP-02
//! (1-pixel lines in 16 bpp, compared pixel by pixel with the reference).

#![allow(clippy::too_many_lines, reason = "one encoder, read top to bottom")]

use proptest::prelude::*;

use super::rle::{RleError, decode};
use super::*;

/// An encoder that models the decoder of the specification: at each
/// position it takes the order that covers the most pixels, among
/// background, foreground, new foreground, colour runs, dithered runs,
/// masks, white, black and colour images. Orders may run past the end of
/// a row, as targets do.
struct Encoder<'a> {
    px: &'a [u32],
    width: usize,
    bytes: usize,
    white: u32,
    out: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Pick {
    Bg(usize),
    Fg(usize),
    SetFg(usize, u32),
    Color(usize),
    Dither(usize),
    Mask(usize),
    White,
    Black,
    Image(usize),
}

impl Encoder<'_> {
    fn pixel(&mut self, v: u32) {
        self.out.extend_from_slice(&v.to_le_bytes()[..self.bytes]);
    }

    /// Order header and length: regular (5 bits) or lite (4 bits) forms,
    /// the extended byte, or the mega-mega form.
    fn header(&mut self, regular: u8, lite: bool, mega: u8, n: usize) {
        let (bits, extra) = if lite { (15, 16) } else { (31, 32) };
        if (1..=bits).contains(&n) {
            let shift = if lite { 4 } else { 5 };
            self.out.push(regular << shift | u8::try_from(n).unwrap());
        } else if (extra..extra + 256).contains(&n) {
            let shift = if lite { 4 } else { 5 };
            self.out.push(regular << shift);
            self.out.push(u8::try_from(n - extra).unwrap());
        } else {
            self.out.push(mega);
            self.out
                .extend_from_slice(&u16::try_from(n).unwrap().to_le_bytes());
        }
    }

    fn mask_header(&mut self, regular: u8, lite: bool, mega: u8, n: usize) {
        let shift = if lite { 4 } else { 5 };
        let limit = if lite { 15 } else { 31 };
        if n.is_multiple_of(8) && (1..=limit).contains(&(n / 8)) {
            self.out
                .push(regular << shift | u8::try_from(n / 8).unwrap());
        } else if (1..=256).contains(&n) {
            self.out.push(regular << shift);
            self.out.push(u8::try_from(n - 1).unwrap());
        } else {
            self.out.push(mega);
            self.out
                .extend_from_slice(&u16::try_from(n).unwrap().to_le_bytes());
        }
    }

    fn encode(mut self) -> Vec<u8> {
        let (mut pos, mut fg, mut insert, mut first) = (0usize, self.white, false, true);
        let total = self.px.len();
        while pos < total {
            if first && pos >= self.width {
                first = false;
                insert = false;
            }
            let width = self.width;
            let above = move |i: usize, out: &[u32]| if first { 0 } else { out[i - width] };
            let px = self.px;
            // Background, with the foreground pixel after a background run.
            let bg = (pos..total)
                .take_while(|&i| {
                    let want = match (insert && i == pos, first) {
                        (true, true) => fg,
                        (true, false) => above(i, px) ^ fg,
                        (false, _) => above(i, px),
                    };
                    px[i] == want
                })
                .count()
                .min(65_535);
            let fg_run = |f: u32| {
                (pos..total)
                    .take_while(|&i| px[i] == if first { f } else { above(i, px) ^ f })
                    .count()
                    .min(65_535)
            };
            let same = fg_run(fg);
            let new_fg = if first {
                px[pos]
            } else {
                px[pos] ^ above(pos, px)
            };
            let set = fg_run(new_fg);
            let color = (pos..total)
                .take_while(|&i| px[i] == px[pos])
                .count()
                .min(65_535);
            let dither = if pos + 1 < total {
                (0..total)
                    .take_while(|k| {
                        let i = pos + 2 * k;
                        i + 1 < total && px[i] == px[pos] && px[i + 1] == px[pos + 1]
                    })
                    .count()
                    .min(65_535)
            } else {
                0
            };
            let mask = (pos..total)
                .take_while(|&i| {
                    let a = above(i, px);
                    px[i] == a || px[i] == a ^ fg
                })
                .count()
                .min(65_535);
            let candidates = [
                (bg, Pick::Bg(bg)),
                (same, Pick::Fg(same)),
                (set, Pick::SetFg(set, new_fg)),
                (color, Pick::Color(color)),
                (2 * dither, Pick::Dither(dither)),
                (if mask >= 8 { mask } else { 0 }, Pick::Mask(mask)),
            ];
            let (_, mut pick) = candidates
                .iter()
                .copied()
                .filter(|(n, _)| *n > 0)
                .max_by_key(|(n, _)| *n)
                .unwrap_or((1, Pick::Image(1)));
            if matches!(pick, Pick::Color(1) | Pick::Image(1)) {
                pick = if px[pos] == self.white {
                    Pick::White
                } else if px[pos] == 0 {
                    Pick::Black
                } else {
                    let n = (pos..total)
                        .take_while(|&i| i == pos || px[i] != px[i - 1])
                        .count();
                    Pick::Image(n.min(65_535))
                };
            }
            let was_bg = matches!(pick, Pick::Bg(_));
            match pick {
                Pick::Bg(n) => {
                    self.header(0, false, 0xF0, n);
                    pos += n;
                }
                Pick::Fg(n) => {
                    self.header(1, false, 0xF1, n);
                    pos += n;
                }
                Pick::SetFg(n, f) => {
                    self.header(0xC, true, 0xF6, n);
                    self.pixel(f);
                    fg = f;
                    pos += n;
                }
                Pick::Color(n) => {
                    self.header(3, false, 0xF3, n);
                    self.pixel(px[pos]);
                    pos += n;
                }
                Pick::Dither(n) => {
                    self.header(0xE, true, 0xF8, n);
                    self.pixel(px[pos]);
                    self.pixel(px[pos + 1]);
                    pos += 2 * n;
                }
                Pick::Mask(n) => {
                    self.mask_header(2, false, 0xF2, n);
                    for chunk in (pos..pos + n).collect::<Vec<_>>().chunks(8) {
                        let mut m = 0u8;
                        for (bit, &i) in chunk.iter().enumerate() {
                            if px[i] != above(i, px) {
                                m |= 1 << bit;
                            }
                        }
                        self.out.push(m);
                    }
                    pos += n;
                }
                Pick::White => {
                    self.out.push(0xFD);
                    pos += 1;
                }
                Pick::Black => {
                    self.out.push(0xFE);
                    pos += 1;
                }
                Pick::Image(n) => {
                    self.header(4, false, 0xF4, n);
                    for &v in &px[pos..pos + n] {
                        self.pixel(v);
                    }
                    pos += n;
                }
            }
            insert = was_bg;
        }
        self.out
    }
}

fn rle(px: &[u32], width: usize, bpp: u16) -> Vec<u8> {
    Encoder {
        px,
        width,
        bytes: rle::bytes_per_pixel(bpp).unwrap(),
        white: match bpp {
            15 => 0x7FFF,
            16 => 0xFFFF,
            _ => 0x00FF_FFFF,
        },
        out: Vec::new(),
    }
    .encode()
}

/// A `TS_UPDATE_BITMAP_DATA` with one compressed rectangle at `(x, y)`.
fn update(x: u16, y: u16, width: u16, height: u16, bpp: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [
        1u16,
        1,
        x,
        y,
        x + width - 1,
        y + height - 1,
        width,
        height,
        bpp,
        COMPRESSED | NO_HEADER,
        u16::try_from(data.len()).unwrap(),
    ] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

/// Encodes `image` (top-down rows of RGB565), sends it through a screen,
/// compares every pixel with the reference.
fn replay(image: &[Vec<u16>]) {
    let (h, w) = (image.len(), image[0].len());
    // Bottom-up, as the target sends it.
    let bottom_up: Vec<u32> = image
        .iter()
        .rev()
        .flatten()
        .map(|&v| u32::from(v))
        .collect();
    let data = rle(&bottom_up, w, 16);
    assert_eq!(decode(&data, w, h, 16).unwrap(), bottom_up);
    let mut screen = Screen::new(u16::try_from(w).unwrap() + 3, u16::try_from(h).unwrap() + 2);
    let dirty = screen
        .apply_update(&update(
            3,
            2,
            u16::try_from(w).unwrap(),
            u16::try_from(h).unwrap(),
            16,
            &data,
        ))
        .unwrap();
    assert_eq!(dirty.len(), 1);
    for (y, row) in image.iter().enumerate() {
        for (x, &v) in row.iter().enumerate() {
            assert_eq!(
                screen.pixel(u16::try_from(x).unwrap() + 3, u16::try_from(y).unwrap() + 2),
                rgba(u32::from(v), 16),
                "pixel ({x}, {y})"
            );
        }
    }
}

const WHITE: u16 = 0xFFFF;
const BLUE: u16 = 0x001F;
const GREY: u16 = 0x8410;

/// REG-RDP-02: 1-pixel lines in 16 bpp, horizontal, vertical, diagonal,
/// on the first row, the last row and the edges, on a plain or a patterned
/// background, replayed in the tile fallback and compared pixel by pixel.
#[test]
fn reg_rdp_02_one_pixel_lines_in_16_bpp() {
    let sizes = [(1, 1), (4, 1), (1, 4), (8, 3), (16, 16), (64, 9), (33, 17)];
    for (w, h) in sizes {
        for background in [0u16, WHITE, GREY] {
            let blank = vec![vec![background; w]; h];
            let mut cases = Vec::new();
            // A horizontal line on each row.
            for y in 0..h {
                let mut img = blank.clone();
                img[y].fill(BLUE);
                cases.push(img);
            }
            // A vertical line on each column.
            for x in 0..w {
                let mut img = blank.clone();
                for row in &mut img {
                    row[x] = BLUE;
                }
                cases.push(img);
            }
            // A diagonal, and a frame of 1-pixel lines.
            let mut diag = blank.clone();
            let mut frame = blank.clone();
            for (y, row) in diag.iter_mut().enumerate() {
                row[y % w] = WHITE ^ background ^ BLUE;
            }
            for (y, row) in frame.iter_mut().enumerate() {
                for (x, px) in row.iter_mut().enumerate() {
                    if x == 0 || y == 0 || x == w - 1 || y == h - 1 {
                        *px = BLUE;
                    }
                }
            }
            cases.push(diag);
            cases.push(frame);
            for img in cases {
                replay(&img);
            }
        }
    }
}

/// An order that starts on the first row keeps the rule of the first row
/// past its end ([MS-RDPBCGR] 3.1.9 pseudo-code): a foreground run of 8
/// pixels over two rows of 4 writes the plain foreground on both.
#[test]
fn first_row_rule_lasts_for_the_whole_order() {
    // SET_FG_FG_RUN (lite) of 8 with foreground 0x1234.
    let stream = [0xC8, 0x34, 0x12];
    assert_eq!(decode(&stream, 4, 2, 16).unwrap(), vec![0x1234; 8]);
    // A background run on the second row copies the row above; two
    // background runs in a row insert one foreground pixel (white by
    // default) between them, XORed with the row above.
    let stream = [0x64, 0x07, 0x00, 0x02, 0x02];
    let out = decode(&stream, 4, 2, 16).unwrap();
    assert_eq!(&out[..4], &[7; 4]);
    assert_eq!(&out[4..], &[7, 7, 7 ^ 0xFFFF, 7]);
}

#[test]
fn malformed_streams_are_refused() {
    assert_eq!(decode(&[0xF5], 4, 1, 16), Err(RleError::UnknownOrder(0xF5)));
    assert_eq!(decode(&[0x85, 1, 2], 4, 1, 16), Err(RleError::Truncated));
    assert_eq!(decode(&[0x68, 1, 0], 4, 1, 16), Err(RleError::Overflow));
    assert_eq!(decode(&[0x62, 1, 0], 4, 1, 16), Err(RleError::Incomplete));
    assert_eq!(decode(&[], 4, 1, 8), Err(RleError::Depth));
    let mut screen = Screen::new(8, 8);
    assert_eq!(
        screen.apply_update(&update(6, 0, 4, 1, 16, &[0x64, 1, 0])),
        Err(BitmapError::OutOfScreen)
    );
    assert_eq!(screen.apply_update(&[1, 0]), Err(BitmapError::Malformed));
    // A bitmap larger than the screen (plus the row padding) is refused
    // before its pixels are allocated: 65535 × 65535 here.
    let mut huge = update(0, 0, 1, 1, 16, &[0x61, 0, 0]);
    huge[12..16].copy_from_slice(&[0xFF; 4]);
    assert_eq!(screen.apply_update(&huge), Err(BitmapError::Malformed));
    let mut padded = update(0, 0, 1, 1, 16, &[0x64, 1, 0]);
    padded[12..14].copy_from_slice(&4u16.to_le_bytes());
    assert_eq!(screen.apply_update(&padded).unwrap().len(), 1);
    padded[12..14].copy_from_slice(&12u16.to_le_bytes());
    assert_eq!(screen.apply_update(&padded), Err(BitmapError::Malformed));
}

#[test]
fn raw_bitmaps_and_depths() {
    // 2 × 2 at 24 bpp, rows padded to 8 bytes, bottom-up.
    let mut data = Vec::new();
    for v in [[0, 0, 255u8], [0, 255, 0]] {
        data.extend_from_slice(&v);
    }
    data.extend_from_slice(&[0, 0]);
    for v in [[255u8, 0, 0], [255, 255, 255]] {
        data.extend_from_slice(&v);
    }
    data.extend_from_slice(&[0, 0]);
    let mut out = Vec::new();
    for v in [
        1u16,
        1,
        0,
        0,
        1,
        1,
        2,
        2,
        24,
        0,
        u16::try_from(data.len()).unwrap(),
    ] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&data);
    let mut screen = Screen::new(2, 2);
    screen.apply_update(&out).unwrap();
    // Top row = last row sent.
    assert_eq!(screen.pixel(0, 0), [0, 0, 255, 255]);
    assert_eq!(screen.pixel(1, 0), [255, 255, 255, 255]);
    assert_eq!(screen.pixel(0, 1), [255, 0, 0, 255]);
    assert_eq!(screen.pixel(1, 1), [0, 255, 0, 255]);
}

/// The corpus of `web_rdp_bitmap`, replayed on the stable toolchain; its
/// seed is a valid update.
#[test]
fn replay_web_rdp_bitmap_corpus() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/web_rdp_bitmap");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let data = std::fs::read(entry.unwrap().path()).unwrap();
        fuzz(&data);
        count += 1;
    }
    assert!(count > 0);
    let seed = std::fs::read(dir.join("seed-rle-16bpp")).unwrap();
    assert_eq!(Screen::new(64, 64).apply_update(&seed).unwrap().len(), 1);
}

proptest! {
    /// Any image goes through the encoder and back, at every depth.
    #[test]
    fn rle_round_trips(
        w in 1usize..40,
        h in 1usize..12,
        bpp in prop::sample::select(vec![15u16, 16, 24, 32]),
        seed in prop::collection::vec(0u32..4, 1..480),
    ) {
        let palette = [0u32, 0x1F, 0x7C00, 0x00AB_CDEF];
        let mask = match bpp { 15 => 0x7FFF, 16 => 0xFFFF, 24 | 32 => 0x00FF_FFFF, _ => 0 };
        let px: Vec<u32> = (0..w * h).map(|i| palette[seed[i % seed.len()] as usize] & mask).collect();
        let data = rle(&px, w, bpp);
        prop_assert_eq!(decode(&data, w, h, bpp).unwrap(), px);
    }

    /// Arbitrary bytes never panic.
    #[test]
    fn rle_never_panics(data in prop::collection::vec(any::<u8>(), 0..256), w in 1usize..32, h in 1usize..8) {
        let _ = decode(&data, w, h, 16);
        let _ = Screen::new(32, 8).apply_update(&data);
    }
}

#[test]
fn the_portal_draws_only_what_changed() {
    // Two pixels wide, one high.
    let two = |x, y| update(x, y, 2, 1, 16, &rle(&[0x1234, 0x5678], 2, 16));
    let mut screen = Screen::new(16, 8);
    assert_eq!(screen.take_changed(), None);
    screen.apply_update(&two(3, 2)).unwrap();
    let rect = screen.take_changed().unwrap();
    assert_eq!((rect.x, rect.y, rect.width, rect.height), (3, 2, 2, 1));
    assert_eq!(
        screen.region(rect).unwrap(),
        [screen.pixel(3, 2), screen.pixel(4, 2)].concat()
    );
    assert_eq!(screen.take_changed(), None);
    // Several updates before a drawing: one rectangle holds them all.
    screen.apply_update(&two(3, 2)).unwrap();
    screen.apply_update(&two(10, 6)).unwrap();
    let rect = screen.take_changed().unwrap();
    assert_eq!((rect.x, rect.y, rect.width, rect.height), (3, 2, 9, 5));
    let pixels = screen.region(rect).unwrap();
    assert_eq!(pixels.len(), 9 * 5 * 4);
    assert_eq!(pixels[..4], screen.pixel(3, 2));
    assert_eq!(pixels[(9 * 5 - 1) * 4..], screen.pixel(11, 6));
    // Never out of the screen.
    let out = Dirty { x: 15, ..rect };
    assert_eq!(screen.region(out), Err(BitmapError::OutOfScreen));
}
