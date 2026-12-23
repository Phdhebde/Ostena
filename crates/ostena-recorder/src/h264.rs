//! A small H.264 encoder for the recording of a VNC screen (ADR-0029,
//! section 10): the agent records the screen it decoded, at a low frame
//! rate, readable by common players and by `WebCodecs` in the portal.
//!
//! **Lossless macroblocks, no transform.** The stream is Constrained
//! Baseline (CAVLC, one slice per picture, one reference picture, picture
//! order from the frame number, deblocking disabled); each macroblock is
//! one of:
//!
//! - **`P_Skip`** when it did not change since the previous picture: every
//!   motion vector of the stream is zero, so the copy is exact;
//! - **Intra 16×16 without residual** (vertical, horizontal, or DC at the
//!   top-left corner) when it is of one colour and the edge of its
//!   neighbour has exactly that colour: its prediction is exact;
//! - **`I_PCM`** otherwise: its samples as they are.
//!
//! Nothing is quantized: the decoded picture is, sample for sample, the
//! screen converted to YCbCr 4:2:0 (BT.709, limited range), which the
//! encoder keeps as its reconstruction ([`Encoder::reconstruction`]). The
//! cost is the volume of what changes (384 bytes per changed macroblock
//! that is not of one colour), bounded per picture ([`Encoder::new`]):
//! past the budget, the remaining changed macroblocks stay changed and go
//! into the next picture.
//!
//! The output is Annex B, the parameter sets in band before each IDR
//! picture. Pure computation: no I/O, no allocation per macroblock.

use crate::RecorderError;

/// Bytes of an `I_PCM` macroblock (4:2:0, 8 bits).
const PCM_BYTES: usize = 384;
/// Largest cost of a macroblock in a slice, bytes (`I_PCM`, its type and
/// alignment).
const MB_MAX_BYTES: usize = PCM_BYTES + 4;
/// `log2_max_frame_num`.
const LOG2_MAX_FRAME_NUM: u32 = 16;
/// `mb_type` of `I_PCM` in an I slice; P slices add [`P_INTRA_OFFSET`].
const MB_I_PCM: u32 = 25;
/// Offset of the intra macroblock types in a P slice.
const P_INTRA_OFFSET: u32 = 5;
/// Smallest budget of a picture: one macroblock, and the slice header.
const MIN_BUDGET: usize = 4 * 1024;

/// NAL unit types.
const NAL_SLICE: u8 = 1;
const NAL_IDR: u8 = 5;
const NAL_SPS: u8 = 7;
const NAL_PPS: u8 = 8;

/// A prediction of a macroblock of one colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Intra {
    /// Intra 16×16 vertical (chroma vertical).
    Vertical,
    /// Intra 16×16 horizontal (chroma horizontal).
    Horizontal,
    /// Intra 16×16 DC without neighbours (chroma DC): 128 everywhere.
    Dc,
}

impl Intra {
    /// `Intra16x16PredMode`.
    const fn luma(self) -> u32 {
        match self {
            Self::Vertical => 0,
            Self::Horizontal => 1,
            Self::Dc => 2,
        }
    }

    /// `intra_chroma_pred_mode`.
    const fn chroma(self) -> u32 {
        match self {
            Self::Vertical => 2,
            Self::Horizontal => 1,
            Self::Dc => 0,
        }
    }
}

/// How a macroblock was coded in the current picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Coded {
    Skip,
    Pcm,
    Intra,
}

/// What [`Encoder::encode`] wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Picture {
    /// An IDR picture (with its parameter sets): a key frame.
    pub key: bool,
    /// Macroblocks coded (not skipped).
    pub coded: usize,
    /// Of them, as `I_PCM`.
    pub pcm: usize,
    /// Changed macroblocks left for the next picture (budget reached).
    pub left: usize,
}

/// An RBSP being written, bit after bit.
#[derive(Debug, Default)]
struct Bits {
    buf: Vec<u8>,
    cur: u8,
    used: u32,
}

impl Bits {
    fn with_capacity(n: usize) -> Self {
        Self {
            buf: Vec::with_capacity(n),
            cur: 0,
            used: 0,
        }
    }

    fn bit(&mut self, b: bool) {
        self.cur = (self.cur << 1) | u8::from(b);
        self.used += 1;
        if self.used == 8 {
            self.buf.push(self.cur);
            self.cur = 0;
            self.used = 0;
        }
    }

    /// The `n` low bits of `v`, most significant first (`n` ≤ 32).
    fn put(&mut self, v: u32, n: u32) {
        for i in (0..n).rev() {
            self.bit((v >> i) & 1 == 1);
        }
    }

    /// `ue(v)`.
    fn ue(&mut self, v: u32) {
        let x = u64::from(v) + 1;
        let len = 64 - x.leading_zeros();
        for _ in 1..len {
            self.bit(false);
        }
        for i in (0..len).rev() {
            self.bit((x >> i) & 1 == 1);
        }
    }

    /// `se(v)`.
    fn se(&mut self, v: i32) {
        let k = if v > 0 {
            2 * v.unsigned_abs() - 1
        } else {
            2 * v.unsigned_abs()
        };
        self.ue(k);
    }

    fn aligned(&self) -> bool {
        self.used == 0
    }

    fn align_zero(&mut self) {
        while !self.aligned() {
            self.bit(false);
        }
    }

    /// Whole bytes, once aligned.
    fn bytes(&mut self, data: &[u8]) {
        debug_assert!(self.aligned());
        self.buf.extend_from_slice(data);
    }

    /// `rbsp_trailing_bits`, then the bytes.
    fn finish(mut self) -> Vec<u8> {
        self.bit(true);
        self.align_zero();
        self.buf
    }

    fn len(&self) -> usize {
        self.buf.len() + 1
    }
}

/// A NAL unit: start code, header, the RBSP with its emulation prevention.
fn nal(out: &mut Vec<u8>, ref_idc: u8, kind: u8, rbsp: &[u8]) {
    out.extend_from_slice(&[0, 0, 0, 1, (ref_idc << 5) | kind]);
    let mut zeros = 0;
    for &b in rbsp {
        if zeros >= 2 && b <= 3 {
            out.push(3);
            zeros = 0;
        }
        out.push(b);
        zeros = if b == 0 { zeros + 1 } else { 0 };
    }
}

/// RGB (`0x00RRGGBB`) to Y, BT.709 limited range.
fn luma(p: u32) -> u8 {
    let (r, g, b) = ((p >> 16) & 0xff, (p >> 8) & 0xff, p & 0xff);
    // 16..=235: the weights add up to 220/256 of 255.
    u8::try_from(16 + ((47 * r + 157 * g + 16 * b + 128) >> 8)).unwrap_or(235)
}

/// RGB to (Cb, Cr) × 4, before the average of four pixels: the weights of
/// each sum to zero, so a grey has 128 exactly.
fn chroma(p: u32) -> (i32, i32) {
    let [_, r, g, b] = p.to_be_bytes().map(i32::from);
    (-26 * r - 86 * g + 112 * b, 112 * r - 102 * g - 10 * b)
}

/// The average of four chroma sums, as a sample (16..=240).
fn chroma_sample(sum4: i32) -> u8 {
    // sum4 is four times the weighted value, scaled by 256.
    let v = 128 + ((sum4 + 512) >> 10);
    u8::try_from(v.clamp(16, 240)).unwrap_or(128)
}

/// Encodes a screen of a fixed size; a new size is a new encoder.
#[derive(Debug)]
pub struct Encoder {
    width: u16,
    height: u16,
    mb_w: usize,
    mb_h: usize,
    budget: usize,
    /// The decoded picture, as a decoder has it.
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
    /// Changed macroblocks, not yet coded.
    dirty: Vec<bool>,
    dirty_count: usize,
    coded: Vec<Coded>,
    idr: bool,
    idr_id: u32,
    frame_num: u32,
}

impl Encoder {
    /// An encoder for a `width` × `height` screen; a picture writes at most
    /// about `budget` bytes (4 Kio at least). The first picture is an IDR
    /// picture of the whole screen.
    ///
    /// # Errors
    ///
    /// [`RecorderError::Limit`] for an empty screen.
    pub fn new(width: u16, height: u16, budget: usize) -> Result<Self, RecorderError> {
        if width == 0 || height == 0 {
            return Err(RecorderError::Limit("écran vide"));
        }
        let mb_w = usize::from(width).div_ceil(16);
        let mb_h = usize::from(height).div_ceil(16);
        let mbs = mb_w * mb_h;
        Ok(Self {
            width,
            height,
            mb_w,
            mb_h,
            budget: budget.max(MIN_BUDGET),
            y: vec![0; mbs * 256],
            u: vec![0; mbs * 64],
            v: vec![0; mbs * 64],
            dirty: vec![true; mbs],
            dirty_count: mbs,
            coded: vec![Coded::Skip; mbs],
            idr: true,
            idr_id: 0,
            frame_num: 0,
        })
    }

    /// Width of the screen.
    pub fn width(&self) -> u16 {
        self.width
    }

    /// Height of the screen.
    pub fn height(&self) -> u16 {
        self.height
    }

    /// Marks a rectangle of the screen as changed (clipped to the screen).
    pub fn mark(&mut self, x: u16, y: u16, width: u16, height: u16) {
        if width == 0 || height == 0 || x >= self.width || y >= self.height {
            return;
        }
        let x1 = (usize::from(x) + usize::from(width)).min(usize::from(self.width));
        let y1 = (usize::from(y) + usize::from(height)).min(usize::from(self.height));
        for my in usize::from(y) / 16..y1.div_ceil(16) {
            for mx in usize::from(x) / 16..x1.div_ceil(16) {
                let i = my * self.mb_w + mx;
                if !self.dirty[i] {
                    self.dirty[i] = true;
                    self.dirty_count += 1;
                }
            }
        }
    }

    /// The next picture is an IDR picture of the whole screen.
    pub fn refresh(&mut self) {
        self.idr = true;
    }

    /// Whether something changed since the last picture (or an IDR picture
    /// is due).
    pub fn pending(&self) -> bool {
        self.idr || self.dirty_count > 0
    }

    /// The decoded picture: Y, Cb and Cr planes of the coded size
    /// (macroblocks), rows of `16 × macroblocks` and `8 × macroblocks`.
    pub fn reconstruction(&self) -> (&[u8], &[u8], &[u8]) {
        (&self.y, &self.u, &self.v)
    }

    /// The coded size, in pixels (multiples of 16).
    pub fn coded_size(&self) -> (usize, usize) {
        (self.mb_w * 16, self.mb_h * 16)
    }

    /// The size a decoder shows: the screen, its odd sides rounded up
    /// (4:2:0 crops by two pixels).
    pub fn display_size(&self) -> (usize, usize) {
        (
            usize::from(self.width).next_multiple_of(2),
            usize::from(self.height).next_multiple_of(2),
        )
    }

    /// Encodes the screen `pixels` (`0x00RRGGBB`, `width × height`, row
    /// after row) into `out`, as one access unit; `None` (nothing written)
    /// when nothing changed.
    ///
    /// # Errors
    ///
    /// [`RecorderError::Limit`] when `pixels` is not of the screen size.
    pub fn encode(
        &mut self,
        pixels: &[u32],
        out: &mut Vec<u8>,
    ) -> Result<Option<Picture>, RecorderError> {
        if pixels.len() != usize::from(self.width) * usize::from(self.height) {
            return Err(RecorderError::Limit("écran d'une autre taille"));
        }
        if !self.pending() {
            return Ok(None);
        }
        let key = self.idr;
        if key {
            self.idr = false;
            self.dirty.fill(true);
            self.dirty_count = self.dirty.len();
            self.frame_num = 0;
            nal(out, 3, NAL_SPS, &self.sps());
            nal(out, 3, NAL_PPS, &pps());
        }
        let mut bits = Bits::with_capacity(self.budget.min(self.dirty_count * MB_MAX_BYTES + 64));
        self.slice_header(&mut bits, key);
        let mut picture = Picture {
            key,
            coded: 0,
            pcm: 0,
            left: 0,
        };
        let mut skip_run = 0u32;
        let mut block = [0u8; PCM_BYTES];
        for my in 0..self.mb_h {
            for mx in 0..self.mb_w {
                let i = my * self.mb_w + mx;
                if !key && !self.dirty[i] {
                    self.coded[i] = Coded::Skip;
                    skip_run += 1;
                    continue;
                }
                self.source(pixels, mx, my, &mut block);
                if !key && self.same(mx, my, &block) {
                    self.clean(i);
                    self.coded[i] = Coded::Skip;
                    skip_run += 1;
                    continue;
                }
                let fits = bits.len() + MB_MAX_BYTES <= self.budget;
                let intra = uniform(&block).and_then(|c| self.exact(mx, my, c));
                let choice = match (intra, fits) {
                    (Some(p), _) => Some((p, true)),
                    (None, true) => None,
                    // Past the budget: skipped in a P picture; in an IDR
                    // picture (no skip), predicted from its neighbour and
                    // left changed.
                    (None, false) if !key => {
                        self.coded[i] = Coded::Skip;
                        skip_run += 1;
                        picture.left += 1;
                        continue;
                    }
                    (None, false) => Some((filler(mx, my), false)),
                };
                if !key {
                    bits.ue(skip_run);
                    skip_run = 0;
                }
                let offset = if key { 0 } else { P_INTRA_OFFSET };
                if let Some((p, exact)) = choice {
                    self.intra(&mut bits, mx, my, p, offset);
                    if exact {
                        self.clean(i);
                    } else {
                        picture.left += 1;
                    }
                } else {
                    bits.ue(MB_I_PCM + offset);
                    bits.align_zero();
                    bits.bytes(&block);
                    self.store(mx, my, &block);
                    self.coded[i] = Coded::Pcm;
                    self.clean(i);
                    picture.pcm += 1;
                }
                picture.coded += 1;
            }
        }
        if !key && skip_run > 0 {
            bits.ue(skip_run);
        }
        if !key && picture.coded == 0 {
            // Every changed macroblock was the same after all: no picture.
            return Ok(None);
        }
        let rbsp = bits.finish();
        if key {
            nal(out, 3, NAL_IDR, &rbsp);
            self.idr_id = (self.idr_id + 1) & 0xffff;
        } else {
            nal(out, 2, NAL_SLICE, &rbsp);
        }
        self.frame_num = (self.frame_num + 1) & ((1 << LOG2_MAX_FRAME_NUM) - 1);
        Ok(Some(picture))
    }

    fn clean(&mut self, i: usize) {
        if self.dirty[i] {
            self.dirty[i] = false;
            self.dirty_count -= 1;
        }
    }

    /// Writes an Intra 16×16 macroblock without residual, and its
    /// prediction into the reconstruction.
    fn intra(&mut self, bits: &mut Bits, mx: usize, my: usize, p: Intra, offset: u32) {
        // mb_type: 1 + mode, coded block patterns zero.
        bits.ue(offset + 1 + p.luma());
        bits.ue(p.chroma());
        // mb_qp_delta.
        bits.se(0);
        // Intra16x16DCLevel, no coefficient: coeff_token for its nC. A
        // neighbour in `I_PCM` counts 16 coefficients, any other here 0.
        let left = (mx > 0).then(|| self.coded[my * self.mb_w + mx - 1]);
        let top = (my > 0).then(|| self.coded[(my - 1) * self.mb_w + mx]);
        let n = |c: Option<Coded>| c.map(|c| if c == Coded::Pcm { 16 } else { 0 });
        let nc = match (n(left), n(top)) {
            (Some(a), Some(b)) => (a + b + 1) >> 1,
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => 0,
        };
        if nc >= 8 {
            bits.put(0b00_0011, 6);
        } else {
            bits.put(1, 1);
        }
        self.predict(mx, my, p);
        self.coded[my * self.mb_w + mx] = Coded::Intra;
    }

    /// The prediction `p` of a macroblock, into the reconstruction.
    fn predict(&mut self, mx: usize, my: usize, p: Intra) {
        let (yw, cw) = (self.mb_w * 16, self.mb_w * 8);
        for (plane, size, w) in [
            (&mut self.y, 16, yw),
            (&mut self.u, 8, cw),
            (&mut self.v, 8, cw),
        ] {
            let (x0, y0) = (mx * size, my * size);
            for dy in 0..size {
                for dx in 0..size {
                    let value = match p {
                        Intra::Vertical => plane[(y0 - 1) * w + x0 + dx],
                        Intra::Horizontal => plane[(y0 + dy) * w + x0 - 1],
                        Intra::Dc => 128,
                    };
                    plane[(y0 + dy) * w + x0 + dx] = value;
                }
            }
        }
    }

    /// An exact prediction of a macroblock of the colour `c`, if any.
    fn exact(&self, mx: usize, my: usize, c: (u8, u8, u8)) -> Option<Intra> {
        let (yw, cw) = (self.mb_w * 16, self.mb_w * 8);
        if mx == 0 && my == 0 {
            return (c == (128, 128, 128)).then_some(Intra::Dc);
        }
        if my > 0 {
            let row = |plane: &[u8], size: usize, w: usize, v: u8| {
                plane[(my * size - 1) * w + mx * size..][..size]
                    .iter()
                    .all(|&s| s == v)
            };
            if row(&self.y, 16, yw, c.0) && row(&self.u, 8, cw, c.1) && row(&self.v, 8, cw, c.2) {
                return Some(Intra::Vertical);
            }
        }
        if mx > 0 {
            let column = |plane: &[u8], size: usize, w: usize, v: u8| {
                (0..size).all(|dy| plane[(my * size + dy) * w + mx * size - 1] == v)
            };
            if column(&self.y, 16, yw, c.0)
                && column(&self.u, 8, cw, c.1)
                && column(&self.v, 8, cw, c.2)
            {
                return Some(Intra::Horizontal);
            }
        }
        None
    }

    /// The samples of a macroblock of the screen: Y (16 × 16), Cb, Cr
    /// (8 × 8), the edge pixels repeated past the screen.
    fn source(&self, pixels: &[u32], mx: usize, my: usize, block: &mut [u8; PCM_BYTES]) {
        let (w, h) = (usize::from(self.width), usize::from(self.height));
        let at = |x: usize, y: usize| pixels[y.min(h - 1) * w + x.min(w - 1)];
        let (x0, y0) = (mx * 16, my * 16);
        for dy in 0..16 {
            for dx in 0..16 {
                block[dy * 16 + dx] = luma(at(x0 + dx, y0 + dy));
            }
        }
        for cy in 0..8 {
            for cx in 0..8 {
                let (mut cb, mut cr) = (0, 0);
                for (dx, dy) in [(0, 0), (1, 0), (0, 1), (1, 1)] {
                    let (b, r) = chroma(at(x0 + 2 * cx + dx, y0 + 2 * cy + dy));
                    cb += b;
                    cr += r;
                }
                block[256 + cy * 8 + cx] = chroma_sample(cb);
                block[320 + cy * 8 + cx] = chroma_sample(cr);
            }
        }
    }

    /// Whether the reconstruction already has these samples.
    fn same(&self, mx: usize, my: usize, block: &[u8; PCM_BYTES]) -> bool {
        let (yw, cw) = (self.mb_w * 16, self.mb_w * 8);
        (0..16).all(|dy| self.y[(my * 16 + dy) * yw + mx * 16..][..16] == block[dy * 16..][..16])
            && (0..8).all(|dy| {
                self.u[(my * 8 + dy) * cw + mx * 8..][..8] == block[256 + dy * 8..][..8]
                    && self.v[(my * 8 + dy) * cw + mx * 8..][..8] == block[320 + dy * 8..][..8]
            })
    }

    /// Puts the samples of a macroblock into the reconstruction.
    fn store(&mut self, mx: usize, my: usize, block: &[u8; PCM_BYTES]) {
        let (yw, cw) = (self.mb_w * 16, self.mb_w * 8);
        for dy in 0..16 {
            self.y[(my * 16 + dy) * yw + mx * 16..][..16].copy_from_slice(&block[dy * 16..][..16]);
        }
        for dy in 0..8 {
            self.u[(my * 8 + dy) * cw + mx * 8..][..8].copy_from_slice(&block[256 + dy * 8..][..8]);
            self.v[(my * 8 + dy) * cw + mx * 8..][..8].copy_from_slice(&block[320 + dy * 8..][..8]);
        }
    }

    /// `level_idc`: the smallest level whose frame size holds the screen
    /// (5.2 above, which common decoders read anyway).
    fn level(&self) -> u32 {
        let side = self.mb_w.max(self.mb_h);
        let need = (self.mb_w * self.mb_h).max(side * side / 8);
        match need {
            0..=1_620 => 31,
            1_621..=3_600 => 32,
            3_601..=8_192 => 40,
            8_193..=22_080 => 50,
            22_081..=36_864 => 51,
            _ => 52,
        }
    }

    fn sps(&self) -> Vec<u8> {
        let mut b = Bits::with_capacity(32);
        // Constrained Baseline: profile 66, constraint_set0 and 1.
        b.put(66, 8);
        b.put(0b1100_0000, 8);
        b.put(self.level(), 8);
        b.ue(0); // seq_parameter_set_id
        b.ue(LOG2_MAX_FRAME_NUM - 4);
        b.ue(2); // pic_order_cnt_type: from frame_num
        b.ue(1); // max_num_ref_frames
        b.bit(false); // gaps_in_frame_num_value_allowed_flag
        b.ue(u32::try_from(self.mb_w - 1).unwrap_or(u32::MAX));
        b.ue(u32::try_from(self.mb_h - 1).unwrap_or(u32::MAX));
        b.bit(true); // frame_mbs_only_flag
        b.bit(true); // direct_8x8_inference_flag
        let (cw, ch) = self.coded_size();
        let (dw, dh) = self.display_size();
        let crop = (cw != dw) || (ch != dh);
        b.bit(crop);
        if crop {
            // In units of two pixels (4:2:0).
            b.ue(0);
            b.ue(u32::try_from((cw - dw) / 2).unwrap_or(0));
            b.ue(0);
            b.ue(u32::try_from((ch - dh) / 2).unwrap_or(0));
        }
        // VUI: BT.709 limited range; no reordering, one picture buffered,
        // so a decoder shows each picture at once.
        b.bit(true);
        b.bit(false); // aspect_ratio_info_present_flag
        b.bit(false); // overscan_info_present_flag
        b.bit(true); // video_signal_type_present_flag
        b.put(5, 3); // video_format: unspecified
        b.bit(false); // video_full_range_flag
        b.bit(true); // colour_description_present_flag
        b.put(1, 8); // colour_primaries: BT.709
        b.put(1, 8); // transfer_characteristics: BT.709
        b.put(1, 8); // matrix_coefficients: BT.709
        b.bit(false); // chroma_loc_info_present_flag
        b.bit(false); // timing_info_present_flag
        b.bit(false); // nal_hrd_parameters_present_flag
        b.bit(false); // vcl_hrd_parameters_present_flag
        b.bit(false); // pic_struct_present_flag
        b.bit(true); // bitstream_restriction_flag
        b.bit(true); // motion_vectors_over_pic_boundaries_flag
        b.ue(0); // max_bytes_per_pic_denom
        b.ue(0); // max_bits_per_mb_denom
        b.ue(1); // log2_max_mv_length_horizontal
        b.ue(1); // log2_max_mv_length_vertical
        b.ue(0); // max_num_reorder_frames
        b.ue(1); // max_dec_frame_buffering
        b.finish()
    }

    fn slice_header(&self, b: &mut Bits, key: bool) {
        b.ue(0); // first_mb_in_slice
        b.ue(if key { 7 } else { 5 }); // I or P, the whole picture
        b.ue(0); // pic_parameter_set_id
        b.put(self.frame_num, LOG2_MAX_FRAME_NUM);
        if key {
            b.ue(self.idr_id);
        } else {
            b.bit(false); // num_ref_idx_active_override_flag
            b.bit(false); // ref_pic_list_modification_flag_l0
        }
        // dec_ref_pic_marking
        if key {
            b.bit(false); // no_output_of_prior_pics_flag
            b.bit(false); // long_term_reference_flag
        } else {
            b.bit(false); // adaptive_ref_pic_marking_mode_flag: sliding window
        }
        b.se(0); // slice_qp_delta
        b.ue(1); // disable_deblocking_filter_idc: off
    }
}

fn pps() -> Vec<u8> {
    let mut b = Bits::with_capacity(8);
    b.ue(0); // pic_parameter_set_id
    b.ue(0); // seq_parameter_set_id
    b.bit(false); // entropy_coding_mode_flag: CAVLC
    b.bit(false); // bottom_field_pic_order_in_frame_present_flag
    b.ue(0); // num_slice_groups_minus1
    b.ue(0); // num_ref_idx_l0_default_active_minus1
    b.ue(0); // num_ref_idx_l1_default_active_minus1
    b.bit(false); // weighted_pred_flag
    b.put(0, 2); // weighted_bipred_idc
    b.se(0); // pic_init_qp_minus26
    b.se(0); // pic_init_qs_minus26
    b.se(0); // chroma_qp_index_offset
    b.bit(true); // deblocking_filter_control_present_flag
    b.bit(false); // constrained_intra_pred_flag
    b.bit(false); // redundant_pic_cnt_present_flag
    b.finish()
}

/// The colour of a macroblock of one colour.
fn uniform(block: &[u8; PCM_BYTES]) -> Option<(u8, u8, u8)> {
    let (y, rest) = block.split_at(256);
    let (u, v) = rest.split_at(64);
    let one = |s: &[u8]| s.iter().all(|&x| x == s[0]).then_some(s[0]);
    Some((one(y)?, one(u)?, one(v)?))
}

/// The prediction of a macroblock past the budget of an IDR picture.
fn filler(mx: usize, my: usize) -> Intra {
    if my > 0 {
        Intra::Vertical
    } else if mx > 0 {
        Intra::Horizontal
    } else {
        Intra::Dc
    }
}

#[cfg(test)]
mod tests;
