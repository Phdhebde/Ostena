//! A minimal H.264 encoder for the tests (ADR-0019 section 7): Constrained
//! Baseline, CAVLC, macroblocks in `I_PCM` (raw samples) or skipped. No
//! library, no capture: what the tests send is generated here, and stays
//! decodable by `WebCodecs` and by the usual players.
//!
//! - [`Encoder::idr`]: SPS, PPS and an IDR picture whose every macroblock
//!   is `I_PCM`, with the samples a function gives;
//! - [`Encoder::p_frame`]: a P picture where the listed macroblocks are
//!   `I_PCM` and every other one is skipped (copied from the previous
//!   picture): small frames for the latency bench.

/// MSB-first bit writer of an RBSP.
#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    current: u8,
    used: u8,
}

impl BitWriter {
    fn bit(&mut self, b: bool) {
        self.current = self.current << 1 | u8::from(b);
        self.used += 1;
        if self.used == 8 {
            self.bytes.push(self.current);
            self.current = 0;
            self.used = 0;
        }
    }

    fn bits(&mut self, value: u32, n: u8) {
        for i in (0..n).rev() {
            self.bit(value >> i & 1 == 1);
        }
    }

    /// Unsigned Exp-Golomb.
    fn ue(&mut self, value: u32) {
        let v = value + 1;
        let len = 32 - v.leading_zeros();
        for _ in 1..len {
            self.bit(false);
        }
        self.bits(v, u8::try_from(len).unwrap_or(32));
    }

    /// Signed Exp-Golomb.
    fn se(&mut self, value: i32) {
        let mapped = if value > 0 {
            value.unsigned_abs() * 2 - 1
        } else {
            value.unsigned_abs() * 2
        };
        self.ue(mapped);
    }

    fn aligned(&self) -> bool {
        self.used == 0
    }

    fn align_zero(&mut self) {
        while !self.aligned() {
            self.bit(false);
        }
    }

    fn byte(&mut self, b: u8) {
        debug_assert!(self.aligned());
        self.bytes.push(b);
    }

    /// `rbsp_trailing_bits`.
    fn finish(mut self) -> Vec<u8> {
        self.bit(true);
        self.align_zero();
        self.bytes
    }
}

/// A NAL unit in Annex B: start code, header, RBSP with emulation
/// prevention.
fn nal(out: &mut Vec<u8>, ref_idc: u8, kind: u8, rbsp: &[u8]) {
    out.extend_from_slice(&[0, 0, 0, 1, ref_idc << 5 | kind]);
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

/// Samples of a picture: luma at `(x, y)`, then the chroma of the 2 × 2
/// block at `(x / 2, y / 2)`.
pub trait Picture {
    /// Luma, 1 to 255.
    fn luma(&self, x: u32, y: u32) -> u8;
    /// Blue and red chroma, 1 to 255.
    fn chroma(&self, cx: u32, cy: u32) -> (u8, u8);
}

impl<F: Fn(u32, u32) -> (u8, u8, u8)> Picture for F {
    fn luma(&self, x: u32, y: u32) -> u8 {
        self(x, y).0
    }

    fn chroma(&self, cx: u32, cy: u32) -> (u8, u8) {
        let (_, u, v) = self(cx * 2, cy * 2);
        (u, v)
    }
}

/// The encoder of one stream.
#[derive(Debug)]
pub struct Encoder {
    width: u32,
    height: u32,
    frame_num: u32,
    idr_id: u32,
}

impl Encoder {
    /// A stream of `width` × `height` pixels (cropped from whole
    /// macroblocks when not a multiple of 16; even sizes only).
    ///
    /// # Panics
    ///
    /// For an odd or empty size (test helper).
    pub fn new(width: u32, height: u32) -> Self {
        assert!(width > 0 && height > 0 && width.is_multiple_of(2) && height.is_multiple_of(2));
        Self {
            width,
            height,
            frame_num: 0,
            idr_id: 0,
        }
    }

    fn mbs(&self) -> (u32, u32) {
        (self.width.div_ceil(16), self.height.div_ceil(16))
    }

    fn sps(&self) -> Vec<u8> {
        let (mw, mh) = self.mbs();
        let mut w = BitWriter::default();
        w.bits(66, 8); // profile_idc: Baseline
        w.bits(0b1100_0000, 8); // constraint_set0 and 1: Constrained Baseline
        w.bits(if mw * mh > 3600 { 50 } else { 40 }, 8); // level_idc
        w.ue(0); // seq_parameter_set_id
        w.ue(0); // log2_max_frame_num_minus4
        w.ue(2); // pic_order_cnt_type
        w.ue(1); // max_num_ref_frames
        w.bit(false); // gaps_in_frame_num_value_allowed_flag
        w.ue(mw - 1);
        w.ue(mh - 1);
        w.bit(true); // frame_mbs_only_flag
        w.bit(true); // direct_8x8_inference_flag
        let (crop_r, crop_b) = ((mw * 16 - self.width) / 2, (mh * 16 - self.height) / 2);
        w.bit(crop_r != 0 || crop_b != 0);
        if crop_r != 0 || crop_b != 0 {
            w.ue(0);
            w.ue(crop_r);
            w.ue(0);
            w.ue(crop_b);
        }
        w.bit(false); // vui_parameters_present_flag
        w.finish()
    }

    fn pps() -> Vec<u8> {
        let mut w = BitWriter::default();
        w.ue(0); // pic_parameter_set_id
        w.ue(0); // seq_parameter_set_id
        w.bit(false); // entropy_coding_mode_flag: CAVLC
        w.bit(false); // bottom_field_pic_order_in_frame_present_flag
        w.ue(0); // num_slice_groups_minus1
        w.ue(0); // num_ref_idx_l0_default_active_minus1
        w.ue(0); // num_ref_idx_l1_default_active_minus1
        w.bit(false); // weighted_pred_flag
        w.bits(0, 2); // weighted_bipred_idc
        w.se(0); // pic_init_qp_minus26
        w.se(0); // pic_init_qs_minus26
        w.se(0); // chroma_qp_index_offset
        w.bit(true); // deblocking_filter_control_present_flag
        w.bit(false); // constrained_intra_pred_flag
        w.bit(false); // redundant_pic_cnt_present_flag
        w.finish()
    }

    fn pcm(w: &mut BitWriter, picture: &dyn Picture, mx: u32, my: u32) {
        w.align_zero(); // pcm_alignment_zero_bit
        for y in 0..16 {
            for x in 0..16 {
                w.byte(picture.luma(mx * 16 + x, my * 16 + y).max(1));
            }
        }
        let mut v = [0u8; 64];
        for y in 0..8 {
            for x in 0..8 {
                let (cb, cr) = picture.chroma(mx * 8 + x, my * 8 + y);
                w.byte(cb.max(1));
                v[(y * 8 + x) as usize] = cr.max(1);
            }
        }
        for b in v {
            w.byte(b);
        }
    }

    /// SPS, PPS and an IDR picture of `picture`.
    pub fn idr(&mut self, picture: &dyn Picture) -> Vec<u8> {
        self.key_picture(&|w, mx, my| {
            w.ue(25); // mb_type: I_PCM
            Self::pcm(w, picture, mx, my);
        })
    }

    /// SPS, PPS and an IDR picture all grey: one byte per macroblock, where
    /// [`Encoder::idr`] writes its 384 samples.
    pub fn grey_idr(&mut self) -> Vec<u8> {
        self.key_picture(&|w, _, _| {
            w.ue(3); // mb_type: I_16x16, DC prediction, no coefficient
            w.ue(0); // intra_chroma_pred_mode: DC
            w.se(0); // mb_qp_delta
            w.bit(true); // coeff_token of Intra16x16DCLevel: none
        })
    }

    fn key_picture(&mut self, macroblock: &dyn Fn(&mut BitWriter, u32, u32)) -> Vec<u8> {
        let mut out = Vec::new();
        nal(&mut out, 3, 7, &self.sps());
        nal(&mut out, 3, 8, &Self::pps());
        let mut w = BitWriter::default();
        w.ue(0); // first_mb_in_slice
        w.ue(7); // slice_type: I (all slices)
        w.ue(0); // pic_parameter_set_id
        w.bits(0, 4); // frame_num
        w.ue(self.idr_id); // idr_pic_id
        w.bit(false); // no_output_of_prior_pics_flag
        w.bit(false); // long_term_reference_flag
        w.se(0); // slice_qp_delta
        w.ue(1); // disable_deblocking_filter_idc
        let (mw, mh) = self.mbs();
        for my in 0..mh {
            for mx in 0..mw {
                macroblock(&mut w, mx, my);
            }
        }
        nal(&mut out, 3, 5, &w.finish());
        self.idr_id = (self.idr_id + 1) % 16;
        self.frame_num = 1;
        out
    }

    /// A P picture: the macroblocks `(mx, my)` of `blocks` (in raster
    /// order) in `I_PCM` from `picture`, every other one skipped.
    pub fn p_frame(&mut self, picture: &dyn Picture, blocks: &[(u32, u32)]) -> Vec<u8> {
        let (mw, mh) = self.mbs();
        let mut w = BitWriter::default();
        w.ue(0); // first_mb_in_slice
        w.ue(5); // slice_type: P (all slices)
        w.ue(0); // pic_parameter_set_id
        w.bits(self.frame_num % 16, 4); // frame_num
        w.bit(false); // num_ref_idx_active_override_flag
        w.bit(false); // ref_pic_list_modification_flag_l0
        w.bit(false); // adaptive_ref_pic_marking_mode_flag
        w.se(0); // slice_qp_delta
        w.ue(1); // disable_deblocking_filter_idc
        let mut sorted: Vec<u32> = blocks
            .iter()
            .filter(|(x, y)| *x < mw && *y < mh)
            .map(|(x, y)| y * mw + x)
            .collect();
        sorted.sort_unstable();
        sorted.dedup();
        let mut next = 0u32;
        for index in sorted {
            w.ue(index - next); // mb_skip_run
            w.ue(5 + 25); // mb_type: I_PCM in a P slice
            Self::pcm(&mut w, picture, index % mw, index / mw);
            next = index + 1;
        }
        if next < mw * mh {
            w.ue(mw * mh - next);
        }
        let mut out = Vec::new();
        nal(&mut out, 2, 1, &w.finish());
        self.frame_num = (self.frame_num + 1) % 16;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exp_golomb() {
        let mut w = BitWriter::default();
        for v in [0, 1, 2, 3, 25] {
            w.ue(v);
        }
        // 1 010 011 00100 000011010, then the stop bit.
        let bytes = w.finish();
        assert_eq!(bytes, [0b1010_0110, 0b0100_0000, 0b1101_0100]);
    }

    #[test]
    fn idr_layout_and_emulation_prevention() {
        let mut e = Encoder::new(32, 16);
        let flat = |_, _| (16u8, 128u8, 128u8);
        let stream = e.idr(&flat);
        // Three NAL units: SPS, PPS, IDR slice.
        let starts: Vec<usize> = stream
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == [0, 0, 0, 1])
            .map(|(i, _)| i)
            .collect();
        assert_eq!(starts.len(), 3);
        assert_eq!(stream[4] & 0x1f, 7);
        assert_eq!(stream[starts[1] + 4] & 0x1f, 8);
        assert_eq!(stream[starts[2] + 4] & 0x1f, 5);
        // Two macroblocks of 384 samples each, no forbidden sequence.
        assert!(stream.len() > 2 * 384);
        let mut bounds = starts.clone();
        bounds.push(stream.len());
        for pair in bounds.windows(2) {
            let payload = &stream[pair[0] + 4..pair[1]];
            assert!(
                !payload
                    .windows(3)
                    .any(|w| w[0] == 0 && w[1] == 0 && w[2] <= 2)
            );
        }
        // The grey one: a few bits per macroblock.
        assert!(e.grey_idr().len() < 40);
        let p = e.p_frame(&flat, &[(1, 0)]);
        assert_eq!(p[4] & 0x1f, 1);
        assert!(p.len() > 384 && p.len() < 450);
        let skip = e.p_frame(&flat, &[]);
        assert!(skip.len() < 16);
    }
}
