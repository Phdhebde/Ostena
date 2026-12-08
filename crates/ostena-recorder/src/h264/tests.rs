use std::path::PathBuf;
use std::process::Command;

use proptest::prelude::*;

use super::*;

fn ue_bits(v: u32) -> Vec<u8> {
    let mut b = Bits::default();
    b.ue(v);
    b.finish()
}

#[test]
fn exp_golomb_codes() {
    // ue: 0 → 1, 1 → 010, 2 → 011, 3 → 00100; then the stop bit.
    assert_eq!(ue_bits(0), [0b1100_0000]);
    assert_eq!(ue_bits(1), [0b0101_0000]);
    assert_eq!(ue_bits(2), [0b0111_0000]);
    assert_eq!(ue_bits(3), [0b0010_0100]);
    assert_eq!(ue_bits(25), [0b0000_1101, 0b0100_0000]);
    let mut b = Bits::default();
    b.se(1);
    b.se(-1);
    b.se(0);
    // 010 011 1, stop bit.
    assert_eq!(b.finish(), [0b0100_1111]);
}

#[test]
fn emulation_prevention() {
    let mut out = Vec::new();
    nal(&mut out, 3, NAL_SPS, &[0, 0, 0, 0, 0, 1, 0, 0, 4]);
    assert_eq!(out, [0, 0, 0, 1, 0x67, 0, 0, 3, 0, 0, 3, 0, 1, 0, 0, 4]);
}

#[test]
fn colours_stay_in_the_limited_range() {
    assert_eq!(luma(0), 16);
    assert_eq!(luma(0x00ff_ffff), 235);
    for grey in [0u32, 0x0080_8080, 0x00ff_ffff] {
        let (cb, cr) = chroma(grey);
        assert_eq!((chroma_sample(cb * 4), chroma_sample(cr * 4)), (128, 128));
    }
    assert_eq!(chroma_sample(chroma(0x0000_00ff).0 * 4), 240);
    assert_eq!(chroma_sample(chroma(0x00ff_ff00).0 * 4), 16);
    assert_eq!(chroma_sample(chroma(0x00ff_0000).1 * 4), 240);
}

/// A deterministic screen: bands of one colour and noisy blocks.
fn screen(width: u16, height: u16, seed: u32) -> Vec<u32> {
    let mut state = seed | 1;
    let mut noise = move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state & 0x00ff_ffff
    };
    let mut px = Vec::with_capacity(usize::from(width) * usize::from(height));
    for y in 0..height {
        for x in 0..width {
            px.push(if (x / 24 + y / 20) % 3 == 0 {
                noise()
            } else {
                0x0020_4060 + u32::from(y / 20) * 0x10
            });
        }
    }
    px
}

/// The screen as the encoder converts it, in planes of the coded size.
fn converted(encoder: &Encoder, pixels: &[u32]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (yw, cw) = (encoder.mb_w * 16, encoder.mb_w * 8);
    let mbs = encoder.mb_w * encoder.mb_h;
    let (mut y, mut u, mut v) = (vec![0; mbs * 256], vec![0; mbs * 64], vec![0; mbs * 64]);
    let mut block = [0; PCM_BYTES];
    for my in 0..encoder.mb_h {
        for mx in 0..encoder.mb_w {
            encoder.source(pixels, mx, my, &mut block);
            for dy in 0..16 {
                y[(my * 16 + dy) * yw + mx * 16..][..16].copy_from_slice(&block[dy * 16..][..16]);
            }
            for dy in 0..8 {
                u[(my * 8 + dy) * cw + mx * 8..][..8].copy_from_slice(&block[256 + dy * 8..][..8]);
                v[(my * 8 + dy) * cw + mx * 8..][..8].copy_from_slice(&block[320 + dy * 8..][..8]);
            }
        }
    }
    (y, u, v)
}

fn assert_converted(encoder: &Encoder, pixels: &[u32]) {
    let (y, u, v) = converted(encoder, pixels);
    let same = encoder.reconstruction() == (&y[..], &u[..], &v[..]);
    assert!(same, "reconstruction differs from the screen");
}

/// The reconstruction cropped to the shown size, as `yuv420p` bytes.
fn shown(encoder: &Encoder) -> Vec<u8> {
    let (dw, dh) = encoder.display_size();
    let (cw, _) = encoder.coded_size();
    let (y, u, v) = encoder.reconstruction();
    let mut out = Vec::with_capacity(dw * dh * 3 / 2);
    for row in 0..dh {
        out.extend_from_slice(&y[row * cw..][..dw]);
    }
    for plane in [u, v] {
        for row in 0..dh / 2 {
            out.extend_from_slice(&plane[row * cw / 2..][..dw / 2]);
        }
    }
    out
}

fn fill(px: &mut [u32], width: u16, (x, y, w, h): (u16, u16, u16, u16), colour: u32) {
    for row in y..y + h {
        for col in x..x + w {
            px[usize::from(row) * usize::from(width) + usize::from(col)] = colour;
        }
    }
}

/// `ffmpeg` decodes `stream` into `yuv420p` pictures; `None` without it.
fn ffmpeg(stream: &[u8], name: &str) -> Option<Vec<u8>> {
    let found = Command::new("ffmpeg").arg("-version").output().is_ok();
    if !found {
        assert!(
            std::env::var("OSTENA_REQUIRE_FFMPEG").as_deref() != Ok("1"),
            "ffmpeg absent"
        );
        eprintln!("ffmpeg absent : test sauté");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("ostena-h264-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let input: PathBuf = dir.join("in.h264");
    let output: PathBuf = dir.join("out.yuv");
    std::fs::write(&input, stream).unwrap();
    let status = Command::new("ffmpeg")
        .args(["-v", "error", "-nostdin", "-y", "-f", "h264", "-i"])
        .arg(&input)
        .args(["-f", "rawvideo", "-pix_fmt", "yuv420p"])
        .arg(&output)
        .status()
        .unwrap();
    assert!(status.success());
    let yuv = std::fs::read(&output).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    Some(yuv)
}

#[test]
fn a_decoder_shows_exactly_the_reconstruction() {
    // Odd sides: the coded size is cropped to 102 × 52.
    let (width, height) = (101u16, 51u16);
    let mut encoder = Encoder::new(width, height, 1 << 20).unwrap();
    let mut px = screen(width, height, 7);
    let mut stream = Vec::new();
    let mut expected = Vec::new();
    let mut pictures = Vec::new();

    let first = encoder.encode(&px, &mut stream).unwrap().unwrap();
    assert!(first.key && first.coded == encoder.mb_w * encoder.mb_h);
    assert!(first.pcm < first.coded, "uniform macroblocks predicted");
    assert_converted(&encoder, &px);
    expected.extend(shown(&encoder));
    pictures.push(first);
    assert!(!encoder.pending());
    assert_eq!(encoder.encode(&px, &mut stream).unwrap(), None);

    // A changed area, marked.
    fill(&mut px, width, (10, 5, 40, 30), 0x00ff_0000);
    px[usize::from(width) * 50 + 100] = 0x0012_3456;
    encoder.mark(10, 5, 40, 30);
    encoder.mark(100, 50, 1, 1);
    let p = encoder.encode(&px, &mut stream).unwrap().unwrap();
    assert!(!p.key && p.coded > 0 && p.coded < encoder.mb_w * encoder.mb_h);
    expected.extend(shown(&encoder));
    pictures.push(p);

    // Marked but unchanged: no picture.
    encoder.mark(0, 0, width, height);
    assert_eq!(encoder.encode(&px, &mut stream).unwrap(), None);

    // Noise everywhere, then a uniform screen: horizontal and vertical
    // predictions after I_PCM neighbours.
    let noisy = screen(width, height, 99);
    encoder.mark(0, 0, width, height);
    pictures.push(encoder.encode(&noisy, &mut stream).unwrap().unwrap());
    expected.extend(shown(&encoder));
    px.fill(0x0000_8000);
    encoder.mark(0, 0, width, height);
    pictures.push(encoder.encode(&px, &mut stream).unwrap().unwrap());
    expected.extend(shown(&encoder));

    // A new IDR picture.
    encoder.refresh();
    let key = encoder.encode(&px, &mut stream).unwrap().unwrap();
    assert!(key.key);
    pictures.push(key);
    expected.extend(shown(&encoder));
    assert_converted(&encoder, &px);

    if let Some(decoded) = ffmpeg(&stream, "exact") {
        assert_eq!(decoded.len(), expected.len(), "{pictures:?}");
        let same = decoded == expected;
        assert!(same, "decoded pictures differ");
    }
}

#[test]
fn the_budget_spreads_a_large_change_over_pictures() {
    let (width, height) = (320u16, 240u16);
    let mut encoder = Encoder::new(width, height, MIN_BUDGET).unwrap();
    let px: Vec<u32> = screen(width, height, 3)
        .iter()
        .enumerate()
        .map(|(i, &p)| p ^ (u32::try_from(i).unwrap().wrapping_mul(2_654_435_761) & 0x00ff_ffff))
        .collect();
    let mut stream = Vec::new();
    let mut expected = Vec::new();
    let mut count = 0;
    let mut last = 0;
    while encoder.pending() {
        let before = stream.len();
        let picture = encoder.encode(&px, &mut stream).unwrap().unwrap();
        assert!(
            stream.len() - before <= MIN_BUDGET + 200,
            "{}",
            stream.len() - before
        );
        assert!(count == 0 || picture.left < last, "progress");
        last = picture.left;
        expected.extend(shown(&encoder));
        count += 1;
        assert!(count < 1000);
    }
    assert!(count > 10);
    assert_converted(&encoder, &px);
    if let Some(decoded) = ffmpeg(&stream, "budget") {
        let same = decoded == expected;
        assert!(same, "decoded pictures differ");
    }
}

#[test]
fn a_screen_of_another_size_is_refused() {
    let mut encoder = Encoder::new(16, 16, 1 << 16).unwrap();
    assert!(encoder.encode(&[0; 15], &mut Vec::new()).is_err());
    assert!(Encoder::new(0, 16, 1 << 16).is_err());
}

#[test]
fn levels_follow_the_frame_size() {
    let level = |w, h| Encoder::new(w, h, 1 << 16).unwrap().level();
    assert_eq!(level(640, 480), 31);
    assert_eq!(level(1920, 1080), 40);
    assert_eq!(level(2560, 1440), 50);
    assert_eq!(level(3840, 2160), 51);
    assert_eq!(level(8192, 2048), 52);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// Whatever changes, once marked and encoded until nothing is left, the
    /// reconstruction is the screen.
    #[test]
    fn marked_changes_reach_the_reconstruction(
        width in 1u16..80,
        height in 1u16..80,
        budget in 0usize..20_000,
        changes in proptest::collection::vec(
            (any::<u16>(), any::<u16>(), 1u16..40, 1u16..40, any::<u32>(), any::<bool>()),
            0..6,
        ),
    ) {
        let mut encoder = Encoder::new(width, height, budget).unwrap();
        let mut px = vec![0u32; usize::from(width) * usize::from(height)];
        let mut out = Vec::new();
        for (x, y, w, h, colour, noisy) in changes {
            let (x, y) = (x % width, y % height);
            let (w, h) = (w.min(width - x), h.min(height - y));
            for row in y..y + h {
                for col in x..x + w {
                    let i = usize::from(row) * usize::from(width) + usize::from(col);
                    px[i] = if noisy {
                        colour.wrapping_mul(u32::try_from(i).unwrap() + 1) & 0x00ff_ffff
                    } else {
                        colour & 0x00ff_ffff
                    };
                }
            }
            encoder.mark(x, y, w, h);
            let mut guard = 0;
            while encoder.pending() {
                encoder.encode(&px, &mut out).unwrap();
                guard += 1;
                prop_assert!(guard < 10_000);
            }
            let (ey, eu, ev) = converted(&encoder, &px);
            prop_assert_eq!(encoder.reconstruction(), (&ey[..], &eu[..], &ev[..]));
        }
    }
}

#[test]
#[ignore = "timing, run on demand in release"]
fn timing_full_hd() {
    let (width, height) = (1920u16, 1080u16);
    let mut encoder = Encoder::new(width, height, 3 << 20).unwrap();
    let noisy: Vec<u32> = (0..u32::from(width) * u32::from(height))
        .map(|i| i.wrapping_mul(2_654_435_761) & 0x00ff_ffff)
        .collect();
    let flat = screen(width, height, 5);
    let mut out = Vec::new();
    for (name, px) in [("noise", &noisy), ("bands", &flat), ("noise", &noisy)] {
        encoder.mark(0, 0, width, height);
        out.clear();
        let t = std::time::Instant::now();
        let p = encoder.encode(px, &mut out).unwrap();
        eprintln!("{name}: {:?} {} octets {:?}", t.elapsed(), out.len(), p);
    }
    encoder.mark(0, 0, 200, 40);
    let t = std::time::Instant::now();
    let p = encoder.encode(&flat, &mut out).unwrap();
    eprintln!("line: {:?} {:?}", t.elapsed(), p);
}
