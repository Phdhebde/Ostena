//! Tests of the surfaces of the tile fallback: each command, each codec
//! (encoded with the encoders of `ironrdp-graphics`), the bounds, and
//! properties on arbitrary sequences.

#![allow(
    clippy::many_single_char_names,
    reason = "pixels and rectangles: x, y, w, h, r, g, b"
)]

use ironrdp_graphics::clearcodec::ClearCodecEncoder;
use ironrdp_graphics::rdp6::BitmapStreamEncoder;
use proptest::prelude::*;

use super::*;

fn create(id: u16, w: u16, h: u16) -> Vec<u8> {
    let mut b = id.to_le_bytes().to_vec();
    b.extend_from_slice(&w.to_le_bytes());
    b.extend_from_slice(&h.to_le_bytes());
    b.push(XRGB);
    pdu(CREATE_SURFACE, &b)
}

fn map(id: u16, x: u32, y: u32) -> Vec<u8> {
    let mut b = id.to_le_bytes().to_vec();
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(&x.to_le_bytes());
    b.extend_from_slice(&y.to_le_bytes());
    pdu(MAP_SURFACE_TO_OUTPUT, &b)
}

fn rect(b: &mut Vec<u8>, l: u16, t: u16, r: u16, bo: u16) {
    for v in [l, t, r, bo] {
        b.extend_from_slice(&v.to_le_bytes());
    }
}

fn fill(id: u16, bgr: [u8; 3], rects: &[(u16, u16, u16, u16)]) -> Vec<u8> {
    let mut b = id.to_le_bytes().to_vec();
    b.extend_from_slice(&[bgr[0], bgr[1], bgr[2], 0]);
    b.extend_from_slice(&u16::try_from(rects.len()).unwrap().to_le_bytes());
    for &(l, t, r, bo) in rects {
        rect(&mut b, l, t, r, bo);
    }
    pdu(SOLID_FILL, &b)
}

fn wire(id: u16, codec: u16, r: (u16, u16, u16, u16), data: &[u8]) -> Vec<u8> {
    let mut b = id.to_le_bytes().to_vec();
    b.extend_from_slice(&codec.to_le_bytes());
    b.push(XRGB);
    rect(&mut b, r.0, r.1, r.2, r.3);
    b.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    b.extend_from_slice(data);
    pdu(WIRE_TO_SURFACE_1, &b)
}

fn to_cache(id: u16, slot: u16, r: (u16, u16, u16, u16)) -> Vec<u8> {
    let mut b = id.to_le_bytes().to_vec();
    b.extend_from_slice(&[7; 8]);
    b.extend_from_slice(&slot.to_le_bytes());
    rect(&mut b, r.0, r.1, r.2, r.3);
    pdu(SURFACE_TO_CACHE, &b)
}

fn from_cache(slot: u16, id: u16, points: &[(u16, u16)]) -> Vec<u8> {
    let mut b = slot.to_le_bytes().to_vec();
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&u16::try_from(points.len()).unwrap().to_le_bytes());
    for &(x, y) in points {
        b.extend_from_slice(&x.to_le_bytes());
        b.extend_from_slice(&y.to_le_bytes());
    }
    pdu(CACHE_TO_SURFACE, &b)
}

fn copy(from: u16, to: u16, r: (u16, u16, u16, u16), points: &[(u16, u16)]) -> Vec<u8> {
    let mut b = from.to_le_bytes().to_vec();
    b.extend_from_slice(&to.to_le_bytes());
    rect(&mut b, r.0, r.1, r.2, r.3);
    b.extend_from_slice(&u16::try_from(points.len()).unwrap().to_le_bytes());
    for &(x, y) in points {
        b.extend_from_slice(&x.to_le_bytes());
        b.extend_from_slice(&y.to_le_bytes());
    }
    pdu(SURFACE_TO_SURFACE, &b)
}

fn pixel(g: &Graphics, id: u16, x: u16, y: u16) -> [u8; 4] {
    g.region(id, x, y, 1, 1).unwrap().try_into().unwrap()
}

/// A mapped 16 × 8 surface.
fn graphics() -> Graphics {
    let mut g = Graphics::new();
    g.apply(&[create(1, 16, 8), map(1, 100, 50)].concat())
        .unwrap();
    g.take_changed();
    g
}

#[test]
fn a_mapped_surface_is_reported_whole_then_each_change() {
    let mut g = Graphics::new();
    g.apply(&create(1, 16, 8)).unwrap();
    assert_eq!(g.take_changed(), [], "not mapped: nothing to draw");
    g.apply(&map(1, 100, 50)).unwrap();
    let all = g.take_changed();
    assert_eq!(all.len(), 1);
    assert_eq!(
        (all[0].width, all[0].height, all[0].origin),
        (16, 8, (100, 50))
    );
    assert_eq!(g.origin(1), Some((100, 50)));
    // Opaque black before any paint.
    assert_eq!(pixel(&g, 1, 3, 3), [0, 0, 0, 255]);
}

#[test]
fn solid_fill_paints_bgr_as_rgba() {
    let mut g = graphics();
    g.apply(&fill(1, [0x10, 0x20, 0x30], &[(2, 1, 5, 3)]))
        .unwrap();
    assert_eq!(pixel(&g, 1, 2, 1), [0x30, 0x20, 0x10, 255]);
    assert_eq!(pixel(&g, 1, 4, 2), [0x30, 0x20, 0x10, 255]);
    assert_eq!(pixel(&g, 1, 5, 2), [0, 0, 0, 255], "right excluded");
    let changed = g.take_changed();
    assert_eq!(changed.len(), 1);
    assert_eq!(
        (
            changed[0].x,
            changed[0].y,
            changed[0].width,
            changed[0].height
        ),
        (2, 1, 3, 2)
    );
}

#[test]
fn uncompressed_bitmap() {
    let mut g = graphics();
    let data = [1, 2, 3, 0, 4, 5, 6, 0];
    g.apply(&wire(1, CODEC_UNCOMPRESSED, (3, 4, 5, 5), &data))
        .unwrap();
    assert_eq!(pixel(&g, 1, 3, 4), [3, 2, 1, 255]);
    assert_eq!(pixel(&g, 1, 4, 4), [6, 5, 4, 255]);
    assert_eq!(
        g.apply(&wire(1, CODEC_UNCOMPRESSED, (3, 4, 5, 5), &data[..7])),
        Err(EgfxError::Codec("non compressé"))
    );
}

#[test]
fn clearcodec_bitmap() {
    let mut g = graphics();
    let (w, h) = (6u16, 3u16);
    let bgra: Vec<u8> = (0..w * h)
        .flat_map(|i| {
            [
                u8::try_from(i * 7 % 256).unwrap(),
                0x40,
                u8::try_from(i).unwrap(),
                255,
            ]
        })
        .collect();
    let data = ClearCodecEncoder::new().encode(&bgra, w, h);
    g.apply(&wire(1, CODEC_CLEARCODEC, (1, 2, 1 + w, 2 + h), &data))
        .unwrap();
    for i in 0..w * h {
        let (x, y) = (i % w, i / w);
        let at = usize::from(i) * 4;
        assert_eq!(
            pixel(&g, 1, 1 + x, 2 + y),
            [bgra[at + 2], bgra[at + 1], bgra[at], 255]
        );
    }
    assert!(matches!(
        g.apply(&wire(1, CODEC_CLEARCODEC, (0, 0, 4, 4), &[0xFF; 3])),
        Err(EgfxError::Codec(_))
    ));
}

#[test]
fn planar_bitmap_raw_and_rle() {
    for rle in [false, true] {
        let mut g = graphics();
        let (w, h) = (5usize, 4usize);
        let r: Vec<u8> = (0..w * h).map(|i| u8::try_from(i * 9).unwrap()).collect();
        let gr: Vec<u8> = (0..w * h).map(|i| u8::try_from(200 - i).unwrap()).collect();
        let b: Vec<u8> = vec![0x55; w * h];
        let mut out = vec![0; 4096];
        let n = BitmapStreamEncoder::new(w, h)
            .encode_channels_stream(
                (r.iter().copied(), gr.iter().copied(), b.iter().copied()),
                &mut out,
                rle,
            )
            .unwrap();
        g.apply(&wire(1, CODEC_PLANAR, (2, 1, 7, 5), &out[..n]))
            .unwrap();
        for i in 0..w * h {
            let (x, y) = (u16::try_from(i % w).unwrap(), u16::try_from(i / w).unwrap());
            assert_eq!(
                pixel(&g, 1, 2 + x, 1 + y),
                [r[i], gr[i], b[i], 255],
                "rle={rle}"
            );
        }
    }
}

#[test]
fn alpha_sets_the_alpha_channel_only() {
    let mut g = graphics();
    g.apply(&fill(1, [9, 9, 9], &[(0, 0, 16, 8)])).unwrap();
    // ALPHA_SIGNATURE, not compressed, one byte per pixel.
    let mut data = alpha::ALPHA_SIGNATURE.to_le_bytes().to_vec();
    data.extend_from_slice(&[0, 0, 0, 0, 10, 20]);
    g.apply(&wire(1, CODEC_ALPHA, (0, 0, 2, 2), &data)).unwrap();
    // The region is opaque for the canvas; the colour is kept.
    assert_eq!(pixel(&g, 1, 1, 1), [9, 9, 9, 255]);
    let s = g.surface(1).unwrap();
    assert_eq!(s.rgba[3], 0);
    assert_eq!(s.rgba[4 + 3], 0);
    assert_eq!(s.rgba[16 * 4 + 3], 10);
}

#[test]
fn surface_to_surface_copies_even_overlapping() {
    let mut g = graphics();
    g.apply(&fill(1, [0, 0, 255], &[(0, 0, 2, 2)])).unwrap();
    g.apply(&copy(1, 1, (0, 0, 3, 3), &[(1, 1), (10, 4)]))
        .unwrap();
    assert_eq!(pixel(&g, 1, 1, 1), [255, 0, 0, 255]);
    assert_eq!(pixel(&g, 1, 2, 2), [255, 0, 0, 255]);
    assert_eq!(pixel(&g, 1, 3, 3), [0, 0, 0, 255]);
    assert_eq!(pixel(&g, 1, 11, 5), [255, 0, 0, 255]);
    assert_eq!(
        g.apply(&copy(1, 1, (0, 0, 3, 3), &[(14, 0)])),
        Err(EgfxError::OutOfSurface)
    );
}

#[test]
fn cache_round_trip_and_eviction() {
    let mut g = graphics();
    g.apply(&fill(1, [1, 2, 3], &[(0, 0, 4, 2)])).unwrap();
    g.apply(&to_cache(1, 4096, (0, 0, 4, 2))).unwrap();
    g.apply(&fill(1, [0, 0, 0], &[(0, 0, 16, 8)])).unwrap();
    g.apply(&from_cache(4096, 1, &[(12, 6)])).unwrap();
    assert_eq!(pixel(&g, 1, 12, 6), [3, 2, 1, 255]);
    assert_eq!(pixel(&g, 1, 15, 7), [3, 2, 1, 255]);
    g.apply(&pdu(EVICT_CACHE_ENTRY, &4096u16.to_le_bytes()))
        .unwrap();
    assert_eq!(
        g.apply(&from_cache(4096, 1, &[(0, 0)])),
        Err(EgfxError::CacheSlot)
    );
    assert_eq!(g.cache_bytes, 0);
    for slot in [0, 4097] {
        assert_eq!(
            g.apply(&to_cache(1, slot, (0, 0, 1, 1))),
            Err(EgfxError::CacheSlot)
        );
    }
    assert_eq!(
        g.apply(&from_cache(1, 1, &[(0, 0)])),
        Err(EgfxError::CacheSlot)
    );
}

#[test]
fn the_cache_is_bounded() {
    let mut g = Graphics::new();
    g.apply(&create(1, 1024, 1024)).unwrap();
    // 4 MiB per entry: four fill the 16 MiB, the fifth is refused.
    for slot in 1..=4 {
        g.apply(&to_cache(1, slot, (0, 0, 1024, 1024))).unwrap();
    }
    assert_eq!(
        g.apply(&to_cache(1, 5, (0, 0, 1024, 1024))),
        Err(EgfxError::CacheFull)
    );
    // Replacing an entry frees it first.
    g.apply(&to_cache(1, 4, (0, 0, 1024, 1024))).unwrap();
    assert_eq!(g.cache_bytes, MAX_CACHE_BYTES);
}

#[test]
fn surfaces_are_bounded() {
    let mut g = Graphics::new();
    for (w, h) in [(0, 1), (1, 0), (8193, 1)] {
        assert_eq!(g.apply(&create(1, w, h)), Err(EgfxError::Size));
    }
    for id in 0..16 {
        g.apply(&create(id, 8, 8)).unwrap();
    }
    assert_eq!(g.apply(&create(3, 8, 8)), Err(EgfxError::SurfaceExists));
    assert_eq!(g.apply(&create(16, 8, 8)), Err(EgfxError::TooManySurfaces));
    g.apply(&pdu(DELETE_SURFACE, &3u16.to_le_bytes())).unwrap();
    assert_eq!(
        g.apply(&pdu(DELETE_SURFACE, &3u16.to_le_bytes())),
        Err(EgfxError::UnknownSurface)
    );
    // The byte budget, whatever the count: four 4K surfaces.
    let mut g = Graphics::new();
    for id in 1..=4 {
        g.apply(&create(id, 3840, 2160)).unwrap();
    }
    assert_eq!(g.apply(&create(5, 1, 1)), Err(EgfxError::TooManySurfaces));
    assert_eq!(
        g.apply(&create(6, 8192, 8192)),
        Err(EgfxError::TooManySurfaces)
    );
}

#[test]
fn rectangles_and_points_stay_inside() {
    let mut g = graphics();
    assert_eq!(
        g.apply(&fill(1, [0; 3], &[(0, 0, 17, 1)])),
        Err(EgfxError::OutOfSurface)
    );
    assert_eq!(
        g.apply(&fill(1, [0; 3], &[(3, 0, 2, 1)])),
        Err(EgfxError::OutOfSurface)
    );
    assert_eq!(
        g.apply(&wire(1, CODEC_UNCOMPRESSED, (0, 0, 1, 9), &[0; 36])),
        Err(EgfxError::OutOfSurface)
    );
    g.apply(&to_cache(1, 1, (0, 0, 4, 4))).unwrap();
    assert_eq!(
        g.apply(&from_cache(1, 1, &[(13, 0)])),
        Err(EgfxError::OutOfSurface)
    );
    assert_eq!(
        g.apply(&from_cache(1, 1, &[(u16::MAX, 0)])),
        Err(EgfxError::OutOfSurface)
    );
    assert_eq!(
        g.apply(&fill(2, [0; 3], &[])),
        Err(EgfxError::UnknownSurface)
    );
    assert_eq!(g.region(1, 15, 0, 2, 1), Err(EgfxError::OutOfSurface));
}

#[test]
fn malformed_pdus_are_refused() {
    let mut g = graphics();
    // Shorter than its header, longer than the data, trailing bytes, unknown.
    assert_eq!(
        g.apply(&[4, 0, 0, 0, 7, 0, 0, 0]),
        Err(EgfxError::Malformed)
    );
    assert_eq!(
        g.apply(&[4, 0, 0, 0, 9, 0, 0, 0]),
        Err(EgfxError::Malformed)
    );
    let mut long = fill(1, [0; 3], &[]);
    long.push(0);
    long[4] += 1;
    assert_eq!(g.apply(&long), Err(EgfxError::Malformed));
    assert_eq!(g.apply(&pdu(0x0042, &[])), Err(EgfxError::Malformed));
    assert_eq!(
        g.apply(&wire(1, 0x0099, (0, 0, 1, 1), &[0])),
        Err(EgfxError::Unsupported)
    );
}

#[test]
fn h264_and_remotefx_are_left_alone() {
    let mut g = graphics();
    g.apply(&wire(1, CODEC_AVC420, (0, 0, 4, 4), &[1, 2, 3]))
        .unwrap();
    g.apply(&wire(1, CODEC_CAVIDEO, (0, 0, 4, 4), &[1, 2, 3]))
        .unwrap();
    assert_eq!(g.skipped(), 1);
    assert_eq!(g.take_changed(), []);
}

/// A `WireToSurface2`, `codec` 9 for `RemoteFX` progressive.
fn wire2(id: u16, codec: u16, data: &[u8]) -> Vec<u8> {
    let mut b = id.to_le_bytes().to_vec();
    b.extend_from_slice(&codec.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes());
    b.push(XRGB);
    b.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
    b.extend_from_slice(data);
    pdu(WIRE_TO_SURFACE_2, &b)
}

/// One plain tile of 64 × 64 at the tile `at`, shown in `region` (x, y, w, h).
fn progressive(rgb: [u8; 3], at: (u16, u16), region: (u16, u16, u16, u16)) -> Vec<u8> {
    use ironrdp_graphics::progressive::{
        COEFFICIENTS_PER_COMPONENT, encode_first_pass, rgba_to_ycbcr,
    };
    use ironrdp_pdu::codecs::rfx::RfxRectangle;
    use ironrdp_pdu::codecs::rfx::progressive::{
        ComponentCodecQuant, ProgressiveBlock, ProgressiveContextPdu, ProgressiveFrameBeginPdu,
        ProgressiveFrameEndPdu, ProgressiveRegion, ProgressiveSyncPdu, ProgressiveTile, TileSimple,
        encode_progressive_stream,
    };
    let quant = ComponentCodecQuant::LOSSLESS;
    let pixels = [rgb[0], rgb[1], rgb[2], 255].repeat(COEFFICIENTS_PER_COMPONENT);
    let mut planes = [(); 3].map(|()| vec![0i16; COEFFICIENTS_PER_COMPONENT]);
    let [y, cb, cr] = &mut planes;
    rgba_to_ycbcr(&pixels, y, cb, cr);
    let [y, cb, cr] = planes.map(|mut plane| {
        let mut out = vec![0u8; 16 * 1024];
        let len = encode_first_pass(&mut plane, &mut out, &quant, &quant, false).unwrap();
        out.truncate(len);
        out
    });
    encode_progressive_stream(&[
        ProgressiveBlock::Sync(ProgressiveSyncPdu),
        ProgressiveBlock::Context(ProgressiveContextPdu {
            context_id: 0,
            tile_size: TILE_DIM,
            flags: 0,
        }),
        ProgressiveBlock::FrameBegin(ProgressiveFrameBeginPdu {
            frame_index: 0,
            region_count: 1,
        }),
        ProgressiveBlock::Region(ProgressiveRegion {
            tile_size: 64,
            rects: vec![RfxRectangle {
                x: region.0,
                y: region.1,
                width: region.2,
                height: region.3,
            }],
            quant_vals: vec![quant],
            quant_prog_vals: vec![],
            flags: 0,
            tiles: vec![ProgressiveTile::Simple(TileSimple {
                quant_idx_y: 0,
                quant_idx_cb: 0,
                quant_idx_cr: 0,
                x_idx: at.0,
                y_idx: at.1,
                flags: 0,
                y_data: &y,
                cb_data: &cb,
                cr_data: &cr,
                tail_data: &[],
            })],
        }),
        ProgressiveBlock::FrameEnd(ProgressiveFrameEndPdu),
    ])
    .unwrap()
}

#[test]
fn remotefx_progressive_paints_its_region() {
    let mut g = Graphics::new();
    // The second tile is cut by the right and bottom sides of the surface.
    g.apply(&[create(1, 100, 50), map(1, 0, 0)].concat())
        .unwrap();
    g.take_changed();
    let near = |p: [u8; 4], rgb: [u8; 3]| p[3] == 255 && (0..3).all(|i| p[i].abs_diff(rgb[i]) <= 6);
    let red = [200, 30, 40];
    let stream = progressive(red, (1, 0), (70, 10, 60, 60));
    g.apply(&wire2(1, CODEC_CAPROGRESSIVE, &stream)).unwrap();
    assert!(
        near(pixel(&g, 1, 70, 10), red),
        "{:?}",
        pixel(&g, 1, 70, 10)
    );
    assert!(near(pixel(&g, 1, 99, 49), red));
    // Out of the region: untouched.
    assert_eq!(pixel(&g, 1, 69, 10), [0, 0, 0, 255]);
    assert_eq!(pixel(&g, 1, 70, 9), [0, 0, 0, 255]);
    let changed = g.take_changed();
    assert_eq!(changed.len(), 1);
    assert_eq!(
        (
            changed[0].x,
            changed[0].y,
            changed[0].width,
            changed[0].height
        ),
        (70, 10, 30, 40)
    );
    assert_eq!(g.skipped(), 0);
}

#[test]
fn remotefx_progressive_shows_a_tile_of_the_same_frame_only() {
    let mut g = Graphics::new();
    g.apply(&[create(1, 128, 64), map(1, 0, 0)].concat())
        .unwrap();
    let start = pdu(START_FRAME, &[0; 8]);
    let end = pdu(END_FRAME, &[0; 4]);
    // The first bitmap shows the left of its tile; the second one, with
    // another tile, the rest of the first.
    let first = progressive([200, 30, 40], (0, 0), (0, 0, 8, 64));
    let second = progressive([40, 30, 200], (1, 0), (8, 0, 120, 64));
    let wires = |id| {
        [
            wire2(id, CODEC_CAPROGRESSIVE, &first),
            wire2(id, CODEC_CAPROGRESSIVE, &second),
        ]
    };
    let [a, b] = wires(1);
    g.apply(&[&start[..], &a, &b, &end].concat()).unwrap();
    assert!(pixel(&g, 1, 60, 30)[0] > 180, "tile of the same frame");
    assert!(pixel(&g, 1, 100, 30)[2] > 180);
    // In two frames, the second one shows its own tile only.
    g.apply(&create(2, 128, 64)).unwrap();
    let [a, b] = wires(2);
    g.apply(&[&start[..], &a, &end, &start, &b, &end].concat())
        .unwrap();
    assert_eq!(pixel(&g, 2, 60, 30), [0, 0, 0, 255]);
    assert!(pixel(&g, 2, 100, 30)[2] > 180);
}

#[test]
fn remotefx_progressive_is_checked_and_bounded() {
    let mut g = graphics();
    let stream = progressive([1, 2, 3], (0, 0), (0, 0, 4, 4));
    assert_eq!(g.apply(&wire2(1, 8, &stream)), Err(EgfxError::Unsupported));
    assert_eq!(
        g.apply(&wire2(9, CODEC_CAPROGRESSIVE, &stream)),
        Err(EgfxError::UnknownSurface)
    );
    assert!(matches!(
        g.apply(&wire2(1, CODEC_CAPROGRESSIVE, &stream[..stream.len() - 9])),
        Err(EgfxError::Codec(_))
    ));
    // A deleted surface gives its tiles back.
    let mut g = Graphics::new();
    g.apply(&create(1, 4096, 4096)).unwrap();
    g.apply(&wire2(1, CODEC_CAPROGRESSIVE, &stream)).unwrap();
    g.apply(&pdu(DELETE_SURFACE, &[1, 0])).unwrap();
    g.apply(&create(2, 4096, 4096)).unwrap();
    g.apply(&wire2(2, CODEC_CAPROGRESSIVE, &stream)).unwrap();
    // Over the bound (a surface no PDU can create: the bytes come first).
    g.surfaces[0].width = 8192;
    g.surfaces[0].height = 8192;
    assert_eq!(
        g.apply(&wire2(2, CODEC_CAPROGRESSIVE, &stream)),
        Err(EgfxError::TooManySurfaces)
    );
}

#[test]
fn a_blit_is_kept_for_later_copies_but_not_reported() {
    let mut g = graphics();
    g.blit(1, 2, 2, 1, 1, &[7, 8, 9, 255]).unwrap();
    assert_eq!(g.take_changed(), []);
    g.apply(&copy(1, 1, (2, 2, 3, 3), &[(0, 0)])).unwrap();
    assert_eq!(pixel(&g, 1, 0, 0), [7, 8, 9, 255]);
    assert_eq!(
        g.blit(1, 15, 0, 2, 1, &[0; 8]),
        Err(EgfxError::OutOfSurface)
    );
    assert_eq!(g.blit(1, 0, 0, 2, 1, &[0; 4]), Err(EgfxError::Malformed));
}

#[test]
fn many_changes_merge_into_one() {
    let mut g = graphics();
    let rects: Vec<_> = (0..u16::try_from(MAX_DIRTY + 5).unwrap())
        .map(|i| (i % 16, i % 8, i % 16 + 1, i % 8 + 1))
        .collect();
    for r in &rects {
        g.apply(&fill(1, [1; 3], &[*r])).unwrap();
    }
    let changed = g.take_changed();
    assert!(changed.len() <= MAX_DIRTY);
    // Every changed pixel is inside a reported rectangle.
    for &(l, t, _, _) in &rects {
        assert!(
            changed
                .iter()
                .any(|c| c.x <= l && l < c.x + c.width && c.y <= t && t < c.y + c.height)
        );
    }
}

/// The corpus of `web_rdp_egfx`, replayed on the stable toolchain; its
/// seed paints.
#[test]
fn replay_web_rdp_egfx_corpus() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/web_rdp_egfx");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let data = std::fs::read(entry.unwrap().path()).unwrap();
        fuzz(&data);
        count += 1;
    }
    assert!(count > 0);
    let seed = std::fs::read(dir.join("seed-tiles")).unwrap();
    let mut g = graphics();
    g.apply(&seed).unwrap();
    assert_ne!(g.take_changed(), []);
    let seed = std::fs::read(dir.join("seed-progressive")).unwrap();
    g.apply(&seed).unwrap();
    assert_ne!(g.take_changed(), []);
}

/// One command of a random sequence.
#[derive(Debug, Clone)]
enum Op {
    Create(u16, u16, u16),
    Delete(u16),
    Map(u16, u32, u32),
    Fill(u16, (u16, u16, u16, u16)),
    Copy(u16, u16, (u16, u16, u16, u16), (u16, u16)),
    ToCache(u16, u16, (u16, u16, u16, u16)),
    FromCache(u16, u16, (u16, u16)),
    Evict(u16),
    Raw(u16, (u16, u16, u16, u16)),
}

fn small_rect() -> impl Strategy<Value = (u16, u16, u16, u16)> {
    (0u16..40, 0u16..40, 0u16..40, 0u16..40)
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0u16..20, 0u16..40, 0u16..40).prop_map(|(i, w, h)| Op::Create(i, w, h)),
        (0u16..20).prop_map(Op::Delete),
        (0u16..20, 0u32..100, 0u32..100).prop_map(|(i, x, y)| Op::Map(i, x, y)),
        (0u16..20, small_rect()).prop_map(|(i, r)| Op::Fill(i, r)),
        (0u16..20, 0u16..20, small_rect(), (0u16..40, 0u16..40))
            .prop_map(|(a, b, r, p)| Op::Copy(a, b, r, p)),
        (0u16..20, 0u16..10, small_rect()).prop_map(|(i, s, r)| Op::ToCache(i, s, r)),
        (0u16..10, 0u16..20, (0u16..40, 0u16..40)).prop_map(|(s, i, p)| Op::FromCache(s, i, p)),
        (0u16..10).prop_map(Op::Evict),
        (0u16..20, small_rect()).prop_map(|(i, r)| Op::Raw(i, r)),
    ]
}

fn encode(op: &Op) -> Vec<u8> {
    match op {
        Op::Create(i, w, h) => create(*i, *w, *h),
        Op::Delete(i) => pdu(DELETE_SURFACE, &i.to_le_bytes()),
        Op::Map(i, x, y) => map(*i, *x, *y),
        Op::Fill(i, r) => fill(*i, [5, 6, 7], &[*r]),
        Op::Copy(a, b, r, p) => copy(*a, *b, *r, &[*p]),
        Op::ToCache(i, s, r) => to_cache(*i, *s, *r),
        Op::FromCache(s, i, p) => from_cache(*s, *i, &[*p]),
        Op::Evict(s) => pdu(EVICT_CACHE_ENTRY, &s.to_le_bytes()),
        Op::Raw(i, r) => {
            let n = usize::from(r.2.saturating_sub(r.0)) * usize::from(r.3.saturating_sub(r.1));
            wire(*i, CODEC_UNCOMPRESSED, *r, &vec![0x42; n * 4])
        }
    }
}

proptest! {
    /// Any sequence of commands keeps the bounds: the accounted bytes are
    /// those held, every changed rectangle can be read back.
    #[test]
    fn sequences_keep_the_bounds(ops in prop::collection::vec(op(), 1..60)) {
        let mut g = Graphics::new();
        for op in &ops {
            let _ = g.apply(&encode(op));
            prop_assert!(g.surfaces.len() <= MAX_SURFACES);
            let held: usize = g.surfaces.iter().map(|s| s.rgba.len()).sum();
            prop_assert_eq!(held, g.surface_bytes);
            prop_assert!(held <= MAX_SURFACE_BYTES);
            let cached: usize = g.cache.iter().flatten().map(|s| s.rgba.len()).sum();
            prop_assert_eq!(cached, g.cache_bytes);
            prop_assert!(cached <= MAX_CACHE_BYTES);
            for c in g.take_changed() {
                let px = g.region(c.surface, c.x, c.y, c.width, c.height).unwrap();
                prop_assert_eq!(px.len(), usize::from(c.width) * usize::from(c.height) * 4);
            }
        }
    }

    /// Arbitrary bytes never panic.
    #[test]
    fn arbitrary_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..512)) {
        fuzz(&data);
    }
}
