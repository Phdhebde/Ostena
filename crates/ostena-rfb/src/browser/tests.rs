use proptest::prelude::*;

use super::*;
use crate::framebuffer::Limits;

/// An independent reader of the bitmap updates: every tile painted into a
/// screen of `width` × `height`, `0x00RRGGBB` per pixel.
fn paint(updates: &[Vec<u8>], width: u16, height: u16) -> Vec<u32> {
    let mut screen = vec![0u32; usize::from(width) * usize::from(height)];
    for update in updates {
        let u16_at = |i: usize| u16::from_le_bytes([update[i], update[i + 1]]);
        assert_eq!(u16_at(0), 1);
        let count = usize::from(u16_at(2));
        assert!((1..=TILES_PER_UPDATE).contains(&count));
        let mut at = 4;
        for _ in 0..count {
            let [left, top, right, bottom, w, h, bpp, flags, len] =
                std::array::from_fn(|i| usize::from(u16_at(at + 2 * i)));
            at += 18;
            assert_eq!((bpp, flags), (32, 0));
            assert_eq!((right - left + 1, bottom - top + 1), (w, h));
            assert!(w <= usize::from(TILE) && h <= usize::from(TILE));
            assert_eq!(len, w * h * 4);
            for row in 0..h {
                for col in 0..w {
                    let i = at + ((h - 1 - row) * w + col) * 4;
                    let [blue, green, red, pad] =
                        [update[i], update[i + 1], update[i + 2], update[i + 3]];
                    assert_eq!(pad, 0);
                    screen[(top + row) * usize::from(width) + left + col] =
                        u32::from_be_bytes([0, red, green, blue]);
                }
            }
            at += len;
        }
        assert_eq!(at, update.len());
    }
    screen
}

fn framebuffer(width: u16, height: u16) -> Framebuffer {
    let mut fb = Framebuffer::new(width, height, &Limits::default()).unwrap();
    let pixels: Vec<u32> = (0..u32::from(width) * u32::from(height))
        .map(|i| i.wrapping_mul(2_654_435_761) & 0x00ff_ffff)
        .collect();
    fb.put(
        &Rect {
            x: 0,
            y: 0,
            width,
            height,
        },
        &pixels,
    )
    .unwrap();
    fb
}

#[test]
fn the_whole_screen_is_sent_as_tiles() {
    let fb = framebuffer(200, 130);
    let whole = Rect {
        x: 0,
        y: 0,
        width: 200,
        height: 130,
    };
    let updates = bitmap_updates(&fb, &[whole]);
    // 4 × 3 tiles: one update.
    assert_eq!(updates.len(), 1);
    assert_eq!(paint(&updates, 200, 130), fb.pixels());
}

#[test]
fn large_screens_are_cut_into_several_updates() {
    let fb = framebuffer(1024, 768);
    let whole = Rect {
        x: 0,
        y: 0,
        width: 1024,
        height: 768,
    };
    let updates = bitmap_updates(&fb, &[whole]);
    // 16 × 12 tiles.
    assert_eq!(updates.len(), 3);
    assert!(updates.iter().all(|u| u.len() <= 4 * 1024 * 1024));
    assert_eq!(paint(&updates, 1024, 768), fb.pixels());
}

#[test]
fn buttons_and_wheel_follow_rfb() {
    assert_eq!(button_mask(0b001), 0b001);
    assert_eq!(button_mask(0b010), 0b100);
    assert_eq!(button_mask(0b100), 0b010);
    assert_eq!(button_mask(0b1111_1000), 0);
    let wheel = |wheel_x, wheel_y| PointerInput {
        x: 0,
        y: 0,
        buttons: 0,
        wheel_x,
        wheel_y,
    };
    assert_eq!(wheel_buttons(&wheel(0, 0)), Vec::<u8>::new());
    assert_eq!(wheel_buttons(&wheel(0, 120)), vec![8]);
    assert_eq!(wheel_buttons(&wheel(0, -240)), vec![16, 16]);
    assert_eq!(wheel_buttons(&wheel(0, 10)), vec![8]);
    assert_eq!(wheel_buttons(&wheel(120, 0)), vec![32]);
    assert_eq!(wheel_buttons(&wheel(-120, 0)), vec![64]);
    assert_eq!(wheel_buttons(&wheel(0, i16::MAX)).len(), 8);
}

#[test]
fn the_clipboard_is_latin1_towards_the_target() {
    assert_eq!(to_latin1("é€a"), vec![0xe9, b'?', b'a']);
    assert_eq!(from_latin1(&[0xe9, b'a']), "éa");
    let functions = ClipboardPolicy {
        to_target: true,
        from_target: false,
        max_size: 10,
    }
    .functions();
    assert!(functions.contains(SessionFunctions::CLIPBOARD_TO_TARGET));
    assert!(!functions.contains(SessionFunctions::CLIPBOARD_FROM_TARGET));
    assert_eq!(ClipboardPolicy::DENIED.functions(), SessionFunctions::NONE);
}

proptest! {
    /// Whatever the rectangles, the tiles paint exactly them (clipped to
    /// the screen) and nothing else.
    #[test]
    fn tiles_paint_exactly_the_rectangles(
        w in 1u16..150, h in 1u16..150,
        rects in proptest::collection::vec((0u16..200, 0u16..200, 0u16..200, 0u16..200), 0..6),
    ) {
        let fb = framebuffer(w, h);
        let rects: Vec<Rect> = rects
            .into_iter()
            .map(|(x, y, width, height)| Rect { x, y, width, height })
            .collect();
        let painted = paint(&bitmap_updates(&fb, &rects), w, h);
        for y in 0..h {
            for x in 0..w {
                let inside = rects.iter().any(|r| {
                    u32::from(x) >= u32::from(r.x)
                        && u32::from(x) < u32::from(r.x) + u32::from(r.width)
                        && u32::from(y) >= u32::from(r.y)
                        && u32::from(y) < u32::from(r.y) + u32::from(r.height)
                });
                let got = painted[usize::from(y) * usize::from(w) + usize::from(x)];
                prop_assert_eq!(got, if inside { fb.pixel(x, y) } else { 0 });
            }
        }
    }

    /// Latin-1 text survives the round trip.
    #[test]
    fn latin1_round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        prop_assert_eq!(to_latin1(&from_latin1(&bytes)), bytes);
    }
}
