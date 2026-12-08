use proptest::prelude::*;

use super::*;
use crate::decode::zlib::tests::stored_stream;

fn rect_header(x: u16, y: u16, w: u16, h: u16, encoding: i32) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [x, y, w, h] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&encoding.to_be_bytes());
    out
}

/// Every event of `data`, decoded as it arrives in chunks of `chunk`
/// bytes; the error that stopped it, if any.
fn run(data: &[u8], chunk: usize, decoder: &mut Decoder) -> (Vec<Event>, Option<RfbError>) {
    let mut events = Vec::new();
    let mut buffer = Vec::new();
    for piece in data.chunks(chunk.max(1)) {
        buffer.extend_from_slice(piece);
        loop {
            match decoder.decode(&buffer) {
                Ok(Progress::More(n)) => {
                    assert!(n > 0);
                    break;
                }
                Ok(Progress::Event(n, e)) => {
                    buffer.drain(..n);
                    events.push(e);
                }
                Err(e) => return (events, Some(e)),
            }
        }
    }
    (events, None)
}

fn sample() -> Vec<u8> {
    let mut s = Vec::new();
    // Update of 4 rectangles: raw 2 × 1, CopyRect, ZRLE solid, Tight fill.
    s.extend_from_slice(&[0, 0, 0, 4]);
    s.extend(rect_header(0, 0, 2, 1, encoding::RAW));
    s.extend_from_slice(&[1, 2, 3, 0, 4, 5, 6, 0]);
    s.extend(rect_header(4, 4, 2, 1, encoding::COPY_RECT));
    s.extend_from_slice(&[0, 0, 0, 0]);
    let z = stored_stream(&[&[1, 9, 8, 7]]);
    s.extend(rect_header(0, 2, 8, 2, encoding::ZRLE));
    s.extend_from_slice(&u32::try_from(z[0].len()).unwrap().to_be_bytes());
    s.extend_from_slice(&z[0]);
    s.extend(rect_header(6, 6, 2, 2, encoding::TIGHT));
    s.extend_from_slice(&[0x80, 0xaa, 0xbb, 0xcc]);
    // Bell, colour map entries, clipboard.
    s.push(2);
    s.extend_from_slice(&[1, 0, 0, 0, 0, 1, 1, 2, 3, 4, 5, 6]);
    s.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0, 2, b'o', b'k']);
    // Update of unknown length closed by LastRect, then a resize.
    s.extend_from_slice(&[0, 0, 0xff, 0xff]);
    s.extend(rect_header(0, 0, 0, 0, encoding::LAST_RECT));
    s.extend_from_slice(&[0, 0, 0, 1]);
    s.extend(rect_header(0, 0, 16, 4, encoding::DESKTOP_SIZE));
    s.extend_from_slice(&[0, 0, 0, 1]);
    s.extend(rect_header(1, 0, 10, 10, encoding::EXTENDED_DESKTOP_SIZE));
    s.extend_from_slice(&[1, 0, 0, 0]);
    s.extend_from_slice(&[0; 16]);
    // The same size again, as QEMU answers a non-incremental request.
    s.extend_from_slice(&[0, 0, 0, 2]);
    s.extend(rect_header(0, 0, 10, 10, encoding::EXTENDED_DESKTOP_SIZE));
    s.extend_from_slice(&[1, 0, 0, 0]);
    s.extend_from_slice(&[0; 16]);
    s.extend(rect_header(0, 0, 10, 10, encoding::DESKTOP_SIZE));
    // An empty update.
    s.extend_from_slice(&[0, 0, 0, 0]);
    s
}

#[test]
fn sample_stream() {
    let mut d = Decoder::new(8, 8, Limits::default()).unwrap();
    let (events, error) = run(&sample(), usize::MAX, &mut d);
    assert_eq!(error, None);
    let r = |x, y, width, height| {
        Event::Region(Rect {
            x,
            y,
            width,
            height,
        })
    };
    assert_eq!(
        events,
        vec![
            Event::UpdateBegin,
            r(0, 0, 2, 1),
            r(4, 4, 2, 1),
            r(0, 2, 8, 2),
            r(6, 6, 2, 2),
            Event::UpdateEnd,
            Event::Bell,
            Event::Ignored,
            Event::CutText(b"ok".to_vec()),
            Event::UpdateBegin,
            Event::UpdateEnd,
            Event::UpdateBegin,
            Event::Resized {
                width: 16,
                height: 4
            },
            Event::UpdateEnd,
            Event::UpdateBegin,
            Event::Resized {
                width: 10,
                height: 10
            },
            Event::UpdateEnd,
            Event::UpdateBegin,
            Event::Ignored,
            Event::Ignored,
            Event::UpdateEnd,
            Event::UpdateEnd,
        ]
    );
    assert_eq!(d.framebuffer().width(), 10);
}

#[test]
fn pixels_of_the_sample() {
    let mut d = Decoder::new(8, 8, Limits::default()).unwrap();
    let mut buffer = sample();
    loop {
        let Ok(Progress::Event(n, e)) = d.decode(&buffer) else {
            panic!("sample")
        };
        buffer.drain(..n);
        if e == Event::UpdateEnd {
            break;
        }
    }
    let fb = d.framebuffer();
    assert_eq!(fb.pixel(0, 0), 0x03_0201);
    assert_eq!(fb.pixel(1, 0), 0x06_0504);
    // CopyRect of (0, 0) to (4, 4).
    assert_eq!(fb.pixel(4, 4), 0x03_0201);
    assert_eq!(fb.pixel(7, 3), 0x07_0809);
    assert_eq!(fb.pixel(7, 7), 0xaa_bbcc);
}

#[test]
fn the_same_size_keeps_the_screen() {
    let mut d = Decoder::new(2, 1, Limits::default()).unwrap();
    let mut s = vec![0, 0, 0, 1];
    s.extend(rect_header(0, 0, 2, 1, encoding::RAW));
    s.extend_from_slice(&[1, 2, 3, 0, 4, 5, 6, 0]);
    s.extend_from_slice(&[0, 0, 0, 1]);
    s.extend(rect_header(0, 0, 2, 1, encoding::EXTENDED_DESKTOP_SIZE));
    s.extend_from_slice(&[1, 0, 0, 0]);
    s.extend_from_slice(&[0; 16]);
    let (events, error) = run(&s, usize::MAX, &mut d);
    assert_eq!(error, None);
    assert!(events.contains(&Event::Ignored));
    assert!(!events.iter().any(|e| matches!(e, Event::Resized { .. })));
    assert_eq!(d.framebuffer().pixels(), &[0x03_0201, 0x06_0504]);
}

#[test]
fn refusals() {
    let limits = Limits::default();
    let cases: Vec<Vec<u8>> = vec![
        // Unknown message, unknown encoding.
        vec![9],
        [&[0u8, 0, 0, 1][..], &rect_header(0, 0, 1, 1, 5)].concat(),
        // Rectangle outside the screen.
        [&[0u8, 0, 0, 1][..], &rect_header(7, 0, 2, 1, encoding::RAW)].concat(),
        // ZRLE length beyond the bound.
        [
            &[0u8, 0, 0, 1][..],
            &rect_header(0, 0, 1, 1, encoding::ZRLE),
            &[0, 1, 0, 0],
        ]
        .concat(),
        // Clipboard beyond the bound.
        vec![3, 0, 0, 0, 0, 0x10, 0, 1],
        // Resize beyond the bounds.
        [
            &[0u8, 0, 0, 1][..],
            &rect_header(0, 0, 9000, 1, encoding::DESKTOP_SIZE),
        ]
        .concat(),
        // ExtendedDesktopSize with too many screens.
        [
            &[0u8, 0, 0, 1][..],
            &rect_header(0, 0, 9, 9, encoding::EXTENDED_DESKTOP_SIZE),
            &[17],
        ]
        .concat(),
    ];
    for data in cases {
        let mut d = Decoder::new(8, 8, limits).unwrap();
        let (_, error) = run(&data, usize::MAX, &mut d);
        assert!(error.is_some(), "{data:x?}");
    }
}

#[test]
fn a_large_raw_rectangle_waits_for_all_its_bytes() {
    let mut d = Decoder::new(100, 100, Limits::default()).unwrap();
    let mut data = vec![0, 0, 0, 1];
    data.extend(rect_header(0, 0, 100, 100, encoding::RAW));
    assert!(matches!(
        d.decode(&data),
        Ok(Progress::Event(4, Event::UpdateBegin))
    ));
    assert_eq!(d.decode(&data[4..]), Ok(Progress::More(40_000)));
}

#[test]
fn client_messages() {
    assert_eq!(client::set_pixel_format()[..8], [0, 0, 0, 0, 32, 24, 0, 1]);
    let e = client::set_encodings();
    assert_eq!(&e[..4], &[2, 0, 0, 7]);
    assert_eq!(e.len(), 4 + 4 * ANNOUNCED.len());
    let r = Rect {
        x: 1,
        y: 2,
        width: 3,
        height: 4,
    };
    assert_eq!(
        client::update_request(true, &r),
        [3, 1, 0, 1, 0, 2, 0, 3, 0, 4]
    );
    assert_eq!(client::key(true, 0xff0d), [4, 1, 0, 0, 0, 0, 0xff, 0x0d]);
    assert_eq!(client::pointer(1, 256, 2), [5, 1, 1, 0, 0, 2]);
    assert_eq!(
        client::cut_text(b"a").unwrap(),
        [6, 0, 0, 0, 0, 0, 0, 1, b'a']
    );
    assert!(client::cut_text(&vec![0; MAX_CUT_TEXT + 1]).is_none());
}

proptest! {
    /// The same events, the same error and the same screen whatever the
    /// cut of the input into reads.
    #[test]
    fn cut_does_not_matter(chunk in 1usize..64, tail in proptest::collection::vec(any::<u8>(), 0..64)) {
        let mut data = sample();
        data.extend(tail);
        let mut a = Decoder::new(8, 8, Limits::default()).unwrap();
        let mut b = Decoder::new(8, 8, Limits::default()).unwrap();
        let whole = run(&data, data.len(), &mut a);
        let cut = run(&data, chunk, &mut b);
        prop_assert_eq!(&whole, &cut);
        prop_assert_eq!(a.framebuffer(), b.framebuffer());
    }

    #[test]
    fn arbitrary_input_never_panics(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        crate::fuzz::server_messages(&data);
    }
}
