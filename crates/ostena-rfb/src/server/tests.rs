use proptest::prelude::*;

use super::*;
use crate::framebuffer::Limits;
use crate::messages::client;

fn parsed(bytes: &[u8]) -> ClientMessage {
    match parse_client_message(bytes).unwrap() {
        ClientProgress::Message(n, m) => {
            assert_eq!(n, bytes.len());
            m
        }
        ClientProgress::More(n) => panic!("{n} octets manquent"),
    }
}

const RGB565: PixelFormat = PixelFormat {
    bits_per_pixel: 16,
    depth: 16,
    big_endian: false,
    true_colour: true,
    red_max: 31,
    green_max: 63,
    blue_max: 31,
    red_shift: 11,
    green_shift: 5,
    blue_shift: 0,
};

const BGR233: PixelFormat = PixelFormat {
    bits_per_pixel: 8,
    depth: 8,
    big_endian: false,
    true_colour: true,
    red_max: 7,
    green_max: 7,
    blue_max: 3,
    red_shift: 0,
    green_shift: 3,
    blue_shift: 6,
};

fn set_pixel_format(f: &PixelFormat) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0];
    out.extend_from_slice(&f.encode());
    out
}

#[test]
fn the_six_messages_are_read() {
    assert_eq!(
        parsed(&set_pixel_format(&RGB565)),
        ClientMessage::SetPixelFormat(RGB565)
    );
    assert_eq!(
        parsed(&client::set_encodings_of(&[16, 0, DESKTOP_SIZE])),
        ClientMessage::SetEncodings(vec![16, 0, DESKTOP_SIZE])
    );
    let rect = Rect {
        x: 1,
        y: 2,
        width: 3,
        height: 4,
    };
    assert_eq!(
        parsed(&client::update_request(true, &rect)),
        ClientMessage::UpdateRequest {
            incremental: true,
            rect
        }
    );
    assert_eq!(
        parsed(&client::key(true, 0xff0d)),
        ClientMessage::Key {
            down: true,
            keysym: 0xff0d
        }
    );
    assert_eq!(
        parsed(&client::pointer(5, 640, 480)),
        ClientMessage::Pointer {
            buttons: 5,
            x: 640,
            y: 480
        }
    );
    assert_eq!(
        parsed(&client::cut_text(b"abc").unwrap()),
        ClientMessage::CutText(b"abc".to_vec())
    );
}

#[test]
fn bounds_and_unknown_messages_are_refused() {
    // Unknown type, and the extended messages never enabled.
    for kind in [1u8, 7, 150, 248, 251, 255] {
        assert!(matches!(
            parse_client_message(&[kind, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(RfbError::Client(_))
        ));
    }
    // Too many encodings: refused before the list is awaited.
    let mut many = vec![2, 0];
    many.extend_from_slice(&u16::try_from(MAX_ENCODINGS + 1).unwrap().to_be_bytes());
    assert!(parse_client_message(&many).is_err());
    // Clipboard above the bound, or negative (extended clipboard).
    for len in [u32::try_from(MAX_CLIENT_CUT_TEXT + 1).unwrap(), 0x8000_0004] {
        let mut text = vec![6, 0, 0, 0];
        text.extend_from_slice(&len.to_be_bytes());
        assert!(parse_client_message(&text).is_err());
    }
    // Colour map, odd bit depths, components outside the pixel.
    let mut map = RGB565;
    map.true_colour = false;
    let mut bpp24 = PixelFormat::CLIENT;
    bpp24.bits_per_pixel = 24;
    let mut overflow = RGB565;
    overflow.red_shift = 12;
    let mut zero = PixelFormat::CLIENT;
    zero.green_max = 0;
    for f in [map, bpp24, overflow, zero] {
        assert!(
            parse_client_message(&set_pixel_format(&f)).is_err(),
            "{f:?}"
        );
    }
}

#[test]
fn pixels_are_converted_to_the_client_format() {
    let mut fb = Framebuffer::new(2, 1, &Limits::default()).unwrap();
    fb.put(
        &Rect {
            x: 0,
            y: 0,
            width: 2,
            height: 1,
        },
        &[0x00ff_8000, 0x0000_00ff],
    )
    .unwrap();
    let whole = Rect {
        x: 0,
        y: 0,
        width: 2,
        height: 1,
    };
    let mut out = Vec::new();
    assert!(encode_raw(&mut out, &fb, &whole, &RGB565));
    // Header: 8 bytes of rectangle, 4 of encoding.
    let pixels = &out[12..];
    let p0 = u16::from_le_bytes([pixels[0], pixels[1]]);
    let p1 = u16::from_le_bytes([pixels[2], pixels[3]]);
    assert_eq!(p0, (31 << 11) | (32 << 5));
    assert_eq!(p1, 31);
    let mut out = Vec::new();
    encode_raw(&mut out, &fb, &whole, &BGR233);
    assert_eq!(&out[12..], &[7 | (4 << 3), 3 << 6]);
    // The fast path is the generic conversion.
    let (mut fast, mut generic) = (Vec::new(), Vec::new());
    encode_raw(&mut fast, &fb, &whole, &PixelFormat::CLIENT);
    for p in fb.pixels() {
        put_pixel(&mut generic, *p, &PixelFormat::CLIENT);
    }
    assert_eq!(&fast[12..], &generic[..]);
}

#[test]
fn rectangles_are_clipped_to_the_screen() {
    let fb = Framebuffer::new(10, 10, &Limits::default()).unwrap();
    let mut out = Vec::new();
    let outside = Rect {
        x: 10,
        y: 0,
        width: 5,
        height: 5,
    };
    assert!(!encode_raw(&mut out, &fb, &outside, &PixelFormat::CLIENT));
    assert_eq!(out.len(), 0);
    let across = Rect {
        x: 8,
        y: 8,
        width: 100,
        height: 100,
    };
    assert!(encode_raw(&mut out, &fb, &across, &PixelFormat::CLIENT));
    assert_eq!(out.len(), 12 + 2 * 2 * 4);
}

fn message() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(set_pixel_format(&RGB565)),
        proptest::collection::vec(any::<i32>(), 0..40).prop_map(|l| client::set_encodings_of(&l)),
        (any::<bool>(), any::<u16>(), any::<u16>()).prop_map(|(i, x, w)| {
            client::update_request(
                i,
                &Rect {
                    x,
                    y: x,
                    width: w,
                    height: w,
                },
            )
            .to_vec()
        }),
        (any::<bool>(), any::<u32>()).prop_map(|(d, k)| client::key(d, k).to_vec()),
        (any::<u8>(), any::<u16>(), any::<u16>())
            .prop_map(|(b, x, y)| client::pointer(b, x, y).to_vec()),
        proptest::collection::vec(any::<u8>(), 0..300).prop_map(|t| client::cut_text(&t).unwrap()),
    ]
}

proptest! {
    /// Any cut of a message asks for more without consuming; the whole
    /// message is read exactly.
    #[test]
    fn a_message_is_read_whatever_the_cut(m in message(), cut in any::<usize>()) {
        let cut = cut % m.len();
        match parse_client_message(&m[..cut]).unwrap() {
            ClientProgress::More(n) => prop_assert!(n >= 1 && cut + n <= m.len()),
            ClientProgress::Message(..) => prop_assert!(false, "message lu trop tôt"),
        }
        let mut longer = m.clone();
        longer.extend_from_slice(&[4, 1, 0, 0, 0, 0, 0, 0x41]);
        match parse_client_message(&longer).unwrap() {
            ClientProgress::Message(n, _) => prop_assert_eq!(n, m.len()),
            ClientProgress::More(_) => prop_assert!(false, "message incomplet"),
        }
    }

    /// Arbitrary bytes never panic, and nothing is read past the input.
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(ClientProgress::Message(n, _)) = parse_client_message(&bytes) {
            prop_assert!(n <= bytes.len());
        }
    }

    /// Any accepted format holds each converted pixel in its size.
    #[test]
    fn converted_pixels_fit(pixel in any::<u32>(), shift in 0u8..8) {
        let mut f = BGR233;
        f.red_shift = 0;
        f.green_shift = 3;
        f.blue_shift = 6;
        let mut wide = PixelFormat::CLIENT;
        wide.red_shift = 16 + shift;
        wide.big_endian = true;
        for format in [f, RGB565, wide, PixelFormat::CLIENT] {
            if check_format(&format).is_err() { continue; }
            let mut out = Vec::new();
            put_pixel(&mut out, pixel & 0x00ff_ffff, &format);
            prop_assert_eq!(out.len(), pixel_bytes(&format));
        }
    }
}

/// The client side of the negotiation, as a VNC client plays it.
async fn client_negotiates(
    mut c: tokio::io::DuplexStream,
    version: &[u8; 12],
    security: u8,
) -> Vec<u8> {
    let mut v = [0u8; 12];
    c.read_exact(&mut v).await.unwrap();
    assert_eq!(&v, b"RFB 003.008\n");
    c.write_all(version).await.unwrap();
    let mut rest = Vec::new();
    let mut list = [0u8; 2];
    if c.read_exact(&mut list).await.is_err() {
        return rest;
    }
    rest.extend_from_slice(&list);
    if list != [1, 19] {
        let _ = c.read_to_end(&mut rest).await;
        return rest;
    }
    c.write_all(&[security]).await.unwrap();
    if security != 19 {
        let _ = c.read_to_end(&mut rest).await;
        return rest;
    }
    let mut vv = [0u8; 2];
    c.read_exact(&mut vv).await.unwrap();
    assert_eq!(vv, [0, 2]);
    c.write_all(&[0, 2]).await.unwrap();
    let mut subtypes = [0u8; 6];
    c.read_exact(&mut subtypes).await.unwrap();
    assert_eq!(subtypes, [0, 1, 0, 0, 1, 6]);
    c.write_all(&262u32.to_be_bytes()).await.unwrap();
    let mut ok = [0u8; 1];
    c.read_exact(&mut ok).await.unwrap();
    rest.push(ok[0]);
    rest
}

#[tokio::test]
async fn only_vencrypt_x509_plain_is_offered() {
    let (mut s, c) = tokio::io::duplex(4096);
    let client = tokio::spawn(client_negotiates(c, b"RFB 003.008\n", 19));
    assert_eq!(negotiate(&mut s).await.unwrap(), ClientVersion::V3_8);
    assert_eq!(client.await.unwrap(), vec![1, 19, 1]);
}

#[tokio::test]
async fn another_security_type_or_version_is_refused() {
    let (mut s, c) = tokio::io::duplex(4096);
    let client = tokio::spawn(client_negotiates(c, b"RFB 003.008\n", 2));
    assert!(matches!(negotiate(&mut s).await, Err(RfbError::Client(_))));
    drop(s);
    let seen = client.await.unwrap();
    // The failure and its reason (3.8).
    assert_eq!(&seen[..6], &[1, 19, 0, 0, 0, 1]);

    let (mut s, c) = tokio::io::duplex(4096);
    let client = tokio::spawn(client_negotiates(c, b"RFB 003.003\n", 19));
    assert!(matches!(negotiate(&mut s).await, Err(RfbError::Client(_))));
    drop(s);
    let seen = client.await.unwrap();
    assert_eq!(&seen[..2], &[0, 0], "3.3 : refus avec raison");
}

#[tokio::test]
async fn login_is_bounded_and_read_into_a_secret() {
    let mut ok = Vec::new();
    ok.extend_from_slice(&4u32.to_be_bytes());
    ok.extend_from_slice(&5u32.to_be_bytes());
    ok.extend_from_slice(b"srv\x01grant");
    let login = read_login(&mut ok.as_slice()).await.unwrap();
    assert_eq!(login.username, "srv?");
    // SECRET-EXPOSURE: the test reads back the password it sent.
    #[expect(clippy::disallowed_methods)]
    let password = login.password.expose_secret().to_owned();
    assert_eq!(password, "grant");
    assert!(!format!("{login:?}").contains("grant"));

    for (u, p) in [
        (MAX_USERNAME + 1, 1),
        (1, MAX_PASSWORD + 1),
        (usize::MAX >> 32, 0),
    ] {
        let mut long = Vec::new();
        long.extend_from_slice(&u32::try_from(u).unwrap_or(u32::MAX).to_be_bytes());
        long.extend_from_slice(&u32::try_from(p).unwrap_or(u32::MAX).to_be_bytes());
        assert!(read_login(&mut long.as_slice()).await.is_err());
    }
    let mut bad = Vec::new();
    bad.extend_from_slice(&0u32.to_be_bytes());
    bad.extend_from_slice(&2u32.to_be_bytes());
    bad.extend_from_slice(&[0xff, 0xfe]);
    assert!(read_login(&mut bad.as_slice()).await.is_err());
}
