use ironrdp_core::encode_vec;
use ironrdp_pdu::fast_path::EncryptionFlags;
use proptest::prelude::*;

use super::*;

fn app(program: &str, arguments: Option<&str>) -> RemoteApp {
    RemoteApp {
        program: program.into(),
        arguments: arguments.map(Into::into),
    }
}

fn client() -> RemoteAppClient {
    RemoteAppClient::new(app("||mmc", Some("é")), 1280, 720)
}

/// A window order: `flags`, window `id`, `fields`.
fn order(flags: u32, id: u32, fields: &[u8]) -> Vec<u8> {
    let mut out = vec![ALTSEC_WINDOW];
    out.extend_from_slice(&u16::try_from(11 + fields.len()).unwrap().to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(fields);
    out
}

fn update(orders: &[Vec<u8>]) -> Vec<u8> {
    let mut out = u16::try_from(orders.len()).unwrap().to_le_bytes().to_vec();
    out.extend(orders.concat());
    out
}

fn frame(fragmentation: Fragmentation, code: UpdateCode, data: &[u8]) -> Vec<u8> {
    let body = encode_vec(&FastPathUpdatePdu {
        fragmentation,
        update_code: code,
        compression_flags: None,
        compression_type: None,
        data,
    })
    .unwrap();
    let mut out = encode_vec(&FastPathHeader::new(EncryptionFlags::empty(), body.len())).unwrap();
    out.extend_from_slice(&body);
    out
}

/// The window commands that `orders` give, by window.
fn commands(client: &mut RemoteAppClient, orders: &[Vec<u8>]) -> Vec<(u8, u16)> {
    let mut out = Vec::new();
    let frame = frame(Fragmentation::Single, UpdateCode::Orders, &update(orders));
    client.frame(&frame, &mut out).unwrap();
    out.iter()
        .map(|m| {
            assert_eq!((m.len(), m[0]), (10, 4));
            (m[4], u16::from_le_bytes([m[8], m[9]]))
        })
        .collect()
}

/// Owner, styles and state of a window shown.
fn shown(owner: u32, style: u32, extended: u32, show: u8) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [owner, style, extended] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.push(show);
    out
}

const NEW: u32 = field::WINDOW | 0x1000_0000 | field::OWNER | field::STYLE | field::SHOW;

#[test]
fn the_program_is_asked_for_after_the_handshake_once() {
    let mut client = client();
    let mut out = Vec::new();
    client.message(&[5, 0, 8, 0, 1, 0, 0, 0], &mut out).unwrap();
    assert_eq!(out.len(), 4);
    assert_eq!(out[0], [5, 0, 8, 0, 0xb0, 0x1d, 0, 0]);
    assert_eq!(out[1], [0x0b, 0, 8, 0, 0, 0, 0, 0]);
    assert_eq!(
        out[2],
        [
            3, 0, 16, 0, 0x2f, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x05, 0xd0, 0x02
        ]
    );
    let mut exec = vec![1, 0, 24, 0, 0, 0, 10, 0, 0, 0, 2, 0];
    exec.extend(b"|\0|\0m\0m\0c\0\xe9\0");
    assert_eq!(out[3], exec);
    out.clear();
    client
        .message(&[0x13, 0, 12, 0, 1, 0, 0, 0, 1, 0, 0, 0], &mut out)
        .unwrap();
    assert!(out.is_empty(), "opened once");
}

#[test]
fn a_program_not_opened_ends_the_session() {
    let answer = |code: u8| {
        let message = [0x80, 0, 16, 0, 0, 0, code, 0, 5, 0, 0, 0, 0, 0, 0, 0];
        client().message(&message, &mut Vec::new())
    };
    answer(0).unwrap();
    let error = answer(5).unwrap_err();
    assert_eq!(error.code(), "RDP-E040");
    assert!(error.to_string().contains("introuvable"), "{error}");
}

#[test]
fn a_main_window_is_maximised_once_and_a_minimised_one_restored() {
    let mut client = client();
    let main = shown(0, 0x00cf_0000, 0, 5);
    assert_eq!(
        commands(&mut client, &[order(NEW, 7, &main)]),
        [(7, SC_MAXIMIZE)]
    );
    // Restored by the person: left as it is.
    let state = |show| vec![order(field::WINDOW | field::SHOW, 7, &[show])];
    assert_eq!(commands(&mut client, &state(5)), []);
    assert_eq!(commands(&mut client, &state(2)), [(7, SC_RESTORE)]);
    assert_eq!(commands(&mut client, &state(2)), [], "asked once");
    assert_eq!(commands(&mut client, &state(5)), []);
    // Closed, then another window with the same identifier.
    assert_eq!(
        commands(
            &mut client,
            &[order(field::WINDOW | field::DELETED, 7, &[])]
        ),
        []
    );
    assert_eq!(
        commands(&mut client, &[order(NEW, 7, &main)]),
        [(7, SC_MAXIMIZE)]
    );
}

#[test]
fn dialogs_tools_hidden_windows_and_icons_are_left_alone() {
    let mut client = client();
    let orders = [
        order(NEW, 1, &shown(7, 0x00cf_0000, 0, 5)),
        order(NEW, 2, &shown(0, 0x00c8_0000, 0, 5)),
        order(NEW, 3, &shown(0, 0x00cf_0000, 0x80, 5)),
        order(NEW, 4, &shown(0, 0x00cf_0000, 0, 0)),
        order(field::WINDOW | field::ICON, 5, &[1, 2, 3]),
        order(0x0200_0000, 6, &[]),
        order(0x0400_0000, 0, &[]),
    ];
    assert_eq!(commands(&mut client, &orders), []);
    // The hidden one, once shown.
    let shown = order(field::WINDOW | field::SHOW, 4, &[5]);
    assert_eq!(commands(&mut client, &[shown]), [(4, SC_MAXIMIZE)]);
}

#[test]
fn fragments_are_joined_and_malformed_orders_refused() {
    let whole = update(&[order(NEW, 7, &shown(0, 0x00cf_0000, 0, 5))]);
    let (a, b) = whole.split_at(9);
    let mut client = client();
    let mut out = Vec::new();
    let first = frame(Fragmentation::First, UpdateCode::Orders, a);
    let last = frame(Fragmentation::Last, UpdateCode::Orders, b);
    client.frame(&first, &mut out).unwrap();
    // Another update between two fragments of orders changes nothing.
    client
        .frame(
            &frame(Fragmentation::Single, UpdateCode::Synchronize, &[]),
            &mut out,
        )
        .unwrap();
    client.frame(&last, &mut out).unwrap();
    assert_eq!(out.len(), 1);
    assert!(client.frame(&last, &mut out).is_err(), "no first fragment");
    let truncated = frame(Fragmentation::Single, UpdateCode::Orders, &whole[..12]);
    assert!(client.frame(&truncated, &mut out).is_err());
    let short = [1, 0, ALTSEC_WINDOW, 2, 0];
    let short = frame(Fragmentation::Single, UpdateCode::Orders, &short);
    assert!(client.frame(&short, &mut out).is_err());
    assert!(client.message(&[5, 0, 9, 0, 1, 0, 0, 0], &mut out).is_err());
    // A drawing order: not read, not an error.
    let drawing = frame(Fragmentation::Single, UpdateCode::Orders, &[2, 0, 9, 1]);
    client.frame(&drawing, &mut out).unwrap();
}

#[test]
fn the_fields_are_bounded() {
    app("||mmc", None).validate().unwrap();
    app(r"C:\Windows\System32\mmc.exe", Some("dsa.msc"))
        .validate()
        .unwrap();
    for refused in [
        app("", None),
        app(" ", None),
        app("a\nb", None),
        app(&"a".repeat(MAX_PROGRAM + 1), None),
        app("a", Some("")),
        app("a", Some(&"a".repeat(MAX_ARGUMENTS + 1))),
    ] {
        assert_eq!(refused.validate().unwrap_err().code(), "RDP-E017");
    }
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut out = Vec::new();
        let _ = client().message(&data, &mut out);
        let _ = client().orders(&data, &mut out);
        let _ = client().frame(&data, &mut out);
    }
}
