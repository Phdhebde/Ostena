use std::path::PathBuf;

use proptest::prelude::*;

use super::*;

fn bytes(p: &Packet<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    p.encode(&mut out).unwrap();
    out
}

#[test]
fn handshake_layout() {
    // HTTP_HANDSHAKE_REQUEST_PACKET: header, 1, 0, client version, PAA.
    let raw = [
        0x01, 0x00, 0x00, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00,
    ];
    let p = decode(&raw).unwrap();
    assert!(matches!(
        p,
        Packet::HandshakeRequest {
            ver_major: 1,
            ver_minor: 0,
            client_version: 0,
            extended_auth: auth::PAA,
        }
    ));
    assert_eq!(bytes(&p), raw);
    // The response: 18 bytes.
    let r = bytes(&Packet::HandshakeResponse {
        error: 0,
        ver_major: 1,
        ver_minor: 0,
        server_version: 0,
        extended_auth: auth::PAA,
    });
    assert_eq!(r.len(), 18);
    assert_eq!(&r[..8], &[0x02, 0, 0, 0, 18, 0, 0, 0]);
}

#[test]
fn tunnel_create_with_a_cookie() {
    let grant = "eyJhbGciOiJFUzI1NiJ9.e30.c2ln";
    let mut raw = Vec::new();
    for unit in grant.encode_utf16().chain([0]) {
        raw.extend_from_slice(&unit.to_le_bytes());
    }
    let encoded = bytes(&Packet::TunnelCreate(TunnelCreate {
        caps: caps::QUAR_SOH,
        reauth: None,
        cookie: Some(Cookie::new(raw.clone())),
    }));
    // header, caps, fieldsPresent = PAA cookie, reserved, cbLen, cookie.
    assert_eq!(&encoded[8..14], &[1, 0, 0, 0, 1, 0]);
    assert_eq!(
        u16::from_le_bytes([encoded[16], encoded[17]]) as usize,
        raw.len()
    );
    let Packet::TunnelCreate(t) = decode(&encoded).unwrap() else {
        panic!("tunnel creation expected");
    };
    let cookie = t.cookie.unwrap();
    // SECRET-EXPOSURE: test checks the decoded grant.
    #[expect(clippy::disallowed_methods)]
    let text = cookie.grant().unwrap().expose_secret().to_owned();
    assert_eq!(text, grant);
    // Debug never shows it.
    assert!(!format!("{cookie:?}").contains("eyJ"));
}

#[test]
fn cookie_forms() {
    let grant = |raw: &[u8]| {
        Cookie::new(raw.to_vec()).grant().map(|g| {
            // SECRET-EXPOSURE: test checks the decoded grant.
            #[expect(clippy::disallowed_methods)]
            let text = g.expose_secret().to_owned();
            text
        })
    };
    assert_eq!(grant(b"a.b.c").unwrap(), "a.b.c");
    assert_eq!(grant(b"a.b.c\0").unwrap(), "a.b.c");
    assert_eq!(grant(b"a\0.\0b\0").unwrap(), "a.b");
    assert_eq!(grant(b"a\0.\0b\0\0\0").unwrap(), "a.b");
    for bad in [
        b"".as_slice(),
        b"\0",
        b"\0\0",
        b"a b",
        b"\xff\xfe",
        b"a\0\xe9\0",
    ] {
        let e = grant(bad).unwrap_err();
        assert_eq!(e.code(), "TSG-E004", "{bad:?}");
    }
}

#[test]
fn refusals() {
    let ok = bytes(&Packet::Keepalive);
    assert_eq!(ok.len(), HEADER);
    // Length below the header, above the bound, not that of the input.
    let mut short = ok.clone();
    short[4] = 7;
    assert!(decode(&short).is_err());
    let mut long = ok.clone();
    long[4..8].copy_from_slice(&u32::try_from(MAX_PACKET + 1).unwrap().to_le_bytes());
    assert!(header(&long).is_err());
    let mut extra = ok.clone();
    extra.push(0);
    assert!(decode(&extra).is_err());
    extra[4] = 9;
    assert!(
        decode(&extra)
            .unwrap_err()
            .to_string()
            .contains("octets en trop")
    );
    // Unknown type.
    let mut unknown = ok.clone();
    unknown[0] = 0x0e;
    assert!(decode(&unknown).is_err());
    // A channel with no resource, or too many.
    for (main, alt) in [(0u8, 0u8), (10, 7)] {
        let mut c = vec![0x08, 0, 0, 0, 0, 0, 0, 0, main, alt, 0x3d, 0x0d, 3, 0];
        let len = u32::try_from(c.len()).unwrap();
        c[4..8].copy_from_slice(&len.to_le_bytes());
        assert!(decode(&c).is_err(), "{main} {alt}");
    }
    // An odd string, or with a control character.
    let mut odd = vec![0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, b'a', 0, b'b'];
    let len = u32::try_from(odd.len()).unwrap();
    odd[4..8].copy_from_slice(&len.to_le_bytes());
    assert!(decode(&odd).is_err());
    let ctl = bytes(&Packet::TunnelAuth {
        client_name: "a".into(),
        soh: None,
    });
    let mut ctl = ctl;
    ctl[12] = 0x07;
    assert!(decode(&ctl).is_err());
    // Fields this gateway never uses.
    let mut soh = bytes(&Packet::TunnelResponse {
        server_version: 0,
        status: 0,
        tunnel_id: None,
        caps: None,
        consent: None,
    });
    soh[14] = 0x4;
    assert!(decode(&soh).is_err());
    // Encoding bounds.
    let mut out = Vec::new();
    assert!(
        Packet::Data(&vec![0; MAX_DATA + 1])
            .encode(&mut out)
            .is_err()
    );
    assert!(
        Packet::ServiceMessage("x".repeat(MAX_STRING))
            .encode(&mut out)
            .is_err()
    );
}

/// The layout of `HTTP_TUNNEL_RESPONSE_OPTIONAL` with a consent message:
/// after the capabilities, an `HTTP_UNICODE_STRING`.
#[test]
fn consent_message_layout_and_bounds() {
    let response = |text: &str| Packet::TunnelResponse {
        server_version: 0,
        status: 0,
        tunnel_id: Some(1),
        caps: Some(caps::MESSAGING_CONSENT_SIGN),
        consent: Some(text.into()),
    };
    let raw = bytes(&response("a\r\n"));
    // version, status, fieldsPresent = 0x13, reserved, id, caps, message.
    assert_eq!(&raw[14..18], &[0x13, 0, 0, 0]);
    assert_eq!(&raw[18..26], &[1, 0, 0, 0, 4, 0, 0, 0]);
    assert_eq!(&raw[26..], &[8, 0, b'a', 0, b'\r', 0, b'\n', 0, 0, 0]);
    assert!(decode(&raw).is_ok());
    // No other control character.
    let mut escape = raw.clone();
    escape[28] = 0x1b;
    assert!(decode(&escape).is_err());
    let mut out = Vec::new();
    let longest = MAX_CONSENT / 2 - 1;
    assert!(response(&"x".repeat(longest)).encode(&mut out).is_ok());
    assert!(decode(&out).is_ok());
    out.clear();
    assert!(response(&"x".repeat(longest + 1)).encode(&mut out).is_err());
}

#[test]
fn the_reader_wipes_what_it_consumed() {
    let mut reader = PacketReader::new();
    let first = bytes(&Packet::Data(b"secret-cookie"));
    let second = bytes(&Packet::Keepalive);
    reader.push(&first).unwrap();
    reader.push(&second[..3]).unwrap();
    assert!(matches!(
        reader.next_packet().unwrap(),
        Some(Packet::Data(b"secret-cookie"))
    ));
    assert!(reader.next_packet().unwrap().is_none());
    reader.push(&second[3..]).unwrap();
    // Compacted: the first packet is gone from the buffer.
    assert!(!reader.buf.windows(6).any(|w| w == b"secret"));
    assert!(matches!(
        reader.next_packet().unwrap(),
        Some(Packet::Keepalive)
    ));
    assert_eq!(reader.pending(), 0);
    assert!(reader.push(&vec![0; 3 * MAX_PACKET + 1]).is_err());
}

fn string() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9.\\-éà]{0,40}"
}

fn packet() -> impl Strategy<Value = Vec<u8>> {
    let data = proptest::collection::vec(any::<u8>(), 0..300);
    prop_oneof![
        (any::<u8>(), any::<u8>(), any::<u16>(), any::<u16>()).prop_map(|(a, b, c, d)| bytes(
            &Packet::HandshakeRequest {
                ver_major: a,
                ver_minor: b,
                client_version: c,
                extended_auth: d
            }
        )),
        (any::<u32>(), any::<u16>(), any::<u16>()).prop_map(|(e, v, x)| bytes(
            &Packet::HandshakeResponse {
                error: e,
                ver_major: 1,
                ver_minor: 0,
                server_version: v,
                extended_auth: x
            }
        )),
        (
            any::<u32>(),
            proptest::option::of(any::<u64>()),
            proptest::option::of(data.clone())
        )
            .prop_map(|(caps, reauth, cookie)| bytes(&Packet::TunnelCreate(
                TunnelCreate {
                    caps,
                    reauth,
                    cookie: cookie.map(Cookie::new),
                }
            ))),
        (
            any::<u32>(),
            proptest::option::of(any::<u32>()),
            proptest::option::of(any::<u32>()),
            proptest::option::of("[a-zé€\\r\\n ]{0,600}")
        )
            .prop_map(|(s, t, c, m)| bytes(&Packet::TunnelResponse {
                server_version: 0,
                status: s,
                tunnel_id: t,
                caps: c,
                consent: m
            })),
        (string(), proptest::option::of(0usize..64)).prop_map(|(n, soh)| bytes(
            &Packet::TunnelAuth {
                client_name: n,
                soh
            }
        )),
        (
            any::<u32>(),
            proptest::option::of(any::<u32>()),
            proptest::option::of(any::<u32>())
        )
            .prop_map(|(e, r, i)| bytes(&Packet::TunnelAuthResponse {
                error: e,
                redirect: r,
                idle_timeout: i
            })),
        (
            proptest::collection::vec(string(), 1..4),
            proptest::collection::vec(string(), 0..4),
            any::<u16>(),
            any::<u16>()
        )
            .prop_map(|(r, a, port, protocol)| bytes(&Packet::ChannelCreate(
                ChannelCreate {
                    resources: r,
                    alt_resources: a,
                    port,
                    protocol
                }
            ))),
        (any::<u32>(), proptest::option::of(any::<u32>())).prop_map(|(e, c)| bytes(
            &Packet::ChannelResponse {
                error: e,
                channel_id: c
            }
        )),
        data.clone().prop_map(|d| bytes(&Packet::Data(&d))),
        data.prop_map(|d| bytes(&Packet::ExtendedAuth(&d))),
        string().prop_map(|m| bytes(&Packet::ServiceMessage(m))),
        any::<u64>().prop_map(|c| bytes(&Packet::Reauth(c))),
        Just(bytes(&Packet::Keepalive)),
        any::<u32>().prop_map(|s| bytes(&Packet::CloseChannel(s))),
        any::<u32>().prop_map(|s| bytes(&Packet::CloseChannelResponse(s))),
    ]
}

proptest! {
    #[test]
    fn every_packet_round_trips(raw in packet()) {
        let p = decode(&raw).unwrap();
        prop_assert_eq!(bytes(&p), raw);
    }

    #[test]
    fn any_cut_gives_the_same_packets(
        packets in proptest::collection::vec(packet(), 1..8),
        cut in 1usize..40,
    ) {
        let stream = packets.concat();
        let mut reader = PacketReader::new();
        let mut seen = Vec::new();
        for piece in stream.chunks(cut) {
            reader.push(piece).unwrap();
            while let Some(p) = reader.next_packet().unwrap() {
                seen.push(bytes(&p));
            }
        }
        prop_assert_eq!(seen, packets);
    }

    #[test]
    fn arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..200)) {
        let _ = decode(&raw);
        crate::fuzz::packets(&raw);
    }
}

#[test]
fn replay_tsgu_packets_corpus() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/tsgu_packets");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        crate::fuzz::packets(&std::fs::read(entry.unwrap().path()).unwrap());
        count += 1;
    }
    assert!(count > 0, "empty corpus {}", dir.display());
}

/// Regenerates the seeds of `tsgu_packets` and `tsgu_websocket`:
/// `cargo test -p ostena-tsgu -- --ignored write_packet_seeds`.
#[test]
#[ignore = "writes files; run on demand"]
fn write_packet_seeds() {
    use crate::client;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus");
    let sequence = [
        client::handshake(auth::PAA),
        client::tunnel_create(Some("eyJhbGciOiJFUzI1NiJ9.e30.c2ln")),
        client::tunnel_auth("POSTE-01"),
        client::channel_create("srv01.corp.example", 3389),
        client::data(
            b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x0b\x00\x00\x00",
        ),
        client::keepalive(),
        client::close_channel(),
    ];
    let seeds: [(&str, Vec<u8>); 5] = [
        ("seed-sequence", sequence.concat()),
        ("seed-handshake-ntlm", client::handshake(auth::SSPI_NTLM)),
        (
            "seed-tunnel-no-cookie",
            [client::handshake(auth::PAA), client::tunnel_create(None)].concat(),
        ),
        ("seed-data", client::data(&[7; 600])),
        (
            "seed-consent",
            bytes(&Packet::TunnelResponse {
                server_version: 0,
                status: 0,
                tunnel_id: Some(1),
                caps: Some(caps::MESSAGING_CONSENT_SIGN),
                consent: Some("Mention\r\nNotice".into()),
            }),
        ),
    ];
    let dir = root.join("tsgu_packets");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, bytes) in &seeds {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
    let dir = root.join("tsgu_websocket");
    std::fs::create_dir_all(&dir).unwrap();
    let framed: Vec<u8> = sequence.iter().flat_map(|p| client::ws_frame(p)).collect();
    std::fs::write(dir.join("seed-sequence"), &framed).unwrap();
    // Two packets in one message, then one packet over two fragments.
    let mut mixed = client::ws_frame(&[client::handshake(auth::PAA), client::keepalive()].concat());
    let p = client::tunnel_auth("POSTE-01");
    ostena_ws::client::encode(
        ostena_ws::Opcode::Binary,
        false,
        &p[..5],
        [1, 2, 3, 4],
        &mut mixed,
    );
    ostena_ws::client::encode(
        ostena_ws::Opcode::Ping,
        true,
        b"p",
        [1, 2, 3, 4],
        &mut mixed,
    );
    ostena_ws::client::encode(
        ostena_ws::Opcode::Continuation,
        true,
        &p[5..],
        [1, 2, 3, 4],
        &mut mixed,
    );
    std::fs::write(dir.join("seed-fragments"), &mixed).unwrap();
}

#[test]
fn replay_tsgu_websocket_corpus() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/tsgu_websocket");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        crate::fuzz::websocket(&std::fs::read(entry.unwrap().path()).unwrap());
        count += 1;
    }
    assert!(count > 0, "empty corpus {}", dir.display());
}
