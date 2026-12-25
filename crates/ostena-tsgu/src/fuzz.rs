//! Entry points shared by the cargo-fuzz targets `tsgu_http`,
//! `tsgu_packets`, `tsgu_websocket` and `tsgu_upstream` (`fuzz/`) and the
//! stable tests that replay their corpus. Not part of the API.

use crate::http::{self, Body, HttpPolicy};
use crate::packet::{self, MAX_PACKET, PacketReader};
use crate::serve::Inbound;
use crate::tunnel::{Step, Tunnel};
use crate::upstream::Opening;

const POLICIES: [HttpPolicy; 2] = [
    HttpPolicy {
        websocket: true,
        basic: true,
    },
    HttpPolicy {
        websocket: false,
        basic: false,
    },
];

/// The request head parser and the IN body decoder on arbitrary input:
/// never panic; a head found in a prefix is the head of the whole input;
/// the body gives the same bytes whatever the cut of the input.
pub fn http(data: &[u8]) {
    let parsed = http::parse_head(data);
    if let Ok(Some(head)) = &parsed {
        assert!(head.len <= data.len() && head.len <= http::MAX_HEAD);
        assert!(head.headers.len() <= http::MAX_HEADERS);
        for policy in POLICIES {
            if let Ok(request) = http::classify(head, policy) {
                if !policy.websocket {
                    assert!(!matches!(request.transport, http::Transport::WebSocket(_)));
                }
                if !policy.basic {
                    assert!(matches!(request.auth, http::HttpAuth::None));
                }
            }
        }
    }
    let cut = usize::from(data.first().copied().unwrap_or(0)) % (data.len() + 1);
    if let Ok(Some(prefix)) = http::parse_head(&data[..cut]) {
        assert!(
            matches!(&parsed, Ok(Some(whole)) if *whole == prefix),
            "head depends on the cut"
        );
    }
    for body in [
        Body::Chunked,
        Body::Length(u64::try_from(data.len() / 2).unwrap_or(0)),
    ] {
        let whole = decode_body(body, &[data]);
        let pieces: Vec<&[u8]> = data.chunks(cut.max(1)).collect();
        assert_eq!(whole, decode_body(body, &pieces), "body depends on the cut");
    }
}

/// The data decoded, and whether an error stopped it (the data before the
/// error is kept).
fn decode_body(body: Body, pieces: &[&[u8]]) -> (Vec<u8>, bool) {
    let mut decoder = crate::body::BodyDecoder::new(body);
    let mut out = Vec::new();
    for piece in pieces {
        // Byte by byte inside each piece would be too slow: pieces are the
        // cut; the decoder must not depend on it.
        if decoder.decode(piece, &mut out).is_err() {
            return (out, true);
        }
    }
    (out, false)
}

/// What one run of the packet reader saw, to compare two runs.
fn packets_of(data: &[u8], chunk: usize) -> Vec<Result<Vec<u8>, String>> {
    let mut reader = PacketReader::new();
    let mut seen = Vec::new();
    for piece in data.chunks(chunk.max(1)) {
        if let Err(e) = reader.push(piece) {
            seen.push(Err(e.code().to_owned()));
            return seen;
        }
        loop {
            match reader.next_packet() {
                Ok(Some(p)) => {
                    let mut out = Vec::new();
                    let encoded = p.encode(&mut out).map(|()| out);
                    seen.push(encoded.map_err(|e| format!("encode {}", e.code())));
                }
                Ok(None) => break,
                Err(e) => {
                    seen.push(Err(e.code().to_owned()));
                    return seen;
                }
            }
        }
    }
    seen
}

/// The packet codec and the tunnel on arbitrary input: never panic; a
/// decoded packet re-encodes into bytes that decode into the same bytes;
/// the packets do not depend on the cut of the input; the tunnel never
/// gives data before its channel is open.
pub fn packets(data: &[u8]) {
    // Within what the reader may buffer, whatever the cut.
    let data = &data[..data.len().min(MAX_PACKET)];
    let whole = packets_of(data, data.len());
    let chunk = usize::from(data.first().copied().unwrap_or(1) % 32) + 1;
    assert_eq!(whole, packets_of(data, chunk), "packets depend on the cut");
    for encoded in whole.iter().flatten() {
        assert!(encoded.len() <= MAX_PACKET);
        let again = packet::decode(encoded);
        assert!(again.is_ok(), "a re-encoded packet decodes");
        let mut twice = Vec::new();
        if let Ok(again) = again {
            assert!(again.encode(&mut twice).is_ok(), "and encodes again");
        }
        assert_eq!(encoded, &twice, "round trip");
    }
    // The tunnel, with every grant and channel admitted.
    let mut tunnel = Tunnel::new(None, 1, 2);
    let mut reader = PacketReader::new();
    if reader
        .push(&data[..data.len().min(2 * MAX_PACKET)])
        .is_err()
    {
        return;
    }
    while let Ok(Some(p)) = reader.next_packet() {
        let was_open = tunnel.is_open();
        match tunnel.on_packet(p) {
            Ok(Step::Authenticate(_)) => {
                assert!(tunnel.authorized(0, Some("a\nb")).is_ok(), "authenticating");
            }
            Ok(Step::OpenChannel(_)) => {
                assert!(tunnel.channel_opened().is_ok(), "opening");
            }
            Ok(Step::Data(_)) => assert!(was_open, "data before the channel"),
            Ok(_) => {}
            Err(e) => {
                let _ = tunnel.refusal(&e);
                assert!(tunnel.is_closed());
                break;
            }
        }
    }
}

/// The WebSocket transport on arbitrary input: never panic; the same
/// packets and pongs, up to the first error, whatever the cut.
pub fn websocket(data: &[u8]) {
    /// Packets, pongs, whether an error stopped the run, whether the
    /// client closed.
    fn run(data: &[u8], chunk: usize) -> (Vec<Vec<u8>>, usize, bool, bool) {
        let mut inbound = Inbound::websocket();
        let mut seen = Vec::new();
        let mut pongs = 0;
        for piece in data.chunks(chunk.max(1)) {
            // What came before a framing error is still taken.
            let fed = inbound.feed(piece);
            pongs += inbound.take_pongs().len();
            loop {
                match inbound.next_packet() {
                    Ok(Some(p)) => {
                        let mut out = Vec::new();
                        let _ = p.encode(&mut out);
                        seen.push(out);
                    }
                    Ok(None) => break,
                    Err(_) => return (seen, pongs, true, inbound.ended()),
                }
            }
            if fed.is_err() {
                return (seen, pongs, true, inbound.ended());
            }
        }
        (seen, pongs, false, inbound.ended())
    }
    let whole = run(data, data.len());
    let chunk = usize::from(data.first().copied().unwrap_or(1) % 64) + 1;
    let cut = run(data, chunk);
    // A packet error found in a later read stops the cut run before a
    // framing error of the whole run would: compare up to the shorter.
    let n = whole.0.len().min(cut.0.len());
    assert_eq!(whole.0[..n], cut.0[..n], "packets depend on the cut");
    if !whole.2 && !cut.2 {
        assert_eq!(whole, cut, "events depend on the cut");
    }
}

/// What a gateway sends to the agent, on arbitrary input: a response head,
/// then frames and packets. Never panic; the head is the one of the whole
/// input whatever the prefix; the channel opens only after the four answers
/// of the gateway, in order.
pub fn upstream(data: &[u8]) {
    let parsed = http::parse_response(data);
    let mut body = data;
    if let Ok(Some(head)) = &parsed {
        assert!(head.len <= data.len() && head.len <= http::MAX_HEAD);
        assert!(head.headers.len() <= http::MAX_HEADERS && head.status < 1000);
        assert_eq!(
            http::parse_response(&data[..head.len]).as_ref(),
            Ok(&Some(head.clone())),
            "head depends on what follows"
        );
        body = &data[head.len..];
    }
    let mut inbound = Inbound::of_gateway();
    let mut opening = Opening::new("OSTENA", "192.0.2.10", 3389);
    let mut answers = 0;
    for piece in body.chunks(1024) {
        let fed = inbound.feed(piece);
        while let Ok(Some(packet)) = inbound.next_packet() {
            if opening.is_open() {
                continue;
            }
            match opening.on_packet(&packet) {
                Ok(Some(next)) => {
                    answers += 1;
                    assert!(next.encode(&mut Vec::new()).is_ok(), "what is sent encodes");
                }
                Ok(None) => {}
                Err(_) => return,
            }
            assert!(!opening.is_open() || answers == 3, "opened too early");
        }
        if fed.is_err() {
            return;
        }
    }
}
