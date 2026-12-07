use std::path::PathBuf;

use proptest::prelude::*;

use super::*;
use crate::client;

const ALL: HttpPolicy = HttpPolicy {
    websocket: true,
    basic: true,
};
const DEFAULT: HttpPolicy = HttpPolicy {
    websocket: true,
    basic: false,
};

fn classify_bytes(raw: &[u8], policy: HttpPolicy) -> Result<Request, TsgError> {
    let head = parse_head(raw)?.ok_or_else(|| TsgError::http("incomplet"))?;
    assert_eq!(head.len, raw.len());
    classify(&head, policy)
}

#[test]
fn the_three_requests() {
    let ws = classify_bytes(&client::websocket_request(&[]), DEFAULT).unwrap();
    assert_eq!(ws.transport, Transport::WebSocket(client::KEY.into()));
    assert_eq!(
        ws.connection_id.as_deref(),
        Some("0F2C5E1A-3B4D-4E5F-8A9B-0C1D2E3F4A5B")
    );
    assert!(matches!(ws.auth, HttpAuth::None));
    let out = classify_bytes(&client::out_request(client::CONNECTION_ID, &[]), DEFAULT).unwrap();
    assert_eq!(out.transport, Transport::Out);
    let inn = classify_bytes(&client::in_request(client::CONNECTION_ID, &[]), DEFAULT).unwrap();
    assert_eq!(inn.transport, Transport::In(Body::Chunked));
    // GET upgrade, path in another case with a query, a length body.
    let get = b"GET /REMOTEDESKTOPGATEWAY/?x=1 HTTP/1.1\r\nHost: gw\r\nUpgrade: websocket\r\n\
                Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
                Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    assert!(matches!(
        classify_bytes(get, DEFAULT).unwrap().transport,
        Transport::WebSocket(_)
    ));
    let length = b"RDG_IN_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\n\
                   Content-Length: 1073741824\r\nRDG-Connection-Id: 0f2c5e1a-3b4d-4e5f-8a9b-0c1d2e3f4a5b\r\n\r\n";
    let r = classify_bytes(length, DEFAULT).unwrap();
    assert_eq!(r.transport, Transport::In(Body::Length(1 << 30)));
    assert_eq!(
        r.connection_id.as_deref(),
        Some("0F2C5E1A-3B4D-4E5F-8A9B-0C1D2E3F4A5B")
    );
}

#[test]
fn basic_only_when_enabled() {
    let value = client::basic("CORP\\admin", "eyJ.grant.sig");
    let raw = client::websocket_request(&[("Authorization", &value)]);
    let e = classify_bytes(&raw, DEFAULT).unwrap_err();
    assert_eq!(e.code(), "TSG-E002");
    let r = classify_bytes(&raw, ALL).unwrap();
    let HttpAuth::Basic { user, password } = &r.auth else {
        panic!("Basic expected");
    };
    assert_eq!(user, "CORP\\admin");
    // SECRET-EXPOSURE: test checks the decoded password.
    #[expect(clippy::disallowed_methods)]
    let text = password.expose_secret();
    assert_eq!(text, "eyJ.grant.sig");
    assert!(!format!("{:?}", r.auth).contains("grant"));
    for bad in ["Basic ???", "Basic dXNlcg==", "Basic dXNlcjo="] {
        let raw = client::websocket_request(&[("Authorization", bad)]);
        assert_eq!(
            classify_bytes(&raw, ALL).unwrap_err().code(),
            "TSG-E001",
            "{bad}"
        );
    }
}

#[test]
fn refused_transports_and_methods() {
    let refused = |raw: &[u8], policy| classify_bytes(raw, policy).unwrap_err().code();
    let rpc = b"RPC_IN_DATA /rpc/rpcproxy.dll?localhost:3388 HTTP/1.1\r\nHost: gw\r\n\
                Content-Length: 0\r\n\r\n";
    assert_eq!(refused(rpc, ALL), "TSG-E002");
    for scheme in ["NTLM TlRMTVNTUAABAAAA", "Negotiate YIIB", "Bearer x"] {
        let raw = client::out_request(client::CONNECTION_ID, &[("Authorization", scheme)]);
        assert_eq!(refused(&raw, ALL), "TSG-E002", "{scheme}");
    }
    let ws = client::websocket_request(&[]);
    assert_eq!(
        refused(
            &ws,
            HttpPolicy {
                websocket: false,
                basic: false
            }
        ),
        "TSG-E002"
    );
    for raw in [
        b"GET /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\n\r\n".as_slice(),
        b"RDG_OUT_DATA /other/ HTTP/1.1\r\nHost: gw\r\nRDG-Connection-Id: {0F2C5E1A-3B4D-4E5F-8A9B-0C1D2E3F4A5B}\r\n\r\n",
        b"RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\n\r\n",
        b"RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\nRDG-Connection-Id: nope\r\n\r\n",
        b"RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\nContent-Length: 5\r\n\
          RDG-Connection-Id: {0F2C5E1A-3B4D-4E5F-8A9B-0C1D2E3F4A5B}\r\n\r\n",
        b"RDG_IN_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\n\
          RDG-Connection-Id: {0F2C5E1A-3B4D-4E5F-8A9B-0C1D2E3F4A5B}\r\n\r\n",
        b"RDG_IN_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\nContent-Length: 4\r\n\
          Transfer-Encoding: chunked\r\nRDG-Connection-Id: {0F2C5E1A-3B4D-4E5F-8A9B-0C1D2E3F4A5B}\r\n\r\n",
        b"RDG_IN_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\nTransfer-Encoding: gzip, chunked\r\n\
          RDG-Connection-Id: {0F2C5E1A-3B4D-4E5F-8A9B-0C1D2E3F4A5B}\r\n\r\n",
        b"RDG_IN_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\nContent-Length: -1\r\n\
          RDG-Connection-Id: {0F2C5E1A-3B4D-4E5F-8A9B-0C1D2E3F4A5B}\r\n\r\n",
        b"PUT /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\n\r\n",
    ] {
        assert_eq!(refused(raw, ALL), "TSG-E001", "{}", String::from_utf8_lossy(raw));
    }
    // A WebSocket upgrade without its key.
    let raw = b"RDG_OUT_DATA /remoteDesktopGateway/ HTTP/1.1\r\nHost: gw\r\nUpgrade: websocket\r\n\
                Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n";
    assert_eq!(refused(raw, ALL), "TSG-E001");
}

#[test]
fn strict_head() {
    assert!(
        parse_head(b"RDG_OUT_DATA / HTTP/1.1\r\nHost: g")
            .unwrap()
            .is_none()
    );
    for bad in [
        b"GET / HTTP/1.0\r\nHost: g\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\nHost: g\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: g\nX: y\r\n\r\n",
        b"GET  / HTTP/1.1\r\nHost: g\r\n\r\n",
        b"GET x HTTP/1.1\r\nHost: g\r\n\r\n",
        b"G(T / HTTP/1.1\r\nHost: g\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost : g\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: g\r\n folded\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: g\x01\r\n\r\n",
        b"GET / HTTP/1.1\r\nX: y\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        b"\nGET",
    ] {
        assert!(parse_head(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
    let mut many = b"GET / HTTP/1.1\r\nHost: g\r\n".to_vec();
    for i in 0..MAX_HEADERS {
        many.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
    }
    many.extend_from_slice(b"\r\n");
    assert!(parse_head(&many).is_err());
    assert!(parse_head(&vec![b'a'; MAX_HEAD]).is_err());
    // The body starts after the head.
    let raw = b"GET / HTTP/1.1\r\nHost: g\r\n\r\nBODY";
    let head = parse_head(raw).unwrap().unwrap();
    assert_eq!(&raw[head.len..], b"BODY");
    assert_eq!(head.single("HOST").unwrap(), Some(b"g".as_slice()));
}

#[test]
fn responses() {
    let r = switching_protocols("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert!(r.starts_with(b"HTTP/1.1 101 "));
    assert!(r.ends_with(b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"));
    assert!(OUT_OK.starts_with(b"HTTP/1.1 200 OK\r\n") && OUT_OK.ends_with(b"\r\n\r\n"));
    let r = refusal(&TsgError::Refused("x".into()));
    assert!(r.starts_with(b"HTTP/1.1 403 "));
    assert!(
        String::from_utf8(r)
            .unwrap()
            .contains("X-Ostena-Code: TSG-E002")
    );
    assert!(refusal(&TsgError::http("x")).starts_with(b"HTTP/1.1 400 "));
    assert!(refusal(&TsgError::Timeout("x")).starts_with(b"HTTP/1.1 408 "));
}

proptest! {
    #[test]
    fn a_valid_request_is_found_whatever_follows(
        extra in proptest::collection::vec(any::<u8>(), 0..64),
        cut in 0usize..400,
    ) {
        let raw = client::in_request(client::CONNECTION_ID, &[]);
        let mut input = raw.clone();
        input.extend_from_slice(&extra);
        let head = parse_head(&input).unwrap().unwrap();
        prop_assert_eq!(head.len, raw.len());
        let cut = cut.min(raw.len() - 1);
        prop_assert!(parse_head(&raw[..cut]).unwrap().is_none());
    }

    #[test]
    fn arbitrary_bytes_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..300)) {
        crate::fuzz::http(&raw);
    }
}

#[test]
fn replay_tsgu_http_corpus() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/tsgu_http");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        crate::fuzz::http(&std::fs::read(entry.unwrap().path()).unwrap());
        count += 1;
    }
    assert!(count > 0, "empty corpus {}", dir.display());
}

/// Regenerates the seeds of `tsgu_http`:
/// `cargo test -p ostena-tsgu -- --ignored write_http_seeds`.
#[test]
#[ignore = "writes files; run on demand"]
fn write_http_seeds() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/tsgu_http");
    std::fs::create_dir_all(&dir).unwrap();
    let basic = client::basic("admin", "eyJ.grant.sig");
    let mut chunked = client::in_request(client::CONNECTION_ID, &[]);
    chunked.extend(client::chunk(&client::handshake(crate::packet::auth::PAA)));
    chunked.extend_from_slice(b"0\r\n\r\n");
    let seeds: [(&str, Vec<u8>); 5] = [
        ("seed-websocket", client::websocket_request(&[])),
        ("seed-out", client::out_request(client::CONNECTION_ID, &[])),
        ("seed-in-chunked", chunked),
        (
            "seed-basic",
            client::websocket_request(&[("Authorization", &basic)]),
        ),
        (
            "seed-rpc",
            b"RPC_OUT_DATA /rpc/rpcproxy.dll HTTP/1.1\r\nHost: gw\r\n\r\n".to_vec(),
        ),
    ];
    for (name, bytes) in &seeds {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}
