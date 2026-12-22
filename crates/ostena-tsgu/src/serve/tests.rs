//! The gateway end to end, over in-memory connections, against the test
//! client written from [MS-TSGU] (`crate::client`) and an RDP server that
//! echoes what it receives.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

use super::*;
use crate::client::{self, FromGateway};
use crate::packet::{ChannelCreate, auth, decode, hresult, redirect};

const GRANT: &str = "eyJhbGciOiJFUzI1NiJ9.good.sig";

struct Echo {
    opened: AtomicUsize,
    notice: Option<Arc<str>>,
}

impl Backend for Echo {
    type Authorized = String;
    type Inner = DuplexStream;

    fn authorize(
        &self,
        credential: Credential,
        _peer: SocketAddr,
    ) -> BoxFuture<'_, Result<Authorization<String>, TsgError>> {
        Box::pin(async move {
            // SECRET-EXPOSURE: test backend compares the grant.
            #[expect(clippy::disallowed_methods)]
            let good = credential.grant.expose_secret() == GRANT;
            if !good {
                return Err(TsgError::Grant {
                    code: "GRT-E003".into(),
                    why: "signature invalide".into(),
                });
            }
            Ok(Authorization {
                authorized: "srv01.corp.example".into(),
                redirect: redirect::DISABLE_PRINTER | redirect::DISABLE_PNP,
                label: format!("session-{}", credential.door.as_str()),
                notice: self.notice.clone(),
            })
        })
    }

    fn open_channel<'a>(
        &'a self,
        authorized: String,
        _client_name: &'a str,
        channel: &'a ChannelCreate,
    ) -> BoxFuture<'a, Result<DuplexStream, TsgError>> {
        Box::pin(async move {
            crate::resource_allowed(channel, &authorized, &["gw1.corp.example".into()])?;
            self.opened.fetch_add(1, Ordering::Relaxed);
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(theirs);
                let mut buf = [0u8; 4096];
                loop {
                    match r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            // "quit" ends the server side.
                            if &buf[..n] == b"quit" {
                                break;
                            }
                            buf[..n].make_ascii_uppercase();
                            if w.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            Ok(ours)
        })
    }
}

fn settings() -> Settings {
    Settings {
        policy: HttpPolicy {
            websocket: true,
            basic: true,
        },
        login_grace: Duration::from_secs(5),
        max_parked: 4,
    }
}

fn peer(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 50_000))
}

fn backend() -> Arc<Echo> {
    Arc::new(Echo {
        opened: AtomicUsize::new(0),
        notice: None,
    })
}

fn backend_with_notice() -> Arc<Echo> {
    Arc::new(Echo {
        opened: AtomicUsize::new(0),
        notice: Some("Mention\nNotice".into()),
    })
}

/// Spawns the gateway on one end of an in-memory connection.
fn spawn(
    backend: &Arc<Echo>,
    pairing: &Arc<Pairing<DuplexStream>>,
    from: SocketAddr,
) -> (
    DuplexStream,
    tokio::task::JoinHandle<Result<Served, TsgError>>,
) {
    let (client, server) = tokio::io::duplex(256 * 1024);
    let backend = backend.clone();
    let pairing = pairing.clone();
    let task =
        tokio::spawn(async move { serve(server, from, &settings(), &*backend, &pairing).await });
    (client, task)
}

/// Reads from the gateway until `want` packets (or the end).
async fn read_packets(
    r: &mut ReadHalf<DuplexStream>,
    from: &mut FromGateway,
    want: usize,
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        while let Some(p) = from.next_raw() {
            out.push(p);
        }
        if out.len() >= want {
            return out;
        }
        let n = tokio::time::timeout(Duration::from_secs(5), r.read(&mut buf))
            .await
            .expect("the gateway answers")
            .unwrap();
        if n == 0 {
            return out;
        }
        from.feed(&buf[..n]);
    }
}

async fn send_ws(w: &mut WriteHalf<DuplexStream>, packet: &[u8]) {
    w.write_all(&client::ws_frame(packet)).await.unwrap();
}

#[tokio::test]
async fn websocket_transport_end_to_end() {
    let backend = backend();
    let pairing = Arc::new(Pairing::new());
    let (conn, task) = spawn(&backend, &pairing, peer(10));
    let (mut r, mut w) = tokio::io::split(conn);
    w.write_all(&client::websocket_request(&[])).await.unwrap();
    let mut from = FromGateway::new(true);
    send_ws(&mut w, &client::handshake(auth::PAA)).await;
    let got = read_packets(&mut r, &mut from, 1).await;
    assert_eq!(from.status(), Some(101));
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::HandshakeResponse {
            error: 0,
            extended_auth: auth::PAA,
            ..
        }
    ));
    send_ws(&mut w, &client::tunnel_create(Some(GRANT))).await;
    send_ws(&mut w, &client::tunnel_auth("POSTE-01")).await;
    send_ws(&mut w, &client::channel_create("SRV01.corp.example", 3389)).await;
    let got = read_packets(&mut r, &mut from, 3).await;
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::TunnelResponse {
            status: 0,
            tunnel_id: Some(_),
            ..
        }
    ));
    assert!(matches!(
        decode(&got[1]).unwrap(),
        Packet::TunnelAuthResponse {
            error: 0,
            redirect: Some(r),
            ..
        } if r == redirect::DISABLE_PRINTER | redirect::DISABLE_PNP
    ));
    assert!(matches!(
        decode(&got[2]).unwrap(),
        Packet::ChannelResponse {
            error: 0,
            channel_id: Some(_)
        }
    ));
    // RDP both ways, a ping in between, a keepalive.
    send_ws(&mut w, &client::data(b"hello")).await;
    let mut ping = Vec::new();
    ostena_ws::client::encode(Opcode::Ping, true, b"p", [9, 9, 9, 9], &mut ping);
    w.write_all(&ping).await.unwrap();
    send_ws(&mut w, &client::keepalive()).await;
    let got = read_packets(&mut r, &mut from, 1).await;
    assert!(matches!(decode(&got[0]).unwrap(), Packet::Data(b"HELLO")));
    assert!(from.control.iter().any(|(op, p)| *op == 0xa && p == b"p"));
    // The client closes.
    send_ws(&mut w, &client::close_channel()).await;
    let got = read_packets(&mut r, &mut from, 1).await;
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::CloseChannelResponse(0)
    ));
    let Served::Closed(summary) = task.await.unwrap().unwrap() else {
        panic!("closed expected");
    };
    assert_eq!(summary.label, "session-paa");
    assert_eq!(summary.reason, "client_closed");
    assert_eq!((summary.bytes_from_client, summary.bytes_to_client), (5, 5));
    assert_eq!(backend.opened.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn http_transport_pairs_its_two_connections() {
    let backend = backend();
    let pairing = Arc::new(Pairing::new());
    // OUT first, from the same address as IN.
    let (out, out_task) = spawn(&backend, &pairing, peer(20));
    let (mut out_r, mut out_w) = tokio::io::split(out);
    out_w
        .write_all(&client::out_request(client::CONNECTION_ID, &[]))
        .await
        .unwrap();
    let mut from = FromGateway::new(false);
    let mut buf = [0u8; 256];
    while from.status().is_none() {
        let n = out_r.read(&mut buf).await.unwrap();
        from.feed(&buf[..n]);
    }
    assert_eq!(from.status(), Some(200));
    assert!(matches!(out_task.await.unwrap(), Ok(Served::Parked)));
    assert_eq!(pairing.len(), 1);
    // IN, with Basic as the credential.
    let basic = client::basic("admin", GRANT);
    let (inn, in_task) = spawn(&backend, &pairing, peer(20));
    let (_in_r, mut in_w) = tokio::io::split(inn);
    let mut request = client::in_request(
        "0f2c5e1a-3b4d-4e5f-8a9b-0c1d2e3f4a5b",
        &[("Authorization", &basic)],
    );
    // The first chunk goes with the request.
    request.extend(client::chunk(&client::handshake(auth::NONE)));
    in_w.write_all(&request).await.unwrap();
    for p in [
        client::tunnel_create(None),
        client::tunnel_auth("POSTE-02"),
        client::channel_create("gw1.corp.example", 0),
        client::data(b"abc"),
    ] {
        in_w.write_all(&client::chunk(&p)).await.unwrap();
    }
    let got = read_packets(&mut out_r, &mut from, 5).await;
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::HandshakeResponse {
            error: 0,
            extended_auth: auth::NONE,
            ..
        }
    ));
    assert!(matches!(
        decode(&got[3]).unwrap(),
        Packet::ChannelResponse { error: 0, .. }
    ));
    assert!(matches!(decode(&got[4]).unwrap(), Packet::Data(b"ABC")));
    assert!(pairing.is_empty());
    // The RDP server ends: the gateway closes the channel.
    in_w.write_all(&client::chunk(&client::data(b"quit")))
        .await
        .unwrap();
    let got = read_packets(&mut out_r, &mut from, 1).await;
    assert!(matches!(decode(&got[0]).unwrap(), Packet::CloseChannel(0)));
    let Served::Closed(summary) = in_task.await.unwrap().unwrap() else {
        panic!("closed expected");
    };
    assert_eq!(summary.label, "session-basic");
    assert_eq!(summary.reason, "server_closed");
}

#[tokio::test]
async fn pairing_refuses_another_address_and_a_reused_id() {
    let backend = backend();
    let pairing = Arc::new(Pairing::new());
    let (mut out, out_task) = spawn(&backend, &pairing, peer(30));
    out.write_all(&client::out_request(client::CONNECTION_ID, &[]))
        .await
        .unwrap();
    assert!(matches!(out_task.await.unwrap(), Ok(Served::Parked)));
    let (mut inn, in_task) = spawn(&backend, &pairing, peer(31));
    inn.write_all(&client::in_request(client::CONNECTION_ID, &[]))
        .await
        .unwrap();
    assert_eq!(in_task.await.unwrap().unwrap_err().code(), "TSG-E001");
    // The parked OUT stays: a second OUT with the same id is refused.
    assert_eq!(pairing.len(), 1);
    let (mut b, b_task) = spawn(&backend, &pairing, peer(30));
    b.write_all(&client::out_request(client::CONNECTION_ID, &[]))
        .await
        .unwrap();
    assert_eq!(b_task.await.unwrap().unwrap_err().code(), "TSG-E001");
    // At most max_parked waiting.
    for i in 0..settings().max_parked {
        let id = format!("{{0F2C5E1A-3B4D-4E5F-8A9B-0C1D2E3F4A{i:02}}}");
        let (mut c, t) = spawn(&backend, &pairing, peer(30));
        c.write_all(&client::out_request(&id, &[])).await.unwrap();
        let result = t.await.unwrap();
        if i + 1 < settings().max_parked {
            // One slot taken by the first OUT.
            assert!(matches!(result, Ok(Served::Parked)), "{i}");
        } else {
            assert_eq!(result.unwrap_err().code(), "TSG-E002");
        }
    }
}

/// Runs a WebSocket tunnel up to `packets`, and gives what came back.
async fn websocket_until(
    packets: &[Vec<u8>],
    want: usize,
) -> (Vec<Vec<u8>>, Result<Served, TsgError>) {
    let backend = backend();
    let pairing = Arc::new(Pairing::new());
    let (conn, task) = spawn(&backend, &pairing, peer(40));
    let (mut r, mut w) = tokio::io::split(conn);
    w.write_all(&client::websocket_request(&[])).await.unwrap();
    for p in packets {
        send_ws(&mut w, p).await;
    }
    let mut from = FromGateway::new(true);
    let got = read_packets(&mut r, &mut from, want).await;
    (got, task.await.unwrap())
}

#[tokio::test]
async fn refusals_reach_the_client() {
    // A grant refused: in the tunnel response.
    let (got, result) = websocket_until(
        &[
            client::handshake(auth::PAA),
            client::tunnel_create(Some("bad.grant.sig")),
        ],
        2,
    )
    .await;
    assert!(matches!(
        decode(&got[1]).unwrap(),
        Packet::TunnelResponse { status, .. }
            if status == hresult::E_PROXY_COOKIE_AUTHENTICATION_ACCESS_DENIED
    ));
    let e = result.unwrap_err();
    assert_eq!(e.code(), "TSG-E004");
    assert!(e.to_string().contains("GRT-E003"));
    // A resource other than that of the grant: in the channel response.
    let (got, result) = websocket_until(
        &[
            client::handshake(auth::PAA),
            client::tunnel_create(Some(GRANT)),
            client::tunnel_auth("p"),
            client::channel_create("srv02.corp.example", 3389),
        ],
        4,
    )
    .await;
    assert!(matches!(
        decode(&got[3]).unwrap(),
        Packet::ChannelResponse { error, channel_id: None }
            if error == hresult::E_PROXY_RAP_ACCESSDENIED
    ));
    assert_eq!(result.unwrap_err().code(), "TSG-E005");
    // NTLM in the tunnel.
    let (got, result) = websocket_until(&[client::handshake(auth::SSPI_NTLM)], 1).await;
    assert!(matches!(
        decode(&got[0]).unwrap(),
        Packet::HandshakeResponse { error, .. }
            if error == hresult::E_PROXY_UNSUPPORTED_AUTHENTICATION_METHOD
    ));
    assert_eq!(result.unwrap_err().code(), "TSG-E002");
}

async fn http_refusal(request: &[u8]) -> (String, TsgError) {
    let backend = backend();
    let pairing = Arc::new(Pairing::new());
    let (mut conn, task) = spawn(&backend, &pairing, peer(50));
    conn.write_all(request).await.unwrap();
    let e = task.await.unwrap().unwrap_err();
    let mut answer = Vec::new();
    conn.read_to_end(&mut answer).await.unwrap();
    (String::from_utf8(answer).unwrap(), e)
}

#[tokio::test]
async fn refused_requests_get_an_http_answer() {
    let (answer, e) =
        http_refusal(b"RPC_IN_DATA /rpc/rpcproxy.dll HTTP/1.1\r\nHost: gw\r\n\r\n").await;
    assert_eq!(e.code(), "TSG-E002");
    assert!(answer.starts_with("HTTP/1.1 403 "), "{answer}");
    let ntlm = client::websocket_request(&[("Authorization", "NTLM TlRMTVNTUAABAAAA")]);
    let (answer, e) = http_refusal(&ntlm).await;
    assert_eq!(e.code(), "TSG-E002");
    assert!(answer.contains("X-Ostena-Code: TSG-E002"));
    let (answer, e) = http_refusal(b"GET / HTTP/1.0\r\n\r\n").await;
    assert_eq!(e.code(), "TSG-E001");
    assert!(answer.starts_with("HTTP/1.1 400 "));
}

/// The notice waits for the user longer than the login grace, but not for
/// ever; the grace starts again once it is accepted.
#[tokio::test(start_paused = true)]
async fn the_user_has_time_to_read_the_notice() {
    let caps = crate::packet::caps::MESSAGING_CONSENT_SIGN;
    for (reading, accepted) in [
        (Duration::from_secs(60), true),
        (CONSENT_GRACE + Duration::from_secs(1), false),
    ] {
        let backend = backend_with_notice();
        let pairing = Arc::new(Pairing::new());
        let (conn, task) = spawn(&backend, &pairing, peer(70));
        let (mut r, mut w) = tokio::io::split(conn);
        w.write_all(&client::websocket_request(&[])).await.unwrap();
        let mut from = FromGateway::new(true);
        send_ws(&mut w, &client::handshake(auth::PAA)).await;
        send_ws(&mut w, &client::tunnel_create_with(caps, Some(GRANT))).await;
        let got = read_packets(&mut r, &mut from, 2).await;
        assert!(matches!(
            decode(&got[1]).unwrap(),
            Packet::TunnelResponse { status: 0, consent: Some(text), .. }
                if text == "Mention\r\nNotice"
        ));
        assert_eq!(backend.opened.load(Ordering::Relaxed), 0);
        tokio::time::sleep(reading).await;
        if !accepted {
            let e = task.await.unwrap().unwrap_err();
            assert_eq!(e.code(), "TSG-E006");
            assert_eq!(backend.opened.load(Ordering::Relaxed), 0);
            continue;
        }
        send_ws(&mut w, &client::tunnel_auth("POSTE-01")).await;
        let _ = read_packets(&mut r, &mut from, 1).await;
        // Then the usual grace, to its end.
        tokio::time::sleep(settings().login_grace * 4 / 5).await;
        send_ws(&mut w, &client::channel_create("srv01.corp.example", 3389)).await;
        let got = read_packets(&mut r, &mut from, 1).await;
        assert!(matches!(
            decode(&got[0]).unwrap(),
            Packet::ChannelResponse { error: 0, .. }
        ));
        assert_eq!(backend.opened.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn delays() {
    // No request: 408 after the grace.
    let backend = backend();
    let pairing = Arc::new(Pairing::new());
    let (mut conn, task) = spawn(&backend, &pairing, peer(60));
    let e = task.await.unwrap().unwrap_err();
    assert_eq!(e.code(), "TSG-E006");
    let mut answer = Vec::new();
    conn.read_to_end(&mut answer).await.unwrap();
    assert!(answer.starts_with(b"HTTP/1.1 408 "));
    // A tunnel that does not reach its channel in time.
    let (conn, task) = spawn(&backend, &pairing, peer(61));
    let (_r, mut w) = tokio::io::split(conn);
    w.write_all(&client::websocket_request(&[])).await.unwrap();
    send_ws(&mut w, &client::handshake(auth::PAA)).await;
    assert_eq!(task.await.unwrap().unwrap_err().code(), "TSG-E006");
    // A parked half without its other half is dropped after the grace.
    let (mut out, task) = spawn(&backend, &pairing, peer(62));
    out.write_all(&client::out_request(client::CONNECTION_ID, &[]))
        .await
        .unwrap();
    let parked = task.await.unwrap();
    assert!(matches!(parked, Ok(Served::Parked)), "{parked:?}");
    tokio::time::sleep(settings().login_grace * 2).await;
    let (mut inn, task) = spawn(&backend, &pairing, peer(62));
    inn.write_all(&client::in_request(client::CONNECTION_ID, &[]))
        .await
        .unwrap();
    // The IN parks in its turn: its OUT is gone.
    assert!(matches!(task.await.unwrap(), Ok(Served::Parked)));
    assert_eq!(pairing.len(), 1);
}
