//! The client side against the gateway of this crate, over in-memory
//! connections, and against forged answers.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::DuplexStream;

use super::*;
use crate::client;
use crate::http::HttpPolicy;
use crate::serve::{Authorization, Backend, BoxFuture, Pairing, Settings, serve};
use crate::tunnel::Credential;

const TARGET: &str = "192.0.2.10";

/// A gateway that admits one account and one target, which sends back what
/// it receives.
struct Gateway {
    redirect: u32,
}

impl Backend for Gateway {
    type Authorized = ();
    type Inner = DuplexStream;

    fn authorize(
        &self,
        credential: Credential,
        _peer: SocketAddr,
    ) -> BoxFuture<'_, Result<Authorization<()>, TsgError>> {
        // SECRET-EXPOSURE: test gateway compares the password.
        #[expect(clippy::disallowed_methods)]
        let good = credential.grant.expose_secret() == "secret";
        Box::pin(async move {
            if !good {
                return Err(TsgError::Grant {
                    code: "x".into(),
                    why: "x".into(),
                });
            }
            Ok(Authorization {
                authorized: (),
                redirect: self.redirect,
                label: "x".into(),
                notice: None,
            })
        })
    }

    fn open_channel<'a>(
        &'a self,
        (): (),
        client_name: &'a str,
        channel: &'a ChannelCreate,
    ) -> BoxFuture<'a, Result<DuplexStream, TsgError>> {
        Box::pin(async move {
            assert_eq!(client_name, "OSTENA");
            assert_eq!(channel.port, 3390);
            crate::resource_allowed(channel, TARGET, &[])?;
            let (ours, theirs) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let (mut r, mut w) = tokio::io::split(theirs);
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
            Ok(ours)
        })
    }
}

/// A connection to a gateway whose policy says `redirect`.
fn gateway(redirect: u32) -> DuplexStream {
    let (ours, theirs) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let settings = Settings {
            policy: HttpPolicy {
                websocket: true,
                basic: true,
            },
            login_grace: Duration::from_secs(5),
            max_parked: 1,
        };
        let peer = SocketAddr::from(([192, 0, 2, 1], 50_000));
        let _ = serve(
            theirs,
            peer,
            &settings,
            &Gateway { redirect },
            &Arc::new(Pairing::new()),
        )
        .await;
    });
    ours
}

async fn join(
    io: DuplexStream,
    password: &str,
    resource: &str,
) -> Result<Channel<DuplexStream>, TsgError> {
    let request = Request {
        host: "rdgw.corp.example",
        authorization: &client::basic("agent", password).into(),
        client_name: "OSTENA",
        resource,
        port: 3390,
    };
    tokio::time::timeout(Duration::from_secs(5), open(io, &request))
        .await
        .expect("an answer")
}

fn code<T>(result: Result<T, TsgError>) -> (&'static str, String) {
    let e = result.err().expect("a refusal");
    (e.code(), e.to_string())
}

#[tokio::test]
async fn the_target_is_reached_through_the_gateway() {
    let channel = join(gateway(redirect::DISABLE_CLIPBOARD), "secret", TARGET)
        .await
        .unwrap();
    assert_eq!(
        channel.forbidden,
        Forbidden {
            clipboard: true,
            drives: false
        }
    );
    let (rdp, inner) = tokio::io::duplex(1024);
    let relay = tokio::spawn(channel.relay(inner));
    // Far more than every buffer on the way, sent without reading: one
    // direction never waits for the other, in the client nor in the gateway
    // (whose server here reads nothing while it writes).
    let sent: Vec<u8> = (0..600_000u32).map(|i| i.to_le_bytes()[0]).collect();
    let (mut r, mut w) = tokio::io::split(rdp);
    let expected = sent.clone();
    let writer = tokio::spawn(async move {
        w.write_all(&sent).await.unwrap();
        w
    });
    let mut got = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(20), r.read_exact(&mut got))
        .await
        .expect("no deadlock")
        .unwrap();
    let digest = ostena_crypto::sha256::digest;
    assert_eq!(digest(&got), digest(&expected));
    // The end of the RDP connection ends the channel.
    let mut w = writer.await.unwrap();
    w.shutdown().await.unwrap();
    assert_eq!(relay.await.unwrap(), Ok(()));
}

#[tokio::test]
async fn refusals_of_the_gateway_are_told_apart() {
    let (is, why) = code(join(gateway(0), "secret", "192.0.2.99").await);
    assert_eq!(is, "TSG-E002");
    assert!(why.contains("RAP"), "{why}");
    let (is, _) = code(join(gateway(0), "wrong", TARGET).await);
    assert_eq!(is, "TSG-E002");
    for (raw, text) in [
        (0x8007_59db, "CAP"),
        (0x59dd, "joint pas"),
        (0x59e6, "nombre"),
        (0x5, "0x00000005"),
    ] {
        assert!(refusal("canal", raw).to_string().contains(text));
    }
}

/// Answers `answer` to the upgrade request; `{accept}` becomes the right
/// value.
async fn forged(answer: &'static str, then: Vec<u8>) -> Result<Channel<DuplexStream>, TsgError> {
    let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            theirs.read_buf(&mut head).await.unwrap();
        }
        let parsed = http::parse_head(&head).unwrap().unwrap();
        let key = parsed.single("sec-websocket-key").unwrap().unwrap();
        let accept = ostena_crypto::websocket::accept_key(key);
        let _ = theirs
            .write_all(answer.replace("{accept}", &accept).as_bytes())
            .await;
        let _ = theirs.write_all(&then).await;
        // Kept open until the client leaves.
        let _ = theirs.read_to_end(&mut head).await;
    });
    join(ours, "secret", TARGET).await
}

const GOOD: &str = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n";

#[tokio::test]
async fn the_upgrade_must_be_proven() {
    let (is, why) = code(
        forged(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n",
            vec![],
        )
        .await,
    );
    assert_eq!(is, "TSG-E002");
    assert!(why.contains("compte"), "{why}");
    let (is, why) = code(forged("HTTP/1.1 404\r\n\r\n", vec![]).await);
    assert_eq!(is, "TSG-E002");
    assert!(why.contains("404"), "{why}");
    for bad in [
        // Another key, no upgrade, an extension nobody asked for.
        "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        "HTTP/1.1 101 x\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n",
        "HTTP/1.1 101 x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
        "HTTP/1.0 101 x\r\n\r\n",
        "HTTP/1.1 1010 x\r\n\r\n",
        "HTTP/1.1 101 x\nUpgrade: websocket\n\n",
    ] {
        assert_eq!(code(forged(bad, vec![]).await).0, "TSG-E001", "{bad}");
    }
}

fn server_frame(packets: &[Packet<'_>]) -> Vec<u8> {
    let mut plain = Vec::new();
    for packet in packets {
        packet.encode(&mut plain).unwrap();
    }
    let mut out = Vec::new();
    ostena_ws::frame::encode(Opcode::Binary, &plain, &mut out);
    out
}

const HANDSHAKE: Packet<'static> = Packet::HandshakeResponse {
    error: 0,
    ver_major: 1,
    ver_minor: 0,
    server_version: 0,
    extended_auth: 0,
};

fn answers() -> [Packet<'static>; 4] {
    [
        HANDSHAKE,
        Packet::TunnelResponse {
            server_version: 0,
            status: 0,
            tunnel_id: Some(1),
            caps: Some(caps::IDLE_TIMEOUT),
            consent: None,
        },
        Packet::TunnelAuthResponse {
            error: 0,
            redirect: Some(redirect::DISABLE_ALL),
            idle_timeout: Some(30),
        },
        Packet::ChannelResponse {
            error: 0,
            channel_id: Some(1),
        },
    ]
}

#[tokio::test]
async fn packets_out_of_place_end_the_connection() {
    let data = server_frame(&[Packet::Data(b"early")]);
    assert_eq!(code(forged(GOOD, data).await).0, "TSG-E003");
    let twice = server_frame(&[HANDSHAKE, HANDSHAKE]);
    assert_eq!(code(forged(GOOD, twice).await).0, "TSG-E003");
    let closed = {
        let mut out = Vec::new();
        ostena_ws::frame::encode_close(CloseCode::NORMAL, "", &mut out);
        out
    };
    assert_eq!(code(forged(GOOD, closed).await).0, "TSG-E001");
    // A masked frame is not one of a server.
    let masked = client::ws_frame(b"x");
    assert_eq!(code(forged(GOOD, masked).await).0, "TSG-E001");
}

#[tokio::test]
async fn data_sent_with_the_last_answer_is_relayed() {
    let mut all = Vec::from(answers());
    all.push(Packet::Data(b"first"));
    let channel = forged(GOOD, server_frame(&all)).await.unwrap();
    assert_eq!(channel.idle_minutes, Some(30));
    assert_eq!(
        channel.forbidden,
        Forbidden {
            clipboard: true,
            drives: true
        }
    );
    let (mut rdp, inner) = tokio::io::duplex(64);
    tokio::spawn(channel.relay(inner));
    let mut got = [0u8; 5];
    rdp.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"first");
}

#[test]
fn the_authorization_cannot_add_a_header() {
    let request = Request {
        host: "rdgw",
        authorization: &"Negotiate x\r\nX: y".to_owned().into(),
        client_name: "OSTENA",
        resource: TARGET,
        port: 3389,
    };
    assert_eq!(code(upgrade(&request, client::KEY)).0, "TSG-E001");
}

/// Regenerates the seeds: `cargo test -p ostena-tsgu -- --ignored
/// write_upstream_seeds`.
#[test]
#[ignore = "writes files; run on demand"]
fn write_upstream_seeds() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/tsgu_upstream");
    std::fs::create_dir_all(&dir).unwrap();
    let head = GOOD.replace("{accept}", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    let mut whole = head.clone().into_bytes();
    for answer in answers() {
        whole.extend(server_frame(&[Packet::Keepalive, answer]));
    }
    whole.extend(server_frame(&[Packet::Data(b"x"), Packet::CloseChannel(0)]));
    std::fs::write(dir.join("seed-sequence"), whole).unwrap();
    let refused = server_frame(&[Packet::HandshakeResponse {
        error: 0x8007_59db,
        ver_major: 1,
        ver_minor: 0,
        server_version: 0,
        extended_auth: 0,
    }]);
    std::fs::write(
        dir.join("seed-refused"),
        [head.into_bytes(), refused].concat(),
    )
    .unwrap();
    std::fs::write(
        dir.join("seed-401"),
        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
}

#[test]
fn replay_tsgu_upstream_corpus() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/tsgu_upstream");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        crate::fuzz::upstream(&std::fs::read(entry.unwrap().path()).unwrap());
        count += 1;
    }
    assert!(count > 0, "empty corpus {}", dir.display());
}

proptest::proptest! {
    #[test]
    fn prop_upstream_never_panics(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
        crate::fuzz::upstream(&data);
        let mut answered = GOOD.as_bytes().to_vec();
        answered.extend(&data);
        crate::fuzz::upstream(&answered);
    }
}
