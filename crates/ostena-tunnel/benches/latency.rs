//! Latency added by the tunnel on 127.0.0.1: 64-byte round trips on an
//! interactive channel to the test core (echo), over QUIC and over the TLS
//! 1.3 on TCP fallback, against the same round trips on a plain TCP
//! loopback. Indicative target: < 1 ms added at p99 (`cargo xtask bench`,
//! docs/bancs.md).
//!
//! `cargo bench -p ostena-tunnel`

#![allow(clippy::expect_used, reason = "benchmark binary: fixed inputs")]

#[path = "../../../tests/bench/paired.rs"]
mod paired;

use std::time::{Duration, Instant};

use ostena_tunnel::testing::{Behaviour, TestCore, valid};
use ostena_tunnel::{Channel, Limits, StreamClass, Transport, Uuid, connect};
use paired::{Plan, paired};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MESSAGE: [u8; 64] = [0x5a; 64];

async fn through(ch: &mut Channel) -> Duration {
    let mut buf = [0u8; 64];
    let start = Instant::now();
    ch.send.write_all(&MESSAGE).await.expect("write");
    ch.recv.read_exact(&mut buf).await.expect("read");
    start.elapsed()
}

async fn direct(s: &mut TcpStream) -> Duration {
    let mut buf = [0u8; 64];
    let start = Instant::now();
    s.write_all(&MESSAGE).await.expect("write");
    s.read_exact(&mut buf).await.expect("read");
    start.elapsed()
}

/// A plain TCP echo on the loopback, and a connection to it.
async fn tcp_echo() -> TcpStream {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.expect("accept");
        s.set_nodelay(true).expect("nodelay");
        let mut buf = [0u8; 64];
        while s.read_exact(&mut buf).await.is_ok() {
            if s.write_all(&buf).await.is_err() {
                break;
            }
        }
    });
    let s = TcpStream::connect(addr).await.expect("connect");
    s.set_nodelay(true).expect("nodelay");
    s
}

async fn bench(transport: Transport, case: &str) {
    let limits = Limits::default();
    let core = TestCore::start(limits, Behaviour::default()).expect("test core");
    let group = Uuid::from_bytes([1; 16]);
    let id = core.agent_identity(group, valid(), true).expect("identity");
    let mut config = core.agent_config(&id, group, limits).expect("config");
    config.transport = transport;
    let (tunnel, _) = connect(&config).await.expect("tunnel");
    let mut channel = tunnel
        .open_channel(Uuid::random().expect("random"), StreamClass::Interactive)
        .await
        .expect("channel");
    let mut tcp = tcp_echo().await;
    paired(
        ("tunnel", case),
        Plan::ROUND_TRIP,
        async || direct(&mut tcp).await,
        async || through(&mut channel).await,
    )
    .await;
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(bench(Transport::Quic, "quic"));
    rt.block_on(bench(Transport::Tcp, "tcp"));
}
