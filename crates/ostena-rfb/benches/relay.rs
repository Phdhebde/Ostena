//! Latency added by the agent to a VNC session: a key of the client, the
//! rectangle the target paints, until the client has it.
//!
//! - `vnc key`: the native client (VeNCrypt X509Plain over TLS 1.3)
//!   through the listener of the agent, its relay, its recording and its
//!   session towards the target, against the same client straight to the
//!   same target (security type None, in clear: what TLS costs counts as
//!   added).
//! - `vnc-browser key`: the browser stream of the agent (`ostena-frame`
//!   bridge, recording) against the same direct client. The core, the
//!   tunnel and the browser are not in it (docs/bancs.md).
//! - `vnc setup`: from the TCP connection to the first screen (1280 × 720,
//!   raw: 3.7 MB), direct and through the agent; the decision of the core
//!   is not in it.
//!
//! The target is scripted, in RFB 3.8, on 127.0.0.1. Objectives: at most
//! 8 ms added at p99 (ADR-0029), a session in less than 5 s at p95 (NF-02),
//! checked by `cargo xtask bench`.
//!
//! `cargo bench -p ostena-rfb --bench relay`

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "benchmark binary: fixed inputs"
)]

#[path = "../../../tests/bench/paired.rs"]
mod paired;
#[path = "support/target.rs"]
mod target;

use std::sync::Arc;
use std::time::{Duration, Instant};

use ostena_common::config::Mode;
use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_common::secret::SecretString;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::target::TargetTrust;
use ostena_crypto::tls::vnc_listener::vnc_listener_config;
use ostena_frame::header::{Direction, Flags};
use ostena_frame::payload::{KeyInput, KeyKind, Payload};
use ostena_frame::{Decoded, Outgoing, SUPPORTED_VERSIONS, Sender, decode_stream};
use ostena_rfb::browser::Bridge;
use ostena_rfb::handshake::{Credentials, HandshakeConfig, Legacy, handshake};
use ostena_rfb::messages::Event;
use ostena_rfb::recording::{BUDGET, FREEZE, Options, ScreenRecording};
use ostena_rfb::relay::{RelayPolicy, relay};
use ostena_rfb::server::accept;
use ostena_rfb::{Limits, Session, TargetParams, VncConnection, VncDriver, VncPolicy};
use ostena_session::Driver;
use paired::{Plan, paired};
use target::{BACKGROUND, HEIGHT, WIDTH, cell};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::ServerName;

const GRANT: &str = "grant-of-the-bench";
/// The stream between the agent and the browser, as on the agent.
const PIPE: usize = 256 * 1024;

async fn loopback(port: u16) -> ostena_scope::PinnedTarget {
    let spec = PolicySpec {
        gateway_group: "vnc-bench".into(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["127.0.0.0/8".into()],
            ports: vec![port.to_string()],
        }],
        floor_exceptions: vec![FloorExceptionSpec {
            network: "127.0.0.0/8".into(),
            reason: "banc : cible sur la boucle locale".into(),
        }],
        ..PolicySpec::default()
    };
    let policy = ostena_scope::CompiledPolicy::compile(&spec, Mode::Development).unwrap();
    ostena_scope::Scope::new(
        Arc::new(policy),
        ostena_scope::SharedLocalAddresses::new(ostena_scope::LocalAddresses::from_addrs([])),
        ostena_scope::SystemResolver::new(Duration::from_secs(5), 4),
    )
    .pin("127.0.0.1", port)
    .await
    .unwrap()
}

/// The recording of a session, as the agent always runs it, its stream
/// drained in place of the pump of the tunnel.
fn recording() -> ScreenRecording {
    let (recording, feed) = ScreenRecording::start(Options {
        session: [1; 16],
        started_ms: 1_764_000_000_000,
        budget: BUDGET,
        freeze: FREEZE,
    });
    let (to_pump, mut pieces) = tokio::sync::mpsc::channel::<Vec<u8>>(2);
    tokio::spawn(feed.forward(to_pump));
    tokio::spawn(async move { while pieces.recv().await.is_some() {} });
    recording
}

/// The session of the agent towards the target.
async fn to_target(port: u16) -> VncConnection {
    let driver = VncDriver::new(VncPolicy {
        production: true,
        limits: Limits::default(),
    });
    let params = TargetParams {
        label: "vnc01".into(),
        vencrypt: None,
        legacy: Legacy {
            none: true,
            ..Legacy::default()
        },
        credentials: Credentials::None,
        shared: true,
    };
    driver
        .connect(&loopback(port).await, params, Duration::from_secs(5))
        .await
        .unwrap()
}

/// The agent: accepts native clients, one session each.
struct Agent {
    port: u16,
    pki: TestPki,
}

impl Agent {
    async fn start(target: u16) -> Self {
        let pki = TestPki::new("bench").unwrap();
        let tls = vnc_listener_config(&pki.server(&["agent.test"]).unwrap()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tcp.set_nodelay(true).unwrap();
                let tls = tls.clone();
                tokio::spawn(async move {
                    let pending = accept(tcp, tls).await.unwrap();
                    let session = to_target(target).await;
                    let (w, h) = (session.init().width, session.init().height);
                    let client = pending.accept(w, h, "vnc01").await.unwrap();
                    relay(
                        client,
                        Arc::new(session),
                        RelayPolicy::default(),
                        Some(recording()),
                        || {},
                    )
                    .await;
                });
            }
        });
        Self { port, pki }
    }

    /// A native client: VeNCrypt X509Plain, the root of the core trusted.
    async fn client(&self) -> Viewer {
        Viewer::connect(
            self.port,
            Some(TargetTrust::Pki(vec![self.pki.root_anchor()])),
            Credentials::Account {
                username: "vnc01".into(),
                password: SecretString::from(GRANT.to_owned()),
            },
        )
        .await
    }
}

/// A VNC client.
struct Viewer {
    session: Session<TcpStream>,
    keysym: u32,
}

impl Viewer {
    async fn connect(port: u16, vencrypt: Option<TargetTrust>, credentials: Credentials) -> Self {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let config = HandshakeConfig {
            legacy: Legacy {
                none: vencrypt.is_none(),
                ..Legacy::default()
            },
            vencrypt,
            credentials,
            server_name: ServerName::try_from("agent.test").unwrap(),
            shared: true,
            limits: Limits::default(),
        };
        let established = handshake(tcp, &config).await.unwrap();
        let viewer = Self {
            session: Session::start(established, Limits::default())
                .await
                .unwrap(),
            keysym: 0,
        };
        // The first screen.
        viewer.painted((WIDTH - 1, HEIGHT - 1), BACKGROUND).await;
        viewer
    }

    /// Straight to the target.
    async fn direct(port: u16) -> Self {
        Self::connect(port, None, Credentials::None).await
    }

    /// Reads updates until the pixel has its colour.
    async fn painted(&self, (x, y): (u16, u16), colour: u32) {
        loop {
            let event = tokio::time::timeout(Duration::from_secs(10), self.session.next_event())
                .await
                .expect("update expected")
                .unwrap();
            if matches!(event, Event::UpdateEnd)
                && self.session.with_framebuffer(|fb| fb.pixel(x, y)).await == colour
            {
                return;
            }
        }
    }

    async fn key(&mut self) -> Duration {
        self.keysym += 1;
        let keysym = self.keysym;
        let started = Instant::now();
        self.session.key(true, keysym).await.unwrap();
        self.painted(cell(keysym), keysym).await;
        started.elapsed()
    }
}

/// The browser end of the stream of the agent, frames as the portal writes
/// and reads them.
struct Browser {
    stream: DuplexStream,
    sender: Sender,
    buf: Vec<u8>,
    chunk: Vec<u8>,
    keysym: u32,
}

impl Browser {
    async fn open(target: u16) -> Self {
        let session = to_target(target).await;
        let (agent_side, stream) = tokio::io::duplex(PIPE);
        let (reader, writer) = tokio::io::split(agent_side);
        tokio::spawn(async move {
            let mut bridge = Bridge::new(reader, writer).with_recording(recording());
            bridge.negotiate().await.unwrap();
            bridge.run(&session, || {}).await
        });
        let mut browser = Self {
            stream,
            sender: Sender::new(Direction::ToGateway),
            buf: Vec::new(),
            chunk: vec![0; 1 << 16],
            keysym: 0,
        };
        browser
            .send(&Payload::Hello {
                versions: SUPPORTED_VERSIONS,
                capabilities: 4,
            })
            .await;
        while !browser.message(BACKGROUND).await {}
        browser
    }

    async fn send(&mut self, payload: &Payload<'_>) {
        let frame = Outgoing::new(payload, Direction::ToGateway, 0, Flags::NONE).unwrap();
        let mut out = Vec::new();
        self.sender.encode(&frame, &mut out).unwrap();
        self.stream.write_all(&out).await.unwrap();
    }

    /// Reads one whole message: whether it ends with a pixel of `colour`
    /// (a graphics update, in the 32-bit format of the target).
    async fn message(&mut self, colour: u32) -> bool {
        let mut tail = [0u8; 4];
        loop {
            while let Decoded::Frame(frame, used) =
                decode_stream(&self.buf, Direction::ToBrowser).unwrap()
            {
                let last = !frame.header.flags.more();
                match frame.payload {
                    Payload::HelloAck { version, .. } => self.sender.set_version(version),
                    Payload::GraphicsPdu { data, .. } => {
                        if let Some(end) = data.as_bytes().last_chunk::<4>() {
                            tail = *end;
                        }
                    }
                    _ => {}
                }
                self.buf.drain(..used);
                if last {
                    return u32::from_le_bytes([tail[0], tail[1], tail[2], 0]) == colour;
                }
            }
            let n = self.stream.read(&mut self.chunk).await.unwrap();
            assert!(n > 0, "stream closed");
            self.buf.extend_from_slice(&self.chunk[..n]);
        }
    }

    async fn key(&mut self) -> Duration {
        self.keysym += 1;
        let keysym = self.keysym;
        let started = Instant::now();
        self.send(&Payload::Key(KeyInput {
            code: keysym,
            kind: KeyKind::Keysym,
            pressed: true,
            modifiers: 0,
        }))
        .await;
        while !self.message(keysym).await {}
        started.elapsed()
    }
}

async fn bench() {
    let port = target::start().await;
    let agent = Agent::start(port).await;
    let mut direct = Viewer::direct(port).await;
    let mut through = agent.client().await;
    paired(
        ("vnc", "key"),
        Plan::ROUND_TRIP,
        async || direct.key().await,
        async || through.key().await,
    )
    .await;
    let mut browser = Browser::open(port).await;
    paired(
        ("vnc-browser", "key"),
        Plan::ROUND_TRIP,
        async || direct.key().await,
        async || browser.key().await,
    )
    .await;
    paired(
        ("vnc", "setup"),
        Plan::SETUP,
        async || {
            let started = Instant::now();
            let _viewer = Viewer::direct(port).await;
            started.elapsed()
        },
        async || {
            let started = Instant::now();
            let _viewer = agent.client().await;
            started.elapsed()
        },
    )
    .await;
}

fn main() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(bench());
}
