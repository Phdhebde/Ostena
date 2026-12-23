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
use ostena_rfb::recording::{BUDGET, Options, ScreenRecording};
use ostena_rfb::relay::{RelayPolicy, relay};
use ostena_rfb::server::{ClientMessage, ClientProgress, accept, parse_client_message};
use ostena_rfb::{Limits, Rect, Session, TargetParams, VncConnection, VncDriver, VncPolicy};
use ostena_session::Driver;
use paired::{Plan, paired};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::ServerName;

const WIDTH: u16 = 1280;
const HEIGHT: u16 = 720;
/// What a key paints: a character cell.
const CELL: (u16, u16) = (8, 16);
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

const BACKGROUND: u32 = 0x0012_3456;

/// The screen of the target.
struct Screen(Vec<u32>);

impl Screen {
    fn new() -> Self {
        Self(vec![BACKGROUND; usize::from(WIDTH) * usize::from(HEIGHT)])
    }

    fn row(&mut self, rect: Rect, y: u16) -> &mut [u32] {
        let start = usize::from(y) * usize::from(WIDTH) + usize::from(rect.x);
        &mut self.0[start..start + usize::from(rect.width)]
    }

    fn fill(&mut self, rect: Rect, colour: u32) {
        for y in rect.y..rect.y + rect.height {
            self.row(rect, y).fill(colour);
        }
    }

    /// The raw update of one rectangle.
    fn update(&mut self, rect: Rect) -> Vec<u8> {
        let pixels = usize::from(rect.width) * usize::from(rect.height);
        let mut update = Vec::with_capacity(16 + pixels * 4);
        update.extend_from_slice(&[0, 0, 0, 1]);
        for v in [rect.x, rect.y, rect.width, rect.height] {
            update.extend_from_slice(&v.to_be_bytes());
        }
        update.extend_from_slice(&0i32.to_be_bytes());
        for y in rect.y..rect.y + rect.height {
            for pixel in self.row(rect, y) {
                update.extend_from_slice(&pixel.to_le_bytes());
            }
        }
        update
    }
}

/// The cell a key paints.
fn cell(keysym: u32) -> (u16, u16) {
    let columns = u32::from(WIDTH / CELL.0);
    let rows = u32::from(HEIGHT / CELL.1);
    let n = keysym % (columns * rows);
    (
        u16::try_from(n % columns).unwrap() * CELL.0,
        u16::try_from(n / columns).unwrap() * CELL.1,
    )
}

/// A target in RFB 3.8 with None, for every connection: a full request of
/// the screen gets it whole; a key pressed paints its cell in the colour of
/// its keysym, at once.
async fn target() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tcp.set_nodelay(true).unwrap();
            // An error is the client that left: the end of this one.
            tokio::spawn(screen(tcp));
        }
    });
    port
}

async fn screen(mut s: TcpStream) -> std::io::Result<()> {
    s.write_all(b"RFB 003.008\n").await?;
    let mut version = [0u8; 12];
    s.read_exact(&mut version).await?;
    s.write_all(&[1, 1]).await?;
    let mut one = [0u8; 1];
    s.read_exact(&mut one).await?;
    s.write_all(&[0, 0, 0, 0]).await?;
    s.read_exact(&mut one).await?;
    let mut init = Vec::new();
    init.extend_from_slice(&WIDTH.to_be_bytes());
    init.extend_from_slice(&HEIGHT.to_be_bytes());
    init.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    init.extend_from_slice(&[0, 0, 0, 3]);
    init.extend_from_slice(b"tgt");
    s.write_all(&init).await?;
    let mut painted = Screen::new();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let message = match parse_client_message(&buf).unwrap() {
            ClientProgress::Message(n, m) => {
                buf.drain(..n);
                m
            }
            ClientProgress::More(_) => {
                let n = s.read(&mut chunk).await?;
                if n == 0 {
                    return Ok(());
                }
                buf.extend_from_slice(&chunk[..n]);
                continue;
            }
        };
        match message {
            // The whole screen first, then what the agent asks again.
            ClientMessage::UpdateRequest {
                incremental: false,
                rect,
            } => s.write_all(&painted.update(rect)).await?,
            ClientMessage::Key { down: true, keysym } => {
                let (x, y) = cell(keysym);
                let rect = Rect {
                    x,
                    y,
                    width: CELL.0,
                    height: CELL.1,
                };
                painted.fill(rect, keysym);
                s.write_all(&painted.update(rect)).await?;
            }
            _ => {}
        }
    }
}

/// The recording of a session, as the agent always runs it, its stream
/// drained in place of the pump of the tunnel.
fn recording() -> ScreenRecording {
    let (recording, feed) = ScreenRecording::start(Options {
        session: [1; 16],
        started_ms: 1_764_000_000_000,
        budget: BUDGET,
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
    let port = target().await;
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
