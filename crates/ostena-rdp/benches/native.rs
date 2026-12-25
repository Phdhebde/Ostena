//! Latency added by the agent to an RDP session: a key of the client, the
//! frame the target answers with, until the client has the whole frame.
//!
//! - `rdp key` and `rdp row`: the native client (passthrough, ADR-0028)
//!   through the listener of the agent (TLS, CredSSP, grant), its relay,
//!   its recording and its session towards the target, against the same
//!   client straight to the same target. A frame of a typed character
//!   (about 900 bytes) and one of a whole row of macroblocks (about
//!   31 KB).
//! - `rdp-browser key`: the browser stream of the agent (`ostena-frame`
//!   bridge, recording) against the same direct client. The core, the
//!   tunnel and the browser are not in it (docs/bancs.md).
//! - `rdp setup`: from the TCP connection of the client to the first
//!   message of the graphics pipeline, direct and through the agent; the
//!   decision of the core is not in it.
//!
//! The target is the scripted target of the tests, on 127.0.0.1: real TLS,
//! CredSSP (NTLM), MCS and EGFX, no Windows. Objectives: at most 5 ms added
//! at p99 (10 ms in the browser), a session in less than 5 s at p95 (NF-01,
//! NF-02), checked by `cargo xtask bench`.
//!
//! `cargo bench -p ostena-rdp --bench native`

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "benchmark binary: fixed inputs"
)]

#[path = "../../../tests/bench/paired.rs"]
mod paired;
#[path = "../tests/support/mod.rs"]
mod support;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ironrdp_connector::DesktopSize;
use ironrdp_core::encode_vec;
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags};
use ostena_common::secret::SecretString;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::native::{NativeVersions, listener_public_key, native_listener_config};
use ostena_crypto::tls::target::TargetTrust;
use ostena_crypto::tls::target::testing::{KeyKind, TargetIdentity, self_signed};
use ostena_frame::header::{Direction, Flags};
use ostena_frame::payload::{KeyInput, KeyKind as FrameKey, Payload};
use ostena_frame::{
    Decoded, DecoderCapabilities, GraphicsAck, Outgoing, SUPPORTED_VERSIONS, Sender, decode_stream,
};
use ostena_rdp::RdpError;
use ostena_rdp::browser::{Bridge, BridgeLink};
use ostena_rdp::connect::{ConnectParams, establish};
use ostena_rdp::credssp::{Authentication, Mechanism};
use ostena_rdp::egfx::Egfx;
use ostena_rdp::pipeline::Relayed;
use ostena_rdp::recording::{BUDGET, FREEZE, Options as RecordingOptions, Recording};
use ostena_rdp::server::accept::{GrantCheck, ListenerSettings, accept};
use ostena_rdp::server::admission::{Admission, AdmissionBounds};
use ostena_rdp::server::login::{self, DirectLogin};
use ostena_rdp::server::pending::PendingGrants;
use ostena_rdp::server::relay::{NativeClient, RelayLink};
use ostena_rdp::session::{BrowserLink, SessionLoop};
use paired::{Plan, paired};
use support::{ECHO_DESKTOP, Options, PASSWORD, ROW_KEY, Script, Target, USER};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

const NAME: &str = "gw01.corp.example.test";
const GRANT: &str = "v2.test-grant-of-the-direct-door.signature";
const LOGIN: &str = "CORP\\admin#srv01";
/// A character key, answered with a small frame.
const CHAR_KEY: u8 = 0x1E;
const QUEUE: usize = 64;

struct Accept;

impl GrantCheck for Accept {
    type Verified = ();

    fn verify<'a>(
        &'a self,
        _login: &'a DirectLogin,
        _grant: &'a SecretString,
        _client: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<(), RdpError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

fn params(name: &str, fingerprint: [u8; 32], user: &str, password: &str) -> ConnectParams {
    ConnectParams {
        server_name: name.into(),
        trust: TargetTrust::Pinned(fingerprint),
        auth: Authentication {
            username: user.into(),
            password: SecretString::from(password.to_owned()),
            spn: format!("TERMSRV/{name}"),
            mechanism: Mechanism::Ntlm,
            restricted_admin: false,
            workstation: "OST-BENCH".into(),
        }
        .into(),
        desktop: DesktopSize {
            width: ECHO_DESKTOP.0,
            height: ECHO_DESKTOP.1,
        },
        keyboard: ostena_rdp::keyboard::KeyboardLayout::UNSPECIFIED,
        client_name: "OST-BENCH".into(),
        hardware_id: [1, 2, 3, 4],
        profile: None,
        licenses: ostena_rdp::license::Licenses::new(None),
        label: "bench".into(),
        graphics: true,
        clipboard: false,
        drives: false,
        remote_app: None,
    }
}

fn target_params(target: &Target) -> ConnectParams {
    params("target.example.test", target.fingerprint(), USER, PASSWORD)
}

fn echo_target(identity: &Arc<TargetIdentity>) -> Target {
    Target::start_with(
        Options {
            script: Script::Echo,
            ..Options::default()
        },
        identity.clone(),
    )
}

/// The recording of a session, as the agent always runs it, its stream
/// drained in place of the pump of the tunnel.
fn recording() -> (Recording, Box<dyn ostena_rdp::egfx::GraphicsObserver>) {
    let (handle, observer, feed) = Recording::start(RecordingOptions {
        session: [1; 16],
        started_ms: 1_764_000_000_000,
        width: ECHO_DESKTOP.0,
        height: ECHO_DESKTOP.1,
        budget: BUDGET,
        freeze: FREEZE,
    });
    let (to_pump, mut pump) = mpsc::channel::<Vec<u8>>(2);
    tokio::spawn(feed.forward(to_pump));
    tokio::spawn(async move { while pump.recv().await.is_some() {} });
    (handle, observer)
}

/// A client of a session: the session loop of the driver, its graphics
/// decoded as a viewer would receive them.
struct Client {
    viewer: mpsc::Receiver<Relayed>,
    acks: mpsc::Sender<GraphicsAck>,
    inputs: mpsc::Sender<Vec<u8>>,
    _stop: watch::Sender<bool>,
    frames: u32,
}

impl Client {
    async fn connect(addr: SocketAddr, params: ConnectParams) -> Self {
        let established = establish(addr, params).await.unwrap();
        let (to_browser, viewer) = mpsc::channel(QUEUE);
        let (acks_tx, acks) = mpsc::channel(QUEUE);
        let (inputs_tx, inputs) = mpsc::channel(QUEUE);
        let session = SessionLoop::new(established.transport, established.result)
            .with_graphics(
                Egfx::new(
                    DecoderCapabilities::AVC420.union(DecoderCapabilities::TILES),
                    false,
                ),
                BrowserLink {
                    to_browser,
                    acks,
                    clipboard: None,
                    drives: None,
                },
            )
            .unwrap();
        let (stop, stop_rx) = watch::channel(false);
        tokio::spawn(session.run(inputs, stop_rx, None));
        let mut client = Self {
            viewer,
            acks: acks_tx,
            inputs: inputs_tx,
            _stop: stop,
            frames: 0,
        };
        // The confirmation of the target and its surface.
        client.message().await;
        client
    }

    async fn message(&mut self) -> usize {
        self.viewer.recv().await.expect("graphics").data.len()
    }

    async fn key(&mut self, code: u8) -> Duration {
        let press = FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), code);
        let input = encode_vec(&FastPathInput::new(vec![press]).unwrap()).unwrap();
        let started = Instant::now();
        self.inputs.send(input).await.expect("session");
        self.message().await;
        let elapsed = started.elapsed();
        self.frames += 1;
        self.acks
            .send(GraphicsAck::Frame {
                frame_id: self.frames,
                queue_depth: 0,
                total_decoded: self.frames,
            })
            .await
            .expect("session");
        elapsed
    }
}

/// The agent: accepts native clients, one target each.
struct Agent {
    addr: SocketAddr,
    fingerprint: [u8; 32],
}

impl Agent {
    async fn start(identity: Arc<TargetIdentity>) -> Self {
        let pki = TestPki::new("bench").unwrap();
        let own = pki.server(&[NAME]).unwrap();
        let fingerprint = ostena_crypto::tls::fingerprint(own.certificate());
        let settings = Arc::new(ListenerSettings {
            tls: native_listener_config(&own, NativeVersions::Tls13).unwrap(),
            public_key: listener_public_key(&own).unwrap(),
            login_grace: Duration::from_secs(10),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, peer)) = listener.accept().await {
                tokio::spawn(serve(tcp, peer, settings.clone(), identity.clone()));
            }
        });
        Self { addr, fingerprint }
    }

    async fn client(&self) -> Client {
        Client::connect(self.addr, params(NAME, self.fingerprint, LOGIN, GRANT)).await
    }
}

async fn serve(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    settings: Arc<ListenerSettings>,
    identity: Arc<TargetIdentity>,
) {
    let admission = Admission::new(AdmissionBounds {
        max_unauthenticated: 4,
        max_unauthenticated_per_source: 2,
    });
    let pending = Arc::new(PendingGrants::new());
    pending
        .push(
            login::parse(LOGIN, None).unwrap().key(),
            SecretString::from(GRANT.to_owned()),
            Duration::from_secs(60),
            Instant::now(),
        )
        .unwrap();
    let slot = admission.admit(peer.ip()).unwrap();
    let accepted = accept(tcp, slot, &settings, &pending, &Accept)
        .await
        .unwrap();
    let client = NativeClient::open(accepted.transport, &accepted.result)
        .await
        .unwrap();
    let (decoder, avc444, native) = client.graphics().unwrap();
    let target = echo_target(&identity);
    let established = establish(target.addr, target_params(&target))
        .await
        .unwrap();
    let (_recording, observer) = recording();
    let mut egfx = Egfx::new(decoder, avc444);
    egfx.restrict(native.versions.clone());
    egfx.set_observer(observer);
    let (to_client, relayed) = mpsc::channel(QUEUE);
    let (acks_tx, acks) = mpsc::channel(QUEUE);
    let (inputs_tx, inputs) = mpsc::channel(QUEUE);
    let session = SessionLoop::new(established.transport, established.result)
        .with_native_graphics(
            egfx,
            BrowserLink {
                to_browser: to_client,
                acks,
                clipboard: None,
                drives: None,
            },
            native.graphics,
            native.pointer_cache,
        )
        .unwrap();
    let (_stop, stop_rx) = watch::channel(false);
    let looped = tokio::spawn(session.run(inputs, stop_rx, None));
    client
        .relay(RelayLink {
            relayed,
            acks: acks_tx,
            inputs: inputs_tx,
            clipboard: None,
            drives: None,
        })
        .await;
    let _ = looped.await;
}

/// The browser end of the stream of the agent, frames as the portal writes
/// and reads them.
struct Browser {
    stream: DuplexStream,
    sender: Sender,
    buf: Vec<u8>,
    chunk: Vec<u8>,
    frames: u32,
}

impl Browser {
    async fn send(&mut self, payload: &Payload<'_>) {
        let frame = Outgoing::new(payload, Direction::ToGateway, 0, Flags::NONE).unwrap();
        let mut out = Vec::new();
        self.sender.encode(&frame, &mut out).unwrap();
        self.stream.write_all(&out).await.unwrap();
    }

    /// The end of the next message.
    async fn message(&mut self) {
        loop {
            while let Decoded::Frame(frame, used) =
                decode_stream(&self.buf, Direction::ToBrowser).unwrap()
            {
                let last = !frame.header.flags.more();
                self.buf.drain(..used);
                if last {
                    return;
                }
            }
            let n = self.stream.read(&mut self.chunk).await.unwrap();
            assert!(n > 0, "stream closed");
            self.buf.extend_from_slice(&self.chunk[..n]);
        }
    }

    async fn key(&mut self) -> Duration {
        let key = |pressed| {
            Payload::Key(KeyInput {
                code: u32::from(CHAR_KEY),
                kind: FrameKey::Scancode,
                pressed,
                modifiers: 0,
            })
        };
        let started = Instant::now();
        self.send(&key(true)).await;
        self.message().await;
        let elapsed = started.elapsed();
        self.frames += 1;
        self.send(&key(false)).await;
        self.send(&Payload::GraphicsAck(GraphicsAck::Frame {
            frame_id: self.frames,
            queue_depth: 0,
            total_decoded: self.frames,
        }))
        .await;
        elapsed
    }

    /// A session of the portal: the bridge of the agent and its session
    /// towards an echo target.
    async fn open(identity: &Arc<TargetIdentity>) -> Self {
        let (agent_side, stream) = tokio::io::duplex(256 * 1024);
        let (reader, writer) = tokio::io::split(agent_side);
        let mut bridge = Bridge::new(reader, writer);
        let mut browser = Self {
            stream,
            sender: Sender::new(Direction::ToGateway),
            buf: Vec::new(),
            chunk: vec![0; 1 << 16],
            frames: 0,
        };
        browser
            .send(&Payload::Hello {
                versions: SUPPORTED_VERSIONS,
                capabilities: DecoderCapabilities::AVC420
                    .union(DecoderCapabilities::TILES)
                    .bits(),
            })
            .await;
        let negotiated = bridge.negotiate().await.unwrap();
        browser.message().await;
        browser.sender.set_version(negotiated.version);

        let target = echo_target(identity);
        let established = establish(target.addr, target_params(&target))
            .await
            .unwrap();
        let (handle, observer) = recording();
        let mut egfx = Egfx::new(negotiated.decoder, false);
        egfx.set_observer(observer);
        let (to_browser, relayed) = mpsc::channel(QUEUE);
        let (acks_tx, acks) = mpsc::channel(QUEUE);
        let (inputs_tx, inputs) = mpsc::channel(QUEUE);
        let session = SessionLoop::new(established.transport, established.result)
            .with_graphics(
                egfx,
                BrowserLink {
                    to_browser,
                    acks,
                    clipboard: None,
                    drives: None,
                },
            )
            .unwrap();
        tokio::spawn(async move {
            let _recording = handle;
            let (_stop, stop_rx) = watch::channel(false);
            session.run(inputs, stop_rx, None).await;
        });
        let link = BridgeLink {
            inputs: inputs_tx,
            relayed,
            acks: acks_tx,
            clipboard: None,
        };
        tokio::spawn(bridge.run(link, ECHO_DESKTOP.0, ECHO_DESKTOP.1));
        // The confirmation of the target and its surface.
        browser.message().await;
        browser
    }
}

async fn bench() {
    let identity = Arc::new(self_signed(KeyKind::Rsa2048, "target.example.test").unwrap());
    let agent = Agent::start(identity.clone()).await;
    let straight = async || {
        let target = echo_target(&identity);
        Client::connect(target.addr, target_params(&target)).await
    };

    let mut direct = straight().await;
    let mut through = agent.client().await;
    for (case, code) in [("key", CHAR_KEY), ("row", ROW_KEY)] {
        paired(
            ("rdp", case),
            Plan::ROUND_TRIP,
            async || direct.key(code).await,
            async || through.key(code).await,
        )
        .await;
    }
    let mut browser = Browser::open(&identity).await;
    paired(
        ("rdp-browser", "key"),
        Plan::ROUND_TRIP,
        async || direct.key(CHAR_KEY).await,
        async || browser.key().await,
    )
    .await;
    paired(
        ("rdp", "setup"),
        Plan::SETUP,
        async || {
            let started = Instant::now();
            let _client = straight().await;
            started.elapsed()
        },
        async || {
            let started = Instant::now();
            let _client = agent.client().await;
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
