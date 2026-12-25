//! A browser session end to end against the test target: the `ostena-frame`
//! negotiation, the graphics pipeline opened on `drdynvc`, `AVC420` frames
//! relayed to the browser as the target sent them, the acknowledgements of
//! the browser back to the target, and the inputs in fast-path.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers outside #[test] functions"
)]

mod support;

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use ironrdp_core::decode;
use ironrdp_egfx::pdu::{Codec1Type, GfxPdu};
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags};
use ostena_common::config::DisconnectedSessions;
use ostena_common::secret::SecretString;
use ostena_crypto::hmac::HmacKey;
use ostena_frame::header::{Direction, Flags};
use ostena_frame::payload::{KeyInput, KeyKind, Opaque, PointerInput, close_reason};
use ostena_frame::{
    CURRENT_VERSION, Decoded, DecoderCapabilities, GraphicsAck, GraphicsKind, Outgoing, Payload,
    Receiver, SUPPORTED_VERSIONS, Sender, decode_stream,
};
use ostena_rdp::RdpError;
use ostena_rdp::browser::{
    Bridge, BridgeCause, BridgeClipboard, BridgeLink, CLIPBOARD_REFUSED, Negotiated,
};
use ostena_rdp::cliprdr::ClipboardPolicy;
use ostena_rdp::driver::{
    Graphics, RdpDriver, RdpMode, RdpPolicy, RdpSessionParams, SecretSource, TargetParams,
    Validation,
};
use ostena_rdp::keyboard::KeyboardLayout;
use ostena_rdp::profile::to_hex;
use ostena_rdp::session::{BrowserLink, ClipboardLink};
use ostena_rdp::target_sessions::TargetNames;
use ostena_session::{Driver, DriverConnection, EndReason, Word};
use support::{
    GRAPHICS_FRAMES, Options, PASSWORD, Script, Seen, TARGET_TEXT, Target, USER, loopback,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::sync::mpsc;

struct Secrets;

impl SecretSource for Secrets {
    fn password(&self, account: &str) -> Result<SecretString, RdpError> {
        assert_eq!(account, USER);
        Ok(SecretString::from(PASSWORD.to_owned()))
    }
}

struct NoNames;

impl TargetNames for NoNames {
    fn resolve<'a>(
        &'a self,
        _: &'a str,
        _: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, String>> + Send + 'a>> {
        Box::pin(async { Err("pas de résolution".to_owned()) })
    }
}

fn driver() -> RdpDriver {
    RdpDriver::new(
        Arc::new(RdpPolicy {
            production: false,
            validation: Validation::Pinned,
            password_delegation: false,
            ntlm_fallback: true,
            realms: Vec::new(),
            identity_key: HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
            workstation: "OST-AGENT".into(),
            disconnected_sessions: DisconnectedSessions::Keep,
        }),
        Arc::new(Secrets),
        Arc::new(NoNames),
    )
}

/// The browser side of the stream: a sender and a receiver of frames.
struct Browser {
    stream: DuplexStream,
    sender: Sender,
    receiver: Receiver,
    buf: Vec<u8>,
}

impl Browser {
    async fn send(&mut self, payload: &Payload<'_>) {
        let frame = Outgoing::new(payload, Direction::ToGateway, 0, Flags::NONE).unwrap();
        let mut out = Vec::new();
        self.sender.encode(&frame, &mut out).unwrap();
        self.stream.write_all(&out).await.unwrap();
    }

    /// The next frame from the agent, as an owned summary: type, flags,
    /// graphics data if any.
    async fn next(&mut self) -> Option<(Payload<'static>, Flags, Vec<u8>)> {
        loop {
            match decode_stream(&self.buf, Direction::ToBrowser).unwrap() {
                Decoded::Frame(frame, used) => {
                    self.receiver.accept(&frame).unwrap();
                    let flags = frame.header.flags;
                    let (summary, data) = match frame.payload {
                        Payload::GraphicsPdu { kind, data } => {
                            assert_eq!(kind, GraphicsKind::Egfx);
                            (Payload::Ping { token: 0 }, data.as_bytes().to_vec())
                        }
                        Payload::HelloAck {
                            version,
                            capabilities,
                        } => (
                            Payload::HelloAck {
                                version,
                                capabilities,
                            },
                            Vec::new(),
                        ),
                        Payload::Close { reason } => (Payload::Close { reason }, Vec::new()),
                        Payload::Pong { token } => (Payload::Pong { token }, Vec::new()),
                        Payload::ObserverPresence {
                            observers,
                            recording,
                        } => (
                            Payload::ObserverPresence {
                                observers,
                                recording,
                            },
                            Vec::new(),
                        ),
                        Payload::Notice(text) => (
                            Payload::ClipboardText(Opaque::new(&[])),
                            text.as_str().as_bytes().to_vec(),
                        ),
                        Payload::ClipboardText(text) => (
                            Payload::ClipboardText(Opaque::new(&[])),
                            text.as_bytes().to_vec(),
                        ),
                        Payload::Error { code, detail } => {
                            (Payload::Error { code, detail }, Vec::new())
                        }
                        other => panic!("unexpected frame {other:?}"),
                    };
                    self.buf.drain(..used);
                    return Some((summary, flags, data));
                }
                Decoded::Incomplete { .. } => {
                    let mut chunk = [0u8; 8192];
                    let n = self.stream.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        return None;
                    }
                    self.buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
    }

    /// The next complete EGFX message (fragments joined).
    async fn graphics(&mut self) -> Vec<u8> {
        let mut message = Vec::new();
        loop {
            let (payload, flags, data) = self.next().await.expect("graphics");
            if let Payload::Pong { .. } = payload {
                continue;
            }
            message.extend_from_slice(&data);
            if !flags.more() {
                return message;
            }
        }
    }
}

fn pdus(mut bytes: &[u8]) -> Vec<GfxPdu> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        out.push(decode::<GfxPdu>(&bytes[..len]).unwrap());
        bytes = &bytes[len..];
    }
    out
}

#[tokio::test]
async fn graphics_pipeline_reaches_the_browser_and_inputs_the_target() {
    let target = Target::start(Options {
        restricted_admin: true,
        script: Script::Graphics,
        ..Options::default()
    });
    let pinned = loopback(target.addr.port()).await;

    // The browser stream and its negotiation, before the connection: the
    // capabilities of the browser decide what the agent advertises.
    let (agent_side, browser_side) = tokio::io::duplex(256 * 1024);
    let (reader, writer) = tokio::io::split(agent_side);
    let mut bridge = Bridge::new(reader, writer);
    let mut browser = Browser {
        stream: browser_side,
        sender: Sender::new(Direction::ToGateway),
        receiver: Receiver::new(),
        buf: Vec::new(),
    };
    let decoder = DecoderCapabilities::AVC420.union(DecoderCapabilities::TILES);
    browser
        .send(&Payload::Hello {
            versions: SUPPORTED_VERSIONS,
            capabilities: decoder.bits(),
        })
        .await;
    let negotiated = bridge.negotiate().await.unwrap();
    assert_eq!(negotiated.version, CURRENT_VERSION);
    assert_eq!(negotiated.decoder, decoder);
    let (Payload::HelloAck { version, .. }, _, _) = browser.next().await.unwrap() else {
        panic!("HelloAck expected");
    };
    assert_eq!(version, CURRENT_VERSION);
    browser.sender.set_version(version);
    browser.receiver.set_version(version);
    browser
        .send(&Payload::KeyboardLayout { layout: 0x040c })
        .await;
    let keyboard = bridge.keyboard_layout(&negotiated).await.unwrap();

    let (to_browser, relayed) = mpsc::channel(16);
    let (acks_tx, acks) = mpsc::channel(16);
    let params = TargetParams {
        session: RdpSessionParams {
            account: USER.into(),
            target_name: Some("target.example.test".into()),
            certificate_sha256: Some(to_hex(&target.fingerprint())),
            mode: RdpMode::RestrictedAdmin,
            width: 1280,
            height: 720,
            profile: None,
            farm: None,
            laps: false,
            remote_app: None,
            target_ends_sessions: false,
        },
        keyboard,
        label: "admin@target".into(),
        graphics: Some(Graphics {
            decoder: negotiated.decoder,
            avc444: false,
            link: BrowserLink {
                to_browser,
                acks,
                clipboard: None,
                drives: None,
            },
            observer: None,
            clipboard: ClipboardPolicy::DENIED,
            native: None,
        }),
        entra: None,
    };
    let connection = driver()
        .connect(&pinned, params, Duration::from_secs(20))
        .await
        .unwrap();
    let bridged = tokio::spawn(bridge.run(
        BridgeLink {
            inputs: connection.inputs(),
            relayed,
            acks: acks_tx,
            clipboard: None,
        },
        1280,
        720,
    ));

    // First message: the confirmation and the surface; then one frame per
    // acknowledgement.
    let first = pdus(&browser.graphics().await);
    assert!(matches!(first[0], GfxPdu::CapabilitiesConfirm(_)));
    assert!(matches!(first[1], GfxPdu::CreateSurface(_)));
    browser
        .send(&Payload::Key(KeyInput {
            code: 0x1E,
            kind: KeyKind::Scancode,
            pressed: true,
            modifiers: 0,
        }))
        .await;
    browser
        .send(&Payload::Pointer(PointerInput {
            x: 10,
            y: 20,
            buttons: 1,
            wheel_x: 0,
            wheel_y: 0,
        }))
        .await;
    browser.send(&Payload::Ping { token: 42 }).await;
    for frame in 1..=GRAPHICS_FRAMES {
        let message = pdus(&browser.graphics().await);
        assert!(matches!(message[0], GfxPdu::StartFrame(ref s) if s.frame_id == frame));
        let GfxPdu::WireToSurface1(ref wire) = message[1] else {
            panic!("WireToSurface1 expected");
        };
        assert_eq!(wire.codec_id, Codec1Type::Avc420);
        assert!(matches!(message[2], GfxPdu::EndFrame(ref e) if e.frame_id == frame));
        browser
            .send(&Payload::GraphicsAck(GraphicsAck::Frame {
                frame_id: frame,
                queue_depth: 0,
                total_decoded: frame,
            }))
            .await;
    }

    // The target logs off: the bridge closes the stream.
    let ended = tokio::time::timeout(Duration::from_secs(10), bridged)
        .await
        .unwrap()
        .unwrap();
    ended.result.unwrap();
    assert_eq!(ended.cause, BridgeCause::SessionEnded);
    assert_eq!(ended.relayed, u64::from(GRAPHICS_FRAMES) + 1);
    assert_eq!(
        ended.latency.len(),
        usize::try_from(GRAPHICS_FRAMES).unwrap() + 1
    );
    connection.close().await;

    let seen = target.join();
    assert_eq!(seen.error, None);
    // The layout of the browser, announced to the target.
    assert_eq!(seen.keyboard_layout, 0x040c);
    assert_eq!(seen.frame_acks, (1..=GRAPHICS_FRAMES).collect::<Vec<_>>());
    assert_eq!(seen.graphics_advertised, [0x8_0105, 0x8_0004]);
    let inputs: Vec<FastPathInputEvent> = seen
        .fast_path_inputs
        .iter()
        .flat_map(|f| decode::<FastPathInput>(f).unwrap().input_events().to_vec())
        .collect();
    assert_eq!(
        inputs[0],
        FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), 0x1E)
    );
    assert_eq!(inputs.len(), 3, "key, move, left button");
}

/// What a clipboard session gave.
struct ClipRun {
    seen: Seen,
    /// The functions of the `HelloAck`.
    functions: u32,
    /// The texts the browser received.
    received: Vec<String>,
    /// The `Error` frames the browser received.
    errors: Vec<(u16, u16)>,
    /// What the clipboard of the session counted.
    counters: ostena_rdp::cliprdr::ClipboardCounters,
}

/// A browser session against the clipboard script of the target: the
/// browser waits for the copy of the target when `from_target` is expected,
/// sends `text` (in fragments of 7 bytes) if any, then a key that ends the
/// session.
async fn clipboard_session(
    policy: ClipboardPolicy,
    paste: bool,
    from_target: bool,
    text: Option<&str>,
) -> ClipRun {
    let target = Target::start(Options {
        restricted_admin: true,
        script: Script::Clipboard,
        clipboard_paste: paste,
        ..Options::default()
    });
    let pinned = loopback(target.addr.port()).await;
    let (agent_side, browser_side) = tokio::io::duplex(256 * 1024);
    let (reader, writer) = tokio::io::split(agent_side);
    let mut bridge = Bridge::new(reader, writer).with_clipboard(policy);
    let mut browser = Browser {
        stream: browser_side,
        sender: Sender::new(Direction::ToGateway),
        receiver: Receiver::new(),
        buf: Vec::new(),
    };
    browser
        .send(&Payload::Hello {
            versions: SUPPORTED_VERSIONS,
            capabilities: DecoderCapabilities::AVC420.bits(),
        })
        .await;
    let negotiated = bridge.negotiate().await.unwrap();
    let (
        Payload::HelloAck {
            version,
            capabilities,
        },
        _,
        _,
    ) = browser.next().await.unwrap()
    else {
        panic!("HelloAck expected");
    };
    browser.sender.set_version(version);
    browser.receiver.set_version(version);

    let (to_browser, relayed) = mpsc::channel(16);
    let (acks_tx, acks) = mpsc::channel(16);
    let (copied_tx, copied_rx) = mpsc::channel(4);
    let (pasted_tx, pasted_rx) = mpsc::channel(4);
    let params = TargetParams {
        session: RdpSessionParams {
            account: USER.into(),
            target_name: Some("target.example.test".into()),
            certificate_sha256: Some(to_hex(&target.fingerprint())),
            mode: RdpMode::RestrictedAdmin,
            width: 1280,
            height: 720,
            profile: None,
            farm: None,
            laps: false,
            remote_app: None,
            target_ends_sessions: false,
        },
        keyboard: KeyboardLayout::UNSPECIFIED,
        label: "admin@target".into(),
        graphics: Some(Graphics {
            decoder: negotiated.decoder,
            avc444: false,
            link: BrowserLink {
                to_browser,
                acks,
                clipboard: Some(ClipboardLink {
                    to_browser: copied_tx,
                    from_browser: pasted_rx,
                }),
                drives: None,
            },
            observer: None,
            clipboard: policy,
            native: None,
        }),
        entra: None,
    };
    let connection = driver()
        .connect(&pinned, params, Duration::from_secs(20))
        .await
        .unwrap();
    let bridged = tokio::spawn(bridge.run(
        BridgeLink {
            inputs: connection.inputs(),
            relayed,
            acks: acks_tx,
            clipboard: Some(BridgeClipboard {
                to_session: pasted_tx,
                from_session: copied_rx,
            }),
        },
        1280,
        720,
    ));

    let mut received = Vec::new();
    let mut errors = Vec::new();
    let mut message = Vec::new();
    let mut take = |frame: (Payload<'static>, Flags, Vec<u8>),
                    received: &mut Vec<String>,
                    errors: &mut Vec<(u16, u16)>| {
        match frame {
            (Payload::ClipboardText(_), flags, data) => {
                message.extend_from_slice(&data);
                if !flags.more() {
                    received.push(String::from_utf8(std::mem::take(&mut message)).unwrap());
                }
            }
            (Payload::Error { code, detail }, _, _) => errors.push((code, detail)),
            _ => {}
        }
    };
    while from_target && received.is_empty() {
        let frame = browser.next().await.expect("clipboard text");
        take(frame, &mut received, &mut errors);
    }
    if let Some(text) = text {
        let payload = Payload::ClipboardText(Opaque::new(text.as_bytes()));
        for fragment in Outgoing::fragments(&payload, Direction::ToGateway, 0, 7).unwrap() {
            let mut out = Vec::new();
            browser.sender.encode(&fragment, &mut out).unwrap();
            browser.stream.write_all(&out).await.unwrap();
        }
    }
    browser
        .send(&Payload::Key(KeyInput {
            code: 0x1E,
            kind: KeyKind::Scancode,
            pressed: true,
            modifiers: 0,
        }))
        .await;
    while let Some(frame) = tokio::time::timeout(Duration::from_secs(10), browser.next())
        .await
        .unwrap()
    {
        take(frame, &mut received, &mut errors);
    }
    tokio::time::timeout(Duration::from_secs(10), bridged)
        .await
        .unwrap()
        .unwrap()
        .result
        .unwrap();
    let ended = connection.ended().await.unwrap();
    connection.close().await;
    let seen = target.join();
    assert_eq!(seen.error, None);
    ClipRun {
        seen,
        functions: capabilities,
        received,
        errors,
        counters: ended.counters.clipboard,
    }
}

fn policy(to_target: bool, from_target: bool, max_size: u32) -> ClipboardPolicy {
    ClipboardPolicy {
        to_target,
        from_target,
        max_size,
    }
}

const REFUSED: (u16, u16) = (CLIPBOARD_REFUSED, 0x32);

#[tokio::test]
async fn clipboard_text_goes_both_ways_with_both_functions() {
    let text = "net user /domain — copié du navigateur";
    let run = clipboard_session(policy(true, true, 1024), true, true, Some(text)).await;
    assert_eq!(run.functions, 3);
    assert!(run.seen.cliprdr_joined);
    // Long names only: no file stream, whatever the target offers.
    assert_eq!(run.seen.clipboard_caps, Some(0x2));
    // Text only is requested from the target, never the image.
    assert_eq!(run.seen.clipboard_requests, [13]);
    assert_eq!(run.received, [TARGET_TEXT]);
    assert_eq!(run.seen.clipboard_offers, [vec![], vec![13]]);
    assert_eq!(run.seen.clipboard_pasted.as_deref(), Some(text));
    assert_eq!(run.errors, []);
    assert_eq!(run.counters.from_target, 1);
    assert_eq!(run.counters.to_target, 1);
    assert_eq!(run.counters.bytes_to_target, text.len() as u64);
    assert_eq!(run.counters.refused, 0);
}

#[tokio::test]
async fn clipboard_from_the_target_needs_its_function() {
    let run = clipboard_session(policy(true, false, 1024), false, false, None).await;
    assert_eq!(run.functions, 1);
    // The copy of the target is acknowledged, never fetched.
    assert_eq!(run.seen.clipboard_requests, Vec::<u32>::new());
    assert_eq!(run.received, Vec::<String>::new());
    assert_eq!(run.counters.refused, 1);
}

#[tokio::test]
async fn clipboard_to_the_target_needs_its_function() {
    let run = clipboard_session(policy(false, true, 1024), false, true, Some("secret")).await;
    assert_eq!(run.functions, 2);
    assert_eq!(run.received, [TARGET_TEXT]);
    // Refused by the bridge: never offered to the target.
    assert_eq!(run.errors, [REFUSED]);
    assert_eq!(run.seen.clipboard_offers, [Vec::<u32>::new()]);
    assert_eq!(run.seen.clipboard_pasted, None);
}

#[tokio::test]
async fn clipboard_channel_is_not_offered_without_a_function() {
    let run = clipboard_session(ClipboardPolicy::DENIED, false, false, Some("x")).await;
    assert_eq!(run.functions, 0);
    assert!(!run.seen.cliprdr_joined, "cliprdr never requested");
    assert_eq!(run.errors, [REFUSED]);
    assert_eq!(run.received, Vec::<String>::new());
}

#[tokio::test]
async fn clipboard_text_over_the_bound_is_refused_both_ways() {
    let run = clipboard_session(policy(true, true, 8), false, false, Some("0123456789")).await;
    assert_eq!(run.functions, 3);
    // The text of the target is fetched, then refused by its size.
    assert_eq!(run.seen.clipboard_requests, [13]);
    assert_eq!(run.received, Vec::<String>::new());
    assert_eq!(run.errors, [REFUSED]);
    assert_eq!(run.seen.clipboard_offers, [Vec::<u32>::new()]);
    assert_eq!(run.counters.refused, 1);
}

/// A bridge opened on a negotiated stream, without target: the session
/// side is played by the channels.
async fn bridge_alone() -> (
    tokio::task::JoinHandle<ostena_rdp::browser::BridgeEnd>,
    Browser,
    mpsc::Sender<ostena_rdp::pipeline::Relayed>,
) {
    let (agent_side, browser_side) = tokio::io::duplex(64 * 1024);
    let (reader, writer) = tokio::io::split(agent_side);
    let mut bridge = Bridge::new(reader, writer);
    let mut browser = Browser {
        stream: browser_side,
        sender: Sender::new(Direction::ToGateway),
        receiver: Receiver::new(),
        buf: Vec::new(),
    };
    browser
        .send(&Payload::Hello {
            versions: SUPPORTED_VERSIONS,
            capabilities: DecoderCapabilities::AVC420.bits(),
        })
        .await;
    bridge.negotiate().await.unwrap();
    let (Payload::HelloAck { version, .. }, _, _) = browser.next().await.unwrap() else {
        panic!("HelloAck expected");
    };
    browser.sender.set_version(version);
    browser.receiver.set_version(version);
    let (inputs, _) = mpsc::channel(4);
    let (to_bridge, relayed) = mpsc::channel(4);
    let (acks, _) = mpsc::channel(4);
    let bridged = tokio::spawn(bridge.run(
        BridgeLink {
            inputs,
            relayed,
            acks,
            clipboard: None,
        },
        1280,
        720,
    ));
    (bridged, browser, to_bridge)
}

/// A bridge negotiated with a browser that supports `versions`, and the
/// browser.
async fn negotiated_bridge(
    versions: u32,
) -> (
    Bridge<tokio::io::ReadHalf<DuplexStream>, tokio::io::WriteHalf<DuplexStream>>,
    Negotiated,
    Browser,
) {
    let (agent_side, browser_side) = tokio::io::duplex(64 * 1024);
    let (reader, writer) = tokio::io::split(agent_side);
    let mut bridge = Bridge::new(reader, writer);
    let mut browser = Browser {
        stream: browser_side,
        sender: Sender::new(Direction::ToGateway),
        receiver: Receiver::new(),
        buf: Vec::new(),
    };
    browser
        .send(&Payload::Hello {
            versions,
            capabilities: DecoderCapabilities::AVC420.bits(),
        })
        .await;
    let negotiated = bridge.negotiate().await.unwrap();
    browser.sender.set_version(negotiated.version);
    (bridge, negotiated, browser)
}

/// The keyboard layout of the browser: waited for from version 3 on, only
/// a listed value kept, any other first frame refused.
#[tokio::test]
async fn the_keyboard_layout_comes_first_and_is_checked() {
    // A browser of version 2 sends none, and is not waited for.
    let (mut bridge, negotiated, _browser) = negotiated_bridge(0b011).await;
    assert_eq!(negotiated.version, 2);
    assert_eq!(
        bridge.keyboard_layout(&negotiated).await.unwrap(),
        KeyboardLayout::UNSPECIFIED
    );

    for (sent, kept) in [
        (0x0000_040c, 0x0000_040c),
        (0, 0),
        (0x0000_0411, 0),
        (0xdead_beef, 0),
    ] {
        let (mut bridge, negotiated, mut browser) = negotiated_bridge(SUPPORTED_VERSIONS).await;
        browser
            .send(&Payload::KeyboardLayout { layout: sent })
            .await;
        let layout = bridge.keyboard_layout(&negotiated).await.unwrap();
        assert_eq!(layout.id(), kept, "{sent:#x}");
    }

    let (mut bridge, negotiated, mut browser) = negotiated_bridge(SUPPORTED_VERSIONS).await;
    browser.send(&Payload::Ping { token: 1 }).await;
    assert!(matches!(
        bridge.keyboard_layout(&negotiated).await,
        Err(RdpError::Protocol(_))
    ));
    let (mut bridge, negotiated, mut browser) = negotiated_bridge(SUPPORTED_VERSIONS).await;
    browser.send(&Payload::Close { reason: 1 }).await;
    assert!(matches!(
        bridge.keyboard_layout(&negotiated).await,
        Err(RdpError::Unreachable(_))
    ));
}

/// What ended the bridge is told apart: a Close frame of the browser (with
/// its reason), the stream of the browser ending, the session ending.
#[tokio::test]
async fn the_bridge_tells_what_ended_it() {
    let (bridged, mut browser, _session) = bridge_alone().await;
    browser.send(&Payload::Close { reason: 6 }).await;
    let ended = tokio::time::timeout(Duration::from_secs(10), bridged)
        .await
        .unwrap()
        .unwrap();
    ended.result.unwrap();
    assert_eq!(ended.cause, BridgeCause::BrowserClosed(6));

    let (bridged, browser, _session) = bridge_alone().await;
    drop(browser);
    let ended = tokio::time::timeout(Duration::from_secs(10), bridged)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ended.cause, BridgeCause::BrowserLeft);

    let (bridged, mut browser, session) = bridge_alone().await;
    drop(session);
    let (Payload::Close { .. }, _, _) = browser.next().await.unwrap() else {
        panic!("Close expected");
    };
    let ended = tokio::time::timeout(Duration::from_secs(10), bridged)
        .await
        .unwrap()
        .unwrap();
    ended.result.unwrap();
    assert_eq!(ended.cause, BridgeCause::SessionEnded);
}

/// ADR-0045: the message of a supervisor to a browser that knows the frame
/// (nothing to an older one), then the end with its reason.
#[tokio::test]
async fn the_words_of_a_supervisor_reach_the_browser() {
    for (versions, shown) in [(0b0111, false), (0b1111, true)] {
        let (bridge, _, mut browser) = negotiated_bridge(versions).await;
        assert!(matches!(
            browser.next().await,
            Some((Payload::HelloAck { .. }, _, _))
        ));
        let (words, heard) = mpsc::channel(4);
        let (inputs, _inputs) = mpsc::channel(4);
        let (_relay, relayed) = mpsc::channel(4);
        let (acks, _acks) = mpsc::channel(4);
        let link = BridgeLink {
            inputs,
            relayed,
            acks,
            clipboard: None,
        };
        let bridged = tokio::spawn(bridge.with_words(heard).run(link, 1280, 720));
        let text = "Coupure à 18 h.";
        words.send(Word::Message(text.into())).await.unwrap();
        words.send(Word::Observed(1)).await.unwrap();
        words.send(Word::End(EndReason::Cut)).await.unwrap();
        if shown {
            let (_, _, data) = browser.next().await.unwrap();
            assert_eq!(data, text.as_bytes());
        }
        // Every browser knows who watches.
        assert!(matches!(
            browser.next().await,
            Some((Payload::ObserverPresence { observers: 1, .. }, _, _))
        ));
        let (Payload::Close { reason }, _, _) = browser.next().await.unwrap() else {
            panic!("Close expected");
        };
        assert_eq!(reason, close_reason::CUT);
        let ended = tokio::time::timeout(Duration::from_secs(10), bridged)
            .await
            .unwrap()
            .unwrap();
        ended.result.unwrap();
        assert_eq!(ended.cause, BridgeCause::SessionEnded);
    }
}

/// ADR-0045, section 7: while nobody watches a supervised session, nothing
/// new reaches the target; what was held down is let go where it was.
#[tokio::test]
async fn a_supervised_desktop_takes_nothing_while_nobody_watches() {
    let sessions = ostena_session::SessionManager::new(ostena_session::Limits::new(1), Vec::new());
    let id = [9; 16];
    let claim = ostena_session::Claim {
        protocol: ostena_session::Protocol::Rdp,
        subject: [1; 16],
        login_session: [2; 16],
        target: "win-01".into(),
    };
    let managed = sessions.open(claim, id, Duration::from_secs(60)).unwrap();
    managed.supervise();
    let (bridge, _, mut browser) = negotiated_bridge(SUPPORTED_VERSIONS).await;
    assert!(matches!(
        browser.next().await,
        Some((Payload::HelloAck { .. }, _, _))
    ));
    let (inputs, mut sent) = mpsc::channel(32);
    let (_relay, relayed) = mpsc::channel(4);
    let (acks, _acks) = mpsc::channel(4);
    let (to_session, mut pasted) = mpsc::channel(4);
    let (_copied, from_session) = mpsc::channel(4);
    let link = BridgeLink {
        inputs,
        relayed,
        acks,
        clipboard: Some(BridgeClipboard {
            to_session,
            from_session,
        }),
    };
    let bridge = bridge
        .with_clipboard(policy(true, false, 1024))
        .with_gate(managed.gate());
    let bridged = tokio::spawn(bridge.run(link, 1280, 720));
    let key = |code, pressed| {
        Payload::Key(KeyInput {
            code,
            kind: KeyKind::Scancode,
            pressed,
            modifiers: 0,
        })
    };
    let pointer = |x, buttons| {
        Payload::Pointer(PointerInput {
            x,
            y: 3,
            buttons,
            wheel_x: 0,
            wheel_y: 0,
        })
    };
    // The answer comes once everything before it was handled.
    let settled = async |browser: &mut Browser, token: u64| {
        let mut errors = 0;
        browser.send(&Payload::Ping { token }).await;
        loop {
            match browser.next().await.unwrap().0 {
                Payload::Pong { .. } => return errors,
                Payload::Error { code, .. } if code == CLIPBOARD_REFUSED => errors += 1,
                other => panic!("{other:?}"),
            }
        }
    };
    let mut events = || {
        let mut events = Vec::new();
        while let Ok(frame) = sent.try_recv() {
            events.extend(
                decode::<FastPathInput>(&frame)
                    .unwrap()
                    .input_events()
                    .to_vec(),
            );
        }
        events
    };
    browser.send(&key(0x1E, true)).await;
    browser.send(&pointer(5, 1)).await;
    browser
        .send(&Payload::ClipboardText(Opaque::new(b"seul")))
        .await;
    assert_eq!(settled(&mut browser, 1).await, 1);
    assert_eq!(events(), []);

    sessions.observed(id, 1);
    browser.send(&key(0x1F, true)).await;
    browser.send(&pointer(7, 1)).await;
    assert_eq!(settled(&mut browser, 2).await, 0);
    // The key, the move, the button.
    assert_eq!(events().len(), 3);

    sessions.observed(id, 0);
    browser.send(&key(0x20, true)).await;
    browser.send(&key(0x1F, false)).await;
    browser.send(&pointer(9, 1)).await;
    browser.send(&pointer(9, 0)).await;
    browser.send(&pointer(11, 0)).await;
    settled(&mut browser, 3).await;
    let events = events();
    assert_eq!(
        events[0],
        FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, 0x1F)
    );
    let FastPathInputEvent::MouseEvent(up) = &events[1] else {
        panic!("{events:?}");
    };
    assert_eq!((up.x_position, up.y_position), (7, 3));
    assert!(
        !up.flags
            .contains(ironrdp_pdu::input::mouse::PointerFlags::DOWN)
    );
    assert_eq!(events.len(), 2);
    assert!(pasted.try_recv().is_err());
    browser.send(&Payload::Close { reason: 1 }).await;
    bridged.await.unwrap().result.unwrap();
}
