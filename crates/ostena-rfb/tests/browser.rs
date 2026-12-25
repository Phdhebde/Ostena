//! The VNC desktop of the portal end to end (ADR-0029, section 9): a
//! browser stream (frames of `ostena-frame`, played by the test) bridged to
//! a session with a scripted target.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions"
)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ostena_common::config::Mode;
use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_frame::header::{Direction, Flags};
use ostena_frame::payload::{GraphicsKind, KeyInput, KeyKind, Opaque, Payload, PointerInput};
use ostena_frame::{Decoded, Outgoing, Receiver, SUPPORTED_VERSIONS, Sender, decode_stream};
use ostena_recorder::graphics::{Content, GraphicsReader, Limits as ReadLimits, Message};
use ostena_rfb::browser::{Bridge, CLIPBOARD_REFUSED, Cause, ClipboardPolicy};
use ostena_rfb::handshake::{Credentials, Legacy};
use ostena_rfb::recording::{self, EndReason, Options, ScreenRecording};
use ostena_rfb::server::{ClientMessage, ClientProgress, parse_client_message};
use ostena_rfb::{Limits, TargetParams, VncDriver, VncPolicy};
use ostena_session::{Driver, Word};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const WIDTH: u16 = 100;
const HEIGHT: u16 = 20;

async fn loopback(port: u16) -> ostena_scope::PinnedTarget {
    let spec = PolicySpec {
        gateway_group: "vnc-tests".into(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["127.0.0.0/8".into()],
            ports: vec![port.to_string()],
        }],
        floor_exceptions: vec![FloorExceptionSpec {
            network: "127.0.0.0/8".into(),
            reason: "tests: cible sur la boucle locale".into(),
        }],
        ..PolicySpec::default()
    };
    let policy = ostena_scope::CompiledPolicy::compile(&spec, Mode::Development).unwrap();
    let scope = ostena_scope::Scope::new(
        Arc::new(policy),
        ostena_scope::SharedLocalAddresses::new(ostena_scope::LocalAddresses::from_addrs([])),
        ostena_scope::SystemResolver::new(Duration::from_secs(5), 4),
    );
    scope.pin("127.0.0.1", port).await.unwrap()
}

/// What the scripted target received from the agent.
#[derive(Debug, Default)]
struct Seen {
    keys: Vec<(bool, u32)>,
    pointers: Vec<(u8, u16, u16)>,
    cut_text: Vec<Vec<u8>>,
}

/// Waits until the target read what `done` says. To be called before the end
/// of the session: a socket closed on unread pictures may drop what was sent.
async fn target_read(seen: &Mutex<Seen>, done: impl Fn(&Seen) -> bool) {
    let read = async {
        while !done(&seen.lock().unwrap()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("messages attendus par la cible");
}

/// A target in RFB 3.8 with None: a full request is answered with the
/// screen in colour `0x112233`; a key pressed paints its column
/// (`keysym % WIDTH`) in the colour of the keysym; its clipboard is sent
/// after the first key.
async fn target(seen: Arc<Mutex<Seen>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(b"RFB 003.008\n").await.unwrap();
        let mut v = [0u8; 12];
        s.read_exact(&mut v).await.unwrap();
        s.write_all(&[1, 1]).await.unwrap();
        let mut one = [0u8; 1];
        s.read_exact(&mut one).await.unwrap();
        s.write_all(&[0, 0, 0, 0]).await.unwrap();
        s.read_exact(&mut one).await.unwrap();
        let mut init = Vec::new();
        init.extend_from_slice(&WIDTH.to_be_bytes());
        init.extend_from_slice(&HEIGHT.to_be_bytes());
        init.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
        init.extend_from_slice(&[0, 0, 0, 3]);
        init.extend_from_slice(b"tgt");
        s.write_all(&init).await.unwrap();
        let paint = |x: u16, w: u16, colour: u32| {
            let mut u = vec![0, 0, 0, 1];
            for v in [x, 0, w, HEIGHT] {
                u.extend_from_slice(&v.to_be_bytes());
            }
            u.extend_from_slice(&0i32.to_be_bytes());
            for _ in 0..u32::from(w) * u32::from(HEIGHT) {
                u.extend_from_slice(&colour.to_le_bytes());
            }
            u
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut clipboard_sent = false;
        loop {
            let message = match parse_client_message(&buf).unwrap() {
                ClientProgress::Message(n, m) => {
                    buf.drain(..n);
                    m
                }
                ClientProgress::More(_) => {
                    let Ok(n) = s.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    continue;
                }
            };
            match message {
                // One pixel asked again (the recording): that pixel only,
                // unchanged.
                ClientMessage::UpdateRequest {
                    incremental: false,
                    rect,
                } if rect.width == 1 && rect.height == 1 => {
                    let mut u = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1];
                    u.extend_from_slice(&0i32.to_be_bytes());
                    u.extend_from_slice(&0x0011_2233u32.to_le_bytes());
                    s.write_all(&u).await.unwrap();
                }
                ClientMessage::UpdateRequest {
                    incremental: false, ..
                } => {
                    s.write_all(&paint(0, WIDTH, 0x0011_2233)).await.unwrap();
                }
                ClientMessage::Key { down, keysym } => {
                    seen.lock().unwrap().keys.push((down, keysym));
                    if down {
                        let x = u16::try_from(keysym % u32::from(WIDTH)).unwrap();
                        s.write_all(&paint(x, 1, keysym & 0x00ff_ffff))
                            .await
                            .unwrap();
                        if !clipboard_sent {
                            clipboard_sent = true;
                            let mut cut = vec![3, 0, 0, 0, 0, 0, 0, 2];
                            cut.extend_from_slice(&[0xe9, b't']);
                            s.write_all(&cut).await.unwrap();
                        }
                    }
                }
                ClientMessage::Pointer { buttons, x, y } => {
                    seen.lock().unwrap().pointers.push((buttons, x, y));
                }
                ClientMessage::CutText(text) => seen.lock().unwrap().cut_text.push(text),
                _ => {}
            }
        }
    });
    port
}

/// The browser end: frames written and read as the portal does.
struct Browser {
    stream: DuplexStream,
    sender: Sender,
    receiver: Receiver,
    buf: Vec<u8>,
    graphics: Vec<u8>,
    clipboard: Vec<u8>,
}

/// What the browser read, joined.
#[derive(Debug, PartialEq, Eq)]
enum Got {
    HelloAck(u32),
    Size(u16, u16),
    Bitmap(Vec<u8>),
    Clipboard(Vec<u8>),
    Pong(u64),
    Error(u16),
    Notice(String),
    Observed(u16),
    Close(u16),
}

impl Browser {
    async fn send(&mut self, payload: &Payload<'_>) {
        let frame = Outgoing::new(payload, Direction::ToGateway, 0, Flags::NONE).unwrap();
        let mut out = Vec::new();
        self.sender.encode(&frame, &mut out).unwrap();
        self.stream.write_all(&out).await.unwrap();
    }

    async fn next(&mut self) -> Option<Got> {
        loop {
            let decoded = decode_stream(&self.buf, Direction::ToBrowser).unwrap();
            let (got, used) = match decoded {
                Decoded::Frame(frame, used) => {
                    self.receiver.accept(&frame).unwrap();
                    let more = frame.header.flags.more();
                    let got = match frame.payload {
                        Payload::HelloAck {
                            version,
                            capabilities,
                        } => {
                            self.sender.set_version(version);
                            Some(Got::HelloAck(capabilities))
                        }
                        Payload::DisplaySize(s) => Some(Got::Size(s.width, s.height)),
                        Payload::GraphicsPdu { kind, data } => {
                            assert_eq!(kind, GraphicsKind::Bitmap);
                            self.graphics.extend_from_slice(data.as_bytes());
                            (!more).then(|| Got::Bitmap(std::mem::take(&mut self.graphics)))
                        }
                        Payload::ClipboardText(data) => {
                            self.clipboard.extend_from_slice(data.as_bytes());
                            (!more).then(|| Got::Clipboard(std::mem::take(&mut self.clipboard)))
                        }
                        Payload::Pong { token } => Some(Got::Pong(token)),
                        Payload::Error { code, .. } => Some(Got::Error(code)),
                        Payload::Notice(text) => Some(Got::Notice(text.as_str().into())),
                        Payload::ObserverPresence { observers, .. } => {
                            Some(Got::Observed(observers))
                        }
                        Payload::Close { reason } => Some(Got::Close(reason)),
                        other => panic!("trame inattendue : {other:?}"),
                    };
                    (got, used)
                }
                Decoded::Incomplete { .. } => {
                    let mut chunk = vec![0u8; 65536];
                    let n = self.stream.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        return None;
                    }
                    self.buf.extend_from_slice(&chunk[..n]);
                    continue;
                }
            };
            self.buf.drain(..used);
            if got.is_some() {
                return got;
            }
        }
    }

    async fn key(&mut self, keysym: u32, pressed: bool, kind: KeyKind) {
        self.send(&Payload::Key(KeyInput {
            code: keysym,
            kind,
            pressed,
            modifiers: 0,
        }))
        .await;
    }
}

/// The pixel at (`x`, 0) of the bitmap updates, if painted.
fn pixel_at(update: &[u8], x: usize) -> Option<u32> {
    let u16_at = |i: usize| usize::from(u16::from_le_bytes([update[i], update[i + 1]]));
    let mut at = 4;
    for _ in 0..u16_at(2) {
        let (left, top, w, h, len) = (
            u16_at(at),
            u16_at(at + 2),
            u16_at(at + 8),
            u16_at(at + 10),
            u16_at(at + 16),
        );
        at += 18;
        if top == 0 && (left..left + w).contains(&x) {
            // Bottom-up rows: row 0 is the last one.
            let i = at + ((h - 1) * w + (x - left)) * 4;
            return Some(u32::from_le_bytes([
                update[i],
                update[i + 1],
                update[i + 2],
                0,
            ]));
        }
        at += len;
    }
    None
}

async fn bridged(
    clipboard: ClipboardPolicy,
    recording: Option<ScreenRecording>,
) -> (
    Browser,
    Arc<Mutex<Seen>>,
    tokio::task::JoinHandle<ostena_rfb::browser::BridgeEnd>,
) {
    bridged_with(
        clipboard,
        recording,
        SUPPORTED_VERSIONS,
        None,
        ostena_session::Gate::OPEN,
    )
    .await
}

async fn bridged_with(
    clipboard: ClipboardPolicy,
    recording: Option<ScreenRecording>,
    versions: u32,
    words: Option<mpsc::Receiver<Word>>,
    gate: ostena_session::Gate,
) -> (
    Browser,
    Arc<Mutex<Seen>>,
    tokio::task::JoinHandle<ostena_rfb::browser::BridgeEnd>,
) {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let port = target(seen.clone()).await;
    let driver = VncDriver::new(VncPolicy {
        production: true,
        limits: Limits::default(),
    });
    let params = TargetParams {
        label: "kvm01".into(),
        vencrypt: None,
        legacy: Legacy {
            none: true,
            ..Legacy::default()
        },
        credentials: Credentials::None,
        shared: true,
    };
    let session = driver
        .connect(&loopback(port).await, params, Duration::from_secs(5))
        .await
        .unwrap();
    let (agent_side, browser_side) = tokio::io::duplex(256 * 1024);
    let (reader, writer) = tokio::io::split(agent_side);
    let bridge = tokio::spawn(async move {
        let mut bridge = Bridge::new(reader, writer)
            .with_clipboard(clipboard)
            .with_gate(gate);
        if let Some(recording) = recording {
            bridge = bridge.with_recording(recording);
        }
        if let Some(words) = words {
            bridge = bridge.with_words(words);
        }
        bridge.negotiate().await.unwrap();
        bridge.run(&session, || {}).await
    });
    let mut browser = Browser {
        stream: browser_side,
        sender: Sender::new(Direction::ToGateway),
        receiver: Receiver::new(),
        buf: Vec::new(),
        graphics: Vec::new(),
        clipboard: Vec::new(),
    };
    browser
        .send(&Payload::Hello {
            versions,
            capabilities: 4,
        })
        .await;
    (browser, seen, bridge)
}

#[tokio::test]
async fn the_screen_inputs_and_clipboard_cross_the_bridge() {
    let policy = ClipboardPolicy {
        to_target: true,
        from_target: true,
        max_size: 16,
    };
    let (mut b, seen, bridge) = bridged(policy, None).await;
    assert_eq!(b.next().await, Some(Got::HelloAck(0b11)));
    assert_eq!(b.next().await, Some(Got::Size(WIDTH, HEIGHT)));
    // The first screen (black, before the target painted), then the
    // target's answer to the full request.
    let mut painted = false;
    while !painted {
        let Some(Got::Bitmap(update)) = b.next().await else {
            panic!("mise à jour attendue");
        };
        painted = pixel_at(&update, 5) == Some(0x0011_2233);
    }
    // A key: forwarded as a keysym, the target paints its column.
    b.key(0x0061, true, KeyKind::Keysym).await;
    b.key(0x0061, false, KeyKind::Keysym).await;
    let mut column = None;
    let mut clipboard = None;
    while column.is_none() || clipboard.is_none() {
        match b.next().await {
            Some(Got::Bitmap(update)) => {
                if let Some(p) = pixel_at(&update, 0x61 % usize::from(WIDTH)) {
                    column = Some(p);
                }
            }
            Some(Got::Clipboard(text)) => clipboard = Some(text),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(column, Some(0x61));
    // Latin-1 of the target, UTF-8 for the browser.
    assert_eq!(clipboard.unwrap(), "ét".as_bytes());
    // Pointer: right button, then the wheel up (button 4 pressed and
    // released around the position).
    b.send(&Payload::Pointer(PointerInput {
        x: 7,
        y: 3,
        buttons: 0b010,
        wheel_x: 0,
        wheel_y: 120,
    }))
    .await;
    // Clipboard of the browser: UTF-8 to Latin-1; a text over the bound is
    // refused, the session goes on.
    b.send(&Payload::ClipboardText(Opaque::new("à€".as_bytes())))
        .await;
    b.send(&Payload::ClipboardText(Opaque::new(&[b'x'; 17])))
        .await;
    assert_eq!(b.next().await, Some(Got::Error(CLIPBOARD_REFUSED)));
    b.send(&Payload::Ping { token: 42 }).await;
    assert_eq!(b.next().await, Some(Got::Pong(42)));
    target_read(&seen, |s| !s.cut_text.is_empty()).await;
    b.send(&Payload::Close { reason: 1 }).await;
    let end = bridge.await.unwrap();
    assert_eq!(end.cause, Cause::BrowserClosed(1));
    assert!(end.result.is_ok());
    assert!(end.updates >= 2);
    assert_eq!(end.inputs, 3);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.keys, vec![(true, 0x61), (false, 0x61)]);
    assert_eq!(
        seen.pointers,
        vec![(0b100, 7, 3), (0b1100, 7, 3), (0b100, 7, 3)]
    );
    assert_eq!(seen.cut_text, vec![vec![0xe0, b'?']]);
}

#[tokio::test]
async fn without_the_functions_nothing_of_the_clipboard_crosses() {
    let (mut b, seen, bridge) = bridged(ClipboardPolicy::DENIED, None).await;
    assert_eq!(b.next().await, Some(Got::HelloAck(0)));
    b.send(&Payload::ClipboardText(Opaque::new(b"secret")))
        .await;
    b.key(0x0062, true, KeyKind::Keysym).await;
    loop {
        match b.next().await {
            Some(Got::Error(code)) => {
                assert_eq!(code, CLIPBOARD_REFUSED);
                break;
            }
            Some(Got::Clipboard(_)) => panic!("presse-papiers de la cible transmis"),
            Some(_) => {}
            None => panic!("flux fermé"),
        }
    }
    // A scancode is refused: VNC takes keysyms.
    b.key(0x1e, true, KeyKind::Scancode).await;
    let end = bridge.await.unwrap();
    assert_eq!(end.cause, Cause::Browser);
    assert_eq!(end.result.unwrap_err().code(), "RFB-E015");
    assert_eq!(seen.lock().unwrap().cut_text, Vec::<Vec<u8>>::new());
}

/// ADR-0045: the message of a supervisor to a browser that knows the frame
/// (nothing to an older one), then the end with its reason.
#[tokio::test]
async fn the_words_of_a_supervisor_reach_the_browser() {
    for (versions, shown) in [(0b0111, false), (0b1111, true)] {
        let (words, heard) = mpsc::channel(4);
        let (mut b, _, bridge) = bridged_with(
            ClipboardPolicy::DENIED,
            None,
            versions,
            Some(heard),
            ostena_session::Gate::OPEN,
        )
        .await;
        assert_eq!(b.next().await, Some(Got::HelloAck(0)));
        let text = "Coupure à 18 h.";
        words.send(Word::Message(text.into())).await.unwrap();
        words.send(Word::Observed(1)).await.unwrap();
        words
            .send(Word::End(ostena_session::EndReason::Cut))
            .await
            .unwrap();
        let mut notices = Vec::new();
        let mut observed = Vec::new();
        let reason = loop {
            match b.next().await {
                Some(Got::Notice(text)) => notices.push(text),
                Some(Got::Observed(observers)) => observed.push(observers),
                Some(Got::Close(reason)) => break reason,
                Some(_) => {}
                None => panic!("flux fermé"),
            }
        };
        // Every browser knows who watches.
        assert_eq!(observed, [1]);
        assert_eq!(notices, if shown { vec![text.to_owned()] } else { vec![] });
        assert_eq!(reason, ostena_frame::payload::close_reason::CUT);
        let end = bridge.await.unwrap();
        assert_eq!(end.cause, Cause::Ended(ostena_session::EndReason::Cut));
        assert!(end.result.is_ok());
    }
}

/// ADR-0045, section 7: while nobody watches a supervised session, nothing
/// new reaches the target; what was held down is let go where it was.
#[tokio::test]
async fn a_supervised_desktop_takes_nothing_while_nobody_watches() {
    let sessions = ostena_session::SessionManager::new(ostena_session::Limits::new(1), Vec::new());
    let id = [9; 16];
    let claim = ostena_session::Claim {
        protocol: ostena_session::Protocol::Vnc,
        subject: [1; 16],
        login_session: [2; 16],
        target: Arc::from("kvm01"),
    };
    let managed = sessions.open(claim, id, Duration::from_secs(60)).unwrap();
    managed.supervise();
    let policy = ClipboardPolicy {
        to_target: true,
        from_target: false,
        max_size: 64,
    };
    let (mut b, seen, bridge) =
        bridged_with(policy, None, SUPPORTED_VERSIONS, None, managed.gate()).await;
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
    let settled = async |b: &mut Browser, token: u64| {
        let mut errors = 0;
        b.send(&Payload::Ping { token }).await;
        loop {
            match b.next().await {
                Some(Got::Pong(t)) if t == token => return errors,
                Some(Got::Error(CLIPBOARD_REFUSED)) => errors += 1,
                Some(_) => {}
                None => panic!("flux fermé"),
            }
        }
    };
    assert!(matches!(b.next().await, Some(Got::HelloAck(_))));
    b.key(0x61, true, KeyKind::Keysym).await;
    b.send(&pointer(5, 1)).await;
    b.send(&Payload::ClipboardText(Opaque::new(b"seul"))).await;
    assert_eq!(settled(&mut b, 1).await, 1);

    sessions.observed(id, 1);
    b.key(0x62, true, KeyKind::Keysym).await;
    b.send(&pointer(7, 1)).await;
    assert_eq!(settled(&mut b, 2).await, 0);

    sessions.observed(id, 0);
    b.key(0x63, true, KeyKind::Keysym).await;
    b.key(0x62, false, KeyKind::Keysym).await;
    b.send(&pointer(9, 1)).await;
    b.send(&pointer(9, 0)).await;
    b.send(&pointer(11, 0)).await;
    settled(&mut b, 3).await;
    // Watched again: a last key, after everything the target may receive.
    sessions.observed(id, 1);
    b.key(0x64, true, KeyKind::Keysym).await;
    target_read(&seen, |s| s.keys.contains(&(true, 0x64))).await;
    b.send(&Payload::Close { reason: 1 }).await;
    assert!(bridge.await.unwrap().result.is_ok());
    let seen = seen.lock().unwrap();
    let watched = [(true, 0x62), (false, 0x62), (true, 0x64)];
    assert_eq!(seen.keys[..3], watched);
    assert_eq!(seen.pointers, [(1, 7, 3), (0, 7, 3)]);
    assert_eq!(seen.cut_text, Vec::<Vec<u8>>::new());
}

#[tokio::test]
async fn the_screen_is_recorded_after_the_browser() {
    let (recording, feed) = ScreenRecording::start(Options {
        session: [1; 16],
        started_ms: 1_800_000_000_000,
        budget: recording::BUDGET,
        freeze: recording::FREEZE,
    });
    let (to_pump, mut pieces) = mpsc::channel(64);
    let forward = tokio::spawn(feed.forward(to_pump));
    let (mut b, _, bridge) = bridged(ClipboardPolicy::DENIED, Some(recording.clone())).await;
    assert_eq!(b.next().await, Some(Got::HelloAck(0)));
    let mut painted = false;
    while !painted {
        if let Some(Got::Bitmap(update)) = b.next().await {
            painted = pixel_at(&update, 5) == Some(0x0011_2233);
        }
    }
    // A change right after the first picture waits; the bridge asks the
    // target for an update once the interval is over.
    b.key(0x0063, true, KeyKind::Keysym).await;
    tokio::time::sleep(recording::INTERVAL * 3).await;
    b.send(&Payload::Close { reason: 1 }).await;
    let end = bridge.await.unwrap();
    assert_eq!(end.cause, Cause::BrowserClosed(1));
    recording.finish(EndReason::Closed);
    drop(recording);
    let mut bytes = Vec::new();
    while let Some(piece) = pieces.recv().await {
        bytes.extend(piece);
    }
    assert!(forward.await.unwrap());
    let mut reader = GraphicsReader::new(ReadLimits::default());
    reader.feed(&bytes);
    let mut pictures = Vec::new();
    while let Some(unit) = reader.next_unit().unwrap() {
        if let Content::Message {
            message:
                Message::Screen {
                    width,
                    height,
                    h264,
                },
            ..
        } = unit.content
        {
            pictures.push((width, height, ostena_recorder::graphics::is_key(&h264)));
        }
    }
    reader.finish().unwrap();
    assert!(pictures.len() >= 2, "{pictures:?}");
    assert_eq!(pictures[0], (WIDTH, HEIGHT, true));
    assert!(pictures[1..].iter().all(|p| *p == (WIDTH, HEIGHT, false)));
}
