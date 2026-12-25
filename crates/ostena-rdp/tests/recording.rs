//! The recording of a browser session end to end against the test target
//! (ADR-0023): the observer of the graphics pipeline writes the Matroska
//! stream the pump sends to the core; read back, it gives every message
//! the browser received, byte for byte, and its H.264 track plays in a
//! common player with images that are not black (`REG-RDP-07`).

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

use ostena_common::config::DisconnectedSessions;
use ostena_common::secret::SecretString;
use ostena_crypto::hmac::HmacKey;
use ostena_frame::header::{Direction, Flags};
use ostena_frame::{
    Decoded, DecoderCapabilities, GraphicsAck, Outgoing, Payload, Receiver, SUPPORTED_VERSIONS,
    Sender, decode_stream,
};
use ostena_rdp::RdpError;
use ostena_rdp::browser::{Bridge, BridgeLink};
use ostena_rdp::cliprdr::ClipboardPolicy;
use ostena_rdp::driver::{
    Graphics, RdpDriver, RdpMode, RdpPolicy, RdpSessionParams, SecretSource, TargetParams,
    Validation,
};
use ostena_rdp::profile::to_hex;
use ostena_rdp::recording::{BUDGET, FREEZE, Options as RecordingOptions, Recording};
use ostena_rdp::session::BrowserLink;
use ostena_rdp::target_sessions::TargetNames;
use ostena_recorder::EndReason;
use ostena_recorder::graphics::{Content, GraphicsReader, Limits, Message};
use ostena_session::{Driver, DriverConnection};
use support::{GRAPHICS_FRAMES, Options, PASSWORD, Script, Target, USER, loopback};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::sync::mpsc;

struct Secrets;

impl SecretSource for Secrets {
    fn password(&self, _: &str) -> Result<SecretString, RdpError> {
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

    /// The next complete graphics message; `None` at the end.
    async fn graphics(&mut self) -> Option<Vec<u8>> {
        let mut message = Vec::new();
        loop {
            match decode_stream(&self.buf, Direction::ToBrowser).unwrap() {
                Decoded::Frame(frame, used) => {
                    self.receiver.accept(&frame).unwrap();
                    let more = frame.header.flags.more();
                    let data = match frame.payload {
                        Payload::GraphicsPdu { data, .. } => Some(data.as_bytes().to_vec()),
                        Payload::Close { .. } => return None,
                        _ => None,
                    };
                    self.buf.drain(..used);
                    if let Some(data) = data {
                        message.extend_from_slice(&data);
                        if !more {
                            return Some(message);
                        }
                    }
                }
                Decoded::Incomplete { .. } => {
                    let mut chunk = vec![0u8; 65536];
                    let n = self.stream.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        return None;
                    }
                    self.buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
    }
}

/// A recorded browser session: the file, and every graphics byte the
/// browser received.
async fn recorded_session() -> (Vec<u8>, Vec<u8>) {
    recorded_session_with(FREEZE, std::future::ready(())).await
}

/// The same, the session freezing above `freeze` bytes, the pump taking
/// nothing until `open`.
async fn recorded_session_with(
    freeze: usize,
    open: impl Future<Output = ()> + Send + 'static,
) -> (Vec<u8>, Vec<u8>) {
    let target = Target::start(Options {
        restricted_admin: true,
        script: Script::Graphics,
        ..Options::default()
    });
    let pinned = loopback(target.addr.port()).await;
    let (agent_side, browser_side) = tokio::io::duplex(4 * 1024 * 1024);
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
    browser.graphics_ack_version().await;

    let (recording, observer, feed) = Recording::start(RecordingOptions {
        session: [0x42; 16],
        started_ms: 1_764_000_000_000,
        width: 1280,
        height: 720,
        budget: BUDGET,
        freeze,
    });
    // Stands for the transcript pump of the tunnel.
    let (to_pump, mut pump) = mpsc::channel::<Vec<u8>>(2);
    let forwarded = tokio::spawn(feed.forward(to_pump));
    let collected = tokio::spawn(async move {
        open.await;
        let mut file = Vec::new();
        while let Some(piece) = pump.recv().await {
            file.extend_from_slice(&piece);
        }
        file
    });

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
        keyboard: ostena_rdp::keyboard::KeyboardLayout::UNSPECIFIED,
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
            observer: Some(observer),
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
    let mut seen = browser.graphics().await.unwrap();
    for frame in 1..=GRAPHICS_FRAMES {
        seen.extend(browser.graphics().await.unwrap());
        browser
            .send(&Payload::GraphicsAck(GraphicsAck::Frame {
                frame_id: frame,
                queue_depth: 0,
                total_decoded: frame,
            }))
            .await;
    }
    let ended = tokio::time::timeout(Duration::from_secs(10), bridged)
        .await
        .unwrap()
        .unwrap();
    ended.result.unwrap();
    connection.close().await;
    recording.finish(EndReason::Closed);
    let counters = recording.counters();
    assert_eq!(counters.spliced, u64::from(GRAPHICS_FRAMES));
    drop(recording);
    assert!(forwarded.await.unwrap());
    let file = collected.await.unwrap();
    assert_eq!(target.join().error, None);
    (file, seen)
}

impl Browser {
    async fn graphics_ack_version(&mut self) {
        loop {
            match decode_stream(&self.buf, Direction::ToBrowser).unwrap() {
                Decoded::Frame(frame, used) => {
                    self.receiver.accept(&frame).unwrap();
                    let Payload::HelloAck { version, .. } = frame.payload else {
                        panic!("HelloAck expected");
                    };
                    self.buf.drain(..used);
                    self.sender.set_version(version);
                    self.receiver.set_version(version);
                    return;
                }
                Decoded::Incomplete { .. } => {
                    let mut chunk = [0u8; 4096];
                    let n = self.stream.read(&mut chunk).await.unwrap();
                    self.buf.extend_from_slice(&chunk[..n]);
                }
            }
        }
    }
}

/// A recording whose pump takes nothing freezes the session: the target is
/// no longer read, the browser sees nothing more. Once the pump goes on,
/// so does the image, and nothing is missing on either side (ADR-0041).
#[tokio::test]
async fn a_recording_behind_freezes_the_session_without_a_loss() {
    const HELD: Duration = Duration::from_millis(1500);
    let (open, opened) = tokio::sync::oneshot::channel::<()>();
    let session = tokio::spawn(recorded_session_with(0, async move {
        let _ = opened.await;
    }));
    tokio::time::sleep(HELD).await;
    assert!(!session.is_finished(), "the image did not stop");
    open.send(()).unwrap();
    let (file, seen) = tokio::time::timeout(Duration::from_secs(20), session)
        .await
        .expect("the image goes on")
        .unwrap();
    let mut reader = GraphicsReader::new(Limits::default());
    reader.feed(&file);
    let mut recorded = Vec::new();
    while let Some(unit) = reader.next_unit().unwrap() {
        if let Content::Message {
            message: Message::Egfx(pdu),
            ..
        } = unit.content
        {
            recorded.extend(pdu);
        }
    }
    reader.finish().unwrap();
    assert_eq!(recorded, seen);
}

/// `REG-RDP-07`, agent side: the recording holds exactly what the browser
/// was shown, its H.264 track plays in a common player, and its images
/// are not black.
#[tokio::test]
async fn reg_rdp_07_the_recording_is_what_the_browser_saw_and_never_black() {
    let (file, seen) = recorded_session().await;
    let mut reader = GraphicsReader::new(Limits::default());
    reader.feed(&file);
    let mut replayed = Vec::new();
    let mut end = None;
    while let Some(unit) = reader.next_unit().unwrap() {
        match unit.content {
            Content::Message {
                message: Message::Egfx(pdu),
                ..
            } => replayed.extend(pdu),
            Content::End { reason, .. } => end = Some(reason),
            _ => {}
        }
    }
    reader.finish().unwrap();
    assert_eq!(end, Some(EndReason::Closed));
    assert_eq!(replayed, seen, "every PDU the browser received, in order");
    let counts = reader.counts();
    assert!(counts.video_bytes > 0);
    // Each H.264 byte stored once: the file is not much larger than what
    // the browser received.
    assert!(file.len() * 100 < seen.len() * 101 + 102_400);

    // A common player, when there is one on the machine.
    let Ok(probe) = std::process::Command::new("ffmpeg")
        .arg("-version")
        .output()
    else {
        eprintln!("ffmpeg absent : lecture par un lecteur courant non vérifiée");
        return;
    };
    assert!(probe.status.success());
    let path = std::env::temp_dir().join(format!("ostena-reg-rdp-07-{}.mkv", std::process::id()));
    std::fs::write(&path, &file).unwrap();
    let out = std::process::Command::new("ffmpeg")
        .args(["-v", "error", "-i"])
        .arg(&path)
        .args([
            "-map",
            "0:v",
            "-fps_mode",
            "passthrough",
            "-f",
            "rawvideo",
            "-pix_fmt",
            "gray",
            "-",
        ])
        .output()
        .unwrap();
    if std::env::var_os("OSTENA_KEEP_MKV").is_none() {
        let _ = std::fs::remove_file(&path);
    }
    assert!(
        out.status.success(),
        "ffmpeg : {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // As many pictures as frames, of the surface size.
    let frame = out.stdout.len() / GRAPHICS_FRAMES as usize;
    assert!(frame > 0);
    assert_eq!(out.stdout.len(), frame * GRAPHICS_FRAMES as usize);
    for picture in out.stdout.chunks(frame) {
        let mean = picture.iter().map(|&y| u64::from(y)).sum::<u64>() / frame as u64;
        assert!(mean > 60, "image noire ou vide (luminance moyenne {mean})");
        let min = picture.iter().min().copied().unwrap_or(0);
        let max = picture.iter().max().copied().unwrap_or(0);
        assert!(max - min > 100, "image uniforme");
    }
}
