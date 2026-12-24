//! Latency added by the agent to the graphics of a browser session: a
//! frame of the target (MCS indication on `drdynvc`, EGFX message with an
//! `AVC420` picture) goes through the session demultiplexer, the channel
//! switch, the EGFX validation and the `ostena-frame` bridge, until the
//! browser side of the stream has read its last byte. Compared with the
//! same bytes written straight through the same in-memory stream. Prints
//! p50 and p99; the browser target is at most 10 ms added at p99
//! (CLAUDE.md), the network and the decoding in the browser excluded. Not
//! a gate (ADR-0005).
//!
//! Each case runs a third time with the recording on (ADR-0023): the
//! observer writes the Matroska stream and a task stands for the pump of
//! the tunnel; the difference is the cost of the recording on the
//! critical path, and the sum of the samples its CPU cost.
//!
//! `cargo bench -p ostena-rdp --bench graphics`; with `OSTENA_BENCH_OUT`,
//! the results are also appended there as JSON Lines.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::print_stdout,
    clippy::cast_possible_truncation,
    reason = "benchmark binary: prints its results, fixed inputs"
)]

use std::borrow::Cow;
use std::time::{Duration, Instant};

use ironrdp_core::encode_vec;
use ironrdp_dvc::pdu::{
    CapabilitiesRequestPdu, CapsVersion, CreateRequestPdu, DataPdu, DrdynvcDataPdu,
    DrdynvcServerPdu,
};
use ironrdp_egfx::pdu::{
    Avc420Region, CapabilitiesV81Flags, CapabilitySet, Codec1Type, GfxPdu, PixelFormat,
    WireToSurface1Pdu, encode_avc420_bitmap_stream,
};
use ironrdp_pdu::mcs::{McsMessage, SendDataIndication};
use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
use ironrdp_pdu::x224::X224;
use ostena_frame::header::Direction;
use ostena_frame::payload::Payload;
use ostena_frame::{Decoded, DecoderCapabilities, SUPPORTED_VERSIONS, decode_stream};
use ostena_rdp::browser::{Bridge, BridgeLink};
use ostena_rdp::channels::{DRDYNVC, StaticChannels};
use ostena_rdp::egfx::{CHANNEL, Egfx};
use ostena_rdp::pipeline::GraphicsPipeline;
use ostena_rdp::recording::{BUDGET, FREEZE, Options as RecordingOptions, Recording};
use ostena_rdp::session::Demux;
use ostena_rdp::testing::egfx::{confirm, create, end, rect, start, wrap};
use ostena_rdp::testing::h264::Encoder;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::sync::mpsc;

const FRAMES: usize = 2_000;
const WARM_UP: usize = 200;
const IO: u16 = 1003;
const USER: u16 = 1007;
const DRDYNVC_ID: u16 = 1004;
const GFX: u32 = 5;
const WIDTH: u16 = 1280;
const HEIGHT: u16 = 720;

fn percentile(sorted: &[Duration], per_mille: usize) -> Duration {
    sorted[(sorted.len() - 1) * per_mille / 1000]
}

/// One MCS frame of the target carrying `pdu` on `drdynvc`.
fn frame(pdu: &DrdynvcServerPdu) -> Vec<u8> {
    let message = encode_vec(pdu).unwrap();
    let mut chunk = encode_vec(&ChannelPduHeader {
        length: message.len() as u32,
        flags: ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
    })
    .unwrap();
    chunk.extend_from_slice(&message);
    encode_vec(&X224(McsMessage::SendDataIndication(SendDataIndication {
        initiator_id: USER,
        channel_id: DRDYNVC_ID,
        user_data: Cow::Owned(chunk),
    })))
    .unwrap()
}

fn data(pdus: &[GfxPdu]) -> Vec<u8> {
    frame(&DrdynvcServerPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(
        GFX,
        wrap(pdus).0,
    ))))
}

/// A P frame: `blocks` macroblocks changed (a cursor, a typed character).
fn p_frame(encoder: &mut Encoder, id: u32, blocks: &[(u32, u32)]) -> Vec<u8> {
    let h264 = encoder.p_frame(&|x: u32, y: u32| ((x ^ y) as u8 | 1, 128, 128), blocks);
    data(&[
        start(id),
        GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id: 1,
            codec_id: Codec1Type::Avc420,
            pixel_format: PixelFormat::XRgb,
            destination_rectangle: rect(0, 0, WIDTH, HEIGHT),
            bitmap_data: encode_avc420_bitmap_stream(
                &[Avc420Region::full_frame(WIDTH, HEIGHT, 22)],
                &h264,
            ),
        }),
        end(id),
    ])
}

/// Reads one complete graphics message from the browser side.
async fn read_message(stream: &mut DuplexStream, buf: &mut Vec<u8>, chunk: &mut [u8]) {
    loop {
        while let Ok(Decoded::Frame(f, used)) = decode_stream(buf, Direction::ToBrowser) {
            let last = !f.header.flags.more();
            buf.drain(..used);
            if last {
                return;
            }
        }
        let n = stream.read(chunk).await.unwrap();
        assert!(n > 0, "stream closed");
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Through the agent: demultiplexer, pipeline and bridge; with the
/// recording when `recorded`.
async fn through(frames: &[Vec<u8>], recorded: bool) -> Vec<Duration> {
    let (agent, mut browser) = tokio::io::duplex(1 << 20);
    let (reader, writer) = tokio::io::split(agent);
    let mut bridge = Bridge::new(reader, writer);
    let mut out = Vec::new();
    let hello = ostena_frame::Outgoing::new(
        &Payload::Hello {
            versions: SUPPORTED_VERSIONS,
            capabilities: DecoderCapabilities::AVC420.bits(),
        },
        Direction::ToGateway,
        0,
        ostena_frame::header::Flags::NONE,
    )
    .unwrap();
    ostena_frame::Sender::new(Direction::ToGateway)
        .encode(&hello, &mut out)
        .unwrap();
    browser.write_all(&out).await.unwrap();
    let negotiated = bridge.negotiate().await.unwrap();
    let mut buf = Vec::new();
    // HelloAck.
    let mut chunk = [0u8; 64];
    let n = browser.read(&mut chunk).await.unwrap();
    buf.extend_from_slice(&chunk[..n]);
    buf.drain(..n);

    let mut egfx = Egfx::new(negotiated.decoder, false);
    let mut recording = None;
    if recorded {
        let (handle, observer, feed) = Recording::start(RecordingOptions {
            session: [1; 16],
            started_ms: 1_764_000_000_000,
            width: WIDTH,
            height: HEIGHT,
            budget: BUDGET,
            freeze: FREEZE,
        });
        egfx.set_observer(observer);
        let (to_pump, mut pump) = mpsc::channel::<Vec<u8>>(2);
        tokio::spawn(feed.forward(to_pump));
        let drained = tokio::spawn(async move {
            let mut bytes = 0usize;
            while let Some(piece) = pump.recv().await {
                bytes += piece.len();
            }
            bytes
        });
        recording = Some((handle, drained));
    }
    let pipeline =
        GraphicsPipeline::with_channels(USER, StaticChannels::with(&[(DRDYNVC, DRDYNVC_ID)]), egfx)
            .unwrap();
    let mut demux = Demux::new(IO, None, USER).with_graphics(pipeline);
    let (relay_tx, relayed) = mpsc::channel(4);
    let (inputs, _inputs_rx) = mpsc::channel(4);
    let (acks, _acks_rx) = mpsc::channel(4);
    let bridged = tokio::spawn(bridge.run(
        BridgeLink {
            inputs,
            relayed,
            acks,
            clipboard: None,
        },
        WIDTH,
        HEIGHT,
    ));
    let mut samples = Vec::with_capacity(frames.len());
    let mut rx = vec![0u8; 1 << 16];
    for f in frames {
        let started = Instant::now();
        demux.feed(f).unwrap();
        for relayed in demux.take_relayed() {
            relay_tx.send(relayed).await.unwrap();
            read_message(&mut browser, &mut buf, &mut rx).await;
        }
        samples.push(started.elapsed());
        // The pump runs between the frames, as on the agent.
        tokio::task::yield_now().await;
    }
    drop(relay_tx);
    let ended = bridged.await.unwrap();
    ended.result.unwrap();
    if let Some((handle, drained)) = recording {
        handle.finish(ostena_recorder::EndReason::Closed);
        let counters = handle.counters();
        drop(handle);
        drop(demux);
        let bytes = drained.await.unwrap();
        println!(
            "  recording: {bytes} bytes, {} PDUs ({} H.264 on the video track), queue peak {} bytes",
            counters.pdus, counters.spliced, counters.peak_queued
        );
    }
    samples
}

/// Straight: the same bytes through the same stream, read back.
async fn direct(frames: &[Vec<u8>]) -> Vec<Duration> {
    let (mut a, mut b) = tokio::io::duplex(1 << 20);
    let mut samples = Vec::with_capacity(frames.len());
    let mut chunk = vec![0u8; 1 << 16];
    for f in frames {
        let started = Instant::now();
        a.write_all(f).await.unwrap();
        let mut got = 0;
        while got < f.len() {
            got += b.read(&mut chunk).await.unwrap();
        }
        samples.push(started.elapsed());
    }
    samples
}

fn record(
    case: &str,
    samples: usize,
    direct: [Duration; 2],
    through: [Duration; 2],
    recorded: [Duration; 3],
) {
    use std::io::Write as _;
    let Some(path) = std::env::var_os("OSTENA_BENCH_OUT") else {
        return;
    };
    let line = format!(
        "{{\"bench\":\"rdp-graphics\",\"case\":\"{case}\",\"samples\":{samples},\
         \"direct_p50_us\":{},\"direct_p99_us\":{},\"through_p50_us\":{},\"through_p99_us\":{},\
         \"recorded_p50_us\":{},\"recorded_p99_us\":{},\"recorded_total_us\":{}}}\n",
        direct[0].as_micros(),
        direct[1].as_micros(),
        through[0].as_micros(),
        through[1].as_micros(),
        recorded[0].as_micros(),
        recorded[1].as_micros(),
        recorded[2].as_micros(),
    );
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(line.as_bytes()))
        .expect("OSTENA_BENCH_OUT");
}

async fn case(name: &str, frames: Vec<Vec<u8>>) {
    let measured = |mut s: Vec<Duration>| {
        let mut s = s.split_off(WARM_UP.min(s.len()));
        let total = s.iter().sum::<Duration>();
        s.sort_unstable();
        [percentile(&s, 500), percentile(&s, 990), total]
    };
    let d = measured(direct(&frames).await);
    let t = measured(through(&frames, false).await);
    let r = measured(through(&frames, true).await);
    let added = t[1].saturating_sub(d[1]);
    println!(
        "{name}: {} frames of {} bytes; direct p50 {:?} p99 {:?}; through the agent p50 {:?} p99 {:?}; added p99 {:?} (target ≤ 10 ms)",
        frames.len(),
        frames[frames.len() - 1].len(),
        d[0],
        d[1],
        t[0],
        t[1],
        added,
    );
    println!(
        "{name}: with the recording p50 {:?} p99 {:?}; recording on the critical path p50 {:?} p99 {:?}; CPU {:?} for {:?} without (+{:.1} %)",
        r[0],
        r[1],
        r[0].saturating_sub(t[0]),
        r[1].saturating_sub(t[1]),
        r[2],
        t[2],
        (r[2].as_secs_f64() / t[2].as_secs_f64() - 1.0) * 100.0,
    );
    record(
        name,
        frames.len() - WARM_UP.min(frames.len()),
        [d[0], d[1]],
        [t[0], t[1]],
        r,
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let set = CapabilitySet::V8_1 {
        flags: CapabilitiesV81Flags::SMALL_CACHE | CapabilitiesV81Flags::AVC420_ENABLED,
    };
    let mut encoder = Encoder::new(u32::from(WIDTH), u32::from(HEIGHT));
    let opening = vec![
        frame(&DrdynvcServerPdu::Capabilities(
            CapabilitiesRequestPdu::new(CapsVersion::V2, Some([0; 4])),
        )),
        frame(&DrdynvcServerPdu::Create(CreateRequestPdu::new(
            GFX,
            CHANNEL.into(),
        ))),
        data(&[confirm(&set), create(1, WIDTH, HEIGHT)]),
    ];
    let mut small = opening.clone();
    for i in 0..FRAMES {
        let x = (i % 80) as u32;
        small.push(p_frame(&mut encoder, i as u32 + 1, &[(x, 10), (x, 11)]));
    }
    // The opening PDUs are part of the warm-up.
    case("p_frame_2_macroblocks", small).await;
    let mut large = opening;
    for i in 0..FRAMES / 4 {
        let blocks: Vec<(u32, u32)> = (0..80).map(|x| (x, (i % 45) as u32)).collect();
        large.push(p_frame(&mut encoder, i as u32 + 1, &blocks));
    }
    case("p_frame_one_row", large).await;
}
