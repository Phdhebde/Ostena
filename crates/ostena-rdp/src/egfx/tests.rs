//! Tests of the passthrough.

use std::sync::{Arc, Mutex};

use ironrdp_core::encode_vec;
use ironrdp_egfx::pdu::{
    Avc420Region, CacheToSurfacePdu, CapabilitiesConfirmPdu, Color, CreateSurfacePdu,
    DeleteSurfacePdu, EndFramePdu, PixelFormat, ResetGraphicsPdu, SolidFillPdu, StartFramePdu,
    SurfaceToCachePdu, SurfaceToSurfacePdu, Timestamp, WireToSurface1Pdu,
    encode_avc420_bitmap_stream,
};
use ironrdp_graphics::zgfx::{Compressor, wrap_compressed};

use super::*;
use crate::testing::h264::Encoder;

fn wrap(pdus: &[GfxPdu]) -> (Vec<u8>, Vec<u8>) {
    let mut raw = Vec::new();
    for p in pdus {
        raw.extend_from_slice(&encode_vec(p).unwrap());
    }
    let mut message = vec![0xE0, 0x04];
    message.extend_from_slice(&raw);
    (message, raw)
}

fn confirm(set: &CapabilitySet) -> GfxPdu {
    GfxPdu::CapabilitiesConfirm(CapabilitiesConfirmPdu::from_typed(set))
}

fn rect(left: u16, top: u16, right: u16, bottom: u16) -> ExclusiveRectangle {
    ExclusiveRectangle {
        left,
        top,
        right,
        bottom,
    }
}

fn create(id: u16, width: u16, height: u16) -> GfxPdu {
    GfxPdu::CreateSurface(CreateSurfacePdu {
        surface_id: id,
        width,
        height,
        pixel_format: PixelFormat::XRgb,
    })
}

fn start(frame_id: u32) -> GfxPdu {
    GfxPdu::StartFrame(StartFramePdu {
        timestamp: Timestamp {
            milliseconds: 0,
            seconds: 0,
            minutes: 0,
            hours: 0,
        },
        frame_id,
    })
}

fn avc420_wire(surface: u16, w: u16, h: u16) -> GfxPdu {
    let mut enc = Encoder::new(u32::from(w), u32::from(h));
    let h264 = enc.idr(&|x: u32, y: u32| (((x + y) % 200) as u8 + 20, 100, 150));
    GfxPdu::WireToSurface1(WireToSurface1Pdu {
        surface_id: surface,
        codec_id: Codec1Type::Avc420,
        pixel_format: PixelFormat::XRgb,
        destination_rectangle: rect(0, 0, w, h),
        bitmap_data: encode_avc420_bitmap_stream(&[Avc420Region::full_frame(w, h, 22)], &h264),
    })
}

/// A pipeline confirmed with `set`, a surface 1 of 64 × 64.
fn ready(decoder: DecoderCapabilities, avc444: bool, set: &CapabilitySet) -> Egfx {
    let mut egfx = Egfx::new(decoder, avc444);
    let (message, _) = wrap(&[confirm(set), create(1, 64, 64)]);
    egfx.process(&message).unwrap();
    egfx
}

fn avc420_browser() -> DecoderCapabilities {
    DecoderCapabilities::AVC420.union(DecoderCapabilities::TILES)
}

fn v81() -> CapabilitySet {
    CapabilitySet::V8_1 {
        flags: CapabilitiesV81Flags::SMALL_CACHE | CapabilitiesV81Flags::AVC420_ENABLED,
    }
}

#[test]
fn capability_sets_follow_the_browser() {
    let versions =
        |e: &Egfx| -> Vec<u32> { e.capability_sets().iter().map(|s| s.version().0).collect() };
    let all = DecoderCapabilities::AVC420
        .union(DecoderCapabilities::AVC444)
        .union(DecoderCapabilities::TILES);
    // AVC444 needs both the browser and the inventory.
    assert_eq!(versions(&Egfx::new(all, true)).len(), 8);
    assert_eq!(
        versions(&Egfx::new(all, false)),
        [0x8_0105, 0x8_0004],
        "a browser without AVC444 admitted is offered 8.1 only"
    );
    assert_eq!(
        versions(&Egfx::new(avc420_browser(), true)),
        [0x8_0105, 0x8_0004]
    );
    let tiles = Egfx::new(DecoderCapabilities::TILES, false);
    assert!(tiles.capability_sets().iter().all(|s| match s {
        CapabilitySet::V10_7 { flags } => flags.contains(CapabilitiesV107Flags::AVC_DISABLED),
        CapabilitySet::V10 { flags } | CapabilitySet::V10_2 { flags } =>
            flags.contains(CapabilitiesV10Flags::AVC_DISABLED),
        CapabilitySet::V10_3 { flags } => flags.contains(CapabilitiesV103Flags::AVC_DISABLED),
        CapabilitySet::V10_4 { flags }
        | CapabilitySet::V10_5 { flags }
        | CapabilitySet::V10_6 { flags } => flags.contains(CapabilitiesV104Flags::AVC_DISABLED),
        CapabilitySet::V8 { .. } => true,
        _ => false,
    }));
    // The advertisement decodes back.
    let pdu: GfxPdu = ironrdp_core::decode(&tiles.advertise().unwrap()).unwrap();
    assert!(matches!(pdu, GfxPdu::CapabilitiesAdvertise(_)));
}

#[derive(Default)]
struct Seen {
    created: Vec<(u16, u16, u16)>,
    samples: Vec<(u16, Option<u32>, AvcCodec, usize)>,
    ended: Vec<u32>,
    pdus: usize,
}

struct Recorder(Arc<Mutex<Seen>>);

impl GraphicsObserver for Recorder {
    fn surface_created(&mut self, surface: u16, width: u16, height: u16) {
        self.0
            .lock()
            .unwrap()
            .created
            .push((surface, width, height));
    }
    fn h264(&mut self, sample: &H264Sample<'_>) {
        self.0.lock().unwrap().samples.push((
            sample.surface,
            sample.frame,
            sample.codec,
            sample.main.len(),
        ));
    }
    fn frame_ended(&mut self, frame: u32) {
        self.0.lock().unwrap().ended.push(frame);
    }
    fn pdu(&mut self, _pdu: &[u8]) -> bool {
        self.0.lock().unwrap().pdus += 1;
        true
    }
}

/// A frame of AVC420 goes through unchanged, the observer sees it typed.
#[test]
fn an_avc420_frame_is_relayed_as_it_is() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let mut egfx = Egfx::new(avc420_browser(), false);
    egfx.set_observer(Box::new(Recorder(seen.clone())));
    let pdus = [
        confirm(&v81()),
        GfxPdu::ResetGraphics(ResetGraphicsPdu {
            width: 64,
            height: 64,
            monitors: Vec::new(),
        }),
        create(1, 64, 64),
        start(7),
        avc420_wire(1, 64, 64),
        GfxPdu::EndFrame(EndFramePdu { frame_id: 7 }),
    ];
    let (message, raw) = wrap(&pdus);
    let out = egfx.process(&message).unwrap();
    assert_eq!(out.relay, raw);
    assert_eq!(out.end_frames, [7]);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.created, [(1, 64, 64)]);
    assert_eq!(seen.samples.len(), 1);
    assert_eq!(seen.samples[0].0, 1);
    assert_eq!(seen.samples[0].1, Some(7));
    assert_eq!(seen.samples[0].2, AvcCodec::Avc420);
    assert!(seen.samples[0].3 > 16 * 384);
    assert_eq!(seen.ended, [7]);
    assert_eq!(seen.pdus, pdus.len());
    assert_eq!(
        egfx.counters(),
        EgfxCounters {
            pdus: 6,
            frames: 1,
            h264: 1,
            acks: 0
        }
    );
    // The browser acknowledges; the agent re-encodes.
    let ack = egfx
        .acknowledge(&GraphicsAck::Frame {
            frame_id: 7,
            queue_depth: 0,
            total_decoded: 1,
        })
        .unwrap();
    let decoded: GfxPdu = ironrdp_core::decode(&ack).unwrap();
    assert!(matches!(decoded, GfxPdu::FrameAcknowledge(a) if a.frame_id == 7));
}

#[test]
fn compressed_messages_are_decompressed() {
    let mut egfx = Egfx::new(avc420_browser(), false);
    let (_, raw) = wrap(&[confirm(&v81()), create(1, 64, 64), avc420_wire(1, 64, 64)]);
    let mut c = Compressor::new();
    let message = wrap_compressed(&c.compress(&raw).unwrap());
    assert!(message.len() < raw.len());
    assert_eq!(egfx.process(&message).unwrap().relay, raw);
}

fn refused_by(egfx: &mut Egfx, pdus: &[GfxPdu]) -> String {
    match egfx.process(&wrap(pdus).0) {
        Err(RdpError::Graphics(m)) => m,
        other => panic!("refusal expected, got {other:?}"),
    }
}

#[test]
fn pdus_out_of_bounds_are_refused() {
    let fresh = || ready(avc420_browser(), false, &v81());
    // Before the confirmation.
    let mut e = Egfx::new(avc420_browser(), false);
    refused_by(&mut e, &[create(1, 64, 64)]);
    // A set that was not announced.
    let mut e = Egfx::new(avc420_browser(), false);
    refused_by(
        &mut e,
        &[confirm(&CapabilitySet::V10_7 {
            flags: CapabilitiesV107Flags::empty(),
        })],
    );
    // Unknown surface, rectangle out of the surface.
    refused_by(&mut fresh(), &[avc420_wire(2, 64, 64)]);
    let mut wire = avc420_wire(1, 64, 64);
    if let GfxPdu::WireToSurface1(w) = &mut wire {
        w.destination_rectangle = rect(0, 0, 65, 64);
    }
    refused_by(&mut fresh(), &[wire]);
    // A region of the AVC stream out of the surface.
    let mut wire = avc420_wire(1, 64, 64);
    if let GfxPdu::WireToSurface1(w) = &mut wire {
        w.bitmap_data =
            encode_avc420_bitmap_stream(&[Avc420Region::full_frame(80, 64, 22)], &[0, 0, 0, 1]);
    }
    refused_by(&mut fresh(), &[wire]);
    // AVC444 never negotiated with 8.1.
    let mut wire = avc420_wire(1, 64, 64);
    if let GfxPdu::WireToSurface1(w) = &mut wire {
        w.codec_id = Codec1Type::Avc444;
    }
    refused_by(&mut fresh(), &[wire]);
    // AVC420 refused to a browser of tiles only.
    let mut tiles = ready(
        DecoderCapabilities::TILES,
        false,
        &CapabilitySet::V8 {
            flags: CapabilitiesV8Flags::SMALL_CACHE,
        },
    );
    refused_by(&mut tiles, &[avc420_wire(1, 64, 64)]);
    // Surfaces: duplicate, too large, too many, deleted twice.
    refused_by(&mut fresh(), &[create(1, 8, 8)]);
    refused_by(&mut fresh(), &[create(2, MAX_SIDE + 1, 8)]);
    let many: Vec<GfxPdu> = (2..=17).map(|i| create(i, 8, 8)).collect();
    refused_by(&mut fresh(), &many);
    let delete = GfxPdu::DeleteSurface(DeleteSurfacePdu { surface_id: 1 });
    refused_by(&mut fresh(), &[delete.clone(), delete]);
    // Fills and copies outside.
    refused_by(
        &mut fresh(),
        &[GfxPdu::SolidFill(SolidFillPdu {
            surface_id: 1,
            fill_pixel: Color {
                b: 0,
                g: 0,
                r: 0,
                xa: 0,
            },
            rectangles: vec![rect(10, 10, 10, 20)],
        })],
    );
    refused_by(
        &mut fresh(),
        &[GfxPdu::SurfaceToSurface(SurfaceToSurfacePdu {
            source_surface_id: 1,
            destination_surface_id: 1,
            source_rectangle: rect(0, 0, 32, 32),
            destination_points: vec![Point { x: 40, y: 0 }],
        })],
    );
    // Cache: slot 0, slot past the end, empty slot, copy outside.
    let to_cache = |slot| {
        GfxPdu::SurfaceToCache(SurfaceToCachePdu {
            surface_id: 1,
            cache_key: 1,
            cache_slot: slot,
            source_rectangle: rect(0, 0, 32, 32),
        })
    };
    let from_cache = |slot, x| {
        GfxPdu::CacheToSurface(CacheToSurfacePdu {
            cache_slot: slot,
            surface_id: 1,
            destination_points: vec![Point { x, y: 0 }],
        })
    };
    refused_by(&mut fresh(), &[to_cache(0)]);
    refused_by(&mut fresh(), &[to_cache(CACHE_SLOTS + 1)]);
    refused_by(&mut fresh(), &[from_cache(5, 0)]);
    refused_by(&mut fresh(), &[to_cache(5), from_cache(5, 33)]);
    fresh()
        .process(&wrap(&[to_cache(5), from_cache(5, 32)]).0)
        .unwrap();
    // Frames: end without start, nested start.
    refused_by(
        &mut fresh(),
        &[GfxPdu::EndFrame(EndFramePdu { frame_id: 1 })],
    );
    refused_by(&mut fresh(), &[start(1), start(2)]);
    // A PDU only a client sends.
    refused_by(
        &mut fresh(),
        &[GfxPdu::FrameAcknowledge(FrameAcknowledgePdu {
            queue_depth: QueueDepth::from_u32(0),
            frame_id: 1,
            total_frames_decoded: 1,
        })],
    );
}

#[test]
fn malformed_messages_are_refused() {
    let mut e = ready(avc420_browser(), false, &v81());
    let (mut message, _) = wrap(&[create(2, 8, 8)]);
    // A length that runs past the message, then one too short.
    message[2 + 4] = 0xff;
    assert!(e.process(&message).is_err());
    let mut e = ready(avc420_browser(), false, &v81());
    let (mut message, _) = wrap(&[create(2, 8, 8)]);
    message[2 + 4] = 4;
    assert!(e.process(&message).is_err());
    // Bytes after the fixed part of a PDU, covered by its length.
    let mut e = ready(avc420_browser(), false, &v81());
    let (mut message, _) = wrap(&[create(2, 8, 8)]);
    message[2 + 4] += 1;
    message.push(0);
    assert!(e.process(&message).is_err());
    // An acknowledgement before the confirmation.
    let mut e = Egfx::new(avc420_browser(), false);
    assert!(
        e.acknowledge(&GraphicsAck::Frame {
            frame_id: 1,
            queue_depth: 0,
            total_decoded: 0
        })
        .is_err()
    );
}

#[test]
fn fuzz_entry_never_panics_on_samples() {
    let (message, _) = wrap(&[confirm(&v81()), create(1, 64, 64), avc420_wire(1, 64, 64)]);
    let mut input = vec![0b011];
    input.extend_from_slice(&u16::try_from(message.len()).unwrap().to_le_bytes());
    input.extend_from_slice(&message);
    fuzz_messages(&input);
    for cut in 0..input.len().min(200) {
        fuzz_messages(&input[..cut]);
    }
}
