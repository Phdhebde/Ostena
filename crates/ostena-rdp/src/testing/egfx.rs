//! Graphics pipeline PDUs as a target sends them (tests, benches).

use ironrdp_core::encode_vec;
use ironrdp_egfx::pdu::{
    Avc420Region, CapabilitiesConfirmPdu, CapabilitySet, Codec1Type, CreateSurfacePdu, GfxPdu,
    PixelFormat, StartFramePdu, Timestamp, WireToSurface1Pdu, encode_avc420_bitmap_stream,
};
use ironrdp_pdu::geometry::ExclusiveRectangle;

use crate::testing::h264::Encoder;

/// An end of frame.
pub fn end(frame_id: u32) -> GfxPdu {
    GfxPdu::EndFrame(ironrdp_egfx::pdu::EndFramePdu { frame_id })
}

/// A message of the graphics channel, uncompressed (`0xE0`, RDP8), and the
/// PDUs it carries.
pub fn wrap(pdus: &[GfxPdu]) -> (Vec<u8>, Vec<u8>) {
    let mut raw = Vec::new();
    for p in pdus {
        raw.extend_from_slice(&encode_vec(p).unwrap());
    }
    let mut message = vec![0xE0, 0x04];
    message.extend_from_slice(&raw);
    (message, raw)
}

/// The confirmation of `set`.
pub fn confirm(set: &CapabilitySet) -> GfxPdu {
    GfxPdu::CapabilitiesConfirm(CapabilitiesConfirmPdu::from_typed(set))
}

/// An exclusive rectangle.
pub fn rect(left: u16, top: u16, right: u16, bottom: u16) -> ExclusiveRectangle {
    ExclusiveRectangle {
        left,
        top,
        right,
        bottom,
    }
}

/// Creation of surface `id`.
pub fn create(id: u16, width: u16, height: u16) -> GfxPdu {
    GfxPdu::CreateSurface(CreateSurfacePdu {
        surface_id: id,
        width,
        height,
        pixel_format: PixelFormat::XRgb,
    })
}

/// Start of frame `frame_id`.
pub fn start(frame_id: u32) -> GfxPdu {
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

/// An `AVC420` IDR picture covering surface `surface` of `w` × `h`.
pub fn avc420_wire(surface: u16, w: u16, h: u16) -> GfxPdu {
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
