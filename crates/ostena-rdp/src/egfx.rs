//! The graphics pipeline in passthrough ([MS-RDPEGFX], ADR-0019 section 5):
//! the agent announces the capabilities the browser can decode, then
//! decompresses (ZGFX), validates and relays each PDU of the target as it
//! is; it decodes no image.
//!
//! **Capabilities**, from what the browser announced
//! ([`DecoderCapabilities`]):
//!
//! | Browser | Sets announced | Codecs admitted |
//! |---|---|---|
//! | `AVC420` and `AVC444`, `AVC444` admitted for the target | 10.7 to 10.0 (small cache), 8.1 with `AVC420` | `AVC420`, `AVC444`, `AVC444v2`, tiles |
//! | AVC420 | 8.1 with AVC420 (small cache), 8.0 | AVC420, tiles |
//! | tiles only | 10.7 to 10.0 with `AVC_DISABLED`, 8.0 | tiles |
//!
//! The 10.x sets carry no way to refuse AVC444 while admitting AVC420: a
//! browser without AVC444 is therefore offered 8.1, where the target only
//! sends AVC420.
//!
//! **Validation**, before any relay (protects the browser and the
//! recorder): whole PDUs, each consuming exactly its `RDPGFX_HEADER`
//! length; surfaces known, at most [`MAX_SURFACES`], of at most
//! [`MAX_SIDE`] pixels a side; every rectangle and point inside its surface;
//! cache slots in range; codecs of the confirmed set only; AVC420 and
//! AVC444 bitmap streams well formed ([MS-RDPEGFX] 2.2.4.4 to 2.2.4.6,
//! regions inside the surface); a message of at most [`MAX_MESSAGE`] bytes
//! after decompression; PDUs the client sends are refused from the target.
//! A refusal ends the session (`RDP-E020`).
//!
//! **What the agent handles itself**: the advertisement and the
//! confirmation of the capabilities. The acknowledgements come from the
//! browser, after decoding ([`Egfx::acknowledge`]): the agent never
//! acknowledges on its behalf, so the target paces itself on what the
//! browser absorbs.
//!
//! **Extension point**: a [`GraphicsObserver`] sees every validated PDU and,
//! typed, every H.264 sample (the recording, PR 14).

use std::sync::Arc;

use ironrdp_core::{ReadCursor, decode_cursor, encode_vec};
use ironrdp_egfx::pdu::{
    Avc420BitmapStream, Avc444BitmapStream, CapabilitiesAdvertisePdu, CapabilitiesV8Flags,
    CapabilitiesV10Flags, CapabilitiesV81Flags, CapabilitiesV103Flags, CapabilitiesV104Flags,
    CapabilitiesV107Flags, CapabilitySet, CapabilityVersion, Codec1Type, Encoding,
    FrameAcknowledgePdu, GfxPdu, Point, QoeFrameAcknowledgePdu, QueueDepth,
};
use ironrdp_pdu::geometry::ExclusiveRectangle;
use ostena_frame::{DecoderCapabilities, GraphicsAck};
use ostena_session::Backlog;

use crate::error::RdpError;
use crate::zgfx::Zgfx;

/// Name of the graphics dynamic channel.
pub const CHANNEL: &str = ironrdp_egfx::CHANNEL_NAME;

/// Surfaces at once, at most.
pub const MAX_SURFACES: usize = 16;

/// Largest side of a surface, in pixels.
pub const MAX_SIDE: u16 = 8192;

/// Largest message after decompression (one or more PDUs).
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;

/// Cache slots of a client with the small cache ([MS-RDPEGFX] 2.2.3).
pub const CACHE_SLOTS: u16 = 4096;

/// Regions of an AVC420 bitmap stream, at most.
const MAX_REGIONS: usize = 1024;

/// Header of a graphics PDU.
const HEADER: usize = 8;

/// The H.264 encoding of a sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvcCodec {
    /// `AVC420`: one YUV 4:2:0 stream.
    Avc420,
    /// `AVC444` or `AVC444v2`: a main stream (`LC` 0 or 1) and an auxiliary one
    /// (`LC` 0 or 2).
    Avc444 {
        /// `AVC444v2`.
        v2: bool,
        /// `LC` field: 0 both streams, 1 luma only, 2 chroma only.
        lc: u8,
    },
}

/// An H.264 sample of a surface, as the target sent it (Annex B).
#[derive(Debug, Clone, Copy)]
pub struct H264Sample<'a> {
    /// Surface.
    pub surface: u16,
    /// Frame of the `StartFrame` it belongs to, if any.
    pub frame: Option<u32>,
    /// Encoding.
    pub codec: AvcCodec,
    /// Destination rectangle (exclusive right and bottom).
    pub rect: (u16, u16, u16, u16),
    /// The YUV 4:2:0 stream (AVC420, or the first stream of AVC444).
    pub main: &'a [u8],
    /// The second stream of AVC444 when present.
    pub auxiliary: Option<&'a [u8]>,
    /// Where `main` starts in the PDU given next to
    /// [`GraphicsObserver::pdu`] (the recording stores the stream apart,
    /// ADR-0023).
    pub main_offset: usize,
}

/// What the recording sees of the graphics stream (PR 14): called inline,
/// after the validation and before the relay; an implementation queues and
/// returns at once. `false` from [`GraphicsObserver::pdu`] refuses the
/// relay (fail closed: a PDU the recorder could not take is never shown).
pub trait GraphicsObserver: Send {
    /// What the recording has not handed over yet: the session loop freezes
    /// while it is full. `None`: never.
    fn backlog(&self) -> Option<Arc<Backlog>> {
        None
    }
    /// A surface was created.
    fn surface_created(&mut self, _surface: u16, _width: u16, _height: u16) {}
    /// A surface was deleted.
    fn surface_deleted(&mut self, _surface: u16) {}
    /// An H.264 sample.
    fn h264(&mut self, _sample: &H264Sample<'_>) {}
    /// A frame ended.
    fn frame_ended(&mut self, _frame: u32) {}
    /// Every validated PDU, with its header, in order.
    fn pdu(&mut self, _pdu: &[u8]) -> bool {
        true
    }
    /// A validated bitmap update of a target without graphics pipeline,
    /// as relayed (`false` refuses the relay, as [`Self::pdu`]).
    fn bitmap(&mut self, _update: &[u8]) -> bool {
        true
    }
}

/// Bytes of a `WireToSurface1` PDU before its bitmap data: header, surface,
/// codec, pixel format, rectangle, length ([MS-RDPEGFX] 2.2.2.1).
const WIRE_TO_SURFACE_1_HEAD: usize = HEADER + 17;

/// Offset of `part`, a slice of `data`, in a `WireToSurface1` PDU whose
/// bitmap data is `data`.
fn offset_in_wire(data: &[u8], part: &[u8]) -> usize {
    WIRE_TO_SURFACE_1_HEAD + part.as_ptr().addr().saturating_sub(data.as_ptr().addr())
}

/// What the passthrough counted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EgfxCounters {
    /// PDUs relayed.
    pub pdus: u64,
    /// Frames ended (`EndFrame`).
    pub frames: u64,
    /// H.264 samples.
    pub h264: u64,
    /// Acknowledgements from the browser forwarded.
    pub acks: u64,
}

/// What one message of the target gave.
#[derive(Debug, Default)]
pub struct Processed {
    /// The validated PDUs, decompressed, to relay to the browser (empty
    /// when nothing is to relay).
    pub relay: Vec<u8>,
    /// Frames ended in this message (`EndFrame`): the latency bench dates
    /// their relay.
    pub end_frames: Vec<u32>,
}

#[derive(Debug, Clone, Copy)]
struct Surface {
    id: u16,
    width: u16,
    height: u16,
}

/// The graphics pipeline of one session.
pub struct Egfx {
    decoder: DecoderCapabilities,
    avc444: bool,
    zgfx: Zgfx,
    scratch: Vec<u8>,
    confirmed: Option<CapabilitySet>,
    surfaces: Vec<Surface>,
    /// Size of each cache slot in use (slot 1 is index 0).
    cache: Vec<Option<(u16, u16)>>,
    frame: Option<u32>,
    observer: Option<Box<dyn GraphicsObserver>>,
    counters: EgfxCounters,
    /// The versions a native client advertised: only those are offered to
    /// the target (ADR-0028 section 4); `None` for a browser.
    versions: Option<Vec<CapabilityVersion>>,
}

impl std::fmt::Debug for Egfx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Egfx")
            .field("decoder", &self.decoder)
            .field("avc444", &self.avc444)
            .field("confirmed", &self.confirmed)
            .field("surfaces", &self.surfaces.len())
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

fn refused(m: impl Into<String>) -> RdpError {
    RdpError::Graphics(m.into())
}

fn inside(r: &ExclusiveRectangle, s: Surface) -> bool {
    r.left < r.right && r.top < r.bottom && r.right <= s.width && r.bottom <= s.height
}

fn point_inside(p: &Point, w: u16, h: u16, s: Surface) -> bool {
    u32::from(p.x) + u32::from(w) <= u32::from(s.width)
        && u32::from(p.y) + u32::from(h) <= u32::from(s.height)
}

impl Egfx {
    /// The pipeline for a browser that decodes `decoder`; `avc444` when the
    /// inventory admits AVC444 for the target.
    pub fn new(decoder: DecoderCapabilities, avc444: bool) -> Self {
        Self {
            decoder,
            avc444: avc444
                && decoder.contains(DecoderCapabilities::AVC444)
                && decoder.contains(DecoderCapabilities::AVC420),
            zgfx: Zgfx::new(),
            scratch: Vec::new(),
            confirmed: None,
            surfaces: Vec::new(),
            cache: vec![None; usize::from(CACHE_SLOTS)],
            frame: None,
            observer: None,
            counters: EgfxCounters::default(),
            versions: None,
        }
    }

    /// Offers the target only the sets of `versions`, those a native
    /// client advertised: whatever the target confirms, the client takes.
    pub fn restrict(&mut self, versions: Vec<CapabilityVersion>) {
        self.versions = Some(versions);
    }

    /// Sets the observer of the stream (recording).
    pub fn set_observer(&mut self, observer: Box<dyn GraphicsObserver>) {
        self.observer = Some(observer);
    }

    /// Shows a validated bitmap update to the observer before its relay.
    ///
    /// # Errors
    ///
    /// [`RdpError::Graphics`] if the observer refuses it (fail closed:
    /// the session ends).
    pub fn observe_bitmap(&mut self, update: &[u8]) -> Result<(), RdpError> {
        if let Some(o) = self.observer.as_mut()
            && !o.bitmap(update)
        {
            return Err(refused("mise à jour non remise à l'enregistreur"));
        }
        Ok(())
    }

    /// The backlog of the observer ([`GraphicsObserver::backlog`]).
    pub fn backlog(&self) -> Option<Arc<Backlog>> {
        self.observer.as_ref().and_then(|o| o.backlog())
    }

    /// What was counted.
    pub fn counters(&self) -> EgfxCounters {
        self.counters
    }

    /// The capability set the target confirmed.
    pub fn confirmed(&self) -> Option<&CapabilitySet> {
        self.confirmed.as_ref()
    }

    /// The capability sets announced (table of the module documentation),
    /// restricted to the versions of a native client.
    pub fn capability_sets(&self) -> Vec<CapabilitySet> {
        let mut sets = self.profile_sets();
        if let Some(versions) = &self.versions {
            sets.retain(|s| versions.contains(&s.version()));
        }
        sets
    }

    fn profile_sets(&self) -> Vec<CapabilitySet> {
        let small = CapabilitiesV10Flags::SMALL_CACHE;
        let small104 = CapabilitiesV104Flags::SMALL_CACHE;
        if self.avc444 {
            vec![
                CapabilitySet::V10_7 {
                    flags: CapabilitiesV107Flags::SMALL_CACHE,
                },
                CapabilitySet::V10_6 { flags: small104 },
                CapabilitySet::V10_5 { flags: small104 },
                CapabilitySet::V10_4 { flags: small104 },
                CapabilitySet::V10_3 {
                    flags: CapabilitiesV103Flags::empty(),
                },
                CapabilitySet::V10_2 { flags: small },
                CapabilitySet::V10 { flags: small },
                CapabilitySet::V8_1 {
                    flags: CapabilitiesV81Flags::SMALL_CACHE | CapabilitiesV81Flags::AVC420_ENABLED,
                },
            ]
        } else if self.decoder.contains(DecoderCapabilities::AVC420) {
            vec![
                CapabilitySet::V8_1 {
                    flags: CapabilitiesV81Flags::SMALL_CACHE | CapabilitiesV81Flags::AVC420_ENABLED,
                },
                CapabilitySet::V8 {
                    flags: CapabilitiesV8Flags::SMALL_CACHE,
                },
            ]
        } else {
            let off = CapabilitiesV10Flags::SMALL_CACHE | CapabilitiesV10Flags::AVC_DISABLED;
            let off104 = CapabilitiesV104Flags::SMALL_CACHE | CapabilitiesV104Flags::AVC_DISABLED;
            vec![
                CapabilitySet::V10_7 {
                    flags: CapabilitiesV107Flags::SMALL_CACHE | CapabilitiesV107Flags::AVC_DISABLED,
                },
                CapabilitySet::V10_6 { flags: off104 },
                CapabilitySet::V10_5 { flags: off104 },
                CapabilitySet::V10_4 { flags: off104 },
                CapabilitySet::V10_3 {
                    flags: CapabilitiesV103Flags::AVC_DISABLED,
                },
                CapabilitySet::V10_2 { flags: off },
                CapabilitySet::V10 { flags: off },
                CapabilitySet::V8 {
                    flags: CapabilitiesV8Flags::SMALL_CACHE,
                },
            ]
        }
    }

    /// The `CapabilitiesAdvertise` PDU, sent when the channel opens.
    ///
    /// # Errors
    ///
    /// Never in practice (encoding of fixed values).
    pub fn advertise(&self) -> Result<Vec<u8>, RdpError> {
        let pdu = GfxPdu::CapabilitiesAdvertise(CapabilitiesAdvertisePdu::from_typed(
            &self.capability_sets(),
        ));
        encode_vec(&pdu).map_err(|e| refused(format!("annonce des capacités : {e}")))
    }

    /// Whether H.264 4:2:0 is admitted by the confirmed set.
    fn avc420_admitted(&self) -> bool {
        if !self.decoder.contains(DecoderCapabilities::AVC420) {
            return false;
        }
        match &self.confirmed {
            Some(CapabilitySet::V8_1 { flags }) => {
                flags.contains(CapabilitiesV81Flags::AVC420_ENABLED)
            }
            Some(CapabilitySet::V10 { flags } | CapabilitySet::V10_2 { flags }) => {
                !flags.contains(CapabilitiesV10Flags::AVC_DISABLED)
            }
            Some(CapabilitySet::V10_3 { flags }) => {
                !flags.contains(CapabilitiesV103Flags::AVC_DISABLED)
            }
            Some(
                CapabilitySet::V10_4 { flags }
                | CapabilitySet::V10_5 { flags }
                | CapabilitySet::V10_6 { flags }
                | CapabilitySet::V10_6Err { flags },
            ) => !flags.contains(CapabilitiesV104Flags::AVC_DISABLED),
            Some(CapabilitySet::V10_7 { flags }) => {
                !flags.contains(CapabilitiesV107Flags::AVC_DISABLED)
            }
            _ => false,
        }
    }

    fn avc444_admitted(&self) -> bool {
        self.avc444
            && self.avc420_admitted()
            && !matches!(
                self.confirmed,
                Some(CapabilitySet::V8_1 { .. } | CapabilitySet::V8 { .. })
            )
    }

    fn surface(&self, id: u16) -> Result<Surface, RdpError> {
        self.surfaces
            .iter()
            .find(|s| s.id == id)
            .copied()
            .ok_or_else(|| refused(format!("surface {id} inconnue")))
    }

    fn slot(slot: u16) -> Result<usize, RdpError> {
        if slot == 0 || slot > CACHE_SLOTS {
            return Err(refused(format!("emplacement de cache {slot} hors bornes")));
        }
        Ok(usize::from(slot - 1))
    }

    /// Handles one message of the graphics channel: decompression, then
    /// each PDU validated; the PDUs to relay come back concatenated.
    ///
    /// # Errors
    ///
    /// [`RdpError::Graphics`]: the session ends.
    pub fn process(&mut self, message: &[u8]) -> Result<Processed, RdpError> {
        let mut data = std::mem::take(&mut self.scratch);
        let result = self
            .zgfx
            .decompress(message, MAX_MESSAGE, &mut data)
            .map_err(|e| refused(e.to_string()))
            .and_then(|()| self.validate_all(&data));
        self.scratch = data;
        result
    }

    fn validate_all(&mut self, data: &[u8]) -> Result<Processed, RdpError> {
        let mut out = Processed::default();
        let mut rest = data;
        while !rest.is_empty() {
            let len = rest
                .get(4..8)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .ok_or_else(|| refused("en-tête de PDU tronqué"))?;
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            if len < HEADER || len > rest.len() {
                return Err(refused("longueur de PDU hors bornes"));
            }
            let (pdu_bytes, tail) = rest.split_at(len);
            rest = tail;
            if pdu_bytes[2..4] != [0, 0] {
                return Err(refused("drapeaux d'en-tête non nuls"));
            }
            let mut cursor = ReadCursor::new(pdu_bytes);
            let pdu: GfxPdu =
                decode_cursor(&mut cursor).map_err(|e| refused(format!("PDU invalide : {e}")))?;
            if !cursor.is_empty() {
                return Err(refused("octets en trop dans la PDU"));
            }
            if self.validate(&pdu)? {
                if let Some(o) = self.observer.as_mut()
                    && !o.pdu(pdu_bytes)
                {
                    return Err(refused("PDU non remise à l'enregistreur"));
                }
                out.relay.extend_from_slice(pdu_bytes);
                self.counters.pdus += 1;
            }
            if let GfxPdu::EndFrame(end) = &pdu {
                out.end_frames.push(end.frame_id);
            }
        }
        Ok(out)
    }

    /// Validates one PDU and updates the state; `true` to relay it.
    #[expect(clippy::too_many_lines, reason = "one arm per PDU type")]
    fn validate(&mut self, pdu: &GfxPdu) -> Result<bool, RdpError> {
        if self.confirmed.is_none() && !matches!(pdu, GfxPdu::CapabilitiesConfirm(_)) {
            return Err(refused("PDU graphique avant la confirmation des capacités"));
        }
        match pdu {
            GfxPdu::CapabilitiesConfirm(confirm) => {
                let set = confirm
                    .0
                    .parsed()
                    .ok()
                    .flatten()
                    .ok_or_else(|| refused("jeu de capacités confirmé inconnu"))?;
                if !self
                    .capability_sets()
                    .iter()
                    .any(|s| s.version() == set.version())
                {
                    return Err(refused("version de capacités non annoncée"));
                }
                if self.confirmed.replace(set).is_some() {
                    return Err(refused("capacités confirmées deux fois"));
                }
            }
            GfxPdu::ResetGraphics(reset) => {
                let side = u32::from(MAX_SIDE);
                if reset.width == 0
                    || reset.height == 0
                    || reset.width > side
                    || reset.height > side
                {
                    return Err(refused("taille de l'écran hors bornes"));
                }
            }
            GfxPdu::CreateSurface(create) => {
                if self.surfaces.iter().any(|s| s.id == create.surface_id) {
                    return Err(refused("surface déjà créée"));
                }
                if self.surfaces.len() >= MAX_SURFACES {
                    return Err(refused("trop de surfaces"));
                }
                if !(1..=MAX_SIDE).contains(&create.width)
                    || !(1..=MAX_SIDE).contains(&create.height)
                {
                    return Err(refused("taille de surface hors bornes"));
                }
                self.surfaces.push(Surface {
                    id: create.surface_id,
                    width: create.width,
                    height: create.height,
                });
                if let Some(o) = self.observer.as_mut() {
                    o.surface_created(create.surface_id, create.width, create.height);
                }
            }
            GfxPdu::DeleteSurface(delete) => {
                self.surface(delete.surface_id)?;
                self.surfaces.retain(|s| s.id != delete.surface_id);
                if let Some(o) = self.observer.as_mut() {
                    o.surface_deleted(delete.surface_id);
                }
            }
            GfxPdu::StartFrame(start) => {
                if self.frame.replace(start.frame_id).is_some() {
                    return Err(refused("trame ouverte avant la fin de la précédente"));
                }
            }
            GfxPdu::EndFrame(end) => {
                if self.frame.take() != Some(end.frame_id) {
                    return Err(refused("fin d'une trame non ouverte"));
                }
                self.counters.frames += 1;
                if let Some(o) = self.observer.as_mut() {
                    o.frame_ended(end.frame_id);
                }
            }
            GfxPdu::WireToSurface1(wire) => {
                let surface = self.surface(wire.surface_id)?;
                let r = &wire.destination_rectangle;
                if !inside(r, surface) {
                    return Err(refused("rectangle hors de la surface"));
                }
                let rect = (r.left, r.top, r.right, r.bottom);
                match wire.codec_id {
                    Codec1Type::Avc420 => {
                        if !self.avc420_admitted() {
                            return Err(refused("AVC420 non négocié"));
                        }
                        let main = avc420(&wire.bitmap_data, surface)?;
                        let at = offset_in_wire(&wire.bitmap_data, main);
                        self.sample(wire.surface_id, AvcCodec::Avc420, rect, (main, at), None);
                    }
                    Codec1Type::Avc444 | Codec1Type::Avc444v2 => {
                        if !self.avc444_admitted() {
                            return Err(refused("AVC444 non négocié"));
                        }
                        let (lc, main, auxiliary) = avc444(&wire.bitmap_data, surface)?;
                        let codec = AvcCodec::Avc444 {
                            v2: wire.codec_id == Codec1Type::Avc444v2,
                            lc,
                        };
                        let at = offset_in_wire(&wire.bitmap_data, main);
                        self.sample(wire.surface_id, codec, rect, (main, at), auxiliary);
                    }
                    Codec1Type::Uncompressed
                    | Codec1Type::RemoteFx
                    | Codec1Type::ClearCodec
                    | Codec1Type::Planar
                    | Codec1Type::Alpha => {
                        if wire.bitmap_data.is_empty() {
                            return Err(refused("données d'image vides"));
                        }
                    }
                }
            }
            GfxPdu::WireToSurface2(wire) => {
                self.surface(wire.surface_id)?;
            }
            GfxPdu::DeleteEncodingContext(delete) => {
                self.surface(delete.surface_id)?;
            }
            GfxPdu::SolidFill(fill) => {
                let surface = self.surface(fill.surface_id)?;
                if !fill.rectangles.iter().all(|r| inside(r, surface)) {
                    return Err(refused("remplissage hors de la surface"));
                }
            }
            GfxPdu::SurfaceToSurface(copy) => {
                let source = self.surface(copy.source_surface_id)?;
                let destination = self.surface(copy.destination_surface_id)?;
                let r = &copy.source_rectangle;
                if !inside(r, source) {
                    return Err(refused("copie depuis l'extérieur de la surface"));
                }
                let (w, h) = (r.right - r.left, r.bottom - r.top);
                if !copy
                    .destination_points
                    .iter()
                    .all(|p| point_inside(p, w, h, destination))
                {
                    return Err(refused("copie vers l'extérieur de la surface"));
                }
            }
            GfxPdu::SurfaceToCache(to_cache) => {
                let surface = self.surface(to_cache.surface_id)?;
                let r = &to_cache.source_rectangle;
                if !inside(r, surface) {
                    return Err(refused("mise en cache hors de la surface"));
                }
                let slot = Self::slot(to_cache.cache_slot)?;
                self.cache[slot] = Some((r.right - r.left, r.bottom - r.top));
            }
            GfxPdu::CacheToSurface(from_cache) => {
                let surface = self.surface(from_cache.surface_id)?;
                let slot = Self::slot(from_cache.cache_slot)?;
                let (w, h) =
                    self.cache[slot].ok_or_else(|| refused("emplacement de cache vide"))?;
                if !from_cache
                    .destination_points
                    .iter()
                    .all(|p| point_inside(p, w, h, surface))
                {
                    return Err(refused("copie du cache hors de la surface"));
                }
            }
            GfxPdu::EvictCacheEntry(evict) => {
                let slot = Self::slot(evict.cache_slot)?;
                self.cache[slot] = None;
            }
            GfxPdu::MapSurfaceToOutput(map) => {
                self.surface(map.surface_id)?;
            }
            GfxPdu::MapSurfaceToScaledOutput(map) => {
                self.surface(map.surface_id)?;
            }
            GfxPdu::MapSurfaceToWindow(map) => {
                self.surface(map.surface_id)?;
            }
            GfxPdu::MapSurfaceToScaledWindow(map) => {
                self.surface(map.surface_id)?;
            }
            GfxPdu::CapabilitiesAdvertise(_)
            | GfxPdu::FrameAcknowledge(_)
            | GfxPdu::QoeFrameAcknowledge(_)
            | GfxPdu::CacheImportOffer(_)
            | GfxPdu::CacheImportReply(_) => {
                return Err(refused("PDU de client ou réponse non demandée"));
            }
            _ => return Err(refused("PDU graphique inconnue")),
        }
        Ok(true)
    }

    fn sample(
        &mut self,
        surface: u16,
        codec: AvcCodec,
        rect: (u16, u16, u16, u16),
        (main, main_offset): (&[u8], usize),
        auxiliary: Option<&[u8]>,
    ) {
        self.counters.h264 += 1;
        if let Some(o) = self.observer.as_mut() {
            o.h264(&H264Sample {
                surface,
                frame: self.frame,
                codec,
                rect,
                main,
                auxiliary,
                main_offset,
            });
        }
    }

    /// The PDU that carries an acknowledgement of the browser.
    ///
    /// # Errors
    ///
    /// [`RdpError::Graphics`] before the confirmation of the capabilities.
    pub fn acknowledge(&mut self, ack: &GraphicsAck) -> Result<Vec<u8>, RdpError> {
        if self.confirmed.is_none() {
            return Err(refused("acquittement avant la confirmation des capacités"));
        }
        let pdu = match *ack {
            GraphicsAck::Frame {
                frame_id,
                queue_depth,
                total_decoded,
            } => GfxPdu::FrameAcknowledge(FrameAcknowledgePdu {
                queue_depth: QueueDepth::from_u32(queue_depth),
                frame_id,
                total_frames_decoded: total_decoded,
            }),
            GraphicsAck::Qoe {
                frame_id,
                timestamp,
                time_diff_se,
                time_diff_edr,
            } => GfxPdu::QoeFrameAcknowledge(QoeFrameAcknowledgePdu {
                frame_id,
                timestamp,
                time_diff_se,
                time_diff_dr: time_diff_edr,
            }),
        };
        self.counters.acks += 1;
        encode_vec(&pdu).map_err(|e| refused(format!("acquittement : {e}")))
    }
}

/// Checks an AVC420 bitmap stream (2.2.4.4); returns its H.264 data.
fn avc420(data: &[u8], surface: Surface) -> Result<&[u8], RdpError> {
    let mut cursor = ReadCursor::new(data);
    let stream: Avc420BitmapStream<'_> =
        decode_cursor(&mut cursor).map_err(|e| refused(format!("flux AVC420 : {e}")))?;
    check_regions(&stream, surface)?;
    Ok(stream.data)
}

fn check_regions(stream: &Avc420BitmapStream<'_>, surface: Surface) -> Result<(), RdpError> {
    if stream.rectangles.len() > MAX_REGIONS {
        return Err(refused("trop de régions AVC"));
    }
    if !stream.rectangles.iter().all(|r| inside(r, surface)) {
        return Err(refused("région AVC hors de la surface"));
    }
    if stream
        .quant_qual_vals
        .iter()
        .any(|q| q.quantization_parameter > 51)
    {
        return Err(refused("paramètre de quantification hors bornes"));
    }
    Ok(())
}

/// `LC`, main stream, auxiliary stream of an `AVC444` bitmap.
type Avc444Parts<'a> = (u8, &'a [u8], Option<&'a [u8]>);

/// Checks an `AVC444` or `AVC444v2` bitmap stream (2.2.4.5, 2.2.4.6): `LC`,
/// the main stream and the auxiliary one.
fn avc444(data: &[u8], surface: Surface) -> Result<Avc444Parts<'_>, RdpError> {
    let mut cursor = ReadCursor::new(data);
    let stream: Avc444BitmapStream<'_> =
        decode_cursor(&mut cursor).map_err(|e| refused(format!("flux AVC444 : {e}")))?;
    check_regions(&stream.stream1, surface)?;
    if let Some(s2) = &stream.stream2 {
        check_regions(s2, surface)?;
    }
    let lc = stream.encoding.bits();
    let (main, auxiliary) = if stream.encoding == Encoding::CHROMA {
        (&[][..], Some(stream.stream1.data))
    } else {
        (stream.stream1.data, stream.stream2.as_ref().map(|s| s.data))
    };
    Ok((lc, main, auxiliary))
}

/// Feeds arbitrary bytes as messages of the graphics channel (fuzzing):
/// the first byte picks the browser capabilities, then each message is
/// prefixed by its length on two bytes.
pub fn fuzz_messages(data: &[u8]) {
    let Some((&caps, mut rest)) = data.split_first() else {
        return;
    };
    let decoder = DecoderCapabilities::from_bits(u32::from(caps & 0b111))
        .unwrap_or(DecoderCapabilities::NONE);
    let mut egfx = Egfx::new(decoder, caps & 0x80 != 0);
    while rest.len() >= 2 {
        let len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let end = (2 + len).min(rest.len());
        let message = &rest[2..end];
        rest = &rest[end..];
        if egfx.process(message).is_err() {
            return;
        }
        let _ = egfx.acknowledge(&GraphicsAck::Frame {
            frame_id: 1,
            queue_depth: 0,
            total_decoded: 1,
        });
    }
}

#[cfg(test)]
mod tests;
