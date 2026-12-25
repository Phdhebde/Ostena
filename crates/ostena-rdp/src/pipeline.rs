//! The switch of the virtual channels of a browser session (ADR-0019
//! section 5): static channel chunks are reassembled by channel, `drdynvc`
//! carries the dynamic channels, and the graphics channel goes through the
//! EGFX validation before its relay to the browser.
//!
//! A static or dynamic channel is served only when listed here —
//! [`SERVED_DYNAMIC`] for the dynamic ones, the connector's declared
//! channels for the static ones; anything else is refused by the target
//! side (`NO_LISTENER`) or ignored. The clipboard (`cliprdr`, ADR-0019
//! section 11) is a static channel, declared only when the functions of the
//! right allow it, and served by [`crate::cliprdr`].

use ironrdp_svc::StaticChannelSet;
use ostena_frame::{GraphicsAck, GraphicsKind};

use ostena_common::secret::SecretString;

use crate::channels::{DRDYNVC, StaticChannels, encode_clipboard, encode_static};
use crate::cliprdr::{self, ClipOutput, Clipboard, ClipboardCounters};
use crate::drdynvc::{Drdynvc, DvcEvent};
use crate::egfx::{self, Egfx, EgfxCounters};
use crate::error::RdpError;
use crate::remote_app::{self, RemoteAppClient};

/// The dynamic channels a browser session serves.
pub const SERVED_DYNAMIC: &[&str] = &[egfx::CHANNEL];

/// A message validated for the browser, or for a native client.
#[derive(Debug, Clone)]
pub struct Relayed {
    /// What `data` carries.
    pub kind: GraphicsKind,
    /// For a browser: EGFX PDUs, decompressed, concatenated; or one bitmap
    /// update (`TS_UPDATE_BITMAP_DATA`). For a native client
    /// ([`GraphicsPipeline::native`]): the message of the graphics channel
    /// as the target sent it (ZGFX segments, validated after
    /// decompression); or a whole fast-path output frame, checked.
    pub data: Vec<u8>,
    /// Frames this message ends.
    pub end_frames: Vec<u32>,
    /// When the agent had the complete message: the start of the latency
    /// added by the agent (bench, `rdp.graphics_latency`).
    pub received: std::time::Instant,
}

/// What a chunk gave.
#[derive(Default)]
pub struct Output {
    /// Frames to write to the target, already wrapped in MCS.
    pub to_target: Vec<Vec<u8>>,
    /// Messages for the browser.
    pub to_browser: Vec<Relayed>,
    /// Text the target copied, for the clipboard of the browser.
    pub clipboard: Option<SecretString>,
    /// Complete `rdpdr` messages of the target, for the relay of a native
    /// client.
    pub drive: Vec<Vec<u8>>,
}

impl std::fmt::Debug for Output {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Output")
            .field("to_target", &self.to_target.len())
            .field("to_browser", &self.to_browser)
            .field("clipboard", &self.clipboard.is_some())
            .field("drive", &self.drive.len())
            .finish()
    }
}

/// The channels and the graphics pipeline of one session.
#[derive(Debug)]
pub struct GraphicsPipeline {
    user: u16,
    drdynvc: u16,
    channels: StaticChannels,
    dvc: Drdynvc,
    egfx: Egfx,
    opened: bool,
    /// The clipboard and the identifier of its static channel.
    clipboard: Option<(u16, Clipboard)>,
    /// Native client: the messages of the target relayed as they came.
    segments: bool,
    /// Native client: the identifier of `rdpdr`, its messages passed to
    /// the relay.
    drives: Option<u16>,
    /// The application opened instead of the desktop, and the identifier of
    /// its channel.
    remote_app: Option<(u16, RemoteAppClient)>,
}

impl GraphicsPipeline {
    /// A pipeline over the static channels the connector joined.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] if `drdynvc` was not joined.
    pub fn new(user: u16, set: &StaticChannelSet, egfx: Egfx) -> Result<Self, RdpError> {
        Self::with_channels(user, StaticChannels::from_set(set), egfx)
    }

    /// A pipeline over `channels` (tests, fuzzing).
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] if `drdynvc` is not in `channels`.
    pub fn with_channels(
        user: u16,
        channels: StaticChannels,
        egfx: Egfx,
    ) -> Result<Self, RdpError> {
        let drdynvc = channels
            .id_of(DRDYNVC)
            .ok_or_else(|| RdpError::Channel("drdynvc non joint par la cible".into()))?;
        Ok(Self {
            user,
            drdynvc,
            channels,
            dvc: Drdynvc::new(SERVED_DYNAMIC),
            egfx,
            opened: false,
            clipboard: None,
            segments: false,
            drives: None,
            remote_app: None,
        })
    }

    /// The same pipeline for a native client (ADR-0028 section 4): each
    /// message of the graphics channel is relayed as the target sent it,
    /// once decompressed and validated, so that the history of the client
    /// stays the one of the target and nothing is compressed again.
    /// Without `graphics` (the client refused the channel), the target is
    /// refused the graphics channel too, and paints with bitmaps.
    #[must_use]
    pub fn native(mut self, graphics: bool) -> Self {
        self.segments = true;
        if !graphics {
            self.dvc = Drdynvc::new(&[]);
        }
        self
    }

    /// Serves the clipboard on the `cliprdr` channel; `false` (and nothing
    /// served) when the target did not join it.
    pub fn set_clipboard(&mut self, clipboard: Clipboard) -> bool {
        match self.channels.id_of(cliprdr::CHANNEL) {
            Some(id) => {
                self.clipboard = Some((id, clipboard));
                true
            }
            None => false,
        }
    }

    /// Passes the messages of `rdpdr` to the relay of a native client;
    /// `false` (and nothing passed) when the target did not join it.
    pub fn set_drives(&mut self) -> bool {
        self.drives = self.channels.id_of(crate::rdpdr::CHANNEL);
        self.drives.is_some()
    }

    /// Opens an application instead of the desktop (ADR-0048).
    ///
    /// # Errors
    ///
    /// [`RdpError::RemoteApp`] when the target did not join the channel:
    /// the session would show nothing.
    pub fn set_remote_app(&mut self, client: RemoteAppClient) -> Result<(), RdpError> {
        let id = self
            .channels
            .id_of(remote_app::CHANNEL)
            .ok_or_else(|| RdpError::RemoteApp("canal « rail » non joint par la cible".into()))?;
        self.remote_app = Some((id, client));
        Ok(())
    }

    /// Follows the windows of the application in a fast-path output frame;
    /// gives the frames for the target.
    ///
    /// # Errors
    ///
    /// [`RdpError::Protocol`] for malformed window orders.
    pub fn follow_windows(&mut self, frame: &[u8]) -> Result<Vec<Vec<u8>>, RdpError> {
        let Some((id, client)) = self.remote_app.as_mut() else {
            return Ok(Vec::new());
        };
        let mut messages = Vec::new();
        client.frame(frame, &mut messages)?;
        messages
            .iter()
            .map(|m| encode_static(self.user, *id, m))
            .collect()
    }

    /// The frames of an `rdpdr` message the relay filtered; `None` when the
    /// channel is not passed.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] when the message cannot be encoded.
    pub fn drive_to_target(&self, message: &[u8]) -> Result<Option<Vec<u8>>, RdpError> {
        self.drives
            .map(|id| encode_static(self.user, id, message))
            .transpose()
    }

    /// What the clipboard counted, if served.
    pub fn clipboard_counters(&self) -> Option<ClipboardCounters> {
        self.clipboard.as_ref().map(|(_, c)| c.counters())
    }

    /// The frames that offer the text the browser copied to the target;
    /// none when the clipboard refuses it (logged, the session goes on) or
    /// is not served.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] when the PDUs cannot be encoded.
    pub fn clipboard_from_browser(&mut self, text: SecretString) -> Result<Vec<Vec<u8>>, RdpError> {
        let Some((id, clipboard)) = self.clipboard.as_mut() else {
            tracing::debug!("presse-papiers du navigateur sans canal cliprdr : ignoré");
            return Ok(Vec::new());
        };
        let mut out = ClipOutput::default();
        match clipboard.from_browser(text, &mut out) {
            Ok(()) => {}
            Err(RdpError::ClipboardRefused(_)) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        }
        out.to_target
            .iter()
            .map(|pdu| encode_clipboard(self.user, *id, pdu))
            .collect()
    }

    /// Whether `channel` is a static channel of this pipeline.
    pub fn handles(&self, channel: u16) -> bool {
        self.channels.knows(channel)
    }

    /// Whether the target opened the graphics channel.
    pub fn graphics_open(&self) -> bool {
        self.opened
    }

    /// What the graphics pipeline counted.
    pub fn counters(&self) -> EgfxCounters {
        self.egfx.counters()
    }

    /// The graphics pipeline, to install an observer.
    pub fn egfx_mut(&mut self) -> &mut Egfx {
        &mut self.egfx
    }

    fn send_dynamic(&self, id: u32, message: &[u8], out: &mut Output) -> Result<(), RdpError> {
        for pdu in self.dvc.encode_message(id, message)? {
            out.to_target
                .push(encode_static(self.user, self.drdynvc, &pdu)?);
        }
        Ok(())
    }

    /// Handles one chunk received on static channel `channel`.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] or [`RdpError::Graphics`]: the session ends.
    pub fn feed(&mut self, channel: u16, chunk: &[u8], out: &mut Output) -> Result<(), RdpError> {
        let Some((name, message)) = self.channels.feed(channel, chunk)? else {
            return Ok(());
        };
        if name == cliprdr::CHANNEL {
            let Some((id, clipboard)) = self.clipboard.as_mut() else {
                return Ok(());
            };
            let mut clip = ClipOutput::default();
            clipboard.process(&message, &mut clip)?;
            for pdu in clip.to_target {
                out.to_target.push(encode_clipboard(self.user, *id, &pdu)?);
            }
            out.clipboard = clip.to_browser;
            return Ok(());
        }
        if name == crate::rdpdr::CHANNEL {
            if self.drives.is_some() {
                out.drive.push(message);
            }
            return Ok(());
        }
        if name == remote_app::CHANNEL {
            if let Some((id, client)) = self.remote_app.as_mut() {
                let mut messages = Vec::new();
                client.message(&message, &mut messages)?;
                for message in messages {
                    out.to_target.push(encode_static(self.user, *id, &message)?);
                }
            }
            return Ok(());
        }
        if name != DRDYNVC {
            return Ok(());
        }
        let (mut replies, mut events) = (Vec::new(), Vec::new());
        self.dvc.process(&message, &mut replies, &mut events)?;
        for reply in replies {
            out.to_target
                .push(encode_static(self.user, self.drdynvc, &reply)?);
        }
        for event in events {
            match event {
                DvcEvent::Opened { id, name } if name == egfx::CHANNEL => {
                    if self.opened {
                        return Err(RdpError::Graphics("canal graphique rouvert".into()));
                    }
                    self.opened = true;
                    let advertise = self.egfx.advertise()?;
                    self.send_dynamic(id, &advertise, out)?;
                }
                DvcEvent::Message { name, data, .. } if name == egfx::CHANNEL => {
                    let processed = self.egfx.process(&data)?;
                    if self.segments {
                        out.to_browser.push(Relayed {
                            kind: GraphicsKind::Egfx,
                            data,
                            end_frames: processed.end_frames,
                            received: std::time::Instant::now(),
                        });
                    } else if !processed.relay.is_empty() {
                        out.to_browser.push(Relayed {
                            kind: GraphicsKind::Egfx,
                            data: processed.relay,
                            end_frames: processed.end_frames,
                            received: std::time::Instant::now(),
                        });
                    }
                }
                DvcEvent::Closed { name, .. } if name == egfx::CHANNEL => {
                    return Err(RdpError::Graphics(
                        "canal graphique fermé par la cible".into(),
                    ));
                }
                DvcEvent::Opened { .. } | DvcEvent::Message { .. } | DvcEvent::Closed { .. } => {}
            }
        }
        Ok(())
    }

    /// The frames that carry an acknowledgement of the browser.
    ///
    /// # Errors
    ///
    /// [`RdpError::Graphics`] before the graphics channel is open and
    /// confirmed.
    pub fn acknowledge(&mut self, ack: &GraphicsAck) -> Result<Vec<Vec<u8>>, RdpError> {
        let id = self
            .dvc
            .id_of(egfx::CHANNEL)
            .ok_or_else(|| RdpError::Graphics("acquittement sans canal graphique".into()))?;
        let pdu = self.egfx.acknowledge(ack)?;
        let mut out = Output::default();
        self.send_dynamic(id, &pdu, &mut out)?;
        Ok(out.to_target)
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use ironrdp_core::{decode, encode_vec};
    use ironrdp_dvc::pdu::{
        CapabilitiesRequestPdu, CapsVersion, CreateRequestPdu, DataPdu, DrdynvcClientPdu,
        DrdynvcDataPdu, DrdynvcServerPdu,
    };
    use ironrdp_egfx::pdu::{CapabilitiesV81Flags, CapabilitySet, GfxPdu};
    use ironrdp_pdu::mcs::McsMessage;
    use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
    use ironrdp_pdu::x224::X224;
    use ostena_frame::DecoderCapabilities;

    use super::*;
    use crate::testing::egfx::{avc420_wire, confirm, create, end, start, wrap};

    const USER: u16 = 1007;
    const DRDYNVC_ID: u16 = 1004;
    const GFX_ID: u32 = 5;

    /// One chunk of a static message, as the target sends it.
    fn chunk(message: &[u8]) -> Vec<u8> {
        let mut out = encode_vec(&ChannelPduHeader {
            length: u32::try_from(message.len()).unwrap(),
            flags: ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
        })
        .unwrap();
        out.extend_from_slice(message);
        out
    }

    fn server(pdu: &DrdynvcServerPdu) -> Vec<u8> {
        chunk(&encode_vec(pdu).unwrap())
    }

    /// What the agent sent on `drdynvc`, decoded.
    fn sent(frames: &[Vec<u8>]) -> Vec<DrdynvcClientPdu> {
        frames
            .iter()
            .map(|f| {
                let X224(McsMessage::SendDataRequest(req)) =
                    decode::<X224<McsMessage<'_>>>(f).unwrap()
                else {
                    panic!("not a send data request");
                };
                assert_eq!((req.initiator_id, req.channel_id), (USER, DRDYNVC_ID));
                let data: Cow<'_, [u8]> = req.user_data;
                decode::<DrdynvcClientPdu>(&data[8..]).unwrap()
            })
            .collect()
    }

    fn gfx_of(pdu: &DrdynvcClientPdu) -> GfxPdu {
        let DrdynvcClientPdu::Data(DrdynvcDataPdu::Data(data)) = pdu else {
            panic!("not a data PDU: {pdu:?}");
        };
        decode(data.data()).unwrap()
    }

    fn pipeline() -> GraphicsPipeline {
        let egfx = Egfx::new(
            DecoderCapabilities::AVC420.union(DecoderCapabilities::TILES),
            false,
        );
        GraphicsPipeline::with_channels(USER, StaticChannels::with(&[(DRDYNVC, DRDYNVC_ID)]), egfx)
            .unwrap()
    }

    /// The whole path: capabilities of the dynamic channels, opening of the
    /// graphics channel (the agent advertises), confirmation and a frame
    /// relayed, then the acknowledgement of the browser back to the target.
    #[test]
    fn graphics_flow_from_target_to_browser_and_back() {
        let mut p = pipeline();
        let mut out = Output::default();
        p.feed(
            DRDYNVC_ID,
            &server(&DrdynvcServerPdu::Capabilities(
                CapabilitiesRequestPdu::new(CapsVersion::V2, Some([0; 4])),
            )),
            &mut out,
        )
        .unwrap();
        p.feed(
            DRDYNVC_ID,
            &server(&DrdynvcServerPdu::Create(CreateRequestPdu::new(
                GFX_ID,
                egfx::CHANNEL.into(),
            ))),
            &mut out,
        )
        .unwrap();
        assert!(p.graphics_open());
        let pdus = sent(&out.to_target);
        assert_eq!(pdus.len(), 3, "caps, create response, advertise");
        assert!(matches!(gfx_of(&pdus[2]), GfxPdu::CapabilitiesAdvertise(_)));
        assert!(out.to_browser.is_empty());

        let set = CapabilitySet::V8_1 {
            flags: CapabilitiesV81Flags::SMALL_CACHE | CapabilitiesV81Flags::AVC420_ENABLED,
        };
        let (message, raw) = wrap(&[
            confirm(&set),
            create(1, 64, 64),
            start(1),
            avc420_wire(1, 64, 64),
            end(1),
        ]);
        let mut out = Output::default();
        let data = DrdynvcServerPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(GFX_ID, message)));
        p.feed(DRDYNVC_ID, &server(&data), &mut out).unwrap();
        assert!(out.to_target.is_empty(), "the agent never acknowledges");
        assert_eq!(out.to_browser.len(), 1);
        assert_eq!(out.to_browser[0].data, raw);
        assert_eq!(out.to_browser[0].end_frames, [1]);

        let frames = p
            .acknowledge(&GraphicsAck::Frame {
                frame_id: 1,
                queue_depth: 0,
                total_decoded: 1,
            })
            .unwrap();
        let pdus = sent(&frames);
        assert!(matches!(gfx_of(&pdus[0]), GfxPdu::FrameAcknowledge(_)));
        assert_eq!(p.counters().acks, 1);
    }

    #[test]
    fn graphics_channel_misuse_ends_the_session() {
        // Without drdynvc joined.
        assert!(
            GraphicsPipeline::with_channels(
                USER,
                StaticChannels::with(&[("cliprdr", 1005)]),
                Egfx::new(DecoderCapabilities::TILES, false),
            )
            .is_err()
        );
        // An acknowledgement before the channel is open.
        let mut p = pipeline();
        assert!(matches!(
            p.acknowledge(&GraphicsAck::Frame {
                frame_id: 1,
                queue_depth: 0,
                total_decoded: 0,
            }),
            Err(RdpError::Graphics(_))
        ));
        // The target closing the graphics channel.
        let mut out = Output::default();
        for pdu in [
            DrdynvcServerPdu::Capabilities(CapabilitiesRequestPdu::new(CapsVersion::V1, None)),
            DrdynvcServerPdu::Create(CreateRequestPdu::new(GFX_ID, egfx::CHANNEL.into())),
        ] {
            p.feed(DRDYNVC_ID, &server(&pdu), &mut out).unwrap();
        }
        let close = DrdynvcServerPdu::Close(ironrdp_dvc::pdu::ClosePdu::new(GFX_ID));
        assert!(matches!(
            p.feed(DRDYNVC_ID, &server(&close), &mut out),
            Err(RdpError::Graphics(_))
        ));
    }
}
