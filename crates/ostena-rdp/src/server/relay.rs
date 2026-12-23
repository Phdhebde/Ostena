//! The relay between a native client, accepted by [`super::accept`], and
//! the session the driver opens towards the target (ADR-0028 section 4).
//!
//! 1. [`NativeClient::open`]: on the `drdynvc` channel of the client, the
//!    agent asks the capabilities of the dynamic channels, opens the
//!    graphics channel and reads the EGFX capabilities the client
//!    advertises ([`ClientProfile`]); a client without `drdynvc`, or that
//!    refuses the channel, is served by bitmaps.
//! 2. The caller opens the session towards the target with
//!    [`NativeClient::graphics`]: the target is offered only the EGFX
//!    versions the client advertised (`RDP-E032` when none is left), so
//!    that whatever it confirms the client takes.
//! 3. [`NativeClient::relay`]:
//!    - **towards the client**: the messages of the graphics channel as the
//!      target sent them (ZGFX segments, validated by the driver after
//!      decompression: the history of the client stays the one of the
//!      target, nothing is compressed again), and the fast-path output
//!      frames, checked ([`super::output`]);
//!    - **from the client**: fast-path inputs decoded and encoded again
//!      before they reach the target; frame acknowledgements of the
//!      graphics channel forwarded (the agent never acknowledges for the
//!      client); a cache import offer is neither answered nor forwarded
//!      (an answer of the agent would enter the history of the client and
//!      not the one of the target); slow-path inputs, refresh and suppress
//!      requests are ignored and counted; a shutdown request or an MCS
//!      disconnection ends the session.
//!
//! 4. The channels the grant allows (ADR-0028 section 4), joined with the
//!    client only then ([`super::accept::declare_granted`]) and served once
//!    [`NativeClient::serve_channels`] found them on both sides:
//!    - the clipboard (`cliprdr`): the agent is the clipboard server of the
//!      client ([`super::clip`]) and hands text to the clipboard of the
//!      target, which applies the policy of the portal;
//!    - the drives (`rdpdr`): every message filtered by
//!      [`super::drive::DriveFilter`], the session loop only reassembling
//!      and chunking them on the side of the target.
//!
//! A static channel the client joined but that the agent does not serve is
//! ignored.

use std::time::{Duration, Instant};

use ironrdp_acceptor::AcceptorResult;
use ironrdp_core::{decode, encode_vec};
use ironrdp_egfx::pdu::{
    CapabilitiesAdvertisePdu, CapabilitiesV10Flags, CapabilitiesV81Flags, CapabilitiesV103Flags,
    CapabilitiesV104Flags, CapabilitiesV107Flags, CapabilitySet, CapabilityVersion, GfxPdu,
};
use ironrdp_pdu::input::fast_path::FastPathInput;
use ironrdp_pdu::mcs::{DisconnectProviderUltimatum, DisconnectReason, McsMessage};
use ironrdp_pdu::rdp::capability_sets::CapabilitySet as RdpCapabilitySet;
use ironrdp_pdu::rdp::headers::{ShareControlHeader, ShareControlPdu, ShareDataPdu};
use ironrdp_pdu::x224::X224;
use ironrdp_pdu::{Action, find_size};
use ostena_frame::{DecoderCapabilities, GraphicsAck, GraphicsKind};
use tokio::sync::mpsc;

use ostena_common::secret::SecretString;

use super::clip::{NativeClipOut, NativeClipboard};
use super::drive::{DriveCounters, DriveFilter, DriveOut, DrivePolicy};
use super::dvc::{ClientEvent, ServerDvc};
use super::output::POINTER_CACHE;
use crate::channels::{
    DRDYNVC, StaticChannels, encode_clipboard_indication, encode_static_indication,
};
use crate::cliprdr::{self, ClipboardPolicy};
use crate::driver::NativeGraphics;
use crate::egfx::Egfx;
use crate::error::RdpError;
use crate::pipeline::Relayed;
use crate::transport::{MAX_PDU, Transport};

/// Delay for the client to open the graphics channel and advertise.
pub const GRAPHICS_TIMEOUT: Duration = Duration::from_secs(10);

/// What the EGFX advertisement of a client says it decodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientProfile {
    /// The codecs, as the pipeline of the driver reads them.
    pub decoder: DecoderCapabilities,
    /// `AVC444` (a 10.x set without `AVC_DISABLED`).
    pub avc444: bool,
    /// The versions advertised.
    pub versions: Vec<CapabilityVersion>,
}

/// Reads the profile of a client from its `CapabilitiesAdvertise`; an
/// unknown set is skipped.
pub fn client_profile(advertise: &CapabilitiesAdvertisePdu) -> ClientProfile {
    let mut avc420 = false;
    let mut avc10 = false;
    let mut versions = Vec::new();
    for raw in &advertise.0 {
        let Ok(Some(set)) = raw.parsed() else {
            continue;
        };
        versions.push(set.version());
        let avc_10x = match set {
            CapabilitySet::V8_1 { flags } => {
                avc420 |= flags.contains(CapabilitiesV81Flags::AVC420_ENABLED);
                false
            }
            CapabilitySet::V10 { flags } | CapabilitySet::V10_2 { flags } => {
                !flags.contains(CapabilitiesV10Flags::AVC_DISABLED)
            }
            CapabilitySet::V10_3 { flags } => !flags.contains(CapabilitiesV103Flags::AVC_DISABLED),
            CapabilitySet::V10_4 { flags }
            | CapabilitySet::V10_5 { flags }
            | CapabilitySet::V10_6 { flags }
            | CapabilitySet::V10_6Err { flags } => {
                !flags.contains(CapabilitiesV104Flags::AVC_DISABLED)
            }
            CapabilitySet::V10_7 { flags } => !flags.contains(CapabilitiesV107Flags::AVC_DISABLED),
            CapabilitySet::V8 { .. } | CapabilitySet::V10_1 => false,
        };
        avc10 |= avc_10x;
    }
    let mut decoder = DecoderCapabilities::TILES;
    if avc420 || avc10 {
        decoder = decoder.union(DecoderCapabilities::AVC420);
    }
    if avc10 {
        decoder = decoder.union(DecoderCapabilities::AVC444);
    }
    ClientProfile {
        decoder,
        avc444: avc10,
        versions,
    }
}

impl ClientProfile {
    /// The sets the target will be offered.
    ///
    /// # Errors
    ///
    /// `RDP-E032` when no set of the agent is among those of the client.
    pub fn offered(&self) -> Result<Vec<CapabilitySet>, RdpError> {
        let mut egfx = Egfx::new(self.decoder, self.avc444);
        egfx.restrict(self.versions.clone());
        let sets = egfx.capability_sets();
        if sets.is_empty() {
            return Err(RdpError::NativeCapabilities(
                "aucune version EGFX commune au client et à la passerelle".into(),
            ));
        }
        Ok(sets)
    }
}

/// A native client once its channels are known, before the relay.
pub struct NativeClient {
    transport: Transport,
    user: u16,
    io: u16,
    drdynvc: Option<u16>,
    channels: StaticChannels,
    dvc: ServerDvc,
    profile: Option<ClientProfile>,
    pointer_cache: u16,
    width: u16,
    height: u16,
    /// The clipboard server and the identifier of `cliprdr` on the client.
    clipboard: Option<(u16, NativeClipboard)>,
    /// The drive filter and the identifier of `rdpdr` on the client.
    drives: Option<(u16, DriveFilter)>,
}

impl std::fmt::Debug for NativeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeClient")
            .field("drdynvc", &self.drdynvc)
            .field("profile", &self.profile)
            .field("pointer_cache", &self.pointer_cache)
            .field("clipboard", &self.clipboard.is_some())
            .field("drives", &self.drives.is_some())
            .finish_non_exhaustive()
    }
}

/// The channels between the relay and the session of the driver.
#[derive(Debug)]
pub struct RelayLink {
    /// What the session validated for the client.
    pub relayed: mpsc::Receiver<Relayed>,
    /// Frame acknowledgements of the client, for the target.
    pub acks: mpsc::Sender<GraphicsAck>,
    /// Fast-path inputs of the client, encoded again, for the target.
    pub inputs: mpsc::Sender<Vec<u8>>,
    /// The clipboard texts, when served.
    pub clipboard: Option<NativeClipLink>,
    /// The `rdpdr` messages, when the drives are served.
    pub drives: Option<NativeDriveLink>,
}

/// The clipboard texts between the relay and the session loop.
pub struct NativeClipLink {
    /// Text the client copied, for the clipboard of the target.
    pub to_target: mpsc::Sender<SecretString>,
    /// Text the clipboard of the target fetched, for the client.
    pub from_target: mpsc::Receiver<SecretString>,
}

impl std::fmt::Debug for NativeClipLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeClipLink").finish_non_exhaustive()
    }
}

/// The `rdpdr` messages between the relay and the session loop.
#[derive(Debug)]
pub struct NativeDriveLink {
    /// Messages filtered, for the target.
    pub to_target: mpsc::Sender<Vec<u8>>,
    /// Messages of the target, to filter.
    pub from_target: mpsc::Receiver<Vec<u8>>,
}

/// Why a relay ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayCause {
    /// The client disconnected or asked to.
    ClientClosed,
    /// The session towards the target ended.
    SessionEnded,
}

/// The end of a relay, with what it counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayEnd {
    /// Why.
    pub cause: RelayCause,
    /// The error, if the relay failed.
    pub error: Option<RdpError>,
    /// Bytes written to the client.
    pub bytes_to_client: u64,
    /// Messages relayed to the client.
    pub relayed: u64,
    /// Inputs forwarded to the target.
    pub inputs: u64,
    /// Frame acknowledgements forwarded.
    pub acks: u64,
    /// Requests of the client ignored (slow-path inputs, refresh,
    /// suppress, cache import offers).
    pub ignored: u64,
    /// Added latency, in microseconds, of the messages relayed: from the
    /// complete message on the agent to its write to the client (p99).
    pub latency_p99_us: u64,
    /// What the drive filter counted.
    pub drives: DriveCounters,
}

fn refused(m: impl std::fmt::Display) -> RdpError {
    RdpError::Protocol(format!("client natif : {m}"))
}

/// Whether the length of a fast-path input header covers the header
/// itself ([MS-RDPBCGR] 2.2.8.1.2): the decoder of `ironrdp-pdu`
/// subtracts without checking (found by `rdp_server_relay`).
fn input_header_fits(frame: &[u8]) -> bool {
    let Some((&first, rest)) = frame.split_first() else {
        return false;
    };
    let (length, sizeof_length) = match rest {
        [b, ..] if b & 0x80 == 0 => (usize::from(*b), 1),
        [b, c, ..] => ((usize::from(b & 0x7f) << 8) | usize::from(*c), 2),
        _ => return false,
    };
    let num_events_length = usize::from((first >> 2).trailing_zeros() >= 4);
    length >= sizeof_length + 1 + num_events_length && length <= frame.len()
}

/// The fast-path inputs of the client, decoded then encoded again for the
/// target.
fn inputs(frame: &[u8]) -> Result<Vec<u8>, RdpError> {
    if !input_header_fits(frame) {
        return Err(refused("entrées : longueur fast-path incohérente"));
    }
    let input: FastPathInput = decode(frame).map_err(|e| refused(format!("entrées : {e}")))?;
    encode_vec(&input).map_err(|e| refused(format!("entrées : {e}")))
}

/// The pointer cache the client announced, at most [`POINTER_CACHE`].
fn pointer_cache(result: &AcceptorResult) -> u16 {
    result
        .capabilities
        .iter()
        .find_map(|c| match c {
            RdpCapabilitySet::Pointer(p) => {
                Some(p.color_pointer_cache_size.max(p.pointer_cache_size))
            }
            _ => None,
        })
        .unwrap_or(0)
        .min(POINTER_CACHE)
}

/// The desktop size of the client: its bitmap capability (the server
/// honours the size it asked for), 1024 × 768 without one.
fn desktop(result: &AcceptorResult) -> (u16, u16) {
    result
        .capabilities
        .iter()
        .find_map(|c| match c {
            RdpCapabilitySet::Bitmap(b) => Some((b.desktop_width, b.desktop_height)),
            _ => None,
        })
        .unwrap_or((1024, 768))
}

/// One complete frame of the client, if any is pending.
fn next_frame(transport: &mut Transport) -> Result<Option<(Action, Vec<u8>)>, RdpError> {
    let Some(info) = find_size(transport.pending()).map_err(refused)? else {
        return Ok(None);
    };
    if info.length == 0 || info.length > MAX_PDU {
        return Err(refused(format!("trame de {} octets", info.length)));
    }
    if transport.pending().len() < info.length {
        return Ok(None);
    }
    Ok(Some((info.action, transport.consume(info.length))))
}

/// What a slow-path frame of the client carries for the relay.
enum ClientFrame<'a> {
    /// A chunk of the static channel `.0`.
    Channel(u16, &'a [u8]),
    /// On the I/O channel.
    Io(&'a [u8]),
    /// The client disconnects.
    Disconnect,
    /// Anything else.
    Other,
}

fn client_frame(frame: &[u8], io: u16) -> Result<ClientFrame<'_>, RdpError> {
    let X224(message) = decode::<X224<McsMessage<'_>>>(frame).map_err(refused)?;
    Ok(match message {
        McsMessage::SendDataRequest(request) => {
            let data = match request.user_data {
                std::borrow::Cow::Borrowed(d) => d,
                std::borrow::Cow::Owned(_) => return Ok(ClientFrame::Other),
            };
            if request.channel_id == io {
                ClientFrame::Io(data)
            } else {
                ClientFrame::Channel(request.channel_id, data)
            }
        }
        McsMessage::DisconnectProviderUltimatum(_) => ClientFrame::Disconnect,
        _ => ClientFrame::Other,
    })
}

impl NativeClient {
    /// Opens the graphics channel of the client accepted with `result`
    /// and reads its EGFX capabilities, within [`GRAPHICS_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// `RDP-E024` (channel), `RDP-E012` (frames of the client),
    /// `RDP-E018` (delay), `RDP-E002` (the client left).
    pub fn open(
        transport: Transport,
        result: &AcceptorResult,
    ) -> impl Future<Output = Result<Self, RdpError>> + Send + use<> {
        let channels = StaticChannels::from_set(&result.static_channels);
        let drdynvc = channels.id_of(DRDYNVC);
        let (width, height) = desktop(result);
        let mut client = Self {
            transport,
            user: result.user_channel_id,
            io: result.io_channel_id,
            drdynvc,
            channels,
            dvc: ServerDvc::new(),
            profile: None,
            pointer_cache: pointer_cache(result),
            width,
            height,
            clipboard: None,
            drives: None,
        };
        async move {
            if client.drdynvc.is_some() {
                tokio::time::timeout(GRAPHICS_TIMEOUT, client.negotiate())
                    .await
                    .map_err(|_| RdpError::Timeout)??;
            }
            Ok(client)
        }
    }

    /// Serves the channels the grant allows and the client joined: the
    /// clipboard under `clipboard`, the drives under `drives`; the target
    /// session is then asked for the same channels. Returns whether each
    /// one is served.
    pub fn serve_channels(
        &mut self,
        clipboard: ClipboardPolicy,
        drives: Option<DrivePolicy>,
        label: &str,
    ) -> (bool, bool) {
        self.clipboard = clipboard
            .any()
            .then(|| self.channels.id_of(cliprdr::CHANNEL))
            .flatten()
            .map(|id| (id, NativeClipboard::new(clipboard, label)));
        self.drives = drives
            .and_then(|policy| {
                self.channels
                    .id_of(crate::rdpdr::CHANNEL)
                    .map(|id| (id, policy))
            })
            .map(|(id, policy)| (id, DriveFilter::new(policy, label)));
        (self.clipboard.is_some(), self.drives.is_some())
    }

    /// The desktop size the client asked for.
    pub fn desktop(&self) -> (u16, u16) {
        (self.width, self.height)
    }

    /// What the client decodes, `None` when it is served by bitmaps.
    pub fn profile(&self) -> Option<&ClientProfile> {
        self.profile.as_ref()
    }

    /// What the session towards the target needs for this client: the
    /// codecs (for [`crate::driver::Graphics`]) and the native part.
    ///
    /// # Errors
    ///
    /// `RDP-E032` when no EGFX version is common to the client and the
    /// agent.
    pub fn graphics(&self) -> Result<(DecoderCapabilities, bool, NativeGraphics), RdpError> {
        match &self.profile {
            Some(profile) => {
                profile.offered()?;
                Ok((
                    profile.decoder,
                    profile.avc444,
                    NativeGraphics {
                        graphics: true,
                        versions: profile.versions.clone(),
                        pointer_cache: self.pointer_cache,
                    },
                ))
            }
            None => Ok((
                DecoderCapabilities::TILES,
                false,
                NativeGraphics {
                    graphics: false,
                    versions: Vec::new(),
                    pointer_cache: self.pointer_cache,
                },
            )),
        }
    }

    async fn send_dvc(&mut self, pdu: &[u8]) -> Result<(), RdpError> {
        let Some(channel) = self.drdynvc else {
            return Ok(());
        };
        let frame = encode_static_indication(self.user, channel, pdu)?;
        self.transport.write_all(&frame).await
    }

    /// The `drdynvc` exchange up to the EGFX advertisement, or the refusal
    /// of the graphics channel.
    async fn negotiate(&mut self) -> Result<(), RdpError> {
        let start = self.dvc.start()?;
        self.send_dvc(&start).await?;
        loop {
            let Some((action, frame)) = next_frame(&mut self.transport)? else {
                self.transport.fill().await?;
                continue;
            };
            if action != Action::X224 {
                // Inputs before the target is joined: nothing to act on.
                continue;
            }
            let message = match client_frame(&frame, self.io)? {
                ClientFrame::Channel(id, chunk) if Some(id) == self.drdynvc => {
                    match self.channels.feed(id, chunk)? {
                        Some((_, message)) => message,
                        None => continue,
                    }
                }
                ClientFrame::Disconnect => {
                    return Err(RdpError::Unreachable("client parti".into()));
                }
                _ => continue,
            };
            let mut replies = Vec::new();
            let event = self.dvc.process(&message, &mut replies)?;
            for reply in replies {
                self.send_dvc(&reply).await?;
            }
            match event {
                Some(ClientEvent::GraphicsRefused) => return Ok(()),
                Some(ClientEvent::Graphics(data)) => {
                    let pdu: GfxPdu = decode(data.as_slice())
                        .map_err(|e| refused(format!("PDU graphique : {e}")))?;
                    if let GfxPdu::CapabilitiesAdvertise(advertise) = pdu {
                        self.profile = Some(client_profile(&advertise));
                        return Ok(());
                    }
                }
                Some(ClientEvent::GraphicsOpened) | None => {}
            }
        }
    }

    /// Relays until the client or the session ends; the client gets an
    /// MCS disconnection when the session ends first.
    pub async fn relay(mut self, mut link: RelayLink) -> RelayEnd {
        let mut end = RelayEnd::empty();
        let mut latency = Latency::default();
        let started = self.start_clipboard().await;
        let result: Result<RelayCause, RdpError> = loop {
            if let Err(e) = &started {
                break Err(e.clone());
            }
            match self.drain(&mut link, &mut end).await {
                Ok(Some(cause)) => break Ok(cause),
                Ok(None) => {}
                Err(e) => break Err(e),
            }
            tokio::select! {
                relayed = link.relayed.recv() => {
                    let Some(relayed) = relayed else {
                        break Ok(RelayCause::SessionEnded);
                    };
                    match self.write_relayed(&relayed).await {
                        Ok(n) => {
                            end.bytes_to_client += n;
                            end.relayed += 1;
                            latency.record(relayed.received.elapsed());
                        }
                        Err(e) => break Err(e),
                    }
                }
                text = next_of(link.clipboard.as_mut().map(|c| &mut c.from_target)) => {
                    let Some(text) = text else {
                        link.clipboard = None;
                        continue;
                    };
                    if let Err(e) = self.clipboard_from_target(text).await {
                        break Err(e);
                    }
                }
                message = next_of(link.drives.as_mut().map(|d| &mut d.from_target)) => {
                    // The session no longer passes the drives (the target
                    // did not join `rdpdr`): the session goes on without.
                    let Some(message) = message else {
                        link.drives = None;
                        continue;
                    };
                    if let Err(e) = self.drive_message(&message, false, &mut link).await {
                        break Err(e);
                    }
                }
                filled = self.transport.fill() => {
                    if let Err(e) = filled {
                        break match e {
                            RdpError::Unreachable(_) => Ok(RelayCause::ClientClosed),
                            e => Err(e),
                        };
                    }
                }
            }
        };
        if let Some((_, drives)) = self.drives.as_mut() {
            drives.finish();
            end.drives = drives.counters();
        }
        end.latency_p99_us = latency.p99();
        match result {
            Ok(cause) => end.cause = cause,
            Err(e) => {
                end.cause = RelayCause::ClientClosed;
                end.error = Some(e);
            }
        }
        if end.cause == RelayCause::SessionEnded {
            let ultimatum = McsMessage::DisconnectProviderUltimatum(
                DisconnectProviderUltimatum::from_reason(DisconnectReason::ProviderInitiated),
            );
            if let Ok(bytes) = encode_vec(&X224(ultimatum)) {
                let _ = self.transport.write_all(&bytes).await;
            }
        }
        self.transport.close().await;
        end
    }

    /// Writes `message` on the static channel `channel` of the client.
    async fn send_static(&mut self, channel: u16, message: &[u8]) -> Result<(), RdpError> {
        let frame = encode_static_indication(self.user, channel, message)?;
        self.transport.write_all(&frame).await
    }

    /// Writes the `cliprdr` message `pdu` to the client.
    async fn send_clipboard(&mut self, channel: u16, pdu: &[u8]) -> Result<(), RdpError> {
        let frame = encode_clipboard_indication(self.user, channel, pdu)?;
        self.transport.write_all(&frame).await
    }

    /// The capabilities and Monitor Ready of the clipboard server.
    async fn start_clipboard(&mut self) -> Result<(), RdpError> {
        let Some((id, clipboard)) = self.clipboard.as_ref() else {
            return Ok(());
        };
        let (id, start) = (*id, clipboard.start()?);
        for pdu in start {
            self.send_clipboard(id, &pdu).await?;
        }
        Ok(())
    }

    /// Offers the text the clipboard of the target fetched to the client.
    async fn clipboard_from_target(&mut self, text: SecretString) -> Result<(), RdpError> {
        let Some((id, clipboard)) = self.clipboard.as_mut() else {
            return Ok(());
        };
        let id = *id;
        let mut out = NativeClipOut::default();
        clipboard.from_target(text, &mut out)?;
        for pdu in out.to_client {
            self.send_clipboard(id, &pdu).await?;
        }
        Ok(())
    }

    /// A message of the clipboard of the client.
    async fn clipboard_message(
        &mut self,
        message: &[u8],
        link: &RelayLink,
    ) -> Result<(), RdpError> {
        let Some((id, clipboard)) = self.clipboard.as_mut() else {
            return Ok(());
        };
        let id = *id;
        let mut out = NativeClipOut::default();
        clipboard.process(message, &mut out)?;
        for pdu in out.to_client {
            self.send_clipboard(id, &pdu).await?;
        }
        if let (Some(text), Some(clip)) = (out.to_target, link.clipboard.as_ref())
            && clip.to_target.send(text).await.is_err()
        {
            tracing::debug!("presse-papiers de la cible fermé : texte du client ignoré");
        }
        Ok(())
    }

    /// An `rdpdr` message of the client (`from_client`) or of the target,
    /// through the filter; the messages for the target are dropped once the
    /// session no longer takes them.
    async fn drive_message(
        &mut self,
        message: &[u8],
        from_client: bool,
        link: &mut RelayLink,
    ) -> Result<(), RdpError> {
        let Some((id, drives)) = self.drives.as_mut() else {
            return Ok(());
        };
        let id = *id;
        let mut out = DriveOut::default();
        if from_client {
            drives.from_client(message, &mut out)?;
        } else {
            drives.from_target(message, &mut out)?;
        }
        for message in out.to_client {
            self.send_static(id, &message).await?;
        }
        for message in out.to_target {
            let Some(drives) = link.drives.as_ref() else {
                break;
            };
            if drives.to_target.send(message).await.is_err() {
                link.drives = None;
            }
        }
        Ok(())
    }

    /// Writes one message of the session to the client; the bytes written.
    async fn write_relayed(&mut self, relayed: &Relayed) -> Result<u64, RdpError> {
        match relayed.kind {
            GraphicsKind::Bitmap => {
                self.transport.write_all(&relayed.data).await?;
                Ok(relayed.data.len() as u64)
            }
            GraphicsKind::Egfx => {
                let mut written = 0u64;
                for pdu in self.dvc.graphics(&relayed.data)? {
                    let Some(channel) = self.drdynvc else {
                        return Err(refused("graphique sans drdynvc"));
                    };
                    let frame = encode_static_indication(self.user, channel, &pdu)?;
                    self.transport.write_all(&frame).await?;
                    written += frame.len() as u64;
                }
                Ok(written)
            }
        }
    }

    /// Handles every complete frame of the client pending.
    async fn drain(
        &mut self,
        link: &mut RelayLink,
        end: &mut RelayEnd,
    ) -> Result<Option<RelayCause>, RdpError> {
        while let Some((action, frame)) = next_frame(&mut self.transport)? {
            if action == Action::FastPath {
                let encoded = inputs(&frame)?;
                if link.inputs.send(encoded).await.is_err() {
                    return Ok(Some(RelayCause::SessionEnded));
                }
                end.inputs += 1;
                continue;
            }
            match client_frame(&frame, self.io)? {
                ClientFrame::Disconnect => return Ok(Some(RelayCause::ClientClosed)),
                ClientFrame::Io(data) => {
                    if Self::io_request(data, end) {
                        return Ok(Some(RelayCause::ClientClosed));
                    }
                }
                ClientFrame::Channel(id, chunk) if Some(id) == self.drdynvc => {
                    let Some((_, message)) = self.channels.feed(id, chunk)? else {
                        continue;
                    };
                    let mut replies = Vec::new();
                    let event = self.dvc.process(&message, &mut replies)?;
                    for reply in replies {
                        self.send_dvc(&reply).await?;
                    }
                    if let Some(ClientEvent::Graphics(data)) = event
                        && !self.graphics_message(&data, link, end).await?
                    {
                        return Ok(Some(RelayCause::SessionEnded));
                    }
                }
                ClientFrame::Channel(id, chunk)
                    if self.clipboard.as_ref().is_some_and(|(c, _)| *c == id) =>
                {
                    if let Some((_, message)) = self.channels.feed(id, chunk)? {
                        self.clipboard_message(&message, link).await?;
                    }
                }
                ClientFrame::Channel(id, chunk)
                    if self.drives.as_ref().is_some_and(|(d, _)| *d == id) =>
                {
                    if let Some((_, message)) = self.channels.feed(id, chunk)? {
                        self.drive_message(&message, true, link).await?;
                    }
                }
                ClientFrame::Channel(..) | ClientFrame::Other => end.ignored += 1,
            }
        }
        Ok(None)
    }

    /// A request of the client on the I/O channel; `true` when it asks to
    /// end the session.
    fn io_request(data: &[u8], end: &mut RelayEnd) -> bool {
        let shutdown = matches!(
            decode::<ShareControlHeader>(data),
            Ok(ShareControlHeader {
                share_control_pdu: ShareControlPdu::Data(ref share),
                ..
            }) if matches!(share.share_data_pdu, ShareDataPdu::ShutdownRequest)
        );
        if !shutdown {
            end.ignored += 1;
        }
        shutdown
    }

    /// A message of the client on the graphics channel; `false` when the
    /// session no longer takes acknowledgements.
    async fn graphics_message(
        &self,
        data: &[u8],
        link: &RelayLink,
        end: &mut RelayEnd,
    ) -> Result<bool, RdpError> {
        for ack in client_graphics(data)? {
            match ack {
                Some(ack) => {
                    if link.acks.send(ack).await.is_err() {
                        return Ok(false);
                    }
                    end.acks += 1;
                }
                None => end.ignored += 1,
            }
        }
        Ok(true)
    }
}

/// The PDUs of a message of the client on the graphics channel: its frame
/// acknowledgements, `None` for any other PDU (ignored: a cache import
/// offer, a second advertisement).
///
/// # Errors
///
/// `RDP-E012` for a truncated or malformed PDU.
pub fn client_graphics(data: &[u8]) -> Result<Vec<Option<GraphicsAck>>, RdpError> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let len = rest
            .get(4..8)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .and_then(|l| usize::try_from(l).ok())
            .filter(|l| *l >= 8 && *l <= rest.len())
            .ok_or_else(|| refused("PDU graphique du client tronquée"))?;
        let (pdu, tail) = rest.split_at(len);
        rest = tail;
        out.push(match decode::<GfxPdu>(pdu) {
            Ok(GfxPdu::FrameAcknowledge(a)) => Some(GraphicsAck::Frame {
                frame_id: a.frame_id,
                queue_depth: a.queue_depth.to_u32(),
                total_decoded: a.total_frames_decoded,
            }),
            Ok(GfxPdu::QoeFrameAcknowledge(q)) => Some(GraphicsAck::Qoe {
                frame_id: q.frame_id,
                timestamp: q.timestamp,
                time_diff_se: q.time_diff_se,
                time_diff_edr: q.time_diff_dr,
            }),
            Ok(_) => None,
            Err(e) => return Err(refused(format!("PDU graphique du client : {e}"))),
        });
    }
    Ok(out)
}

/// What the relay reads from a client and from the target, on arbitrary
/// input (fuzz target `rdp_server_relay`): messages prefixed by their
/// length on two bytes, the first byte of each choosing the parser — the
/// `drdynvc` messages of the client (graphics channel open), its graphics
/// messages, its frames (MCS or fast-path input), the fast-path output of
/// the target.
#[doc(hidden)]
pub fn fuzz_relay(data: &[u8]) {
    use ironrdp_dvc::pdu::{
        CapabilitiesResponsePdu, CapsVersion, CreateResponsePdu, CreationStatus, DrdynvcClientPdu,
    };
    let mut dvc = ServerDvc::new();
    for pdu in [
        DrdynvcClientPdu::Capabilities(CapabilitiesResponsePdu::new(CapsVersion::V2)),
        DrdynvcClientPdu::Create(CreateResponsePdu::new(
            super::dvc::GRAPHICS_ID,
            CreationStatus::OK,
        )),
    ] {
        let Ok(bytes) = encode_vec(&pdu) else {
            return;
        };
        if dvc.process(&bytes, &mut Vec::new()).is_err() {
            return;
        }
    }
    let mut output = super::output::NativeOutput::new(1920, 1080, POINTER_CACHE);
    let mut rest = data;
    while rest.len() >= 2 {
        let len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let Some(message) = rest.get(2..2 + len) else {
            return;
        };
        rest = &rest[2 + len..];
        let Some((&kind, body)) = message.split_first() else {
            continue;
        };
        match kind % 4 {
            0 => {
                let _ = dvc.process(body, &mut Vec::new());
            }
            1 => {
                let _ = client_graphics(body);
            }
            2 => {
                if body.first().is_some_and(|b| b.trailing_zeros() >= 2) {
                    let _ = inputs(body);
                } else if let Ok(ClientFrame::Io(data)) = client_frame(body, 1003) {
                    let _ = NativeClient::io_request(data, &mut RelayEnd::empty());
                }
            }
            _ => {
                let _ = output.check(body, &mut Vec::new());
            }
        }
    }
}

impl RelayEnd {
    fn empty() -> Self {
        Self {
            cause: RelayCause::SessionEnded,
            error: None,
            bytes_to_client: 0,
            relayed: 0,
            inputs: 0,
            acks: 0,
            ignored: 0,
            latency_p99_us: 0,
            drives: DriveCounters::default(),
        }
    }
}

/// The next message of an optional receiver; never ready without one.
async fn next_of<T>(receiver: Option<&mut mpsc::Receiver<T>>) -> Option<T> {
    match receiver {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

/// The added latency of the relayed messages, bounded: buckets of 100 µs
/// up to 100 ms.
#[derive(Debug)]
struct Latency {
    buckets: Vec<u64>,
    count: u64,
}

impl Default for Latency {
    fn default() -> Self {
        Self {
            buckets: vec![0; 1001],
            count: 0,
        }
    }
}

impl Latency {
    fn record(&mut self, elapsed: Duration) {
        let bucket = usize::try_from(elapsed.as_micros() / 100)
            .unwrap_or(usize::MAX)
            .min(1000);
        self.buckets[bucket] += 1;
        self.count += 1;
    }

    fn p99(&self) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let rank = self.count - self.count / 100;
        let mut seen = 0u64;
        for (i, n) in self.buckets.iter().enumerate() {
            seen += n;
            if seen >= rank {
                return (i as u64 + 1) * 100;
            }
        }
        100_000
    }
}

/// How long the relay of one native session took to set up, for the
/// events: from the verified grant to the first message relayed.
#[derive(Debug, Clone, Copy)]
pub struct SetupClock(Instant);

impl SetupClock {
    /// Starts now.
    pub fn start() -> Self {
        Self(Instant::now())
    }

    /// Milliseconds since the start.
    pub fn millis(&self) -> u64 {
        u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_egfx::pdu::{CapabilitiesV8Flags, RawCapabilitySet};

    use super::*;

    /// The agent runs each native session in a task of its own: the
    /// futures of the relay must be `Send` (checked at compile time).
    #[test]
    fn the_futures_of_the_relay_are_send() {
        fn send<T: Send>(_: &T) {}
        #[allow(dead_code, reason = "compiled, never called")]
        fn check(client: NativeClient, link: RelayLink, transport: Transport, r: &AcceptorResult) {
            send(&NativeClient::open(transport, r));
            send(&client.relay(link));
        }
    }

    #[test]
    fn a_fast_path_length_shorter_than_its_header_is_refused() {
        // Length 1 with one byte of length and an event count byte: the
        // decoder would subtract past zero.
        assert!(inputs(&[0x00, 0x01, 0x01]).is_err());
        assert!(inputs(&[]).is_err());
        assert!(inputs(&[0x04, 0x80]).is_err());
        // Longer than the frame.
        assert!(inputs(&[0x04, 0x10, 0x00]).is_err());
        // A scancode event, key down of 'A' (0x1e): goes through.
        let frame = [0x04, 0x04, 0x00, 0x1e];
        assert!(input_header_fits(&frame));
        assert!(inputs(&frame).is_ok());
    }

    fn advertise(sets: &[CapabilitySet]) -> CapabilitiesAdvertisePdu {
        CapabilitiesAdvertisePdu(sets.iter().map(RawCapabilitySet::from).collect())
    }

    #[test]
    fn a_client_with_avc_gets_the_avc_profile() {
        let profile = client_profile(&advertise(&[
            CapabilitySet::V10_7 {
                flags: CapabilitiesV107Flags::empty(),
            },
            CapabilitySet::V8_1 {
                flags: CapabilitiesV81Flags::AVC420_ENABLED,
            },
            CapabilitySet::V8 {
                flags: CapabilitiesV8Flags::empty(),
            },
        ]));
        assert!(profile.avc444);
        assert!(profile.decoder.contains(DecoderCapabilities::AVC420));
        let offered = profile.offered().unwrap();
        // Only the versions the client advertised.
        assert!(
            offered
                .iter()
                .all(|s| profile.versions.contains(&s.version()))
        );
        assert_eq!(offered[0].version(), CapabilityVersion::V10_7);
    }

    #[test]
    fn a_client_without_avc_gets_tiles_only() {
        let profile = client_profile(&advertise(&[
            CapabilitySet::V10_7 {
                flags: CapabilitiesV107Flags::AVC_DISABLED,
            },
            CapabilitySet::V8 {
                flags: CapabilitiesV8Flags::empty(),
            },
        ]));
        assert!(!profile.avc444);
        assert!(!profile.decoder.contains(DecoderCapabilities::AVC420));
        let offered = profile.offered().unwrap();
        assert!(offered.iter().any(|s| matches!(
            s,
            CapabilitySet::V10_7 { flags } if flags.contains(CapabilitiesV107Flags::AVC_DISABLED)
        )));
    }

    #[test]
    fn no_common_version_is_refused() {
        // A client offering 8.1 with AVC420 only: the AVC420 profile of the
        // agent has 8.1, fine; a client offering 10.1 alone has nothing.
        let profile = ClientProfile {
            decoder: DecoderCapabilities::TILES,
            avc444: false,
            versions: vec![CapabilityVersion::V10_1],
        };
        assert_eq!(profile.offered().unwrap_err().code(), "RDP-E032");
    }

    #[test]
    fn the_latency_percentile_is_bounded() {
        let mut latency = Latency::default();
        assert_eq!(latency.p99(), 0);
        for _ in 0..99 {
            latency.record(Duration::from_micros(150));
        }
        latency.record(Duration::from_secs(1));
        assert_eq!(latency.p99(), 200);
        latency.record(Duration::from_secs(2));
        assert_eq!(latency.p99(), 100_100);
    }
}
