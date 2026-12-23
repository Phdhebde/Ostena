//! The switch of the virtual channels (ADR-0019 sections 5 and 8): the
//! static channels the agent declares to the connector, the reassembly of
//! their chunks ([MS-RDPBCGR] 2.2.6.1, 3.1.5.2.2), bounded, and the
//! encoding of what the agent sends on them.
//!
//! The connector only needs a processor per channel to request it in the
//! GCC blocks and join it ([`Declared`]); after the connection, the session
//! loop owns the channels: [`StaticChannels`] maps each MCS channel
//! identifier to its name and gives the complete messages, which the loop
//! hands to the module of the channel (DRDYNVC here; CLIPRDR and RDPDR with
//! the channels PR). A channel the agent did not declare is never joined.

use std::borrow::Cow;

use ironrdp_core::{Encode, EncodeResult, WriteBuf, WriteCursor, encode_vec, impl_as_any};
use ironrdp_pdu::gcc::ChannelName;
use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
use ironrdp_svc::{
    StaticChannelSet, SvcClientProcessor, SvcMessage, SvcProcessor, SvcServerProcessor,
};

use crate::error::RdpError;

/// Name of the dynamic virtual channel transport ([MS-RDPEDYC]).
pub const DRDYNVC: &str = "drdynvc";

/// Name of the audio output static channel ([MS-RDPEA]). It is declared to
/// the target with `rdpdr` and never served: Windows sends nothing on
/// `rdpdr` to a client that does not advertise it ([MS-RDPEFS] 2.1 and
/// product behaviour note 1).
pub const RDPSND: &str = "rdpsnd";

/// Largest chunk the agent sends ([MS-RDPBCGR] 2.2.7.1.10, the default
/// `VCChunkSize`).
pub const CHUNK: usize = 1600;

/// Largest message reassembled from the chunks of a static channel. The
/// DRDYNVC PDUs of the target fit in one chunk (the dynamic channels do
/// their own fragmentation); the bound leaves room for the clipboard and
/// drive redirection channels.
pub const MAX_STATIC_MESSAGE: usize = 1024 * 1024;

/// A static channel declared to the connector; its data is not processed
/// by it (the session loop routes it).
#[derive(Debug)]
pub struct Declared {
    name: ChannelName,
}

impl Declared {
    /// Declares `name` (at most 7 ASCII characters).
    ///
    /// # Errors
    ///
    /// [`RdpError::Params`] for an invalid name.
    pub fn new(name: &str) -> Result<Self, RdpError> {
        if name.is_empty() || name.len() > 7 || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(RdpError::Params(format!(
                "nom de canal statique « {name} »"
            )));
        }
        let name = ChannelName::from_utf8(name)
            .ok_or_else(|| RdpError::Params(format!("nom de canal statique « {name} »")))?;
        Ok(Self { name })
    }
}

impl_as_any!(Declared);

impl SvcProcessor for Declared {
    fn channel_name(&self) -> ChannelName {
        self.name.clone()
    }

    fn process(&mut self, _payload: &[u8]) -> ironrdp_pdu::PduResult<Vec<SvcMessage>> {
        // Never called: the session loop routes the data of the channel.
        Ok(Vec::new())
    }
}

impl SvcClientProcessor for Declared {}

/// The test target and a future native server declare channels too.
impl SvcServerProcessor for Declared {}

/// Chunk reassembly of one channel.
#[derive(Debug)]
struct Route {
    name: String,
    id: u16,
    expected: Option<usize>,
    data: Vec<u8>,
}

/// The static channels joined, by MCS identifier.
#[derive(Debug, Default)]
pub struct StaticChannels {
    routes: Vec<Route>,
}

impl StaticChannels {
    /// The channels the connector joined, with their identifiers.
    pub fn from_set(set: &StaticChannelSet) -> Self {
        let routes = set
            .iter_by_key()
            .filter_map(|(_, channel)| {
                let name = channel.channel_name();
                let id = set.get_channel_id_by_channel_name(&name)?;
                Some(Route {
                    name: name.as_str()?.to_owned(),
                    id,
                    expected: None,
                    data: Vec::new(),
                })
            })
            .collect();
        Self { routes }
    }

    /// Channels known by name and identifier (tests, fuzzing).
    pub fn with(channels: &[(&str, u16)]) -> Self {
        Self {
            routes: channels
                .iter()
                .map(|(name, id)| Route {
                    name: (*name).to_owned(),
                    id: *id,
                    expected: None,
                    data: Vec::new(),
                })
                .collect(),
        }
    }

    /// The identifier of the channel `name`, if joined.
    pub fn id_of(&self, name: &str) -> Option<u16> {
        self.routes.iter().find(|r| r.name == name).map(|r| r.id)
    }

    /// Whether `id` is a joined static channel.
    pub fn knows(&self, id: u16) -> bool {
        self.routes.iter().any(|r| r.id == id)
    }

    /// Feeds one chunk received on channel `id` (`CHANNEL_PDU_HEADER` and
    /// data); returns the name of the channel and the message once its
    /// last chunk arrives.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] for an unknown channel, a malformed or
    /// compressed chunk (compression is never negotiated), chunks out of
    /// sequence, or a message over [`MAX_STATIC_MESSAGE`].
    pub fn feed(&mut self, id: u16, chunk: &[u8]) -> Result<Option<(&str, Vec<u8>)>, RdpError> {
        let refused = |m: &str| Err(RdpError::Channel(m.to_owned()));
        let Some(route) = self.routes.iter_mut().find(|r| r.id == id) else {
            return refused("données d'un canal non joint");
        };
        let header: ChannelPduHeader = match ironrdp_core::decode(chunk) {
            Ok(h) => h,
            Err(_) => return refused("en-tête de canal statique invalide"),
        };
        let data = &chunk[8..];
        let total = usize::try_from(header.length).unwrap_or(usize::MAX);
        if header
            .flags
            .contains(ChannelControlFlags::PACKET_COMPRESSED)
        {
            return refused("données de canal compressées (non négociées)");
        }
        if total > MAX_STATIC_MESSAGE {
            return refused("message de canal statique trop long");
        }
        let first = header.flags.contains(ChannelControlFlags::FLAG_FIRST);
        let last = header.flags.contains(ChannelControlFlags::FLAG_LAST);
        if first {
            if route.expected.is_some() {
                return refused("début de message avant la fin du précédent");
            }
            route.expected = Some(total);
            route.data.clear();
        } else if route.expected != Some(total) {
            return refused("suite de message sans début");
        }
        if route.data.len() + data.len() > total {
            return refused("morceaux au-delà de la longueur annoncée");
        }
        route.data.extend_from_slice(data);
        if !last {
            return Ok(None);
        }
        if route.data.len() != total {
            return refused("message de canal statique incomplet");
        }
        route.expected = None;
        let message = std::mem::take(&mut route.data);
        Ok(Some((route.name.as_str(), message)))
    }
}

/// Bytes already encoded, as an [`Encode`] value.
struct Raw<'a>(&'a [u8]);

impl Encode for Raw<'_> {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ironrdp_core::ensure_size!(in: dst, size: self.0.len());
        dst.write_slice(self.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "Raw"
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

/// Encodes `message` for the static channel `channel`: chunks of at most
/// [`CHUNK`] bytes, each with its `CHANNEL_PDU_HEADER`, in MCS Send Data
/// Requests from `user` — the frames to write, concatenated.
///
/// # Errors
///
/// [`RdpError::Channel`] if the message is longer than `u32`.
pub fn encode_static(user: u16, channel: u16, message: &[u8]) -> Result<Vec<u8>, RdpError> {
    requests(user, channel, message, ChannelControlFlags::empty())
}

/// [`encode_static`] for `cliprdr`: every chunk also carries
/// `CHANNEL_FLAG_SHOW_PROTOCOL` ([MS-RDPBCGR] 2.2.6.1.1). The clipboard
/// endpoint of Windows reads the channel headers itself, and drops a
/// message that comes without them. The flag is for this channel only:
/// with it, Windows drops the `rdpdr` messages cut in several chunks.
///
/// # Errors
///
/// [`RdpError::Channel`] if the message is longer than `u32`.
pub fn encode_clipboard(user: u16, channel: u16, message: &[u8]) -> Result<Vec<u8>, RdpError> {
    requests(
        user,
        channel,
        message,
        ChannelControlFlags::FLAG_SHOW_PROTOCOL,
    )
}

fn requests(
    user: u16,
    channel: u16,
    message: &[u8],
    flags: ChannelControlFlags,
) -> Result<Vec<u8>, RdpError> {
    let mut out = WriteBuf::new();
    chunked(message, flags, |chunk| {
        ironrdp_pdu::mcs::encode_send_data_request(user, channel, &Raw(chunk), &mut out)
            .map(|_| ())
            .map_err(|e| RdpError::Channel(format!("envoi sur le canal : {e}")))
    })?;
    Ok(out.into_inner())
}

/// Encodes `message` for the static channel `channel` from the server side
/// (native server, ADR-0028): the same chunks in MCS Send Data Indications
/// from `initiator`.
///
/// # Errors
///
/// [`RdpError::Channel`] if the message is longer than `u32`.
pub fn encode_static_indication(
    initiator: u16,
    channel: u16,
    message: &[u8],
) -> Result<Vec<u8>, RdpError> {
    indications(initiator, channel, message, ChannelControlFlags::empty())
}

/// [`encode_static_indication`] for `cliprdr`, with
/// `CHANNEL_FLAG_SHOW_PROTOCOL` like [`encode_clipboard`].
///
/// # Errors
///
/// [`RdpError::Channel`] if the message is longer than `u32`.
pub fn encode_clipboard_indication(
    initiator: u16,
    channel: u16,
    message: &[u8],
) -> Result<Vec<u8>, RdpError> {
    indications(
        initiator,
        channel,
        message,
        ChannelControlFlags::FLAG_SHOW_PROTOCOL,
    )
}

fn indications(
    initiator: u16,
    channel: u16,
    message: &[u8],
    flags: ChannelControlFlags,
) -> Result<Vec<u8>, RdpError> {
    let mut out = Vec::with_capacity(message.len() + 32);
    chunked(message, flags, |chunk| {
        let frame = encode_vec(&ironrdp_pdu::x224::X224(
            ironrdp_pdu::mcs::McsMessage::SendDataIndication(
                ironrdp_pdu::mcs::SendDataIndication {
                    initiator_id: initiator,
                    channel_id: channel,
                    user_data: Cow::Borrowed(chunk),
                },
            ),
        ))
        .map_err(|e| RdpError::Channel(format!("envoi sur le canal : {e}")))?;
        out.extend_from_slice(&frame);
        Ok(())
    })?;
    Ok(out)
}

/// Cuts `message` in chunks of at most [`CHUNK`] bytes, each with its
/// `CHANNEL_PDU_HEADER` (`common` flags on every chunk), handed to `emit`.
fn chunked(
    message: &[u8],
    common: ChannelControlFlags,
    mut emit: impl FnMut(&[u8]) -> Result<(), RdpError>,
) -> Result<(), RdpError> {
    let total =
        u32::try_from(message.len()).map_err(|_| RdpError::Channel("message trop long".into()))?;
    let mut chunk = Vec::with_capacity(8 + CHUNK);
    let mut offset = 0usize;
    loop {
        let end = message.len().min(offset + CHUNK);
        let mut flags = common;
        if offset == 0 {
            flags |= ChannelControlFlags::FLAG_FIRST;
        }
        if end == message.len() {
            flags |= ChannelControlFlags::FLAG_LAST;
        }
        chunk.clear();
        chunk.extend_from_slice(
            &encode_vec(&ChannelPduHeader {
                length: total,
                flags,
            })
            .map_err(|e| RdpError::Channel(format!("en-tête de canal : {e}")))?,
        );
        chunk.extend_from_slice(&message[offset..end]);
        emit(&chunk)?;
        if end == message.len() {
            return Ok(());
        }
        offset = end;
    }
}

/// The user data of an MCS Send Data Indication, if `frame` is one on a
/// channel other than those listed (I/O, message): the chunk of a static
/// channel, with its identifier.
pub fn static_chunk(frame: &[u8]) -> Option<(u16, Cow<'_, [u8]>)> {
    let data = ironrdp_pdu::mcs::decode_send_data_indication(frame).ok()?;
    Some((data.channel_id, Cow::Borrowed(data.user_data)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const USER: u16 = 1007;
    const ID: u16 = 1004;

    /// The frames of `encode_static`, cut into their chunks.
    fn chunks_of(frames: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut rest = frames;
        while !rest.is_empty() {
            let info = ironrdp_pdu::find_size(rest).unwrap().unwrap();
            let (frame, tail) = rest.split_at(info.length);
            let request: ironrdp_pdu::x224::X224<ironrdp_pdu::mcs::McsMessage<'_>> =
                ironrdp_core::decode(frame).unwrap();
            let ironrdp_pdu::mcs::McsMessage::SendDataRequest(r) = request.0 else {
                panic!("send data request expected")
            };
            assert_eq!((r.initiator_id, r.channel_id), (USER, ID));
            out.push(r.user_data.to_vec());
            rest = tail;
        }
        out
    }

    #[test]
    fn declared_names_are_checked() {
        assert!(Declared::new(DRDYNVC).is_ok());
        for bad in ["", "toolongname", "a b", "é"] {
            assert!(Declared::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn chunks_round_trip() {
        for len in [0usize, 1, CHUNK, CHUNK + 1, 5 * CHUNK + 7] {
            let message: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
            let frames = encode_static(USER, ID, &message).unwrap();
            let mut channels = StaticChannels::with(&[(DRDYNVC, ID)]);
            let chunks = chunks_of(&frames);
            assert_eq!(chunks.len(), len.div_ceil(CHUNK).max(1));
            let mut got = None;
            for c in &chunks {
                assert!(got.is_none());
                got = channels
                    .feed(ID, c)
                    .unwrap()
                    .map(|(n, m)| (n.to_owned(), m));
            }
            assert_eq!(got, Some((DRDYNVC.to_owned(), message)));
        }
    }

    #[test]
    fn only_the_clipboard_shows_the_channel_headers() {
        let message = vec![7u8; 2 * CHUNK + 1];
        let shown = |frames: &[u8]| -> Vec<bool> {
            chunks_of(frames)
                .iter()
                .map(|c| {
                    let header: ChannelPduHeader = ironrdp_core::decode(c).unwrap();
                    header
                        .flags
                        .contains(ChannelControlFlags::FLAG_SHOW_PROTOCOL)
                })
                .collect()
        };
        let clipboard = encode_clipboard(USER, ID, &message).unwrap();
        assert_eq!(shown(&clipboard), [true; 3]);
        let other = encode_static(USER, ID, &message).unwrap();
        assert_eq!(shown(&other), [false; 3]);
    }

    fn chunk(total: u32, flags: ChannelControlFlags, data: &[u8]) -> Vec<u8> {
        let mut c = encode_vec(&ChannelPduHeader {
            length: total,
            flags,
        })
        .unwrap();
        c.extend_from_slice(data);
        c
    }

    #[test]
    fn bad_sequences_are_refused() {
        let mut channels = StaticChannels::with(&[(DRDYNVC, ID)]);
        let both = ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST;
        assert!(channels.feed(ID + 1, &chunk(1, both, &[1])).is_err());
        assert!(channels.feed(ID, &chunk(2, both, &[1])).is_err());
        assert!(
            channels
                .feed(ID, &chunk(1, ChannelControlFlags::FLAG_LAST, &[1]))
                .is_err()
        );
        let mut channels = StaticChannels::with(&[(DRDYNVC, ID)]);
        channels
            .feed(ID, &chunk(4, ChannelControlFlags::FLAG_FIRST, &[1, 2]))
            .unwrap();
        assert!(
            channels
                .feed(ID, &chunk(4, ChannelControlFlags::FLAG_FIRST, &[1]))
                .is_err()
        );
        let mut channels = StaticChannels::with(&[(DRDYNVC, ID)]);
        let over = u32::try_from(MAX_STATIC_MESSAGE + 1).unwrap();
        assert!(
            channels
                .feed(ID, &chunk(over, ChannelControlFlags::FLAG_FIRST, &[0]))
                .is_err()
        );
        let compressed = ChannelControlFlags::from_bits_retain(
            both.bits() | ChannelControlFlags::PACKET_COMPRESSED.bits(),
        );
        assert!(channels.feed(ID, &chunk(1, compressed, &[1])).is_err());
        assert!(channels.feed(ID, &[1, 2, 3]).is_err());
    }

    proptest! {
        #[test]
        fn prop_feed_never_panics(chunks in proptest::collection::vec(
            proptest::collection::vec(any::<u8>(), 0..64), 0..8)) {
            let mut channels = StaticChannels::with(&[(DRDYNVC, ID)]);
            for c in &chunks {
                let _ = channels.feed(ID, c);
            }
        }
    }
}
