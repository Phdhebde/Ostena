//! The client of the dynamic virtual channels ([MS-RDPEDYC]) on the static
//! channel `drdynvc`, written on the PDU codecs of `ironrdp-dvc` (ADR-0019
//! section 5).
//!
//! The client of `ironrdp-dvc` is not used: its reassembly trusts the total
//! length announced by the target (up to 4 GiB), and it would own the
//! channel processors, where the agent relays. Here:
//!
//! - capabilities: answered with version 2 at most (no compression, no
//!   soft-sync, which need version 3);
//! - creation: accepted only for the names the agent serves
//!   ([`Drdynvc::new`]), refused otherwise (`NO_LISTENER`), at most
//!   [`MAX_CHANNELS`] open at once;
//! - data: reassembled per channel up to [`MAX_DVC_MESSAGE`], then handed
//!   to the caller as a [`DvcEvent`] with the name of the channel, so that
//!   each module (graphics here, the display control and the channels of
//!   PR 17 later) gets only its own messages;
//! - compressed data, soft-sync and any malformed PDU end the session
//!   (`RDP-E024`).

use ironrdp_core::{decode, encode_vec};
use ironrdp_dvc::pdu::{
    CapabilitiesResponsePdu, CapsVersion, ClosePdu, CreateResponsePdu, CreationStatus,
    DataFirstPdu, DataPdu, DrdynvcClientPdu, DrdynvcDataPdu, DrdynvcServerPdu,
};

use crate::error::RdpError;

/// Largest message reassembled on a dynamic channel (ADR-0019 section 5:
/// 4 MiB, the bound of a graphics PDU).
pub const MAX_DVC_MESSAGE: usize = 4 * 1024 * 1024;

/// Dynamic channels open at once, at most.
pub const MAX_CHANNELS: usize = 8;

/// Largest data part of a DVC PDU sent by the agent.
const MAX_DATA: usize = DrdynvcDataPdu::MAX_DATA_SIZE;

/// What a PDU of the target meant for the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DvcEvent {
    /// A channel the agent serves is open.
    Opened {
        /// Its identifier.
        id: u32,
        /// Its name.
        name: &'static str,
    },
    /// A complete message on an open channel.
    Message {
        /// Identifier of the channel.
        id: u32,
        /// Its name.
        name: &'static str,
        /// The message.
        data: Vec<u8>,
    },
    /// The target closed a channel.
    Closed {
        /// Its identifier.
        id: u32,
        /// Its name.
        name: &'static str,
    },
}

#[derive(Debug)]
struct Open {
    id: u32,
    name: &'static str,
    reassembly: Reassembly,
}

/// The state of the dynamic channels of a session.
#[derive(Debug)]
pub struct Drdynvc {
    served: &'static [&'static str],
    version: Option<CapsVersion>,
    open: Vec<Open>,
}

fn refused(m: &str) -> RdpError {
    RdpError::Channel(format!("DRDYNVC : {m}"))
}

fn encode(pdu: &DrdynvcClientPdu) -> Result<Vec<u8>, RdpError> {
    encode_vec(pdu).map_err(|e| refused(&format!("encodage : {e}")))
}

impl Drdynvc {
    /// A client that accepts the channels named in `served`.
    pub fn new(served: &'static [&'static str]) -> Self {
        Self {
            served,
            version: None,
            open: Vec::new(),
        }
    }

    /// The identifier of the open channel `name`.
    pub fn id_of(&self, name: &str) -> Option<u32> {
        self.open.iter().find(|o| o.name == name).map(|o| o.id)
    }

    /// Handles one complete message of the static channel: the answers to
    /// send on it go to `replies`, what concerns the session to `events`.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`]: the session ends.
    pub fn process(
        &mut self,
        message: &[u8],
        replies: &mut Vec<Vec<u8>>,
        events: &mut Vec<DvcEvent>,
    ) -> Result<(), RdpError> {
        let pdu: DrdynvcServerPdu =
            decode(message).map_err(|e| refused(&format!("PDU invalide : {e}")))?;
        match pdu {
            DrdynvcServerPdu::Capabilities(request) => {
                if self.version.is_some() {
                    return Err(refused("capacités répétées"));
                }
                let version = match request.version() {
                    CapsVersion::V1 => CapsVersion::V1,
                    _ => CapsVersion::V2,
                };
                self.version = Some(version);
                replies.push(encode(&DrdynvcClientPdu::Capabilities(
                    CapabilitiesResponsePdu::new(version),
                ))?);
            }
            DrdynvcServerPdu::Create(request) => {
                if self.version.is_none() {
                    return Err(refused("création avant les capacités"));
                }
                let id = request.channel_id();
                if self.open.iter().any(|o| o.id == id) {
                    return Err(refused("identifiant de canal déjà ouvert"));
                }
                let served = self
                    .served
                    .iter()
                    .find(|n| **n == request.channel_name())
                    .copied();
                let status = match served {
                    Some(name) if self.open.len() < MAX_CHANNELS => {
                        self.open.push(Open {
                            id,
                            name,
                            reassembly: Reassembly::default(),
                        });
                        events.push(DvcEvent::Opened { id, name });
                        CreationStatus::OK
                    }
                    _ => {
                        tracing::debug!(
                            channel = request.channel_name(),
                            "canal dynamique non servi : refusé"
                        );
                        CreationStatus::NO_LISTENER
                    }
                };
                replies.push(encode(&DrdynvcClientPdu::Create(CreateResponsePdu::new(
                    id, status,
                )))?);
            }
            DrdynvcServerPdu::Close(close) => {
                let id = close.channel_id();
                if let Some(i) = self.open.iter().position(|o| o.id == id) {
                    let open = self.open.swap_remove(i);
                    events.push(DvcEvent::Closed {
                        id,
                        name: open.name,
                    });
                    replies.push(encode(&DrdynvcClientPdu::Close(ClosePdu::new(id)))?);
                }
            }
            DrdynvcServerPdu::Data(data) => self.data(data, events)?,
            DrdynvcServerPdu::SoftSyncRequest(_) => {
                return Err(refused("soft-sync sans version 3"));
            }
            _ => return Err(refused("PDU inconnue")),
        }
        Ok(())
    }

    fn data(&mut self, pdu: DrdynvcDataPdu, events: &mut Vec<DvcEvent>) -> Result<(), RdpError> {
        let id = pdu.channel_id();
        let Some(open) = self.open.iter_mut().find(|o| o.id == id) else {
            return Err(refused("données sur un canal non ouvert"));
        };
        if let Some(data) = open.reassembly.feed(pdu)? {
            events.push(DvcEvent::Message {
                id,
                name: open.name,
                data,
            });
        }
        Ok(())
    }

    /// The DRDYNVC PDUs that carry `message` on the open channel `id`
    /// (one `Data`, or a `DataFirst` and its `Data`).
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] for a channel not open or a message over
    /// [`MAX_DVC_MESSAGE`].
    pub fn encode_message(&self, id: u32, message: &[u8]) -> Result<Vec<Vec<u8>>, RdpError> {
        if !self.open.iter().any(|o| o.id == id) {
            return Err(refused("envoi sur un canal non ouvert"));
        }
        encode_data(id, message)
    }
}

/// The reassembly of the messages of one dynamic channel, bounded by
/// [`MAX_DVC_MESSAGE`] whatever the peer announces (shared by the client
/// side towards the target and the server side towards a native client).
#[derive(Debug, Default)]
pub(crate) struct Reassembly {
    /// Total length announced by `DataFirst`, while a message is reassembled.
    expected: Option<usize>,
    data: Vec<u8>,
}

impl Reassembly {
    /// Feeds one data PDU; the message once complete.
    pub(crate) fn feed(&mut self, pdu: DrdynvcDataPdu) -> Result<Option<Vec<u8>>, RdpError> {
        let complete = match pdu {
            DrdynvcDataPdu::DataFirst(first) => {
                let total = usize::try_from(first.length()).unwrap_or(usize::MAX);
                if self.expected.is_some() {
                    return Err(refused("début de message avant la fin du précédent"));
                }
                if total > MAX_DVC_MESSAGE {
                    return Err(refused("message de canal dynamique trop long"));
                }
                let data = first.into_data();
                if data.len() > total {
                    return Err(refused("premier fragment plus long que le message"));
                }
                if data.len() == total {
                    Some(data)
                } else {
                    self.data.clear();
                    self.data.reserve(total.min(64 * 1024));
                    self.data.extend_from_slice(&data);
                    self.expected = Some(total);
                    None
                }
            }
            DrdynvcDataPdu::Data(data) => match self.expected {
                None => Some(data.into_data()),
                Some(total) => {
                    let data = data.data();
                    if self.data.len() + data.len() > total {
                        return Err(refused("fragments au-delà de la longueur annoncée"));
                    }
                    self.data.extend_from_slice(data);
                    if self.data.len() == total {
                        self.expected = None;
                        Some(std::mem::take(&mut self.data))
                    } else {
                        None
                    }
                }
            },
            _ => return Err(refused("données compressées (non négociées)")),
        };
        if complete.as_ref().is_some_and(|d| d.len() > MAX_DVC_MESSAGE) {
            return Err(refused("message de canal dynamique trop long"));
        }
        Ok(complete)
    }
}

/// The data PDUs that carry `message` on channel `id` (one `Data`, or a
/// `DataFirst` and its `Data`): the same bytes in both directions.
pub(crate) fn encode_data(id: u32, message: &[u8]) -> Result<Vec<Vec<u8>>, RdpError> {
    let encode =
        |pdu: &DrdynvcDataPdu| encode_vec(pdu).map_err(|e| refused(&format!("encodage : {e}")));
    if message.len() > MAX_DVC_MESSAGE {
        return Err(refused("message trop long"));
    }
    if message.len() <= MAX_DATA {
        return Ok(vec![encode(&DrdynvcDataPdu::Data(DataPdu::new(
            id,
            message.to_vec(),
        )))?]);
    }
    let total = u32::try_from(message.len()).map_err(|_| refused("message trop long"))?;
    // The first fragment leaves room for the length field.
    let first_len = MAX_DATA - 4;
    let mut out = vec![encode(&DrdynvcDataPdu::DataFirst(DataFirstPdu::new(
        id,
        total,
        message[..first_len].to_vec(),
    )))?];
    for part in message[first_len..].chunks(MAX_DATA) {
        out.push(encode(&DrdynvcDataPdu::Data(DataPdu::new(
            id,
            part.to_vec(),
        )))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp_dvc::pdu::{CapabilitiesRequestPdu, CreateRequestPdu};
    use proptest::prelude::*;

    const GFX: &str = "Microsoft::Windows::RDS::Graphics";
    const SERVED: &[&str] = &[GFX];

    fn server(pdu: &DrdynvcServerPdu) -> Vec<u8> {
        encode_vec(pdu).unwrap()
    }

    fn opened() -> Drdynvc {
        let mut dvc = Drdynvc::new(SERVED);
        let (mut replies, mut events) = (Vec::new(), Vec::new());
        dvc.process(
            &server(&DrdynvcServerPdu::Capabilities(
                CapabilitiesRequestPdu::new(CapsVersion::V3, Some([0; 4])),
            )),
            &mut replies,
            &mut events,
        )
        .unwrap();
        let reply: DrdynvcClientPdu = decode(&replies[0]).unwrap();
        assert_eq!(
            reply,
            DrdynvcClientPdu::Capabilities(CapabilitiesResponsePdu::new(CapsVersion::V2))
        );
        dvc.process(
            &server(&DrdynvcServerPdu::Create(CreateRequestPdu::new(
                3,
                GFX.into(),
            ))),
            &mut replies,
            &mut events,
        )
        .unwrap();
        assert_eq!(events, [DvcEvent::Opened { id: 3, name: GFX }]);
        dvc
    }

    /// What the agent sends is what the target reads back, fragments
    /// included.
    #[test]
    fn messages_round_trip_through_fragments() {
        for len in [0usize, 1, MAX_DATA, MAX_DATA + 1, 3 * MAX_DATA + 5] {
            let mut dvc = opened();
            let message: Vec<u8> = (0..len).map(|i| u8::try_from(i % 253).unwrap()).collect();
            let (mut replies, mut events) = (Vec::new(), Vec::new());
            for pdu in dvc.encode_message(3, &message).unwrap() {
                // Client data PDUs decode as server data PDUs (same layout).
                dvc.process(&pdu, &mut replies, &mut events).unwrap();
            }
            assert_eq!(
                events,
                [DvcEvent::Message {
                    id: 3,
                    name: GFX,
                    data: message
                }]
            );
        }
    }

    #[test]
    fn unknown_channels_are_refused_and_bounds_hold() {
        let mut dvc = opened();
        let (mut replies, mut events) = (Vec::new(), Vec::new());
        dvc.process(
            &server(&DrdynvcServerPdu::Create(CreateRequestPdu::new(
                9,
                "rdpdr".into(),
            ))),
            &mut replies,
            &mut events,
        )
        .unwrap();
        let reply: DrdynvcClientPdu = decode(replies.last().unwrap()).unwrap();
        assert_eq!(
            reply,
            DrdynvcClientPdu::Create(CreateResponsePdu::new(9, CreationStatus::NO_LISTENER))
        );
        assert_eq!(events, []);
        // Data on a channel never opened.
        let data = server(&DrdynvcServerPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(
            9,
            vec![1],
        ))));
        assert!(dvc.process(&data, &mut replies, &mut events).is_err());
        // An announced total over the bound, before any allocation.
        let mut dvc = opened();
        let first = server(&DrdynvcServerPdu::Data(DrdynvcDataPdu::DataFirst(
            DataFirstPdu::new(3, u32::MAX, vec![0; 10]),
        )));
        assert!(dvc.process(&first, &mut replies, &mut events).is_err());
        // More fragments than announced.
        let mut dvc = opened();
        let first = server(&DrdynvcServerPdu::Data(DrdynvcDataPdu::DataFirst(
            DataFirstPdu::new(3, 12, vec![0; 10]),
        )));
        dvc.process(&first, &mut replies, &mut events).unwrap();
        let more = server(&DrdynvcServerPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(
            3,
            vec![0; 3],
        ))));
        assert!(dvc.process(&more, &mut replies, &mut events).is_err());
        // Creation before the capabilities.
        let mut fresh = Drdynvc::new(SERVED);
        assert!(
            fresh
                .process(
                    &server(&DrdynvcServerPdu::Create(CreateRequestPdu::new(
                        3,
                        GFX.into()
                    ))),
                    &mut replies,
                    &mut events
                )
                .is_err()
        );
    }

    #[test]
    fn close_is_answered_and_reported() {
        let mut dvc = opened();
        let (mut replies, mut events) = (Vec::new(), Vec::new());
        dvc.process(
            &server(&DrdynvcServerPdu::Close(ClosePdu::new(3))),
            &mut replies,
            &mut events,
        )
        .unwrap();
        assert_eq!(events, [DvcEvent::Closed { id: 3, name: GFX }]);
        assert_eq!(dvc.id_of(GFX), None);
    }

    proptest! {
        #[test]
        fn prop_process_never_panics(messages in proptest::collection::vec(
            proptest::collection::vec(any::<u8>(), 0..80), 0..10)) {
            let mut dvc = opened();
            let (mut replies, mut events) = (Vec::new(), Vec::new());
            for m in &messages {
                let _ = dvc.process(m, &mut replies, &mut events);
            }
        }
    }
}
