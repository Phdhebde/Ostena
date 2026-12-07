//! The server side of the dynamic virtual channels ([MS-RDPEDYC]) towards
//! a native client, on the static channel `drdynvc` it joined: the agent
//! opens only the graphics channel ([MS-RDPEGFX]), and nothing else
//! (ADR-0028 section 4: a channel not granted is never declared).
//!
//! - capabilities: version 1 asked (no priority charges, no compression,
//!   no soft-sync); the client answers 1, 2 or 3, all read the same here;
//! - creation of the graphics channel once the capabilities are answered;
//!   a client that refuses it is served by bitmaps;
//! - data from the client: reassembled up to `MAX_DVC_MESSAGE`; a channel
//!   the agent did not open, compressed data, a creation request from the
//!   client or any malformed PDU end the session (`RDP-E024`).

use ironrdp_core::{decode, encode_vec};
use ironrdp_dvc::pdu::{
    CapabilitiesRequestPdu, CapsVersion, ClosePdu, CreateRequestPdu, CreationStatus,
    DrdynvcClientPdu, DrdynvcServerPdu,
};

use crate::drdynvc::{Reassembly, encode_data};
use crate::egfx;
use crate::error::RdpError;

/// Identifier of the graphics channel towards the client.
pub const GRAPHICS_ID: u32 = 1;

/// The state of the graphics channel towards the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphicsState {
    /// The capabilities are asked.
    Capabilities,
    /// The creation of the channel is asked.
    Creating,
    /// Open.
    Open,
    /// Refused or closed by the client: bitmaps only.
    Refused,
}

/// What a message of the client meant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// The graphics channel is open.
    GraphicsOpened,
    /// The client refused or closed the graphics channel.
    GraphicsRefused,
    /// A complete message on the graphics channel.
    Graphics(Vec<u8>),
}

/// The dynamic channels of one native client.
#[derive(Debug)]
pub struct ServerDvc {
    state: GraphicsState,
    reassembly: Reassembly,
}

impl Default for ServerDvc {
    fn default() -> Self {
        Self::new()
    }
}

fn refused(m: &str) -> RdpError {
    RdpError::Channel(format!("DRDYNVC du client : {m}"))
}

fn encode(pdu: &DrdynvcServerPdu) -> Result<Vec<u8>, RdpError> {
    encode_vec(pdu).map_err(|e| refused(&format!("encodage : {e}")))
}

impl ServerDvc {
    /// Before the capabilities.
    pub fn new() -> Self {
        Self {
            state: GraphicsState::Capabilities,
            reassembly: Reassembly::default(),
        }
    }

    /// The state of the graphics channel.
    pub fn state(&self) -> GraphicsState {
        self.state
    }

    /// The first message to send on `drdynvc`: the capabilities request.
    ///
    /// # Errors
    ///
    /// Never in practice (encoding of fixed values).
    pub fn start(&self) -> Result<Vec<u8>, RdpError> {
        encode(&DrdynvcServerPdu::Capabilities(
            CapabilitiesRequestPdu::new(CapsVersion::V1, None),
        ))
    }

    /// Handles one complete message of the client on `drdynvc`: what to
    /// send back goes to `replies`.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`]: the session ends.
    pub fn process(
        &mut self,
        message: &[u8],
        replies: &mut Vec<Vec<u8>>,
    ) -> Result<Option<ClientEvent>, RdpError> {
        let pdu: DrdynvcClientPdu =
            decode(message).map_err(|e| refused(&format!("PDU invalide : {e}")))?;
        match pdu {
            DrdynvcClientPdu::Capabilities(_) => {
                if self.state != GraphicsState::Capabilities {
                    return Err(refused("capacités répétées"));
                }
                self.state = GraphicsState::Creating;
                replies.push(encode(&DrdynvcServerPdu::Create(CreateRequestPdu::new(
                    GRAPHICS_ID,
                    egfx::CHANNEL.to_owned(),
                )))?);
                Ok(None)
            }
            DrdynvcClientPdu::Create(response) => {
                if self.state != GraphicsState::Creating || response.channel_id() != GRAPHICS_ID {
                    return Err(refused("réponse de création inattendue"));
                }
                if response.creation_status() == CreationStatus::OK {
                    self.state = GraphicsState::Open;
                    Ok(Some(ClientEvent::GraphicsOpened))
                } else {
                    self.state = GraphicsState::Refused;
                    Ok(Some(ClientEvent::GraphicsRefused))
                }
            }
            DrdynvcClientPdu::Close(close) => {
                if close.channel_id() != GRAPHICS_ID || self.state != GraphicsState::Open {
                    return Ok(None);
                }
                self.state = GraphicsState::Refused;
                replies.push(encode(&DrdynvcServerPdu::Close(ClosePdu::new(
                    GRAPHICS_ID,
                )))?);
                Ok(Some(ClientEvent::GraphicsRefused))
            }
            DrdynvcClientPdu::Data(data) => {
                if data.channel_id() != GRAPHICS_ID || self.state != GraphicsState::Open {
                    return Err(refused("données sur un canal non ouvert"));
                }
                Ok(self.reassembly.feed(data)?.map(ClientEvent::Graphics))
            }
            _ => Err(refused("PDU non admise")),
        }
    }

    /// The DRDYNVC PDUs that carry `message` on the graphics channel.
    ///
    /// # Errors
    ///
    /// [`RdpError::Channel`] if the channel is not open or the message is
    /// too long.
    pub fn graphics(&self, message: &[u8]) -> Result<Vec<Vec<u8>>, RdpError> {
        if self.state != GraphicsState::Open {
            return Err(refused("canal graphique non ouvert"));
        }
        encode_data(GRAPHICS_ID, message)
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_dvc::pdu::{
        CapabilitiesResponsePdu, CreateResponsePdu, DataFirstPdu, DataPdu, DrdynvcDataPdu,
    };
    use proptest::prelude::*;

    use super::*;

    fn client(pdu: &DrdynvcClientPdu) -> Vec<u8> {
        encode_vec(pdu).unwrap()
    }

    fn open() -> ServerDvc {
        let mut dvc = ServerDvc::new();
        let mut replies = Vec::new();
        let caps = client(&DrdynvcClientPdu::Capabilities(
            CapabilitiesResponsePdu::new(CapsVersion::V2),
        ));
        assert_eq!(dvc.process(&caps, &mut replies).unwrap(), None);
        let DrdynvcServerPdu::Create(create) = decode(&replies[0]).unwrap() else {
            panic!("create request expected");
        };
        assert_eq!(create.channel_id(), GRAPHICS_ID);
        let created = client(&DrdynvcClientPdu::Create(CreateResponsePdu::new(
            GRAPHICS_ID,
            CreationStatus::OK,
        )));
        assert_eq!(
            dvc.process(&created, &mut replies).unwrap(),
            Some(ClientEvent::GraphicsOpened)
        );
        dvc
    }

    #[test]
    fn the_graphics_channel_opens_then_carries_messages_both_ways() {
        let mut dvc = open();
        let DrdynvcServerPdu::Capabilities(_) = decode(&dvc.start().unwrap()).unwrap() else {
            panic!("capabilities request expected");
        };
        // A long message is split, and read back whole by the client side.
        let message: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let pdus = dvc.graphics(&message).unwrap();
        assert!(pdus.len() > 1);
        let mut back = Reassembly::default();
        let mut whole = None;
        for pdu in &pdus {
            let DrdynvcServerPdu::Data(data) = decode(pdu).unwrap() else {
                panic!("data expected");
            };
            whole = back.feed(data).unwrap().or(whole);
        }
        assert_eq!(whole.unwrap(), message);
        // From the client: a fragmented acknowledgement.
        let first = client(&DrdynvcClientPdu::Data(DrdynvcDataPdu::DataFirst(
            DataFirstPdu::new(GRAPHICS_ID, 6, vec![1, 2, 3]),
        )));
        let next = client(&DrdynvcClientPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(
            GRAPHICS_ID,
            vec![4, 5, 6],
        ))));
        let mut replies = Vec::new();
        assert_eq!(dvc.process(&first, &mut replies).unwrap(), None);
        assert_eq!(
            dvc.process(&next, &mut replies).unwrap(),
            Some(ClientEvent::Graphics(vec![1, 2, 3, 4, 5, 6]))
        );
    }

    #[test]
    fn a_refused_channel_means_bitmaps() {
        let mut dvc = ServerDvc::new();
        let mut replies = Vec::new();
        let caps = client(&DrdynvcClientPdu::Capabilities(
            CapabilitiesResponsePdu::new(CapsVersion::V1),
        ));
        dvc.process(&caps, &mut replies).unwrap();
        let refused = client(&DrdynvcClientPdu::Create(CreateResponsePdu::new(
            GRAPHICS_ID,
            CreationStatus::NO_LISTENER,
        )));
        assert_eq!(
            dvc.process(&refused, &mut replies).unwrap(),
            Some(ClientEvent::GraphicsRefused)
        );
        assert_eq!(dvc.state(), GraphicsState::Refused);
        assert!(dvc.graphics(&[0; 8]).is_err());
    }

    #[test]
    fn data_on_a_channel_not_opened_ends_the_session() {
        let mut dvc = open();
        let other = client(&DrdynvcClientPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(
            7,
            vec![0; 4],
        ))));
        assert!(dvc.process(&other, &mut Vec::new()).is_err());
        let mut fresh = ServerDvc::new();
        let early = client(&DrdynvcClientPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(
            GRAPHICS_ID,
            vec![0; 4],
        ))));
        assert!(fresh.process(&early, &mut Vec::new()).is_err());
    }

    proptest! {
        /// Arbitrary bytes from the client never panic.
        #[test]
        fn arbitrary_client_messages_never_panic(
            messages in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..8)
        ) {
            let mut dvc = open();
            for m in &messages {
                let _ = dvc.process(m, &mut Vec::new());
            }
        }
    }
}
