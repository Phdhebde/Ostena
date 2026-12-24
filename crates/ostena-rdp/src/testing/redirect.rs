//! Server Redirection PDUs for the tests ([MS-RDPBCGR] 2.2.13), written by
//! the encoder of `ironrdp-pdu`, independent of the decoder of the agent.

use ironrdp_core::encode_vec;
use ironrdp_pdu::rdp::headers::{ShareControlHeader, ShareControlPdu};
use ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu;

/// The user data of an Enhanced Security Server Redirection PDU.
pub fn enhanced(pdu: &ServerRedirectionPdu) -> Vec<u8> {
    encode_vec(&ShareControlHeader {
        share_control_pdu: ShareControlPdu::ServerRedirect(pdu.clone()),
        pdu_source: 1002,
        share_id: 0,
    })
    .unwrap()
}
