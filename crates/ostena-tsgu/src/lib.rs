//! RD Gateway of the Windows agent ([MS-TSGU]), HTTP and WebSocket
//! transports (ADR-0028, door 3), and its client side.
//!
//! The administrator's client (`mstsc`, Windows App, `xfreerdp`) reaches
//! the agent through the gateway with the grant of the portal as PAA
//! cookie (the `gatewayaccesstoken` of a `.rdp` file), or as HTTP Basic
//! password when the agent admits it. The RDP connection carried by the
//! channel goes to the native RDP server of the agent, in memory, never
//! to the host or port the client names.
//!
//! - [`http`]: strict parser of the request head and classification into
//!   a transport (`RDG_OUT_DATA`, `RDG_IN_DATA`, WebSocket upgrade);
//! - [`body`]: the body of the IN channel (chunked or of a given length);
//! - [`packet`]: the packets of [MS-TSGU] and their reassembly;
//! - [`tunnel`]: the tunnel state machine, without I/O;
//! - [`serve`]: the gateway on a TLS connection, the pairing of the two
//!   HTTP connections, and the relay to the RDP server;
//! - [`upstream`]: the other side, the agent as the client of a gateway
//!   that the customer already has (ADR-0049, section 2).
//!
//! Refused (`TSG-E002`): RPC over HTTP, the UDP transport, HTTP NTLM and
//! Negotiate, Basic unless enabled, smart card and SSPI NTLM extended
//! authentication. No database, no API: the crate is tested and fuzzed
//! alone; the agent provides the verification of the grant and the
//! connection to its RDP server ([`serve::Backend`]).

#![forbid(unsafe_code)]

pub mod body;
pub mod error;
pub mod http;
pub mod packet;
pub mod serve;
pub mod tunnel;
pub mod upstream;

#[cfg(any(test, feature = "client"))]
pub mod client;

#[doc(hidden)]
pub mod fuzz;

pub use error::TsgError;

/// A DNS name in its compared form: lower case, without a final dot.
fn dns_form(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// Checks the resource a channel asks for (ADR-0028): its first resource
/// must be the resource of the grant or a name of the agent, compared
/// without regard to case or to a final dot. The port and the alternate
/// resources are ignored: the connection goes to the RDP server of the
/// agent, and the driver joins the target of the grant through the scope
/// control (ADR-0005), never the name the client gave.
///
/// # Errors
///
/// `TSG-E005` if the resource is none of them.
pub fn resource_allowed(
    channel: &packet::ChannelCreate,
    grant_resource: &str,
    agent_names: &[String],
) -> Result<(), TsgError> {
    let asked = channel
        .resources
        .first()
        .map(|r| dns_form(r))
        .unwrap_or_default();
    let allowed = !asked.is_empty()
        && (asked == dns_form(grant_resource) || agent_names.iter().any(|n| dns_form(n) == asked));
    if allowed {
        Ok(())
    } else {
        Err(TsgError::Resource(format!(
            "« {} » n'est ni la ressource du grant ni un nom de la passerelle",
            asked.chars().take(64).collect::<String>()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{ChannelCreate, PROTOCOL_RDP};

    fn channel(name: &str) -> ChannelCreate {
        ChannelCreate {
            resources: vec![name.into()],
            alt_resources: vec!["ailleurs".into()],
            port: 3389,
            protocol: PROTOCOL_RDP,
        }
    }

    #[test]
    fn resource_of_the_grant_or_of_the_agent() {
        let names = vec!["gw1.corp.example".to_owned()];
        assert!(
            resource_allowed(
                &channel("SRV01.corp.example."),
                "srv01.corp.example",
                &names
            )
            .is_ok()
        );
        assert!(resource_allowed(&channel("GW1.corp.example"), "srv01", &names).is_ok());
        let e = resource_allowed(&channel("srv02"), "srv01", &names).unwrap_err();
        assert_eq!(e.code(), "TSG-E005");
        assert!(resource_allowed(&channel(""), "", &[]).is_err());
        let mut none = channel("srv01");
        none.resources.clear();
        assert!(resource_allowed(&none, "srv01", &names).is_err());
    }
}
