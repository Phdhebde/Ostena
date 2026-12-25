//! The targets behind an RD Gateway of the customer (ADR-0049, section 2).
//!
//! The driver knows neither the gateway nor its protocol: [`Upstream`],
//! given by the agent, joins the target and hands over the bytes. What
//! follows is unchanged: the TLS and the CredSSP of the RDP connection are
//! between the agent and the target, and the gateway sees neither the
//! password nor the screen.
//!
//! This module also plays the authentication to the gateway, HTTP
//! Negotiate with **Kerberos only**, because the Kerberos client of the
//! agent lives in this crate ([`kerberos_authorization`]).

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ostena_common::secret::SecretString;
use sspi::generator::GeneratorState;
use sspi::{
    BufferType, ClientRequestFlags, CredentialUse, DataRepresentation, Negotiate, NegotiateConfig,
    SecurityBuffer, Sspi as _, SspiImpl as _,
};
use tokio::io::DuplexStream;
use zeroize::Zeroize as _;

use crate::credssp::{self, Kdcs, carries_ntlm, exchange_with_kdc};
use crate::error::RdpError;

/// The bytes of a target reached through a gateway.
#[derive(Debug)]
pub struct Link {
    /// The connection to the target.
    pub stream: DuplexStream,
    /// The policy of the gateway allows the clipboard.
    pub clipboard: bool,
    /// The policy of the gateway allows the drives.
    pub drives: bool,
}

/// The future of [`Upstream::join`].
pub type Joining<'a> = Pin<Box<dyn Future<Output = Result<Link, RdpError>> + Send + 'a>>;

/// The gateways of the customer that the agent goes through.
pub trait Upstream: Send + Sync + 'static {
    /// Joins the target at `addr`, the address pinned by the scope control,
    /// whose name is `name`; `None` if no gateway covers it: it is then
    /// joined directly.
    fn join<'a>(&'a self, addr: SocketAddr, name: &'a str) -> Option<Joining<'a>>;
}

/// The account of the agent on a gateway.
pub struct GatewayAccount<'a> {
    /// `user@realm` or `DOMAIN\user`.
    pub username: &'a str,
    /// Its password.
    pub password: SecretString,
    /// Name of the agent as a workstation.
    pub workstation: &'a str,
}

/// The value of the `Authorization` header for the gateway `host`: SPNEGO
/// carrying a Kerberos ticket for `HTTP/<host>`, bound by
/// `channel_binding` to the TLS connection that carries the request
/// (`ostena_crypto::tls::channel_binding`).
///
/// # Errors
///
/// [`RdpError::Kerberos`], [`RdpError::Authentication`] when no ticket can
/// be had, [`RdpError::NtlmRefused`] if NTLM would be sent: never.
pub async fn kerberos_authorization(
    account: GatewayAccount<'_>,
    host: &str,
    kdcs: &Kdcs,
    channel_binding: &[u8],
) -> Result<SecretString, RdpError> {
    let failed = |e: sspi::Error| credssp::auth_error(&e);
    let mut client = Negotiate::new_client(NegotiateConfig {
        protocol_config: Box::new(credssp::kerberos_config(kdcs, account.workstation)?),
        package_list: Some("kerberos,!ntlm".to_owned()),
        client_computer_name: account.workstation.to_owned(),
    })
    .map_err(failed)?;
    let identity = credssp::credentials(account.username, &account.password)?;
    let mut credentials = client
        .acquire_credentials_handle()
        .with_credential_use(CredentialUse::Outbound)
        .with_auth_data(&identity)
        .execute(&mut client)
        .map_err(failed)?
        .credentials_handle;
    let spn = format!("HTTP/{host}");
    let mut input = [
        SecurityBuffer::new(Vec::new(), BufferType::Token),
        SecurityBuffer::new(
            channel_bindings(channel_binding),
            BufferType::ChannelBindings,
        ),
    ];
    let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
    {
        // One token is enough: the certificate has already proven the
        // gateway, no answer is asked for.
        let mut builder = client
            .initialize_security_context()
            .with_credentials_handle(&mut credentials)
            .with_context_requirements(ClientRequestFlags::INTEGRITY)
            .with_target_data_representation(DataRepresentation::Native)
            .with_target_name(&spn)
            .with_input(&mut input)
            .with_output(&mut output);
        let mut generator = client
            .initialize_security_context_impl(&mut builder)
            .map_err(failed)?;
        let mut state = generator.start();
        loop {
            match state {
                GeneratorState::Completed(result) => {
                    result.map_err(failed)?;
                    break;
                }
                GeneratorState::Suspended(request) => {
                    let answer = exchange_with_kdc(kdcs, &request).await.map_err(|e| {
                        sspi::Error::new(sspi::ErrorKind::NoAuthenticatingAuthority, e.to_string())
                    });
                    state = generator.resume(answer);
                }
            }
        }
    }
    let [SecurityBuffer { buffer: token, .. }] = &mut output;
    if token.is_empty() || carries_ntlm(token) {
        return Err(RdpError::NtlmRefused(
            "la passerelle en amont n'est jointe qu'avec Kerberos",
        ));
    }
    let mut encoded = STANDARD.encode(&token);
    token.zeroize();
    let value = SecretString::from(format!("Negotiate {encoded}"));
    encoded.zeroize();
    Ok(value)
}

/// `SEC_CHANNEL_BINDINGS` with `data` as its application data: eight
/// little-endian integers, the last two the length and the offset of the
/// data.
fn channel_bindings(data: &[u8]) -> Vec<u8> {
    const HEADER: u32 = 32;
    let mut out = vec![0u8; 24];
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&HEADER.to_le_bytes());
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_binding_is_read_back_by_the_kerberos_client() {
        let read = sspi::channel_bindings::ChannelBindings::from_bytes(channel_bindings(b"tls:x"))
            .unwrap();
        assert_eq!(read.application_data, b"tls:x");
        assert!(read.initiator.is_empty() && read.acceptor.is_empty());
    }

    #[tokio::test]
    async fn without_a_kdc_nothing_is_sent_and_ntlm_is_never_tried() {
        let kdcs = Kdcs {
            realm: "CORP.EXAMPLE.TEST".into(),
            servers: Vec::new(),
        };
        let account = GatewayAccount {
            username: "rdgw@corp.example.test",
            password: "x".to_owned().into(),
            workstation: "OSTENA",
        };
        let refused = kerberos_authorization(account, "rdgw.corp.example.test", &kdcs, b"x")
            .await
            .err()
            .unwrap();
        assert_eq!(refused.code(), "RDP-E006");
    }
}
