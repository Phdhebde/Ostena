//! The network protocol of the vault (ADR-0038, sections 3, 4 and 6), and
//! its client side, used by the core and by the agents. The vault itself is
//! `ostena-vault`, which neither the core nor an agent links.
//!
//! One TCP connection, TLS 1.3 ([`ostena_crypto::tls::vault`]), then strict
//! JSON messages, each after its length ([`frame`]). The vault speaks first
//! (`hello`), then answers each request before it reads the next one.
//!
//! - [`message`] — the messages, and what a client signs;
//! - [`release`] — a secret against a grant, and what a core carries;
//! - [`checkout`] — a password shown to a person, and the state of the
//!   accounts;
//! - [`destination`] — where a secret may be presented;
//! - [`token`] — the single-use token of a pairing;
//! - [`client`] — a connection to the vault;
//! - [`line`] — a connection kept open for the next request;
//! - [`store`] — the file that holds the identity of a client;
//! - [`upkeep`] — what a paired client does from time to time.

#![forbid(unsafe_code)]

pub mod checkout;
pub mod client;
pub mod destination;
pub mod error;
pub mod frame;
pub mod id;
pub mod line;
pub mod message;
pub mod release;
pub mod store;
pub mod token;
pub mod upkeep;

pub use error::LinkError;
pub use id::Id;

/// Fuzz entry point: whatever the bytes, no panic, and what decodes is
/// written back and read again to the same value.
pub fn fuzz(data: &[u8]) {
    fn proofs(carried: &release::Carried) {
        let _ = carried.certificate_sha256();
        let _ = carried.renewal_is_signed(&[0; 32]);
        if let release::Carried::Release { request } = carried {
            let _ = request.is_signed();
        }
    }
    fn same<M: message::Message>(data: &[u8]) {
        let Ok(read) = message::decode::<M>(data) else {
            return;
        };
        let written = message::encode(&read).unwrap_or_default();
        assert!(
            message::decode::<M>(&written).is_ok_and(|m| m == read),
            "round trip"
        );
    }
    same::<message::PairRequest>(data);
    same::<message::PeerRequest>(data);
    same::<message::Answer>(data);
    same::<release::Carried>(data);
    match message::decode::<message::PeerRequest>(data) {
        Ok(message::PeerRequest::Release { request }) => {
            proofs(&release::Carried::Release { request });
        }
        Ok(message::PeerRequest::Relay { carried }) => proofs(&carried),
        _ => {}
    }
    let text = ostena_common::secret::SecretBytes::from(data.to_vec());
    let _ = token::PairingToken::parse(&text);
}
