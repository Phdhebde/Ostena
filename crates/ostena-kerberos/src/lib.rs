//! Kerberos acceptor for HTTP `Negotiate` (RFC 4559), the single sign-on of
//! the portal (ADR-0021, amendment of 2026-11-30).
//!
//! - **Tokens**: SPNEGO (RFC 4178) whose first mechanism is Kerberos, or a
//!   bare Kerberos GSS token (RFC 4121). NTLM is refused (`KRB-E002`).
//! - **Messages**: `AP-REQ`, `Ticket`, `EncTicketPart`, `Authenticator`
//!   read, `AP-REP` written, in a strict DER subset, fuzzed
//!   (`fuzz/fuzz_targets/kerberos_token.rs`, `kerberos_keytab.rs`).
//! - **Cryptography**: through `ostena-crypto`, `aes256-cts-hmac-sha384-192`
//!   (RFC 8009), preferred, and the AES-SHA1 types of Active Directory
//!   (RFC 3962, a deviation of ADR-0009) unless the realm requires SHA-2;
//!   never RC4 or DES.
//! - **Keys**: a keytab per realm, a secret read once ([`Keytab`]).
//! - **Checks**: realm and service, ticket validity, clock skew, client
//!   realm, replay cache ([`Acceptor`]).
//!
//! No network, no database: the core hands the decoded token and maps
//! the client to its identity source.

#![forbid(unsafe_code)]

mod acceptor;
mod der;
mod error;
mod keytab;
mod messages;
mod spnego;
#[cfg(feature = "testing")]
pub mod testing;

pub use acceptor::{
    Accepted, Acceptor, AcceptorConfig, DEFAULT_MAX_SKEW_SECS, MAX_REPLAY_ENTRIES, accept,
};
pub use error::KerberosError;
pub use keytab::{Keytab, KeytabEntry, MAX_KEYTAB};
pub use messages::{ApReq, EncryptedData, PrincipalName, Ticket};
pub use spnego::{InitialToken, MAX_TOKEN, parse_initial, response_ap_rep};

/// Entry points of the fuzz targets (`fuzz/fuzz_targets/kerberos_*.rs`).
pub mod fuzz {
    use ostena_common::secret::SecretBytes;

    /// Parses `data` as an initial token, then its `AP-REQ`; also as an
    /// answer token, and as the decrypted parts of a ticket; and opens it
    /// as a ciphertext under a fixed key of each admitted type (17, 18,
    /// 20), which must refuse it without panicking.
    pub fn token(data: &[u8]) {
        for (etype, len) in [(17, 16), (18, 32), (20, 32)] {
            if let Ok(key) = ostena_crypto::kerberos::KerberosKey::new(
                etype,
                SecretBytes::from(vec![0x5Au8; len]),
            ) {
                let _ = key.decrypt(2, data);
            }
        }
        if let Ok(initial) = crate::parse_initial(data) {
            let _ = crate::ApReq::parse(initial.ap_req);
        }
        let _ = crate::ApReq::parse(data);
        let _ = crate::response_ap_rep(data);
        let _ = crate::messages::EncTicketPart::parse(data);
        let _ = crate::messages::Authenticator::parse(data);
    }

    /// Parses `data` as a keytab file.
    pub fn keytab(data: &[u8]) {
        let _ = crate::Keytab::parse(&SecretBytes::from(data.to_vec()));
    }
}
