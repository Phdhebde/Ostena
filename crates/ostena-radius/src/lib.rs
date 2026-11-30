//! RADIUS second factor of the core (ADR-0021, amendment of 2026-11-30):
//! RADIUS/1.1 (RFC 9765) over `RadSec` (RFC 6614), and nothing else.
//!
//! - **Transport**: TLS 1.3 on the frozen tunnel profile, mutual
//!   authentication, ALPN `radius/1.1` required
//!   ([`ostena_crypto::tls::radius`]). A server that does not select
//!   RADIUS/1.1 is refused (`RAD-E003`): classic RADIUS and its MD5
//!   (shared secret, Response Authenticator, User-Password obfuscation)
//!   are never used, and the `BlastRADIUS` forgery has nothing to forge.
//! - **Packets**: `Access-Request` (`User-Name`, `User-Password` in clear
//!   inside TLS, `NAS-Identifier`) written; `Access-Accept`,
//!   `Access-Reject`, `Access-Challenge` and `Protocol-Error` read, with
//!   the token of RFC 9765 section 4. Strict lengths, fuzzed
//!   (`fuzz/fuzz_targets/radius_packet.rs`).
//! - **Servers**: tried in order while unreachable; a verdict is final.
//!
//! No database: the core hands the user name and the code.

#![forbid(unsafe_code)]

mod client;
mod error;
mod packet;
#[cfg(feature = "testing")]
pub mod testing;

pub use client::{Client, ClientSettings, DEFAULT_PORT, RadiusServer, Verdict};
pub use error::RadiusError;
pub use packet::{MAX_CODE, MAX_PACKET, MAX_USER_NAME, Packet, access_request, attr, code};

/// Entry points of the fuzz targets.
pub mod fuzz {
    /// A packet as the client reads it.
    pub fn packet(data: &[u8]) {
        if let Ok(p) = crate::Packet::parse(data) {
            let _ = p.attribute(crate::attr::REPLY_MESSAGE);
            let _ = p.verdict();
        }
        let _ = crate::packet::frame_length(data);
    }
}
