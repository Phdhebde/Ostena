//! RDP driver of the agent (ADR-0019): the hardened connection sequence
//! towards a Windows target, with the TLS validated by `ostena-crypto`, the
//! CredSSP driven by the agent and a guard on the PDUs that carry security
//! decisions; Auto-Detect, RDS licences and the target profile; the session
//! loop, the switch of the virtual channels and the graphics pipeline in
//! passthrough towards the browser; the native server of the direct door
//! (ADR-0028).
#![forbid(unsafe_code)]

pub mod bitmap;
pub mod browser;
pub mod channels;
pub mod cliprdr;
pub mod connect;
pub mod credssp;
pub mod drdynvc;
pub mod driver;
pub mod egfx;
pub mod entra;
pub mod error;
pub mod farm;
pub mod fuzz;
pub mod guard;
pub mod input;
pub mod keyboard;
pub mod license;
pub mod pipeline;
pub mod profile;
pub mod rdpdr;
pub mod recording;
pub mod redirect;
pub mod remote_app;
pub mod server;
pub mod session;
pub mod smb;
pub mod target_sessions;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod transport;
pub mod upstream;
pub mod zgfx;

pub use error::RdpError;
