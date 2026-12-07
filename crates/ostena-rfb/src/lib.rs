//! The VNC client of the agent towards the targets (ADR-0029).
//!
//! - **Handshake** ([`handshake`]): RFB 3.3, 3.7 and 3.8 (RFC 6143);
//!   VeNCrypt with an X.509 subtype (TLS 1.3 verified by pin or PKI before
//!   any credential, `ostena-crypto`), or the legacy types declared for the
//!   target: Apple Remote Desktop, VNC Authentication, None, VeNCrypt Plain
//!   (development only). Their cryptography is in
//!   `ostena_crypto::legacy_vnc` (ADR-0009, proposed deviation).
//! - **Server messages** ([`messages`]): decoded one event at a time, every
//!   length bounded before it is awaited; raw, CopyRect, ZRLE and Tight
//!   (without JPEG, never announced) into a [`Framebuffer`] of bounded size;
//!   DesktopSize, ExtendedDesktopSize and LastRect.
//! - **Driver** ([`VncDriver`]): the [`ostena_session::Driver`] of the
//!   session manager; only a scope-checked target can be dialled.
//!
//! No database, no API: the crate is tested and fuzzed alone.
//!
//! Codes: `RFB-E001` to `RFB-E011` ([`RfbError`]).

#![forbid(unsafe_code)]

mod decode;
mod driver;
mod error;
pub mod framebuffer;
#[doc(hidden)]
pub mod fuzz;
pub mod handshake;
pub mod messages;
mod session;
mod wire;

pub use driver::{TargetParams, VncConnection, VncDriver, VncPolicy};
pub use error::RfbError;
pub use framebuffer::{Framebuffer, Limits, Rect};
pub use session::Session;
pub use wire::PixelFormat;
