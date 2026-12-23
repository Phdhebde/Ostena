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
//! - **Native listener** ([`server`], [`relay`]): the administrator's VNC
//!   client in RFB 3.7 or 3.8 with VeNCrypt X509Plain only, TLS 1.3 of the
//!   native listener profile, the grant as the password; its messages
//!   bounded and filtered, the updates of the target relayed as raw
//!   rectangles in the format of the client (ADR-0029, section 8).
//!
//! - **Portal** ([`browser`]): the VNC desktop of the portal over
//!   `ostena-frame`, the screen as bitmap updates the WebAssembly module
//!   paints, the inputs as keysyms (ADR-0029, section 9).
//!
//! - **Recording** ([`recording`]): the screen of a session, encoded in
//!   H.264 at a low frame rate and written in the recording format of the
//!   agent (ADR-0029, section 10), for the bridge and the relay alike.
//!
//! No database, no API: the crate is tested and fuzzed alone.
//!
//! Codes: `RFB-E001` to `RFB-E016` ([`RfbError`]).

#![forbid(unsafe_code)]

pub mod browser;
mod decode;
mod driver;
mod error;
pub mod framebuffer;
#[doc(hidden)]
pub mod fuzz;
pub mod handshake;
pub mod messages;
pub mod recording;
pub mod relay;
pub mod server;
mod session;
mod wire;

pub use driver::{TargetParams, VncConnection, VncDriver, VncPolicy};
pub use error::RfbError;
pub use framebuffer::{Framebuffer, Limits, Rect};
pub use session::Session;
pub use wire::PixelFormat;
