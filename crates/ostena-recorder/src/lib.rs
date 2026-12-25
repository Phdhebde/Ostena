//! Session recordings (ADR-0016, ADR-0023).
//!
//! The agent captures what a session shows (terminal output and window
//! sizes) and streams it to the core, which stores it as an asciicast v2
//! file and seals its SHA-256 in the audit chain. The agent keeps nothing.
//!
//! - [`event`] — the recorded events and their bounds;
//! - [`wire`] — the agent-to-core stream: canonical frames, strict
//!   streaming decoder;
//! - [`cast`] — the deterministic asciicast v2 writer of the core, hashed as
//!   it is written;
//! - [`resume`] — the state from which another writer goes on;
//! - [`mkv`] and [`graphics`] — the recording of an RDP session (ADR-0023):
//!   Matroska written live by the agent, read back strictly by the core,
//!   the verifier and the player of the portal; with a VNC profile
//!   (ADR-0029), the screen recorded by the agent, and a web profile
//!   (ADR-0013), the images and the requests of an isolated browser;
//! - [`jpeg`] — the size of the images of an isolated browser (ADR-0013);
//! - [`h264`] — the encoder of the recorded VNC screen: lossless
//!   macroblocks, low frame rate, no dependency;
//! - [`search`] — what a recording lets one search for (ADR-0046).
//!
//! No I/O of its own besides [`std::io::Write`], no runtime, no database:
//! the decoder runs on untrusted input and is fuzzed on its own.

#![forbid(unsafe_code)]

#[cfg(feature = "seal")]
pub mod cast;
mod error;
pub mod event;
pub mod graphics;
pub mod h264;
pub mod jpeg;
pub mod mkv;
#[cfg(feature = "seal")]
pub mod resume;
pub mod search;
pub mod web;
pub mod wire;

#[doc(hidden)]
pub mod fuzz;

#[cfg(feature = "seal")]
pub use cast::{CastWriter, Sealed};
pub use error::RecorderError;
pub use event::{EndReason, Event, Exit, Frame, NoteKind};
#[cfg(feature = "seal")]
pub use resume::CastState;
pub use wire::{Decoder, Limits, encode};
