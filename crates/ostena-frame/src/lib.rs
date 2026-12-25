//! Versioned binary framing between the gateway and the browser (ADR-0006).
//!
//! `no_std` + `alloc`, without dependencies: the same crate is built for the
//! gateway and, in WebAssembly, for `ostena-web-client`.
//!
//! - [`header`] — the frozen 16-byte header and the type table (direction,
//!   class, maximum length, fragmentation, first version): the v1 types,
//!   and the terminal (input, output, size) and graphics types of v2;
//! - [`payload`] — typed payloads, read in place;
//! - [`codec`] — zero-copy, allocation-free decoding, and encoding;
//! - [`session`] — version negotiation and receive-side state;
//! - [`scheduler`] — priority scheduling (inputs before display) and
//!   sequence numbering, without a runtime;
//! - [`reassembly`] — bounded reassembly of fragmented messages;
//! - [`resume`] — what is kept and sent again when a session goes on over
//!   another connection.
//!
//! No frame carries a lasting secret: authentication happens in the WebSocket
//! handshake, before the first frame. The code of a `SignInAnswer` serves
//! once, and only the agent that asked for it can use it (PKCE).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod codec;
mod error;
pub mod header;
pub mod payload;
pub mod reassembly;
pub mod resume;
pub mod scheduler;
pub mod session;

#[doc(hidden)]
pub mod fuzz;

pub use codec::{Decoded, Frame, decode_message, decode_stream, encode};
pub use error::{Code, FrameError};
pub use header::{
    CURRENT_VERSION, Class, Direction, Flags, FrameType, HEADER_LEN, Header, MAX_FRAGMENT,
    MAX_NOTICE, MAX_SIGN_IN, MAX_TERMINAL_INPUT,
};
pub use payload::{DecoderCapabilities, GraphicsAck, GraphicsKind, Payload, SessionFunctions};
pub use reassembly::{Message, Reassembler};
pub use scheduler::{Limits, Outgoing, Scheduler, Sender};
pub use session::{Receiver, SUPPORTED_VERSIONS, negotiate};
