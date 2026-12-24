//! The relay between the two core nodes of a pair (ADR-0041): `ostena pair
//! run`, a service of its own, under its own account, since it must run
//! while the core of its node is passive or stopped.
//!
//! PostgreSQL has no network listener and encrypts nothing itself. Its
//! streaming replication goes from Unix socket to Unix socket:
//!
//! ```text
//! PostgreSQL B ─ socket ─ relay B ══ TLS 1.3, TCP 8447 ══ relay A ─ socket ─ PostgreSQL A
//!  (standby)                                                                 (primary)
//! ```
//!
//! With a witness (a third machine, `[pair.witness]`), three relays: each
//! also listens on the loopback for the two other PostgreSQL, under the
//! same address everywhere ([`ostena_common::config::pair::loopback`]).
//! What a machine may ask depends on which one it is: the witness never
//! reaches the replication.
//!
//! - [`header`] — the bytes the relays exchange on their own: one to
//!   choose a destination in a fixed list, one to answer;
//! - [`relay`] — the service: both directions, bounded in connections,
//!   memory and time;
//! - [`recordings`] — the messages by which the active core copies its
//!   recordings to the passive one;
//! - [`status`] — its local status socket, for `ostena core pair status`;
//! - [`mark`] — « this node goes on alone », left on the other one, so that
//!   it is not promoted later without what it lacks;
//! - [`keys`] — the keys that both nodes share, from one to the other in a
//!   hybrid envelope, never through the relay.
//!
//! No SQL here: what concerns the state of PostgreSQL is in `ostena-core`.
//! Linux only, like the core: empty elsewhere, but for [`header`],
//! [`keys`] and [`recordings`].

#![forbid(unsafe_code)]

pub mod error;
pub mod header;
pub mod keys;
#[cfg(target_os = "linux")]
mod link;
#[cfg(target_os = "linux")]
mod loopback;
#[cfg(target_os = "linux")]
pub mod mark;
pub mod recordings;
#[cfg(target_os = "linux")]
pub mod relay;
#[cfg(target_os = "linux")]
mod splice;
#[cfg(target_os = "linux")]
pub mod status;

pub use error::PairError;
