//! The vault (ADR-0038): a role of the `ostena` binary, on a machine of its
//! own, that keeps the secrets of the targets out of the gateways.
//!
//! It holds:
//!
//! - [`vault`] — unsealing by the custodians, master keys and their
//!   rotation, change of custodians;
//! - [`secrets`] — the sheets and the versions of the secrets, encrypted
//!   and authenticated before they are written ([`ostena_crypto::vault`]);
//! - [`journal`] — the sealed journal: a chain of its own, signed heads;
//! - [`peers`] and [`net`] — the core and the agents: their pairing, their
//!   certificates, the network listener ([`ostena_vault_proto`]);
//! - [`release`] — a secret, or an SSH certificate, against a grant: the
//!   seven checks;
//! - [`rotation`] — the change of a password on its target, without ever
//!   losing the valid one;
//! - [`checkout`] — a password shown to a person, then changed;
//! - [`db`] — the PostgreSQL database of the vault, with its own roles and
//!   migrations;
//! - [`service`] and [`control`] — the running role and its local socket.
//!
//! No dependency on `ostena-core`, nor the reverse. Linux only, like the
//! core: empty elsewhere.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod backup;
pub mod checkout;
pub mod control;
pub mod db;
pub mod error;
pub mod journal;
pub mod net;
pub mod peers;
pub mod release;
pub mod rotation;
pub mod secrets;
pub mod service;
pub mod sheet;
pub mod ssh;
#[cfg(feature = "testing")]
pub mod testing;
pub mod vault;

pub use error::VaultError;
pub use ostena_vault_proto::id::{self, Id};
