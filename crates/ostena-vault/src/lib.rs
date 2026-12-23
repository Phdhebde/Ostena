//! The vault (ADR-0038): a role of the `ostena` binary, on a machine of its
//! own, that keeps the secrets of the targets out of the gateways.
//!
//! This first half holds:
//!
//! - [`vault`] — unsealing by the custodians, master keys and their
//!   rotation, change of custodians;
//! - [`secrets`] — the sheets and the versions of the secrets, encrypted
//!   and authenticated before they are written ([`ostena_crypto::vault`]);
//! - [`db`] — the PostgreSQL database of the vault, with its own roles and
//!   migrations;
//! - [`service`] and [`control`] — the running role and its local socket.
//!
//! Not here yet: the sealed journal, without which the service refuses the
//! production mode ([`VaultError::NoJournal`]); the network listener,
//! pairing and release of secrets; the rotation of passwords.
//!
//! No dependency on `ostena-core`, nor the reverse. Linux only, like the
//! core: empty elsewhere.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

pub mod control;
pub mod db;
pub mod error;
pub mod id;
pub mod secrets;
pub mod service;
pub mod sheet;
#[cfg(feature = "testing")]
pub mod testing;
pub mod vault;

pub use error::VaultError;
pub use id::Id;
