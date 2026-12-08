//! The native RDP server of the Windows agent (ADR-0028): the direct door
//! `account#target` on the listener of the administration zone, the grant
//! as password.
//!
//! - [`login`]: the user name `account#target`;
//! - [`pending`]: the direct grants pushed by the core, kept in memory
//!   until they expire, one per pair;
//! - [`admission`]: the bounds on the connections not yet authenticated;
//! - [`nla`]: CredSSP on the server side, NTLM against the pending grant,
//!   then `TSCredentials`;
//! - [`accept`]: the whole accept sequence on `ironrdp-acceptor`, up to the
//!   end of the finalization.
//!
//! The listener of the agent, the certificate issued by the core, the push
//! of the grants and the relay towards the session that the driver opens
//! come with the agent (ADR-0028 section 9).

pub mod accept;
pub mod admission;
pub mod clip;
pub mod drive;
pub mod dvc;
pub mod login;
pub mod nla;
pub mod output;
pub mod pending;
pub mod relay;
