//! Isolated browser, mode 3 (ADR-0013): the pages of an application run on
//! the gateway, in a sandbox thrown away with the session, and the person
//! receives images.
//!
//! - `service`: the service `ostena webiso run`, under its own account,
//!   that starts the browsers. It knows no grant, secret nor core;
//! - [`link`]: what the agent and this service say to each other.

pub mod link;
#[cfg(target_os = "linux")]
pub mod service;
