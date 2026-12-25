//! Isolated browser, mode 3 (ADR-0013): the pages of an application run on
//! the gateway, in a sandbox thrown away with the session, and the person
//! receives images.
//!
//! - `service`: the service `ostena webiso run`, under its own account,
//!   that starts the browsers. It knows no grant, secret nor core;
//! - [`link`]: what the agent and this service say to each other;
//! - [`bridge`]: in the agent, from the protocol of the browser ([`cdp`]) to
//!   the frames of the portal, with its keys ([`keys`]) and the rights of
//!   the session on each request ([`control`]) and its [`recording`].

pub mod bridge;
pub mod cdp;
pub mod control;
pub mod files;
pub mod keys;
pub mod link;
pub mod recording;
#[cfg(target_os = "linux")]
pub mod service;
