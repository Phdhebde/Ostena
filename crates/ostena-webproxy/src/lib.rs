//! Isolated proxy of the web applications, mode 1 (ADR-0030), and
//! perimeter proxy of the isolated browser, mode 3 ([`egress`] and
//! [`isolated`], ADR-0013).
//!
//! The agent hands each browser request of a web session to a
//! [`WebSession`]. The engine:
//!
//! - routes by the public host (`<token>.<apps domain>`, one per allowed
//!   origin) and refuses any other ([`site`]);
//! - checks where the request comes from (`Origin`, fetch metadata) and
//!   the read-only mode, then rewrites `Host`, `Origin` and `Referer` and
//!   removes the connection headers, the browser cookies and whatever
//!   belongs to the bastion ([`headers`]);
//! - connects only to the allowed origins, pinned once per session by
//!   `ostena-scope` (single resolution, floor, policy: no DNS rebinding),
//!   over the TLS profile of `ostena-crypto::tls::webapp` (SPKI pin or
//!   PKI);
//! - never follows a redirect: `Location` is translated to the public
//!   origin or refused;
//! - keeps the cookies of the application in a bounded jar of the session
//!   ([`cookie`]): they never reach the browser;
//! - applies the rights of the session: allowed paths, upload and
//!   download ([`rights`]);
//! - authenticates to the application with the account of the access and
//!   its secret, which never reach the browser: Basic, a header, or a login
//!   form whose cookies stay in the jar ([`auth`]), with the hidden fields
//!   of the login page when the application needs them ([`form`]);
//! - carries the assertion of an application that trusts Ostena as its
//!   identity provider ([`identity`], ADR-0047);
//! - relays `WebSocket` connections byte for byte once the application accepted them;
//! - journals every request without body nor header value
//!   ([`journal`], `web-jsonl-v1`);
//! - streams the bodies, without buffering or rewriting them, and imposes
//!   its security headers on every response.
//!
//! No database, no API: tested and fuzzed alone.

#![forbid(unsafe_code)]

pub mod auth;
mod body;
pub mod cookie;
pub mod egress;
mod error;
pub mod form;
pub mod headers;
pub mod identity;
pub mod isolated;
pub mod journal;
pub mod limit;
mod proxy;
pub mod rights;
pub mod site;
mod upstream;
pub mod url;

#[doc(hidden)]
pub mod fuzz;

pub use auth::AppAuth;
pub use error::{Code, Denial, SpecError};
pub use journal::{End, Journal, MemoryJournal, NoJournal, WebEvent};
pub use ostena_crypto::tls::webapp::{PresentedKey, WebTls, WebTrust};
pub use proxy::{ProxyBody, WebSession};
pub use site::{Limits, Mapping, OriginSpec, PublicSite, SessionSpec};
pub use upstream::{BoxError, Pinning, UpstreamBody, presented_key};
pub use url::AppOrigin;
