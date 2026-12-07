//! Isolated proxy of the web applications, mode 1 (ADR-0030).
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
//!   origin or refused, and the cookies of the application never reach the
//!   browser;
//! - streams the bodies, without buffering or rewriting them, and imposes
//!   its security headers on every response.
//!
//! No database, no API: tested and fuzzed alone.

#![forbid(unsafe_code)]

mod error;
pub mod headers;
mod proxy;
pub mod site;
mod upstream;
pub mod url;

#[doc(hidden)]
pub mod fuzz;

pub use error::{Code, Denial, SpecError};
pub use ostena_crypto::tls::webapp::WebTrust;
pub use proxy::{ProxyBody, WebSession};
pub use site::{Limits, Mapping, OriginSpec, PublicSite, SessionSpec};
pub use upstream::{BoxError, UpstreamBody};
pub use url::AppOrigin;
