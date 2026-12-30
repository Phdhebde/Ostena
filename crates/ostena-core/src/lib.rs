//! The core (ADR-0011): agent registry and enrolment tokens in PostgreSQL,
//! tunnel and enrolment listeners, audit chain (ADR-0012), minimal
//! inventory and native SSH authorisation (ADR-0014), HTTPS login API
//! (ADR-0015), identity sources (ADR-0021), inbound SCIM (ADR-0040).

#![forbid(unsafe_code)]

pub mod access;
pub mod agent_updates;
pub mod alerts;
pub mod api;
pub mod approval;
pub mod audit;
pub mod audit_names;
pub mod authn;
pub mod backup;
pub mod cache;
pub mod checkout;
#[cfg(target_os = "linux")]
pub mod copies;
#[cfg(not(target_os = "linux"))]
#[path = "copies_absent.rs"]
pub mod copies;
pub mod credential;
pub mod db;
pub mod deadlines;
pub mod destinations;
pub mod discovery;
pub mod emergency;
pub mod epochs;
pub mod erasure;
mod error;
pub mod federation;
pub mod forwarding;
pub mod functions;
pub mod gateways;
pub mod grant_keys;
pub mod history;
pub mod identity;
pub mod inventory;
pub mod journal;
pub mod login;
pub mod metrics;
pub mod name_mac;
pub mod node;
pub mod observation;
pub mod pair;
pub mod people;
pub mod policy;
pub mod pushes;
pub mod rate;
pub mod rdp_file;
pub mod requirements;
pub mod retention;
pub mod review;
pub mod rights;
pub mod roles;
pub mod schema;
pub mod scim;
pub mod search;
pub mod security;
pub mod server;
pub mod ssh_ca;
pub mod store;
mod stored;
pub mod supervision;
mod target_hold;
#[cfg(feature = "testing")]
pub mod testing;
pub mod ticket_webhook;
pub mod timestamping;
pub mod transcripts;
pub mod user_export;
pub mod vault_link;
pub mod web;

pub use error::CoreError;
