//! Messages of the core APIs, shared by the core and its clients. Pure
//! parsers, no I/O: fuzzed alone.

pub mod administration;
pub mod alerts;
pub mod approval;
pub mod checkout;
pub mod destinations;
pub mod device;
pub mod discovery;
pub mod emergency;
pub mod federation;
pub mod gateways;
pub mod history;
pub mod journal;
pub mod listing;
pub mod login;
pub mod people;
pub mod portal;
pub mod requirements;
pub mod review;
pub mod rights;
pub mod scim;
pub mod search;
pub mod security;
pub mod supervision;
pub mod vault;
pub mod web;
pub mod webauthn;
