//! Helpers of the tests and of the benches (feature `testing`), never in a
//! release binary.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    reason = "test helpers: a failure is a broken test"
)]

pub mod egfx;
pub mod h264;
pub mod redirect;
