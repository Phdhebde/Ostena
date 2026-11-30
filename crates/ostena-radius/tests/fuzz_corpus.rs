//! Replays the cargo-fuzz corpus (`fuzz/corpus/radius_packet`) on the
//! stable toolchain: every seed goes through the fuzzing entry point and
//! must parse.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::path::PathBuf;

#[test]
fn replay_radius_packet_corpus() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/radius_packet");
    let mut seeds = 0;
    for entry in std::fs::read_dir(dir).expect("corpus directory must exist") {
        let path = entry.unwrap().path();
        let data = std::fs::read(&path).unwrap();
        ostena_radius::fuzz::packet(&data);
        ostena_radius::Packet::parse(&data).expect("seed must parse");
        seeds += 1;
    }
    assert!(seeds >= 6);
}
