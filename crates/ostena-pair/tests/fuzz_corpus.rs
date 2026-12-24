//! Replays the cargo-fuzz corpus (`fuzz/corpus/pair_decode`) on the stable
//! toolchain.

use std::path::PathBuf;

#[test]
fn replay_pair_decode_corpus() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/pair_decode");
    let mut seen = 0;
    for entry in std::fs::read_dir(corpus).unwrap() {
        let data = std::fs::read(entry.unwrap().path()).unwrap();
        ostena_pair::header::fuzz(&data);
        ostena_pair::recordings::fuzz(&data);
        ostena_pair::keys::fuzz(&data);
        seen += 1;
    }
    assert!(seen >= 4);
}
