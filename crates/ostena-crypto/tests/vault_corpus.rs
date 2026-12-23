//! Replays the cargo-fuzz corpus `fuzz/corpus/vault_at_rest` on the stable
//! toolchain. Its two seeds are also the vectors of the format: made once
//! under fixed keys, they must open for ever.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::path::PathBuf;

use ostena_crypto::vault::{MasterKey, fuzz};

const SEEDS: [&str; 2] = ["seed-master-key.bin", "seed-secret.bin"];

fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/vault_at_rest")
}

fn seeds() -> [Vec<u8>; 2] {
    SEEDS.map(|name| std::fs::read(corpus().join(name)).expect("seed must exist"))
}

#[test]
fn replay_corpus() {
    let (unseal, key) = fuzz::keys();
    let [master, secret] = seeds();
    let mut count = 0;
    for entry in std::fs::read_dir(corpus()).expect("corpus directory must exist") {
        let data = std::fs::read(entry.unwrap().path()).unwrap();
        fuzz::decode(&data, &unseal, &key, [&master, &secret]);
        count += 1;
    }
    assert!(count >= SEEDS.len(), "empty corpus");
}

#[test]
fn the_seeds_open() {
    let (unseal, key) = fuzz::keys();
    let [master, secret] = seeds();
    let opened = MasterKey::open(&master, &unseal, fuzz::BINDING.vault).unwrap();
    assert_eq!(opened.kid(), key.kid());
    let plain = opened.open_secret(&secret, &fuzz::BINDING).unwrap();
    // SECRET-EXPOSURE: a public test value.
    #[expect(clippy::disallowed_methods)]
    let plain = plain.expose_secret();
    assert_eq!(plain, fuzz::SECRET);
}

/// Writes the seeds again: `OSTENA_WRITE_SEEDS=1 cargo test -p
/// ostena-crypto --test vault_corpus write_seeds`. A change of format
/// takes a new version and new files: normally, never.
#[test]
fn write_seeds() {
    if std::env::var_os("OSTENA_WRITE_SEEDS").is_none() {
        return;
    }
    std::fs::create_dir_all(corpus()).unwrap();
    for (name, seed) in SEEDS.iter().zip(fuzz::seeds()) {
        std::fs::write(corpus().join(name), seed).unwrap();
    }
}
