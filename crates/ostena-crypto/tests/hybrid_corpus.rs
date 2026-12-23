//! Replays the cargo-fuzz corpus `fuzz/corpus/hybrid_decode` on the stable
//! toolchain, and writes the vectors and the seeds of the hybrid objects.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::path::{Path, PathBuf};

use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::envelope::RecipientKey;
use ostena_crypto::hybrid::fuzz;
use ostena_crypto::hybrid::signature::{SigningKey, VerifyingKey};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn vectors() -> PathBuf {
    crate_dir().join("tests/vectors/hybrid")
}

fn corpus() -> PathBuf {
    crate_dir().join("../../fuzz/corpus/hybrid_decode")
}

fn read(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(name)).expect("vector or seed must exist")
}

#[test]
fn replay_corpus() {
    let dir = vectors();
    let recipient =
        RecipientKey::from_bytes(&SecretBytes::from(read(&dir, "recipient-private.bin"))).unwrap();
    let verifying = VerifyingKey::from_bytes(&read(&dir, "verifying-key.bin")).unwrap();
    let (envelope, signature) = (read(&dir, "envelope.bin"), read(&dir, "signature.bin"));
    let mut count = 0;
    for entry in std::fs::read_dir(corpus()).expect("corpus directory must exist") {
        let data = std::fs::read(entry.unwrap().path()).unwrap();
        fuzz::decode(&data, &recipient, &verifying, (&envelope, &signature));
        count += 1;
    }
    assert!(count > 0, "empty corpus");
}

/// The seeds are the vectors: the fuzzer starts from accepted inputs.
#[test]
fn seeds_are_the_vectors() {
    for name in SEEDS {
        assert_eq!(
            read(&vectors(), name),
            read(&corpus(), &format!("seed-{name}")),
            "{name}"
        );
    }
}

const SEEDS: [&str; 6] = [
    "recipient-private.bin",
    "recipient-public.bin",
    "envelope.bin",
    "signing-key.bin",
    "verifying-key.bin",
    "signature.bin",
];

/// Draws new test keys and writes the vectors and the seeds again:
/// `OSTENA_WRITE_HYBRID_VECTORS=1 cargo test -p ostena-crypto --test
/// hybrid_corpus write_vectors`. The two `*-go.bin` vectors, made for the
/// former keys by another implementation, must then be made again too:
/// normally, never. A change of format takes a new version and new files.
#[test]
fn write_vectors() {
    if std::env::var_os("OSTENA_WRITE_HYBRID_VECTORS").is_none() {
        return;
    }
    let (recipient, recipient_private) = RecipientKey::generate().unwrap();
    let (signing, signing_private) = SigningKey::generate().unwrap();
    // SECRET-EXPOSURE: throwaway keys, published as test vectors.
    #[expect(clippy::disallowed_methods)]
    let (recipient_private, signing_private) = (
        recipient_private.expose_secret().to_vec(),
        signing_private.expose_secret().to_vec(),
    );
    let contents = [
        recipient_private,
        recipient.public_key().to_bytes(),
        recipient
            .public_key()
            .seal(&SecretBytes::from(b"vector secret".to_vec()), fuzz::AAD)
            .unwrap(),
        signing_private,
        signing.verifying_key().to_bytes(),
        signing
            .sign(fuzz::CONTEXT, fuzz::MESSAGE)
            .unwrap()
            .to_bytes(),
    ];
    std::fs::create_dir_all(vectors()).unwrap();
    std::fs::create_dir_all(corpus()).unwrap();
    for (name, content) in SEEDS.iter().zip(contents) {
        std::fs::write(vectors().join(name), &content).unwrap();
        std::fs::write(corpus().join(format!("seed-{name}")), &content).unwrap();
    }
}
