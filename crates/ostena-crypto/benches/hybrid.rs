//! Cost of the hybrid envelope and signature (ADR-0009, vault): time of
//! each operation, beside ECDSA P-256 alone. Printed, not a gate.
//!
//! `cargo bench -p ostena-crypto --bench hybrid`

#![allow(
    clippy::unwrap_used,
    clippy::print_stdout,
    clippy::cast_precision_loss,
    reason = "benchmark binary: prints its results, fixed inputs"
)]

use std::hint::black_box;
use std::time::Instant;

use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::{envelope, signature};
use ostena_crypto::p256;

const ROUNDS: usize = 2_000;

fn time<T>(name: &str, mut operation: impl FnMut() -> T) {
    let mut samples = Vec::with_capacity(ROUNDS);
    for _ in 0..ROUNDS {
        let start = Instant::now();
        black_box(operation());
        samples.push(start.elapsed().as_nanos() as f64 / 1e3);
    }
    samples.sort_unstable_by(f64::total_cmp);
    println!(
        "{name:<34} p50 {:>7.1} µs, p99 {:>7.1} µs",
        samples[ROUNDS / 2],
        samples[ROUNDS * 99 / 100]
    );
}

fn main() {
    let (recipient, encoded) = envelope::RecipientKey::generate().unwrap();
    let secret = SecretBytes::from(vec![7u8; 32]);
    let sealed = recipient.public_key().seal(&secret, b"bench").unwrap();
    println!(
        "envelope of 32 bytes: {} bytes; signature: {} bytes",
        sealed.len(),
        signature::SIGNATURE_LEN
    );
    time("recipient key, generate", || {
        envelope::RecipientKey::generate().unwrap()
    });
    time("recipient key, load", || {
        envelope::RecipientKey::from_bytes(&encoded).unwrap()
    });
    time("envelope, seal 32 bytes", || {
        recipient.public_key().seal(&secret, b"bench").unwrap()
    });
    time("envelope, open 32 bytes", || {
        recipient.open(&sealed, b"bench").unwrap()
    });

    let message = [0x5au8; 256];
    let (key, encoded) = signature::SigningKey::generate().unwrap();
    let signed = key.sign(b"bench", &message).unwrap();
    time("signing key, load", || {
        signature::SigningKey::from_bytes(&encoded).unwrap()
    });
    time("signature, sign 256 bytes", || {
        key.sign(b"bench", &message).unwrap()
    });
    time("signature, verify 256 bytes", || {
        key.verifying_key()
            .verify(b"bench", &message, &signed)
            .unwrap();
    });

    let (alone, _) = p256::SigningKey::generate().unwrap();
    let signed = alone.sign(&message).unwrap();
    time("ECDSA P-256 alone, sign", || alone.sign(&message).unwrap());
    time("ECDSA P-256 alone, verify", || {
        alone.verifying_key().verify(&message, &signed).unwrap();
    });
}
