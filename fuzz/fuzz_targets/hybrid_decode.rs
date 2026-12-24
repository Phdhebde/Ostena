//! Decoders of the hybrid keys, envelopes and signatures (ADR-0009, vault)
//! on arbitrary input: canonical round trips, and nothing but the seeds
//! opens or verifies under the fixed test keys.

#![no_main]

use std::sync::LazyLock;

use ostena_common::secret::SecretBytes;
use ostena_crypto::hybrid::envelope::RecipientKey;
use ostena_crypto::hybrid::fuzz;
use ostena_crypto::hybrid::signature::VerifyingKey;

macro_rules! vector {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../crates/ostena-crypto/tests/vectors/hybrid/",
            $name
        ))
    };
}

static KEYS: LazyLock<(RecipientKey, VerifyingKey)> = LazyLock::new(|| {
    let recipient = SecretBytes::from(vector!("recipient-private.bin").to_vec());
    (
        RecipientKey::from_bytes(&recipient).expect("test vector"),
        VerifyingKey::from_bytes(vector!("verifying-key.bin")).expect("test vector"),
    )
});

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let seeds = (&vector!("envelope.bin")[..], &vector!("signature.bin")[..]);
    fuzz::decode(data, &KEYS.0, &KEYS.1, seeds);
});
