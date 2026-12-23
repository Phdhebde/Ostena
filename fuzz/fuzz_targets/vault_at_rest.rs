//! Decoders of what the vault keeps at rest (ADR-0038, section 8) on
//! arbitrary input: nothing but the seeds opens under the fixed test keys,
//! and the padding is canonical.

#![no_main]

use std::sync::LazyLock;

use ostena_crypto::sealed::RootSecret;
use ostena_crypto::vault::{MasterKey, fuzz};

static KEYS: LazyLock<(RootSecret, MasterKey)> = LazyLock::new(fuzz::keys);

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let seeds = [
        &include_bytes!("../corpus/vault_at_rest/seed-master-key.bin")[..],
        &include_bytes!("../corpus/vault_at_rest/seed-secret.bin")[..],
    ];
    fuzz::decode(data, &KEYS.0, &KEYS.1, seeds);
});
