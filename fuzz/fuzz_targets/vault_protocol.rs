//! What the vault reads from its clients, and they from it (ADR-0038):
//! requests, answers and the text of a pairing token.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| ostena_vault_proto::fuzz(data));
