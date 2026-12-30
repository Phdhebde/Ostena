//! ostena-common: the answers of a mail server (ADR-0066) on arbitrary
//! input. What is read does not change once more bytes follow.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_common::smtp::fuzz(data);
});
