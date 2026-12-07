//! Web proxy: header rewriting, both ways on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_webproxy::fuzz::headers(data);
});
