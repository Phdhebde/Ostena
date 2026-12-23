//! Web proxy: URL and origin parsing and translation on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_webproxy::fuzz::url(data);
});
