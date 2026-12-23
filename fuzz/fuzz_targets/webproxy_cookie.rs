//! Web proxy: Set-Cookie parsing, cookie dates and the session jar on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_webproxy::fuzz::cookie(data);
});
