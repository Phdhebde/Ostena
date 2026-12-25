//! ostena-webproxy: messages of the isolated browser on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_webproxy::fuzz::browser(data);
});
