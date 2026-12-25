//! ostena-webproxy: `CONNECT` request of the isolated browser on arbitrary
//! input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_webproxy::fuzz::connect(data);
});
