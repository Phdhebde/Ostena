//! ostena-tsgu: request heads and the IN body on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_tsgu::fuzz::http(data);
});
