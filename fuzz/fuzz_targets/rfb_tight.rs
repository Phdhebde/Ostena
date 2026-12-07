//! ostena-rfb: Tight rectangles over the four zlib streams.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rfb::fuzz::tight_input(data);
});
