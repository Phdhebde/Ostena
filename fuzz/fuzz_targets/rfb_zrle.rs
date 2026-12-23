//! ostena-rfb: ZRLE tiles and their zlib stream.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rfb::fuzz::zrle_input(data);
});
