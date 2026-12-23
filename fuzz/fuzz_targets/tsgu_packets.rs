//! ostena-tsgu: packets of MS-TSGU and the tunnel on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_tsgu::fuzz::packets(data);
});
