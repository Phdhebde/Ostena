//! ostena-radius: RADIUS/1.1 answers on arbitrary input. Must never panic.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_radius::fuzz::packet(data);
});
