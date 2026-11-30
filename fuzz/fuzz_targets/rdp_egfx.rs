//! ostena-rdp: graphics pipeline (ZGFX, EGFX PDUs) on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::egfx(data);
});
