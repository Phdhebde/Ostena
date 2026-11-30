//! ostena-rdp: clipboard channel (CLIPRDR) under the functions of the right
//! on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::cliprdr(data);
});
