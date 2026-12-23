//! ostena-rdp: the native server (ADR-0028), the clipboard server of the native client, on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::server_cliprdr(data);
});
