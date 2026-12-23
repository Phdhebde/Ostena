//! ostena-rdp: the native server (ADR-0028), X.224 Connection Request of a client on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::server_x224(data);
});
