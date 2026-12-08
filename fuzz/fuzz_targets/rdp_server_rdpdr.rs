//! ostena-rdp: the native server (ADR-0028), the drive redirection filter on the messages of the target and of the native client, on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::server_rdpdr(data);
});
