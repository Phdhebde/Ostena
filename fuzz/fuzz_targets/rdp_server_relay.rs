//! ostena-rdp: the native server (ADR-0028), what the relay reads from the native client and from the target, on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::server_relay(data);
});
