//! ostena-rdp: the native server (ADR-0028), client side of MCS and of the connection sequence after NLA on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::server_mcs(data);
});
