//! ostena-rdp: the native server (ADR-0028), CredSSP on the server side (TSRequest, NTLM AUTHENTICATE) on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::server_credssp(data);
});
