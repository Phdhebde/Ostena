//! ostena-authn: what an application sends to Ostena as its provider: the
//! authorization request, the token request, the client assertion (ADR-0047).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_authn::fuzz::provider(data);
});
