//! ostena-authn: compact JWS from the identity providers (ID tokens,
//! back-channel logout tokens), and the form bodies that carry them.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_authn::fuzz::jws(data);
});
