//! ostena-authn: JWK sets and token responses of the identity providers.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_authn::fuzz::jwks(data);
});
