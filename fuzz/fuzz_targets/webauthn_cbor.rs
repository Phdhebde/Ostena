//! ostena-authn: WebAuthn data from the browsers: the CBOR decoder, the COSE
//! keys, the attestation objects and the authenticator data of the
//! assertions.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_authn::fuzz::webauthn(data);
});
