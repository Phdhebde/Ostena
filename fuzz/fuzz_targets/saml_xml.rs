//! ostena-authn: SAML 2.0 messages from the identity providers (responses,
//! logout requests): the XML parser, exclusive canonicalization and the
//! checks of the enveloped signatures.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_authn::fuzz::saml(data);
});
