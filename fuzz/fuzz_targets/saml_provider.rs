//! ostena-authn: what a SAML application sends to Ostena as its provider:
//! the two bindings, the XML and the signature of its request (ADR-0047).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_authn::fuzz::saml_provider(data);
});
