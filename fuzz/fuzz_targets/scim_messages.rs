//! ostena-common: the SCIM bodies, patches, queries and filters on arbitrary
//! input. What is accepted must respect its bounds, and a filter must parse
//! back to itself.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_common::api::scim::fuzz(data);
});
