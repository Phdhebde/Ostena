//! ostena-ldap: the values of Windows LAPS (ADR-0049) on arbitrary input.
//! Must never panic.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_ldap::fuzz::laps(data);
});
