//! What a SIEM collector received, compared with an export of the chain
//! (`ostena audit verify-siem`, ADR-0012): arbitrary messages and heads,
//! arbitrary export.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_audit::fuzz::siem_check(data);
});
