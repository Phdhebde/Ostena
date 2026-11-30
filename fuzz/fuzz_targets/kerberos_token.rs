//! ostena-kerberos: Negotiate tokens (SPNEGO, Kerberos GSS, AP-REQ, AP-REP) and
//! the decrypted parts of a ticket on arbitrary input. Must never panic.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_kerberos::fuzz::token(data);
});
