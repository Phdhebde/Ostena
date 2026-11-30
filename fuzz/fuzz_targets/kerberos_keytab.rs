//! ostena-kerberos: keytab files on arbitrary input. Must never panic.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_kerberos::fuzz::keytab(data);
});
