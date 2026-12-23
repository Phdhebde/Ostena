//! Web proxy: the login page of an application, read by the agent, on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_webproxy::fuzz::form(data);
});
