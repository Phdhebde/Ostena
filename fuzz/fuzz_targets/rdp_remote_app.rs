//! ostena-rdp: RemoteApp messages and window orders on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::remote_app(data);
});
