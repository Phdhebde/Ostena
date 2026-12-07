//! ostena-rfb: server messages decoded into the framebuffer, whatever the cut.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rfb::fuzz::server_messages(data);
});
