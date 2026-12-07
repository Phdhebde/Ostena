//! ostena-rfb: the client handshake against arbitrary target bytes.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rfb::fuzz::handshake_input(data);
});
