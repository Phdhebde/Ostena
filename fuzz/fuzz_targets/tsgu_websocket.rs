//! ostena-tsgu: WebSocket frames carrying packets on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_tsgu::fuzz::websocket(data);
});
