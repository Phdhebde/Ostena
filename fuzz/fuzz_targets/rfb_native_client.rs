//! ostena-rfb: the native listener against a client (negotiation, login,
//! client messages whatever the cut).

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rfb::fuzz::native_client_input(data);
});
