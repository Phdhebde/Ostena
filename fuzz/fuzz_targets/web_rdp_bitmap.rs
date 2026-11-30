//! ostena-web-client: bitmap updates and interleaved RLE of the RDP tile
//! fallback on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_web_client::rdp::fuzz(data);
});
