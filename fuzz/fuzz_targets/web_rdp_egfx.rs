//! ostena-web-client: the EGFX surfaces of the RDP tile fallback (fills,
//! copies, cache, ClearCodec, Planar, alpha) on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_web_client::rdp::egfx::fuzz(data);
});
