//! Reader of encrypted recordings (ADR-0035) on arbitrary input, fed in
//! pieces: outcome independent of the pieces, no plaintext from a stream
//! that does not authenticate; and round trip of the writer.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_crypto::recording::fuzz::open(data);
});
