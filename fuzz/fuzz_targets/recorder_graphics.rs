//! Reader of an RDP recording (Matroska, ADR-0023) on arbitrary input, fed
//! in chunks: outcome independent of the chunking, units that are the
//! stream itself.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_recorder::fuzz::graphics(data);
});
