//! The text of a recording for the search (ADR-0046) on arbitrary input:
//! passages independent of the chunking and of what precedes them, an index
//! that misses nothing the check accepts.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_recorder::fuzz::search(data);
});
