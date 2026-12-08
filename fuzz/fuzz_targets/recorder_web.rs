//! Reader of the journal of a web application session (`web-jsonl-v1`,
//! ADR-0030) on arbitrary input, fed in chunks: outcome independent of the
//! chunking, lines that are the stream itself.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_recorder::fuzz::web(data);
});
