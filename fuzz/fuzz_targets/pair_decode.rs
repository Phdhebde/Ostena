//! What the two nodes of a pair read from each other (ADR-0041): the header
//! and answer bytes of the relay, the messages that copy the recordings, and
//! the clear text of an envelope of keys.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_pair::header::fuzz(data);
    ostena_pair::recordings::fuzz(data);
    ostena_pair::keys::fuzz(data);
});
