//! ostena-tsgu: what an RD Gateway sends to the agent on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_tsgu::fuzz::upstream(data);
});
