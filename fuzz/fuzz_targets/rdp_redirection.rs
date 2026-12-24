//! ostena-rdp: Server Redirection PDU of an RDS farm on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::redirection(data);
});
