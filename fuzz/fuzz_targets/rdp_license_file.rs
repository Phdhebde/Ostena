//! ostena-rdp: the RDS licence issued by a server and the file that keeps
//! it, on arbitrary input.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_rdp::fuzz::license_file(data);
});
