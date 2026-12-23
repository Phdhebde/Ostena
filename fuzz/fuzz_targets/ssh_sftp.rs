//! ostena-ssh: the followers of SFTP and legacy scp, both ways, and the
//! transfer command classifier on arbitrary input. What is seen must not
//! depend on how the streams are cut, and each must be a valid transcript
//! note.

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ostena_ssh::fuzz::transfer(data);
});
