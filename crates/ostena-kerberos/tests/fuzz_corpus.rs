//! Replays the cargo-fuzz corpora (`fuzz/corpus/kerberos_token`,
//! `fuzz/corpus/kerberos_keytab`) on the stable toolchain: every seed goes
//! through the fuzzing entry point, and the seeds of real tokens and
//! keytabs (one from MIT Kerberos) must parse.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::path::PathBuf;

use ostena_common::secret::SecretBytes;

fn corpus(name: &str) -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(name);
    std::fs::read_dir(dir)
        .expect("corpus directory must exist")
        .map(|e| {
            let path = e.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read(&path).unwrap())
        })
        .collect()
}

#[test]
fn replay_kerberos_token_corpus() {
    let seeds = corpus("kerberos_token");
    assert!(seeds.len() >= 5);
    for (name, data) in seeds {
        ostena_kerberos::fuzz::token(&data);
        let parsed = ostena_kerberos::parse_initial(&data);
        if name.starts_with("seed-") {
            let initial = parsed.expect("seed must parse");
            ostena_kerberos::ApReq::parse(initial.ap_req).expect("seed AP-REQ must parse");
        } else {
            assert_eq!(parsed.unwrap_err().code(), "KRB-E002", "{name}");
        }
    }
}

#[test]
fn replay_kerberos_keytab_corpus() {
    let seeds = corpus("kerberos_keytab");
    assert!(seeds.len() >= 2);
    for (name, data) in seeds {
        ostena_kerberos::fuzz::keytab(&data);
        if name.starts_with("seed-") {
            let keytab = ostena_kerberos::Keytab::parse(&SecretBytes::from(data)).unwrap();
            assert!(keytab.entries.iter().any(|e| e.etype == 20), "{name}");
        }
    }
}
