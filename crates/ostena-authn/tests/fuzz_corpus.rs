//! Replays the cargo-fuzz corpora (`fuzz/corpus/oidc_*`) on the stable
//! toolchain: every seed goes through the fuzzing entry point, and the
//! seeds of real documents must parse.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside #[test] functions"
)]

use std::path::PathBuf;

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
fn replay_oidc_jws_corpus() {
    let seeds = corpus("oidc_jws");
    assert!(seeds.len() >= 4);
    for (name, data) in seeds {
        ostena_authn::fuzz::jws(&data);
        if name.contains("token") {
            let text = std::str::from_utf8(&data).unwrap();
            assert!(ostena_authn::jose::Jws::parse(text).is_ok(), "{name}");
        }
    }
}

#[test]
fn replay_oidc_jwks_corpus() {
    let seeds = corpus("oidc_jwks");
    assert!(seeds.len() >= 2);
    for (name, data) in seeds {
        ostena_authn::fuzz::jwks(&data);
        if name == "seed-jwks" {
            assert_eq!(
                ostena_authn::jose::JwkSet::parse(&data)
                    .unwrap()
                    .keys()
                    .len(),
                2
            );
        }
        if name == "seed-token-response" {
            assert!(ostena_authn::oidc::id_token_of_response(&data).is_ok());
        }
    }
}
