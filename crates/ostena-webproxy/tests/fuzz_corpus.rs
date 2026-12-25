//! Replays the cargo-fuzz corpora (`fuzz/corpus/webproxy_*`) on the stable
//! toolchain, so that every input the fuzzer kept is a regression test.

#![allow(clippy::expect_used, reason = "test helper outside #[test] functions")]

use std::path::PathBuf;

fn replay(target: &str, run: fn(&[u8])) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).expect("corpus directory must exist") {
        let data = std::fs::read(entry.expect("entry").path()).expect("corpus file");
        run(&data);
        count += 1;
    }
    assert!(count > 0, "empty corpus {}", dir.display());
}

#[test]
fn replay_webproxy_url_corpus() {
    replay("webproxy_url", ostena_webproxy::fuzz::url);
}

#[test]
fn replay_webproxy_connect_corpus() {
    replay("webproxy_connect", ostena_webproxy::fuzz::connect);
}

#[test]
fn replay_webproxy_browser_corpus() {
    replay("webproxy_browser", ostena_webproxy::fuzz::browser);
}

#[test]
fn replay_webproxy_headers_corpus() {
    replay("webproxy_headers", ostena_webproxy::fuzz::headers);
}

#[test]
fn replay_webproxy_cookie_corpus() {
    replay("webproxy_cookie", ostena_webproxy::fuzz::cookie);
}

#[test]
fn replay_webproxy_form_corpus() {
    replay("webproxy_form", ostena_webproxy::fuzz::form);
}
