//! Replays the cargo-fuzz corpus (`fuzz/corpus/ssh_precheck`) on the stable
//! toolchain. The seeds are real offers captured from OpenSSH: each one must
//! be accepted in its role, so that the fuzzer starts past the framing.

#![allow(clippy::expect_used, reason = "test helpers")]

use std::path::PathBuf;

use ostena_ssh::precheck::{Progress, Role, inspect};

fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/ssh_precheck")
}

#[test]
fn replay_ssh_precheck_corpus() {
    let mut count = 0;
    for entry in std::fs::read_dir(corpus()).expect("corpus directory must exist") {
        let data = std::fs::read(entry.expect("entry").path()).expect("corpus file");
        ostena_ssh::fuzz::precheck(&data);
        count += 1;
    }
    assert!(count > 0, "empty corpus");
}

#[test]
fn captured_openssh_offers_are_accepted_in_their_role() {
    for (name, role) in [
        ("seed-openssh-9.5-client.bin", Role::Server),
        ("seed-openssh-9.2-debian12-server.bin", Role::Client),
    ] {
        let data = std::fs::read(corpus().join(name)).expect("seed");
        assert_eq!(
            inspect(&data, role),
            Ok(Progress::Accepted {
                consumed: data.len()
            }),
            "{name}"
        );
    }
}

fn replay(target: &str, run: fn(&[u8])) -> usize {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let mut count = 0;
    for entry in std::fs::read_dir(dir).expect("corpus directory must exist") {
        run(&std::fs::read(entry.expect("entry").path()).expect("corpus file"));
        count += 1;
    }
    count
}

#[test]
fn replay_ssh_certificate_corpus() {
    assert!(replay("ssh_certificate", ostena_ssh::fuzz::certificate) > 0);
}

#[test]
fn replay_ssh_login_corpus() {
    assert!(replay("ssh_login", ostena_ssh::fuzz::login) > 0);
}

#[test]
fn replay_ssh_sftp_corpus() {
    assert!(replay("ssh_sftp", ostena_ssh::fuzz::transfer) > 0);
}

#[test]
fn certificate_seeds_from_ssh_keygen_parse() {
    for entry in std::fs::read_dir(corpus().join("../ssh_certificate")).expect("corpus") {
        let path = entry.expect("entry").path();
        let data = std::fs::read(&path).expect("seed");
        if path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("seed-"))
        {
            let parsed = ostena_ssh::cert::parse(&data).expect("seed parses");
            assert_eq!(parsed.encode(), data, "{}", path.display());
        }
    }
}

/// A certificate of the vault for one session on a target;
/// `OSTENA_WRITE_CORPUS=1` writes it again.
#[test]
fn the_seed_of_a_target_certificate_passes_its_checks() {
    use ostena_crypto::p256::SigningKey;
    use ostena_grant::Rights;
    use ostena_ssh::target_cert::{self, Session, Source};

    const NOW: u64 = 1_800_000_000;
    let path = corpus().join("../ssh_certificate/seed-target.bin");
    if std::env::var_os("OSTENA_WRITE_CORPUS").is_some() {
        let (key, _) = SigningKey::generate().expect("key");
        let (authority, _) = SigningKey::generate().expect("key");
        let session = Session {
            key: &key.verifying_key(),
            account: "root",
            jti: [0x5a; 16],
            rights: Rights::SSH_PORT_FORWARDING,
            now: NOW,
        };
        let from = ["10.20.0.11", "fd00::/64"].map(|s| Source::parse(s).expect("source"));
        let issued = target_cert::issue(&session, &from, &authority).expect("certificate");
        std::fs::write(&path, issued.blob).expect("written");
    }
    let data = std::fs::read(&path).expect("seed");
    let parsed = ostena_ssh::cert::parse(&data).expect("seed parses");
    let session = Session {
        key: &parsed.public,
        account: "root",
        jti: [0x5a; 16],
        rights: Rights::SSH_PORT_FORWARDING,
        now: NOW,
    };
    target_cert::check(&data, &session).expect("seed is a target certificate");
}
