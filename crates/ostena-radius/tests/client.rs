//! The client against the test `RadSec` server: verdicts, failover, and
//! each refusal.

#![allow(clippy::unwrap_used, reason = "test helpers outside #[test] functions")]

use std::net::SocketAddr;
use std::time::Duration;

use ostena_common::secret::SecretString;
use ostena_radius::testing::{Reply, TestPki, settings};
use ostena_radius::{Client, RadiusError, Verdict};

fn code(s: &str) -> SecretString {
    SecretString::from(s.to_owned())
}

fn client(pki: &TestPki, addrs: &[SocketAddr], timeout: Duration) -> Client {
    Client::new(pki.client_config(), settings(addrs, timeout)).unwrap()
}

/// An address where nothing listens.
async fn closed() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test]
async fn the_server_decides() {
    let pki = TestPki::new();
    let addr = pki
        .serve(true, |user, code| match (user, code) {
            ("jdupont", b"123456") => Reply::Accept,
            ("chall", _) => Reply::Challenge,
            _ => Reply::Reject,
        })
        .await;
    let c = client(&pki, &[addr], Duration::from_secs(5));
    assert_eq!(
        c.verify("jdupont", &code("123456")).await,
        Ok(Verdict::Accept)
    );
    assert_eq!(
        c.verify("jdupont", &code("654321")).await,
        Ok(Verdict::Reject)
    );
    assert_eq!(c.verify("chall", &code("1")).await, Ok(Verdict::Challenge));
    assert_eq!(
        c.verify("jdupont", &code("")).await.unwrap_err().code(),
        "RAD-E008"
    );
}

#[tokio::test]
async fn an_unreachable_server_is_skipped() {
    let pki = TestPki::new();
    let down = closed().await;
    let silent = pki.serve(true, |_, _| Reply::Silent).await;
    let up = pki.serve(true, |_, _| Reply::Accept).await;
    let c = client(&pki, &[down, silent, up], Duration::from_millis(500));
    assert_eq!(c.verify("x", &code("1")).await, Ok(Verdict::Accept));
    // Windows retries a refused connection for about 2 s before failing.
    let c = client(&pki, &[down], Duration::from_secs(10));
    assert!(matches!(
        c.verify("x", &code("1")).await,
        Err(RadiusError::Unreachable(_))
    ));
    let c = client(&pki, &[silent], Duration::from_millis(300));
    assert_eq!(c.verify("x", &code("1")).await, Err(RadiusError::Timeout));
}

#[tokio::test]
async fn classic_radius_is_refused() {
    let pki = TestPki::new();
    let classic = pki.serve(false, |_, _| Reply::Accept).await;
    let c = client(&pki, &[classic], Duration::from_secs(5));
    assert_eq!(
        c.verify("x", &code("1")).await,
        Err(RadiusError::NotRadius11)
    );
}

#[tokio::test]
async fn a_bad_answer_is_final() {
    let pki = TestPki::new();
    let up = pki.serve(true, |_, _| Reply::Accept).await;
    for (reply, expected) in [
        (Reply::WrongToken, "RAD-E001"),
        (Reply::Garbage, "RAD-E001"),
        (Reply::ProtocolError, "RAD-E006"),
    ] {
        let bad = pki.serve(true, move |_, _| reply).await;
        // Not retried on the next server: the answer is final.
        let c = client(&pki, &[bad, up], Duration::from_secs(5));
        assert_eq!(
            c.verify("x", &code("1")).await.unwrap_err().code(),
            expected,
            "{reply:?}"
        );
    }
}

#[tokio::test]
async fn another_authority_is_refused() {
    let pki = TestPki::new();
    let foreign = TestPki::new();
    let addr = foreign.serve(true, |_, _| Reply::Accept).await;
    let c = client(&pki, &[addr], Duration::from_secs(5));
    assert!(matches!(
        c.verify("x", &code("1")).await,
        Err(RadiusError::Unreachable(_))
    ));
}

#[test]
fn settings_are_checked() {
    let pki = TestPki::new();
    let mut s = settings(&[], Duration::from_secs(1));
    assert!(Client::new(pki.client_config(), s.clone()).is_err());
    s = settings(&["127.0.0.1:1".parse().unwrap()], Duration::from_secs(1));
    s.server_name = Some("not a name".into());
    assert!(Client::new(pki.client_config(), s).is_err());
}
