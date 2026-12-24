//! The check of a ticket by an outgoing webhook (ADR-0039, section 12),
//! against a real HTTPS server of the test on 127.0.0.1: what is asked, how
//! it is authenticated, and that nothing but the expected answer counts —
//! a redirect, silence, a body without end, another certificate, an address
//! out of the scope.

#![allow(clippy::unwrap_used, reason = "test helpers")]

mod ticket_stub;

use std::io::Write as _;
use std::time::{Duration, Instant};

use ostena_common::config::{KeySource, Mode};
use ostena_core::testing::block_on;
use ostena_core::ticket_webhook::{
    HMAC_DOMAIN, Parts, Purpose, TicketAnswer, TicketQuestion, TicketWebhook,
};
use ostena_crypto::tls::Identity;
use ostena_crypto::tls::syslog::syslog_client_config;
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage};
use ticket_stub::{Behaviour, Stub, config, key, loopback};

const NOW: u64 = 1_800_000_000;

const QUESTION: TicketQuestion<'static> = TicketQuestion {
    ticket: "INC-004242",
    purpose: Purpose::Approval,
    resource: "srv-paie",
    account: "root",
    protocol: "ssh",
    requester: "alice",
};

async fn ask(webhook: &TicketWebhook) -> TicketAnswer {
    webhook.check(&QUESTION, NOW, None).await
}

fn pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n")
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_question_is_signed_and_says_no_more_than_needed() {
    block_on(async {
        let stub = Stub::local().await;
        let webhook = stub.webhook();
        assert_eq!(ask(&webhook).await, TicketAnswer::Valid);
        stub.set(Behaviour::Says(false));
        assert_eq!(ask(&webhook).await, TicketAnswer::Refused);

        let seen = stub.questions();
        assert_eq!(seen.len(), 2);
        assert!(seen[0].head.starts_with("post /ostena/tickets http/1.1"));
        let body: serde_json::Value = serde_json::from_slice(&seen[0].body).unwrap();
        let id = body["id"].as_str().unwrap();
        assert!(seen[0].head.contains(&format!("ostena-request: {id}")));
        assert_eq!(
            body,
            serde_json::json!({
                "version": 1, "id": id, "time": NOW, "purpose": "approval",
                "ticket": "INC-004242", "resource": "srv-paie", "account": "root",
                "protocol": "ssh",
            }),
            "without the requester, unless the configuration says so"
        );
        // Another identifier for each question: an answer is not replayed.
        assert_ne!(
            serde_json::from_slice::<serde_json::Value>(&seen[1].body).unwrap()["id"],
            body["id"]
        );
        let tag = seen[0]
            .head
            .lines()
            .find_map(|l| l.strip_prefix("ostena-signature: v1="))
            .unwrap();
        assert!(key().verify(&[HMAC_DOMAIN, &seen[0].body], &unhex(tag)));

        let mut named = config(stub.url());
        named.send_requester = true;
        assert_eq!(
            ask(&stub.webhook_with(&named, &stub.ca)).await,
            TicketAnswer::Refused
        );
        let last = stub.questions().pop().unwrap();
        let body: serde_json::Value = serde_json::from_slice(&last.body).unwrap();
        assert_eq!(body["requester"], "alice");
    });
}

#[test]
fn only_the_expected_answer_counts() {
    block_on(async {
        let stub = Stub::local().await;
        let webhook = stub.webhook();
        let reply = |status: &str, kind: &str, body: &str| {
            Behaviour::Raw(format!(
                "HTTP/1.1 {status}\r\ncontent-type: {kind}\r\nconnection: close\r\n\r\n{body}"
            ))
        };
        let good = r#"{"id":"{id}","valid":true}"#;
        for (what, how) in [
            ("404", reply("404 Not Found", "application/json", good)),
            ("500", reply("500 Oops", "application/json", good)),
            ("202", reply("202 Accepted", "application/json", good)),
            ("html", reply("200 OK", "text/html", good)),
            (
                "another question",
                reply(
                    "200 OK",
                    "application/json",
                    r#"{"id":"00000000-0000-4000-8000-000000000000","valid":true}"#,
                ),
            ),
            (
                "text for a boolean",
                reply(
                    "200 OK",
                    "application/json",
                    r#"{"id":"{id}","valid":"true"}"#,
                ),
            ),
            (
                "one field more",
                reply(
                    "200 OK",
                    "application/json",
                    r#"{"id":"{id}","valid":true,"until":1}"#,
                ),
            ),
            ("empty", reply("200 OK", "application/json", "")),
            ("not http", Behaviour::Raw("bonjour\r\n\r\n".into())),
            ("cut", Behaviour::Raw(String::new())),
        ] {
            stub.set(how);
            assert_eq!(ask(&webhook).await, TicketAnswer::Unavailable, "{what}");
        }
        // The control: the same, well formed.
        stub.set(reply("200 OK", "application/json; charset=utf-8", good));
        assert_eq!(ask(&webhook).await, TicketAnswer::Valid);
    });
}

#[test]
fn a_redirect_is_not_followed() {
    block_on(async {
        let (stub, elsewhere) = (Stub::local().await, Stub::local().await);
        for code in ["301", "302", "307", "308"] {
            stub.set(Behaviour::Raw(format!(
                "HTTP/1.1 {code} Moved\r\nlocation: {}\r\ncontent-type: application/json\r\n\
                 connection: close\r\n\r\n{{\"id\":\"{{id}}\",\"valid\":true}}",
                elsewhere.url()
            )));
            assert_eq!(
                ask(&stub.webhook()).await,
                TicketAnswer::Unavailable,
                "{code}"
            );
        }
        assert_eq!(*stub.connections.lock().unwrap(), 4);
        assert_eq!(*elsewhere.connections.lock().unwrap(), 0);
    });
}

#[test]
fn slow_and_endless_answers_are_cut() {
    block_on(async {
        let stub = Stub::local().await;
        let webhook = stub.webhook();
        for how in [Behaviour::Silent, Behaviour::Drip] {
            stub.set(how.clone());
            let started = Instant::now();
            assert_eq!(ask(&webhook).await, TicketAnswer::Unavailable, "{how:?}");
            let took = started.elapsed();
            assert!(
                (Duration::from_millis(900)..Duration::from_millis(3_000)).contains(&took),
                "{how:?}: {took:?}"
            );
        }
        // The caller may wait less than the configuration, never more.
        stub.set(Behaviour::Silent);
        for (wait, most) in [(100, 900), (60_000, 3_000)] {
            let started = Instant::now();
            let answer = webhook
                .check(&QUESTION, NOW, Some(Duration::from_millis(wait)))
                .await;
            assert_eq!(answer, TicketAnswer::Unavailable);
            assert!(started.elapsed() < Duration::from_millis(most), "{wait}");
        }
        // Refused at the first bytes beyond the limit, well before the time.
        stub.set(Behaviour::Endless);
        let mut patient = config(stub.url());
        patient.timeout_ms = 10_000;
        let started = Instant::now();
        let webhook = stub.webhook_with(&patient, &stub.ca);
        assert_eq!(ask(&webhook).await, TicketAnswer::Unavailable);
        assert!(started.elapsed() < Duration::from_secs(5));
    });
}

#[test]
fn only_the_pinned_authority_and_the_name_are_trusted() {
    block_on(async {
        let stub = Stub::local().await;
        let other = TargetCa::new("other ca").unwrap();
        let webhook = stub.webhook_with(&config(stub.url()), &other);
        assert_eq!(ask(&webhook).await, TicketAnswer::Unavailable);
        assert!(stub.questions().is_empty(), "nothing said to a stranger");
        // The right authority, for another name.
        let stub = Stub::start("tickets.example", false).await;
        assert_eq!(ask(&stub.webhook()).await, TicketAnswer::Unavailable);
        assert!(stub.questions().is_empty());
    });
}

#[test]
fn the_core_shows_its_certificate_when_it_has_one() {
    block_on(async {
        let stub = Stub::start("127.0.0.1", true).await;
        assert_eq!(ask(&stub.webhook()).await, TicketAnswer::Unavailable);
        let client = stub
            .ca
            .issue(KeyKind::EcdsaP256, &["core"], Some(Usage::ClientAuth))
            .unwrap();
        let identity = Identity::new(vec![client.certificate], client.key).unwrap();
        let webhook = TicketWebhook::new(
            &config(stub.url()),
            Parts {
                tls: syslog_client_config(&[stub.ca.anchor()], Some(&identity)).unwrap(),
                hmac: None,
                policy: loopback(stub.port),
                mode: Mode::Development,
            },
        )
        .unwrap();
        assert_eq!(ask(&webhook).await, TicketAnswer::Valid);
        assert!(!stub.questions()[0].head.contains("ostena-signature"));
    });
}

/// As the core loads it: no address of this machine nor of a cloud, and
/// nothing out of the networks declared, whatever the mode.
#[test]
fn a_forbidden_address_is_never_reached() {
    block_on(async {
        let stub = Stub::local().await;
        let dir = std::env::temp_dir().join(format!("ostena-ticket-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, pem(&stub.ca.certificate)).unwrap();
        let secret = dir.join("hmac.key");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let bytes: Vec<u8> = (1..=32).collect();
        options.open(&secret).unwrap().write_all(&bytes).unwrap();
        for (url, networks) in [
            (stub.url(), "127.0.0.0/8"),
            ("https://169.254.169.254/".to_owned(), "169.254.0.0/16"),
            ("https://10.1.2.3/".to_owned(), "10.9.0.0/16"),
        ] {
            let mut c = config(url.clone());
            c.ca = ca.clone();
            c.networks = vec![networks.into()];
            c.hmac_key = Some(KeySource::File(secret.clone()));
            c.timeout_ms = 10_000;
            let started = Instant::now();
            // Refused at the start, or at each question before any connection.
            if let Ok(webhook) = TicketWebhook::load(&c, None) {
                assert_eq!(ask(&webhook).await, TicketAnswer::Unavailable, "{url}");
            }
            assert!(started.elapsed() < Duration::from_secs(2), "{url}");
        }
        assert_eq!(*stub.connections.lock().unwrap(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    });
}
