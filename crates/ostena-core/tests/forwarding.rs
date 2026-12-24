//! Export of the audit chain to a syslog collector over TLS (RFC 5425, OCSF
//! or CEF events), on a real PostgreSQL server (ADR-0012; see `common/mod.rs` for
//! the environment). The collector is a local TLS listener of the test
//! PKI: everything runs offline.

#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{TestDb, block_on};
use ostena_audit::names::Directory;
use ostena_audit::siem::check::{Received, check};
use ostena_audit::siem::{Format, FrameDecoder, parse_message};
use ostena_audit::{
    ActorKind, Event, EventKind, Head, Options, Outcome, Record, TrustedKeys, Value, field,
    unix_now_ms,
};
use ostena_core::audit::{self, Cadence, HeadSigner, ManualClock};
use ostena_core::cache::AgentCache;
use ostena_core::forwarding::Forwarder;
use ostena_core::store::PgStore;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::tls::ServerName;
use ostena_crypto::tls::syslog::syslog_client_config;
use ostena_crypto::tls::syslog::testing::collector_config;
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage};
use sqlx::PgPool;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

/// A collector on 127.0.0.1 that sends every message it reads, as text;
/// its listener task, to stop it.
async fn collector(
    ca: &TargetCa,
) -> (
    u16,
    mpsc::UnboundedReceiver<String>,
    tokio::task::JoinHandle<()>,
) {
    let identity = ca
        .issue(KeyKind::EcdsaP256, &["siem.test"], Some(Usage::ServerAuth))
        .unwrap();
    let acceptor = TlsAcceptor::from(collector_config(&identity, None, false).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            connections.spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut decoder = FrameDecoder::new();
                let mut buffer = [0u8; 8192];
                while let Ok(n) = tls.read(&mut buffer).await {
                    if n == 0 {
                        return;
                    }
                    decoder.push(&buffer[..n]);
                    while let Some(message) = decoder.next_message().unwrap() {
                        let _ = tx.send(String::from_utf8(message).unwrap());
                    }
                }
            });
        }
    });
    (port, rx, task)
}

fn forwarder(port: u16, ca: &TargetCa) -> Forwarder {
    Forwarder::new(
        format!("siem.test:{port}"),
        "127.0.0.1".into(),
        port,
        ServerName::try_from("siem.test").unwrap(),
        syslog_client_config(&[ca.anchor()], None).unwrap(),
        "core-test".into(),
    )
    .with_position_interval(Duration::from_millis(200))
}

async fn append(pool: &PgPool, n: u64) {
    let mut tx = pool.begin().await.unwrap();
    audit::append(
        &mut tx,
        Event::new(
            EventKind::CoreStarted,
            Outcome::Success,
            ActorKind::Core,
            "core",
        )
        .u64("version", n),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// Whether a received message is in CEF.
fn is_cef(message: &str) -> bool {
    parse_message(message.as_bytes())
        .unwrap()
        .msg
        .starts_with(b"CEF:0|")
}

/// Whether a received message carries a head.
fn is_head(message: &str) -> bool {
    parse_message(message.as_bytes()).unwrap().msg_id == "head"
}

/// The seq of a received message, read from its OCSF `metadata.sequence` or
/// its CEF `externalId`.
fn sequence(message: &str) -> u64 {
    let parsed = parse_message(message.as_bytes()).unwrap();
    assert_eq!(
        (parsed.facility, parsed.app_name, parsed.msg_id),
        (13, "ostena", "audit")
    );
    assert_eq!(parsed.hostname, "core-test");
    let event = std::str::from_utf8(parsed.msg).unwrap();
    let key = if is_cef(message) {
        " externalId="
    } else {
        "\"sequence\":"
    };
    let after = event.split(key).nth(1).unwrap();
    after
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

/// Receives messages until `seq` arrives; their seqs in order.
async fn until(rx: &mut mpsc::UnboundedReceiver<String>, seq: u64) -> Vec<u64> {
    let mut seqs = Vec::new();
    let received = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(message) = rx.recv().await {
            if is_head(&message) {
                continue;
            }
            let s = sequence(&message);
            seqs.push(s);
            if s == seq {
                return;
            }
        }
    })
    .await;
    assert!(received.is_ok(), "seq {seq} non reçu : {seqs:?}");
    seqs
}

async fn tail(pool: &PgPool) -> u64 {
    let seq: i64 = sqlx::query_scalar("SELECT max(seq) FROM audit_record")
        .fetch_one(pool)
        .await
        .unwrap();
    u64::try_from(seq).unwrap()
}

async fn last_of(pool: &PgPool, event: &str) -> Option<Record> {
    let body: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT body FROM audit_record WHERE event = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(event)
    .fetch_optional(pool)
    .await
    .unwrap();
    body.map(|b| Record::decode(&b).unwrap())
}

#[test]
fn the_chain_reaches_the_collector_in_order_and_resumes_after_its_position() {
    block_on(async {
        let Some(db) = TestDb::create(
            "the_chain_reaches_the_collector_in_order_and_resumes_after_its_position",
        )
        .await
        else {
            return;
        };
        db.migrate().await;
        let store = PgStore::new(db.pool().await, Arc::new(AgentCache::default()));
        let pool = store.pool().clone();
        audit::ensure_genesis(&pool).await.unwrap();
        let writer = tokio::spawn(audit::run_writer(pool.clone(), store.recorder()));
        for n in 0..5 {
            append(&pool, n).await;
        }
        let ca = TargetCa::new("siem ca").unwrap();
        let (port, mut rx, server) = collector(&ca).await;
        let forwarder = forwarder(port, &ca);
        assert_eq!(forwarder.position(&pool).await.unwrap(), 0);
        let task = forwarder.clone().spawn(pool.clone(), store.recorder());

        // Everything, in order, from the first record.
        let end = tail(&pool).await;
        assert_eq!(until(&mut rx, end).await, (1..=end).collect::<Vec<_>>());
        // The position is recorded in the chain, then exported too.
        let position = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let p = forwarder.position(&pool).await.unwrap();
                if p >= end {
                    return p;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let record = last_of(&pool, EventKind::AuditForwarded.name())
            .await
            .unwrap();
        assert_eq!(
            record.field(field::DESTINATION),
            Some(&Value::Text(format!("siem.test:{port}")))
        );
        let forwarded_seq = record.seq;
        until(&mut rx, forwarded_seq).await;

        // The collector goes away; the export resumes after the position
        // with a new collector at the same address, losing nothing.
        task.abort();
        server.abort();
        drop(rx);
        for n in 5..8 {
            append(&pool, n).await;
        }
        let (port2, mut rx2, server2) = collector(&ca).await;
        let again = Forwarder::new(
            format!("siem.test:{port}"),
            "127.0.0.1".into(),
            port2,
            ServerName::try_from("siem.test").unwrap(),
            syslog_client_config(&[ca.anchor()], None).unwrap(),
            "core-test".into(),
        );
        assert_eq!(again.position(&pool).await.unwrap(), position);
        let task2 = again.spawn(pool.clone(), store.recorder());
        let end2 = tail(&pool).await;
        let seqs = until(&mut rx2, end2).await;
        assert_eq!(seqs, (position + 1..=end2).collect::<Vec<_>>());
        task2.abort();
        server2.abort();
        drop(writer);
        drop(store);
        db.drop_database().await;
    });
}

/// An alert does not wait behind what is still to be sent (ADR-0039): it
/// arrives first, then again in its turn, and the order of the chain and
/// the position are unchanged.
#[test]
fn an_alert_goes_ahead_of_the_records_still_to_be_sent() {
    block_on(async {
        let Some(db) = TestDb::create("an_alert_goes_ahead_of_the_records_still_to_be_sent").await
        else {
            return;
        };
        db.migrate().await;
        let store = PgStore::new(db.pool().await, Arc::new(AgentCache::default()));
        let pool = store.pool().clone();
        audit::ensure_genesis(&pool).await.unwrap();
        // More than one batch behind.
        for n in 0..600 {
            append(&pool, n).await;
        }
        let alert = async || {
            let event = Event::new(
                EventKind::EmergencyOpened,
                Outcome::Success,
                ActorKind::User,
                "11111111-1111-1111-1111-111111111111",
            );
            let mut tx = pool.begin().await.unwrap();
            let appended = audit::append(&mut tx, event).await.unwrap();
            tx.commit().await.unwrap();
            store.recorder().alert(appended);
            appended.seq
        };
        let first = alert().await;
        append(&pool, 600).await;
        let ca = TargetCa::new("siem ca").unwrap();
        let (port, mut rx, server) = collector(&ca).await;
        // No position recorded meanwhile: the chain only holds what is here.
        let task = forwarder(port, &ca)
            .with_position_interval(Duration::from_secs(600))
            .spawn(pool.clone(), store.recorder());
        let end = tail(&pool).await;
        let seqs = until(&mut rx, end).await;
        assert_eq!(seqs[0], first, "the alert first");
        assert_eq!(seqs[1..], (1..=end).collect::<Vec<_>>(), "then the chain");
        // Nothing waiting: it goes at once, and once only.
        let second = alert().await;
        assert_eq!(until(&mut rx, second).await, [second]);
        append(&pool, 601).await;
        assert_eq!(until(&mut rx, second + 1).await, [second + 1]);
        task.abort();
        server.abort();
        drop(store);
        db.drop_database().await;
    });
}

#[test]
fn an_untrusted_collector_is_refused_and_recorded_once() {
    block_on(async {
        let Some(db) = TestDb::create("an_untrusted_collector_is_refused_and_recorded_once").await
        else {
            return;
        };
        db.migrate().await;
        let store = PgStore::new(db.pool().await, Arc::new(AgentCache::default()));
        let pool = store.pool().clone();
        audit::ensure_genesis(&pool).await.unwrap();
        let _writer = tokio::spawn(audit::run_writer(pool.clone(), store.recorder()));
        let ca = TargetCa::new("siem ca").unwrap();
        let other = TargetCa::new("other ca").unwrap();
        let (port, mut rx, server) = collector(&ca).await;
        let task = forwarder(port, &other).spawn(pool.clone(), store.recorder());
        let record = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(r) = last_of(&pool, EventKind::AuditForwardFailed.name()).await {
                    return r;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            record.field(field::CODE),
            Some(&Value::Text("SYS-E001".into()))
        );
        // A second attempt (after a second) is logged, not recorded again.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_record WHERE event = 'audit.forward_failed'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(count, 1);
        assert!(
            rx.try_recv().is_err(),
            "rien n'est envoyé à un collecteur refusé"
        );
        task.abort();
        server.abort();
        drop(store);
        db.drop_database().await;
    });
}

/// The head carried by a received message.
fn head_of(message: &str) -> Head {
    let json = std::str::from_utf8(parse_message(message.as_bytes()).unwrap().msg).unwrap();
    let start = json.find("ostena-audit-head-v1:").unwrap();
    Head::from_text(&json[start..start + 21 + 364]).unwrap()
}

/// Receives messages until the head `head_no` arrives; every message.
async fn until_head(rx: &mut mpsc::UnboundedReceiver<String>, head_no: u64) -> Vec<String> {
    let mut all = Vec::new();
    let received = tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(message) = rx.recv().await {
            let done = is_head(&message) && head_of(&message).head_no() == head_no;
            all.push(message);
            if done {
                return;
            }
        }
    })
    .await;
    assert!(received.is_ok(), "tête n° {head_no} non reçue");
    all
}

#[test]
fn heads_follow_their_records_and_the_copy_is_proved_against_an_export() {
    prove_the_copy(
        "heads_follow_their_records_and_the_copy_is_proved_against_an_export",
        Format::Ocsf,
        Format::Ocsf,
    );
}

#[test]
fn a_cef_collector_receives_the_chain_in_order_resumed_and_proved() {
    prove_the_copy(
        "a_cef_collector_receives_the_chain_in_order_resumed_and_proved",
        Format::Cef,
        Format::Cef,
    );
}

#[test]
fn a_collector_moved_to_cef_resumes_after_its_position() {
    prove_the_copy(
        "a_collector_moved_to_cef_resumes_after_its_position",
        Format::Ocsf,
        Format::Cef,
    );
}

/// The records and the heads reach the collector in `before`, then, after a
/// lost connection, in `after`; the whole copy is proved against an export.
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn prove_the_copy(name: &str, before: Format, after: Format) {
    block_on(async {
        let Some(db) = TestDb::create(name).await else {
            return;
        };
        db.migrate().await;
        let store = PgStore::new(db.pool().await, Arc::new(AgentCache::default()));
        let pool = store.pool().clone();
        audit::ensure_genesis(&pool).await.unwrap();
        let writer = tokio::spawn(audit::run_writer(pool.clone(), store.recorder()));
        let key = Arc::new(SigningKey::generate().unwrap().0);
        let mut keys = TrustedKeys::new();
        keys.insert(key.verifying_key()).unwrap();
        let clock = Arc::new(ManualClock::new(unix_now_ms()));
        let signer = HeadSigner::new(
            pool.clone(),
            key,
            Cadence {
                head_interval: Duration::from_secs(10),
                heartbeat_secs: 60,
                max_records: 1000,
            },
            clock.clone(),
            store.recorder(),
        );
        for n in 0..3 {
            append(&pool, n).await;
        }
        let first = signer.sign_now().await.unwrap().unwrap();

        let ca = TargetCa::new("siem ca").unwrap();
        let (port, mut rx, server) = collector(&ca).await;
        let task = forwarder(port, &ca)
            .with_format(before)
            .spawn(pool.clone(), store.recorder());
        let mut received = until_head(&mut rx, first.head_no()).await;
        // The head comes after the records it covers.
        let seqs: Vec<u64> = received
            .iter()
            .filter(|m| !is_head(m))
            .map(|m| sequence(m))
            .collect();
        assert_eq!(seqs, (1..=first.record_seq()).collect::<Vec<_>>());

        for n in 3..6 {
            append(&pool, n).await;
        }
        clock.advance(Duration::from_secs(2));
        let second = signer.sign_now().await.unwrap().unwrap();
        received.extend(until_head(&mut rx, second.head_no()).await);

        // After a reconnection, the last head covering the position goes
        // again, then the following ones.
        task.abort();
        let _ = task.await;
        // What was already on its way.
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(300), rx.recv()).await
        {
            received.push(message);
        }
        server.abort();
        drop(rx);
        let (port2, mut rx2, server2) = collector(&ca).await;
        let again = Forwarder::new(
            format!("siem.test:{port}"),
            "127.0.0.1".into(),
            port2,
            ServerName::try_from("siem.test").unwrap(),
            syslog_client_config(&[ca.anchor()], None).unwrap(),
            "core-test".into(),
        )
        .with_format(after);
        let position = again.position(&pool).await.unwrap();
        let task2 = again.spawn(pool.clone(), store.recorder());
        append(&pool, 6).await;
        clock.advance(Duration::from_secs(2));
        let third = signer.sign_now().await.unwrap().unwrap();
        let resumed = until_head(&mut rx2, third.head_no()).await;
        assert!(
            received
                .iter()
                .all(|m| is_cef(m) == (before == Format::Cef))
        );
        assert!(resumed.iter().all(|m| is_cef(m) == (after == Format::Cef)));
        // Nothing before the position goes again, and nothing is skipped. The
        // stopped export may have written a later position since it was read:
        // what counts is where the new one started.
        let seqs = |messages: &[String]| -> Vec<u64> {
            messages
                .iter()
                .filter(|m| !is_head(m))
                .map(|m| sequence(m))
                .collect()
        };
        let (known, sent) = (*seqs(&received).last().unwrap(), seqs(&resumed));
        let start = sent[0] - 1;
        assert!(position <= start && start <= known, "{sent:?}");
        assert_eq!(sent, (sent[0]..=third.record_seq()).collect::<Vec<_>>());
        let heads: Vec<u64> = resumed
            .iter()
            .filter(|m| is_head(m))
            .map(|m| head_of(m).head_no())
            .collect();
        let expected_first = if start >= second.record_seq() {
            second.head_no()
        } else if start >= first.record_seq() {
            first.head_no()
        } else {
            1
        };
        assert_eq!(heads.first(), Some(&expected_first), "{heads:?}");
        assert_eq!(heads.last(), Some(&third.head_no()));
        received.extend(resumed);
        task2.abort();
        server2.abort();

        // What the collector received, against an export of the chain.
        let (export, _) = audit::export(&pool, Vec::new(), None).await.unwrap();
        let mut copy = Received::new(keys.clone());
        for message in &received {
            copy.push(message.as_bytes());
        }
        let report = check(copy, export.as_slice(), Options::default(), None).unwrap();
        assert_eq!(report.errors, 0, "{:?}", report.findings);
        assert_eq!(report.export.errors, 0, "{:?}", report.export.findings);
        assert_eq!(report.covered_seq, Some(third.record_seq()));
        assert!(report.matched >= third.record_seq());

        // A record missing from the copy is found.
        let mut copy = Received::new(keys);
        for message in received.iter().filter(|m| is_head(m) || sequence(m) != 2) {
            copy.push(message.as_bytes());
        }
        let report = check(copy, export.as_slice(), Options::default(), None).unwrap();
        assert!(report.has("AUD-E024"), "{:?}", report.findings);
        drop(writer);
        drop(store);
        db.drop_database().await;
    });
}

/// By default a collector receives no name; one that is given them can
/// still prove its copy, and the names against their directory (ADR-0036).
#[test]
fn a_collector_reads_the_names_only_when_told_to() {
    block_on(async {
        let Some(db) = TestDb::create("a_collector_reads_the_names_only_when_told_to").await else {
            return;
        };
        db.migrate().await;
        let store = PgStore::new(db.pool().await, Arc::new(AgentCache::default()));
        let pool = store.pool().clone();
        audit::ensure_genesis(&pool).await.unwrap();
        let _writer = tokio::spawn(audit::run_writer(pool.clone(), store.recorder()));
        let key = Arc::new(SigningKey::generate().unwrap().0);
        let mut keys = TrustedKeys::new();
        keys.insert(key.verifying_key()).unwrap();
        ostena_core::inventory::add_user(&pool, "alice", "Alice Durand")
            .await
            .unwrap();
        let signer = HeadSigner::new(
            pool.clone(),
            key,
            Cadence {
                head_interval: Duration::from_secs(10),
                heartbeat_secs: 60,
                max_records: 1000,
            },
            Arc::new(ManualClock::new(unix_now_ms())),
            store.recorder(),
        );
        let head = signer.sign_now().await.unwrap().unwrap();
        let ca = TargetCa::new("siem ca").unwrap();
        for named in [false, true] {
            for format in [Format::Ocsf, Format::Cef] {
                let (port, mut rx, server) = collector(&ca).await;
                let mut sender = forwarder(port, &ca).with_format(format);
                if named {
                    sender = sender.with_names();
                }
                let task = sender.spawn(pool.clone(), store.recorder());
                let messages = until_head(&mut rx, head.head_no()).await;
                task.abort();
                server.abort();
                let all = messages.join("\n");
                assert_eq!(all.contains("Alice Durand"), named, "{all}");
                assert_eq!(all.contains("alice"), named, "{all}");

                let (export, summary) = audit::export(&pool, Vec::new(), None).await.unwrap();
                let mut names = Vec::new();
                ostena_core::audit_names::write_directory(
                    &pool,
                    &mut names,
                    summary.chain_id,
                    1,
                    summary.last_seq.unwrap(),
                )
                .await
                .unwrap();
                for with_names in [false, true] {
                    let mut received = Received::new(keys.clone());
                    if with_names {
                        received = received.with_names(Directory::read(&names[..]).unwrap());
                    }
                    for message in &messages {
                        received.push(message.as_bytes());
                    }
                    let report = check(received, &export[..], Options::default(), None).unwrap();
                    assert_eq!(report.errors, 0, "{:?}", report.findings);
                    assert_eq!(report.names_unproved > 0, named && !with_names);
                }
            }
        }
        drop(store);
        db.drop_database().await;
    });
}
