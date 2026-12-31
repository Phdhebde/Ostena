//! The alerts outside the portal (ADR-0066) against PostgreSQL and real
//! servers of the test on 127.0.0.1: a webhook over HTTPS, a mail server
//! with `STARTTLS`. What leaves and what never does, what happens when the
//! other side is down, the gateways that go silent, the accesses that end.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{TestDb, block_on};
use ostena_audit::{ActorKind, Event, EventKind, Outcome, Value, field};
use ostena_common::api::alerts::{
    AlertDestinationChange, AlertDestinationItem, AlertKind, AlertLanguage, AlertSettings,
    AlertTopic, MailSecurity, MailSettings, NewAlertDestination,
};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_core::alerts::{AlertError, Alerts, GAP_SECS, HMAC_DOMAIN, SILENT_SECS};
use ostena_core::audit::{self, ManualClock, Recorder};
use ostena_core::credential::TotpKey;
use ostena_core::inventory::{self, Admin};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage, Versions, server_config};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const START: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const PASSWORD: &str = "mot-de-passe-du-relais";
const PATH: &str = "/hooks/chemin-secret";
const KEY: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

/// What a server of the test does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mood {
    Takes,
    Refuses,
    /// A mail server that slips a command in clear after `STARTTLS`.
    Injects,
}

struct Stub {
    address: SocketAddr,
    authority: String,
    mood: Arc<Mutex<Mood>>,
    /// Each exchange: the requests, or what the client said to the mail
    /// server once under TLS.
    seen: Arc<Mutex<Vec<String>>>,
}

async fn read_until(stream: &mut (impl AsyncRead + Unpin), all: &mut String, end: &str) -> bool {
    let mut buffer = [0u8; 4096];
    while !all.contains(end) {
        match stream.read(&mut buffer).await {
            Ok(n) if n > 0 => all.push_str(std::str::from_utf8(&buffer[..n]).unwrap()),
            _ => return false,
        }
    }
    true
}

async fn http(mut stream: impl AsyncRead + AsyncWrite + Unpin, mood: Mood) -> String {
    let mut all = String::new();
    read_until(&mut stream, &mut all, "\r\n\r\n").await;
    let head = all.split("\r\n\r\n").next().unwrap().len() + 4;
    let length: usize = all
        .to_lowercase()
        .lines()
        .find_map(|l| {
            l.strip_prefix("content-length: ")
                .map(|n| n.parse().unwrap())
        })
        .unwrap();
    let mut buffer = [0u8; 4096];
    while all.len() < head + length {
        let n = stream.read(&mut buffer).await.unwrap();
        all.push_str(std::str::from_utf8(&buffer[..n]).unwrap());
    }
    let status = match mood {
        Mood::Takes => "202 Accepted",
        _ => "302 Found\r\nlocation: https://127.0.0.1:1/",
    };
    let answer = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    stream.write_all(answer.as_bytes()).await.unwrap();
    all
}

/// The part under TLS: every line answered, the message ended by a dot.
async fn smtp(stream: impl AsyncRead + AsyncWrite + Unpin, mood: Mood) -> String {
    use tokio::io::AsyncBufReadExt as _;
    let mut stream = tokio::io::BufReader::new(stream);
    let (mut all, mut data) = (String::new(), false);
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
            return all;
        }
        all.push_str(&line);
        let line = line.trim_end();
        let answer = match line.split([' ', ':']).next().unwrap() {
            "." if data => {
                data = false;
                "250 pris"
            }
            _ if data => continue,
            "EHLO" => "250-test\r\n250-SIZE 1000000\r\n250 AUTH LOGIN PLAIN",
            "AUTH" if mood == Mood::Refuses => "535 non",
            "AUTH" => "235 oui",
            "DATA" => {
                data = true;
                "354 allez-y"
            }
            "QUIT" => "221 au revoir",
            _ => "250 oui",
        };
        let answer = format!("{answer}\r\n");
        if stream.write_all(answer.as_bytes()).await.is_err() {
            return all;
        }
    }
}

impl Stub {
    async fn new(mail: bool) -> Self {
        let ca = TargetCa::new("autorité d'essai").unwrap();
        let identity = ca
            .issue(KeyKind::Rsa2048, &["127.0.0.1"], Some(Usage::ServerAuth))
            .unwrap();
        let acceptor = TlsAcceptor::from(server_config(&identity, Versions::Tls13).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stub = Self {
            address: listener.local_addr().unwrap(),
            authority: format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                STANDARD.encode(&ca.certificate)
            ),
            mood: Arc::new(Mutex::new(Mood::Takes)),
            seen: Arc::default(),
        };
        let (mood, seen) = (stub.mood.clone(), stub.seen.clone());
        tokio::spawn(async move {
            loop {
                let (mut tcp, _) = listener.accept().await.unwrap();
                let (acceptor, mood, seen) =
                    (acceptor.clone(), *mood.lock().unwrap(), seen.clone());
                tokio::spawn(async move {
                    if mail {
                        let mut clear = String::new();
                        tcp.write_all(b"220 test ESMTP\r\n").await.unwrap();
                        if !read_until(&mut tcp, &mut clear, "\r\n").await {
                            return;
                        }
                        tcp.write_all(b"250-test\r\n250 STARTTLS\r\n")
                            .await
                            .unwrap();
                        if !read_until(&mut tcp, &mut clear, "STARTTLS\r\n").await {
                            return;
                        }
                        let ready: &[u8] = if mood == Mood::Injects {
                            b"220 allez-y\r\n250 AUTH PLAIN\r\n"
                        } else {
                            b"220 allez-y\r\n"
                        };
                        tcp.write_all(ready).await.unwrap();
                    }
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let said = if mail {
                        smtp(tls, mood).await
                    } else {
                        http(tls, mood).await
                    };
                    seen.lock().unwrap().push(said);
                });
            }
        });
        stub
    }

    fn set(&self, mood: Mood) {
        *self.mood.lock().unwrap() = mood;
    }

    /// The last exchange, once there are `n` of them.
    async fn last(&self, n: usize) -> String {
        for _ in 0..200 {
            {
                let seen = self.seen.lock().unwrap();
                assert!(seen.len() <= n, "one exchange too many");
                if seen.len() == n {
                    return seen.last().cloned().unwrap();
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        unreachable!("exchange {n} expected");
    }
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    clock: Arc<ManualClock>,
    alerts: Arc<Alerts>,
    alice: Uuid,
}

async fn fixture(test: &str) -> Option<Fixture> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let recorder = Arc::new(Recorder::new());
    tokio::spawn(audit::run_writer(pool.clone(), recorder.clone()));
    let clock = Arc::new(ManualClock::new(START * 1000));
    let bytes: Vec<u8> = (1..=32).collect();
    let key = Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes), &[]).unwrap());
    let alerts = Alerts::new(
        pool.clone(),
        recorder,
        key,
        "https://bastion.test".into(),
        clock.clone(),
    );
    let alice = inventory::add_user(&pool, "alice", "Alice Martin")
        .await
        .unwrap();
    Some(Fixture {
        db,
        pool,
        clock,
        alerts: Arc::new(alerts.joining_loopback()),
        alice,
    })
}

fn settings(name: &str, topics: &[AlertTopic]) -> AlertSettings {
    AlertSettings {
        name: name.into(),
        topics: topics.to_vec(),
        with_names: false,
        language: AlertLanguage::Fr,
        classic_tls: true,
        enabled: true,
        mail: None,
    }
}

fn webhook(stub: &Stub, settings: AlertSettings) -> NewAlertDestination {
    NewAlertDestination {
        kind: AlertKind::Webhook,
        destination: AlertDestinationChange {
            settings,
            address: Some(SecretString::from(format!(
                "https://{}{PATH}",
                stub.address
            ))),
            secret: Some(SecretString::from(KEY.to_owned())),
            authority: Some(stub.authority.clone()),
        },
    }
}

fn unchanged(settings: AlertSettings) -> AlertDestinationChange {
    AlertDestinationChange {
        settings,
        address: None,
        secret: None,
        authority: None,
    }
}

fn field_of<T: std::fmt::Debug>(result: Result<T, AlertError>) -> &'static str {
    match result {
        Err(AlertError::Field(field, _)) => field,
        other => unreachable!("a field at fault expected: {other:?}"),
    }
}

impl Fixture {
    async fn write(&self, event: Event) {
        let mut tx = self.pool.begin().await.unwrap();
        audit::append(&mut tx, event).await.unwrap();
        tx.commit().await.unwrap();
    }

    /// Alice asks for `root` on `srv-paie`.
    async fn request(&self) {
        let event = Event::new(
            EventKind::AccessRequestCreated,
            Outcome::Success,
            ActorKind::User,
            format!("user:{}", self.alice),
        )
        .uuid(field::USER_ID, self.alice.to_bytes())
        .text(field::RESOURCE, "srv-paie")
        .text(field::ACCOUNT, "root");
        self.write(event).await;
    }

    async fn item(&self) -> AlertDestinationItem {
        self.alerts.list().await.unwrap().destinations.remove(0)
    }

    fn wait(&self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
    }

    /// The records of `kind`, the best-effort ones once written.
    async fn records(&self, kind: EventKind, n: usize) -> Vec<ostena_audit::Record> {
        for _ in 0..200 {
            let bodies = sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT body FROM audit_record WHERE event = $1 ORDER BY seq",
            )
            .bind(kind.name())
            .fetch_all(&self.pool)
            .await
            .unwrap();
            if bodies.len() >= n {
                assert_eq!(bodies.len(), n, "{}", kind.name());
                return ostena_core::testing::read_records(&self.pool, &bodies).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        unreachable!("{n} {} expected", kind.name());
    }
}

fn body_of(request: &str) -> serde_json::Value {
    serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap()
}

#[test]
fn a_webhook_hears_what_waits_signed_and_without_names() {
    block_on(async {
        let Some(f) = fixture("alerts_webhook").await else {
            return;
        };
        let stub = Stub::new(false).await;
        // Before the destination: never told.
        f.request().await;
        let new = webhook(&stub, settings("outil", &[AlertTopic::Requests]));
        let id = f.alerts.create(Admin::Database, &new).await.unwrap();
        assert_eq!(f.alerts.tell().await.unwrap(), 0);
        f.request().await;
        // Another topic: not for it.
        f.write(Event::new(
            EventKind::LoginLocked,
            Outcome::Refused,
            ActorKind::Core,
            "core",
        ))
        .await;
        assert_eq!(f.alerts.tell().await.unwrap(), 1);

        let request = stub.last(1).await;
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with(&format!("POST {PATH} HTTP/1.1")));
        let tag = head
            .lines()
            .find_map(|l| l.strip_prefix("ostena-signature: v1="))
            .unwrap();
        let key = HmacKey::new(&SecretBytes::from((1..=32).collect::<Vec<u8>>())).unwrap();
        let mut hex = String::new();
        for byte in key.tag(&[HMAC_DOMAIN, body.as_bytes()]) {
            use std::fmt::Write as _;
            write!(hex, "{byte:02x}").unwrap();
        }
        assert_eq!(tag, hex);
        let json = body_of(&request);
        assert_eq!(json["alerts"].as_array().unwrap().len(), 1);
        assert_eq!(json["alerts"][0]["event"], "access_request.created");
        assert_eq!(json["link"], "https://bastion.test/#approvals");
        assert!(!request.contains("Alice") && !request.contains("srv-paie"));

        // What comes right after waits, and goes in one message; with the
        // names, once they are asked for.
        let mut named = settings("outil", &[AlertTopic::Requests]);
        named.with_names = true;
        f.request().await;
        f.request().await;
        assert_eq!(f.alerts.tell().await.unwrap(), 0);
        f.alerts
            .change(Admin::Database, id, &unchanged(named))
            .await
            .unwrap();
        assert_eq!(f.alerts.tell().await.unwrap(), 1);
        let json = body_of(&stub.last(2).await);
        assert_eq!(json["alerts"].as_array().unwrap().len(), 2);
        assert_eq!(
            json["alerts"][0]["text"],
            "Une demande d'accès attend une réponse : Alice Martin, root@srv-paie"
        );
        // Another core goes on from there: nothing twice.
        f.wait(GAP_SECS);
        assert_eq!(f.alerts.tell().await.unwrap(), 0);

        // Neither the list, nor the base, nor the journal holds a secret.
        let list = serde_json::to_string(&f.alerts.list().await.unwrap()).unwrap();
        assert!(!list.contains("chemin-secret") && !list.contains(KEY));
        let row: String =
            sqlx::query_scalar("SELECT alert_destination::text FROM alert_destination")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        for secret in ["chemin-secret", KEY] {
            let mut hex = String::new();
            for byte in secret.as_bytes() {
                use std::fmt::Write as _;
                write!(hex, "{byte:02x}").unwrap();
            }
            assert!(!row.contains(secret) && !row.contains(&hex));
            assert!(!ostena_core::testing::chain_contains(&f.pool, secret.as_bytes()).await);
        }
        let created = f.records(EventKind::AlertDestinationCreated, 1).await;
        assert_eq!(
            created[0].field(field::ADVICE),
            Some(&Value::Text("ADV-E006".into()))
        );

        f.alerts.delete(Admin::Database, id).await.unwrap();
        f.records(EventKind::AlertDestinationDeleted, 1).await;
        assert_eq!(f.alerts.list().await.unwrap().destinations, []);
        f.db.drop_database().await;
    });
}

#[test]
fn a_failure_is_said_once_and_nothing_is_lost() {
    block_on(async {
        let Some(f) = fixture("alerts_failure").await else {
            return;
        };
        let stub = Stub::new(false).await;
        let new = webhook(&stub, settings("outil", &[AlertTopic::Requests]));
        let id = f.alerts.create(Admin::Database, &new).await.unwrap();
        // A redirection is a refusal, never followed.
        stub.set(Mood::Refuses);
        f.request().await;
        assert_eq!(f.alerts.tell().await.unwrap(), 0);
        let item = f.item().await;
        assert_eq!(item.failing_since, Some(START));
        assert_eq!(
            item.error.as_deref(),
            Some("[ALR-E003] message refusé (HTTP 302)")
        );
        // Not before its time, then again, then further apart.
        assert_eq!(f.alerts.tell().await.unwrap(), 0);
        stub.last(1).await;
        f.wait(30);
        f.alerts.tell().await.unwrap();
        stub.last(2).await;
        f.wait(30);
        f.alerts.tell().await.unwrap();
        stub.last(2).await;
        assert_eq!(f.item().await.failing_since, Some(START));
        f.records(EventKind::AlertFailed, 1).await;
        // A trial that arrives lets what waited go at once.
        stub.set(Mood::Takes);
        assert!(f.alerts.test(Admin::Database, id).await.unwrap().sent);
        assert_eq!(
            body_of(&stub.last(3).await)["alerts"][0]["event"],
            "alert.tested"
        );
        assert_eq!(f.alerts.tell().await.unwrap(), 1);
        assert_eq!(
            body_of(&stub.last(4).await)["alerts"][0]["event"],
            "access_request.created"
        );
        let item = f.item().await;
        assert_eq!((item.failing_since, item.error), (None, None));
        f.records(EventKind::AlertRestored, 1).await;

        // Off, then on again: what happened meanwhile is not told.
        let mut off = settings("outil", &[AlertTopic::Requests]);
        off.enabled = false;
        f.wait(GAP_SECS);
        f.alerts
            .change(Admin::Database, id, &unchanged(off))
            .await
            .unwrap();
        f.request().await;
        assert_eq!(f.alerts.tell().await.unwrap(), 0);
        let on = settings("outil", &[AlertTopic::Requests]);
        f.alerts
            .change(Admin::Database, id, &unchanged(on))
            .await
            .unwrap();
        assert_eq!(f.alerts.tell().await.unwrap(), 0);
        // A restored database, whose chain is shorter: it goes on.
        f.db.execute("UPDATE alert_destination SET told_seq = 1000000")
            .await;
        f.alerts.tell().await.unwrap();
        f.request().await;
        assert_eq!(f.alerts.tell().await.unwrap(), 1);
        f.db.drop_database().await;
    });
}

#[test]
fn a_mail_never_leaves_in_clear() {
    block_on(async {
        let Some(f) = fixture("alerts_mail").await else {
            return;
        };
        let stub = Stub::new(true).await;
        let mut s = settings("équipe", &[AlertTopic::Requests]);
        s.mail = Some(MailSettings {
            security: MailSecurity::Starttls,
            sender: "ostena@exemple.test".into(),
            recipients: vec!["a@exemple.test".into(), "b@exemple.test".into()],
            login: Some("relais".into()),
        });
        let mut new = NewAlertDestination {
            kind: AlertKind::Email,
            destination: AlertDestinationChange {
                settings: s.clone(),
                address: Some(SecretString::from(stub.address.to_string())),
                secret: None,
                authority: Some(stub.authority.clone()),
            },
        };
        assert_eq!(
            field_of(f.alerts.create(Admin::Database, &new).await),
            "secret"
        );
        new.destination.secret = Some(SecretString::from(PASSWORD.to_owned()));
        let id = f.alerts.create(Admin::Database, &new).await.unwrap();
        f.request().await;
        assert_eq!(f.alerts.tell().await.unwrap(), 1);
        let said = stub.last(1).await;
        let plain = STANDARD.encode(format!("\0relais\0{PASSWORD}"));
        for line in [
            "EHLO bastion.test\r\n",
            &format!("AUTH PLAIN {plain}\r\n"),
            "MAIL FROM:<ostena@exemple.test>\r\n",
            "RCPT TO:<a@exemple.test>\r\n",
            "RCPT TO:<b@exemple.test>\r\n",
            "Auto-Submitted: auto-generated\r\n",
        ] {
            assert!(said.contains(line), "{line}");
        }
        let body = said.split("\r\n\r\n").nth(1).unwrap();
        let body = body.split("\r\n.\r\n").next().unwrap().replace("\r\n", "");
        let body = String::from_utf8(STANDARD.decode(body).unwrap()).unwrap();
        assert!(body.starts_with("Une demande d'accès attend une réponse ("));

        // A command slipped in clear before TLS, a password refused.
        for (mood, code) in [(Mood::Injects, "[ALR-E002]"), (Mood::Refuses, "[ALR-E004]")] {
            stub.set(mood);
            let test = f.alerts.test(Admin::Database, id).await.unwrap();
            let error = test.error.unwrap();
            assert!(!test.sent && error.starts_with(code), "{error}");
            assert!(!error.contains(PASSWORD));
        }
        // Without the option, a server of classical cryptography is refused.
        s.classic_tls = false;
        f.alerts
            .change(Admin::Database, id, &unchanged(s.clone()))
            .await
            .unwrap();
        stub.set(Mood::Takes);
        let error = f.alerts.test(Admin::Database, id).await.unwrap().error;
        assert!(error.unwrap().starts_with("[ALR-E002]"));

        // The password does not follow to another server.
        let mut elsewhere = unchanged(s.clone());
        elsewhere.address = Some(SecretString::from("autre.exemple.test:587".to_owned()));
        assert_eq!(
            field_of(f.alerts.change(Admin::Database, id, &elsewhere).await),
            "secret"
        );
        // Without a login, it is erased.
        s.mail.as_mut().unwrap().login = None;
        f.alerts
            .change(Admin::Database, id, &unchanged(s))
            .await
            .unwrap();
        assert!(!f.item().await.has_secret);
        f.db.drop_database().await;
    });
}

#[test]
fn what_is_refused_before_anything_leaves() {
    block_on(async {
        let Some(f) = fixture("alerts_refused").await else {
            return;
        };
        let stub = Stub::new(false).await;
        let base = || webhook(&stub, settings("outil", &[AlertTopic::Health]));
        let mut clear = base();
        clear.destination.address = Some(SecretString::from("http://a.test/x".to_owned()));
        let mut short = base();
        short.destination.secret = Some(SecretString::from("0102".to_owned()));
        let mut authority = base();
        authority.destination.authority = Some("bonjour".into());
        let mut teams = base();
        teams.kind = AlertKind::Teams;
        for (new, field) in [
            (clear, "address"),
            (short, "secret"),
            (authority, "authority"),
            (teams, "secret"),
        ] {
            assert_eq!(
                field_of(f.alerts.create(Admin::Database, &new).await),
                field
            );
        }
        // As in a real core: never this machine, nor a metadata service.
        let bytes: Vec<u8> = (1..=32).collect();
        let strict = Alerts::new(
            f.pool.clone(),
            Arc::new(Recorder::new()),
            Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes), &[]).unwrap()),
            "https://bastion.test".into(),
            f.clock.clone(),
        );
        for (name, address) in [
            ("ici", format!("https://{}/x", stub.address)),
            ("nuage", "https://169.254.169.254/latest".to_owned()),
        ] {
            let mut new = base();
            new.destination.settings.name = name.into();
            new.destination.address = Some(SecretString::from(address));
            let id = strict.create(Admin::Database, &new).await.unwrap();
            let test = strict.test(Admin::Database, id).await.unwrap();
            assert!(test.error.unwrap().starts_with("[ALR-E005]"));
        }
        assert!(stub.seen.lock().unwrap().is_empty());
        // A name is taken once.
        let mut twice = base();
        twice.destination.settings.name = "ici".into();
        assert!(matches!(
            f.alerts.create(Admin::Database, &twice).await,
            Err(AlertError::Core(_))
        ));
        f.db.drop_database().await;
    });
}

#[test]
fn silent_gateways_and_accesses_that_end() {
    block_on(async {
        let Some(f) = fixture("alerts_watch").await else {
            return;
        };
        inventory::create_group(&f.pool, None, "lab", &[])
            .await
            .unwrap();
        for (id, seen) in [(1, START), (2, START - 10_000), (3, START)] {
            f.db.execute(&format!(
                "INSERT INTO agent (id, gateway_group, last_seen_at, revoked_at)
                 SELECT '00000000-0000-4000-8000-00000000000{id}', id, {seen},
                        CASE WHEN {id} = 3 THEN now() END FROM gateway_group"
            ))
            .await;
        }
        // Just started: they have time to come back.
        f.alerts.watch().await.unwrap();
        f.records(EventKind::AgentSilent, 0).await;
        f.wait(SILENT_SECS);
        f.alerts.watch().await.unwrap();
        let silent = f.records(EventKind::AgentSilent, 1).await;
        let second = Value::Uuid({
            let mut id = [0; 16];
            (id[6], id[8], id[15]) = (0x40, 0x80, 2);
            id
        });
        assert_eq!(silent[0].field(field::AGENT_ID), Some(&second));
        // Once only, then back.
        f.alerts.watch().await.unwrap();
        f.records(EventKind::AgentSilent, 1).await;
        f.db.execute(&format!(
            "UPDATE agent SET last_seen_at = {}",
            START + SILENT_SECS
        ))
        .await;
        f.alerts.watch().await.unwrap();
        f.records(EventKind::AgentAnswers, 1).await;

        // Accesses: one ends in six days, one in eight, one was given for
        // two days only.
        inventory::add_resource(
            &f.pool,
            "srv",
            "10.20.0.5",
            22,
            "lab",
            &ostena_crypto::p256::SigningKey::generate()
                .unwrap()
                .0
                .verifying_key(),
        )
        .await
        .unwrap();
        inventory::add_account(&f.pool, "srv", "root")
            .await
            .unwrap();
        f.wait(DAY);
        let now = START + SILENT_SECS + DAY;
        for (from, until) in [
            (now - 30 * DAY, now + 6 * DAY),
            (now - 30 * DAY, now + 8 * DAY - 60),
            (now, now + 2 * DAY),
        ] {
            f.db.execute(&format!(
                "INSERT INTO access_rule (id, user_id, account_id, protocols, effect,
                     max_session_secs, valid_from, valid_until, created_by)
                 SELECT gen_random_uuid(), u.id, a.id, '{{ssh}}', 'allow', 3600, {from}, {until},
                        'test' FROM app_user u, target_account a"
            ))
            .await;
        }
        // The first look of the fixture told up to seven days after START.
        f.db.execute("DELETE FROM alert_expiry").await;
        f.alerts.watch().await.unwrap();
        let ending = f.records(EventKind::RightsEndingSoon, 1).await;
        assert_eq!(ending[0].field(field::COUNT), Some(&Value::U64(1)));
        f.alerts.watch().await.unwrap();
        f.records(EventKind::RightsEndingSoon, 1).await;
        // The day after, the other one; the first is not told again.
        f.wait(DAY);
        f.alerts.watch().await.unwrap();
        let ending = f.records(EventKind::RightsEndingSoon, 2).await;
        assert_eq!(ending[1].field(field::COUNT), Some(&Value::U64(1)));
        f.db.drop_database().await;
    });
}
