//! A ticket system of the tests (ADR-0039, section 12): a real HTTPS server
//! on 127.0.0.1, that answers as it is told to and keeps what it was asked.

#![allow(dead_code, reason = "each test uses a part")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
use ostena_common::config::{Mode, TicketWebhookConfig};
use ostena_common::secret::SecretBytes;
use ostena_core::ticket_webhook::{Parts, TicketWebhook};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::tls::syslog::syslog_client_config;
use ostena_crypto::tls::syslog::testing::collector_config;
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// What the stub answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Behaviour {
    /// `200`, `application/json`: the ticket is valid, or not.
    Says(bool),
    /// These bytes after the headers read, `{id}` and `{length}` replaced.
    Raw(String),
    /// Nothing, the connection left open.
    Silent,
    /// `200`, then a byte of body now and then, forever.
    Drip,
    /// `200`, then a body that never ends, as fast as it is read.
    Endless,
}

/// A question received.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    /// The request line and the headers, in lower case.
    pub(crate) head: String,
    /// The body.
    pub(crate) body: Vec<u8>,
}

pub(crate) struct Stub {
    pub(crate) ca: TargetCa,
    pub(crate) port: u16,
    pub(crate) behaviour: Arc<Mutex<Behaviour>>,
    pub(crate) seen: Arc<Mutex<Vec<Seen>>>,
    /// TCP connections taken, whatever came of them.
    pub(crate) connections: Arc<Mutex<usize>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The key of the questions of the tests.
pub(crate) fn key() -> HmacKey {
    HmacKey::new(&SecretBytes::from((1..=32).collect::<Vec<u8>>())).unwrap()
}

pub(crate) fn config(url: String) -> TicketWebhookConfig {
    TicketWebhookConfig {
        url,
        ca: "/nonexistent".into(),
        networks: vec!["127.0.0.0/8".into()],
        hmac_key: None,
        certificate: None,
        private_key: None,
        timeout_ms: 1_000,
        send_requester: false,
    }
}

/// The scope of the tests: the floor lifted for the loopback, which only a
/// core in development could ask for.
pub(crate) fn loopback(port: u16) -> PolicySpec {
    PolicySpec {
        gateway_group: "core".into(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["127.0.0.0/8".into()],
            ports: vec![port.to_string()],
        }],
        floor_exceptions: vec![FloorExceptionSpec {
            network: "127.0.0.0/8".into(),
            reason: "stub des tests, sur la machine".into(),
        }],
        ..PolicySpec::default()
    }
}

async fn read_request<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<Seen> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let n = stream.read(&mut buffer).await.ok().filter(|n| *n > 0)?;
        bytes.extend_from_slice(&buffer[..n]);
        let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&bytes[..end]).to_lowercase();
        let length: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "))?
            .trim()
            .parse()
            .ok()?;
        if bytes.len() >= end + 4 + length {
            return Some(Seen {
                head,
                body: bytes[end + 4..].to_vec(),
            });
        }
    }
}

fn json(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

async fn answer<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S, how: Behaviour, body: &[u8]) {
    let question: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let id = question["id"].as_str().unwrap_or_default();
    let chunked =
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n";
    match how {
        Behaviour::Says(valid) => {
            let text = json("200 OK", &format!(r#"{{"id":"{id}","valid":{valid}}}"#));
            let _ = stream.write_all(text.as_bytes()).await;
        }
        Behaviour::Raw(text) => {
            let _ = stream.write_all(text.replace("{id}", id).as_bytes()).await;
        }
        Behaviour::Silent => tokio::time::sleep(Duration::from_secs(60)).await,
        Behaviour::Drip => {
            let _ = stream.write_all(chunked.as_bytes()).await;
            while stream.write_all(b"1\r\n \r\n").await.is_ok() && stream.flush().await.is_ok() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        Behaviour::Endless => {
            let _ = stream.write_all(chunked.as_bytes()).await;
            let chunk = format!("400\r\n{}\r\n", " ".repeat(1024));
            while stream.write_all(chunk.as_bytes()).await.is_ok() {}
        }
    }
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

impl Stub {
    /// A server whose certificate names `name`, that asks for one of `ca`
    /// with `mutual`.
    pub(crate) async fn start(name: &str, mutual: bool) -> Self {
        let ca = TargetCa::new("tickets ca").unwrap();
        let identity = ca
            .issue(KeyKind::EcdsaP256, &[name], Some(Usage::ServerAuth))
            .unwrap();
        let anchors = [ca.anchor()];
        let acceptor = TlsAcceptor::from(
            collector_config(&identity, mutual.then_some(&anchors[..]), false).unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let behaviour = Arc::new(Mutex::new(Behaviour::Says(true)));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(Mutex::new(0));
        let shared = (behaviour.clone(), seen.clone(), connections.clone());
        let task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, (behaviour, seen, connections)) = (acceptor.clone(), shared.clone());
                *connections.lock().unwrap() += 1;
                tasks.spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Some(question) = read_request(&mut tls).await else {
                        return;
                    };
                    let body = question.body.clone();
                    seen.lock().unwrap().push(question);
                    let how = behaviour.lock().unwrap().clone();
                    answer(&mut tls, how, &body).await;
                });
            }
        });
        Self {
            ca,
            port,
            behaviour,
            seen,
            connections,
            task,
        }
    }

    /// The usual one, for its address.
    pub(crate) async fn local() -> Self {
        Self::start("127.0.0.1", false).await
    }

    pub(crate) fn set(&self, behaviour: Behaviour) {
        *self.behaviour.lock().unwrap() = behaviour;
    }

    pub(crate) fn questions(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    pub(crate) fn url(&self) -> String {
        format!("https://127.0.0.1:{}/ostena/tickets", self.port)
    }

    /// A client of this stub, that signs with [`key`].
    pub(crate) fn webhook(&self) -> TicketWebhook {
        self.webhook_with(&config(self.url()), &self.ca)
    }

    /// The same for `config`, that trusts `ca`.
    pub(crate) fn webhook_with(
        &self,
        config: &TicketWebhookConfig,
        ca: &TargetCa,
    ) -> TicketWebhook {
        TicketWebhook::new(
            config,
            Parts {
                tls: syslog_client_config(&[ca.anchor()], None).unwrap(),
                hmac: Some(key()),
                policy: loopback(self.port),
                mode: Mode::Development,
            },
        )
        .unwrap()
    }
}
