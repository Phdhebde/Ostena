//! The ticket system asked about a ticket (ADR-0039, section 12): one
//! `POST` over HTTPS, one strict answer.
//!
//! - The host is resolved once and every address checked by
//!   `ostena-scope` (ADR-0005): in the networks of the configuration, never
//!   an address of this machine nor of a metadata service. The connection
//!   goes to those addresses only. No redirect is followed, no proxy used,
//!   no cookie kept.
//! - TLS is the frozen profile of the syslog collectors, with the bundle of
//!   the configuration as only trust. The core authenticates itself with
//!   the HMAC-SHA-256 of the body, a client certificate, or both.
//! - The answer is at most [`MAX_ANSWER`] bytes and names the question it
//!   answers ([`parse_answer`]). Anything else, and any silence beyond the
//!   timeout, is [`TicketAnswer::Unavailable`]: the caller refuses, or for
//!   an emergency access records it.
//!
//! The number of the ticket is never logged.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use ostena_common::config::scope::{AllowRuleSpec, PolicySpec};
use ostena_common::config::{Mode, TicketWebhookConfig, parse_https_url};
pub use ostena_common::ticket::{MAX_ANSWER, parse_answer};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::tls::syslog::syslog_client_config;
use ostena_crypto::tls::target::anchors_from_pem;
use ostena_crypto::tls::{self, ClientConfig, Identity, ServerName};
use ostena_scope::local::DEFAULT_REFRESH;
use ostena_scope::{
    CompiledPolicy, LocalAddresses, Refresher, Scope, SharedLocalAddresses, SystemResolver,
};
use ostena_tunnel::Uuid;
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

use crate::error::CoreError;

/// Questions asked at the same time; the others wait within their timeout.
const MAX_CONCURRENT: usize = 4;
/// Domain of the HMAC of a question.
pub const HMAC_DOMAIN: &[u8] = b"ostena/ticket-webhook/v1\0";
/// The header of the HMAC: `v1=` and 64 hexadecimal digits.
pub const SIGNATURE_HEADER: &str = "ostena-signature";
/// Version of the question.
const VERSION: u8 = 1;

/// What the access is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    /// A request is being made.
    Request,
    /// A request is being approved.
    Approval,
    /// An emergency access is being opened.
    Emergency,
}

/// What is asked about a ticket.
#[derive(Debug, Clone, Copy)]
pub struct TicketQuestion<'a> {
    /// The number, under a format of the core.
    pub ticket: &'a str,
    /// What for.
    pub purpose: Purpose,
    /// The resource.
    pub resource: &'a str,
    /// The account on the resource.
    pub account: &'a str,
    /// The protocol.
    pub protocol: &'a str,
    /// The login name of the requester; sent with `send_requester` only.
    pub requester: &'a str,
}

/// What the ticket system said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketAnswer {
    /// It knows the ticket, for this access.
    Valid,
    /// It does not.
    Refused,
    /// It did not say, or not as expected.
    Unavailable,
}

/// The question as sent.
#[derive(Serialize)]
struct Question<'a> {
    version: u8,
    id: &'a str,
    time: u64,
    purpose: Purpose,
    ticket: &'a str,
    resource: &'a str,
    account: &'a str,
    protocol: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    requester: Option<&'a str>,
}

/// The ticket system of `[core.approval.ticket_webhook]`.
pub struct TicketWebhook {
    host: String,
    port: u16,
    path: String,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    hmac: Option<HmacKey>,
    timeout: Duration,
    send_requester: bool,
    scope: Scope<SystemResolver>,
    /// Keeps the addresses of this machine up to date.
    _addresses: Option<Refresher>,
    slots: Semaphore,
}

impl std::fmt::Debug for TicketWebhook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TicketWebhook")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("signed", &self.hmac.is_some())
            .finish_non_exhaustive()
    }
}

/// How the core authenticates itself, and the scope: what the tests set
/// themselves.
pub struct Parts {
    /// The client configuration: the only trust, and the certificate.
    pub tls: Arc<ClientConfig>,
    /// The key of the questions.
    pub hmac: Option<HmacKey>,
    /// The networks and ports admitted.
    pub policy: PolicySpec,
    /// The run mode: production lifts no floor.
    pub mode: Mode,
}

impl TicketWebhook {
    /// The ticket system of `config`: bundle, certificate and keys read
    /// now, credentials from `credentials`.
    ///
    /// # Errors
    ///
    /// [`CoreError::Startup`] or [`CoreError::Keys`], naming the field.
    pub fn load(
        config: &TicketWebhookConfig,
        credentials: Option<&Path>,
    ) -> Result<Self, CoreError> {
        let field = |name: &str| format!("core.approval.ticket_webhook.{name}");
        let startup = |name: &str, e: &dyn std::fmt::Display| {
            CoreError::Startup(format!("{} : {e}", field(name)))
        };
        let pem = std::fs::read(&config.ca).map_err(|e| startup("ca", &e))?;
        let anchors = anchors_from_pem(&pem).map_err(|e| startup("ca", &e))?;
        let identity = match (&config.certificate, &config.private_key) {
            (Some(certificate), Some(key)) => {
                let chain = std::fs::read(certificate).map_err(|e| startup("certificate", &e))?;
                let key = crate::server::read_key(&field("private_key"), key, credentials)?;
                Some(Identity::from_pem(&chain, &key).map_err(|e| startup("certificate", &e))?)
            }
            _ => None,
        };
        let hmac = match &config.hmac_key {
            Some(source) => {
                let name = field("hmac_key");
                let bytes = crate::server::read_key(&name, source, credentials)?;
                Some(HmacKey::new(&bytes).map_err(|e| {
                    CoreError::Keys(format!(
                        "{name} : {e} (32 octets aléatoires attendus : ostena ca key new-mac)"
                    ))
                })?)
            }
            None => None,
        };
        let (_, port, _) = parse_https_url(&config.url).map_err(|e| startup("url", &e))?;
        Self::new(
            config,
            Parts {
                tls: syslog_client_config(&anchors, identity.as_ref())
                    .map_err(|e| startup("ca", &e))?,
                hmac,
                policy: PolicySpec {
                    gateway_group: "core".into(),
                    allow: vec![AllowRuleSpec {
                        label: Some("ticket_webhook".into()),
                        networks: config.networks.clone(),
                        ports: vec![port.to_string()],
                    }],
                    ..PolicySpec::default()
                },
                // Whatever the mode of the core: no floor to lift here.
                mode: Mode::Production,
            },
        )
    }

    /// The same, from `parts` already read.
    ///
    /// # Errors
    ///
    /// [`CoreError::Startup`]: URL, networks, or addresses of this machine.
    pub fn new(config: &TicketWebhookConfig, parts: Parts) -> Result<Self, CoreError> {
        let startup = |name: &str, e: &dyn std::fmt::Display| {
            CoreError::Startup(format!("core.approval.ticket_webhook.{name} : {e}"))
        };
        let (host, port, path) = parse_https_url(&config.url).map_err(|e| startup("url", &e))?;
        let server_name = match host.parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => ServerName::try_from(host.clone()).map_err(|e| startup("url", &e))?,
        };
        let policy = CompiledPolicy::compile(&parts.policy, parts.mode)
            .map_err(|e| startup("networks", &e))?;
        let local = SharedLocalAddresses::new(LocalAddresses::from_addrs([]));
        let addresses = Refresher::start(local.clone(), DEFAULT_REFRESH)
            .map_err(|e| startup("networks", &format!("adresses de la machine : {e}")))?;
        let timeout = Duration::from_millis(u64::from(config.timeout_ms));
        Ok(Self {
            host,
            port,
            path,
            server_name,
            tls: parts.tls,
            hmac: parts.hmac,
            timeout,
            send_requester: config.send_requester,
            scope: Scope::new(
                Arc::new(policy),
                local,
                SystemResolver::new(timeout, MAX_CONCURRENT),
            ),
            _addresses: Some(addresses),
            slots: Semaphore::new(MAX_CONCURRENT),
        })
    }

    /// Asks `question` at `now`, for `wait` at most and never longer than
    /// the timeout of the configuration.
    pub async fn check(
        &self,
        question: &TicketQuestion<'_>,
        now: u64,
        wait: Option<Duration>,
    ) -> TicketAnswer {
        let limit = wait.map_or(self.timeout, |w| w.min(self.timeout));
        let answer = tokio::time::timeout(limit, self.ask(question, now))
            .await
            .unwrap_or_else(|_| Err("délai dépassé".into()));
        match answer {
            Ok(valid) => {
                tracing::info!(event = "ticket_webhook.answered", valid);
                if valid {
                    TicketAnswer::Valid
                } else {
                    TicketAnswer::Refused
                }
            }
            Err(why) => {
                tracing::warn!(
                    event = "ticket_webhook.unavailable",
                    host = %self.host,
                    "système de tickets sans réponse exploitable : {why}"
                );
                TicketAnswer::Unavailable
            }
        }
    }

    fn host_header(&self) -> String {
        match (self.host.contains(':'), self.port) {
            (true, 443) => format!("[{}]", self.host),
            (true, port) => format!("[{}]:{port}", self.host),
            (false, 443) => self.host.clone(),
            (false, port) => format!("{}:{port}", self.host),
        }
    }

    fn request(&self, id: &str, body: Vec<u8>) -> Result<hyper::Request<Full<Bytes>>, String> {
        let mut builder = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(self.path.as_str())
            .header("host", self.host_header())
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .header("user-agent", "ostena-core")
            .header("ostena-request", id);
        if let Some(key) = &self.hmac {
            let tag = crate::name_mac::hex(&key.tag(&[HMAC_DOMAIN, &body]));
            builder = builder.header(SIGNATURE_HEADER, format!("v1={tag}"));
        }
        builder
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| format!("requête : {e}"))
    }

    async fn ask(&self, q: &TicketQuestion<'_>, now: u64) -> Result<bool, String> {
        let _slot = self.slots.acquire().await.map_err(|e| e.to_string())?;
        let id = Uuid::random()
            .map_err(|e| format!("aléa : {e}"))?
            .to_string();
        let body = serde_json::to_vec(&Question {
            version: VERSION,
            id: &id,
            time: now,
            purpose: q.purpose,
            ticket: q.ticket,
            resource: q.resource,
            account: q.account,
            protocol: q.protocol,
            requester: self.send_requester.then_some(q.requester),
        })
        .map_err(|e| e.to_string())?;
        let request = self.request(&id, body)?;
        let pinned = self
            .scope
            .pin(&self.host, self.port)
            .await
            .map_err(|e| format!("périmètre : {e}"))?;
        let body = self.exchange(pinned.addrs(), request).await?;
        parse_answer(&body, &id).ok_or_else(|| "réponse hors du contrat".to_owned())
    }

    /// One connection, one request; the body of a `200` in JSON.
    async fn exchange(
        &self,
        addrs: &[SocketAddr],
        request: hyper::Request<Full<Bytes>>,
    ) -> Result<Vec<u8>, String> {
        let tcp = TcpStream::connect(addrs)
            .await
            .map_err(|e| format!("connexion : {}", e.kind()))?;
        let _ = tcp.set_nodelay(true);
        let stream = TlsConnector::from(self.tls.clone())
            .connect(self.server_name.clone(), tcp)
            .await
            .map_err(|e| match tls::classify_io(&e) {
                Some(failure) => format!("TLS : {failure:?}"),
                None => format!("TLS : {}", e.kind()),
            })?;
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(16 * 1024)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|e| format!("HTTP : {e}"))?;
        // Ends with the exchange, however it ends, a timeout included.
        let mut driver = tokio::task::JoinSet::new();
        driver.spawn(connection);
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| format!("HTTP : {e}"))?;
        // A redirect is an answer like any other that is not 200.
        if response.status() != hyper::StatusCode::OK {
            return Err(format!("HTTP {}", response.status().as_u16()));
        }
        let json = response
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return Err("réponse sans type application/json".into());
        }
        let mut out = Vec::new();
        let mut incoming = response.into_body();
        while let Some(frame) = incoming.frame().await {
            let frame = frame.map_err(|e| format!("HTTP : {e}"))?;
            if let Ok(data) = frame.into_data() {
                if out.len() + data.len() > MAX_ANSWER {
                    return Err(format!("réponse de plus de {MAX_ANSWER} octets"));
                }
                out.extend_from_slice(&data);
            }
        }
        Ok(out)
    }
}
