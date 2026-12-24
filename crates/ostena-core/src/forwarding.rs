//! Export of the audit chain to the SIEM (ADR-0012, « Export syslog TLS en
//! OCSF »): every record of the chain, in order, as an OCSF event in an
//! RFC 5424 message, over TLS 1.3 (RFC 5425) to each `[[audit.outputs]]`
//! collector.
//!
//! Delivery is at least once. The position of a collector (the last record
//! written to it and flushed) is itself recorded in the chain
//! (`audit.forwarded`), at most every [`POSITION_INTERVAL`], and the export
//! resumes after it: at start, and after every lost connection. A record
//! may thus arrive twice; its OCSF `metadata.uid` (`<chain>:<seq>`) lets
//! the collector drop the copy. Nothing is skipped: a collector that
//! cannot be reached delays the export, logged at every attempt and
//! recorded once per run of failures (`audit.forward_failed`).
//!
//! The alerts ([`ostena_audit::siem::ALERTS`], ADR-0039) do not wait: a
//! recorded one wakes the export, and while older records are still to be
//! sent it goes first, then again in its turn. The position only counts
//! what was sent in order.
//!
//! The signed heads go too (`MSGID` `head`, event `audit.head`), each after
//! the records it covers: the collector keeps copies of them outside the
//! bastion, against which an export is later compared (`ostena audit
//! verify-siem`). After a reconnection, the last head covering the
//! position is sent again, then every head after it.
//!
//! Each collector receives OCSF (default) or CEF events (`format`,
//! [`ostena_audit::siem::Format`]); everything else is the same.
//!
//! The chain stays the proof: a SIEM holds a copy, never the reference.
//!
//! By default the collectors receive no name (ADR-0036): the references of
//! the chain, resolved on the bastion only, and a mask for what an older
//! record holds in clear. `core.audit.siem_names` adds the names. With
//! `core.audit.siem_pseudonym_key` (plan M3, R8), they receive the names,
//! addresses, accounts and reasons as keyed pseudonyms besides
//! ([`Pseudonyms`]): `ps-` and 32 hexadecimal digits of
//! `HMAC-SHA-256(key, "ostena/siem-pseudonym/v1\0" ‖ text)`. The same text
//! gives the same pseudonym, so that events still correlate; only the
//! holder of the key, on the bastion, can tell whether a given text is
//! behind one.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ostena_audit::siem::{ALERTS, Format, Names, frame, head_message_as, message_named, pseudonym};
use ostena_audit::{ActorKind, Event, EventKind, Head, Outcome, Record, Value, field};
use ostena_common::config::{KeySource, Output, SyslogFormat, SyslogTls, Transport};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::tls::syslog::syslog_client_config;
use ostena_crypto::tls::target::anchors_from_pem;
use ostena_crypto::tls::{ClientConfig, Identity, ServerName};
use sqlx::PgPool;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::audit::Recorder;
use crate::audit_names::Texts;
use crate::error::CoreError;

/// Code of a collector that cannot be reached or refuses the TLS
/// handshake.
pub const UNREACHABLE: &str = "SYS-E001";
/// Code of a connection lost while records were sent.
pub const LOST: &str = "SYS-E002";

/// Records read and sent at once.
const BATCH: i64 = 256;
/// Delay between two reads of the chain when it does not move.
const POLL: Duration = Duration::from_secs(1);
/// Interval between two `audit.forwarded` of a collector.
pub const POSITION_INTERVAL: Duration = Duration::from_secs(60);
/// Longest delay between two connection attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Connection and TLS handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// One write of a batch.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Why an export attempt stopped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ForwardError {
    /// The collector cannot be reached or refuses the handshake.
    #[error("[{UNREACHABLE}] collecteur syslog {destination} injoignable : {detail}")]
    Unreachable {
        /// `address` of the output.
        destination: String,
        /// Why.
        detail: String,
    },
    /// The connection broke while records were sent.
    #[error("[{LOST}] connexion au collecteur syslog {destination} perdue : {detail}")]
    Lost {
        /// `address` of the output.
        destination: String,
        /// Why.
        detail: String,
    },
}

impl ForwardError {
    /// The stable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unreachable { .. } => UNREACHABLE,
            Self::Lost { .. } => LOST,
        }
    }
}

/// The keyed pseudonyms of the SIEM export. Implements neither `Debug`
/// nor `Clone`.
pub struct Pseudonyms {
    key: HmacKey,
}

impl Pseudonyms {
    /// The pseudonyms under `key`.
    pub fn new(key: HmacKey) -> Self {
        Self { key }
    }

    /// The key of `core.audit.siem_pseudonym_key`, read now.
    ///
    /// # Errors
    ///
    /// [`CoreError::Keys`] for a key that cannot be read or is not 32
    /// bytes.
    pub fn load(source: &KeySource, credentials: Option<&Path>) -> Result<Self, CoreError> {
        let field = "core.audit.siem_pseudonym_key";
        let bytes = crate::server::read_key(field, source, credentials)?;
        let key = HmacKey::new(&bytes).map_err(|e| {
            CoreError::Keys(format!(
                "{field} : {e} (32 octets aléatoires attendus : ostena ca key new-mac)"
            ))
        })?;
        Ok(Self::new(key))
    }

    /// The pseudonym of `text`.
    pub fn of(&self, text: &str) -> String {
        pseudonym(&self.key, text)
    }
}

/// One collector of `[[audit.outputs]]`.
#[derive(Clone)]
pub struct Forwarder {
    destination: String,
    host: String,
    port: u16,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    hostname: String,
    position_interval: Duration,
    naming: Naming,
    format: Format,
}

/// What the collectors read of the people (ADR-0036).
#[derive(Clone, Default)]
enum Naming {
    /// References only: the names stay on the bastion.
    #[default]
    References,
    /// Keyed pseudonyms (`core.audit.siem_pseudonym_key`).
    Pseudonyms(Arc<Pseudonyms>),
    /// The names (`core.audit.siem_names`).
    Clear,
}

impl Naming {
    /// The names of `records` that the collector is to read: none, and no
    /// query, for references.
    async fn texts(&self, pool: &PgPool, records: &[Record]) -> Result<Texts, CoreError> {
        if matches!(self, Self::References) {
            return Ok(Texts::default());
        }
        let mut conn = pool.acquire().await?;
        Texts::of(&mut conn, records).await
    }
}

impl std::fmt::Debug for Forwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarder")
            .field("destination", &self.destination)
            .field(
                "names",
                &match self.naming {
                    Naming::References => "references",
                    Naming::Pseudonyms(_) => "pseudonyms",
                    Naming::Clear => "clear",
                },
            )
            .finish_non_exhaustive()
    }
}

/// `host:port` or `[ipv6]:port`.
fn split_address(address: &str) -> Option<(String, u16)> {
    let (host, port) = address.rsplit_once(':')?;
    let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

fn server_name(host: &str) -> Option<ServerName<'static>> {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => Some(ServerName::IpAddress(ip.into())),
        Err(_) => ServerName::try_from(host.to_owned()).ok(),
    }
}

/// The host name of the machine, for the `HOSTNAME` of the messages.
fn local_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .map(|h| h.trim().to_owned())
        .unwrap_or_default()
}

impl Forwarder {
    /// The collectors of `outputs` (`[[audit.outputs]]`), their bundles and
    /// keys read now; credentials from `credentials`.
    ///
    /// # Errors
    ///
    /// [`CoreError::Startup`] for an output the core cannot export to (only
    /// syslog over TLS with its `tls` settings), an unreadable bundle,
    /// certificate or key.
    pub fn load_all(
        outputs: &[Output],
        credentials: Option<&Path>,
    ) -> Result<Vec<Self>, CoreError> {
        outputs
            .iter()
            .enumerate()
            .map(|(i, output)| Self::load(&format!("audit.outputs[{i}]"), output, credentials))
            .collect()
    }

    fn load(field: &str, output: &Output, credentials: Option<&Path>) -> Result<Self, CoreError> {
        let startup = |why: String| CoreError::Startup(format!("{field} : {why}"));
        let (address, tls, format) = match output {
            Output::Syslog {
                address,
                transport: Transport::Tls,
                tls: Some(tls),
                format,
            } => (address, tls, *format),
            Output::Syslog {
                transport: Transport::Tls,
                tls: None,
                ..
            } => {
                return Err(startup(
                    "syslog TLS sans réglages tls (ca au moins, RFC 5425)".into(),
                ));
            }
            _ => {
                return Err(startup(
                    "le core n'exporte l'audit que vers un collecteur syslog TLS (kind = \
                     \"syslog\", transport = \"tls\")"
                        .into(),
                ));
            }
        };
        let (host, port) =
            split_address(address).ok_or_else(|| startup(format!("adresse « {address} »")))?;
        let tls_config = client_config(field, tls, credentials)?;
        let name = tls.server_name.as_deref().unwrap_or(&host);
        let server_name =
            server_name(name).ok_or_else(|| startup(format!("nom de serveur « {name} »")))?;
        Ok(Self::new(
            address.clone(),
            host,
            port,
            server_name,
            tls_config,
            local_hostname(),
        )
        .with_format(match format {
            SyslogFormat::Ocsf => Format::Ocsf,
            SyslogFormat::Cef => Format::Cef,
        }))
    }

    /// A collector at `host:port`, known in the chain as `destination`,
    /// whose certificate must name `server_name`.
    pub fn new(
        destination: String,
        host: String,
        port: u16,
        server_name: ServerName<'static>,
        tls: Arc<ClientConfig>,
        hostname: String,
    ) -> Self {
        Self {
            destination,
            host,
            port,
            server_name,
            tls,
            hostname,
            position_interval: POSITION_INTERVAL,
            naming: Naming::References,
            format: Format::Ocsf,
        }
    }

    /// The same, sending keyed pseudonyms of the names besides their
    /// references.
    #[must_use]
    pub fn with_pseudonyms(mut self, pseudonyms: Arc<Pseudonyms>) -> Self {
        self.naming = Naming::Pseudonyms(pseudonyms);
        self
    }

    /// The same, sending the names in clear besides their references.
    #[must_use]
    pub fn with_names(mut self) -> Self {
        self.naming = Naming::Clear;
        self
    }

    /// The same, sending its events in `format` (OCSF by default).
    #[must_use]
    pub fn with_format(mut self, format: Format) -> Self {
        self.format = format;
        self
    }

    /// The framed RFC 5424 message of `record`, with the names among
    /// `texts` that the collector is to read.
    pub fn framed(&self, record: &Record, texts: &Texts, version: &str) -> Vec<u8> {
        let of;
        let names = match &self.naming {
            Naming::References => Names::References,
            Naming::Pseudonyms(p) => {
                of = |t: &str| p.of(t);
                Names::Pseudonyms(&of)
            }
            Naming::Clear => Names::Clear,
        };
        frame(&message_named(
            self.format,
            record,
            &self.hostname,
            version,
            names,
            &|reference| texts.text(reference),
        ))
    }

    /// The framed RFC 5424 message of a signed head (never pseudonymized:
    /// it holds no personal data).
    pub fn framed_head(&self, head: &Head, version: &str) -> Vec<u8> {
        frame(&head_message_as(self.format, head, &self.hostname, version))
    }

    /// The same, recording its position every `interval` (tests).
    #[must_use]
    pub fn with_position_interval(mut self, interval: Duration) -> Self {
        self.position_interval = interval;
        self
    }

    /// How the collector is known in the chain (`destination`).
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// The last record written to this collector per the chain: the
    /// `last_seq` of its latest `audit.forwarded`, 0 if none.
    ///
    /// # Errors
    ///
    /// [`CoreError::Database`], [`CoreError::AuditChain`] for a record that
    /// does not decode.
    pub async fn position(&self, pool: &PgPool) -> Result<u64, CoreError> {
        let mut before = i64::MAX;
        loop {
            let rows = sqlx::query!(
                "SELECT seq, body FROM audit_record WHERE event = 'audit.forwarded' AND seq < $1 \
                 ORDER BY seq DESC LIMIT 64",
                before
            )
            .fetch_all(pool)
            .await?;
            let Some(last) = rows.last() else {
                return Ok(0);
            };
            before = last.seq;
            for row in &rows {
                let record = Record::decode(&row.body).map_err(|e| {
                    CoreError::AuditChain(format!("enregistrement n° {} : {e}", row.seq))
                })?;
                if text(&record, field::DESTINATION) == Some(self.destination.as_str()) {
                    return Ok(number(&record, field::LAST_SEQ).unwrap_or(0));
                }
            }
        }
    }

    /// Connects and completes the TLS handshake.
    async fn connect(&self) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ForwardError> {
        let unreachable = |detail: String| ForwardError::Unreachable {
            destination: self.destination.clone(),
            detail,
        };
        let connect = async {
            let tcp = TcpStream::connect((self.host.as_str(), self.port))
                .await
                .map_err(|e| unreachable(e.to_string()))?;
            let _ = tcp.set_nodelay(true);
            TlsConnector::from(self.tls.clone())
                .connect(self.server_name.clone(), tcp)
                .await
                .map_err(|e| unreachable(format!("TLS : {e}")))
        };
        tokio::time::timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| unreachable("délai dépassé".into()))?
    }

    /// [`Self::run`] in a task.
    pub fn spawn(self, pool: PgPool, recorder: Arc<Recorder>) -> JoinHandle<()> {
        tokio::spawn(Arc::new(self).run(pool, recorder))
    }

    /// Exports the chain to the collector, forever.
    pub async fn run(self: Arc<Self>, pool: PgPool, recorder: Arc<Recorder>) {
        let mut alerts = recorder.follow_alerts();
        let mut confirmed = loop {
            match self.position(&pool).await {
                Ok(seq) => break seq,
                Err(e) => {
                    tracing::error!(event = "audit.forward_failed", destination = %self.destination, "position du collecteur illisible : {e}");
                    tokio::time::sleep(POLL * 10).await;
                }
            }
        };
        let mut failing = false;
        let mut backoff = Duration::from_secs(1);
        loop {
            let result = match self.connect().await {
                Ok(mut stream) => {
                    if std::mem::take(&mut failing) {
                        tracing::info!(
                            event = "audit.forward_restored",
                            destination = %self.destination,
                            from_seq = confirmed + 1,
                            "collecteur syslog de nouveau joignable"
                        );
                    }
                    backoff = Duration::from_secs(1);
                    self.pump(&pool, &recorder, &mut stream, &mut confirmed, &mut alerts)
                        .await
                }
                Err(e) => Err(e),
            };
            if let Err(e) = result {
                tracing::error!(
                    event = "audit.forward_failed",
                    code = e.code(),
                    destination = %self.destination,
                    "export de l'audit interrompu : {e}"
                );
                if !std::mem::replace(&mut failing, true) {
                    recorder.emit(failed_event(&self.destination, &e));
                }
                // An alert does not wait for the end of a long pause.
                pause(&mut alerts, backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }

    /// Sends the chain after `confirmed` until the connection breaks;
    /// records the position at most every position interval.
    async fn pump(
        &self,
        pool: &PgPool,
        recorder: &Recorder,
        stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
        confirmed: &mut u64,
        alerts: &mut watch::Receiver<u64>,
    ) -> Result<(), ForwardError> {
        let lost = |detail: String| ForwardError::Lost {
            destination: self.destination.clone(),
            detail,
        };
        let version = env!("CARGO_PKG_VERSION");
        let mut sent = *confirmed;
        // The last head sent: the one before the last head covering the
        // position, so that this one goes again.
        let mut heads_sent = loop {
            match last_head_covering(pool, sent).await {
                Ok(head_no) => break head_no.saturating_sub(1),
                Err(e) => {
                    tracing::warn!(event = "audit.forward_failed", destination = %self.destination, "lecture des têtes impossible : {e}");
                    tokio::time::sleep(POLL).await;
                }
            }
        };
        // Records other than positions sent since the last position.
        let mut unrecorded = false;
        let mut recorded_at = Instant::now();
        // The last alert sent, ahead of its turn or in it.
        let mut alerted = sent;
        // The last alert that sent the loop back to the chain at once.
        let mut awaited = sent;
        loop {
            let batch = match read_after(pool, sent).await {
                Ok(batch) => batch,
                Err(e) => {
                    tracing::warn!(event = "audit.forward_failed", destination = %self.destination, "lecture de la chaîne impossible : {e}");
                    tokio::time::sleep(POLL).await;
                    continue;
                }
            };
            let through = batch.last().map_or(sent, |r| r.seq);
            // The heads of what is sent now, after it; tried again at the
            // next round if they cannot be read.
            let heads = read_heads(pool, heads_sent, through)
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(event = "audit.forward_failed", destination = %self.destination, "lecture des têtes impossible : {e}");
                    Vec::new()
                });
            // The alerts beyond a full batch go before it; they go again in
            // their turn, which the collector recognises by their `uid`. One
            // recorded since the end of the chain was read is not sent twice
            // for that: it is in the next batch, read at once.
            let alert = *alerts.borrow_and_update();
            let behind = i64::try_from(batch.len()).is_ok_and(|n| n >= BATCH);
            let ahead = if behind && alert > alerted.max(through) {
                alerts_after(pool, alerted.max(through)).await.unwrap_or_else(|e| {
                    tracing::warn!(event = "audit.forward_failed", destination = %self.destination, "lecture des alertes impossible : {e}");
                    Vec::new()
                })
            } else {
                Vec::new()
            };
            let texts = async {
                Ok::<_, CoreError>((
                    self.naming.texts(pool, &batch).await?,
                    self.naming.texts(pool, &ahead).await?,
                ))
            };
            let (batch_texts, ahead_texts) = match texts.await {
                Ok(texts) => texts,
                Err(e) => {
                    tracing::warn!(event = "audit.forward_failed", destination = %self.destination, "lecture des noms impossible : {e}");
                    tokio::time::sleep(POLL).await;
                    continue;
                }
            };
            if batch.is_empty() && heads.is_empty() && ahead.is_empty() {
                if alert > through.max(awaited) {
                    awaited = alert;
                } else {
                    pause(alerts, POLL).await;
                }
            } else {
                let mut bytes = Vec::with_capacity(batch.len() * 1024 + heads.len() * 1024);
                for record in &ahead {
                    bytes.extend(self.framed(record, &ahead_texts, version));
                }
                for record in &batch {
                    bytes.extend(self.framed(record, &batch_texts, version));
                    unrecorded |= record.event != EventKind::AuditForwarded.name();
                }
                for head in &heads {
                    bytes.extend(self.framed_head(head, version));
                }
                let write = async {
                    stream.write_all(&bytes).await?;
                    stream.flush().await
                };
                tokio::time::timeout(WRITE_TIMEOUT, write)
                    .await
                    .map_err(|_| lost("délai d'écriture dépassé".into()))?
                    .map_err(|e| lost(e.to_string()))?;
                sent = through;
                alerted = ahead.last().map_or(alerted, |r| r.seq).max(sent);
                heads_sent = heads.last().map_or(heads_sent, Head::head_no);
            }
            if unrecorded && recorded_at.elapsed() >= self.position_interval {
                recorder.emit(position_event(&self.destination, sent));
                *confirmed = sent;
                unrecorded = false;
                recorded_at = Instant::now();
            }
        }
    }
}

/// The number of the last head covering a record up to `seq`, 0 if none.
async fn last_head_covering(pool: &PgPool, seq: u64) -> Result<u64, CoreError> {
    let seq = i64::try_from(seq).unwrap_or(i64::MAX);
    let head_no = sqlx::query_scalar!(
        r#"SELECT COALESCE(max(head_no), 0) AS "head_no!" FROM audit_head WHERE record_seq <= $1"#,
        seq
    )
    .fetch_one(pool)
    .await?;
    Ok(u64::try_from(head_no).unwrap_or(0))
}

/// The heads after `head_no` covering records up to `seq`, at most
/// [`BATCH`], in order.
async fn read_heads(pool: &PgPool, head_no: u64, seq: u64) -> Result<Vec<Head>, CoreError> {
    let after = i64::try_from(head_no).unwrap_or(i64::MAX);
    let seq = i64::try_from(seq).unwrap_or(i64::MAX);
    let rows = sqlx::query!(
        "SELECT head_no, body FROM audit_head WHERE head_no > $1 AND record_seq <= $2 \
         ORDER BY head_no LIMIT $3",
        after,
        seq,
        BATCH
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            Head::decode(&row.body)
                .map_err(|e| CoreError::AuditChain(format!("tête n° {} : {e}", row.head_no)))
        })
        .collect()
}

/// The records after `seq`, at most [`BATCH`], in order.
async fn read_after(pool: &PgPool, seq: u64) -> Result<Vec<Record>, CoreError> {
    let after = i64::try_from(seq).unwrap_or(i64::MAX);
    let rows = sqlx::query!(
        "SELECT seq, body FROM audit_record WHERE seq > $1 ORDER BY seq LIMIT $2",
        after,
        BATCH
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            Record::decode(&row.body)
                .map_err(|e| CoreError::AuditChain(format!("enregistrement n° {} : {e}", row.seq)))
        })
        .collect()
}

/// Waits `at_most`, or until an alert is recorded.
async fn pause(alerts: &mut watch::Receiver<u64>, at_most: Duration) {
    tokio::select! {
        () = tokio::time::sleep(at_most) => {}
        changed = alerts.changed() => {
            if changed.is_err() {
                // No recorder any more: no alert will come.
                tokio::time::sleep(at_most).await;
            }
        }
    }
}

/// The alerts after `seq` ([`ALERTS`]), in order: a few at most, their
/// number is limited.
async fn alerts_after(pool: &PgPool, seq: u64) -> Result<Vec<Record>, CoreError> {
    let after = i64::try_from(seq).unwrap_or(i64::MAX);
    let names: Vec<String> = ALERTS.iter().map(|k| k.name().to_owned()).collect();
    let rows = sqlx::query!(
        "SELECT seq, body FROM audit_record WHERE seq > $1 AND event = ANY($2)
         ORDER BY seq LIMIT $3",
        after,
        &names,
        BATCH
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            Record::decode(&row.body)
                .map_err(|e| CoreError::AuditChain(format!("enregistrement n° {} : {e}", row.seq)))
        })
        .collect()
}

fn text<'a>(record: &'a Record, name: &str) -> Option<&'a str> {
    match record.field(name) {
        Some(Value::Text(t)) => Some(t),
        _ => None,
    }
}

fn number(record: &Record, name: &str) -> Option<u64> {
    match record.field(name) {
        Some(Value::U64(n)) => Some(*n),
        _ => None,
    }
}

/// The client configuration of one collector.
fn client_config(
    field: &str,
    tls: &SyslogTls,
    credentials: Option<&Path>,
) -> Result<Arc<ClientConfig>, CoreError> {
    let startup = |what: &str, e: &dyn std::fmt::Display| {
        CoreError::Startup(format!("{field}.tls.{what} : {e}"))
    };
    let pem = std::fs::read(&tls.ca).map_err(|e| startup("ca", &e))?;
    let anchors = anchors_from_pem(&pem).map_err(|e| startup("ca", &e))?;
    let identity = match (&tls.certificate, &tls.private_key) {
        (Some(certificate), Some(key)) => {
            let chain = std::fs::read(certificate).map_err(|e| startup("certificate", &e))?;
            let key =
                crate::server::read_key(&format!("{field}.tls.private_key"), key, credentials)?;
            Some(Identity::from_pem(&chain, &key).map_err(|e| startup("certificate", &e))?)
        }
        _ => None,
    };
    syslog_client_config(&anchors, identity.as_ref()).map_err(|e| startup("ca", &e))
}

/// The `audit.forwarded` record: everything up to `last_seq` was written
/// to `destination`.
pub fn position_event(destination: &str, last_seq: u64) -> Event {
    Event::new(
        EventKind::AuditForwarded,
        Outcome::Success,
        ActorKind::Core,
        "core",
    )
    .text(field::DESTINATION, crate::store::truncate(destination))
    .u64(field::LAST_SEQ, last_seq)
}

/// The `audit.forward_failed` record of a run of failures.
pub fn failed_event(destination: &str, error: &ForwardError) -> Event {
    Event::new(
        EventKind::AuditForwardFailed,
        Outcome::Failure,
        ActorKind::Core,
        "core",
    )
    .text(field::DESTINATION, crate::store::truncate(destination))
    .text(field::CODE, error.code())
    .text(field::REASON, crate::store::truncate(&error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pseudonymized_collector_receives_no_name() {
        use ostena_common::secret::SecretBytes;
        let key =
            |b: u8| HmacKey::new(&SecretBytes::from((b..b + 32).collect::<Vec<u8>>())).unwrap();
        let pseudonyms = Arc::new(Pseudonyms::new(key(7)));
        let p = pseudonyms.of("corp/jdupont");
        assert_eq!(p.len(), 35);
        assert!(p.starts_with("ps-"));
        assert_eq!(p, pseudonyms.of("corp/jdupont"));
        assert_ne!(p, pseudonyms.of("corp/jdupond"));
        assert_ne!(p, Pseudonyms::new(key(8)).of("corp/jdupont"));

        let record = ostena_audit::ChainTip::empty(ostena_audit::ChainId::from_bytes([1; 16]));
        let mut tip = record;
        // A record of before ADR-0036, which holds the names.
        let record = tip
            .append_clear(
                Event::new(
                    EventKind::UserCreated,
                    Outcome::Success,
                    ActorKind::Admin,
                    "root",
                )
                .uuid(field::USER_ID, [2; 16])
                .text(field::NAME, "corp/jdupont")
                .text(field::DISPLAY_NAME, "Jean Dupont"),
                1,
            )
            .unwrap();
        let record = Record::decode(&record.body).unwrap();
        let ca = ostena_crypto::tls::target::testing::TargetCa::new("siem ca").unwrap();
        let config = syslog_client_config(&[ca.anchor()], None).unwrap();
        let plain = Forwarder::new(
            "siem:6514".into(),
            "siem".into(),
            6514,
            server_name("siem").unwrap(),
            config,
            "bastion".into(),
        );
        let none = Texts::default();
        let masked = String::from_utf8(plain.framed(&record, &none, "0.0.0")).unwrap();
        assert!(!masked.contains("Dupont") && !masked.contains("jdupont"));
        assert!(!masked.contains("\"root\"") && masked.contains("masqu\\u00e9"));
        let named = plain.clone().with_names();
        let clear = String::from_utf8(named.framed(&record, &none, "0.0.0")).unwrap();
        assert!(clear.contains("Jean Dupont") && clear.contains("\"root\""));
        let hidden = plain.with_pseudonyms(pseudonyms.clone());
        let sent = String::from_utf8(hidden.framed(&record, &none, "0.0.0")).unwrap();
        assert!(
            !sent.contains("Dupont") && !sent.contains("jdupont"),
            "{sent}"
        );
        assert!(!sent.contains("\"root\""));
        assert!(sent.contains(&pseudonyms.of("corp/jdupont")));
        assert!(sent.contains("02020202-0202-0202-0202-020202020202"));
        let cef = hidden
            .with_format(Format::Cef)
            .framed(&record, &none, "0.0.0");
        let cef = String::from_utf8(cef).unwrap();
        assert!(cef.contains(" - audit - CEF:0|Ostena|Ostena|0.0.0|user.created|"));
        assert!(!cef.contains("Dupont") && !cef.contains("jdupont") && !cef.contains("=root"));
        assert!(cef.contains(&format!("OstenaName={}", pseudonyms.of("corp/jdupont"))));
    }

    #[test]
    fn addresses_split() {
        assert_eq!(split_address("siem:6514"), Some(("siem".into(), 6514)));
        assert_eq!(split_address("[::1]:6514"), Some(("::1".into(), 6514)));
        assert_eq!(split_address("10.0.0.5:1"), Some(("10.0.0.5".into(), 1)));
        assert_eq!(split_address("siem:0"), None);
        assert_eq!(split_address(":6514"), None);
        assert!(matches!(server_name("::1"), Some(ServerName::IpAddress(_))));
        assert!(matches!(
            server_name("siem.example"),
            Some(ServerName::DnsName(_))
        ));
        assert!(server_name("a b").is_none());
    }

    #[test]
    fn only_syslog_over_tls_is_exported() {
        for (output, why) in [
            (Output::Stdout {}, "syslog TLS"),
            (
                Output::Syslog {
                    address: "siem:514".into(),
                    transport: Transport::Tcp,
                    tls: None,
                    format: SyslogFormat::Ocsf,
                },
                "syslog TLS",
            ),
            (
                Output::Syslog {
                    address: "siem:6514".into(),
                    transport: Transport::Tls,
                    tls: None,
                    format: SyslogFormat::Ocsf,
                },
                "sans réglages tls",
            ),
        ] {
            let e = Forwarder::load_all(&[output], None)
                .unwrap_err()
                .to_string();
            assert!(e.contains("audit.outputs[0]") && e.contains(why), "{e}");
        }
    }
}
