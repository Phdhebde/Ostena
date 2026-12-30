//! How a message leaves (ADR-0066, section 5): over TLS always, to the
//! addresses the name resolved to once, never to this machine nor to a
//! metadata service; no redirection, no proxy.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use ostena_common::api::alerts::{MailSecurity, MailSettings, parse_server};
use ostena_common::config::parse_https_url;
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_common::smtp::{Reply, parse_reply};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::tls::{self, ClientConfig, ServerName};
use ostena_scope::FloorCause;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

/// The whole exchange with one destination.
const TIMEOUT: Duration = Duration::from_secs(20);
/// Domain of the HMAC of what a webhook receives.
pub const HMAC_DOMAIN: &[u8] = b"ostena/alert-webhook/v1\0";
/// The header of the HMAC: `v1=` and 64 hexadecimal digits.
pub const SIGNATURE_HEADER: &str = "ostena-signature";
/// Longest answer of a mail server kept, and most of the body of an HTTP one.
const MAX_ANSWER: usize = 70 * 1024;

/// Why a message did not leave: a stable code and words for people, without
/// secret nor text of the other side.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("[{code}] {why}")]
pub struct SendError {
    /// `ALR-E001` to `ALR-E006`.
    pub code: &'static str,
    /// In French.
    pub why: String,
}

/// The destination cannot be reached.
pub const UNREACHABLE: &str = "ALR-E001";
/// Its certificate or its TLS is refused.
pub const TLS_REFUSED: &str = "ALR-E002";
/// It refused the message.
pub const REFUSED: &str = "ALR-E003";
/// It refused the login.
pub const LOGIN_REFUSED: &str = "ALR-E004";
/// Its address is one the core never joins.
pub const FORBIDDEN: &str = "ALR-E005";
/// What the core keeps about it cannot be used.
pub const UNUSABLE: &str = "ALR-E006";

pub(super) fn failed(code: &'static str, why: impl Into<String>) -> SendError {
    SendError {
        code,
        why: why.into(),
    }
}

/// Where and how to send.
pub(super) struct Route {
    /// `host:port`, or the URL.
    pub address: SecretString,
    /// The password, or the key of the signature.
    pub secret: Option<SecretString>,
    pub tls: Arc<ClientConfig>,
    /// The name the core gives itself to a mail server.
    pub hello: String,
    /// Whether the loopback may be joined: tests only.
    pub loopback: bool,
}

/// The host and port of `address`, to show; the text is checked.
pub(super) fn place(address: &SecretString, mail: bool) -> Result<String, String> {
    // SECRET-EXPOSURE: only the host and the port are kept.
    #[expect(clippy::disallowed_methods)]
    let text = address.expose_secret();
    let (host, port) = if mail {
        let (host, port) =
            parse_server(text).ok_or("serveur et port attendus, comme smtp.exemple.fr:587")?;
        (host.to_owned(), port)
    } else {
        let (host, port, _) = parse_https_url(text)?;
        (host, port)
    };
    server_name(&host).map_err(|e| e.why)?;
    Ok(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

fn server_name(host: &str) -> Result<ServerName<'static>, SendError> {
    match host.parse::<IpAddr>() {
        Ok(ip) => Ok(ServerName::IpAddress(ip.into())),
        Err(_) => ServerName::try_from(host.to_owned())
            .map_err(|_| failed(UNUSABLE, "nom de serveur invalide")),
    }
}

impl Route {
    async fn connect(&self, host: &str, port: u16) -> Result<TcpStream, SendError> {
        let found: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| failed(UNREACHABLE, "nom introuvable"))?
            .collect();
        let refused = |a: &SocketAddr| match ostena_scope::floor_cause(a.ip()) {
            Some(FloorCause::Loopback) if self.loopback => None,
            cause => cause,
        };
        let own = ostena_scope::LocalAddresses::system()
            .map_err(|_| failed(UNREACHABLE, "adresses de cette machine illisibles"))?;
        if !self.loopback && found.iter().any(|a| own.contains(a.ip().to_canonical())) {
            return Err(failed(
                FORBIDDEN,
                "adresse refusée : celle du serveur d'Ostena lui-même",
            ));
        }
        if let Some(cause) = found.iter().find_map(refused) {
            return Err(failed(
                FORBIDDEN,
                format!("adresse refusée : {}", cause.description()),
            ));
        }
        let tcp = TcpStream::connect(&found[..])
            .await
            .map_err(|e| failed(UNREACHABLE, format!("connexion impossible ({})", e.kind())))?;
        let _ = tcp.set_nodelay(true);
        Ok(tcp)
    }

    async fn secure(&self, host: &str, tcp: TcpStream) -> Result<TlsStream<TcpStream>, SendError> {
        TlsConnector::from(self.tls.clone())
            .connect(server_name(host)?, tcp)
            .await
            .map_err(|e| {
                let why = match tls::classify_io(&e) {
                    Some(failure) => format!("{failure:?}"),
                    None => e.kind().to_string(),
                };
                failed(TLS_REFUSED, format!("TLS refusé ({why})"))
            })
    }

    /// `POST`s `body`, JSON, named `id`.
    pub(super) async fn post(&self, id: &str, body: Vec<u8>) -> Result<(), SendError> {
        tokio::time::timeout(TIMEOUT, self.exchange(id, body))
            .await
            .unwrap_or_else(|_| Err(failed(UNREACHABLE, "délai dépassé")))
    }

    async fn exchange(&self, id: &str, body: Vec<u8>) -> Result<(), SendError> {
        let unusable = |_| failed(UNUSABLE, "adresse invalide");
        // SECRET-EXPOSURE: the path of the URL goes in the request, over TLS.
        #[expect(clippy::disallowed_methods)]
        let (host, port, path) = parse_https_url(self.address.expose_secret()).map_err(unusable)?;
        let path = Zeroizing::new(path);
        let literal = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let mut request = hyper::Request::builder()
            .method(hyper::Method::POST)
            .uri(path.as_str())
            .header(
                "host",
                if port == 443 {
                    literal
                } else {
                    format!("{literal}:{port}")
                },
            )
            .header("content-type", "application/json")
            .header("user-agent", "ostena-core")
            .header("ostena-alert", id);
        if let Some(key) = &self.secret {
            let tag = signing_key(key)?.tag(&[HMAC_DOMAIN, &body]);
            request = request.header(
                SIGNATURE_HEADER,
                format!("v1={}", crate::name_mac::hex(&tag)),
            );
        }
        let request = request
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| failed(UNUSABLE, "adresse invalide"))?;
        let tcp = self.connect(&host, port).await?;
        let stream = self.secure(&host, tcp).await?;
        let lost = |_| failed(UNREACHABLE, "connexion interrompue");
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await
            .map_err(lost)?;
        let driver = tokio::spawn(connection);
        let answer = async {
            let response = sender.send_request(request).await.map_err(lost)?;
            let status = response.status().as_u16();
            // Read to its end, or to the bound: some answer before taking.
            let mut incoming = response.into_body();
            let mut read = 0;
            while let Some(Ok(frame)) = incoming.frame().await {
                read += frame.data_ref().map_or(0, Bytes::len);
                if read > MAX_ANSWER {
                    break;
                }
            }
            if (200..300).contains(&status) {
                Ok(())
            } else {
                Err(failed(REFUSED, format!("message refusé (HTTP {status})")))
            }
        }
        .await;
        driver.abort();
        answer
    }

    /// Hands `message` to the mail server.
    pub(super) async fn mail(&self, mail: &MailSettings, message: &[u8]) -> Result<(), SendError> {
        tokio::time::timeout(TIMEOUT, self.deliver(mail, message))
            .await
            .unwrap_or_else(|_| Err(failed(UNREACHABLE, "délai dépassé")))
    }

    async fn deliver(&self, mail: &MailSettings, message: &[u8]) -> Result<(), SendError> {
        // SECRET-EXPOSURE: the address of a mail server is not a secret.
        #[expect(clippy::disallowed_methods)]
        let (host, port) = parse_server(self.address.expose_secret())
            .ok_or_else(|| failed(UNUSABLE, "adresse invalide"))?;
        let tcp = self.connect(host, port).await?;
        let mut talk = match mail.security {
            MailSecurity::Tls => {
                let mut talk = Talk::new(self.secure(host, tcp).await?);
                talk.expect(220).await?;
                talk
            }
            MailSecurity::Starttls => {
                let mut clear = Talk::new(tcp);
                clear.expect(220).await?;
                let offered = clear.ask(&format!("EHLO {}", self.hello), 250).await?;
                if !offered.offers("STARTTLS") {
                    return Err(failed(
                        TLS_REFUSED,
                        "le serveur ne propose pas STARTTLS : rien n'est envoyé en clair",
                    ));
                }
                clear.ask("STARTTLS", 220).await?;
                // What came with the answer was not protected: never read as
                // if it were (RFC 3207, section 6).
                if !clear.read.is_empty() {
                    return Err(failed(TLS_REFUSED, "données en clair après STARTTLS"));
                }
                Talk::new(self.secure(host, clear.stream).await?)
            }
        };
        let offered = talk.ask(&format!("EHLO {}", self.hello), 250).await?;
        if let (Some(login), Some(secret)) = (&mail.login, &self.secret) {
            self.login(&mut talk, &offered, login, secret).await?;
        }
        talk.ask(&format!("MAIL FROM:<{}>", mail.sender), 250)
            .await?;
        for recipient in &mail.recipients {
            talk.ask(&format!("RCPT TO:<{recipient}>"), 250).await?;
        }
        talk.ask("DATA", 354).await?;
        // No line of the message starts with a dot: names of headers, their
        // continuations, base64.
        talk.send(message).await?;
        talk.ask(".", 250).await?;
        // Taken: how it says goodbye changes nothing.
        let _ = talk.send(b"QUIT\r\n").await;
        Ok(())
    }

    async fn login(
        &self,
        talk: &mut Talk<TlsStream<TcpStream>>,
        offered: &Reply,
        login: &str,
        secret: &SecretString,
    ) -> Result<(), SendError> {
        let ways = offered.parameters("AUTH").unwrap_or_default();
        let has = |way: &str| ways.split(' ').any(|w| w.eq_ignore_ascii_case(way));
        // SECRET-EXPOSURE: the password goes to the server, over TLS, once.
        #[expect(clippy::disallowed_methods)]
        let password = secret.expose_secret();
        let refused = |e: SendError| {
            if e.code == REFUSED {
                failed(LOGIN_REFUSED, "identifiant ou mot de passe refusé")
            } else {
                e
            }
        };
        if has("PLAIN") {
            let both = Zeroizing::new(format!("\0{login}\0{password}"));
            let coded = Zeroizing::new(STANDARD.encode(both.as_bytes()));
            let command = Zeroizing::new(format!("AUTH PLAIN {}", coded.as_str()));
            talk.ask(&command, 235).await.map_err(refused)?;
        } else if has("LOGIN") {
            talk.ask("AUTH LOGIN", 334).await.map_err(refused)?;
            talk.ask(&STANDARD.encode(login), 334)
                .await
                .map_err(refused)?;
            let coded = Zeroizing::new(STANDARD.encode(password));
            talk.ask(&coded, 235).await.map_err(refused)?;
        } else {
            return Err(failed(
                LOGIN_REFUSED,
                "le serveur n'accepte pas de mot de passe (AUTH PLAIN ou LOGIN)",
            ));
        }
        Ok(())
    }
}

/// The key of 64 hexadecimal digits that signs what a webhook receives.
pub(super) fn signing_key(secret: &SecretString) -> Result<HmacKey, SendError> {
    let bad = || failed(UNUSABLE, "clé de signature : 64 chiffres hexadécimaux");
    // SECRET-EXPOSURE: decoded into the key.
    #[expect(clippy::disallowed_methods)]
    let text = secret.expose_secret();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let bytes: Option<Vec<u8>> = (0..32)
        .map(|i| {
            text.get(2 * i..2 * i + 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        })
        .collect();
    HmacKey::new(&SecretBytes::from(bytes.ok_or_else(bad)?)).map_err(|_| bad())
}

/// A conversation with a mail server.
struct Talk<S> {
    stream: S,
    read: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Talk<S> {
    const fn new(stream: S) -> Self {
        Self {
            stream,
            read: Vec::new(),
        }
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), SendError> {
        let write = async {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await
        };
        write
            .await
            .map_err(|_| failed(UNREACHABLE, "connexion interrompue"))
    }

    async fn reply(&mut self) -> Result<Reply, SendError> {
        loop {
            match parse_reply(&self.read) {
                Ok(Some((reply, used))) => {
                    self.read.drain(..used);
                    return Ok(reply);
                }
                Ok(None) if self.read.len() < MAX_ANSWER => {}
                _ => return Err(failed(REFUSED, "réponse illisible du serveur")),
            }
            let n = self
                .stream
                .read_buf(&mut self.read)
                .await
                .map_err(|_| failed(UNREACHABLE, "connexion interrompue"))?;
            if n == 0 {
                return Err(failed(UNREACHABLE, "connexion fermée par le serveur"));
            }
        }
    }

    async fn expect(&mut self, code: u16) -> Result<Reply, SendError> {
        let reply = self.reply().await?;
        // 251: the server will forward to another mailbox.
        if reply.code == code || (code == 250 && reply.code == 251) {
            Ok(reply)
        } else {
            Err(failed(
                REFUSED,
                format!("message refusé (SMTP {})", reply.code),
            ))
        }
    }

    async fn ask(&mut self, command: &str, code: u16) -> Result<Reply, SendError> {
        let line = Zeroizing::new(format!("{command}\r\n"));
        self.send(line.as_bytes()).await?;
        self.expect(code).await
    }
}
