//! The requests of the agent to Entra ID (ADR-0049, section 3): the code of
//! a sign-in against its token, and the nonce of each connection.
//!
//! Two addresses only, of the authority of `[agent.rdp.entra]`, one request
//! per connection, over the TLS profile of the directories. The floor of
//! ADR-0005 applies to the addresses found; no redirection is followed, no
//! proxy is used.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use ostena_common::config::{DirectoryTlsVersion, parse_https_url};
use ostena_common::secret::SecretString;
use ostena_crypto::tls::{ClientConfig, ServerName};
use ostena_scope::{FloorCause, floor_cause};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Longest answer: a token is a few kilobytes.
const MAX_ANSWER: usize = 64 * 1024;

/// The authority that signs the users in.
pub(crate) struct Authority {
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

impl Authority {
    /// The authority that `ca` certifies, joined with TLS `lowest` at least,
    /// each request bounded by `timeout`.
    ///
    /// # Errors
    ///
    /// The authorities cannot be read.
    pub(crate) fn load(
        ca: &Path,
        lowest: DirectoryTlsVersion,
        timeout: Duration,
    ) -> Result<Self, String> {
        let tls = crate::directory_tls::client_config(ca, lowest)?;
        Ok(Self { tls, timeout })
    }

    /// Posts `form` to `url`: the status and the body of the answer.
    ///
    /// # Errors
    ///
    /// Why there is no answer, without anything of the form.
    pub(crate) async fn post(
        &self,
        url: &str,
        form: &SecretString,
    ) -> Result<(u16, Vec<u8>), String> {
        let (host, port, path) = parse_https_url(url)?;
        let exchange = async {
            let found = tokio::net::lookup_host((host.as_str(), port)).await;
            let addrs: Vec<SocketAddr> = found
                .map_err(|e| format!("résolution : {}", e.kind()))?
                .collect();
            self.exchange((&host, port, &path), &addrs, form).await
        };
        tokio::time::timeout(self.timeout, exchange)
            .await
            .unwrap_or_else(|_| Err(format!("pas de réponse en {} s", self.timeout.as_secs())))
            .map_err(|e| format!("{host} : {e}"))
    }

    async fn exchange(
        &self,
        (host, port, path): (&str, u16, &str),
        addrs: &[SocketAddr],
        form: &SecretString,
    ) -> Result<(u16, Vec<u8>), String> {
        if let Some(bad) = addrs
            .iter()
            .find(|a| floor_cause(a.ip()) == Some(FloorCause::CloudMetadata))
        {
            let why = FloorCause::CloudMetadata.description();
            return Err(format!("adresse {} : {why} (ADR-0005)", bad.ip()));
        }
        let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect(addrs)
            .await
            .map_err(|e| format!("connexion : {}", e.kind()))?;
        let stream = TlsConnector::from(self.tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| match ostena_crypto::tls::classify_io(&e) {
                Some(failure) => format!("TLS : {failure:?}"),
                None => format!("TLS : {}", e.kind()),
            })?;
        let http = |e: hyper::Error| format!("HTTP : {e}");
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(http)?;
        let served = match port {
            443 => host.to_owned(),
            _ => format!("{host}:{port}"),
        };
        // SECRET-EXPOSURE: the code of the sign-in goes to the authority that
        // gave it, and is good for one use.
        #[expect(clippy::disallowed_methods)]
        let body = Bytes::copy_from_slice(form.expose_secret().as_bytes());
        let request = hyper::Request::post(path)
            .header("host", served)
            .header("accept", "application/json")
            .header("user-agent", "ostena-agent")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(body))
            .map_err(|e| format!("requête : {e}"))?;
        let answer = async {
            let response = sender.send_request(request).await.map_err(http)?;
            let status = response.status().as_u16();
            let body = Limited::new(response.into_body(), MAX_ANSWER)
                .collect()
                .await
                .map_err(|_| "réponse illisible ou trop longue".to_owned())?;
            Ok((status, body.to_bytes().to_vec()))
        };
        tokio::select! {
            answer = answer => answer,
            // Polled only to carry the exchange; the answer always wins.
            () = async { let _ = connection.await; std::future::pending().await } => {
                Err("HTTP : connexion fermée".into())
            }
        }
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use ostena_crypto::pki::pem_certificate;
    use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage, Versions, server_config};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    /// An authority on `localhost` that answers `answer` to everyone, and
    /// gives back the request it read.
    async fn served(
        certified: &str,
        versions: Versions,
        answer: Vec<u8>,
    ) -> (Authority, String, tokio::task::JoinHandle<Option<String>>) {
        let ca = TargetCa::new("Public CA").unwrap();
        let usage = Some(Usage::ServerAuth);
        let certificate = ca.issue(KeyKind::Rsa2048, &[certified], usage).unwrap();
        let acceptor = TlsAcceptor::from(server_config(&certificate, versions).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let asked = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.ok()?;
            let mut tls = acceptor.accept(tcp).await.ok()?;
            let mut read = Vec::new();
            while !read.ends_with(b"code=x") {
                if tls.read_buf(&mut read).await.ok()? == 0 {
                    return None;
                }
            }
            let _ = tls.write_all(&answer).await;
            let _ = tls.shutdown().await;
            String::from_utf8(read).ok()
        });
        let file = std::env::temp_dir().join(format!("ostena-entra-{port}.pem"));
        std::fs::write(&file, pem_certificate(ca.anchor().certificate())).unwrap();
        let authority = Authority::load(&file, DirectoryTlsVersion::Tls13, Duration::from_secs(5));
        std::fs::remove_file(file).unwrap();
        let url = format!("https://localhost:{port}/tenant/oauth2/v2.0/token");
        (authority.unwrap(), url, asked)
    }

    fn answer(status: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn form() -> SecretString {
        SecretString::from("code=x".to_owned())
    }

    #[tokio::test]
    async fn a_form_is_posted_to_the_authority() {
        for status in ["200 OK", "400 Bad Request"] {
            let (authority, url, asked) =
                served("localhost", Versions::Tls13, answer(status, "{}")).await;
            let (code, body) = authority.post(&url, &form()).await.unwrap();
            assert_eq!(
                (code.to_string().as_str(), &body[..]),
                (&status[..3], &b"{}"[..])
            );
            let asked = asked.await.unwrap().unwrap().to_lowercase();
            assert!(
                asked.starts_with("post /tenant/oauth2/v2.0/token http/1.1\r\n"),
                "{asked}"
            );
            let port = url.split(['/', ':']).nth(4).unwrap();
            assert!(
                asked.contains(&format!("\r\nhost: localhost:{port}\r\n")),
                "{asked}"
            );
            assert!(asked.contains("\r\ncontent-type: application/x-www-form-urlencoded\r\n"));
        }
    }

    #[tokio::test]
    async fn another_server_never_reads_the_form() {
        let (authority, url, asked) =
            served("login.other.test", Versions::Tls13, answer("200 OK", "{}")).await;
        let refused = authority.post(&url, &form()).await.unwrap_err();
        assert!(refused.starts_with("localhost : TLS"), "{refused}");
        assert_eq!(asked.await.unwrap(), None);
        // Asked for in the configuration only (CFG-P021).
        let (authority, url, asked) =
            served("localhost", Versions::Tls12, answer("200 OK", "{}")).await;
        assert!(authority.post(&url, &form()).await.is_err());
        assert_eq!(asked.await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_long_answer_is_refused() {
        let long = answer("200 OK", &"a".repeat(MAX_ANSWER + 1));
        let (authority, url, _asked) = served("localhost", Versions::Tls13, long).await;
        let refused = authority.post(&url, &form()).await.unwrap_err();
        assert!(refused.contains("trop longue"), "{refused}");
    }

    #[tokio::test]
    async fn a_metadata_address_is_never_joined() {
        let (authority, _, _) = served("localhost", Versions::Tls13, Vec::new()).await;
        let refused = authority
            .post("https://169.254.169.254/token", &form())
            .await
            .unwrap_err();
        assert!(refused.contains("ADR-0005"), "{refused}");
    }
}
