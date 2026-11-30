//! A `RadSec` test server (feature `testing`): it answers each request from
//! a function of the user name and code, with every misbehaviour under
//! the test's control, and its PKI. Never in a release binary.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ostena_common::secret::SecretBytes;
use ostena_crypto::pki::{pem_certificate, pem_private_key};
use ostena_crypto::tls::Identity;
use ostena_crypto::tls::radius::{radius_client_config, testing::server_config};
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ClientConfig;

use crate::packet::{self, HEADER, Packet, attr, code};
use crate::{ClientSettings, RadiusServer};

/// How the test server answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// `Access-Accept`.
    Accept,
    /// `Access-Reject`.
    Reject,
    /// `Access-Challenge`.
    Challenge,
    /// `Protocol-Error`.
    ProtocolError,
    /// `Access-Accept` with another token.
    WrongToken,
    /// Bytes that are no packet.
    Garbage,
    /// Nothing, ever.
    Silent,
}

/// The PKI of a test: the server authority and the client identity.
pub struct TestPki {
    ca: TargetCa,
    clients: TargetCa,
    client: Identity,
}

impl TestPki {
    /// A fresh PKI.
    ///
    /// # Panics
    ///
    /// If the test certificates cannot be made.
    #[expect(clippy::expect_used, reason = "test helper")]
    pub fn new() -> Self {
        let ca = TargetCa::new("radius ca").expect("ca");
        let clients = TargetCa::new("core clients").expect("ca");
        let core = clients
            .issue(KeyKind::EcdsaP256, &["core.test"], Some(Usage::ClientAuth))
            .expect("client");
        // SECRET-EXPOSURE: a test key, copied into the identity.
        #[expect(clippy::disallowed_methods)]
        let key = SecretBytes::from(core.key.expose_secret().to_vec());
        let client = Identity::new(vec![core.certificate.clone()], key).expect("identity");
        Self {
            ca,
            clients,
            client,
        }
    }

    /// The client configuration of the core.
    ///
    /// # Panics
    ///
    /// Never: the PKI is on the profile.
    #[expect(clippy::expect_used, reason = "test helper")]
    pub fn client_config(&self) -> Arc<ClientConfig> {
        radius_client_config(&[self.ca.anchor()], &self.client).expect("client config")
    }

    /// The server authority, PEM.
    pub fn ca_pem(&self) -> String {
        pem_certificate(&self.ca.certificate)
    }

    /// The client chain, PEM, and its PKCS#8 key, PEM.
    ///
    /// # Panics
    ///
    /// If the test certificate cannot be made.
    #[expect(clippy::expect_used, reason = "test helper")]
    pub fn client_pem(&self) -> (String, SecretBytes) {
        let core = self
            .clients
            .issue(KeyKind::EcdsaP256, &["core.test"], Some(Usage::ClientAuth))
            .expect("client");
        (
            pem_certificate(&core.certificate),
            pem_private_key(&core.key),
        )
    }

    /// Starts a server named `radius.test` on 127.0.0.1; `radius11`
    /// selects RADIUS/1.1. Returns its address.
    ///
    /// # Panics
    ///
    /// If the listener cannot be bound.
    #[expect(clippy::expect_used, reason = "test helper")]
    pub async fn serve(
        &self,
        radius11: bool,
        answer: impl Fn(&str, &[u8]) -> Reply + Send + Sync + 'static,
    ) -> SocketAddr {
        let identity = self
            .ca
            .issue(
                KeyKind::EcdsaP256,
                &["radius.test"],
                Some(Usage::ServerAuth),
            )
            .expect("server");
        let config =
            server_config(&identity, &[self.clients.anchor()], radius11).expect("server config");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let acceptor = TlsAcceptor::from(config);
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, answer) = (acceptor.clone(), answer.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut header = [0u8; HEADER];
                    if tls.read_exact(&mut header).await.is_err() {
                        return;
                    }
                    let Ok(length) = packet::frame_length(&header) else {
                        return;
                    };
                    let mut request = vec![0u8; length];
                    request[..HEADER].copy_from_slice(&header);
                    if tls.read_exact(&mut request[HEADER..]).await.is_err() {
                        return;
                    }
                    let Ok(p) = Packet::parse(&request) else {
                        return;
                    };
                    let user = p.attribute(attr::USER_NAME).unwrap_or_default();
                    let user = std::str::from_utf8(user).unwrap_or_default();
                    let code_value = p.attribute(attr::USER_PASSWORD).unwrap_or_default();
                    let bytes = match answer(user, code_value) {
                        Reply::Accept => packet::encode(code::ACCESS_ACCEPT, p.token, &[]),
                        Reply::Reject => packet::encode(
                            code::ACCESS_REJECT,
                            p.token,
                            &[(attr::REPLY_MESSAGE, b"refused")],
                        ),
                        Reply::Challenge => packet::encode(
                            code::ACCESS_CHALLENGE,
                            p.token,
                            &[(attr::STATE, b"state")],
                        ),
                        Reply::ProtocolError => packet::encode(
                            code::PROTOCOL_ERROR,
                            p.token,
                            &[(attr::ERROR_CAUSE, &[0, 0, 1, 0xFB])],
                        ),
                        Reply::WrongToken => packet::encode(code::ACCESS_ACCEPT, p.token ^ 1, &[]),
                        Reply::Garbage => vec![2, 0, 0, 3],
                        Reply::Silent => {
                            tokio::time::sleep(Duration::from_secs(3600)).await;
                            return;
                        }
                    };
                    let _ = tls.write_all(&bytes).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        addr
    }
}

impl Default for TestPki {
    fn default() -> Self {
        Self::new()
    }
}

/// Settings towards test servers at `addrs`, named `radius.test`.
pub fn settings(addrs: &[SocketAddr], timeout: Duration) -> ClientSettings {
    ClientSettings {
        servers: addrs
            .iter()
            .map(|a| RadiusServer {
                host: a.ip().to_string(),
                port: a.port(),
            })
            .collect(),
        server_name: Some("radius.test".into()),
        nas_identifier: "ostena-test".into(),
        timeout,
    }
}
