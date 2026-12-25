//! The RD Gateways that the customer already has in front of some targets
//! (ADR-0049, section 2): which one covers a target, and the connection
//! through it.
//!
//! - The gateways come from `[[agent.rdp.gateways]]`, never from the core.
//!   The route is chosen by the address of the target that the scope control
//!   pinned, like a routing table: first one declared, first one tried.
//! - A target that a gateway covers is never tried directly.
//! - The scope control pins the gateway too, its certificate proves its
//!   name, and the authentication is bound to that certificate.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ostena_common::config::{AgentUpstreamGateway, UpstreamTargetBy};
use ostena_common::secret::SecretString;
use ostena_crypto::tls::channel_binding::server_end_point;
use ostena_crypto::tls::{ClientConfig, ServerName};
use ostena_scope::Network;
use ostena_tsgu::upstream::{Forbidden, Request, open};
use tokio::io::DuplexStream;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::laps::Scoped;

/// Buffer between the RDP connection and the gateway.
const PIPE: usize = 64 * 1024;

/// The gateways, in the order of the configuration.
pub(crate) struct Routes(Vec<Arc<Route>>);

/// One gateway and what it covers.
pub(crate) struct Route {
    host: String,
    port: u16,
    account: String,
    networks: Vec<Network>,
    tls: Arc<ClientConfig>,
    target_by: UpstreamTargetBy,
}

/// A target joined through a gateway.
#[derive(Debug)]
pub(crate) struct Joined {
    /// The connection to the target.
    pub(crate) stream: DuplexStream,
    /// What the policy of the gateway forbids.
    pub(crate) forbidden: Forbidden,
}

impl Routes {
    /// # Errors
    ///
    /// A network or a file of authorities that cannot be used.
    pub(crate) fn load(config: &[AgentUpstreamGateway]) -> Result<Self, String> {
        let load = |(i, gateway): (usize, &AgentUpstreamGateway)| {
            let bad = |what: &str, e: &dyn std::fmt::Display| {
                format!("agent.rdp.gateways[{i}].{what} : {e}")
            };
            let (host, port) = gateway
                .server
                .rsplit_once(':')
                .and_then(|(host, port)| Some((host, port.parse().ok()?)))
                .ok_or_else(|| bad("server", &"attendu nom:port"))?;
            let networks = gateway.networks.iter().map(|network| {
                Network::parse(network)
                    .map_err(|e| bad(&format!("networks « {network} »"), &e.message()))
            });
            Ok(Arc::new(Route {
                host: host.to_owned(),
                port,
                account: gateway.account.clone(),
                networks: networks.collect::<Result<_, _>>()?,
                tls: crate::directory_tls::client_config(
                    &gateway.ca_bundle,
                    gateway.tls_min_version,
                )
                .map_err(|e| bad("ca_bundle", &e))?,
                target_by: gateway.target_by,
            }))
        };
        config
            .iter()
            .enumerate()
            .map(load)
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// The gateway in front of `ip`; `None`: joined directly.
    pub(crate) fn to(&self, ip: IpAddr) -> Option<&Route> {
        let covers = |route: &&Arc<Route>| route.networks.iter().any(|n| n.contains(ip));
        self.0.iter().find(covers).map(|route| &**route)
    }
}

impl Route {
    /// The name of the gateway.
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// The account of the agent on it.
    pub(crate) fn account(&self) -> &str {
        &self.account
    }

    /// Joins the target `(address, name)`. `authorize` gives the
    /// `Authorization` of the agent for the channel binding of the TLS
    /// connection; the caller bounds the time.
    ///
    /// # Errors
    ///
    /// Why the target is not joined, without any secret.
    pub(crate) async fn join(
        &self,
        scope: &impl Scoped,
        (address, name): (SocketAddr, &str),
        client_name: &str,
        authorize: impl AsyncFnOnce(Vec<u8>) -> Result<SecretString, String>,
    ) -> Result<Joined, String> {
        let tls = self.connect(scope).await?;
        let binding = {
            let certificates = tls.get_ref().1.peer_certificates();
            let certificate = certificates.and_then(<[_]>::first);
            server_end_point(certificate.ok_or("passerelle sans certificat")?)
                .map_err(|e| e.to_string())?
        };
        let authorization = authorize(binding).await?;
        let resource = match self.target_by {
            UpstreamTargetBy::Address => address.ip().to_string(),
            UpstreamTargetBy::Name => name.to_owned(),
        };
        let request = Request {
            host: &self.host,
            authorization: &authorization,
            client_name,
            resource: &resource,
            port: address.port(),
        };
        let channel = open(tls, &request).await.map_err(|e| e.to_string())?;
        let forbidden = channel.forbidden;
        tracing::info!(
            event = "rdp.upstream_gateway_joined",
            gateway = %self.host,
            account = %self.account,
            target = %address,
            resource = %resource,
            clipboard_forbidden = forbidden.clipboard,
            drives_forbidden = forbidden.drives,
            idle_minutes = channel.idle_minutes,
            "cible jointe par la passerelle RD Gateway en amont"
        );
        let (stream, inner) = tokio::io::duplex(PIPE);
        let host = self.host.clone();
        // Ends with either side: the RDP connection dropped, or the gateway
        // gone, which the RDP connection then sees as its end.
        tokio::spawn(async move {
            if let Err(e) = channel.relay(inner).await {
                tracing::warn!(
                    event = "rdp.upstream_gateway_lost",
                    gateway = %host,
                    target = %address,
                    code = e.code(),
                    "liaison avec la passerelle RD Gateway en amont : {e}"
                );
            }
        });
        Ok(Joined { stream, forbidden })
    }

    async fn connect(&self, scope: &impl Scoped) -> Result<TlsStream<TcpStream>, String> {
        let name = ServerName::try_from(self.host.clone())
            .map_err(|_| "nom inutilisable en TLS".to_owned())?;
        let pinned = scope.pin(&self.host, self.port).await?;
        let mut last = "aucune adresse".to_owned();
        for address in pinned.addrs() {
            match TcpStream::connect(address).await {
                Ok(tcp) => {
                    // Keystrokes are not held back.
                    let _ = tcp.set_nodelay(true);
                    return TlsConnector::from(Arc::clone(&self.tls))
                        .connect(name, tcp)
                        .await
                        .map_err(|e| format!("TLS : {e}"));
                }
                Err(e) => last = format!("{address} : {}", e.kind()),
            }
        }
        Err(last)
    }
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use ostena_common::config::{DirectoryTlsVersion, Mode};
    use ostena_crypto::pki::pem_certificate;
    use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage, Versions, server_config};
    use ostena_scope::{CompiledPolicy, LocalAddresses, PolicySpec, SystemResolver};
    use ostena_tsgu::http::HttpPolicy;
    use ostena_tsgu::packet::{ChannelCreate, redirect};
    use ostena_tsgu::serve::{Authorization, Backend, BoxFuture, Pairing, Settings, serve};
    use ostena_tsgu::tunnel::Credential;
    use ostena_tsgu::{TsgError, client};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::laps::Pinned;

    const HOST: &str = "rdgw.corp.test";
    const TARGET: ([u8; 4], u16) = ([10, 20, 0, 9], 3389);

    /// A gateway that admits any account, writes down the resources asked
    /// for, and sends back what it receives.
    struct Backs(Mutex<Vec<String>>);

    impl Backend for Backs {
        type Authorized = ();
        type Inner = DuplexStream;

        fn authorize(
            &self,
            _: Credential,
            _: SocketAddr,
        ) -> BoxFuture<'_, Result<Authorization<()>, TsgError>> {
            Box::pin(async {
                Ok(Authorization {
                    authorized: (),
                    redirect: redirect::DISABLE_DRIVE,
                    label: "x".into(),
                    notice: None,
                })
            })
        }

        fn open_channel<'a>(
            &'a self,
            (): (),
            _: &'a str,
            channel: &'a ChannelCreate,
        ) -> BoxFuture<'a, Result<DuplexStream, TsgError>> {
            Box::pin(async move {
                let resource = channel.resources.join(",");
                self.0.lock().unwrap().push(resource);
                let (ours, theirs) = tokio::io::duplex(1024);
                tokio::spawn(async move {
                    let (mut r, mut w) = tokio::io::split(theirs);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
                Ok(ours)
            })
        }
    }

    struct Lab {
        routes: Routes,
        asked: Arc<Backs>,
        /// The binding of the certificate of the gateway.
        binding: Vec<u8>,
        scope: ostena_scope::Scope<SystemResolver>,
    }

    impl Scoped for Lab {
        fn pin<'a>(&'a self, host: &'a str, port: u16) -> Pinned<'a> {
            assert_eq!(host, HOST);
            Box::pin(async move {
                let pinned = self.scope.pin("127.0.0.2", port).await;
                pinned.map_err(|e| e.to_string())
            })
        }
    }

    impl Lab {
        /// A gateway whose certificate names `certified`.
        async fn start(certified: &str, target_by: UpstreamTargetBy) -> Self {
            let ca = TargetCa::new("Corp CA").unwrap();
            let usage = Some(Usage::ServerAuth);
            let certificate = ca.issue(KeyKind::Rsa2048, &[certified], usage).unwrap();
            let acceptor = TlsAcceptor::from(server_config(&certificate, Versions::Tls13).unwrap());
            let listener = TcpListener::bind("127.0.0.2:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let asked = Arc::new(Backs(Mutex::default()));
            let backend = Arc::clone(&asked);
            tokio::spawn(async move {
                while let Ok((tcp, peer)) = listener.accept().await {
                    let (acceptor, backend) = (acceptor.clone(), Arc::clone(&backend));
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let settings = Settings {
                            policy: HttpPolicy {
                                websocket: true,
                                basic: true,
                            },
                            login_grace: Duration::from_secs(5),
                            max_parked: 1,
                        };
                        let _ = serve(tls, peer, &settings, &*backend, &Pairing::new()).await;
                    });
                }
            });
            let file = std::env::temp_dir().join(format!("ostena-rdgw-{port}.pem"));
            std::fs::write(&file, pem_certificate(ca.anchor().certificate())).unwrap();
            let routes = Routes::load(&[AgentUpstreamGateway {
                server: format!("{HOST}:{port}"),
                account: "ostena@corp.test".into(),
                networks: vec!["10.20.0.0/16".into()],
                ca_bundle: file.clone(),
                tls_min_version: DirectoryTlsVersion::Tls13,
                target_by,
            }]);
            std::fs::remove_file(file).unwrap();
            let spec: PolicySpec = toml::from_str(
                "gateway_group = \"lab\"\n[[allow]]\nnetworks = [\"127.0.0.0/8\"]\nports = [\"1-65535\"]\n\
                 [[infrastructure]]\nrole = \"core\"\nnetworks = [\"192.0.2.1\"]\n\
                 [[floor_exceptions]]\nnetwork = \"127.0.0.2/32\"\nreason = \"test\"\n",
            )
            .unwrap();
            let policy = CompiledPolicy::compile(&spec, Mode::Development).unwrap();
            Self {
                routes: routes.unwrap(),
                asked,
                binding: server_end_point(&certificate.certificate).unwrap(),
                scope: ostena_scope::Scope::new(
                    Arc::new(policy),
                    ostena_scope::SharedLocalAddresses::new(LocalAddresses::default()),
                    SystemResolver::new(Duration::from_secs(1), 1),
                ),
            }
        }

        async fn join(&self) -> Result<Joined, String> {
            let route = self.routes.to(TARGET.0.into()).unwrap();
            assert_eq!((route.host(), route.account()), (HOST, "ostena@corp.test"));
            let target = (SocketAddr::from(TARGET), "srv1.corp.test");
            let authorize = async |binding| {
                assert_eq!(binding, self.binding);
                Ok(client::basic("agent", "x").into())
            };
            route.join(self, target, "OSTENA", authorize).await
        }
    }

    #[tokio::test]
    async fn a_covered_target_is_joined_by_its_pinned_address() {
        let lab = Lab::start(HOST, UpstreamTargetBy::Address).await;
        assert!(lab.routes.to([10, 21, 0, 9].into()).is_none());
        let mut joined = lab.join().await.unwrap();
        assert!(joined.forbidden.drives && !joined.forbidden.clipboard);
        joined.stream.write_all(b"ping").await.unwrap();
        let mut back = [0; 4];
        joined.stream.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"ping");
        assert_eq!(*lab.asked.0.lock().unwrap(), ["10.20.0.9"]);
        let lab = Lab::start(HOST, UpstreamTargetBy::Name).await;
        lab.join().await.unwrap();
        assert_eq!(*lab.asked.0.lock().unwrap(), ["srv1.corp.test"]);
    }

    #[tokio::test]
    async fn an_impostor_gets_no_authentication() {
        let lab = Lab::start("other.corp.test", UpstreamTargetBy::Address).await;
        let route = lab.routes.to(TARGET.0.into()).unwrap();
        let authorize = async |_| panic!("nothing is sent to an unproven gateway");
        let target = (SocketAddr::from(TARGET), "srv1.corp.test");
        let e = route.join(&lab, target, "OSTENA", authorize).await;
        assert!(e.unwrap_err().starts_with("TLS"));
    }
}
