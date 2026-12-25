//! The password that Windows LAPS keeps for a local account (ADR-0049,
//! section 1): the agent reads it in the directory at each session, over
//! LDAPS, and keeps no copy past the session.
//!
//! - The domain controllers come from `[agent.rdp.laps]`, never from the
//!   core nor from DNS; the scope control pins their addresses at each
//!   reading, and their certificate proves their name.
//! - The computer is the one entry whose `dNSHostName` is the name of the
//!   target in the inventory.
//! - The encrypted attribute wins over the clear one: when it is there, it
//!   alone is used, even if it cannot be decrypted. Windows decrypts it as
//!   the account of the service.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use ostena_common::config::AgentLapsConfig;
use ostena_common::secret::SecretString;
use ostena_crypto::tls::{ClientConfig, ServerName};
use ostena_ldap::laps::{ENCRYPTED_PASSWORD, MAX_VALUE, PASSWORD, encrypted_part, password_of};
use ostena_ldap::{Connection, Entry, Filter, Limits, Scope, SearchRequest};
use ostena_scope::PinnedTarget;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

/// The decrypted attribute, or why not. It may block.
type Decrypted = Result<Zeroizing<Vec<u8>>, String>;

/// The addresses of a domain controller, resolved and allowed by the scope
/// control, or why not.
pub(crate) type Pinned<'a> =
    Pin<Box<dyn Future<Output = Result<PinnedTarget, String>> + Send + 'a>>;

/// The scope control of the gateway group.
pub(crate) trait Scoped: Sync {
    /// Resolves and pins `host`.
    fn pin<'a>(&'a self, host: &'a str, port: u16) -> Pinned<'a>;
}

/// Reads LAPS as `[agent.rdp.laps]` says.
pub(crate) struct LapsReader {
    servers: Vec<(String, u16)>,
    base_dn: String,
    bind: String,
    tls: Arc<ClientConfig>,
    timeout: Duration,
}

/// The value of the directory that holds the password.
enum Kept {
    Encrypted(Zeroizing<Vec<u8>>),
    Clear(Zeroizing<Vec<u8>>),
}

impl LapsReader {
    /// # Errors
    ///
    /// The authorities cannot be read.
    pub(crate) fn load(config: &AgentLapsConfig) -> Result<Self, String> {
        // `name:port`, already checked by the configuration.
        let servers = config.servers.iter().filter_map(|server| {
            let (host, port) = server.rsplit_once(':')?;
            Some((host.to_owned(), port.parse().ok()?))
        });
        Ok(Self {
            servers: servers.collect(),
            base_dn: config.base_dn.clone(),
            bind: config.bind.clone(),
            tls: crate::directory_tls::client_config(&config.ca_bundle, config.tls_min_version)?,
            timeout: Duration::from_secs(config.timeout_secs),
        })
    }

    /// The account that reads.
    pub(crate) fn reader(&self) -> &str {
        &self.bind
    }

    /// The password kept now for `(computer, account)`: `reader` is the password
    /// of the account that reads, `decrypt` is Windows.
    ///
    /// # Errors
    ///
    /// Why there is none, without anything of what was read.
    pub(crate) async fn password(
        &self,
        scope: &impl Scoped,
        reader: &SecretString,
        (computer, account): (&str, &str),
        decrypt: impl FnOnce(&[u8]) -> Decrypted + Send + 'static,
    ) -> Result<SecretString, String> {
        let deadline = Instant::now() + self.timeout;
        let mut directory = self.directory(scope, deadline).await?;
        let read = async {
            directory
                .bind(&self.bind, reader)
                .await
                .map_err(|e| format!("compte de lecture « {} » : {e}", self.bind))?;
            let found = directory.search(&self.search(computer)).await;
            let _ = directory.unbind().await;
            let mut found = found.map_err(|e| e.to_string())?;
            match (found.entries.pop(), found.entries.is_empty()) {
                (Some(entry), true) => kept(entry).ok_or_else(|| {
                    format!(
                        "« {computer} » : aucun mot de passe de Windows LAPS, ou lecture refusée \
                         au compte « {} »",
                        self.bind
                    )
                }),
                (None, _) => Err(format!("« {computer} » : ordinateur absent de l'annuaire")),
                (Some(_), false) => Err(format!("« {computer} » : plusieurs ordinateurs")),
            }
        };
        let late = |_| format!("pas de réponse en {} s", self.timeout.as_secs());
        let kept = tokio::time::timeout_at(deadline, read)
            .await
            .map_err(late)??;
        let text = match kept {
            Kept::Clear(text) => text,
            Kept::Encrypted(value) => {
                let work = tokio::task::spawn_blocking(move || {
                    decrypt(encrypted_part(&value).map_err(|e| e.to_string())?)
                });
                tokio::time::timeout_at(deadline, work)
                    .await
                    .map_err(late)?
                    .map_err(|_| "déchiffrement interrompu".to_owned())??
            }
        };
        password_of(&text, account).map_err(|e| e.to_string())
    }

    fn search(&self, computer: &str) -> SearchRequest {
        SearchRequest {
            base: self.base_dn.clone(),
            scope: Scope::Subtree,
            size_limit: 0,
            time_limit: 0,
            filter: Filter::And(vec![
                Filter::equal("objectClass", "computer"),
                Filter::equal("dNSHostName", computer),
            ]),
            attributes: vec![ENCRYPTED_PASSWORD.into(), PASSWORD.into()],
        }
    }

    /// The first domain controller that answers and proves its name. Each
    /// one has its share of the time left.
    async fn directory(
        &self,
        scope: &impl Scoped,
        deadline: Instant,
    ) -> Result<Connection<TlsStream<TcpStream>>, String> {
        let mut why = Vec::new();
        for (rank, (host, port)) in self.servers.iter().enumerate() {
            let left = u32::try_from(self.servers.len() - rank).unwrap_or(1);
            // A share is kept for the reading itself.
            let share = deadline.saturating_duration_since(Instant::now()) / (left + 1);
            let answer = tokio::time::timeout(share, self.join(scope, host, *port)).await;
            match answer.unwrap_or_else(|_| Err("pas de réponse".into())) {
                Ok(directory) => return Ok(directory),
                Err(e) => why.push(format!("{host} : {e}")),
            }
        }
        Err(why.join(" ; "))
    }

    async fn join(
        &self,
        scope: &impl Scoped,
        host: &str,
        port: u16,
    ) -> Result<Connection<TlsStream<TcpStream>>, String> {
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| "nom inutilisable en TLS".to_owned())?;
        let pinned = scope.pin(host, port).await?;
        let mut last = "aucune adresse".to_owned();
        for address in pinned.addrs() {
            match TcpStream::connect(address).await {
                Ok(tcp) => {
                    let tls = TlsConnector::from(Arc::clone(&self.tls))
                        .connect(name, tcp)
                        .await
                        .map_err(|e| format!("TLS : {e}"))?;
                    let limits = Limits {
                        max_message: 4 * MAX_VALUE,
                        max_entries: 2,
                        page_size: 0,
                    };
                    return Ok(Connection::new(tls, limits));
                }
                Err(e) => last = format!("{address} : {e}"),
            }
        }
        Err(last)
    }
}

/// What `entry` keeps; everything it holds is wiped.
fn kept(entry: Entry) -> Option<Kept> {
    let (mut encrypted, mut clear) = (None, None);
    for attribute in entry.attributes {
        for value in attribute.values.into_iter().map(Zeroizing::new) {
            if attribute.name.eq_ignore_ascii_case(ENCRYPTED_PASSWORD) {
                encrypted = Some(Kept::Encrypted(value));
            } else if attribute.name.eq_ignore_ascii_case(PASSWORD) {
                clear = Some(Kept::Clear(value));
            }
        }
    }
    encrypted.or(clear)
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod tests {
    use std::sync::Mutex;

    use ostena_common::config::{DirectoryTlsVersion, Mode};
    use ostena_crypto::pki::pem_certificate;
    use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage, Versions, server_config};
    use ostena_ldap::testing::{Directory, serve};
    use ostena_scope::{CompiledPolicy, LocalAddresses, PolicySpec, SystemResolver};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    const READER: &str = "cn=laps,dc=corp,dc=test";
    const MACHINE: &str = "cn=srv1,dc=corp,dc=test";
    const CLEAR: &str = r#"{"n":"Admin","t":"1d8161b41c41cde","p":"clear-pw"}"#;
    const SEALED: &str = r#"{"n":"Admin","t":"1d8161b41c41cde","p":"sealed-pw"}"#;

    /// `msLAPS-EncryptedPassword` around `sealed`.
    fn envelope(sealed: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 8];
        out.extend_from_slice(&u32::try_from(sealed.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(sealed);
        out
    }

    /// The test encryption: every byte inverted.
    fn invert(bytes: &[u8]) -> Vec<u8> {
        bytes.iter().map(|b| !b).collect()
    }

    #[expect(clippy::unnecessary_wraps, reason = "the signature of the decryption")]
    fn open(sealed: &[u8]) -> Decrypted {
        Ok(Zeroizing::new(invert(sealed)))
    }

    struct Lab {
        directory: Arc<Mutex<Directory>>,
        reader: LapsReader,
        scope: ostena_scope::Scope<SystemResolver>,
    }

    impl Scoped for Lab {
        fn pin<'a>(&'a self, host: &'a str, port: u16) -> Pinned<'a> {
            assert!(host.ends_with(".corp.test"));
            Box::pin(async move {
                let pinned = self.scope.pin("127.0.0.2", port).await;
                pinned.map_err(|e| e.to_string())
            })
        }
    }

    impl Lab {
        /// A domain controller whose certificate names `certified`, behind
        /// `before`: servers that do not answer.
        async fn start(certified: &str, before: &[&str]) -> Self {
            let ca = TargetCa::new("Corp CA").unwrap();
            let usage = Some(Usage::ServerAuth);
            let certificate = ca.issue(KeyKind::Rsa2048, &[certified], usage).unwrap();
            let acceptor = TlsAcceptor::from(server_config(&certificate, Versions::Tls13).unwrap());
            let listener = TcpListener::bind("127.0.0.2:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut directory = Directory::new();
            directory.add(READER, &[]);
            directory.set_password(READER, "read-pw");
            let computer =
                |name: &'static str| [("objectClass", "computer"), ("dNSHostName", name)];
            for (dn, name) in [
                (MACHINE, "srv1.corp.test"),
                ("cn=other,dc=corp,dc=test", "srv2.corp.test"),
                ("cn=twin1,dc=corp,dc=test", "twin.corp.test"),
                ("cn=twin2,dc=corp,dc=test", "twin.corp.test"),
            ] {
                let [class, host] = computer(name);
                directory.add(dn, &[(class.0, &[class.1]), (host.0, &[host.1])]);
            }
            let directory = Arc::new(Mutex::new(directory));
            let served = Arc::clone(&directory);
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let (acceptor, directory) = (acceptor.clone(), Arc::clone(&served));
                    tokio::spawn(async move {
                        if let Ok(tls) = acceptor.accept(tcp).await {
                            let _ = serve(directory, tls).await;
                        }
                    });
                }
            });
            let file = std::env::temp_dir().join(format!("ostena-laps-{port}.pem"));
            std::fs::write(&file, pem_certificate(ca.anchor().certificate())).unwrap();
            let mut servers: Vec<_> = before.iter().map(|&s| s.to_owned()).collect();
            servers.push(format!("dc1.corp.test:{port}"));
            let reader = LapsReader::load(&AgentLapsConfig {
                servers,
                base_dn: "dc=corp,dc=test".into(),
                bind: READER.into(),
                ca_bundle: file.clone(),
                tls_min_version: DirectoryTlsVersion::Tls13,
                timeout_secs: 5,
            });
            std::fs::remove_file(file).unwrap();
            let spec: PolicySpec = toml::from_str(
                "gateway_group = \"lab\"\n[[allow]]\nnetworks = [\"127.0.0.0/8\"]\nports = [\"1-65535\"]\n\
                 [[infrastructure]]\nrole = \"core\"\nnetworks = [\"192.0.2.1\"]\n\
                 [[floor_exceptions]]\nnetwork = \"127.0.0.2/32\"\nreason = \"test\"\n",
            )
            .unwrap();
            let policy = CompiledPolicy::compile(&spec, Mode::Development).unwrap();
            let scope = ostena_scope::Scope::new(
                Arc::new(policy),
                ostena_scope::SharedLocalAddresses::new(LocalAddresses::default()),
                SystemResolver::new(Duration::from_secs(1), 1),
            );
            Self {
                directory,
                reader: reader.unwrap(),
                scope,
            }
        }

        fn set(&self, name: &str, value: &[u8]) {
            let mut directory = self.directory.lock().unwrap();
            directory.set(MACHINE, name, &[value]);
        }

        async fn read_as(
            &self,
            password: &str,
            of: (&str, &str),
            decrypt: fn(&[u8]) -> Decrypted,
        ) -> Result<String, String> {
            let password = SecretString::from(password.to_owned());
            let found = self.reader.password(self, &password, of, decrypt).await?;
            // SECRET-EXPOSURE: a password of the test.
            #[expect(clippy::disallowed_methods)]
            Ok(found.expose_secret().to_owned())
        }

        async fn read(&self, computer: &str, account: &str) -> Result<String, String> {
            self.read_as("read-pw", (computer, account), open).await
        }
    }

    #[tokio::test]
    async fn the_password_of_the_moment_encrypted_first() {
        let lab = Lab::start("dc1.corp.test", &[]).await;
        let e = lab.read("srv1.corp.test", "admin").await.unwrap_err();
        assert!(e.contains("aucun mot de passe de Windows LAPS"), "{e}");
        assert!(e.contains(lab.reader.reader()), "{e}");
        lab.set(PASSWORD, CLEAR.as_bytes());
        let read = lab.read("SRV1.corp.test", "admin").await;
        assert_eq!(read.as_deref(), Ok("clear-pw"));
        lab.set(ENCRYPTED_PASSWORD, &envelope(&invert(SEALED.as_bytes())));
        let read = lab.read("srv1.corp.test", "admin").await;
        assert_eq!(read.as_deref(), Ok("sealed-pw"));
        // What cannot be decrypted is not replaced by the clear one.
        let of = ("srv1.corp.test", "admin");
        let refused = lab.read_as("read-pw", of, |_| Err("refusé".into())).await;
        assert_eq!(refused, Err("refusé".into()));
        lab.set(ENCRYPTED_PASSWORD, b"short");
        assert!(lab.read("srv1.corp.test", "admin").await.is_err());
    }

    #[tokio::test]
    async fn one_computer_and_the_account_it_manages() {
        let lab = Lab::start("dc1.corp.test", &[]).await;
        lab.set(PASSWORD, CLEAR.as_bytes());
        for (computer, account, why) in [
            ("srv1.corp.test", "root", "un autre compte"),
            ("srv2.corp.test", "admin", "aucun mot de passe"),
            ("srv3.corp.test", "admin", "absent de l'annuaire"),
            ("twin.corp.test", "admin", "plusieurs ordinateurs"),
            ("*", "admin", "absent de l'annuaire"),
        ] {
            let e = lab.read(computer, account).await.unwrap_err();
            assert!(e.contains(why), "{computer} : {e}");
        }
        let of = ("srv1.corp.test", "admin");
        let e = lab.read_as("wrong", of, open).await.unwrap_err();
        assert!(e.starts_with("compte de lecture"), "{e}");
    }

    #[tokio::test]
    async fn a_dead_controller_is_skipped_and_an_impostor_refused() {
        // Nothing listens on port 1.
        let lab = Lab::start("dc1.corp.test", &["dc0.corp.test:1"]).await;
        lab.set(PASSWORD, CLEAR.as_bytes());
        assert!(lab.read("srv1.corp.test", "admin").await.is_ok());
        let lab = Lab::start("dc9.corp.test", &[]).await;
        let e = lab.read("srv1.corp.test", "admin").await.unwrap_err();
        assert!(e.starts_with("dc1.corp.test : TLS"), "{e}");
        assert_eq!(lab.directory.lock().unwrap().binds(), 0);
    }

    #[tokio::test]
    async fn a_decryption_that_hangs_ends_with_the_reading() {
        let mut lab = Lab::start("dc1.corp.test", &[]).await;
        lab.reader.timeout = Duration::from_secs(1);
        lab.set(ENCRYPTED_PASSWORD, &envelope(b"x"));
        let hang = |_: &[u8]| {
            std::thread::sleep(Duration::from_secs(2));
            Err("trop tard".into())
        };
        let of = ("srv1.corp.test", "admin");
        let e = lab.read_as("read-pw", of, hang).await.unwrap_err();
        assert_eq!(e, "pas de réponse en 1 s");
    }
}
