//! The network listener of the vault (ADR-0038, section 4). It only
//! accepts: no code here connects anywhere.
//!
//! The application protocol asked for in the first message of the handshake
//! chooses between two services:
//!
//! - the clients already paired: a certificate of the authority of the
//!   vault, in its registry, then one request at a time. A revocation
//!   closes the connection at once;
//! - the pairing exchange: no certificate, one request. Served only while a
//!   token was made less than 15 minutes ago; a sealed vault says that it
//!   is sealed.
//!
//! Everything a stranger can hold (connections, time, memory) is bounded by
//! [`Limits`].

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ostena_crypto::tls::vault::{ALPN, Acceptor, ListenerConfigs, PAIRING_ALPN, listener_configs};
use ostena_crypto::tls::{self, ClientAuthorizer};
use ostena_platform::private_file::Reader;
use ostena_vault_proto::frame::{self, FrameError};
use ostena_vault_proto::message::{Answer, Bytes, Message, PROTOCOL, decode, encode};
use ostena_vault_proto::store::IdentityStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

use crate::error::VaultError;
use crate::vault::Vault;

/// How often the certificate of the listener is looked at.
const CERTIFICATE_CHECK: Duration = Duration::from_hours(1);
/// Read at most, after a refusal, so that the client can read it too.
const LINGER_BYTES: u64 = 64 * 1024;

/// What the clients can hold.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Time to finish the handshake.
    pub handshake: Duration,
    /// Time to send one request once begun, and to take its answer; to
    /// begin the only one of a pairing.
    pub request: Duration,
    /// Silence admitted between two requests of a paired client.
    pub idle: Duration,
    /// Connections at once.
    pub connections: usize,
    /// Connections at once from one address.
    pub per_address: usize,
    /// Connections at once whose client is not authenticated.
    pub strangers: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(5),
            request: Duration::from_secs(5),
            idle: Duration::from_mins(15),
            connections: 256,
            per_address: 16,
            strangers: 32,
        }
    }
}

type Addresses = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// The share of the limits that one connection holds.
struct Slot {
    addresses: Addresses,
    address: IpAddr,
    _connection: OwnedSemaphorePermit,
}

impl Slot {
    fn take(
        connections: &Arc<Semaphore>,
        addresses: &Addresses,
        address: IpAddr,
        most: usize,
    ) -> Option<Self> {
        let connection = Arc::clone(connections).try_acquire_owned().ok()?;
        let mut held = addresses.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(address).or_default();
        if *count >= most {
            return None;
        }
        *count += 1;
        Some(Self {
            addresses: Arc::clone(addresses),
            address,
            _connection: connection,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.address);
            }
        }
    }
}

/// The certificate in use and its configurations.
#[derive(Clone)]
struct Served {
    configs: ListenerConfigs,
    certificate: [u8; 32],
}

/// The listener.
pub struct Network {
    listener: TcpListener,
    store: IdentityStore,
    vault: Arc<Vault>,
    limits: Limits,
}

fn startup(what: impl std::fmt::Display, e: impl std::fmt::Display) -> VaultError {
    VaultError::Startup(format!("{what} : {e}"))
}

impl Network {
    /// Opens the listener. The certificate of the listener is kept in
    /// `state_dir`, created if needed.
    ///
    /// # Errors
    ///
    /// [`VaultError::Startup`]: address in use, directory not writable.
    pub async fn bind(
        address: SocketAddr,
        state_dir: &Path,
        vault: Arc<Vault>,
        limits: Limits,
    ) -> Result<Self, VaultError> {
        if !state_dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(state_dir)
                .map_err(|e| startup(state_dir.display(), e))?;
        }
        let store = IdentityStore::new(state_dir.join("server.pem"), Reader::CurrentProcess);
        store
            .check_writable()
            .map_err(|e| startup("vault.state_dir", e))?;
        let listener = TcpListener::bind(address)
            .await
            .map_err(|e| startup(format!("vault.listen = {address}"), e))?;
        Ok(Self {
            listener,
            store,
            vault,
            limits,
        })
    }

    /// The address in use.
    ///
    /// # Errors
    ///
    /// [`VaultError::Startup`].
    pub fn local_addr(&self) -> Result<SocketAddr, VaultError> {
        self.listener
            .local_addr()
            .map_err(|e| startup("vault.listen", e))
    }

    /// Serves until dropped, connections included.
    pub async fn run(self) {
        let (served, current) = watch::channel(None);
        let certificate = keep_certificate(Arc::clone(&self.vault), self.store, served);
        let accept = accept(self.listener, self.vault, self.limits, current);
        tokio::join!(certificate, accept);
    }
}

/// Keeps `served` up to date: at the start, at each unsealing, then every
/// hour.
async fn keep_certificate(
    vault: Arc<Vault>,
    store: IdentityStore,
    served: watch::Sender<Option<Served>>,
) {
    let mut openings = vault.peers.openings();
    loop {
        openings.mark_unchanged();
        let made = match vault.server_identity(&store).await {
            Ok(Some(identity)) => {
                let registry: Arc<dyn ClientAuthorizer> = vault.peers.registry.clone();
                listener_configs(&identity, registry)
                    .map(|configs| {
                        Some(Served {
                            configs,
                            certificate: tls::fingerprint(identity.certificate()),
                        })
                    })
                    .map_err(|e| VaultError::Certificate(e.to_string()))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        };
        match made {
            Ok(new) => {
                served.send_replace(new);
            }
            // The one in use goes on.
            Err(e) => {
                tracing::error!(
                    event = "vault.server_certificate_failed",
                    code = e.code(),
                    "{e}"
                );
            }
        }
        let _ = timeout(CERTIFICATE_CHECK, openings.changed()).await;
    }
}

async fn accept(
    listener: TcpListener,
    vault: Arc<Vault>,
    limits: Limits,
    served: watch::Receiver<Option<Served>>,
) {
    let connections = Arc::new(Semaphore::new(limits.connections));
    let strangers = Arc::new(Semaphore::new(limits.strangers));
    let addresses = Addresses::default();
    let mut tasks = JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        let (tcp, from) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                tracing::warn!(event = "vault.accept_failed", "{e}");
                // Not a busy loop when the descriptors run out.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let from = from.ip().to_canonical();
        let slot = Slot::take(&connections, &addresses, from, limits.per_address);
        let stranger = Arc::clone(&strangers).try_acquire_owned().ok();
        let Some((slot, stranger)) = slot.zip(stranger) else {
            tracing::warn!(event = "vault.connection_refused", %from, "trop de connexions");
            continue;
        };
        // Never unsealed: no certificate to show.
        let Some(served) = served.borrow().clone() else {
            continue;
        };
        let connection = Connection {
            vault: Arc::clone(&vault),
            limits,
            from,
            ours: served.certificate,
        };
        tasks.spawn(async move {
            connection.serve(tcp, &served.configs, stranger).await;
            drop(slot);
        });
    }
}

struct Connection {
    vault: Arc<Vault>,
    limits: Limits,
    from: IpAddr,
    /// SHA-256 of the certificate shown to this client.
    ours: [u8; 32],
}

/// What is said to a client of `e`: its own faults, nothing of the inside.
pub(crate) fn refusal(e: &VaultError) -> Answer {
    let message = match e {
        VaultError::Sealed => "coffre scellé",
        VaultError::UnknownPeer => "pair inconnu, expiré ou révoqué",
        VaultError::Token => "jeton refusé",
        VaultError::Invalid(why) => why,
        VaultError::WrongGroup => "grant émis pour un autre groupe de passerelles",
        VaultError::WrongBinding => "compte ou session différents de ceux du grant",
        VaultError::NoSecret => "aucun secret libérable pour ce compte et ce groupe",
        VaultError::NoAddress => {
            "aucune adresse déclarée pour cet agent (ostena vault peer addresses)"
        }
        VaultError::Limit(_) => "plafond de libérations atteint",
        VaultError::NotShown => "le coffre n'admet pas la consultation de ce mot de passe",
        VaultError::Rotating(why) | VaultError::Spent(why) => why,
        VaultError::Grant(_) => "grant refusé par le coffre",
        _ => "échec interne, décrit dans les journaux du coffre",
    };
    Answer::Refused {
        code: e.code().into(),
        message: message.into(),
    }
}

fn invalid(why: impl std::fmt::Display) -> VaultError {
    // An error of the JSON parser may quote what it read.
    let why: String = why
        .to_string()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    VaultError::Invalid(why)
}

impl Connection {
    async fn serve(
        &self,
        tcp: TcpStream,
        configs: &ListenerConfigs,
        stranger: OwnedSemaphorePermit,
    ) {
        let _ = tcp.set_nodelay(true);
        let from = self.from;
        let handshake = async {
            let start = LazyConfigAcceptor::new(Acceptor::default(), tcp).await?;
            let asked: Vec<Vec<u8>> = start
                .client_hello()
                .alpn()
                .into_iter()
                .flatten()
                .map(<[u8]>::to_vec)
                .collect();
            let pairing = match asked.as_slice() {
                [one] if one == ALPN => false,
                [one] if one == PAIRING_ALPN && self.pairs().await => true,
                // Closed without a word.
                _ => return Ok(None),
            };
            let config = if pairing {
                &configs.pairing
            } else {
                &configs.peers
            };
            let stream = start.into_stream(Arc::clone(config)).await?;
            Ok::<_, std::io::Error>(Some((stream, pairing)))
        };
        match timeout(self.limits.handshake, handshake).await {
            Err(_) => tracing::debug!(event = "vault.handshake_late", %from),
            Ok(Err(e)) => tracing::warn!(event = "vault.handshake_failed", %from, "{e}"),
            Ok(Ok(None)) => tracing::debug!(event = "vault.connection_ignored", %from),
            Ok(Ok(Some((mut stream, true)))) => {
                let _stranger = stranger;
                let result = self.pair(&mut stream).await;
                self.finish(stream, result).await;
            }
            Ok(Ok(Some((mut stream, false)))) => {
                drop(stranger);
                let Some(certificate) = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                    .map(tls::fingerprint)
                else {
                    return;
                };
                let result = self.converse(&mut stream, &certificate).await;
                self.finish(stream, result).await;
            }
        }
    }

    /// Whether the pairing exchange is served.
    async fn pairs(&self) -> bool {
        self.vault.peers.expects() || self.sealed().await
    }

    async fn sealed(&self) -> bool {
        self.vault.keys.read().await.is_none()
    }

    /// Ends the connection, with the reason if there is one.
    async fn finish(&self, mut stream: TlsStream<TcpStream>, result: Result<(), VaultError>) {
        let from = self.from;
        if let Err(e) = result {
            tracing::warn!(event = "vault.request_refused", %from, code = e.code(), "{e}");
            let _ = self.send(&mut stream, &refusal(&e)).await;
        }
        // Closed with data not read, the connection would be reset and the
        // reason lost.
        let _ = timeout(self.limits.request, async {
            let _ = stream.shutdown().await;
            let mut rest = [0u8; 1024];
            let mut left = stream.take(LINGER_BYTES);
            while left.read(&mut rest).await.is_ok_and(|n| n > 0) {}
        })
        .await;
    }

    async fn send(
        &self,
        stream: &mut TlsStream<TcpStream>,
        answer: &Answer,
    ) -> Result<(), FrameError> {
        let bytes = encode(answer).map_err(std::io::Error::other)?;
        frame::write(stream, &bytes, self.limits.request).await
    }

    /// Says hello; `Ok(None)` if the client is gone.
    async fn hello(
        &self,
        stream: &mut TlsStream<TcpStream>,
    ) -> Result<Option<[u8; 32]>, VaultError> {
        if self.sealed().await {
            return Err(VaultError::Sealed);
        }
        let nonce = ostena_crypto::rand::array()?;
        let hello = Answer::Hello {
            protocol: PROTOCOL,
            nonce: Bytes(nonce),
        };
        Ok(self.send(stream, &hello).await.ok().map(|()| nonce))
    }

    /// A message read: `Ok(None)` to close without a word.
    fn received<M: Message>(
        &self,
        read: Result<Option<Vec<u8>>, FrameError>,
    ) -> Result<Option<M>, VaultError> {
        match read {
            Ok(None) => Ok(None),
            Ok(Some(bytes)) => decode(&bytes).map(Some).map_err(invalid),
            Err(e @ FrameError::Length(_)) => Err(invalid(e)),
            Err(e) => {
                let from = self.from;
                tracing::debug!(event = "vault.connection_lost", %from, "{e}");
                Ok(None)
            }
        }
    }

    async fn pair(&self, stream: &mut TlsStream<TcpStream>) -> Result<(), VaultError> {
        let Some(nonce) = self.hello(stream).await? else {
            return Ok(());
        };
        let limit = self.limits.request;
        let read = frame::read(stream, limit, limit).await;
        let Some(request) = self.received(read)? else {
            return Ok(());
        };
        let answer = self
            .vault
            .peer_enrol(self.from, &nonce, &self.ours, request)
            .await?;
        if let Err(e) = self.send(stream, &answer).await {
            tracing::warn!(event = "vault.answer_lost", from = %self.from, "{e}");
        }
        Ok(())
    }

    async fn converse(
        &self,
        stream: &mut TlsStream<TcpStream>,
        certificate: &[u8; 32],
    ) -> Result<(), VaultError> {
        let registry = &self.vault.peers.registry;
        // Before the first check: no change is missed.
        let mut changes = registry.subscribe();
        let known = || {
            registry
                .authorize(certificate)
                .map_err(|_| VaultError::UnknownPeer)
        };
        known()?;
        let Some(nonce) = self.hello(stream).await? else {
            return Ok(());
        };
        loop {
            let read = {
                let mut read = pin!(frame::read(stream, self.limits.idle, self.limits.request));
                loop {
                    tokio::select! {
                        read = &mut read => break read,
                        _ = changes.changed() => known()?,
                    }
                }
            };
            let Some(request) = self.received(read)? else {
                return Ok(());
            };
            let answer = match self
                .vault
                .peer_request(certificate, &nonce, &self.ours, request)
                .await
            {
                Ok(answer) => answer,
                // A request refused does not end the conversation.
                Err(e @ VaultError::Invalid(_)) => {
                    tracing::warn!(event = "vault.request_refused", from = %self.from, code = e.code(), "{e}");
                    refusal(&e)
                }
                Err(e) => return Err(e),
            };
            // Revoked meanwhile: nothing more leaves.
            known()?;
            if self.send(stream, &answer).await.is_err() {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_holds_its_share_until_it_ends() {
        let connections = Arc::new(Semaphore::new(3));
        let addresses = Addresses::default();
        let take = |last: u8| Slot::take(&connections, &addresses, [10, 0, 0, last].into(), 2);
        let first = take(1).unwrap();
        let second = take(1).unwrap();
        assert!(take(1).is_none(), "2 for one address");
        let third = take(2).unwrap();
        assert!(take(3).is_none(), "3 in all");
        drop(first);
        assert!(take(1).is_some());
        drop((second, third));
        assert!(addresses.lock().unwrap().is_empty());
    }

    #[test]
    fn an_internal_failure_is_not_described_to_the_client() {
        let Answer::Refused { code, message } = refusal(&VaultError::Database("db1".into())) else {
            panic!("refused expected");
        };
        assert_eq!(code, "VLT-E013");
        assert!(!message.contains("db1"));
        let quoted = invalid("bad \u{1b}[2J".to_owned() + &"x".repeat(900));
        assert!(encode(&refusal(&quoted)).is_ok());
    }
}
