//! The service `ostena pair run`: both directions of the link.
//!
//! - From the other node: TCP, TLS with its pinned certificate, one header
//!   byte, then the Unix socket of the local PostgreSQL.
//! - From the local PostgreSQL: a Unix socket named as PostgreSQL names its
//!   own, open to its account only, then the relay of the other node.
//!
//! Everything is bounded: handshakes in progress, in all and per source,
//! connections relayed in each direction, buffers, and every wait.

use std::collections::HashMap;
use std::fmt::Display;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ostena_common::config::{CoreConfig, KeySource, PairConfig, pair::parse_fingerprint};
use ostena_common::secret::SecretBytes;
use ostena_crypto::tls::pair::{PeerPins, connector_config, listener_config, server_name};
use ostena_crypto::tls::{Identity, ServerConfig, TrustAnchor, classify_io};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::PairError;
use crate::header::{Answer, Destination, HeaderError};
use crate::link::{LinkError, LinkState, Peer};
use crate::splice::{Spliced, splice};
use crate::{mark, status};

/// Handshakes in progress from the network, before any certificate is
/// checked: further connections are closed at once.
const HANDSHAKES: usize = 32;
/// Of which from one source (an IPv4 address, an IPv6 /64): a stranger
/// cannot take the place of the other node.
const HANDSHAKES_PER_SOURCE: usize = 8;
/// Pause after a failed `accept` (no file descriptor left).
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// Shortest delay between two log lines about refused connections.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// The delays of the relay.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// A handshake, from the connection to the answer to the header.
    pub handshake: Duration,
    /// A relayed connection on which nothing moves.
    pub idle: Duration,
    /// The same, once one side has closed.
    pub drain: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(300),
            drain: Duration::from_secs(10),
        }
    }
}

/// What a relay runs with.
pub struct Settings {
    node: String,
    peer_node: String,
    listen: SocketAddr,
    socket_dir: PathBuf,
    state_dir: PathBuf,
    socket_name: String,
    postgresql: PathBuf,
    postgresql_uid: u32,
    max_connections: usize,
    certificate_not_after: u64,
    tls: Arc<ServerConfig>,
    peer: Peer,
    limits: Limits,
}

impl Settings {
    /// Reads the certificate, the key (from `credentials` for a systemd
    /// credential) and the account named by `pair`, beside `core`.
    ///
    /// # Errors
    ///
    /// [`PairError::Startup`] naming the field at fault.
    pub fn load(
        pair: &PairConfig,
        core: &CoreConfig,
        credentials: Option<&Path>,
        limits: Limits,
    ) -> Result<Self, PairError> {
        let root = TrustAnchor::from_pem(&read("core.tls_root_ca", &core.tls_root_ca)?)
            .map_err(|e| startup("core.tls_root_ca", e))?;
        let identity = Identity::from_pem(
            &read("pair.certificate", &pair.certificate)?,
            &read_key(&pair.private_key, credentials)?,
        )
        .map_err(|e| startup("pair.certificate / pair.private_key", e))?;
        let (_, certificate_not_after) =
            ostena_crypto::pki::certificate_validity(identity.certificate())
                .ok_or_else(|| startup("pair.certificate", "certificat illisible"))?;
        let pins = pair
            .peer_fingerprints
            .iter()
            .map(|text| parse_fingerprint(text))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| startup("pair.peer_fingerprints", "empreinte invalide"))?;
        let pins =
            PeerPins::new(pins, &identity).map_err(|e| startup("pair.peer_fingerprints", e))?;
        let tls = |e| startup("TLS", e);
        let account = &pair.postgresql_account;
        let socket_name = format!(".s.PGSQL.{}", core.database.port);
        Ok(Self {
            node: pair.node.clone(),
            peer_node: pair.peer_node.clone(),
            listen: pair.listen,
            socket_dir: pair.socket_dir.clone(),
            state_dir: pair.state_dir.clone(),
            postgresql: core.database.socket_dir.join(&socket_name),
            socket_name,
            postgresql_uid: uid_of(account).ok_or_else(|| {
                startup(
                    "pair.postgresql_account",
                    format!("compte « {} » inconnu", account.escape_debug()),
                )
            })?,
            max_connections: usize::try_from(pair.max_connections).unwrap_or(2),
            certificate_not_after,
            tls: listener_config(&root, &identity, &pins).map_err(tls)?,
            peer: Peer {
                address: pair.peer_address.clone(),
                name: server_name(&pair.peer_node).map_err(tls)?,
                tls: connector_config(&root, &identity, &pins).map_err(tls)?,
                connect_timeout: Duration::from_secs(pair.connect_timeout_secs),
                handshake_timeout: limits.handshake,
            },
            limits,
        })
    }
}

fn startup(what: &str, e: impl Display) -> PairError {
    PairError::Startup(format!("{what} : {e}"))
}

fn read(field: &str, path: &Path) -> Result<Vec<u8>, PairError> {
    std::fs::read(path).map_err(|e| startup(field, format!("{} : {e}", path.display())))
}

fn read_key(source: &KeySource, credentials: Option<&Path>) -> Result<SecretBytes, PairError> {
    let path = match source {
        KeySource::File(path) => path.clone(),
        KeySource::Credential(name) => credentials
            .ok_or_else(|| {
                startup(
                    "pair.private_key",
                    format!(
                        "credential « {name} » demandé, mais CREDENTIALS_DIRECTORY n'est pas \
                         défini (LoadCredentialEncrypted= dans l'unité systemd)"
                    ),
                )
            })?
            .join(name),
    };
    read("pair.private_key", &path).map(SecretBytes::from)
}

/// Effective uid, from the owner of `/proc/self` (no FFI).
pub(crate) fn euid() -> std::io::Result<u32> {
    std::fs::metadata("/proc/self").map(|m| m.uid())
}

/// Uid of `account`, from `/etc/passwd`.
fn uid_of(account: &str) -> Option<u32> {
    let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next() == Some(account)).then(|| fields.nth(1)?.parse().ok())?
    })
}

/// A Unix socket of the relay, removed at the end.
struct LocalSocket {
    listener: UnixListener,
    path: PathBuf,
}

impl LocalSocket {
    /// Binds `name` in the directory `dir`. Any account may connect: the
    /// relay reads who does, and `dir` lets nobody replace the socket.
    fn bind(dir: &Path, name: &str) -> Result<Self, PairError> {
        let path = dir.join(name);
        let failed = |e: &dyn Display| PairError::Listen(format!("{} : {e}", path.display()));
        if path.symlink_metadata().is_ok() {
            if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                return Err(failed(&"un autre relais écoute déjà"));
            }
            std::fs::remove_file(&path).map_err(|e| failed(&e))?;
        }
        let listener = UnixListener::bind(&path).map_err(|e| failed(&e))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
            .map_err(|e| failed(&e))?;
        Ok(Self { listener, path })
    }

    /// The next connection, and the account behind it.
    async fn accept(&self) -> (UnixStream, u32) {
        loop {
            let accepted = self.listener.accept().await;
            match accepted.and_then(|(s, _)| s.peer_cred().map(|c| (s, c.uid()))) {
                Ok(connection) => return connection,
                Err(e) => {
                    tracing::warn!(event = "pair.accept_failed", "socket local : {e}");
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                }
            }
        }
    }
}

impl Drop for LocalSocket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The directory of the local sockets: its own, writable by it alone, open
/// to the passage of the others.
fn prepare_dir(dir: &Path) -> Result<(), PairError> {
    let failed = |e: &dyn Display| PairError::Listen(format!("{} : {e}", dir.display()));
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .mode(0o711)
            .create(dir)
            .map_err(|e| failed(&e))?;
    }
    let meta = std::fs::metadata(dir).map_err(|e| failed(&e))?;
    let own = euid().map_err(|e| failed(&e))?;
    if !meta.is_dir() || meta.uid() != own || meta.mode() & 0o022 != 0 {
        return Err(failed(
            &"doit être un dossier du compte du relais, modifiable par lui seul (0711)",
        ));
    }
    Ok(())
}

/// Handshakes in progress, per source.
#[derive(Default)]
struct Sources(Mutex<HashMap<IpAddr, usize>>);

/// The place of one handshake, given back on drop.
struct Slot {
    sources: Arc<Sources>,
    source: IpAddr,
    _permit: OwnedSemaphorePermit,
}

fn source_of(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => address,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || {
                let mut segments = v6.segments();
                segments[4..].fill(0);
                IpAddr::from(segments)
            },
            IpAddr::V4,
        ),
    }
}

impl Sources {
    fn take(self: &Arc<Self>, address: IpAddr, all: &Arc<Semaphore>) -> Option<Slot> {
        let source = source_of(address);
        let permit = all.clone().try_acquire_owned().ok()?;
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(source).or_default();
        if *count >= HANDSHAKES_PER_SOURCE {
            return None;
        }
        *count += 1;
        Some(Slot {
            sources: self.clone(),
            source,
            _permit: permit,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut held = self
            .sources
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.source);
            }
        }
    }
}

/// Refused connections are logged at most every [`REFUSAL_LOG_INTERVAL`],
/// with the number of those left out.
#[derive(Default)]
struct RefusalLog {
    last: Mutex<Option<Instant>>,
    suppressed: AtomicU64,
}

impl RefusalLog {
    fn write(&self, peer: &dyn Display, reason: &dyn Display) {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|at| at.elapsed() < REFUSAL_LOG_INTERVAL) {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        *last = Some(Instant::now());
        drop(last);
        let suppressed = self.suppressed.swap(0, Ordering::Relaxed);
        tracing::warn!(
            event = "pair.refused",
            peer = %peer,
            suppressed,
            "connexion refusée : {reason}"
        );
    }
}

/// The running relay.
struct Relay {
    settings: Settings,
    /// Handshakes in progress.
    handshakes: Arc<Semaphore>,
    sources: Arc<Sources>,
    /// Connections from the other node.
    inbound: Arc<Semaphore>,
    /// Connections to the other node.
    outbound: Arc<Semaphore>,
    refusals: RefusalLog,
    /// Whether the last use of the link by PostgreSQL reached the other node.
    linked: Mutex<Option<bool>>,
}

/// Runs the relay until `stop`; `ready` is called once it listens.
///
/// # Errors
///
/// [`PairError::Listen`].
pub async fn run(
    settings: Settings,
    ready: impl FnOnce(),
    stop: impl Future<Output = ()>,
) -> Result<(), PairError> {
    prepare_dir(&settings.socket_dir)?;
    let tcp = TcpListener::bind(settings.listen)
        .await
        .map_err(|e| PairError::Listen(format!("{} : {e}", settings.listen)))?;
    let local = LocalSocket::bind(&settings.socket_dir, &settings.socket_name)?;
    let status = LocalSocket::bind(&settings.socket_dir, status::SOCKET)?;
    let marks = LocalSocket::bind(&settings.socket_dir, mark::SOCKET)?;
    tracing::info!(
        event = "pair.started",
        node = %settings.node,
        peer_node = %settings.peer_node,
        listen = %settings.listen,
        certificate_not_after = settings.certificate_not_after,
        "relais de paire en écoute"
    );
    let relay = Arc::new(Relay {
        handshakes: Arc::new(Semaphore::new(HANDSHAKES)),
        sources: Arc::default(),
        inbound: Arc::new(Semaphore::new(settings.max_connections)),
        outbound: Arc::new(Semaphore::new(settings.max_connections)),
        refusals: RefusalLog::default(),
        linked: Mutex::new(None),
        settings,
    });
    ready();
    tokio::select! {
        () = relay.serve_network(&tcp) => {}
        () = relay.serve_local(&local) => {}
        () = relay.serve_status(&status) => {}
        () = relay.serve_marks(&marks) => {}
        () = stop => {}
    }
    // The connections end with their tasks, aborted with the loops above:
    // PostgreSQL on each side sees its replication closed.
    tracing::info!(event = "pair.stopped", "relais de paire arrêté");
    Ok(())
}

/// Forgets the tasks already ended.
fn reap(tasks: &mut JoinSet<()>) {
    while tasks.try_join_next().is_some() {}
}

impl Relay {
    async fn serve_network(self: &Arc<Self>, listener: &TcpListener) {
        let acceptor = TlsAcceptor::from(self.settings.tls.clone());
        let mut tasks = JoinSet::new();
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(event = "pair.accept_failed", "écoute TCP : {e}");
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                    continue;
                }
            };
            reap(&mut tasks);
            let Some(slot) = self.sources.take(peer.ip(), &self.handshakes) else {
                self.refusals.write(&peer, &"trop de poignées de main");
                continue;
            };
            let (relay, acceptor) = (self.clone(), acceptor.clone());
            tasks.spawn(async move { relay.inbound(tcp, peer, &acceptor, slot).await });
        }
    }

    /// One connection from the network.
    async fn inbound(&self, tcp: TcpStream, peer: SocketAddr, acceptor: &TlsAcceptor, slot: Slot) {
        let handshake =
            tokio::time::timeout(self.settings.limits.handshake, self.admit(tcp, acceptor)).await;
        // From here on, an authenticated connection counts in `inbound`.
        drop(slot);
        let (stream, postgresql, _permit) = match handshake {
            Ok(Ok(Some(admitted))) => admitted,
            // Answered in full already.
            Ok(Ok(None)) => return,
            Ok(Err(reason)) => return self.refusals.write(&peer, &reason),
            Err(_) => return self.refusals.write(&peer, &"délai dépassé"),
        };
        tracing::info!(
            event = "pair.replication_opened",
            direction = "in",
            peer = %peer
        );
        let limits = self.settings.limits;
        let end = splice(stream, postgresql, limits.idle, limits.drain).await;
        closed("in", &end);
    }

    /// The handshake, the header, and the connection to PostgreSQL, if the
    /// header asks for it.
    async fn admit(
        &self,
        tcp: TcpStream,
        acceptor: &TlsAcceptor,
    ) -> Result<Option<(TlsStream<TcpStream>, UnixStream, OwnedSemaphorePermit)>, String> {
        tcp.set_nodelay(true).map_err(|e| e.to_string())?;
        let mut stream = acceptor
            .accept(tcp)
            .await
            .map_err(|e| match classify_io(&e) {
                Some(failure) => format!("TLS : {failure:?} ({e})"),
                None => format!("TLS : {e}"),
            })?;
        let byte = stream
            .read_u8()
            .await
            .map_err(|e| format!("en-tête : {e}"))?;
        let opened = match Destination::from_byte(byte) {
            Ok(Destination::Replication) => self.postgresql().await.map(Some),
            Ok(Destination::LeftBehind) => {
                let mark = stream
                    .read_u64()
                    .await
                    .map_err(|e| format!("en-tête : {e}"))?;
                self.left_behind(mark).await.map(|()| None)
            }
            Err(HeaderError::Reserved(b)) => Err((
                Answer::Refused,
                format!("destination {b:#04x} réservée, pas encore servie"),
            )),
            Err(HeaderError::Unknown(b)) => {
                Err((Answer::Refused, format!("destination {b:#04x} inconnue")))
            }
        };
        let (answer, result) = match opened {
            Ok(connected) => (Answer::Accepted, Ok(connected)),
            Err((answer, reason)) => (answer, Err(reason)),
        };
        let sent = async {
            stream.write_u8(answer.to_byte()).await?;
            stream.flush().await?;
            if !matches!(result, Ok(Some(_))) {
                stream.shutdown().await?;
            }
            Ok::<_, std::io::Error>(())
        }
        .await;
        let connected = result?;
        sent.map_err(|e| format!("réponse : {e}"))?;
        Ok(connected.map(|(postgresql, permit)| (stream, postgresql, permit)))
    }

    /// The other node goes on alone: kept on the disk before the answer.
    async fn left_behind(&self, mark: u64) -> Result<(), (Answer, String)> {
        let dir = self.settings.state_dir.clone();
        let shown = dir.display().to_string();
        let written = tokio::task::spawn_blocking(move || mark::write(&dir, mark)).await;
        match written {
            Ok(Ok(())) => {
                tracing::warn!(
                    event = "pair.left_behind",
                    peer_node = %self.settings.peer_node,
                    mark,
                    "l'autre nœud continue seul : ce nœud ne doit plus être promu"
                );
                Ok(())
            }
            Ok(Err(e)) => Err((Answer::Unavailable, format!("{shown} : {e}"))),
            Err(e) => Err((Answer::Unavailable, e.to_string())),
        }
    }

    /// The local PostgreSQL, whose account is checked: another process on
    /// its socket would receive the requests of the other node.
    async fn postgresql(&self) -> Result<(UnixStream, OwnedSemaphorePermit), (Answer, String)> {
        let permit = self
            .inbound
            .clone()
            .try_acquire_owned()
            .map_err(|_| (Answer::Busy, "trop de connexions relayées".to_owned()))?;
        let path = &self.settings.postgresql;
        let failed = |e: &dyn Display| {
            (
                Answer::Unavailable,
                format!("PostgreSQL ({}) : {e}", path.display()),
            )
        };
        let stream = UnixStream::connect(path).await.map_err(|e| failed(&e))?;
        let uid = stream.peer_cred().map_err(|e| failed(&e))?.uid();
        if uid != self.settings.postgresql_uid {
            return Err(failed(&format!(
                "servi par l'uid {uid}, pas par pair.postgresql_account"
            )));
        }
        Ok((stream, permit))
    }

    async fn serve_local(self: &Arc<Self>, socket: &LocalSocket) {
        let mut tasks = JoinSet::new();
        loop {
            let (stream, uid) = socket.accept().await;
            reap(&mut tasks);
            if uid != self.settings.postgresql_uid {
                self.refusals.write(
                    &format_args!("uid {uid}"),
                    &"seul pair.postgresql_account utilise ce socket",
                );
                continue;
            }
            let Ok(permit) = self.outbound.clone().try_acquire_owned() else {
                self.refusals
                    .write(&format_args!("uid {uid}"), &"trop de connexions relayées");
                continue;
            };
            let relay = self.clone();
            tasks.spawn(async move {
                relay.outbound(stream).await;
                drop(permit);
            });
        }
    }

    /// One connection of the local PostgreSQL to the other node.
    async fn outbound(&self, stream: UnixStream) {
        let opened = self.settings.peer.open(Destination::Replication).await;
        self.note(opened.as_ref().err());
        // Closing the socket is the answer PostgreSQL gets; it tries again
        // after wal_retrieve_retry_interval.
        let Ok(link) = opened else { return };
        tracing::info!(event = "pair.replication_opened", direction = "out");
        let limits = self.settings.limits;
        let end = splice(stream, link, limits.idle, limits.drain).await;
        closed("out", &end);
    }

    /// Logs the changes of the link only: PostgreSQL retries every few
    /// seconds.
    fn note(&self, failure: Option<&LinkError>) {
        let mut linked = self.linked.lock().unwrap_or_else(PoisonError::into_inner);
        let up = failure.is_none();
        if linked.replace(up) == Some(up) {
            return;
        }
        drop(linked);
        let peer_node = &self.settings.peer_node;
        match failure {
            None => tracing::info!(event = "pair.link_up", peer_node = %peer_node),
            Some(e) => tracing::warn!(
                event = "pair.link_lost",
                peer_node = %peer_node,
                state = e.state.as_str(),
                "autre nœud injoignable : {}",
                e.detail
            ),
        }
    }

    /// The next caller allowed to ask the relay itself.
    async fn administrator(&self, socket: &LocalSocket) -> UnixStream {
        let own = euid().ok();
        loop {
            let (stream, uid) = socket.accept().await;
            if uid == 0 || uid == self.settings.postgresql_uid || Some(uid) == own {
                return stream;
            }
            self.refusals.write(
                &format_args!("uid {uid}"),
                &"réservé à root et à pair.postgresql_account",
            );
        }
    }

    /// Leaves a mark on the other node for a local caller, one at a time.
    async fn serve_marks(&self, socket: &LocalSocket) {
        let limit = self.settings.limits.handshake;
        loop {
            let mut stream = self.administrator(socket).await;
            let Ok(Ok(mark)) = tokio::time::timeout(limit, stream.read_u64()).await else {
                continue;
            };
            let answer = match self.settings.peer.leave_behind(mark).await {
                Ok(()) => mark::DELIVERED.to_owned(),
                Err(e) => e.detail,
            };
            let _ = tokio::time::timeout(limit, async {
                stream.write_all(answer.as_bytes()).await?;
                stream.shutdown().await
            })
            .await;
        }
    }

    /// The status, one caller at a time.
    async fn serve_status(&self, socket: &LocalSocket) {
        loop {
            let mut stream = self.administrator(socket).await;
            let answer = self.status().await;
            let _ = tokio::time::timeout(self.settings.limits.handshake, async {
                stream.write_all(&answer).await?;
                stream.shutdown().await
            })
            .await;
        }
    }

    /// Asks the other node, by a connection opened then closed.
    async fn status(&self) -> Vec<u8> {
        let (link, detail) = match self.settings.peer.open(Destination::Replication).await {
            Ok(mut stream) => {
                let _ =
                    tokio::time::timeout(self.settings.limits.handshake, stream.shutdown()).await;
                (LinkState::Ready, None)
            }
            Err(e) => (e.state, Some(e.detail)),
        };
        let used = |s: &Semaphore| {
            self.settings
                .max_connections
                .saturating_sub(s.available_permits())
        };
        serde_json::to_vec(&status::RelayStatus {
            node: self.settings.node.clone(),
            peer_node: self.settings.peer_node.clone(),
            link,
            detail,
            certificate_not_after: self.settings.certificate_not_after,
            connections_in: used(&self.inbound),
            connections_out: used(&self.outbound),
            left_behind: mark::read(&self.settings.state_dir),
        })
        .unwrap_or_default()
    }
}

fn closed(direction: &str, end: &Spliced) {
    let (sent, received) = (end.forward, end.backward);
    match &end.error {
        None => tracing::info!(
            event = "pair.replication_closed",
            direction,
            bytes_from_opener = sent,
            bytes_to_opener = received
        ),
        Some(e) => tracing::warn!(
            event = "pair.replication_closed",
            direction,
            bytes_from_opener = sent,
            bytes_to_opener = received,
            "connexion relayée interrompue : {e}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_cannot_take_every_handshake() {
        let sources = Arc::new(Sources::default());
        let all = Arc::new(Semaphore::new(HANDSHAKES));
        let stranger: IpAddr = "192.0.2.1".parse().unwrap();
        let held: Vec<_> = std::iter::from_fn(|| sources.take(stranger, &all)).collect();
        assert_eq!(held.len(), HANDSHAKES_PER_SOURCE);
        let peer = "10.0.0.2".parse().unwrap();
        assert!(sources.take(peer, &all).is_some());
        drop(held);
        assert!(sources.0.lock().unwrap().is_empty());
        assert_eq!(all.available_permits(), HANDSHAKES);
    }

    #[test]
    fn an_ipv6_source_is_its_network() {
        let of = |s: &str| source_of(s.parse().unwrap());
        assert_eq!(of("2001:db8:1:2:3:4:5:6"), of("2001:db8:1:2::1"));
        assert_ne!(of("2001:db8:1:3::1"), of("2001:db8:1:2::1"));
        assert_eq!(of("::ffff:192.0.2.1"), of("192.0.2.1"));
    }
}
