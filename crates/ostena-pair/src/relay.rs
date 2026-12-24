//! The service `ostena pair run`: both directions of the link.
//!
//! - From the other node: TCP, TLS with its pinned certificate, one header
//!   byte, then the Unix socket of the local PostgreSQL.
//! - From the local PostgreSQL: a Unix socket named as PostgreSQL names its
//!   own, open to its account only, then the relay of the other node.
//! - Between the two cores: a Unix socket, open to the account of the core
//!   only ([`crate::recordings`]). The active core is joined to the passive
//!   one, which waits on the same socket of its own node.
//! - With a witness: loopback listeners too, one per other machine, open to
//!   the same account ([`crate::loopback`]).
//!
//! | asks \ is asked | a node | the witness |
//! |---|---|---|
//! | the other node | replication, recordings, « left behind » | — |
//! | the witness | whether PostgreSQL answers | — |
//! | a node | — | its PostgreSQL |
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

use ostena_common::config::pair::{Machine, loopback, parse_fingerprint};
use ostena_common::config::{CoreConfig, KeySource, PairConfig, WitnessConfig};
use ostena_common::secret::SecretBytes;
use ostena_crypto::tls::pair::{
    PeerPins, connector_config, listener_config, peer_fingerprint, server_name,
};
use ostena_crypto::tls::{Identity, ServerConfig, TrustAnchor, classify_io};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::PairError;
use crate::header::{Answer, Destination, HeaderError};
use crate::link::{LinkError, LinkState, Peer};
use crate::splice::{Spliced, Waits, splice};
use crate::{loopback as local, mark, recordings, status};

/// Handshakes in progress from the network, before any certificate is
/// checked: further connections are closed at once.
const HANDSHAKES: usize = 32;
/// Of which from one source (an IPv4 address, an IPv6 /64): a stranger
/// cannot take the place of the other node.
const HANDSHAKES_PER_SOURCE: usize = 8;
/// Connections of the copy of the recordings in each direction: one, and the
/// one that replaces it before its end is noticed. Apart from those of
/// PostgreSQL: neither takes the place of the other.
const RECORDINGS: usize = 2;
/// Pause after a failed `accept` (no file descriptor left).
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);
/// Shortest delay between two log lines about refused connections.
const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Longest wait for an answer of the witness, in seconds.
pub const ANSWER_SECS: u64 = 3;

/// The delays of the relay.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// A handshake, from the connection to the answer to the header.
    pub handshake: Duration,
    /// A relayed connection on which nothing moves.
    pub idle: Duration,
    /// The same, once one side has closed.
    pub drain: Duration,
    /// A question to the witness without an answer: the link is cut, and a
    /// primary that is alone must know it before the other one is promoted.
    pub answer: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(10),
            idle: Duration::from_secs(300),
            drain: Duration::from_secs(10),
            answer: Duration::from_secs(ANSWER_SECS),
        }
    }
}

/// What another machine is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Node,
    Witness,
}

/// Another machine of the pair.
struct Remote {
    name: String,
    kind: Kind,
    peer: Peer,
    pins: PeerPins,
    /// Where the local PostgreSQL finds it, with a witness.
    loopback: Option<SocketAddr>,
    /// Connections from it, each machine having its own share: the witness
    /// cannot take the place of the replication.
    inbound: Arc<Semaphore>,
    /// Connections to it.
    outbound: Arc<Semaphore>,
    /// Whether the last use of the link by PostgreSQL reached it.
    linked: Mutex<Option<bool>>,
}

/// What only the relay of a core node has: its local sockets.
struct Sockets {
    dir: PathBuf,
    state_dir: PathBuf,
    /// As PostgreSQL names its own.
    name: String,
}

/// What a relay runs with.
pub struct Settings {
    node: String,
    kind: Kind,
    listen: SocketAddr,
    sockets: Option<Sockets>,
    postgresql: PathBuf,
    /// The loopback listener of the local PostgreSQL, with a witness.
    postgresql_loopback: Option<SocketAddr>,
    postgresql_uid: u32,
    /// The account of the core, on a node where it exists.
    core_uid: Option<u32>,
    max_connections: usize,
    certificate_not_after: u64,
    tls: Arc<ServerConfig>,
    /// The other node, or the two nodes on the witness.
    first: Remote,
    /// The witness, or the second node on it.
    second: Option<Remote>,
    limits: Limits,
}

/// The names of the settings that a relay reads, in the section of a node
/// or of the witness.
struct Fields<'a> {
    section: &'static str,
    root: (&'static str, &'a Path),
    certificate: &'a Path,
    private_key: &'a KeySource,
    account: &'a str,
    max_connections: u32,
    connect_timeout: Duration,
}

/// Another machine, as the configuration names it.
struct Named<'a> {
    name: &'a str,
    kind: Kind,
    address: &'a str,
    fingerprints: &'a [String],
    loopback: Option<SocketAddr>,
}

/// What both kinds of relays read from the disk.
struct Loaded {
    root: TrustAnchor,
    identity: Identity,
    certificate_not_after: u64,
    postgresql_uid: u32,
    max_connections: usize,
}

impl Fields<'_> {
    fn load(&self, credentials: Option<&Path>) -> Result<Loaded, PairError> {
        let section = self.section;
        let certificate = format!("{section}.certificate");
        let root = TrustAnchor::from_pem(&read(self.root.0, self.root.1)?)
            .map_err(|e| startup(self.root.0, e))?;
        let identity = Identity::from_pem(
            &read(&certificate, self.certificate)?,
            &read_key(
                &format!("{section}.private_key"),
                self.private_key,
                credentials,
            )?,
        )
        .map_err(|e| startup(&format!("{certificate} / {section}.private_key"), e))?;
        let (_, certificate_not_after) =
            ostena_crypto::pki::certificate_validity(identity.certificate())
                .ok_or_else(|| startup(&certificate, "certificat illisible"))?;
        Ok(Loaded {
            root,
            identity,
            certificate_not_after,
            postgresql_uid: uid_of(self.account).ok_or_else(|| {
                startup(
                    &format!("{section}.postgresql_account"),
                    format!("compte « {} » inconnu", self.account.escape_debug()),
                )
            })?,
            max_connections: usize::try_from(self.max_connections).unwrap_or(2),
        })
    }

    fn remote(
        &self,
        loaded: &Loaded,
        limits: &Limits,
        named: &Named<'_>,
    ) -> Result<Remote, PairError> {
        let failed = |e: &dyn Display| startup(&format!("empreintes de {}", named.name), e);
        let pins = parse_pins(named.fingerprints).ok_or_else(|| failed(&"empreinte invalide"))?;
        let pins = PeerPins::new(pins, &loaded.identity).map_err(|e| failed(&e))?;
        Ok(Remote {
            name: named.name.to_owned(),
            kind: named.kind,
            peer: Peer {
                address: named.address.to_owned(),
                name: server_name(named.name).map_err(|e| startup("TLS", e))?,
                tls: connector_config(&loaded.root, &loaded.identity, &pins)
                    .map_err(|e| startup("TLS", e))?,
                connect_timeout: self.connect_timeout,
                handshake_timeout: limits.handshake,
            },
            pins,
            loopback: named.loopback,
            inbound: Arc::new(Semaphore::new(loaded.max_connections)),
            outbound: Arc::new(Semaphore::new(loaded.max_connections)),
            linked: Mutex::new(None),
        })
    }
}

fn parse_pins(texts: &[String]) -> Option<Vec<[u8; 32]>> {
    texts.iter().map(|text| parse_fingerprint(text)).collect()
}

impl Loaded {
    /// The side that listens: for the certificates of every other machine.
    fn listener(&self, named: &[&Named<'_>]) -> Result<Arc<ServerConfig>, PairError> {
        let pins = named
            .iter()
            .map(|n| parse_pins(n.fingerprints))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| startup("TLS", "empreinte invalide"))?
            .concat();
        PeerPins::new(pins, &self.identity)
            .and_then(|pins| listener_config(&self.root, &self.identity, &pins))
            .map_err(|e| startup("TLS", e))
    }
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
        let fields = Fields {
            section: "pair",
            root: ("core.tls_root_ca", &core.tls_root_ca),
            certificate: &pair.certificate,
            private_key: &pair.private_key,
            account: &pair.postgresql_account,
            max_connections: pair.max_connections,
            connect_timeout: Duration::from_secs(pair.connect_timeout_secs),
        };
        let loaded = fields.load(credentials)?;
        let at = |machine| {
            let ip = loopback([&pair.node, &pair.peer_node], machine);
            pair.witness
                .as_ref()
                .map(|_| SocketAddr::from((ip, core.database.port)))
        };
        let other = Named {
            name: &pair.peer_node,
            kind: Kind::Node,
            address: &pair.peer_address,
            fingerprints: &pair.peer_fingerprints,
            loopback: at(Machine::Node(&pair.peer_node)),
        };
        let witness = pair.witness.as_ref().map(|w| Named {
            name: &w.node,
            kind: Kind::Witness,
            address: &w.address,
            fingerprints: &w.fingerprints,
            loopback: at(Machine::Witness),
        });
        let core_uid = uid_of(&pair.core_account);
        if core_uid.is_none() && core.ssh.is_some() {
            tracing::warn!(
                event = "pair.recordings_disabled",
                "pair.core_account : compte « {} » inconnu, les enregistrements ne seront pas \
                 copiés",
                pair.core_account.escape_debug()
            );
        }
        let socket_name = format!(".s.PGSQL.{}", core.database.port);
        let named: Vec<_> = std::iter::once(&other).chain(&witness).collect();
        Ok(Self {
            node: pair.node.clone(),
            kind: Kind::Node,
            listen: pair.listen,
            postgresql: core.database.socket_dir.join(&socket_name),
            sockets: Some(Sockets {
                dir: pair.socket_dir.clone(),
                state_dir: pair.state_dir.clone(),
                name: socket_name,
            }),
            postgresql_loopback: at(Machine::Node(&pair.node)),
            postgresql_uid: loaded.postgresql_uid,
            core_uid,
            max_connections: loaded.max_connections,
            certificate_not_after: loaded.certificate_not_after,
            tls: loaded.listener(&named)?,
            first: fields.remote(&loaded, &limits, &other)?,
            second: witness
                .map(|w| fields.remote(&loaded, &limits, &w))
                .transpose()?,
            limits,
        })
    }

    /// The same, on the machine of the witness.
    ///
    /// # Errors
    ///
    /// [`PairError::Startup`] naming the field at fault.
    pub fn load_witness(
        witness: &WitnessConfig,
        credentials: Option<&Path>,
        limits: Limits,
    ) -> Result<Self, PairError> {
        let [a, b] = witness.nodes.as_slice() else {
            return Err(startup("witness.nodes", "deux nœuds attendus"));
        };
        let fields = Fields {
            section: "witness",
            root: ("witness.tls_root_ca", &witness.tls_root_ca),
            certificate: &witness.certificate,
            private_key: &witness.private_key,
            account: &witness.postgresql_account,
            max_connections: witness.max_connections,
            connect_timeout: Duration::from_secs(witness.connect_timeout_secs),
        };
        let loaded = fields.load(credentials)?;
        let [first, second] = [a, b].map(|node| Named {
            name: &node.node,
            kind: Kind::Node,
            address: &node.address,
            fingerprints: &node.fingerprints,
            loopback: Some(SocketAddr::from((
                loopback([&a.node, &b.node], Machine::Node(&node.node)),
                witness.port,
            ))),
        });
        Ok(Self {
            node: witness.node.clone(),
            kind: Kind::Witness,
            listen: witness.listen,
            sockets: None,
            postgresql: witness
                .postgresql_socket_dir
                .join(format!(".s.PGSQL.{}", witness.port)),
            postgresql_loopback: None,
            postgresql_uid: loaded.postgresql_uid,
            core_uid: None,
            max_connections: loaded.max_connections,
            certificate_not_after: loaded.certificate_not_after,
            tls: loaded.listener(&[&first, &second])?,
            first: fields.remote(&loaded, &limits, &first)?,
            second: Some(fields.remote(&loaded, &limits, &second)?),
            limits,
        })
    }

    /// Whether a machine `from` may ask this one for `destination`.
    fn allows(&self, from: Kind, destination: Destination) -> bool {
        match destination {
            Destination::Replication | Destination::Recordings | Destination::LeftBehind => {
                (self.kind, from) == (Kind::Node, Kind::Node)
            }
            Destination::Health => (self.kind, from) == (Kind::Node, Kind::Witness),
            Destination::Witness => (self.kind, from) == (Kind::Witness, Kind::Node),
        }
    }

    /// What the local PostgreSQL asks `remote` for.
    fn wanted(&self, remote: &Remote) -> Destination {
        match (self.kind, remote.kind) {
            (Kind::Witness, _) => Destination::Health,
            (Kind::Node, Kind::Witness) => Destination::Witness,
            (Kind::Node, Kind::Node) => Destination::Replication,
        }
    }

    fn remotes(&self) -> impl Iterator<Item = &Remote> {
        std::iter::once(&self.first).chain(&self.second)
    }
}

fn startup(what: &str, e: impl Display) -> PairError {
    PairError::Startup(format!("{what} : {e}"))
}

fn read(field: &str, path: &Path) -> Result<Vec<u8>, PairError> {
    std::fs::read(path).map_err(|e| startup(field, format!("{} : {e}", path.display())))
}

fn read_key(
    field: &str,
    source: &KeySource,
    credentials: Option<&Path>,
) -> Result<SecretBytes, PairError> {
    let path = match source {
        KeySource::File(path) => path.clone(),
        KeySource::Credential(name) => credentials
            .ok_or_else(|| {
                startup(
                    field,
                    format!(
                        "credential « {name} » demandé, mais CREDENTIALS_DIRECTORY n'est pas \
                         défini (LoadCredentialEncrypted= dans l'unité systemd)"
                    ),
                )
            })?
            .join(name),
    };
    read(field, &path).map(SecretBytes::from)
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
    refusals: RefusalLog,
    /// The passive core of this node, waiting for the active one.
    waiting: Mutex<Option<UnixStream>>,
    recordings_in: Arc<Semaphore>,
    recordings_out: Arc<Semaphore>,
}

/// The local listeners of a core node.
struct Local {
    replication: LocalSocket,
    status: LocalSocket,
    marks: LocalSocket,
    recordings: LocalSocket,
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
    let tcp = listen(settings.listen).await?;
    let local = match &settings.sockets {
        Some(sockets) => {
            prepare_dir(&sockets.dir)?;
            Some(Local {
                replication: LocalSocket::bind(&sockets.dir, &sockets.name)?,
                status: LocalSocket::bind(&sockets.dir, status::SOCKET)?,
                marks: LocalSocket::bind(&sockets.dir, mark::SOCKET)?,
                recordings: LocalSocket::bind(&sockets.dir, recordings::SOCKET)?,
            })
        }
        None => None,
    };
    let first = bind_loopback(Some(&settings.first)).await?;
    let second = bind_loopback(settings.second.as_ref()).await?;
    tracing::info!(
        event = "pair.started",
        node = %settings.node,
        peer_node = %settings.first.name,
        second_node = settings.second.as_ref().map(|r| r.name.as_str()),
        listen = %settings.listen,
        certificate_not_after = settings.certificate_not_after,
        "relais de paire en écoute"
    );
    let relay = Arc::new(Relay {
        handshakes: Arc::new(Semaphore::new(HANDSHAKES)),
        sources: Arc::default(),
        refusals: RefusalLog::default(),
        waiting: Mutex::default(),
        recordings_in: Arc::new(Semaphore::new(RECORDINGS)),
        recordings_out: Arc::new(Semaphore::new(RECORDINGS)),
        settings,
    });
    ready();
    let sockets = async {
        match &local {
            Some(local) => tokio::select! {
                () = relay.serve_local(&local.replication) => {}
                () = relay.serve_status(&local.status) => {}
                () = relay.serve_marks(&local.marks) => {}
                () = relay.serve_recordings(&local.recordings) => {}
            },
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = relay.serve_network(&tcp) => {}
        () = sockets => {}
        () = relay.serve_loopback(first.as_ref(), Which::First) => {}
        () = relay.serve_loopback(second.as_ref(), Which::Second) => {}
        () = stop => {}
    }
    // The connections end with their tasks, aborted with the loops above:
    // PostgreSQL on each side sees its replication closed.
    tracing::info!(event = "pair.stopped", "relais de paire arrêté");
    Ok(())
}

async fn listen(address: SocketAddr) -> Result<TcpListener, PairError> {
    TcpListener::bind(address)
        .await
        .map_err(|e| PairError::Listen(format!("{address} : {e}")))
}

async fn bind_loopback(remote: Option<&Remote>) -> Result<Option<TcpListener>, PairError> {
    match remote.and_then(|r| r.loopback) {
        Some(address) => listen(address).await.map(Some),
        None => Ok(None),
    }
}

/// One of the other machines, in a task of its own.
#[derive(Debug, Clone, Copy)]
enum Which {
    First,
    Second,
}

/// The local end of a relayed connection.
trait Stream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> Stream for T {}

/// A connection from the network, accepted.
struct Admitted {
    stream: TlsStream<TcpStream>,
    /// PostgreSQL, or the passive core.
    local: Box<dyn Stream>,
    destination: Destination,
    _permit: OwnedSemaphorePermit,
}

const fn name_of(destination: Destination) -> &'static str {
    match destination {
        Destination::Replication => "replication",
        Destination::Recordings => "recordings",
        Destination::LeftBehind => "left_behind",
        Destination::Witness => "witness",
        Destination::Health => "health",
    }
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
        let admitted = match handshake {
            Ok(Ok(Some(admitted))) => admitted,
            // Answered in full already.
            Ok(Ok(None)) => return,
            Ok(Err(reason)) => return self.refusals.write(&peer, &reason),
            Err(_) => return self.refusals.write(&peer, &"délai dépassé"),
        };
        let destination = admitted.destination;
        opened("in", destination, &peer);
        let waits = self.waits(destination);
        let end = splice(admitted.stream, admitted.local, waits).await;
        closed("in", destination, &end);
    }

    fn waits(&self, destination: Destination) -> Waits {
        let Limits {
            idle,
            drain,
            answer,
            ..
        } = self.settings.limits;
        Waits {
            idle,
            drain,
            answer: (destination == Destination::Witness).then_some(answer),
        }
    }

    fn other(&self, which: Which) -> &Remote {
        match (which, &self.settings.second) {
            (Which::Second, Some(second)) => second,
            _ => &self.settings.first,
        }
    }

    /// The handshake, the header, and the local connection that the header
    /// asks for.
    async fn admit(
        &self,
        tcp: TcpStream,
        acceptor: &TlsAcceptor,
    ) -> Result<Option<Admitted>, String> {
        tcp.set_nodelay(true).map_err(|e| e.to_string())?;
        let mut stream = acceptor
            .accept(tcp)
            .await
            .map_err(|e| match classify_io(&e) {
                Some(failure) => format!("TLS : {failure:?} ({e})"),
                None => format!("TLS : {e}"),
            })?;
        let from = peer_fingerprint(stream.get_ref().1)
            .and_then(|f| self.settings.remotes().find(|r| r.pins.contains(&f)))
            .ok_or("certificat non nommé")?;
        let byte = stream
            .read_u8()
            .await
            .map_err(|e| format!("en-tête : {e}"))?;
        let opened = match Destination::from_byte(byte) {
            Ok(d) if !self.settings.allows(from.kind, d) => Err((
                Answer::Refused,
                format!("destination {} refusée à {}", name_of(d), from.name),
            )),
            Ok(Destination::LeftBehind) => {
                let mark = stream
                    .read_u64()
                    .await
                    .map_err(|e| format!("en-tête : {e}"))?;
                self.left_behind(mark).await.map(|()| None)
            }
            Ok(Destination::Recordings) => self
                .passive_core()
                .map(|(s, p)| Some((s, p, Destination::Recordings))),
            Ok(d) => self.postgresql(from, d).await.map(|(s, p)| Some((s, p, d))),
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
        Ok(connected.map(|(local, permit, destination)| Admitted {
            stream,
            local,
            destination,
            _permit: permit,
        }))
    }

    /// The other node goes on alone: kept on the disk before the answer.
    async fn left_behind(&self, mark: u64) -> Result<(), (Answer, String)> {
        let Some(dir) = self.state_dir().map(Path::to_path_buf) else {
            return Err((Answer::Refused, "aucun état sur cette machine".into()));
        };
        let shown = dir.display().to_string();
        let written = tokio::task::spawn_blocking(move || mark::write(&dir, mark)).await;
        match written {
            Ok(Ok(())) => {
                tracing::warn!(
                    event = "pair.left_behind",
                    peer_node = %self.settings.first.name,
                    mark,
                    "l'autre nœud continue seul : ce nœud ne doit plus être promu"
                );
                Ok(())
            }
            Ok(Err(e)) => Err((Answer::Unavailable, format!("{shown} : {e}"))),
            Err(e) => Err((Answer::Unavailable, e.to_string())),
        }
    }

    fn state_dir(&self) -> Option<&Path> {
        self.settings
            .sockets
            .as_ref()
            .map(|s| s.state_dir.as_path())
    }

    /// The local PostgreSQL. On its Unix socket, its account is checked:
    /// another process there would receive the requests of the other node.
    async fn postgresql(
        &self,
        from: &Remote,
        destination: Destination,
    ) -> Result<(Box<dyn Stream>, OwnedSemaphorePermit), (Answer, String)> {
        let permit = from
            .inbound
            .clone()
            .try_acquire_owned()
            .map_err(|_| (Answer::Busy, "trop de connexions relayées".to_owned()))?;
        if destination == Destination::Health {
            // What `pg_hba.conf` lets in there is the role of the witness
            // alone, which has no right.
            let address = self
                .settings
                .postgresql_loopback
                .ok_or_else(|| (Answer::Refused, "aucun témoin configuré".to_owned()))?;
            let stream = TcpStream::connect(address)
                .await
                .and_then(|s| s.set_nodelay(true).map(|()| s))
                .map_err(|e| (Answer::Unavailable, format!("PostgreSQL ({address}) : {e}")))?;
            return Ok((Box::new(stream), permit));
        }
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
                "servi par l'uid {uid}, pas par le compte de PostgreSQL"
            )));
        }
        Ok((Box::new(stream), permit))
    }

    /// The passive core of this node, if it waits.
    #[allow(clippy::type_complexity, reason = "as `postgresql`")]
    fn passive_core(&self) -> Result<(Box<dyn Stream>, OwnedSemaphorePermit), (Answer, String)> {
        let permit = self
            .recordings_in
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                (
                    Answer::Busy,
                    "copie des enregistrements déjà ouverte".to_owned(),
                )
            })?;
        let waiting = self
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // It says nothing before it is spoken to: anything else is its end.
        match waiting {
            Some(core)
                if core
                    .try_read(&mut [0u8; 1])
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock) =>
            {
                Ok((Box::new(core), permit))
            }
            _ => Err((
                Answer::Unavailable,
                "aucun core passif n'attend les enregistrements".into(),
            )),
        }
    }

    /// The core of this node: active, it sends its recordings to the other
    /// one; passive, it waits for those of the other one.
    async fn serve_recordings(self: &Arc<Self>, socket: &LocalSocket) {
        let mut tasks = JoinSet::new();
        loop {
            let (stream, uid) = socket.accept().await;
            reap(&mut tasks);
            if Some(uid) != self.settings.core_uid {
                self.refusals.write(
                    &format_args!("uid {uid}"),
                    &"seul pair.core_account utilise ce socket",
                );
                continue;
            }
            if tasks.len() >= 2 * RECORDINGS {
                self.refusals.write(
                    &format_args!("uid {uid}"),
                    &"copie des enregistrements déjà ouverte",
                );
                continue;
            }
            let relay = self.clone();
            tasks.spawn(async move { relay.recordings(stream).await });
        }
    }

    async fn recordings(&self, mut stream: UnixStream) {
        let limits = &self.settings.limits;
        match tokio::time::timeout(limits.handshake, stream.read_u8()).await {
            Ok(Ok(recordings::RECEIVE)) => {
                *self.waiting.lock().unwrap_or_else(PoisonError::into_inner) = Some(stream);
            }
            Ok(Ok(recordings::SEND)) => {
                let Ok(_permit) = self.recordings_out.try_acquire() else {
                    return;
                };
                // Closing the socket is the answer the core gets.
                match self.settings.first.peer.open(Destination::Recordings).await {
                    Ok(link) => {
                        opened("out", Destination::Recordings, &self.settings.first.name);
                        let end = splice(stream, link, self.waits(Destination::Recordings)).await;
                        closed("out", Destination::Recordings, &end);
                    }
                    Err(e) => tracing::debug!(
                        event = "pair.recordings_unavailable",
                        state = e.state.as_str(),
                        "{}",
                        e.detail
                    ),
                }
            }
            _ => {}
        }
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
            self.relay_out(&mut tasks, Which::First, Box::new(stream), uid);
        }
    }

    /// The loopback address of another machine, if this relay stands for it.
    async fn serve_loopback(self: &Arc<Self>, listener: Option<&TcpListener>, which: Which) {
        let Some(listener) = listener else {
            return std::future::pending().await;
        };
        let mut tasks = JoinSet::new();
        loop {
            let accepted = match listener.accept().await {
                Ok((stream, client)) => stream
                    .set_nodelay(true)
                    .and_then(|()| stream.local_addr())
                    .map(|server| (stream, client, server)),
                Err(e) => Err(e),
            };
            let (stream, client, server) = match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(event = "pair.accept_failed", "boucle locale : {e}");
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                    continue;
                }
            };
            reap(&mut tasks);
            // One at a time: PostgreSQL opens a few connections, and nobody
            // else makes this relay read the table faster.
            match local::uid_of(client, server).await {
                Some(uid) if uid == self.settings.postgresql_uid => {
                    self.relay_out(&mut tasks, which, Box::new(stream), uid);
                }
                uid => self.refusals.write(
                    &format_args!(
                        "{client} (uid {})",
                        uid.map_or("?".into(), |u| u.to_string())
                    ),
                    &"seul le compte de PostgreSQL utilise cette adresse",
                ),
            }
        }
    }

    /// Relays a connection of the local PostgreSQL to another machine.
    fn relay_out(
        self: &Arc<Self>,
        tasks: &mut JoinSet<()>,
        which: Which,
        stream: Box<dyn Stream>,
        uid: u32,
    ) {
        let Ok(permit) = self.other(which).outbound.clone().try_acquire_owned() else {
            self.refusals
                .write(&format_args!("uid {uid}"), &"trop de connexions relayées");
            return;
        };
        let relay = self.clone();
        tasks.spawn(async move {
            relay.outbound(which, stream).await;
            drop(permit);
        });
    }

    /// One connection of the local PostgreSQL to another machine.
    async fn outbound(&self, which: Which, stream: Box<dyn Stream>) {
        let remote = self.other(which);
        let destination = self.settings.wanted(remote);
        let link = remote.peer.open(destination).await;
        Self::note(remote, link.as_ref().err());
        // Closing the socket is the answer PostgreSQL gets; it tries again
        // after wal_retrieve_retry_interval.
        let Ok(link) = link else { return };
        opened("out", destination, &remote.name);
        let end = splice(stream, link, self.waits(destination)).await;
        if end.unanswered() {
            Self::note(
                remote,
                Some(&LinkError {
                    state: LinkState::Unreachable,
                    detail: "aucune réponse sur une connexion ouverte".into(),
                }),
            );
        }
        closed("out", destination, &end);
    }

    /// Logs the changes of the link only: PostgreSQL retries every few
    /// seconds.
    fn note(remote: &Remote, failure: Option<&LinkError>) {
        let mut linked = remote.linked.lock().unwrap_or_else(PoisonError::into_inner);
        let up = failure.is_none();
        if linked.replace(up) == Some(up) {
            return;
        }
        drop(linked);
        let peer_node = &remote.name;
        match (failure, remote.kind) {
            (None, _) => tracing::info!(event = "pair.link_up", peer_node = %peer_node),
            // It stops nothing, so nobody would notice.
            (Some(e), Kind::Witness) => tracing::error!(
                event = "pair.witness_lost",
                peer_node = %peer_node,
                state = e.state.as_str(),
                "témoin injoignable, plus de bascule automatique : {}",
                e.detail
            ),
            (Some(e), Kind::Node) => tracing::warn!(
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
            let answer = match self.settings.first.peer.leave_behind(mark).await {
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

    /// Asks `remote`, by a connection opened then closed: its state, why,
    /// and the end of its certificate.
    async fn ask(&self, remote: &Remote) -> (LinkState, Option<String>, Option<u64>) {
        match remote.peer.open(self.settings.wanted(remote)).await {
            Ok(mut stream) => {
                let not_after = stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(<[_]>::first)
                    .and_then(|c| ostena_crypto::pki::certificate_validity(c))
                    .map(|(_, not_after)| not_after);
                let _ =
                    tokio::time::timeout(self.settings.limits.handshake, stream.shutdown()).await;
                (LinkState::Ready, None, not_after)
            }
            Err(e) => (e.state, Some(e.detail), None),
        }
    }

    /// The other machines, asked at once.
    async fn status(&self) -> Vec<u8> {
        let (first, second) = (&self.settings.first, self.settings.second.as_ref());
        let witness = async {
            match second {
                Some(remote) => {
                    let (link, detail, certificate_not_after) = self.ask(remote).await;
                    Some(status::WitnessLink {
                        node: remote.name.clone(),
                        link,
                        detail,
                        certificate_not_after,
                    })
                }
                None => None,
            }
        };
        let ((link, detail, _), witness) = tokio::join!(self.ask(first), witness);
        let used = |s: &Semaphore| {
            self.settings
                .max_connections
                .saturating_sub(s.available_permits())
        };
        serde_json::to_vec(&status::RelayStatus {
            node: self.settings.node.clone(),
            peer_node: first.name.clone(),
            link,
            detail,
            certificate_not_after: self.settings.certificate_not_after,
            connections_in: used(&first.inbound),
            connections_out: used(&first.outbound),
            left_behind: self.state_dir().and_then(mark::read),
            witness,
        })
        .unwrap_or_default()
    }
}

/// The replication lasts, so each of its connections is logged. The two
/// others come every second.
fn opened(direction: &str, destination: Destination, peer: &dyn Display) {
    if destination == Destination::Replication {
        tracing::info!(event = "pair.replication_opened", direction, peer = %peer);
    } else {
        tracing::debug!(
            event = "pair.connection_opened",
            direction,
            destination = name_of(destination)
        );
    }
}

fn closed(direction: &str, destination: Destination, end: &Spliced) {
    let (sent, received) = (end.forward, end.backward);
    if destination != Destination::Replication {
        tracing::debug!(
            event = "pair.connection_closed",
            direction,
            destination = name_of(destination),
            error = end.error.as_ref().map(ToString::to_string)
        );
        return;
    }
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
