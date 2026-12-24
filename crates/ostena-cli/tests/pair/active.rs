//! Two real cores on two real PostgreSQL instances (ADR-0041, sections 1,
//! 3 and 4): one is active, the other waits; the brutal loss of the first,
//! the promotion of the second by hand, and the return of the first one.

use std::os::fd::OwnedFd;

use ostena_audit::export::{ExportReader, Frame};
use ostena_audit::{Record, field};
use ostena_crypto::pki::encode_public_key;
use ostena_crypto::pki::testing::valid;
use ostena_crypto::tls::{self, Identity};
use ostena_tunnel::control::{AgentMessage, CoreMessage};
use ostena_tunnel::{ALPN, AgentConfig, AgentTunnel, Hello, Limits, Transport, Uuid};
use tokio::net::TcpSocket;
use tokio::task::JoinHandle;

use super::*;

#[path = "recordings.rs"]
mod recordings;
#[path = "update.rs"]
mod update;

/// The result of `query` on `node`, as the superuser.
fn sql(site: &Site, node: &Node, query: &str) -> String {
    let out = psql(site, node).args(["-c", query]).output().unwrap();
    assert!(out.status.success(), "{query}: {}", text(&out));
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn psql(site: &Site, node: &Node) -> Command {
    let mut command = Command::new(site.bin.join("psql"));
    command
        .args([
            "-XAtq",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            "ostena",
            "-h",
        ])
        .arg(node.path("pg"));
    command
}

const GROUP: &str = "7d0e6a52-1f43-4c0e-9f0b-5a3a3d2f1c11";
/// Longest time between the loss of PostgreSQL and the end of the service
/// (`ostena_core::node::LOSS_BOUND`), and the latency of the test machine.
const HALTED: Duration = Duration::from_millis(1500);

/// The network from one node to the relay of the other, cut at will.
struct Link {
    port: u16,
    to: u16,
    tasks: Vec<JoinHandle<()>>,
    /// Holds the port of a silent machine.
    silent: Vec<OwnedFd>,
}

impl Link {
    async fn new(to: u16) -> Self {
        let mut link = Self {
            port: free_port(),
            to,
            tasks: Vec::new(),
            silent: Vec::new(),
        };
        link.open().await;
        link
    }

    /// A socket bound to the port of this link. A process that another test
    /// is starting holds a copy of the former listener until its `exec`.
    async fn bound(&self) -> TcpSocket {
        let start = Instant::now();
        loop {
            let socket = TcpSocket::new_v4().unwrap();
            socket.set_reuseaddr(true).unwrap();
            match socket.bind(self.address()) {
                Ok(()) => return socket,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    assert!(start.elapsed() < WAIT, "{e}");
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    fn address(&self) -> std::net::SocketAddr {
        ([127, 0, 0, 1], self.port).into()
    }

    async fn close(&mut self) {
        self.silent.clear();
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
    }

    async fn open(&mut self) {
        self.close().await;
        let socket = self.bound().await;
        let listener = socket.listen(64).unwrap();
        let to = self.to;
        self.tasks.push(tokio::spawn(async move {
            // Dropped with this task: a cut link carries nothing more.
            let mut carried = tokio::task::JoinSet::new();
            while let Ok((mut near, _)) = listener.accept().await {
                carried.spawn(async move {
                    if let Ok(mut far) = TcpStream::connect(("127.0.0.1", to)).await {
                        let _ = near.set_nodelay(true);
                        let _ = far.set_nodelay(true);
                        let _ = tokio::io::copy_bidirectional(&mut near, &mut far).await;
                    }
                });
            }
        }));
    }

    /// The machine runs, its relay does not: connections are refused.
    async fn refuse(&mut self) {
        self.close().await;
    }

    /// The machine is off: a connection gets no answer at all. A listener
    /// whose queue is full does the same.
    async fn silence(&mut self) {
        self.close().await;
        let socket = self.bound().await;
        let listener = socket.listen(0).unwrap();
        self.silent = vec![listener.into_std().unwrap().into()];
        // A probe of the relay may have filled the queue first: as good.
        let filler = TcpStream::connect(self.address());
        if let Ok(filler) = tokio::time::timeout(Duration::from_secs(1), filler).await {
            self.silent.push(filler.unwrap().into_std().unwrap().into());
        }
    }
}

/// `ostena core run` on a node.
struct Core {
    running: Running,
    log: PathBuf,
}

impl Core {
    fn start(node: &Node) -> Self {
        Self::start_with(node, &node.config(), "core.log")
    }

    fn start_with(node: &Node, config: &str, log: &str) -> Self {
        let log = node.dir.join(log);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        let child = Command::new(OSTENA)
            .args(["core", "run", "--config", config])
            .env("CREDENTIALS_DIRECTORY", node.dir.join("credentials"))
            .stdin(Stdio::null())
            .stdout(file.try_clone().unwrap())
            .stderr(file)
            .spawn()
            .unwrap();
        Self {
            running: Running(child),
            log,
        }
    }

    fn text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    /// How many times `needle` was logged.
    fn count(&self, needle: &str) -> usize {
        self.text().matches(needle).count()
    }

    /// Waits until `needle` was logged `times` times.
    fn wait(&mut self, needle: &str, times: usize) {
        let start = Instant::now();
        while self.count(needle) < times {
            if let Some(status) = self.running.0.try_wait().unwrap() {
                panic!("core ended ({status}): {}", self.text());
            }
            assert!(
                start.elapsed() < WAIT,
                "« {needle} » not {times} times in: {}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn kill(self) {
        self.running.kill();
    }

    /// `SIGTERM`, and the end in order.
    fn stop(mut self) {
        let pid = self.running.0.id().to_string();
        ok(&Command::new("kill").arg(&pid).output().unwrap());
        assert!(self.running.0.wait().unwrap().success(), "{}", self.text());
    }
}

const ACTIVE: &str = "\"core.node_activated\"";
const PASSIVE: &str = "\"core.passive\"";

fn listens(port: u16) -> bool {
    std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
}

/// A pair ready for its two cores, both standing.
struct Duo {
    // The processes first: dropped before the directory of the site.
    pg: [Option<Running>; 2],
    relay: [Option<Running>; 2],
    /// From a to b, and from b to a.
    links: [Link; 2],
    agent: Identity,
    site: Site,
}

/// The keys of both nodes: shared, but the ones of the server.
pub(super) fn install_keys(site: &Site) {
    use ostena_common::secret::SecretBytes;
    let write = |node: &Node, name: &str, key: &SecretBytes| {
        let path = node.dir.join("credentials").join(format!("{name}.key"));
        // SECRET-EXPOSURE: test key, as systemd hands it over.
        #[expect(clippy::disallowed_methods)]
        std::fs::write(&path, key.expose_secret()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    for node in [&site.a, &site.b] {
        std::fs::create_dir_all(node.dir.join("credentials")).unwrap();
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let certificate = site
            .pki
            .root
            .sign_server(&key.verifying_key(), &["127.0.0.1"], valid())
            .unwrap();
        std::fs::write(node.dir.join("server.pem"), pem_certificate(&certificate)).unwrap();
        std::fs::write(
            node.dir.join("issuing.pem"),
            pem_certificate(&site.pki.issuing_certificate),
        )
        .unwrap();
        write(node, "server", &pem_private_key(&pkcs8));
        write(node, "issuing", &pem_private_key(&site.pki.issuing_key));
    }
    for name in ["grant", "audit"] {
        let (key, pkcs8) = SigningKey::generate().unwrap();
        if name == "audit" {
            std::fs::write(
                site.dir.join("audit.pub"),
                encode_public_key(&key.verifying_key()),
            )
            .unwrap();
        }
        for node in [&site.a, &site.b] {
            write(node, name, &pem_private_key(&pkcs8));
        }
    }
}

/// Node a as a primary with the schema of the core, prepared for a pair
/// that has no standby yet: declared alone.
fn first_node(site: &Site) -> Running {
    let a = &site.a;
    site.create_cluster(a);
    let pg = site.start_postgresql(a);
    for args in [["core", "db", "init"].as_slice(), &["core", "migrate"]] {
        let config = a.config();
        ok(&ostena(&[args, &["--config", &config]].concat(), "", &[]));
    }
    ok(&Site::pair(a, &["init"], ""));
    site.stop_postgresql(a, pg);
    site.start_postgresql(a)
}

/// Makes the certificate of an agent known to node a.
fn register(site: &Site, certificate: &[u8; 32]) {
    let id = Uuid::random().unwrap();
    sql(
        site,
        &site.a,
        &format!(
            "INSERT INTO agent (id, gateway_group) VALUES ('{id}', '{GROUP}'); \
             INSERT INTO agent_certificate (fingerprint, agent_id) VALUES ('\\x{}', '{id}')",
            hex(certificate)
        ),
    );
}

/// `ostena agent run`, with the addresses of both cores.
struct Agent {
    running: Running,
    dir: PathBuf,
}

impl Agent {
    fn start(site: &Site, cores: [u16; 2]) -> Self {
        let dir = site.dir.join("agent");
        std::fs::create_dir_all(dir.join("state")).unwrap();
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let certificate = site
            .pki
            .issuing
            .issue_agent(
                &key.verifying_key(),
                GROUP,
                &Uuid::random().unwrap().to_string(),
                valid(),
            )
            .unwrap();
        register(site, &fingerprint(&certificate));
        std::fs::write(dir.join("agent.crt"), pem_certificate(&certificate)).unwrap();
        // SECRET-EXPOSURE: test only, the file `agent enroll` would write.
        #[expect(clippy::disallowed_methods)]
        std::fs::write(
            dir.join("agent.key"),
            pem_private_key(&pkcs8).expose_secret(),
        )
        .unwrap();
        let path = |name: &str| dir.join(name).display().to_string();
        let config = format!(
            "mode = \"development\"\n[agent]\ngateway_group = \"{GROUP}\"\n\
             core_addresses = [\"127.0.0.1:{}\", \"127.0.0.1:{}\"]\n\
             tls_certificate = \"{}\"\ntls_private_key = \"{}\"\ntls_core_ca = \"{}\"\n\
             replay_journal = \"{}\"\ncontrol_endpoint = \"{}\"\n",
            cores[0],
            cores[1],
            path("agent.crt"),
            path("agent.key"),
            site.a.path("root.pem"),
            path("state/replay.journal"),
            path("run/agent.sock"),
        );
        std::fs::write(dir.join("agent.toml"), config).unwrap();
        let log = std::fs::File::create(dir.join("agent.log")).unwrap();
        let child = Command::new(OSTENA)
            .args(["agent", "run", "--config", &path("agent.toml")])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        Self {
            running: Running(child),
            dir,
        }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("agent.log")).unwrap()
    }

    /// Whether the tunnel with the core at `port` was up once.
    fn connected(&self, port: u16) -> bool {
        let core = format!("\"core\":\"127.0.0.1:{port}\"");
        self.log()
            .lines()
            .any(|l| l.contains("agent.core_connected") && l.contains(&core))
    }

    /// Waits for the tunnel with the core at `port`.
    fn wait_connected(&self, port: u16) {
        let start = Instant::now();
        while !self.connected(port) {
            assert!(start.elapsed() < WAIT, "no {port} in: {}", self.log());
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The term kept on its disk.
    fn term(&self) -> u64 {
        std::fs::read_to_string(self.dir.join("state/core.term"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn status(&self) -> String {
        let config = self.dir.join("agent.toml");
        let pid = self.running.0.id().to_string();
        ok(&ostena(
            &[
                "agent",
                "status",
                "--config",
                config.to_str().unwrap(),
                "--pid",
                &pid,
            ],
            "",
            &[],
        ))
    }
}

impl Duo {
    async fn new(bin: PathBuf) -> Self {
        Self::with(bin, |_| {}).await
    }

    /// The same, `prepare` adding to the configuration of both nodes.
    async fn with(bin: PathBuf, prepare: impl Fn(&Site)) -> Self {
        let site = Site::new(bin);
        let (a, b) = (&site.a, &site.b);
        install_keys(&site);
        let pins = [
            identity(&site.pki, a, "pair"),
            identity(&site.pki, b, "pair"),
        ];
        let links = [Link::new(b.port).await, Link::new(a.port).await];
        site.configure(a, "pair", links[0].port, &pins[1]);
        site.configure(b, "pair", links[1].port, &pins[0]);
        prepare(&site);
        let pg_a = first_node(&site);
        let relays = [Site::start_relay(a), Site::start_relay(b)].map(Some);
        ok(&site
            .program("pg_basebackup")
            .args([
                "-d",
                &format!(
                    "host={} user=ostena_repl requirepeer={} application_name=b",
                    b.path("run"),
                    site.own.name
                ),
                "-D",
                &Site::data(b),
            ])
            .args(["-S", "ostena_pair", "-X", "stream", "-R", "-c", "fast"])
            .output()
            .unwrap());
        Site::instance_settings(b);
        let pg_b = site.start_postgresql(b);
        ok(&Site::pair(b, &["init"], ""));

        // One agent, known to both by the replication.
        let agent = site.pki.agent(GROUP, valid()).unwrap();
        register(&site, &fingerprint(agent.certificate()));
        let duo = Self {
            pg: [Some(pg_a), Some(pg_b)],
            relay: relays,
            links,
            agent,
            site,
        };
        Duo::end_solo(&duo.site.a);
        duo.wait_covered();
        duo
    }

    fn end_solo(node: &Node) {
        wait_for("the standby", || {
            Site::pair(node, &["solo", "--end"], "").status.success()
        });
    }

    /// Until both nodes say that one more failure is covered.
    fn wait_covered(&self) {
        for node in [&self.site.a, &self.site.b] {
            wait_for("a covered pair", || Site::status(node).0);
        }
    }

    /// Every process of node `i` dies at once, and its machine with them.
    async fn lose(&mut self, i: usize, core: Core) {
        core.kill();
        for process in [self.pg[i].take(), self.relay[i].take()] {
            process.unwrap().kill();
        }
        // The links to it, and from it.
        self.links[1 - i].silence().await;
        self.links[i].silence().await;
    }

    async fn restore_links(&mut self) {
        for link in &mut self.links {
            link.open().await;
        }
    }

    async fn dial(&self, node: &Node) -> Result<(AgentTunnel, u64), ostena_tunnel::TunnelError> {
        let (tunnel, ack) = ostena_tunnel::connect(&AgentConfig {
            core: ([127, 0, 0, 1], node.tunnel).into(),
            server_name: "127.0.0.1".into(),
            tls: tls::client_config(&self.site.pki.root_anchor(), Some(&self.agent), &[ALPN])
                .unwrap(),
            transport: Transport::Tcp,
            limits: Limits::default(),
            hello: Hello {
                agent_version: "test".into(),
                gateway_group: Uuid::parse(GROUP).unwrap(),
                config_fingerprint: format!("sha256:{}", "0".repeat(64)),
            },
            known_term: 0,
        })
        .await?;
        Ok((tunnel, ack.term.expect("the term of the core")))
    }

    fn verified(&self, node: &Node) -> Vec<Record> {
        verified(&self.site, node)
    }
}

/// The whole chain of `node`, verified offline with the public key of the
/// heads alone, as an auditor does.
pub(super) fn verified(site: &Site, node: &Node) -> Vec<Record> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let start = Instant::now();
    loop {
        let export = site.dir.join(format!(
            "audit-{}.ostaud",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let path = export.to_str().unwrap();
        ok(&ostena(
            &[
                "core",
                "audit",
                "export",
                "--out",
                path,
                "--config",
                &node.config(),
            ],
            "",
            &[],
        ));
        let key = site.dir.join("audit.pub");
        let out = ostena(
            &["audit", "verify", path, "--key", key.to_str().unwrap()],
            "",
            &[],
        );
        // The last records may wait for their head.
        if out.status.success() {
            assert!(text(&out).contains("chaîne intacte"), "{}", text(&out));
            return ExportReader::new(std::fs::File::open(&export).unwrap())
                .unwrap()
                .filter_map(|frame| match frame.unwrap() {
                    Frame::Record(body) => Some(Record::decode(&body).unwrap()),
                    _ => None,
                })
                .collect();
        }
        assert!(start.elapsed() < WAIT, "{}", text(&out));
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn number(record: &Record, name: &str) -> Option<u64> {
    record.fields.iter().find_map(|field| match &field.value {
        ostena_audit::Value::U64(n) if field.name == name => Some(*n),
        _ => None,
    })
}

fn flag(record: &Record, name: &str) -> Option<bool> {
    record.fields.iter().find_map(|field| match &field.value {
        ostena_audit::Value::Bool(b) if field.name == name => Some(*b),
        _ => None,
    })
}

/// Sends numbered notices until the tunnel dies; keeps those the core
/// acknowledged, thus wrote.
async fn report(tunnel: AgentTunnel, first: u64, acknowledged: Arc<Mutex<Vec<u64>>>) {
    for id in first.. {
        let notice = AgentMessage::ReportsLost {
            report_id: id,
            count: id,
            first_at: 1,
            last_at: 1,
            unreadable: false,
        };
        if tunnel.send(&notice).await.is_err() {
            return;
        }
        loop {
            match tunnel.recv().await {
                Some(CoreMessage::ReportAck { report_id }) if report_id == id => break,
                Some(_) => {}
                None => return,
            }
        }
        acknowledged.lock().unwrap().push(id);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    reason = "one failover and its return, in order"
)]
async fn the_other_node_takes_over_and_the_former_one_never_serves_again_alone() {
    let Some(bin) = postgresql() else { return };
    let mut duo = Duo::new(bin).await;
    let [a, b] = [0, 1].map(|i| {
        let node = if i == 0 { &duo.site.a } else { &duo.site.b };
        Node {
            name: node.name,
            dir: node.dir.clone(),
            port: node.port,
            tunnel: node.tunnel,
            enrollment: node.enrollment,
        }
    });

    // Started in the wrong order: the role of PostgreSQL alone decides.
    let mut core_b = Core::start(&b);
    core_b.wait(PASSIVE, 1);
    let mut core_a = Core::start(&a);
    core_a.wait("\"core.started\"", 1);
    wait_for("the tunnel of a", || listens(a.tunnel));
    assert!(!listens(b.tunnel) && core_b.count(ACTIVE) == 0);
    let (_, state) = Site::status(&a);
    assert_eq!(state["database"]["activation"]["node"], "a", "{state}");

    // Load: three agents, whose notices are acknowledged once committed,
    // and two writers in the database.
    let reports = Arc::<Mutex<Vec<u64>>>::default();
    let marks = Arc::<Mutex<Vec<[u8; 32]>>>::default();
    let mut load = Vec::new();
    let mut term_a = 0;
    for i in 1..=3 {
        let (tunnel, term) = duo.dial(&a).await.unwrap();
        term_a = term;
        load.push(tokio::spawn(report(tunnel, i * 1_000_000, reports.clone())));
    }
    let pool = Site::pool(&a).await;
    for writer in 1..=2 {
        let (pool, marks) = (pool.clone(), marks.clone());
        load.push(tokio::spawn(async move {
            for i in 0.. {
                if !write(&pool, mark(writer, i)).await {
                    return;
                }
                marks.lock().unwrap().push(mark(writer, i));
            }
        }));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    // Under load, everything answers: no promotion.
    refused(
        &Site::pair(&b, &["promote"], "a\njamais seul\n"),
        "Une machine qui répond",
    );
    duo.lose(0, core_a).await;
    let lost_at = Instant::now();
    for task in load {
        tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    }
    let (reports, marks) = (
        reports.lock().unwrap().clone(),
        marks.lock().unwrap().clone(),
    );
    assert!(reports.len() > 50 && marks.len() > 50);

    // The machine refuses connections: it runs.
    duo.links[1].refuse().await;
    refused(
        &Site::pair(&b, &["promote"], "a\njamais seul\n"),
        "Une machine qui répond",
    );
    duo.links[1].silence().await;
    refused(&Site::pair(&b, &["promote"], "b\n"), "non confirmé");
    refused(&Site::pair(&b, &["promote"], "a\noui\n"), "non confirmé");
    assert!(!listens(b.tunnel) && core_b.count(ACTIVE) == 0);
    let asked = Instant::now();
    let out = ok(&Site::pair(&b, &["promote"], "a\njamais seul\n"));
    assert!(out.contains("Ce nœud est primaire"), "{out}");
    core_b.wait("\"core.started\"", 1);
    wait_for("the tunnel of b", || listens(b.tunnel));
    eprintln!(
        "promoted and serving {:?} after the command, {:?} after the loss",
        asked.elapsed(),
        lost_at.elapsed()
    );
    let (_tunnel, term_b) = duo.dial(&b).await.unwrap();
    assert!(term_b > term_a, "{term_b} after {term_a}");

    let records = duo.verified(&b);
    let written: std::collections::HashSet<u64> = records
        .iter()
        .filter(|r| r.event == "agent.reports_lost")
        .filter_map(|r| number(r, field::LOST_COUNT))
        .collect();
    let missing = reports.iter().filter(|id| !written.contains(id)).count();
    assert_eq!(missing, 0, "out of {}", reports.len());
    let pool_b = Site::pool(&b).await;
    for mark in &marks {
        assert!(chain_contains(&pool_b, mark).await, "a record is lost");
    }
    eprintln!(
        "{} notices and {} records acknowledged by a, all on b",
        reports.len(),
        marks.len()
    );
    let activations: Vec<_> = records
        .iter()
        .filter(|r| r.event == "core.node_activated")
        .map(|r| {
            (
                number(r, field::TERM).unwrap(),
                flag(r, field::CLEAN).unwrap(),
            )
        })
        .collect();
    assert_eq!(activations, [(term_a, true), (term_b, false)]);

    // The former active node restarts alone: PostgreSQL is still a primary
    // there, and nothing on that machine knows better.
    duo.pg[0] = Some(duo.site.start_postgresql(&a));
    duo.relay[0] = Some(Site::start_relay(&a));
    let heads = || sql(&duo.site, &a, "SELECT count(*) FROM audit_head");
    let before = heads();
    let activated = std::fs::read_to_string(a.dir.join("core.log")).unwrap();
    let activated = activated.matches(ACTIVE).count();
    let mut core_a = Core::start(&a);
    core_a.wait("\"core.activation_waiting\"", 1);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!listens(a.tunnel) && !listens(a.enrollment));
    assert_eq!(core_a.count(ACTIVE), activated, "{}", core_a.text());
    assert_eq!(before, heads(), "a head was signed");

    // The network is back: still nothing, and no way to go on alone.
    duo.restore_links().await;
    refused(&Site::pair(&a, &["solo"], "b\n"), "rejoin");
    refused(
        &Site::pair(&a, &["promote"], "b\njamais seul\n"),
        "Une machine qui répond",
    );
    assert!(!listens(a.tunnel));

    // Its return, as the account of PostgreSQL.
    let rejoin = |typed: &str| {
        let mut command = Command::new(OSTENA);
        if duo.site.postgres.uid != duo.site.own.uid {
            command
                .uid(duo.site.postgres.uid)
                .gid(duo.site.postgres.gid);
        }
        let mut child = command
            .args(["core", "pair", "rejoin", "--config", &a.config()])
            .args(["--relay-account", &duo.site.own.name])
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
        child.wait_with_output().unwrap()
    };
    refused(&rejoin("b\n"), "non confirmé");
    let out = ok(&rejoin("a\n"));
    assert!(out.contains("Copie en place"), "{out}");
    duo.pg[0].take().unwrap().0.wait().unwrap();
    duo.pg[0] = Some(duo.site.start_postgresql(&a));
    // Same process: it became passive by itself.
    core_a.wait("PostgreSQL est la réplique", 1);
    ok(&Site::pair(&a, &["init"], ""));
    Duo::end_solo(&b);
    duo.wait_covered();
    refused(&rejoin("a\n"), "suit déjà");
    assert!(!listens(a.tunnel) && listens(b.tunnel));

    // The other way round, b stopped in order: the next activation is clean.
    core_b.stop();
    pool_b.close().await;
    for process in [duo.pg[1].take(), duo.relay[1].take()] {
        process.unwrap().kill();
    }
    duo.links[0].silence().await;
    ok(&Site::pair(&a, &["promote"], "b\njamais seul\n"));
    wait_for("the tunnel of a", || listens(a.tunnel));
    let (_tunnel, term) = duo.dial(&a).await.unwrap();
    assert!(term > term_b);
    let records = duo.verified(&a);
    let last = records
        .iter()
        .rfind(|r| r.event == "core.node_activated")
        .unwrap();
    assert_eq!(flag(last, field::CLEAN), Some(true));
    core_a.stop();
}

/// The agent is given both addresses once, and nobody touches it: the
/// promotion alone brings it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_finds_the_promoted_core_by_itself() {
    let Some(bin) = postgresql() else { return };
    let mut duo = Duo::new(bin).await;
    // The way to a, silent once its machine is off.
    let mut to_a = Link::new(duo.site.a.tunnel).await;
    let (a, b) = (to_a.port, duo.site.b.tunnel);
    // Before the cores, which read the registry of agents when they start.
    let agent = Agent::start(&duo.site, [a, b]);
    let mut core_b = Core::start(&duo.site.b);
    core_b.wait(PASSIVE, 1);
    let mut core_a = Core::start(&duo.site.a);
    core_a.wait("\"core.started\"", 1);
    agent.wait_connected(a);
    let term_a = agent.term();
    assert!(term_a > 0);
    // On b before a is lost: the agent and its certificate.
    duo.wait_covered();

    duo.lose(0, core_a).await;
    to_a.silence().await;
    let lost_at = Instant::now();
    // Long enough for the wait between two attempts to reach its longest.
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(!agent.connected(b));
    ok(&Site::pair(&duo.site.b, &["promote"], "a\njamais seul\n"));
    core_b.wait("\"core.started\"", 1);
    let serving = Instant::now();
    agent.wait_connected(b);
    eprintln!(
        "agent connected to b {:?} after b serves, {:?} after the loss of a",
        serving.elapsed(),
        lost_at.elapsed()
    );
    // The longest wait, one attempt that ended just before, one more.
    assert!(serving.elapsed() < Duration::from_secs(16));
    assert!(agent.term() > term_a);
    let status = agent.status();
    assert!(
        status.contains(&format!("Core : 127.0.0.1:{b}")),
        "{status}"
    );
    core_b.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_left_behind_is_never_promoted() {
    let Some(bin) = postgresql() else { return };
    let mut duo = Duo::new(bin).await;
    let promote = |duo: &Duo| Site::pair(&duo.site.b, &["promote"], "a\njamais seul\n");
    // PostgreSQL of b is stopped; its relay hears that a goes on alone.
    let pg_b = duo.pg[1].take().unwrap();
    duo.site.stop_postgresql(&duo.site.b, pg_b);
    let out = ok(&Site::pair(&duo.site.a, &["solo"], "b\n"));
    assert!(!out.contains("PAS PU"), "{out}");
    let pool = Site::pool(&duo.site.a).await;
    assert!(write(&pool, mark(5, 1)).await, "acknowledged by a alone");
    pool.close().await;

    // Then a is lost, and b comes back: its own copy says that it was
    // required, its relay remembers better.
    for process in [duo.pg[0].take(), duo.relay[0].take()] {
        process.unwrap().kill();
    }
    duo.links[1].silence().await;
    duo.relay[1].take().unwrap().kill();
    duo.relay[1] = Some(Site::start_relay(&duo.site.b));
    duo.pg[1] = Some(duo.site.start_postgresql(&duo.site.b));
    refused(&promote(&duo), "a prévenu ce nœud");
    let (covered, state) = Site::status(&duo.site.b);
    assert!(!covered && state["database"]["solo"] == false, "{state}");

    // a repaired, b follows while a is still alone: b reads it in its copy.
    duo.pg[0] = Some(duo.site.start_postgresql(&duo.site.a));
    duo.relay[0] = Some(Site::start_relay(&duo.site.a));
    duo.links[1].open().await;
    wait_for("the copy to say so", || {
        Site::status(&duo.site.b).1["database"]["solo"] == true
    });
    // Once required again, it may be promoted.
    Duo::end_solo(&duo.site.a);
    duo.wait_covered();
    for process in [duo.pg[0].take(), duo.relay[0].take()] {
        process.unwrap().kill();
    }
    duo.links[1].silence().await;
    ok(&promote(&duo));
    let pool = Site::pool(&duo.site.b).await;
    assert!(chain_contains(&pool, &mark(5, 1)).await);
    pool.close().await;
}

/// Blocks the insertion of the records of one event, until the test says.
struct Gate<'a> {
    site: &'a Site,
    /// A session that holds the lock until its input ends.
    held: Running,
}

impl<'a> Gate<'a> {
    fn close(site: &'a Site, event: &str) -> Self {
        sql(
            site,
            &site.a,
            &format!(
                "CREATE OR REPLACE FUNCTION test_gate() RETURNS trigger LANGUAGE plpgsql AS $$ \
                 BEGIN IF position(convert_to('{event}', 'UTF8') IN NEW.body) > 0 THEN \
                 PERFORM pg_advisory_xact_lock_shared(41); END IF; RETURN NEW; END $$; \
                 CREATE OR REPLACE TRIGGER test_gate BEFORE INSERT ON audit_record \
                 FOR EACH ROW EXECUTE FUNCTION test_gate()"
            ),
        );
        let mut held = psql(site, &site.a)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let input = held.stdin.as_mut().unwrap();
        writeln!(input, "SELECT pg_advisory_lock(41);").unwrap();
        let gate = Self {
            site,
            held: Running(held),
        };
        gate.wait("the gate", &Self::locks(true));
        gate
    }

    fn locks(granted: bool) -> String {
        format!(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = 0 \
             AND objid = 41 AND granted = {granted}"
        )
    }

    fn wait(&self, what: &str, query: &str) {
        wait_for(what, || sql(self.site, &self.site.a, query) == "1");
    }

    /// The writer is at the gate.
    fn reached(&self, event: &str) {
        self.wait(event, &Self::locks(false));
    }

    /// Lets every writer go.
    fn release(mut self) {
        drop(self.held.0.stdin.take());
        assert!(self.held.0.wait().unwrap().success());
    }

    /// Lets the writer go up to its COMMIT, which waits for the standby:
    /// written on this disk, acknowledged to nobody.
    fn open(mut self) {
        drop(self.held.0.stdin.take());
        assert!(self.held.0.wait().unwrap().success());
        self.wait(
            "a COMMIT that waits for the standby",
            "SELECT count(*) FROM pg_stat_activity WHERE wait_event = 'SyncRep'",
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_core_killed_between_a_write_and_its_acknowledgement_forks_nothing() {
    let Some(bin) = postgresql() else { return };
    let mut duo = Duo::new(bin).await;
    let acknowledged = Arc::<Mutex<Vec<u64>>>::default();
    // In the order in which a first start writes them, then one written for
    // an agent.
    let events = [
        "core.node_activated",
        "audit.signing_started",
        "grant.key_activated",
        "core.started",
        "agent.reports_lost",
    ];
    for (i, event) in events.into_iter().enumerate() {
        let gate = Gate::close(&duo.site, event);
        let core = Core::start(&duo.site.a);
        let agent = if event == "agent.reports_lost" {
            wait_for("the tunnel", || listens(duo.site.a.tunnel));
            let (tunnel, _) = duo.dial(&duo.site.a).await.unwrap();
            Some(tokio::spawn(report(tunnel, 1, acknowledged.clone())))
        } else {
            None
        };
        gate.reached(event);
        // The tunnel listener is bound, not served yet, for core.started.
        if !matches!(event, "core.started" | "agent.reports_lost") {
            assert!(!listens(duo.site.a.tunnel), "served before {event}");
        }
        duo.links[1].silence().await;
        gate.open();
        tokio::time::sleep(Duration::from_millis(300)).await;
        core.kill();
        if let Some(agent) = agent {
            tokio::time::timeout(WAIT, agent).await.unwrap().unwrap();
        }
        assert!(
            acknowledged.lock().unwrap().is_empty(),
            "acknowledged alone"
        );
        // The last time, the node is lost with its orphan record.
        if i + 1 < events.len() {
            duo.links[1].open().await;
            duo.wait_covered();
        }
    }
    for process in [duo.pg[0].take(), duo.relay[0].take()] {
        process.unwrap().kill();
    }
    ok(&Site::pair(&duo.site.b, &["promote"], "a\njamais seul\n"));
    let mut core_b = Core::start(&duo.site.b);
    core_b.wait("\"core.started\"", 1);
    let records = duo.verified(&duo.site.b);
    let count = |event: &str| records.iter().filter(|r| r.event == event).count();
    // Written but not acknowledged: kept when the node came back, absent
    // from the other one when it did not.
    assert_eq!(count("core.node_activated"), events.len() + 1);
    assert_eq!(count("grant.key_activated"), 1);
    assert_eq!(count("agent.reports_lost"), 0);
    let mut terms: Vec<_> = records
        .iter()
        .filter(|r| r.event == "core.node_activated")
        .map(|r| number(r, field::TERM).unwrap())
        .collect();
    let written = terms.clone();
    terms.sort_unstable();
    terms.dedup();
    assert_eq!(terms, written, "each term above the former ones");
    core_b.stop();
}

/// Node a of a pair, alone: declared so.
fn alone(bin: PathBuf) -> (Running, Site) {
    let site = Site::new(bin);
    install_keys(&site);
    let pin = identity(&site.pki, &site.a, "pair");
    site.configure(&site.a, "pair", site.b.port, &pin);
    let pg = first_node(&site);
    (pg, site)
}

#[test]
fn two_cores_on_one_database_are_never_active_together() {
    let Some(bin) = postgresql() else { return };
    let (_pg, site) = alone(bin);
    let a = &site.a;
    // The same node twice, as after a wrong manual start.
    let second = a.path("second.toml");
    let config = std::fs::read_to_string(a.config()).unwrap();
    let (tunnel, enrollment) = (free_port(), free_port());
    std::fs::write(
        &second,
        config
            .replace(&format!(":{}\"", a.tunnel), &format!(":{tunnel}\""))
            .replace(&format!(":{}\"", a.enrollment), &format!(":{enrollment}\"")),
    )
    .unwrap();
    let mut cores = [Core::start(a), Core::start_with(a, &second, "second.log")];
    wait_for("one active core", || listens(a.tunnel) || listens(tunnel));
    let first = usize::from(listens(tunnel));
    let ports = [a.tunnel, tunnel];
    cores[1 - first].wait("\"core.activation_waiting\"", 1);
    std::thread::sleep(Duration::from_secs(2));
    assert!(listens(ports[first]) && !listens(ports[1 - first]));
    assert_eq!(cores[1 - first].count(ACTIVE), 0);
    let [one, two] = cores;
    let (winner, mut waiting) = if first == 0 { (one, two) } else { (two, one) };
    winner.kill();
    waiting.wait("\"core.started\"", 1);
    wait_for("the second core", || listens(ports[1 - first]));
    waiting.stop();
}

#[test]
fn a_core_that_loses_its_database_stops_at_once_and_comes_back_passive() {
    let Some(bin) = postgresql() else { return };
    let (mut pg, site) = alone(bin);
    let a = &site.a;
    let mut core = Core::start(a);
    core.wait("\"core.started\"", 1);
    wait_for("the tunnel", || listens(a.tunnel));
    let pid = core.running.0.id();
    let halted = |core: &Core, what: &str| {
        let start = Instant::now();
        while listens(a.tunnel) {
            assert!(start.elapsed() < HALTED, "still serving: {}", core.text());
            std::thread::sleep(Duration::from_millis(5));
        }
        eprintln!("{what}: closed after {:?}", start.elapsed());
    };

    // PostgreSQL stopped, in order: its sessions are cut.
    ok(&site
        .program("pg_ctl")
        .args(["-D", &Site::data(a), "-m", "fast", "-W", "stop"])
        .output()
        .unwrap());
    halted(&core, "PostgreSQL stopped");
    pg.0.wait().unwrap();
    core.wait(PASSIVE, 1);
    pg = site.start_postgresql(a);
    core.wait("\"core.started\"", 2);

    // Its lock alone is lost: another core could take it.
    wait_for("the tunnel", || listens(a.tunnel));
    let ended = sql(
        &site,
        a,
        &format!(
            "SELECT count(pg_terminate_backend(pid)) FROM pg_locks WHERE locktype = 'advisory' \
             AND granted AND (classid::bigint << 32 | objid::bigint) = {}",
            ostena_core::node::ACTIVE_LOCK_KEY
        ),
    );
    assert_eq!(ended, "1");
    halted(&core, "lock lost");
    core.wait("\"core.started\"", 3);

    // PostgreSQL frozen: it answers nothing, and closes nothing.
    wait_for("the tunnel", || listens(a.tunnel));
    let signal = |name: &str| {
        ok(&Command::new("pkill")
            .args([name, "-P", &pg.0.id().to_string()])
            .output()
            .unwrap());
    };
    signal("-STOP");
    let start = Instant::now();
    while listens(a.tunnel) {
        assert!(start.elapsed() < Duration::from_secs(5), "{}", core.text());
        std::thread::sleep(Duration::from_millis(10));
    }
    eprintln!("PostgreSQL frozen: closed after {:?}", start.elapsed());
    signal("-CONT");
    core.wait("\"core.started\"", 4);
    assert_eq!(core.running.0.id(), pid);
    assert!(core.running.0.try_wait().unwrap().is_none(), "same process");
    assert_eq!(core.count(ACTIVE), 4);
    core.stop();
}
