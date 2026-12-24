//! The automatic failover decided by a witness (ADR-0041, section 3 and
//! « Essais exigés »): three machines, as network namespaces that
//! `tests/pair/witness-lab.sh` makes, the real binary and the real failover
//! tool, two writers that note what is acknowledged, and an observer that
//! looks at both cores every 20 ms.
//!
//! Skipped outside of that script: it needs root and its namespaces.

use ostena_audit::Record;

use super::active::{install_keys, verified};
use super::*;

const SUBNET: &str = "10.84.0";
const RELAY_PORT: u16 = 8447;
const PG_PORT: u16 = 5432;
const PAIR: &str = "ostena_pair";
/// Where each machine sees the socket of its own PostgreSQL: the same path
/// on all, as on real ones, since a node takes the settings of the other
/// one with its data.
const SOCKETS: &str = "/run/postgresql";
/// Longest time without any active core, once a node is lost: well under
/// the minute of the criterion 4 of the plan.
const FAILOVER: Duration = Duration::from_secs(45);
/// Longest return of a node, its copy included.
const RETURN: Duration = Duration::from_secs(120);

/// One machine: a namespace, and the services systemd would keep up.
struct Machine {
    node: Node,
    address: String,
    /// Keeps `/proc/<pid>/net` of the namespace readable.
    anchor: Running,
    postgres: Account,
    pair: Account,
    ostena: PathBuf,
}

#[derive(Clone, Copy, PartialEq)]
enum Who {
    Root,
    Postgres,
    Relay,
}

impl Machine {
    fn new(site: &Site, ostena: &Path, name: &'static str, last: u8) -> Self {
        let dir = site.dir.join(name);
        for sub in ["pg", "keys"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let anchor = Command::new("ip")
            .args(["netns", "exec", &format!("lab-{name}"), "sleep", "infinity"])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let machine = Self {
            node: Node {
                name,
                dir,
                port: RELAY_PORT,
                tunnel: 8443,
                enrollment: 8444,
            },
            address: format!("{SUBNET}.{last}"),
            anchor: Running(anchor),
            postgres: site.postgres.clone(),
            pair: account(|name, _| name == PAIR).expect("the account of the relay"),
            ostena: ostena.to_owned(),
        };
        let own = |sub: &str, a: &Account| {
            std::fs::create_dir_all(machine.node.dir.join(sub)).unwrap();
            chown(machine.node.dir.join(sub), Some(a.uid), Some(a.gid)).unwrap();
        };
        own("pg", &machine.postgres);
        own("run", &machine.pair);
        own("relay-state", &machine.pair);
        machine
    }

    fn command(&self, who: Who, program: &Path) -> Command {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", &format!("lab-{}", self.node.name)]);
        // Each command has a mount namespace of its own.
        command
            .args([
                "/bin/sh",
                "-ec",
                "mount --bind \"$0\" \"$1\"; shift; exec \"$@\"",
            ])
            .args([self.node.path("pg").as_str(), SOCKETS]);
        let account = match who {
            Who::Root => None,
            Who::Postgres => Some(&self.postgres),
            Who::Relay => Some(&self.pair),
        };
        if let Some(a) = account {
            command.args(["setpriv", "--clear-groups"]);
            command.arg(format!("--reuid={}", a.uid));
            command.arg(format!("--regid={}", a.gid));
        }
        command
            .arg(program)
            .current_dir("/")
            .env_clear()
            .env("LC_ALL", "C.UTF-8")
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("CREDENTIALS_DIRECTORY", self.node.dir.join("credentials"));
        command
    }

    /// `ostena …` on this machine, with `stdin` typed.
    fn ostena(&self, who: Who, args: &[&str], stdin: &str) -> Output {
        let mut child = self
            .command(who, &self.ostena)
            .args(args)
            .args(["--config", &self.node.config()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        child.wait_with_output().unwrap()
    }

    /// The same, to look at its database from outside of the machine.
    fn outside(&self) -> Node {
        let dir = self.node.dir.join("outside");
        std::fs::create_dir_all(&dir).unwrap();
        let outside = Node {
            name: self.node.name,
            dir,
            port: self.node.port,
            tunnel: self.node.tunnel,
            enrollment: self.node.enrollment,
        };
        let config = std::fs::read_to_string(self.node.config()).unwrap();
        let config = config.replace(
            &format!("socket_dir = \"{SOCKETS}\""),
            &format!("socket_dir = \"{}\"", self.node.path("pg")),
        );
        std::fs::write(outside.config(), config).unwrap();
        outside
    }

    fn log(&self, service: &str) -> PathBuf {
        self.node.dir.join(format!("{service}.log"))
    }

    fn logged(&self, service: &str) -> String {
        std::fs::read_to_string(self.log(service)).unwrap_or_default()
    }

    /// Starts a service, started again when it ends, as its unit does.
    fn start(&self, service: &str) {
        let (who, args): (_, &[&str]) = match service {
            "relay" => (Who::Relay, &["pair", "run"]),
            "witness" => (Who::Postgres, &["witness", "run"]),
            "follow" => (Who::Postgres, &["witness", "follow"]),
            _ => (Who::Root, &["core", "run"]),
        };
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log(service))
            .unwrap();
        let child = self
            .command(who, Path::new("/bin/sh"))
            .args(["-c", "while :; do \"$@\"; sleep 1; done", service])
            .arg(&self.ostena)
            .args(args)
            .args(["--config", &self.node.config()])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .process_group(0)
            .spawn()
            .unwrap();
        // Ended by `stop`, or with its machine.
        std::thread::spawn(move || {
            let mut child = child;
            let _ = child.wait();
        });
    }

    fn start_all(&self) {
        self.start("relay");
        self.start("witness");
        if self.node.name != "w" {
            self.start("follow");
            self.start("core");
        }
    }

    /// The processes of this machine, but the anchor: (pid, command line).
    fn processes(&self) -> Vec<(u32, String)> {
        let out = Command::new("ip")
            .args(["netns", "pids", &format!("lab-{}", self.node.name)])
            .output()
            .unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .filter(|pid| *pid != self.anchor.0.id())
            .filter_map(|pid| {
                let line = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
                Some((pid, String::from_utf8_lossy(&line).replace('\0', " ")))
            })
            .collect()
    }

    /// The processes of its PostgreSQL.
    fn postgresql(&self) -> Vec<u32> {
        self.processes()
            .into_iter()
            .filter(|(pid, line)| {
                line.contains("postgres")
                    && !line.contains("pg_autoctl")
                    && std::fs::read_to_string(format!("/proc/{pid}/comm"))
                        .is_ok_and(|c| c.trim() == "postgres")
            })
            .map(|(pid, _)| pid)
            .collect()
    }

    fn signal(signal: &str, pids: &[u32]) {
        if !pids.is_empty() {
            let _ = Command::new("kill")
                .arg(signal)
                .args(pids.iter().map(u32::to_string))
                .stderr(Stdio::null())
                .status();
        }
    }

    /// Stops a service in order.
    fn stop(&self, service: &str) {
        let args = match service {
            "relay" => " pair run ",
            "witness" => " witness run ",
            "follow" => " witness follow ",
            _ => " core run ",
        };
        let pids = |supervisor: bool| -> Vec<u32> {
            self.processes()
                .into_iter()
                .filter(|(_, l)| {
                    l.contains("while :; do") == supervisor
                        && (l.contains(args)
                            || (service == "witness" && l.contains("pg_autoctl run")))
                })
                .map(|(pid, _)| pid)
                .collect()
        };
        Self::signal("-KILL", &pids(true));
        Self::signal("-TERM", &pids(false));
        wait_for("the end of a service", || pids(false).is_empty());
    }

    /// Everything dies at once, and the machine leaves the network.
    fn lose(&self) {
        self.unplug();
        for _ in 0..3 {
            let pids: Vec<u32> = self.processes().into_iter().map(|(pid, _)| pid).collect();
            Self::signal("-KILL", &pids);
        }
        wait_for("the end of a machine", || {
            self.processes().iter().all(|(_, line)| line.is_empty())
        });
    }

    /// Writes in the database of the witness, on its machine.
    fn decide(&self, site: &Site, sql: &str) -> Output {
        self.command(Who::Postgres, &site.bin.join("psql"))
            .args(["-X", "-At", "-v", "ON_ERROR_STOP=1"])
            .args(["-d", "pg_auto_failover"])
            .args(["-h", SOCKETS, "-c", sql])
            .output()
            .unwrap()
    }

    /// Everything this machine sends or expects is lost, without a word.
    fn unplug(&self) {
        link(&["set", &format!("to-{}", self.node.name), "nomaster"]);
    }

    fn plug(&self) {
        link(&["set", &format!("to-{}", self.node.name), "master", "lab"]);
    }

    /// Cuts, or gives back, the link to one other machine.
    fn cut(&self, other: &Machine, cut: bool) {
        let ns = format!("lab-{}", self.node.name);
        let mut args = vec!["-n", &ns, "neigh"];
        if cut {
            args.extend(["replace", &other.address, "lladdr", "02:00:00:00:00:99"]);
            args.extend(["dev", "eth0", "nud", "permanent"]);
        } else {
            args.extend(["del", &other.address, "dev", "eth0"]);
        }
        ok(&Command::new("ip").args(args).output().unwrap());
    }

    /// The addresses and ports that listen in this namespace.
    fn listeners(&self) -> Vec<(String, u16)> {
        let mut found = Vec::new();
        for file in ["tcp", "tcp6"] {
            let path = format!("/proc/{}/net/{file}", self.anchor.0.id());
            let table = std::fs::read_to_string(path).unwrap_or_default();
            found.extend(table.lines().filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                let (address, port) = fields.get(1)?.split_once(':')?;
                (*fields.get(3)? == "0A")
                    .then(|| (address.to_owned(), u16::from_str_radix(port, 16).unwrap()))
            }));
        }
        found
    }

    fn serves(&self) -> bool {
        self.listeners()
            .iter()
            .any(|(_, port)| *port == self.node.tunnel)
    }

    fn status(&self) -> (bool, serde_json::Value) {
        let out = self.ostena(Who::Postgres, &["core", "pair", "status", "--json"], "");
        (
            out.status.success(),
            serde_json::from_slice(&out.stdout).unwrap_or_default(),
        )
    }

    /// The result of `query`, or `None` without a PostgreSQL that answers.
    fn sql(&self, site: &Site, query: &str) -> Option<String> {
        let out = Command::new("timeout")
            .arg("5")
            .arg(site.bin.join("psql"))
            .args(["-XAtq", "-U", "postgres", "-d", "ostena", "-h"])
            .arg(self.node.path("pg"))
            .args(["-c", query])
            .output()
            .unwrap();
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).unwrap().trim().to_owned())
    }
}

fn link(args: &[&str]) {
    ok(&Command::new("ip").arg("link").args(args).output().unwrap());
}

/// What the writers and the observer saw.
#[derive(Default)]
struct Seen {
    /// Acknowledged: by which node, when, what.
    acknowledged: Vec<(usize, Instant, [u8; 32])>,
    /// The core that serves, since when; and each change.
    active: Vec<(Option<usize>, Instant)>,
    /// Both at once: never.
    both: usize,
    /// When the PostgreSQL of each node was last seen listening.
    listened: [Option<Instant>; 2],
}

struct Lab {
    seen: Arc<Mutex<Seen>>,
    ended: Arc<AtomicBool>,
    /// The writers rest while the chain is read: its last records wait for
    /// their signed head.
    paused: Arc<AtomicBool>,
    report: Vec<String>,
    // The processes before the directory of the site.
    machines: [Machine; 3],
    site: Site,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::SeqCst);
        for m in &self.machines {
            if std::thread::panicking() {
                for service in ["relay", "witness", "follow", "core"] {
                    let text = m.logged(service);
                    let lines: Vec<&str> = text.lines().collect();
                    eprintln!("==== {} {service}", m.node.name);
                    for line in &lines[lines.len().saturating_sub(40)..] {
                        eprintln!("{line}");
                    }
                }
            }
            let pids: Vec<u32> = m.processes().into_iter().map(|(pid, _)| pid).collect();
            Machine::signal("-KILL", &pids);
        }
        for line in &self.report {
            eprintln!("{line}");
        }
    }
}

const OTHER: [usize; 2] = [1, 0];

impl Lab {
    /// A pair in the manual mode, covered, then handed over to its witness.
    fn new(bin: PathBuf) -> Self {
        let site = Site::new(bin);
        // The accounts of the services cannot reach the build directory.
        let ostena = site.dir.join("ostena");
        std::fs::copy(OSTENA, &ostena).unwrap();
        install_keys(&site);
        let machines = [("a", 1), ("b", 2), ("w", 3)]
            .map(|(name, last)| Machine::new(&site, &ostena, name, last));
        let pins = [0, 1, 2].map(|i| {
            let node = &machines[i].node;
            let pin = identity(&site.pki, node, "pair");
            let pair = &machines[i].pair;
            chown(node.path("pair.key"), Some(pair.uid), Some(pair.gid)).unwrap();
            hex(&pin)
        });
        for (i, m) in machines.iter().enumerate() {
            // As a former test may have left it.
            m.plug();
            configure(&site, m, i, &machines, &pins);
        }
        let lab = Self {
            seen: Arc::default(),
            ended: Arc::default(),
            paused: Arc::default(),
            report: Vec::new(),
            machines,
            site,
        };
        lab.manual_mode();
        lab.hand_over();
        lab
    }

    fn manual_mode(&self) {
        let (site, [a, b, _]) = (&self.site, &self.machines);
        site.create_cluster(&a.node);
        let data = PathBuf::from(Site::data(&a.node));
        let mut settings = std::fs::OpenOptions::new()
            .append(true)
            .open(data.join("postgresql.conf"))
            .unwrap();
        writeln!(settings, "unix_socket_directories = '{SOCKETS}'").unwrap();
        // As the guide says: the product adds nothing to these files.
        std::fs::write(
            data.join("pg_hba.conf"),
            "local replication ostena_repl peer map=ostena_pair\n\
             local replication pgautofailover_replicator peer map=ostena_pair\n\
             local postgres pgautofailover_replicator peer map=ostena_pair\n\
             host postgres pgautofailover_monitor 127.0.0.0/8 trust\n\
             host all all 127.0.0.0/8 reject\n\
             local all all peer map=test\n",
        )
        .unwrap();
        std::fs::write(
            data.join("pg_ident.conf"),
            "ostena_pair ostena_pair ostena_repl\n\
             ostena_pair ostena_pair pgautofailover_replicator\n\
             test root all\ntest postgres all\n",
        )
        .unwrap();
        self.pg_ctl(a, "start");
        for args in [["core", "db", "init"].as_slice(), &["core", "migrate"]] {
            ok(&a.ostena(Who::Root, args, ""));
        }
        ok(&a.ostena(Who::Postgres, &["core", "pair", "init"], ""));
        self.pg_ctl(a, "restart");
        for m in &self.machines {
            m.start("relay");
        }
        wait_for("the relays", || {
            self.machines
                .iter()
                .all(|m| m.listeners().iter().any(|(_, port)| *port == RELAY_PORT))
        });
        wait_for("the first copy", || {
            let _ = std::fs::remove_dir_all(Site::data(&b.node));
            b.command(Who::Postgres, &site.bin.join("pg_basebackup"))
                .arg("-d")
                .arg(format!(
                    "host={} user=ostena_repl requirepeer={PAIR} application_name=b",
                    b.node.path("run")
                ))
                .args(["-D", &Site::data(&b.node), "-S", "ostena_pair"])
                .args(["-X", "stream", "-R", "-c", "fast"])
                .status()
                .unwrap()
                .success()
        });
        self.pg_ctl(b, "start");
        ok(&b.ostena(Who::Postgres, &["core", "pair", "init"], ""));
        wait_for("the standby", || {
            a.ostena(Who::Postgres, &["core", "pair", "solo", "--end"], "")
                .status
                .success()
        });
        // The witness is configured, and answers nothing yet.
        let (_, status) = a.status();
        assert!(status["witness"].is_null(), "{status}");
    }

    fn pg_ctl(&self, m: &Machine, action: &str) {
        let log = m.node.path("pg/server.log");
        let out = m
            .command(Who::Postgres, &self.site.bin.join("pg_ctl"))
            .args(["-D", &Site::data(&m.node), "-l", &log, "-m", "fast", "-w"])
            .arg(action)
            .output()
            .unwrap();
        if !out.status.success() {
            eprintln!("{}", std::fs::read_to_string(&log).unwrap_or_default());
        }
        ok(&out);
    }

    fn hand_over(&self) {
        let [a, b, w] = &self.machines;
        ok(&w.ostena(Who::Postgres, &["witness", "init"], ""));
        refused(
            &w.ostena(Who::Postgres, &["witness", "init"], ""),
            "existe déjà",
        );
        w.start("witness");
        ok(&a.ostena(Who::Postgres, &["witness", "prepare"], ""));
        refused(
            &a.ostena(Who::Postgres, &["witness", "join"], ""),
            "tourne encore",
        );
        self.pg_ctl(a, "stop");
        self.pg_ctl(b, "stop");
        for m in [a, b] {
            // The witness may still be starting.
            let joined = m.ostena(Who::Postgres, &["witness", "join"], "");
            ok(&joined);
            m.start("witness");
            m.start("follow");
            m.start("core");
        }
        self.covered(RETURN);
    }

    /// Until the three machines say that one more failure is covered.
    fn covered(&self, limit: Duration) -> Duration {
        let start = Instant::now();
        loop {
            let states = [0, 1].map(|i| self.machines[i].status());
            if states.iter().all(|(covered, _)| *covered) && self.active().is_some() {
                return start.elapsed();
            }
            assert!(start.elapsed() < limit, "not covered: {states:#?}");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Covered, and nothing left to decide. After a failure, replication may
    /// be back before the witness has drawn the consequences of the loss: it
    /// then lets the active node go on alone, and restarts the other one.
    fn settled(&self) {
        let quiet = "SELECT bool_and(goalstate = reportedstate AND health = 1 \
                     AND goalstate IN ('primary', 'secondary')) FROM pgautofailover.node";
        let start = Instant::now();
        let mut since = None;
        loop {
            assert!(start.elapsed() < FAILOVER, "the witness still decides");
            let out = self.machines[2].decide(&self.site, quiet);
            if String::from_utf8_lossy(&out.stdout).trim() == "t" {
                if since.get_or_insert_with(Instant::now).elapsed() > Duration::from_secs(4) {
                    break;
                }
            } else {
                since = None;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        self.covered(RETURN);
    }

    fn active(&self) -> Option<usize> {
        [0, 1].into_iter().find(|i| self.machines[*i].serves())
    }

    /// Writers on both nodes: whoever answers acknowledges.
    fn load(&self) {
        for i in 0..2 {
            let (seen, ended) = (self.seen.clone(), self.ended.clone());
            let paused = self.paused.clone();
            let config = std::fs::read_to_string(self.machines[i].node.config()).unwrap();
            let mut database = Config::from_toml_str(&config)
                .unwrap()
                .core
                .unwrap()
                .database;
            database.socket_dir = self.machines[i].node.path("pg").into();
            database.user = "postgres".into();
            database.max_connections = 1;
            tokio::spawn(async move {
                let mut n = 0;
                while !ended.load(Ordering::SeqCst) {
                    let Ok(pool) = db::connect(&database, Mode::Development, Role::Login).await
                    else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    loop {
                        while paused.load(Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        n += 1;
                        let mark = mark(u32::try_from(i).unwrap() + 1, n);
                        if !write(&pool, mark).await {
                            break;
                        }
                        seen.lock()
                            .unwrap()
                            .acknowledged
                            .push((i, Instant::now(), mark));
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    // Not waited for: a frozen PostgreSQL closes nothing.
                    tokio::spawn(async move { pool.close().await });
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });
        }
        let (seen, ended) = (self.seen.clone(), self.ended.clone());
        let tunnel = self.machines[0].node.tunnel;
        let tables = [0, 1].map(|i| format!("/proc/{}/net/tcp", self.machines[i].anchor.0.id()));
        std::thread::spawn(move || {
            let port = format!(":{tunnel:04X} ");
            // Its own loopback address: the relay listens on the others.
            let own = [1, 2].map(|i| format!(" 0{i}54007F:{PG_PORT:04X} "));
            while !ended.load(Ordering::SeqCst) {
                let looks = [0, 1].map(|i| {
                    let table = std::fs::read_to_string(&tables[i]).unwrap_or_default();
                    let listens = |text: &str| {
                        table
                            .lines()
                            .any(|l| l.contains(text) && l.contains(" 0A "))
                    };
                    (listens(&port), listens(&own[i]))
                });
                let serves = looks.map(|(core, _)| core);
                let active = serves.iter().position(|s| *s);
                let mut seen = seen.lock().unwrap();
                for (i, (_, postgresql)) in looks.into_iter().enumerate() {
                    if postgresql {
                        seen.listened[i] = Some(Instant::now());
                    }
                }
                if serves == [true, true] {
                    seen.both += 1;
                }
                if seen.active.last().map(|(a, _)| *a) != Some(active) {
                    seen.active.push((active, Instant::now()));
                }
                drop(seen);
                std::thread::sleep(Duration::from_millis(20));
            }
        });
    }

    /// The first acknowledgement by `node` after `since`, waited for.
    fn written(&self, node: usize, since: Instant, limit: Duration) -> Duration {
        loop {
            let first = self
                .seen
                .lock()
                .unwrap()
                .acknowledged
                .iter()
                .find(|(i, at, _)| *i == node && *at > since)
                .map(|(_, at, _)| *at - since);
            if let Some(after) = first {
                return after;
            }
            assert!(since.elapsed() < limit, "{node} acknowledges nothing");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The first acknowledgement after `since`, and by which node.
    fn written_by_any(&self, since: Instant, limit: Duration) -> (usize, Duration) {
        loop {
            let first = self
                .seen
                .lock()
                .unwrap()
                .acknowledged
                .iter()
                .find(|(_, at, _)| *at > since)
                .map(|(i, at, _)| (*i, *at - since));
            if let Some(first) = first {
                return first;
            }
            assert!(since.elapsed() < limit, "nobody acknowledges anything");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// When the core of `node` serves, after `since`, waited for.
    fn served(&self, node: usize, since: Instant, limit: Duration) -> Duration {
        loop {
            let last = self.seen.lock().unwrap().active.last().copied();
            if let Some((Some(i), at)) = last
                && i == node
            {
                return at.saturating_duration_since(since);
            }
            assert!(since.elapsed() < limit, "the core of {node} never serves");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// When the PostgreSQL of `node` was last seen running, from `since`.
    fn ran_until(&self, node: usize, since: Instant) -> Duration {
        self.seen.lock().unwrap().listened[node]
            .unwrap()
            .saturating_duration_since(since)
    }

    /// The last acknowledgement by `node`, counted from `since`.
    fn last_written(&self, node: usize, since: Instant) -> Option<Duration> {
        let seen = self.seen.lock().unwrap();
        let last = seen.acknowledged.iter().rfind(|(i, _, _)| *i == node)?;
        Some(last.1.saturating_duration_since(since))
    }

    /// Longest time between two acknowledgements since `since`.
    fn longest_pause(&self, since: Instant) -> Duration {
        let seen = self.seen.lock().unwrap();
        let mut last = since;
        let mut longest = Duration::ZERO;
        for (_, at, _) in seen.acknowledged.iter().filter(|(_, at, _)| *at > since) {
            longest = longest.max(*at - last);
            last = *at;
        }
        longest
    }

    /// Nothing is acknowledged, by anyone, for `time`.
    fn silent(&self, time: Duration) {
        let count = || self.seen.lock().unwrap().acknowledged.len();
        let before = count();
        std::thread::sleep(time);
        assert_eq!(count(), before, "acknowledged without a copy");
    }

    /// The same, once what was on its way has arrived.
    fn silent_after(&self, settled: Duration, time: Duration) {
        std::thread::sleep(settled);
        self.silent(time);
    }

    /// What must hold after each scenario: everything acknowledged is on
    /// the active node, in one chain, and there never were two cores.
    fn nothing_lost(&mut self, scenario: &str, text: &str) {
        self.paused.store(true, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(100));
        let active = self.active().expect("an active core");
        let node = &self.machines[active].outside();
        let (marks, both) = {
            let seen = self.seen.lock().unwrap();
            let marks: Vec<[u8; 32]> = seen.acknowledged.iter().map(|(_, _, m)| *m).collect();
            (marks, seen.both)
        };
        let kept: Vec<Vec<u8>> = verified(&self.site, node)
            .iter()
            .flat_map(marks_of)
            .collect();
        self.paused.store(false, Ordering::SeqCst);
        let kept: std::collections::HashSet<&[u8]> = kept.iter().map(Vec::as_slice).collect();
        let lost = marks
            .iter()
            .filter(|m| !kept.contains(m.as_slice()))
            .count();
        let line = format!(
            "| {scenario} | {text} | {} | {lost} | {both} |",
            marks.len()
        );
        eprintln!("{line}");
        self.report.push(line);
        assert_eq!(lost, 0, "{scenario}: acknowledged records are lost");
        assert_eq!(both, 0, "{scenario}: two active cores");
    }

    /// Brings a lost machine back; returns the time until the pair is
    /// covered.
    fn bring_back(&self, i: usize) -> Duration {
        self.machines[i].plug();
        self.machines[i].start_all();
        self.covered(RETURN)
    }

    /// The term of the active core, always above the former ones.
    fn term(&self, former: i64) -> i64 {
        let active = self.active().expect("an active core");
        let (_, status) = self.machines[active].status();
        let term = status["database"]["activation"]["term"].as_i64().unwrap();
        assert!(term > former, "{term} after {former}");
        term
    }
}

/// The marks of the writers in a record.
fn marks_of(record: &Record) -> Vec<Vec<u8>> {
    record
        .fields
        .iter()
        .filter_map(|f| match &f.value {
            ostena_audit::Value::Bytes(b) if b.starts_with(b"PAIR-TEST-MARK") => Some(b.clone()),
            _ => None,
        })
        .collect()
}

fn configure(site: &Site, m: &Machine, i: usize, all: &[Machine; 3], pins: &[String; 3]) {
    let node = &m.node;
    std::fs::write(
        node.dir.join("root.pem"),
        pem_certificate(site.pki.root_anchor().certificate()),
    )
    .unwrap();
    let common = format!(
        "listen = \"{}:{RELAY_PORT}\"\ncertificate = \"{}\"\nprivate_key = {{ file = \"{}\" }}\n\
         connect_timeout_secs = 2\n",
        m.address,
        node.path("pair.pem"),
        node.path("pair.key"),
    );
    let bin = site.bin.display();
    let data = Site::data(node);
    let config = if i == 2 {
        let mut config = format!(
            "mode = \"development\"\n[witness]\nnode = \"w\"\ntls_root_ca = \"{}\"\n\
             postgresql_socket_dir = \"{SOCKETS}\"\ndata_dir = \"{data}\"\n\
             programs = \"{bin}\"\n{common}",
            node.path("root.pem"),
        );
        for (other, pin) in all.iter().zip(pins).take(2) {
            use std::fmt::Write as _;
            let _ = write!(
                config,
                "[[witness.nodes]]\nnode = \"{}\"\naddress = \"{}:{RELAY_PORT}\"\n\
                 fingerprints = [\"{pin}\"]\n",
                other.node.name, other.address
            );
        }
        config
    } else {
        let peer = &all[OTHER[i]];
        format!(
            r#"mode = "development"
[core]
tunnel_listen = "{address}:{tunnel}"
enrollment_listen = "{address}:{enrollment}"
tls_root_ca = "{root}"
tls_certificate = "{server}"
tls_private_key = {{ credential = "server.key" }}
issuing_certificate = "{issuing}"
issuing_private_key = {{ credential = "issuing.key" }}
grant_signing_key = {{ credential = "grant.key" }}
audit = {{ signing_key = {{ credential = "audit.key" }}, head_interval_secs = 1 }}
[core.database]
socket_dir = "{pg}"
user = "ostena_core"
migration_user = "ostena_admin"
[pair]
node = "{name}"
peer_node = "{other}"
peer_address = "{peer_address}:{RELAY_PORT}"
peer_fingerprints = ["{pin}"]
socket_dir = "{run}"
state_dir = "{state}"
{common}[pair.witness]
node = "w"
address = "{witness}:{RELAY_PORT}"
fingerprints = ["{witness_pin}"]
data_dir = "{data}"
programs = "{bin}"
"#,
            address = m.address,
            tunnel = node.tunnel,
            enrollment = node.enrollment,
            root = node.path("root.pem"),
            server = node.path("server.pem"),
            issuing = node.path("issuing.pem"),
            pg = SOCKETS,
            name = node.name,
            other = peer.node.name,
            peer_address = peer.address,
            pin = pins[OTHER[i]],
            run = node.path("run"),
            state = node.path("relay-state"),
            witness = all[2].address,
            witness_pin = pins[2],
        )
    };
    std::fs::write(node.config(), config).unwrap();
}

fn secs(d: Duration) -> String {
    format!("{:.1} s", d.as_secs_f64())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[allow(clippy::too_many_lines, reason = "the trials of the ADR, in order")]
async fn the_witness_decides_and_nothing_acknowledged_is_lost() {
    if std::env::var_os("OSTENA_WITNESS_LAB").is_none() {
        eprintln!("skipped: run by tests/pair/witness-lab.sh");
        return;
    }
    let bin = postgresql().expect("PostgreSQL 16");
    let began = Instant::now();
    let mut lab = Lab::new(bin);
    let version = lab.machines[2].logged("witness");
    eprintln!(
        "pair handed over after {} ; {}",
        secs(began.elapsed()),
        version
            .lines()
            .find(|l| l.contains("version"))
            .unwrap_or("")
    );

    // The commands of the manual mode are the ones of the witness now.
    let a = &lab.machines[0];
    for args in [["pair", "solo"], ["pair", "promote"], ["pair", "init"]] {
        refused(
            &a.ostena(Who::Postgres, &[&["core"], args.as_slice()].concat(), "b\n"),
            "le témoin décide",
        );
    }
    // PostgreSQL listens on the loopback alone, on the three machines.
    for m in &lab.machines {
        for (address, port) in m.listeners() {
            assert!(
                port != PG_PORT || (address.len() == 8 && address.ends_with("7F")),
                "{address}:{port} on {}",
                m.node.name
            );
        }
    }
    // The tool has no superuser over the replication.
    assert_eq!(
        a.sql(
            &lab.site,
            "SELECT count(*) FROM pg_roles WHERE rolsuper AND rolname <> 'postgres'"
        )
        .as_deref(),
        Some("0")
    );
    lab.load();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(lab.active(), Some(0));
    lab.nothing_lost("service normal", "-");

    // 1. The active node is cut off from the two others, and runs. First of
    // all: the tool alone may never stop a primary that was never isolated.
    let term = lab.term(0);
    let at = Instant::now();
    lab.machines[0].unplug();
    let written = lab.written(1, at, FAILOVER);
    // Before the first write of the new one, the former has stopped.
    let stopped = lab.ran_until(0, at);
    let served = lab.served(1, at, FAILOVER);
    let last = lab.last_written(0, at).unwrap();
    assert!(last < written);
    let text = format!(
        "dernier acquitté à {}, ancien PostgreSQL arrêté à {}, écrit ailleurs après {}, core \
         actif après {}",
        secs(last),
        secs(stopped),
        secs(written),
        secs(served)
    );
    lab.nothing_lost("actif isolé", &text);
    assert!(stopped < written, "{text}");
    let term = lab.term(term);
    let at = Instant::now();
    lab.machines[0].plug();
    lab.covered(RETURN);
    let back = secs(at.elapsed());
    lab.nothing_lost("son retour", &format!("paire couverte après {back}"));

    // 2. The role is handed over, on purpose.
    let b = &lab.machines[1];
    let switch = |m: &Machine, to| m.ostena(Who::Postgres, &["witness", "switch", "--to", to], "");
    refused(&switch(&lab.machines[0], "b"), "nœud actif");
    refused(&switch(b, "b"), "l'autre nœud est a");
    refused(&switch(b, "a"), "le core tourne encore");
    let at = Instant::now();
    b.stop("core");
    ok(&switch(b, "a"));
    b.start("core");
    let served = lab.served(0, at, FAILOVER);
    lab.covered(RETURN);
    lab.nothing_lost(
        "bascule voulue",
        &format!(
            "core actif après {}, paire couverte après {}",
            secs(served),
            secs(at.elapsed())
        ),
    );
    let term = lab.term(term);

    // 3. The active node dies.
    assert_eq!(lab.active(), Some(0));
    let at = Instant::now();
    lab.machines[0].lose();
    let written = lab.written(1, at, FAILOVER);
    let served = lab.served(1, at, FAILOVER);
    let text = format!(
        "écrit après {}, core actif après {}",
        secs(written),
        secs(served)
    );
    lab.nothing_lost("perte du nœud actif", &text);
    lab.term(term);
    // It starts again, still cut off: it is not a primary any more, but
    // cannot know it.
    let at = Instant::now();
    lab.machines[0].start_all();
    std::thread::sleep(Duration::from_secs(20));
    assert_eq!(lab.machines[0].sql(&lab.site, "SELECT 1"), None);
    assert!(!lab.machines[0].serves());
    assert!(lab.ran_until(0, at).is_zero());
    lab.nothing_lost("ancien actif relancé isolé", "PostgreSQL et core arrêtés");
    let at = Instant::now();
    lab.machines[0].plug();
    lab.covered(RETURN);
    let back = at.elapsed();
    lab.nothing_lost(
        "son retour",
        &format!("paire couverte après {}", secs(back)),
    );

    // 4. The passive node dies: b goes on, alone.
    assert_eq!(lab.active(), Some(1));
    let at = Instant::now();
    lab.machines[0].lose();
    std::thread::sleep(Duration::from_secs(25));
    lab.written(1, at + Duration::from_secs(20), FAILOVER);
    let pause = lab.longest_pause(at);
    let (covered, status) = lab.machines[1].status();
    assert!(!covered, "{status}");
    assert_eq!(status["database"]["solo"], true, "{status}");
    lab.nothing_lost(
        "perte du nœud passif",
        &format!("écritures en attente {}", secs(pause)),
    );
    let back = lab.bring_back(0);
    lab.nothing_lost(
        "son retour",
        &format!("paire couverte après {}", secs(back)),
    );

    // 5. The witness dies: nothing moves, and the state says it.
    let at = Instant::now();
    lab.machines[2].lose();
    std::thread::sleep(Duration::from_secs(20));
    let pause = lab.longest_pause(at);
    assert_eq!(lab.active(), Some(1));
    let (covered, status) = lab.machines[1].status();
    assert!(
        !covered && status["witness"]["answers"] == false,
        "{status}"
    );
    lab.nothing_lost(
        "perte du témoin",
        &format!("rien ne bascule, pause {}", secs(pause)),
    );

    // 6. Then the passive one: two losses, nothing is acknowledged.
    lab.machines[0].lose();
    std::thread::sleep(Duration::from_secs(1));
    lab.silent(Duration::from_secs(20));
    let at = Instant::now();
    lab.machines[2].plug();
    lab.machines[2].start_all();
    let written = lab.written(1, at, FAILOVER);
    lab.served(1, at, FAILOVER);
    lab.nothing_lost(
        "témoin puis passif perdus",
        &format!(
            "rien d'acquitté ; {} après le retour du témoin",
            secs(written)
        ),
    );
    lab.bring_back(0);

    // 7. The witness, then the active one: no core, until the witness is
    // back.
    lab.machines[2].lose();
    std::thread::sleep(Duration::from_secs(2));
    lab.machines[1].lose();
    lab.silent(Duration::from_secs(20));
    assert_eq!(lab.active(), None);
    let at = Instant::now();
    lab.machines[2].plug();
    lab.machines[2].start_all();
    let written = lab.written(0, at, FAILOVER);
    let served = lab.served(0, at, FAILOVER);
    lab.nothing_lost(
        "témoin puis actif perdus",
        &format!(
            "rien d'acquitté ; après le retour du témoin, écrit en {}, core actif en {}",
            secs(written),
            secs(served)
        ),
    );
    lab.bring_back(1);

    // 8. Only the link between the nodes is cut: no write, no fork.
    lab.machines[0].cut(&lab.machines[1], true);
    lab.machines[1].cut(&lab.machines[0], true);
    let at = Instant::now();
    std::thread::sleep(Duration::from_secs(25));
    let last = lab.last_written(0, at).max(lab.last_written(1, at));
    let healed = Instant::now();
    lab.machines[0].cut(&lab.machines[1], false);
    lab.machines[1].cut(&lab.machines[0], false);
    let (_, written) = lab.written_by_any(healed, FAILOVER);
    lab.covered(RETURN);
    lab.nothing_lost(
        "lien entre nœuds coupé seul, 25 s",
        &format!(
            "dernier acquitté à {}, écrit de nouveau {} après le retour du lien",
            secs(last.unwrap_or_default()),
            secs(written)
        ),
    );

    // 8b. The same, and the operator stops the passive node: the guide says
    // that the active one then goes on alone.
    let active = lab.active().unwrap();
    let passive = OTHER[active];
    lab.machines[0].cut(&lab.machines[1], true);
    lab.machines[1].cut(&lab.machines[0], true);
    lab.silent_after(Duration::from_secs(1), Duration::from_secs(9));
    let at = Instant::now();
    lab.machines[passive].stop("witness");
    let written = lab.written(active, at, FAILOVER);
    lab.nothing_lost(
        "puis passif arrêté par l'opérateur",
        &format!("écrit de nouveau après {}", secs(written)),
    );
    lab.machines[0].cut(&lab.machines[1], false);
    lab.machines[1].cut(&lab.machines[0], false);
    lab.machines[passive].start("witness");
    lab.covered(RETURN);

    // 9. The PostgreSQL of the active node is frozen: killed, then started
    // again there, or replaced by the other one. Both are right.
    let active = lab.active().unwrap();
    let frozen = lab.machines[active].postgresql();
    let at = Instant::now();
    Machine::signal("-STOP", &frozen);
    let stopped = at + Duration::from_secs(1);
    let (node, written) = lab.written_by_any(stopped, FAILOVER);
    let covered = lab.covered(RETURN);
    lab.nothing_lost(
        "PostgreSQL figé sur l'actif",
        &format!(
            "écrit de nouveau après {} par {}, paire couverte {} plus tard",
            secs(written + Duration::from_secs(1)),
            if node == active {
                "le même nœud"
            } else {
                "l'autre nœud"
            },
            secs(covered)
        ),
    );
    // Not one is left, frozen or not.
    assert!(
        frozen
            .iter()
            .all(|pid| !Path::new("/proc").join(pid.to_string()).exists())
    );

    // 9b. The race that lost records there: the report of the active node is
    // read, then waits while the other one is chosen. The tool then decides
    // on a primary that is no longer one.
    lab.settled();
    let active = lab.active().unwrap();
    let (old, new) = (
        lab.machines[active].node.name,
        lab.machines[OTHER[active]].node.name,
    );
    let chosen = format!(
        "BEGIN; \
         UPDATE pgautofailover.node SET goalstate = 'draining' WHERE nodename = '{old}'; \
         UPDATE pgautofailover.node SET goalstate = 'prepare_promotion' \
         WHERE nodename = '{new}'; \
         SELECT pg_sleep(3); COMMIT"
    );
    let at = Instant::now();
    ok(&lab.machines[2].decide(&lab.site, &chosen));
    lab.written(OTHER[active], at, FAILOVER);
    let written = at.elapsed();
    lab.covered(RETURN);
    lab.nothing_lost(
        "bascule pendant un rapport de l'actif",
        &format!("écrit par l'autre nœud après {}", secs(written)),
    );
    // And a node that lacks what the other one wrote alone is not promoted.
    let active = lab.active().unwrap();
    let (old, new) = (
        lab.machines[active].node.name,
        lab.machines[OTHER[active]].node.name,
    );
    let wrong = format!(
        "BEGIN; UPDATE pgautofailover.node SET reportedstate = 'wait_primary' \
         WHERE nodename = '{old}'; \
         UPDATE pgautofailover.node SET goalstate = 'prepare_promotion' \
         WHERE nodename = '{new}'; COMMIT"
    );
    refused(
        &lab.machines[2].decide(&lab.site, &wrong),
        "cannot be promoted",
    );
    lab.covered(RETURN);

    // 10. The one of the passive node is: the active one goes on alone.
    let active = lab.active().unwrap();
    let frozen = lab.machines[OTHER[active]].postgresql();
    let at = Instant::now();
    Machine::signal("-STOP", &frozen);
    // Past the last acknowledgements before the freeze is seen.
    let stopped = at + Duration::from_secs(1);
    let written = lab.written(active, stopped, FAILOVER) + Duration::from_secs(1);
    let covered = lab.covered(RETURN);
    assert_eq!(lab.active(), Some(active));
    lab.nothing_lost(
        "PostgreSQL figé sur le passif",
        &format!(
            "écrit de nouveau après {}, paire couverte {} plus tard",
            secs(written),
            secs(covered)
        ),
    );

    // 11. What the tool does to a former primary before pg_rewind: a stop
    // that waits for the sessions, while one stays open.
    lab.settled();
    let passive = &lab.machines[OTHER[lab.active().unwrap()]];
    let mut session = passive
        .command(Who::Postgres, &lab.site.bin.join("psql"))
        .args(["-X", "-d", "postgres", "-h", SOCKETS, "-c"])
        .arg("SELECT pg_sleep(600)")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(1));
    assert!(session.try_wait().unwrap().is_none());
    let at = Instant::now();
    let file = std::fs::read_to_string(passive.node.dir.join("pg/data/postmaster.pid")).unwrap();
    Machine::signal("-TERM", &[file.lines().next().unwrap().parse().unwrap()]);
    wait_for("the end of the session", || {
        session.try_wait().unwrap().is_some()
    });
    let ended = at.elapsed();
    let back = lab.covered(RETURN);
    lab.nothing_lost(
        "arrêt du passif, une session ouverte",
        &format!(
            "session coupée après {}, paire couverte {} plus tard",
            secs(ended),
            secs(back)
        ),
    );

    // 12. The passive node is lost for good, a new one takes its name.
    lab.settled();
    let active = lab.active().unwrap();
    let passive = &lab.machines[OTHER[active]];
    let witness = &lab.machines[2];
    let forget = ["witness", "forget", "--node", passive.node.name];
    let typed = format!("{}\n", passive.node.name);
    refused(&witness.ostena(Who::Postgres, &forget, &typed), "répond");
    let at = Instant::now();
    passive.lose();
    lab.written(active, at + Duration::from_secs(1), FAILOVER);
    refused(
        &witness.ostena(Who::Postgres, &forget, "no\n"),
        "non confirmé",
    );
    ok(&witness.ostena(Who::Postgres, &forget, &typed));
    for gone in ["pg/data", "pg/data.witness"] {
        std::fs::remove_dir_all(passive.node.dir.join(gone)).unwrap();
    }
    passive.plug();
    passive.start("relay");
    ok(&passive.ostena(Who::Postgres, &["witness", "join"], ""));
    for service in ["witness", "follow", "core"] {
        passive.start(service);
    }
    let back = lab.covered(RETURN);
    lab.nothing_lost(
        "nœud passif remplacé, disque vide",
        &format!("paire couverte {} après `join`", secs(back)),
    );

    back_to_manual(&mut lab);
    eprintln!("whole laboratory: {}", secs(began.elapsed()));
}

/// A witness that lies, or was taken over: it has a node promoted that
/// lacks what the other one acknowledged alone. Nothing may serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_node_left_behind_does_not_serve_even_if_the_witness_says_so() {
    if std::env::var_os("OSTENA_WITNESS_LAB").is_none() {
        eprintln!("skipped: run by tests/pair/witness-lab.sh");
        return;
    }
    let lab = Lab::new(postgresql().expect("PostgreSQL 16"));
    lab.load();
    let [a, b, w] = &lab.machines;
    // Its relay runs: it hears that the other node goes on alone.
    for service in ["core", "follow", "witness"] {
        b.stop(service);
    }
    let at = Instant::now();
    lab.written(0, at + Duration::from_secs(15), FAILOVER);
    wait_for("the mark", || {
        b.node.dir.join("relay-state/left-behind").exists()
    });
    a.lose();
    let lie = "UPDATE pgautofailover.node SET reportedstate = 'primary', goalstate = 'primary' \
               WHERE nodename = 'a'; \
               UPDATE pgautofailover.node SET reportedstate = 'secondary', \
               goalstate = 'secondary' WHERE nodename = 'b'";
    ok(&w.decide(&lab.site, lie));
    for service in ["witness", "follow", "core"] {
        b.start(service);
    }
    let start = Instant::now();
    while !b.logged("follow").contains("witness.wrong_promotion") {
        assert!(start.elapsed() < FAILOVER, "not refused");
        std::thread::sleep(Duration::from_millis(200));
    }
    // It is a primary indeed, and stays without a core.
    assert_eq!(
        b.sql(&lab.site, "SELECT pg_is_in_recovery()").as_deref(),
        Some("f")
    );
    std::thread::sleep(Duration::from_secs(10));
    assert_eq!(lab.active(), None);
}

/// The way out, without another copy of the database.
fn back_to_manual(lab: &mut Lab) {
    let active = lab.active().unwrap();
    let nodes = [active, OTHER[active]];
    let system = "SELECT system_identifier FROM pg_control_system()";
    let before = nodes.map(|i| lab.machines[i].sql(&lab.site, system).unwrap());
    let made = nodes.map(|i| {
        std::fs::metadata(Path::new(&Site::data(&lab.machines[i].node)).join("PG_VERSION"))
            .unwrap()
            .ino()
    });
    let at = Instant::now();
    for i in nodes {
        for service in ["core", "follow", "witness"] {
            lab.machines[i].stop(service);
        }
    }
    lab.machines[2].lose();
    for i in nodes {
        let m = &lab.machines[i];
        refused(
            &m.ostena(Who::Postgres, &["witness", "leave"], "no\n"),
            "non confirmé",
        );
        ok(&m.ostena(
            Who::Postgres,
            &["witness", "leave"],
            &format!("{}\n", m.node.name),
        ));
        lab.pg_ctl(m, "start");
        ok(&m.ostena(Who::Postgres, &["core", "pair", "init"], ""));
        // The section of the witness goes too.
        let config = std::fs::read_to_string(m.node.config()).unwrap();
        let (kept, _) = config.split_once("[pair.witness]").unwrap();
        std::fs::write(m.node.config(), kept).unwrap();
        m.stop("relay");
        m.start("relay");
        m.start("core");
    }
    lab.covered(RETURN);
    let time = secs(at.elapsed());
    lab.written(active, Instant::now(), FAILOVER);
    for (n, i) in nodes.into_iter().enumerate() {
        let m = &lab.machines[i];
        assert_eq!(m.sql(&lab.site, system).unwrap(), before[n]);
        let path = Path::new(&Site::data(&m.node)).join("PG_VERSION");
        assert_eq!(std::fs::metadata(path).unwrap().ino(), made[n], "no copy");
        assert_eq!(
            m.sql(&lab.site, "SHOW synchronous_standby_names").unwrap(),
            format!("\"{}\"", lab.machines[OTHER[i]].node.name)
        );
        let conf = std::fs::read_to_string(Path::new(&Site::data(&m.node)).join("postgresql.conf"))
            .unwrap();
        assert!(!conf.contains("auto-failover"), "{conf}");
    }
    lab.nothing_lost("retour au mode manuel", &format!("{time}, sans copie"));
}
