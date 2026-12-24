//! The planned handover of a pair (ADR-0041, section 10): the order of its
//! update, with real cores and PostgreSQL instances, as the guide gives it.

use super::*;

/// `ostena update pair …` on a node, under the account of PostgreSQL.
fn update(site: &Site, node: &Node, args: &[&str], typed: &str) -> Output {
    let mut command = Command::new(OSTENA);
    if site.postgres.uid != site.own.uid {
        command.uid(site.postgres.uid).gid(site.postgres.gid);
    }
    let mut child = command
        .args(["update", "pair"])
        .args(args)
        .args(["--config", &node.config()])
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
    child.wait_with_output().unwrap()
}

impl Duo {
    fn node(&self, i: usize) -> &Node {
        [&self.site.a, &self.site.b][i]
    }

    /// Node `i` cedes: its voucher.
    pub(super) fn cede(&mut self, i: usize) -> String {
        let own = self.site.own.name.clone();
        let out = ok(&update(
            &self.site,
            self.node(i),
            &["cede", "--relay-account", &own],
            "",
        ));
        self.pg[i].take().unwrap().0.wait().unwrap();
        let (_, voucher) = out.split_once("--voucher ").expect("a voucher");
        voucher.trim().to_owned()
    }

    pub(super) fn take(&self, i: usize, voucher: &str) -> Output {
        update(
            &self.site,
            self.node(i),
            &["take", "--voucher", voucher],
            "",
        )
    }

    /// Node `i` ceded: it is started again, and follows the other one.
    fn follow(&mut self, i: usize) {
        self.pg[i] = Some(self.site.start_postgresql(self.node(i)));
        ok(&update(&self.site, self.node(i), &["follow"], ""));
        Duo::end_solo(self.node(1 - i));
        self.wait_covered();
    }
}

fn migrate(node: &Node, args: &[&str]) -> Output {
    let config = node.config();
    ostena(
        &[&["core", "migrate"], args, &["--config", &config]].concat(),
        "",
        &[],
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(clippy::too_many_lines, reason = "one site, there and back")]
async fn the_service_is_handed_over_and_back_without_losing_a_record() {
    let Some(bin) = postgresql() else { return };
    let mut duo = Duo::new(bin).await;
    let mut cores = [0, 1].map(|i| Core::start(duo.node(i)));
    cores[0].wait("\"core.started\"", 1);
    cores[1].wait(PASSIVE, 1);
    let own = duo.site.own.name.clone();

    // The other node is updated: the active one goes on, nothing waits.
    let [core_a, core_b] = cores;
    core_b.stop();

    let reports = Arc::<Mutex<Vec<u64>>>::default();
    let marks = Arc::<Mutex<Vec<[u8; 32]>>>::default();
    let (tunnel, term_a) = duo.dial(&duo.site.a).await.unwrap();
    let mut load = vec![tokio::spawn(report(tunnel, 1, reports.clone()))];
    // Until PostgreSQL itself stops: what is acknowledged last counts too.
    let pool = Site::pool(&duo.site.a).await;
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
    tokio::time::sleep(Duration::from_secs(1)).await;

    let cede = ["cede", "--relay-account", &own];
    ok(&update(&duo.site, &duo.site.a, &["cede", "--check"], ""));
    refused(
        &update(&duo.site, &duo.site.a, &cede, ""),
        "le core tourne encore",
    );
    refused(
        &update(&duo.site, &duo.site.b, &cede, ""),
        "est la réplique",
    );
    // Nothing was changed by these.
    assert!(listens(duo.site.a.tunnel));

    let begun = Instant::now();
    core_a.stop();
    let voucher = duo.cede(0);
    let ceded = begun.elapsed();
    for task in load {
        tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    }
    // Another base, a record not received, an unreadable voucher.
    let (rest, position) = voucher.rsplit_once(':').unwrap();
    let (_, rest) = rest.split_once(':').unwrap();
    refused(
        &duo.take(1, &format!("1:{rest}:{position}")),
        "une autre base",
    );
    refused(
        &duo.take(1, &voucher[1..].replace('/', "")),
        "bon de passage",
    );
    // Forged with a position that this node never received.
    let (system, _) = voucher.split_once(':').unwrap();
    refused(
        &duo.take(1, &format!("{system}:{rest}:FFFF/0")),
        "n'a pas reçu les derniers enregistrements",
    );
    let taken = Instant::now();
    ok(&duo.take(1, &voucher));
    let mut core_b = Core::start(&duo.site.b);
    core_b.wait("\"core.started\"", 1);
    wait_for("the tunnel of b", || listens(duo.site.b.tunnel));
    eprintln!(
        "handed over: {ceded:?} to stop a, {:?} until b serves",
        taken.elapsed()
    );
    let (_tunnel, term_b) = duo.dial(&duo.site.b).await.unwrap();
    assert!(term_b > term_a, "{term_b} after {term_a}");

    // Everything acknowledged is there, and the chain has one branch.
    let records = duo.verified(&duo.site.b);
    let written: std::collections::HashSet<u64> = records
        .iter()
        .filter(|r| r.event == "agent.reports_lost")
        .filter_map(|r| number(r, field::LOST_COUNT))
        .collect();
    let reports = reports.lock().unwrap().clone();
    let marks = marks.lock().unwrap().clone();
    assert!(reports.len() > 20 && marks.len() > 20);
    assert!(reports.iter().all(|id| written.contains(id)));
    let pool_b = Site::pool(&duo.site.b).await;
    for mark in &marks {
        assert!(chain_contains(&pool_b, mark).await, "a record is lost");
    }
    pool_b.close().await;
    pool.close().await;
    eprintln!(
        "{} notices, {} records, all on b",
        reports.len(),
        marks.len()
    );
    let clean = |records: &[Record]| {
        let last = records.iter().rfind(|r| r.event == "core.node_activated");
        flag(last.unwrap(), field::CLEAN)
    };
    assert_eq!(clean(&records), Some(true));

    // The former active node follows without a copy, and takes it back.
    refused(&duo.take(1, &voucher), "ligne de temps passée");
    duo.follow(0);
    refused(&duo.take(0, &voucher), "répond encore");
    let mut core_a = Core::start(&duo.site.a);
    let passive = core_a.count(PASSIVE);
    core_a.wait(PASSIVE, passive.max(1));
    assert!(!listens(duo.site.a.tunnel));
    core_b.stop();
    let back = duo.cede(1);
    ok(&duo.take(0, &back));
    core_a.wait("\"core.started\"", 2);
    let (_tunnel, term) = duo.dial(&duo.site.a).await.unwrap();
    assert!(term > term_b);
    duo.follow(1);
    let last = duo.verified(&duo.site.a);
    assert_eq!(clean(&last), Some(true));
    assert!(last.len() > records.len());
    core_a.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_version_migrates_after_the_handover_and_can_go_back() {
    let Some(bin) = postgresql() else { return };
    let mut duo = Duo::new(bin).await;
    // The schema of the version before: this binary refuses to serve on it,
    // as the updated node does until it is migrated.
    let version = "SELECT max(version) FROM _sqlx_migrations";
    let latest: i64 = sql(&duo.site, &duo.site.a, version).parse().unwrap();
    let before = (latest - 1).to_string();
    let core_a = Core::start(&duo.site.a);
    let mut core_a = core_a;
    core_a.wait("\"core.started\"", 1);
    core_a.stop();
    ok(&migrate(&duo.site.a, &["--revert-to", &before]));

    // On a copy, no migration: the package leaves it to the active node.
    assert!(!migrate(&duo.site.b, &[]).status.success());

    // The other node does not take over after all: a goes on.
    let voucher = duo.cede(0);
    let data = Site::data(&duo.site.a);
    let undo = ["cede", "--undo", "--data-dir", &data];
    refused(
        &update(&duo.site, &duo.site.a, &undo, "a\n"),
        "non confirmé",
    );
    ok(&update(&duo.site, &duo.site.a, &undo, "b\n"));
    refused(&update(&duo.site, &duo.site.a, &undo, "b\n"), "rien cédé");
    duo.pg[0] = Some(duo.site.start_postgresql(&duo.site.a));
    refused(&duo.take(1, &voucher), "[UPD-E012]");
    duo.wait_covered();

    // Again, to the end.
    let voucher = duo.cede(0);
    ok(&duo.take(1, &voucher));
    let mut early = Core::start(&duo.site.b);
    assert!(!early.running.0.wait().unwrap().success());
    assert!(early.count("CORE-E005") > 0, "{}", early.text());
    ok(&migrate(&duo.site.b, &[]));
    let mut core_b = Core::start(&duo.site.b);
    core_b.wait("\"core.started\"", 1);

    // The new schema reaches the former active node by the replication.
    duo.follow(0);
    assert_eq!(
        sql(&duo.site, &duo.site.a, version),
        latest.to_string(),
        "not replicated"
    );

    // Back to the version before: the schema first, by the new binary, on
    // the active node. Nothing written meanwhile is lost.
    core_b.stop();
    let count = "SELECT count(*) FROM audit_record";
    let written: u64 = sql(&duo.site, &duo.site.b, count).parse().unwrap();
    ok(&migrate(&duo.site.b, &["--revert-to", &before]));
    let left: u64 = sql(&duo.site, &duo.site.b, count).parse().unwrap();
    assert_eq!(left, written + 1, "the way back is one record more");
    assert_eq!(sql(&duo.site, &duo.site.b, version), before);
    duo.wait_covered();
}

/// The blocks of docs/exploitation/paire-de-noeuds.md, « Mettre à jour la
/// paire », are in the order that the tests above play.
#[test]
fn the_guide_gives_the_tested_order() {
    const ORDER: [(&str, &str); 10] = [
        ("a", "update pair cede --check"),
        ("b", "systemctl stop ostena-core"),
        ("a", "systemctl stop ostena-core"),
        ("a", "update pair cede"),
        ("b", "update pair take --voucher \"$BON\""),
        ("b", "core migrate"),
        ("b", "systemctl start ostena-core"),
        ("a", "update pair follow"),
        ("a", "systemctl start ostena-core"),
        ("b", "core pair solo --end"),
    ];
    let guide =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/exploitation/paire-de-noeuds.md");
    let guide = std::fs::read_to_string(guide).unwrap();
    let mut found = Vec::new();
    for block in guide.split("<!-- maj-paire: ").skip(1) {
        let (node, rest) = block.split_once(" -->\n```bash\n").unwrap();
        let (script, _) = rest.split_once("\n```").unwrap();
        for line in script.lines() {
            let command = line.split_once("/ostena ").or(line.split_once("ostena "));
            let command = command.map_or("", |(_, c)| c);
            if line.starts_with("systemctl") && line.ends_with(" ostena-core") {
                found.push((node, line));
            } else if line.starts_with("runuser") && !command.ends_with("pair status") {
                found.push((node, command));
            }
        }
    }
    assert_eq!(found, ORDER);
}
