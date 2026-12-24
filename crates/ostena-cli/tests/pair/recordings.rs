//! The recordings of a pair (ADR-0041, section 8), with two real cores, two
//! real relays and two real PostgreSQL instances; the agent is played by the
//! test, to know exactly what it was told.

use std::collections::BTreeMap;

use ostena_crypto::recording::{Content, DecryptReader, MasterKey};
use ostena_recorder::{EndReason, Event, Exit, Frame, encode};
use ostena_tunnel::StreamClass;
use ostena_tunnel::recording::Preamble;
use ostena_tunnel::tunnel::Channel;

use super::*;

const LINKED: &str = "\"pair.recordings_linked\"";

/// The keys and the settings of the sessions, the same on both nodes.
fn with_recordings(site: &Site) {
    use ostena_common::secret::SecretBytes;
    let pem = || pem_private_key(&SigningKey::generate().unwrap().1);
    let raw = || SecretBytes::from(ostena_crypto::rand::array::<32>().unwrap().to_vec());
    let keys = [
        ("user_ca", pem()),
        ("host_ca", pem()),
        ("mac", raw()),
        ("recording", raw()),
    ];
    for node in [&site.a, &site.b] {
        for (name, key) in &keys {
            let path = node.dir.join("credentials").join(format!("{name}.key"));
            // SECRET-EXPOSURE: test key, as systemd hands it over.
            #[expect(clippy::disallowed_methods)]
            std::fs::write(&path, key.expose_secret()).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        // Without WORM, so that the directory can be removed.
        let mut config = std::fs::read_to_string(node.config()).unwrap().replace(
            "head_interval_secs = 1 }",
            "head_interval_secs = 1, worm = \"disabled\" }",
        );
        let _ = std::fmt::Write::write_fmt(
            &mut config,
            format_args!(
                r#"core_account = "{}"
[core.ssh]
user_ca_key = {{ credential = "user_ca.key" }}
host_ca_key = {{ credential = "host_ca.key" }}
command_mac_key = {{ credential = "mac.key" }}
recording_key = {{ credential = "recording.key" }}
transcripts_dir = "{}"
"#,
                site.own.name,
                node.path("transcripts"),
            ),
        );
        std::fs::write(node.config(), config).unwrap();
    }
}

const USER: &str = "11111111-1111-1111-1111-111111111111";
const RESOURCE: &str = "44444444-4444-4444-4444-444444444444";
const ACCOUNT: &str = "55555555-5555-5555-5555-555555555555";
const RIGHT: &str = "66666666-6666-6666-6666-666666666666";
const LOGIN: &str = "77777777-7777-7777-7777-777777777777";

/// What the sessions of the tests hang on.
fn inventory(site: &Site, node: &Node) {
    let now = ostena_audit::unix_now_ms() / 1000;
    let (from, until) = (now - 60, now + 7200);
    sql(
        site,
        node,
        &format!(
            "INSERT INTO app_user (id, name, display_name) VALUES ('{USER}', 'alice', 'Alice');
             INSERT INTO gateway_group (id, name) VALUES ('{GROUP}', 'lab')
                 ON CONFLICT DO NOTHING;
             INSERT INTO resource (id, name, host, port, gateway_group)
                 VALUES ('{RESOURCE}', 'srv', 'srv.lab', 22, '{GROUP}');
             INSERT INTO target_account (id, resource_id, name)
                 VALUES ('{ACCOUNT}', '{RESOURCE}', 'root');
             INSERT INTO access_right (id, user_id, account_id, protocol, valid_from,
                                       valid_until, max_session_secs, created_by)
                 VALUES ('{RIGHT}', '{USER}', '{ACCOUNT}', 'ssh', {from}, {until}, 3600, 'test');
             INSERT INTO login_session (id, user_id, certificate_sha256, started_at, expires_at)
                 VALUES ('{LOGIN}', '{USER}', decode(repeat('01', 32), 'hex'), {from}, {until});"
        ),
    );
}

/// Message `n`: found again whole, or not at all.
fn message(n: u64) -> String {
    format!("<{n:08}>{}", "x".repeat(200))
}

/// A session recorded by the agent of the test.
struct Take {
    session: Uuid,
    channel: Channel,
    started: Instant,
    /// Everything sent, and where the message of each rank ends.
    len: u64,
    ends: Vec<u64>,
    acked: u64,
}

impl Take {
    /// Opens a session on `node`, active, and its recording.
    async fn open(duo: &Duo, node: &Node, tunnel: &AgentTunnel) -> Self {
        let session = Uuid::random().unwrap();
        let jti = hex(&ostena_crypto::rand::array::<16>().unwrap());
        let now = ostena_audit::unix_now_ms() / 1000;
        let agent = format!(
            "(SELECT agent_id FROM agent_certificate WHERE fingerprint = '\\x{}')",
            hex(&fingerprint(duo.agent.certificate()))
        );
        sql(
            &duo.site,
            node,
            &format!(
                "INSERT INTO access_grant (jti, login_session_id, right_id, agent_id,
                     gateway_group, resource_id, account, protocol, max_session_secs,
                     issued_at, expires_at)
                 VALUES ('\\x{jti}', '{LOGIN}', '{RIGHT}', {agent}, '{GROUP}', '{RESOURCE}',
                     'root', 'ssh', 3600, {now}, {now} + 60);
                 INSERT INTO access_session (id, jti, agent_id, opened_at)
                 VALUES ('{session}', '\\x{jti}', {agent}, {now});"
            ),
        );
        let mut channel = tunnel
            .open_channel(session, StreamClass::Recording)
            .await
            .unwrap();
        channel
            .send
            .write_all(&Preamble::New { grace_secs: 60 }.encode())
            .await
            .unwrap();
        let mut take = Self {
            session,
            channel,
            started: Instant::now(),
            len: 0,
            ends: Vec::new(),
            acked: 0,
        };
        take.send(Event::Start {
            cols: 80,
            rows: 24,
            started_ms: now * 1000,
            term: "xterm".into(),
            command: None,
        })
        .await;
        take
    }

    async fn send(&mut self, event: Event) {
        let mut bytes = Vec::new();
        // The start is the origin of the times.
        let at_us = match event {
            Event::Start { .. } => 0,
            _ => u64::try_from(self.started.elapsed().as_micros()).unwrap(),
        };
        encode(&Frame { at_us, event }, &mut bytes).unwrap();
        self.len += bytes.len() as u64;
        self.channel.send.write_all(&bytes).await.unwrap();
    }

    async fn say(&mut self) {
        let text = message(self.ends.len() as u64);
        self.send(Event::Output(text.into_bytes())).await;
        self.ends.push(self.len);
    }

    /// The next acknowledgement; `false` once the stream has ended.
    async fn ack(&mut self) -> bool {
        let mut bytes = [0u8; 8];
        if self.channel.recv.read_exact(&mut bytes).await.is_err() {
            return false;
        }
        let acked = u64::from_be_bytes(bytes);
        assert!(acked >= self.acked && acked <= self.len, "{acked}");
        self.acked = acked;
        true
    }

    /// Waits until everything sent is acknowledged.
    async fn acknowledged(&mut self) {
        let all = async {
            while self.acked < self.len {
                assert!(self.ack().await, "the core ended the stream");
            }
        };
        tokio::time::timeout(WAIT, all)
            .await
            .expect("not acknowledged");
    }

    /// Nothing is acknowledged for `time`.
    async fn silent(&mut self, time: Duration) {
        let before = self.acked;
        let ack = tokio::time::timeout(time, self.ack()).await;
        assert!(ack.is_err(), "{before} then {}", self.acked);
    }

    /// The end of the session, in order.
    async fn end(&mut self) {
        let output_bytes = self.ends.len() as u64 * message(0).len() as u64;
        self.send(Event::Exit(Exit::Status(0))).await;
        self.send(Event::End {
            reason: EndReason::Closed,
            output_bytes,
        })
        .await;
        self.channel.send.finish().unwrap();
        self.acknowledged().await;
    }

    /// Messages acknowledged whole.
    fn told(&self) -> usize {
        self.ends.iter().filter(|end| **end <= self.acked).count()
    }

    fn file(&self, node: &Node) -> PathBuf {
        node.dir
            .join("transcripts")
            .join(format!("{}.cast", self.session))
    }

    /// The clear text of the recording as stored on `node`, up to its last
    /// whole chunk.
    fn clear(&self, node: &Node, row: &(Vec<u8>, String)) -> String {
        use std::io::Read as _;
        let master = std::fs::read(node.dir.join("credentials/recording.key")).unwrap();
        let master = MasterKey::new(&master.into()).unwrap();
        assert_eq!(master.kid(), row.1);
        let id = self.session.to_bytes();
        let key = master
            .open_data_key(&row.0, id, Content::Asciicast)
            .unwrap();
        let file = std::fs::File::open(self.file(node)).unwrap();
        let mut reader = DecryptReader::new(file, key, id, Content::Asciicast);
        let mut clear = Vec::new();
        let mut piece = [0u8; 4096];
        while let Ok(n @ 1..) = reader.read(&mut piece) {
            clear.extend(&piece[..n]);
        }
        String::from_utf8(clear).unwrap()
    }

    /// The wrapped key of the recording, from its row on `node`.
    fn key(&self, site: &Site, node: &Node) -> (Vec<u8>, String) {
        let row = sql(
            site,
            node,
            &format!(
                "SELECT encode(wrapped_key, 'hex') || ' ' || key_kid FROM session_transcript
                 WHERE session_id = '{}'",
                self.session
            ),
        );
        let (wrapped, kid) = row.split_once(' ').unwrap();
        let wrapped = (0..wrapped.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&wrapped[i..i + 2], 16).unwrap())
            .collect();
        (wrapped, kid.to_owned())
    }

    /// The ranks of the messages stored on `node`: each once, in order.
    fn stored(&self, site: &Site, node: &Node, active: &Node) -> usize {
        let clear = self.clear(node, &self.key(site, active));
        let ranks: Vec<u64> = clear
            .split('<')
            .skip(1)
            .map(|m| m[..8].parse().unwrap())
            .collect();
        let expected: Vec<u64> = (0..ranks.len() as u64).collect();
        assert_eq!(ranks, expected, "a message twice, lost or misplaced");
        ranks.len()
    }

    fn row(&self, site: &Site, node: &Node, what: &str) -> String {
        sql(
            site,
            node,
            &format!(
                "SELECT {what} FROM session_transcript WHERE session_id = '{}'",
                self.session
            ),
        )
    }

    /// Waits until the recording is sealed and copied, then compares both
    /// files.
    fn same_on_both(&self, duo: &Duo) {
        wait_for("the copy of a sealed recording", || {
            self.row(&duo.site, &duo.site.a, "copied_to IS NOT NULL") == "t"
        });
        let [a, b] = [&duo.site.a, &duo.site.b].map(|n| std::fs::read(self.file(n)).unwrap());
        assert!(a == b, "{} and {} bytes", a.len(), b.len());
        assert_eq!(
            self.stored(&duo.site, &duo.site.b, &duo.site.a),
            self.ends.len()
        );
    }
}

fn percentile(sorted: &[Duration], p: usize) -> Duration {
    sorted[(sorted.len() * p / 100).min(sorted.len() - 1)]
}

/// Acknowledgement delays of a typing session, then the throughput of a
/// session that sends without a pause.
async fn measure(take: &mut Take, label: &str) {
    let mut delays = Vec::new();
    for _ in 0..400 {
        let at = Instant::now();
        take.say().await;
        take.acknowledged().await;
        delays.push(at.elapsed());
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    delays.sort_unstable();
    let (at, from) = (Instant::now(), take.len);
    let piece = "y".repeat(16 * 1024);
    for _ in 0..1024 {
        // 16 MiB, and never more than 4 MiB not acknowledged.
        take.send(Event::Output(piece.clone().into_bytes())).await;
        while take.len - take.acked > 4 << 20 {
            assert!(take.ack().await);
        }
    }
    take.acknowledged().await;
    let kib = u32::try_from((take.len - from) / 1024).unwrap();
    let rate = f64::from(kib) / 1024.0 / at.elapsed().as_secs_f64();
    eprintln!(
        "{label}: acknowledgement p50 {:?}, p99 {:?}, max {:?}; {rate:.0} MiB/s",
        percentile(&delays, 50),
        percentile(&delays, 99),
        delays[delays.len() - 1],
    );
}

/// A pair that serves, a active, its recordings copied to b.
async fn serving(bin: PathBuf) -> (Duo, Core, Core) {
    let duo = Duo::with(bin, with_recordings).await;
    inventory(&duo.site, &duo.site.a);
    let mut core_a = Core::start(&duo.site.a);
    core_a.wait("\"core.started\"", 1);
    let mut core_b = Core::start(&duo.site.b);
    core_b.wait(PASSIVE, 1);
    core_a.wait(LINKED, 1);
    (duo, core_a, core_b)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, reason = "one pair, its losses in order")]
async fn a_recording_is_on_both_nodes_before_its_acknowledgement() {
    let Some(bin) = postgresql() else { return };
    let (mut duo, mut core_a, mut core_b) = serving(bin).await;
    let (tunnel, _) = duo.dial(&duo.site.a).await.unwrap();

    let mut take = Take::open(&duo, &duo.site.a, &tunnel).await;
    for _ in 0..50 {
        take.say().await;
        take.acknowledged().await;
        // As soon as the agent is told, on the disk of b.
        assert_eq!(
            take.stored(&duo.site, &duo.site.b, &duo.site.a),
            take.ends.len()
        );
    }
    let raw = std::fs::read(take.file(&duo.site.b)).unwrap();
    assert!(!raw.windows(10).any(|w| w == b"<00000001>"), "in clear");

    // The passive core killed again and again: the acknowledgements wait
    // for it, and it goes on from what it has.
    for round in 1..=4 {
        core_b.kill();
        for _ in 0..20 {
            take.say().await;
        }
        take.silent(Duration::from_millis(700)).await;
        core_b = Core::start(&duo.site.b);
        core_b.wait(PASSIVE, round + 1);
        take.acknowledged().await;
        assert_eq!(
            take.stored(&duo.site, &duo.site.b, &duo.site.a),
            take.ends.len()
        );
    }

    // The network cut at any moment, while the session goes on.
    for round in 0..12u64 {
        for _ in 0..30 {
            take.say().await;
        }
        tokio::time::sleep(Duration::from_millis(round * 7 % 23)).await;
        duo.links[0].refuse().await;
        take.say().await;
        duo.links[0].open().await;
    }
    take.acknowledged().await;
    take.end().await;
    take.same_on_both(&duo);

    let mut take = Take::open(&duo, &duo.site.a, &tunnel).await;
    measure(&mut take, "copied to b").await;
    drop(take);

    // b goes, first in order; a is declared alone: it acknowledges what it
    // wrote, that of the session under way first.
    let mut across = Take::open(&duo, &duo.site.a, &tunnel).await;
    across.say().await;
    across.acknowledged().await;
    core_b.stop();
    let pg_b = duo.pg[1].take().unwrap();
    duo.site.stop_postgresql(&duo.site.b, pg_b);
    across.say().await;
    across.silent(Duration::from_millis(500)).await;
    ok(&Site::pair(&duo.site.a, &["solo"], "b\n"));
    across.acknowledged().await;
    let mut alone = Take::open(&duo, &duo.site.a, &tunnel).await;
    for _ in 0..40 {
        alone.say().await;
        across.say().await;
    }
    alone.end().await;
    across.acknowledged().await;
    wait_for("the seal", || {
        alone.row(&duo.site, &duo.site.a, "state") == "sealed"
    });
    assert_eq!(alone.row(&duo.site, &duo.site.a, "copied_to IS NULL"), "t");
    assert!(!alone.file(&duo.site.b).exists());
    let mut take = Take::open(&duo, &duo.site.a, &tunnel).await;
    measure(&mut take, "declared alone").await;
    drop(take);

    // b is back: it gets what it lacks, then the pair is covered.
    duo.pg[1] = Some(duo.site.start_postgresql(&duo.site.b));
    let core_b = Core::start(&duo.site.b);
    Duo::end_solo(&duo.site.a);
    core_a.wait("\"pair.recordings_caught_up\"", 1);
    alone.same_on_both(&duo);
    across.say().await;
    across.acknowledged().await;
    across.end().await;
    across.same_on_both(&duo);
    duo.wait_covered();
    core_b.stop();
    core_a.stop();
}

/// The active node is lost with sessions at every step of a recording: b has
/// all that their agent was told, and seals it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_acknowledged_byte_is_lost_with_the_active_node() {
    let Some(bin) = postgresql() else { return };
    let (mut duo, core_a, mut core_b) = serving(bin).await;
    let (tunnel, _) = duo.dial(&duo.site.a).await.unwrap();

    let mut takes = BTreeMap::new();
    for step in ["opened", "said", "ended", "sealed", "ending"] {
        takes.insert(step, Take::open(&duo, &duo.site.a, &tunnel).await);
    }
    for take in takes.values_mut() {
        take.acknowledged().await;
    }
    for step in ["said", "ended", "sealed", "ending"] {
        let take = takes.get_mut(step).unwrap();
        for _ in 0..100 {
            take.say().await;
        }
        take.acknowledged().await;
    }
    takes.get_mut("sealed").unwrap().end().await;
    takes["sealed"].same_on_both(&duo);
    // Sessions that write at the very moment of the loss.
    let mut writing = Vec::new();
    for _ in 0..6 {
        let mut take = Take::open(&duo, &duo.site.a, &tunnel).await;
        writing.push(tokio::spawn(async move {
            while tokio::time::timeout(Duration::from_secs(3), async {
                for _ in 0..3 {
                    let text = message(take.ends.len() as u64);
                    let mut bytes = Vec::new();
                    let at_us = u64::try_from(take.started.elapsed().as_micros()).unwrap();
                    let event = Event::Output(text.into_bytes());
                    encode(&Frame { at_us, event }, &mut bytes).unwrap();
                    if take.channel.send.write_all(&bytes).await.is_err() {
                        return false;
                    }
                    take.len += bytes.len() as u64;
                    take.ends.push(take.len);
                }
                take.ack().await
            })
            .await
            .unwrap_or(false)
            {}
            take
        }));
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    takes.get_mut("ended").unwrap().end().await;
    let ending = takes.get_mut("ending").unwrap();
    for _ in 0..50 {
        ending.say().await;
    }
    duo.lose(0, core_a).await;

    ok(&Site::pair(&duo.site.b, &["promote"], "a\njamais seul\n"));
    core_b.wait("\"core.started\"", 1);
    let mut all: Vec<Take> = takes.into_values().collect();
    for task in writing {
        all.push(task.await.unwrap());
    }
    let mut told = 0;
    for take in &all {
        let stored = take.stored(&duo.site, &duo.site.b, &duo.site.b);
        assert!(stored >= take.told(), "{stored} of {}", take.told());
        told += take.told();
        let state = take.row(&duo.site, &duo.site.b, "state");
        assert!(state == "sealed" || state == "incomplete", "{state}");
    }
    assert!(told > 600, "{told}");
    eprintln!(
        "{} recordings, {told} messages acknowledged by a, all on b",
        all.len()
    );

    // Every seal of the chain matches the file of b.
    duo.verified(&duo.site.b);
    let export = std::fs::read_dir(&duo.site.dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|e| e == "ostaud"))
        .unwrap();
    let out = ostena(
        &[
            "audit",
            "verify",
            export.to_str().unwrap(),
            "--key",
            duo.site.dir.join("audit.pub").to_str().unwrap(),
            "--transcripts",
            &duo.site.b.path("transcripts"),
        ],
        "",
        &[],
    );
    let out = text(&out);
    for code in ["AUD-E017", "AUD-E018", "AUD-E020"] {
        assert!(!out.contains(code), "{out}");
    }
    eprintln!("{out}");
    core_b.stop();
}
