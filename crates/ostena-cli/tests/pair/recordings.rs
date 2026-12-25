//! The recordings of a pair (ADR-0041, section 8), with two real cores, two
//! real relays and two real PostgreSQL instances; the agent is played by the
//! test, to know exactly what it was told.

use std::collections::BTreeMap;

use ostena_crypto::recording::{Content, DecryptReader, MasterKey};
use ostena_recorder::graphics::{GraphicsWriter, Header, Profile};
use ostena_recorder::{EndReason, Event, Exit, Frame, encode};
use ostena_tunnel::StreamClass;
use ostena_tunnel::recording::Preamble;
use ostena_tunnel::tunnel::Channel;

use super::*;

#[path = "desktops.rs"]
mod desktops;
#[cfg(all(feature = "ssh", feature = "vnc", feature = "web"))]
#[path = "handover.rs"]
mod handover;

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

/// A session, and where its recording is.
struct Place {
    session: Uuid,
    protocol: &'static str,
}

impl Place {
    /// Opens a session on `node`, active, for the agent with `certificate`.
    fn open(duo: &Duo, node: &Node, protocol: &'static str, certificate: &[u8; 32]) -> Self {
        let session = Uuid::random().unwrap();
        let jti = hex(&ostena_crypto::rand::array::<16>().unwrap());
        let now = ostena_audit::unix_now_ms() / 1000;
        let agent = format!(
            "(SELECT agent_id FROM agent_certificate WHERE fingerprint = '\\x{}')",
            hex(certificate)
        );
        // The proxy serves a web application at an origin of its own.
        let channel = if protocol == "web" {
            let token: String = jti
                .chars()
                .take(26)
                .filter_map(|c| c.to_digit(16).and_then(|d| char::from_digit(d + 10, 26)))
                .collect();
            format!("'web', '{token}'")
        } else {
            "'cli', NULL".to_owned()
        };
        sql(
            &duo.site,
            node,
            &format!(
                "INSERT INTO access_grant (jti, login_session_id, right_id, agent_id,
                     gateway_group, resource_id, account, protocol, channel, web_token,
                     max_session_secs, issued_at, expires_at)
                 VALUES ('\\x{jti}', '{LOGIN}', '{RIGHT}', {agent}, '{GROUP}', '{RESOURCE}',
                     'root', '{protocol}', {channel}, 3600, {now}, {now} + 60);
                 INSERT INTO access_session (id, jti, agent_id, opened_at)
                 VALUES ('{session}', '\\x{jti}', {agent}, {now});"
            ),
        );
        Self { session, protocol }
    }

    fn content(&self) -> (Content, &'static str) {
        match self.protocol {
            "ssh" => (Content::Asciicast, "cast"),
            "vnc" => (Content::Matroska, "mkv"),
            _ => (Content::WebJsonl, "jsonl"),
        }
    }

    /// The file of a segment.
    fn file(&self, node: &Node, segment: usize) -> PathBuf {
        let extension = self.content().1;
        node.dir.join("transcripts").join(match segment {
            1 => format!("{}.{extension}", self.session),
            n => format!("{}.{n}.{extension}", self.session),
        })
    }

    /// The clear text of a segment as stored on `node`, up to its last whole
    /// chunk.
    fn clear(&self, node: &Node, segment: usize, row: &(Vec<u8>, String)) -> Vec<u8> {
        use std::io::Read as _;
        let master = std::fs::read(node.dir.join("credentials/recording.key")).unwrap();
        let master = MasterKey::new(&master.into()).unwrap();
        assert_eq!(master.kid(), row.1);
        let (id, content) = (self.session.to_bytes(), self.content().0);
        let key = master.open_data_key(&row.0, id, content).unwrap();
        let file = std::fs::File::open(self.file(node, segment)).unwrap();
        let mut reader = DecryptReader::new(file, key, id, content);
        let mut clear = Vec::new();
        let mut piece = [0u8; 4096];
        while let Ok(n @ 1..) = reader.read(&mut piece) {
            clear.extend(&piece[..n]);
        }
        clear
    }

    /// The wrapped keys of the segments, in order, from their rows on
    /// `node`; `None` for a closed segment sealed as empty: the core that
    /// opened it was stopped before its first bytes reached the disk.
    fn keys(&self, site: &Site, node: &Node) -> Vec<Option<(Vec<u8>, String)>> {
        let rows = sql(
            site,
            node,
            &format!(
                "SELECT string_agg(CASE WHEN empty THEN 'empty'
                                        ELSE encode(wrapped_key, 'hex') || ' ' || key_kid END,
                                   ';' ORDER BY segment)
                 FROM (SELECT session_id, segment, wrapped_key, key_kid, false AS empty
                       FROM session_transcript
                       UNION ALL
                       SELECT session_id, segment, wrapped_key, key_kid, sha256 IS NULL
                       FROM transcript_segment) s
                 WHERE session_id = '{}'",
                self.session
            ),
        );
        rows.split(';')
            .map(|row| {
                if row == "empty" {
                    return None;
                }
                let (wrapped, kid) = row.split_once(' ').unwrap();
                let wrapped = (0..wrapped.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&wrapped[i..i + 2], 16).unwrap())
                    .collect();
                Some((wrapped, kid.to_owned()))
            })
            .collect()
    }

    /// The clear text of every segment on `node`, one after the other.
    fn whole(&self, site: &Site, node: &Node, active: &Node) -> Vec<u8> {
        let mut clear = Vec::new();
        for (segment, key) in (1..).zip(self.keys(site, active)) {
            match key {
                Some(key) => clear.extend(self.clear(node, segment, &key)),
                None => assert!(
                    !self.file(node, segment).exists(),
                    "segment {segment} is sealed as empty, but {} has its file",
                    node.name
                ),
            }
        }
        clear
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

    fn segments(&self, duo: &Duo, node: &Node) -> usize {
        self.row(&duo.site, node, "segment").parse().unwrap()
    }
}

/// A session recorded by the agent of the test.
struct Take {
    place: Place,
    channel: Channel,
    started: Instant,
    /// For the sessions recorded by the agent itself (Matroska).
    screen: Option<GraphicsWriter>,
    /// Everything recorded, and where the message of each rank ends.
    sent: Vec<u8>,
    ends: Vec<u64>,
    acked: u64,
    ended: bool,
}

impl std::ops::Deref for Take {
    type Target = Place;

    fn deref(&self) -> &Place {
        &self.place
    }
}

impl Take {
    /// Opens a session on `node`, active, and its recording.
    async fn open(duo: &Duo, node: &Node, tunnel: &AgentTunnel) -> Self {
        Self::open_as(duo, node, tunnel, "ssh", 60).await
    }

    async fn open_as(
        duo: &Duo,
        node: &Node,
        tunnel: &AgentTunnel,
        protocol: &'static str,
        grace_secs: u16,
    ) -> Self {
        let now = ostena_audit::unix_now_ms() / 1000;
        let certificate = fingerprint(duo.agent.certificate());
        let place = Place::open(duo, node, protocol, &certificate);
        let session = place.session;
        let mut channel = tunnel
            .open_channel(session, StreamClass::Recording)
            .await
            .unwrap();
        channel
            .send
            .write_all(&Preamble::New { grace_secs }.encode())
            .await
            .unwrap();
        let mut take = Self {
            place,
            channel,
            started: Instant::now(),
            screen: None,
            sent: Vec::new(),
            ends: Vec::new(),
            acked: 0,
            ended: false,
        };
        match protocol {
            "ssh" => {
                take.send(Event::Start {
                    cols: 80,
                    rows: 24,
                    started_ms: now * 1000,
                    term: "xterm".into(),
                    command: None,
                })
                .await;
            }
            "vnc" => {
                let header = Header {
                    profile: Profile::Vnc,
                    session: session.to_bytes(),
                    started_ms: now * 1000,
                    width: 640,
                    height: 480,
                };
                let mut bytes = Vec::new();
                take.screen = Some(GraphicsWriter::new(&header, &mut bytes));
                assert!(take.push(&bytes).await);
            }
            _ => {}
        }
        take
    }

    fn len(&self) -> u64 {
        self.sent.len() as u64
    }

    /// Records `bytes`, and sends them; `false` if the core is gone.
    async fn push(&mut self, bytes: &[u8]) -> bool {
        self.sent.extend(bytes);
        self.channel.send.write_all(bytes).await.is_ok()
    }

    async fn try_send(&mut self, event: Event) -> bool {
        let mut bytes = Vec::new();
        // The start is the origin of the times.
        let at_us = match event {
            Event::Start { .. } => 0,
            _ => u64::try_from(self.started.elapsed().as_micros()).unwrap(),
        };
        encode(&Frame { at_us, event }, &mut bytes).unwrap();
        self.push(&bytes).await
    }

    async fn send(&mut self, event: Event) {
        assert!(self.try_send(event).await, "the core is gone");
    }

    /// A line of the journal of a web session.
    fn line(&self, fields: &str) -> Vec<u8> {
        format!(
            "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":1796000000123,\"session\":\"{}\",{fields}}}\n",
            self.session
        )
        .into_bytes()
    }

    /// Records the next message; `false` if the core is gone.
    async fn try_say(&mut self) -> bool {
        let text = message(self.ends.len() as u64);
        let time_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap();
        let sent = match (self.protocol, &mut self.screen) {
            ("ssh", _) => self.try_send(Event::Output(text.into_bytes())).await,
            (_, Some(screen)) => {
                let mut bytes = Vec::new();
                let picture = [&[0, 0, 0, 1, 0x65], text.as_bytes()].concat();
                screen.screen(time_ms, (640, 480), &picture, &mut bytes);
                self.push(&bytes).await
            }
            _ => {
                let line = self.line(&format!(
                    "\"kind\":\"request\",\"origin\":\"https://bmc.lan.example\",\
                     \"method\":\"GET\",\"path\":\"/{text}\",\"status\":200,\"bytes_in\":0,\
                     \"bytes_out\":1,\"duration_ms\":4"
                ));
                self.push(&line).await
            }
        };
        self.ends.push(self.len());
        sent
    }

    async fn say(&mut self) {
        assert!(self.try_say().await, "the core is gone");
    }

    /// Goes on with the recording over `tunnel`, as an agent within its
    /// grace: what it had been told is not asked again.
    async fn resume(&mut self, tunnel: &AgentTunnel) {
        let start = Instant::now();
        let offset = loop {
            assert!(start.elapsed() < WAIT, "not resumed");
            let mut channel = tunnel
                .open_channel(self.session, StreamClass::Recording)
                .await
                .unwrap();
            let preamble = Preamble::Resume.encode();
            channel.send.write_all(&preamble).await.unwrap();
            let mut offset = [0u8; 8];
            let answer = channel.recv.read_exact(&mut offset);
            match tokio::time::timeout(Duration::from_secs(5), answer).await {
                Ok(Ok(())) => {
                    self.channel = channel;
                    break u64::from_be_bytes(offset);
                }
                Ok(Err(e)) => panic!("resumption refused: {e}"),
                Err(_) => {}
            }
        };
        assert!(
            offset >= self.acked,
            "{offset}: {} acknowledged",
            self.acked
        );
        assert!(offset <= self.len());
        self.acked = offset;
        let rest = self.sent[usize::try_from(offset).unwrap()..].to_vec();
        self.channel.send.write_all(&rest).await.unwrap();
        if self.ended {
            self.channel.send.finish().unwrap();
        }
    }

    /// The next acknowledgement; `false` once the stream has ended.
    async fn ack(&mut self) -> bool {
        let mut bytes = [0u8; 8];
        if self.channel.recv.read_exact(&mut bytes).await.is_err() {
            return false;
        }
        let acked = u64::from_be_bytes(bytes);
        assert!(acked >= self.acked && acked <= self.len(), "{acked}");
        self.acked = acked;
        true
    }

    /// Waits until everything sent is acknowledged.
    async fn acknowledged(&mut self) {
        let all = async {
            while self.acked < self.len() {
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
        self.close().await;
        self.acknowledged().await;
    }

    async fn close(&mut self) {
        let time_ms = u64::try_from(self.started.elapsed().as_millis()).unwrap();
        match (self.protocol, &mut self.screen) {
            ("ssh", _) => {
                let output_bytes = self.ends.len() as u64 * message(0).len() as u64;
                self.send(Event::Exit(Exit::Status(0))).await;
                self.send(Event::End {
                    reason: EndReason::Closed,
                    output_bytes,
                })
                .await;
            }
            (_, Some(screen)) => {
                let mut bytes = Vec::new();
                screen.end(time_ms, EndReason::Closed, &mut bytes);
                assert!(self.push(&bytes).await);
            }
            _ => {
                let line = self.line("\"kind\":\"end\",\"reason\":\"closed\"");
                assert!(self.push(&line).await);
            }
        }
        self.ended = true;
        self.channel.send.finish().unwrap();
    }

    /// Messages acknowledged whole.
    fn told(&self) -> usize {
        self.ends.iter().filter(|end| **end <= self.acked).count()
    }

    /// The ranks of the messages stored on `node`: each once, in order.
    fn stored(&self, site: &Site, node: &Node, active: &Node) -> usize {
        let clear = self.whole(site, node, active);
        // As received, for what the agent writes itself.
        if self.protocol != "ssh" {
            assert!(self.sent.starts_with(&clear), "{} bytes", clear.len());
        }
        // A size or a time of the container may hold the byte of « < » too.
        let ranks: Vec<u64> = clear
            .windows(10)
            .filter(|w| w[0] == b'<' && w[9] == b'>')
            .filter_map(|w| std::str::from_utf8(&w[1..9]).ok()?.parse().ok())
            .collect();
        let expected: Vec<u64> = (0..ranks.len() as u64).collect();
        assert_eq!(ranks, expected, "a message twice, lost or misplaced");
        ranks.len()
    }

    /// Waits until the recording is sealed and copied, then compares both
    /// files.
    fn same_on_both(&self, duo: &Duo) {
        wait_for("the copy of a sealed recording", || {
            self.row(&duo.site, &duo.site.a, "copied_to IS NOT NULL") == "t"
        });
        for segment in 1..=self.segments(duo, &duo.site.a) {
            let [a, b] =
                [&duo.site.a, &duo.site.b].map(|n| match std::fs::read(self.file(n, segment)) {
                    Ok(bytes) => Some(bytes),
                    // `stored` below checks that such a segment is sealed
                    // as empty.
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => panic!("segment {segment}: {e}"),
                });
            let len = |bytes: &Option<Vec<u8>>| bytes.as_ref().map(Vec::len);
            assert!(a == b, "{:?} and {:?} bytes", len(&a), len(&b));
        }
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
    let (at, from) = (Instant::now(), take.len());
    let piece = "y".repeat(16 * 1024);
    for _ in 0..1024 {
        // 16 MiB, and never more than 4 MiB not acknowledged.
        take.send(Event::Output(piece.clone().into_bytes())).await;
        while take.len() - take.acked > 4 << 20 {
            assert!(take.ack().await);
        }
    }
    take.acknowledged().await;
    let kib = u32::try_from((take.len() - from) / 1024).unwrap();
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
    serving_with(bin, |_| {}).await
}

/// The same, `prepare` called before the cores start.
async fn serving_with(bin: PathBuf, prepare: impl FnOnce(&Duo)) -> (Duo, Core, Core) {
    let duo = Duo::with(bin, with_recordings).await;
    prepare(&duo);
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
    let raw = std::fs::read(take.file(&duo.site.b, 1)).unwrap();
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
    assert!(!alone.file(&duo.site.b, 1).exists());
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

/// The seals of the chain of `active` match the files of `node`.
fn verified_with_files(duo: &Duo, active: &Node, node: &Node) -> String {
    duo.verified(active);
    let export = std::fs::read_dir(&duo.site.dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "ostaud"))
        .max_by_key(|p| std::fs::metadata(p).unwrap().modified().unwrap())
        .unwrap();
    let out = ostena(
        &[
            "audit",
            "verify",
            export.to_str().unwrap(),
            "--key",
            duo.site.dir.join("audit.pub").to_str().unwrap(),
            "--transcripts",
            &node.path("transcripts"),
        ],
        "",
        &[],
    );
    let out = text(&out);
    assert!(!out.contains("AUD-E"), "{out}");
    out
}

/// The active node is lost with sessions at every step of a recording: b has
/// all that their agent was told, and goes on with those that it resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, reason = "one loss, what follows in order")]
async fn no_acknowledged_byte_is_lost_with_the_active_node() {
    let Some(bin) = postgresql() else { return };
    let (mut duo, core_a, mut core_b) = serving(bin).await;
    let (tunnel, _) = duo.dial(&duo.site.a).await.unwrap();

    let mut takes = BTreeMap::new();
    for step in ["opened", "said", "ended", "sealed", "ending"] {
        takes.insert(step, Take::open(&duo, &duo.site.a, &tunnel).await);
    }
    // The files of the agent, and a session whose agent is lost too.
    for protocol in ["vnc", "web"] {
        let take = Take::open_as(&duo, &duo.site.a, &tunnel, protocol, 60).await;
        takes.insert(protocol, take);
    }
    let orphan = Take::open_as(&duo, &duo.site.a, &tunnel, "ssh", 1).await;
    takes.insert("orphan", orphan);
    for take in takes.values_mut() {
        take.acknowledged().await;
    }
    for step in ["said", "ended", "sealed", "ending", "vnc", "web", "orphan"] {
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
                    if !take.try_say().await {
                        return false;
                    }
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
    let (tunnel, _) = duo.dial(&duo.site.b).await.unwrap();
    let orphan = takes.remove("orphan").unwrap();
    let done = [takes.remove("sealed"), takes.remove("ended")].map(Option::unwrap);
    let mut resumed: Vec<Take> = takes.into_values().collect();
    for task in writing {
        resumed.push(task.await.unwrap());
    }
    let told: usize = resumed.iter().map(Take::told).sum();
    assert!(told > 400, "{told}");
    // They go on, b alone, as if nothing had happened.
    for take in &mut resumed {
        take.resume(&tunnel).await;
        for _ in 0..5 {
            take.say().await;
        }
        take.end().await;
    }
    for take in resumed.iter().chain(&done) {
        wait_for("the seal", || {
            take.row(&duo.site, &duo.site.b, "state") == "sealed"
        });
        let stored = take.stored(&duo.site, &duo.site.b, &duo.site.b);
        assert_eq!(stored, take.ends.len());
    }
    assert!(resumed.iter().all(|t| t.segments(&duo, &duo.site.b) == 2));
    // One whose end was received needs no agent.
    assert!(done.iter().all(|t| t.segments(&duo, &duo.site.b) <= 2));
    // Another whose agent never came back ends as it is, once its grace is
    // over: 1 s, and the margin.
    let sealed = || orphan.row(&duo.site, &duo.site.b, "state || ' ' || coalesce(code, '')");
    assert_eq!(sealed(), "recording");
    // The margin alone is as long as [`WAIT`].
    tokio::time::sleep(Duration::from_secs(10)).await;
    wait_for("the end of the grace", || sealed() != "recording");
    assert_eq!(sealed(), "incomplete REC-E005");
    assert_eq!(orphan.stored(&duo.site, &duo.site.b, &duo.site.b), 100);
    eprintln!(
        "{} recordings resumed, {told} messages acknowledged by a, all on b",
        resumed.len()
    );
    eprintln!("{}", verified_with_files(&duo, &duo.site.b, &duo.site.b));
    // No state is left once everything is sealed.
    let left = std::fs::read_dir(duo.site.b.dir.join("transcripts"))
        .unwrap()
        .filter(|e| {
            let path = e.as_ref().unwrap().path();
            path.extension().is_some_and(|e| e == "state")
        })
        .count();
    assert_eq!(left, 0);
    core_b.stop();
}

/// The core of the active node stops at each step of a takeover, b following
/// all along: no byte acknowledged is lost, no segment is closed twice, and
/// both nodes have the same files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines, reason = "one takeover, step by step")]
async fn a_core_stopped_at_each_step_of_a_takeover_goes_on() {
    const SEALED: &str = "transcript.sealed";
    let Some(bin) = postgresql() else { return };
    let (duo, mut core_a, core_b) = serving(bin).await;
    let (mut tunnel, _) = duo.dial(&duo.site.a).await.unwrap();
    let mut takes = Vec::new();
    for protocol in ["ssh", "vnc", "web"] {
        let mut take = Take::open_as(&duo, &duo.site.a, &tunnel, protocol, 60).await;
        for _ in 0..30 {
            take.say().await;
        }
        take.acknowledged().await;
        takes.push(take);
    }
    let segments = |takes: &[Take]| -> Vec<usize> {
        takes
            .iter()
            .map(|t| t.segments(&duo, &duo.site.a))
            .collect()
    };
    // While they are recorded, not everything acknowledged.
    for take in &mut takes {
        for _ in 0..7 {
            take.say().await;
        }
    }
    core_a.kill();

    // Before the transaction that closes a file.
    let gate = Gate::close(&duo.site, SEALED);
    core_a = Core::start(&duo.site.a);
    core_a.wait("\"core.started\"", 2);
    tunnel = duo.dial(&duo.site.a).await.unwrap().0;
    let asked = takes[0].session;
    let mut channel = tunnel
        .open_channel(asked, StreamClass::Recording)
        .await
        .unwrap();
    let preamble = Preamble::Resume.encode();
    channel.send.write_all(&preamble).await.unwrap();
    gate.reached(SEALED);
    core_a.kill();
    gate.release();
    assert_eq!(segments(&takes), [1, 1, 1]);

    // Right after it, wherever the core is then: many times.
    for round in 0..4 {
        core_a = Core::start(&duo.site.a);
        core_a.wait("\"core.started\"", 3 + round);
        tunnel = duo.dial(&duo.site.a).await.unwrap().0;
        let before = segments(&takes);
        let mut channels = Vec::new();
        for take in &takes {
            let mut channel = tunnel
                .open_channel(take.session, StreamClass::Recording)
                .await
                .unwrap();
            channel.send.write_all(&preamble).await.unwrap();
            channels.push(channel);
        }
        let of_first = round % takes.len();
        wait_for("a closed file", || {
            segments(&takes)[of_first] > before[of_first]
        });
        core_a.kill();
        let after = segments(&takes);
        assert!(after.iter().zip(&before).all(|(a, b)| *a <= b + 1));
    }

    core_a = Core::start(&duo.site.a);
    core_a.wait("\"core.started\"", 7);
    tunnel = duo.dial(&duo.site.a).await.unwrap().0;
    for take in &mut takes {
        take.resume(&tunnel).await;
        for _ in 0..10 {
            take.say().await;
        }
        take.acknowledged().await;
        assert_eq!(
            take.stored(&duo.site, &duo.site.b, &duo.site.a),
            take.ends.len()
        );
    }

    // After the end, acknowledged, and before its seal: no agent comes back.
    let gate = Gate::close(&duo.site, SEALED);
    for take in &mut takes {
        take.end().await;
    }
    gate.reached(SEALED);
    core_a.kill();
    gate.release();
    core_a = Core::start(&duo.site.a);
    for take in &takes {
        wait_for("the seal", || {
            take.row(&duo.site, &duo.site.a, "state") == "sealed"
        });
        take.same_on_both(&duo);
    }
    let counts = segments(&takes);
    assert!(counts.iter().all(|n| *n >= 3), "{counts:?}");
    let closed = duo
        .verified(&duo.site.a)
        .iter()
        .filter(|r| r.event == SEALED && flag(r, field::FINAL) == Some(false))
        .count();
    assert_eq!(closed, counts.iter().map(|n| n - 1).sum::<usize>());
    duo.wait_covered();
    for node in [&duo.site.a, &duo.site.b] {
        let verified = verified_with_files(&duo, &duo.site.a, node);
        eprintln!("{counts:?} files\n{verified}");
    }
    core_b.stop();
    core_a.stop();
}
