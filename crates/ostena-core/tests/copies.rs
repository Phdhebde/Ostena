//! The copy of the recordings between the two nodes (ADR-0041, section 8),
//! both sides in this process, on a real PostgreSQL (see `common/mod.rs`):
//! what is sealed is copied, what is missing is fetched, what is purged goes
//! from both, and a request alone changes nothing. The live copy, with two
//! real nodes, is in `ostena-cli` (`tests/pair/recordings.rs`).

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::panic, reason = "test helpers")]

mod common;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{TestDb, block_on};
use ostena_common::config::{CoreRetentionConfig, WormSetting};
use ostena_common::secret::SecretBytes;
use ostena_core::audit::{self, ManualClock, Recorder};
use ostena_core::copies::{Copies, Receiver};
use ostena_core::retention::Retention;
use ostena_core::transcripts::{Format, RecordingKey, RecordingKeys, Transcripts};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::recording::{Content, EncryptWriter, MasterKey};
use ostena_pair::recordings::{
    self, Failure, FileId, Request, Response, Seal, VERSION, read_frame,
};
use ostena_platform::worm::{self, Protection};
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const DAY: u64 = 86_400;
/// Every file closed by a takeover is copied, once there are two.
const CLOSED_COPIED: &str = "segment = 3 AND (SELECT count(*) FROM transcript_segment s \
     WHERE s.session_id = session_transcript.session_id AND s.copied_to IS NOT NULL) = 2";
const WAIT: Duration = Duration::from_secs(20);
const USER: &str = "11111111-1111-1111-1111-111111111111";
const GROUP: &str = "22222222-2222-2222-2222-222222222222";
const AGENT: &str = "33333333-3333-3333-3333-333333333333";
const RESOURCE: &str = "44444444-4444-4444-4444-444444444444";
const ACCOUNT: &str = "55555555-5555-5555-5555-555555555555";
const RIGHT: &str = "66666666-6666-6666-6666-666666666666";
const LOGIN: &str = "77777777-7777-7777-7777-777777777777";

fn secret() -> SecretBytes {
    SecretBytes::from((1..=32).collect::<Vec<u8>>())
}

fn master() -> MasterKey {
    MasterKey::new(&secret()).unwrap()
}

fn session(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Joins the active core to the passive one that waits, as two relays do.
fn relay(dir: &Path) -> JoinHandle<()> {
    let listener = UnixListener::bind(dir.join(recordings::SOCKET)).unwrap();
    tokio::spawn(async move {
        let mut waiting: Option<UnixStream> = None;
        let mut joined = tokio::task::JoinSet::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            if stream.read_u8().await.unwrap() == recordings::RECEIVE {
                waiting = Some(stream);
            } else if let Some(mut passive) = waiting.take() {
                joined.spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut passive).await;
                });
            }
        }
    })
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    dir: PathBuf,
    a: Arc<Transcripts>,
    b: Arc<Transcripts>,
    relay: JoinHandle<()>,
    now: u64,
}

impl Fixture {
    async fn new(test: &str) -> Option<Self> {
        let db = TestDb::create(test).await?;
        db.migrate().await;
        let pool = db.pool().await;
        audit::ensure_genesis(&pool).await.unwrap();
        let dir = std::env::temp_dir().join(format!("ostena-{test}-{}", std::process::id()));
        clean(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let worm = if worm::probe(&dir).is_ok() {
            WormSetting::Required
        } else {
            WormSetting::Disabled
        };
        let [a, b] = ["a", "b"].map(|node| {
            let mac = HmacKey::new(&HmacKey::generate().unwrap()).unwrap();
            Arc::new(
                Transcripts::open(&dir.join(node), mac, worm)
                    .unwrap()
                    .with_recording_keys(RecordingKeys::new(
                        RecordingKey::new(&secret()).unwrap(),
                        Vec::new(),
                    )),
            )
        });
        let now = ostena_audit::unix_now_ms() / 1000;
        let (from, until) = (now - 200 * DAY, now + DAY);
        db.execute(&format!(
            "INSERT INTO app_user (id, name, display_name) VALUES ('{USER}', 'alice', 'Alice');
             INSERT INTO gateway_group (id, name) VALUES ('{GROUP}', 'lab');
             INSERT INTO agent (id, gateway_group) VALUES ('{AGENT}', '{GROUP}');
             INSERT INTO resource (id, name, host, port, gateway_group)
                 VALUES ('{RESOURCE}', 'srv', 'srv.lab', 22, '{GROUP}');
             INSERT INTO target_account (id, resource_id, name)
                 VALUES ('{ACCOUNT}', '{RESOURCE}', 'root');
             INSERT INTO access_right (id, user_id, account_id, protocol, valid_from,
                                       valid_until, max_session_secs, created_by)
                 VALUES ('{RIGHT}', '{USER}', '{ACCOUNT}', 'ssh', {from}, {until}, 3600, 'test');
             INSERT INTO login_session (id, user_id, certificate_sha256, started_at, expires_at)
                 VALUES ('{LOGIN}', '{USER}', decode(repeat('01', 32), 'hex'), {from},
                         {from} + 28800);"
        ))
        .await;
        Some(Self {
            relay: relay(&dir),
            db,
            pool,
            dir,
            a,
            b,
            now,
        })
    }

    /// Session `n`, ended `age` seconds ago, its recording of `size` bytes
    /// sealed on node a alone.
    async fn sealed(&self, n: u8, age: u64, size: usize) -> Vec<u8> {
        let id = session(n);
        let (key, wrapped) = master()
            .new_data_key(id.to_bytes(), Content::Asciicast)
            .unwrap();
        let mut writer =
            EncryptWriter::new(Vec::new(), key, id.to_bytes(), Content::Asciicast).unwrap();
        writer.write_all(&vec![n; size]).unwrap();
        let (bytes, written) = writer.finish().unwrap();
        let path = self.a.path(id, Format::Asciicast);
        std::fs::write(&path, &bytes).unwrap();
        let at = self.now - age;
        self.db
            .execute(&format!(
                "INSERT INTO access_grant (jti, login_session_id, right_id, agent_id,
                     gateway_group, resource_id, account, protocol, max_session_secs,
                     issued_at, expires_at)
                 VALUES (decode(repeat('{n:02x}', 16), 'hex'), '{LOGIN}', '{RIGHT}', '{AGENT}',
                     '{GROUP}', '{RESOURCE}', 'root', 'ssh', 3600, {at}, {at} + 60);
                 INSERT INTO access_session (id, jti, agent_id, opened_at, closed_at)
                 VALUES ('{id}', decode(repeat('{n:02x}', 16), 'hex'), '{AGENT}', {at}, {at});
                 INSERT INTO session_transcript (session_id, agent_id, started_at, state,
                     sealed_at, sha256, size, end_reason, wrapped_key, key_kid)
                 VALUES ('{id}', '{AGENT}', {at}, 'sealed', {at}, '\\x{}', {}, 'closed',
                     '\\x{}', '{}');",
                hex(&written.sha256),
                written.size,
                hex(&wrapped),
                master().kid(),
            ))
            .await;
        bytes
    }

    /// The same recording in three files, two of them closed by a takeover.
    async fn in_parts(&self, n: u8, age: u64) -> Vec<Vec<u8>> {
        let last = self.sealed(n, age, 90_000).await;
        let (id, at) = (session(n), self.now - age);
        let mut parts = Vec::new();
        for segment in 1..=2u8 {
            let (key, wrapped) = master()
                .new_data_key(id.to_bytes(), Content::Asciicast)
                .unwrap();
            let mut bytes = Vec::new();
            let mut writer =
                EncryptWriter::new(&mut bytes, key, id.to_bytes(), Content::Asciicast).unwrap();
            writer.write_all(&vec![segment; 200_000]).unwrap();
            writer.flush().unwrap();
            self.db
                .execute(&format!(
                    "INSERT INTO transcript_segment (session_id, segment, sealed_at, sha256,
                         size, wrapped_key, key_kid)
                     VALUES ('{id}', {segment}, {at}, '\\x{}', {}, '\\x{}', '{}');",
                    hex(&ostena_crypto::sha256::digest(&bytes)),
                    bytes.len(),
                    hex(&wrapped),
                    master().kid(),
                ))
                .await;
            parts.push(bytes);
        }
        parts.push(last);
        self.db
            .execute(&format!(
                "UPDATE session_transcript SET segment = 3 WHERE session_id = '{id}'"
            ))
            .await;
        std::fs::remove_file(self.path_a(n)).unwrap();
        for (segment, bytes) in (1..).zip(&parts) {
            std::fs::write(Fixture::part(&self.path_a(n), segment), bytes).unwrap();
        }
        parts
    }

    fn part(first: &Path, segment: usize) -> PathBuf {
        match segment {
            1 => first.to_owned(),
            n => first.with_extension(format!("{n}.cast")),
        }
    }

    fn receiver(&self) -> Receiver {
        Receiver::spawn(
            &self.dir,
            self.b.clone(),
            self.db.config.clone(),
            self.db.mode,
        )
        .unwrap()
    }

    fn sender(&self) -> (Arc<Copies>, Vec<JoinHandle<()>>) {
        let (_, alone) = watch::channel(false);
        Copies::start(&self.dir, "b", &self.a, &self.pool, alone).unwrap()
    }

    async fn count(&self, filter: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM session_transcript WHERE {filter}"
        )))
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn until(&self, filter: &str, expected: i64) {
        let start = Instant::now();
        while self.count(filter).await != expected {
            assert!(start.elapsed() < WAIT, "not {expected} rows: {filter}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn path_a(&self, n: u8) -> PathBuf {
        self.a.path(session(n), Format::Asciicast)
    }

    fn path_b(&self, n: u8) -> PathBuf {
        self.b.path(session(n), Format::Asciicast)
    }

    async fn drop(self) {
        self.relay.abort();
        clean(&self.dir);
        self.pool.close().await;
        self.db.drop_database().await;
    }
}

/// Removes the directory of a test, write-once files included.
fn clean(dir: &Path) {
    for node in ["a", "b"] {
        for entry in std::fs::read_dir(dir.join(node)).into_iter().flatten() {
            unprotect(&entry.unwrap().path());
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

fn unprotect(path: &Path) {
    let file = std::fs::File::open(path).unwrap();
    if worm::protection(&file).is_ok_and(|p| p != Protection::None) {
        worm::protect(&file, Protection::None).unwrap();
    }
}

fn stop(tasks: Vec<JoinHandle<()>>) {
    for task in tasks {
        task.abort();
    }
}

#[test]
fn sealed_recordings_are_caught_up_fetched_and_purged_on_both_nodes() {
    block_on(async {
        let Some(f) = Fixture::new("sealed_recordings_are_caught_up").await else {
            return;
        };
        let mut files = Vec::new();
        for (n, size) in [(1, 10), (2, 700_000), (3, 3_000_000), (4, 65_536)] {
            files.push(f.sealed(n, 40 * DAY, size).await);
        }
        let parts = f.in_parts(5, 40 * DAY).await;
        std::fs::write(Fixture::part(&f.path_b(5), 2), &parts[1][..70_000]).unwrap();
        // Leftovers of b: cut, altered, and foreign.
        std::fs::write(f.path_b(2), &files[1][..300_001]).unwrap();
        let mut altered = files[2].clone();
        altered[1_000_000] ^= 1;
        std::fs::write(f.path_b(3), &altered).unwrap();
        std::fs::write(f.path_b(4), b"nothing of ours").unwrap();
        let receiver = f.receiver();
        let (_, tasks) = f.sender();
        f.until("copied_to IS NOT NULL", 5).await;
        f.until(CLOSED_COPIED, 1).await;
        for (n, bytes) in (1..).zip(&files) {
            assert!(&std::fs::read(f.path_b(n)).unwrap() == bytes, "{n}");
        }
        for (segment, bytes) in (1..).zip(&parts) {
            assert_eq!(
                &std::fs::read(Fixture::part(&f.path_b(5), segment)).unwrap(),
                bytes
            );
        }
        stop(tasks);

        // Node a, rebuilt, lacks files that b has; b, another disk as far
        // as the rows say.
        for n in [1, 3] {
            unprotect(&f.path_a(n));
            std::fs::remove_file(f.path_a(n)).unwrap();
        }
        let second = Fixture::part(&f.path_a(5), 2);
        unprotect(&second);
        std::fs::remove_file(&second).unwrap();
        f.db.execute(
            "UPDATE session_transcript SET copied_to = NULL;
             UPDATE transcript_segment SET copied_to = NULL;",
        )
        .await;
        let (copies, tasks) = f.sender();
        f.until("copied_to IS NOT NULL", 5).await;
        f.until(CLOSED_COPIED, 1).await;
        for n in [1u8, 3] {
            assert_eq!(
                ostena_crypto::sha256::digest(&std::fs::read(f.path_a(n)).unwrap()),
                ostena_crypto::sha256::digest(&files[usize::from(n) - 1])
            );
        }

        assert_eq!(std::fs::read(&second).unwrap(), parts[1]);

        // A purge while b is away: gone from a, and said so only once b
        // has removed its copy.
        f.a.copy_to(copies);
        let purge = || async {
            Retention::new(
                f.pool.clone(),
                Arc::new(Recorder::new()),
                Some(f.a.clone()),
                CoreRetentionConfig {
                    recordings_days: 30,
                    audit_days: 365,
                    sessions_days: 365,
                    accounts_days: 365,
                },
                Vec::new(),
                Arc::new(ManualClock::new(f.now * 1000)),
            )
            .purge()
            .await
            .unwrap()
        };
        receiver.stop().await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let first = purge().await;
        assert_eq!((first.recordings, first.files_removed), (5, 0));
        assert!((1..=5).all(|n| !f.path_a(n).exists() && f.path_b(n).exists()));
        assert_eq!(
            f.count("purged_at IS NOT NULL AND removed_at IS NULL")
                .await,
            5
        );

        let receiver = f.receiver();
        let start = Instant::now();
        while f.count("removed_at IS NOT NULL").await < 5 {
            assert!(start.elapsed() < WAIT, "still on b");
            purge().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!((1..=5).all(|n| !f.path_b(n).exists()));
        for path in [f.path_a(5), f.path_b(5)] {
            assert!((1..=3).all(|segment| !Fixture::part(&path, segment).exists()));
        }
        receiver.stop().await;
        stop(tasks);
        f.drop().await;
    });
}

/// A connection to the passive core, that says what the test wants.
struct Raw {
    stream: UnixStream,
    number: u32,
}

impl Raw {
    async fn join(dir: &Path) -> Self {
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < WAIT);
            let mut stream = UnixStream::connect(dir.join(recordings::SOCKET))
                .await
                .unwrap();
            stream.write_u8(recordings::SEND).await.unwrap();
            let mut raw = Self { stream, number: 0 };
            let hello = raw.try_ask(&Request::Hello { version: VERSION }).await;
            if matches!(
                hello,
                Some(Response::Hello {
                    version: VERSION,
                    ..
                })
            ) {
                return raw;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn try_ask(&mut self, request: &Request) -> Option<Response> {
        self.number += 1;
        self.stream
            .write_all(&request.encode(self.number))
            .await
            .ok()?;
        let frame = read_frame(&mut self.stream).await.ok()??;
        let (number, response) = Response::decode(&frame).unwrap();
        assert_eq!(number, self.number);
        Some(response)
    }

    async fn ask(&mut self, request: &Request) -> Response {
        self.try_ask(request).await.unwrap()
    }

    async fn fails(&mut self, request: &Request, expected: Failure) {
        match self.ask(request).await {
            Response::Failed { failure, .. } if failure == expected => {}
            other => panic!("{other:?} instead of {expected:?}"),
        }
    }
}

#[test]
fn the_passive_core_keeps_nothing_it_cannot_verify() {
    block_on(async {
        let Some(f) = Fixture::new("the_passive_core_keeps_nothing").await else {
            return;
        };
        let bytes = f.sealed(1, DAY, 100_000).await;
        let wrapped: Vec<u8> = sqlx::query_scalar("SELECT wrapped_key FROM session_transcript")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        let receiver = f.receiver();
        let mut raw = Raw::join(&f.dir).await;
        let file = FileId {
            session: session(1).to_bytes(),
            segment: 1,
            content: Content::Asciicast as u8,
        };
        let open = |kid: &str, wrapped: &[u8]| Request::Open {
            file,
            kid: kid.as_bytes().try_into().unwrap(),
            wrapped: Box::new(wrapped.try_into().unwrap()),
            seal: None,
        };
        let data = |offset: usize, bytes: &[u8]| Request::Data {
            file,
            offset: offset as u64,
            bytes: bytes.to_vec(),
            state: None,
        };
        let kid = master().kid().to_owned();

        // Neither another key, nor bytes without an open file.
        raw.fails(&open("0123456789abcdef", &wrapped), Failure::Key)
            .await;
        raw.fails(&open(&kid, &[1; 61]), Failure::Key).await;
        raw.fails(&data(0, &bytes), Failure::Refused).await;
        // Nor a seal that the database does not know.
        let forged = Request::Open {
            file,
            kid: kid.as_bytes().try_into().unwrap(),
            wrapped: Box::new(wrapped.as_slice().try_into().unwrap()),
            seal: Some(Seal {
                size: bytes.len() as u64,
                sha256: [9; 32],
            }),
        };
        raw.fails(&forged, Failure::NotYet).await;
        assert!(!f.path_b(1).exists());

        // The same bytes twice, or a hole: refused, nothing written.
        let good = open(&kid, &wrapped);
        assert_eq!(raw.ask(&good).await, Response::Held { len: 0 });
        assert_eq!(
            raw.ask(&data(0, &bytes[..70_000])).await,
            Response::Held { len: 70_000 }
        );
        raw.fails(&data(0, &bytes[..70_000]), Failure::Refused)
            .await;
        raw.fails(&data(70_001, &bytes[70_001..]), Failure::Refused)
            .await;
        assert_eq!(std::fs::read(f.path_b(1)).unwrap(), &bytes[..70_000]);
        // An altered chunk: refused; the authentic ones stay.
        let mut altered = bytes[70_000..].to_vec();
        altered[10] ^= 1;
        raw.fails(&data(70_000, &altered), Failure::Altered).await;
        let Response::Held { len } = raw.ask(&good).await else {
            panic!("not reopened");
        };
        let len = usize::try_from(len).unwrap();
        assert!(len > 0 && len <= 70_000);
        assert_eq!(std::fs::read(f.path_b(1)).unwrap(), &bytes[..len]);
        // A purge that the database does not say.
        let remove = Request::Remove {
            session: file.session,
            content: file.content,
        };
        raw.fails(&remove, Failure::NotYet).await;
        assert!(f.path_b(1).exists());
        // Another seal than that of the file: it is given up.
        assert!(matches!(
            raw.ask(&data(len, &bytes[len..])).await,
            Response::Held { .. }
        ));
        let seal = Seal {
            size: bytes.len() as u64,
            sha256: [0; 32],
        };
        raw.fails(&Request::Seal { file, seal }, Failure::Altered)
            .await;
        assert!(!f.path_b(1).exists());
        // A malformed frame ends the link; another one is served.
        raw.stream
            .write_all(&[0, 0, 0, 5, 0, 0, 0, 1, 99])
            .await
            .unwrap();
        assert!(raw.stream.read_u8().await.is_err());
        let mut raw = Raw::join(&f.dir).await;
        assert_eq!(raw.ask(&Request::Ping).await, Response::Done);
        receiver.stop().await;
        f.drop().await;
    });
}
