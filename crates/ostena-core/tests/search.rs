//! Search in the history of the sessions (ADR-0046), against PostgreSQL (see
//! `common/mod.rs` for the environment), as the service role: what the
//! recordings showed is found once they are sealed, only there, and no
//! longer after their purge; the database holds no word of it.

#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use common::{TestDb, block_on};
use ostena_common::config::{CoreRetentionConfig, WormSetting};
use ostena_common::secret::SecretBytes;
use ostena_core::audit::{self, ManualClock, Recorder};
use ostena_core::retention::Retention;
use ostena_core::search::{Found, Indexer, MAX_HITS, Search, find};
use ostena_core::transcripts::{Format, RecordingKey, RecordingKeys, Transcripts};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::recording::{EncryptWriter, MasterKey};
use ostena_recorder::EndReason;
use ostena_recorder::graphics::{GraphicsWriter, Header, Profile};
use ostena_recorder::search::Query;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

const DAY: u64 = 86_400;
const ALICE: &str = "11111111-1111-1111-1111-111111111111";
const BOB: &str = "11111111-1111-1111-1111-111111111112";
const GROUP: &str = "22222222-2222-2222-2222-222222222222";
const AGENT: &str = "33333333-3333-3333-3333-333333333333";
const RESOURCE: &str = "44444444-4444-4444-4444-444444444444";
const ACCOUNT: &str = "55555555-5555-5555-5555-555555555555";

const HEADER: &str = "{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1}\n";

fn secret(byte: u8) -> SecretBytes {
    SecretBytes::from((0..32).map(|i| i ^ byte).collect::<Vec<u8>>())
}

fn session(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    dir: PathBuf,
    transcripts: Arc<Transcripts>,
    now: u64,
}

impl Fixture {
    async fn new(test: &str) -> Option<Self> {
        let db = TestDb::create(test).await?;
        db.migrate().await;
        let pool = db.pool().await;
        audit::ensure_genesis(&pool).await.unwrap();
        let dir = std::env::temp_dir().join(format!("ostena-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let transcripts = Arc::new(open(&dir).with_recording_keys(RecordingKeys::new(
            RecordingKey::new(&secret(1)).unwrap(),
            Vec::new(),
        )));
        let now = ostena_audit::unix_now_ms() / 1000;
        db.execute(&format!(
            "INSERT INTO app_user (id, name, display_name)
                 VALUES ('{ALICE}', 'alice', 'Alice'), ('{BOB}', 'bob', 'Bob');
             INSERT INTO gateway_group (id, name) VALUES ('{GROUP}', 'lab');
             INSERT INTO agent (id, gateway_group) VALUES ('{AGENT}', '{GROUP}');
             INSERT INTO resource (id, name, host, port, gateway_group)
                 VALUES ('{RESOURCE}', 'srv', 'srv.lab', 22, '{GROUP}');
             INSERT INTO target_account (id, resource_id, name)
                 VALUES ('{ACCOUNT}', '{RESOURCE}', 'root');"
        ))
        .await;
        for user in [ALICE, BOB] {
            db.execute(&format!(
                "INSERT INTO access_right (id, user_id, account_id, protocol, valid_from,
                                           valid_until, max_session_secs, created_by)
                 VALUES ('{user}', '{user}', '{ACCOUNT}', 'ssh', {}, {}, 3600, 'test')",
                now - 800 * DAY,
                now - 500 * DAY,
            ))
            .await;
        }
        Some(Self {
            db,
            pool,
            dir,
            transcripts,
            now,
        })
    }

    /// Session `n` of `user`, opened `age` seconds ago, its recording sealed
    /// with `clear` in it.
    async fn session(
        &self,
        n: u8,
        user: &str,
        age: u64,
        format: Format,
        clear: &(impl AsRef<[u8]> + ?Sized),
    ) {
        let id = session(n);
        let opened = self.now - age;
        self.db
            .execute(&format!(
                "INSERT INTO login_session (id, user_id, channel, started_at, expires_at)
                     VALUES ('{id}', '{user}', 'web', {opened}, {opened} + 28800);
                 INSERT INTO access_grant (jti, login_session_id, right_id, resource_id, account,
                                           agent_id, gateway_group, protocol, max_session_secs,
                                           issued_at, expires_at)
                     VALUES (decode(repeat('{n:02x}', 16), 'hex'), '{id}', '{user}',
                             '{RESOURCE}', 'root', '{AGENT}', '{GROUP}', 'ssh', 3600,
                             {opened}, {opened} + 60);
                 INSERT INTO access_session (id, jti, agent_id, opened_at, closed_at)
                     VALUES ('{id}', decode(repeat('{n:02x}', 16), 'hex'), '{AGENT}', {opened},
                             {opened} + 600);"
            ))
            .await;
        let master = MasterKey::new(&secret(1)).unwrap();
        let (key, wrapped) = master
            .new_data_key(id.to_bytes(), format.content())
            .unwrap();
        let mut file = Vec::new();
        let mut writer =
            EncryptWriter::new(&mut file, key, id.to_bytes(), format.content()).unwrap();
        writer.write_all(clear.as_ref()).unwrap();
        writer.finish().unwrap();
        std::fs::write(self.transcripts.path(id, format), &file).unwrap();
        sqlx::query(
            "INSERT INTO session_transcript (session_id, agent_id, started_at, state, sealed_at,
                 sha256, size, end_reason, format, wrapped_key, key_kid)
             VALUES ($1::text::uuid, $2::text::uuid, $3, 'sealed', $3 + 600, $4, $5, 'closed', $6,
                     $7, $8)",
        )
        .bind(id.to_string())
        .bind(AGENT)
        .bind(i64::try_from(opened).unwrap())
        .bind(&ostena_crypto::sha256::digest(&file)[..])
        .bind(i64::try_from(file.len()).unwrap())
        .bind(format.name())
        .bind(wrapped)
        .bind(master.kid())
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn index(&self) -> usize {
        Indexer::new(self.pool.clone(), self.transcripts.clone())
            .unwrap()
            .catch_up()
            .await
            .unwrap()
    }

    fn search(query: &str) -> Search {
        Search {
            query: Query::parse(query).unwrap(),
            user: None,
            filter: None,
            from: None,
            until: None,
        }
    }

    async fn ask(&self, search: &Search) -> Found {
        find(&self.pool, &self.transcripts, search).await.unwrap()
    }

    /// The sessions found, in the order they come.
    async fn found(&self, query: &str) -> Vec<Uuid> {
        let found = self.ask(&Self::search(query)).await;
        found.hits.iter().map(|h| h.session).collect()
    }

    async fn end(self) {
        self.pool.close().await;
        let _ = std::fs::remove_dir_all(&self.dir);
        self.db.drop_database().await;
    }
}

fn open(dir: &std::path::Path) -> Transcripts {
    // Without WORM, so that the directory can be removed.
    let mac = HmacKey::new(&HmacKey::generate().unwrap()).unwrap();
    Transcripts::open(dir, mac, WormSetting::Disabled).unwrap()
}

/// A terminal that shows `lines`, one a second.
fn cast(lines: &[&str]) -> String {
    let mut text = HEADER.to_owned();
    for (i, line) in lines.iter().enumerate() {
        let line = serde_json::to_string(&format!("{line}\r\n")).unwrap();
        writeln!(text, "[{}.250000,\"o\",{line}]", i + 1).unwrap();
    }
    text
}

#[test]
fn what_the_sessions_showed_is_found() {
    block_on(async {
        let Some(f) = Fixture::new("search_found").await else {
            return;
        };
        let shell = cast(&["login", "root@fw:~# iptables -F", "root@fw:~# exit", "bye"]);
        f.session(1, ALICE, 400 * DAY, Format::Asciicast, &shell)
            .await;
        f.session(2, BOB, 2 * DAY, Format::Asciicast, &shell).await;
        let at = (f.now - DAY + 90) * 1000 + 5;
        let journal = format!(
            "{{\"v\":\"web-jsonl-v1\",\"ts_ms\":{at},\"session\":\"{}\",\"kind\":\"request\",\
             \"origin\":\"https://bmc.lan\",\"method\":\"POST\",\"path\":\"/power/off\",\
             \"status\":200,\"bytes_in\":0,\"bytes_out\":0,\"duration_ms\":1}}\n",
            session(3)
        );
        f.session(3, ALICE, DAY, Format::WebJsonl, &journal).await;
        // An isolated browser: its requests, at their time in the recording.
        let line = journal.trim_end().replace("/power/off", "/firmware/reset");
        let line = line.replace(&session(3).to_string(), &session(4).to_string());
        let header = Header {
            profile: Profile::Web,
            session: session(4).to_bytes(),
            started_ms: (f.now - DAY) * 1000,
            width: 640,
            height: 480,
        };
        let mut screen = Vec::new();
        let mut writer = GraphicsWriter::new(&header, &mut screen);
        writer.request(90_000, line.as_bytes(), &mut screen);
        writer.end(91_000, EndReason::Closed, &mut screen);
        f.session(4, ALICE, DAY, Format::MkvWeb, &screen).await;
        // Before the index: nothing, and it is said.
        let before = f.ask(&Fixture::search("iptables")).await;
        assert_eq!((before.hits.len(), before.pending), (0, 4));
        assert_eq!(f.index().await, 4);
        assert_eq!(f.index().await, 0);
        let found = f.ask(&Fixture::search("firmware reset")).await;
        assert_eq!(found.hits.len(), 1);
        assert_eq!(found.hits[0].session, session(4));
        assert_eq!(found.hits[0].offset_ms, 90_005);
        assert_eq!(found.hits[0].at, f.now - DAY + 90);

        // Most recent first, over the years.
        let found = f.ask(&Fixture::search("iptables -f")).await;
        assert_eq!((found.more, found.pending), (false, 0));
        let hits = &found.hits;
        assert_eq!(hits.len(), 2);
        assert_eq!((hits[0].session, hits[1].session), (session(2), session(1)));
        assert_eq!(hits[0].at, f.now - 2 * DAY + 2);
        assert_eq!(hits[0].offset_ms, 2250);
        assert_eq!(
            hits[0].lines,
            ["login", "root@fw:~# iptables -F", "root@fw:~# exit"]
        );
        assert_eq!(hits[0].line, 1);
        assert_eq!(f.found("\"iptables -F\"").await.len(), 2);
        // The words are there, not the text.
        assert_eq!(f.found("\"-F iptables\"").await.len(), 0);
        assert_eq!(f.found("iptable").await.len(), 0);

        let web = f.ask(&Fixture::search("/power/off bmc.lan")).await;
        assert_eq!(web.hits.len(), 1);
        assert_eq!(web.hits[0].session, session(3));
        assert_eq!(web.hits[0].lines, ["POST https://bmc.lan/power/off"]);
        assert_eq!((web.hits[0].at, web.hits[0].offset_ms), (at / 1000, 90_005));

        // By user, by text, by time.
        let mut search = Fixture::search("iptables");
        search.user = Some(Uuid::parse(ALICE).unwrap());
        assert_eq!(f.ask(&search).await.hits[0].session, session(1));
        assert_eq!(f.ask(&search).await.hits.len(), 1);
        search.user = None;
        search.filter = Some("BOB".into());
        assert_eq!(f.ask(&search).await.hits[0].session, session(2));
        search.filter = Some("root@srv".into());
        assert_eq!(f.ask(&search).await.hits.len(), 2);
        search.until = Some(f.now - 30 * DAY);
        assert_eq!(f.ask(&search).await.hits[0].session, session(1));
        search.until = None;
        search.from = Some(f.now - 30 * DAY);
        assert_eq!(f.ask(&search).await.hits.len(), 1);
        f.end().await;
    });
}

/// What is searched is only words: no syntax of SQL, `LIKE`, or a regular
/// expression means anything.
#[test]
fn a_hostile_query_is_only_words() {
    block_on(async {
        let Some(f) = Fixture::new("search_hostile").await else {
            return;
        };
        let shell = cast(&["root@fw:~# iptables -F", "a%b 50% done"]);
        f.session(1, ALICE, DAY, Format::Asciicast, &shell).await;
        assert_eq!(f.index().await, 1);
        for nothing in [
            "'; DROP TABLE access_session; --",
            "iptables' OR '1'='1",
            "iptab%",
            "iptabl_s",
            "iptables.*",
            "(a+)+$ b",
        ] {
            assert!(f.found(nothing).await.is_empty(), "{nothing}");
        }
        assert_eq!(f.found("iptables").await, [session(1)]);
        let many = "a b c d e f g h i j k l m n o p q";
        for wrong in ["", "%'\"--", many, &"a".repeat(129)] {
            assert!(Query::parse(wrong).is_err(), "{wrong}");
        }
        f.end().await;
    });
}

/// Long recordings: passages in later chunks are found where they are, and
/// a frequent word gives the last ones, without end.
#[test]
fn a_long_recording_is_searched_to_its_end() {
    block_on(async {
        let Some(f) = Fixture::new("search_long").await else {
            return;
        };
        let lines: Vec<String> = (0..12_000)
            .map(|i| format!("common line n{i} value {}", "x".repeat(i % 60)))
            .collect();
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        f.session(1, ALICE, DAY, Format::Asciicast, &cast(&lines))
            .await;
        assert_eq!(f.index().await, 1);
        for i in [0, 31, 32, 5_000, 11_999] {
            let found = f.ask(&Fixture::search(&format!("n{i}"))).await;
            assert_eq!(found.hits.len(), 1, "n{i}");
            assert_eq!(found.hits[0].offset_ms, (i + 1) * 1000 + 250);
            assert!(found.hits[0].lines[found.hits[0].line].contains(&format!("n{i} ")));
        }
        let common = f.ask(&Fixture::search("common")).await;
        assert_eq!((common.hits.len(), common.more), (MAX_HITS, true));
        assert!(common.hits.windows(2).all(|w| w[0].at > w[1].at));
        f.end().await;
    });
}

/// The index holds hashes only, and an altered file is neither indexed nor
/// shown.
#[test]
fn the_database_holds_no_word_and_an_altered_file_gives_nothing() {
    block_on(async {
        let Some(f) = Fixture::new("search_secret").await else {
            return;
        };
        f.session(1, ALICE, DAY, Format::Asciicast, &cast(&["hunter2"]))
            .await;
        f.session(2, ALICE, DAY, Format::Asciicast, &cast(&["hunter2"]))
            .await;
        let second = f.transcripts.path(session(2), Format::Asciicast);
        let mut bytes = std::fs::read(&second).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&second, bytes).unwrap();
        assert_eq!(f.index().await, 1);
        let found = f.ask(&Fixture::search("hunter2")).await;
        assert_eq!((found.hits.len(), found.pending), (1, 1));
        let clear: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM search_passage p WHERE p::text LIKE '%hunter%'",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(clear, 0);
        // Altered after it was indexed.
        let first = f.transcripts.path(session(1), Format::Asciicast);
        let mut bytes = std::fs::read(&first).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&first, bytes).unwrap();
        assert_eq!(f.found("hunter2").await, []);
        // Without the master key, no index at all.
        assert!(Indexer::new(f.pool.clone(), Arc::new(open(&f.dir))).is_none());
        f.end().await;
    });
}

/// The purge of a recording takes it out of the index in its transaction,
/// and the last one of a period takes the key of the period.
#[test]
fn the_purge_empties_the_index_and_destroys_the_keys() {
    block_on(async {
        let Some(f) = Fixture::new("search_purge").await else {
            return;
        };
        let shell = cast(&["uname -a"]);
        f.session(1, ALICE, 200 * DAY, Format::Asciicast, &shell)
            .await;
        f.session(2, ALICE, 100 * DAY, Format::Asciicast, &shell)
            .await;
        f.session(3, ALICE, DAY, Format::Asciicast, &shell).await;
        assert_eq!(f.index().await, 3);
        assert_eq!(f.db.number("SELECT count(*) FROM search_period").await, 3);
        // One is held for a litigation: its words and their key stay.
        f.db.execute(&format!(
            "INSERT INTO retention_hold (session_id, reason, held_at, held_by)
             VALUES ('{}', 'contentieux en cours', 1, 'test')",
            session(2)
        ))
        .await;
        let retention = Retention::new(
            f.pool.clone(),
            Arc::new(Recorder::new()),
            Some(f.transcripts.clone()),
            CoreRetentionConfig {
                recordings_days: 30,
                audit_days: 900,
                sessions_days: 800,
                accounts_days: 800,
            },
            Vec::new(),
            Arc::new(ManualClock::new(f.now * 1000)),
        );
        let purged = retention.purge().await.unwrap();
        assert_eq!((purged.recordings, purged.search_periods), (1, 1));
        assert_eq!(f.found("uname").await, [session(3), session(2)]);
        assert_eq!(f.db.number("SELECT count(*) FROM search_period").await, 2);
        // The current period stays, even empty; nothing is left to do.
        assert_eq!(retention.purge().await.unwrap().search_periods, 0);
        // Not indexed again.
        assert_eq!(f.index().await, 0);
        f.end().await;
    });
}
