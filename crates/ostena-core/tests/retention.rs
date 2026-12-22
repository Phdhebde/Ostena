//! Retention and purge (ADR-0033), against PostgreSQL (see `common/mod.rs`
//! for the environment): the purge runs as the service role, with an
//! injected clock; the litigation holds are respected; the audit export
//! and the transcript directory still verify offline, a purged file being
//! no break and a file removed by hand still one.

#![allow(clippy::unwrap_used, reason = "test helpers")]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::{TestDb, block_on};
use ostena_audit::{ActorKind, Event, EventKind, Outcome, TrustedKeys, field, verify_export};
use ostena_common::config::{CoreRetentionConfig, WormSetting};
use ostena_core::audit::{self, Cadence, HeadSigner, ManualClock, Recorder};
use ostena_core::retention::{self, Purged, Retention};
use ostena_core::transcripts::{Format, Transcripts};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::p256::SigningKey;
use ostena_tunnel::Uuid;
use sqlx::PgPool;

const DAY: u64 = 86_400;
const USER: &str = "11111111-1111-1111-1111-111111111111";
const GROUP: &str = "22222222-2222-2222-2222-222222222222";
const AGENT: &str = "33333333-3333-3333-3333-333333333333";
const RESOURCE: &str = "44444444-4444-4444-4444-444444444444";
const ACCOUNT: &str = "55555555-5555-5555-5555-555555555555";
const RIGHT: &str = "66666666-6666-6666-6666-666666666666";

const PERIODS: CoreRetentionConfig = CoreRetentionConfig {
    recordings_days: 30,
    audit_days: 365,
    sessions_days: 60,
};

fn now() -> u64 {
    ostena_audit::unix_now_ms() / 1000
}

fn session(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}

fn login(n: u8) -> String {
    format!("{n:02x}{n:02x}{n:02x}{n:02x}-0000-4000-8000-000000000000")
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    dir: PathBuf,
    transcripts: Arc<Transcripts>,
    recorder: Arc<Recorder>,
    signer: HeadSigner,
    key: Arc<SigningKey>,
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
        // Without WORM, so that the directory can be removed.
        let transcripts = Arc::new(
            Transcripts::open(
                &dir,
                HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
                WormSetting::Disabled,
            )
            .unwrap(),
        );
        let recorder = Arc::new(Recorder::new());
        let key = Arc::new(SigningKey::generate().unwrap().0);
        let now = now();
        let signer = HeadSigner::new(
            pool.clone(),
            key.clone(),
            Cadence {
                head_interval: Duration::from_secs(10),
                heartbeat_secs: 3600,
                max_records: 1000,
            },
            Arc::new(ManualClock::new(now * 1000)),
            recorder.clone(),
        );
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
                 VALUES ('{RIGHT}', '{USER}', '{ACCOUNT}', 'ssh', {}, {}, 3600, 'test');",
            now - 300 * DAY,
            now + 60 * DAY,
        ))
        .await;
        Some(Self {
            db,
            pool,
            dir,
            transcripts,
            recorder,
            signer,
            key,
            now,
        })
    }

    /// A login session `n` started `age` seconds ago (eight hours long),
    /// of the portal with `web`.
    async fn login(&self, n: u8, age: u64, web: bool) {
        let started = self.now - age;
        let id = login(n);
        if web {
            self.db
                .execute(&format!(
                    "INSERT INTO login_session (id, user_id, channel, started_at, expires_at)
                     VALUES ('{id}', '{USER}', 'web', {started}, {});
                     INSERT INTO web_session (login_session_id, cookie_sha256, source,
                                              authenticated_at, last_activity_at)
                     VALUES ('{id}', decode(repeat('{n:02x}', 32), 'hex'), '127.0.0.1',
                             {started}, {started});",
                    started + 28_800
                ))
                .await;
        } else {
            self.db
                .execute(&format!(
                    "INSERT INTO login_session (id, user_id, certificate_sha256, started_at,
                                                expires_at)
                     VALUES ('{id}', '{USER}', decode(repeat('{n:02x}', 32), 'hex'),
                             {started}, {});",
                    started + 28_800
                ))
                .await;
        }
    }

    /// A grant `jti` of login session `login_n`, issued `age` seconds ago.
    async fn grant(&self, jti: u8, login_n: u8, age: u64) {
        let issued = self.now - age;
        self.db
            .execute(&format!(
                "INSERT INTO access_grant (jti, login_session_id, right_id, agent_id,
                     gateway_group, resource_id, account, protocol, max_session_secs,
                     issued_at, expires_at, consumed_at, consumed_by)
                 VALUES (decode(repeat('{jti:02x}', 16), 'hex'), '{}', '{RIGHT}', '{AGENT}',
                     '{GROUP}', '{RESOURCE}', 'root', 'ssh', 3600, {issued}, {}, NULL, NULL);",
                login(login_n),
                issued + 60,
            ))
            .await;
    }

    /// Session `n` opened `age` seconds ago with grant `n`, closed after
    /// ten minutes, and its transcript sealed then: with a file and its
    /// seal in the chain, or (`file` false) incomplete, without file.
    async fn session(&self, n: u8, login_n: u8, age: u64, file: bool) {
        self.grant(n, login_n, age).await;
        let opened = self.now - age;
        let closed = opened + 600;
        let id = session(n);
        self.db
            .execute(&format!(
                "INSERT INTO access_session (id, jti, agent_id, opened_at, closed_at)
                 VALUES ('{id}', decode(repeat('{n:02x}', 16), 'hex'), '{AGENT}', {opened},
                         {closed});"
            ))
            .await;
        let mut event = Event::new(
            EventKind::TranscriptSealed,
            Outcome::Success,
            ActorKind::Agent,
            AGENT,
        )
        .uuid(field::ACCESS_SESSION, id.to_bytes());
        if file {
            let content = format!("{{\"version\":2}}\n[0.1,\"o\",\"session {n}\"]\n");
            std::fs::write(self.transcripts.path(id, Format::Asciicast), &content).unwrap();
            let sha256 = ostena_crypto::sha256::digest(content.as_bytes());
            self.db
                .execute(&format!(
                    "INSERT INTO session_transcript (session_id, agent_id, started_at, state,
                         sealed_at, sha256, size, end_reason)
                     VALUES ('{id}', '{AGENT}', {opened}, 'sealed', {closed},
                             decode('{}', 'hex'), {}, 'closed');",
                    hex(&sha256),
                    content.len()
                ))
                .await;
            event = event
                .bytes(field::SHA256, sha256)
                .u64(field::SIZE, content.len() as u64)
                .bool(field::COMPLETE, true);
        } else {
            self.db
                .execute(&format!(
                    "INSERT INTO session_transcript (session_id, agent_id, started_at, state,
                         sealed_at, code)
                     VALUES ('{id}', '{AGENT}', {opened}, 'incomplete', {closed}, 'REC-E004');"
                ))
                .await;
            event = event
                .bool(field::COMPLETE, false)
                .text(field::CODE, "REC-E004");
        }
        let mut tx = self.pool.begin().await.unwrap();
        audit::append(&mut tx, event).await.unwrap();
        tx.commit().await.unwrap();
    }

    fn retention(&self, at: u64) -> Retention {
        Retention::new(
            self.pool.clone(),
            self.recorder.clone(),
            Some(self.transcripts.clone()),
            PERIODS,
            Arc::new(ManualClock::new(at * 1000)),
        )
    }

    async fn ids(&self, sql: &str) -> Vec<String> {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }

    async fn count(&self, event: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event = $1")
            .bind(event)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// The codes found by `ostena audit verify --transcripts`, offline.
    async fn verify(&self) -> (Vec<&'static str>, u64) {
        self.signer.sign_now().await.unwrap();
        let (bytes, _) = audit::export(&self.pool, Vec::new(), None).await.unwrap();
        let mut keys = TrustedKeys::new();
        keys.insert(self.key.verifying_key()).unwrap();
        let mut report =
            verify_export(bytes.as_slice(), keys, ostena_audit::Options::default()).unwrap();
        ostena_audit::transcripts::check(&mut report, &self.dir).unwrap();
        let codes = report
            .findings
            .iter()
            .map(ostena_audit::Finding::code)
            .collect();
        (codes, report.transcripts_purged)
    }

    async fn drop(self) {
        let _ = std::fs::remove_dir_all(&self.dir);
        self.pool.close().await;
        self.db.drop_database().await;
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// ADR-0033: past their periods, the recordings are sealed as purged and
/// removed, then the operational rows deleted; a held session keeps
/// everything until its hold is removed; recent rows stay.
#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn the_purge_follows_the_periods_and_respects_the_holds() {
    block_on(async {
        let Some(f) = Fixture::new("the_purge_follows_the_periods_and_respects_the_holds").await
        else {
            return;
        };
        // Login 1: 100 days ago; login 2: yesterday; login 3: a portal
        // session 90 days ago, without grant.
        f.login(1, 100 * DAY, false).await;
        f.login(2, DAY, false).await;
        f.login(3, 90 * DAY, true).await;
        // 1: old, purged in full; 2: old, held; 3: 40 days, its recording
        // only; 4: yesterday; 5: old, incomplete without file.
        f.session(1, 1, 100 * DAY, true).await;
        f.session(2, 1, 100 * DAY, true).await;
        f.session(3, 1, 40 * DAY, true).await;
        f.session(4, 2, DAY, true).await;
        f.session(5, 1, 100 * DAY, false).await;
        // A grant never used, 100 days ago.
        f.grant(9, 1, 100 * DAY).await;

        // The hold: a reason is required, the session must exist.
        let reason = "plainte n° 2026-114, conservation demandée";
        assert_eq!(
            retention::add_hold(&f.pool, session(2), "court", f.now)
                .await
                .unwrap_err()
                .code(),
            "CORE-E012"
        );
        assert!(
            retention::add_hold(&f.pool, session(7), reason, f.now)
                .await
                .is_err()
        );
        assert!(
            !retention::add_hold(&f.pool, session(2), reason, f.now)
                .await
                .unwrap()
        );
        assert!(
            retention::add_hold(&f.pool, session(2), reason, f.now)
                .await
                .is_err()
        );
        let holds = retention::holds(&f.pool).await.unwrap();
        assert_eq!(holds.len(), 1);
        assert_eq!(
            (holds[0].session, holds[0].reason.as_str()),
            (session(2), reason)
        );
        assert_eq!(f.count("retention.hold_added").await, 1);

        // Nothing is due yet at a clock 20 days in the past.
        let early = f.retention(f.now - 80 * DAY).purge().await.unwrap();
        assert_eq!(early, Purged::default());

        let purged = f.retention(f.now).purge().await.unwrap();
        assert_eq!(
            purged,
            Purged {
                recordings: 3,
                files_removed: 2,
                files_failed: 0,
                sessions: 2,
                grants: 3,
                login_sessions: 1,
                access_requests: 0,
            }
        );
        // Files: 1 and 3 gone, 2 (held) and 4 (recent) kept.
        for (n, kept) in [(1, false), (2, true), (3, false), (4, true)] {
            let path = f.transcripts.path(session(n), Format::Asciicast);
            assert_eq!(path.exists(), kept, "session {n}");
        }
        assert_eq!(
            f.ids("SELECT id::text FROM access_session ORDER BY id")
                .await,
            [session(2), session(3), session(4)].map(|s| s.to_string())
        );
        assert_eq!(
            f.ids("SELECT session_id::text FROM session_transcript WHERE purged_at IS NOT NULL")
                .await,
            [session(3).to_string()]
        );
        // Login 1 keeps the grants of sessions 2 and 3; login 3 and its
        // portal session go.
        assert_eq!(
            f.ids("SELECT id::text FROM login_session ORDER BY id")
                .await,
            [login(1), login(2)]
        );
        assert_eq!(
            f.ids("SELECT login_session_id::text FROM web_session")
                .await,
            Vec::<String>::new()
        );
        assert_eq!(f.count("recording.purged").await, 2);
        assert_eq!(f.count("retention.purged").await, 1);

        // The chain and the directory verify: purged files are no break.
        let (codes, purged_files) = f.verify().await;
        assert!(!codes.iter().any(|c| c.starts_with("AUD-E")), "{codes:?}");
        assert!(!codes.contains(&"AUD-W010"), "{codes:?}");
        assert_eq!(purged_files, 2);

        // A second pass has nothing to do.
        assert_eq!(f.retention(f.now).purge().await.unwrap(), Purged::default());

        // The hold removed (with a reason), the next pass purges session 2.
        assert!(
            retention::remove_hold(&f.pool, session(2), "court")
                .await
                .is_err()
        );
        retention::remove_hold(&f.pool, session(2), "classement sans suite le 2026-12-01")
            .await
            .unwrap();
        assert!(
            retention::remove_hold(&f.pool, session(2), "classement sans suite le 2026-12-01")
                .await
                .is_err()
        );
        assert_eq!(f.count("retention.hold_removed").await, 1);
        let purged = f.retention(f.now).purge().await.unwrap();
        assert_eq!((purged.recordings, purged.sessions), (1, 1));
        assert!(!f.transcripts.path(session(2), Format::Asciicast).exists());

        // A recent file removed by hand is a break; the purged ones are not.
        std::fs::remove_file(f.transcripts.path(session(4), Format::Asciicast)).unwrap();
        let (codes, purged_files) = f.verify().await;
        assert_eq!(
            codes
                .iter()
                .filter(|c| c.starts_with("AUD-E"))
                .collect::<Vec<_>>(),
            [&"AUD-E017"],
            "{codes:?}"
        );
        assert_eq!(purged_files, 3);
        f.drop().await;
    });
}

/// ADR-0033, section 4: the ended access requests go with their reasons and
/// the rule of their approval; the recent ones, and the one a held session
/// was opened under, stay. The rules of an administrator are never deleted.
#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn the_purge_deletes_the_ended_access_requests() {
    const APPROVER: &str = "77777777-7777-7777-7777-777777777777";
    fn request(n: u8) -> String {
        format!("a{n:07x}-0000-4000-8000-000000000000")
    }
    fn rule(n: u8) -> String {
        format!("b{n:07x}-0000-4000-8000-000000000000")
    }
    block_on(async {
        let Some(f) = Fixture::new("the_purge_deletes_the_ended_access_requests").await else {
            return;
        };
        f.db.execute(&format!(
            "INSERT INTO app_user (id, name, display_name) VALUES ('{APPROVER}', 'bob', 'Bob');"
        ))
        .await;
        // (number, state, age of its end in days)
        for (n, state, days) in [
            (1, "denied", 100),
            (2, "expired", 100),
            (3, "cancelled", 100),
            (4, "pending", 100),
            (5, "approved", 100),
            (6, "approved", 100),
            (7, "denied", 10),
            (8, "approved", 10),
        ] {
            let end = f.now - days * DAY;
            let created = end - 7200;
            let decided = matches!(state, "approved" | "denied");
            let (by, at) = if decided {
                (format!("'{APPROVER}'"), created.to_string())
            } else {
                ("NULL".into(), "NULL".into())
            };
            let ended = if matches!(state, "expired" | "cancelled") {
                end.to_string()
            } else {
                "NULL".into()
            };
            f.db.execute(&format!(
                "INSERT INTO access_request (id, requester_id, account_id, protocol,
                     duration_secs, reason, basis, state, created_at, expires_at, decided_by,
                     decided_at, decision_reason, ended_at)
                 VALUES ('{}', '{USER}', '{ACCOUNT}', 'ssh', 3600, 'incident sur le serveur',
                     'no_rule', '{state}', {created}, {end}, {by}, {at},
                     'motif de la décision', {ended});",
                request(n)
            ))
            .await;
            if state == "approved" {
                f.db.execute(&format!(
                    "INSERT INTO access_rule (id, user_id, account_id, protocols, effect,
                         max_session_secs, valid_from, valid_until, created_by, request_id)
                     VALUES ('{}', '{USER}', '{ACCOUNT}', '{{ssh}}', 'allow', 3600, {created},
                         {end}, 'user:{APPROVER}', '{}');",
                    rule(n),
                    request(n)
                ))
                .await;
            }
        }
        // An administrator's rule, over for as long.
        f.db.execute(&format!(
            "INSERT INTO access_rule (id, user_id, account_id, protocols, effect,
                 max_session_secs, valid_from, valid_until, created_by)
             VALUES ('{}', '{USER}', '{ACCOUNT}', '{{ssh}}', 'allow', 3600, {}, {}, 'admin');",
            rule(9),
            f.now - 200 * DAY,
            f.now - 100 * DAY
        ))
        .await;
        // Session 1, held, was opened under the approval of request 6.
        f.login(1, 100 * DAY, false).await;
        f.session(1, 1, 100 * DAY, true).await;
        f.db.execute(&format!(
            "UPDATE access_grant SET right_id = NULL, rule_id = '{}'",
            rule(6)
        ))
        .await;
        retention::add_hold(
            &f.pool,
            session(1),
            "plainte n° 2026-116, à conserver",
            f.now,
        )
        .await
        .unwrap();

        // Nothing is due 80 days earlier.
        let early = f.retention(f.now - 80 * DAY).purge().await.unwrap();
        assert_eq!(early, Purged::default());

        let purged = f.retention(f.now).purge().await.unwrap();
        assert_eq!(
            purged,
            Purged {
                access_requests: 5,
                ..Purged::default()
            }
        );
        let requests = "SELECT id::text FROM access_request ORDER BY id";
        let rules = "SELECT id::text FROM access_rule ORDER BY id";
        assert_eq!(f.ids(requests).await, [6, 7, 8].map(request));
        assert_eq!(f.ids(rules).await, [6, 8, 9].map(rule));
        assert_eq!(f.count("retention.purged").await, 1);
        assert_eq!(f.retention(f.now).purge().await.unwrap(), Purged::default());

        // The hold removed, request 6 goes with the session.
        retention::remove_hold(&f.pool, session(1), "classement sans suite le 2026-12-01")
            .await
            .unwrap();
        let purged = f.retention(f.now).purge().await.unwrap();
        assert_eq!((purged.sessions, purged.access_requests), (1, 1));
        assert_eq!(f.ids(requests).await, [7, 8].map(request));

        // The service cannot delete the rule of an administrator, nor the
        // rule of an approval whose range is not over, nor a request whose
        // rule stays; and it cannot make one rule pass for another.
        f.db.execute(&format!(
            "UPDATE access_rule SET valid_until = {} WHERE id = '{}'",
            f.now + DAY,
            rule(8)
        ))
        .await;
        for (sql, code) in [
            ("DELETE FROM access_rule WHERE request_id IS NULL", "42501"),
            (
                "DELETE FROM access_rule WHERE request_id IS NOT NULL",
                "42501",
            ),
            (
                "DELETE FROM access_request WHERE state = 'approved'",
                "23503",
            ),
            ("UPDATE access_rule SET valid_until = 1", "42501"),
            ("UPDATE access_rule SET request_id = NULL", "42501"),
            ("ALTER TABLE access_rule DISABLE TRIGGER ALL", "42501"),
            ("SET session_replication_role = replica", "42501"),
            ("TRUNCATE access_rule CASCADE", "42501"),
        ] {
            let e = sqlx::query(sql).execute(&f.pool).await.unwrap_err();
            assert_eq!(
                e.as_database_error().unwrap().code().as_deref(),
                Some(code),
                "{sql}: {e}"
            );
        }
        assert_eq!(f.ids(rules).await, [8, 9].map(rule));
        let (codes, _) = f.verify().await;
        assert!(!codes.iter().any(|c| c.starts_with("AUD-E")), "{codes:?}");
        f.drop().await;
    });
}

/// A file whose removal fails stays sealed as purged and is removed by a
/// later pass; meanwhile the verifier reports it present (`AUD-W011`).
#[test]
fn a_failed_removal_is_retried() {
    block_on(async {
        let Some(f) = Fixture::new("a_failed_removal_is_retried").await else {
            return;
        };
        f.login(1, 100 * DAY, false).await;
        f.session(1, 1, 100 * DAY, true).await;
        let path = f.transcripts.path(session(1), Format::Asciicast);
        // A directory in place of the file: its removal fails.
        let content = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("x"), b"x").unwrap();
        let purged = f.retention(f.now).purge().await.unwrap();
        assert_eq!(
            (purged.recordings, purged.files_failed, purged.sessions),
            (1, 1, 0)
        );
        assert_eq!(f.count("recording.purged").await, 1);
        // The file is back as sealed: present though purged.
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::write(&path, &content).unwrap();
        let (codes, _) = f.verify().await;
        assert!(codes.contains(&"AUD-W011"), "{codes:?}");
        // The next pass removes it, then the session goes.
        let purged = f.retention(f.now).purge().await.unwrap();
        assert_eq!((purged.files_removed, purged.sessions), (1, 1));
        assert!(!path.exists());
        assert_eq!(f.count("recording.purged").await, 1);
        let (codes, purged_files) = f.verify().await;
        assert!(!codes.iter().any(|c| c.starts_with("AUD-E")), "{codes:?}");
        assert_eq!(purged_files, 1);
        f.drop().await;
    });
}

/// ADR-0035: the purge destroys the wrapped key of an encrypted recording
/// in the transaction of its `recording.purged` record (crypto-erasure),
/// which says so; a held one keeps its key.
#[test]
fn the_purge_destroys_the_wrapped_keys() {
    block_on(async {
        let Some(f) = Fixture::new("the_purge_destroys_the_wrapped_keys").await else {
            return;
        };
        f.login(1, 100 * DAY, false).await;
        // 40 days: past the period of the recordings, not of the rows.
        f.session(1, 1, 40 * DAY, true).await;
        f.session(2, 1, 40 * DAY, true).await;
        f.session(3, 1, 40 * DAY, true).await;
        // 1 and 2 encrypted (a wrapped key in their row), 3 in clear.
        for n in [1, 2] {
            f.db.execute(&format!(
                "UPDATE session_transcript SET wrapped_key = decode(repeat('ab', 61), 'hex'),
                        key_kid = '0123456789abcdef'
                 WHERE session_id = '{}'",
                session(n)
            ))
            .await;
        }
        retention::add_hold(
            &f.pool,
            session(2),
            "plainte n° 2026-115, à conserver",
            f.now,
        )
        .await
        .unwrap();
        let purged = f.retention(f.now).purge().await.unwrap();
        assert_eq!(purged.recordings, 2);
        let keys: Vec<(String, bool, bool)> = sqlx::query_as(
            "SELECT session_id::text, wrapped_key IS NOT NULL, key_destroyed_at IS NOT NULL
             FROM session_transcript ORDER BY session_id",
        )
        .fetch_all(&f.pool)
        .await
        .unwrap();
        assert_eq!(
            keys,
            [
                (session(1).to_string(), false, true),
                (session(2).to_string(), true, false),
                (session(3).to_string(), false, false),
            ]
        );
        // The record of the encrypted one says the key is destroyed; the
        // one in clear does not.
        let destroyed: Vec<bool> = sqlx::query_scalar(
            "SELECT position(convert_to('crypto_erased', 'UTF8') IN body) > 0
             FROM audit_record WHERE event = 'recording.purged' ORDER BY seq",
        )
        .fetch_all(&f.pool)
        .await
        .unwrap();
        assert_eq!(destroyed, [true, false]);
        let (codes, purged_files) = f.verify().await;
        assert!(!codes.iter().any(|c| c.starts_with("AUD-E")), "{codes:?}");
        assert_eq!(purged_files, 2);
        f.drop().await;
    });
}
