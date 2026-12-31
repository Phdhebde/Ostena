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
use ostena_core::{credential, erasure, inventory};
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
    accounts_days: 90,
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
            vec!["corp".into()],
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

/// The address a grant was asked from is kept while a session may need it
/// (ADR-0064): the hourly pass erases that of a grant no session came of.
#[test]
fn the_purge_forgets_the_addresses_of_unused_grants() {
    block_on(async {
        let Some(f) = Fixture::new("the_purge_forgets_the_addresses").await else {
            return;
        };
        f.login(1, DAY, false).await;
        // Unused for long, unused a moment ago, and of an open session.
        f.grant(1, 1, 7_200).await;
        f.grant(2, 1, 120).await;
        f.session(3, 1, 7_200, false).await;
        f.db.execute(
            "UPDATE access_session SET closed_at = NULL;
             UPDATE access_grant SET client_addr = '192.0.2.7';",
        )
        .await;
        f.retention(f.now).purge().await.unwrap();
        assert_eq!(
            f.ids("SELECT encode(jti, 'hex') FROM access_grant WHERE client_addr IS NOT NULL ORDER BY 1")
                .await,
            ["02".repeat(16), "03".repeat(16)]
        );
        f.drop().await;
    });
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
                ..Purged::default()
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
            if decided {
                f.db.execute(&format!(
                    "INSERT INTO access_request_approval (request_id, requester_id, approver_id,
                                                          approved_at)
                     VALUES ('{}', '{USER}', '{APPROVER}', {created});",
                    request(n)
                ))
                .await;
            }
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
        // Their approvals go with them.
        let approvals = "SELECT request_id::text FROM access_request_approval ORDER BY 1";
        assert_eq!(f.ids(approvals).await, [6, 7, 8].map(request));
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

        // Nor the rule of an approval that the history of the rights still
        // covers (ADR-0040): an answer about its range would lose it.
        f.db.execute(
            "ALTER TABLE access_history_start DISABLE TRIGGER USER;
             UPDATE access_history_start SET known_since = now() - interval '20 days';
             ALTER TABLE access_history_start ENABLE TRIGGER USER;",
        )
        .await;
        let covered = sqlx::query("DELETE FROM access_rule WHERE id = $1::uuid")
            .bind(rule(8))
            .execute(&f.pool)
            .await
            .unwrap_err();
        assert_eq!(
            covered.as_database_error().unwrap().code().as_deref(),
            Some("42501")
        );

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

/// ADR-0041, section 8: a recording in several files is purged whole, one
/// record and one key destroyed for each, and the chain still verifies.
#[test]
fn every_file_of_a_recording_is_purged() {
    block_on(async {
        let Some(f) = Fixture::new("every_file_of_a_recording_is_purged").await else {
            return;
        };
        f.login(1, 100 * DAY, false).await;
        f.grant(1, 1, 40 * DAY).await;
        let (id, opened) = (session(1), f.now - 40 * DAY);
        f.db.execute(&format!(
            "INSERT INTO access_session (id, jti, agent_id, opened_at, closed_at)
             VALUES ('{id}', decode(repeat('01', 16), 'hex'), '{AGENT}', {opened}, {opened} + 9);
             INSERT INTO session_transcript (session_id, agent_id, started_at, state, sealed_at,
                 sha256, size, segment, wrapped_key, key_kid, end_reason)
             VALUES ('{id}', '{AGENT}', {opened}, 'sealed', {opened} + 9, decode('{}', 'hex'), 6,
                 3, decode(repeat('ab', 61), 'hex'), '0123456789abcdef', 'closed');
             INSERT INTO transcript_segment (session_id, segment, sealed_at, sha256, size,
                 wrapped_key, key_kid)
             VALUES ('{id}', 1, {opened} + 5, decode('{}', 'hex'), 6,
                     decode(repeat('ab', 61), 'hex'), '0123456789abcdef'),
                    ('{id}', 2, {opened} + 6, NULL, NULL,
                     decode(repeat('ab', 61), 'hex'), '0123456789abcdef');",
            hex(&ostena_crypto::sha256::digest(b"part 3")),
            hex(&ostena_crypto::sha256::digest(b"part 1")),
        ))
        .await;
        let files = [
            f.dir.join(format!("{id}.cast")),
            f.dir.join(format!("{id}.3.cast")),
        ];
        for (n, path) in [1, 3].into_iter().zip(&files) {
            std::fs::write(path, format!("part {n}")).unwrap();
        }
        // Left by a takeover that never reached the database.
        let left = [
            format!("{id}.state"),
            format!("{id}.3.state"),
            format!("{id}.4.cast"),
        ]
        .map(|name| f.dir.join(name));
        std::fs::write(&left[0], b"x").unwrap();
        std::fs::write(&left[1], b"x").unwrap();
        for n in 1..=3u64 {
            let mut event = Event::new(
                EventKind::TranscriptSealed,
                Outcome::Success,
                ActorKind::Agent,
                AGENT,
            )
            .uuid(field::ACCESS_SESSION, id.to_bytes())
            .bool(field::COMPLETE, n == 3)
            .text(field::FORMAT, "asciicast-segment")
            .u64(field::SEGMENT, n)
            .bool(field::FINAL, n == 3);
            if n != 2 {
                event = event
                    .bytes(
                        field::SHA256,
                        ostena_crypto::sha256::digest(format!("part {n}").as_bytes()),
                    )
                    .u64(field::SIZE, 6);
            }
            if n != 3 {
                event = event.text(field::CODE, "REC-E007");
            }
            let mut tx = f.pool.begin().await.unwrap();
            audit::append(&mut tx, event).await.unwrap();
            tx.commit().await.unwrap();
        }
        let errors = |codes: &[&str]| codes.iter().filter(|c| c.starts_with("AUD-E")).count();
        let (codes, purged) = f.verify().await;
        assert_eq!((errors(&codes), purged), (0, 0), "{codes:?}");
        std::fs::write(&left[2], b"x").unwrap();

        let done = f.retention(f.now).purge().await.unwrap();
        assert_eq!((done.recordings, done.files_removed), (1, 1));
        assert!(files.iter().chain(&left).all(|p| !p.exists()));
        assert_eq!(f.count("recording.purged").await, 2);
        let kept: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM transcript_segment WHERE wrapped_key IS NOT NULL)
                  + (SELECT count(*) FROM session_transcript WHERE wrapped_key IS NOT NULL)",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(kept, 0);
        let (codes, purged) = f.verify().await;
        assert_eq!((errors(&codes), purged), (0, 2), "{codes:?}");
        // The rows of the files go with the one of the session.
        let done = f.retention(f.now + 400 * DAY).purge().await.unwrap();
        assert_eq!(done.sessions, 1);
        assert_eq!(
            f.ids("SELECT session_id::text FROM transcript_segment")
                .await,
            Vec::<String>::new()
        );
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

/// The person erased in the tests below: every column that may name them
/// does.
const PERSON: &str = "88888888-8888-8888-8888-888888888888";
const OTHER: &str = "99999999-9999-9999-9999-999999999999";
/// Fragments of the names, the DN and the identifiers of the person.
const NAMES: [&str; 3] = ["mdurand", "Durand", "ext-4242"];

impl Fixture {
    /// The tables that hold a fragment of [`NAMES`] in any column, text or
    /// bytes, the audit chain excepted.
    async fn tables_naming(&self) -> Vec<String> {
        let tables: Vec<String> = self
            .ids(
                "SELECT relname::text FROM pg_class
                 WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'
                   AND relname NOT IN ('audit_record', 'audit_head') ORDER BY 1",
            )
            .await;
        assert!(tables.len() > 30, "{tables:?}");
        let mut found = Vec::new();
        for table in tables {
            for name in NAMES {
                // The whole row as text: every column; the bytes in hex.
                let n: Vec<String> = self
                    .ids(&format!(
                        "SELECT 'x' FROM \"{table}\" t
                         WHERE position(lower('{name}') IN lower(t::text)) > 0
                            OR position('{}' IN t::text) > 0 LIMIT 1",
                        hex(name.as_bytes())
                    ))
                    .await;
                if !n.is_empty() && found.last() != Some(&table) {
                    found.push(table.clone());
                }
            }
        }
        found
    }

    /// The person, a user of the directory `corp` disabled `days` ago, with
    /// everything an account may have.
    async fn person(&self, days: u64) {
        let now = self.now;
        let login_id = login(0x81);
        self.db
            .execute(&format!(
                "INSERT INTO app_user (id, name, display_name) VALUES ('{OTHER}', 'bob', 'Bob');
                 INSERT INTO app_user (id, name, display_name, source, external_id, directory_dn,
                                       state, disabled_at, directory_disabled, source_gone_at,
                                       synced_at)
                 VALUES ('{PERSON}', 'corp/mdurand', 'Martine Durand', 'corp', 'ext-4242',
                         'CN=Martine Durand,DC=corp', 'disabled', to_timestamp({gone}), true,
                         {gone}, {gone});
                 INSERT INTO user_credential (user_id, password_hash, password_changed_at,
                                              totp_secret, totp_algorithm, failed_attempts)
                 VALUES ('{PERSON}', 'x', now(), decode(repeat('ab', 49), 'hex'), 'sha1', 2);
                 INSERT INTO webauthn_credential (id, user_id, credential_id, public_key,
                                                  algorithm, name)
                 VALUES (gen_random_uuid(), '{PERSON}', decode(repeat('cd', 16), 'hex'),
                         decode(repeat('01', 65), 'hex'), -7, 'clé de mdurand');
                 INSERT INTO user_role (user_id, role, granted_by)
                 VALUES ('{PERSON}', 'policy', 'peer:root');
                 INSERT INTO user_group (id, name) VALUES ('{GROUP}', 'ops');
                 INSERT INTO user_group_member (group_id, user_id, source)
                 VALUES ('{GROUP}', '{PERSON}', 'corp');
                 INSERT INTO device_authorization (id, device_code_sha256, user_code, p256_public,
                     client_addr, requested_at, expires_at, next_poll_at, state, user_id,
                     decided_at)
                 VALUES (gen_random_uuid(), decode(repeat('0a', 32), 'hex'), 'BCDFGHJK',
                         decode(repeat('01', 65), 'hex'), '192.0.2.7:1', {now}, {now} + 60, {now},
                         'approved', '{PERSON}', {now});
                 INSERT INTO login_session (id, user_id, channel, started_at, expires_at,
                                            revoked_at, revoked_by, revocation_reason)
                 VALUES ('{login_id}', '{PERSON}', 'web', {now} - 86400, {now} - 60000, now(),
                         'user:{PERSON}', 'départ de Martine Durand');
                 INSERT INTO web_session (login_session_id, cookie_sha256, source,
                     authenticated_at, last_activity_at, identity_source, idp_subject)
                 VALUES ('{login_id}', decode(repeat('0b', 32), 'hex'), '192.0.2.7',
                         {now} - 86400, {now} - 86400, 'corp', 'ext-4242');
                 INSERT INTO federated_flow (id, source, kind, browser_sha256, created_at,
                                             expires_at, login_session_id)
                 VALUES (gen_random_uuid(), 'corp', 'oidc', decode(repeat('0c', 32), 'hex'),
                         {now}, {now} + 60, '{login_id}');",
                gone = now - days * DAY,
            ))
            .await;
        // Request 1: hers, approved, a grant and a session under its rule.
        // Request 2: hers, denied. Request 3: of bob, that she approved.
        // Right a1: never used; rule a2: of an administrator.
        for (n, requester, decider, state) in [
            (1, PERSON, OTHER, "approved"),
            (2, PERSON, OTHER, "denied"),
            (3, OTHER, PERSON, "denied"),
        ] {
            self.db
                .execute(&format!(
                    "INSERT INTO access_request (id, requester_id, account_id, protocol,
                         duration_secs, reason, basis, state, created_at, expires_at, decided_by,
                         decided_at, decision_reason)
                     VALUES ('a000000{n}-0000-4000-8000-000000000000', '{requester}', '{ACCOUNT}',
                         'ssh', 3600, '{}', 'no_rule', '{state}', {now} - 90000, {now} - 80000,
                         '{decider}', {now} - 86400, 'vu avec Martine Durand');",
                    if n == 3 {
                        "incident sur le serveur"
                    } else {
                        "demande de mdurand, incident"
                    }
                ))
                .await;
        }
        self.tickets_and_approvals().await;
        let rule = "b0000001-0000-4000-8000-000000000000";
        self.db
            .execute(&format!(
                "INSERT INTO access_rule (id, user_id, account_id, protocols, effect,
                     max_session_secs, valid_from, valid_until, created_by, request_id)
                 VALUES ('{rule}', '{PERSON}', '{ACCOUNT}', '{{ssh}}', 'allow', 3600,
                         {now} - 86400, {now} + 86400, 'user:{OTHER}',
                         'a0000001-0000-4000-8000-000000000000'),
                        ('b0000002-0000-4000-8000-000000000000', '{PERSON}', '{ACCOUNT}',
                         '{{ssh}}', 'allow', 3600, {now} - 86400, {now} + 86400, 'peer:root',
                         NULL);
                 INSERT INTO access_right (id, user_id, account_id, protocol, valid_from,
                                           valid_until, max_session_secs, created_by)
                 VALUES (gen_random_uuid(), '{PERSON}', '{ACCOUNT}', 'ssh', {now} - 86400,
                         {now} + 86400, 3600, 'peer:root');"
            ))
            .await;
        self.session(0x71, 0x81, DAY, true).await;
        self.db
            .execute(&format!(
                "UPDATE access_grant SET right_id = NULL, rule_id = '{rule}'
                 WHERE login_session_id = '{login_id}'"
            ))
            .await;
    }

    /// Gives each request a ticket and an approval of the one who decided
    /// (a request approved once may be denied), with their words.
    async fn tickets_and_approvals(&self) {
        self.db
            .execute(&format!(
                "INSERT INTO access_request_approval (request_id, requester_id, approver_id,
                                                      approved_at, reason)
                 SELECT id, requester_id, decided_by, decided_at, 'vu avec Martine Durand'
                 FROM access_request;
                 ALTER TABLE access_request DISABLE TRIGGER access_request_ticket;
                 UPDATE access_request SET ticket = CASE requester_id WHEN '{PERSON}'
                     THEN 'mdurand-42' ELSE 'INC-42' END;
                 ALTER TABLE access_request ENABLE TRIGGER access_request_ticket;"
            ))
            .await;
    }

    async fn erase(&self, name: &str, reason: &str) -> Result<Uuid, ostena_core::CoreError> {
        let mac = ostena_core::testing::name_mac();
        erasure::erase_user(
            &self.pool,
            name,
            reason,
            Some(&mac),
            PERIODS.accounts_days,
            &["corp".into()],
            self.now,
        )
        .await
    }
}

/// ADR-0033, section 7: past its period, a disabled account leaves its name
/// nowhere; what is still kept refers to its UUID only, and the row goes
/// with the last reference. The chain verifies and names nobody new.
#[test]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn an_erased_account_leaves_its_name_nowhere() {
    block_on(async {
        let Some(f) = Fixture::new("an_erased_account_leaves_its_name_nowhere").await else {
            return;
        };
        f.person(100).await;
        // The scan sees the names wherever they were written.
        assert_eq!(
            f.tables_naming().await,
            [
                "access_request",
                "access_request_approval",
                "app_user",
                "login_session",
                "web_session",
                "webauthn_credential"
            ]
        );
        // Eleven days earlier, 89 days after the disabling: its factors
        // only (those left by a disabling before the update).
        let early = f.retention(f.now - 11 * DAY).purge().await.unwrap();
        assert_eq!(
            early,
            Purged {
                factors: 1,
                ..Purged::default()
            }
        );
        assert_eq!(f.count("user.factors_erased").await, 1);

        let purged = f.retention(f.now).purge().await.unwrap();
        assert_eq!(
            purged,
            Purged {
                accounts: 1,
                ..Purged::default()
            }
        );
        assert_eq!(f.tables_naming().await, Vec::<String>::new());
        assert_eq!(
            f.ids(&format!(
                "SELECT name || '|' || display_name || '|' || source || '|' || state
                 FROM app_user WHERE id = '{PERSON}' AND external_id IS NULL
                   AND directory_dn IS NULL"
            ))
            .await,
            [format!("{PERSON}|compte effacé|local|disabled")]
        );
        for table in [
            "user_credential",
            "webauthn_credential",
            "user_role",
            "user_group_member",
            "device_authorization",
            "access_right",
        ] {
            assert_eq!(
                f.ids(&format!(
                    "SELECT user_id::text FROM {table} WHERE user_id = '{PERSON}'"
                ))
                .await,
                Vec::<String>::new(),
                "{table}"
            );
        }
        for table in ["web_session", "federated_flow"] {
            assert_eq!(
                f.ids(&format!("SELECT login_session_id::text FROM {table}"))
                    .await,
                Vec::<String>::new(),
                "{table}"
            );
        }
        // The rule and the request of the kept session stay, revoked and
        // without reason; the request decided for bob too.
        assert_eq!(
            f.ids(&format!(
                "SELECT id::text FROM access_rule
                 WHERE user_id = '{PERSON}' AND revoked_at IS NOT NULL"
            ))
            .await,
            ["b0000001-0000-4000-8000-000000000000"]
        );
        assert_eq!(
            f.ids(&format!(
                "SELECT id::text FROM access_rule WHERE user_id = '{PERSON}'"
            ))
            .await
            .len(),
            1
        );
        assert_eq!(
            f.ids("SELECT left(id::text, 8) || reason FROM access_request ORDER BY id")
                .await,
            [
                "a0000001motif effacé avec le compte",
                "a0000003incident sur le serveur"
            ]
        );
        assert_eq!(
            f.ids(
                "SELECT left(id::text, 8) || COALESCE(ticket, '-') FROM access_request ORDER BY id"
            )
            .await,
            ["a0000001-", "a0000003INC-42"]
        );
        assert_eq!(
            f.ids(
                "SELECT left(request_id::text, 8) || reason FROM access_request_approval ORDER BY 1"
            )
            .await,
            [
                "a0000001motif effacé avec le compte",
                "a0000003motif effacé avec le compte"
            ]
        );
        // The active accounts are untouched.
        assert_eq!(
            f.ids("SELECT name FROM app_user WHERE state = 'active' ORDER BY name")
                .await,
            ["alice", "bob"]
        );
        assert_eq!(f.count("user.erased").await, 1);
        for name in NAMES {
            assert!(
                !ostena_core::testing::chain_contains(&f.pool, name.as_bytes()).await,
                "{name}"
            );
        }
        // Again: nothing to do, the row is still referred to.
        assert_eq!(f.retention(f.now).purge().await.unwrap(), Purged::default());

        // The person has no export any more, and is in no list.
        assert!(matches!(
            ostena_core::user_export::build(&f.pool, "corp/mdurand", None, 1 << 20)
                .await
                .unwrap(),
            ostena_core::user_export::Built::Unknown
        ));
        assert!(matches!(
            ostena_core::user_export::build(&f.pool, PERSON, None, 1 << 20)
                .await
                .unwrap(),
            ostena_core::user_export::Built::Unknown
        ));
        let users = inventory::list_users(&f.pool).await.unwrap();
        assert_eq!(users.len(), 2);

        // 62 days later the session, its grant and the requests go, and the
        // row with them.
        let purged = f.retention(f.now + 62 * DAY).purge().await.unwrap();
        assert_eq!(
            (purged.sessions, purged.accounts, purged.emptied_rows),
            (1, 0, 1)
        );
        assert_eq!(
            f.ids("SELECT id::text FROM app_user ORDER BY name").await,
            [USER, OTHER]
        );
        assert_eq!(
            f.ids(&format!(
                "SELECT id::text FROM access_rule WHERE user_id = '{PERSON}'"
            ))
            .await,
            Vec::<String>::new()
        );
        let (codes, _) = f.verify().await;
        assert!(!codes.iter().any(|c| c.starts_with("AUD-E")), "{codes:?}");
        f.drop().await;
    });
}

/// A hold keeps the accounts it needs: the user of the session and who
/// approved it; the command says why it refuses.
#[test]
fn a_held_or_active_account_is_not_erased() {
    block_on(async {
        let Some(f) = Fixture::new("a_held_or_active_account_is_not_erased").await else {
            return;
        };
        f.person(100).await;
        // The approver of the session has left too.
        f.db.execute(&format!(
            "UPDATE app_user SET state = 'disabled', disabled_at = to_timestamp({})
             WHERE id = '{OTHER}'",
            f.now - 100 * DAY
        ))
        .await;
        retention::add_hold(&f.pool, session(0x71), "plainte n° 2026-117", f.now)
            .await
            .unwrap();
        assert_eq!(f.retention(f.now).purge().await.unwrap().accounts, 0);
        let reason = "départ de Martine Durand, dossier 12";
        for name in ["corp/mdurand", "bob"] {
            let e = f.erase(name, reason).await.unwrap_err();
            assert_eq!(e.code(), "CORE-E012");
            assert!(e.to_string().contains("gelée"), "{e}");
        }
        // Even the service role cannot, past the command.
        let e = sqlx::query(
            "UPDATE app_user SET name = id::text, display_name = 'compte effacé', erased_at = 1
             WHERE name = 'bob'",
        )
        .execute(&f.pool)
        .await
        .unwrap_err();
        assert_eq!(
            e.as_database_error().unwrap().code().as_deref(),
            Some("42501")
        );
        let e = f.erase("alice", reason).await.unwrap_err();
        assert!(e.to_string().contains("actif"), "{e}");
        assert_eq!(
            f.erase("nobody", reason).await.unwrap_err().code(),
            "CORE-E009"
        );
        retention::remove_hold(&f.pool, session(0x71), "classement sans suite")
            .await
            .unwrap();
        assert_eq!(
            f.erase("corp/mdurand", "court").await.unwrap_err().code(),
            "CORE-E012"
        );
        // The hold removed, the command erases; the reason names the person
        // and is written nowhere.
        let id = f.erase("corp/mdurand", reason).await.unwrap();
        assert_eq!(id.to_string(), PERSON);
        assert_eq!(f.tables_naming().await, Vec::<String>::new());
        for name in NAMES {
            assert!(!ostena_core::testing::chain_contains(&f.pool, name.as_bytes()).await);
        }
        let tag = ostena_core::testing::name_mac().erasure_reason_tag(&id.to_bytes(), reason);
        assert!(ostena_core::testing::chain_contains(&f.pool, &tag).await);
        assert_eq!(
            f.erase("corp/mdurand", reason).await.unwrap_err().code(),
            "CORE-E009"
        );
        assert_eq!(
            f.erase(PERSON, reason).await.unwrap_err().code(),
            "CORE-E009"
        );
        let (codes, _) = f.verify().await;
        assert!(!codes.iter().any(|c| c.starts_with("AUD-E")), "{codes:?}");
        f.drop().await;
    });
}

/// The disabling by the command deletes the factors; a disabled account
/// gets none; its name, once erased, is free for someone else, who gets
/// nothing of the former account.
#[test]
fn a_disabled_account_has_no_factor_and_its_name_is_reused() {
    block_on(async {
        let Some(f) = Fixture::new("a_disabled_account_has_no_factor_and_its_name_is_reused").await
        else {
            return;
        };
        let password =
            || ostena_common::secret::SecretString::from("correct horse battery".to_owned());
        credential::set_password(&f.pool, "alice", password())
            .await
            .unwrap();
        f.db.execute(&format!(
            "UPDATE user_credential SET totp_secret = decode(repeat('ab', 49), 'hex'),
                    totp_algorithm = 'sha1', totp_enrolled_at = now(), failed_attempts = 3;
             INSERT INTO webauthn_credential (id, user_id, credential_id, public_key, algorithm,
                                              name)
             VALUES (gen_random_uuid(), '{USER}', decode(repeat('cd', 16), 'hex'),
                     decode(repeat('01', 65), 'hex'), -7, 'clé');"
        ))
        .await;
        // The service cannot delete the credentials of an active account,
        // nor the account, nor its rights, nor empty its row.
        for sql in [
            "DELETE FROM webauthn_credential",
            "DELETE FROM user_credential",
            "DELETE FROM access_right",
            "DELETE FROM app_user",
            "UPDATE app_user SET name = id::text, display_name = 'compte effacé',
                    state = 'disabled', disabled_at = now(), erased_at = 1",
            "TRUNCATE app_user CASCADE",
            "ALTER TABLE app_user DISABLE TRIGGER ALL",
        ] {
            let e = sqlx::query(sql).execute(&f.pool).await.unwrap_err();
            assert_eq!(
                e.as_database_error().unwrap().code().as_deref(),
                Some("42501"),
                "{sql}: {e}"
            );
        }
        inventory::disable_user(&f.pool, "alice").await.unwrap();
        assert_eq!(
            f.ids(
                "SELECT concat(password_hash, totp_secret, totp_enrolled_at, '/', failed_attempts)
                 FROM user_credential"
            )
            .await,
            ["/3"]
        );
        assert_eq!(
            f.ids("SELECT id::text FROM webauthn_credential").await,
            Vec::<String>::new()
        );
        assert_eq!(f.count("user.factors_erased").await, 1);
        assert_eq!(inventory::disable_user(&f.pool, "alice").await.unwrap(), 0);
        assert_eq!(f.count("user.factors_erased").await, 1);
        let e = credential::set_password(&f.pool, "alice", password())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("désactivé"), "{e}");
        // Disabled, but not erased yet: still not deletable.
        for sql in ["DELETE FROM app_user", "DELETE FROM access_right"] {
            assert!(sqlx::query(sql).execute(&f.pool).await.is_err(), "{sql}");
        }

        let old = f.erase("alice", "départ, dossier 12").await.unwrap();
        // An emptied row does not change any more.
        for sql in [
            "UPDATE app_user SET display_name = 'Alice'",
            "UPDATE app_user SET erased_at = NULL",
        ] {
            assert!(sqlx::query(sql).execute(&f.pool).await.is_err(), "{sql}");
        }
        let new = inventory::add_user(&f.pool, "alice", "Alice B.")
            .await
            .unwrap();
        assert_ne!(old, new);
        assert_eq!(inventory::list_rights(&f.pool).await.unwrap().len(), 0);
        // Nothing refers to the former account: its row goes.
        let purged = f.retention(f.now).purge().await.unwrap();
        assert_eq!((purged.accounts, purged.emptied_rows), (0, 1));
        assert_eq!(
            f.ids("SELECT id::text FROM app_user").await,
            [new.to_string()]
        );
        f.drop().await;
    });
}
