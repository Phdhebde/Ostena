//! Browser sessions of the portal on a real PostgreSQL server (ADR-0020):
//! the web listener with the PostgreSQL store, behind the authenticator of
//! `ostena login`. Cookie digest only in the database, rotation,
//! idle time, source binding, logout, administrator revocation, disabled
//! user, shared lockout, audit records.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;
mod web_stub;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{TestDb, block_on};
use hyper::StatusCode;
use ostena_audit::{Record, Value};
use ostena_common::api::administration::ScopeChoices;
use ostena_common::api::approval::{AccessRequestList, NetworkList, RequestState};
use ostena_common::api::emergency::{EmergencyList, EmergencyState, Verdict};
use ostena_common::api::gateways::{
    EnrollmentSecret, GatewayLink, GatewayList, GatewaySetup, LinkTransport,
};
use ostena_common::api::people::{
    InvitationLink, InvitationView, PersonDetail, PersonList, PersonState, UserGroupDetail,
};
use ostena_common::api::portal::{
    AccessSessionList, Catalog, Created, InventoryView, Protocol as WebProtocol,
};
use ostena_common::api::review::{ReviewList, ReviewedRights, SuspendedRights};
use ostena_common::api::rights::{AccessAnswer, AccessVerdict, RightChoices, RightList};
use ostena_common::api::web::{AccessGrant, LoginSessionList, Role, SessionInfo};
use ostena_common::config::{CoreEmergencyConfig, CoreLoginConfig, WormSetting};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_common::ticket::TicketFormat;
use ostena_core::api::Attempts;
use ostena_core::approval::Approvals;
use ostena_core::audit::{self, Recorder};
use ostena_core::authn::PgAuthenticator;
use ostena_core::cache::AgentCache;
use ostena_core::credential::{self, TotpKey};
use ostena_core::emergency::Emergencies;
use ostena_core::functions::Functions;
use ostena_core::grant_keys::GrantAuthority;
use ostena_core::inventory;
use ostena_core::policy::Policies;
use ostena_core::ssh_ca::SshAuthorities;
use ostena_core::store::PgStore;
use ostena_core::transcripts::{Format, RecordingKey, RecordingKeys, Transcripts};
use ostena_core::web::pg::{Agents, PgWebBackend, WebAccess};
use ostena_core::web::{WebListener, WebSettings};
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use ostena_crypto::tls::{self, WebGroups};
use ostena_crypto::totp::{TotpAlgorithm, TotpSecret, step_at};
use ostena_grant::{Binding, GatewayGroupId, Issuer, SignedGrant, Verifier};
use ostena_policy::roles::Separation;
use ostena_policy::schedule::parse_slot;
use ostena_tunnel::Uuid;
use ostena_tunnel::enroll::AgentRegistry;
use sqlx::PgPool;
use web_stub::{Connection, ORIGIN, bare, request};

const PASSWORD: &str = "correct horse battery";
const GROUP: Uuid = Uuid::from_bytes([0x2f; 16]);
const AGENT: Uuid = Uuid::from_bytes([0xa1; 16]);

/// The agents of the test: `AGENT` of `GROUP`, connected or not.
struct FakeAgents(AtomicBool);

impl Agents for FakeAgents {
    fn pick(&self, group: Uuid) -> Option<Uuid> {
        (group == GROUP && self.0.load(Ordering::Relaxed)).then_some(AGENT)
    }

    // No tunnel here: the gateway is tested end to end in web_gateway.rs.
    fn tunnel(&self, _: Uuid) -> Option<Arc<ostena_tunnel::CoreTunnel>> {
        None
    }

    fn group_tunnels(&self, _: Uuid) -> Vec<(Uuid, Arc<ostena_tunnel::CoreTunnel>)> {
        Vec::new()
    }

    fn link(&self, agent: Uuid) -> Option<GatewayLink> {
        (agent == AGENT && self.0.load(Ordering::Relaxed)).then_some(GatewayLink {
            transport: LinkTransport::Quic,
            rtt_ms: 2,
            channels: 1,
        })
    }
}

fn now() -> u64 {
    ostena_grant::unix_now()
}

fn settings() -> CoreLoginConfig {
    toml::from_str(
        "listen = \"127.0.0.1:0\"\ntotp_key = { credential = \"totp.key\" }\n\
         ssh_hosts = [\"bastion.lab\"]\nmax_failures = 3\nlockout_minutes = 15\n",
    )
    .unwrap()
}

/// The place of the last record of the chain.
async fn last_seq(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT max(seq) FROM audit_record")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn audit_count(pool: &PgPool, event: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event = $1")
        .bind(event)
        .fetch_one(pool)
        .await
        .unwrap()
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    recorder: Arc<Recorder>,
    pki: TestPki,
    listener: WebListener,
    totp: Vec<(String, TotpSecret)>,
    agents: Arc<FakeAgents>,
    grants: Arc<GrantAuthority>,
    policies: Arc<Policies>,
    backend: Arc<PgWebBackend>,
    transcripts: Arc<Transcripts>,
    dir: PathBuf,
}

async fn enroll(pool: &PgPool, key: &TotpKey, name: &str) -> TotpSecret {
    inventory::add_user(pool, name, name).await.unwrap();
    credential::set_password(pool, name, SecretString::from(PASSWORD.to_owned()))
        .await
        .unwrap();
    let totp = credential::enroll_totp(pool, key, name, TotpAlgorithm::Sha1)
        .await
        .unwrap();
    credential::confirm_totp(pool, key, name, &totp.code(step_at(now())))
        .await
        .unwrap();
    totp
}

async fn fixture(test: &str) -> Option<Fixture> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let bytes: [u8; 32] = ostena_crypto::rand::array().unwrap();
    let key = Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes.to_vec()), &[]).unwrap());
    let mut totp = Vec::new();
    for name in ["alice", "root", "paul"] {
        totp.push((name.to_owned(), enroll(&pool, &key, name).await));
    }
    assert!(
        inventory::grant_role(&pool, "root", Role::Admin, Separation::Strict)
            .await
            .unwrap()
    );
    assert!(
        !inventory::grant_role(&pool, "root", Role::Admin, Separation::Strict)
            .await
            .unwrap()
    );
    let recorder = Arc::new(Recorder::new());
    tokio::spawn(audit::run_writer(pool.clone(), recorder.clone()));
    let ssh = Arc::new(
        SshAuthorities::new(
            SigningKey::generate().unwrap().0,
            SigningKey::generate().unwrap().0,
            30,
        )
        .unwrap(),
    );
    let auth = PgAuthenticator::new(pool.clone(), recorder.clone(), ssh, key, &settings())
        .with_refusal_floor(Duration::ZERO);
    // The inventory of the access requests: alice has a right on
    // root@srv-lab01, none on backup@srv-lab01.
    let store = PgStore::new(pool.clone(), Arc::new(AgentCache::default()));
    store.register([1; 32], GROUP, AGENT).await.unwrap();
    inventory::create_group(&pool, Some(GROUP), "lab", &["bastion.lab".into()])
        .await
        .unwrap();
    let target = SigningKey::generate().unwrap().0.verifying_key();
    inventory::add_resource(&pool, "srv-lab01", "10.20.0.5", 22, "lab", &target)
        .await
        .unwrap();
    for account in ["root", "backup"] {
        inventory::add_account(&pool, "srv-lab01", account)
            .await
            .unwrap();
    }
    inventory::grant_right(
        &pool,
        "alice",
        "srv-lab01",
        "root",
        now() + 86_400,
        3600,
        Functions::NONE,
        None,
    )
    .await
    .unwrap();
    let issuer = Arc::new(Issuer::new(SigningKey::generate().unwrap().0));
    let grants = Arc::new(GrantAuthority::load(&pool, issuer).await.unwrap().0);
    let agents = Arc::new(FakeAgents(AtomicBool::new(true)));
    let policies = Policies::new();
    let access = WebAccess {
        grants: grants.clone(),
        policies: policies.clone(),
        agents: agents.clone(),
        relays: Arc::default(),
        probes: Arc::default(),
        rdp_files: None,
    };
    let pki = TestPki::new("web-pg").unwrap();
    let server = pki.server(&["core.test"]).unwrap();
    // The recordings served to the player (ADR-0023): files written by the
    // test, without WORM, so that the directory can be removed.
    let dir = std::env::temp_dir().join(format!("ostena-{test}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let transcripts = Arc::new(
        Transcripts::open(
            &dir,
            HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
            WormSetting::Disabled,
        )
        .unwrap()
        // For the files that a test encrypts.
        .with_recording_keys(RecordingKeys::new(
            RecordingKey::new(&recording_secret()).unwrap(),
            Vec::new(),
        )),
    );
    let backend = Arc::new(
        PgWebBackend::new(Arc::new(auth))
            .with_approvals(
                Approvals::new(
                    pool.clone(),
                    recorder.clone(),
                    policies.clone(),
                    Some(transcripts.clone()),
                    3600,
                )
                .with_ticket_formats(vec![TicketFormat::parse("INC#{4}").unwrap()]),
            )
            .with_emergencies(Emergencies::new(
                pool.clone(),
                recorder.clone(),
                policies.clone(),
                Some(transcripts.clone()),
                Some(CoreEmergencyConfig {
                    max_secs: 3_600,
                    per_person_per_day: 2,
                    total_per_day: 10,
                    review_hours: 72,
                }),
            ))
            .with_access(access)
            .with_transcripts(Some(transcripts.clone()))
            .with_gateway_setup(GatewaySetup {
                version: "1.0.0".into(),
                root_certificate: "-----BEGIN CERTIFICATE-----".into(),
                root_fingerprint: "ab".repeat(32),
                names: vec!["core.test".into()],
                core_port: 8443,
                enrollment_port: 8444,
            })
            .with_search(true),
    );
    let listener = WebListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        tls::web_server_config(&server, WebGroups::Hybrid).unwrap(),
        WebSettings::new(ORIGIN.into()),
        backend.clone(),
        Arc::new(Attempts::new(600)),
    )
    .await
    .unwrap();
    Some(Fixture {
        db,
        pool,
        recorder,
        pki,
        listener,
        totp,
        agents,
        grants,
        policies,
        backend,
        transcripts,
        dir,
    })
}

impl Fixture {
    async fn connect(&self, from: &str) -> Connection {
        let config = browser_client_config(Offer::X25519MlKem768, &self.pki.root_anchor()).unwrap();
        let from: IpAddr = from.parse().unwrap();
        Connection::open(self.listener.local_addr(), from, config)
            .await
            .unwrap()
    }

    /// A code of the current step, accepted once: the steps already used
    /// are forgotten first (each login of a test consumes one).
    async fn code(&self, name: &str) -> String {
        sqlx::query("UPDATE user_credential SET totp_last_step = 0")
            .execute(&self.pool)
            .await
            .unwrap();
        let totp = &self.totp.iter().find(|(n, _)| n == name).unwrap().1;
        // SECRET-EXPOSURE: test builds the request body.
        #[expect(clippy::disallowed_methods)]
        let code = totp.code(step_at(now())).expose_secret().to_owned();
        code
    }

    async fn login(&self, name: &str, from: &str) -> (String, SessionInfo) {
        let body = format!(
            r#"{{"username":"{name}","password":"{PASSWORD}","totp":"{}"}}"#,
            self.code(name).await
        );
        let reply = self
            .connect(from)
            .await
            .send(request("POST", "/api/v1/session", None, &body))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        (
            reply.cookie().unwrap(),
            SessionInfo::parse(&reply.body).unwrap(),
        )
    }

    async fn get(&self, cookie: &str, from: &str) -> web_stub::Reply {
        self.connect(from)
            .await
            .send(bare("GET", "/api/v1/session", Some(cookie)))
            .await
    }

    async fn flushed(&self) {
        assert!(self.recorder.flush(Duration::from_secs(5)).await);
    }

    async fn end(self) {
        self.listener.close();
        self.pool.close().await;
        self.db.drop_database().await;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn digest_of(cookie: &str) -> Vec<u8> {
    let raw = URL_SAFE_NO_PAD.decode(cookie).unwrap();
    ostena_crypto::sha256::digest(&raw).to_vec()
}

#[test]
fn a_browser_session_in_postgresql() {
    block_on(async {
        let Some(f) = fixture("web_pg_session").await else {
            return;
        };
        let (cookie, info) = f.login("alice", "127.0.0.1").await;
        assert_eq!(info.username, "alice");
        assert_eq!(info.roles, []);
        // Only the digest is stored; a login session of channel web,
        // without certificate.
        let (stored, channel, certificate): (Vec<u8>, String, Option<Vec<u8>>) = sqlx::query_as(
            "SELECT w.cookie_sha256, s.channel, s.certificate_sha256
             FROM web_session w JOIN login_session s ON s.id = w.login_session_id",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(stored, digest_of(&cookie));
        assert_ne!(stored, cookie.as_bytes());
        assert_eq!(channel, "web");
        assert!(certificate.is_none());
        let body: Vec<u8> =
            sqlx::query_scalar("SELECT body FROM audit_record WHERE event = 'login.succeeded'")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        let record = Record::decode(&body).unwrap();
        assert_eq!(
            record.field(ostena_audit::field::CHANNEL),
            Some(&Value::Text("web".into()))
        );
        assert_eq!(audit_count(&f.pool, "login.succeeded").await, 1);

        let reply = f.get(&cookie, "127.0.0.1").await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(
            SessionInfo::parse(&reply.body).unwrap().login_session,
            info.login_session
        );

        // Re-authentication: a new value, the old one is dead.
        let body = format!(
            r#"{{"password":"{PASSWORD}","totp":"{}"}}"#,
            f.code("alice").await
        );
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(request(
                "POST",
                "/api/v1/session/reauthenticate",
                Some(&cookie),
                &body,
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let renewed = reply.cookie().unwrap();
        assert_eq!(f.get(&cookie, "127.0.0.1").await.code(), "WEB-E001");
        assert_eq!(f.get(&renewed, "127.0.0.1").await.status, StatusCode::OK);
        assert_eq!(audit_count(&f.pool, "web_session.reauthenticated").await, 1);

        // A wrong password counts toward the lockout of the account.
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(request(
                "POST",
                "/api/v1/session/reauthenticate",
                Some(&renewed),
                r#"{"password":"wrong","totp":"000000"}"#,
            ))
            .await;
        assert_eq!(reply.code(), "AUTH-E001");
        let failures: i32 =
            sqlx::query_scalar("SELECT failed_attempts FROM user_credential c JOIN app_user u ON u.id = c.user_id WHERE u.name = 'alice'")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(failures, 1);
        assert_eq!(audit_count(&f.pool, "login.refused").await, 1);

        // Logout.
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(request("DELETE", "/api/v1/session", Some(&renewed), ""))
            .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
        assert_eq!(f.get(&renewed, "127.0.0.1").await.code(), "WEB-E001");
        let reason: String =
            sqlx::query_scalar("SELECT revocation_reason FROM login_session WHERE channel = 'web'")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(reason, "déconnexion du portail");
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "login_session.revoked").await, 1);
        f.end().await;
    });
}

#[test]
fn idle_and_moved_sessions_are_revoked() {
    block_on(async {
        let Some(f) = fixture("web_pg_idle").await else {
            return;
        };
        // Idle: the deadline is the server's.
        let (idle, _) = f.login("alice", "127.0.0.1").await;
        sqlx::query("UPDATE web_session SET authenticated_at = $1, last_activity_at = $1")
            .bind(i64::try_from(now() - 901).unwrap())
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(f.get(&idle, "127.0.0.1").await.code(), "WEB-E001");
        assert_eq!(audit_count(&f.pool, "web_session.expired").await, 1);
        let revoked: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NOT NULL FROM login_session WHERE revocation_reason = 'inactivité du portail'",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!(revoked);

        // Another source: revoked, also for its own source afterwards.
        let (moved, _) = f.login("alice", "127.0.0.1").await;
        assert_eq!(f.get(&moved, "127.0.0.2").await.code(), "WEB-E001");
        assert_eq!(f.get(&moved, "127.0.0.1").await.code(), "WEB-E001");
        assert_eq!(audit_count(&f.pool, "web_session.source_changed").await, 1);

        // A background request does not push the idle deadline back.
        let (quiet, info) = f.login("alice", "127.0.0.1").await;
        // Read once: the clock may pass to the next second meanwhile.
        let since = now() - 600;
        sqlx::query("UPDATE web_session SET authenticated_at = $1, last_activity_at = $1 WHERE cookie_sha256 = $2")
            .bind(i64::try_from(since).unwrap())
            .bind(digest_of(&quiet))
            .execute(&f.pool)
            .await
            .unwrap();
        let mut background = bare("GET", "/api/v1/session", Some(&quiet));
        background
            .headers_mut()
            .insert("x-ostena-background", "1".parse().unwrap());
        let reply = f.connect("127.0.0.1").await.send(background).await;
        let seen = SessionInfo::parse(&reply.body).unwrap();
        assert_eq!(seen.idle_expires_at, since + 900);
        // An active request does.
        let reply = f.get(&quiet, "127.0.0.1").await;
        let seen = SessionInfo::parse(&reply.body).unwrap();
        assert!(seen.idle_expires_at >= now() + 890);
        assert_eq!(seen.login_session, info.login_session);
        f.end().await;
    });
}

#[test]
fn administrators_revoke_and_disabling_ends_sessions() {
    block_on(async {
        let Some(f) = fixture("web_pg_admin").await else {
            return;
        };
        let (alice, alice_info) = f.login("alice", "127.0.0.1").await;
        let (root, root_info) = f.login("root", "127.0.0.1").await;
        assert_eq!(root_info.roles, [Role::Admin]);
        // alice is not an administrator.
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(bare("GET", "/api/v1/login-sessions", Some(&alice)))
            .await;
        assert_eq!(reply.code(), "WEB-E004");
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(bare("GET", "/api/v1/login-sessions", Some(&root)))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        let list = LoginSessionList::parse(&reply.body).unwrap();
        assert_eq!(list.sessions.len(), 2);
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(request(
                "DELETE",
                &format!("/api/v1/login-sessions/{}", alice_info.login_session),
                Some(&root),
                r#"{"reason":"poste perdu"}"#,
            ))
            .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        assert_eq!(f.get(&alice, "127.0.0.1").await.code(), "WEB-E001");
        let (by, reason): (String, String) = sqlx::query_as(
            "SELECT revoked_by, revocation_reason FROM login_session WHERE id = $1::uuid",
        )
        .bind(&alice_info.login_session)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(by, format!("user:{}", root_info.user));
        assert_eq!(reason, "poste perdu");
        // An unknown session.
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(request(
                "DELETE",
                "/api/v1/login-sessions/0b8f4c1e-7a52-4d0e-9f3b-2c6d1a9e8f70",
                Some(&root),
                r#"{"reason":"x"}"#,
            ))
            .await;
        assert_eq!(reply.code(), "WEB-E005");

        // Losing the role takes effect at the next request.
        assert!(
            inventory::revoke_role(&f.pool, "root", Role::Admin)
                .await
                .unwrap()
        );
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(bare("GET", "/api/v1/login-sessions", Some(&root)))
            .await;
        assert_eq!(reply.code(), "WEB-E004");
        // Disabling the user revokes their browser sessions.
        inventory::disable_user(&f.pool, "root").await.unwrap();
        assert_eq!(f.get(&root, "127.0.0.1").await.code(), "WEB-E001");
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "user.role_granted").await, 1);
        assert_eq!(audit_count(&f.pool, "user.role_revoked").await, 1);
        f.end().await;
    });
}

async fn last_record(pool: &PgPool, event: &str) -> Record {
    let body: Vec<u8> = sqlx::query_scalar(
        "SELECT body FROM audit_record WHERE event = $1 ORDER BY seq DESC LIMIT 1",
    )
    .bind(event)
    .fetch_one(pool)
    .await
    .unwrap();
    Record::decode(&body).unwrap()
}

#[test]
fn administrators_change_the_inventory_from_the_portal() {
    block_on(async {
        let Some(f) = fixture("web_pg_inventory").await else {
            return;
        };
        let (alice, _) = f.login("alice", "127.0.0.1").await;
        let (root, root_info) = f.login("root", "127.0.0.1").await;
        let send = |method: &'static str, path: &'static str, cookie: String, body: String| {
            let f = &f;
            async move {
                f.connect("127.0.0.1")
                    .await
                    .send(request(method, path, Some(&cookie), &body))
                    .await
            }
        };
        let view = || async {
            let reply = f
                .connect("127.0.0.1")
                .await
                .send(bare("GET", "/api/v1/admin/inventory", Some(&root)))
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            InventoryView::parse(&reply.body).unwrap()
        };
        // alice is not an administrator.
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(bare("GET", "/api/v1/admin/inventory", Some(&alice)))
            .await;
        assert_eq!(reply.code(), "WEB-E004");
        let reply = send(
            "POST",
            "/api/v1/admin/account-groups",
            alice.clone(),
            r#"{"name":"g"}"#.into(),
        )
        .await;
        assert_eq!(reply.code(), "WEB-E004");

        let before = view().await;
        assert_eq!(before.gateway_groups, ["lab"]);
        assert_eq!(before.resources.len(), 1);
        assert_eq!(before.resources[0].accounts, ["backup", "root"]);
        assert!(before.resources[0].host_key_pinned);

        let key = SigningKey::generate().unwrap().0.verifying_key();
        let line = ostena_ssh::keys::public_line(&key, "root@srv-lab02");
        let body = format!(
            r#"{{"name":"srv-lab02","host":"10.20.0.6","port":22,"group":"lab","ssh_host_key":"{line}"}}"#
        );
        let reply = send(
            "POST",
            "/api/v1/admin/resources",
            root.clone(),
            body.clone(),
        )
        .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        Created::parse(&reply.body).unwrap();
        // The same name again: refused by the inventory.
        let reply = send("POST", "/api/v1/admin/resources", root.clone(), body).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::CONFLICT, "CORE-E012".to_owned())
        );
        let field = |reply: &web_stub::Reply| {
            ostena_common::api::web::ErrorBody::parse(&reply.body)
                .unwrap()
                .field
        };
        assert_eq!(field(&reply).as_deref(), Some("name"));
        // A host key that is not one.
        let reply = send(
            "POST",
            "/api/v1/admin/resources",
            root.clone(),
            r#"{"name":"srv-lab03","host":"10.20.0.7","port":22,"group":"lab","ssh_host_key":"ssh-rsa AAAA"}"#.into(),
        )
        .await;
        assert_eq!(reply.code(), "WEB-E006");
        assert_eq!(field(&reply).as_deref(), Some("ssh_host_key"));
        // An unknown gateway group.
        let line = ostena_ssh::keys::public_line(&key, "x");
        let reply = send(
            "POST",
            "/api/v1/admin/resources",
            root.clone(),
            format!(
                r#"{{"name":"srv-lab03","host":"10.20.0.7","port":22,"group":"absent","ssh_host_key":"{line}"}}"#
            ),
        )
        .await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::NOT_FOUND, "CORE-E009".to_owned())
        );

        let reply = send(
            "POST",
            "/api/v1/admin/accounts",
            root.clone(),
            r#"{"resource":"srv-lab02","account":"admin"}"#.into(),
        )
        .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let reply = send(
            "POST",
            "/api/v1/admin/account-groups",
            root.clone(),
            r#"{"name":"linux-root"}"#.into(),
        )
        .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        for account in ["admin", "root"] {
            let resource = if account == "admin" {
                "srv-lab02"
            } else {
                "srv-lab01"
            };
            let reply = send(
                "POST",
                "/api/v1/admin/account-group-members",
                root.clone(),
                format!(
                    r#"{{"group":"linux-root","resource":"{resource}","account":"{account}"}}"#
                ),
            )
            .await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        }
        let reply = send(
            "DELETE",
            "/api/v1/admin/account-group-members",
            root.clone(),
            r#"{"group":"linux-root","resource":"srv-lab01","account":"root"}"#.into(),
        )
        .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());

        // The display name of a resource: set, then refused with a character
        // that hides or reorders the text.
        let reply = send(
            "POST",
            "/api/v1/admin/resource-display-names",
            root.clone(),
            r#"{"resource":"srv-lab02","display_name":"Base de production"}"#.into(),
        )
        .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        for bad in [r"a\u202eb", " a", "", r"a\nb"] {
            let reply = send(
                "POST",
                "/api/v1/admin/resource-display-names",
                root.clone(),
                format!(r#"{{"resource":"srv-lab02","display_name":"{bad}"}}"#),
            )
            .await;
            assert_eq!(reply.code(), "WEB-E006", "{bad}");
        }
        let reply = send(
            "POST",
            "/api/v1/admin/resource-display-names",
            root.clone(),
            r#"{"resource":"absent","display_name":null}"#.into(),
        )
        .await;
        assert_eq!(reply.code(), "CORE-E009");

        let after = view().await;
        assert_eq!(after.resources.len(), 2);
        assert_eq!(after.resources[1].name, "srv-lab02");
        assert_eq!(after.resources[1].accounts, ["admin"]);
        assert_eq!(
            after.resources[1].display_name.as_deref(),
            Some("Base de production")
        );
        assert_eq!(after.resources[0].display_name, None);
        assert_eq!(after.account_groups.len(), 1);
        assert_eq!(after.account_groups[0].name, "linux-root");
        assert_eq!(after.account_groups[0].members.len(), 1);
        assert_eq!(after.account_groups[0].members[0].resource, "srv-lab02");

        // Every change is sealed with the administrator and the channel.
        f.flushed().await;
        for event in [
            "resource.created",
            "resource.display_name_set",
            "target_account.created",
            "account_group.created",
            "account_group.member_added",
            "account_group.member_removed",
        ] {
            let record = last_record(&f.pool, event).await;
            assert_eq!(record.actor, format!("user:{}", root_info.user), "{event}");
            assert_eq!(
                record.field(ostena_audit::field::CHANNEL),
                Some(&Value::Text("web".into())),
                "{event}"
            );
        }
        assert_eq!(audit_count(&f.pool, "account_group.member_added").await, 2);

        // A session of an identity source, authenticated ten minutes ago:
        // no local factor to ask again, a clear refusal instead (WEB-E011),
        // and no password tried.
        sqlx::query(
            "UPDATE web_session SET identity_source = 'corp', idp_subject = 'root',
                    authenticated_at = authenticated_at - 600
              WHERE login_session_id = $1::uuid",
        )
        .bind(&root_info.login_session)
        .execute(&f.pool)
        .await
        .unwrap();
        let reply = send(
            "POST",
            "/api/v1/admin/account-groups",
            root.clone(),
            r#"{"name":"sso-group"}"#.into(),
        )
        .await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::FORBIDDEN, "WEB-E011".to_owned())
        );
        let body = format!(
            r#"{{"password":"{PASSWORD}","totp":"{}"}}"#,
            f.code("root").await
        );
        let reply = send("POST", "/api/v1/session/reauthenticate", root.clone(), body).await;
        assert_eq!(reply.code(), "WEB-E011");
        // Reading stays open.
        assert!(
            view()
                .await
                .account_groups
                .iter()
                .all(|g| g.name != "sso-group")
        );
        f.end().await;
    });
}

#[test]
fn cumulated_roles_are_refused_or_recorded_at_each_use() {
    block_on(async {
        let Some(f) = fixture("web_pg_cumulation").await else {
            return;
        };
        // The audit role with admin: refused without the option (ADR-0022).
        let refused = inventory::grant_role(&f.pool, "root", Role::Audit, Separation::Strict)
            .await
            .unwrap_err();
        assert_eq!(refused.code(), "POL-E006");
        assert!(
            inventory::grant_role(&f.pool, "root", Role::Audit, Separation::CumulationAllowed)
                .await
                .unwrap()
        );
        let (root, root_info) = f.login("root", "127.0.0.1").await;
        assert_eq!(root_info.roles, [Role::Admin, Role::Audit]);
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(bare("GET", "/api/v1/login-sessions", Some(&root)))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        // A request that needs no role is not a use of the roles.
        assert_eq!(f.get(&root, "127.0.0.1").await.status, StatusCode::OK);
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "admin.role_cumulation_used").await, 1);
        // The same reading again, as a page left open does: nothing more.
        let again = f
            .connect("127.0.0.1")
            .await
            .send(bare("GET", "/api/v1/login-sessions", Some(&root)))
            .await;
        assert_eq!(again.status, StatusCode::OK);
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "admin.role_cumulation_used").await, 1);
        // Another login session: recorded again.
        let (other, _) = f.login("root", "127.0.0.2").await;
        let reply = f
            .connect("127.0.0.2")
            .await
            .send(bare("GET", "/api/v1/login-sessions", Some(&other)))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "admin.role_cumulation_used").await, 2);
        f.end().await;
    });
}

/// `POST /api/v1/access` of `account@srv-lab01` for `cookie`.
async fn ask_access(f: &Fixture, cookie: &str, account: &str) -> web_stub::Reply {
    let body = format!(r#"{{"resource":"srv-lab01","account":"{account}","protocol":"ssh"}}"#);
    f.connect("127.0.0.1")
        .await
        .send(request("POST", "/api/v1/access", Some(cookie), &body))
        .await
}

#[test]
fn an_access_of_the_portal_issues_a_web_grant() {
    block_on(async {
        let Some(f) = fixture("web_pg_access").await else {
            return;
        };
        let (cookie, info) = f.login("alice", "127.0.0.1").await;
        let reply = ask_access(&f, &cookie, "root").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let granted = AccessGrant::parse(&reply.body).unwrap();
        assert_eq!(granted.grant.len(), ostena_grant::TEXT_LEN);
        assert_eq!(
            (granted.max_session_secs, granted.account.as_str()),
            (3600, "root")
        );
        // A grant of the group, bound to the browser session and the account.
        let verifier = Verifier::new(
            f.grants.keys().clone(),
            GatewayGroupId::from_bytes(GROUP.to_bytes()),
            ostena_grant::Policy::default(),
        );
        let signed = SignedGrant::from_text(&granted.grant).unwrap();
        let grant = verifier.check(signed.as_bytes(), now()).unwrap();
        let login = Uuid::parse(&info.login_session).unwrap();
        assert_eq!(grant.claims.binding, Binding::of(login.to_bytes(), "root"));
        assert_eq!(grant.expires_at, granted.expires_at);
        // Recorded with channel web, for the agent chosen, not presented.
        let (channel, agent, presented): (String, String, Option<i64>) = sqlx::query_as(
            "SELECT channel, agent_id::text, presented_at FROM access_grant WHERE jti = $1",
        )
        .bind(&grant.jti.to_bytes()[..])
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!((channel.as_str(), presented), ("web", None));
        assert_eq!(agent, AGENT.to_string());
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "access.web_granted").await, 1);

        // Never presented on the gateway: the agent cannot open it.
        let refused = ostena_core::access::open_session(
            &f.pool,
            &f.policies,
            &f.grants,
            AGENT,
            GROUP,
            false,
            1,
            &granted.grant,
            None,
            now(),
        )
        .await
        .unwrap_err();
        assert_eq!(refused.code, "ACC-E008");
        // Presented by its browser session, once.
        let by = ostena_core::access::Presenter {
            subject: Uuid::parse(&info.user).unwrap(),
            login_session: login,
            client_address: "127.0.0.1:1",
        };
        let presented = ostena_core::access::present_web_grant(
            &f.pool,
            &f.grants,
            &by,
            &granted.grant,
            false,
            now(),
        )
        .await
        .unwrap();
        assert_eq!((presented.agent, presented.group), (AGENT, GROUP));
        let again = ostena_core::access::present_web_grant(
            &f.pool,
            &f.grants,
            &by,
            &granted.grant,
            false,
            now(),
        )
        .await
        .unwrap_err();
        assert_eq!(again.code, "GTW-E001");
        let other = ostena_core::access::Presenter {
            login_session: Uuid::from_bytes([9; 16]),
            ..by
        };
        assert_eq!(
            ostena_core::access::present_web_grant(
                &f.pool,
                &f.grants,
                &other,
                &granted.grant,
                false,
                now()
            )
            .await
            .unwrap_err()
            .code,
            "GTW-E001"
        );
        // The agent opens the session as for native SSH: the web grant
        // goes the common way (ADR-0014).
        let opened = ostena_core::access::open_session(
            &f.pool,
            &f.policies,
            &f.grants,
            AGENT,
            GROUP,
            false,
            1,
            &granted.grant,
            None,
            now(),
        )
        .await
        .unwrap();
        assert!(matches!(
            opened.params,
            ostena_tunnel::control::CoreMessage::SessionParams { .. }
        ));

        // Refusals: a code and its generic label, the reason in the audit.
        let reply = ask_access(&f, &cookie, "backup").await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (StatusCode::FORBIDDEN, "ACC-E006")
        );
        assert!(!String::from_utf8_lossy(&reply.body).contains("backup"));
        let body = r#"{"resource":"srv-absent","account":"root","protocol":"ssh"}"#;
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(request("POST", "/api/v1/access", Some(&cookie), body))
            .await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (StatusCode::FORBIDDEN, "INV-E001")
        );
        f.agents.0.store(false, Ordering::Relaxed);
        let reply = ask_access(&f, &cookie, "root").await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (StatusCode::SERVICE_UNAVAILABLE, "GTW-E003")
        );
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "access.web_refused").await, 3);
        // Without a session, nothing is decided.
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(request(
                "POST",
                "/api/v1/access",
                None,
                r#"{"resource":"srv-lab01","account":"root","protocol":"ssh"}"#,
            ))
            .await;
        assert_eq!(reply.code(), "WEB-E001");
        // The requests of one session are limited.
        f.agents.0.store(true, Ordering::Relaxed);
        let mut limited = false;
        for _ in 0..12 {
            if ask_access(&f, &cookie, "root").await.status == StatusCode::TOO_MANY_REQUESTS {
                limited = true;
                break;
            }
        }
        assert!(limited, "no limit on the access requests");
        f.end().await;
    });
}

#[test]
fn idle_browser_sessions_are_swept() {
    use ostena_core::web::session::WebBackend;
    block_on(async {
        let Some(f) = fixture("web_pg_sweep").await else {
            return;
        };
        let (idle, _) = f.login("alice", "127.0.0.1").await;
        let (active, _) = f.login("root", "127.0.0.1").await;
        sqlx::query("UPDATE web_session SET authenticated_at = $1, last_activity_at = $1 WHERE cookie_sha256 = $2")
            .bind(i64::try_from(now() - 3600).unwrap())
            .bind(digest_of(&idle))
            .execute(&f.pool)
            .await
            .unwrap();
        // Revoked without a request of its own, the other one stays.
        assert_eq!(f.backend.sweep(now(), 900).await.unwrap(), 1);
        assert_eq!(f.backend.sweep(now(), 900).await.unwrap(), 0);
        assert_eq!(
            f.get(&idle, "127.0.0.1").await.status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(f.get(&active, "127.0.0.1").await.status, StatusCode::OK);
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "web_session.expired").await, 1);
        f.end().await;
    });
}

/// A pending device authorization of `user_code`, as `ostena login
/// --device` leaves it.
async fn pending_device(pool: &PgPool, user_code: &str) {
    let public = SigningKey::generate().unwrap().0.verifying_key().to_bytes();
    let digest: [u8; 32] = ostena_crypto::rand::array().unwrap();
    let now = i64::try_from(now()).unwrap();
    sqlx::query(
        "INSERT INTO device_authorization
             (id, device_code_sha256, user_code, p256_public, client_addr,
              requested_at, expires_at, next_poll_at)
         VALUES (gen_random_uuid(), $1, $2, $3, '192.0.2.20', $4, $4 + 600, $4)",
    )
    .bind(&digest[..])
    .bind(user_code)
    .bind(&public[..])
    .bind(now)
    .execute(pool)
    .await
    .unwrap();
}

#[test]
fn devices_are_confirmed_in_the_portal() {
    block_on(async {
        let Some(f) = fixture("web_pg_device").await else {
            return;
        };
        let (cookie, _) = f.login("alice", "127.0.0.1").await;
        pending_device(&f.pool, "BCDFGHJK").await;
        let post = |path: &'static str, body: &'static str| {
            let cookie = cookie.clone();
            let f = &f;
            async move {
                f.connect("127.0.0.1")
                    .await
                    .send(request("POST", path, Some(&cookie), body))
                    .await
            }
        };
        // Shown as typed, then approved by a fresh session.
        let reply = post("/api/v1/device/lookup", r#"{"user_code":"bcdf ghjk"}"#).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let info: ostena_common::api::device::DeviceInfo =
            serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(info.user_code, "BCDF-GHJK");
        assert_eq!(info.client_addr, "192.0.2.20");
        assert!(info.key_fingerprint.starts_with("SHA256:"));
        let reply = post(
            "/api/v1/device/decision",
            r#"{"user_code":"BCDF-GHJK","approve":true}"#,
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let (state, user): (String, String) = sqlx::query_as(
            "SELECT d.state, u.name FROM device_authorization d JOIN app_user u ON u.id = d.user_id",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!((state.as_str(), user.as_str()), ("approved", "alice"));
        assert_eq!(audit_count(&f.pool, "device.approved").await, 1);
        // Decided: unknown from now on.
        let reply = post("/api/v1/device/lookup", r#"{"user_code":"BCDF-GHJK"}"#).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::NOT_FOUND, "WEB-E005".into())
        );
        // Not a user code: a bad body, not counted.
        let reply = post("/api/v1/device/lookup", r#"{"user_code":"1234-5678"}"#).await;
        assert_eq!(reply.code(), "WEB-E006");
        // Five tries (three above), then one every 30 s.
        for _ in 0..2 {
            let reply = post("/api/v1/device/lookup", r#"{"user_code":"CCCC-CCCC"}"#).await;
            assert_eq!(reply.code(), "WEB-E005");
        }
        let reply = post("/api/v1/device/lookup", r#"{"user_code":"CCCC-CCCC"}"#).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::TOO_MANY_REQUESTS, "AUTH-E002".into())
        );

        // A decision needs an authentication of less than five minutes.
        let (old_cookie, _) = f.login("root", "127.0.0.1").await;
        pending_device(&f.pool, "DDDDDDDD").await;
        sqlx::query("UPDATE web_session SET authenticated_at = $1 WHERE cookie_sha256 = $2")
            .bind(i64::try_from(now() - 600).unwrap())
            .bind(digest_of(&old_cookie))
            .execute(&f.pool)
            .await
            .unwrap();
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(request(
                "POST",
                "/api/v1/device/decision",
                Some(&old_cookie),
                r#"{"user_code":"DDDD-DDDD","approve":false}"#,
            ))
            .await;
        assert_eq!(reply.code(), "WEB-E007");
        f.end().await;
    });
}

/// An access session of alice on srv-lab01, opened through the portal:
/// its identifier.
async fn web_session_of_alice(f: &Fixture, cookie: &str, info: &SessionInfo) -> Uuid {
    let reply = ask_access(f, cookie, "root").await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
    let grant = AccessGrant::parse(&reply.body).unwrap().grant;
    let by = ostena_core::access::Presenter {
        subject: Uuid::parse(&info.user).unwrap(),
        login_session: Uuid::parse(&info.login_session).unwrap(),
        client_address: "127.0.0.1:1",
    };
    ostena_core::access::present_web_grant(&f.pool, &f.grants, &by, &grant, false, now())
        .await
        .unwrap();
    let opened = ostena_core::access::open_session(
        &f.pool,
        &f.policies,
        &f.grants,
        AGENT,
        GROUP,
        false,
        1,
        &grant,
        None,
        now(),
    )
    .await
    .unwrap();
    let ostena_tunnel::control::CoreMessage::SessionParams { session_id, .. } = opened.params
    else {
        panic!("pas de paramètres de session");
    };
    Uuid::parse(&session_id).unwrap()
}

/// The sessions of every user, for the audit role (plan M3, R8): refused
/// to anyone else, filtered, each naming its user; the user's own list
/// never names one.
#[test]
fn the_audit_role_lists_the_sessions_of_every_user() {
    block_on(async {
        let Some(f) = fixture("web_pg_audit_sessions").await else {
            return;
        };
        let (alice, info) = f.login("alice", "127.0.0.1").await;
        let session = web_session_of_alice(&f, &alice, &info).await;
        let get = |path: &'static str, cookie: String| {
            let fx = &f;
            async move {
                fx.connect("127.0.0.1")
                    .await
                    .send(bare("GET", path, Some(&cookie)))
                    .await
            }
        };
        // The user's own list: no user named.
        let reply = get("/api/v1/access-sessions", alice.clone()).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let own = AccessSessionList::parse(&reply.body).unwrap();
        assert_eq!(own.sessions.len(), 1);
        assert_eq!(own.sessions[0].user, None);
        // Without the audit role: refused.
        let reply = get("/api/v1/audit/access-sessions", alice.clone()).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::FORBIDDEN, "WEB-E004".into())
        );
        assert!(
            inventory::grant_role(&f.pool, "root", Role::Audit, Separation::CumulationAllowed)
                .await
                .unwrap()
        );
        let (root, _) = f.login("root", "127.0.0.1").await;
        f.flushed().await;
        let before = audit_count(&f.pool, "admin.role_cumulation_used").await;
        let reply = get("/api/v1/audit/access-sessions", root.clone()).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let all = AccessSessionList::parse(&reply.body).unwrap();
        assert_eq!(all.sessions.len(), 1);
        assert_eq!(all.sessions[0].id, session.to_string());
        assert_eq!(all.sessions[0].user.as_deref(), Some("alice"));
        // Filtered by user, by account@resource; a filter that matches
        // nothing; a malformed query.
        for (path, count) in [
            ("/api/v1/audit/access-sessions?q=ALI", 1),
            ("/api/v1/audit/access-sessions?q=root%40", 1),
            ("/api/v1/audit/access-sessions?q=personne", 0),
        ] {
            let reply = get(path, root.clone()).await;
            assert_eq!(reply.status, StatusCode::OK, "{path}");
            let list = AccessSessionList::parse(&reply.body).unwrap();
            assert_eq!(list.sessions.len(), count, "{path}");
        }
        let reply = get("/api/v1/audit/access-sessions?x=1", root.clone()).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::BAD_REQUEST, "WEB-E006".into())
        );
        f.flushed().await;
        // Five readings under the audit role cumulated with admin: one
        // record for the login session, not one a call.
        assert_eq!(
            audit_count(&f.pool, "admin.role_cumulation_used").await,
            before + 1
        );
        f.end().await;
    });
}

/// Plan M3, PR 14b: a recording read by windows, each with the position
/// of the next; the seal is checked and `recording.viewed` written once
/// per opening; a forged position is refused; the audit role gives its
/// reason on every window.
#[test]
fn recordings_are_served_by_windows() {
    block_on(async {
        let Some(f) = fixture("web_pg_recording_windows").await else {
            return;
        };
        let (alice, info) = f.login("alice", "127.0.0.1").await;
        let session = web_session_of_alice(&f, &alice, &info).await;
        // 9 MiB and a bit: three windows.
        let mut bytes = b"{\"version\": 2, \"width\": 80, \"height\": 24}\n".to_vec();
        while bytes.len() < (9 << 20) + 5 {
            bytes.extend_from_slice(b"[0.5, \"o\", \"line of output\\r\\n\"]\n");
        }
        std::fs::write(f.transcripts.path(session, Format::Asciicast), &bytes).unwrap();
        sqlx::query(
            "INSERT INTO session_transcript (session_id, agent_id, started_at, format, state,
                                             sealed_at, sha256, size, events, output_bytes,
                                             end_reason)
             VALUES ($1::text::uuid, $2::text::uuid, $3, 'asciicast', 'sealed', $3, $4, $5,
                     1, 0, 'closed')",
        )
        .bind(session.to_string())
        .bind(AGENT.to_string())
        .bind(i64::try_from(now()).unwrap())
        .bind(&ostena_crypto::sha256::digest(&bytes)[..])
        .bind(i64::try_from(bytes.len()).unwrap())
        .execute(&f.pool)
        .await
        .unwrap();
        let fx = &f;
        let get = |query: String, cookie: String| async move {
            fx.connect("127.0.0.1")
                .await
                .send(bare(
                    "GET",
                    &format!("/api/v1/access-sessions/{session}/recording?{query}"),
                    Some(&cookie),
                ))
                .await
        };
        let read_all = |cookie: String, reason: &'static str| async move {
            let mut out = Vec::new();
            let mut from = "0.0".to_owned();
            let mut windows = 0;
            loop {
                let reply = get(format!("{reason}from={from}"), cookie.clone()).await;
                assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
                assert!(reply.body.len() <= 4 << 20);
                assert_eq!(
                    reply.headers.get("content-type").unwrap(),
                    "application/x-asciicast"
                );
                out.extend_from_slice(&reply.body);
                windows += 1;
                match reply.headers.get("ostena-recording-next") {
                    Some(next) => from = next.to_str().unwrap().to_owned(),
                    None => return (out, windows),
                }
            }
        };
        let (out, windows) = read_all(alice.clone(), "").await;
        assert_eq!(out, bytes);
        assert_eq!(windows, 3);
        f.flushed().await;
        // One consultation for the three windows.
        assert_eq!(audit_count(&f.pool, "recording.viewed").await, 1);
        // Read again from the start: another consultation.
        let (out, _) = read_all(alice.clone(), "").await;
        assert_eq!(out, bytes);
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "recording.viewed").await, 2);
        // A position the core did not give, malformed or past the end.
        for from in ["1.1", "99999999999.0"] {
            let reply = get(format!("from={from}"), alice.clone()).await;
            assert_eq!(
                (reply.status, reply.code()),
                (StatusCode::BAD_REQUEST, "WEB-E006".into()),
                "{from}"
            );
        }
        // A window of a replay not opened in this login session opens it.
        let (alice2, _) = f.login("alice", "127.0.0.1").await;
        let reply = get("from=4194304.0".into(), alice2).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        assert_eq!(reply.body, bytes[4 << 20..8 << 20]);
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "recording.viewed").await, 3);
        // The audit role: a reason on every window.
        assert!(
            inventory::grant_role(&f.pool, "root", Role::Audit, Separation::CumulationAllowed)
                .await
                .unwrap()
        );
        let (root, _) = f.login("root", "127.0.0.1").await;
        let reply = get("from=0.0".into(), root.clone()).await;
        assert_eq!(reply.code(), "WEB-E013");
        let (out, _) = read_all(root.clone(), "reason=Incident+INC-4211+rejeu&").await;
        assert_eq!(out, bytes);
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "recording.viewed").await, 4);
        // Without `from`, never more than a window in the memory of the core
        // (PT-M3-03): refused before anything is read or recorded.
        let reply = get(String::new(), alice.clone()).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::UNPROCESSABLE_ENTITY, "WEB-E012".into())
        );
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "recording.viewed").await, 4);
        // PT-M3-03: the windows a user does not read are bounded, whatever
        // the connections; the others still replay, and a window sent or
        // given up releases its slot.
        let path = format!("/api/v1/access-sessions/{session}/recording?from=0.0");
        let mut held = Vec::new();
        for _ in 0..4 {
            let mut connection = f.connect("127.0.0.1").await;
            let response = connection.start(bare("GET", &path, Some(&alice))).await;
            assert_eq!(response.status(), StatusCode::OK);
            held.push((connection, response));
        }
        let reply = get("from=0.0".into(), alice.clone()).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::SERVICE_UNAVAILABLE, "WEB-E014".into())
        );
        let (out, _) = read_all(root.clone(), "reason=Incident+INC-4211+rejeu&").await;
        assert_eq!(out, bytes);
        drop(held.pop());
        let (out, _) = read_all(alice.clone(), "").await;
        assert_eq!(out, bytes);
        drop(held);
        // An altered file: the opening refuses it.
        std::fs::write(f.transcripts.path(session, Format::Asciicast), b"altered").unwrap();
        let reply = get("from=0.0".into(), alice.clone()).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::UNPROCESSABLE_ENTITY, "WEB-E012".into())
        );
        f.end().await;
    });
}

fn recording_secret() -> SecretBytes {
    SecretBytes::from((1..=32).collect::<Vec<u8>>())
}

/// The name of the file of a segment.
fn segment_file(dir: &std::path::Path, session: Uuid, segment: usize) -> PathBuf {
    dir.join(match segment {
        1 => format!("{session}.cast"),
        n => format!("{session}.{n}.cast"),
    })
}

/// ADR-0041, section 8: a recording that other cores went on with is
/// replayed whole, its files one after the other, by windows or at once;
/// each of them is checked against its seal.
#[test]
fn a_recording_in_several_files_is_replayed_whole() {
    use ostena_crypto::recording::{Content, EncryptWriter, MasterKey};
    use std::io::Write as _;
    block_on(async {
        let Some(f) = fixture("web_pg_recording_segments").await else {
            return;
        };
        let (alice, info) = f.login("alice", "127.0.0.1").await;
        let master = MasterKey::new(&recording_secret()).unwrap();
        // The bytes of each file; `None`: nothing of it was kept.
        let long = [Some(5 << 20), Some(0), None, Some(100), Some(3 << 20)];
        let short = [Some(1000), None, Some(70_000)];
        for sizes in [&long[..], &short[..]] {
            let session = web_session_of_alice(&f, &alice, &info).await;
            let dir = f.transcripts.path(session, Format::Asciicast);
            let dir = dir.parent().unwrap();
            let id = session.to_bytes();
            let mut clear = Vec::new();
            for (segment, size) in (1..).zip(sizes) {
                let last = segment == sizes.len();
                let (key, wrapped) = master.new_data_key(id, Content::Asciicast).unwrap();
                let mut file = Vec::new();
                let mut writer =
                    EncryptWriter::new(&mut file, key, id, Content::Asciicast).unwrap();
                for i in 0..size.unwrap_or(0) {
                    clear.push(u8::try_from((i * 7 + segment) % 251).unwrap());
                }
                writer
                    .write_all(&clear[clear.len() - size.unwrap_or(0)..])
                    .unwrap();
                writer.flush().unwrap();
                if last {
                    writer.finish().unwrap();
                }
                let digest = size.map(|_| ostena_crypto::sha256::digest(&file).to_vec());
                let length = size.map(|_| i64::try_from(file.len()).unwrap());
                if size.is_some() {
                    std::fs::write(segment_file(dir, session, segment), &file).unwrap();
                }
                if segment == 1 {
                    sqlx::query(
                        "INSERT INTO session_transcript (session_id, agent_id, started_at, format)
                         VALUES ($1::text::uuid, $2::text::uuid, 1, 'asciicast')",
                    )
                    .bind(session.to_string())
                    .bind(AGENT.to_string())
                    .execute(&f.pool)
                    .await
                    .unwrap();
                }
                sqlx::query(if last {
                    "UPDATE session_transcript SET segment = $2, sha256 = $3, size = $4,
                            wrapped_key = $5, key_kid = $6, state = 'sealed', sealed_at = 2,
                            events = 1, output_bytes = 0, end_reason = 'closed'
                     WHERE session_id = $1::text::uuid"
                } else {
                    "INSERT INTO transcript_segment (session_id, segment, sha256, size,
                                                     wrapped_key, key_kid, sealed_at)
                     VALUES ($1::text::uuid, $2, $3, $4, $5, $6, 1)"
                })
                .bind(session.to_string())
                .bind(i32::try_from(segment).unwrap())
                .bind(digest)
                .bind(length)
                .bind(wrapped)
                .bind(master.kid())
                .execute(&f.pool)
                .await
                .unwrap();
            }
            let path = format!("/api/v1/access-sessions/{session}/recording");
            let get = |query: String| {
                let request = bare("GET", &format!("{path}{query}"), Some(&alice));
                let f = &f;
                async move { f.connect("127.0.0.1").await.send(request).await }
            };
            let mut read = Vec::new();
            let mut from = "0.0".to_owned();
            loop {
                let reply = get(format!("?from={from}")).await;
                assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
                assert_ne!(reply.body.len(), 0);
                read.extend_from_slice(&reply.body);
                match reply.headers.get("ostena-recording-next") {
                    Some(next) => from = next.to_str().unwrap().to_owned(),
                    None => break,
                }
            }
            assert!(read == clear, "{} of {} bytes", read.len(), clear.len());
            // At once, if it fits in one window.
            let reply = get(String::new()).await;
            if sizes.len() == long.len() {
                assert_eq!(reply.code(), "WEB-E012");
            } else {
                assert_eq!(reply.status, StatusCode::OK);
                assert_eq!(reply.body, clear[..]);
            }
            // A closed file altered since: nothing is served.
            let first = segment_file(dir, session, 1);
            let mut bytes = std::fs::read(&first).unwrap();
            bytes[500] ^= 1;
            std::fs::write(&first, bytes).unwrap();
            let (alice, _) = f.login("alice", "127.0.0.1").await;
            let request = bare("GET", &format!("{path}?from=0.0"), Some(&alice));
            let reply = f.connect("127.0.0.1").await.send(request).await;
            assert_eq!(reply.code(), "WEB-E012");
        }
        f.end().await;
    });
}

/// `REG-RDP-07`, the player side: the sealed recording of a session is
/// served to its user and to the audit role only, checked against its
/// seal, and each consultation is in the audit chain (ADR-0023, § 7).
#[test]
fn recordings_are_served_to_their_user_and_the_audit_role() {
    block_on(async {
        let Some(f) = fixture("web_pg_recording").await else {
            return;
        };
        let (alice, info) = f.login("alice", "127.0.0.1").await;
        let (root, _) = f.login("root", "127.0.0.1").await;
        let session = web_session_of_alice(&f, &alice, &info).await;
        let path = format!("/api/v1/access-sessions/{session}/recording");
        let fx = &f;
        let get = |cookie: String| {
            let path = path.clone();
            async move {
                fx.connect("127.0.0.1")
                    .await
                    .send(bare("GET", &path, Some(&cookie)))
                    .await
            }
        };
        let unknown = |reply: &web_stub::Reply| {
            (reply.status, reply.code()) == (StatusCode::NOT_FOUND, "WEB-E005".into())
        };
        // No row yet, then a recording being written: alike.
        assert!(unknown(&get(alice.clone()).await));
        let bytes = b"\x1a\x45\xdf\xa3 recording of the test".to_vec();
        std::fs::write(f.transcripts.path(session, Format::Mkv), &bytes).unwrap();
        sqlx::query(
            "INSERT INTO session_transcript (session_id, agent_id, started_at, format)
             VALUES ($1::text::uuid, $2::text::uuid, $3, 'mkv')",
        )
        .bind(session.to_string())
        .bind(AGENT.to_string())
        .bind(i64::try_from(now()).unwrap())
        .execute(&f.pool)
        .await
        .unwrap();
        assert!(unknown(&get(alice.clone()).await));
        sqlx::query(
            "UPDATE session_transcript SET state = 'sealed', sealed_at = started_at,
             sha256 = $2, size = $3, events = 1, output_bytes = 0, end_reason = 'closed'
             WHERE session_id = $1::text::uuid",
        )
        .bind(session.to_string())
        .bind(&ostena_crypto::sha256::digest(&bytes)[..])
        .bind(i64::try_from(bytes.len()).unwrap())
        .execute(&f.pool)
        .await
        .unwrap();

        // Its user: the file, as sealed.
        let reply = get(alice.clone()).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        assert_eq!(reply.body, bytes);
        assert_eq!(
            reply.headers.get("content-type").unwrap(),
            "video/x-matroska"
        );
        assert_eq!(reply.headers.get("cache-control").unwrap(), "no-store");
        // Another user without the audit role: as if absent.
        assert!(unknown(&get(root.clone()).await));
        // The audit role, cumulated with admin here: served, and the use
        // of the cumulated role recorded.
        assert!(
            inventory::grant_role(&f.pool, "root", Role::Audit, Separation::CumulationAllowed)
                .await
                .unwrap()
        );
        let (root, _) = f.login("root", "127.0.0.1").await;
        // The session of another user needs a reason (plan M3, R8).
        let reply = get(root.clone()).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::BAD_REQUEST, "WEB-E013".into())
        );
        let with_reason = |query: &str| {
            let path = format!("{path}?{query}");
            let cookie = root.clone();
            async move {
                fx.connect("127.0.0.1")
                    .await
                    .send(bare("GET", &path, Some(&cookie)))
                    .await
            }
        };
        let reply = with_reason("reason=court").await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::BAD_REQUEST, "WEB-E006".into())
        );
        let reply = with_reason("reason=Incident+INC-4211+%C3%A9cran+fig%C3%A9").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        assert_eq!(reply.body, bytes);
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "recording.viewed").await, 2);
        assert_eq!(audit_count(&f.pool, "admin.role_cumulation_used").await, 1);
        let bodies: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT body FROM audit_record WHERE event = 'recording.viewed' ORDER BY seq",
        )
        .fetch_all(&f.pool)
        .await
        .unwrap();
        let roles: Vec<_> = ostena_core::testing::read_records(&f.pool, &bodies)
            .await
            .iter()
            .map(|record| {
                assert_eq!(
                    record.field("access_session"),
                    Some(&Value::Uuid(session.to_bytes()))
                );
                (
                    record.field("role").cloned(),
                    record.field("reason").cloned(),
                )
            })
            .collect();
        assert_eq!(
            roles,
            [
                (None, None),
                (
                    Some(Value::Text("audit".into())),
                    Some(Value::Text("Incident INC-4211 écran figé".into()))
                )
            ]
        );

        // A file that is no longer the sealed one is not served.
        std::fs::write(f.transcripts.path(session, Format::Mkv), b"altered").unwrap();
        let reply = get(alice.clone()).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::UNPROCESSABLE_ENTITY, "WEB-E012".into())
        );
        // An unknown session, and no session at all.
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(bare(
                "GET",
                &format!(
                    "/api/v1/access-sessions/{}/recording",
                    Uuid::from_bytes([7; 16])
                ),
                Some(&alice),
            ))
            .await;
        assert!(unknown(&reply));
        let reply = f
            .connect("127.0.0.1")
            .await
            .send(bare("GET", &path, None))
            .await;
        assert_eq!(reply.code(), "WEB-E001");
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "recording.viewed").await, 2);
        f.end().await;
    });
}

/// ADR-0046: a user searches in their own sessions, the audit role in those
/// of everyone, with a reason; each search is in the audit chain, without
/// its words, and so is each session of others shown.
#[test]
fn the_history_is_searched_through_the_portal() {
    use ostena_common::api::search::SearchAnswer;
    use ostena_crypto::recording::{Content, EncryptWriter, MasterKey};
    use std::io::Write as _;
    block_on(async {
        let Some(f) = fixture("web_pg_search").await else {
            return;
        };
        let (alice, info) = f.login("alice", "127.0.0.1").await;
        let session = web_session_of_alice(&f, &alice, &info).await;
        let id = session.to_bytes();
        let master = MasterKey::new(&recording_secret()).unwrap();
        let (key, wrapped) = master.new_data_key(id, Content::Asciicast).unwrap();
        let mut file = Vec::new();
        let mut writer = EncryptWriter::new(&mut file, key, id, Content::Asciicast).unwrap();
        writer
            .write_all(b"{\"version\":2}\n[1.500000,\"o\",\"# iptables -F\\r\\n\"]\n")
            .unwrap();
        writer.finish().unwrap();
        std::fs::write(f.transcripts.path(session, Format::Asciicast), &file).unwrap();
        sqlx::query(
            "INSERT INTO session_transcript (session_id, agent_id, started_at, format, state,
                 sealed_at, sha256, size, events, output_bytes, end_reason, wrapped_key, key_kid)
             VALUES ($1::text::uuid, $2::text::uuid, 1, 'asciicast', 'sealed', 2, $3, $4, 1, 0,
                     'closed', $5, $6)",
        )
        .bind(session.to_string())
        .bind(AGENT.to_string())
        .bind(&ostena_crypto::sha256::digest(&file)[..])
        .bind(i64::try_from(file.len()).unwrap())
        .bind(wrapped)
        .bind(master.kid())
        .execute(&f.pool)
        .await
        .unwrap();
        let mut indexer =
            ostena_core::search::Indexer::new(f.pool.clone(), f.transcripts.clone()).unwrap();
        assert_eq!(indexer.catch_up().await.unwrap(), 1);

        let fx = &f;
        let ask = |cookie: String, body: &'static str| async move {
            fx.connect("127.0.0.1")
                .await
                .send(request("POST", "/api/v1/search", Some(&cookie), body))
                .await
        };
        let reply = ask(alice.clone(), r#"{"query":"iptables"}"#).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let answer = SearchAnswer::parse(&reply.body).unwrap();
        assert_eq!(answer.hits.len(), 1);
        let hit = &answer.hits[0];
        assert_eq!(hit.session.id, session.to_string());
        assert_eq!(hit.session.user, None);
        assert_eq!((hit.offset_ms, hit.line), (1500, 0));
        assert_eq!(hit.lines, ["# iptables -F"]);

        // Another user finds nothing of it, and does not know.
        let (root, _) = f.login("root", "127.0.0.1").await;
        let reply = ask(root.clone(), r#"{"query":"iptables"}"#).await;
        assert_eq!(SearchAnswer::parse(&reply.body).unwrap().hits, []);
        let everyone = r#"{"query":"iptables","everyone":true,"reason":"incident INC-4212"}"#;
        let reply = ask(root.clone(), everyone).await;
        assert_eq!(
            (reply.status, reply.code()),
            (StatusCode::FORBIDDEN, "WEB-E004".into())
        );
        inventory::grant_role(&f.pool, "root", Role::Audit, Separation::CumulationAllowed)
            .await
            .unwrap();
        let (root, _) = f.login("root", "127.0.0.1").await;
        let reply = ask(root.clone(), r#"{"query":"iptables","everyone":true}"#).await;
        assert_eq!(reply.code(), "WEB-E013");
        let reply = ask(root.clone(), r#"{"query":"--"}"#).await;
        assert_eq!(reply.code(), "WEB-E006");
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "recording.searched").await, 2);
        assert_eq!(audit_count(&f.pool, "recording.excerpt_shown").await, 0);
        let reply = ask(root.clone(), everyone).await;
        let answer = SearchAnswer::parse(&reply.body).unwrap();
        assert_eq!(answer.hits[0].session.user.as_deref(), Some("alice"));
        f.flushed().await;
        assert_eq!(audit_count(&f.pool, "recording.searched").await, 3);
        assert_eq!(audit_count(&f.pool, "recording.excerpt_shown").await, 1);
        let shown = last_record(&f.pool, "recording.excerpt_shown").await;
        assert_eq!(shown.field("access_session"), Some(&Value::Uuid(id)));
        assert_eq!(shown.field("passages"), Some(&Value::U64(1)));
        assert_eq!(shown.field("role"), Some(&Value::Text("audit".into())));
        // Never the words.
        assert!(!ostena_core::testing::chain_contains(&f.pool, b"iptables").await);
        f.end().await;
    });
}

/// Two approvals and a ticket through the API (ADR-0039): each approval
/// needs the role and a recent authentication.
#[test]
fn two_people_approve_through_the_portal() {
    block_on(async {
        let Some(f) = fixture("web_pg_two_approvals").await else {
            return;
        };
        for name in ["root", "paul"] {
            inventory::grant_role(&f.pool, name, Role::Policy, Separation::Strict)
                .await
                .unwrap();
        }
        inventory::set_requirement(
            &f.pool,
            inventory::Admin::Database,
            inventory::RequirementScope::Resource("srv-lab01"),
            inventory::Requirement {
                approvals: 2,
                ticket: true,
            },
        )
        .await
        .unwrap();
        let (alice, _) = f.login("alice", "127.0.0.1").await;
        let (root, _) = f.login("root", "127.0.0.1").await;
        let (paul, _) = f.login("paul", "127.0.0.1").await;
        let post = async |cookie: &str, path: &str, body: &str| {
            f.connect("127.0.0.1")
                .await
                .send(request("POST", path, Some(cookie), body))
                .await
        };
        let list = async |cookie: &str, path: &str| {
            let reply = f
                .connect("127.0.0.1")
                .await
                .send(bare("GET", path, Some(cookie)))
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            AccessRequestList::parse(&reply.body).unwrap()
        };
        let ask = |extra: &str| {
            format!(
                r#"{{"resource":"srv-lab01","account":"backup","protocol":"ssh",
                    "duration_secs":3600,"reason":"restauration de nuit"{extra}}}"#
            )
        };
        let path = "/api/v1/access-requests";
        assert_eq!(list(&alice, path).await.ticket_formats, ["INC#{4}"]);
        for (extra, code) in [
            ("", "APR-E013"),
            (r#","ticket":"INC42""#, "APR-E014"),
            (
                r#","ticket":"INC0042","functions":["clipboard-to-target"]"#,
                "WEB-E006",
            ),
        ] {
            let reply = post(&alice, path, &ask(extra)).await;
            assert_eq!(
                (reply.status, reply.code().as_str()),
                (StatusCode::BAD_REQUEST, code)
            );
        }
        let reply = post(&alice, path, &ask(r#","ticket":"INC0042""#)).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let id = Created::parse(&reply.body).unwrap().id;
        let approve = format!("/api/v1/approvals/{id}/approve");

        // Without the role, nothing.
        assert_eq!(post(&alice, &approve, "{}").await.code(), "WEB-E004");
        let reply = post(&root, &approve, r#"{"reason":"vu avec l'astreinte"}"#).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        assert_eq!(post(&root, &approve, "{}").await.code(), "APR-E015");
        assert_eq!(list(&root, "/api/v1/approvals").await.requests, []);

        // The second approval needs a recent authentication too.
        let authenticated = async |ago: u64| {
            // The activity never precedes the authentication: the clock may
            // have passed to the next second since the last request.
            sqlx::query("UPDATE web_session SET authenticated_at = $1, last_activity_at = GREATEST(last_activity_at, $1) WHERE cookie_sha256 = $2")
                .bind(i64::try_from(now() - ago).unwrap())
                .bind(digest_of(&paul))
                .execute(&f.pool)
                .await
                .unwrap();
        };
        authenticated(600).await;
        assert_eq!(post(&paul, &approve, "{}").await.code(), "WEB-E007");
        let seen = &list(&paul, "/api/v1/approvals").await.requests[0];
        assert_eq!((seen.approvals_required, seen.approvals.len()), (2, 1));
        assert_eq!(seen.ticket.as_deref(), Some("INC0042"));
        let mine = &list(&alice, path).await.requests[0];
        assert_eq!(
            (mine.state, mine.approvals.len()),
            (RequestState::Pending, 1)
        );
        authenticated(0).await;
        let reply = post(&paul, &approve, "{}").await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        let mine = &list(&alice, path).await.requests[0];
        assert_eq!(
            (mine.state, mine.approvals.len()),
            (RequestState::Approved, 2)
        );
        assert_eq!(
            audit_count(&f.pool, "access_request.approval_added").await,
            1
        );
        assert_eq!(audit_count(&f.pool, "access_request.approved").await, 1);
        f.end().await;
    });
}

/// An emergency access through the portal (ADR-0039, section 11): offered
/// by the catalogue, opened with a very recent authentication, ended, then
/// reviewed by someone else.
#[test]
fn an_emergency_is_opened_and_reviewed_through_the_portal() {
    block_on(async {
        let Some(f) = fixture("web_pg_emergency").await else {
            return;
        };
        inventory::grant_role(&f.pool, "paul", Role::Policy, Separation::Strict)
            .await
            .unwrap();
        let hour = |shift: u64| (now() / 3_600 + shift) % 24;
        inventory::create_schedule(
            &f.pool,
            &inventory::NewSchedule {
                name: "later",
                time_zone: "UTC",
                target_zone: false,
                slots: vec![
                    parse_slot(&format!("*/{:02}:00-{:02}:30", hour(10), hour(10))).unwrap(),
                ],
            },
        )
        .await
        .unwrap();
        inventory::create_rule(
            &f.pool,
            &inventory::NewRule {
                subject: inventory::RuleSubject::User("alice"),
                target: inventory::RuleTarget::Account {
                    resource: "srv-lab01",
                    account: "backup",
                },
                protocols: vec![ostena_policy::Protocol::Ssh],
                effect: inventory::RuleEffect::Allow {
                    functions: Functions::NONE,
                    max_session_secs: 7_200,
                    max_file_mib: None,
                    emergency_secs: Some(1_800),
                },
                valid_until: Some(now() + 86_400),
                schedule: Some("later"),
                network: None,
                on_request: false,
            },
        )
        .await
        .unwrap();
        f.policies.reload(&f.pool, now()).await.unwrap();
        let (alice, _) = f.login("alice", "127.0.0.1").await;
        let (paul, _) = f.login("paul", "127.0.0.1").await;
        let post = async |cookie: &str, path: &str, body: &str| {
            f.connect("127.0.0.1")
                .await
                .send(request("POST", path, Some(cookie), body))
                .await
        };
        let get = async |cookie: &str, path: &str| {
            f.connect("127.0.0.1")
                .await
                .send(bare("GET", path, Some(cookie)))
                .await
        };
        let list = async |cookie: &str, path: &str| {
            let reply = get(cookie, path).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            EmergencyList::parse(&reply.body).unwrap().accesses
        };
        let authenticated = async |cookie: &str, ago: u64| {
            sqlx::query("UPDATE web_session SET authenticated_at = $1, last_activity_at = GREATEST(last_activity_at, $1) WHERE cookie_sha256 = $2")
                .bind(i64::try_from(now() - ago).unwrap())
                .bind(digest_of(cookie))
                .execute(&f.pool)
                .await
                .unwrap();
        };
        let (mine, reviews) = ("/api/v1/emergency-accesses", "/api/v1/emergency-reviews");
        let ask = |account: &str, reason: &str| {
            format!(
                r#"{{"resource":"srv-lab01","account":"{account}","protocol":"ssh","reason":"{reason}"}}"#
            )
        };
        let good = ask("backup", "sauvegarde perdue, astreinte seule");

        // The catalogue offers it on the account of the rule only.
        let catalog = Catalog::parse(&get(&alice, "/api/v1/catalog").await.body).unwrap();
        let offered: Vec<_> = catalog
            .items
            .iter()
            .map(|i| (i.account.as_str(), i.accesses[0].emergency_secs))
            .collect();
        assert_eq!(offered, [("backup", Some(1_800)), ("root", None)]);
        assert_eq!(ask_access(&f, &alice, "backup").await.code(), "POL-E007");

        // Two minutes for a local account, where a review has five.
        authenticated(&alice, 200).await;
        assert_eq!(post(&alice, mine, &good).await.code(), "WEB-E007");
        assert_eq!(list(&alice, mine).await, []);
        authenticated(&alice, 0).await;
        assert_eq!(
            post(&alice, mine, &ask("backup", "court")).await.code(),
            "WEB-E006"
        );
        assert_eq!(
            post(&alice, mine, &ask("root", "sauvegarde perdue"))
                .await
                .code(),
            "EMG-E004"
        );
        let reply = post(&alice, mine, &good).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let id = Created::parse(&reply.body).unwrap().id;
        assert_eq!(audit_count(&f.pool, "emergency.opened").await, 1);
        let seen = &list(&alice, mine).await[0];
        assert_eq!(
            (seen.id.as_str(), seen.state),
            (id.as_str(), EmergencyState::Active)
        );
        // At once: nothing reloads the policy here.
        assert_eq!(
            ask_access(&f, &alice, "backup").await.status,
            StatusCode::OK
        );

        // The reviews are for the role, never for whoever opened.
        assert_eq!(get(&alice, reviews).await.code(), "WEB-E004");
        let review = format!("{reviews}/{id}");
        let verdict = r#"{"verdict":"justified","note":"enregistrement relu avec l'astreinte"}"#;
        assert_eq!(post(&alice, &review, verdict).await.code(), "WEB-E004");
        assert_eq!(list(&paul, mine).await, []);
        assert_eq!(list(&paul, reviews).await[0].user, "alice");
        assert_eq!(post(&paul, &review, verdict).await.code(), "EMG-E013");

        let end = format!("{mine}/{id}/end");
        let reply = post(&alice, &end, "{}").await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        assert_eq!(post(&alice, &end, "{}").await.code(), "EMG-E014");
        f.policies.reload(&f.pool, now()).await.unwrap();
        assert_eq!(ask_access(&f, &alice, "backup").await.code(), "POL-E007");

        authenticated(&paul, 400).await;
        assert_eq!(post(&paul, &review, verdict).await.code(), "WEB-E007");
        authenticated(&paul, 200).await;
        assert_eq!(
            post(&paul, &review, r#"{"verdict":"justified"}"#)
                .await
                .code(),
            "WEB-E006"
        );
        let reply = post(&paul, &review, verdict).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        assert_eq!(post(&paul, &review, verdict).await.code(), "EMG-E012");
        let seen = &list(&alice, mine).await[0];
        let made = seen.review.as_ref().unwrap();
        assert_eq!(
            (made.by.as_str(), made.verdict, seen.state),
            ("paul", Verdict::Justified, EmergencyState::Reviewed)
        );

        // Then the pace of one person: a refused body does not count.
        let mut codes = Vec::new();
        for _ in 0..6 {
            codes.push(
                post(&alice, mine, &ask("root", "sauvegarde perdue"))
                    .await
                    .code(),
            );
        }
        assert!(codes.contains(&"AUTH-E002".to_owned()), "{codes:?}");
        f.end().await;
    });
}

/// The review of the rights through the portal (ADR-0040, section 10).
#[test]
fn rights_are_reviewed_through_the_portal() {
    block_on(async {
        let Some(f) = fixture("web_pg_review").await else {
            return;
        };
        inventory::grant_role(&f.pool, "paul", Role::Policy, Separation::Strict)
            .await
            .unwrap();
        let (alice, _) = f.login("alice", "127.0.0.1").await;
        let (root, _) = f.login("root", "127.0.0.1").await;
        let (paul, _) = f.login("paul", "127.0.0.1").await;
        let post = async |cookie: &str, path: &str, body: &str| {
            f.connect("127.0.0.1")
                .await
                .send(request("POST", path, Some(cookie), body))
                .await
        };
        let get = async |cookie: &str, path: &str| {
            f.connect("127.0.0.1")
                .await
                .send(bare("GET", path, Some(cookie)))
                .await
        };
        // The history answers for the start of a second.
        tokio::time::sleep(Duration::from_millis(1_100)).await;

        // The administrator opens, the role policy decides: neither has the
        // routes of the other, and a user has none.
        let (all, mine) = ("/api/v1/admin/reviews", "/api/v1/reviews");
        let suspended = "/api/v1/admin/suspended-rights";
        let new = r#"{"duration_days":14}"#;
        for (cookie, path) in [
            (&alice, all),
            (&alice, mine),
            (&alice, suspended),
            (&paul, all),
            (&paul, suspended),
            (&root, mine),
        ] {
            assert_eq!(get(cookie, path).await.code(), "WEB-E004", "{path}");
        }
        assert_eq!(post(&paul, all, new).await.code(), "WEB-E004");
        let reply = post(&root, all, r#"{"duration_days":14,"account_group":"none"}"#).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (StatusCode::NOT_FOUND, "RVW-E013")
        );
        let reply = post(&root, all, new).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let id = Created::parse(&reply.body).unwrap().id;
        assert_eq!(post(&root, all, new).await.code(), "RVW-E010");

        let list = serde_json::from_slice::<ReviewList>(&get(&paul, mine).await.body).unwrap();
        assert_eq!((list.reviews.len(), list.reviews[0].undecided), (1, 1));
        let rights = format!("{mine}/{id}/rights");
        let page =
            serde_json::from_slice::<ReviewedRights>(&get(&paul, &rights).await.body).unwrap();
        let right = &page.rights[0];
        assert_eq!(
            (right.user.as_str(), right.target.as_str()),
            ("alice", "root@srv-lab01")
        );
        let named = format!(
            r#"{{"user_id":"{}","right":"{}"}}"#,
            right.user_id, right.right
        );
        let decision = format!(r#"{{"rights":[{named}]}}"#);
        assert_eq!(get(&paul, &format!("{rights}?after=x")).await.status, 400);

        // Confirming takes a recent authentication; withdrawing does not.
        sqlx::query("UPDATE web_session SET authenticated_at = authenticated_at - 600")
            .execute(&f.pool)
            .await
            .unwrap();
        let confirm = format!("{mine}/{id}/confirm");
        assert_eq!(post(&paul, &confirm, &decision).await.code(), "WEB-E007");
        let withdraw = format!("{mine}/{id}/withdraw");
        let reply = post(&paul, &withdraw, &decision).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        assert_eq!(post(&paul, &withdraw, &decision).await.code(), "RVW-E008");

        // Refused from now on, then given back by the administrator.
        f.policies.reload(&f.pool, now()).await.unwrap();
        assert_eq!(ask_access(&f, &alice, "root").await.code(), "ACC-E006");
        let listed =
            serde_json::from_slice::<SuspendedRights>(&get(&root, suspended).await.body).unwrap();
        assert_eq!((listed.suspended_total, listed.dormant_total), (1, 0));
        assert_eq!(listed.suspended[0].review.as_deref(), Some(id.as_str()));
        let restore = format!("{suspended}/restore");
        assert_eq!(post(&root, &restore, &named).await.code(), "WEB-E007");
        let extend = format!("{all}/{id}/extend");
        assert_eq!(
            post(&root, &extend, r#"{"days":3}"#).await.code(),
            "WEB-E007"
        );
        sqlx::query("UPDATE web_session SET authenticated_at = authenticated_at + 600")
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(
            post(&root, &restore, &named).await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(post(&root, &restore, &named).await.code(), "RVW-E002");
        f.policies.reload(&f.pool, now()).await.unwrap();
        assert_eq!(ask_access(&f, &alice, "root").await.status, StatusCode::OK);

        assert_eq!(
            post(&root, &extend, r#"{"days":3}"#).await.status,
            StatusCode::NO_CONTENT
        );
        let cancel = format!("{all}/{id}/cancel");
        assert_eq!(
            post(&root, &cancel, "{}").await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(post(&root, &cancel, "{}").await.code(), "RVW-E007");
        assert_eq!(get(&paul, &rights).await.code(), "RVW-E001");
        let restored = last_record(&f.pool, "right.restored").await;
        assert!(restored.actor.starts_with("user:"), "{}", restored.actor);
        f.end().await;
    });
}

/// The TOTP secret of an invitation, as an application reads it.
fn secret_of(view: &InvitationView) -> TotpSecret {
    // SECRET-EXPOSURE: the test plays the authenticator application.
    #[expect(clippy::disallowed_methods)]
    let text = view.totp_secret.expose_secret();
    let mut bits = 0_u32;
    let mut held = 0;
    let mut bytes = Vec::new();
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            _ => c - b'2' + 26,
        };
        bits = (bits << 5) | u32::from(value);
        held += 5;
        if held >= 8 {
            held -= 8;
            bytes.push(u8::try_from((bits >> held) & 0xff).unwrap());
        }
    }
    TotpSecret::from_bytes(TotpAlgorithm::Sha1, SecretBytes::from(bytes)).unwrap()
}

fn code_of(secret: &TotpSecret) -> String {
    // SECRET-EXPOSURE: test builds the request body.
    #[expect(clippy::disallowed_methods)]
    let code = secret.code(step_at(now())).expose_secret().to_owned();
    code
}

/// The token of the link of a reply, and the person.
fn link_of(reply: &web_stub::Reply) -> (String, String) {
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
    let link: InvitationLink = serde_json::from_slice(&reply.body).unwrap();
    // SECRET-EXPOSURE: test follows the link.
    #[expect(clippy::disallowed_methods)]
    let text = link.link.expose_secret();
    let token = text
        .strip_prefix(&format!("{ORIGIN}/#invitation/"))
        .unwrap();
    assert!(link.expires_at > now() + 2 * 86_400);
    (link.id, token.to_owned())
}

/// ADR-0052: a person is invited, chooses their factors by the link, once,
/// is disabled and enabled again; what is advised against is told, then
/// done and recorded.
#[test]
fn people_are_administered_from_the_portal() {
    block_on(async {
        let Some(f) = fixture("web_pg_people").await else {
            return;
        };
        let post = async |cookie: Option<&str>, path: &str, body: &str| {
            f.connect("127.0.0.1")
                .await
                .send(request("POST", path, cookie, body))
                .await
        };
        let get = async |cookie: &str, path: &str| {
            f.connect("127.0.0.1")
                .await
                .send(bare("GET", path, Some(cookie)))
                .await
        };
        f.policies.reload(&f.pool, now()).await.unwrap();
        let (root, info) = f.login("root", "127.0.0.1").await;
        let (alice, _) = f.login("alice", "127.0.0.1").await;
        let users = "/api/v1/admin/users";
        let groups = "/api/v1/admin/user-groups";
        assert_eq!(get(&alice, users).await.code(), "WEB-E004");
        assert_eq!(post(Some(&alice), users, "{}").await.code(), "WEB-E004");

        // The list counts the destinations, and searches.
        let list = async |query: &str| {
            let reply = get(&root, &format!("{users}{query}")).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            serde_json::from_slice::<PersonList>(&reply.body)
                .unwrap()
                .people
        };
        let everyone = list("").await;
        let names: Vec<_> = everyone.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["alice", "paul", "root"]);
        assert_eq!(everyone[0].destinations, 1);
        assert_eq!(everyone[1].destinations, 0);
        assert!(everyone[0].ready && everyone[0].last_login_at.is_some());
        assert_eq!(list("?state=roles").await[0].roles, [Role::Admin]);
        assert_eq!(list("?q=PAU").await.len(), 1);
        // By pages, with the total of them all, past the last one too.
        let part = async |query: &str| {
            let reply = get(&root, &format!("{users}{query}")).await;
            let list: PersonList = serde_json::from_slice(&reply.body).unwrap();
            let names: Vec<_> = list.people.into_iter().map(|p| p.name).collect();
            (names, list.total, list.truncated)
        };
        assert_eq!(
            part("?limit=2").await,
            (vec!["alice".into(), "paul".into()], 3, true)
        );
        assert_eq!(
            part("?limit=2&offset=2").await,
            (vec!["root".into()], 3, false)
        );
        assert_eq!(part("?limit=2&offset=4").await, (vec![], 3, false));
        assert_eq!(
            get(&root, &format!("{users}?limit=0")).await.code(),
            "WEB-E006"
        );
        // Away for three months: only from accounts old enough.
        assert_eq!(list("?state=inactive").await.len(), 0);
        // The service cannot write the past: the owner of the base does.
        let owner = f.db.owner_pool().await;
        sqlx::query("UPDATE app_user SET created_at = now() - interval '91 days'")
            .execute(&owner)
            .await
            .unwrap();
        owner.close().await;
        let away = list("?state=inactive").await;
        assert_eq!(
            away.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            ["paul"],
            "alice and root logged in"
        );

        // A group, then a person in it, with two roles advised against.
        let reply = post(Some(&root), groups, r#"{"display_name":"Équipe systèmes"}"#).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let group = Created::parse(&reply.body).unwrap().id;
        let again = post(Some(&root), groups, r#"{"display_name":"équipe SYSTÈMES"}"#).await;
        assert_eq!(again.code(), "CORE-E012");
        let new = |advice: &str| {
            format!(
                r#"{{"name":"lea.martin","display_name":"Léa Martin","groups":["{group}"],
                    "administration":[{{"role":"admin"}},{{"role":"audit"}}]{advice}}}"#
            )
        };
        let reply = post(Some(&root), users, &new("")).await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (StatusCode::CONFLICT, "POL-E006")
        );
        assert_eq!(list("?q=lea").await.len(), 0, "nothing is left behind");
        let reply = post(Some(&root), users, &new(r#","despite_advice":true"#)).await;
        let (lea, first) = link_of(&reply);
        let duplicate = post(Some(&root), users, &new(r#","despite_advice":true"#)).await;
        assert_eq!(duplicate.code(), "CORE-E012");
        let granted = last_record(&f.pool, "user.role_granted").await;
        assert_eq!(
            granted.field("advice"),
            Some(&Value::Text("POL-E006".into()))
        );
        // Accepted for this account: the core starts in production.
        ostena_core::policy::enforce_role_separation(
            &f.pool,
            Separation::Strict,
            ostena_common::config::Mode::Production,
        )
        .await
        .unwrap();
        let person = &list("?state=invited").await[0];
        assert_eq!(person.groups, ["Équipe systèmes"]);
        assert!(!person.ready && person.invited_until.is_some());

        // A new link replaces the first one; only its digest is stored.
        let page = format!("{users}/{lea}");
        let (_, token) = link_of(&post(Some(&root), &format!("{page}/invitation"), "").await);
        let open = "/api/v1/invitation";
        let body = |t: &str| format!(r#"{{"token":"{t}"}}"#);
        for old in [first.as_str(), &"A".repeat(43)] {
            assert_eq!(post(None, open, &body(old)).await.code(), "PPL-E001");
        }
        let reply = post(None, open, &body(&token)).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let view: InvitationView = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(view.name, "lea.martin");
        let secret = secret_of(&view);

        // What is wrong is named, and the link still works.
        let accept = "/api/v1/invitation/accept";
        let chosen = |password: &str, code: &str| {
            format!(r#"{{"token":"{token}","password":"{password}","totp":"{code}"}}"#)
        };
        let short = post(None, accept, &chosen("trop court", "123456")).await;
        assert_eq!(short.code(), "PPL-E003");
        let good = code_of(&secret);
        let wrong = if good == "000000" { "000001" } else { "000000" };
        let reply = post(None, accept, &chosen(PASSWORD, wrong)).await;
        assert_eq!(reply.code(), "PPL-E002");
        assert_eq!(audit_count(&f.pool, "user.invitation_used").await, 0);

        // Accepted: logged in at once, and the link is spent.
        let reply = post(None, accept, &chosen(PASSWORD, &code_of(&secret))).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let own = reply.cookie().unwrap();
        let session = SessionInfo::parse(&reply.body).unwrap();
        assert_eq!(session.username, "lea.martin");
        assert_eq!(post(None, open, &body(&token)).await.code(), "PPL-E001");
        let person = &list("?q=lea").await[0];
        assert!(person.ready && person.invited_until.is_none());
        let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM user_invitation")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(stored, 0);

        // A new link leaves the factors alone until it is used.
        link_of(&post(Some(&root), &format!("{page}/invitation"), "").await);
        assert_eq!(f.get(&own, "127.0.0.1").await.status, StatusCode::OK);

        // Disabled with a reason: out at once, the audit has no text.
        let reply = post(
            Some(&root),
            &format!("{page}/disable"),
            r#"{"reason":"Fin de mission"}"#,
        )
        .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        assert_eq!(
            f.get(&own, "127.0.0.1").await.status,
            StatusCode::UNAUTHORIZED
        );
        let detail = async || {
            let reply = get(&root, &page).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            serde_json::from_slice::<PersonDetail>(&reply.body).unwrap()
        };
        let disabled = detail().await;
        assert_eq!(disabled.person.state, PersonState::Disabled);
        assert_eq!(disabled.disabled_reason.as_deref(), Some("Fin de mission"));
        assert_eq!(disabled.person.roles, [Role::Admin, Role::Audit]);
        let record = last_record(&f.pool, "user.disabled").await;
        assert_eq!(record.field("reason"), None);
        assert_eq!(record.field("length"), Some(&Value::U64(14)));
        let renewed = post(Some(&root), &format!("{page}/invitation"), "").await;
        assert_eq!(renewed.code(), "PPL-E006");

        // Enabled again: the same roles and groups, and a new link.
        link_of(&post(Some(&root), &format!("{page}/enable"), "").await);
        let back = detail().await;
        assert_eq!(back.person.state, PersonState::Active);
        assert_eq!(back.disabled_reason, None);
        assert_eq!(back.groups[0].display_name, "Équipe systèmes");
        assert_eq!(back.sign_in.password_set_at, None);
        assert_eq!(audit_count(&f.pool, "user.enabled").await, 1);

        // Out of the group; then roots leaves alone: advised against, done.
        let members = format!("{groups}/{group}/members");
        let member = format!(r#"{{"user":"{lea}"}}"#);
        let reply = post(Some(&root), &format!("{members}/remove"), &member).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        let reply = get(&root, &format!("{groups}/{group}")).await;
        let left = serde_json::from_slice::<UserGroupDetail>(&reply.body).unwrap();
        assert!(left.members.is_empty() && left.group.local);
        assert_eq!(
            post(Some(&root), &members, &member).await.status,
            StatusCode::NO_CONTENT
        );
        sqlx::query("UPDATE user_group SET created_by = NULL")
            .execute(&f.pool)
            .await
            .unwrap_err();
        let left = r#"{"administration":[{"role":"audit"}]}"#;
        let roles = format!("{page}/administration");
        let reply = post(Some(&root), &roles, left).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        let own_page = format!("{users}/{}", info.user);
        let reply = get(&root, &own_page).await;
        let me = serde_json::from_slice::<PersonDetail>(&reply.body).unwrap();
        assert!(me.own && me.last_admin);
        let roles = format!("{own_page}/administration");
        assert_eq!(
            post(Some(&root), &roles, r#"{"administration":[]}"#)
                .await
                .code(),
            "ADV-E001"
        );
        let despite = r#"{"administration":[],"despite_advice":true}"#;
        assert_eq!(
            post(Some(&root), &roles, despite).await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(get(&root, users).await.code(), "WEB-E004");
        let record = last_record(&f.pool, "user.role_revoked").await;
        assert_eq!(
            record.field("advice"),
            Some(&Value::Text("ADV-E001".into()))
        );
        f.end().await;
    });
}

/// ADR-0057: a role in part, limited to a group, until an instant: what it
/// opens, what stays shut, and what it can never lead to.
#[test]
fn administration_is_given_in_part() {
    block_on(async {
        let Some(f) = fixture("web_pg_administration").await else {
            return;
        };
        let post = async |cookie: &str, path: &str, body: &str| {
            f.connect("127.0.0.1")
                .await
                .send(request("POST", path, Some(cookie), body))
                .await
        };
        let get = async |cookie: &str, path: &str| {
            f.connect("127.0.0.1")
                .await
                .send(bare("GET", path, Some(cookie)))
                .await
        };
        f.policies.reload(&f.pool, now()).await.unwrap();
        let (root, root_info) = f.login("root", "127.0.0.1").await;
        let (alice, alice_info) = f.login("alice", "127.0.0.1").await;
        let (_, paul_info) = f.login("paul", "127.0.0.1").await;
        let users = "/api/v1/admin/users";
        let groups = "/api/v1/admin/user-groups";
        let rights = "/api/v1/admin/rights";
        let reply = post(&root, groups, r#"{"display_name":"Agence Lyon"}"#).await;
        let lyon = Created::parse(&reply.body).unwrap().id;
        let member = format!(r#"{{"user":"{}"}}"#, paul_info.user);
        post(&root, &format!("{groups}/{lyon}/members"), &member).await;
        inventory::create_account_group(&f.pool, "web")
            .await
            .unwrap();
        inventory::add_account_group_member(&f.pool, "web", "srv-lab01", "backup")
            .await
            .unwrap();
        let web: String = sqlx::query_scalar("SELECT id::text FROM account_group")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        let page = |id: &str, action: &str| format!("{users}/{id}{action}");
        let give = async |grants: &str| {
            let body = format!(r#"{{"administration":[{grants}]}}"#);
            post(&root, &page(&alice_info.user, "/administration"), &body).await
        };

        // Support for the people of Lyon, for a day.
        let until = now() + 86_400;
        let reply = give(&format!(
            r#"{{"role":"admin","permissions":["people.invite","people.unlock"],
                 "scope":"{lyon}","valid_until":{until}}}"#
        ))
        .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        let record = last_record(&f.pool, "user.role_granted").await;
        assert_eq!(
            record.field("permissions"),
            Some(&Value::Text(
                "people.view,people.invite,people.unlock".into()
            ))
        );
        assert_eq!(record.field("valid_until"), Some(&Value::U64(until)));
        assert_eq!(
            record.field("user_group"),
            Some(&Value::Text("agence-lyon".into()))
        );
        // Said again: nothing changes, nothing is written.
        let written = audit_count(&f.pool, "user.role_granted").await;
        give(&format!(
            r#"{{"role":"admin","permissions":["people.unlock","people.invite"],
                 "scope":"{lyon}","valid_until":{until}}}"#
        ))
        .await;
        assert_eq!(audit_count(&f.pool, "user.role_granted").await, written);
        let reply = f.get(&alice, "127.0.0.1").await;
        let session = SessionInfo::parse(&reply.body).unwrap();
        assert_eq!(session.scopes, ["Agence Lyon"]);
        assert_eq!(session.permissions.len(), 3);
        assert_eq!(session.limited, session.permissions);
        let choices = "/api/v1/admin/scopes";
        assert_eq!(get(&alice, choices).await.code(), "WEB-E004");
        let reply = get(&root, choices).await;
        let choices: ScopeChoices = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(choices.people[0].id, lyon);
        assert_eq!(choices.machines[0].name, "web");

        // They see the people of the group alone, and what goes with it.
        let seen = get(&alice, users).await;
        let seen: PersonList = serde_json::from_slice(&seen.body).unwrap();
        assert_eq!((seen.total, seen.people[0].name.as_str()), (1, "paul"));
        let theirs = get(&alice, &page(&paul_info.user, "")).await;
        assert_eq!(theirs.status, StatusCode::OK);
        let hidden = get(&alice, &page(&root_info.user, "")).await;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND);
        for shut in [
            groups,
            "/api/v1/login-sessions",
            "/api/v1/admin/destinations",
            rights,
            "/api/v1/audit/access-sessions",
            "/api/v1/supervision/sessions",
        ] {
            assert_eq!(get(&alice, shut).await.code(), "WEB-E004", "{shut}");
        }
        for (path, body) in [
            (page(&paul_info.user, "/disable"), "{}"),
            (
                page(&alice_info.user, "/administration"),
                r#"{"administration":[{"role":"admin"}]}"#,
            ),
        ] {
            assert_eq!(post(&alice, &path, body).await.code(), "WEB-E004");
        }
        // Whoever they invite joins the group, with nothing to administer.
        let new = |more: &str| format!(r#"{{"name":"lea","display_name":"Léa"{more}}}"#);
        let elsewhere = r#","groups":["3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c"]"#;
        for more in [r#","administration":[{"role":"audit"}]"#, elsewhere] {
            assert_eq!(post(&alice, users, &new(more)).await.code(), "WEB-E004");
        }
        let (lea, _) = link_of(&post(&alice, users, &new("")).await);
        let reply = get(&alice, &page(&lea, "")).await;
        let detail: PersonDetail = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(detail.person.groups, ["Agence Lyon"]);

        // The account of someone who administers is out of their reach: a
        // new link would give it to them.
        link_of(&post(&alice, &page(&paul_info.user, "/invitation"), "").await);
        let body = r#"{"administration":[{"role":"policy","permissions":["accesses.view"]}]}"#;
        let target = page(&paul_info.user, "/administration");
        assert_eq!(
            post(&root, &target, body).await.status,
            StatusCode::NO_CONTENT
        );
        let refused = post(&alice, &page(&paul_info.user, "/invitation"), "").await;
        assert_eq!(
            (refused.status, refused.code().as_str()),
            (StatusCode::FORBIDDEN, "PPL-E007")
        );

        // The accesses of one group of machines.
        let reply = give(&format!(
            r#"{{"role":"policy","permissions":["accesses.give","accesses.withdraw",
                 "requests.answer"],"scope":"{web}"}}"#
        ))
        .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        assert_eq!(get(&alice, users).await.code(), "WEB-E004", "replaced");
        let list = async || {
            let reply = get(&alice, rights).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            serde_json::from_slice::<RightList>(&reply.body)
                .unwrap()
                .rights
        };
        assert!(list().await.is_empty(), "the right on root is elsewhere");
        let reply = get(&alice, &format!("{rights}/choices")).await;
        let choices: RightChoices = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(choices.account_groups.len(), 1);
        let accounts: Vec<_> = choices.accounts.iter().map(|a| &a.account).collect();
        assert_eq!(accounts, ["backup"]);
        let account = |name: &'static str| {
            let pool = &f.pool;
            async move {
                sqlx::query_scalar::<_, String>(
                    "SELECT id::text FROM target_account WHERE name = $1",
                )
                .bind(name)
                .fetch_one(pool)
                .await
                .unwrap()
            }
        };
        let on = |target: &str, more: &str| {
            format!(
                r#"{{"user":"{}",{target},"protocols":["ssh"],"effect":"allow","valid_until":{}{more}}}"#,
                paul_info.user,
                now() + 3600
            )
        };
        let (backup, other) = (account("backup").await, account("root").await);
        let reply = post(&alice, rights, &on(&format!(r#""account":"{other}""#), "")).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        let old: String = sqlx::query_scalar("SELECT id::text FROM access_right")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        let instead = format!(r#","replaces":"{old}""#);
        let body = on(&format!(r#""account":"{backup}""#), &instead);
        assert_eq!(
            post(&alice, rights, &body).await.status,
            StatusCode::NOT_FOUND
        );
        let take = post(&alice, &format!("{rights}/{old}/revoke"), "").await;
        assert_eq!(take.status, StatusCode::NOT_FOUND);
        for target in [
            format!(r#""account":"{backup}""#),
            format!(r#""account_group":"{web}""#),
        ] {
            let reply = post(&alice, rights, &on(&target, "")).await;
            assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        }
        assert_eq!(list().await.len(), 2);
        // The requests on the other machines are unknown to them.
        f.policies.reload(&f.pool, now()).await.unwrap();
        let (paul, _) = f.login("paul", "127.0.0.1").await;
        let ask = r#"{"resource":"srv-lab01","account":"root","protocol":"ssh","duration_secs":3600,"reason":"Remplacer un disque"}"#;
        let asked = post(&paul, "/api/v1/access-requests", ask).await;
        assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.code());
        let asked = Created::parse(&asked.body).unwrap().id;
        let waiting = get(&alice, "/api/v1/approvals").await;
        let waiting = AccessRequestList::parse(&waiting.body);
        assert_eq!(waiting.unwrap().requests, []);
        let approve = format!("/api/v1/approvals/{asked}/approve");
        assert_eq!(
            post(&alice, &approve, "{}").await.status,
            StatusCode::NOT_FOUND
        );
        inventory::add_account_group_member(&f.pool, "web", "srv-lab01", "root")
            .await
            .unwrap();
        let reply = post(&alice, &approve, "{}").await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());

        // Past its end, it opens nothing, then goes with its record.
        let over = give(r#"{"role":"audit","valid_until":1}"#).await;
        assert_eq!(over.code(), "CORE-E012");
        give(&format!(r#"{{"role":"audit","valid_until":{until}}}"#)).await;
        let sessions = "/api/v1/audit/access-sessions";
        assert_eq!(get(&alice, sessions).await.status, StatusCode::OK);
        sqlx::query("UPDATE user_role SET valid_until = 1 WHERE role = 'audit'")
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(get(&alice, sessions).await.code(), "WEB-E004");
        let gone = ostena_core::people::administration::expire(&f.pool, now()).await;
        assert_eq!(gone.unwrap(), 1);
        let record = last_record(&f.pool, "user.role_revoked").await;
        assert_eq!(record.field("valid_until"), Some(&Value::U64(1)));

        // Whoever only gives permissions for a time is not the one left.
        let own = page(&root_info.user, "/administration");
        let short = format!(r#"{{"administration":[{{"role":"admin","valid_until":{until}}}]}}"#);
        assert_eq!(post(&root, &own, &short).await.code(), "ADV-E001");
        f.end().await;
    });
}

/// Every permission of this core is known to its base, and no other.
#[test]
fn the_base_knows_every_permission() {
    use ostena_common::api::administration::Permission;
    block_on(async {
        let Some(f) = fixture("web_pg_permissions").await else {
            return;
        };
        for role in [Role::Policy, Role::Audit, Role::Supervisor] {
            inventory::grant_role(&f.pool, "paul", role, Separation::CumulationAllowed)
                .await
                .unwrap();
        }
        // `root` holds `admin`, `paul` the three others.
        let known: Vec<String> = sqlx::query_scalar(
            "SELECT permission FROM admin_permission ORDER BY permission COLLATE \"C\"",
        )
        .fetch_all(&f.pool)
        .await
        .unwrap();
        let mut all = Permission::ALL.map(Permission::as_str);
        all.sort_unstable();
        assert_eq!(known, all);
        f.end().await;
    });
}

/// Who may go where, from the portal: read, given, changed, taken back,
/// and asked about (ADR-0052, section 5).
#[test]
fn rights_are_administered_from_the_portal() {
    block_on(async {
        let Some(f) = fixture("web_pg_rights").await else {
            return;
        };
        inventory::grant_role(&f.pool, "paul", Role::Policy, Separation::Strict)
            .await
            .unwrap();
        // In three days: closed now. The first day of Unix is a Thursday.
        let days = ["thu", "fri", "sat", "sun", "mon", "tue", "wed"];
        let closed = days[usize::try_from((now() / 86_400 + 3) % 7).unwrap()];
        inventory::create_schedule(
            &f.pool,
            &inventory::NewSchedule {
                name: "nuit",
                time_zone: "Europe/Paris",
                target_zone: false,
                slots: vec![parse_slot(&format!("{closed}/00:00-00:01")).unwrap()],
            },
        )
        .await
        .unwrap();
        f.policies.reload(&f.pool, now()).await.unwrap();
        let (root, _) = f.login("root", "127.0.0.1").await;
        let (paul, _) = f.login("paul", "127.0.0.1").await;
        let post = async |cookie: &str, path: &str, body: &str| {
            f.connect("127.0.0.1")
                .await
                .send(request("POST", path, Some(cookie), body))
                .await
        };
        let get = async |cookie: &str, path: &str| {
            f.connect("127.0.0.1")
                .await
                .send(bare("GET", path, Some(cookie)))
                .await
        };
        let rights = "/api/v1/admin/rights";
        assert_eq!(get(&root, rights).await.code(), "WEB-E004");
        assert_eq!(post(&root, rights, "{}").await.code(), "WEB-E004");
        let list = async || {
            let reply = get(&paul, rights).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            serde_json::from_slice::<RightList>(&reply.body)
                .unwrap()
                .rights
        };
        // The right of ADR-0014 is listed with the rules.
        let old = list().await.remove(0);
        assert_eq!(
            (old.subject.name.as_str(), old.target.account.as_deref()),
            ("alice", Some("root"))
        );

        let reply = get(&paul, &format!("{rights}/choices")).await;
        let choices = serde_json::from_slice::<RightChoices>(&reply.body).unwrap();
        assert_eq!(choices.people.len(), 3);
        assert_eq!(choices.schedules, ["nuit"]);
        let account = |name: &str| {
            choices
                .accounts
                .iter()
                .find(|a| a.account == name)
                .unwrap()
                .clone()
        };
        let person = |name: &str| {
            let found = choices.people.iter().find(|p| p.name == name);
            found.unwrap().id.clone()
        };
        assert!(account("root").privileged && !account("backup").privileged);
        assert_eq!(account("root").protocols, [WebProtocol::Ssh]);

        // Asked about: the reason of each answer.
        let ask = async |user: &str| {
            f.policies.reload(&f.pool, now()).await.unwrap();
            let body = format!(r#"{{"user":"{user}","resource":"srv-lab01"}}"#);
            let reply = post(&paul, &format!("{rights}/check"), &body).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            serde_json::from_slice::<AccessAnswer>(&reply.body).unwrap()
        };
        let verdicts = |answer: &AccessAnswer| -> Vec<_> {
            answer.accesses.iter().map(|a| a.verdict).collect()
        };
        let (alice, paul_id) = (person("alice"), person("paul"));
        let answer = ask(&alice).await;
        assert!(answer.active && answer.gateway);
        // `backup`, then `root`.
        assert_eq!(
            verdicts(&answer),
            [AccessVerdict::None, AccessVerdict::Allowed]
        );
        assert_eq!(answer.accesses[1].right.as_ref().unwrap().id, old.id);

        // Changed: `root`, without end nor approval. Advised against, done,
        // and written.
        let give = async |body: String| post(&paul, rights, &body).await;
        let reply = give(format!(
            r#"{{"user":"{alice}","account":"{}","protocols":["ssh"],"effect":"allow","functions":["transfer"],"replaces":"{}"}}"#,
            account("root").id,
            old.id
        ))
        .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let endless = Created::parse(&reply.body).unwrap().id;
        let now_listed = list().await;
        assert_eq!(now_listed.len(), 1);
        assert_eq!(
            (
                now_listed[0].id.as_str(),
                now_listed[0].valid_until,
                now_listed[0].max_session_secs,
                now_listed[0].functions.as_slice()
            ),
            (endless.as_str(), None, Some(3600), &["transfer".into()][..])
        );
        let record = last_record(&f.pool, "access_rule.created").await;
        assert!(record.actor.starts_with("user:"), "{}", record.actor);
        assert_eq!(
            record.field("advice"),
            Some(&Value::Text("ADV-E002,ADV-E003".into()))
        );
        // Its place is taken: not twice.
        let again = give(format!(
            r#"{{"user":"{alice}","account":"{}","protocols":["ssh"],"effect":"allow","replaces":"{}"}}"#,
            account("root").id,
            old.id
        ))
        .await;
        assert_eq!(again.status, StatusCode::NOT_FOUND, "{}", again.code());
        assert_eq!(list().await.len(), 1);

        // On request, and outside its hours.
        for (who, rest, verdict) in [
            (&paul_id, r#","on_request":true"#, AccessVerdict::OnRequest),
            (
                &alice,
                r#","schedule":"nuit""#,
                AccessVerdict::OutsideWindow,
            ),
        ] {
            let until = now() + 86_400;
            let reply = give(format!(
                r#"{{"user":"{who}","account":"{}","protocols":["ssh"],"effect":"allow","valid_until":{until}{rest}}}"#,
                account("backup").id
            ))
            .await;
            assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
            let answer = ask(who).await;
            assert_eq!(answer.accesses[0].verdict, verdict);
            assert!(answer.accesses[0].right.is_some());
        }

        // Forbidden, whatever the rest; taken back, allowed again.
        let reply = give(format!(
            r#"{{"user":"{alice}","account":"{}","protocols":["ssh"],"effect":"deny"}}"#,
            account("root").id
        ))
        .await;
        let refusal = Created::parse(&reply.body).unwrap().id;
        assert_eq!(ask(&alice).await.accesses[1].verdict, AccessVerdict::Denied);
        let revoke = format!("{rights}/{refusal}/revoke");
        assert_eq!(
            post(&paul, &revoke, "{}").await.status,
            StatusCode::NO_CONTENT
        );
        // Twice is once; an unknown one is told.
        assert_eq!(
            post(&paul, &revoke, "{}").await.status,
            StatusCode::NO_CONTENT
        );
        let unknown = revoke.replace(&refusal, "00000000-0000-4000-8000-000000000001");
        assert_eq!(post(&paul, &unknown, "{}").await.code(), "CORE-E009");
        assert_eq!(
            ask(&alice).await.accesses[1].verdict,
            AccessVerdict::Allowed
        );

        // From a network only (ADR-0064): created here, named by a right.
        let networks = "/api/v1/admin/networks";
        assert_eq!(get(&root, networks).await.code(), "WEB-E004");
        for (body, code) in [
            (r#"{"name":"siege","prefixes":["10.2.0.0"]}"#, "WEB-E006"),
            (r#"{"name":"siege","prefixes":["10.2.0.1/16"]}"#, "WEB-E006"),
            (r#"{"name":"nuit"}"#, "WEB-E006"),
        ] {
            assert_eq!(post(&paul, networks, body).await.code(), code, "{body}");
        }
        for (name, prefix) in [("siege", "10.2.0.0/16"), ("ici", "127.0.0.0/8")] {
            let body = format!(r#"{{"name":"{name}","prefixes":["{prefix}"]}}"#);
            let reply = post(&paul, networks, &body).await;
            assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
            assert_eq!(post(&paul, networks, &body).await.code(), "CORE-E012");
        }
        let known = NetworkList::parse(&get(&paul, networks).await.body).unwrap();
        assert_eq!(known.networks[1].prefixes, ["10.2.0.0/16"]);
        let reply = get(&paul, &format!("{rights}/choices")).await;
        let named = serde_json::from_slice::<RightChoices>(&reply.body).unwrap();
        assert_eq!(named.networks, ["ici", "siege"]);
        let until = now() + 86_400;
        let from = async |network: &str, replaced: &str| {
            let reply = give(format!(
                r#"{{"user":"{paul_id}","account":"{}","protocols":["ssh"],"effect":"allow","valid_until":{until},"network":"{network}"{replaced}}}"#,
                account("root").id
            ))
            .await;
            assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
            f.policies.reload(&f.pool, now()).await.unwrap();
            let catalog = Catalog::parse(&get(&paul, "/api/v1/catalog").await.body).unwrap();
            let entry = catalog.items.iter().find(|i| i.account == "root").unwrap();
            let id = Created::parse(&reply.body).unwrap().id;
            (id, entry.accesses[0])
        };
        // Seen, and refused, from here.
        let (bound, seen) = from("siege", "").await;
        assert!(seen.elsewhere && !seen.window_closed);
        assert_eq!(seen.max_session_secs, 0);
        assert_eq!(ask_access(&f, &paul, "root").await.code(), "POL-E008");
        assert!(
            list()
                .await
                .iter()
                .any(|r| r.network.as_deref() == Some("siege"))
        );
        // The question of the administrator is not asked from a place.
        let answer = ask(&paul_id).await;
        assert_eq!(answer.accesses[1].verdict, AccessVerdict::Allowed);
        let right = answer.accesses[1].right.as_ref().unwrap();
        assert_eq!(right.network.as_deref(), Some("siege"));
        let (_, seen) = from("ici", &format!(r#","replaces":"{bound}""#)).await;
        assert!(!seen.elsewhere && seen.max_session_secs > 0);
        assert_eq!(ask_access(&f, &paul, "root").await.status, StatusCode::OK);

        // Bounds, unknown names, and a recent authentication.
        let body = format!(
            r#"{{"user":"{alice}","account":"{}","protocols":["ssh"],"effect":"allow","valid_until":1}}"#,
            account("root").id
        );
        assert_eq!(give(body.clone()).await.code(), "CORE-E012");
        let unknown = body
            .replace(&alice, "00000000-0000-4000-8000-000000000001")
            .replace(r#","valid_until":1"#, "");
        assert_eq!(give(unknown).await.code(), "CORE-E009");
        sqlx::query("UPDATE web_session SET authenticated_at = authenticated_at - 600")
            .execute(&f.pool)
            .await
            .unwrap();
        assert_eq!(give(body).await.code(), "WEB-E007");
        f.end().await;
    });
}

/// The administration of the gateways in the portal (ADR-0053).
#[test]
#[allow(clippy::too_many_lines, reason = "one journey, in order")]
fn gateways_are_administered_from_the_portal() {
    block_on(async {
        let Some(f) = fixture("web_pg_gateways").await else {
            return;
        };
        let (root, _) = f.login("root", "127.0.0.1").await;
        let (alice, _) = f.login("alice", "127.0.0.1").await;
        let post = async |path: &str, body: &str| {
            f.connect("127.0.0.1")
                .await
                .send(request("POST", path, Some(&root), body))
                .await
        };
        let get = async |cookie: &str, path: &str| {
            f.connect("127.0.0.1")
                .await
                .send(bare("GET", path, Some(cookie)))
                .await
        };
        let gateways = "/api/v1/admin/gateways";
        assert_eq!(get(&alice, gateways).await.code(), "WEB-E004");
        let list = async || {
            let reply = get(&root, gateways).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            serde_json::from_slice::<GatewayList>(&reply.body)
                .unwrap()
                .groups
        };
        let setup = get(&root, &format!("{gateways}/setup")).await;
        let setup = serde_json::from_slice::<GatewaySetup>(&setup.body).unwrap();
        assert_eq!((setup.core_port, setup.names.len()), (8443, 1));

        // The group of the test: its machine is linked, then was.
        ostena_core::gateways::connected(&f.pool, AGENT, "0.9\n", "192.0.2.7".parse().unwrap())
            .await
            .unwrap();
        let lab = list().await.remove(0);
        let machine = &lab.machines[0];
        assert_eq!(
            (lab.name.as_str(), lab.destinations, lab.scope_version),
            ("lab", 1, None)
        );
        assert_eq!(
            (machine.version.as_deref(), machine.address.as_deref()),
            (Some("0.9"), Some("192.0.2.7"))
        );
        assert!(machine.link.as_ref().is_some_and(|l| l.rtt_ms == 2));
        f.agents.0.store(false, Ordering::Relaxed);
        let machine = list().await.remove(0).machines.remove(0);
        assert!(machine.link.is_none() && machine.last_seen_at.is_some());

        // Its networks: each field at fault is named, a wide network is
        // done and written, and what was read must still be there.
        let scope = format!("{gateways}/{}/scope", lab.id);
        for (body, field) in [
            (
                r#"{"allow":[{"networks":["10.0.0.1/8"],"ports":["22"]}],"deny":[]}"#,
                "allow",
            ),
            (
                r#"{"allow":[{"networks":["10.0.0.0/8"],"ports":["ssh"]}],"deny":[]}"#,
                "ports",
            ),
            (r#"{"allow":[],"deny":[{"networks":["srv"]}]}"#, "deny"),
            (
                r#"{"from_version":999,"allow":[],"deny":[]}"#,
                "from_version",
            ),
        ] {
            let reply = post(&scope, body).await;
            assert_eq!(reply.code(), "CORE-E012", "{body}");
            let error: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(error["field"], field, "{body}");
        }
        let narrow = r#"{"allow":[{"label":"Serveurs","networks":["10.20.0.0/24"],"ports":["22","8000-8100"]}],"deny":[{"networks":["10.20.0.9"]}]}"#;
        assert_eq!(post(&scope, narrow).await.status, StatusCode::NO_CONTENT);
        let record = last_record(&f.pool, "gateway_group.updated").await;
        assert!(record.actor.starts_with("user:") && record.field("advice").is_none());
        let lab = list().await.remove(0);
        assert_eq!(lab.allow[0].ports, ["22", "8000-8100"]);
        assert_eq!(lab.deny[0].networks, ["10.20.0.9"]);
        // What only the commands set stays.
        sqlx::query(
            "UPDATE gateway_group
             SET policy = jsonb_set(policy::jsonb, '{infrastructure}',
                                    '[{\"role\":\"core\",\"networks\":[\"10.9.0.1\"]}]')::text",
        )
        .execute(&f.pool)
        .await
        .unwrap();
        let wide = format!(
            r#"{{"from_version":{},"allow":[{{"networks":["10.0.0.0/8"],"ports":["22"]}}],"deny":[]}}"#,
            lab.scope_version.unwrap()
        );
        assert_eq!(post(&scope, &wide).await.status, StatusCode::NO_CONTENT);
        assert_eq!(post(&scope, &wide).await.status, StatusCode::CONFLICT);
        let record = last_record(&f.pool, "gateway_group.updated").await;
        assert_eq!(
            record.field("advice"),
            Some(&Value::Text("ADV-E004".into()))
        );
        let kept: bool = sqlx::query_scalar("SELECT policy LIKE '%10.9.0.1%' FROM gateway_group")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert!(kept);

        // Its own machines (ADR-0062): written with the advice, shown, and
        // taken back by a change that does not ask for it.
        let lab = list().await.remove(0);
        assert!(!lab.own_host);
        let own = format!(
            r#"{{"from_version":{},"allow":[{{"networks":["10.0.0.0/8"],"ports":["22"]}}],"deny":[],"own_host":true}}"#,
            lab.scope_version.unwrap()
        );
        assert_eq!(post(&scope, &own).await.status, StatusCode::NO_CONTENT);
        let record = last_record(&f.pool, "gateway_group.updated").await;
        assert_eq!(
            record.field("advice"),
            Some(&Value::Text("ADV-E004,ADV-E005".into()))
        );
        let lab = list().await.remove(0);
        assert!(lab.own_host);
        let back = format!(
            r#"{{"from_version":{},"allow":[],"deny":[]}}"#,
            lab.scope_version.unwrap()
        );
        assert_eq!(post(&scope, &back).await.status, StatusCode::NO_CONTENT);
        assert!(!list().await.remove(0).own_host);

        // A new group, its names, the token of a machine: shown once, only
        // its digest stored.
        let new = r#"{"name":"lyon","ssh_names":["gw.lyon.example"],"allow":[{"networks":["10.30.0.0/24"],"ports":["3389"]}]}"#;
        let reply = post(gateways, new).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let lyon = Created::parse(&reply.body).unwrap().id;
        assert_eq!(post(gateways, new).await.status, StatusCode::CONFLICT);
        let names = format!("{gateways}/{lyon}/names");
        assert_eq!(
            post(&names, r#"{"name":"lab","ssh_names":[]}"#)
                .await
                .status,
            StatusCode::CONFLICT
        );
        assert_eq!(
            post(&names, r#"{"name":"lyon-2","ssh_names":[]}"#)
                .await
                .status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(list().await[1].name, "lyon-2");
        let tokens = format!("{gateways}/{lyon}/tokens");
        let reply = post(&tokens, r#"{"minutes":15}"#).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let secret = serde_json::from_slice::<EnrollmentSecret>(&reply.body).unwrap();
        assert!(secret.token.starts_with("ostena-enroll-v1."));
        assert!(secret.expires_at > now() + 800);
        let issued = last_record(&f.pool, "enroll.token_issued").await;
        assert!(issued.actor.starts_with("user:"));
        let nowhere = format!("{gateways}/{}/tokens", Uuid::from_bytes([9; 16]));
        assert_eq!(
            post(&nowhere, r#"{"minutes":15}"#).await.status,
            StatusCode::NOT_FOUND
        );

        // The machine: a name, then no more link.
        let machine = format!("/api/v1/admin/gateway-machines/{AGENT}");
        assert_eq!(
            post(&format!("{machine}/name"), r#"{"display_name":"Paris 1"}"#)
                .await
                .status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            list().await[0].machines[0].display_name.as_deref(),
            Some("Paris 1")
        );
        assert_eq!(
            post(&format!("{machine}/revoke"), "").await.status,
            StatusCode::NO_CONTENT
        );
        assert_eq!(list().await[0].machines, []);
        let revoked = last_record(&f.pool, "agent.revoked").await;
        assert!(revoked.actor.starts_with("user:"));
        assert_eq!(
            post(&format!("{machine}/name"), "{}").await.status,
            StatusCode::NOT_FOUND
        );
        f.end().await;
    });
}

/// The administration of the destinations in the portal (ADR-0054).
#[test]
#[allow(clippy::too_many_lines, reason = "one journey, in order")]
fn destinations_are_administered_from_the_portal() {
    use ostena_common::api::destinations::{DestinationList, TestReport};
    block_on(async {
        let Some(f) = fixture("web_pg_destinations").await else {
            return;
        };
        let (root, _) = f.login("root", "127.0.0.1").await;
        let (alice, _) = f.login("alice", "127.0.0.1").await;
        let post = async |path: &str, body: &str| {
            f.connect("127.0.0.1")
                .await
                .send(request("POST", path, Some(&root), body))
                .await
        };
        let base = "/api/v1/admin/destinations";
        let read = async |cookie: &str| {
            f.connect("127.0.0.1")
                .await
                .send(bare("GET", base, Some(cookie)))
                .await
        };
        assert_eq!(read(&alice).await.code(), "WEB-E004");
        let find = async |name: &str| {
            serde_json::from_slice::<DestinationList>(&read(&root).await.body)
                .unwrap()
                .destinations
                .into_iter()
                .find(|d| d.name == name)
        };
        let field = |reply: &web_stub::Reply| {
            serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()["field"].clone()
        };
        let key =
            ostena_ssh::keys::public_line(&SigningKey::generate().unwrap().0.verifying_key(), "");

        // Created whole, or not at all, the field at fault named.
        let body = |name: &str, group: &str, account: &str| {
            format!(
                r#"{{"name":"{name}","accounts":["{account}","backup"],"settings":{{"host":"10.20.0.7","port":2222,"group":"{group}","display_name":"Sauvegarde","ssh_host_key":"{key}","rdp":{{"port":3389,"target_name":"bak.example","mode":"restricted_admin"}},"remote_app":{{"program":"||calc"}},"time_zone":"Europe/Paris"}}}}"#
            )
        };
        let nowhere = post(base, &body("bak01", "nowhere", "admin")).await;
        assert_eq!(
            (nowhere.code(), field(&nowhere)),
            ("CORE-E012".into(), "group".into())
        );
        let zone = body("bak01", "lab", "admin").replace("Europe/Paris", "Europe/Nowhere");
        assert_eq!(field(&post(base, &zone).await), "time_zone");
        assert!(find("bak01").await.is_none());
        let reply = post(base, &body("bak01", "lab", "admin")).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let id = Created::parse(&reply.body).unwrap().id;
        assert_eq!(
            field(&post(base, &body("bak01", "lab", "admin")).await),
            "name"
        );
        let made = find("bak01").await.unwrap();
        assert_eq!((made.id.as_str(), made.accounts.len()), (id.as_str(), 2));
        assert_eq!(made.settings.ssh_host_key.as_deref(), Some(key.as_str()));
        assert_eq!(made.settings.display_name.as_deref(), Some("Sauvegarde"));
        let created = last_record(&f.pool, "resource.created").await;
        assert!(created.actor.starts_with("user:"));

        // Changed whole: what goes with RDP goes with it.
        let one = format!("{base}/{id}");
        let mut settings = made.settings.clone();
        settings.host = "10.20.0.8".into();
        settings.rdp = None;
        let text = serde_json::to_string(&settings).unwrap();
        assert_eq!(field(&post(&one, &text).await), "remote_app");
        settings.remote_app = None;
        let text = serde_json::to_string(&settings).unwrap();
        for _ in 0..2 {
            let reply = post(&one, &text).await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        }
        assert_eq!(find("bak01").await.unwrap().settings, settings);
        let changed = last_record(&f.pool, "resource.changed").await;
        assert_eq!(
            changed.field("changed_settings"),
            Some(&Value::Text("host rdp remote_app".into()))
        );
        let written: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_record WHERE event = 'resource.changed'",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(written, 1, "the second change changes nothing");
        settings.ssh_host_key = None;
        let text = serde_json::to_string(&settings).unwrap();
        assert_eq!(field(&post(&one, &text).await), "ssh_host_key");

        // Its accounts, then itself: disabled, enabled again.
        let state = format!("{one}/accounts/state");
        for (body, status) in [
            (
                r#"{"account":"backup","enabled":false}"#,
                StatusCode::NO_CONTENT,
            ),
            (
                r#"{"account":"nobody","enabled":false}"#,
                StatusCode::NOT_FOUND,
            ),
        ] {
            assert_eq!(post(&state, body).await.status, status, "{body}");
        }
        let now = find("bak01").await.unwrap();
        assert!(
            now.accounts
                .iter()
                .any(|a| a.name == "backup" && a.disabled)
        );
        last_record(&f.pool, "target_account.disabled").await;
        for (verb, disabled) in [("disable", true), ("enable", false)] {
            let reply = post(&format!("{one}/{verb}"), "").await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
            let now = find("bak01").await.unwrap();
            assert_eq!(now.disabled_at.is_some(), disabled);
            last_record(&f.pool, &format!("resource.{verb}d")).await;
        }

        // Deleted: only what never served and that nothing names.
        assert_eq!(
            post(&format!("{one}/delete"), "").await.status,
            StatusCode::NO_CONTENT
        );
        assert!(find("bak01").await.is_none());
        last_record(&f.pool, "resource.deleted").await;
        assert_eq!(
            post(&format!("{one}/delete"), "").await.status,
            StatusCode::NOT_FOUND
        );
        let list = serde_json::from_slice::<DestinationList>(&read(&root).await.body).unwrap();
        let served = &list.destinations[0];
        let reply = post(&format!("{base}/{}/delete", served.id), "").await;
        assert_eq!(
            (reply.status, field(&reply)),
            (StatusCode::CONFLICT, "used".into())
        );
        assert!(find(&served.name).await.is_some());

        // A test without a connected machine says so; it is written.
        f.agents.0.store(false, Ordering::Relaxed);
        let trial = r#"{"group":"lab","protocol":"ssh","host":"10.20.0.8","port":22}"#;
        let reply = post(&format!("{base}/test"), trial).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let report = serde_json::from_slice::<TestReport>(&reply.body).unwrap();
        assert_eq!(report.machines, []);
        last_record(&f.pool, "resource.tested").await;
        for _ in 0..20 {
            post(&format!("{base}/test"), trial).await;
        }
        assert_eq!(
            post(&format!("{base}/test"), trial).await.status,
            StatusCode::TOO_MANY_REQUESTS
        );

        // What changes where people go asks for a recent authentication;
        // closing a door does not.
        sqlx::query("UPDATE web_session SET authenticated_at = authenticated_at - 600")
            .execute(&f.pool)
            .await
            .unwrap();
        let served = format!("{base}/{}", served.id);
        assert_eq!(post(&served, "{}").await.code(), "WEB-E007");
        assert_eq!(
            post(&format!("{served}/disable"), "").await.status,
            StatusCode::NO_CONTENT
        );
        f.end().await;
    });
}

/// How things stand, and who had access to what (ADR-0060).
#[test]
fn the_security_page_counts_and_goes_back_in_time() {
    use ostena_common::api::history::StateAt;
    use ostena_common::api::security::{PastAccess, PastChoices, SecurityState};
    block_on(async {
        let Some(f) = fixture("web_pg_security").await else {
            return;
        };
        assert!(
            inventory::grant_role(&f.pool, "paul", Role::Audit, Separation::Strict)
                .await
                .unwrap()
        );
        let (root, _) = f.login("root", "127.0.0.1").await;
        let (paul, _) = f.login("paul", "127.0.0.1").await;
        let call = async |cookie: &str, verb: &str, path: &str, body: &str| {
            let request = if body.is_empty() {
                bare(verb, path, Some(cookie))
            } else {
                request(verb, path, Some(cookie), body)
            };
            f.connect("127.0.0.1").await.send(request).await
        };
        let state = "/api/v1/security";
        assert_eq!(call(&root, "GET", state, "").await.code(), "WEB-E004");
        let read = async || {
            let reply = call(&paul, "GET", state, "").await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            serde_json::from_slice::<SecurityState>(&reply.body).unwrap()
        };
        let now_is = read().await;
        assert_eq!(
            (now_is.administrators.full, now_is.administrators.total),
            (1, 2)
        );
        assert_eq!((now_is.people.active, now_is.people.inactive), (3, 0));
        // Alice goes to root@srv-lab01, without an approval, and never went.
        let accesses = &now_is.accesses;
        assert_eq!(
            (accesses.total, accesses.unused, accesses.powerful),
            (1, 1, 1)
        );
        assert_eq!(now_is.sessions.ended, 0);
        assert!(!now_is.vault.configured && !now_is.vault.answered);
        assert_eq!(now_is.journal.incidents, 0);
        // The names of the database and those of the advice are the same.
        for name in [
            "root",
            "CORP\\Administrator",
            "sa@corp",
            "lea",
            "rooted",
            "",
        ] {
            let known: bool = sqlx::query_scalar("SELECT privileged_account($1)")
                .bind(name)
                .fetch_one(&f.pool)
                .await
                .unwrap();
            assert_eq!(known, ostena_core::rights::is_privileged(name), "{name}");
        }

        // Who had access to the server, now that the right is there.
        let choices = async |query: &str| {
            let reply = call(&paul, "GET", &format!("{state}/choices?{query}"), "").await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            serde_json::from_slice::<PastChoices>(&reply.body).unwrap()
        };
        let place = choices("of=places&q=LAB01").await.choices.remove(0);
        assert_eq!((place.name.as_str(), place.disabled), ("srv-lab01", false));
        assert!(choices("of=people&limit=2").await.truncated);
        let person = choices("of=people&q=alice").await.choices.remove(0);
        let past = format!("{state}/access-at");
        // A change made in the second of the instant is not in the answer.
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let ask = async |body: String| call(&paul, "POST", &past, &body).await;
        for asked in [
            format!(r#"{{"at":{},"place":"{}"}}"#, now(), place.id),
            format!(r#"{{"at":{},"person":"{}"}}"#, now(), person.id),
        ] {
            let reply = ask(asked).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            let answer: PastAccess = serde_json::from_slice(&reply.body).unwrap();
            assert!(answer.known && !answer.truncated);
            assert_eq!(answer.entries.len(), 1);
            let one = &answer.entries[0];
            assert_eq!((&*one.person, &*one.account), ("alice", "root"));
            assert_eq!(one.protocols, ["ssh"]);
            assert!(one.group.is_none() && one.until.is_some() && !one.emergency);
        }
        let record = last_record(&f.pool, "access_history.read").await;
        assert_eq!(record.outcome, ostena_audit::Outcome::Success);
        assert_eq!(audit_count(&f.pool, "access_history.read").await, 2);
        // Before the history: not known, rather than nobody.
        let long_ago = ask(format!(r#"{{"at":1000,"place":"{}"}}"#, place.id)).await;
        let long_ago: PastAccess = serde_json::from_slice(&long_ago.body).unwrap();
        assert!(!long_ago.known && long_ago.entries.is_empty());
        assert_ne!(long_ago.place, Some(StateAt::Active));
        let later = format!(r#"{{"at":{},"place":"{}"}}"#, now() + 3_600, place.id);
        assert_eq!(ask(later).await.status, StatusCode::BAD_REQUEST);
        let nobody = "00000000-0000-4000-8000-000000000000";
        let nobody = format!(r#"{{"at":{},"person":"{nobody}"}}"#, now());
        assert_eq!(ask(nobody).await.status, StatusCode::NOT_FOUND);
        f.end().await;
    });
}

/// What stayed in the commands of the core is set in the portal (ADR-0068):
/// what the requests require, which sessions are watched, the RDS farms.
#[test]
#[allow(clippy::too_many_lines, reason = "one journey, in order")]
fn the_requirements_and_the_farms_are_set_from_the_portal() {
    use ostena_common::api::destinations::Farm;
    use ostena_common::api::requirements::RequirementList;
    block_on(async {
        let Some(f) = fixture("web_pg_requirements").await else {
            return;
        };
        let (root, _) = f.login("root", "127.0.0.1").await;
        let (alice, _) = f.login("alice", "127.0.0.1").await;
        let post = async |path: &str, body: &str| {
            f.connect("127.0.0.1")
                .await
                .send(request("POST", path, Some(&root), body))
                .await
        };
        let get = async |cookie: &str, path: &str| {
            f.connect("127.0.0.1")
                .await
                .send(bare("GET", path, Some(cookie)))
                .await
        };
        let field = |reply: &web_stub::Reply| {
            serde_json::from_slice::<serde_json::Value>(&reply.body).unwrap()["field"].clone()
        };
        let events = async || -> i64 {
            sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event LIKE '%requirement%'")
                .fetch_one(&f.pool)
                .await
                .unwrap()
        };

        // The requirements.
        let base = "/api/v1/admin/requirements";
        assert_eq!(get(&alice, base).await.code(), "WEB-E004");
        let list = async |query: &str| {
            let reply = get(&root, &format!("{base}{query}")).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            serde_json::from_slice::<RequirementList>(&reply.body).unwrap()
        };
        assert_eq!(list("").await.total, 0);
        let target: String =
            sqlx::query_scalar("SELECT id::text FROM resource WHERE name = 'srv-lab01'")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        let both =
            format!(r#"{{"resource":"{target}","approvals":2,"ticket":true,"supervised":true}}"#);
        for _ in 0..2 {
            let reply = post(base, &both).await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        }
        assert_eq!(events().await, 2, "the second change changes nothing");
        let set = last_record(&f.pool, "approval_requirement.set").await;
        assert!(set.actor.starts_with("user:"));
        assert_eq!(set.field("channel"), Some(&Value::Text("web".into())));
        let ticket = r#"{"approvals":1,"ticket":true,"supervised":false}"#;
        assert_eq!(post(base, ticket).await.status, StatusCode::NO_CONTENT);
        let all = list("").await;
        assert_eq!(all.total, 2);
        assert!(all.requirements[0].resource.is_none() && all.requirements[0].ticket);
        let one = &all.requirements[1];
        assert_eq!(one.resource.as_ref().unwrap().id, target);
        assert_eq!((one.approvals, one.ticket, one.supervised), (2, true, true));
        assert_eq!(list("?q=lab01").await.total, 1);
        assert_eq!(list("?limit=1&offset=1").await.requirements.len(), 1);
        let usual =
            format!(r#"{{"resource":"{target}","approvals":1,"ticket":false,"supervised":false}}"#);
        assert_eq!(post(base, &usual).await.status, StatusCode::NO_CONTENT);
        assert_eq!(list("").await.total, 1);
        let removed = last_record(&f.pool, "supervision_requirement.removed").await;
        assert!(removed.actor.starts_with("user:"));
        let unknown = format!(
            r#"{{"account_group":"{}","approvals":2,"ticket":false,"supervised":false}}"#,
            Uuid::from_bytes([9; 16])
        );
        assert_eq!(post(base, &unknown).await.status, StatusCode::NOT_FOUND);

        // A farm: each host has its certificate when the destination has.
        let pin = "3a".repeat(32);
        let farm = format!(
            r#"{{"name":"farm","accounts":[],"settings":{{"host":"rds.corp.example","port":22,"group":"lab","rdp":{{"port":3389,"target_name":"rds.corp.example","certificate_sha256":"{pin}","mode":"restricted_admin"}}}}}}"#
        );
        let reply = post("/api/v1/admin/destinations", &farm).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let id = Created::parse(&reply.body).unwrap().id;
        let path = format!("/api/v1/admin/destinations/{id}/farm");
        let (hosts, gone) = (format!("{path}/members"), format!("{path}/members/delete"));
        let read = async || serde_json::from_slice::<Farm>(&get(&root, &path).await.body).unwrap();
        assert_eq!(get(&alice, &path).await.code(), "WEB-E004");
        assert_eq!(read().await.members.len(), 0);
        let info = r#"{"load_balance_info":"tsv://bureaux"}"#;
        assert_eq!(field(&post(&path, info).await), "farm.load_balance_info");
        let bare_host = r#"{"name":"rdsh1.corp.example","replace":false}"#;
        assert_eq!(
            field(&post(&hosts, bare_host).await),
            "farm.certificate_sha256"
        );
        let host = |name: &str, replace: bool| {
            format!(r#"{{"name":"{name}","certificate_sha256":"{pin}","replace":{replace}}}"#)
        };
        assert_eq!(
            field(&post(&hosts, &host("10.0.0.4", false)).await),
            "farm.name"
        );
        for name in ["rdsh1.corp.example", "rdsh2.corp.example"] {
            let reply = post(&hosts, &host(name, false)).await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        }
        let twice = post(&hosts, &host("rdsh1.corp.example", false)).await;
        assert_eq!(field(&twice), "farm.name");
        assert_eq!(post(&path, info).await.status, StatusCode::NO_CONTENT);
        let now = read().await;
        assert_eq!(now.members.len(), 2);
        assert_eq!(now.load_balance_info.as_deref(), Some("tsv://bureaux"));
        let set = last_record(&f.pool, "rdp_farm.member_set").await;
        assert!(set.actor.starts_with("user:"));
        for name in ["rdsh1.corp.example", "rdsh2.corp.example"] {
            let reply = post(&gone, &format!(r#"{{"name":"{name}"}}"#)).await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        }
        let now = read().await;
        assert!(now.members.is_empty() && now.load_balance_info.is_none());
        f.end().await;
    });
}

/// The journal, and an account handed to the vault (ADR-0055).
#[test]
#[allow(clippy::too_many_lines, reason = "one journey, in order")]
fn the_journal_is_read_from_the_portal() {
    use ostena_common::api::destinations::{AccountCustody, DestinationList, DestinationsQuery};
    use ostena_common::api::journal::{JournalAnswer, JournalFacet, JournalTopic, MAX_ENTRIES};
    block_on(async {
        let Some(f) = fixture("web_pg_journal").await else {
            return;
        };
        assert!(
            inventory::grant_role(&f.pool, "paul", Role::Audit, Separation::Strict)
                .await
                .unwrap()
        );
        let (root, _) = f.login("root", "127.0.0.1").await;
        let (paul, _) = f.login("paul", "127.0.0.1").await;
        let post = async |cookie: &str, path: &str, body: &str| {
            f.connect("127.0.0.1")
                .await
                .send(request("POST", path, Some(cookie), body))
                .await
        };
        let journal = "/api/v1/audit/journal";
        assert_eq!(post(&root, journal, "{}").await.code(), "WEB-E004");
        let read = async |body: &str| {
            let reply = post(&paul, journal, body).await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            serde_json::from_slice::<JournalAnswer>(&reply.body).unwrap()
        };

        // Root hands an account to the vault: once.
        let list = f
            .connect("127.0.0.1")
            .await
            .send(bare("GET", "/api/v1/admin/destinations", Some(&root)))
            .await;
        let list: DestinationList = serde_json::from_slice(&list.body).unwrap();
        let one = list
            .destinations
            .iter()
            .find(|d| d.name == "srv-lab01")
            .unwrap();
        let custody = format!("/api/v1/admin/destinations/{}/accounts/custody", one.id);
        let vault = r#"{"account":"backup","custody":"vault"}"#;
        for _ in 0..2 {
            let reply = post(&root, &custody, vault).await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        }
        // LAPS keeps the passwords of Windows machines only.
        let laps = r#"{"account":"backup","custody":"laps"}"#;
        let refused = post(&root, &custody, laps).await;
        let refused_body: serde_json::Value = serde_json::from_slice(&refused.body).unwrap();
        assert_eq!(
            (refused.code(), &refused_body["field"]),
            ("CORE-E012".into(), &serde_json::json!("custody"))
        );
        let unknown = r#"{"account":"nobody","custody":"vault"}"#;
        assert_eq!(
            post(&root, &custody, unknown).await.status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(audit_count(&f.pool, "target_account.custody_set").await, 1);
        let kept = ostena_core::destinations::list(&f.pool, &DestinationsQuery::default())
            .await
            .unwrap()
            .0;
        let kept = kept.iter().flat_map(|d| &d.accounts);
        assert!(
            kept.clone()
                .any(|a| a.name == "backup" && a.custody == AccountCustody::Vault)
        );

        // The change comes first, with the names of people and things.
        let changes = read("{}").await;
        let newest = &changes.entries[0];
        assert_eq!(newest.event, "target_account.custody_set");
        assert_eq!(newest.topic, JournalTopic::Destinations);
        assert_eq!(newest.actor.name.as_deref(), Some("root"));
        assert!(newest.actor.id.is_some());
        let said = |name: &str| {
            let field = newest.fields.iter().find(|f| f.name == name).unwrap();
            field.value.clone().unwrap()
        };
        assert_eq!(said("account_id"), "backup@srv-lab01");
        assert_eq!(said("account"), "backup");
        assert_eq!(said("custody"), "vault");
        assert_eq!(newest.target.as_deref(), Some("srv-lab01"));
        // Filtered, and counted: root and paul signed in.
        let logins = r#"{"on":"topic","value":"logins"}"#;
        let logins = read(&format!(r#"{{"filters":[{logins}],"summary":true}}"#)).await;
        assert!(
            (logins.entries.iter()).all(|e| e.topic == JournalTopic::Logins && e.source.is_some())
        );
        let counted = logins.summary.unwrap();
        assert!(counted.complete);
        assert_eq!(counted.total as usize, logins.entries.len());
        let actors = counted.facets.iter().find(|f| f.on == JournalFacet::Actor);
        let actors = &actors.unwrap().values;
        assert!(actors.iter().any(|v| v.label.as_deref() == Some("root")));
        let paul_id = (actors.iter())
            .find(|v| v.label.as_deref() == Some("paul"))
            .map(|v| v.value.clone())
            .unwrap();
        // Without paul: the others only, and paul still there to choose.
        let others = read(&format!(
            r#"{{"filters":[{{"on":"actor","value":"{paul_id}","not":true}}],"summary":true}}"#
        ))
        .await;
        assert!((others.entries.iter()).all(|e| e.actor.name.as_deref() != Some("paul")));
        let counted = others.summary.unwrap();
        let actors = counted.facets.iter().find(|f| f.on == JournalFacet::Actor);
        assert!((actors.unwrap().values.iter()).any(|v| v.value == paul_id));
        // Following: nothing yet, and no trace of it.
        let reads = audit_count(&f.pool, "audit.journal_read").await;
        let tip = last_seq(&f.pool).await;
        let follow = format!(r#"{{"after":{tip}}}"#);
        assert_eq!(read(&follow).await.entries, []);
        assert_eq!(audit_count(&f.pool, "audit.journal_read").await, reads);
        inventory::create_account_group(&f.pool, "followed")
            .await
            .unwrap();
        let fresh = read(&follow).await;
        assert_eq!(fresh.entries.len(), 1);
        assert!(fresh.tip > u64::try_from(tip).unwrap());
        assert_eq!(audit_count(&f.pool, "audit.journal_read").await, reads + 1);

        let logins = read(r#"{"filters":[{"on":"topic","value":"logins"}],"query":"PAUL"}"#).await;
        assert_ne!(logins.entries, []);
        assert!(logins.entries.iter().all(|e| e.event.starts_with("login")));

        // By text, by period.
        let found = read(r#"{"query":"Backup@SRV"}"#).await;
        assert!(found.entries.iter().any(|e| e.seq == newest.seq));
        assert!(found.next.is_none());
        assert_eq!(read(r#"{"query":"nothing says this"}"#).await.entries, []);
        // By the name that people read on their home page, too.
        for (table, name) in [("resource", "srv-lab01"), ("app_user", "paul")] {
            let shown = format!("UPDATE {table} SET display_name = 'Shown Name' WHERE name = $1");
            sqlx::query(sqlx::AssertSqlSafe(shown))
                .bind(name)
                .execute(&f.pool)
                .await
                .unwrap();
        }
        let found = read(r#"{"query":"shown name"}"#).await;
        assert!(found.entries.iter().any(|e| e.seq == newest.seq));
        let logins =
            read(r#"{"filters":[{"on":"topic","value":"logins"}],"query":"shown name"}"#).await;
        assert_ne!(logins.entries, []);
        let ago = now() - 3600;
        assert_eq!(read(&format!(r#"{{"until":{ago}}}"#)).await.entries, []);
        let since = read(&format!(r#"{{"from":{ago}}}"#)).await;
        assert!(since.entries.iter().any(|e| e.seq == newest.seq));

        // Every page once, in order, to the end.
        for n in 0..MAX_ENTRIES + 5 {
            inventory::create_account_group(&f.pool, &format!("group-{n}"))
                .await
                .unwrap();
        }
        let (mut seen, mut asked) = (Vec::new(), "{}".to_owned());
        loop {
            let page = read(&asked).await;
            assert!(page.entries.len() <= MAX_ENTRIES);
            seen.extend(page.entries.iter().map(|e| e.seq));
            let Some(next) = page.next else { break };
            asked = format!(r#"{{"before":{next}}}"#);
        }
        assert!(seen.len() > MAX_ENTRIES + 5);
        assert!(seen.windows(2).all(|w| w[0] > w[1]));

        // Whoever reads is in the journal too, with what they looked for,
        // which names people: by reference in the chain.
        f.flushed().await;
        let reads = read(r#"{"background":true,"query":"nothing says"}"#).await;
        let mine = reads.entries.last().unwrap();
        assert_eq!(mine.event, "audit.journal_read");
        assert_eq!(mine.actor.name.as_deref(), Some("paul"));
        let raw = last_record(&f.pool, "audit.journal_read").await;
        assert!(matches!(raw.field("looked_for"), Some(Value::Bytes(_))));
        f.end().await;
    });
}

/// ADR-0058: the server searches, filters, cuts and gathers the lists.
#[test]
fn long_lists_are_served_by_pages() {
    use serde_json::{Value as Json, json};
    block_on(async {
        let Some(f) = fixture("web_pg_long_lists").await else {
            return;
        };
        inventory::grant_role(&f.pool, "root", Role::Policy, Separation::CumulationAllowed)
            .await
            .unwrap();
        inventory::create_account_group(&f.pool, "reseau")
            .await
            .unwrap();
        inventory::add_account_group_member(&f.pool, "reseau", "srv-lab01", "backup")
            .await
            .unwrap();
        let (root, _) = f.login("root", "127.0.0.1").await;
        let read = async |reply: web_stub::Reply| -> Json {
            assert!(reply.status.is_success(), "{}", reply.code());
            serde_json::from_slice(&reply.body).unwrap()
        };
        let get = async |path: &str| {
            let path = format!("/api/v1/admin/{path}");
            let mut connection = f.connect("127.0.0.1").await;
            connection.send(bare("GET", &path, Some(&root))).await
        };
        let post = async |path: &str, body: Json| {
            let path = format!("/api/v1/admin/{path}");
            let mut connection = f.connect("127.0.0.1").await;
            let body = body.to_string();
            connection
                .send(request("POST", &path, Some(&root), &body))
                .await
        };
        let sizes = |list: &Json, of: &str| {
            let shown = list[of].as_array().unwrap().len();
            (
                shown,
                list["total"].as_u64().unwrap(),
                list["truncated"] == true,
            )
        };

        // The words of a search: any order, neither case nor accents.
        let who = read(get("rights/choices?of=who&q=ALICE").await).await;
        let alice = who["people"][0]["id"].as_str().unwrap().to_owned();
        assert_eq!(who["accounts"], json!([]));
        let places = read(get("rights/choices?of=where&q=lab01%20backup").await).await;
        let backup = places["accounts"][0]["id"].as_str().unwrap().to_owned();
        assert_eq!(places["accounts"].as_array().unwrap().len(), 1);
        let group = read(get("account-groups?q=R%C3%89SEAU").await).await;
        assert_eq!(sizes(&group, "groups"), (1, 1, false));
        let machines = group["groups"][0]["id"].as_str().unwrap().to_owned();
        // `%` and `_` are letters like the others.
        let none = read(get("account-groups?q=%25").await).await;
        assert_eq!(sizes(&none, "groups"), (0, 0, false));

        // Two more accesses, beside the one the fixture gives to alice.
        let team = read(post("user-groups", json!({"display_name": "Équipe réseau"})).await).await;
        let team = team["id"].as_str().unwrap().to_owned();
        let members = format!("user-groups/{team}/members");
        post(&members, json!({"user": alice})).await;
        let soon = now() + 86_400;
        for right in [
            json!({"user": alice, "account": backup, "protocols": ["ssh"], "effect": "allow",
                   "valid_until": soon}),
            json!({"user_group": team, "account_group": machines, "protocols": ["ssh"],
                   "effect": "allow"}),
        ] {
            let reply = post("rights", right).await;
            assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        }
        for (query, sized) in [
            ("", (3, 3, false)),
            ("?limit=2", (2, 3, true)),
            ("?limit=2&offset=2", (1, 3, false)),
            ("?limit=2&offset=8", (0, 3, false)),
            ("?state=soon", (2, 2, false)),
            ("?state=single", (2, 2, false)),
            ("?q=equipe%20reseau", (1, 1, false)),
            (&format!("?from={team}"), (1, 1, false)),
            (&format!("?from={alice}&to={backup}"), (1, 1, false)),
        ] {
            let list = read(get(&format!("rights{query}")).await).await;
            assert_eq!(sizes(&list, "rights"), sized, "{query}");
        }
        assert_eq!(
            get("rights?state=other").await.status,
            StatusCode::BAD_REQUEST
        );
        let between = json!({"from": [team, alice], "to": [backup]});
        let already = read(post("rights/in-place", between).await).await;
        assert_eq!(sizes(&already, "rights"), (1, 1, false));

        // Gathered: whoever holds accesses of their own, then the group.
        let map = read(get("rights/map").await).await;
        assert_eq!(map["total"], 3);
        let row = |side: &str, at: usize| {
            let end = &map[side][at];
            (
                end["kind"].clone(),
                end["count"].clone(),
                end["rights"].clone(),
            )
        };
        assert_eq!(row("from", 0), (json!("people"), json!(1), json!(2)));
        assert_eq!(row("from", 1), (json!("user_group"), json!(1), json!(1)));
        assert_eq!(row("to", 0), (json!("gateway"), json!(2), json!(2)));
        assert_eq!(row("to", 1), (json!("account_group"), json!(1), json!(1)));
        assert_eq!(
            map["links"],
            json!([{"from": 0, "to": 0, "rights": 2}, {"from": 1, "to": 1, "rights": 1}])
        );
        let gateway = map["to"][0]["id"].as_str().unwrap();
        let behind = read(get(&format!("rights?to={gateway}")).await).await;
        assert_eq!(sizes(&behind, "rights"), (2, 2, false));

        // A person, a group, a destination: what they hold, by pages.
        f.policies.reload(&f.pool, now()).await.unwrap();
        let accesses = format!("users/{alice}/accesses");
        let where_to = read(get(&format!("{accesses}?limit=1")).await).await;
        assert_eq!(sizes(&where_to, "accesses"), (1, 2, true));
        let where_to = read(get(&format!("{accesses}?q=backup")).await).await;
        assert_eq!(sizes(&where_to, "accesses"), (1, 1, false));
        let nobody = "users/00000000-0000-4000-8000-000000000001/accesses";
        assert_eq!(get(nobody).await.status, StatusCode::NOT_FOUND);
        let people = read(get(&format!("user-groups/{team}?q=nobody")).await).await;
        assert_eq!(sizes(&people, "members"), (0, 0, false));
        let held = read(get(&format!("account-groups/{machines}")).await).await;
        assert_eq!(held["members"][0]["account"], "backup");
        for (query, found) in [
            ("?q=lab01", 1),
            ("?state=on", 1),
            ("?state=off", 0),
            ("?state=bare", 0),
        ] {
            let list = read(get(&format!("destinations{query}")).await).await;
            assert_eq!(list["total"], found, "{query}");
        }
        let list = read(get("destinations").await).await;
        let id = list["destinations"][0]["id"].as_str().unwrap();
        let page = read(get(&format!("destinations/{id}")).await).await;
        assert_eq!(page["destination"], list["destinations"][0]);
        assert_eq!(page["memberships"][0]["accounts"], json!(["backup"]));
        let names = json!({"names": ["srv-lab01", "srv-new"]});
        let known = read(post("destinations/known", names).await).await;
        assert_eq!(known["names"], json!(["srv-lab01"]));
        f.end().await;
    });
}

/// 5 000 people in 60 groups, 20 000 machines behind 12 groups of gateways,
/// 25 000 accounts in 150 groups, 10 000 accesses: one in ten from group to
/// group, the others from a person to an account.
const MANY: &str = "
    ALTER TABLE user_group_member DISABLE TRIGGER USER;
    ALTER TABLE account_group_member DISABLE TRIGGER USER;
    ALTER TABLE access_rule DISABLE TRIGGER USER;
    INSERT INTO app_user (id, name, display_name)
        SELECT md5('u' || i)::uuid, 'user' || i,
               (ARRAY['Camille','Dominique','Sacha','Alix','Charlie'])[i % 5 + 1]
                   || ' Personne ' || i
        FROM generate_series(1, 5000) i;
    INSERT INTO user_group (id, name, display_name)
        SELECT md5('ug' || i)::uuid, 'team' || i, 'Equipe ' || i FROM generate_series(1, 60) i;
    INSERT INTO user_group_member (group_id, user_id, source)
        SELECT md5('ug' || (i % 60 + 1))::uuid, md5('u' || i)::uuid, 'local'
        FROM generate_series(1, 5000) i;
    INSERT INTO gateway_group (id, name)
        SELECT md5('gw' || i)::uuid, 'site' || i FROM generate_series(1, 12) i;
    INSERT INTO resource (id, name, host, port, gateway_group, ssh_host_p256_public, display_name)
        SELECT md5('r' || i)::uuid, 'srv' || i, '10.' || i / 65536 || '.' || i / 256 % 256 || '.'
               || i % 256, 22, md5('gw' || (i % 12 + 1))::uuid,
               decode('04' || repeat('11', 64), 'hex'), 'Serveur ' || i
        FROM generate_series(1, 20000) i;
    INSERT INTO target_account (id, resource_id, name)
        SELECT md5('a' || i)::uuid, md5('r' || ((i - 1) % 20000 + 1))::uuid,
               CASE WHEN i > 20000 THEN 'root' ELSE 'ops' END
        FROM generate_series(1, 25000) i;
    INSERT INTO account_group (id, name, created_by)
        SELECT md5('ag' || i)::uuid, 'machines' || i, 'test' FROM generate_series(1, 150) i;
    INSERT INTO account_group_member (group_id, account_id, added_by)
        SELECT md5('ag' || (i % 150 + 1))::uuid, md5('a' || i)::uuid, 'test'
        FROM generate_series(1, 25000) i;
    INSERT INTO access_rule (id, user_id, user_group_id, account_id, account_group_id, protocols,
                             effect, max_session_secs, valid_from, valid_until, created_by)
        SELECT md5('ar' || i)::uuid,
               CASE WHEN i % 10 > 0 THEN md5('u' || (i % 5000 + 1))::uuid END,
               CASE WHEN i % 10 = 0 THEN md5('ug' || (i / 10 % 60 + 1))::uuid END,
               CASE WHEN i % 10 > 0 THEN md5('a' || (i * 7 % 25000 + 1))::uuid END,
               CASE WHEN i % 10 = 0 THEN md5('ag' || (i / 10 * 7 % 150 + 1))::uuid END,
               '{ssh}', 'allow', 28800, extract(epoch FROM now())::bigint - 86400,
               extract(epoch FROM now())::bigint + 86400 * (i % 300 + 1), 'test'
        FROM generate_series(1, 10000) i;
    INSERT INTO right_activity (user_id, rule_id, last_used_day)
        SELECT u.user_id, r.id, extract(epoch FROM now())::int / 86400 - r.n % 60
        FROM (SELECT id, user_id, user_group_id, row_number() OVER ()::int AS n FROM access_rule) r
        CROSS JOIN LATERAL (SELECT r.user_id WHERE r.user_id IS NOT NULL
                            UNION ALL
                            SELECT m.user_id FROM user_group_member m
                            WHERE m.group_id = r.user_group_id) u
        WHERE r.n % 4 > 0;
    ALTER TABLE user_group_member ENABLE TRIGGER USER;
    ALTER TABLE account_group_member ENABLE TRIGGER USER;
    ALTER TABLE access_rule ENABLE TRIGGER USER;
    ANALYZE;";

/// What each page of the administration waits for on a large core
/// (ADR-0058): `cargo test -p ostena-core --release --test web_pg --
/// --ignored --nocapture large_core`.
#[test]
#[ignore = "measure, on demand"]
fn the_pages_of_a_large_core() {
    block_on(async {
        let Some(f) = fixture("web_pg_large_core").await else {
            return;
        };
        let owner = f.db.owner_pool().await;
        sqlx::raw_sql(MANY).execute(&owner).await.unwrap();
        owner.close().await;
        for role in [Role::Policy, Role::Audit, Role::Supervisor] {
            inventory::grant_role(&f.pool, "root", role, Separation::CumulationAllowed)
                .await
                .unwrap();
        }
        let started = std::time::Instant::now();
        f.policies.reload(&f.pool, now()).await.unwrap();
        println!("policy loaded in {:?}", started.elapsed());
        let (root, _) = f.login("root", "127.0.0.1").await;
        let (alice, _) = f.login("alice", "127.0.0.1").await;
        for (who, path) in PAGES {
            let cookie = if *who == "root" { &root } else { &alice };
            let mut connection = f.connect("127.0.0.1").await;
            let mut times = Vec::new();
            let mut size = 0;
            for _ in 0..5 {
                let started = std::time::Instant::now();
                let reply = connection.send(bare("GET", path, Some(cookie))).await;
                times.push(started.elapsed());
                assert_eq!(reply.status, StatusCode::OK, "{path}: {}", reply.code());
                size = reply.body.len();
            }
            times.sort();
            println!(
                "{:>7.1} ms (at most {:>7.1})  {:>8} B  {path}",
                times[2].as_secs_f64() * 1e3,
                times[4].as_secs_f64() * 1e3,
                size
            );
        }
        f.end().await;
    });
}

const PAGES: &[(&str, &str)] = &[
    ("root", "/api/v1/admin/users?limit=50"),
    ("root", "/api/v1/admin/users?limit=50&offset=4900"),
    ("root", "/api/v1/admin/users?limit=200"),
    ("root", "/api/v1/admin/users?limit=50&q=personne%2042"),
    ("root", "/api/v1/admin/users?limit=1&state=expired"),
    ("root", "/api/v1/admin/user-groups?limit=50"),
    ("root", "/api/v1/admin/destinations?limit=50"),
    ("root", "/api/v1/admin/destinations?limit=50&offset=19900"),
    (
        "root",
        "/api/v1/admin/destinations?limit=50&q=serveur%201999",
    ),
    ("root", "/api/v1/admin/destinations?limit=1&state=bare"),
    ("root", "/api/v1/admin/account-groups?limit=50"),
    ("root", "/api/v1/admin/rights?limit=50"),
    ("root", "/api/v1/admin/rights?limit=50&offset=9900"),
    ("root", "/api/v1/admin/rights?limit=50&q=equipe%2012"),
    ("root", "/api/v1/admin/rights?limit=50&state=unused"),
    ("root", "/api/v1/admin/rights?limit=1&state=soon"),
    ("root", "/api/v1/admin/rights?limit=50&state=powerful"),
    ("root", "/api/v1/admin/rights/map"),
    ("root", "/api/v1/admin/rights/choices?of=who&limit=50"),
    (
        "root",
        "/api/v1/admin/rights/choices?of=where&limit=50&q=serveur%201234",
    ),
    ("root", "/api/v1/admin/inventory"),
    ("root", "/api/v1/admin/gateways"),
    ("root", "/api/v1/security"),
    (
        "root",
        "/api/v1/security/choices?of=places&limit=40&q=serveur%201234",
    ),
    ("alice", "/api/v1/catalog"),
];
