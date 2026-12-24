//! Export of the data of a person (plan M3, R6; GDPR art. 15), against
//! PostgreSQL (see `common/mod.rs` for the environment): only a user of the
//! audit role gets the document, which holds the account, rights,
//! sessions, recordings with their seal and the events of the person, never
//! a secret; each export is recorded (`user.data_exported`) with the
//! digest of the document.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_common::api::login::{
    LoginRequest, LoginResponse, UserExportRequest, user_export_message,
};
use ostena_common::api::web::Role;
use ostena_common::config::CoreLoginConfig;
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_core::api::{ApiCode, Authenticator};
use ostena_core::audit::{self, Recorder};
use ostena_core::authn::PgAuthenticator;
use ostena_core::credential::{self, TotpKey};
use ostena_core::inventory;
use ostena_core::ssh_ca::SshAuthorities;
use ostena_core::testing::TestDb;
use ostena_core::user_export::{self, Built};
use ostena_crypto::p256::SigningKey;
use ostena_crypto::totp::{TotpAlgorithm, step_at};
use ostena_policy::roles::Separation;

const PASSWORD: &str = "correct horse battery";
const GROUP: &str = "22222222-2222-2222-2222-222222222222";
const AGENT: &str = "33333333-3333-3333-3333-333333333333";
const RESOURCE: &str = "44444444-4444-4444-4444-444444444444";
const ACCOUNT: &str = "55555555-5555-5555-5555-555555555555";
const RIGHT: &str = "66666666-6666-6666-6666-666666666666";
const LOGIN: &str = "77777777-7777-4777-8777-777777777777";
const SESSION: &str = "88888888-8888-4888-8888-888888888888";

fn now() -> u64 {
    ostena_grant::unix_now()
}

fn secret(text: &str) -> SecretString {
    SecretString::from(text.to_owned())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn peer() -> SocketAddr {
    "192.0.2.7:50123".parse().unwrap()
}

fn settings() -> CoreLoginConfig {
    toml::from_str(
        "listen = \"127.0.0.1:0\"\ntotp_key = { credential = \"totp.key\" }\n\
         ssh_hosts = [\"bastion.lab\"]\nmax_failures = 3\nlockout_minutes = 15\n",
    )
    .unwrap()
}

fn request(
    response: &LoginResponse,
    key: &SigningKey,
    name: &str,
    since: Option<u64>,
) -> UserExportRequest {
    let issued_at = now();
    UserExportRequest {
        protocol: 1,
        login_session: response.login_session.clone(),
        certificate: response.certificate.clone(),
        issued_at,
        name: name.into(),
        since,
        signature: URL_SAFE_NO_PAD.encode(
            key.sign(&user_export_message(
                &response.login_session,
                issued_at,
                since,
                name,
            ))
            .unwrap()
            .to_bytes(),
        ),
    }
}

#[test]
fn the_audit_role_exports_the_data_of_a_person() {
    ostena_core::testing::block_on(async {
        let Some(db) = TestDb::create("the_audit_role_exports_the_data_of_a_person").await else {
            return;
        };
        db.migrate().await;
        let pool = db.pool().await;
        audit::ensure_genesis(&pool).await.unwrap();
        let bytes: [u8; 32] = ostena_crypto::rand::array().unwrap();
        let key = Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes.to_vec()), &[]).unwrap());
        // The auditor.
        inventory::add_user(&pool, "alice", "Alice Martin")
            .await
            .unwrap();
        credential::set_password(&pool, "alice", secret(PASSWORD))
            .await
            .unwrap();
        let totp = credential::enroll_totp(&pool, &key, "alice", TotpAlgorithm::Sha1)
            .await
            .unwrap();
        credential::confirm_totp(&pool, &key, "alice", &totp.code(step_at(now())))
            .await
            .unwrap();
        // The person: a password, a right, a session and its encrypted
        // recording.
        let bob = inventory::add_user(&pool, "bob", "Bob Durand")
            .await
            .unwrap();
        credential::set_password(&pool, "bob", secret("bob's password"))
            .await
            .unwrap();
        let t = now();
        let sha256 = [0xabu8; 32];
        db.execute(&format!(
            "INSERT INTO gateway_group (id, name) VALUES ('{GROUP}', 'lab');
             INSERT INTO agent (id, gateway_group) VALUES ('{AGENT}', '{GROUP}');
             INSERT INTO resource (id, name, host, port, gateway_group)
                 VALUES ('{RESOURCE}', 'srv', 'srv.lab', 22, '{GROUP}');
             INSERT INTO target_account (id, resource_id, name)
                 VALUES ('{ACCOUNT}', '{RESOURCE}', 'root');
             INSERT INTO access_right (id, user_id, account_id, protocol, valid_from,
                                       valid_until, max_session_secs, created_by)
                 VALUES ('{RIGHT}', '{bob}', '{ACCOUNT}', 'ssh', {t}, {}, 3600, 'test');
             INSERT INTO login_session (id, user_id, certificate_sha256, started_at, expires_at)
                 VALUES ('{LOGIN}', '{bob}', decode(repeat('11', 32), 'hex'), {t}, {});
             INSERT INTO access_grant (jti, login_session_id, right_id, agent_id,
                     gateway_group, resource_id, account, protocol, max_session_secs,
                     issued_at, expires_at)
                 VALUES (decode(repeat('22', 16), 'hex'), '{LOGIN}', '{RIGHT}', '{AGENT}',
                     '{GROUP}', '{RESOURCE}', 'root', 'ssh', 3600, {t}, {});
             INSERT INTO access_session (id, jti, agent_id, opened_at, closed_at)
                 VALUES ('{SESSION}', decode(repeat('22', 16), 'hex'), '{AGENT}', {t}, {});
             INSERT INTO session_transcript (session_id, agent_id, started_at, state,
                     sealed_at, sha256, size, end_reason, wrapped_key, key_kid)
                 VALUES ('{SESSION}', '{AGENT}', {t}, 'sealed', {}, decode('{}', 'hex'), 42,
                     'closed', decode(repeat('33', 61), 'hex'), '0123456789abcdef');",
            t + 86_400,
            t + 28_800,
            t + 60,
            t + 600,
            t + 600,
            hex(&sha256),
        ))
        .await;
        // A request of bob approved by carol, one of carol denied by bob.
        let carol = inventory::add_user(&pool, "carol", "Carol").await.unwrap();
        db.execute(&format!(
            "INSERT INTO access_request (id, requester_id, account_id, protocol, duration_secs,
                     reason, basis, state, created_at, expires_at, decided_by, decided_at,
                     decision_reason, approvals_required, ticket)
             VALUES ('99999999-0000-4000-8000-000000000001', '{bob}', '{ACCOUNT}', 'ssh', 900,
                     'incident sur le serveur', 'no_rule', 'pending', {t}, {end}, NULL, NULL,
                     NULL, 2, 'INC-42'),
                    ('99999999-0000-4000-8000-000000000002', '{carol}', '{ACCOUNT}', 'ssh', 900,
                     'demande personnelle de carol', 'no_rule', 'denied', {t}, {end}, '{bob}',
                     {t}, 'aucun incident ouvert', 1, NULL);
             INSERT INTO access_request_approval (request_id, requester_id, approver_id,
                                                  approved_at, reason)
             VALUES ('99999999-0000-4000-8000-000000000001', '{bob}', '{carol}', {t},
                     'vu avec l''astreinte');",
            end = t + 3_600,
        ))
        .await;
        // An event of the session, by the agent.
        let mut tx = pool.begin().await.unwrap();
        audit::append(
            &mut tx,
            ostena_audit::Event::new(
                ostena_audit::EventKind::AccessSessionClosed,
                ostena_audit::Outcome::Success,
                ostena_audit::ActorKind::Agent,
                AGENT,
            )
            .uuid(
                ostena_audit::field::ACCESS_SESSION,
                ostena_tunnel::Uuid::parse(SESSION).unwrap().to_bytes(),
            ),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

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
        let auth = PgAuthenticator::new(
            pool.clone(),
            recorder.clone(),
            ssh,
            key.clone(),
            &settings(),
        )
        .with_refusal_floor(Duration::ZERO);
        let session_key = SigningKey::generate().unwrap().0;
        let response = auth
            .login(
                LoginRequest {
                    protocol: 1,
                    username: "alice".into(),
                    password: secret(PASSWORD),
                    totp: totp.code(step_at(now()) + 1),
                    p256_public: URL_SAFE_NO_PAD.encode(session_key.verifying_key().to_bytes()),
                    ttl_secs: None,
                },
                peer(),
            )
            .await
            .unwrap();
        let count = |event: &'static str| {
            let pool = pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_record WHERE event = $1")
                    .bind(event)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };

        // Without the audit role: refused, nothing recorded.
        let refused = auth
            .user_export(request(&response, &session_key, "bob", None), peer())
            .await
            .unwrap_err();
        assert_eq!(refused.code, ApiCode::InvalidCredentials);
        assert_eq!(count("user.data_exported").await, 0);

        assert!(
            inventory::grant_role(&pool, "alice", Role::Audit, Separation::Strict)
                .await
                .unwrap()
        );
        // An unknown person: said to the auditor, nothing recorded.
        let unknown = auth
            .user_export(request(&response, &session_key, "nobody", None), peer())
            .await
            .unwrap_err();
        assert_eq!(unknown.code, ApiCode::UnknownPerson);
        assert_eq!(count("user.data_exported").await, 0);

        let document = auth
            .user_export(request(&response, &session_key, "bob", None), peer())
            .await
            .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&document).unwrap();
        assert_eq!(doc["format"], "ostena-user-export/1");
        assert_eq!(doc["person"]["name"], "bob");
        assert_eq!(doc["person"]["id"], bob.to_string());
        assert_eq!(doc["credentials"]["password"], true);
        assert_eq!(doc["credentials"]["totp"], "none");
        assert_eq!(doc["rights"][0]["id"], RIGHT);
        assert_eq!(doc["rights"][0]["resource"], "srv");
        assert_eq!(doc["login_sessions"][0]["id"], LOGIN);
        assert_eq!(doc["access_sessions"][0]["id"], SESSION);
        assert_eq!(doc["access_sessions"][0]["litigation_hold"], false);
        // The approvals of their request, without who gave them; what they
        // decided for others, without whom.
        let asked = &doc["access_requests"][0];
        assert_eq!(asked["ticket"], "INC-42");
        assert_eq!(asked["approvals_required"], 2);
        assert_eq!(
            asked["approvals"],
            serde_json::json!([{ "approved_at": t, "reason": "vu avec l'astreinte" }])
        );
        assert_eq!(
            doc["request_decisions"],
            serde_json::json!([{
                "access_request": "99999999-0000-4000-8000-000000000002",
                "decision": "denied",
                "decided_at": t,
                "reason": "aucun incident ouvert",
            }])
        );
        let text = String::from_utf8_lossy(&document);
        assert!(!text.contains("carol") && !text.contains(&carol.to_string()));
        let recording = &doc["recordings"][0];
        assert_eq!(recording["access_session"], SESSION);
        assert_eq!(recording["sha256"], hex(&sha256));
        assert_eq!(recording["size"], 42);
        assert_eq!(recording["encrypted"], true);
        assert_eq!(recording["recording_kid"], "0123456789abcdef");
        // Events of the person: their creation, their password, the end
        // of their session; none of alice's login.
        let events: Vec<&str> = doc["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["metadata"]["event_code"].as_str().unwrap())
            .collect();
        assert!(events.contains(&"user.created"), "{events:?}");
        assert!(events.contains(&"user.password_set"), "{events:?}");
        assert!(events.contains(&"access.session_closed"), "{events:?}");
        assert!(!events.contains(&"login.succeeded"), "{events:?}");
        assert_eq!(doc["chain"]["event_count"], events.len());
        assert_eq!(doc["chain"]["first_seq"], 1);
        assert_eq!(doc["chain"]["earlier_records_removed"], false);
        // No secret, no hash, no wrapped key.
        let text = String::from_utf8_lossy(&document);
        assert!(!text.contains("ostena-pbkdf2"));
        assert!(!text.contains(&"33".repeat(61)));

        // Recorded once, with the digest of the document served.
        assert!(recorder.flush(Duration::from_secs(5)).await);
        assert_eq!(count("user.data_exported").await, 1);
        let digest = ostena_crypto::sha256::digest(&document);
        assert!(ostena_core::testing::chain_contains(&pool, &digest).await);

        // A range: only the events recorded from then.
        let later = auth
            .user_export(
                request(&response, &session_key, "bob", Some(now() + 3600)),
                peer(),
            )
            .await
            .unwrap();
        let later: serde_json::Value = serde_json::from_slice(&later).unwrap();
        assert_eq!(later["chain"]["event_count"], 0);
        assert_eq!(later["rights"][0]["id"], RIGHT);

        // A signature over another person: refused.
        let mut forged = request(&response, &session_key, "bob", None);
        forged.name = "alice".into();
        assert!(auth.user_export(forged, peer()).await.is_err());
        assert_eq!(count("user.data_exported").await, 2);

        // Too large for the limit: refused, nothing written.
        assert!(matches!(
            user_export::build(&pool, "bob", None, 512).await.unwrap(),
            Built::TooLarge
        ));

        drop(auth);
        pool.close().await;
        db.drop_database().await;
    });
}
