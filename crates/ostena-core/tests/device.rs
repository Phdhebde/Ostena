//! `ostena login --device` on a real PostgreSQL server (RFC 8628,
//! ADR-0021): a workstation asks for codes, the user confirms in the
//! portal, the next poll opens the login session for the key given at the
//! start, once; denial, expiry, `slow_down`, limits and a user disabled
//! after the approval.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::{TestDb, block_on};
use ostena_common::api::device::{
    DeviceAuthorizeRequest, DeviceAuthorizeResponse, DeviceTokenRequest, user_code_from,
};
use ostena_common::config::CoreLoginConfig;
use ostena_common::secret::SecretBytes;
use ostena_core::api::{ApiCode, Authenticator};
use ostena_core::audit::{self, Recorder};
use ostena_core::authn::PgAuthenticator;
use ostena_core::authn::device::{MAX_PENDING, MAX_PENDING_PER_SOURCE};
use ostena_core::credential::TotpKey;
use ostena_core::inventory;
use ostena_core::ssh_ca::SshAuthorities;
use ostena_crypto::p256::SigningKey;
use ostena_ssh::cert;
use sqlx::PgPool;

const URI: &str = "https://bastion.example/";

fn workstation() -> SocketAddr {
    "192.0.2.20:50000".parse().unwrap()
}

fn portal() -> SocketAddr {
    "198.51.100.4:443".parse().unwrap()
}

fn settings() -> CoreLoginConfig {
    toml::from_str(
        "listen = \"127.0.0.1:0\"\ntotp_key = { credential = \"totp.key\" }\n\
         ssh_hosts = [\"bastion.lab\"]\nsession_max_hours = 2\n",
    )
    .unwrap()
}

fn totp_key() -> Arc<TotpKey> {
    let bytes: [u8; 32] = ostena_crypto::rand::array().unwrap();
    Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes.to_vec()), &[]).unwrap())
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
    ssh: Arc<SshAuthorities>,
    auth: PgAuthenticator,
    alice: ostena_tunnel::Uuid,
}

async fn fixture(test: &str) -> Option<Fixture> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let alice = inventory::add_user(&pool, "alice", "Alice Martin")
        .await
        .unwrap();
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
    let key = totp_key();
    let auth = PgAuthenticator::new(
        pool.clone(),
        recorder.clone(),
        ssh.clone(),
        key,
        &settings(),
    )
    .with_device_flow(URI.into());
    Some(Fixture {
        db,
        pool,
        recorder,
        ssh,
        auth,
        alice,
    })
}

fn request(key: &SigningKey) -> DeviceAuthorizeRequest {
    DeviceAuthorizeRequest {
        protocol: 1,
        p256_public: URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
        ttl_secs: Some(1800),
    }
}

/// The poll request of `response`, as the workstation sends it.
fn token(response: &DeviceAuthorizeResponse) -> DeviceTokenRequest {
    let value = serde_json::to_value(response).unwrap();
    let body = serde_json::json!({ "protocol": 1, "device_code": value["device_code"] });
    DeviceTokenRequest::parse(&serde_json::to_vec(&body).unwrap()).unwrap()
}

impl Fixture {
    async fn start(&self, key: &SigningKey) -> DeviceAuthorizeResponse {
        let response = self
            .auth
            .device_authorize(request(key), workstation())
            .await
            .unwrap();
        // What the workstation checks.
        DeviceAuthorizeResponse::parse(&serde_json::to_vec(&response).unwrap()).unwrap();
        response
    }

    async fn poll(&self, response: &DeviceAuthorizeResponse) -> Result<String, ApiCode> {
        self.auth
            .device_token(token(response), workstation())
            .await
            .map(|r| r.certificate)
            .map_err(|e| e.code)
    }

    /// Lets the next poll in without waiting the interval.
    async fn wait_interval(&self) {
        sqlx::query("UPDATE device_authorization SET next_poll_at = 0")
            .execute(&self.pool)
            .await
            .unwrap();
    }

    async fn end(self) {
        drop(self.auth);
        self.pool.close().await;
        self.db.drop_database().await;
    }
}

fn canonical(response: &DeviceAuthorizeResponse) -> String {
    user_code_from(&response.user_code).unwrap()
}

#[test]
fn an_approved_device_opens_one_session_for_its_key() {
    block_on(async {
        let Some(f) = fixture("an_approved_device_opens_one_session_for_its_key").await else {
            return;
        };
        let key = SigningKey::generate().unwrap().0;
        let response = f.start(&key).await;
        assert_eq!(response.verification_uri, URI);
        assert_eq!((response.expires_in, response.interval), (600, 5));
        assert_eq!(response.user_code.len(), 9);
        // Only the SHA-256 of the device code is kept.
        let stored: Vec<u8> =
            sqlx::query_scalar("SELECT device_code_sha256 FROM device_authorization")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(stored.len(), 32);
        assert_eq!(audit_count(&f.pool, "device.requested").await, 1);

        // Not decided yet, then too early.
        assert_eq!(f.poll(&response).await, Err(ApiCode::DevicePending));
        assert_eq!(f.poll(&response).await, Err(ApiCode::DeviceSlowDown));

        // The portal shows the workstation, as typed by the user.
        let typed = response.user_code.to_lowercase().replace('-', " ");
        let info = f
            .auth
            .device_lookup(&user_code_from(&typed).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(info.user_code, response.user_code);
        assert_eq!(info.client_addr, "192.0.2.20");
        assert_eq!(
            info.key_fingerprint,
            ostena_ssh::keys::fingerprint(&key.verifying_key())
        );
        let decided = f
            .auth
            .device_decide(f.alice, &canonical(&response), true, portal())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decided, info);
        // Decided: neither shown nor decided again.
        assert!(
            f.auth
                .device_lookup(&canonical(&response))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            f.auth
                .device_decide(f.alice, &canonical(&response), false, portal())
                .await
                .unwrap()
                .is_none()
        );

        // The next poll: alice's certificate for the workstation's key.
        f.wait_interval().await;
        let certificate = f.poll(&response).await.unwrap();
        let blob = STANDARD
            .decode(certificate.split(' ').nth(1).unwrap())
            .unwrap();
        let parsed = cert::parse(&blob).unwrap();
        parsed.verify(&[f.ssh.user_ca_public()]).unwrap();
        assert_eq!(parsed.public, key.verifying_key());
        let identity = cert::check_user(&parsed, ostena_grant::unix_now()).unwrap();
        assert_eq!(cert::format_uuid(&identity.subject), f.alice.to_string());
        // The TTL asked at the start (30 minutes).
        let (expires, requested): (i64, i64) = sqlx::query_as(
            "SELECT s.expires_at, d.requested_at FROM login_session s, device_authorization d",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert!((1799..=1801).contains(&(expires - requested)));

        // Once only.
        f.wait_interval().await;
        assert_eq!(f.poll(&response).await, Err(ApiCode::DeviceExpired));
        assert!(f.recorder.flush(Duration::from_secs(5)).await);
        assert_eq!(audit_count(&f.pool, "device.approved").await, 1);
        assert_eq!(audit_count(&f.pool, "login.succeeded").await, 1);
        let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM login_session")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(sessions, 1);
        f.end().await;
    });
}

#[test]
fn denied_expired_and_unknown_codes_open_nothing() {
    block_on(async {
        let Some(f) = fixture("denied_expired_and_unknown_codes_open_nothing").await else {
            return;
        };
        let key = SigningKey::generate().unwrap().0;

        // Denied: told once, then gone.
        let denied = f.start(&key).await;
        f.auth
            .device_decide(f.alice, &canonical(&denied), false, portal())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f.poll(&denied).await, Err(ApiCode::DeviceDenied));
        f.wait_interval().await;
        assert_eq!(f.poll(&denied).await, Err(ApiCode::DeviceExpired));
        assert_eq!(audit_count(&f.pool, "device.denied").await, 1);

        // Expired before the approval: nothing to show or decide.
        let late = f.start(&key).await;
        sqlx::query("UPDATE device_authorization SET requested_at = 1, next_poll_at = 0, expires_at = 2 WHERE state = 'pending'")
            .execute(&f.pool)
            .await
            .unwrap();
        assert!(
            f.auth
                .device_lookup(&canonical(&late))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            f.auth
                .device_decide(f.alice, &canonical(&late), true, portal())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(f.poll(&late).await, Err(ApiCode::DeviceExpired));

        // A device code never issued.
        let body = serde_json::json!({ "protocol": 1, "device_code": "A".repeat(43) });
        let forged = DeviceTokenRequest::parse(&serde_json::to_vec(&body).unwrap()).unwrap();
        assert_eq!(
            f.auth
                .device_token(forged, workstation())
                .await
                .unwrap_err()
                .code,
            ApiCode::DeviceExpired
        );

        // Approved, then the user is disabled before the poll.
        let approved = f.start(&key).await;
        f.auth
            .device_decide(f.alice, &canonical(&approved), true, portal())
            .await
            .unwrap()
            .unwrap();
        inventory::disable_user(&f.pool, "alice").await.unwrap();
        f.wait_interval().await;
        assert_eq!(f.poll(&approved).await, Err(ApiCode::DeviceDenied));
        let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM login_session")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(sessions, 0);

        // A key that is not a point.
        let mut bad = request(&key);
        bad.p256_public = URL_SAFE_NO_PAD.encode([4u8; 65]);
        assert_eq!(
            f.auth
                .device_authorize(bad, workstation())
                .await
                .err()
                .unwrap()
                .code,
            ApiCode::PublicKey
        );
        f.end().await;
    });
}

#[test]
fn pending_codes_are_bounded_and_need_a_portal() {
    block_on(async {
        let Some(f) = fixture("pending_codes_are_bounded_and_need_a_portal").await else {
            return;
        };
        const { assert!(MAX_PENDING > MAX_PENDING_PER_SOURCE) };
        let key = SigningKey::generate().unwrap().0;
        for _ in 0..MAX_PENDING_PER_SOURCE {
            f.start(&key).await;
        }
        let full = f
            .auth
            .device_authorize(request(&key), workstation())
            .await
            .err()
            .unwrap();
        assert_eq!(full.code, ApiCode::RateLimited);
        // Another address still may.
        f.auth
            .device_authorize(request(&key), "192.0.2.21:1".parse().unwrap())
            .await
            .unwrap();
        // Expired codes free their place.
        sqlx::query(
            "UPDATE device_authorization SET requested_at = 1, next_poll_at = 0, expires_at = 2",
        )
        .execute(&f.pool)
        .await
        .unwrap();
        f.start(&key).await;
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM device_authorization")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(left, 1);

        // Without a portal to confirm: unavailable.
        let without = PgAuthenticator::new(
            f.pool.clone(),
            f.recorder.clone(),
            f.ssh.clone(),
            totp_key(),
            &settings(),
        );
        assert_eq!(
            without
                .device_authorize(request(&key), workstation())
                .await
                .err()
                .unwrap()
                .code,
            ApiCode::Unavailable
        );
        drop(without);
        f.end().await;
    });
}
