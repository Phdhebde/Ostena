//! A login name that matches no account (ADR-0016, amendment of
//! 2026-12-07): `login.refused` holds its length, its keyed hash and the
//! key identifier, never the name, and no log line holds it either; the
//! name of a known account stays in clear. The hash is stable, and a user
//! of the audit role gets it from the core (`POST /v1/audit/name-hmac`),
//! recorded; anyone else is refused.
//!
//! Alone in its test binary: the log capture is a thread-scoped
//! subscriber, which misses events when other tests log on other threads.
//! The directory and Kerberos routes are covered in `identity.rs`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ostena_common::api::login::{LoginRequest, LoginResponse, NameHmacRequest, name_hmac_message};
use ostena_common::api::web::{Role, SessionRequest};
use ostena_common::config::CoreLoginConfig;
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_core::api::{ApiCode, Authenticator};
use ostena_core::audit::{self, Recorder};
use ostena_core::authn::PgAuthenticator;
use ostena_core::credential::{self, TotpKey};
use ostena_core::inventory;
use ostena_core::name_mac::NameMac;
use ostena_core::ssh_ca::SshAuthorities;
use ostena_core::testing::{TestDb, chain_contains, name_mac, unknown_refusals};
use ostena_core::web::pg::PgWebBackend;
use ostena_core::web::session::WebBackend;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::totp::{TotpAlgorithm, TotpSecret, step_at};
use ostena_policy::roles::Separation;
use sqlx::PgPool;

const PASSWORD: &str = "correct horse battery";
/// What a user typed in the name field: their password.
const TYPED: &str = "s3cr3t-pa55word";

fn now() -> u64 {
    ostena_grant::unix_now()
}

fn secret(text: &str) -> SecretString {
    SecretString::from(text.to_owned())
}

fn hex_of(bytes: &[u8]) -> String {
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

/// Every field of every log event, as text.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Logs {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Visitor(String);
        impl tracing::field::Visit for Visitor {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                let _ = write!(self.0, " {}={value}", field.name());
            }
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                let _ = write!(self.0, " {}={value:?}", field.name());
            }
        }
        let mut visitor = Visitor(String::new());
        event.record(&mut visitor);
        self.0.lock().unwrap().push(visitor.0);
    }
}

impl Logs {
    fn holding(&self, needle: &str) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(needle))
            .cloned()
            .collect()
    }
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    recorder: Arc<Recorder>,
    ssh: Arc<SshAuthorities>,
    key: Arc<TotpKey>,
    totp: TotpSecret,
}

async fn fixture(test: &str) -> Option<Fixture> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let bytes: [u8; 32] = ostena_crypto::rand::array().unwrap();
    let key = Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes.to_vec()), &[]).unwrap());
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
    Some(Fixture {
        db,
        pool,
        recorder,
        ssh,
        key,
        totp,
    })
}

impl Fixture {
    fn authenticator(&self, mac: Option<NameMac>) -> PgAuthenticator {
        let auth = PgAuthenticator::new(
            self.pool.clone(),
            self.recorder.clone(),
            self.ssh.clone(),
            self.key.clone(),
            &settings(),
        )
        .with_refusal_floor(Duration::ZERO);
        match mac {
            Some(mac) => auth.with_name_mac(Arc::new(mac)),
            None => auth,
        }
    }

    async fn flushed(&self) {
        assert!(self.recorder.flush(Duration::from_secs(5)).await);
    }
}

async fn cli_login(
    auth: &PgAuthenticator,
    name: &str,
    password: &str,
    code: SecretString,
    key: &SigningKey,
) -> Result<LoginResponse, ApiCode> {
    auth.login(
        LoginRequest {
            protocol: 1,
            username: name.into(),
            password: secret(password),
            totp: code,
            p256_public: URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            ttl_secs: None,
        },
        peer(),
    )
    .await
    .map_err(|e| e.code)
}

fn name_request(response: &LoginResponse, key: &SigningKey, name: &str) -> NameHmacRequest {
    let issued_at = now();
    NameHmacRequest {
        protocol: 1,
        login_session: response.login_session.clone(),
        certificate: response.certificate.clone(),
        issued_at,
        name: name.into(),
        signature: URL_SAFE_NO_PAD.encode(
            key.sign(&name_hmac_message(&response.login_session, issued_at, name))
                .unwrap()
                .to_bytes(),
        ),
    }
}

/// One runtime on this thread, under a subscriber that keeps every log.
fn logged<F: Future<Output = ()>>(body: impl FnOnce(Logs) -> F) {
    use tracing_subscriber::layer::SubscriberExt;
    let logs = Logs::default();
    let subscriber = tracing_subscriber::registry().with(logs.clone());
    let _guard = tracing::subscriber::set_default(subscriber);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(body(logs));
}

#[test]
fn an_unknown_name_is_recorded_by_its_keyed_hash_only() {
    logged(|logs| async move {
        let Some(f) = fixture("an_unknown_name_is_recorded_by_its_keyed_hash_only").await else {
            return;
        };
        let mac = name_mac();
        let tag = mac.tag(TYPED).to_vec();
        let kid = mac.kid().to_owned();
        let auth = Arc::new(f.authenticator(Some(name_mac())));
        let key = SigningKey::generate().unwrap().0;

        // `ostena login` (channel cli), twice: the same hash.
        for _ in 0..2 {
            let refused = cli_login(&auth, TYPED, PASSWORD, secret("123456"), &key).await;
            assert_eq!(refused.unwrap_err(), ApiCode::InvalidCredentials);
        }
        // The portal (channel web).
        let backend = PgWebBackend::new(auth.clone());
        let (_, cookie) = ostena_core::web::session::new_cookie().unwrap();
        let refused = backend
            .open(
                SessionRequest {
                    username: TYPED.into(),
                    password: secret(PASSWORD),
                    totp: Some(secret("123456")),
                    webauthn: None,
                },
                cookie,
                peer().ip(),
                3600,
                peer(),
            )
            .await
            .unwrap_err();
        assert_eq!(refused.code, ApiCode::InvalidCredentials);
        // An unknown source (`source/name`) and an unknown suffix too.
        for name in [
            format!("nosource/{TYPED}"),
            format!("{TYPED}@nowhere.example"),
        ] {
            let refused = cli_login(&auth, &name, PASSWORD, secret("123456"), &key).await;
            assert_eq!(refused.unwrap_err(), ApiCode::InvalidCredentials);
        }
        f.flushed().await;

        assert!(!chain_contains(&f.pool, TYPED.as_bytes()).await);
        assert_eq!(logs.holding(TYPED), Vec::<String>::new());
        let refusals = unknown_refusals(&f.pool).await;
        let len = TYPED.len() as u64;
        assert_eq!(refusals.len(), 5);
        for r in &refusals[..3] {
            assert_eq!(r, &(len, Some(tag.clone()), Some(kid.clone()), false));
        }
        for (r, name) in refusals[3..].iter().zip([
            format!("nosource/{TYPED}"),
            format!("{TYPED}@nowhere.example"),
        ]) {
            assert_eq!(r.0, name.len() as u64);
            assert_eq!(r.1.as_deref(), Some(&mac.tag(&name)[..]));
            assert!(!r.3);
        }
        // The log shows the hash, for the correlation.
        let hex = hex_of(&tag);
        assert_eq!(logs.holding(&hex).len(), 3);

        // Without the key, the length alone.
        let bare = f.authenticator(None);
        let refused = cli_login(&bare, TYPED, PASSWORD, secret("123456"), &key).await;
        assert_eq!(refused.unwrap_err(), ApiCode::InvalidCredentials);
        f.flushed().await;
        assert_eq!(
            unknown_refusals(&f.pool).await.last(),
            Some(&(len, None, None, false))
        );
        assert!(!chain_contains(&f.pool, TYPED.as_bytes()).await);
        assert_eq!(logs.holding(TYPED), Vec::<String>::new());

        // A known account: neither the chain nor the log names it (ADR-0036).
        // The log has its UUID, the chain a reference that the core opens.
        let refused = cli_login(&auth, "alice", "wrong password", secret("123456"), &key).await;
        assert_eq!(refused.unwrap_err(), ApiCode::InvalidCredentials);
        assert!(!chain_contains(&f.pool, b"alice").await);
        assert_eq!(logs.holding("alice"), Vec::<String>::new());
        let bodies: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT body FROM audit_record WHERE event = 'login.refused' ORDER BY seq DESC LIMIT 1",
        )
        .fetch_all(&f.pool)
        .await
        .unwrap();
        let read = ostena_core::testing::read_records(&f.pool, &bodies).await;
        assert_eq!(
            read[0].field("name"),
            Some(&ostena_audit::Value::Text("alice".into()))
        );
        assert_ne!(logs.holding(&read[0].actor), Vec::<String>::new());
        assert_eq!(unknown_refusals(&f.pool).await.len(), 6);

        drop(backend);
        drop(auth);
        drop(bare);
        f.pool.close().await;
        f.db.drop_database().await;
    });
}

#[test]
fn the_audit_role_gets_the_keyed_hash_from_the_core() {
    logged(|logs| async move {
        let Some(f) = fixture("the_audit_role_gets_the_keyed_hash_from_the_core").await else {
            return;
        };
        let mac = name_mac();
        let auth = f.authenticator(Some(name_mac()));
        let key = SigningKey::generate().unwrap().0;
        let response = cli_login(
            &auth,
            "alice",
            PASSWORD,
            f.totp.code(step_at(now()) + 1),
            &key,
        )
        .await
        .unwrap();

        // Without the audit role: refused, nothing recorded.
        let refused = auth
            .name_hmac(name_request(&response, &key, "jdupont"), peer())
            .await
            .unwrap_err();
        assert_eq!(refused.code, ApiCode::InvalidCredentials);
        let count = |event: &'static str| {
            let pool = f.pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_record WHERE event = $1")
                    .bind(event)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(count("audit.name_hmac_computed").await, 0);

        // With it: the hash `login.refused` writes, recorded first.
        assert!(
            inventory::grant_role(&f.pool, "alice", Role::Audit, Separation::Strict)
                .await
                .unwrap()
        );
        let answer = auth
            .name_hmac(name_request(&response, &key, TYPED), peer())
            .await
            .unwrap();
        let hex = hex_of(&mac.tag(TYPED));
        assert_eq!(answer.name_hmac, hex);
        assert_eq!(answer.kid, mac.kid());
        assert_eq!(answer.length, TYPED.len() as u64);
        // Stable: the same answer again.
        let again = auth
            .name_hmac(name_request(&response, &key, TYPED), peer())
            .await
            .unwrap();
        assert_eq!(again, answer);
        assert_eq!(count("audit.name_hmac_computed").await, 2);
        assert!(!chain_contains(&f.pool, TYPED.as_bytes()).await);
        assert!(chain_contains(&f.pool, &mac.tag(TYPED)).await);
        assert_eq!(logs.holding(TYPED), Vec::<String>::new());

        // A signature over another name, or another session key: refused.
        let mut forged = name_request(&response, &key, TYPED);
        forged.name = "jdupont".into();
        assert!(auth.name_hmac(forged, peer()).await.is_err());
        let other = SigningKey::generate().unwrap().0;
        assert!(
            auth.name_hmac(name_request(&response, &other, TYPED), peer())
                .await
                .is_err()
        );
        // A revoked session: refused.
        sqlx::query("UPDATE login_session SET revoked_at = now(), revoked_by = 'test', revocation_reason = 'test'")
            .execute(&f.pool)
            .await
            .unwrap();
        assert!(
            auth.name_hmac(name_request(&response, &key, TYPED), peer())
                .await
                .is_err()
        );
        assert_eq!(count("audit.name_hmac_computed").await, 2);

        drop(auth);
        f.pool.close().await;
        f.db.drop_database().await;
    });
}
