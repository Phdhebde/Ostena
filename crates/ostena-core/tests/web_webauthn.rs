//! WebAuthn as a second factor of the portal (ADR-0021) on a real
//! PostgreSQL server: registration of an authenticator by a session, login
//! with a password and an assertion, the challenge bound to the browser and
//! consumed once, strict origin, counter regression (the credential is
//! disabled), RS256 refused unless admitted, list and removal, audit.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;
mod web_stub;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{TestDb, block_on};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use ostena_authn::webauthn::testing::Authenticator;
use ostena_common::api::web::SessionInfo;
use ostena_common::api::webauthn::{
    WebAuthnChallenge, WebAuthnCreation, WebAuthnCredentialItem, WebAuthnCredentialList,
};
use ostena_common::config::CoreLoginConfig;
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_core::api::Attempts;
use ostena_core::audit::{self, Recorder};
use ostena_core::authn::{PgAuthenticator, WebAuthnRp};
use ostena_core::credential::{self, TotpKey};
use ostena_core::inventory;
use ostena_core::ssh_ca::SshAuthorities;
use ostena_core::web::pg::PgWebBackend;
use ostena_core::web::{WebListener, WebSettings};
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use ostena_crypto::tls::{self, WebGroups};
use ostena_crypto::totp::{TotpAlgorithm, TotpSecret, step_at};
use sqlx::PgPool;
use web_stub::{Connection, ORIGIN, Reply, bare, request};

const PASSWORD: &str = "correct horse battery";
const RP_ID: &str = "core.test";
const CEREMONY: &str = "__Host-ostena_webauthn";

fn now() -> u64 {
    ostena_grant::unix_now()
}

fn settings() -> CoreLoginConfig {
    toml::from_str(
        "listen = \"127.0.0.1:0\"\ntotp_key = { credential = \"totp.key\" }\n\
         ssh_hosts = [\"bastion.lab\"]\nmax_failures = 10\nlockout_minutes = 15\n",
    )
    .unwrap()
}

fn set_cookie(reply: &Reply, name: &str) -> Option<String> {
    reply
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix(&format!("{name}="))?.split(';').next())
        .map(str::to_owned)
}

/// `request` with the cookie of a ceremony besides the session cookie.
fn with_ceremony(mut request: Request<Full<Bytes>>, ceremony: &str) -> Request<Full<Bytes>> {
    request
        .headers_mut()
        .append("cookie", format!("{CEREMONY}={ceremony}").parse().unwrap());
    request
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    recorder: Arc<Recorder>,
    pki: TestPki,
    listener: WebListener,
    totp: TotpSecret,
}

async fn fixture(test: &str, rs256: bool) -> Option<Fixture> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let bytes: [u8; 32] = ostena_crypto::rand::array().unwrap();
    let key = Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes.to_vec()), &[]).unwrap());
    inventory::add_user(&pool, "alice", "Alice").await.unwrap();
    credential::set_password(&pool, "alice", SecretString::from(PASSWORD.to_owned()))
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
    let auth = PgAuthenticator::new(pool.clone(), recorder.clone(), ssh, key, &settings())
        .with_refusal_floor(Duration::ZERO)
        .with_webauthn(WebAuthnRp::new(ORIGIN, rs256));
    let pki = TestPki::new("web-webauthn").unwrap();
    let server = pki.server(&["core.test"]).unwrap();
    let backend = Arc::new(PgWebBackend::new(Arc::new(auth)));
    let listener = WebListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        tls::web_server_config(&server, WebGroups::Hybrid).unwrap(),
        WebSettings::new(ORIGIN.into()),
        backend,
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
    })
}

impl Fixture {
    async fn connect(&self) -> Connection {
        let config = browser_client_config(Offer::X25519MlKem768, &self.pki.root_anchor()).unwrap();
        let from: IpAddr = "127.0.0.1".parse().unwrap();
        Connection::open(self.listener.local_addr(), from, config)
            .await
            .unwrap()
    }

    async fn send(&self, request: Request<Full<Bytes>>) -> Reply {
        self.connect().await.send(request).await
    }

    /// A TOTP code of the current step, the steps already used forgotten.
    async fn code(&self) -> String {
        sqlx::query("UPDATE user_credential SET totp_last_step = 0")
            .execute(&self.pool)
            .await
            .unwrap();
        // SECRET-EXPOSURE: test builds the request body.
        #[expect(clippy::disallowed_methods)]
        let code = self.totp.code(step_at(now())).expose_secret().to_owned();
        code
    }

    /// Logs alice in with her TOTP code: the session cookie.
    async fn login_totp(&self) -> String {
        let body = format!(
            r#"{{"username":"alice","password":"{PASSWORD}","totp":"{}"}}"#,
            self.code().await
        );
        let reply = self
            .send(request("POST", "/api/v1/session", None, &body))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        reply.cookie().unwrap()
    }

    /// Registers `a` for the session `cookie`: the reply.
    async fn register(&self, cookie: &str, a: &Authenticator, name: &str) -> Reply {
        let reply = self
            .send(request(
                "POST",
                "/api/v1/webauthn/credentials/challenge",
                Some(cookie),
                "",
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let ceremony = set_cookie(&reply, CEREMONY).unwrap();
        let options: WebAuthnCreation = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(options.rp_id, RP_ID);
        assert_eq!(
            URL_SAFE_NO_PAD.decode(&options.challenge).unwrap().len(),
            32
        );
        let challenge = URL_SAFE_NO_PAD.decode(&options.challenge).unwrap();
        let (client, object) = a.register(&challenge, ORIGIN, RP_ID);
        let body = format!(
            r#"{{"name":"{name}","credential_id":"{}","client_data_json":"{}","attestation_object":"{}"}}"#,
            b64(&a.id),
            b64(&client),
            b64(&object)
        );
        self.send(with_ceremony(
            request("POST", "/api/v1/webauthn/credentials", Some(cookie), &body),
            &ceremony,
        ))
        .await
    }

    /// A login challenge: its bytes and the ceremony cookie.
    async fn challenge(&self) -> (Vec<u8>, String) {
        let reply = self
            .send(request("POST", "/api/v1/webauthn/challenge", None, ""))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let options: WebAuthnChallenge = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(options.rp_id, RP_ID);
        (
            URL_SAFE_NO_PAD.decode(&options.challenge).unwrap(),
            set_cookie(&reply, CEREMONY).unwrap(),
        )
    }

    /// The login body of alice with an assertion of `a` for `origin`.
    fn assertion(a: &mut Authenticator, challenge: &[u8], origin: &str) -> String {
        let (client, data, signature) = a.assert(challenge, origin, RP_ID);
        format!(
            r#"{{"credential_id":"{}","client_data_json":"{}","authenticator_data":"{}","signature":"{}"}}"#,
            b64(&a.id),
            b64(&client),
            b64(&data),
            b64(&signature)
        )
    }

    /// Logs alice in with `a`: the reply.
    async fn login_key(&self, a: &mut Authenticator, origin: &str) -> Reply {
        let (challenge, ceremony) = self.challenge().await;
        let assertion = Self::assertion(a, &challenge, origin);
        let body =
            format!(r#"{{"username":"alice","password":"{PASSWORD}","webauthn":{assertion}}}"#);
        self.send(with_ceremony(
            request("POST", "/api/v1/session", None, &body),
            &ceremony,
        ))
        .await
    }

    async fn list(&self, cookie: &str) -> WebAuthnCredentialList {
        let reply = self
            .send(bare("GET", "/api/v1/webauthn/credentials", Some(cookie)))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        WebAuthnCredentialList::parse(&reply.body).unwrap()
    }

    async fn count(&self, event: &str) -> i64 {
        assert!(self.recorder.flush(Duration::from_secs(5)).await);
        sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event = $1")
            .bind(event)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn end(self) {
        self.listener.close();
        self.pool.close().await;
        self.db.drop_database().await;
    }
}

#[test]
fn a_security_key_as_second_factor() {
    block_on(async {
        let Some(f) = fixture("web_webauthn_key", false).await else {
            return;
        };
        let cookie = f.login_totp().await;
        assert_eq!(f.list(&cookie).await.credentials, []);

        // Registration: 201, the session gets a new cookie value.
        let mut key = Authenticator::p256();
        let reply = f.register(&cookie, &key, "Clé bleue").await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let item: WebAuthnCredentialItem = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(
            (item.name.as_str(), item.algorithm.as_str()),
            ("Clé bleue", "ES256")
        );
        let rotated = reply.cookie().unwrap();
        assert_ne!(rotated, cookie);
        let reply = f.send(bare("GET", "/api/v1/session", Some(&cookie))).await;
        assert_eq!(reply.code(), "WEB-E001");
        let list = f.list(&rotated).await;
        assert_eq!(list.credentials, std::slice::from_ref(&item));
        assert_eq!(f.count("webauthn.credential_registered").await, 1);

        // The same authenticator twice: refused.
        let reply = f.register(&rotated, &key, "Encore").await;
        assert_eq!(reply.code(), "WAN-E006");

        // A registration without its ceremony cookie: refused.
        let body = r#"{"name":"k","credential_id":"AAAA","client_data_json":"AAAA","attestation_object":"AAAA"}"#;
        let reply = f
            .send(request(
                "POST",
                "/api/v1/webauthn/credentials",
                Some(&rotated),
                body,
            ))
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);

        // RS256 is not admitted without `webauthn_rs256`.
        let reply = f.register(&rotated, &Authenticator::rsa(), "RSA").await;
        assert_eq!(reply.code(), "WAN-E003");

        // Login with the password and the key.
        let reply = f.login_key(&mut key, ORIGIN).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let info = SessionInfo::parse(&reply.body).unwrap();
        assert_eq!(info.username, "alice");
        let (counter, used): (i64, bool) =
            sqlx::query_as("SELECT sign_count, last_used_at IS NOT NULL FROM webauthn_credential")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!((counter, used), (1, true));
        assert_eq!(f.count("login.succeeded").await, 2);
        let body: Vec<u8> = sqlx::query_scalar(
            "SELECT body FROM audit_record WHERE event = 'login.succeeded'
             ORDER BY seq DESC LIMIT 1",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        let record = ostena_audit::Record::decode(&body).unwrap();
        assert_eq!(
            record.field(ostena_audit::field::SECOND_FACTOR),
            Some(&ostena_audit::Value::Text("webauthn".into()))
        );

        // A challenge is consumed once.
        let (challenge, ceremony) = f.challenge().await;
        let assertion = Fixture::assertion(&mut key, &challenge, ORIGIN);
        let body =
            format!(r#"{{"username":"alice","password":"{PASSWORD}","webauthn":{assertion}}}"#);
        let login = || with_ceremony(request("POST", "/api/v1/session", None, &body), &ceremony);
        assert_eq!(f.send(login()).await.status, StatusCode::OK);
        assert_eq!(f.send(login()).await.code(), "AUTH-E001");
        // Without the ceremony cookie: refused.
        let (challenge, _) = f.challenge().await;
        let assertion = Fixture::assertion(&mut key, &challenge, ORIGIN);
        let body =
            format!(r#"{{"username":"alice","password":"{PASSWORD}","webauthn":{assertion}}}"#);
        let reply = f
            .send(request("POST", "/api/v1/session", None, &body))
            .await;
        assert_eq!(reply.code(), "AUTH-E001");

        // Another origin: refused. A wrong password with a good key too.
        let reply = f.login_key(&mut key, "https://evil.test").await;
        assert_eq!(reply.code(), "AUTH-E001");
        let (challenge, ceremony) = f.challenge().await;
        let assertion = Fixture::assertion(&mut key, &challenge, ORIGIN);
        let body = format!(r#"{{"username":"alice","password":"wrong","webauthn":{assertion}}}"#);
        let reply = f
            .send(with_ceremony(
                request("POST", "/api/v1/session", None, &body),
                &ceremony,
            ))
            .await;
        assert_eq!(reply.code(), "AUTH-E001");
        // An unknown key.
        let reply = f.login_key(&mut Authenticator::p256(), ORIGIN).await;
        assert_eq!(reply.code(), "AUTH-E001");
        // The failures are counted; a good login clears them.
        let failures: i32 = sqlx::query_scalar("SELECT failed_attempts FROM user_credential")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(failures, 5);
        let reply = f.login_key(&mut key, ORIGIN).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());

        // A counter that goes back: a clone. The credential is disabled,
        // not counted as a failure of the account.
        key.counter = 0;
        let reply = f.login_key(&mut key, ORIGIN).await;
        assert_eq!(reply.code(), "AUTH-E001");
        assert_eq!(f.count("webauthn.credential_disabled").await, 1);
        let failures: i32 = sqlx::query_scalar("SELECT failed_attempts FROM user_credential")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(failures, 0);
        key.counter = 100;
        let reply = f.login_key(&mut key, ORIGIN).await;
        assert_eq!(reply.code(), "AUTH-E001");
        // TOTP still opens the account.
        let cookie = f.login_totp().await;
        assert_eq!(f.list(&cookie).await.credentials, []);
        f.end().await;
    });
}

#[test]
fn authenticators_are_listed_and_removed() {
    block_on(async {
        let Some(f) = fixture("web_webauthn_list", true).await else {
            return;
        };
        let cookie = f.login_totp().await;
        let reply = f.register(&cookie, &Authenticator::p256(), "USB").await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let cookie = reply.cookie().unwrap();
        // RS256 admitted here (`webauthn_rs256`, CFG-P025).
        let mut rsa = Authenticator::rsa();
        let reply = f.register(&cookie, &rsa, "Clé TPM").await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.code());
        let cookie = reply.cookie().unwrap();
        let list = f.list(&cookie).await;
        let names: Vec<_> = list
            .credentials
            .iter()
            .map(|c| (c.name.as_str(), c.algorithm.as_str()))
            .collect();
        assert_eq!(names, [("USB", "ES256"), ("Clé TPM", "RS256")]);
        let reply = f.login_key(&mut rsa, ORIGIN).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());

        // Removal: 204, then unknown.
        let path = format!("/api/v1/webauthn/credentials/{}", list.credentials[0].id);
        let reply = f.send(request("DELETE", &path, Some(&cookie), "")).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.code());
        let reply = f.send(request("DELETE", &path, Some(&cookie), "")).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        let list = f.list(&cookie).await;
        assert_eq!(list.credentials.len(), 1);
        assert_eq!(list.credentials[0].name, "Clé TPM");
        assert_eq!(f.count("webauthn.credential_disabled").await, 1);
        f.end().await;
    });
}
