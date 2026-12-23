//! Federated logins of the portal on a real PostgreSQL server (ADR-0021,
//! sources fédérées): an OIDC provider served over HTTPS by the test (token
//! endpoint, JWKS), the flow bound to its browser, PKCE checked by the
//! provider, the user provisioned as `source/identifier`, the second factor
//! due unless the provider attests a strong authentication, the
//! back-channel logout and the logout redirect.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;
mod web_stub;

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::{TestDb, block_on};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ostena_authn::Algorithm;
use ostena_authn::jose::testing::{jwks, sign};
use ostena_authn::webauthn::testing::Authenticator;
use ostena_common::api::web::{LogoutRedirect, ProviderList, SessionInfo, SsoRedirect};
use ostena_common::config::{CoreLoginConfig, OidcSourceConfig};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_core::api::Attempts;
use ostena_core::audit::{self, Recorder};
use ostena_core::authn::{PgAuthenticator, WebAuthnRp};
use ostena_core::credential::{self, TotpKey};
use ostena_core::identity::oidc::{OidcProvider, OidcProviders};
use ostena_core::ssh_ca::SshAuthorities;
use ostena_core::web::pg::PgWebBackend;
use ostena_core::web::{WebListener, WebSettings};
use ostena_crypto::assertion::testing::IssuerKey;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::pem_certificate;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage, Versions, server_config};
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use ostena_crypto::tls::{self, WebGroups};
use ostena_crypto::totp::{TotpAlgorithm, TotpSecret, step_at};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use web_stub::{Connection, ORIGIN, Reply, request};

const CLIENT_ID: &str = "ostena portal";
const CLIENT_SECRET: &str = "s3cret:with/odd chars";
const KID: &str = "k1";

fn now() -> u64 {
    ostena_grant::unix_now()
}

/// What the provider of the test knows: the codes it issued, with the ID
/// token and the PKCE challenge of each.
#[derive(Default)]
struct Idp {
    codes: HashMap<String, (String, String)>,
    jwks_reads: usize,
    refused: Vec<String>,
}

/// Serves the token endpoint and the JWKS of `key` on 127.0.0.1 over TLS.
async fn serve_idp(idp: Arc<Mutex<Idp>>, key: Arc<IssuerKey>) -> (SocketAddr, Vec<u8>) {
    let ca = TargetCa::new("idp").unwrap();
    let cert = ca
        .issue(KeyKind::EcdsaP256, &["127.0.0.1"], Some(Usage::ServerAuth))
        .unwrap();
    let tls = server_config(&cert, Versions::Tls13).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (idp, key, tls) = (idp.clone(), key.clone(), tls.clone());
            tokio::spawn(async move {
                let Ok(stream) = TlsAcceptor::from(tls).accept(tcp).await else {
                    return;
                };
                let service = hyper::service::service_fn(move |r| {
                    let (idp, key) = (idp.clone(), key.clone());
                    async move { Ok::<_, Infallible>(answer(r, &idp, &key).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, pem_certificate(&ca.certificate).into_bytes())
}

fn reply(status: u16, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = StatusCode::from_u16(status).unwrap();
    response
}

async fn answer(
    r: Request<hyper::body::Incoming>,
    idp: &Mutex<Idp>,
    key: &IssuerKey,
) -> Response<Full<Bytes>> {
    if r.uri().path() == "/jwks" {
        idp.lock().unwrap().jwks_reads += 1;
        return reply(200, jwks(&[(key, KID)]));
    }
    let basic = r
        .headers()
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_owned());
    let body = r.into_body().collect().await.unwrap().to_bytes();
    let form = ostena_authn::form::parse(std::str::from_utf8(&body).unwrap(), 8192).unwrap();
    let get = |n| ostena_authn::form::get(&form, n).unwrap_or("").to_owned();
    let expected = format!(
        "Basic {}",
        STANDARD.encode("ostena%20portal:s3cret%3Awith%2Fodd%20chars")
    );
    let mut idp = idp.lock().unwrap();
    if basic.as_deref() != Some(expected.as_str()) || get("grant_type") != "authorization_code" {
        idp.refused.push("client".into());
        return reply(401, r#"{"error":"invalid_client"}"#.into());
    }
    let Some((token, challenge)) = idp.codes.remove(&get("code")) else {
        idp.refused.push("code".into());
        return reply(400, r#"{"error":"invalid_grant"}"#.into());
    };
    // PKCE S256: the verifier sent now matches the challenge of the start.
    let verifier = get("code_verifier");
    let computed = URL_SAFE_NO_PAD.encode(ostena_crypto::sha256::digest(verifier.as_bytes()));
    if computed != challenge {
        idp.refused.push("pkce".into());
        return reply(400, r#"{"error":"invalid_grant"}"#.into());
    }
    reply(
        200,
        format!(r#"{{"access_token":"opaque","token_type":"Bearer","id_token":"{token}"}}"#),
    )
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    recorder: Arc<Recorder>,
    pki: TestPki,
    listener: WebListener,
    idp: Arc<Mutex<Idp>>,
    key: Arc<IssuerKey>,
    issuer: String,
    totp_key: Arc<TotpKey>,
    _dir: tempfile_dir::Dir,
}

/// A directory removed at drop.
mod tempfile_dir {
    pub(super) struct Dir(pub(super) std::path::PathBuf);

    impl Dir {
        pub(super) fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "ostena-{name}-{}",
                u64::from_le_bytes(ostena_crypto::rand::array::<8>().unwrap())
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn login_settings() -> CoreLoginConfig {
    toml::from_str(
        "listen = \"127.0.0.1:0\"\ntotp_key = { credential = \"totp.key\" }\n\
         ssh_hosts = [\"bastion.lab\"]\nmax_failures = 3\nlockout_minutes = 15\n",
    )
    .unwrap()
}

async fn fixture(test: &str) -> Option<Fixture> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let recorder = Arc::new(Recorder::new());
    tokio::spawn(audit::run_writer(pool.clone(), recorder.clone()));
    let bytes: [u8; 32] = ostena_crypto::rand::array().unwrap();
    let totp_key = Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes.to_vec()), &[]).unwrap());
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
        totp_key.clone(),
        &login_settings(),
    )
    .with_refusal_floor(Duration::ZERO)
    .with_webauthn(WebAuthnRp::new(ORIGIN, false));

    let idp = Arc::new(Mutex::new(Idp::default()));
    let key = Arc::new(IssuerKey::p256());
    let (addr, ca_pem) = serve_idp(idp.clone(), key.clone()).await;
    let dir = tempfile_dir::Dir::new(test);
    let ca = dir.0.join("idp-ca.pem");
    std::fs::write(&ca, ca_pem).unwrap();
    let issuer = format!("https://{addr}/realm");
    let config: OidcSourceConfig = toml::from_str(&format!(
        r#"
name = "idp"
label = "Compte de test"
issuer = "{issuer}"
client_id = "{CLIENT_ID}"
client_secret = {{ credential = "unused" }}
authorization_endpoint = "https://idp.example/authorize"
token_endpoint = "https://{addr}/token"
jwks_uri = "https://{addr}/jwks"
end_session_endpoint = "https://idp.example/logout"
ca_bundle = "{}"
groups_claim = "groups"
strong_amr = ["mfa"]
groups = [{{ claim = "g-admins", group = "admins" }}]
"#,
        ca.display()
    ))
    .unwrap();
    let provider =
        OidcProvider::new(&config, &SecretString::from(CLIENT_SECRET.to_owned())).unwrap();
    let providers = Arc::new(OidcProviders::from_providers(vec![Arc::new(provider)]));

    let pki = TestPki::new("web-sso").unwrap();
    let server = pki.server(&["core.test"]).unwrap();
    let backend = Arc::new(PgWebBackend::new(Arc::new(auth)).with_oidc(providers));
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
        idp,
        key,
        issuer,
        totp_key,
        _dir: dir,
    })
}

/// The value of the cookie `name` set by `reply`, if any.
fn set_cookie(reply: &Reply, name: &str) -> Option<String> {
    reply
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|v| v.strip_prefix(&format!("{name}="))?.split(';').next())
        .map(str::to_owned)
}

fn location(reply: &Reply) -> String {
    reply.headers["location"].to_str().unwrap().to_owned()
}

/// A flow started at the core: its query at the provider and its cookie.
struct Started {
    state: String,
    nonce: String,
    challenge: String,
    cookie: String,
}

impl Fixture {
    async fn connect(&self) -> Connection {
        let config = browser_client_config(Offer::X25519MlKem768, &self.pki.root_anchor()).unwrap();
        Connection::open(
            self.listener.local_addr(),
            "127.0.0.1".parse().unwrap(),
            config,
        )
        .await
        .unwrap()
    }

    async fn get(&self, path: &str, cookies: &[(&str, &str)]) -> Reply {
        let mut builder = Request::builder()
            .method("GET")
            .uri(path)
            .header("host", "core.test");
        if !cookies.is_empty() {
            let text: Vec<String> = cookies.iter().map(|(n, v)| format!("{n}={v}")).collect();
            builder = builder.header("cookie", text.join("; "));
        }
        self.connect()
            .await
            .send(builder.body(Full::new(Bytes::new())).unwrap())
            .await
    }

    async fn start(&self) -> Started {
        let reply = self.get("/api/v1/sso/oidc/start?source=idp", &[]).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.code());
        let url = location(&reply);
        let (base, query) = url.split_once('?').unwrap();
        assert_eq!(base, "https://idp.example/authorize");
        let q = ostena_authn::form::parse(query, 8192).unwrap();
        let get = |n| ostena_authn::form::get(&q, n).unwrap().to_owned();
        assert_eq!(get("response_type"), "code");
        assert_eq!(get("client_id"), CLIENT_ID);
        assert_eq!(get("code_challenge_method"), "S256");
        assert_eq!(
            get("redirect_uri"),
            "https://core.test/api/v1/sso/oidc/callback"
        );
        let cookie = set_cookie(&reply, "__Host-ostena_sso").unwrap();
        let header = reply.headers["set-cookie"].to_str().unwrap();
        assert!(header.contains("SameSite=Lax") && header.contains("HttpOnly"));
        Started {
            state: get("state"),
            nonce: get("nonce"),
            challenge: get("code_challenge"),
            cookie,
        }
    }

    /// A re-authentication of the session `cookie` started at the core:
    /// its query at the provider and its flow cookie.
    async fn start_again(&self, cookie: &str) -> Started {
        let reply = self
            .connect()
            .await
            .send(request(
                "POST",
                "/api/v1/sso/reauthenticate",
                Some(cookie),
                "",
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let url = SsoRedirect::parse(&reply.body).unwrap().redirect_url;
        let (base, query) = url.split_once('?').unwrap();
        assert_eq!(base, "https://idp.example/authorize");
        let q = ostena_authn::form::parse(query, 8192).unwrap();
        let get = |n| ostena_authn::form::get(&q, n).unwrap().to_owned();
        assert_eq!(
            (get("prompt").as_str(), get("max_age").as_str()),
            ("login", "0")
        );
        Started {
            state: get("state"),
            nonce: get("nonce"),
            challenge: get("code_challenge"),
            cookie: set_cookie(&reply, "__Host-ostena_sso").unwrap(),
        }
    }

    /// The ID token of `sub` for `nonce`, with `extra` claims.
    fn id_token(&self, sub: &str, nonce: &str, extra: &str) -> String {
        let now = now();
        let claims = format!(
            r#"{{"iss":"{}","aud":"{CLIENT_ID}","sub":"{sub}","nonce":"{nonce}","iat":{now},"exp":{},"preferred_username":"JDupont@corp.example","name":"Jean Dupont"{extra}}}"#,
            self.issuer,
            now + 300
        );
        sign(&self.key, Algorithm::Es256, Some(KID), &claims)
    }

    /// The provider authenticates the user of `started` with `token`, and
    /// the browser comes back to the core.
    async fn back(&self, started: &Started, token: String) -> Reply {
        let code = format!("code-{}", started.state);
        self.idp
            .lock()
            .unwrap()
            .codes
            .insert(code.clone(), (token, started.challenge.clone()));
        let path = format!(
            "/api/v1/sso/oidc/callback?state={}&code={code}",
            started.state
        );
        self.get(&path, &[("__Host-ostena_sso", &started.cookie)])
            .await
    }

    /// A whole login of `sub` with `extra` claims: the reply of the
    /// callback.
    async fn login(&self, sub: &str, extra: &str) -> Reply {
        let started = self.start().await;
        let token = self.id_token(sub, &started.nonce, extra);
        self.back(&started, token).await
    }

    async fn session(&self, cookie: &str) -> Reply {
        self.connect()
            .await
            .send(web_stub::bare("GET", "/api/v1/session", Some(cookie)))
            .await
    }

    async fn enroll(&self, name: &str) -> TotpSecret {
        let totp = credential::enroll_totp(&self.pool, &self.totp_key, name, TotpAlgorithm::Sha1)
            .await
            .unwrap();
        credential::confirm_totp(&self.pool, &self.totp_key, name, &totp.code(step_at(now())))
            .await
            .unwrap();
        // The confirmation used the current step: forget it for the login.
        sqlx::query("UPDATE user_credential SET totp_last_step = 0")
            .execute(&self.pool)
            .await
            .unwrap();
        totp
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

fn code_of(totp: &TotpSecret) -> String {
    // SECRET-EXPOSURE: test builds the request body.
    #[expect(clippy::disallowed_methods)]
    let code = totp.code(step_at(now())).expose_secret().to_owned();
    code
}

const ADMITTED: &str = r#","groups":["g-admins","other"],"sid":"idp-session-1""#;

#[test]
fn an_oidc_login_with_the_second_factor() {
    block_on(async {
        let Some(f) = fixture("web_sso_login").await else {
            return;
        };
        // The login page lists the provider.
        let reply = f.get("/api/v1/sso/providers", &[]).await;
        let list = ProviderList::parse(&reply.body).unwrap();
        assert_eq!(list.providers[0].source, "idp");
        assert_eq!(list.providers[0].label, "Compte de test");

        // First login: the user is provisioned, but has no second factor.
        let reply = f.login("sub-1", ADMITTED).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        assert_eq!(location(&reply), "/?sso_error=SSO-E010");
        assert!(set_cookie(&reply, "__Host-ostena_session").is_none());
        // The flow cookie is removed.
        assert_eq!(set_cookie(&reply, "__Host-ostena_sso").as_deref(), Some(""));
        let (name, display): (String, String) = sqlx::query_as(
            "SELECT name, display_name FROM app_user WHERE source = 'idp' AND external_id = 'sub-1'",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(
            (name.as_str(), display.as_str()),
            ("idp/jdupont", "Jean Dupont")
        );
        let groups: Vec<String> = sqlx::query_scalar(
            "SELECT g.name FROM user_group g JOIN user_group_member m ON m.group_id = g.id
             JOIN app_user u ON u.id = m.user_id WHERE u.name = 'idp/jdupont'",
        )
        .fetch_all(&f.pool)
        .await
        .unwrap();
        assert_eq!(groups, ["admins"]);
        assert_eq!(f.count("identity.user_provisioned").await, 1);
        assert_eq!(f.count("login.refused").await, 1);
        // A federated refusal names no one in clear (ADR-0016, amendment
        // of 2026-12-07).
        assert!(
            ostena_core::testing::unknown_refusals(&f.pool)
                .await
                .iter()
                .all(|r| !r.3)
        );

        // Enrolled: the session opens, waiting for the second factor.
        let totp = f.enroll("idp/jdupont").await;
        let reply = f.login("sub-1", ADMITTED).await;
        assert_eq!(location(&reply), "/?sso=ok");
        let cookie = set_cookie(&reply, "__Host-ostena_session").unwrap();
        let info = SessionInfo::parse(&f.session(&cookie).await.body).unwrap();
        assert!(info.second_factor_pending);
        assert_eq!(info.identity_source.as_deref(), Some("idp"));
        assert_eq!(info.username, "idp/jdupont");
        assert_eq!(f.count("login.federated").await, 1);
        assert_eq!(f.count("login.succeeded").await, 0);
        // Nothing else answers a waiting session.
        let reply = f
            .connect()
            .await
            .send(request(
                "POST",
                "/api/v1/access",
                Some(&cookie),
                r#"{"account":"root","resource":"srv"}"#,
            ))
            .await;
        assert_eq!(reply.code(), "WEB-E009");
        let reply = f
            .connect()
            .await
            .send(web_stub::bare("GET", "/api/v1/openapi.json", Some(&cookie)))
            .await;
        assert_eq!(reply.code(), "WEB-E009");

        // A wrong code is a counted failure.
        let reply = f
            .connect()
            .await
            .send(request(
                "POST",
                "/api/v1/session/second-factor",
                Some(&cookie),
                r#"{"totp":"000000"}"#,
            ))
            .await;
        assert_eq!(reply.code(), "AUTH-E001");
        let failures: i32 = sqlx::query_scalar("SELECT failed_attempts FROM user_credential")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(failures, 1);

        // The right code lifts the wait, under a new cookie value.
        let body = format!(r#"{{"totp":"{}"}}"#, code_of(&totp));
        let reply = f
            .connect()
            .await
            .send(request(
                "POST",
                "/api/v1/session/second-factor",
                Some(&cookie),
                &body,
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let lifted = reply.cookie().unwrap();
        assert_ne!(lifted, cookie);
        assert!(
            !SessionInfo::parse(&reply.body)
                .unwrap()
                .second_factor_pending
        );
        assert_eq!(f.session(&cookie).await.code(), "WEB-E001");
        let reply = f
            .connect()
            .await
            .send(web_stub::bare("GET", "/api/v1/openapi.json", Some(&lifted)))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(f.count("login.succeeded").await, 1);
        // The same step again: refused (no replay).
        let reply = f
            .connect()
            .await
            .send(request(
                "POST",
                "/api/v1/session/second-factor",
                Some(&lifted),
                &body,
            ))
            .await;
        assert_eq!(reply.code(), "AUTH-E001");

        // Logout: the browser is sent to the provider.
        let reply = f
            .connect()
            .await
            .send(request("DELETE", "/api/v1/session", Some(&lifted), ""))
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        let redirect = LogoutRedirect::parse(&reply.body).unwrap();
        assert!(
            redirect
                .logout_url
                .starts_with("https://idp.example/logout?client_id=ostena%20portal&")
        );
        assert_eq!(f.session(&lifted).await.code(), "WEB-E001");
        assert_eq!(f.count("identity.logout_propagated").await, 1);
        assert_eq!(f.idp.lock().unwrap().refused, Vec::<String>::new());
        f.end().await;
    });
}

#[test]
fn a_security_key_lifts_the_wait_of_a_provider_session() {
    block_on(async {
        let Some(f) = fixture("web_sso_webauthn").await else {
            return;
        };
        // Provisioned at the first login, then enrolled.
        let reply = f.login("sub-1", ADMITTED).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E010");
        let _totp = f.enroll("idp/jdupont").await;
        let reply = f.login("sub-1", ADMITTED).await;
        assert_eq!(location(&reply), "/?sso=ok");
        let cookie = set_cookie(&reply, "__Host-ostena_session").unwrap();
        // A key of the user (registered earlier from another session).
        let mut key = Authenticator::p256();
        sqlx::query(
            "INSERT INTO webauthn_credential
                 (id, user_id, credential_id, public_key, algorithm, sign_count, name)
             SELECT gen_random_uuid(), id, $1, $2, -7, 0, 'Clé' FROM app_user
             WHERE name = 'idp/jdupont'",
        )
        .bind(&key.id)
        .bind(key.cose_key())
        .execute(&f.pool)
        .await
        .unwrap();

        // The challenge, bound to this browser.
        let reply = f
            .connect()
            .await
            .send(request("POST", "/api/v1/webauthn/challenge", None, ""))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let ceremony = set_cookie(&reply, "__Host-ostena_webauthn").unwrap();
        let options: ostena_common::api::webauthn::WebAuthnChallenge =
            serde_json::from_slice(&reply.body).unwrap();
        let challenge = URL_SAFE_NO_PAD.decode(&options.challenge).unwrap();
        let (client, data, signature) = key.assert(&challenge, ORIGIN, "core.test");
        let body = format!(
            r#"{{"webauthn":{{"credential_id":"{}","client_data_json":"{}","authenticator_data":"{}","signature":"{}"}}}}"#,
            URL_SAFE_NO_PAD.encode(&key.id),
            URL_SAFE_NO_PAD.encode(&client),
            URL_SAFE_NO_PAD.encode(&data),
            URL_SAFE_NO_PAD.encode(&signature),
        );
        let mut second = request(
            "POST",
            "/api/v1/session/second-factor",
            Some(&cookie),
            &body,
        );
        second.headers_mut().append(
            "cookie",
            format!("__Host-ostena_webauthn={ceremony}")
                .parse()
                .unwrap(),
        );
        let reply = f.connect().await.send(second).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let lifted = reply.cookie().unwrap();
        assert!(
            !SessionInfo::parse(&reply.body)
                .unwrap()
                .second_factor_pending
        );
        assert_ne!(lifted, cookie);
        assert_eq!(f.count("login.succeeded").await, 1);
        let counter: i64 = sqlx::query_scalar("SELECT sign_count FROM webauthn_credential")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(counter, 1);
        f.end().await;
    });
}

#[test]
fn a_provider_session_authenticates_again_at_its_provider() {
    block_on(async {
        let Some(f) = fixture("web_sso_reauthenticate").await else {
            return;
        };
        let strong = format!(r#"{ADMITTED},"amr":["pwd","mfa"]"#);
        let reply = f.login("sub-3", &strong).await;
        let cookie = set_cookie(&reply, "__Host-ostena_session").unwrap();
        let info = SessionInfo::parse(&f.session(&cookie).await.body).unwrap();

        // The provider must have authenticated the user after the start:
        // no `auth_time`, or an old one, is refused.
        for auth_time in [String::new(), format!(r#","auth_time":{}"#, now() - 600)] {
            let started = f.start_again(&cookie).await;
            let token = f.id_token("sub-3", &started.nonce, &format!("{strong}{auth_time}"));
            let reply = f.back(&started, token).await;
            assert_eq!(location(&reply), "/?sso_error=SSO-E007");
        }
        // Another subject: refused, the session untouched.
        f.login("sub-4", &strong).await;
        let started = f.start_again(&cookie).await;
        let fresh = format!(r#"{strong},"auth_time":{}"#, now());
        let token = f.id_token("sub-4", &started.nonce, &fresh);
        let reply = f.back(&started, token).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E009");
        assert_eq!(f.session(&cookie).await.status, StatusCode::OK);

        // A fresh authentication of the same subject: the same login
        // session, a new cookie value, a fresh authentication.
        let started = f.start_again(&cookie).await;
        let token = f.id_token("sub-3", &started.nonce, &fresh);
        let reply = f.back(&started, token).await;
        assert_eq!(location(&reply), "/?sso=ok");
        let again = set_cookie(&reply, "__Host-ostena_session").unwrap();
        assert_ne!(again, cookie);
        assert_eq!(f.session(&cookie).await.code(), "WEB-E001");
        let renewed = SessionInfo::parse(&f.session(&again).await.body).unwrap();
        assert_eq!(renewed.login_session, info.login_session);
        assert!(renewed.authenticated_at >= info.authenticated_at);
        assert_eq!(f.count("web_session.reauthenticated").await, 1);
        f.end().await;
    });
}

#[test]
fn a_strong_login_flows_and_refusals() {
    block_on(async {
        let Some(f) = fixture("web_sso_refusals").await else {
            return;
        };
        // `amr` attests a strong authentication: no second factor, even
        // without one enrolled.
        let strong = format!(r#"{ADMITTED},"amr":["pwd","mfa"]"#);
        let reply = f.login("sub-2", &strong).await;
        assert_eq!(location(&reply), "/?sso=ok");
        let cookie = set_cookie(&reply, "__Host-ostena_session").unwrap();
        let info = SessionInfo::parse(&f.session(&cookie).await.body).unwrap();
        assert!(!info.second_factor_pending);
        assert_eq!(f.count("login.succeeded").await, 1);
        let reads = f.idp.lock().unwrap().jwks_reads;
        assert_eq!(reads, 1);

        // A flow is consumed once, and only with its browser cookie.
        let started = f.start().await;
        let token = f.id_token("sub-2", &started.nonce, &strong);
        let other = f.start().await;
        let path = format!("/api/v1/sso/oidc/callback?state={}&code=x", started.state);
        let reply = f.get(&path, &[("__Host-ostena_sso", &other.cookie)]).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E002");
        let reply = f.get(&path, &[]).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E002");
        let reply = f.back(&started, token.clone()).await;
        assert_eq!(location(&reply), "/?sso=ok");
        let reply = f.back(&started, token).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E002");

        // A token for another flow (nonce): refused.
        let started = f.start().await;
        let token = f.id_token("sub-2", &other.nonce, &strong);
        assert_eq!(
            location(&f.back(&started, token).await),
            "/?sso_error=SSO-E007"
        );
        // Signed by another key: unknown key, one reload of the JWKS.
        let claims = |nonce: &str| {
            format!(
                r#"{{"iss":"{}","aud":"{CLIENT_ID}","sub":"sub-2","nonce":"{nonce}","iat":{},"exp":{}}}"#,
                f.issuer,
                now(),
                now() + 300
            )
        };
        let started = f.start().await;
        let rogue = sign(
            &IssuerKey::p256(),
            Algorithm::Es256,
            Some("k2"),
            &claims(&started.nonce),
        );
        assert_eq!(
            location(&f.back(&started, rogue).await),
            "/?sso_error=SSO-E006"
        );
        // RS256 is not admitted by this provider.
        let started = f.start().await;
        let rsa = sign(
            &IssuerKey::rsa(),
            Algorithm::Rs256,
            Some(KID),
            &claims(&started.nonce),
        );
        assert_eq!(
            location(&f.back(&started, rsa).await),
            "/?sso_error=SSO-E006"
        );
        // The provider says no.
        let started = f.start().await;
        let path = format!(
            "/api/v1/sso/oidc/callback?state={}&error=access_denied",
            started.state
        );
        let reply = f
            .get(&path, &[("__Host-ostena_sso", &started.cookie)])
            .await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E003");
        // Unknown source.
        let reply = f.get("/api/v1/sso/oidc/start?source=nope", &[]).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert_eq!(reply.code(), "SSO-E001");

        // Out of the groups: refused, and the user is disabled with its
        // sessions.
        let reply = f
            .login("sub-2", r#","groups":["other"],"amr":["mfa"]"#)
            .await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E009");
        assert_eq!(f.session(&cookie).await.code(), "WEB-E001");
        let state: String =
            sqlx::query_scalar("SELECT state FROM app_user WHERE external_id = 'sub-2'")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(state, "disabled");
        // Back in the groups: enabled again.
        let reply = f.login("sub-2", &strong).await;
        assert_eq!(location(&reply), "/?sso=ok");
        f.end().await;
    });
}

fn logout_token(f: &Fixture, jti: &str, subject_or_sid: &str) -> String {
    let claims = format!(
        r#"{{"iss":"{}","aud":"{CLIENT_ID}","iat":{},"jti":"{jti}","events":{{"http://schemas.openid.net/event/backchannel-logout":{{}}}}{subject_or_sid}}}"#,
        f.issuer,
        now()
    );
    sign(&f.key, Algorithm::Es256, Some(KID), &claims)
}

async fn backchannel(f: &Fixture, token: &str) -> Reply {
    let body = format!("logout_token={token}");
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/sso/oidc/backchannel-logout?source=idp")
        .header("host", "core.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    f.connect().await.send(request).await
}

#[test]
fn the_provider_propagates_its_logout() {
    block_on(async {
        let Some(f) = fixture("web_sso_backchannel").await else {
            return;
        };
        let strong = format!(r#"{ADMITTED},"amr":["mfa"]"#);
        let first = set_cookie(&f.login("sub-3", &strong).await, "__Host-ostena_session").unwrap();
        let other_sid = r#","groups":["g-admins"],"sid":"idp-session-2","amr":["mfa"]"#;
        let second =
            set_cookie(&f.login("sub-3", other_sid).await, "__Host-ostena_session").unwrap();

        // A token for its `sid`: that session only.
        let token = logout_token(&f, "jti-1", r#","sid":"idp-session-1""#);
        let reply = backchannel(&f, &token).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        assert_eq!(f.session(&first).await.code(), "WEB-E001");
        assert_eq!(f.session(&second).await.status, StatusCode::OK);
        let revoked_by: String =
            sqlx::query_scalar("SELECT revoked_by FROM login_session WHERE revoked_at IS NOT NULL")
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(revoked_by, "idp:idp");
        // The same `jti` again: a replay.
        let reply = backchannel(&f, &token).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert_eq!(reply.code(), "SSO-E008");
        // A token for the subject: every session of it.
        let reply = backchannel(&f, &logout_token(&f, "jti-2", r#","sub":"sub-3""#)).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(f.session(&second).await.code(), "WEB-E001");
        assert_eq!(f.count("login_session.revoked").await, 2);
        // An ID token is not a logout token; a form is required.
        let started = f.start().await;
        let id = f.id_token("sub-3", &started.nonce, ADMITTED);
        assert_eq!(backchannel(&f, &id).await.status, StatusCode::BAD_REQUEST);
        let reply = f
            .connect()
            .await
            .send(request(
                "POST",
                "/api/v1/sso/oidc/backchannel-logout?source=idp",
                None,
                "{}",
            ))
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        f.end().await;
    });
}
