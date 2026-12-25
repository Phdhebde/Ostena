//! Ostena as the identity provider of an application (ADR-0047), on a real
//! PostgreSQL server: the request brought by the browser, the grant behind
//! the assertion, the code used once, the end of the session told to the
//! application.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;
mod web_stub;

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
use ostena_authn::{Algorithm, saml};
use ostena_common::api::portal::Catalog;
use ostena_common::api::web::Role;
use ostena_common::config::{CoreFederationConfig, CoreLoginConfig};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_core::api::Attempts;
use ostena_core::audit::{self, Recorder};
use ostena_core::authn::PgAuthenticator;
use ostena_core::credential::{self, TotpKey};
use ostena_core::federation::clients::{self, NewClient, NewSamlClient};
use ostena_core::federation::saml::Certificates;
use ostena_core::federation::{Federation, FederationKeys, Parts};
use ostena_core::functions::{Function, Functions};
use ostena_core::grant_keys::GrantAuthority;
use ostena_core::identity::https;
use ostena_core::inventory::{self, NewRule, RuleEffect, RuleSubject, RuleTarget};
use ostena_core::policy::Policies;
use ostena_core::ssh_ca::SshAuthorities;
use ostena_core::web::pg::{Agents, PgWebBackend, WebAccess};
use ostena_core::web::{WebListener, WebSettings};
use ostena_crypto::assertion::PublicKey;
use ostena_crypto::assertion_signer::AssertionSigner;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::sha256;
use ostena_crypto::tls::target::testing::{KeyKind, TargetCa, Usage, Versions, server_config};
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use ostena_crypto::tls::webapp::{WebTls, WebTrust, webapp_client_config};
use ostena_crypto::tls::{self, WebGroups};
use ostena_crypto::totp::{TotpAlgorithm, TotpSecret, step_at};
use ostena_grant::Issuer;
use ostena_policy::roles::Separation;
use ostena_tunnel::Uuid;
use serde_json::Value;
use sqlx::PgPool;
use web_stub::{Connection, ORIGIN, Reply, bare, request};

const PASSWORD: &str = "correct horse battery";
const APP: &str = "https://wiki.example/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

fn now() -> u64 {
    ostena_grant::unix_now()
}

/// The application has no agent.
struct NoAgent;

impl Agents for NoAgent {
    fn pick(&self, _: Uuid) -> Option<Uuid> {
        None
    }

    fn tunnel(&self, _: Uuid) -> Option<Arc<ostena_tunnel::CoreTunnel>> {
        None
    }

    fn group_tunnels(&self, _: Uuid) -> Vec<(Uuid, Arc<ostena_tunnel::CoreTunnel>)> {
        Vec::new()
    }
}

/// The application, told of the end of the sessions: the logout tokens it
/// got, and how many calls it refuses first.
#[derive(Default)]
struct App {
    logouts: Vec<String>,
    refusals: usize,
}

async fn serve_app(app: Arc<Mutex<App>>) -> (SocketAddr, https::Client) {
    let ca = TargetCa::new("app").unwrap();
    let cert = ca
        .issue(KeyKind::EcdsaP256, &["127.0.0.1"], Some(Usage::ServerAuth))
        .unwrap();
    let tls = server_config(&cert, Versions::Tls13).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(stream) = tokio_rustls::TlsAcceptor::from(tls.clone())
                .accept(tcp)
                .await
            else {
                continue;
            };
            let app = app.clone();
            let service = hyper::service::service_fn(move |r: Request<hyper::body::Incoming>| {
                let app = app.clone();
                async move {
                    let body = r.into_body().collect().await.unwrap().to_bytes();
                    let mut app = app.lock().unwrap();
                    let status = if app.refusals > 0 {
                        app.refusals -= 1;
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        app.logouts.push(String::from_utf8(body.to_vec()).unwrap());
                        StatusCode::OK
                    };
                    let mut response = Response::new(Full::new(Bytes::new()));
                    *response.status_mut() = status;
                    Ok::<_, Infallible>(response)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        }
    });
    let trust = WebTrust::Pki(vec![ca.anchor()]);
    let (tls, _) = webapp_client_config(&trust, WebTls::Tls13).unwrap();
    (addr, https::Client::new(tls, Duration::from_secs(5)))
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    recorder: Arc<Recorder>,
    pki: TestPki,
    listener: WebListener,
    totp: TotpSecret,
    policies: Arc<Policies>,
    federation: Arc<Federation>,
    app: Arc<Mutex<App>>,
    client_id: String,
    secret: String,
}

fn everything() -> Functions {
    Functions::NONE
        .with(Function::Write)
        .with(Function::Upload)
        .with(Function::Download)
}

async fn enroll(pool: &PgPool, key: &TotpKey, name: &str) -> TotpSecret {
    inventory::add_user(pool, name, "Alice Martin")
        .await
        .unwrap();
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

fn signing_key() -> SigningKey {
    SigningKey::generate().unwrap().0
}

async fn fixture(test: &str) -> Option<Fixture> {
    let db = TestDb::create(test).await?;
    db.migrate().await;
    let pool = db.pool().await;
    audit::ensure_genesis(&pool).await.unwrap();
    let bytes: [u8; 32] = ostena_crypto::rand::array().unwrap();
    let key = Arc::new(TotpKey::from_bytes(&SecretBytes::from(bytes.to_vec()), &[]).unwrap());
    let totp = enroll(&pool, &key, "alice").await;
    inventory::grant_role(&pool, "alice", Role::Supervisor, Separation::Strict)
        .await
        .unwrap();
    let recorder = Arc::new(Recorder::new());
    tokio::spawn(audit::run_writer(pool.clone(), recorder.clone()));
    let ssh = Arc::new(SshAuthorities::new(signing_key(), signing_key(), 30).unwrap());
    let settings: CoreLoginConfig = toml::from_str(
        "listen = \"127.0.0.1:0\"\ntotp_key = { credential = \"totp.key\" }\n\
         ssh_hosts = [\"bastion.lab\"]\nmax_failures = 3\nlockout_minutes = 15\n",
    )
    .unwrap();
    let auth = PgAuthenticator::new(pool.clone(), recorder.clone(), ssh, key, &settings)
        .with_refusal_floor(Duration::ZERO);

    inventory::create_group(&pool, None, "apps", &[])
        .await
        .unwrap();
    let app = Arc::new(Mutex::new(App::default()));
    let (addr, logout) = serve_app(app.clone()).await;
    let (id, secret) = clients::add(
        &pool,
        &NewClient {
            resource: "wiki",
            group: "apps",
            start_url: "https://wiki.example/",
            redirect_uris: &[APP.to_owned()],
            logout_url: Some(&format!("https://127.0.0.1:{}/logout", addr.port())),
            key: None,
            pkce_required: true,
            rsa: false,
            attributes: &[
                "email={account}@example.org".to_owned(),
                "name={user.display_name}".to_owned(),
            ],
        },
    )
    .await
    .unwrap();
    // SECRET-EXPOSURE: the test plays the application.
    #[expect(clippy::disallowed_methods)]
    let secret = secret.unwrap().expose_secret().to_owned();
    inventory::add_account(&pool, "wiki", "amartin")
        .await
        .unwrap();

    let issuer = Arc::new(Issuer::new(signing_key()));
    let grants = Arc::new(GrantAuthority::load(&pool, issuer).await.unwrap().0);
    let policies = Policies::new();
    let settings: CoreFederationConfig =
        toml::from_str("signing_key = { credential = \"federation.key\" }").unwrap();
    let keys = FederationKeys {
        signer: AssertionSigner::from_p256(signing_key()).unwrap(),
        rsa: None,
        published: Vec::new(),
    };
    let federation = Arc::new(Federation::new(
        &settings,
        ORIGIN,
        Parts {
            pool: pool.clone(),
            recorder: recorder.clone(),
            policies: policies.clone(),
            grants: grants.clone(),
            certificates: Certificates::load(&pool, &keys).await.unwrap(),
            keys: Arc::new(keys),
            logout: Some(logout),
        },
    ));
    let pki = TestPki::new("federation").unwrap();
    let server = pki.server(&["core.test"]).unwrap();
    let backend = PgWebBackend::new(Arc::new(auth))
        .with_access(WebAccess {
            grants,
            policies: policies.clone(),
            agents: Arc::new(NoAgent),
            relays: Arc::default(),
            rdp_files: None,
        })
        .with_federation(Some(federation.clone()));
    let listener = WebListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        tls::web_server_config(&server, WebGroups::Hybrid).unwrap(),
        WebSettings::new(ORIGIN.into()),
        Arc::new(backend),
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
        policies,
        federation,
        app,
        client_id: id.to_string(),
        secret,
    })
}

/// The value of `name` in the query of `url`.
fn param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    let fields = ostena_authn::form::parse(query, 8192).unwrap();
    ostena_authn::form::get(&fields, name).map(str::to_owned)
}

/// The claims of a signed token, its signature left to `ostena-authn`.
fn claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

impl Fixture {
    async fn send(&self, request: Request<Full<Bytes>>) -> Reply {
        let config = browser_client_config(Offer::X25519MlKem768, &self.pki.root_anchor()).unwrap();
        Connection::open(
            self.listener.local_addr(),
            "127.0.0.1".parse().unwrap(),
            config,
        )
        .await
        .unwrap()
        .send(request)
        .await
    }

    async fn login(&self) -> String {
        sqlx::query("UPDATE user_credential SET totp_last_step = 0")
            .execute(&self.pool)
            .await
            .unwrap();
        // SECRET-EXPOSURE: test builds the request body.
        #[expect(clippy::disallowed_methods)]
        let code = self.totp.code(step_at(now())).expose_secret().to_owned();
        let body = format!(r#"{{"username":"alice","password":"{PASSWORD}","totp":"{code}"}}"#);
        let reply = self
            .send(request("POST", "/api/v1/session", None, &body))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        reply.cookie().unwrap()
    }

    async fn right(&self, functions: Functions) -> Uuid {
        self.right_on("wiki", "amartin", functions).await
    }

    async fn right_on(&self, resource: &str, account: &str, functions: Functions) -> Uuid {
        let right = inventory::create_rule(
            &self.pool,
            &NewRule {
                subject: RuleSubject::User("alice"),
                target: RuleTarget::Account { resource, account },
                protocols: vec![ostena_policy::Protocol::Web],
                effect: RuleEffect::Allow {
                    functions,
                    max_session_secs: 3600,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(now() + 86_400),
                schedule: None,
            },
        )
        .await
        .unwrap();
        self.policies.reload(&self.pool, now()).await.unwrap();
        right
    }

    /// Where Ostena sends the browser that brings a request, `more` added.
    async fn authorize(&self, more: &str) -> String {
        let challenge = URL_SAFE_NO_PAD.encode(sha256::digest(VERIFIER.as_bytes()));
        let path = format!(
            "/api/v1/federation/oidc/authorize?client_id={}&redirect_uri=https%3A%2F%2F\
             wiki.example%2Fcallback&response_type=code&scope=openid&state=st%26te&nonce=n1\
             &code_challenge={challenge}&code_challenge_method=S256{more}",
            self.client_id
        );
        // As a browser that comes from the application: no cookie.
        let reply = self.send(bare("GET", &path, None)).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        reply.headers["location"].to_str().unwrap().to_owned()
    }

    /// The identifier of a request the portal took.
    async fn asked(&self, more: &str) -> String {
        let location = self.authorize(more).await;
        let id = location.strip_prefix("https://core.test/#federation=");
        id.unwrap_or_else(|| panic!("{location}")).to_owned()
    }

    async fn answer(&self, cookie: &str, id: &str, account: &str) -> Reply {
        self.send(request(
            "POST",
            &format!("/api/v1/federation/requests/{id}"),
            Some(cookie),
            &format!(r#"{{"account":"{account}"}}"#),
        ))
        .await
    }

    /// The code the application gets for `amartin`.
    async fn code(&self, cookie: &str) -> String {
        let id = self.asked("").await;
        let reply = self.answer(cookie, &id, "amartin").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        let url = body["redirect_url"].as_str().unwrap();
        assert!(url.starts_with(APP), "{url}");
        assert_eq!(param(url, "state").as_deref(), Some("st&te"));
        assert_eq!(param(url, "iss").as_deref(), Some(ORIGIN));
        param(url, "code").unwrap()
    }

    /// The exchange, by the server of the application.
    async fn exchange(&self, code: &str, secret: &str, verifier: &str) -> (StatusCode, Value) {
        let body = ostena_authn::form::body(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", APP),
            ("code_verifier", verifier),
            ("client_id", &self.client_id),
            ("client_secret", secret),
        ]);
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/federation/oidc/token")
            .header("host", "core.test")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let reply = self.send(request).await;
        (reply.status, serde_json::from_slice(&reply.body).unwrap())
    }

    async fn userinfo(&self, token: &str) -> StatusCode {
        let request = Request::builder()
            .uri("/api/v1/federation/oidc/userinfo")
            .header("host", "core.test")
            .header("authorization", format!("Bearer {token}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        self.send(request).await.status
    }

    async fn events(&self, event: &str) -> i64 {
        assert!(self.recorder.flush(Duration::from_secs(5)).await);
        sqlx::query_scalar("SELECT count(*) FROM audit_record WHERE event = $1")
            .bind(event)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Why the sessions ended, in alphabetical order.
    async fn ends(&self) -> Vec<String> {
        sqlx::query_scalar("SELECT coalesce(close_reason, 'open') FROM access_session ORDER BY 1")
            .fetch_all(&self.pool)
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
fn an_application_gets_the_account_of_the_person() {
    block_on(async {
        let Some(f) = fixture("federation_flow").await else {
            return;
        };
        f.right(everything()).await;
        // What the servers of the applications read first.
        let discovery = f
            .send(bare("GET", "/.well-known/openid-configuration", None))
            .await;
        let discovery: Value = serde_json::from_slice(&discovery.body).unwrap();
        assert_eq!(discovery["issuer"], ORIGIN);
        assert_eq!(discovery["code_challenge_methods_supported"][0], "S256");
        let keys = f
            .send(bare("GET", "/api/v1/federation/oidc/keys", None))
            .await;
        let keys: Value = serde_json::from_slice(&keys.body).unwrap();
        assert_eq!(keys["keys"].as_array().unwrap().len(), 1);

        let id = f.asked("").await;
        let path = format!("/api/v1/federation/requests/{id}");
        // Nothing without a session of the portal.
        let reply = f.send(bare("GET", &path, None)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        let cookie = f.login().await;
        let reply = f.send(bare("GET", &path, Some(&cookie))).await;
        let pending: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(pending["resource"], "wiki");
        assert_eq!(pending["accounts"][0]["account"], "amartin");
        assert_eq!(pending["reauthenticate"], false);
        // In the catalogue too.
        let reply = f.send(bare("GET", "/api/v1/catalog", Some(&cookie))).await;
        let catalog = Catalog::parse(&reply.body).unwrap();
        assert_eq!(catalog.items.len(), 1);
        let start = catalog.items[0].start_url.as_deref();
        assert_eq!(start, Some("https://wiki.example/"));
        assert!(catalog.items[0].accesses[0].browser);
        // An account that is not theirs; the request stays for another.
        let reply = f.answer(&cookie, &id, "root").await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert_eq!(f.events("federation.refused").await, 1);

        let code = f.code(&cookie).await;
        assert_eq!(f.events("federation.asserted").await, 1);
        // Neither another secret nor another verifier.
        let (status, body) = f.exchange(&code, "ostena-app-wrong", VERIFIER).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid_client");
        let other = "x".repeat(43);
        let (status, body) = f.exchange(&code, &f.secret, &other).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");

        let (status, body) = f.exchange(&code, &f.secret, VERIFIER).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = claims(body["id_token"].as_str().unwrap());
        assert_eq!(token["iss"], ORIGIN);
        assert_eq!(token["aud"], f.client_id.as_str());
        assert_eq!(token["sub"], "amartin");
        assert_eq!(token["nonce"], "n1");
        assert_eq!(token["email"], "amartin@example.org");
        assert_eq!(token["name"], "Alice Martin");
        let access = body["access_token"].as_str().unwrap();
        assert_eq!(f.userinfo(access).await, StatusCode::OK);
        assert_eq!(f.userinfo("other").await, StatusCode::UNAUTHORIZED);
        assert_eq!(f.events("federation.token_issued").await, 1);

        // A second use: refused, and the token opens nothing any more.
        let (status, body) = f.exchange(&code, &f.secret, VERIFIER).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
        assert_eq!(f.userinfo(access).await, StatusCode::UNAUTHORIZED);
        assert_eq!(f.events("federation.code_replayed").await, 1);
        // Only digests in the database.
        let stored: i64 =
            sqlx::query_scalar("SELECT count(*) FROM federation_code WHERE code_sha256 = $1")
                .bind(&sha256::digest(code.as_bytes())[..])
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(stored, 1);
        f.end().await;
    });
}

#[test]
fn a_request_out_of_the_profile_opens_nothing() {
    block_on(async {
        let Some(f) = fixture("federation_refusals").await else {
            return;
        };
        let refused = |code: &str| format!("/#federation_error={code}");
        // An unknown application, or address: the browser stays here.
        let path = "/api/v1/federation/oidc/authorize?client_id=x&redirect_uri=https%3A%2F%2Fa";
        let reply = f.send(bare("GET", path, None)).await;
        assert_eq!(reply.headers["location"], refused("FED-E001").as_str());
        let path = format!(
            "/api/v1/federation/oidc/authorize?client_id={}&redirect_uri=https%3A%2F%2Fevil.example",
            f.client_id
        );
        let reply = f.send(bare("GET", &path, None)).await;
        assert_eq!(reply.headers["location"], refused("FED-E001").as_str());
        // A silent renewal: the application learns that it must ask.
        let location = f.authorize("&prompt=none").await;
        assert!(location.starts_with(APP), "{location}");
        assert_eq!(param(&location, "error").as_deref(), Some("login_required"));

        // Without right, then with one that would not be kept.
        let cookie = f.login().await;
        let id = f.asked("").await;
        let path = format!("/api/v1/federation/requests/{id}");
        f.policies.reload(&f.pool, now()).await.unwrap();
        let reply = f.send(bare("GET", &path, Some(&cookie))).await;
        let pending: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(pending["accounts"], Value::Array(Vec::new()));
        f.right(Functions::NONE).await;
        let reply = f.answer(&cookie, &id, "amartin").await;
        assert_eq!(reply.code(), "ACC-E010");
        // Given up: the application is told, the request is gone.
        let reply = f.send(request("DELETE", &path, Some(&cookie), "")).await;
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        let url = body["redirect_url"].as_str().unwrap();
        assert_eq!(param(url, "error").as_deref(), Some("access_denied"));
        let reply = f.answer(&cookie, &id, "amartin").await;
        assert_eq!(reply.code(), "FED-E003");
        assert_eq!(f.events("federation.asserted").await, 0);
        let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM access_grant")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(grants, 0);
        f.end().await;
    });
}

#[test]
fn a_new_authentication_is_asked_for() {
    block_on(async {
        let Some(f) = fixture("federation_fresh").await else {
            return;
        };
        f.right(everything()).await;
        let cookie = f.login().await;
        sqlx::query("UPDATE web_session SET authenticated_at = authenticated_at - 60")
            .execute(&f.pool)
            .await
            .unwrap();
        let id = f.asked("&prompt=login").await;
        let path = format!("/api/v1/federation/requests/{id}");
        let reply = f.send(bare("GET", &path, Some(&cookie))).await;
        let pending: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(pending["reauthenticate"], true);
        let reply = f.answer(&cookie, &id, "amartin").await;
        assert_eq!(reply.code(), "WEB-E007");
        // The request waits for it.
        let cookie = f.login().await;
        let reply = f.answer(&cookie, &id, "amartin").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        f.end().await;
    });
}

#[test]
fn the_end_of_a_session_reaches_the_application() {
    block_on(async {
        let Some(f) = fixture("federation_end").await else {
            return;
        };
        let right = f.right(everything()).await;
        let cookie = f.login().await;
        let code = f.code(&cookie).await;
        let (_, first) = f.exchange(&code, &f.secret, VERIFIER).await;
        // The application renews its tokens: one session, the same `sid`.
        let code = f.code(&cookie).await;
        let (_, second) = f.exchange(&code, &f.secret, VERIFIER).await;
        let sid = |body: &Value| claims(body["id_token"].as_str().unwrap())["sid"].clone();
        assert_eq!(sid(&first), sid(&second));
        assert_eq!(f.ends().await, ["open", "renewed"]);
        f.federation.sweep(now()).await.unwrap();
        assert_eq!(f.app.lock().unwrap().logouts.len(), 0);

        // The right goes: the session with it, and the token.
        inventory::revoke_rule(&f.pool, right).await.unwrap();
        f.policies.reload(&f.pool, now()).await.unwrap();
        ostena_core::deadlines::reevaluate(&f.pool, &f.policies, now(), |_| false)
            .await
            .unwrap();
        let access = second["access_token"].as_str().unwrap();
        assert_eq!(f.userinfo(access).await, StatusCode::UNAUTHORIZED);
        // Told again when the application did not take it.
        f.app.lock().unwrap().refusals = 1;
        f.federation.sweep(now()).await.unwrap();
        assert_eq!(f.ends().await, ["renewed", "revoked"]);
        assert_eq!(f.app.lock().unwrap().logouts.len(), 0);
        f.federation.sweep(now() + 6).await.unwrap();
        let logouts = std::mem::take(&mut f.app.lock().unwrap().logouts);
        assert_eq!(logouts.len(), 1);
        let token = logouts[0].strip_prefix("logout_token=").unwrap();
        let logout = claims(token);
        assert_eq!(logout["sid"], sid(&second));
        assert_eq!(logout["aud"], f.client_id.as_str());
        f.federation.sweep(now() + 60).await.unwrap();
        assert_eq!(f.app.lock().unwrap().logouts.len(), 0);
        assert_eq!(f.events("federation.logout_sent").await, 1);
        assert_eq!(f.events("access.session_closed").await, 2);

        // Cut by a supervisor.
        f.right(everything()).await;
        let code = f.code(&cookie).await;
        let reply = f
            .send(bare("GET", "/api/v1/supervision/sessions", Some(&cookie)))
            .await;
        let live: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(live["sessions"][0]["channel"], "federation");
        let id = live["sessions"][0]["id"].as_str().unwrap();
        let reply = f
            .send(request(
                "POST",
                &format!("/api/v1/supervision/sessions/{id}/cut"),
                Some(&cookie),
                r#"{"reason":"fin de l'intervention"}"#,
            ))
            .await;
        let cut: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(cut["delivered"], true);
        // A code not exchanged yet dies with its session.
        let (status, _) = f.exchange(&code, &f.secret, VERIFIER).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        f.federation.sweep(now()).await.unwrap();
        assert_eq!(f.app.lock().unwrap().logouts.len(), 1);
        assert_eq!(f.ends().await, ["cut", "renewed", "revoked"]);

        // The application is no longer trusted.
        f.code(&cookie).await;
        clients::remove(&f.pool, "wiki").await.unwrap();
        f.federation.sweep(now()).await.unwrap();
        assert_eq!(f.ends().await, ["cut", "renewed", "revoked", "revoked"]);
        let location = f.authorize("").await;
        assert_eq!(location, "/#federation_error=FED-E001");
        f.end().await;
    });
}

const ENTITY: &str = "https://forge.example/saml";
const ACS: &str = "https://forge.example/acs";
const IDP: &str = "https://core.test/api/v1/federation/saml/metadata";
const SSO: &str = "https://core.test/api/v1/federation/saml/sso";

/// The value of the hidden field `name` of a page.
fn hidden(page: &str, name: &str) -> Option<String> {
    let start = format!(r#"name="{name}" value=""#);
    let rest = &page[page.find(&start)? + start.len()..];
    Some(rest[..rest.find('"')?].replace("&amp;", "&"))
}

/// A SAML application: it signs its requests, and checks what it gets with
/// the certificate of the metadata.
struct Forge {
    key: SigningKey,
    ostena: PublicKey,
}

impl Forge {
    async fn declare(f: &Fixture) -> Self {
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let same = SigningKey::from_pkcs8(&pkcs8).unwrap();
        let signer = AssertionSigner::from_p256(same).unwrap();
        let validity = ostena_crypto::pki::Validity {
            not_before: now() - 60,
            not_after: now() + 86_400,
        };
        let certificate = signer.certificate("forge", validity).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(certificate)
        );
        clients::add_saml(
            &f.pool,
            &NewSamlClient {
                resource: "forge",
                group: "apps",
                start_url: "https://forge.example/",
                entity_id: ENTITY,
                acs_url: ACS,
                request_key: Some(&pem),
                rsa: false,
                attributes: &["name={user.display_name}".to_owned()],
            },
        )
        .await
        .unwrap();
        inventory::add_account(&f.pool, "forge", "dev")
            .await
            .unwrap();
        let path = "/api/v1/federation/saml/metadata";
        let reply = f.send(bare("GET", path, None)).await;
        assert_eq!(reply.status, StatusCode::OK);
        let metadata = String::from_utf8(reply.body).unwrap();
        assert!(metadata.contains(&format!("entityID=\"{IDP}\"")));
        let certificate = metadata
            .split_once("<ds:X509Certificate>")
            .and_then(|(_, rest)| rest.split_once('<'))
            .unwrap()
            .0;
        let certificate = STANDARD.decode(certificate).unwrap();
        let ostena = PublicKey::from_certificate(&certificate).unwrap();
        Self { key, ostena }
    }

    /// The query of a signed request `id`.
    fn request(&self, id: &str, force: bool) -> String {
        let xml = saml::authn_request(id, now(), ENTITY, ACS, SSO, force);
        let url = saml::signed_redirect_url(SSO, "SAMLRequest", &xml, Some("to=/a&b"), &self.key)
            .unwrap();
        url.strip_prefix("https://core.test").unwrap().to_owned()
    }

    /// Where Ostena sends the browser that brings `query`.
    async fn ask(f: &Fixture, query: &str) -> String {
        let reply = f.send(bare("GET", query, None)).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        reply.headers["location"].to_str().unwrap().to_owned()
    }

    /// What the browser posts, from the page of Ostena.
    fn read(&self, reply: &Reply) -> Result<saml::Assertion, saml::SamlError> {
        assert_eq!(reply.status, StatusCode::OK);
        let policy = reply.headers["content-security-policy"].to_str().unwrap();
        assert!(policy.contains("form-action https://forge.example https://forge.example;"));
        assert!(!policy.contains("unsafe"));
        let page = std::str::from_utf8(&reply.body).unwrap();
        assert!(page.contains(&format!(r#"action="{ACS}""#)));
        assert_eq!(hidden(page, "RelayState").as_deref(), Some("to=/a&b"));
        let response = hidden(page, "SAMLResponse").unwrap();
        let keys = [self.ostena.clone()];
        let rules = saml::Rules {
            idp_entity_id: IDP,
            sp_entity_id: ENTITY,
            acs_url: ACS,
            slo_url: "",
            keys: &keys,
            algorithms: &[Algorithm::Es256],
            skew_secs: 5,
            username_attribute: None,
            display_attribute: Some("name"),
            groups_attribute: None,
        };
        saml::validate_response(&saml::decode_field(&response).unwrap(), &rules, now())
    }
}

#[test]
fn a_saml_application_gets_the_account_of_the_person() {
    block_on(async {
        let Some(f) = fixture("federation_saml").await else {
            return;
        };
        let forge = Forge::declare(&f).await;
        f.right_on("forge", "dev", everything()).await;
        let cookie = f.login().await;

        let location = Forge::ask(&f, &forge.request("_r1", false)).await;
        let id = location
            .strip_prefix("https://core.test/#federation=")
            .unwrap();
        let reply = f.answer(&cookie, id, "dev").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        let path = format!("/api/v1/federation/requests/{id}/response");
        assert_eq!(body["redirect_url"], format!("{ORIGIN}{path}"));
        assert_eq!(f.events("federation.asserted").await, 1);
        // Only the person who chose, and once.
        let reply = f.send(bare("GET", &path, None)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        let other = f.login().await;
        let reply = f.send(bare("GET", &path, Some(&other))).await;
        assert_eq!(reply.headers["location"], "/#federation_error=FED-E003");
        let reply = f.send(bare("GET", &path, Some(&cookie))).await;
        let assertion = forge.read(&reply).unwrap();
        assert_eq!(assertion.name_id, "dev");
        assert_eq!(assertion.display_name.as_deref(), Some("Alice Martin"));
        assert_eq!(assertion.in_response_to.as_deref(), Some("_r1"));
        let reply = f.send(bare("GET", &path, Some(&cookie))).await;
        assert_eq!(reply.headers["location"], "/#federation_error=FED-E003");
        assert_eq!(f.ends().await, ["open"]);

        // The person goes back.
        let location = Forge::ask(&f, &forge.request("_r2", false)).await;
        let id = location.rsplit('=').next().unwrap();
        let path = format!("/api/v1/federation/requests/{id}");
        let reply = f.send(request("DELETE", &path, Some(&cookie), "")).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let path = format!("{path}/response");
        let reply = f.send(bare("GET", &path, Some(&cookie))).await;
        assert!(matches!(
            forge.read(&reply),
            Err(saml::SamlError::Status(_))
        ));

        // A session cut before the browser came for its answer.
        let location = Forge::ask(&f, &forge.request("_r3", false)).await;
        let id = location.rsplit('=').next().unwrap();
        let reply = f.answer(&cookie, id, "dev").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        clients::remove(&f.pool, "forge").await.unwrap();
        let path = format!("/api/v1/federation/requests/{id}/response");
        let reply = f.send(bare("GET", &path, Some(&cookie))).await;
        assert_eq!(reply.headers["location"], "/#federation_error=FED-E003");
        f.end().await;
    });
}

#[test]
fn a_saml_request_that_does_not_fit_stays_at_ostena() {
    block_on(async {
        let Some(f) = fixture("federation_saml_refused").await else {
            return;
        };
        let forge = Forge::declare(&f).await;
        let error = |code: &str| format!("/#federation_error={code}");
        // Unsigned, or signed by another.
        let xml = saml::authn_request("_r1", now(), ENTITY, ACS, SSO, false);
        let unsigned = saml::redirect_url(SSO, "SAMLRequest", &xml, None);
        let unsigned = unsigned.strip_prefix("https://core.test").unwrap();
        assert_eq!(Forge::ask(&f, unsigned).await, error("FED-E004"));
        let thief = Forge {
            key: signing_key(),
            ostena: forge.ostena.clone(),
        };
        let query = thief.request("_r1", false);
        assert_eq!(Forge::ask(&f, &query).await, error("FED-E004"));
        // Unknown, then not a request at all.
        let xml = xml.replace(ENTITY, "urn:unknown");
        let unknown = saml::redirect_url(SSO, "SAMLRequest", &xml, None);
        let unknown = unknown.strip_prefix("https://core.test").unwrap();
        assert_eq!(Forge::ask(&f, unknown).await, error("FED-E001"));
        let nothing = "/api/v1/federation/saml/sso?SAMLRequest=AAAA";
        assert_eq!(Forge::ask(&f, nothing).await, error("FED-E002"));
        assert_eq!(f.events("federation.refused").await, 2);

        // By HTTP-POST from the application, once its requests are unsigned.
        clients::renew_request_key(&f.pool, "forge", None)
            .await
            .unwrap();
        let post = |xml: &str| {
            let body = ostena_authn::form::body(&[
                ("SAMLRequest", &STANDARD.encode(xml)),
                ("RelayState", "to=/a&b"),
            ]);
            Request::builder()
                .method("POST")
                .uri("/api/v1/federation/saml/sso")
                .header("host", "core.test")
                .header("origin", "https://forge.example")
                .header("sec-fetch-site", "cross-site")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Full::new(Bytes::from(body)))
                .unwrap()
        };
        let cookie = f.login().await;
        sqlx::query("UPDATE web_session SET authenticated_at = authenticated_at - 60")
            .execute(&f.pool)
            .await
            .unwrap();
        let xml = saml::authn_request("_r4", now(), ENTITY, ACS, SSO, true);
        let reply = f.send(post(&xml)).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        let location = reply.headers["location"].to_str().unwrap();
        assert!(location.starts_with("https://core.test/#federation="));
        // ForceAuthn: this very request wants the person to sign in again.
        f.right_on("forge", "dev", everything()).await;
        let id = location.rsplit('=').next().unwrap();
        let reply = f.answer(&cookie, id, "dev").await;
        assert_eq!(reply.code(), "WEB-E007");
        // A silent request: the refusal of the protocol, at once.
        let passive = xml.replace("ForceAuthn", "IsPassive");
        let reply = f.send(post(&passive)).await;
        assert!(matches!(
            forge.read(&reply),
            Err(saml::SamlError::Status(_))
        ));
        f.end().await;
    });
}
