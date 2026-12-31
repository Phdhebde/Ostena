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
use ostena_common::api::portal::{Catalog, ResourceWeb, WebAuth, WebMode};
use ostena_common::api::web::Role;
use ostena_common::config::{CoreFederationConfig, CoreLoginConfig};
use ostena_common::secret::{SecretBytes, SecretString};
use ostena_core::api::Attempts;
use ostena_core::audit::{self, Recorder};
use ostena_core::authn::PgAuthenticator;
use ostena_core::credential::{self, TotpKey};
use ostena_core::federation::clients::{self, NewClient, NewSamlClient, Reached};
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
    port: Option<u16>,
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
    app.lock().unwrap().port = Some(addr.port());
    let (id, secret) = clients::add(
        &pool,
        &NewClient {
            resource: "wiki",
            reached: Reached::Directly {
                group: "apps",
                start_url: "https://wiki.example/",
            },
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
            probes: Arc::default(),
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
                network: None,
                on_request: false,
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
        let directly = Reached::Directly {
            group: "apps",
            start_url: "https://forge.example/",
        };
        let forge = Self::trusting(f, directly).await;
        inventory::add_account(&f.pool, "forge", "dev")
            .await
            .unwrap();
        forge
    }

    async fn trusting(f: &Fixture, reached: Reached<'_>) -> Self {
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
                reached,
                entity_id: ENTITY,
                acs_url: ACS,
                request_key: Some(&pem),
                rsa: false,
                attributes: &["name={user.display_name}".to_owned()],
            },
        )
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
        self.response(&hidden(page, "SAMLResponse").unwrap())
    }

    fn response(&self, response: &str) -> Result<saml::Assertion, saml::SamlError> {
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
        saml::validate_response(&saml::decode_field(response).unwrap(), &rules, now())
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

/// An application that an agent opens, and that trusts Ostena.
struct Carried {
    agent: Uuid,
    login: Uuid,
    n: u8,
}

impl Carried {
    /// The web applications `names`, each at `https://<name>.example`, with
    /// the account `ops`, and an agent.
    async fn declare(f: &Fixture, names: &[&str]) -> Self {
        let agent = Uuid::from_bytes([0xa9; 16]);
        f.db.execute(&format!(
            "INSERT INTO agent (id, gateway_group)
                 SELECT '{agent}', id FROM gateway_group WHERE name = 'apps'"
        ))
        .await;
        for name in names {
            let web = inventory::WebSettings::of(&ResourceWeb {
                origins: vec![format!("https://{name}.example")],
                spki_sha256: vec![],
                mode: WebMode::Proxy,
                tls12: false,
                paths: vec![],
                auth: WebAuth::None {},
            })
            .unwrap();
            let target = inventory::NewTarget {
                name,
                host: &format!("{name}.example"),
                port: 443,
                group: "apps",
                ssh_host_key: None,
                rdp: None,
                vnc: None,
                web: Some(&web),
            };
            inventory::add_resource_by(&f.pool, inventory::Admin::Database, &target)
                .await
                .unwrap();
            inventory::add_account(&f.pool, name, "ops").await.unwrap();
        }
        f.login().await;
        let login: String = sqlx::query_scalar("SELECT id::text FROM login_session")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        Self {
            agent,
            login: Uuid::parse(&login).unwrap(),
            n: 0,
        }
    }

    /// A session opened by the agent on `resource`.
    async fn open(&mut self, f: &Fixture, right: Uuid, resource: &str) -> Uuid {
        self.n += 1;
        let (id, n, at) = (Uuid::from_bytes([self.n; 16]), self.n, now());
        f.db.execute(&format!(
            "INSERT INTO access_grant (jti, login_session_id, rule_id, agent_id, gateway_group,
                     resource_id, account, protocol, channel, max_session_secs, issued_at,
                     expires_at)
                 SELECT decode(repeat('{n:02x}', 16), 'hex'), '{login}', '{right}', '{agent}',
                        r.gateway_group, r.id, 'ops', 'web', 'web', 3600, {at}, {at} + 60
                   FROM resource r WHERE r.name = '{resource}';
             INSERT INTO access_session (id, jti, agent_id, opened_at, deadline_at)
                 VALUES ('{id}', decode(repeat('{n:02x}', 16), 'hex'), '{agent}', {at},
                         {at} + 3600)",
            login = self.login,
            agent = self.agent,
        ))
        .await;
        id
    }
}

/// The code of a refusal.
fn refusal<T>(result: Result<T, ostena_core::federation::flow::Refused>) -> &'static str {
    use ostena_core::federation::flow::Refused;
    match result {
        Ok(_) => "",
        Err(Refused::Federation(code, _)) => code.as_str(),
        Err(Refused::TooOld) => "too old",
        Err(e) => panic!("{e:?}"),
    }
}

#[test]
fn an_agent_carries_the_assertion_of_its_session() {
    const CALLBACK: &str = "https://grafana.example/login";
    block_on(async {
        let Some(f) = fixture("federation_carried").await else {
            return;
        };
        let mut by_agent = Carried::declare(&f, &["grafana", "other"]).await;
        let uris = [CALLBACK.to_owned()];
        let logout = format!(
            "https://127.0.0.1:{}/logout",
            f.app.lock().unwrap().port.unwrap()
        );
        let new = NewClient {
            resource: "grafana",
            reached: Reached::ByAgent,
            redirect_uris: &uris,
            logout_url: Some(&logout),
            key: None,
            pkce_required: false,
            rsa: false,
            attributes: &[],
        };
        // Its own addresses only, and a web application only.
        let abroad = ["https://wiki.example/login".to_owned()];
        for bad in [
            NewClient {
                redirect_uris: &abroad,
                ..new
            },
            NewClient {
                resource: "wiki",
                ..new
            },
        ] {
            assert!(clients::add(&f.pool, &bad).await.is_err(), "{bad:?}");
        }
        // Nor one where the agent plays an account already.
        let plays =
            |auth| format!("UPDATE resource SET web_auth = '{auth}' WHERE name = 'grafana'");
        f.db.execute(&plays("basic")).await;
        let twice = clients::add(&f.pool, &new).await.err().unwrap();
        assert!(twice.to_string().contains("--web-auth none"), "{twice}");
        f.db.execute(&plays("none")).await;
        let (client, secret) = clients::add(&f.pool, &new).await.unwrap();
        // SECRET-EXPOSURE: the test plays the application.
        #[expect(clippy::disallowed_methods)]
        let secret = secret.unwrap().expose_secret().to_owned();
        assert!(clients::add(&f.pool, &new).await.is_err(), "twice");
        assert!(
            clients::list(&f.pool)
                .await
                .unwrap()
                .iter()
                .any(|c| c.resource == "grafana" && c.by_agent)
        );
        let right = f.right_on("grafana", "ops", everything()).await;
        let session = by_agent.open(&f, right, "grafana").await;
        let elsewhere = by_agent.open(&f, right, "other").await;
        let query = |more: &str| {
            format!(
                "client_id={client}&redirect_uri=https%3A%2F%2Fgrafana.example%2Flogin\
                 &response_type=code&scope=openid&state=s1&nonce=n1{more}"
            )
        };

        // Brought by the browser of the person: refused.
        let path = format!("/api/v1/federation/oidc/authorize?{}", query(""));
        let reply = f.send(bare("GET", &path, None)).await;
        assert_eq!(reply.headers["location"], "/#federation_error=FED-E009");

        let agent = by_agent.agent;
        let carry = async |agent: Uuid, session: Uuid, query: String| {
            f.federation.carry(agent, session, false, &query).await
        };
        // Another agent, another application, one that trusts nobody, a
        // recent authentication wanted.
        let stranger = Uuid::from_bytes([1; 16]);
        assert_eq!(
            refusal(carry(stranger, session, query("")).await),
            "FED-E001"
        );
        assert_eq!(
            refusal(carry(agent, elsewhere, query("")).await),
            "FED-E001"
        );
        let wiki = query("").replace(&client.to_string(), &f.client_id);
        let wiki = wiki.replace("grafana.example%2Flogin", "wiki.example%2Fcallback");
        let wiki = wiki
            + &format!(
                "&code_challenge={}&code_challenge_method=S256",
                "A".repeat(43)
            );
        assert_eq!(refusal(carry(agent, session, wiki).await), "FED-E001");
        sqlx::query("UPDATE web_session SET authenticated_at = authenticated_at - 100")
            .execute(&f.pool)
            .await
            .unwrap();
        let old = carry(agent, session, query("&max_age=10")).await;
        assert_eq!(refusal(old), "too old");
        assert_eq!(f.events("federation.asserted").await, 0);

        let carried = carry(agent, session, query("&max_age=1000")).await.unwrap();
        assert_eq!(carried.form, None);
        assert!(carried.url.starts_with(CALLBACK), "{}", carried.url);
        assert_eq!(param(&carried.url, "state").as_deref(), Some("s1"));
        assert_eq!(f.events("federation.asserted").await, 1);
        let exchange = async |url: &str| {
            let body = ostena_authn::form::body(&[
                ("grant_type", "authorization_code"),
                ("code", &param(url, "code").unwrap()),
                ("redirect_uri", CALLBACK),
                ("client_id", &client.to_string()),
                ("client_secret", &secret),
            ]);
            let from = "127.0.0.1:9".parse().unwrap();
            let tokens = f.federation.token(&body, None, from).await;
            tokens.map(|t| claims(t.body()["id_token"].as_str().unwrap()))
        };
        let first = exchange(&carried.url).await.unwrap();
        assert_eq!(first["sub"], "ops");
        // Asked again: the same session for the application.
        let again = carry(agent, session, query("")).await.unwrap();
        assert_eq!(exchange(&again.url).await.unwrap()["sid"], first["sid"]);

        // The sweep leaves it to its agent; once over, the application is
        // told, and nothing is given any more.
        let late = carry(agent, session, query("")).await.unwrap();
        f.db.execute(&format!(
            "UPDATE access_session SET cut_at = opened_at WHERE id = '{session}'"
        ))
        .await;
        f.federation.sweep(now()).await.unwrap();
        assert_eq!(f.ends().await, ["open", "open"]);
        assert_eq!(f.app.lock().unwrap().logouts.len(), 0);
        f.db.execute(&format!(
            "UPDATE access_session SET closed_at = opened_at, close_reason = 'cut'
             WHERE id = '{session}'"
        ))
        .await;
        for _ in 0..2 {
            f.federation.sweep(now()).await.unwrap();
        }
        let logouts = std::mem::take(&mut f.app.lock().unwrap().logouts);
        assert_eq!(logouts.len(), 1);
        let token = logouts[0].strip_prefix("logout_token=").unwrap();
        assert_eq!(claims(token)["sid"], first["sid"]);
        assert!(exchange(&late.url).await.is_err());
        assert_eq!(refusal(carry(agent, session, query("")).await), "FED-E001");
        f.end().await;
    });
}

#[test]
fn an_agent_carries_a_saml_assertion() {
    block_on(async {
        let Some(f) = fixture("federation_carried_saml").await else {
            return;
        };
        let mut by_agent = Carried::declare(&f, &["forge"]).await;
        sqlx::query("UPDATE web_session SET authenticated_at = authenticated_at - 100")
            .execute(&f.pool)
            .await
            .unwrap();
        let forge = Forge::trusting(&f, Reached::ByAgent).await;
        let right = f.right_on("forge", "ops", everything()).await;
        let session = by_agent.open(&f, right, "forge").await;
        let asked = |id: &str, force: bool| {
            let request = forge.request(id, force);
            request.split_once('?').unwrap().1.to_owned()
        };
        let direct = Forge::ask(&f, &forge.request("_r0", false)).await;
        assert_eq!(direct, "/#federation_error=FED-E009");
        let carry = async |query: String| {
            f.federation
                .carry(by_agent.agent, session, false, &query)
                .await
        };
        assert_eq!(refusal(carry(asked("_r1", true)).await), "too old");
        let carried = carry(asked("_r2", false)).await.unwrap();
        assert_eq!(carried.url, ACS);
        let form = ostena_authn::form::parse(carried.form.as_deref().unwrap(), 65_536).unwrap();
        let field = |name: &str| ostena_authn::form::get(&form, name).unwrap();
        assert_eq!(field("RelayState"), "to=/a&b");
        let assertion = forge.response(field("SAMLResponse")).unwrap();
        assert_eq!(assertion.name_id, "ops");
        assert_eq!(assertion.in_response_to.as_deref(), Some("_r2"));
        assert_eq!(f.events("federation.asserted").await, 1);
        f.end().await;
    });
}

/// Internal pentest of M5 (docs/securite/grille-test-intrusion-m5.md), D3.1:
/// the address of return is the declared one, to the byte.
#[test]
fn a_neighbouring_address_of_return_gets_nothing() {
    block_on(async {
        let Some(f) = fixture("federation_pt_address").await else {
            return;
        };
        for near in [
            "https://wiki.example/callback/",
            "https://wiki.example/callback?x=1",
            "https://wiki.example/callback#x",
            "https://wiki.example/callback/../evil",
            "https://wiki.example/Callback",
            "https://WIKI.example/callback",
            "https://wiki.example:443/callback",
            "https://wiki.example:8443/callback",
            "https://wiki.example./callback",
            "https://wiki.example/",
            "https://wiki.example",
            "http://wiki.example/callback",
            "https://wiki.example@evil.example/callback",
            "https://wiki.example.evil.example/callback",
            "https://evil.example/https://wiki.example/callback",
            "javascript:alert(1)//https://wiki.example/callback",
            "",
        ] {
            let query = ostena_authn::form::body(&[
                ("client_id", &f.client_id),
                ("redirect_uri", near),
                ("response_type", "code"),
                ("scope", "openid"),
                ("nonce", "n1"),
            ]);
            // Also when it comes beside the good one.
            let good = ostena_authn::form::body(&[("redirect_uri", APP)]);
            for query in [
                query.clone(),
                format!("{query}&{good}"),
                format!("{good}&{query}"),
            ] {
                let path = format!("/api/v1/federation/oidc/authorize?{query}");
                let reply = f.send(bare("GET", &path, None)).await;
                assert_eq!(reply.status, StatusCode::SEE_OTHER, "{near}");
                let location = reply.headers["location"].to_str().unwrap();
                assert!(
                    location.starts_with("/#federation_error=FED-E00"),
                    "{near} : {location}"
                );
            }
        }
        let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM federation_request")
            .fetch_one(&f.pool)
            .await
            .unwrap();
        assert_eq!(kept, 0);
        f.end().await;
    });
}

/// D3.2 and D3.3: a stolen code serves neither another application, nor
/// without its verifier; presented many times at once, it gives one token,
/// which the others revoke.
#[test]
fn a_stolen_code_gives_nothing_and_a_replay_revokes() {
    block_on(async {
        let Some(f) = fixture("federation_pt_code").await else {
            return;
        };
        f.right(everything()).await;
        let (thief, thief_secret) = clients::add(
            &f.pool,
            &NewClient {
                resource: "thief",
                reached: Reached::Directly {
                    group: "apps",
                    start_url: "https://thief.example/",
                },
                redirect_uris: &["https://thief.example/callback".to_owned()],
                logout_url: None,
                key: None,
                pkce_required: false,
                rsa: false,
                attributes: &[],
            },
        )
        .await
        .unwrap();
        // SECRET-EXPOSURE: the test plays the other application.
        #[expect(clippy::disallowed_methods)]
        let thief_secret = thief_secret.unwrap().expose_secret().to_owned();
        let cookie = f.login().await;
        let code = f.code(&cookie).await;
        let from: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let thief = thief.to_string();
        let own = (f.client_id.as_str(), f.secret.as_str());
        for ((client, secret), address, verifier) in [
            ((thief.as_str(), thief_secret.as_str()), APP, Some(VERIFIER)),
            (own, "https://thief.example/callback", Some(VERIFIER)),
            (own, APP, None),
        ] {
            let mut fields = vec![
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", address),
                ("client_id", client),
                ("client_secret", secret),
            ];
            fields.extend(verifier.map(|v| ("code_verifier", v)));
            let body = ostena_authn::form::body(&fields);
            let got = f.federation.token(&body, None, from).await;
            assert!(got.is_err(), "{client} {address}");
        }
        assert_eq!(f.events("federation.token_issued").await, 0);

        let body = ostena_authn::form::body(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", APP),
            ("code_verifier", VERIFIER),
            ("client_id", &f.client_id),
            ("client_secret", &f.secret),
        ]);
        let mut racing = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let (federation, body) = (f.federation.clone(), body.clone());
            racing.spawn(async move {
                let tokens = federation.token(&body, None, from).await.ok()?;
                Some(tokens.body()["access_token"].as_str().unwrap().to_owned())
            });
        }
        let tokens: Vec<_> = racing.join_all().await.into_iter().flatten().collect();
        assert_eq!(tokens.len(), 1);
        assert_eq!(f.userinfo(&tokens[0]).await, StatusCode::UNAUTHORIZED);
        assert_eq!(f.events("federation.token_issued").await, 1);
        assert_eq!(f.events("federation.code_replayed").await, 7);
        f.end().await;
    });
}

/// D3.4: the proof of an application that signs is its own, and serves once.
#[test]
fn a_signed_proof_serves_once() {
    block_on(async {
        let Some(f) = fixture("federation_pt_proof").await else {
            return;
        };
        let (key, pkcs8) = SigningKey::generate().unwrap();
        let signer = AssertionSigner::from_p256(SigningKey::from_pkcs8(&pkcs8).unwrap()).unwrap();
        let (id, none) = clients::add(
            &f.pool,
            &NewClient {
                resource: "signs",
                reached: Reached::Directly {
                    group: "apps",
                    start_url: "https://signs.example/",
                },
                redirect_uris: &["https://signs.example/callback".to_owned()],
                logout_url: None,
                key: Some(&key.verifying_key()),
                pkce_required: false,
                rsa: false,
                attributes: &[],
            },
        )
        .await
        .unwrap();
        assert!(none.is_none(), "no secret beside the key");
        let id = id.to_string();
        let jwt = |alg: &str, jti: &str| {
            let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
            let text = format!(
                "{}.{}",
                part(serde_json::json!({ "alg": alg })),
                part(serde_json::json!({"iss": id, "sub": id, "aud": ORIGIN,
                                        "exp": now() + 60, "jti": jti}))
            );
            let signature = match alg {
                "none" => String::new(),
                _ => URL_SAFE_NO_PAD.encode(signer.sign(text.as_bytes()).unwrap()),
            };
            format!("{text}.{signature}")
        };
        let from: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let present = async |proof: &[(&str, &str)]| {
            let mut fields = vec![
                ("grant_type", "authorization_code"),
                ("code", "unknown"),
                ("redirect_uri", "https://signs.example/callback"),
                ("client_id", id.as_str()),
            ];
            fields.extend(proof);
            let body = ostena_authn::form::body(&fields);
            f.federation.token(&body, None, from).await.err().unwrap()
        };
        let assertion = async |token: &str| {
            present(&[
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", token),
            ])
            .await
            .to_string()
        };
        // Taken: only the code is wrong. Then the same one again.
        let good = jwt("ES256", "j1");
        let taken = assertion(&good).await;
        let refused = assertion(&good).await;
        assert_ne!(taken, refused);
        assert_eq!(assertion(&jwt("ES256", "j2")).await, taken);
        // Another algorithm, no signature, or a secret instead of the key.
        for alg in ["none", "HS256", "RS256"] {
            assert_eq!(assertion(&jwt(alg, alg)).await, refused, "{alg}");
        }
        let secret = present(&[("client_secret", "x")]).await;
        assert_eq!(secret.to_string(), refused);
        f.end().await;
    });
}

/// D3.7: a page of another origin neither answers for the person nor shows
/// them the portal in a frame.
#[test]
fn a_hostile_page_answers_nothing_for_the_person() {
    block_on(async {
        let Some(f) = fixture("federation_pt_page").await else {
            return;
        };
        f.right(everything()).await;
        let cookie = f.login().await;
        let id = f.asked("").await;
        let path = format!("/api/v1/federation/requests/{id}");
        for (method, body) in [("POST", r#"{"account":"amartin"}"#), ("DELETE", "")] {
            for origin in [Some("https://evil.example"), Some("null"), None] {
                let mut hostile = request(method, &path, Some(&cookie), body);
                hostile.headers_mut().remove("origin");
                hostile.headers_mut().remove("sec-fetch-site");
                if let Some(origin) = origin {
                    let value = hyper::header::HeaderValue::from_static(origin);
                    hostile.headers_mut().insert("origin", value);
                }
                let reply = f.send(hostile).await;
                assert_eq!(reply.code(), "WEB-E002", "{method} {origin:?}");
            }
        }
        assert_eq!(f.events("federation.asserted").await, 0);
        let reply = f.send(bare("GET", "/", None)).await;
        let policy = reply.headers["content-security-policy"].to_str().unwrap();
        assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
        // Still there for the person.
        let reply = f.answer(&cookie, &id, "amartin").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        f.end().await;
    });
}

/// D3.8: the requests nobody answers are bounded, and those who are already
/// in do not suffer from it.
#[test]
fn too_many_requests_leave_the_open_sessions_alone() {
    block_on(async {
        let Some(f) = fixture("federation_pt_flood").await else {
            return;
        };
        f.right(everything()).await;
        let cookie = f.login().await;
        let code = f.code(&cookie).await;
        f.db.execute(&format!(
            "INSERT INTO federation_request (id, client_id, redirect_uri, nonce, created_at,
                                             expires_at)
             SELECT gen_random_uuid(), '{}', '{APP}', 'n', {at}, {at} + 600
               FROM generate_series(1, 4096)",
            f.client_id,
            at = now(),
        ))
        .await;
        assert_eq!(f.authorize("").await, "/#federation_error=FED-E008");
        let (status, body) = f.exchange(&code, &f.secret, VERIFIER).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let token = body["access_token"].as_str().unwrap();
        assert_eq!(f.userinfo(token).await, StatusCode::OK);
        // They leave by themselves.
        f.db.execute("UPDATE federation_request SET created_at = 1, expires_at = 2")
            .await;
        f.asked("").await;
        f.end().await;
    });
}

/// D4.3 and D4.5: an answer goes to the declared address only, and what the
/// request says is text in the page of Ostena.
#[test]
fn a_hostile_saml_request_neither_moves_nor_writes_the_answer() {
    block_on(async {
        let Some(f) = fixture("federation_pt_saml").await else {
            return;
        };
        let forge = Forge::declare(&f).await;
        clients::renew_request_key(&f.pool, "forge", None)
            .await
            .unwrap();
        let ask = async |xml: &str, relay: &str| {
            let url = saml::redirect_url(SSO, "SAMLRequest", xml, Some(relay));
            let query = url.strip_prefix("https://core.test").unwrap().to_owned();
            f.send(bare("GET", &query, None)).await
        };
        let good = saml::authn_request("_r1", now(), ENTITY, ACS, SSO, false);
        for (from, to) in [
            (ACS, "https://evil.example/acs"),
            (ACS, "https://forge.example/acs2"),
            (SSO, "https://evil.example/sso"),
        ] {
            let moved = good.replace(from, to);
            assert_ne!(moved, good);
            let reply = ask(&moved, "x").await;
            let location = reply.headers["location"].to_str().unwrap();
            assert!(
                location.starts_with("/#federation_error=FED-E00"),
                "{to} : {location}"
            );
        }
        // The page is served at once for a silent request.
        let passive = saml::authn_request("_r2", now(), ENTITY, ACS, SSO, true)
            .replace("ForceAuthn", "IsPassive");
        let relay = r#""><script>alert(1)</script><input name="x' onfocus=a"#;
        let reply = ask(&passive, relay).await;
        assert_eq!(reply.status, StatusCode::OK);
        let page = std::str::from_utf8(&reply.body).unwrap();
        assert_eq!(page.matches("<script>").count(), 1, "{page}");
        assert_eq!(page.matches("<input").count(), 2, "{page}");
        let policy = reply.headers["content-security-policy"].to_str().unwrap();
        assert!(policy.contains("default-src 'none'"), "{policy}");
        assert!(!policy.contains("unsafe"), "{policy}");
        // An identifier that would be markup is no identifier.
        let marked = passive.replace("_r2", "_r&quot;&gt;&lt;x");
        assert_ne!(marked, passive);
        let reply = ask(&marked, "x").await;
        if reply.status == StatusCode::OK {
            let page = std::str::from_utf8(&reply.body).unwrap();
            assert!(!page.contains("<x"), "{page}");
            let response = hidden(page, "SAMLResponse").unwrap();
            assert!(matches!(
                forge.response(&response),
                Err(saml::SamlError::Status(_))
            ));
        } else {
            let location = reply.headers["location"].to_str().unwrap();
            assert!(location.starts_with("/#federation_error="), "{location}");
        }
        f.end().await;
    });
}
