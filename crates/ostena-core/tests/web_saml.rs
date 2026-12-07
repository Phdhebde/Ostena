//! SAML 2.0 logins of the portal on a real PostgreSQL server (ADR-0021,
//! sources fédérées): the request by HTTP-Redirect, the response posted
//! cross-site to the assertion consumer service and bound to the flow of
//! its browser, the user provisioned as `source/identifier`, the replay of
//! an assertion, the flow initiated by the provider (off by default), and
//! the logouts both ways.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;
mod web_stub;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{TestDb, block_on};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use ostena_authn::Algorithm;
use ostena_authn::saml::testing::{attribute, logout_request, response, sign};
use ostena_common::api::web::{
    LogoutRedirect, ProviderKind, ProviderList, SessionInfo, SsoRedirect,
};
use ostena_common::config::{CoreLoginConfig, SamlSourceConfig};
use ostena_common::secret::SecretBytes;
use ostena_core::api::Attempts;
use ostena_core::audit::{self, Recorder};
use ostena_core::authn::PgAuthenticator;
use ostena_core::credential::TotpKey;
use ostena_core::identity::saml::{SamlProvider, SamlProviders};
use ostena_core::ssh_ca::SshAuthorities;
use ostena_core::web::pg::PgWebBackend;
use ostena_core::web::{WebListener, WebSettings};
use ostena_crypto::assertion::testing::IssuerKey;
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use ostena_crypto::tls::{self, WebGroups};
use sqlx::PgPool;
use web_stub::{Connection, ORIGIN, Reply, request};

const IDP: &str = "https://idp.test/saml";
const SP: &str = "https://core.test/api/v1/sso/saml/metadata";
const ACS: &str = "https://core.test/api/v1/sso/saml/acs";
const FLOW: &str = "__Host-ostena_saml";
const SESSION: &str = "__Host-ostena_session";

fn now() -> u64 {
    ostena_grant::unix_now()
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    recorder: Arc<Recorder>,
    pki: TestPki,
    listener: WebListener,
    key: IssuerKey,
    key_file: std::path::PathBuf,
}

fn login_settings() -> CoreLoginConfig {
    toml::from_str(
        "listen = \"127.0.0.1:0\"\ntotp_key = { credential = \"totp.key\" }\n\
         ssh_hosts = [\"bastion.lab\"]\nmax_failures = 3\nlockout_minutes = 15\n",
    )
    .unwrap()
}

async fn fixture(test: &str, idp_initiated: bool) -> Option<Fixture> {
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
        totp_key,
        &login_settings(),
    )
    .with_refusal_floor(Duration::ZERO);

    let key = IssuerKey::p256();
    let key_file = std::env::temp_dir().join(format!(
        "ostena-{test}-{}.pem",
        u64::from_le_bytes(ostena_crypto::rand::array::<8>().unwrap())
    ));
    std::fs::write(&key_file, key.public_pem()).unwrap();
    let config: SamlSourceConfig = toml::from_str(&format!(
        r#"
name = "adfs"
label = "Annuaire SAML"
idp_entity_id = "{IDP}"
sso_url = "https://idp.test/sso"
slo_url = "https://idp.test/slo"
idp_certificate = '{}'
groups_attribute = "groups"
strong_authn_contexts = ["urn:mfa"]
allow_idp_initiated = {idp_initiated}
groups = [{{ claim = "g-admins", group = "admins" }}]
"#,
        key_file.display()
    ))
    .unwrap();
    let provider = SamlProvider::new(&config, None).unwrap();
    let providers = Arc::new(SamlProviders::from_providers(vec![Arc::new(provider)]));

    let pki = TestPki::new("web-saml").unwrap();
    let server = pki.server(&["core.test"]).unwrap();
    let backend = Arc::new(PgWebBackend::new(Arc::new(auth)).with_saml(providers));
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
        key,
        key_file,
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

/// The XML of a message sent by HTTP-Redirect: the field `field` of `url`,
/// base64, then DEFLATE in stored blocks (what the core writes).
fn redirected(url: &str, field: &str) -> String {
    let query = url.split_once('?').unwrap().1;
    let fields = ostena_authn::form::parse(query, 64 * 1024).unwrap();
    let raw = STANDARD
        .decode(ostena_authn::form::get(&fields, field).unwrap())
        .unwrap();
    let (mut out, mut at) = (Vec::new(), 0);
    loop {
        let last = raw[at] & 1 == 1;
        assert_eq!(raw[at] & 0b110, 0, "stored block expected");
        let len = usize::from(u16::from_le_bytes([raw[at + 1], raw[at + 2]]));
        out.extend_from_slice(&raw[at + 5..at + 5 + len]);
        at += 5 + len;
        if last {
            break;
        }
    }
    String::from_utf8(out).unwrap()
}

/// The value of the attribute `name` in `xml`.
fn attribute_of(xml: &str, name: &str) -> String {
    let start = xml.find(&format!(" {name}=\"")).unwrap() + name.len() + 3;
    xml[start..].split('"').next().unwrap().to_owned()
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

    async fn get(&self, path: &str) -> Reply {
        let request = Request::builder()
            .method("GET")
            .uri(path)
            .header("host", "core.test")
            .body(Full::new(Bytes::new()))
            .unwrap();
        self.connect().await.send(request).await
    }

    /// A form posted cross-site by the page of the provider, with the
    /// cookies `cookies` (those the browser sends on such a `POST`).
    async fn post(&self, path: &str, fields: &[(&str, &str)], cookies: &[(&str, &str)]) -> Reply {
        let body = ostena_authn::form::body(fields);
        let mut builder = Request::builder()
            .method("POST")
            .uri(path)
            .header("host", "core.test")
            .header("origin", "https://idp.test")
            .header("sec-fetch-site", "cross-site")
            .header("content-type", "application/x-www-form-urlencoded");
        if !cookies.is_empty() {
            let text: Vec<String> = cookies.iter().map(|(n, v)| format!("{n}={v}")).collect();
            builder = builder.header("cookie", text.join("; "));
        }
        self.connect()
            .await
            .send(builder.body(Full::new(Bytes::from(body))).unwrap())
            .await
    }

    /// A login started at the core: the ID of its request and its cookie.
    async fn start(&self) -> (String, String) {
        let reply = self.get("/api/v1/sso/saml/start?source=adfs").await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.code());
        let url = location(&reply);
        assert!(
            url.starts_with("https://idp.test/sso?SAMLRequest="),
            "{url}"
        );
        let header = reply.headers["set-cookie"].to_str().unwrap();
        assert!(header.contains("SameSite=None") && header.contains("HttpOnly"));
        let request = redirected(&url, "SAMLRequest");
        assert_eq!(attribute_of(&request, "AssertionConsumerServiceURL"), ACS);
        assert!(request.contains(&format!("<saml:Issuer>{SP}</saml:Issuer>")));
        (
            attribute_of(&request, "ID"),
            set_cookie(&reply, FLOW).unwrap(),
        )
    }

    /// A signed response of the provider for `request` (unsolicited if
    /// `None`), its assertion `assertion_id`, in base64.
    fn response(&self, request: Option<&str>, assertion_id: &str, context: &str) -> String {
        let attrs = attribute("groups", &["g-admins"]);
        let doc = response(
            IDP,
            SP,
            ACS,
            request,
            "JDupont@corp.example",
            &attrs,
            now(),
            context,
        )
        .replace("_assert1", assertion_id);
        STANDARD.encode(sign(&doc, assertion_id, &self.key, Algorithm::Es256))
    }

    async fn acs(&self, response: &str, flow: Option<&str>) -> Reply {
        let cookies: Vec<(&str, &str)> = flow.map(|c| (FLOW, c)).into_iter().collect();
        self.post(
            "/api/v1/sso/saml/acs",
            &[("SAMLResponse", response)],
            &cookies,
        )
        .await
    }

    /// A whole login with a strong authentication: the session cookie.
    async fn login(&self, assertion_id: &str) -> String {
        let (request, flow) = self.start().await;
        let reply = self
            .acs(
                &self.response(Some(&request), assertion_id, "urn:mfa"),
                Some(&flow),
            )
            .await;
        assert_eq!(location(&reply), "/?sso=ok", "{}", reply.code());
        assert_eq!(set_cookie(&reply, FLOW).as_deref(), Some(""));
        set_cookie(&reply, SESSION).unwrap()
    }

    async fn session(&self, cookie: &str) -> Reply {
        self.connect()
            .await
            .send(web_stub::bare("GET", "/api/v1/session", Some(cookie)))
            .await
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
        let _ = std::fs::remove_file(&self.key_file);
    }
}

#[test]
fn a_saml_login_bound_to_its_browser() {
    block_on(async {
        let Some(f) = fixture("web_saml_login", false).await else {
            return;
        };
        let list = ProviderList::parse(&f.get("/api/v1/sso/providers").await.body).unwrap();
        assert_eq!(list.providers.len(), 1);
        assert_eq!(list.providers[0].kind, ProviderKind::Saml);
        assert_eq!(list.providers[0].label, "Annuaire SAML");

        // A strong authentication at the provider: the session is open.
        let cookie = f.login("_a1").await;
        let info = SessionInfo::parse(&f.session(&cookie).await.body).unwrap();
        assert!(!info.second_factor_pending);
        assert_eq!(info.identity_source.as_deref(), Some("adfs"));
        assert_eq!(info.username, "adfs/jdupont");
        assert_eq!(f.count("login.federated").await, 1);
        assert_eq!(f.count("login.succeeded").await, 1);
        let groups: Vec<String> = sqlx::query_scalar(
            "SELECT g.name FROM user_group g JOIN user_group_member m ON m.group_id = g.id
             JOIN app_user u ON u.id = m.user_id WHERE u.name = 'adfs/jdupont'",
        )
        .fetch_all(&f.pool)
        .await
        .unwrap();
        assert_eq!(groups, ["admins"]);

        // The response of another browser's flow, or without a flow: SSO-E002.
        let (request, _) = f.start().await;
        let (_, other) = f.start().await;
        let answer = f.response(Some(&request), "_a2", "urn:mfa");
        let reply = f.acs(&answer, Some(&other)).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E002");
        assert!(set_cookie(&reply, SESSION).is_none());
        let reply = f.acs(&answer, None).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E002");
        // Unsolicited: refused by default.
        let reply = f.acs(&f.response(None, "_a3", "urn:mfa"), None).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E002");
        // Altered after its signature: SSO-E006.
        let (request, flow) = f.start().await;
        let forged = f.response(Some(&request), "_a4", "urn:mfa");
        let mut xml = String::from_utf8(STANDARD.decode(&forged).unwrap()).unwrap();
        xml = xml.replace("JDupont@corp.example", "admin@corp.example");
        let reply = f.acs(&STANDARD.encode(xml), Some(&flow)).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E006");
        // Not a form, or not base64: SSO-E005.
        let reply = f
            .post("/api/v1/sso/saml/acs", &[("SAMLResponse", "%%%")], &[])
            .await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E005");
        assert!(f.count("login.refused").await >= 4);
        // A federated refusal names no one in clear (ADR-0016, amendment
        // of 2026-12-07).
        assert!(
            ostena_core::testing::unknown_refusals(&f.pool)
                .await
                .iter()
                .all(|r| !r.3)
        );

        // Without a strong authentication, the second factor is due, and
        // this user has none enrolled.
        let (request, flow) = f.start().await;
        let weak = f.response(Some(&request), "_a5", "urn:password");
        let reply = f.acs(&weak, Some(&flow)).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E010");
        f.end().await;
    });
}

#[test]
fn a_saml_session_authenticates_again_with_force_authn() {
    block_on(async {
        let Some(f) = fixture("web_saml_reauthenticate", false).await else {
            return;
        };
        let cookie = f.login("_a1").await;
        let info = SessionInfo::parse(&f.session(&cookie).await.body).unwrap();
        let again = || async {
            let reply = f
                .connect()
                .await
                .send(request(
                    "POST",
                    "/api/v1/sso/reauthenticate",
                    Some(&cookie),
                    "",
                ))
                .await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
            let url = SsoRedirect::parse(&reply.body).unwrap().redirect_url;
            let sent = redirected(&url, "SAMLRequest");
            assert_eq!(attribute_of(&sent, "ForceAuthn"), "true");
            (attribute_of(&sent, "ID"), set_cookie(&reply, FLOW).unwrap())
        };
        // An authentication older than the request: refused.
        let (id, flow) = again().await;
        let old = f.response(Some(&id), "_a2", "urn:mfa");
        let doc = String::from_utf8(STANDARD.decode(&old).unwrap()).unwrap();
        let at = attribute_of(&doc, "AuthnInstant");
        let attrs = attribute("groups", &["g-admins"]);
        let stale = response(
            IDP,
            SP,
            ACS,
            Some(&id),
            "JDupont@corp.example",
            &attrs,
            now(),
            "urn:mfa",
        )
        .replace("_assert1", "_a3")
        .replace(
            &format!("AuthnInstant=\"{at}\""),
            "AuthnInstant=\"2020-01-01T00:00:00Z\"",
        );
        let stale = STANDARD.encode(sign(&stale, "_a3", &f.key, Algorithm::Es256));
        let reply = f.acs(&stale, Some(&flow)).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E007");

        // A fresh one: the same login session, a new cookie value.
        let (id, flow) = again().await;
        let reply = f
            .acs(&f.response(Some(&id), "_a4", "urn:mfa"), Some(&flow))
            .await;
        assert_eq!(location(&reply), "/?sso=ok", "{}", reply.code());
        let renewed = set_cookie(&reply, SESSION).unwrap();
        assert_ne!(renewed, cookie);
        assert_eq!(f.session(&cookie).await.code(), "WEB-E001");
        let now_info = SessionInfo::parse(&f.session(&renewed).await.body).unwrap();
        assert_eq!(now_info.login_session, info.login_session);
        assert_eq!(f.count("web_session.reauthenticated").await, 1);
        assert_eq!(f.count("login.succeeded").await, 1);
        f.end().await;
    });
}

#[test]
fn unsolicited_responses_are_used_once() {
    block_on(async {
        let Some(f) = fixture("web_saml_unsolicited", true).await else {
            return;
        };
        let unsolicited = f.response(None, "_u1", "urn:mfa");
        let reply = f.acs(&unsolicited, None).await;
        assert_eq!(location(&reply), "/?sso=ok", "{}", reply.code());
        // The same assertion again: a replay.
        let reply = f.acs(&unsolicited, None).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E008");
        // A response to a request still needs the flow of its browser.
        let (request, _) = f.start().await;
        let reply = f
            .acs(&f.response(Some(&request), "_u2", "urn:mfa"), None)
            .await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E002");
        f.end().await;
    });
}

#[test]
fn logouts_go_both_ways() {
    block_on(async {
        let Some(f) = fixture("web_saml_logout", false).await else {
            return;
        };
        // The core logs out: the browser goes to the provider with a
        // logout request of the session.
        let cookie = f.login("_l1").await;
        let reply = f
            .connect()
            .await
            .send(request("DELETE", "/api/v1/session", Some(&cookie), ""))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.code());
        let url = LogoutRedirect::parse(&reply.body).unwrap().logout_url;
        assert!(
            url.starts_with("https://idp.test/slo?SAMLRequest="),
            "{url}"
        );
        let sent = redirected(&url, "SAMLRequest");
        assert!(sent.contains("<saml:NameID>JDupont@corp.example</saml:NameID>"));
        assert!(sent.contains("<samlp:SessionIndex>_session1</samlp:SessionIndex>"));
        assert_eq!(f.count("identity.logout_propagated").await, 1);
        // The answer of the provider comes back: to the portal.
        assert_eq!(
            location(&f.get("/api/v1/sso/saml/slo?SAMLResponse=x").await),
            "/"
        );
        let reply = f
            .post("/api/v1/sso/saml/slo", &[("SAMLResponse", "eA==")], &[])
            .await;
        assert_eq!(location(&reply), "/");

        // The provider logs out: the session is revoked, and the browser
        // goes back to the provider with the answer of the core.
        let cookie = f.login("_l2").await;
        let doc = logout_request(
            IDP,
            "_lr1",
            "JDupont@corp.example",
            Some("_session1"),
            now(),
        );
        let signed = STANDARD.encode(sign(&doc, "_lr1", &f.key, Algorithm::Es256));
        let fields = [("SAMLRequest", signed.as_str()), ("RelayState", "r1")];
        let reply = f.post("/api/v1/sso/saml/slo", &fields, &[]).await;
        let url = location(&reply);
        assert!(
            url.starts_with("https://idp.test/slo?SAMLResponse="),
            "{url}"
        );
        assert!(url.ends_with("&RelayState=r1"));
        let answer = redirected(&url, "SAMLResponse");
        assert_eq!(attribute_of(&answer, "InResponseTo"), "_lr1");
        assert_eq!(f.session(&cookie).await.code(), "WEB-E001");
        let revoked_by: String = sqlx::query_scalar(
            "SELECT revoked_by FROM login_session WHERE revoked_at IS NOT NULL
             ORDER BY revoked_at DESC LIMIT 1",
        )
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(revoked_by, "idp:adfs");
        // The same request again: a replay. Unsigned: refused.
        let reply = f.post("/api/v1/sso/saml/slo", &fields, &[]).await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E008");
        let unsigned = STANDARD.encode(logout_request(IDP, "_lr2", "x", None, now()));
        let reply = f
            .post("/api/v1/sso/saml/slo", &[("SAMLRequest", &unsigned)], &[])
            .await;
        assert_eq!(location(&reply), "/?sso_error=SSO-E006");
        f.end().await;
    });
}
