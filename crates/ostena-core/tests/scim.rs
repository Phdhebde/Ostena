//! Inbound SCIM 2.0 (ADR-0040, section 9) over HTTPS on a PostgreSQL
//! server, as the service role: what a client may and may not change, the
//! tokens, the mass departure guard, the logins of the people it announced,
//! and a departure that cuts an open session.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    reason = "test helpers and scenarios"
)]

mod common;

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{TestDb, block_on};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use ostena_audit::Record;
use ostena_common::config::CoreConfig;
use ostena_common::secret::SecretString;
use ostena_core::audit::{self, Recorder};
use ostena_core::cache::AgentCache;
use ostena_core::identity::federated::{Asserted, provision};
use ostena_core::scim::ScimListener;
use ostena_core::scim::clients;
use ostena_core::scim::store::Provisioner;
use ostena_core::server::{Keys, RunningCore, StartInfo};
use ostena_core::store::PgStore;
use ostena_core::{inventory, login};
use ostena_crypto::p256::SigningKey;
use ostena_crypto::pki::testing::{TestPki, valid};
use ostena_crypto::pki::{pem_certificate, pem_private_key};
use ostena_crypto::tls::{self, ClientAuth, Identity, ServerName, TrustAnchor};
use ostena_tunnel::Uuid;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const SOURCES: [&str; 2] = ["entra", "okta"];

fn now() -> u64 {
    ostena_grant::unix_now()
}

fn free_port() -> u16 {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Two federated sources, `entra` with two group rules, and SCIM; `extra`
/// goes to `[scim]`.
fn config(port: u16, extra: &str) -> CoreConfig {
    let source = |name: &str, rules: &str| {
        format!(
            "[[identity.oidc]]\nname = \"{name}\"\nissuer = \"https://{name}.example\"\n\
             client_id = \"ostena\"\nclient_secret = {{ credential = \"{name}.secret\" }}\n\
             authorization_endpoint = \"https://{name}.example/authorize\"\n\
             token_endpoint = \"https://{name}.example/token\"\n\
             jwks_uri = \"https://{name}.example/keys\"\n\
             ca_bundle = \"/unused/{name}.pem\"\ngroups_claim = \"groups\"\n{rules}"
        )
    };
    let rule = |claim: &str, group: &str| {
        format!("[[identity.oidc.groups]]\nclaim = \"{claim}\"\ngroup = \"{group}\"\n")
    };
    let text = format!(
        "tunnel_listen = \"127.0.0.1:{port}\"\n\
         enrollment_listen = \"127.0.0.1:{}\"\n\
         tls_root_ca = \"/unused/root.pem\"\n\
         tls_certificate = \"/unused/server.pem\"\n\
         tls_private_key = {{ credential = \"server.key\" }}\n\
         issuing_certificate = \"/unused/issuing.pem\"\n\
         issuing_private_key = {{ credential = \"issuing.key\" }}\n\
         grant_signing_key = {{ credential = \"grant.key\" }}\n\
         [audit]\nsigning_key = {{ credential = \"audit.key\" }}\nhead_interval_secs = 1\n\
         [scim]\nlisten = \"127.0.0.1:0\"\nurl = \"https://scim.example\"\n{extra}\n{}{}",
        free_port(),
        source(
            "entra",
            &(rule("Bastion Admins", "admins") + &rule("grp-ops", "ops"))
        ),
        source("okta", &rule("Bastion Admins", "admins")),
    );
    toml::from_str(&text)
        .map_err(|e| e.message().to_owned())
        .unwrap()
}

/// The listener on a migrated database, and the token of a client of
/// `entra`.
struct Fixture {
    pool: PgPool,
    recorder: Arc<Recorder>,
    root: TrustAnchor,
    addr: SocketAddr,
    listener: ScimListener,
    token: String,
}

fn text(token: &SecretString) -> String {
    // SECRET-EXPOSURE: test only, the token given to the provider.
    #[expect(clippy::disallowed_methods)]
    token.expose_secret().to_owned()
}

impl Fixture {
    async fn new(db: &TestDb, extra: &str) -> Self {
        db.migrate().await;
        let pool = db.pool().await;
        audit::ensure_genesis(&pool).await.unwrap();
        let recorder = Arc::new(Recorder::new());
        let pki = TestPki::new("scim").unwrap();
        let config = config(8443, extra);
        let listener = listen(&pki, &config, &pool, &recorder).await;
        let token = clients::create(&pool, "entra", "entra", &SOURCES, &[], 30)
            .await
            .unwrap();
        Self {
            pool,
            recorder,
            root: pki.root_anchor(),
            addr: listener.local_addr(),
            listener,
            token: text(&token),
        }
    }

    async fn send(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        send(self.addr, &self.root, Some(&self.token), method, path, body).await
    }

    async fn user(&self, name: &str, external_id: &str) -> String {
        let (status, user) = self
            .send("POST", "/Users", Some(person(name, external_id)))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{user}");
        user["id"].as_str().unwrap().to_owned()
    }

    async fn group(&self, name: &str, members: &[&str]) -> String {
        let members: Vec<Value> = members.iter().map(|m| json!({ "value": m })).collect();
        let body = json!({ "schemas": [GROUP], "displayName": name, "members": members });
        let (status, group) = self.send("POST", "/Groups", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{group}");
        group["id"].as_str().unwrap().to_owned()
    }

    /// The groups of the core of a user.
    async fn groups_of(&self, id: &str) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT g.name FROM user_group_member m JOIN user_group g ON g.id = m.group_id
             WHERE m.user_id = $1::uuid ORDER BY g.name",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }

    async fn records(&self, event: &str) -> Vec<Record> {
        let bodies: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT body FROM audit_record WHERE event = $1 ORDER BY seq")
                .bind(event)
                .fetch_all(&self.pool)
                .await
                .unwrap();
        bodies.iter().map(|b| Record::decode(b).unwrap()).collect()
    }

    /// Closes everything, so that the database can be dropped.
    async fn stop(self) {
        self.listener.close();
        self.pool.close().await;
    }
}

async fn listen(
    pki: &TestPki,
    config: &CoreConfig,
    pool: &PgPool,
    recorder: &Arc<Recorder>,
) -> ScimListener {
    let server = pki.server(&["core.test", "127.0.0.1"]).unwrap();
    let tls = tls::server_config(&server, ClientAuth::None, &[b"http/1.1"]).unwrap();
    let provisioner = Provisioner::new(config, pool.clone(), recorder.clone()).unwrap();
    ScimListener::bind(config.scim.as_ref().unwrap(), tls, provisioner)
        .await
        .unwrap()
}

fn person(name: &str, external_id: &str) -> Value {
    json!({
        "schemas": [USER, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
        "userName": format!("{name}@corp.example"),
        "externalId": external_id,
        "displayName": format!("Personne {name}"),
        "active": true,
        "emails": [{ "primary": true, "type": "work", "value": format!("{name}@corp.example") }],
        "password": "never-kept",
        "roles": [{ "value": "admin" }],
        "entitlements": [{ "value": "access" }],
    })
}

fn patch(operations: &Value) -> Value {
    json!({ "schemas": [PATCH], "Operations": operations })
}

fn set_active(active: bool) -> Value {
    patch(&json!([{ "op": "Replace", "path": "active", "value": active }]))
}

async fn send(
    addr: SocketAddr,
    root: &TrustAnchor,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let body = body.map(|b| b.to_string().into_bytes());
    let kind = body
        .as_ref()
        .map(|_| "application/scim+json; charset=utf-8");
    raw(
        addr,
        root,
        token,
        method,
        path,
        kind,
        body.unwrap_or_default(),
    )
    .await
}

async fn raw(
    addr: SocketAddr,
    root: &TrustAnchor,
    token: Option<&str>,
    method: &str,
    path: &str,
    kind: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let config = tls::client_config(root, None, &[b"http/1.1"]).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = TlsConnector::from(config)
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(connection);
    let mut request = Request::builder()
        .method(method)
        .uri(format!("/scim/v2{path}"))
        .header("host", "scim.example");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    if let Some(kind) = kind {
        request = request.header("content-type", kind);
    }
    let response = sender
        .send_request(request.body(Full::new(Bytes::from(body))).unwrap())
        .await
        .unwrap();
    let status = response.status();
    if status == StatusCode::UNAUTHORIZED {
        assert_eq!(response.headers()["www-authenticate"], "Bearer");
    }
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    if status.as_u16() >= 400 {
        assert_eq!(value["status"], status.as_u16().to_string());
        assert_eq!(
            value["schemas"],
            json!(["urn:ietf:params:scim:api:messages:2.0:Error"])
        );
    }
    (status, value)
}

/// The stable code of an error.
fn code(body: &Value) -> &str {
    body["detail"].as_str().unwrap().split(' ').next().unwrap()
}

macro_rules! db_test {
    ($name:ident, $db:ident, $body:block) => {
        #[test]
        fn $name() {
            block_on(async {
                let Some($db) = TestDb::create(stringify!($name)).await else {
                    return;
                };
                $body
                $db.drop_database().await;
            });
        }
    };
}

db_test!(people_arrive_change_and_leave, db, {
    let f = Fixture::new(&db, "").await;
    let (status, created) = f
        .send("POST", "/Users", Some(person("JDupont", "oid-1")))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["userName"], "JDupont@corp.example");
    assert_eq!(created["displayName"], "Personne JDupont");
    assert_eq!(created["active"], true);
    assert_eq!(
        created["meta"]["location"],
        format!("https://scim.example/scim/v2/Users/{id}")
    );
    let shown = created.to_string();
    for ignored in ["never-kept", "roles", "emails", "password"] {
        assert!(!shown.contains(ignored), "{ignored}");
    }
    // An account of the source, without a role nor a credential.
    let row: (String, String, String, String) =
        sqlx::query_as("SELECT name, source, external_id, state FROM app_user WHERE id = $1::uuid")
            .bind(&id)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(
        row,
        (
            "entra/jdupont".into(),
            "entra".into(),
            "oid-1".into(),
            "active".into()
        )
    );
    assert_eq!(f.count("SELECT count(*) FROM user_role").await, 0);
    assert_eq!(f.count("SELECT count(*) FROM user_credential").await, 0);

    // Found again by the two filters the providers use, in any case.
    for filter in [
        "userName+eq+%22jdupont@CORP.example%22",
        "externalId%20eq%20%22oid-1%22",
    ] {
        let (status, found) = f
            .send("GET", &format!("/Users?filter={filter}"), None)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(found["totalResults"], 1, "{filter}");
        assert_eq!(found["Resources"][0]["id"], id.as_str());
    }
    let (_, none) = f
        .send("GET", "/Users?filter=userName+eq+%22nobody%22", None)
        .await;
    assert_eq!(
        (&none["totalResults"], &none["Resources"]),
        (&json!(0), &json!([]))
    );

    // Twice the same, or the same name for another one.
    for body in [person("jdupont", "oid-1"), person("jdupont", "oid-2")] {
        let (status, error) = f.send("POST", "/Users", Some(body)).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            (&*error["scimType"].to_string(), code(&error)),
            ("\"uniqueness\"", "SCIM-E004")
        );
    }

    // Marriage: the account follows, its identity does not change.
    let (status, changed) = f
        .send(
            "PATCH",
            &format!("/Users/{id}"),
            Some(patch(&json!([
                { "op": "Replace", "path": "userName", "value": "jdurand@corp.example" },
                { "op": "Replace", "path": "displayName", "value": "Jean Durand" },
                { "op": "Add", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "value": "DSI" },
            ]))),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(changed["userName"], "jdurand@corp.example");
    let updated = f.records("identity.user_updated").await;
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0].actor, "scim:entra");
    let (status, error) = f
        .send(
            "PATCH",
            &format!("/Users/{id}"),
            Some(patch(
                &json!([{ "op": "replace", "value": { "externalId": "oid-9" } }]),
            )),
        )
        .await;
    assert_eq!(
        (status, code(&error)),
        (StatusCode::BAD_REQUEST, "SCIM-E005")
    );

    // A departure, then a return; the login session of the first stays
    // revoked, and the disabling is in the history of the rights.
    let user = Uuid::parse(&id).unwrap();
    let session = open_login(&f.pool, user, [1; 32]).await;
    let (status, left) = f
        .send("PATCH", &format!("/Users/{id}"), Some(set_active(false)))
        .await;
    assert_eq!((status, &left["active"]), (StatusCode::OK, &json!(false)));
    let revoked: (bool, String) = sqlx::query_as(
        "SELECT revoked_at IS NOT NULL, revoked_by FROM login_session WHERE id = $1::uuid",
    )
    .bind(session.to_string())
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(revoked, (true, "core:scim/entra".into()));
    let disabled = f.records("user.disabled").await;
    assert_eq!(
        (disabled.len(), disabled[0].actor.as_str()),
        (1, "scim:entra")
    );
    // Said again: nothing more.
    f.send("PATCH", &format!("/Users/{id}"), Some(set_active(false)))
        .await;
    assert_eq!(f.records("user.disabled").await.len(), 1);
    let mut whole = person("jdurand", "oid-1");
    whole["displayName"] = "Jean Durand".into();
    let (status, back) = f.send("PUT", &format!("/Users/{id}"), Some(whole)).await;
    assert_eq!((status, &back["active"]), (StatusCode::OK, &json!(true)));
    assert_eq!(f.records("identity.user_reenabled").await.len(), 1);
    assert_eq!(
        f.count("SELECT count(*) FROM access_history WHERE kind = 'user_disabled'")
            .await,
        1
    );

    // Deleted: unknown to SCIM, kept disabled by the core, then announced
    // again as the same person.
    let (status, _) = f.send("DELETE", &format!("/Users/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    for method in ["GET", "DELETE"] {
        let (status, error) = f.send(method, &format!("/Users/{id}"), None).await;
        assert_eq!((status, code(&error)), (StatusCode::NOT_FOUND, "SCIM-E003"));
    }
    assert_eq!(
        f.count(
            "SELECT count(*) FROM app_user WHERE state = 'disabled' AND directory_disabled
               AND source_gone_at <= extract(epoch FROM now())"
        )
        .await,
        1
    );
    assert_eq!(f.user("jdurand", "oid-1").await, id);
    assert_eq!(f.count("SELECT count(*) FROM app_user").await, 1);
    f.stop().await;
});

db_test!(groups_follow_the_rules_of_the_source, db, {
    let f = Fixture::new(&db, "").await;
    let (a, b) = (f.user("a", "oid-a").await, f.user("b", "oid-b").await);
    // Only a group the configuration names, by its name or its identifier.
    let unknown = json!({ "schemas": [GROUP], "displayName": "Everyone", "externalId": "g-0" });
    let (status, error) = f.send("POST", "/Groups", Some(unknown)).await;
    assert_eq!(
        (status, code(&error)),
        (StatusCode::BAD_REQUEST, "SCIM-E006")
    );
    let admins = f.group("Bastion Admins", &[&a]).await;
    assert_eq!(f.groups_of(&a).await, ["admins"]);
    let ops = json!({ "schemas": [GROUP], "displayName": "Ops", "externalId": "grp-ops" });
    let (status, ops) = f.send("POST", "/Groups", Some(ops)).await;
    assert_eq!(status, StatusCode::CREATED);
    let ops = ops["id"].as_str().unwrap().to_owned();
    let (status, _) = f
        .send(
            "POST",
            "/Groups",
            Some(json!({ "schemas": [GROUP], "displayName": "Bastion Admins" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Every shape of a change of members.
    let change = async |group: &str, operations: Value| {
        let (status, body) = f
            .send(
                "PATCH",
                &format!("/Groups/{group}"),
                Some(patch(&operations)),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    };
    change(
        &ops,
        json!([{ "op": "Add", "path": "members", "value": [{ "value": a }, { "value": b }] }]),
    )
    .await;
    assert_eq!(f.groups_of(&a).await, ["admins", "ops"]);
    change(
        &ops,
        json!([{ "op": "Remove", "path": "members", "value": [{ "value": a }] }]),
    )
    .await;
    assert_eq!(f.groups_of(&a).await, ["admins"]);
    change(
        &ops,
        json!([{ "op": "remove", "path": format!("members[value eq \"{b}\"]") }]),
    )
    .await;
    assert_eq!(f.groups_of(&b).await, Vec::<String>::new());
    change(
        &ops,
        json!([{ "op": "replace", "path": "members", "value": [{ "value": b }] }]),
    )
    .await;
    let (_, shown) = f.send("GET", &format!("/Groups/{ops}"), None).await;
    assert_eq!(shown["members"], json!([{ "value": b }]));
    let (_, shown) = f
        .send(
            "GET",
            &format!("/Groups/{ops}?excludedAttributes=members"),
            None,
        )
        .await;
    assert!(shown.get("members").is_none());
    let (_, listed) = f
        .send(
            "GET",
            "/Groups?filter=displayName+eq+%22bastion+admins%22",
            None,
        )
        .await;
    assert_eq!(listed["Resources"][0]["id"], admins.as_str());

    // Someone nobody announced: nothing of the request is applied.
    let stranger = "00000000-0000-4000-8000-000000000001";
    let (status, error) = f
        .send(
            "PATCH",
            &format!("/Groups/{ops}"),
            Some(patch(&json!([
                { "op": "add", "path": "members", "value": [{ "value": a }, { "value": stranger }] }
            ]))),
        )
        .await;
    assert_eq!(
        (status, code(&error)),
        (StatusCode::BAD_REQUEST, "SCIM-E006")
    );
    assert_eq!(f.groups_of(&a).await, ["admins"]);
    // A name that designates another group of the core.
    let (status, error) = f
        .send(
            "PATCH",
            &format!("/Groups/{admins}"),
            Some(patch(&json!([
                { "op": "replace", "value": { "displayName": "grp-ops" } }
            ]))),
        )
        .await;
    assert_eq!(
        (status, code(&error)),
        (StatusCode::BAD_REQUEST, "SCIM-E005")
    );

    let (status, _) = f.send("DELETE", &format!("/Groups/{admins}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(f.groups_of(&a).await, Vec::<String>::new());
    // The history of the rights followed every departure from a group.
    assert_eq!(
        f.count(
            "SELECT count(*) FROM access_history
             WHERE kind = 'user_group_member' AND value = 'entra'"
        )
        .await,
        3
    );
    let removed = f.records("user_group.member_removed").await;
    assert_eq!(removed.len(), 3);
    assert!(removed.iter().all(|r| r.actor == "scim:entra"));
    assert_eq!(f.records("scim.group_linked").await.len(), 2);
    assert_eq!(f.records("scim.group_unlinked").await.len(), 1);
    f.stop().await;
});

db_test!(a_client_touches_its_source_only, db, {
    let f = Fixture::new(&db, "").await;
    let mine = f.user("a", "oid-a").await;
    let admins = f.group("Bastion Admins", &[&mine]).await;
    let local = inventory::add_user(&f.pool, "alice", "Alice")
        .await
        .unwrap()
        .to_string();
    let other = clients::create(&f.pool, "okta", "okta", &SOURCES, &[], 30)
        .await
        .unwrap();
    let other = text(&other);
    let okta = async |method: &str, path: &str, body: Option<Value>| {
        send(f.addr, &f.root, Some(&other), method, path, body).await
    };
    // The same person at another source is someone else.
    let (status, theirs) = okta("POST", "/Users", Some(person("a", "oid-a"))).await;
    assert_eq!(status, StatusCode::CREATED);
    let theirs = theirs["id"].as_str().unwrap().to_owned();
    assert_ne!(theirs, mine);
    for id in [&mine, &local] {
        for (method, body) in [
            ("GET", None),
            ("PATCH", Some(set_active(false))),
            ("PUT", Some(person("a", "oid-a"))),
            ("DELETE", None),
        ] {
            let (status, _) = okta(method, &format!("/Users/{id}"), body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {id}");
        }
    }
    for (method, body) in [
        ("GET", None),
        (
            "PATCH",
            Some(patch(&json!([{ "op": "remove", "path": "members" }]))),
        ),
        ("DELETE", None),
    ] {
        let (status, _) = okta(method, &format!("/Groups/{admins}"), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
    }
    // Nor as a member: neither a local account nor someone else's.
    for id in [&mine, &local] {
        let body = json!({
            "schemas": [GROUP], "displayName": "Bastion Admins", "members": [{ "value": id }]
        });
        let (status, error) = okta("POST", "/Groups", Some(body)).await;
        assert_eq!(
            (status, code(&error)),
            (StatusCode::BAD_REQUEST, "SCIM-E006")
        );
    }
    // Two sources may feed one group of the core: each empties its own.
    let body = json!({
        "schemas": [GROUP], "displayName": "Bastion Admins", "members": [{ "value": theirs }]
    });
    let (status, group) = okta("POST", "/Groups", Some(body)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(group["members"], json!([{ "value": theirs }]));
    let path = format!("/Groups/{}", group["id"].as_str().unwrap());
    assert_eq!(okta("DELETE", &path, None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(f.groups_of(&mine).await, ["admins"]);
    let (_, all) = okta("GET", "/Users", None).await;
    assert_eq!(all["totalResults"], 1);

    // The database refuses it as well, whatever the code does.
    let refused = sqlx::query("INSERT INTO scim_user (user_id, user_name) VALUES ($1::uuid, 'x')")
        .bind(&local)
        .execute(&f.pool)
        .await;
    assert!(
        refused
            .unwrap_err()
            .to_string()
            .contains("never provisioned")
    );
    let moved = sqlx::query("UPDATE scim_client SET source = 'okta'")
        .execute(&f.pool)
        .await;
    assert!(moved.unwrap_err().to_string().contains("permission denied"));
    f.stop().await;
});

db_test!(tokens_expire_rotate_and_are_revoked, db, {
    let f = Fixture::new(&db, "").await;
    let get =
        async |token: Option<&str>| send(f.addr, &f.root, token, "GET", "/Users", None).await.0;
    assert_eq!(get(Some(&f.token)).await, StatusCode::OK);
    // Without a token, nothing tells one path from another.
    for path in ["/Users", "/ServiceProviderConfig", "/nothing", "/Users/x"] {
        let (status, error) = send(f.addr, &f.root, None, "GET", path, None).await;
        assert_eq!(
            (status, code(&error)),
            (StatusCode::UNAUTHORIZED, "SCIM-E001")
        );
    }
    let mut forged = f.token.clone();
    forged.pop();
    forged.push(if f.token.ends_with('A') { 'E' } else { 'A' });
    assert_eq!(get(Some(&forged)).await, StatusCode::UNAUTHORIZED);
    // Only the digest is kept.
    let kept: Vec<u8> = sqlx::query_scalar("SELECT digest FROM scim_token")
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert_eq!(kept, ostena_crypto::sha256::digest(f.token.as_bytes()));

    // Both during the overlap; a third one ends the first.
    let second = text(&clients::rotate(&f.pool, "entra", 30, 24).await.unwrap());
    assert_eq!(get(Some(&f.token)).await, StatusCode::OK);
    assert_eq!(get(Some(&second)).await, StatusCode::OK);
    let rows = clients::list(&f.pool).await.unwrap();
    assert_eq!(rows[0].tokens.len(), 2);
    assert!(rows[0].tokens[1] <= now() + 86_400);
    let third = text(&clients::rotate(&f.pool, "entra", 30, 0).await.unwrap());
    assert_eq!(get(Some(&f.token)).await, StatusCode::UNAUTHORIZED);
    assert_eq!(get(Some(&second)).await, StatusCode::UNAUTHORIZED);
    assert_eq!(get(Some(&third)).await, StatusCode::OK);
    // Expired.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    sqlx::query("UPDATE scim_token SET expires_at = $1")
        .bind(i64::try_from(now()).unwrap())
        .execute(&f.pool)
        .await
        .unwrap();
    assert_eq!(get(Some(&third)).await, StatusCode::UNAUTHORIZED);

    // One client per source, never a local or an unknown one.
    for source in ["entra", "local", "corp"] {
        assert!(
            clients::create(&f.pool, "second", source, &SOURCES, &[], 30)
                .await
                .is_err(),
            "{source}"
        );
    }
    for (days, address) in [(0, None), (366, None), (30, Some("10.0.0.1/8"))] {
        let addresses: Vec<String> = address.into_iter().map(str::to_owned).collect();
        assert!(
            clients::create(&f.pool, "okta", "okta", &SOURCES, &addresses, days)
                .await
                .is_err()
        );
    }
    let fourth = text(&clients::rotate(&f.pool, "entra", 30, 0).await.unwrap());
    assert_eq!(get(Some(&fourth)).await, StatusCode::OK);
    clients::revoke(&f.pool, "entra", false).await.unwrap();
    assert_eq!(get(Some(&fourth)).await, StatusCode::UNAUTHORIZED);
    assert!(clients::rotate(&f.pool, "entra", 30, 0).await.is_err());
    // For good, in the database too.
    let revived = sqlx::query("UPDATE scim_client SET revoked_at = NULL, revoked_by = NULL")
        .execute(&f.pool)
        .await;
    assert!(revived.is_err());

    // Bound to an address.
    let elsewhere = ["192.0.2.0/24".to_owned()];
    let token = clients::create(&f.pool, "entra-2", "entra", &SOURCES, &elsewhere, 30)
        .await
        .unwrap();
    assert_eq!(get(Some(&text(&token))).await, StatusCode::UNAUTHORIZED);
    clients::revoke(&f.pool, "entra-2", false).await.unwrap();
    let here = ["127.0.0.0/8".to_owned()];
    let token = clients::create(&f.pool, "entra-3", "entra", &SOURCES, &here, 30)
        .await
        .unwrap();
    assert_eq!(get(Some(&text(&token))).await, StatusCode::OK);
    // No record holds a token.
    let leaked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_record WHERE position('ostena-scim-' IN encode(body, 'escape')) > 0",
    )
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(leaked, 0);
    assert_eq!(f.records("scim.client_created").await.len(), 3);
    assert_eq!(f.records("scim.client_revoked").await.len(), 2);
    assert_eq!(f.records("scim.token_issued").await.len(), 6);
    f.stop().await;
});

db_test!(mass_departures_are_refused, db, {
    let f = Fixture::new(&db, "departures_floor = 2").await;
    let mut people = Vec::new();
    for i in 0..10 {
        people.push(f.user(&format!("p{i}"), &format!("oid-{i}")).await);
    }
    let all: Vec<&str> = people.iter().map(String::as_str).collect();
    let ops = f.group("grp-ops", &all).await;
    let leave = async |id: &str| {
        f.send("PATCH", &format!("/Users/{id}"), Some(set_active(false)))
            .await
    };
    // A wrong scope at the provider: the group emptied at once.
    let empty = patch(&json!([{ "op": "remove", "path": "members" }]));
    let (status, error) = f
        .send("PATCH", &format!("/Groups/{ops}"), Some(empty.clone()))
        .await;
    assert_eq!((status, code(&error)), (StatusCode::FORBIDDEN, "SCIM-E007"));
    let (status, _) = f.send("DELETE", &format!("/Groups/{ops}"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(f.groups_of(&people[9]).await, ["ops"], "nothing applied");

    // Two leave; the third is refused, however it is said, and stays in.
    assert_eq!(leave(&people[0]).await.0, StatusCode::OK);
    assert_eq!(leave(&people[1]).await.0, StatusCode::OK);
    assert_eq!(leave(&people[2]).await.0, StatusCode::FORBIDDEN);
    let (status, _) = f
        .send("DELETE", &format!("/Users/{}", people[2]), None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, shown) = f.send("GET", &format!("/Users/{}", people[2]), None).await;
    assert_eq!(shown["active"], true);
    // What takes nothing from anyone more goes on: deleting one of the two,
    // arrivals, names.
    let (status, _) = f
        .send("DELETE", &format!("/Users/{}", people[0]), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    f.user("new", "oid-new").await;
    // One comes back: one may leave again.
    let (status, _) = f
        .send(
            "PATCH",
            &format!("/Users/{}", people[1]),
            Some(set_active(true)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(leave(&people[2]).await.0, StatusCode::OK);
    assert_eq!(leave(&people[3]).await.0, StatusCode::FORBIDDEN);

    // Announced by an administrator.
    clients::allow_departures(&f.pool, "entra", 20, 1)
        .await
        .unwrap();
    let (status, _) = f
        .send("PATCH", &format!("/Groups/{ops}"), Some(empty))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(f.records("scim.departures_allowed").await.len(), 1);
    // The refusals reach the chain, one a minute at most.
    let writer = tokio::spawn(audit::run_writer(f.pool.clone(), f.recorder.clone()));
    assert!(f.recorder.flush(Duration::from_secs(5)).await);
    writer.abort();
    let refused = f.records("scim.departures_refused").await;
    assert_eq!(
        (refused.len(), refused[0].actor.as_str()),
        (1, "scim:entra")
    );
    f.stop().await;
});

db_test!(simultaneous_departures_do_not_pass_the_guard, db, {
    let f = Fixture::new(&db, "departures_floor = 2").await;
    let mut people = Vec::new();
    for i in 0..10 {
        people.push(f.user(&format!("p{i}"), &format!("oid-{i}")).await);
    }
    let all: Vec<&str> = people.iter().map(String::as_str).collect();
    let ops = f.group("grp-ops", &all).await;
    // Half are disabled, half deleted, and the group emptied, at once.
    let mut tries = tokio::task::JoinSet::new();
    let mut attempt = |method: &'static str, path: String, body: Option<Value>| {
        let (addr, root, token) = (f.addr, f.root.clone(), f.token.clone());
        tries.spawn(async move { send(addr, &root, Some(&token), method, &path, body).await });
    };
    for (i, id) in people.iter().enumerate() {
        let path = format!("/Users/{id}");
        if i % 2 == 0 {
            attempt("PATCH", path, Some(set_active(false)));
        } else {
            attempt("DELETE", path, None);
        }
    }
    let empty = patch(&json!([{ "op": "remove", "path": "members" }]));
    attempt("PATCH", format!("/Groups/{ops}"), Some(empty));
    let mut gone = 0;
    while let Some(answer) = tries.join_next().await {
        let (status, body) = answer.unwrap();
        if status.is_success() {
            gone += 1;
        } else {
            assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, "SCIM-E007"));
        }
    }
    assert_eq!(gone, 2);
    let active = "SELECT count(*) FROM app_user WHERE source = 'entra' AND state = 'active'";
    assert_eq!(f.count(active).await, 8);
    f.stop().await;
});

fn asserted(external_id: &str, login: &str, groups: &[&str]) -> Asserted {
    Asserted {
        external_id: external_id.into(),
        login: login.into(),
        display_name: "From a login".into(),
        groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        admitted: true,
    }
}

db_test!(scim_decides_for_the_people_it_announced, db, {
    let f = Fixture::new(&db, "").await;
    let login = async |a: &Asserted| provision(&f.pool, &f.recorder, "entra", a).await.unwrap();
    // Known by a login before SCIM: the same account, its groups now said
    // by SCIM alone.
    let first = login(&asserted("oid-a", "a", &["ops"])).await.unwrap();
    assert_eq!(f.groups_of(&first.to_string()).await, ["ops"]);
    let id = f.user("a", "oid-a").await;
    assert_eq!(id, first.to_string());
    assert_eq!(f.groups_of(&id).await, Vec::<String>::new());
    // A login gives nothing back, and renames nobody.
    let mut claims = asserted("oid-a", "root", &["admins", "ops"]);
    claims.admitted = false;
    assert_eq!(login(&claims).await, Ok(first));
    assert_eq!(f.groups_of(&id).await, Vec::<String>::new());
    let (_, shown) = f.send("GET", &format!("/Users/{id}"), None).await;
    assert_eq!(shown["displayName"], "Personne a");
    // Gone for SCIM: the provider may still sign an assertion.
    claims.admitted = true;
    f.send("PATCH", &format!("/Users/{id}"), Some(set_active(false)))
        .await;
    assert!(login(&claims).await.is_err());
    f.send("DELETE", &format!("/Users/{id}"), None).await;
    assert!(login(&claims).await.is_err());
    assert_eq!(
        f.count("SELECT count(*) FROM app_user WHERE state = 'active'")
            .await,
        0
    );

    // Disabled by an administrator: the provider does not lift it, and is
    // told the truth.
    let b = f.user("b", "oid-b").await;
    inventory::disable_user(&f.pool, "entra/b").await.unwrap();
    let (status, shown) = f
        .send("PATCH", &format!("/Users/{b}"), Some(set_active(true)))
        .await;
    assert_eq!((status, &shown["active"]), (StatusCode::OK, &json!(false)));
    assert!(login(&asserted("oid-b", "b", &[])).await.is_err());

    // Released: the logins decide again, except for who left.
    let c = f.user("c", "oid-c").await;
    clients::revoke(&f.pool, "entra", true).await.unwrap();
    assert!(login(&asserted("oid-c", "c", &["ops"])).await.is_ok());
    assert_eq!(f.groups_of(&c).await, ["ops"]);
    assert!(login(&claims).await.is_err());
    f.stop().await;
});

db_test!(a_rule_removed_unties_its_group, db, {
    let f = Fixture::new(&db, "").await;
    let a = f.user("a", "oid-a").await;
    f.group("Bastion Admins", &[&a]).await;
    f.group("grp-ops", &[&a]).await;
    let mut config = config(8443, "");
    config.identity.as_mut().unwrap().oidc[0]
        .groups
        .retain(|r| r.group == "ops");
    let pki = TestPki::new("scim").unwrap();
    let again = listen(&pki, &config, &f.pool, &f.recorder).await;
    again.close();
    assert_eq!(f.groups_of(&a).await, ["ops"]);
    assert_eq!(f.records("scim.group_unlinked").await[0].actor, "core");
    f.stop().await;
});

db_test!(malformed_and_unsupported_requests_are_clean_errors, db, {
    let f = Fixture::new(&db, "requests_per_minute = 60\nmax_users = 1").await;
    for (method, path, body, status, stable) in [
        ("GET", "/Nothing", None, 404, "SCIM-E003"),
        ("GET", "/Users/not-an-id", None, 404, "SCIM-E003"),
        ("DELETE", "/Users", None, 405, "SCIM-E002"),
        ("POST", "/Schemas", None, 405, "SCIM-E002"),
        ("POST", "/Bulk", Some(json!({})), 501, "SCIM-E010"),
        ("GET", "/Me", None, 501, "SCIM-E010"),
        ("POST", "/Users/.search", Some(json!({})), 501, "SCIM-E010"),
        (
            "GET",
            "/Users?filter=userName+co+%22a%22",
            None,
            400,
            "SCIM-E002",
        ),
        (
            "GET",
            "/Users?filter=displayName+eq+%22a%22",
            None,
            400,
            "SCIM-E002",
        ),
        ("GET", "/Users?count=x", None, 400, "SCIM-E006"),
        (
            "POST",
            "/Users",
            Some(json!({ "schemas": [USER] })),
            400,
            "SCIM-E006",
        ),
        (
            "POST",
            "/Users",
            Some(json!({ "schemas": [USER], "userName": "a@corp.example" })),
            400,
            "SCIM-E006",
        ),
        (
            "POST",
            "/Users",
            Some(person("jean dupont", "x")),
            400,
            "SCIM-E006",
        ),
    ] {
        let (got, error) = f.send(method, path, body).await;
        assert_eq!(
            (got.as_u16(), code(&error)),
            (status, stable),
            "{method} {path}"
        );
    }
    let token = Some(f.token.as_str());
    let json = Some("application/scim+json");
    for (kind, body, status) in [
        (json, b"{".to_vec(), 400),
        (json, vec![b' '; 1024 * 1024 + 1], 413),
        (Some("text/plain"), b"{}".to_vec(), 415),
        (None, Vec::new(), 415),
    ] {
        let (got, _) = raw(f.addr, &f.root, token, "POST", "/Users", kind, body).await;
        assert_eq!(got.as_u16(), status);
    }
    let (status, config) = f.send("GET", "/ServiceProviderConfig", None).await;
    assert_eq!(
        (status, &config["bulk"]["supported"]),
        (StatusCode::OK, &json!(false))
    );
    let (_, types) = f.send("GET", "/ResourceTypes", None).await;
    assert_eq!(types["totalResults"], 2);
    let (status, schema) = f.send("GET", &format!("/Schemas/{USER}"), None).await;
    assert_eq!((status, &schema["id"]), (StatusCode::OK, &json!(USER)));

    let id = f.user("a", "oid-a").await;
    let (status, error) = f.send("POST", "/Users", Some(person("b", "oid-b"))).await;
    assert_eq!(
        (status, code(&error)),
        (StatusCode::BAD_REQUEST, "SCIM-E008")
    );
    let (_, page) = f.send("GET", "/Users?startIndex=2&count=1", None).await;
    assert_eq!(
        (
            &page["totalResults"],
            &page["itemsPerPage"],
            &page["startIndex"]
        ),
        (&json!(1), &json!(0), &json!(2))
    );
    let (_, page) = f
        .send("GET", "/Users?count=0&attributes=userName", None)
        .await;
    assert_eq!(
        (&page["totalResults"], &page["Resources"]),
        (&json!(1), &json!([]))
    );
    let (_, one) = f
        .send("GET", &format!("/Users/{id}?attributes=userName"), None)
        .await;
    assert_eq!(one.as_object().unwrap().len(), 3, "schemas, id, userName");

    // Past the rate, whoever asks.
    let mut limited = false;
    for _ in 0..60 {
        let (status, error) = f.send("GET", "/Schemas", None).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(code(&error), "SCIM-E009");
            limited = true;
            break;
        }
    }
    assert!(limited);
    f.stop().await;
});

async fn open_login(pool: &PgPool, user: Uuid, cert: [u8; 32]) -> Uuid {
    let session = login::new_session_id().unwrap();
    let mut tx = pool.begin().await.unwrap();
    login::open_session(&mut tx, session, user, cert, now() + 3600)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    session
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn keys(pki: TestPki, transcripts: &std::path::Path) -> Keys {
    use ostena_crypto::hmac::HmacKey;
    let (server_key, server_pkcs8) = SigningKey::generate().unwrap();
    let server = pki
        .root
        .sign_server(&server_key.verifying_key(), &["127.0.0.1"], valid())
        .unwrap();
    let mac = || HmacKey::new(&HmacKey::generate().unwrap()).unwrap();
    let signing = || SigningKey::generate().unwrap().0;
    let ssh = ostena_core::ssh_ca::SshAuthorities::new(signing(), signing(), 30).unwrap();
    Keys {
        root: pki.root_anchor(),
        server: Identity::new(vec![server], server_pkcs8).unwrap(),
        issuing: Arc::new(pki.issuing),
        audit: Arc::new(signing()).into(),
        grant: Arc::new(ostena_grant::Issuer::new(signing())),
        ssh: Some(Arc::new(ssh)),
        listener: None,
        rdp_files: None,
        totp: None,
        transcripts: Some(Arc::new(
            ostena_core::transcripts::Transcripts::open(
                transcripts,
                mac(),
                ostena_common::config::WormSetting::Disabled,
            )
            .unwrap(),
        )),
        name_mac: Some(Arc::new(ostena_core::name_mac::NameMac::new(mac()))),
        directories: None,
        saml: None,
    }
}

const LAB: &str = "2f6c9a4e-1b2c-4d5e-8f90-a1b2c3d4e5f6";

fn allow_lab() -> ostena_common::config::scope::PolicySpec {
    use ostena_common::config::scope::{AllowRuleSpec, PolicySpec};
    PolicySpec {
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["10.20.0.0/16".into()],
            ports: vec!["22".into()],
        }],
        ..PolicySpec::default()
    }
}

/// The link to the core of an agent and its gateway, with files in `dir`.
fn agent(
    dir: &std::path::Path,
    port: u16,
    root: &TrustAnchor,
    cert_pem: &str,
    key_pem: &[u8],
) -> (
    ostena_tunnel::gateway::Gateway,
    Arc<ostena_tunnel::link::AgentLink>,
) {
    use ostena_platform::private_file::{self, Reader};
    use ostena_tunnel::gateway::{Gateway, GatewayParams, GatewayState};
    use ostena_tunnel::link::{AgentLink, Backoff, LinkParams, SystemClock};
    let (certificate, private_key) = (dir.join("agent.crt"), dir.join("agent.key"));
    std::fs::write(&certificate, cert_pem).unwrap();
    private_file::create(&private_key, key_pem, Reader::CurrentProcess).unwrap();
    let group = Uuid::parse(LAB).unwrap();
    let link = Arc::new(AgentLink::spawn(LinkParams {
        core_addresses: vec![format!("127.0.0.1:{port}")],
        known_term: Arc::new(
            ostena_tunnel::term::KnownTerm::open(dir.join("core.term"), |path, bytes| {
                private_file::create(path, bytes, Reader::CurrentProcess)
            })
            .unwrap(),
        ),
        certificate,
        private_key,
        root: TrustAnchor::from_der(root.certificate().clone()),
        hello: ostena_tunnel::Hello {
            agent_version: "test".into(),
            gateway_group: group,
            config_fingerprint: format!("sha256:{}", "0".repeat(64)),
        },
        transport: ostena_tunnel::TransportMode::Auto,
        limits: ostena_tunnel::Limits::default(),
        backoff: Backoff {
            base: Duration::from_millis(100),
            max: Duration::from_millis(400),
            stable_after: Duration::from_secs(60),
        },
        clock: Arc::new(SystemClock),
        write_key: |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
    }));
    let state = GatewayState::open(GatewayParams {
        gateway_group: group,
        mode: ostena_common::config::Mode::Production,
        local_policy: ostena_common::config::scope::PolicySpec {
            gateway_group: LAB.into(),
            ..allow_lab()
        },
        infrastructure: Arc::new(Mutex::new(Vec::new())),
        local_addresses: ostena_scope::SharedLocalAddresses::new(
            ostena_scope::LocalAddresses::from_addrs([]),
        ),
        keyset_state: dir.join("keyset.version"),
        write_private: |path, bytes| private_file::create(path, bytes, Reader::CurrentProcess),
        grant_policy: ostena_grant::Policy::default(),
    })
    .unwrap();
    (
        Gateway::start_with(Arc::new(state), link.clone(), None).unwrap(),
        link,
    )
}

/// The delay of a departure, on the wall clock: the real core on
/// PostgreSQL, its SCIM listener over TLS, an agent link, its gateway and
/// its session manager. Two people have an open session; one is declared
/// inactive, the other leaves the group that opened the access. Both
/// sessions end in less than one minute, the second one after the warning
/// of a withdrawn right (at most 25 s), hence the length of this test.
#[test]
fn a_departure_cuts_the_open_sessions_in_less_than_a_minute() {
    use ostena_core::functions::Functions;
    use ostena_core::inventory::{NewRule, RuleEffect, RuleSubject, RuleTarget};
    use ostena_session::{Claim, EndReason, Limits, Protocol, SessionManager};
    use ostena_tunnel::enroll::AgentRegistry;
    use std::time::Instant;

    const BOUND: Duration = Duration::from_secs(60);
    block_on(async {
        let name = "a_departure_cuts_the_open_sessions_in_less_than_a_minute";
        let Some(db) = TestDb::create(name).await else {
            return;
        };
        db.migrate().await;
        let pool = db.pool().await;
        let dir = Dir(std::env::temp_dir().join(format!("ostena-scim-e2e-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();
        let pki = TestPki::new("Ostena SCIM").unwrap();
        let (agent_key, agent_pkcs8) = SigningKey::generate().unwrap();
        let agent_id = Uuid::random().unwrap();
        let agent_cert = pki
            .issuing
            .issue_agent(
                &agent_key.verifying_key(),
                LAB,
                &agent_id.to_string(),
                valid(),
            )
            .unwrap();
        std::fs::create_dir_all(dir.0.join("transcripts")).unwrap();
        let keys = keys(pki, &dir.0.join("transcripts"));
        audit::ensure_genesis(&pool).await.unwrap();
        let group = Uuid::parse(LAB).unwrap();
        PgStore::new(pool.clone(), Arc::new(AgentCache::default()))
            .register(tls::fingerprint(&agent_cert), group, agent_id)
            .await
            .unwrap();
        inventory::create_group(&pool, Some(group), "lab", &["bastion.lab".into()])
            .await
            .unwrap();
        inventory::set_group_policy(&pool, "lab", &allow_lab())
            .await
            .unwrap();
        let target = SigningKey::generate().unwrap().0.verifying_key();
        inventory::add_resource(&pool, "srv-lab01", "10.20.0.5", 22, "lab", &target)
            .await
            .unwrap();
        inventory::add_account(&pool, "srv-lab01", "root")
            .await
            .unwrap();

        let port = free_port();
        let core = RunningCore::start(
            &config(port, ""),
            PgStore::new(pool.clone(), Arc::new(AgentCache::default())),
            &keys,
            &StartInfo::default(),
        )
        .await
        .unwrap();
        let token = clients::create(&pool, "entra", "entra", &SOURCES, &[], 30)
            .await
            .unwrap();
        let token = text(&token);
        let addr = core.scim_addr().unwrap();
        let scim = async |method: &str, path: &str, body: Value| {
            let (status, body) =
                send(addr, &keys.root, Some(&token), method, path, Some(body)).await;
            assert!(status.is_success(), "{body}");
            body
        };
        // Arrivals: two people and their group, which a rule lets in.
        let mut people = Vec::new();
        for who in ["alice", "bruno"] {
            let user = scim("POST", "/Users", person(who, who)).await;
            people.push(user["id"].as_str().unwrap().to_owned());
        }
        let ops = scim(
            "POST",
            "/Groups",
            json!({
                "schemas": [GROUP], "displayName": "grp-ops",
                "members": people.iter().map(|p| json!({ "value": p })).collect::<Vec<_>>(),
            }),
        )
        .await;
        inventory::create_rule(
            &pool,
            &NewRule {
                subject: RuleSubject::Group("ops"),
                target: RuleTarget::Account {
                    resource: "srv-lab01",
                    account: "root",
                },
                protocols: vec![ostena_policy::Protocol::Ssh],
                effect: RuleEffect::Allow {
                    functions: Functions::NONE,
                    max_session_secs: 3_600,
                    max_file_mib: None,
                    emergency_secs: None,
                },
                valid_until: Some(now() + 86_400),
                schedule: None,
            },
        )
        .await
        .unwrap();

        // SECRET-EXPOSURE: test only, the key file `agent enroll` would write.
        #[expect(clippy::disallowed_methods)]
        let key_pem = pem_private_key(&agent_pkcs8).expose_secret().to_vec();
        let (gateway, _link) = agent(
            &dir.0,
            port,
            &keys.root,
            &pem_certificate(&agent_cert),
            &key_pem,
        );
        let ready = tokio::time::timeout(BOUND, async {
            loop {
                let v = gateway.state().versions();
                if v.policy.is_some() && v.keyset.is_some() && v.ssh_trust.is_some() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        ready.await.unwrap();
        // The two channels of the core, applied as `ostena agent` does.
        // The longest warning an agent may be set to: the worst case.
        let limits = Limits {
            end_warning: Duration::from_secs(300),
            ..Limits::new(8)
        };
        let sessions = SessionManager::new(limits, Vec::new());
        let mut deadlines = gateway.subscribe_session_deadlines();
        let mut revocations = gateway.subscribe_login_revocations();
        tokio::spawn({
            let sessions = sessions.clone();
            async move {
                loop {
                    tokio::select! {
                        Ok(d) = deadlines.recv() => {
                            sessions.apply_core_deadline(d.session_id.to_bytes(), d.after, d.received);
                        }
                        Ok(login) = revocations.recv() => {
                            sessions.cut_where(|s| s.claim.login_session == login.to_bytes(), EndReason::Revoked);
                        }
                        else => return,
                    }
                }
            }
        });
        let replay = ostena_grant::MemoryReplayStore::default();
        let mut open = Vec::new();
        for (i, id) in people.iter().enumerate() {
            let user = Uuid::parse(id).unwrap();
            let cert = [0xa0 + u8::try_from(i).unwrap(); 32];
            let login = open_login(&pool, user, cert).await;
            let opened = gateway
                .open_ssh_session(
                    &ostena_tunnel::gateway::SshAccess {
                        subject: user,
                        login_session: login,
                        certificate_sha256: cert,
                        account: "root".into(),
                        resource: "srv-lab01".into(),
                        client_address: "192.0.2.7:50022".parse().unwrap(),
                    },
                    now(),
                    &replay,
                )
                .await
                .unwrap();
            let managed = sessions
                .open(
                    Claim {
                        protocol: Protocol::Ssh,
                        subject: user.to_bytes(),
                        login_session: login.to_bytes(),
                        target: Arc::from("srv-lab01"),
                    },
                    opened.session.session_id.to_bytes(),
                    Duration::from_secs(u64::from(opened.session.max_session_secs)),
                )
                .unwrap();
            open.push((managed, opened.recording));
        }
        let (mut bruno, _b) = open.pop().unwrap();
        let (mut alice, _a) = open.pop().unwrap();

        let started = Instant::now();
        scim("PATCH", &format!("/Users/{}", people[0]), set_active(false)).await;
        let reason = tokio::time::timeout(BOUND, alice.ended()).await.unwrap();
        let inactive = started.elapsed();
        assert_eq!(reason, EndReason::Revoked);
        // Bruno only left the group.
        let started = Instant::now();
        let operation = json!([{
            "op": "Remove", "path": "members", "value": [{ "value": people[1] }]
        }]);
        let path = format!("/Groups/{}", ops["id"].as_str().unwrap());
        scim("PATCH", &path, patch(&operation)).await;
        let reason = tokio::time::timeout(BOUND, bruno.ended()).await.unwrap();
        let left_group = started.elapsed();
        assert_eq!(reason, EndReason::Revoked);
        println!("inactive: {inactive:?}, out of the group: {left_group:?}");
        assert!(inactive < BOUND && left_group < BOUND);

        drop(gateway);
        core.stop().await;
        pool.close().await;
        db.drop_database().await;
    });
}
