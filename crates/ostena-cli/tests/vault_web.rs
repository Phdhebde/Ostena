//! The secret of a web application comes from the vault (ADR-0038, sections
//! 5, 6 and 10), with the real binary as vault, core and agent, directly
//! then through the core. The test plays the browser of a user logged in to
//! the portal, and the applications: one asks for `Authorization: Basic`,
//! the other shows a login form with an anti-forgery token. Both write down
//! what they are sent.
//!
//! The scope control refuses the addresses of this host as targets, so the
//! applications are in a network namespace of their own: the test needs root
//! and `ip netns`, and a PostgreSQL server (see `ostena_core::testing`). It
//! is skipped, and says so, without one of them.

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    reason = "test helpers outside #[test] functions"
)]

mod vault_site;

use std::cell::Cell;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use ostena_common::api::portal::{ResourceWeb, WebAuth, WebMode};
use ostena_core::functions::Functions;
use ostena_core::inventory::{
    self, Admin, NewRule, NewTarget, RuleEffect, RuleSubject, RuleTarget, WebSettings,
};
use ostena_core::testing::block_on;
use ostena_crypto::pki::testing::TestPki;
use ostena_crypto::tls::target::testing::{KeyKind, Versions, self_signed, server_config};
use ostena_crypto::tls::testing::{Offer, browser_client_config};
use ostena_crypto::tls::webapp::spki_sha256;
use ostena_tunnel::Uuid;
use sqlx::PgPool;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::ServerName;
use vault_site::{
    Extra, GROUP, Namespace, Process, Site, WAIT, enrol_with_the_core, latency, open_the_vault,
    portal_logins, reconciled, start_agent, tcp_port, unseal, word_after, write_private,
};

/// At the vault, one for each application; and in a file of the agent.
const BASIC: &str = "v4ult-Basic&9e21";
const FORM: &str = "v4ult-F0rm=c37d";
const LOCAL: &str = "l0cal-Passw0rd-93af";
/// The application that asks for a header, the one with a form, and the
/// machine of an attacker, which plays the first.
const PORTS: [(u8, u16); 3] = [(2, 443), (2, 8443), (3, 443)];
const APPS: &str = "apps.lab";
/// Accesses asked for by each browser session.
const PER_COOKIE: usize = 10;
/// Sessions measured on each path.
const MEASURED: usize = 50;
/// Between two of them: the core lets an agent ask for ten a second.
const PACE: Duration = Duration::from_millis(110);
const RECEIVED: &str = "vault_link.secret_received";

// ------------------------------------------------------- the applications

/// The environment of the process that plays the applications.
const PLAY: &str = "OSTENA_TEST_WEB_TARGET";

/// Not a test: this binary again, inside the namespace. An application on
/// each address: its certificate goes to `<rank>.pin`, what it is sent to
/// `<rank>.seen`.
#[test]
#[ignore = "the applications of the other test, started by it in a network namespace"]
fn play_the_applications() {
    let Some(dir) = std::env::var_os(PLAY).map(PathBuf::from) else {
        return;
    };
    let net = std::fs::read_to_string(dir.join("net")).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for (rank, (last, port)) in PORTS.into_iter().enumerate() {
            let identity = self_signed(KeyKind::EcdsaP256, "app.lab").unwrap();
            let pin = spki_sha256(identity.certificate.as_ref()).unwrap();
            let pin = pin.map(|b| format!("{b:02x}")).concat();
            std::fs::write(dir.join(format!("{rank}.pin")), pin).unwrap();
            let seen = dir.join(format!("{rank}.seen"));
            std::fs::write(&seen, "").unwrap();
            let tls = server_config(&identity, Versions::Tls13).unwrap();
            let listener = TcpListener::bind(format!("{net}.{last}:{port}"))
                .await
                .unwrap();
            tokio::spawn(serve(listener, tls, seen, rank == 1));
        }
        std::fs::write(dir.join("ready"), "").unwrap();
        std::future::pending::<()>().await;
    });
}

fn note(seen: &Path, line: &str) {
    let mut file = std::fs::OpenOptions::new().append(true).open(seen).unwrap();
    writeln!(file, "{line}").unwrap();
}

async fn serve(
    listener: TcpListener,
    tls: Arc<tokio_rustls::rustls::ServerConfig>,
    seen: PathBuf,
    form: bool,
) {
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        note(&seen, "connection");
        let (tls, seen) = (tls.clone(), seen.clone());
        tokio::spawn(async move {
            let Ok(tls) = tokio_rustls::TlsAcceptor::from(tls).accept(tcp).await else {
                return;
            };
            let service = hyper::service::service_fn(move |request| {
                let seen = seen.clone();
                async move {
                    let answer = if form {
                        with_form(request, &seen).await
                    } else {
                        with_header(&request, &seen)
                    };
                    Ok::<_, Infallible>(answer)
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
    }
}

fn page(status: u16, header: Option<(&str, &str)>, body: &str) -> Response<Full<Bytes>> {
    let mut answer = Response::builder()
        .status(status)
        .header("content-type", "text/html");
    if let Some((name, value)) = header {
        answer = answer.header(name, value);
    }
    answer
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

fn text<'a>(request: &'a Request<Incoming>, name: &str) -> &'a str {
    let value = request.headers().get(name);
    value.map_or("", |v| v.to_str().unwrap())
}

fn with_header(request: &Request<Incoming>, seen: &Path) -> Response<Full<Bytes>> {
    let sent = text(request, "authorization");
    let decoded = sent
        .strip_prefix("Basic ")
        .map(|s| String::from_utf8(STANDARD.decode(s).unwrap()).unwrap());
    if let Some(login) = &decoded {
        note(seen, &format!("login {login}"));
    }
    if decoded == Some(format!("admin:{BASIC}")) {
        page(200, None, "inside basic")
    } else {
        page(401, Some(("www-authenticate", "Basic")), "refused")
    }
}

/// The token of the form, drawn by a real application at every display.
const TOKEN: &str = "t0k3n";

async fn with_form(request: Request<Incoming>, seen: &Path) -> Response<Full<Bytes>> {
    let inside = text(&request, "cookie") == "sid=in";
    match (request.method().as_str(), request.uri().path()) {
        ("GET", "/login") => page(
            200,
            None,
            &format!(
                "<form method=post action=/login><input type=hidden name=csrf value={TOKEN}>\
                 <input name=user><input type=password name=pass></form>"
            ),
        ),
        ("POST", "/login") => {
            let body = request.into_body().collect().await.unwrap().to_bytes();
            let body = String::from_utf8(body.to_vec()).unwrap();
            note(seen, &format!("login {body}"));
            // As `application/x-www-form-urlencoded` writes FORM.
            let good = format!("csrf={TOKEN}&user=admin&pass={}", FORM.replace('=', "%3D"));
            if body == good {
                Response::builder()
                    .status(302)
                    .header("location", "/")
                    .header("set-cookie", "sid=in; Path=/; Secure; HttpOnly")
                    .body(Full::default())
                    .unwrap()
            } else {
                page(200, None, "<form><input type=password name=pass></form>")
            }
        }
        _ if inside => page(200, None, "inside form"),
        _ => page(302, Some(("location", "/login")), ""),
    }
}

/// Starts the applications; returns the pin of each.
fn play(namespace: &mut Namespace, dir: &Path) -> Vec<String> {
    std::fs::create_dir(dir).unwrap();
    std::fs::write(dir.join("net"), &namespace.net).unwrap();
    let child = namespace
        .command(&std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "play_the_applications"])
        .env(PLAY, dir)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    namespace.processes.push(child);
    let start = Instant::now();
    while !dir.join("ready").exists() {
        assert!(start.elapsed() < WAIT, "the applications do not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let pin = |rank| std::fs::read_to_string(dir.join(format!("{rank}.pin"))).unwrap();
    (0..PORTS.len()).map(pin).collect()
}

/// The logins that an application was sent.
fn logins(dir: &Path, rank: usize) -> Vec<String> {
    let seen = std::fs::read_to_string(dir.join(format!("{rank}.seen"))).unwrap();
    let logins = seen.lines().filter_map(|l| l.strip_prefix("login "));
    logins.map(str::to_owned).collect()
}

fn connections(dir: &Path, rank: usize) -> usize {
    let seen = std::fs::read_to_string(dir.join(format!("{rank}.seen"))).unwrap();
    seen.lines().filter(|l| *l == "connection").count()
}

// ------------------------------------------------------------ the browser

/// The browser of alice, logged in to the portal. The core lets a browser
/// session ask for ten accesses in a row: there are several.
struct Browser {
    pki: TestPki,
    port: u16,
    cookies: Vec<String>,
    asked: Cell<usize>,
}

impl Browser {
    /// The status, the cookie set and the body of an answer.
    async fn send(&self, request: Request<Full<Bytes>>) -> (u16, Option<String>, String) {
        let tcp = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let config = browser_client_config(Offer::X25519MlKem768, &self.pki.root_anchor()).unwrap();
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let connector = tokio_rustls::TlsConnector::from(config);
        let tls = connector.connect(name, tcp).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(connection);
        let answer = sender.send_request(request).await.unwrap();
        let status = answer.status().as_u16();
        let cookie = answer.headers().get("set-cookie").map(|c| {
            let c = c.to_str().unwrap();
            c.split(';').next().unwrap().to_owned()
        });
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        (status, cookie, String::from_utf8(body.to_vec()).unwrap())
    }

    /// Opens `resource` from the portal, then its page `/`: the status and
    /// what the user sees.
    async fn open(&self, resource: &str) -> (u16, String) {
        let origin = format!("127.0.0.1:{}", self.port);
        let session = &self.cookies[self.asked.get() / PER_COOKIE];
        self.asked.set(self.asked.get() + 1);
        let ask = format!(r#"{{"resource":"{resource}","account":"admin","protocol":"web"}}"#);
        let request = Request::post("/api/v1/access")
            .header("host", &origin)
            .header("origin", format!("https://{origin}"))
            .header("sec-fetch-site", "same-origin")
            .header("cookie", format!("__Host-ostena_session={session}"))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(ask)))
            .unwrap();
        let (status, _, body) = self.send(request).await;
        assert_eq!(status, 200, "{body}");
        let answer: serde_json::Value = serde_json::from_str(&body).unwrap();
        let launch = answer["launch"].as_str().unwrap();
        let (host, path) = launch
            .strip_prefix("https://")
            .unwrap()
            .split_once('/')
            .unwrap();
        let get = |path: &str, cookie: &str| {
            Request::get(path)
                .header("host", host)
                .header("cookie", cookie)
                .body(Full::default())
                .unwrap()
        };
        let (status, cookie, body) = self.send(get(&format!("/{path}"), "")).await;
        if status != 200 {
            return (status, body);
        }
        // At once: the vault may not have answered the agent yet.
        let (status, _, body) = self.send(get("/", &cookie.unwrap())).await;
        (status, body)
    }

    async fn opened(&self, resource: &str) {
        let expected = format!("inside {resource}");
        assert_eq!(self.open(resource).await, (200, expected));
    }

    async fn refused(&self, resource: &str) {
        let (status, body) = self.open(resource).await;
        assert!(status >= 400, "{status} {body}");
    }
}

// ------------------------------------------------------------- the site

/// One application, its account and the right of alice on it.
async fn application(pool: &PgPool, name: &str, origin: &str, pin: &str, auth: WebAuth) -> Uuid {
    let web = WebSettings::of(&ResourceWeb {
        origins: vec![origin.to_owned()],
        spki_sha256: vec![pin.to_owned()],
        mode: WebMode::default(),
        tls12: false,
        paths: vec![],
        auth,
    })
    .unwrap();
    let place = origin.strip_prefix("https://").unwrap();
    let (host, port) = place.split_once(':').unwrap_or((place, "443"));
    let target = NewTarget {
        name,
        host,
        port: port.parse().unwrap(),
        group: "lab",
        ssh_host_key: None,
        rdp: None,
        web: Some(&web),
        vnc: None,
    };
    let resource = inventory::add_resource_by(pool, Admin::Database, &target)
        .await
        .unwrap();
    inventory::add_account(pool, name, "admin").await.unwrap();
    let rule = NewRule {
        subject: RuleSubject::User("alice"),
        target: RuleTarget::Account {
            resource: name,
            account: "admin",
        },
        protocols: vec![ostena_policy::Protocol::Web],
        effect: RuleEffect::Allow {
            functions: Functions::NONE,
            max_session_secs: 600,
            max_file_mib: None,
            emergency_secs: None,
        },
        valid_until: Some(ostena_grant::unix_now() + 86_400),
        schedule: None,
    };
    inventory::create_rule(pool, &rule).await.unwrap();
    resource
}

fn ready(site: &Site) -> Process {
    start_agent(site, &["agent.policy_applied", "agent.keyset_applied"])
}

/// Every file of `dir` that contains `needle`.
fn files_with(dir: &Path, needle: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
        if kind.is_dir() {
            found.extend(files_with(&path, needle));
        } else if kind.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            if bytes.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                found.push(path);
            }
        }
    }
    found
}

#[test]
#[expect(clippy::too_many_lines, reason = "one scenario, on one site")]
fn the_secret_of_an_application_comes_from_the_vault_directly_then_through_the_core() {
    let name = "the_secret_of_an_application_comes";
    let Some(core_db) = block_on(ostena_core::testing::TestDb::create(name)) else {
        return;
    };
    let Some(mut namespace) = Namespace::new("10.215", 'w') else {
        eprintln!("test skipped: no network namespace (root and `ip netns` needed)");
        block_on(core_db.drop_database());
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let vault_db = block_on(ostena_vault::testing::TestDb::create(name)).unwrap();
    let site = Site::new("web");
    let played = site.dir.join("applications");
    let pins = play(&mut namespace, &played);
    let host = format!("{}.2", namespace.net);

    // The vault, with limits above what is measured here.
    let port = tcp_port();
    site.vault_config(&vault_db, port);
    std::fs::OpenOptions::new()
        .append(true)
        .open(site.dir.join("vault/ostena.toml"))
        .unwrap()
        .write_all(b"\n[vault.limits]\nagent_per_minute = 1000\nagent_per_hour = 1000\ntotal_per_minute = 1000\n")
        .unwrap();
    let vault = site.start_the_vault();
    let shares = open_the_vault(&site);
    let status = site.vault_status().unwrap();
    let known = status["authority"].as_str().unwrap();
    let known = format!("authority_fingerprint = \"{known}\"\n");
    let direct = format!("address = \"127.0.0.1:{port}\"\n{known}");

    // The core with its portal; the agent, which still has a file for the
    // account.
    let web = tcp_port();
    std::fs::create_dir(site.dir.join("agent/accounts")).unwrap();
    write_private(
        &site.dir.join("agent/accounts/admin.cred"),
        LOCAL.as_bytes(),
    );
    let extra = Extra {
        pki: Some(TestPki::new("Ostena web").unwrap()),
        core: format!(
            "\n[core.web]\nlisten = \"127.0.0.1:{web}\"\norigin = \"https://127.0.0.1:{web}\"\n\
             apps_domain = \"{APPS}\"\n"
        ),
        agent_vault: Some(direct.clone()),
        agent: format!(
            "\n[[agent.scope.allow]]\nnetworks = [\"10.215.0.0/16\"]\n\
             ports = [\"443\", \"8443\"]\n\n\
             [agent.web]\naccounts_dir = \"{}\"\nsecret_storage = \"plain\"\n\n\
             [agent.sessions]\nmax_sessions = 200\nmax_sessions_per_user = 200\n\
             max_sessions_per_target = 200\n",
            site.path("agent/accounts"),
        ),
    };
    site.bastion_config(&core_db, &direct, &extra);
    site.ok(&["core", "migrate"], "");
    let core = site.start("core");
    core.wait_for("core.started");
    let pool = runtime.block_on(core_db.pool());
    let group = Some(Uuid::parse(GROUP).unwrap());
    runtime
        .block_on(inventory::create_group(
            &pool,
            group,
            "lab",
            &["bastion.lab".into()],
        ))
        .unwrap();
    let policy = site.path("core/policy.toml");
    std::fs::write(
        &policy,
        "[[allow]]\nnetworks = [\"10.215.0.0/16\"]\nports = [\"443\", \"8443\"]\n",
    )
    .unwrap();
    site.ok(&["core", "group", "policy", "lab", &policy], "");
    let form = WebAuth::Form {
        path: "/login".into(),
        username_field: "user".into(),
        password_field: "pass".into(),
        hidden_fields: true,
    };
    let (user, by_header, by_form) = runtime.block_on(async {
        let user = inventory::add_user(&pool, "alice", "Alice").await.unwrap();
        let origin = format!("https://{host}");
        let basic = application(&pool, "basic", &origin, &pins[0], WebAuth::Basic {}).await;
        let origin = format!("https://{host}:8443");
        let form = application(&pool, "form", &origin, &pins[1], form).await;
        (user, basic.to_string(), form.to_string())
    });
    let source = |resource: &str, source: &str| {
        let place = ["core", "account", "source", "--resource", resource, "admin"];
        site.ok(&[&place[..], &[source]].concat(), "");
    };
    source("basic", "vault");
    source("form", "vault");

    // Paired, enrolled, and the passwords deposited.
    let printed = site.ok(&["core", "vault", "pair", "--stdin"], &site.token(None));
    let id = word_after(&printed, "ostena vault peer confirm ");
    let fingerprint = word_after(&printed, "--fingerprint ");
    let confirm = ["vault", "peer", "confirm", &id, "--fingerprint"];
    site.ok(&[&confirm[..], &[&fingerprint]].concat(), "");
    let agent_id = enrol_with_the_core(&site, &core);
    let token = site.token(Some(&agent_id));
    site.ok(&["agent", "vault-enroll", "--stdin"], &token);
    for (resource, port, pin, value) in [
        (&by_header, 443, &pins[0], BASIC),
        (&by_form, 8443, &pins[1], FORM),
    ] {
        let destination = format!("{host}:{port},spki-sha256={pin}");
        let put = ["vault", "secret", "put", "--stdin", "--account", "admin"];
        let sheet = ["--group", GROUP, "--destination", &destination];
        site.ok(
            &[&put[..], &sheet, &["--resource", resource]].concat(),
            value,
        );
    }

    let pki = extra.pki.unwrap();
    let count = (2 * MEASURED + 40) / PER_COOKIE;
    let browser = Browser {
        pki,
        port: web,
        cookies: runtime.block_on(portal_logins(&pool, user, count)),
        asked: Cell::new(0),
    };
    // Grants older than the opening of the vault, clocks aside, are refused.
    std::thread::sleep(Duration::from_secs(6));

    // Directly, then through the core.
    let measure = |agent: &Process| {
        runtime.block_on(browser.opened("basic"));
        runtime.block_on(browser.opened("form"));
        let mark = agent.seen().len();
        for turn in 0..MEASURED {
            std::thread::sleep(PACE);
            let resource = if turn % 2 == 0 { "basic" } else { "form" };
            runtime.block_on(browser.opened(resource));
        }
        let (count, ms) = latency(agent, RECEIVED, mark);
        assert_eq!(count, MEASURED);
        ms
    };
    let agent = ready(&site);
    let direct_ms = measure(&agent);
    agent.stop();
    let config = site.dir.join("agent/ostena.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    let relayed = text.replace(&direct, &format!("via = \"core\"\n{known}"));
    std::fs::write(&config, &relayed).unwrap();
    let agent = ready(&site);
    // Enrolled again, by the tunnel of the running agent.
    let token = site.token(Some(&agent_id));
    let pid = agent.child.id().to_string();
    let enroll = ["agent", "vault-enroll", "--stdin", "--replace", "--pid"];
    site.ok(&[&enroll[..], &[&pid]].concat(), &token);
    let relayed_ms = measure(&agent);
    eprintln!("secret asked by the agent, ms (p50, p99, max), {MEASURED} sessions each:");
    eprintln!("  directly:         {direct_ms:.2?}\n  through the core: {relayed_ms:.2?}");
    let sent = (logins(&played, 0), logins(&played, 1));
    assert_eq!((sent.0.len(), sent.1.len()), (MEASURED + 2, MEASURED + 2));
    assert!(sent.0.iter().all(|l| *l == format!("admin:{BASIC}")));
    let (exit, text) = reconciled(&site, "honest");
    assert_eq!(exit, 0, "{text}");
    let opened = 2 * MEASURED + 4;
    assert!(text.contains(&format!("Concordantes : {opened}")), "{text}");

    // An account left in a file is served from it, as before; the agent
    // tells which ones remain.
    source("basic", "local");
    assert_eq!(runtime.block_on(browser.open("basic")).0, 401);
    assert_eq!(
        logins(&played, 0).last().unwrap(),
        &format!("admin:{LOCAL}")
    );
    source("basic", "vault");
    let status = site.ok(&["agent", "status", "--pid", &pid], "");
    assert!(status.contains("Secrets encore en fichier sur cet agent : 1"));

    // Sealed: no session, no fallback to the file, and the applications are
    // not even called.
    let before = [0, 1].map(|rank| connections(&played, rank));
    site.ok(&["vault", "seal"], "");
    runtime.block_on(browser.refused("basic"));
    runtime.block_on(browser.refused("form"));
    agent.wait_for("[VLT-E001]");
    assert_eq!([0, 1].map(|rank| connections(&played, rank)), before);
    unseal(&site, &shares);
    let (exit, text) = reconciled(&site, "sealed");
    assert_eq!(exit, 2, "{text}");
    assert!(text.contains("session_without_release"), "{text}");

    // The core turns: it adds the machine of an attacker, whose key it pins,
    // to an application, then puts it in its place.
    std::thread::sleep(Duration::from_secs(6));
    let evil = format!("https://{}.3", namespace.net);
    let good = format!("https://{host}");
    let turn = |origins: &[&str], pins: &[&str]| {
        runtime.block_on(async {
            sqlx::query(
                "UPDATE resource SET host = $1, web_origins = $2,
                        web_spki_sha256 = (SELECT array_agg(decode(p, 'hex') ORDER BY n)
                                             FROM unnest($3::text[]) WITH ORDINALITY u(p, n))
                  WHERE name = 'basic'",
            )
            .bind(origins[0].strip_prefix("https://").unwrap())
            .bind(origins)
            .bind(pins)
            .execute(&core_db.owner_pool().await)
            .await
            .unwrap();
        });
    };
    turn(&[&good, &evil], &[&pins[0], &pins[2]]);
    runtime.block_on(browser.refused("basic"));
    agent.wait_for("[VLT-E008]");
    turn(&[&evil], &[&pins[2]]);
    runtime.block_on(browser.refused("basic"));
    assert_eq!(connections(&played, 2), 0);
    assert_eq!([0, 1].map(|rank| connections(&played, rank)), before);
    let (exit, text) = reconciled(&site, "attacked");
    assert_eq!(exit, 1, "{text}");
    assert!(text.contains("other_destination"), "{text}");

    // An agent without vault opens nothing either, whatever its files.
    agent.stop();
    let without = relayed.replace(&format!("[agent.vault]\nvia = \"core\"\n{known}"), "");
    assert_ne!(without, relayed);
    std::fs::write(&config, without).unwrap();
    let agent = ready(&site);
    runtime.block_on(browser.refused("form"));
    agent.wait_for("VLT-E012");
    assert_eq!([0, 1].map(|rank| connections(&played, rank)), before);

    // Nobody wrote a password down: neither the logs, nor the journals, nor
    // a file of the agent.
    drop((agent, core, vault));
    for role in ["agent", "core", "vault"] {
        for secret in [BASIC, FORM, &FORM.replace('=', "%3D")] {
            let encoded = STANDARD.encode(format!("admin:{secret}"));
            for needle in [secret, &encoded] {
                let mut found = String::new();
                for path in files_with(&site.dir.join(role), needle) {
                    writeln!(found, "{}", path.display()).unwrap();
                }
                assert_eq!(found, "");
            }
        }
    }
    runtime.block_on(pool.close());
    drop((site, namespace));
    block_on(vault_db.drop_database());
    block_on(core_db.drop_database());
}
