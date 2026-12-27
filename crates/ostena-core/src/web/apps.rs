//! The web applications of the isolated proxy on the web listener of the
//! core (ADR-0030, sections 2 to 4).
//!
//! - **Opening**: `POST /api/v1/access` for protocol `web` issues the grant,
//!   then the core presents it itself on a browser stream to the agent (the
//!   *lifeline* of the session: the agent ends the session when it closes,
//!   the core when the agent closes it), and registers the session under
//!   the label of its public origin. The answer carries a launch URL.
//! - **Launch**: `https://<label>.<apps domain>/.ostena/launch?code=…`
//!   exchanges a code (256 bits, 60 s, single use, bound to the login
//!   session and its source) for the cookie `__Host-ostena_app` of this
//!   host (`Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`).
//!   The page then moves on with `<meta http-equiv="refresh">`, without
//!   script: to the launch of the next public host with a new code, or, for
//!   the last one, to `/` of the entry host, so that the `Strict` cookies
//!   are sent.
//! - **Relay**: any other request to a public host must carry the cookie of
//!   that host and come from the source of the login session (when sources
//!   are bound). The core removes every `Cookie` header (the cookies of the
//!   application live on the agent), then relays the request, HTTP/1.1
//!   parsed and bounded by hyper, on a new stream of the tunnel opened for
//!   the session (class `Transfer`, the session identifier in the header),
//!   where the agent serves it with `ostena-webproxy`. A WebSocket accepted
//!   by the application is copied byte for byte.
//! - The prefix `/.ostena/` is the core's and never relayed.
//! - A session whose lifeline is lost, the agent or the core gone, is held
//!   by the agent for its grace (ADR-0041, section 9). The core that is
//!   active then takes it up again at the first request that carries the
//!   cookie of a host, from what the first one kept in the database
//!   ([`super::resume`]). A request in progress when the connection is lost
//!   fails: the bastion never plays a request twice.
//! - A session ends with its login session (revocation, logout, idle), at
//!   its maximum length, or when the agent closes its lifeline; its
//!   cookies then open nothing. The launch URL is given before the agent
//!   has accepted the session: one it ends before serving anything answers
//!   `APP-E007`, without the cause, which is in its journal.
//!
//! Every answer of the core on a public host carries a strict CSP, no
//! cache and no referrer; the answers of the application carry the headers
//! the agent imposes.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{CONNECTION, COOKIE, HOST, HeaderMap, HeaderValue, SET_COOKIE, UPGRADE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use ostena_tunnel::{CoreTunnel, StreamClass, Uuid};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::access::AppsSite;
use crate::api::source_of;
use crate::store::unix_now;

/// The cookie of a public host.
pub const COOKIE_NAME: &str = "__Host-ostena_app";
/// The launch path on a public host.
pub const LAUNCH_PATH: &str = "/.ostena/launch";
/// The prefix the core keeps on the public hosts.
pub const RESERVED_PREFIX: &str = "/.ostena/";
/// Validity of a launch code, seconds.
pub const CODE_SECS: u64 = 60;
/// How long a session refused by its agent is remembered, seconds: longer
/// than its launch code.
const REFUSED_SECS: u64 = 300;
/// Longest wait for the end of a session whose agent did not answer.
const END_GRACE: Duration = Duration::from_secs(1);
/// Most refused sessions remembered; beyond, the answer is less precise.
const MAX_REFUSED: usize = 4096;
/// Length of the label of a public origin.
pub const LABEL_LEN: usize = 26;
/// Buffer of the byte stream of one relayed connection, each direction.
const PIPE: usize = 64 * 1024;
/// Longest wait for the agent to answer the head of a request.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(90);

/// The body of the answers of the web listener.
pub type AppBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;
/// Error of a body.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The answers of the core on a public host.
pub const APP_HEADERS: &[(&str, &str)] = &[
    (
        "content-security-policy",
        "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    ),
    ("cache-control", "no-store"),
    ("referrer-policy", "no-referrer"),
    ("x-content-type-options", "nosniff"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("strict-transport-security", "max-age=63072000"),
];

/// Stable codes of the web applications on the web listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppCode {
    /// `APP-E001`: no valid session for this host (cookie absent, unknown,
    /// ended, or another source).
    NoSession,
    /// `APP-E002`: launch code absent, unknown, used or expired.
    Launch,
    /// `APP-E003`: path of the core on a public host, other than the launch.
    Reserved,
    /// `APP-E004`: the agent of the session cannot be reached.
    Agent,
    /// `APP-E006`: the session is being taken up again, its agent is not
    /// there yet.
    Resuming,
    /// `APP-E007`: the agent ended the session before it served anything (it
    /// refused the application, or a limit was reached).
    Refused,
    /// `APP-E005`: host or server name outside the domain of the web
    /// applications, or the other way round.
    Misdirected,
}

impl AppCode {
    /// Every code.
    pub const ALL: [Self; 7] = [
        Self::NoSession,
        Self::Launch,
        Self::Reserved,
        Self::Agent,
        Self::Misdirected,
        Self::Resuming,
        Self::Refused,
    ];

    /// The code, e.g. `APP-E001`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSession => "APP-E001",
            Self::Launch => "APP-E002",
            Self::Reserved => "APP-E003",
            Self::Agent => "APP-E004",
            Self::Misdirected => "APP-E005",
            Self::Resuming => "APP-E006",
            Self::Refused => "APP-E007",
        }
    }

    /// Its HTTP status.
    pub const fn status(self) -> StatusCode {
        match self {
            Self::NoSession => StatusCode::UNAUTHORIZED,
            Self::Launch => StatusCode::FORBIDDEN,
            Self::Reserved => StatusCode::NOT_FOUND,
            Self::Agent | Self::Refused => StatusCode::BAD_GATEWAY,
            Self::Misdirected => StatusCode::MISDIRECTED_REQUEST,
            Self::Resuming => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// The French text of the answer.
    pub const fn message(self) -> &'static str {
        match self {
            Self::NoSession => {
                "session d'application absente ou terminée : relancez-la depuis le portail"
            }
            Self::Launch => {
                "code de lancement invalide, utilisé ou expiré : relancez depuis le portail"
            }
            Self::Reserved => "chemin réservé au bastion",
            Self::Agent => "agent de la session injoignable",
            Self::Misdirected => "hôte hors du domaine attendu",
            Self::Resuming => "reconnexion à l'application en cours : réessayez",
            Self::Refused => {
                "la passerelle n'a pas pu ouvrir cette application : fermez les applications \
                 ouvertes dont vous n'avez plus besoin et réessayez ; si cela continue, \
                 donnez ce code à votre administrateur, la cause est dans le journal de la \
                 passerelle"
            }
        }
    }
}

/// Where a request goes, from its `Host` and its server name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// The portal and its API.
    Portal,
    /// A public host of a web application: its label and its index.
    App(String, usize),
    /// A mix of both, or a malformed host under the domain.
    Misdirected,
}

/// Whether `host` is under `domain` (the name only, without port).
fn under(host: &str, domain: &str) -> bool {
    host.len() > domain.len() + 1
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

/// The host name of an authority, lower case, without port; `None` for an
/// IPv6 literal (never a public host).
fn host_name(authority: &str) -> Option<String> {
    if authority.starts_with('[') {
        return None;
    }
    let name = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    Some(name.to_ascii_lowercase())
}

/// The label and the index of a public host `name` under `site.domain`:
/// `<label>.<domain>` is the entry (0), `<label>-<n>.<domain>` the *n*-th
/// origin (1 to 15).
pub fn parse_public(name: &str, domain: &str) -> Option<(String, usize)> {
    let left = name.strip_suffix(domain)?.strip_suffix('.')?;
    let (label, index) = match left.split_once('-') {
        None => (left, 0),
        Some((label, n)) => {
            if n.starts_with('0') {
                return None;
            }
            let n: usize = n.parse().ok()?;
            if !(1..ostena_webproxy::site::MAX_ORIGINS).contains(&n) {
                return None;
            }
            (label, n)
        }
    };
    (label.len() == LABEL_LEN
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)))
    .then(|| (label.to_owned(), index))
}

/// Where a request goes: by `Host` and the server name of the TLS
/// handshake. A host under the domain of the applications never reaches
/// the API, the portal never reaches the relay; a server name of one world
/// with a `Host` of the other is misdirected.
pub fn destination(headers: &HeaderMap, sni: Option<&str>, site: Option<&AppsSite>) -> Destination {
    let Some(site) = site else {
        return Destination::Portal;
    };
    let mut hosts = headers.get_all(HOST).iter();
    let host = match (hosts.next(), hosts.next()) {
        (Some(h), None) => h.to_str().ok().and_then(host_name),
        _ => None,
    };
    let sni_app = sni.is_some_and(|s| under(&s.to_ascii_lowercase(), &site.domain));
    match host {
        Some(name) if under(&name, &site.domain) => {
            if sni.is_some() && !sni_app {
                return Destination::Misdirected;
            }
            match parse_public(&name, &site.domain) {
                Some((label, index)) => Destination::App(label, index),
                None => Destination::Misdirected,
            }
        }
        _ if sni_app => Destination::Misdirected,
        _ => Destination::Portal,
    }
}

/// What a public host holds: the digest of its pending launch code and of
/// its cookie.
#[derive(Debug, Default)]
struct HostState {
    code: Option<([u8; 32], u64)>,
    cookie: Option<[u8; 32]>,
}

/// The launch codes and cookies of the public hosts of a session.
#[derive(Debug)]
struct Hosts(Mutex<Vec<HostState>>);

impl Hosts {
    fn new(count: usize) -> Self {
        Self(Mutex::new(
            (0..count).map(|_| HostState::default()).collect(),
        ))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<HostState>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new launch code for host `index`, valid [`CODE_SECS`] from `now`;
    /// the previous one of that host stops working.
    fn new_code(&self, index: usize, now: u64) -> Option<Zeroizing<String>> {
        let raw = Zeroizing::new(ostena_crypto::rand::array::<32>().ok()?);
        let text = Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..]));
        let digest = ostena_crypto::sha256::digest(&raw[..]);
        self.lock().get_mut(index)?.code = Some((digest, now + CODE_SECS));
        Some(text)
    }

    /// Consumes the launch code `code` of host `index` at `now`.
    fn take_code(&self, index: usize, code: &[u8], now: u64) -> bool {
        let digest = ostena_crypto::sha256::digest(code);
        let mut state = self.lock();
        let Some(host) = state.get_mut(index) else {
            return false;
        };
        match host.code {
            Some((expected, until))
                if now <= until && ostena_crypto::constant_time_eq(&expected, &digest) =>
            {
                host.code = None;
                true
            }
            _ => false,
        }
    }

    /// Sets the cookie of host `index` (its 32 bytes).
    fn set_cookie(&self, index: usize, cookie: &[u8]) {
        if let Some(host) = self.lock().get_mut(index) {
            host.cookie = Some(ostena_crypto::sha256::digest(cookie));
        }
    }

    /// Whether `cookie` (its 32 bytes) is the cookie of host `index`.
    fn cookie_matches(&self, index: usize, cookie: &[u8]) -> bool {
        let digest = ostena_crypto::sha256::digest(cookie);
        self.lock()
            .get(index)
            .and_then(|h| h.cookie)
            .is_some_and(|c| ostena_crypto::constant_time_eq(&c, &digest))
    }

    /// Forgets every code and cookie.
    fn clear(&self) {
        for host in self.lock().iter_mut() {
            *host = HostState::default();
        }
    }
}

/// One web application session of the portal.
#[derive(Debug)]
pub struct AppSession {
    /// The label of its public origins.
    pub label: String,
    /// Its number of public hosts (origins of the application).
    pub hosts: usize,
    /// Where the launch leads on the entry host ([`entry_path`]).
    pub entry: String,
    /// The session of the agent.
    pub session: Uuid,
    /// The jti of its grant.
    pub jti: Uuid,
    /// The agent that serves it.
    pub agent: Uuid,
    /// The user of the portal.
    pub user: Uuid,
    /// The login session of the portal.
    pub login_session: Uuid,
    /// The source that opened it (IPv4 address or IPv6 /64).
    pub source: IpAddr,
    /// When it ends at the latest, Unix seconds.
    pub ends_at: u64,
    tunnel: Arc<CoreTunnel>,
    state: Hosts,
    ended: watch::Sender<bool>,
    /// Whether the agent answered a request.
    served: AtomicBool,
    /// Whether the agent ended it before that; set before `ended`.
    refused: AtomicBool,
}

impl AppSession {
    /// Ends the session: its cookies open nothing more.
    pub fn end(&self) {
        let _ = self.ended.send(true);
        self.state.clear();
    }

    /// Whether the session ended.
    pub fn is_ended(&self) -> bool {
        *self.ended.borrow()
    }

    /// The agent closed the lifeline: a session that never served anything
    /// was refused.
    fn ended_by_agent(&self) {
        if !self.served.load(Ordering::Relaxed) {
            self.refused.store(true, Ordering::Release);
        }
    }

    /// Whether the agent ended the session before it served anything.
    fn is_refused(&self) -> bool {
        self.refused.load(Ordering::Acquire)
    }

    /// Turns `true` when the session ends.
    pub fn ended(&self) -> watch::Receiver<bool> {
        self.ended.subscribe()
    }
}

/// The web application sessions open, by label.
#[derive(Debug, Default)]
pub struct AppSessions {
    open: Mutex<HashMap<String, Arc<AppSession>>>,
    /// The labels being taken up again, one request at a time.
    turns: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The labels whose agent ended the session before it served anything,
    /// until when they are remembered (Unix seconds).
    refused: Mutex<HashMap<String, u64>>,
}

/// What opens a session in the registry.
#[derive(Debug)]
pub struct NewApp {
    /// The label of its public origins.
    pub label: String,
    /// Its number of public hosts.
    pub hosts: usize,
    /// Where the launch leads on the entry host ([`entry_path`]).
    pub entry: String,
    /// The session of the agent.
    pub session: Uuid,
    /// The jti of its grant.
    pub jti: Uuid,
    /// The agent.
    pub agent: Uuid,
    /// The user.
    pub user: Uuid,
    /// The login session.
    pub login_session: Uuid,
    /// The address of the browser.
    pub peer: IpAddr,
    /// When it ends at the latest.
    pub ends_at: u64,
    /// The tunnel of the agent.
    pub tunnel: Arc<CoreTunnel>,
}

impl AppSessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<AppSession>>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the requests of `label` hold to take it up again.
    pub fn turn(&self, label: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut turns = self.turns.lock().unwrap_or_else(PoisonError::into_inner);
        turns.retain(|_, turn| Arc::strong_count(turn) > 1);
        turns.entry(label.to_owned()).or_default().clone()
    }

    /// Registers again the application `found`, of `login`, now served by
    /// `stream`; `None` if its label is taken. Its cookies are those it
    /// had; a launch code does not survive.
    pub fn restore(
        &self,
        found: super::resume::FoundApp,
        login: &super::session::SessionRecord,
        stream: &super::gateway::GatewayStream,
    ) -> Option<Arc<AppSession>> {
        let hosts = found.app.hosts.clamp(1, ostena_webproxy::site::MAX_ORIGINS);
        let state = Hosts::new(hosts);
        for (index, digest) in found.cookies {
            if let Some(host) = state.lock().get_mut(index) {
                host.cookie = Some(digest);
            }
        }
        let session = Arc::new(AppSession {
            label: found.app.label,
            hosts,
            entry: found.app.entry,
            session: stream.session,
            jti: stream.jti,
            agent: stream.agent,
            user: login.user,
            login_session: login.login_session,
            source: found.app.source,
            ends_at: found.app.ends_at,
            tunnel: stream.tunnel.clone(),
            state,
            ended: watch::channel(false).0,
            served: AtomicBool::new(true),
            refused: AtomicBool::new(false),
        });
        let mut map = self.lock();
        map.retain(|_, s| !s.is_ended());
        if map.contains_key(&session.label) {
            return None;
        }
        map.insert(session.label.clone(), session.clone());
        Some(session)
    }

    /// Registers `app` and returns it with the launch URL of its entry
    /// host; `None` if the label is taken (never in practice: 130 random
    /// bits) or the random generator fails.
    pub fn open(&self, app: NewApp, site: &AppsSite) -> Option<(Arc<AppSession>, String)> {
        let hosts = app.hosts.clamp(1, ostena_webproxy::site::MAX_ORIGINS);
        let session = Arc::new(AppSession {
            label: app.label,
            hosts,
            entry: app.entry,
            session: app.session,
            jti: app.jti,
            agent: app.agent,
            user: app.user,
            login_session: app.login_session,
            source: source_of(app.peer),
            ends_at: app.ends_at,
            tunnel: app.tunnel,
            state: Hosts::new(hosts),
            ended: watch::channel(false).0,
            served: AtomicBool::new(false),
            refused: AtomicBool::new(false),
        });
        let code = session.state.new_code(0, unix_now())?;
        let mut map = self.lock();
        map.retain(|_, s| !s.is_ended());
        if map.contains_key(&session.label) {
            return None;
        }
        map.insert(session.label.clone(), session.clone());
        drop(map);
        let url = format!(
            "{}{LAUNCH_PATH}?code={}",
            public_origin(site, &session.label, 0),
            code.as_str()
        );
        Some((session, url))
    }

    /// The session of `label`, if open.
    pub fn find(&self, label: &str) -> Option<Arc<AppSession>> {
        self.lock().get(label).filter(|s| !s.is_ended()).cloned()
    }

    /// Ends and forgets the session of `label`. If its agent refused it,
    /// the label is remembered for [`REFUSED_SECS`]: the launch URL is
    /// already in the browser, which must not read that its code is wrong.
    pub fn close(&self, label: &str) {
        let mut open = self.lock();
        let Some(s) = open.remove(label) else {
            return;
        };
        s.end();
        if s.is_refused() {
            let now = unix_now();
            let mut refused = self.refused.lock().unwrap_or_else(PoisonError::into_inner);
            refused.retain(|_, until| *until > now);
            if refused.len() < MAX_REFUSED {
                refused.insert(s.label.clone(), now.saturating_add(REFUSED_SECS));
            }
        }
    }

    /// Why the agent of `app` did not answer a request: it may be ending the
    /// session at this very moment, which its lifeline tells just after.
    pub async fn unanswered(app: &AppSession) -> AppCode {
        if !app.served.load(Ordering::Relaxed) {
            let mut ended = app.ended();
            let _ = tokio::time::timeout(END_GRACE, ended.wait_for(|e| *e)).await;
        }
        if app.is_refused() {
            AppCode::Refused
        } else {
            AppCode::Agent
        }
    }

    /// Whether the agent of `label` ended it before it served anything.
    pub fn was_refused(&self, label: &str) -> bool {
        // Ended, and not closed yet.
        let open = self.lock();
        if let Some(app) = open.get(label) {
            return app.is_refused();
        }
        self.refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(label)
            .is_some_and(|until| *until > unix_now())
    }

    /// Sessions open.
    pub fn open_count(&self) -> usize {
        self.lock().values().filter(|s| !s.is_ended()).count()
    }
}

/// `https://<label>[-<index>].<domain>[:<port>]`.
pub fn public_origin(site: &AppsSite, label: &str, index: usize) -> String {
    let host = if index == 0 {
        format!("{label}.{}", site.domain)
    } else {
        format!("{label}-{index}.{}", site.domain)
    };
    if site.port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{}", site.port)
    }
}

/// The value of the parameter `code` of a query.
fn code_of(query: Option<&str>) -> Option<Zeroizing<Vec<u8>>> {
    let value = query?
        .split('&')
        .find_map(|pair| pair.strip_prefix("code="))?;
    if value.len() != 43 {
        return None;
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .ok()
        .filter(|raw| raw.len() == 32)
        .map(Zeroizing::new)
}

/// An answer of the core on a public host.
pub fn answer(status: StatusCode, body: Bytes, content_type: &'static str) -> Response<AppBody> {
    let mut response = Response::new(
        Full::new(body)
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    let headers = response.headers_mut();
    for (name, value) in APP_HEADERS {
        headers.insert(*name, HeaderValue::from_static(value));
    }
    headers.insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    response
}

/// The refusal `code`.
pub fn refusal(code: AppCode) -> Response<AppBody> {
    answer(
        code.status(),
        Bytes::from(format!("{} {}\n", code.as_str(), code.message())),
        "text/plain; charset=utf-8",
    )
}

/// Whether the request is a page the browser goes to, which a person reads.
pub fn navigates(method: &Method, headers: &HeaderMap) -> bool {
    method == Method::GET
        && headers
            .get("sec-fetch-mode")
            .is_some_and(|m| m.as_bytes() == b"navigate")
}

/// The style of [`refusal_page`], admitted by its digest.
const PAGE_STYLE: &str = "body{margin:0;min-height:100vh;display:grid;place-items:center;\
    font:16px/1.5 system-ui,sans-serif;background:#faf7f5;color:#1a1214}\
    main{max-width:34rem;padding:2rem}h1{font-size:1.5rem;margin:0 0 .75rem}\
    p{margin:0 0 1.25rem}code{color:#6f6468}\
    a{display:inline-block;padding:.6rem 1.1rem;border-radius:.5rem;\
    background:#8c1d40;color:#fff;text-decoration:none}\
    @media(prefers-color-scheme:dark){body{background:#150d10;color:#faf7f5}\
    code{color:#b3a6aa}a{background:#e0688c;color:#150d10}}";

/// The refusal `code` as a page, with the way back to the portal at
/// `portal` (its origin, from the validated configuration).
pub fn refusal_page(code: AppCode, portal: &str) -> Response<AppBody> {
    let message = code.message();
    let mut letters = message.chars();
    let first = letters.next().map(|c| c.to_uppercase().to_string());
    let body = format!(
        "<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width\">\
         <title>Application non ouverte · Ostena</title><style>{PAGE_STYLE}</style></head>\
         <body><main><h1>L'application ne s'est pas ouverte</h1><p>{}{}.</p>\
         <p><code>{}</code></p><a href=\"{portal}/\">Revenir au portail</a></main></body></html>\n",
        first.unwrap_or_default(),
        letters.as_str(),
        code.as_str(),
    );
    let mut response = answer(code.status(), Bytes::from(body), "text/html; charset=utf-8");
    let digest = STANDARD.encode(ostena_crypto::sha256::digest(PAGE_STYLE.as_bytes()));
    let policy = format!(
        "default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'"
    );
    if let Ok(policy) = HeaderValue::from_str(&policy) {
        response
            .headers_mut()
            .insert(hyper::header::CONTENT_SECURITY_POLICY, policy);
    }
    response
}

/// The answer while the agent of the session is not back: a page tries again
/// by itself, a script reads `Retry-After`. Nothing was relayed.
pub fn resuming(method: &Method, headers: &HeaderMap) -> Response<AppBody> {
    let code = AppCode::Resuming;
    let mut response = if navigates(method, headers) {
        answer(
            code.status(),
            Bytes::from_static(
                "<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\">\
                 <meta http-equiv=\"refresh\" content=\"2\"><title>Ostena</title></head>\
                 <body>Reconnexion…</body></html>\n"
                    .as_bytes(),
            ),
            "text/html; charset=utf-8",
        )
    } else {
        refusal(code)
    };
    response
        .headers_mut()
        .insert(hyper::header::RETRY_AFTER, HeaderValue::from_static("2"));
    response
}

/// What a launch did, for the audit record.
#[derive(Debug, Clone)]
pub struct Launched {
    /// The session.
    pub app: Arc<AppSession>,
    /// The public host launched.
    pub host: String,
    /// The digest of the cookie it was given.
    pub cookie: [u8; 32],
}

/// Where the launch of an application leads: its first allowed path
/// prefix (the root may be refused, ADR-0030 section 5), else `/`. Only
/// the characters of a plain path are taken, nothing to escape in the
/// page of the launch: otherwise `/`.
pub fn entry_path(first_prefix: Option<&str>) -> String {
    match first_prefix {
        Some(p)
            if p.starts_with('/')
                && p.len() <= 256
                && ostena_webproxy::rights::valid_prefix(p)
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b)) =>
        {
            p.to_owned()
        }
        _ => "/".to_owned(),
    }
}

/// `GET /.ostena/launch?code=…` on host `index` of `app`, from `peer`:
/// the code exchanged for the cookie of the host, then the page that moves
/// on.
///
/// # Errors
///
/// [`AppCode::Launch`] for a code absent, unknown, used or expired, or a
/// browser of another source (with `bind_source`).
pub fn launch(
    app: &Arc<AppSession>,
    index: usize,
    site: &AppsSite,
    query: Option<&str>,
    peer: IpAddr,
    bind_source: bool,
) -> Result<(Response<AppBody>, Launched), AppCode> {
    let now = unix_now();
    if bind_source && source_of(peer) != app.source {
        return Err(AppCode::Launch);
    }
    let code = code_of(query).ok_or(AppCode::Launch)?;
    if !app.state.take_code(index, &code, now) {
        return Err(AppCode::Launch);
    }
    let raw = Zeroizing::new(ostena_crypto::rand::array::<32>().map_err(|_| AppCode::Launch)?);
    let cookie = Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..]));
    app.state.set_cookie(index, &raw[..]);
    let next = if index + 1 < app.hosts {
        let code = app.state.new_code(index + 1, now).ok_or(AppCode::Launch)?;
        Zeroizing::new(format!(
            "{}{LAUNCH_PATH}?code={}",
            public_origin(site, &app.label, index + 1),
            code.as_str()
        ))
    } else {
        Zeroizing::new(format!(
            "{}{}",
            public_origin(site, &app.label, 0),
            app.entry
        ))
    };
    let page = Zeroizing::new(format!(
        "<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"refresh\" content=\"0;url={}\"><title>Ostena</title></head>\
         <body>Ouverture de l'application…</body></html>\n",
        next.as_str()
    ));
    let mut response = answer(
        StatusCode::OK,
        Bytes::from(page.as_bytes().to_vec()),
        "text/html; charset=utf-8",
    );
    let set = Zeroizing::new(format!(
        "{COOKIE_NAME}={}; Path=/; Secure; HttpOnly; SameSite=Strict",
        cookie.as_str()
    ));
    if let Ok(value) = HeaderValue::from_str(&set) {
        response.headers_mut().insert(SET_COOKIE, value);
    }
    let host = public_origin(site, &app.label, index)
        .trim_start_matches("https://")
        .to_owned();
    Ok((
        response,
        Launched {
            app: app.clone(),
            host,
            cookie: ostena_crypto::sha256::digest(&raw[..]),
        },
    ))
}

/// Whether the request presents the cookie of host `index` of `app`, from
/// its source (with `bind_source`).
pub fn admitted(
    app: &AppSession,
    index: usize,
    headers: &HeaderMap,
    peer: IpAddr,
    bind_source: bool,
) -> bool {
    if bind_source && source_of(peer) != app.source {
        return false;
    }
    super::session::cookie_secret(headers, COOKIE_NAME)
        .is_some_and(|raw| app.state.cookie_matches(index, &raw))
}

/// Whether `request` asks for a protocol upgrade.
fn is_upgrade<B>(request: &Request<B>) -> bool {
    request.headers().contains_key(UPGRADE)
        && request.headers().get_all(CONNECTION).iter().any(|v| {
            v.to_str().is_ok_and(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
            })
        })
}

/// Relays `request` to the agent of `app` on a new stream of the tunnel.
/// An upgraded connection (WebSocket accepted by the application) is
/// copied byte for byte by a task pushed to `upgrades`.
///
/// # Errors
///
/// [`AppCode::Agent`] if the stream cannot be opened or the agent does not
/// answer.
pub async fn relay(
    app: &AppSession,
    mut request: Request<Incoming>,
    upgrades: &Mutex<Vec<tokio::task::JoinHandle<()>>>,
) -> Result<Response<AppBody>, AppCode> {
    let channel = app
        .tunnel
        .open_channel(app.session, StreamClass::Transfer)
        .await
        .map_err(|e| {
            tracing::warn!(event = "web_app.stream_failed", session = %app.session, "{e}");
            AppCode::Agent
        })?;
    let (io, _copies) = ostena_tunnel::pipe::duplex(channel, PIPE);
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .handshake::<_, Incoming>(TokioIo::new(io))
        .await
        .map_err(|_| AppCode::Agent)?;
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let browser_upgrade = is_upgrade(&request).then(|| hyper::upgrade::on(&mut request));
    // The cookies of the application live on the agent; the cookie of the
    // core stays here.
    request.headers_mut().remove(COOKIE);
    let mut response = tokio::time::timeout(RESPONSE_TIMEOUT, sender.send_request(request))
        .await
        .map_err(|_| AppCode::Agent)?
        .map_err(|e| {
            tracing::warn!(event = "web_app.relay_failed", session = %app.session, "{e}");
            AppCode::Agent
        })?;
    app.served.store(true, Ordering::Relaxed);
    if response.status() == StatusCode::SWITCHING_PROTOCOLS
        && let Some(browser) = browser_upgrade
    {
        let agent = hyper::upgrade::on(&mut response);
        let mut ended = app.ended();
        let task = tokio::spawn(async move {
            if let (Ok(browser), Ok(agent)) = (browser.await, agent.await) {
                let mut browser = TokioIo::new(browser);
                let mut agent = TokioIo::new(agent);
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut browser, &mut agent) => {}
                    _ = ended.wait_for(|e| *e) => {}
                }
            }
        });
        upgrades
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(task);
    }
    Ok(response.map(|body| body.map_err(Into::into).boxed_unsync()))
}

/// Watches `app` until it ends: its login session revoked (`cut`), its
/// maximum length, or its lifeline closed by the agent. Returns why, and
/// whether it is over: with `holds`, a lifeline lost is not.
pub async fn watch_until_end(
    app: &AppSession,
    mut lifeline: ostena_tunnel::Channel,
    mut cut: watch::Receiver<bool>,
    holds: bool,
) -> (&'static str, bool) {
    let wait = Duration::from_secs(app.ends_at.saturating_sub(unix_now()));
    let mut ended = app.ended();
    let mut buf = [0u8; 64];
    let reason = tokio::select! {
        _ = cut.wait_for(|c| *c) => ("session du portail révoquée", true),
        () = tokio::time::sleep(wait) => ("durée maximale de la session atteinte", true),
        _ = ended.wait_for(|e| *e) => ("session fermée par le core", true),
        lost = async {
            // The agent writes nothing more on the lifeline: its end is the
            // end of the session.
            loop {
                match lifeline.recv.read(&mut buf).await {
                    Ok(Some(_)) => {}
                    Ok(None) => return false,
                    Err(_) => return true,
                }
            }
        } => if lost && holds {
            ("ligne de vie perdue, session gardée par l'agent", false)
        } else {
            app.ended_by_agent();
            ("session terminée par l'agent", true)
        },
    };
    app.end();
    let _ = if reason.1 {
        lifeline.send.finish()
    } else {
        lifeline.send.reset(ostena_tunnel::held::DETACHED)
    };
    reason
}

/// Whether `method` and `path` are the launch.
pub fn is_launch(method: &Method, path: &str) -> bool {
    method == Method::GET && path == LAUNCH_PATH
}

/// The peer address as an IP.
pub fn ip_of(peer: SocketAddr) -> IpAddr {
    peer.ip()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const LABEL: &str = "abcdefghijklmnopqrstuvwxyz";

    fn site() -> AppsSite {
        AppsSite {
            domain: "apps.example".into(),
            port: 443,
        }
    }

    fn headers(host: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(HOST, HeaderValue::from_str(host).unwrap());
        h
    }

    #[test]
    fn the_launch_leads_to_the_first_allowed_path() {
        assert_eq!(entry_path(None), "/");
        assert_eq!(entry_path(Some("/ui")), "/ui");
        assert_eq!(entry_path(Some("/api/v1.2/x_y~z-")), "/api/v1.2/x_y~z-");
        for odd in [
            "ui", "/a\"b", "/a<b", "/a&b", "/a'b", "/../x", "/a%2e", "/a?b",
        ] {
            assert_eq!(entry_path(Some(odd)), "/", "{odd}");
        }
    }

    #[test]
    fn a_page_refused_tells_its_code_and_leads_back() {
        use http_body_util::BodyExt as _;
        for code in AppCode::ALL {
            let response = refusal_page(code, "https://bastion.example:8446");
            assert_eq!(response.status(), code.status());
            let policy = response.headers()[hyper::header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .to_owned();
            assert!(policy.starts_with("default-src 'none'; style-src 'sha256-"));
            assert!(!policy.contains("unsafe"));
            let body = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(response.into_body().collect())
                .unwrap()
                .to_bytes();
            let body = std::str::from_utf8(&body).unwrap();
            assert!(body.contains(code.as_str()), "{body}");
            assert!(body.contains("<a href=\"https://bastion.example:8446/\">"));
        }
    }

    #[test]
    fn public_hosts_are_parsed_strictly() {
        let d = "apps.example";
        assert_eq!(
            parse_public(&format!("{LABEL}.{d}"), d),
            Some((LABEL.into(), 0))
        );
        assert_eq!(
            parse_public(&format!("{LABEL}-15.{d}"), d),
            Some((LABEL.into(), 15))
        );
        for bad in [
            format!("{LABEL}-16.{d}"),
            format!("{LABEL}-0.{d}"),
            format!("{LABEL}-01.{d}"),
            format!("{LABEL}-x.{d}"),
            format!("{}.{d}", &LABEL[1..]),
            format!("{LABEL}a.{d}"),
            format!("ABCDEFGHIJKLMNOPQRSTUVWXYZ.{d}"),
            format!("x.{LABEL}.{d}"),
            format!("{LABEL}{d}"),
            d.to_owned(),
            format!("{LABEL}.other.example"),
        ] {
            assert_eq!(parse_public(&bad, d), None, "{bad}");
        }
        assert_eq!(
            public_origin(&site(), LABEL, 2),
            format!("https://{LABEL}-2.apps.example")
        );
        let other = AppsSite {
            domain: "apps.example".into(),
            port: 8443,
        };
        assert_eq!(
            public_origin(&other, LABEL, 0),
            format!("https://{LABEL}.apps.example:8443")
        );
    }

    #[test]
    fn the_two_worlds_never_meet() {
        let s = site();
        let app = format!("{LABEL}.apps.example");
        assert_eq!(
            destination(&headers(&app), Some(&app), Some(&s)),
            Destination::App(LABEL.into(), 0)
        );
        assert_eq!(
            destination(&headers(&format!("{app}:443")), None, Some(&s)),
            Destination::App(LABEL.into(), 0)
        );
        assert_eq!(
            destination(
                &headers("bastion.example"),
                Some("bastion.example"),
                Some(&s)
            ),
            Destination::Portal
        );
        // A server name of one world, a host of the other.
        assert_eq!(
            destination(&headers(&app), Some("bastion.example"), Some(&s)),
            Destination::Misdirected
        );
        assert_eq!(
            destination(&headers("bastion.example"), Some(&app), Some(&s)),
            Destination::Misdirected
        );
        // Under the domain but not a public host.
        assert_eq!(
            destination(&headers("x.apps.example"), None, Some(&s)),
            Destination::Misdirected
        );
        // No domain configured: everything is the portal's.
        assert_eq!(destination(&headers(&app), None, None), Destination::Portal);
        let mut two = headers(&app);
        two.append(HOST, HeaderValue::from_static("bastion.example"));
        assert_eq!(destination(&two, None, Some(&s)), Destination::Portal);
    }

    #[test]
    fn codes_are_single_use_and_bound() {
        let hosts = Hosts::new(2);
        let code = hosts.new_code(1, 0).unwrap();
        let raw = URL_SAFE_NO_PAD.decode(code.as_bytes()).unwrap();
        // Another host, another code, too late, then once only.
        assert!(!hosts.take_code(0, &raw, 10));
        assert!(!hosts.take_code(1, &[8; 32], 10));
        assert!(!hosts.take_code(1, &raw, CODE_SECS + 1));
        assert!(hosts.take_code(1, &raw, CODE_SECS));
        assert!(!hosts.take_code(1, &raw, 10));
        // A new code replaces the previous one.
        let first = hosts.new_code(0, 0).unwrap();
        let second = hosts.new_code(0, 0).unwrap();
        let first = URL_SAFE_NO_PAD.decode(first.as_bytes()).unwrap();
        let second = URL_SAFE_NO_PAD.decode(second.as_bytes()).unwrap();
        assert!(!hosts.take_code(0, &first, 1));
        assert!(hosts.take_code(0, &second, 1));
        // The cookie of a host opens that host only, until cleared.
        hosts.set_cookie(1, &[3; 32]);
        assert!(hosts.cookie_matches(1, &[3; 32]));
        assert!(!hosts.cookie_matches(0, &[3; 32]));
        assert!(!hosts.cookie_matches(1, &[4; 32]));
        hosts.clear();
        assert!(!hosts.cookie_matches(1, &[3; 32]));
        assert!(!hosts.take_code(5, &raw, 1));
        let q = format!("code={}", URL_SAFE_NO_PAD.encode([1u8; 32]));
        assert_eq!(code_of(Some(&q)).unwrap().as_slice(), &[1u8; 32]);
        assert!(code_of(Some("code=abc")).is_none());
        assert!(code_of(None).is_none());
        for code in AppCode::ALL {
            assert!(code.as_str().starts_with("APP-E"));
        }
    }

    proptest! {
        #[test]
        fn parsers_never_panic(host in ".{0,80}", query in ".{0,80}") {
            let _ = parse_public(&host, "apps.example");
            let _ = code_of(Some(&query));
            if let Ok(value) = HeaderValue::from_str(&host) {
                let mut h = HeaderMap::new();
                h.insert(HOST, value);
                let _ = destination(&h, Some(&host), Some(&site()));
            }
        }
    }
}
