//! The web applications of the portal on the agent (ADR-0030), when
//! `[agent.web]` is configured.
//!
//! - The **lifeline**: the core presents the grant of a web session on a
//!   browser stream; the session is opened as every browser session
//!   (grant verified and consumed, parameters from the core, target pinned)
//!   and lives as long as that stream, within the manager shared with the
//!   other sessions of the agent (quotas, idle delay, maximum length, stop
//!   of the agent).
//! - The **requests**: for each connection of the browser to a public host
//!   of the session, the core opens a `Transfer` stream of the session,
//!   where the agent serves HTTP/1.1 (hyper, bounded) with the engine
//!   `ostena-webproxy`: rights of the grant (write, upload, download),
//!   allowed paths and origins, scope control of the gateway group for each
//!   origin, TLS profile of the web applications (TLS 1.3, TLS 1.2 only for
//!   an application that admits it, logged at every session).
//!
//! A lifeline **lost**, not finished, is waited for during the grace
//! (`agent.sessions.desktop_grace_secs`, ADR-0041, section 9): the engine,
//! its cookies and its journal stay, and the core that is active then
//! attaches another one. The requests in progress fail with their streams;
//! none is played again.
//!
//! The cookies of the application stay in the jar of the session on the
//! agent; the browser never sees them.
//!
//! The **journal** (`web-jsonl-v1`, ADR-0030): every request, relayed or
//! refused, is one line sent to the core on the recording stream of the
//! session, opened before the first request is served; the core writes it
//! encrypted and seals it (ADR-0035). It fails closed, as the transcripts
//! (ADR-0016): a journal the core does not take (stream refused or lost,
//! more than [`JOURNAL_BUDGET`] bytes waiting) cuts the session. The
//! last line names the end of the session.
//!
//! The **secret** of an account at the vault (ADR-0038) is asked against the
//! grant when the session opens, for the origins the sheet names, and never
//! looked for in `accounts_dir`: without the vault, no session.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use hyper_util::rt::TokioIo;
use std::path::PathBuf;

use ostena_common::api::portal::WebAuth;
use ostena_common::config::{AgentConfig, AgentWebConfig, SecretStorage};
use ostena_crypto::tls::TrustAnchor;
use ostena_grant::Rights;
use ostena_platform::account_secrets::{self, Protection};
use ostena_scope::PinnedTarget;
use ostena_session::{Claim, EndReason, SessionManager};
use ostena_tunnel::browser::Ended;
use ostena_tunnel::control::WebTargetParams;
use ostena_tunnel::gateway::{Gateway, Session, SessionError};
use ostena_tunnel::held::{Attachments, DETACHED};
use ostena_tunnel::{Channel, TunnelError, Uuid, recording};
use ostena_webproxy::identity::{Asking, Assertion, Identity, Provider};
use ostena_webproxy::journal::{self, End};
use ostena_webproxy::{
    AppAuth, AppOrigin, Code, Denial, Journal, OriginSpec, Pinning, PublicSite, SessionSpec,
    WebEvent, WebSession, WebTls, WebTrust,
};
use tokio::sync::{mpsc, watch};

use crate::agent_vault::{self, AgentVault};

/// Buffer of one relayed connection, each direction.
const PIPE: usize = 64 * 1024;
/// Most request headers from the core.
const MAX_HEADERS: usize = 64;
/// Reading the head of a request.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Journal bytes waiting for the core at most: beyond, the session is cut
/// (as the transcript buffer of ADR-0016).
const JOURNAL_BUDGET: usize = recording::BUFFER;
/// How long the end of a session waits for its connections to close, so
/// that their last requests are in the journal.
const DRAIN: Duration = Duration::from_secs(2);
/// How long a request stream waits for its session to be registered: the
/// core knows the session before the agent has opened its journal, and the
/// browser may be that fast.
const REGISTRATION: Duration = Duration::from_secs(5);

/// The journal of one session, sent to the core on its recording stream.
///
/// [`Journal::record`] must not block: the lines go through an unbounded
/// queue whose bytes are counted; past [`JOURNAL_BUDGET`] the journal
/// fails, which ends the session.
pub(crate) struct StreamJournal {
    session: String,
    queue: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    queued: Arc<AtomicUsize>,
    budget: usize,
    failed: watch::Sender<bool>,
}

impl StreamJournal {
    /// The journal of `session` and the queue the forwarding task reads.
    fn new(session: Uuid, budget: usize) -> (Self, mpsc::UnboundedReceiver<Vec<u8>>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (failed, _) = watch::channel(false);
        (
            Self {
                session: session.to_string(),
                queue: Mutex::new(Some(tx)),
                queued: Arc::default(),
                budget,
                failed,
            },
            rx,
        )
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<mpsc::UnboundedSender<Vec<u8>>>> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues one line; `within_budget`: refused beyond the budget.
    fn push(&self, mut line: Vec<u8>, within_budget: bool) {
        line.push(b'\n');
        let mut queue = self.lock();
        let Some(tx) = queue.as_ref() else {
            return;
        };
        let len = line.len();
        let queued = self.queued.fetch_add(len, Ordering::AcqRel) + len;
        if (within_budget && queued > self.budget) || tx.send(line).is_err() {
            self.queued.fetch_sub(len, Ordering::AcqRel);
            // Dropped: the core sees a journal without its end line.
            *queue = None;
            drop(queue);
            tracing::warn!(
                event = "web.journal_lost",
                session = %self.session,
                queued,
                "journal de l'application web non pris par le core : session coupée"
            );
            self.failed.send_replace(true);
        }
    }

    /// Writes the end line and closes the journal.
    pub(crate) fn close(&self, end: End) {
        let line = journal::end_line(journal::now_ms(), &self.session, end);
        self.push(line.into_bytes(), false);
        self.lock().take();
    }

    /// Resolves when the journal failed.
    pub(crate) async fn failure(&self) {
        let mut failed = self.failed.subscribe();
        let _ = failed.wait_for(|f| *f).await;
    }
}

impl Journal for StreamJournal {
    fn record(&self, event: &WebEvent) {
        self.push(event.to_json_line().into_bytes(), true);
    }
}

pub(crate) type PumpResult = Result<Result<(), TunnelError>, tokio::task::JoinError>;

/// The transcript pump of a journal (ADR-0016), in a task of its own.
pub(crate) struct JournalPump(pub(crate) tokio::task::JoinHandle<Result<(), TunnelError>>);

impl JournalPump {
    /// Opens the recording stream of `session` and starts its journal.
    pub(crate) async fn start(
        gateway: &OnceLock<Gateway>,
        session: Uuid,
        grace: Duration,
    ) -> Result<(Arc<StreamJournal>, Self), Ended> {
        let Some(gateway) = gateway.get() else {
            return Err(ended("pas de lien avec le core"));
        };
        let stream = gateway.open_recording(session).await.map_err(|e| {
            tracing::warn!(
                event = "web.journal_lost",
                cause = %e.code(),
                session = %session,
                "flux du journal impossible à ouvrir : {e}"
            );
            ended("journal impossible")
        })?;
        let (journal, lines) = StreamJournal::new(session, JOURNAL_BUDGET);
        let journal = Arc::new(journal);
        let (to_pump, pieces) = mpsc::channel(recording::QUEUE);
        tokio::spawn(forward(lines, journal.queued.clone(), to_pump));
        // With the grace of the lifeline; its own buffer is enough for the
        // requests in progress: no new one comes while the core is away.
        let options = recording::Options {
            resume: (!grace.is_zero()).then(|| recording::Resume {
                link: Arc::clone(gateway.link()),
                session,
                grace,
            }),
            ..recording::Options::default()
        };
        let pump = tokio::spawn(recording::run(pieces, stream, options));
        Ok((journal, Self(pump)))
    }

    /// Waits for the pump (`pumped` if it already returned): every byte
    /// acknowledged by the core, or the loss, logged.
    pub(crate) async fn finish(self, pumped: Option<PumpResult>, session: Uuid) {
        let pumped = match pumped {
            Some(result) => result,
            None => self.0.await,
        };
        let lost = match pumped {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(e),
            Err(_) => Some(TunnelError::ConnectionLost(
                "pompe du journal arrêtée".into(),
            )),
        };
        if let Some(e) = lost {
            tracing::warn!(
                event = "web.journal_lost",
                session = %session,
                code = e.code(),
                "journal de l'application web incomplet : {e}"
            );
        }
    }
}

/// Moves the queued lines to the transcript pump, waiting for room.
async fn forward(
    mut lines: mpsc::UnboundedReceiver<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    to: mpsc::Sender<Vec<u8>>,
) {
    while let Some(line) = lines.recv().await {
        let len = line.len();
        if to.send(line).await.is_err() {
            return;
        }
        queued.fetch_sub(len, Ordering::AcqRel);
    }
}

/// The end of a session as the core is told it.
pub(crate) fn end_text(reason: EndReason) -> &'static str {
    match reason {
        EndReason::Closed => "session fermée par le core",
        EndReason::Revoked => "session révoquée",
        EndReason::Cut => "coupée par un superviseur",
        EndReason::Expired => "durée maximale atteinte",
        EndReason::Idle => "inactivité",
        EndReason::Shutdown => "arrêt de l'agent",
        EndReason::Error => "erreur",
    }
}

/// The end of a session as its journal says it.
pub(crate) fn journal_end(reason: EndReason) -> End {
    match reason {
        EndReason::Closed => End::Closed,
        // The journal has no reason of its own for a cut (ADR-0045).
        EndReason::Revoked | EndReason::Cut => End::Revoked,
        EndReason::Expired | EndReason::Idle => End::Expired,
        EndReason::Shutdown => End::Shutdown,
        EndReason::Error => End::Error,
    }
}

/// The scope control of the gateway group: the local ceiling and the
/// policy pushed by the core, both (as for every driver).
pub(crate) struct GatewayPinning(pub(crate) Arc<OnceLock<Gateway>>);

impl Pinning for GatewayPinning {
    async fn pin(&self, host: &str, port: u16) -> Result<PinnedTarget, Denial> {
        let gateway = self.0.get().ok_or_else(|| Denial {
            code: Code::Scope,
            reason: "pas de lien avec le core".into(),
            scope_code: None,
        })?;
        gateway.state().pin(host, port).await.map_err(|e| Denial {
            code: Code::Scope,
            reason: e.to_string(),
            scope_code: match &e {
                SessionError::Scope(s) => Some(s.code().as_str()),
                _ => None,
            },
        })
    }
}

type Engine = WebSession<GatewayPinning>;

/// One open web session: its engine, its traffic mark, its end, and the
/// mark its connections hold while they run.
struct Open {
    engine: Arc<Engine>,
    activity: ostena_session::Activity,
    ended: watch::Receiver<bool>,
    live: mpsc::Sender<()>,
}

/// What one connection of the browser holds of its session.
struct Served {
    engine: Arc<Engine>,
    activity: ostena_session::Activity,
    ended: watch::Receiver<bool>,
    live: mpsc::Sender<()>,
}

/// The web applications of this agent.
#[derive(Clone)]
pub(crate) struct WebApps {
    pub(crate) gateway: Arc<OnceLock<Gateway>>,
    pub(crate) sessions: SessionManager,
    /// The CA bundle of `[agent.web]`, for the applications without pins.
    anchors: Option<Arc<Vec<TrustAnchor>>>,
    /// Where the secrets of the accounts are read (`[agent.web]`).
    secrets: Option<Arc<Secrets>>,
    /// The vault, for the accounts it serves.
    vault: Option<Arc<AgentVault>>,
    open: Arc<Mutex<HashMap<Uuid, Open>>>,
    /// Told each time a session is registered in `open`.
    registered: Arc<watch::Sender<()>>,
    /// The sessions about to be in `open`, or to be refused: the vault may
    /// take a while, and the browser does not wait for it.
    opening: Arc<watch::Sender<HashSet<Uuid>>>,
    holds: Arc<Mutex<LoginHolds>>,
    /// How long a session waits for its lifeline once lost.
    pub(crate) grace: Duration,
    /// The isolated browser (`[agent.web.isolated]`).
    #[cfg(target_os = "linux")]
    pub(crate) isolated: Option<Arc<crate::web_isolated::Isolated>>,
}

/// Follows the lifeline of `session` until it ends: `true` if it was
/// finished by the core, `false` if none came back within `grace`.
async fn lifeline(
    session: Uuid,
    channel: &mut Channel,
    attached: &mut Attachments,
    grace: Duration,
) -> bool {
    let mut buf = [0u8; 64];
    loop {
        // The core writes nothing on it: its end is the end of the session.
        let next = tokio::select! {
            read = channel.recv.read(&mut buf) => match read {
                Ok(Some(_)) => continue,
                Ok(None) => return true,
                Err(_) => None,
            },
            // Before the loss was seen here.
            next = attached.next() => Some(next),
        };
        let next = if let Some(next) = next {
            next
        } else {
            tracing::warn!(
                event = "agent.browser_detached",
                session = %session,
                grace_secs = grace.as_secs(),
                "ligne de vie de l'application web perdue, session gardée"
            );
            let Ok(next) = tokio::time::timeout(grace, attached.next()).await else {
                tracing::warn!(
                    event = "agent.browser_lost",
                    session = %session,
                    "application web non reprise dans la grâce"
                );
                return false;
            };
            next
        };
        let mut lost = std::mem::replace(channel, next);
        let _ = lost.send.reset(DETACHED);
        tracing::info!(event = "agent.browser_resumed", session = %session);
    }
}

/// A session being opened, until dropped.
struct Opening(Uuid, Arc<watch::Sender<HashSet<Uuid>>>);

impl Opening {
    fn new(session: Uuid, all: &Arc<watch::Sender<HashSet<Uuid>>>) -> Self {
        all.send_modify(|all| {
            all.insert(session);
        });
        Self(session, Arc::clone(all))
    }
}

impl Drop for Opening {
    fn drop(&mut self) {
        self.1.send_modify(|all| {
            all.remove(&self.0);
        });
    }
}

/// How long the login of an account is not played again after the
/// application refused it (ADR-0030, amendment of 2026-12-23): sessions
/// opened one after the other would lock the account.
const LOGIN_HOLD: Duration = Duration::from_secs(300);
/// Most accounts held at once; the oldest gives way.
const MAX_HOLDS: usize = 256;

/// The accounts whose login just failed once their secret was sent, by
/// entry origin and account.
#[derive(Debug, Default)]
struct LoginHolds(HashMap<(String, String), Instant>);

impl LoginHolds {
    /// Whether the login of `key` is held at `now`.
    fn held(&mut self, key: &(String, String), now: Instant) -> bool {
        self.0
            .retain(|_, since| now.saturating_duration_since(*since) < LOGIN_HOLD);
        self.0.contains_key(key)
    }

    fn hold(&mut self, key: (String, String), now: Instant) {
        if self.0.len() >= MAX_HOLDS
            && let Some(oldest) = self
                .0
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(k, _)| k.clone())
        {
            self.0.remove(&oldest);
        }
        self.0.insert(key, now);
    }
}

/// Where the secrets of the accounts are read.
#[derive(Debug)]
struct Secrets {
    dir: PathBuf,
    credentials: Option<PathBuf>,
    protection: Protection,
}

impl Secrets {
    fn of(web: &AgentWebConfig) -> Option<Self> {
        Some(Self {
            dir: web.accounts_dir.clone()?,
            // systemd decrypts the credentials of the unit (Linux).
            credentials: std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from),
            protection: match web.secret_storage {
                SecretStorage::Platform => Protection::Platform,
                SecretStorage::Plain => Protection::Plain,
            },
        })
    }
}

/// The authentication of `params`, with the secret of its account, read on
/// this agent, when its kind plays one.
fn auth_of(params: &WebTargetParams, secrets: Option<&Secrets>) -> Result<AppAuth, String> {
    AppAuth::of(&params.auth, &params.account, || {
        let secrets = secrets.ok_or(
            "l'application s'authentifie avec le secret du compte et \
             [agent.web] accounts_dir est absent",
        )?;
        account_secrets::read(
            &secrets.dir,
            secrets.credentials.as_deref(),
            &params.account,
            secrets.protection,
        )
        .map_err(|e| format!("secret du compte : {e}"))
    })
}

pub(crate) fn ended(reason: impl Into<String>) -> Ended {
    Ended {
        reason: reason.into(),
        bytes_to_target: 0,
        bytes_from_target: 0,
        redirected_to: None,
    }
}

/// 32 bytes written in lower-case hex.
pub(crate) fn sha256_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// The description of a session for the engine, from the parameters of
/// the core and the rights of the verified grant.
fn spec_of(
    session_id: Uuid,
    params: &WebTargetParams,
    (rights, max_file_bytes): (Rights, Option<u64>),
    anchors: Option<&Arc<Vec<TrustAnchor>>>,
    auth: AppAuth,
) -> Result<SessionSpec, String> {
    if !params.spki_sha256.is_empty() && params.spki_sha256.len() != params.origins.len() {
        return Err("une empreinte par origine, ou aucune".into());
    }
    let tls = if params.tls12 {
        WebTls::AllowTls12
    } else {
        WebTls::Tls13
    };
    let mut origins = Vec::with_capacity(params.origins.len());
    for (i, text) in params.origins.iter().enumerate() {
        let origin = AppOrigin::parse(text).map_err(|e| format!("origine {text} : {e}"))?;
        let trust = match params.spki_sha256.get(i) {
            Some(pin) => WebTrust::SpkiPin(
                sha256_hex(pin).ok_or_else(|| format!("empreinte invalide pour {text}"))?,
            ),
            None => WebTrust::Pki(
                anchors
                    .map(|a| a.as_ref().clone())
                    .ok_or("application sans empreinte et [agent.web] ca_bundle absent")?,
            ),
        };
        origins.push(OriginSpec { origin, trust, tls });
    }
    Ok(SessionSpec {
        session_id: session_id.to_string(),
        site: PublicSite::new(&params.site, &params.apps_domain, params.public_port)
            .map_err(|e| e.to_string())?,
        origins,
        read_only: !rights.contains(Rights::WEB_WRITE),
        paths: params.paths.clone(),
        upload: rights.contains(Rights::FILE_UPLOAD),
        download: rights.contains(Rights::FILE_DOWNLOAD),
        max_file_bytes,
        limits: ostena_webproxy::Limits::default(),
        auth,
        identity: None,
    })
}

/// The core, for the applications that trust Ostena (ADR-0047).
struct CoreProvider {
    gateway: Arc<OnceLock<Gateway>>,
    session: Uuid,
}

impl Provider for CoreProvider {
    fn ask(&self, post: bool, parameters: String) -> Asking<'_> {
        Box::pin(async move {
            let gateway = self.gateway.get().ok_or("pas de lien avec le core")?;
            match gateway.assertion(self.session, post, parameters).await {
                Ok((url, form)) => Ok(Assertion { url, form }),
                Err(SessionError::Core { code, message }) => Err(format!("{code} : {message}")),
                Err(e) => Err(e.to_string()),
            }
        })
    }
}

/// Who answers the application of `params`, if it trusts Ostena.
pub(crate) fn identity_of(
    gateway: &Arc<OnceLock<Gateway>>,
    session: Uuid,
    params: &WebTargetParams,
) -> Option<Identity> {
    params.assertion_url.clone().map(|url| Identity {
        url,
        provider: Arc::new(CoreProvider {
            gateway: Arc::clone(gateway),
            session,
        }),
    })
}

/// The parameters of `session` if it asks for the isolated browser
/// (ADR-0013).
fn isolated(session: &Session) -> Option<WebTargetParams> {
    let params: WebTargetParams = serde_json::from_value(session.web.clone()?).ok()?;
    params.isolated.then_some(params)
}

impl WebApps {
    /// The web applications of `agent`, `None` without `[agent.web]`.
    ///
    /// # Errors
    ///
    /// The CA bundle cannot be read.
    pub(crate) fn start(
        agent: &AgentConfig,
        gateway: Arc<OnceLock<Gateway>>,
        sessions: SessionManager,
        vault: Option<Arc<AgentVault>>,
    ) -> Result<Option<Self>, String> {
        let Some(web) = &agent.web else {
            return Ok(None);
        };
        let mut bundle = None;
        let mut anchors = None;
        if let Some(path) = &web.ca_bundle {
            let failed =
                |e: &dyn std::fmt::Display| format!("agent.web.ca_bundle {} : {e}", path.display());
            let pem = std::fs::read(path).map_err(|e| failed(&e))?;
            let read = ostena_crypto::tls::target::anchors_from_pem(&pem);
            anchors = Some(Arc::new(read.map_err(|e| failed(&e))?));
            bundle = Some(pem);
        }
        #[cfg(target_os = "linux")]
        let isolated = match &web.isolated {
            Some(config) => Some(Arc::new(crate::web_isolated::Isolated::new(
                config,
                bundle.as_deref(),
            )?)),
            None => None,
        };
        drop(bundle);
        Ok(Some(Self {
            gateway,
            sessions,
            anchors,
            secrets: Secrets::of(web).map(Arc::new),
            vault,
            open: Arc::default(),
            registered: Arc::new(watch::Sender::new(())),
            opening: Arc::default(),
            holds: Arc::default(),
            grace: Duration::from_secs(agent.sessions.desktop_grace_secs),
            #[cfg(target_os = "linux")]
            isolated,
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Open>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How long the browser stream of `session` is waited for once lost: a
    /// session of the proxy follows its own lifeline.
    pub(crate) fn stream_grace(&self, session: &Session) -> Duration {
        if isolated(session).is_some() {
            self.grace
        } else {
            Duration::ZERO
        }
    }

    /// The parameters of the core and the description of the session for
    /// the engine.
    async fn prepare(&self, session: &Session) -> Result<(WebTargetParams, SessionSpec), Ended> {
        let session_id = session.session_id;
        if crate::web_ssh::must_be_watched(session) {
            return Err(ended(crate::web_ssh::PORTAL_ONLY));
        }
        let Some(params) = session
            .web
            .clone()
            .and_then(|v| serde_json::from_value::<WebTargetParams>(v).ok())
        else {
            return Err(ended("paramètres web absents de la réponse du core"));
        };
        let claims = &session.grant.claims;
        let auth = if session.vault && params.auth != (WebAuth::None {}) {
            // Never a file of this agent instead.
            let secret = agent_vault::web_secret(self.vault.as_deref(), session, &params)
                .await
                .map_err(|e| ended(e.logged(session_id).to_string()))?;
            AppAuth::of(&params.auth, &params.account, || Ok(secret))
        } else {
            auth_of(&params, self.secrets.as_deref())
        };
        let mut spec = auth
            .and_then(|auth| {
                spec_of(
                    session_id,
                    &params,
                    (claims.rights, claims.max_file_bytes()),
                    self.anchors.as_ref(),
                    auth,
                )
            })
            .map_err(|e| {
                tracing::warn!(event = "web.session_refused", session = %session_id, "{e}");
                ended(format!("application web refusée : {e}"))
            })?;
        spec.identity = identity_of(&self.gateway, session_id, &params);
        if params.tls12 {
            // Accepted deviation (ADR-0030, section 6), per application.
            tracing::warn!(
                event = "web.tls12_admitted",
                session = %session_id,
                origin = %params.origins.first().map_or("", String::as_str),
                "TLS 1.2 admis pour cette application web (écart accepté)"
            );
        }
        Ok((params, spec))
    }

    /// Plays the login form, if any, before the first request of the
    /// browser. A failure leaves the user on the login page of the
    /// application or, when the bastion read that page (`hidden_fields`), on
    /// a page that explains it; the account is then held for a while.
    async fn login(
        &self,
        engine: &WebSession<GatewayPinning>,
        params: &WebTargetParams,
        session_id: Uuid,
    ) {
        let lock = || self.holds.lock().unwrap_or_else(PoisonError::into_inner);
        let holds = matches!(
            params.auth,
            WebAuth::Form {
                hidden_fields: true,
                ..
            }
        );
        let key = (
            params.origins.first().cloned().unwrap_or_default(),
            params.account.clone(),
        );
        if holds && lock().held(&key, Instant::now()) {
            engine.suspend_login();
            tracing::warn!(
                event = "web.login_suspended",
                session = %session_id,
                cause = Code::LoginSuspended.as_str(),
                "connexion automatique non jouée : compte refusé il y a moins de {} s",
                LOGIN_HOLD.as_secs()
            );
            return;
        }
        if let Err(e) = engine.login().await {
            if holds && engine.secret_sent() {
                lock().hold(key, Instant::now());
            }
            tracing::warn!(
                event = "web.login_failed",
                session = %session_id,
                cause = e.code.as_str(),
                "connexion à l'application web refusée : {}",
                e.reason
            );
        }
    }

    /// Runs the web session `session` as long as its lifeline `channel`.
    pub(crate) async fn run(&self, session: Session, channel: Channel) -> Ended {
        if let Some(params) = isolated(&session) {
            if crate::web_ssh::must_be_watched(&session) {
                return ended(crate::web_ssh::PORTAL_ONLY);
            }
            #[cfg(target_os = "linux")]
            return self.run_isolated(session, params, channel).await;
            #[cfg(not(target_os = "linux"))]
            {
                drop(params);
                return ended("navigateur isolé : agent Debian seulement");
            }
        }
        self.run_proxied(session, channel).await
    }

    async fn run_proxied(&self, session: Session, mut channel: Channel) -> Ended {
        let session_id = session.session_id;
        let Some(mut attached) = self.gateway.get().map(|g| g.holds().register(session_id)) else {
            return ended("pas de lien avec le core");
        };
        let opening = Opening::new(session_id, &self.opening);
        let (params, spec) = match self.prepare(&session).await {
            Ok(prepared) => prepared,
            Err(e) => return e,
        };
        // The journal stream first: no request is served unrecorded.
        let (journal, mut pump) =
            match JournalPump::start(&self.gateway, session_id, self.grace).await {
                Ok(started) => started,
                Err(e) => return e,
            };
        let engine = match WebSession::new(
            spec,
            Arc::new(GatewayPinning(self.gateway.clone())),
            journal.clone(),
        ) {
            Ok(engine) => Arc::new(engine),
            Err(e) => {
                tracing::warn!(event = "web.session_refused", session = %session_id, "{e}");
                journal.close(End::Error);
                return ended(format!("application web refusée : {e}"));
            }
        };
        let resource = Uuid::from_bytes(session.grant.claims.resource.to_bytes()).to_string();
        let claim = Claim {
            protocol: ostena_session::Protocol::Web,
            subject: session.grant.claims.subject.to_bytes(),
            // The core ends the lifeline of a revoked login session.
            login_session: session_id.to_bytes(),
            target: Arc::from(resource.as_str()),
        };
        let max = Duration::from_secs(session.max_session_secs.into());
        let mut managed = match self.sessions.open(claim, session_id.to_bytes(), max) {
            Ok(managed) => managed,
            Err(e) => {
                tracing::warn!(
                    event = "web.session_refused",
                    cause = e.code(),
                    session = %session_id,
                    "limite des sessions de l'agent atteinte : {e}"
                );
                journal.close(End::Error);
                return ended(format!("limite atteinte ({})", e.code()));
            }
        };
        let (end, ended_rx) = watch::channel(false);
        let (live, mut drained) = mpsc::channel(1);
        self.register(
            session_id,
            Open {
                engine: engine.clone(),
                activity: managed.activity(),
                ended: ended_rx,
                live,
            },
        );
        drop(opening);
        // Registered first: the browser arrives while the form is played, and
        // its requests wait for the end of it in the engine.
        self.login(&engine, &params, session_id).await;
        drop(engine);
        tracing::info!(
            event = "web.session_opened",
            session = %session_id,
            origins = params.origins.len(),
            "application web ouverte"
        );
        let mut pumped = None;
        let mut abandoned = false;
        let reason = tokio::select! {
            reason = managed.ended() => reason,
            closed = lifeline(session_id, &mut channel, &mut attached, self.grace) => {
                abandoned = !closed;
                EndReason::Closed
            }
            () = journal.failure() => EndReason::Error,
            result = &mut pump.0 => {
                pumped = Some(result);
                EndReason::Error
            }
        };
        let _ = end.send(true);
        self.lock().remove(&session_id);
        // The connections close (their last requests are journaled as their
        // bodies drop), within a bound.
        let _ = tokio::time::timeout(DRAIN, drained.recv()).await;
        journal.close(journal_end(reason));
        let _ = channel.send.finish();
        managed.finish(reason);
        pump.finish(pumped, session_id).await;
        ended(if abandoned {
            "navigateur non revenu dans la grâce"
        } else {
            end_text(reason)
        })
    }

    /// Registers an open session, for the request streams already waiting
    /// for it and the next ones.
    fn register(&self, session: Uuid, open: Open) {
        self.lock().insert(session, open);
        self.registered.send_replace(());
    }

    fn served(&self, session: Uuid) -> Option<Served> {
        self.lock().get(&session).map(|o| Served {
            engine: o.engine.clone(),
            activity: o.activity.clone(),
            ended: o.ended.clone(),
            live: o.live.clone(),
        })
    }

    /// What a connection of the browser needs of `session`: waited for as
    /// long as the session is opening, and within [`REGISTRATION`] when
    /// this agent has not heard of it yet.
    async fn registered(&self, session: Uuid) -> Option<Served> {
        // Subscribed before the first look: no change is missed.
        let mut registered = self.registered.subscribe();
        let mut opening = self.opening.subscribe();
        let unheard = tokio::time::Instant::now() + REGISTRATION;
        loop {
            if let Some(served) = self.served(session) {
                return Some(served);
            }
            if opening.borrow_and_update().contains(&session) {
                // Registered before it stops opening, or refused.
                opening.wait_for(|all| !all.contains(&session)).await.ok()?;
                return self.served(session);
            }
            tokio::select! {
                changed = registered.changed() => changed.ok()?,
                changed = opening.changed() => changed.ok()?,
                () = tokio::time::sleep_until(unheard) => return None,
            }
        }
    }

    /// Serves the requests of one connection of the browser, relayed by the
    /// core on `channel`, for the web session `session`, once it is open; an
    /// unknown session has its stream reset.
    pub(crate) fn attach(&self, session: Uuid, channel: Channel) {
        let apps = self.clone();
        tokio::spawn(async move {
            let Some(Served {
                engine,
                activity,
                mut ended,
                live,
            }) = apps.registered(session).await
            else {
                tracing::warn!(event = "web.stream_refused", session = %session, "session web inconnue");
                channel.refuse();
                return;
            };
            drop(apps);
            let (io, _copies) = ostena_tunnel::pipe::duplex(channel, PIPE);
            let service = hyper::service::service_fn(move |request| {
                let engine = engine.clone();
                let activity = activity.clone();
                async move {
                    activity.touch();
                    Ok::<_, Infallible>(engine.handle(request).await)
                }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT)
                .keep_alive(true)
                .max_headers(MAX_HEADERS);
            let connection = builder
                .serve_connection(TokioIo::new(io), service)
                .with_upgrades();
            tokio::select! {
                _ = connection => {}
                _ = ended.wait_for(|e| *e) => {}
            }
            drop(live);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> WebTargetParams {
        WebTargetParams {
            account: "admin".into(),
            site: "abcdefghijklmnopqrstuvwxyz".into(),
            apps_domain: "apps.example".into(),
            public_port: 443,
            origins: vec![
                "https://bmc.example".into(),
                "https://bmc.example:8443".into(),
            ],
            spki_sha256: vec!["ab".repeat(32), "cd".repeat(32)],
            tls12: false,
            paths: vec!["/ui".into()],
            auth: WebAuth::default(),
            isolated: false,
            assertion_url: None,
        }
    }

    #[test]
    fn a_refused_account_is_held_then_released() {
        let key = |n: &str| ("https://fw.example".to_owned(), n.to_owned());
        let mut holds = LoginHolds::default();
        let t0 = Instant::now();
        assert!(!holds.held(&key("root"), t0));
        holds.hold(key("root"), t0);
        assert!(holds.held(&key("root"), t0 + LOGIN_HOLD / 2));
        assert!(!holds.held(&key("other"), t0));
        assert!(!holds.held(&key("root"), t0 + LOGIN_HOLD));
        for i in 0..=MAX_HOLDS {
            let at = t0 + Duration::from_millis(i as u64);
            holds.hold(key(&i.to_string()), at);
        }
        assert_eq!(holds.0.len(), MAX_HOLDS);
        assert!(!holds.held(&key("0"), t0 + Duration::from_secs(1)));
    }

    #[test]
    fn the_rights_of_the_grant_decide() {
        let id = Uuid::from_bytes([1; 16]);
        let spec = spec_of(id, &params(), (Rights::NONE, None), None, AppAuth::None).unwrap();
        assert!(spec.read_only && !spec.upload && !spec.download);
        assert_eq!(spec.paths, vec!["/ui".to_owned()]);
        assert_eq!(spec.origins.len(), 2);
        assert!(matches!(spec.origins[0].trust, WebTrust::SpkiPin(p) if p == [0xab; 32]));
        assert_eq!(spec.origins[1].tls, WebTls::Tls13);
        let all = Rights::WEB_WRITE
            .with(Rights::FILE_UPLOAD)
            .with(Rights::FILE_DOWNLOAD);
        let spec = spec_of(id, &params(), (all, Some(1 << 20)), None, AppAuth::None).unwrap();
        assert!(!spec.read_only && spec.upload && spec.download);
        assert_eq!(spec.max_file_bytes, Some(1 << 20));
        let tls12 = WebTargetParams {
            tls12: true,
            ..params()
        };
        assert_eq!(
            spec_of(id, &tls12, (all, None), None, AppAuth::None)
                .unwrap()
                .origins[0]
                .tls,
            WebTls::AllowTls12
        );
    }

    /// The core announces a session before the agent has opened its journal:
    /// a request stream already there is served once it is registered.
    #[tokio::test(start_paused = true)]
    async fn a_request_stream_waits_for_its_session() {
        let id = Uuid::from_bytes([1; 16]);
        let gateway = Arc::new(OnceLock::new());
        let apps = WebApps {
            gateway: gateway.clone(),
            sessions: SessionManager::new(ostena_session::Limits::new(1), Vec::new()),
            anchors: None,
            secrets: None,
            open: Arc::default(),
            registered: Arc::new(watch::Sender::new(())),
            opening: Arc::default(),
            vault: None,
            holds: Arc::default(),
            grace: Duration::ZERO,
            #[cfg(target_os = "linux")]
            isolated: None,
        };
        let started = tokio::time::Instant::now();
        assert!(apps.registered(id).await.is_none(), "unknown session");
        assert_eq!(started.elapsed(), REGISTRATION);

        let early = tokio::spawn({
            let apps = apps.clone();
            async move { apps.registered(id).await.is_some() }
        });
        tokio::task::yield_now().await;
        // The vault takes its time: a session that opens is waited for.
        let opening = Opening::new(id, &apps.opening);
        tokio::time::sleep(3 * REGISTRATION).await;
        assert!(!early.is_finished());
        let claim = Claim {
            protocol: ostena_session::Protocol::Web,
            subject: [2; 16],
            login_session: id.to_bytes(),
            target: Arc::from("app"),
        };
        let managed = apps
            .sessions
            .open(claim, id.to_bytes(), Duration::from_secs(60))
            .unwrap();
        let spec = spec_of(id, &params(), (Rights::NONE, None), None, AppAuth::None).unwrap();
        let (journal, _lines) = StreamJournal::new(id, JOURNAL_BUDGET);
        let engine = WebSession::new(spec, Arc::new(GatewayPinning(gateway)), Arc::new(journal));
        let (_end, ended) = watch::channel(false);
        let (live, _drained) = mpsc::channel(1);
        let registered = tokio::time::Instant::now();
        apps.register(
            id,
            Open {
                engine: Arc::new(engine.unwrap()),
                activity: managed.activity(),
                ended,
                live,
            },
        );
        drop(opening);
        assert!(early.await.unwrap());
        assert_eq!(registered.elapsed(), Duration::ZERO, "served at once");

        // Refused while it opens: its streams do not wait any longer.
        let other = Uuid::from_bytes([9; 16]);
        let opening = Opening::new(other, &apps.opening);
        let refused = tokio::spawn({
            let apps = apps.clone();
            async move { apps.registered(other).await.is_none() }
        });
        tokio::task::yield_now().await;
        let started = tokio::time::Instant::now();
        drop(opening);
        assert!(refused.await.unwrap());
        assert_eq!(started.elapsed(), Duration::ZERO, "refused at once");
    }

    fn event(path: &str) -> WebEvent {
        WebEvent {
            ts_ms: 1,
            session: Uuid::from_bytes([1; 16]).to_string(),
            kind: journal::Kind::Request,
            origin: "https://bmc.example".into(),
            method: "GET".into(),
            path: path.into(),
            status: 200,
            bytes_in: 0,
            bytes_out: 10,
            duration_ms: 1,
            code: None,
            scope_code: None,
            sha256: None,
        }
    }

    #[tokio::test]
    async fn the_journal_ends_with_its_end_line() {
        let id = Uuid::from_bytes([1; 16]);
        let (journal, mut lines) = StreamJournal::new(id, JOURNAL_BUDGET);
        journal.record(&event("/a"));
        journal.close(End::Revoked);
        journal.record(&event("/late"));
        let mut stream = Vec::new();
        while let Some(line) = lines.recv().await {
            stream.extend_from_slice(&line);
        }
        let mut reader = ostena_recorder::web::JournalReader::new(
            ostena_recorder::web::Limits::default(),
            &id.to_string(),
        );
        reader.feed(&stream);
        let mut count = 0;
        while reader.next_line().unwrap().is_some() {
            count += 1;
        }
        reader.finish().unwrap();
        assert_eq!(count, 2, "nothing after the end line");
        assert_eq!(reader.end(), Some(ostena_recorder::EndReason::Revoked));
        assert!(!*journal.failed.borrow());
    }

    #[tokio::test]
    async fn a_journal_beyond_its_budget_fails_closed() {
        let id = Uuid::from_bytes([1; 16]);
        let (journal, mut lines) = StreamJournal::new(id, 400);
        journal.record(&event("/a"));
        assert!(!*journal.failed.borrow());
        journal.record(&event(&"/b".repeat(200)));
        tokio::time::timeout(Duration::from_secs(1), journal.failure())
            .await
            .unwrap();
        // The end line no longer goes: the core sees a cut journal.
        journal.close(End::Closed);
        let mut count = 0;
        while lines.recv().await.is_some() {
            count += 1;
        }
        assert_eq!(count, 1);
        assert_eq!(journal_end(EndReason::Idle), End::Expired);
    }

    #[test]
    fn the_secret_of_the_account_is_read_on_the_agent() {
        let dir = std::env::temp_dir().join(format!("ostena-web-secrets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let basic = WebTargetParams {
            auth: WebAuth::Basic {},
            ..params()
        };
        assert!(auth_of(&params(), None).is_ok(), "nothing to read");
        assert!(auth_of(&basic, None).unwrap_err().contains("accounts_dir"));
        let secrets = Secrets {
            dir: dir.clone(),
            credentials: None,
            protection: Protection::Plain,
        };
        assert!(auth_of(&basic, Some(&secrets)).is_err(), "no file");
        std::fs::write(dir.join(format!("{}.cred", basic.account)), b"s3cr3t").unwrap();
        let auth = auth_of(&basic, Some(&secrets)).unwrap();
        assert_eq!(format!("{auth:?}"), "basic");
        let id = Uuid::from_bytes([1; 16]);
        assert_eq!(
            format!(
                "{:?}",
                spec_of(id, &basic, (Rights::NONE, None), None, auth)
                    .unwrap()
                    .auth
            ),
            "basic"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trust_is_never_nothing() {
        let id = Uuid::from_bytes([1; 16]);
        let pki = WebTargetParams {
            spki_sha256: vec![],
            ..params()
        };
        assert!(spec_of(id, &pki, (Rights::NONE, None), None, AppAuth::None).is_err());
        let anchors = Arc::new(Vec::new());
        assert!(matches!(
            spec_of(
                id,
                &pki,
                (Rights::NONE, None),
                Some(&anchors),
                AppAuth::None
            )
            .unwrap()
            .origins[0]
                .trust,
            WebTrust::Pki(_)
        ));
        for bad in [
            WebTargetParams {
                spki_sha256: vec!["ab".repeat(32)],
                ..params()
            },
            WebTargetParams {
                spki_sha256: vec!["AB".repeat(32), "cd".repeat(32)],
                ..params()
            },
            WebTargetParams {
                origins: vec!["http://bmc.example".into(), "https://x.example".into()],
                ..params()
            },
            WebTargetParams {
                site: "short".into(),
                ..params()
            },
        ] {
            assert!(
                spec_of(id, &bad, (Rights::NONE, None), None, AppAuth::None).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(sha256_hex(&"0f".repeat(32)), Some([0x0f; 32]));
        assert_eq!(sha256_hex("0f"), None);
    }
}
