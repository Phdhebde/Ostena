//! The web applications of the portal in an isolated browser (ADR-0013),
//! on a Debian agent with `[agent.web.isolated]`.
//!
//! - The browser runs in the service `ostena-webiso` of this machine
//!   ([`crate::webiso`]), under another account. The agent asks it for one,
//!   then drives it: the page of the portal receives images and sends keys
//!   and the pointer, never anything of the application
//!   ([`ostena_webproxy::isolated::bridge`]).
//! - The browser has one way out: a socket of this agent, made for the
//!   session, where the perimeter proxy ([`ostena_webproxy::egress`]) lets
//!   through the origins of the application only, each pinned by the scope
//!   control. Only the account of the service may use it.
//! - The rights of the grant are applied by the agent on each request that
//!   the browser stops at. What the person saw and these requests are
//!   recorded in one file ([`ostena_webproxy::isolated::recording`]): no
//!   request leaves before the core took its start, and the session ends
//!   if it no longer does. This is what lets a supervisor watch it
//!   (ADR-0045).
//! - No secret enters this browser: an application that needs one is
//!   refused.
//!
//! Events: `web.isolated_opened`, `web.isolated_closed`,
//! `web.isolated_refused`, `web.connect_denied`, `web.file`,
//! `web.clipboard_transfer`, `web.clipboard_refused`.

use std::collections::HashSet;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ostena_common::api::portal::WebAuth;
use ostena_common::config::AgentIsolatedConfig;
use ostena_grant::{Claims, Rights};
use ostena_session::{Claim, EndReason, MAX_MESSAGES};
use ostena_tunnel::browser::Ended;
use ostena_tunnel::control::WebTargetParams;
use ostena_tunnel::gateway::Session;
use ostena_tunnel::{Channel, Uuid};
use ostena_webproxy::egress::{Egress, Refused};
use ostena_webproxy::isolated::bridge::{Bridge, Cause, Functions, Session as Page};
use ostena_webproxy::isolated::control::Rules;
use ostena_webproxy::isolated::link::{self, Answer, Open};
use ostena_webproxy::isolated::recording::{Feed, Recording};
use ostena_webproxy::journal::{self, Kind};
use ostena_webproxy::{AppOrigin, Code, Journal, WebEvent};
use tokio::io::{DuplexStream, ReadHalf, WriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

use crate::vnc_recording::recorded_end;
use crate::web_apps::{GatewayPinning, WebApps, end_text, ended, identity_of, sha256_hex};

/// Buffer between the tunnel stream and the bridge.
const PIPE: usize = 256 * 1024;
/// The window until the page of the portal gives its own size.
const SIZE: (u16, u16) = (1280, 800);
/// The service answers once the browser is started: longer than it takes to
/// ask a new one its version.
const START_TIMEOUT: Duration = Duration::from_secs(15);
/// How long an application may take to accept a connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the page may take to read why its session ends.
const CLOSE_GRACE: Duration = Duration::from_millis(300);
/// Destinations refused by the perimeter that one session may journal: a
/// page asks for as many as it likes.
const MAX_DENIED: usize = 256;
/// Where a browser calls its own maker, whatever its options: refused as
/// the rest, without a line in the journal (ADR-0013, amendment).
const OWN_SERVICES: [&str; 5] = [
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "gvt1.com",
    "gvt2.com",
];

/// `[agent.web.isolated]`, ready.
#[derive(Debug)]
pub(crate) struct Isolated {
    service: PathBuf,
    egress_dir: PathBuf,
    /// The certificates of `agent.web.ca_bundle`, in base64.
    authorities: Vec<String>,
}

impl Isolated {
    /// Checks the directory of the perimeter proxies, that this agent alone
    /// may change, and empties it of a former run.
    ///
    /// # Errors
    ///
    /// That directory, or the CA bundle, cannot be used.
    pub(crate) fn new(
        config: &AgentIsolatedConfig,
        ca_bundle: Option<&[u8]>,
    ) -> Result<Self, String> {
        let dir = &config.egress_dir;
        let failed = |e: &dyn std::fmt::Display| {
            format!("agent.web.isolated.egress_dir {} : {e}", dir.display())
        };
        prepare(dir).map_err(|e| failed(&e))?;
        let authorities = match ca_bundle {
            Some(pem) => ostena_crypto::tls::target::authorities_from_pem(pem)
                .map_err(|e| format!("agent.web.ca_bundle : {e}"))?
                .iter()
                .map(|der| STANDARD.encode(der))
                .collect(),
            None => Vec::new(),
        };
        Ok(Self {
            service: config.service_dir.join(link::SOCKET),
            egress_dir: dir.clone(),
            authorities,
        })
    }

    /// Asks the service for a browser that goes out by `egress`.
    async fn browser(&self, open: &Open) -> Result<(UnixStream, String), String> {
        let asked = async {
            let mut stream = UnixStream::connect(&self.service).await?;
            link::send(&mut stream, open).await?;
            let answer: Answer = link::receive(&mut stream).await?;
            Ok::<_, std::io::Error>((stream, answer))
        };
        let answered = tokio::time::timeout(START_TIMEOUT, asked)
            .await
            .map_err(|_| "le service ne répond pas".to_owned())?;
        match answered.map_err(|e| format!("service {} : {e}", self.service.display()))? {
            (stream, Answer::Started { browser, outdated }) => {
                if outdated {
                    tracing::warn!(
                        event = "web.browser_outdated",
                        browser = %browser,
                        "navigateur isolé à mettre à jour"
                    );
                }
                Ok((stream, browser))
            }
            (_, Answer::Refused { reason }) => Err(reason),
        }
    }
}

fn prepare(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        std::fs::DirBuilder::new().mode(0o711).create(dir)?;
        // Whatever the umask of the unit.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o711))?;
    }
    let meta = std::fs::metadata(dir)?;
    let own = std::fs::metadata("/proc/self")?.uid();
    if !meta.is_dir() || meta.uid() != own || meta.mode() & 0o022 != 0 {
        return Err(std::io::Error::other(
            "doit être un dossier du compte de l'agent, modifiable par lui seul (0711)",
        ));
    }
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "sock") {
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}

/// The way out of one session: its socket, removed at the end with the
/// connections it carries.
struct WayOut {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for WayOut {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

impl WayOut {
    /// `service` is the uid of the only account that may go out this way,
    /// known once the browser is asked for.
    fn open(
        path: PathBuf,
        egress: Egress<GatewayPinning>,
        service: tokio::sync::watch::Receiver<Option<u32>>,
        denied: Denied,
    ) -> std::io::Result<Self> {
        let listener = UnixListener::bind(&path)?;
        // Its account is checked at each connection.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))?;
        let egress = Arc::new(egress);
        let denied = Arc::new(denied);
        let task = tokio::spawn(async move {
            // Dropped with this task: no connection outlives the session.
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let stream = tokio::select! {
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => stream,
                        Err(e) => {
                            tracing::warn!(event = "web.egress_failed", "{e}");
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            continue;
                        }
                    },
                    Some(_) = connections.join_next() => continue,
                };
                let uid = stream.peer_cred().ok().map(|peer| peer.uid());
                if uid.is_none() || uid != *service.borrow() {
                    tracing::warn!(event = "web.egress_stranger", uid, "connexion refusée");
                    continue;
                }
                let (egress, denied) = (Arc::clone(&egress), Arc::clone(&denied));
                connections.spawn(async move {
                    if let Err(refused) = egress.serve(stream).await {
                        denied.write(&refused);
                    }
                });
            }
        });
        Ok(Self { path, task })
    }
}

/// What the perimeter refused to a session, each destination once.
struct Denied {
    session: String,
    journal: Arc<Recording>,
    seen: Mutex<HashSet<String>>,
}

impl Denied {
    fn write(&self, refused: &Refused) {
        let Some((host, port)) = &refused.destination else {
            tracing::warn!(
                event = "web.connect_denied",
                session = %self.session,
                code = refused.denial.code.as_str(),
                "{}", refused.denial.reason
            );
            return;
        };
        let host = host.to_string();
        // An application declared at one of those names is not their own call.
        let allowed = !matches!(refused.denial.code, Code::ForeignOrigin | Code::BadRequest);
        let own = |service: &str| {
            host.strip_suffix(service)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        };
        if !allowed && OWN_SERVICES.iter().any(|s| own(s)) {
            tracing::debug!(event = "web.browser_own_call", session = %self.session, host);
            return;
        }
        let clear = refused.denial.code == Code::BadRequest;
        let scheme = if clear { "http" } else { "https" };
        let origin = format!("{scheme}://{host}:{port}");
        {
            let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
            if seen.len() >= MAX_DENIED || !seen.insert(origin.clone()) {
                return;
            }
        }
        tracing::warn!(
            event = "web.connect_denied",
            session = %self.session,
            destination = %origin,
            code = refused.denial.code.as_str(),
            scope_code = refused.denial.scope_code,
            "{}", refused.denial.reason
        );
        self.journal.record(&WebEvent {
            ts_ms: journal::now_ms(),
            session: self.session.clone(),
            kind: Kind::Denied,
            origin,
            method: if clear { "-" } else { "CONNECT" }.into(),
            path: String::new(),
            status: refused.denial.code.status().as_u16(),
            bytes_in: 0,
            bytes_out: 0,
            duration_ms: 0,
            code: Some(refused.denial.code.as_str()),
            scope_code: refused.denial.scope_code,
            sha256: None,
        });
    }
}

/// What the browser is asked to open, from the parameters of the core: the
/// origins, and the request to the service.
fn open_of(
    params: &WebTargetParams,
    authorities: &[String],
    egress: PathBuf,
) -> Result<(Vec<AppOrigin>, Open), String> {
    if params.auth != (WebAuth::None {}) {
        return Err("aucun secret n'entre dans le navigateur isolé".into());
    }
    if !params.spki_sha256.is_empty() && params.spki_sha256.len() != params.origins.len() {
        return Err("une empreinte par origine, ou aucune".into());
    }
    let pins = params
        .spki_sha256
        .iter()
        .map(|pin| sha256_hex(pin).map(|pin| STANDARD.encode(pin)))
        .collect::<Option<Vec<_>>>()
        .ok_or("empreinte invalide")?;
    if pins.is_empty() && authorities.is_empty() {
        return Err("application sans empreinte et [agent.web] ca_bundle absent".into());
    }
    let open = Open {
        version: link::VERSION,
        origins: params.origins.clone(),
        // An application with pins trusts them, not the bundle.
        authorities: if pins.is_empty() {
            authorities.to_vec()
        } else {
            Vec::new()
        },
        pins,
        tls12: params.tls12,
        egress,
        identity: params.assertion_url.clone(),
        width: SIZE.0,
        height: SIZE.1,
    };
    let origins = open.check()?;
    Ok((origins, open))
}

/// The first page: the entry point of the application, at its first allowed
/// path.
fn start_of(origins: &[AppOrigin], paths: &[String]) -> String {
    let path = paths.first().map_or("/", String::as_str);
    origins
        .first()
        .map_or_else(String::new, |origin| format!("{origin}{path}"))
}

/// Why the bridge stopped, for the core and for the manager.
fn end_of(cause: Cause) -> (&'static str, EndReason) {
    match cause {
        Cause::PersonClosed => ("fermée", EndReason::Closed),
        Cause::PortalLost => ("portail parti", EndReason::Closed),
        Cause::PageClosed => ("fermée par l'application", EndReason::Closed),
        Cause::BrowserStopped => ("navigateur isolé arrêté", EndReason::Error),
        Cause::BrowserMemory => (
            "navigateur isolé arrêté : plafond de mémoire atteint",
            EndReason::Error,
        ),
        Cause::Ended(reason) => (end_text(reason), reason),
    }
}

/// The clipboard and the files that the grant allows.
fn functions_of(claims: &Claims) -> Functions {
    let has = |right| claims.rights.contains(right);
    Functions {
        clipboard_to_target: has(Rights::CLIPBOARD_TO_TARGET),
        clipboard_from_target: has(Rights::CLIPBOARD_FROM_TARGET),
        upload: has(Rights::FILE_UPLOAD),
        download: has(Rights::FILE_DOWNLOAD),
        max_file_bytes: claims.max_file_bytes(),
    }
}

fn claim_of(session: &Session) -> Claim {
    let claims = &session.grant.claims;
    Claim {
        protocol: ostena_session::Protocol::Web,
        subject: claims.subject.to_bytes(),
        // The core cuts the stream of a revoked login session.
        login_session: session.session_id.to_bytes(),
        target: Uuid::from_bytes(claims.resource.to_bytes())
            .to_string()
            .into(),
    }
}

/// Tells the person why the session does not open.
async fn refused(
    session: Uuid,
    bridge: Bridge<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>,
    copies: tokio::task::JoinHandle<ostena_tunnel::pipe::Moved>,
    reason: String,
) -> Ended {
    tracing::warn!(event = "web.isolated_refused", session = %session, "{reason}");
    bridge.refuse(&reason).await;
    let _ = tokio::time::timeout(CLOSE_GRACE, copies).await;
    ended(reason)
}

/// The pump of a recording (ADR-0016), in a task of its own.
struct Pump(tokio::task::JoinHandle<Result<(), String>>);

impl Pump {
    /// Opens the recording stream of `session` and starts its recording.
    async fn start(apps: &WebApps, session: Uuid) -> Result<(Arc<Recording>, Self), String> {
        let gateway = apps.gateway.get().ok_or("pas de lien avec le core")?;
        let channel = gateway.open_recording(session).await.map_err(|e| {
            tracing::warn!(
                event = "web.recording_lost",
                session = %session,
                code = e.code(),
                "flux d'enregistrement refusé : {e}"
            );
            format!("enregistrement impossible ({})", e.code())
        })?;
        let (recording, feed) = Recording::start(session.to_bytes(), journal::now_ms(), SIZE);
        let options = crate::native_grace::pump(gateway, session, apps.grace);
        let task = tokio::spawn(Self::run(feed, channel, options));
        Ok((Arc::new(recording), Self(task)))
    }

    async fn run(
        feed: Feed,
        channel: Channel,
        options: ostena_tunnel::recording::Options,
    ) -> Result<(), String> {
        let (to_pump, pieces) = mpsc::channel(ostena_tunnel::recording::QUEUE);
        let feeding = tokio::spawn(feed.forward(to_pump));
        let result = ostena_tunnel::recording::run(pieces, channel, options).await;
        feeding.abort();
        result.map_err(|e| format!("{} : {e}", e.code()))
    }

    /// Resolves only if the recording is lost while the session runs.
    async fn lost(&mut self) -> String {
        match (&mut self.0).await {
            Ok(Err(e)) => e,
            Ok(Ok(())) | Err(_) => "pompe de l'enregistrement arrêtée".into(),
        }
    }

    /// Writes the end, then waits until the core has every byte.
    async fn finish(
        mut self,
        recording: &Recording,
        (session, reason): (Uuid, EndReason),
        lost: Option<String>,
    ) {
        let (images, bytes) = recording.finish(recorded_end(reason));
        let lost = match lost {
            Some(lost) => Some(lost),
            None => match (&mut self.0).await {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e),
                Err(_) => Some("pompe de l'enregistrement arrêtée".into()),
            },
        };
        if let Some(e) = lost {
            tracing::warn!(
                event = "web.recording_lost",
                session = %session,
                "enregistrement du navigateur isolé incomplet : {e}"
            );
        }
        tracing::info!(event = "web.recording_ended", session = %session, images, bytes);
    }
}

impl WebApps {
    /// Runs the web session `session` in an isolated browser, displayed on
    /// `channel`.
    pub(crate) async fn run_isolated(
        &self,
        session: Session,
        params: WebTargetParams,
        channel: Channel,
    ) -> Ended {
        let session_id = session.session_id;
        let started = Instant::now();
        let (local, copies) = ostena_tunnel::pipe::duplex(channel, PIPE);
        let (reader, writer) = tokio::io::split(local);
        let mut bridge =
            Bridge::new(reader, writer).with_functions(functions_of(&session.grant.claims));
        if let Err(e) = bridge.negotiate().await {
            tracing::warn!(event = "web.isolated_refused", session = %session_id, "{e}");
            return ended(e.to_string());
        }
        let max = Duration::from_secs(session.max_session_secs.into());
        let Some(isolated) = &self.isolated else {
            let reason = "navigateur isolé non configuré sur cet agent";
            return refused(session_id, bridge, copies, reason.into()).await;
        };
        let mut managed = match self
            .sessions
            .open(claim_of(&session), session_id.to_bytes(), max)
        {
            Ok(managed) => managed,
            Err(e) => {
                let reason = format!("limite atteinte ({})", e.code());
                return refused(session_id, bridge, copies, reason).await;
            }
        };
        crate::web_ssh::supervise(&session, &managed);
        let bridge = bridge.with_gate(managed.gate());
        // The recording first: nothing is shown nor asked unrecorded.
        let (recording, mut pump) = match Pump::start(self, session_id).await {
            Ok(started) => started,
            Err(e) => {
                managed.finish(EndReason::Error);
                return refused(session_id, bridge, copies, e).await;
            }
        };
        let opened = self
            .open_browser(isolated, &session, &params, &recording)
            .await;
        let (browser, page, way_out) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                managed.finish(EndReason::Error);
                pump.finish(&recording, (session_id, EndReason::Error), None)
                    .await;
                let reason = format!("navigateur isolé : {e}");
                return refused(session_id, bridge, copies, reason).await;
            }
        };
        let activity = managed.activity();
        let (words, heard) = mpsc::channel(MAX_MESSAGES + 1);
        let mut lost = None;
        let bridge = bridge.with_recording(Arc::clone(&recording));
        let (text, reason, end) = {
            let running = bridge.with_words(heard).run(
                browser.into_split(),
                page,
                recording.clone(),
                move || activity.touch(),
            );
            tokio::pin!(running);
            tokio::select! {
                end = &mut running => {
                    let (text, reason) = end_of(end.cause);
                    (text, reason, Some(end))
                }
                reason = managed.follow(&words) => {
                    let end = tokio::time::timeout(CLOSE_GRACE, &mut running).await;
                    (end_text(reason), reason, end.ok())
                }
                () = recording.lost() => ("enregistrement perdu", EndReason::Error, None),
                e = pump.lost() => {
                    lost = Some(e);
                    ("enregistrement perdu", EndReason::Error, None)
                }
            }
        };
        drop(way_out);
        managed.finish(reason);
        pump.finish(&recording, (session_id, reason), lost).await;
        // What the page is told last leaves before the stream.
        let _ = tokio::time::timeout(CLOSE_GRACE, copies).await;
        let bytes = end.map_or(0, |end| end.bytes_to_portal);
        tracing::info!(
            event = "web.isolated_closed",
            session = %session_id,
            reason = text,
            images = end.map(|end| end.images),
            inputs = end.map(|end| end.inputs),
            bytes_to_browser = bytes,
            duration_ms = started.elapsed().as_millis(),
        );
        Ended {
            bytes_from_target: bytes,
            ..ended(text)
        }
    }

    /// Opens the way out of `session`, then its browser.
    async fn open_browser(
        &self,
        isolated: &Isolated,
        session: &Session,
        params: &WebTargetParams,
        recording: &Arc<Recording>,
    ) -> Result<(UnixStream, Page, WayOut), String> {
        let session_id = session.session_id;
        let claims = &session.grant.claims;
        let path = isolated.egress_dir.join(format!("{session_id}.sock"));
        let (origins, open) = open_of(params, &isolated.authorities, path.clone())?;
        let egress = Egress::new(
            Arc::new(GatewayPinning(self.gateway.clone())),
            origins.clone(),
            CONNECT_TIMEOUT,
        );
        let denied = Denied {
            session: session_id.to_string(),
            journal: Arc::clone(recording),
            seen: Mutex::default(),
        };
        // Nobody goes out before the service has answered.
        let (allow, service) = tokio::sync::watch::channel(None);
        let way_out = WayOut::open(path, egress, service, denied)
            .map_err(|e| format!("proxy de périmètre : {e}"))?;
        let (browser, version) = isolated.browser(&open).await?;
        let uid = browser.peer_cred().map_err(|e| e.to_string())?.uid();
        allow.send_replace(Some(uid));
        if params.tls12 {
            // Accepted deviation (ADR-0030, section 6), per application.
            tracing::warn!(
                event = "web.tls12_admitted",
                session = %session_id,
                origin = %params.origins.first().map_or("", String::as_str),
                "TLS 1.2 admis pour cette application web (écart accepté)"
            );
        }
        tracing::info!(
            event = "web.isolated_opened",
            session = %session_id,
            origins = origins.len(),
            browser = %version,
            "application web ouverte dans le navigateur isolé"
        );
        let page = Page {
            start: start_of(&origins, &params.paths),
            rules: Rules {
                session: session_id.to_string(),
                origins,
                read_only: !claims.rights.contains(Rights::WEB_WRITE),
                paths: params.paths.clone(),
                upload: claims.rights.contains(Rights::FILE_UPLOAD),
                download: claims.rights.contains(Rights::FILE_DOWNLOAD),
                identity: identity_of(&self.gateway, session_id, params),
            },
            size: SIZE,
        };
        Ok((browser, page, way_out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> WebTargetParams {
        WebTargetParams {
            account: "admin".into(),
            site: String::new(),
            apps_domain: String::new(),
            public_port: 443,
            origins: vec!["https://bmc.example".into()],
            spki_sha256: vec!["ab".repeat(32)],
            tls12: false,
            paths: vec!["/ui".into(), "/api".into()],
            auth: WebAuth::None {},
            isolated: true,
            assertion_url: None,
        }
    }

    #[test]
    fn a_pinned_application_does_not_trust_the_bundle() {
        let authorities = vec![STANDARD.encode(b"ca")];
        let (origins, open) = open_of(&params(), &authorities, "/run/x.sock".into()).unwrap();
        assert_eq!(open.pins, [STANDARD.encode([0xab; 32])]);
        assert!(open.authorities.is_empty() && !open.tls12);
        assert_eq!(
            start_of(&origins, &params().paths),
            "https://bmc.example/ui"
        );
        assert_eq!(start_of(&origins, &[]), "https://bmc.example/");
        let pki = WebTargetParams {
            spki_sha256: Vec::new(),
            ..params()
        };
        let (_, open) = open_of(&pki, &authorities, "/run/x.sock".into()).unwrap();
        assert_eq!(open.authorities, authorities);
        assert!(open_of(&pki, &[], "/run/x.sock".into()).is_err());
    }

    #[test]
    fn what_needs_a_secret_is_refused() {
        let basic = WebTargetParams {
            auth: WebAuth::Basic {},
            ..params()
        };
        assert!(open_of(&basic, &[], "/run/x.sock".into()).is_err());
        let short = WebTargetParams {
            spki_sha256: vec!["ab".into()],
            ..params()
        };
        assert!(open_of(&short, &[], "/run/x.sock".into()).is_err());
    }

    #[test]
    fn the_directory_of_the_ways_out_is_ours_alone() {
        let dir = std::env::temp_dir().join(format!("ostena-ways-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        prepare(&dir).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o711);
        std::fs::write(dir.join("old.sock"), "").unwrap();
        prepare(&dir).unwrap();
        assert!(!dir.join("old.sock").exists());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(prepare(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
