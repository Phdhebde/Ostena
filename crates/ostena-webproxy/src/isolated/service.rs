//! `ostena webiso run`: starts the browsers, each in its sandbox and its
//! cgroup, for the agent of this machine only.
//!
//! This service decides nothing: it does not know who the person is, nor
//! what they may do. It fixes the options and the policy of the browser,
//! which the agent cannot widen, bounds what a session may use, and carries
//! the protocol of the browser to the agent without reading it.

use std::fs;
use std::io;
use std::os::unix::fs::{
    DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use ostena_common::config::WebisoConfig;
use ostena_scope::Host;
use serde_json::json;
use tokio::io::AsyncWriteExt as _;
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, Command};
use tokio::sync::Semaphore;

use super::link::{self, Answer, Cause, ENDED, Ended, Open, SOCKET, Sandbox};
use crate::url::AppOrigin;

/// Delay to ask for a browser once connected.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Delay for the browser to tell its version.
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);
/// Pause after a failed `accept`.
const ACCEPT_PAUSE: Duration = Duration::from_millis(200);
/// Processes and threads of one session.
const MAX_TASKS: u32 = 1024;
/// Where Chromium reads its policy: the package of Debian, then the builds
/// of the project itself.
const POLICY_PATHS: [&str; 3] = [
    "/etc/chromium/policies/managed/ostena.json",
    "/etc/opt/chrome/policies/managed/ostena.json",
    "/etc/opt/chrome_for_testing/policies/managed/ostena.json",
];

/// How a sandbox is started: `ostena webiso jail`, or a stand-in of the
/// tests.
#[derive(Debug, Clone)]
pub struct Launcher {
    /// The program.
    pub program: PathBuf,
    /// Its arguments.
    pub arguments: Vec<String>,
}

/// The browser as installed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Browser {
    version: String,
    outdated: bool,
}

/// The service.
#[derive(Debug)]
pub struct Service {
    config: WebisoConfig,
    launcher: Launcher,
    agent_uid: u32,
    own_uid: u32,
    /// Where the cgroups of the sessions are created; absent: no bounds.
    cgroups: Option<PathBuf>,
    listener: UnixListener,
    slots: Arc<Semaphore>,
    next: AtomicU64,
    /// The last browser seen, with the identity of its file.
    known: Mutex<Option<(FileId, Browser)>>,
}

/// What changes when the package is updated.
type FileId = (u64, u64, u64, i64);

/// Uid of `account`, from `/etc/passwd`.
fn uid_of(account: &str) -> Option<u32> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next() == Some(account)).then(|| fields.nth(1)?.parse().ok())?
    })
}

fn failed(what: impl std::fmt::Display, error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("{what} : {error}"))
}

impl Service {
    /// Checks the browser, then listens. With `bounded`, a machine that
    /// cannot bound the sessions (cgroup v2, delegated by systemd) is
    /// refused; without, it is only reported.
    ///
    /// # Errors
    ///
    /// An unknown agent account, a missing or too old browser, a directory
    /// that another account may change, or no way to bound the sessions.
    pub async fn start(
        config: WebisoConfig,
        launcher: Launcher,
        bounded: bool,
    ) -> io::Result<Self> {
        let agent_uid = uid_of(&config.agent_account)
            .ok_or_else(|| failed(&config.agent_account, "compte inconnu"))?;
        let own_uid = fs::metadata("/proc/self")?.uid();
        let cgroups = match delegated_cgroup() {
            Ok(path) => Some(path),
            Err(e) if bounded => return Err(failed("plafonds de ressources (cgroup v2)", e)),
            Err(e) => {
                tracing::warn!(
                    event = "webiso.unbounded",
                    "sessions sans plafond de mémoire ni de processeur : {e}"
                );
                None
            }
        };
        let listener = listen(&config.socket_dir, own_uid)
            .map_err(|e| failed(config.socket_dir.display(), e))?;
        let slots = usize::try_from(config.max_sessions).unwrap_or(1);
        let service = Self {
            config,
            launcher,
            agent_uid,
            own_uid,
            cgroups,
            listener,
            slots: Arc::new(Semaphore::new(slots)),
            next: AtomicU64::new(1),
            known: Mutex::new(None),
        };
        let browser = service.browser().await?;
        tracing::info!(
            event = "webiso.started",
            browser = %browser.version,
            max_sessions = service.config.max_sessions,
            "navigateur isolé prêt"
        );
        Ok(service)
    }

    /// Serves the agent, until dropped.
    pub async fn run(self: Arc<Self>) {
        loop {
            match self.listener.accept().await {
                Ok((stream, _)) => {
                    let service = Arc::clone(&self);
                    tokio::spawn(async move {
                        if let Err(e) = service.serve(stream).await {
                            tracing::warn!(event = "webiso.session_failed", "{e}");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(event = "webiso.accept_failed", "{e}");
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                }
            }
        }
    }

    async fn serve(&self, mut stream: UnixStream) -> io::Result<()> {
        let uid = stream.peer_cred()?.uid();
        if uid != self.agent_uid {
            // Not even an answer.
            tracing::warn!(event = "webiso.stranger", uid, "connexion refusée");
            return Ok(());
        }
        let open: Open =
            tokio::time::timeout(REQUEST_TIMEOUT, link::receive(&mut stream)).await??;
        let started = self.launch(&open).await;
        let (mut child, cgroup, browser) = match started {
            Ok(started) => started,
            Err(reason) => {
                tracing::warn!(event = "webiso.refused", "{reason}");
                return link::send(&mut stream, &Answer::Refused { reason }).await;
            }
        };
        let ended = self.carry(&mut stream, &mut child.process, browser).await;
        // The guardian first: the kernel then ends the whole sandbox.
        let _ = child.process.start_kill();
        let _ = child.process.wait().await;
        let (peak_mib, over_memory) = cgroup.as_ref().map_or((None, false), Cgroup::usage);
        drop(cgroup);
        let cause = match ended {
            _ if over_memory => Cause::Memory,
            Ok(cause) => cause,
            Err(_) => Cause::Closed,
        };
        tracing::info!(event = "webiso.session_ended", ?cause, peak_mib);
        let last = json!({ "method": ENDED, "params": Ended { cause, peak_mib } });
        // The agent may be gone.
        let _ = stream.write_all(format!("\0{last}\0").as_bytes()).await;
        let _ = stream.shutdown().await;
        Ok(())
    }

    /// Carries the protocol of the browser, until one side ends.
    async fn carry(
        &self,
        stream: &mut UnixStream,
        child: &mut Child,
        browser: Browser,
    ) -> io::Result<Cause> {
        link::send(
            stream,
            &Answer::Started {
                browser: browser.version,
                outdated: browser.outdated,
            },
        )
        .await?;
        let (Some(mut input), Some(mut output)) = (child.stdin.take(), child.stdout.take()) else {
            return Ok(Cause::Stopped);
        };
        let (mut asked, mut told) = stream.split();
        tokio::select! {
            // The agent closed its side. The browser is stopped at once: a
            // quiet page would never notice, and keep its place.
            carried = tokio::io::copy(&mut asked, &mut input) => carried.map(|_| Cause::Closed),
            carried = tokio::io::copy(&mut output, &mut told) => carried.map(|_| Cause::Stopped),
            _ = child.wait() => Ok(Cause::Stopped),
        }
    }

    async fn launch(&self, open: &Open) -> Result<(Session, Option<Cgroup>, Browser), String> {
        let origins = open.check()?;
        let place = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| "nombre maximal de sessions atteint".to_owned())?;
        // This service connects there for the agent: only to its socket.
        let egress = fs::symlink_metadata(&open.egress)
            .map_err(|e| format!("socket du proxy de périmètre : {e}"))?;
        if !egress.file_type().is_socket() || egress.uid() != self.agent_uid {
            return Err("socket du proxy de périmètre : pas celui de l'agent".into());
        }
        let browser = self.browser().await.map_err(|e| e.to_string())?;
        let sandbox = Sandbox {
            program: self.config.browser_path.clone(),
            arguments: arguments(open, self.config.allow_jit),
            policy: policy(&origins, open),
            policy_paths: POLICY_PATHS.iter().map(PathBuf::from).collect(),
            egress: open.egress.clone(),
            home_mib: self.config.memory_max_mib / 4,
            allow_jit: self.config.allow_jit,
        };
        let start = async {
            let mut process = Command::new(&self.launcher.program)
                .args(&self.launcher.arguments)
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            // It waits for its description: nothing runs before the bounds.
            let cgroup = match (&self.cgroups, process.id()) {
                (Some(parent), Some(pid)) => {
                    let number = self.next.fetch_add(1, Ordering::Relaxed);
                    Some(Cgroup::create(parent, number, &self.config, pid)?)
                }
                _ => None,
            };
            let input = process
                .stdin
                .as_mut()
                .ok_or_else(|| io::Error::other("entrée du bac à sable"))?;
            link::send(input, &sandbox).await?;
            Ok::<_, io::Error>((process, cgroup))
        };
        let (process, cgroup) = start.await.map_err(|e| format!("bac à sable : {e}"))?;
        let session = Session {
            process,
            _place: place,
        };
        Ok((session, cgroup, browser))
    }

    /// The installed browser, asked again when its file changed.
    async fn browser(&self) -> io::Result<Browser> {
        let path = &self.config.browser_path;
        let meta = fs::metadata(path).map_err(|e| failed(path.display(), e))?;
        if meta.mode() & 0o022 != 0 || (meta.uid() != 0 && meta.uid() != self.own_uid) {
            return Err(failed(
                path.display(),
                "modifiable par un autre compte que root",
            ));
        }
        let id = (meta.dev(), meta.ino(), meta.len(), meta.mtime());
        {
            let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((_, browser)) = known.as_ref().filter(|(known, _)| *known == id) {
                return Ok(browser.clone());
            }
        }
        let asked = Command::new(path)
            .arg("--version")
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output();
        let output = tokio::time::timeout(VERSION_TIMEOUT, asked)
            .await
            .map_err(|_| failed(path.display(), "aucune version en 10 s"))??;
        let text = String::from_utf8_lossy(&output.stdout);
        let (version, major) =
            parse_version(&text).ok_or_else(|| failed(path.display(), "version illisible"))?;
        if major < self.config.min_browser_version {
            return Err(failed(
                path.display(),
                format!(
                    "version {version}, {} au moins (webiso.min_browser_version)",
                    self.config.min_browser_version
                ),
            ));
        }
        let days = meta
            .modified()
            .ok()
            .and_then(|at| SystemTime::now().duration_since(at).ok())
            .map_or(0, |age| age.as_secs() / 86_400);
        let outdated = days > u64::from(self.config.max_browser_age_days);
        if outdated {
            tracing::warn!(
                event = "webiso.browser_outdated",
                days,
                browser = version,
                "navigateur à mettre à jour"
            );
        }
        let browser = Browser {
            version: version.to_owned(),
            outdated,
        };
        *self.known.lock().unwrap_or_else(PoisonError::into_inner) = Some((id, browser.clone()));
        Ok(browser)
    }
}

/// A browser and its place among the sessions.
#[derive(Debug)]
struct Session {
    process: Child,
    _place: tokio::sync::OwnedSemaphorePermit,
}

/// `Chromium 159.0.1.2 built on Debian`: the version and its first number.
fn parse_version(text: &str) -> Option<(&str, u32)> {
    let version = text.split_ascii_whitespace().find(|word| {
        word.len() <= 32
            && word.contains('.')
            && word.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })?;
    Some((version, version.split('.').next()?.parse().ok()?))
}

/// The options of the browser. Nothing in the configuration nor in the
/// request adds one.
fn arguments(open: &Open, allow_jit: bool) -> Vec<String> {
    let mut out: Vec<String> = [
        "--headless=new",
        "--remote-debugging-pipe",
        "--user-data-dir=/s/profile",
        "--proxy-server=http://127.0.0.1:3128",
        // The loopback too goes to the perimeter proxy, which refuses it.
        "--proxy-bypass-list=<-loopback>",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-breakpad",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--disable-gpu",
        "--disable-quic",
        "--disable-sync",
        "--lang=fr",
        "--mute-audio",
        "--password-store=basic",
    ]
    .map(str::to_owned)
    .to_vec();
    out.push(format!("--window-size={},{}", open.width, open.height));
    if !open.pins.is_empty() {
        out.push(format!(
            "--ignore-certificate-errors-spki-list={}",
            open.pins.join(",")
        ));
    }
    if !open.tls12 {
        out.push("--ssl-version-min=tls1.3".into());
    }
    if !allow_jit {
        out.push("--js-flags=--jitless".into());
    }
    out.push("about:blank".into());
    out
}

/// The managed policy of a session.
///
/// `DeveloperToolsAvailability` is not there: forbidding the tools also
/// forbids the control of the browser (ADR-0013, amendment).
fn policy(origins: &[AppOrigin], open: &Open) -> String {
    let allowed: Vec<String> = origins
        .iter()
        .map(|origin| {
            // A dot: this name, not those below.
            let dot = if matches!(origin.host(), Host::Name(_)) {
                "."
            } else {
                ""
            };
            format!("https://{dot}{}:{}", origin.host(), origin.port())
        })
        // The agent answers it: the browser must only be able to ask.
        .chain(open.identity.clone())
        .collect();
    json!({
        "URLBlocklist": ["*", "file://*", "chrome://*", "devtools://*", "view-source:*"],
        "URLAllowlist": allowed,
        "CACertificates": open.authorities,
        "CAPlatformIntegrationEnabled": false,
        "AllowFileSelectionDialogs": false,
        "AudioCaptureAllowed": false,
        "AutofillAddressEnabled": false,
        "AutofillCreditCardEnabled": false,
        "BackgroundModeEnabled": false,
        "BrowserSignin": 0,
        "ComponentUpdatesEnabled": false,
        "DefaultGeolocationSetting": 2,
        "DefaultNotificationsSetting": 2,
        "DnsOverHttpsMode": "off",
        "DownloadRestrictions": 3,
        "ExtensionInstallBlocklist": ["*"],
        "MetricsReportingEnabled": false,
        "NetworkPredictionOptions": 2,
        "PasswordManagerEnabled": false,
        "PrintingEnabled": false,
        "QuicAllowed": false,
        "SafeBrowsingProtectionLevel": 0,
        "SearchSuggestEnabled": false,
        "SyncDisabled": true,
        "TranslateEnabled": false,
        "VideoCaptureAllowed": false,
        "WebRtcIPHandling": "disable_non_proxied_udp",
    })
    .to_string()
}

/// The socket of the service. Any account may connect: the service reads
/// who does, and the directory lets nobody replace the socket.
fn listen(dir: &Path, own: u32) -> io::Result<UnixListener> {
    if !dir.exists() {
        fs::DirBuilder::new().mode(0o711).create(dir)?;
    }
    let meta = fs::metadata(dir)?;
    if !meta.is_dir() || meta.uid() != own || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "doit être un dossier du compte du service, modifiable par lui seul (0711)",
        ));
    }
    let path = dir.join(SOCKET);
    if path.symlink_metadata().is_ok() {
        if std::os::unix::net::UnixStream::connect(&path).is_ok() {
            return Err(io::Error::other("un autre service écoute déjà"));
        }
        fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// The cgroup that systemd delegated to this service (`Delegate=`), ready
/// to hold those of the sessions. The service itself moves to a leaf: only
/// a group without process can share its resources.
fn delegated_cgroup() -> io::Result<PathBuf> {
    let own = fs::read_to_string("/proc/self/cgroup")?;
    let path = own
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or_else(|| io::Error::other("cgroup v2 absent"))?;
    let root = Path::new("/sys/fs/cgroup").join(path);
    // After a restart inside the leaf.
    let root = match root.parent() {
        Some(parent) if root.ends_with("service") => parent.to_path_buf(),
        _ => root,
    };
    let leaf = root.join("service");
    if !leaf.is_dir() {
        fs::create_dir(&leaf)?;
    }
    fs::write(leaf.join("cgroup.procs"), std::process::id().to_string())?;
    fs::write(root.join("cgroup.subtree_control"), "+cpu +memory +pids")?;
    Ok(root)
}

/// The bounds of one session, removed at its end.
#[derive(Debug)]
struct Cgroup(PathBuf);

impl Cgroup {
    fn create(parent: &Path, number: u64, config: &WebisoConfig, pid: u32) -> io::Result<Self> {
        let path = parent.join(format!("session-{number}"));
        fs::create_dir(&path)?;
        let group = Self(path);
        let memory = u64::from(config.memory_max_mib) << 20;
        for (file, value) in [
            ("memory.max", memory.to_string()),
            ("memory.oom.group", "1".into()),
            // 100 % of a core: 100 ms every 100 ms.
            (
                "cpu.max",
                format!("{} 100000", config.cpu_max_percent * 1000),
            ),
            ("pids.max", MAX_TASKS.to_string()),
            ("cgroup.procs", pid.to_string()),
        ] {
            fs::write(group.0.join(file), value).map_err(|e| failed(file, e))?;
        }
        // Absent without swap accounting: then there is nothing to forbid.
        let _ = fs::write(group.0.join("memory.swap.max"), "0");
        Ok(group)
    }

    /// Most memory used, in MiB, and whether the bound killed the session.
    fn usage(&self) -> (Option<u64>, bool) {
        let read = |file: &str| fs::read_to_string(self.0.join(file)).unwrap_or_default();
        let peak = read("memory.peak").trim().parse::<u64>().ok();
        let killed = read("memory.events")
            .lines()
            .filter_map(|line| line.strip_prefix("oom_kill "))
            .any(|count| count != "0");
        (peak.map(|bytes| bytes >> 20), killed)
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = fs::write(self.0.join("cgroup.kill"), "1");
        // The kernel empties the group just after its processes died.
        for _ in 0..50 {
            if fs::remove_dir(&self.0).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        tracing::warn!(event = "webiso.cgroup_left", "{}", self.0.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> Open {
        Open {
            version: link::VERSION,
            origins: vec![
                "https://app.lan.example".into(),
                "https://[2001:db8::1]:8443".into(),
            ],
            pins: vec!["cGlu".into()],
            authorities: vec!["Y2E=".into()],
            tls12: false,
            egress: "/run/x.sock".into(),
            identity: Some("https://bastion.example/sso".into()),
            width: 1280,
            height: 800,
        }
    }

    #[test]
    fn the_browser_keeps_its_own_sandbox() {
        for jit in [false, true] {
            let arguments = arguments(&open(), jit);
            assert!(arguments.iter().all(|a| !a.contains("sandbox")));
            assert!(
                arguments
                    .iter()
                    .all(|a| !a.contains("remote-debugging-port"))
            );
            assert_eq!(arguments.contains(&"--js-flags=--jitless".to_owned()), !jit);
        }
    }

    #[test]
    fn the_policy_only_allows_the_origins() {
        let origins: Vec<_> = open()
            .origins
            .iter()
            .map(|o| AppOrigin::parse(o).unwrap())
            .collect();
        let policy: serde_json::Value = serde_json::from_str(&policy(&origins, &open())).unwrap();
        assert_eq!(
            policy["URLAllowlist"],
            json!([
                "https://.app.lan.example:443",
                "https://[2001:db8::1]:8443",
                "https://bastion.example/sso",
            ])
        );
        assert_eq!(policy["URLBlocklist"][0], "*");
        assert_eq!(policy["CACertificates"], json!(["Y2E="]));
        // It would cut the control by the pipes.
        assert!(policy.get("DeveloperToolsAvailability").is_none());
    }

    #[test]
    fn a_version_is_read_or_refused() {
        assert_eq!(
            parse_version("Chromium 159.0.7300.12 built on Debian 12\n"),
            Some(("159.0.7300.12", 159))
        );
        for text in ["", "Chromium", "Chromium a.b", "1.", ".1"] {
            assert!(
                parse_version(text).is_none_or(|(_, major)| major < 140),
                "{text}"
            );
        }
    }
}
