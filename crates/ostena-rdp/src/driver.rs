//! The RDP [`Driver`] of the session manager (ADR-0018, ADR-0019).
//!
//! The core sends the RDP part of `session_params` ([`RdpSessionParams`]):
//! account, DNS name of the target for the SPN, pinned fingerprint, mode
//! and profile. The agent adds what it alone holds
//! ([`RdpPolicy`]): the `[rdp]` bounds, the KDCs pinned by the scope
//! control, the key of the client identity, and the secret of the account
//! ([`SecretSource`]). The authentication is decided here, by rule:
//!
//! | Mode | Kerberos possible | NTLM |
//! |---|---|---|
//! | Restricted Admin | Kerberos, then NTLM if `ntlm_fallback` | only if `ntlm_fallback` |
//! | Delegation | Kerberos only | never in production (REG-SEC-02) |
//!
//! A dependency that panics is contained to the task of the connection:
//! the session is cut (`RDP-E099`), the agent goes on.
//!
//! The Windows sessions of the account (ADR-0026): before a session, the
//! disconnected sessions of the account on the target are logged off, and
//! the session refused when they cannot be (or when another connection
//! holds one); at the end, the session the target opened is logged off
//! instead of being left disconnected. `[rdp] disconnected_sessions =
//! "keep"` skips both, logged at every session and refused in production.
//!
//! Their management channel (RPC over SMB) is opened by the DNS name of
//! the target, checked through the scope control ([`TargetNames`]) to
//! resolve to the pinned address; Kerberos is required on it unless the
//! development mode and `ntlm_fallback` admit NTLM, and the target must
//! require SMB signing (refused in production otherwise).
//!
//! The target of a declared farm may redirect the session to one of its
//! members (ADR-0042, [`crate::farm`]): the member is then a target like
//! any other, planned, checked and cleaned up by the same rules, within the
//! delay of the session.
//!
//! The RDS licence of the farm (ADR-0042 section 8, [`crate::license`]) is
//! presented to each host, replaced when one issues another, and dropped
//! when refused: the connection is then made again once, without it.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ironrdp_connector::DesktopSize;
use ironrdp_egfx::pdu::CapabilityVersion;
use ostena_common::config::DisconnectedSessions;
use ostena_common::secret::SecretString;
use ostena_crypto::hmac::HmacKey;
use ostena_crypto::tls::target::TargetTrust;
use ostena_frame::DecoderCapabilities;
use ostena_scope::PinnedTarget;
use ostena_session::{Activity, Driver, DriverConnection, Protocol};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;

use crate::cliprdr::{Clipboard, ClipboardPolicy};
use crate::connect::PhaseMeasure;
use crate::connect::{Attempt, ConnectParams, ConnectReport, Established, Logon, Route, connect};
use crate::credssp::{Authentication, Kdcs, Mechanism};
use crate::egfx::{Egfx, GraphicsObserver};
use crate::entra::EntraLogon;
use crate::error::RdpError;
use crate::farm::{Farm, Trail};
use crate::keyboard::KeyboardLayout;
use crate::license::{LicenseFiles, Licenses, SessionLicense};
use crate::profile::{TargetProfile, client_identity, from_hex};
use crate::remote_app::RemoteApp;
use crate::session::{BrowserLink, Counters, SessionEnd, SessionLoop};
use crate::target_sessions::{
    self, DISCONNECT_WAIT, LoggedOff, SessionControl, TargetNames, ViewRequest, after_session,
    before_session,
};
use crate::upstream::Upstream;

/// Bounds of the desktop size requested.
const DESKTOP_MIN: u16 = 200;
const DESKTOP_MAX: u16 = 8192;
/// Input frames queued towards the target at most.
const INPUT_QUEUE: usize = 256;
/// Delay of a clean close.
const CLOSE_DELAY: Duration = Duration::from_secs(2);
/// Delay of the logoff of the session at its end (ADR-0026).
const LOGOFF_DELAY: Duration = Duration::from_secs(20);

/// Delegation of the password or Restricted Admin, chosen per target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpMode {
    /// CredSSP `WithCredentials`: the password is delegated to the target.
    Delegation,
    /// CredSSP `CredentialLess` with `RESTRICTED_ADMIN_MODE_REQUIRED`.
    RestrictedAdmin,
    /// RDS AAD Auth: a machine joined to Entra ID, where the user signs in
    /// (ADR-0049, section 3).
    Entra,
}

/// The RDP part of `session_params`, sent by the core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpSessionParams {
    /// Account on the target: `user`, `DOMAIN\user` or `user@realm`.
    pub account: String,
    /// DNS name of the target in the inventory (SNI, SPN `TERMSRV/…`);
    /// absent for a target known by its address only (no Kerberos).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    /// SHA-256 of the DER certificate of the target, hexadecimal (`pinned`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    /// Mode of the target.
    pub mode: RdpMode,
    /// Desktop width requested.
    pub width: u16,
    /// Desktop height requested.
    pub height: u16,
    /// Profile remembered by the core.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<TargetProfile>,
    /// The farm the target belongs to, or is the broker of (ADR-0042);
    /// absent, a redirection is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub farm: Option<Farm>,
    /// The password of the account is read in Windows LAPS (ADR-0049).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub laps: bool,
    /// The application to open instead of the desktop (ADR-0048).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_app: Option<RemoteApp>,
    /// The target ends its Windows sessions itself, by its own policy, where
    /// the agent cannot (ADR-0026, section 8).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub target_ends_sessions: bool,
}

impl RdpSessionParams {
    /// Checks the fields on their own.
    ///
    /// # Errors
    ///
    /// [`RdpError::Params`] naming the field.
    pub fn validate(&self) -> Result<(), RdpError> {
        let bad = |m: &str| Err(RdpError::Params(m.to_owned()));
        if self.account.is_empty()
            || self.account.len() > 256
            || self.account.chars().any(char::is_control)
        {
            return bad("account");
        }
        if let Some(name) = &self.target_name
            && ostena_scope::parse_host(name).is_err()
        {
            return bad("target_name");
        }
        if let Some(fp) = &self.certificate_sha256
            && (fp.len() != 64 || from_hex(fp).is_none())
        {
            return bad("certificate_sha256");
        }
        for side in [self.width, self.height] {
            if !(DESKTOP_MIN..=DESKTOP_MAX).contains(&side) {
                return bad("width/height");
            }
        }
        // The account of one machine, whose password never leaves the agent.
        if self.laps
            && (self.target_name.is_none()
                || self.mode != RdpMode::RestrictedAdmin
                || self.farm.is_some()
                || self.account.contains(['\\', '@']))
        {
            return bad("laps");
        }
        // One machine, found by the name it has in Entra ID, for a person
        // named by the inventory; nothing there lets the agent log off.
        if self.mode == RdpMode::Entra
            && (self.target_name.is_none()
                || self.farm.is_some()
                || !self.target_ends_sessions
                || !self.account.contains('@'))
        {
            return bad("mode entra");
        }
        // The machines of a farm belong to a domain.
        if self.target_ends_sessions && self.farm.is_some() {
            return bad("target_ends_sessions");
        }
        if let Some(app) = &self.remote_app {
            app.validate()?;
        }
        self.farm.as_ref().map_or(Ok(()), Farm::validate)
    }
}

/// How the agent validates target certificates (`[rdp]
/// certificate_validation`).
#[derive(Debug, Clone)]
pub enum Validation {
    /// Fingerprint sent by the core, compared exactly.
    Pinned,
    /// Chain to the customer authority (`pki_ca_bundle`).
    Pki(Vec<ostena_crypto::tls::TrustAnchor>),
}

/// What the agent alone holds, for every RDP session.
pub struct RdpPolicy {
    /// Production mode: the weakening options are refused.
    pub production: bool,
    /// Certificate validation.
    pub validation: Validation,
    /// `[rdp] password_delegation`.
    pub password_delegation: bool,
    /// `[rdp] ntlm_fallback`.
    pub ntlm_fallback: bool,
    /// The configured realms and their KDCs, pinned.
    pub realms: Vec<Kdcs>,
    /// Key of the client identity (licences).
    pub identity_key: HmacKey,
    /// Name of the agent as a workstation (NTLM, Kerberos).
    pub workstation: String,
    /// `[rdp] disconnected_sessions` (ADR-0026).
    pub disconnected_sessions: DisconnectedSessions,
}

impl std::fmt::Debug for RdpPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpPolicy")
            .field("production", &self.production)
            .field("validation", &self.validation)
            .field("password_delegation", &self.password_delegation)
            .field("ntlm_fallback", &self.ntlm_fallback)
            .field("realms", &self.realms)
            .field("disconnected_sessions", &self.disconnected_sessions)
            .finish_non_exhaustive()
    }
}

/// Where the secrets of the accounts are read.
pub trait SecretSource: Send + Sync + 'static {
    /// The password of `account`.
    ///
    /// # Errors
    ///
    /// [`RdpError::Secret`] when it cannot be read.
    fn password(&self, account: &str) -> Result<SecretString, RdpError>;
}

/// The realm of `account`, in upper case, if it names one.
fn realm_of(account: &str) -> Option<String> {
    if let Some((_, realm)) = account.rsplit_once('@') {
        return Some(realm.to_ascii_uppercase());
    }
    account
        .split_once('\\')
        .map(|(domain, _)| domain.to_ascii_uppercase())
}

/// The KDCs of `account` among `realms`: its realm, or the one its NetBIOS
/// name begins (`CORP\user`).
#[must_use]
pub fn kdcs_of<'a>(realms: &'a [Kdcs], account: &str) -> Option<&'a Kdcs> {
    let realm = realm_of(account)?;
    realms.iter().find(|k| {
        let configured = k.realm.to_ascii_uppercase();
        configured == realm || configured.starts_with(&format!("{realm}."))
    })
}

/// Decides the mechanism (table of the module documentation).
///
/// # Errors
///
/// [`RdpError::Params`] for delegation not admitted, [`RdpError::NtlmRefused`]
/// when only NTLM would remain and it is not admitted.
pub fn mechanism(policy: &RdpPolicy, params: &RdpSessionParams) -> Result<Mechanism, RdpError> {
    let kdcs = params
        .target_name
        .as_ref()
        .and_then(|_| kdcs_of(&policy.realms, &params.account).cloned());
    let ntlm = match params.mode {
        RdpMode::Entra => return Err(RdpError::Params("mode entra".into())),
        RdpMode::RestrictedAdmin => policy.ntlm_fallback,
        RdpMode::Delegation => {
            if !policy.password_delegation {
                return Err(RdpError::Params(
                    "délégation du mot de passe non admise par [rdp] password_delegation".into(),
                ));
            }
            // Never with a delegated password in production (REG-SEC-02);
            // the development mode admits it for the tests.
            !policy.production && policy.ntlm_fallback
        }
    };
    match (kdcs, ntlm) {
        (Some(k), false) => Ok(Mechanism::Kerberos(k)),
        (Some(k), true) => Ok(Mechanism::KerberosThenNtlm(k)),
        (None, true) => Ok(Mechanism::Ntlm),
        (None, false) => Err(RdpError::NtlmRefused(
            "Kerberos impossible pour cette cible (nom DNS ou domaine sans KDC configuré) \
             et repli NTLM non admis",
        )),
    }
}

/// What a session needs besides the target.
pub struct TargetParams {
    /// From the core.
    pub session: RdpSessionParams,
    /// Keyboard layout of the user, from the browser or the native client.
    pub keyboard: KeyboardLayout,
    /// Names the target in events (`account@resource`, sanitised).
    pub label: String,
    /// The graphics pipeline relayed to a browser; `None` for a session
    /// without image (native passthrough, probes).
    pub graphics: Option<Graphics>,
    /// The user signed in to Entra ID, for [`RdpMode::Entra`] only.
    pub entra: Option<Arc<EntraLogon>>,
}

impl std::fmt::Debug for TargetParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TargetParams")
            .field("session", &self.session)
            .field("keyboard", &self.keyboard)
            .field("label", &self.label)
            .field("graphics", &self.graphics.is_some())
            .field("entra", &self.entra)
            .finish()
    }
}

/// A browser session: what it decodes and where the graphics go.
pub struct Graphics {
    /// What the browser decodes (its `Hello`).
    pub decoder: DecoderCapabilities,
    /// `AVC444` admitted for this target (inventory).
    pub avc444: bool,
    /// The channels towards the browser bridge.
    pub link: BrowserLink,
    /// Sees the validated pipeline (the recording, PR 14).
    pub observer: Option<Box<dyn GraphicsObserver>>,
    /// The clipboard the functions of the right allow (ADR-0019 section
    /// 11): served only with a [`crate::session::ClipboardLink`] in `link`.
    pub clipboard: ClipboardPolicy,
    /// A native client instead of a browser (ADR-0028 section 4).
    pub native: Option<NativeGraphics>,
}

/// What a native client takes, for the relay of its session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeGraphics {
    /// Whether the client opened the graphics channel; without it the
    /// target paints with bitmaps.
    pub graphics: bool,
    /// The EGFX versions the client advertised: only those are offered to
    /// the target.
    pub versions: Vec<CapabilityVersion>,
    /// The pointers the client keeps (its pointer capability).
    pub pointer_cache: u16,
}

impl std::fmt::Debug for Graphics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Graphics")
            .field("decoder", &self.decoder)
            .field("avc444", &self.avc444)
            .field("observer", &self.observer.is_some())
            .field("clipboard", &self.clipboard)
            .field("native", &self.native)
            .finish_non_exhaustive()
    }
}

impl Graphics {
    /// Whether the clipboard is served: a direction allowed and a link to
    /// the browser for it.
    fn serves_clipboard(&self) -> bool {
        self.clipboard.any() && self.link.clipboard.is_some()
    }

    /// Whether the drives of a native client are passed: a link for them
    /// (given only when the grant allows the drive redirection).
    fn serves_drives(&self) -> bool {
        self.native.is_some() && self.link.drives.is_some()
    }

    fn pipeline(
        self,
        label: &str,
    ) -> (Egfx, BrowserLink, Option<Clipboard>, Option<NativeGraphics>) {
        let clipboard = self
            .serves_clipboard()
            .then(|| Clipboard::new(self.clipboard, label));
        let mut egfx = Egfx::new(self.decoder, self.avc444);
        if let Some(native) = &self.native {
            egfx.restrict(native.versions.clone());
        }
        if let Some(observer) = self.observer {
            egfx.set_observer(observer);
        }
        (egfx, self.link, clipboard, self.native)
    }
}

/// The RDP driver.
#[derive(Clone)]
pub struct RdpDriver {
    policy: Arc<RdpPolicy>,
    secrets: Arc<dyn SecretSource>,
    names: Arc<dyn TargetNames>,
    control: Arc<dyn SessionControl>,
    licenses: Option<Arc<LicenseFiles>>,
    upstream: Option<Arc<dyn Upstream>>,
}

impl std::fmt::Debug for RdpDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpDriver")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl RdpDriver {
    /// A driver applying `policy`, reading secrets from `secrets`,
    /// resolving the names of the targets through the scope control
    /// (`names`, the `Scope` of the gateway group), driving the Windows
    /// sessions of the targets with the mechanism of this platform
    /// ([`target_sessions::platform_control`]).
    pub fn new(
        policy: Arc<RdpPolicy>,
        secrets: Arc<dyn SecretSource>,
        names: Arc<dyn TargetNames>,
    ) -> Self {
        Self {
            policy,
            secrets,
            names,
            control: target_sessions::platform_control(),
            licenses: None,
            upstream: None,
        }
    }

    /// The same driver joining through `upstream` the targets that an RD
    /// Gateway of the customer covers (ADR-0049, section 2).
    #[must_use]
    pub fn with_upstream(mut self, upstream: Arc<dyn Upstream>) -> Self {
        self.upstream = Some(upstream);
        self
    }

    /// The same driver keeping the RDS licences in `files`. Without them, a
    /// licence serves only the session that received it.
    #[must_use]
    pub fn with_license_files(mut self, files: Arc<LicenseFiles>) -> Self {
        self.licenses = Some(files);
        self
    }

    /// The same driver with another control of the target sessions.
    #[must_use]
    pub fn with_session_control(mut self, control: Arc<dyn SessionControl>) -> Self {
        self.control = control;
        self
    }

    /// What the agent does with the Windows sessions of the account
    /// (ADR-0026), `None` when they are kept (development only).
    ///
    /// # Errors
    ///
    /// [`RdpError::SessionCleanup`] when they are kept in production, or
    /// the target has no address.
    fn cleanup(
        &self,
        address: Option<IpAddr>,
        name: Option<String>,
        account: &str,
        label: &str,
    ) -> Result<Option<Cleanup>, RdpError> {
        match self.policy.disconnected_sessions {
            DisconnectedSessions::Keep if self.policy.production => Err(RdpError::SessionCleanup(
                "rdp.disconnected_sessions = \"keep\" refusé en production (CFG-P022)".into(),
            )),
            DisconnectedSessions::Keep => {
                tracing::warn!(
                    event = "rdp.session_cleanup_skipped",
                    code = "CFG-P022",
                    target = label,
                    "sessions Windows du compte laissées déconnectées : une connexion suivante \
                     peut s'y rattacher (rdp.disconnected_sessions = \"keep\")"
                );
                Ok(None)
            }
            DisconnectedSessions::Logoff => {
                let address =
                    address.ok_or_else(|| RdpError::Unreachable("aucune adresse".into()))?;
                Ok(Some(Cleanup {
                    control: self.control.clone(),
                    secrets: self.secrets.clone(),
                    names: self.names.clone(),
                    address,
                    name,
                    server: None,
                    production: self.policy.production,
                    kerberos_required: self.policy.production || !self.policy.ntlm_fallback,
                    account: account.to_owned(),
                    label: label.to_owned(),
                }))
            }
        }
    }

    /// Everything [`establish`] needs, decided from the policy.
    ///
    /// # Errors
    ///
    /// [`RdpError::Params`], [`RdpError::NtlmRefused`], [`RdpError::Secret`].
    pub fn plan(
        &self,
        target: &PinnedTarget,
        params: TargetParams,
    ) -> Result<ConnectParams, RdpError> {
        let session = params.session;
        session.validate()?;
        // Said before the first connection, not once redirected.
        if matches!(self.policy.validation, Validation::Pinned)
            && let Some(farm) = &session.farm
            && let Some(member) = farm.members.iter().find(|m| m.certificate_sha256.is_none())
        {
            return Err(RdpError::Params(format!(
                "empreinte du certificat de {} (ferme) absente",
                member.name
            )));
        }
        let trust = match &self.policy.validation {
            Validation::Pinned => {
                let fp = session
                    .certificate_sha256
                    .as_deref()
                    .and_then(from_hex)
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(|| {
                        RdpError::Params("empreinte du certificat de la cible absente".into())
                    })?;
                TargetTrust::Pinned(fp)
            }
            Validation::Pki(anchors) => {
                if session.target_name.is_none() {
                    return Err(RdpError::Params(
                        "mode pki : la cible doit être inscrite par son nom DNS".into(),
                    ));
                }
                TargetTrust::Pki(anchors.clone())
            }
        };
        let server_name = session
            .target_name
            .clone()
            .or_else(|| target.name().map(ToString::to_string))
            .or_else(|| target.addrs().first().map(|a| a.ip().to_string()))
            .ok_or_else(|| RdpError::Params("cible sans nom ni adresse".into()))?;
        let spn = format!("TERMSRV/{server_name}");
        let auth = match (session.mode, params.entra) {
            (RdpMode::Entra, Some(logon)) if logon.username == session.account => {
                Logon::Entra(logon)
            }
            (RdpMode::Entra, _) => {
                return Err(RdpError::Entra("personne ne s'est connecté".into()));
            }
            (mode, _) => Authentication {
                mechanism: mechanism(&self.policy, &session)?,
                password: self.secrets.password(&session.account)?,
                username: session.account,
                spn,
                restricted_admin: mode == RdpMode::RestrictedAdmin,
                workstation: self.policy.workstation.clone(),
            }
            .into(),
        };
        let (client_name, hardware_id) = client_identity(&self.policy.identity_key, &server_name);
        Ok(ConnectParams {
            server_name,
            trust,
            auth,
            desktop: DesktopSize {
                width: session.width,
                height: session.height,
            },
            keyboard: params.keyboard,
            client_name,
            hardware_id,
            profile: session.profile,
            remote_app: session.remote_app,
            licenses: Licenses::new(None),
            label: params.label,
            graphics: params.graphics.is_some(),
            clipboard: params
                .graphics
                .as_ref()
                .is_some_and(Graphics::serves_clipboard),
            drives: params
                .graphics
                .as_ref()
                .is_some_and(Graphics::serves_drives),
        })
    }
}

/// The Windows sessions of the account on one target (ADR-0026).
#[derive(Clone)]
struct Cleanup {
    control: Arc<dyn SessionControl>,
    secrets: Arc<dyn SecretSource>,
    names: Arc<dyn TargetNames>,
    address: IpAddr,
    /// DNS name of the target, from the inventory or the pinning.
    name: Option<String>,
    /// The name, once checked by [`Cleanup::prepare`].
    server: Option<String>,
    production: bool,
    kerberos_required: bool,
    account: String,
    label: String,
}

impl Cleanup {
    /// Checks the management channel before its first use: the name of
    /// the target resolves to the pinned address through the scope
    /// control, and the target requires SMB signing.
    ///
    /// # Errors
    ///
    /// [`RdpError::SessionChannel`], [`RdpError::SmbSigning`] (production),
    /// [`RdpError::SessionCleanup`] when the target does not answer on SMB.
    async fn prepare(&mut self) -> Result<(), RdpError> {
        let server =
            target_sessions::verify_name(self.names.as_ref(), self.name.as_deref(), self.address)
                .await?;
        if !target_sessions::smb_signing(self.control.clone(), self.address).await? {
            if self.production {
                return Err(RdpError::SmbSigning);
            }
            tracing::warn!(
                event = "rdp.smb_signing_not_required",
                target = self.label,
                server = %server,
                "la cible n'exige pas la signature SMB : canal de gestion des sessions exposé à \
                 un relais (refusé en production)"
            );
        }
        self.server = Some(server);
        Ok(())
    }

    fn request(&self) -> Result<ViewRequest, RdpError> {
        let server = self
            .server
            .clone()
            .ok_or_else(|| RdpError::SessionChannel("nom de la cible non vérifié".into()))?;
        Ok(ViewRequest {
            address: self.address,
            server,
            kerberos_required: self.kerberos_required,
            account: self.account.clone(),
            password: self.secrets.password(&self.account)?,
        })
    }

    fn logged(&self, done: &[LoggedOff], kerberos: bool, moment: &'static str) {
        if !kerberos {
            tracing::warn!(
                event = "rdp.session_channel_ntlm",
                target = self.label,
                server = self.server.as_deref().unwrap_or_default(),
                moment,
                "canal de gestion des sessions sans ticket Kerberos : NTLM admis \
                 (développement, ntlm_fallback)"
            );
        }
        for s in done {
            tracing::info!(
                event = "rdp.session_logged_off",
                target = self.label,
                session = s.id,
                state = ?s.state,
                moment,
                "session Windows du compte fermée sur la cible"
            );
        }
    }

    /// Before a session: checks the channel, then logs off the sessions of
    /// the account left on the target, or refuses.
    async fn before(&mut self) -> Result<Vec<LoggedOff>, RdpError> {
        self.prepare().await?;
        let (done, kerberos) =
            target_sessions::run(self.control.clone(), self.request()?, |view, account| {
                before_session(view, account)
            })
            .await?;
        self.logged(&done, kerberos, "before");
        Ok(done)
    }

    /// At the end: logs off the session `id` (unknown: the disconnected
    /// sessions of the account).
    async fn after(&self, id: Option<u32>) -> Result<Vec<LoggedOff>, RdpError> {
        let work = target_sessions::run(
            self.control.clone(),
            self.request()?,
            move |view, account| {
                after_session(view, account, id, DISCONNECT_WAIT, &std::thread::sleep)
            },
        );
        let (done, kerberos) = tokio::time::timeout(LOGOFF_DELAY, work)
            .await
            .unwrap_or_else(|_| {
                Err(RdpError::SessionCleanup(
                    "délai de fermeture de la session dépassé".into(),
                ))
            })?;
        self.logged(&done, kerberos, "end");
        Ok(done)
    }
}

/// How the session loop ended, with what it counted: why a session ends
/// is in the journal whatever the end (a normal close is otherwise silent).
fn log_end(label: &str, end: &SessionEnd, counters: &Counters) {
    let end = match end {
        SessionEnd::Closed => "closed",
        SessionEnd::Stopped => "stopped",
        SessionEnd::Failed(e) => e.code(),
    };
    tracing::info!(
        event = "rdp.session_ended",
        target = label,
        end,
        error_info = counters.error_info,
        frames = counters.frames,
        fast_path = counters.fast_path,
        reactivations = counters.reactivations,
        inputs = counters.inputs,
        target_answer_max_ms =
            u64::try_from(counters.answers.longest().as_millis()).unwrap_or(u64::MAX),
        target_answers_slow = counters.answers.slow(),
    );
}

/// Emits the event of a failed connection.
fn log_failure(label: &str, error: &RdpError) {
    tracing::warn!(
        event = error.event(),
        code = error.code(),
        target = label,
        "{error}"
    );
}

/// The channels of a session, the same on every host of a farm.
#[derive(Clone, Copy)]
struct Channels {
    graphics: bool,
    clipboard: bool,
    drives: bool,
}

impl Channels {
    fn of(graphics: Option<&Graphics>) -> Self {
        Self {
            graphics: graphics.is_some(),
            clipboard: graphics.is_some_and(Graphics::serves_clipboard),
            drives: graphics.is_some_and(Graphics::serves_drives),
        }
    }
}

/// Everything decided for one host before it is contacted.
struct Planned {
    params: ConnectParams,
    cleanup: Option<Cleanup>,
}

/// One session being opened, from the target to the host of its farm it
/// ends on.
struct Opening {
    driver: RdpDriver,
    target: PinnedTarget,
    session: RdpSessionParams,
    keyboard: KeyboardLayout,
    label: String,
    channels: Channels,
    entra: Option<Arc<EntraLogon>>,
}

impl Opening {
    /// Plans the connection to the host `session` describes, at `address`.
    fn plan(
        &self,
        session: RdpSessionParams,
        address: Option<IpAddr>,
    ) -> Result<Planned, RdpError> {
        let name = session
            .target_name
            .clone()
            .or_else(|| self.target.name().map(ToString::to_string));
        let mut params = self.driver.plan(
            &self.target,
            TargetParams {
                session,
                keyboard: self.keyboard,
                label: self.label.clone(),
                graphics: None,
                entra: self.entra.clone(),
            },
        )?;
        params.graphics = self.channels.graphics;
        params.clipboard = self.channels.clipboard;
        params.drives = self.channels.drives;
        let cleanup = if self.session.target_ends_sessions {
            tracing::info!(
                event = "rdp.session_end_by_target",
                target = self.label,
                "la cible ferme elle-même les sessions Windows, par sa stratégie"
            );
            None
        } else {
            self.driver
                .cleanup(address, name, &self.session.account, &self.label)?
        };
        Ok(Planned { params, cleanup })
    }

    /// Connects to the target, then to each member of its farm it
    /// redirects to; gives the connection, and what logs off the Windows
    /// session on the host it is on.
    async fn run(self, first: Planned) -> Result<(Established, Option<Cleanup>), RdpError> {
        // One address only: the parameters (and the secret) are consumed by
        // the attempt, and a second attempt would play CredSSP again.
        let mut addr = *self
            .target
            .addrs()
            .first()
            .ok_or_else(|| RdpError::Unreachable("aucune adresse".into()))?;
        let farm = self.session.farm.as_ref();
        let mut route = Route {
            farm: farm.is_some(),
            token: farm.and_then(Farm::first_token),
            session_id: 0,
        };
        // The same device everywhere: one licence for the farm.
        let identity = (first.params.client_name.clone(), first.params.hardware_id);
        let mut license = SessionLicense::load(
            self.driver.licenses.clone(),
            first.params.server_name.clone(),
            self.label.clone(),
        )
        .await;
        let mut host = self.session.clone();
        let mut address = Some(addr.ip());
        let mut planned = first;
        let mut trail = Trail::default();
        let mut logged_off = Vec::new();
        let mut cleaning = Duration::ZERO;
        let mut redirecting = Duration::ZERO;
        let mut retrying = Duration::ZERO;
        loop {
            let started = Instant::now();
            if let Some(cleanup) = &mut planned.cleanup {
                let closed = cleanup.before().await?;
                // The broker leads to a session left disconnected, which is
                // never joined again (ADR-0026): a new one instead.
                if closed.iter().any(|s| s.id == route.session_id) {
                    route.session_id = 0;
                }
                logged_off.extend(closed.iter().map(|s| s.id));
            }
            cleaning += started.elapsed();
            let started = Instant::now();
            let licenses = license.next();
            planned.params.licenses = licenses.clone();
            let upstream = self.driver.upstream.as_deref();
            let attempt = connect(addr, planned.params, &route, upstream).await;
            if license.settle(&licenses, attempt.as_ref().err()) {
                // The same host, planned and checked as the first time.
                planned = self.plan(host.clone(), address)?;
                (planned.params.client_name, planned.params.hardware_id) = identity.clone();
                retrying += started.elapsed();
                continue;
            }
            let redirection = match attempt? {
                Attempt::Established(established) => {
                    let mut established = *established;
                    let report = &mut established.report;
                    (report.license_issued, report.license_presented) = license.used();
                    report.redirected_to = trail.members();
                    if !retrying.is_zero() {
                        report.phases.insert(0, measure("license_retry", retrying));
                    }
                    if !report.redirected_to.is_empty() {
                        report.phases.insert(0, measure("redirection", redirecting));
                    }
                    if planned.cleanup.is_some() {
                        report.phases.insert(0, measure("sessions", cleaning));
                        report.sessions_logged_off = logged_off;
                    }
                    return Ok((established, planned.cleanup));
                }
                Attempt::Redirected(redirection) => redirection,
            };
            let farm = farm.ok_or(RdpError::Redirected)?;
            let to = farm
                .designate(self.driver.names.as_ref(), &redirection, addr)
                .await?;
            trail.follow(&to, &redirection)?;
            tracing::info!(
                event = "rdp.redirected",
                target = self.label,
                from = %addr,
                member = to.member.name,
                address = %to.address,
                connect = %to.connect,
                session = redirection.session_id,
                password_ignored = redirection.password_ignored,
                "la cible redirige la session vers un membre de sa ferme"
            );
            host = RdpSessionParams {
                target_name: Some(to.member.name.clone()),
                certificate_sha256: to.member.certificate_sha256.clone(),
                profile: None,
                ..self.session.clone()
            };
            address = Some(to.address);
            planned = self.plan(host.clone(), address)?;
            (planned.params.client_name, planned.params.hardware_id) = identity.clone();
            addr = to.connect;
            route.token = redirection.token;
            route.session_id = redirection.session_id;
            redirecting += started.elapsed();
        }
    }
}

fn measure(phase: &'static str, elapsed: Duration) -> PhaseMeasure {
    PhaseMeasure {
        phase,
        millis: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        round_trips: 0,
    }
}

impl Driver for RdpDriver {
    type Params = TargetParams;
    type Connection = RdpConnection;
    type Error = RdpError;

    const PROTOCOL: Protocol = Protocol::Rdp;

    fn connect(
        &self,
        target: &PinnedTarget,
        params: TargetParams,
        timeout: Duration,
    ) -> impl Future<Output = Result<RdpConnection, RdpError>> + Send {
        let label = params.label.clone();
        let graphics = params.graphics;
        let remote_app = params.session.remote_app.clone();
        let opening = Opening {
            driver: self.clone(),
            target: target.clone(),
            session: params.session,
            keyboard: params.keyboard,
            label: params.label,
            channels: Channels::of(graphics.as_ref()),
            entra: params.entra,
        };
        let planned = opening.plan(
            opening.session.clone(),
            target.addrs().first().map(SocketAddr::ip),
        );
        async move {
            let planned = match planned {
                Ok(p) => p,
                Err(e) => {
                    log_failure(&label, &e);
                    return Err(e);
                }
            };
            // A panic in a dependency stays in this task (RDP-E099).
            let task = tokio::spawn(tokio::time::timeout(timeout, opening.run(planned)));
            let outcome = match task.await {
                Ok(Ok(result)) => result,
                Ok(Err(_)) => Err(RdpError::Timeout),
                Err(_) => Err(RdpError::Internal),
            };
            match outcome {
                Ok((established, cleanup)) => {
                    RdpConnection::start(established, label, cleanup, graphics, remote_app)
                }
                Err(e) => {
                    log_failure(&label, &e);
                    Err(e)
                }
            }
        }
    }
}

/// How a connection ended, with what the loop counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    /// Why.
    pub end: SessionEnd,
    /// Counters of the loop.
    pub counters: Counters,
    /// The Windows sessions logged off at the end (ADR-0026).
    pub logged_off: Vec<LoggedOff>,
    /// Why the session could not be logged off, if so.
    pub logoff_error: Option<RdpError>,
}

/// An established RDP connection, its session loop running.
pub struct RdpConnection {
    report: ConnectReport,
    inputs: mpsc::Sender<Vec<u8>>,
    stop: watch::Sender<bool>,
    closed: Arc<AtomicBool>,
    activity: watch::Sender<Option<Activity>>,
    task: Mutex<Option<JoinHandle<Ended>>>,
    label: String,
}

impl std::fmt::Debug for RdpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpConnection")
            .field("label", &self.label)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl RdpConnection {
    fn start(
        established: Established,
        label: String,
        cleanup: Option<Cleanup>,
        graphics: Option<Graphics>,
        remote_app: Option<RemoteApp>,
    ) -> Result<Self, RdpError> {
        let Established {
            transport,
            result,
            report,
        } = established;
        let mut session_loop = SessionLoop::new(transport, result);
        if let Some(graphics) = graphics {
            let drives = graphics.serves_drives();
            let (egfx, link, clipboard, native) = graphics.pipeline(&label);
            session_loop = match native {
                None => session_loop.with_graphics(egfx, link),
                Some(n) => {
                    session_loop.with_native_graphics(egfx, link, n.graphics, n.pointer_cache)
                }
            }
            .inspect_err(|e| {
                log_failure(&label, e);
            })?;
            if let Some(clipboard) = clipboard {
                session_loop = session_loop.with_clipboard(clipboard);
            }
            if drives {
                session_loop = session_loop.with_drives();
            }
            if let Some(app) = remote_app {
                session_loop = session_loop
                    .with_remote_app(app)
                    .inspect_err(|e| log_failure(&label, e))?;
            }
        }
        let (inputs, input_rx) = mpsc::channel(INPUT_QUEUE);
        let (stop, stop_rx) = watch::channel(false);
        let (activity, mut activity_rx) = watch::channel::<Option<Activity>>(None);
        let closed = Arc::new(AtomicBool::new(false));
        let flag = closed.clone();
        let task_label = label.clone();
        let task = tokio::spawn(async move {
            // The activity handle arrives once the session is open.
            let activity = activity_rx.borrow_and_update().clone();
            let looped = tokio::spawn(session_loop.run(input_rx, stop_rx, activity));
            let (end, counters) = match looped.await {
                Ok(done) => done,
                Err(_) => (SessionEnd::Failed(RdpError::Internal), Counters::default()),
            };
            // The RDP connection is over: closed from now on, while the
            // Windows session is logged off.
            flag.store(true, Ordering::Release);
            if let SessionEnd::Failed(e) = &end {
                log_failure(&task_label, e);
            }
            log_end(&task_label, &end, &counters);
            // Logged off, never left disconnected (ADR-0026).
            let (logged_off, logoff_error) = match &cleanup {
                Some(c) => match c.after(counters.logon_session).await {
                    Ok(done) => (done, None),
                    Err(e) => {
                        log_failure(&task_label, &e);
                        (Vec::new(), Some(e))
                    }
                },
                None => (Vec::new(), None),
            };
            Ended {
                end,
                counters,
                logged_off,
                logoff_error,
            }
        });
        Ok(Self {
            report,
            inputs,
            stop,
            closed,
            activity,
            task: Mutex::new(Some(task)),
            label,
        })
    }

    /// What the sequence reported (profile, licences, phases), for the
    /// report of the session to the core.
    pub fn report(&self) -> &ConnectReport {
        &self.report
    }

    /// A sender of input frames towards the target.
    pub fn inputs(&self) -> mpsc::Sender<Vec<u8>> {
        self.inputs.clone()
    }

    /// Gives the activity handle of the session (idle delay).
    pub fn set_activity(&self, activity: Activity) {
        let _ = self.activity.send(Some(activity));
    }

    /// Waits for the end of the session loop, once.
    pub async fn ended(&self) -> Option<Ended> {
        let task = self.task.lock().await.take()?;
        task.await.ok()
    }
}

impl DriverConnection for RdpConnection {
    #[allow(clippy::manual_async_fn, reason = "the trait asks for a Send future")]
    fn close(&self) -> impl Future<Output = ()> + Send {
        async move {
            let _ = self.stop.send(true);
            if let Some(task) = self.task.lock().await.take() {
                let _ = tokio::time::timeout(CLOSE_DELAY + LOGOFF_DELAY, task).await;
            }
            self.closed.store(true, Ordering::Release);
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(production: bool, delegation: bool, ntlm: bool, realms: Vec<Kdcs>) -> RdpPolicy {
        RdpPolicy {
            production,
            validation: Validation::Pinned,
            password_delegation: delegation,
            ntlm_fallback: ntlm,
            realms,
            identity_key: HmacKey::new(&HmacKey::generate().unwrap()).unwrap(),
            workstation: "OST-AGENT".into(),
            disconnected_sessions: DisconnectedSessions::Logoff,
        }
    }

    fn params(account: &str, name: Option<&str>, mode: RdpMode) -> RdpSessionParams {
        RdpSessionParams {
            account: account.into(),
            target_name: name.map(Into::into),
            certificate_sha256: Some("ab".repeat(32)),
            mode,
            width: 1280,
            height: 720,
            profile: None,
            farm: None,
            laps: false,
            remote_app: None,
            target_ends_sessions: false,
        }
    }

    fn corp() -> Vec<Kdcs> {
        vec![Kdcs {
            realm: "CORP.EXAMPLE.TEST".into(),
            servers: Vec::new(),
        }]
    }

    #[test]
    fn a_password_of_laps_is_the_one_of_a_local_account() {
        let laps = |account, name, mode| RdpSessionParams {
            laps: true,
            remote_app: None,
            target_ends_sessions: false,
            ..params(account, name, mode)
        };
        let (name, mode) = (Some("srv.corp.example"), RdpMode::RestrictedAdmin);
        laps("admin", name, mode).validate().unwrap();
        for refused in [
            laps("admin", None, mode),
            laps("admin", name, RdpMode::Delegation),
            laps(r"CORP\admin", name, mode),
            laps("admin@corp.example", name, mode),
        ] {
            assert!(refused.validate().is_err(), "{refused:?}");
        }
    }

    /// The text the core sends for a farm (`ostena-tunnel`,
    /// `the_farm_travels_with_the_rdp_parameters`, writes this same text):
    /// the agent alone compiles both sides, on Windows (`web_rdp`).
    #[test]
    fn the_farm_of_the_core_is_read() {
        let json = r#"{"account":"CORP\\adm","mode":"restricted_admin","width":1280,"height":720,"farm":{"members":[{"name":"rdsh1.corp.example","certificate_sha256":"abababababababababababababababababababababababababababababababab"},{"name":"rdsh2.corp.example"}],"load_balance_info":"tsv://MS Terminal Services Plugin.1.Admins"}}"#;
        let read: RdpSessionParams = serde_json::from_str(json).unwrap();
        read.validate().unwrap();
        let farm = read.farm.unwrap();
        assert_eq!(farm.members.len(), 2);
        assert_eq!(farm.members[0].certificate_sha256, Some("ab".repeat(32)));
        assert_eq!(farm.members[1].name, "rdsh2.corp.example");
        assert_eq!(farm.members[1].certificate_sha256, None);
        assert_eq!(
            farm.first_token().unwrap().as_str(),
            "tsv://MS Terminal Services Plugin.1.Admins"
        );
    }

    /// The application, as the core sends it (`ostena-tunnel`).
    #[test]
    fn the_application_of_the_core_is_read() {
        let read = |app: &str| {
            let json = format!(
                r#"{{"account":"adm","mode":"restricted_admin","width":1280,"height":720,"remote_app":{app}}}"#
            );
            serde_json::from_str::<RdpSessionParams>(&json)
        };
        let params = read(r#"{"program":"||mmc","arguments":"/s"}"#).unwrap();
        params.validate().unwrap();
        assert_eq!(params.remote_app.unwrap().program, "||mmc");
        assert!(read(r#"{"program":" "}"#).unwrap().validate().is_err());
        assert!(read(r#"{"program":"a","directory":"C:"}"#).is_err());
    }

    #[test]
    fn delegation_never_falls_back_to_ntlm_in_production() {
        // REG-SEC-02: a password delegated without Kerberos is refused,
        // even with ntlm_fallback (which the configuration refuses too).
        let p = policy(true, true, true, corp());
        let local = params("admin", Some("srv.example.test"), RdpMode::Delegation);
        assert!(matches!(
            mechanism(&p, &local),
            Err(RdpError::NtlmRefused(_))
        ));
        let domain = params(
            "admin@corp.example.test",
            Some("srv.corp.example.test"),
            RdpMode::Delegation,
        );
        assert!(matches!(mechanism(&p, &domain), Ok(Mechanism::Kerberos(_))));
        // By address only: no Kerberos, so no delegation.
        let by_ip = params("admin@corp.example.test", None, RdpMode::Delegation);
        assert!(matches!(
            mechanism(&p, &by_ip),
            Err(RdpError::NtlmRefused(_))
        ));
        // Development: admitted for the tests.
        let dev = policy(false, true, true, Vec::new());
        assert!(matches!(mechanism(&dev, &local), Ok(Mechanism::Ntlm)));
        // Delegation not admitted by [rdp].
        let off = policy(false, false, true, corp());
        assert!(matches!(mechanism(&off, &domain), Err(RdpError::Params(_))));
    }

    #[test]
    fn restricted_admin_admits_ntlm_only_with_the_fallback() {
        let local = params("admin", Some("srv.example.test"), RdpMode::RestrictedAdmin);
        assert!(matches!(
            mechanism(&policy(true, false, true, Vec::new()), &local),
            Ok(Mechanism::Ntlm)
        ));
        assert!(matches!(
            mechanism(&policy(true, false, false, Vec::new()), &local),
            Err(RdpError::NtlmRefused(_))
        ));
        let domain = params(
            "CORP\\admin",
            Some("srv.corp.example.test"),
            RdpMode::RestrictedAdmin,
        );
        let p = policy(
            true,
            false,
            true,
            vec![Kdcs {
                realm: "CORP".into(),
                servers: Vec::new(),
            }],
        );
        assert!(matches!(
            mechanism(&p, &domain),
            Ok(Mechanism::KerberosThenNtlm(_))
        ));
    }

    #[test]
    fn params_are_bounded() {
        let ok = params("admin", Some("srv.example.test"), RdpMode::RestrictedAdmin);
        assert!(ok.validate().is_ok());
        let mut bad = ok.clone();
        bad.width = 10;
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.certificate_sha256 = Some("zz".into());
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.account = "a\nb".into();
        assert!(bad.validate().is_err());
        let json = serde_json::to_string(&ok).unwrap();
        assert_eq!(serde_json::from_str::<RdpSessionParams>(&json).unwrap(), ok);
        assert!(
            serde_json::from_str::<RdpSessionParams>(&json.replace('}', r#","x":1}"#)).is_err()
        );
    }
}
