//! The connection sequence ([MS-RDPBCGR] 1.3.1.1, ADR-0019 section 4),
//! driven by the agent around `ironrdp-connector`:
//!
//! 1. TCP towards a pinned address (scope control, ADR-0005);
//! 2. X.224, rewritten and checked by the [guard](crate::guard);
//! 3. TLS built by `ostena-crypto`, certificate validated before any
//!    credential, then CredSSP driven by the agent ([`crate::credssp`]), or
//!    the assertion for a machine joined to Entra ID ([`crate::entra`]);
//! 4. MCS Connect Initial (early capability flags filtered by the guard),
//!    channels, licences ([`crate::license`]), capabilities, finalization.
//!
//! Each phase is timed and its round trips counted (`rdp.connect_phases`);
//! what the target showed becomes its [`TargetProfile`], compared with the
//! profile the core sent (`rdp.profile_changed`).
//!
//! A target of a declared farm may redirect the connection instead
//! (ADR-0042): [`connect`] then gives the [`Redirection`], and the driver
//! decides whether to follow it. Without a farm, it is refused.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use ironrdp_connector::{
    ClientConnector, ClientConnectorState, Config, ConnectionOutcome, ConnectionResult,
    ConnectorError, ConnectorErrorKind, Credentials, DesktopSize, MonotonicInstant, Sequence as _,
};
use ironrdp_core::WriteBuf;
use ironrdp_pdu::gcc::{self, RedirectionFlags, ServerEarlyCapabilityFlags};
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_pdu::rdp::capability_sets::{MajorPlatformType, RailSupportLevel};
use ostena_common::secret::SecretBytes;
use ostena_crypto::tls::ServerName;
use ostena_crypto::tls::target::{
    PresentedCertificate, TargetCheck, TargetTrust, target_client_config,
};
use serde::Serialize;
use tokio::net::TcpStream;

use crate::channels::{DRDYNVC, Declared, RDPSND};
use crate::credssp::{self, Authentication};
use crate::entra::EntraLogon;
use crate::error::RdpError;
use crate::guard::{self, Confirmed, Required};
use crate::keyboard::KeyboardLayout;
use crate::license::{self, Licenses};
use crate::profile::{ServerSettings, TargetProfile, server_settings, to_hex};
use crate::redirect::{self, Redirection, RoutingToken};
use crate::remote_app::RemoteApp;
use crate::transport::{MAX_PDU, Transport};
use crate::upstream::Upstream;

/// How the account is authenticated to the target.
#[derive(Debug, Clone)]
pub enum Logon {
    /// CredSSP, with a password.
    CredSsp(Arc<Authentication>),
    /// RDS AAD Auth (ADR-0049, section 3).
    Entra(Arc<EntraLogon>),
}

impl From<Authentication> for Logon {
    fn from(auth: Authentication) -> Self {
        Self::CredSsp(Arc::new(auth))
    }
}

impl Logon {
    fn username(&self) -> &str {
        match self {
            Self::CredSsp(auth) => &auth.username,
            Self::Entra(logon) => &logon.username,
        }
    }

    fn required(&self) -> Required {
        match self {
            Self::CredSsp(auth) if auth.restricted_admin => Required::RestrictedAdmin,
            Self::CredSsp(_) => Required::Nla,
            Self::Entra(_) => Required::Entra,
        }
    }
}

/// What the connection needs besides the address.
pub struct ConnectParams {
    /// Name of the target for the TLS SNI and the certificate checks: its
    /// DNS name from the inventory, or its address.
    pub server_name: String,
    /// How the certificate of the target is trusted.
    pub trust: TargetTrust,
    /// The authentication played before the session.
    pub auth: Logon,
    /// Desktop size requested.
    pub desktop: DesktopSize,
    /// Keyboard layout of the user, for the scancodes of the session.
    pub keyboard: KeyboardLayout,
    /// Client name presented (licences; [`crate::profile::client_identity`]).
    pub client_name: String,
    /// Hardware identifier presented (licences).
    pub hardware_id: [u32; 4],
    /// Profile of the target remembered by the core, if any.
    pub profile: Option<TargetProfile>,
    /// The licence kept for the farm of the target, presented if the server
    /// asks for one, and what the licensing did. Read by the caller after
    /// the connection, whatever its end.
    pub licenses: Arc<Licenses>,
    /// Names the target in events (sanitised by the caller).
    pub label: String,
    /// A browser decodes the graphics pipeline: the connector announces it
    /// and joins `drdynvc` (ADR-0019 section 5). False for a native client
    /// and for the probes.
    pub graphics: bool,
    /// The functions of the right allow the clipboard: `cliprdr` is
    /// declared (browser sessions only, ADR-0019 section 11). Without it,
    /// the target is never offered the channel.
    pub clipboard: bool,
    /// The grant allows the drive redirection and the native client joined
    /// `rdpdr`: the channel is declared (native sessions only, ADR-0028
    /// section 4). Without it, the target is never offered the channel.
    pub drives: bool,
    /// The application to open instead of the desktop (ADR-0048); only with
    /// `graphics`.
    pub remote_app: Option<RemoteApp>,
}

impl std::fmt::Debug for ConnectParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectParams")
            .field("server_name", &self.server_name)
            .field("auth", &self.auth)
            .field("desktop", &self.desktop)
            .field("keyboard", &self.keyboard)
            .field("label", &self.label)
            .field("graphics", &self.graphics)
            .field("clipboard", &self.clipboard)
            .field("drives", &self.drives)
            .finish_non_exhaustive()
    }
}

/// The place of one connection in a farm (ADR-0042). By default, the
/// target has none: nothing is announced and a redirection is refused.
#[derive(Debug, Clone, Default)]
pub struct Route {
    /// The target has a declared farm: the support of redirections is
    /// announced, and one is given to the caller.
    pub farm: bool,
    /// Routing token presented in the X.224 request.
    pub token: Option<RoutingToken>,
    /// Session to join; 0 for a new one.
    pub session_id: u32,
}

impl Route {
    /// The Client Cluster Data ([MS-RDPBCGR] 2.2.1.3.5). Session 0 is
    /// never asked for: a valid 0 designates the console, not a new
    /// session.
    fn cluster_data(&self) -> Option<gcc::ClientClusterData> {
        self.farm.then(|| {
            let mut flags = RedirectionFlags::REDIRECTION_SUPPORTED;
            if self.session_id != 0 {
                flags |= RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID;
            }
            gcc::ClientClusterData {
                flags,
                redirection_version: gcc::RedirectionVersion::V6,
                redirected_session_id: self.session_id,
            }
        })
    }
}

/// How one connection ended up.
#[derive(Debug)]
pub enum Attempt {
    /// Ready for the session loop.
    Established(Box<Established>),
    /// The target of a farm sends the client elsewhere, as told; the
    /// connection is closed.
    Redirected(Box<Redirection>),
}

/// One phase of the sequence, as logged in `rdp.connect_phases`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PhaseMeasure {
    /// Name of the phase.
    pub phase: &'static str,
    /// Duration, in milliseconds.
    pub millis: u64,
    /// Waits for the target (a read with nothing pending): the round trips.
    pub round_trips: u32,
}

/// What the sequence tells the core, in the report of the session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConnectReport {
    /// The profile observed.
    pub profile: TargetProfile,
    /// Fields that differ from the profile sent by the core (empty without
    /// one, or when nothing changed).
    pub profile_changed: Vec<&'static str>,
    /// The licence kept for the farm was presented (ADR-0042).
    pub license_presented: bool,
    /// The target issued a licence, a first one or a renewal.
    pub license_issued: bool,
    /// The phases, in order.
    pub phases: Vec<PhaseMeasure>,
    /// NTLM was used (admitted fallback; `rdp.ntlm_used`).
    pub ntlm_used: bool,
    /// Exchanges with a KDC.
    pub kdc_exchanges: u32,
    /// Early capability bits removed by the guard from the connector's
    /// Connect Initial.
    pub early_capabilities_removed: u32,
    /// Windows sessions of the account the driver logged off on the target
    /// before this connection (ADR-0026).
    pub sessions_logged_off: Vec<u32>,
    /// The members of the farm the target redirected to, in order: the
    /// session is on the last one (ADR-0042). The profile is then its own.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub redirected_to: Vec<String>,
}

/// An established connection, ready for the session loop.
pub struct Established {
    /// The transport, TLS up.
    pub transport: Transport,
    /// What the connector negotiated.
    pub result: ConnectionResult,
    /// The report.
    pub report: ConnectReport,
}

impl std::fmt::Debug for Established {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Established")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

/// Phases of the sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Tcp,
    X224,
    Tls,
    Credssp,
    Entra,
    Mcs,
    Licensing,
    Activation,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::X224 => "x224",
            Self::Tls => "tls",
            Self::Credssp => "credssp",
            Self::Entra => "entra",
            Self::Mcs => "mcs",
            Self::Licensing => "licensing",
            Self::Activation => "activation",
        }
    }

    fn of(state: &ClientConnectorState) -> Self {
        match state {
            ClientConnectorState::ConnectionInitiationSendRequest
            | ClientConnectorState::ConnectionInitiationWaitConfirm { .. } => Self::X224,
            ClientConnectorState::EnhancedSecurityUpgrade { .. } => Self::Tls,
            ClientConnectorState::Credssp { .. } => Self::Credssp,
            ClientConnectorState::EntraAuthWaitNonce
            | ClientConnectorState::EntraAuthPending { .. }
            | ClientConnectorState::EntraAuthWaitResult => Self::Entra,
            ClientConnectorState::LicensingExchange { .. } => Self::Licensing,
            // After the licences, waiting for the Demand Active.
            ClientConnectorState::MultitransportBootstrapping { .. }
            | ClientConnectorState::MultitransportPending { .. }
            | ClientConnectorState::CapabilitiesExchange { .. }
            | ClientConnectorState::ConnectionFinalization { .. }
            | ClientConnectorState::Connected { .. } => Self::Activation,
            _ => Self::Mcs,
        }
    }
}

/// Times the phases and counts their round trips.
struct Clock {
    origin: Instant,
    current: Phase,
    started: Instant,
    round_trips: u32,
    done: Vec<PhaseMeasure>,
}

impl Clock {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            origin: now,
            current: Phase::Tcp,
            started: now,
            round_trips: 0,
            done: Vec::new(),
        }
    }

    fn enter(&mut self, phase: Phase) {
        if phase == self.current {
            return;
        }
        let now = Instant::now();
        self.done.push(PhaseMeasure {
            phase: self.current.name(),
            millis: millis(now.duration_since(self.started)),
            round_trips: self.round_trips,
        });
        self.current = phase;
        self.started = now;
        self.round_trips = 0;
    }

    fn now(&self) -> MonotonicInstant {
        MonotonicInstant::from_millis(millis(self.origin.elapsed()))
    }

    fn finish(mut self) -> Vec<PhaseMeasure> {
        let now = Instant::now();
        self.done.push(PhaseMeasure {
            phase: self.current.name(),
            millis: millis(now.duration_since(self.started)),
            round_trips: self.round_trips,
        });
        self.done
    }
}

fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// The connector configuration: NLA only, no password (CredSSP carries the
/// credentials), no channel but `drdynvc` for the graphics and `cliprdr`
/// when the right allows the clipboard, no compression, no audio, no multitransport.
fn connector_config(params: &ConnectParams, licenses: Arc<Licenses>) -> Config {
    Config {
        desktop_size: params.desktop,
        monitor_layout: None,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: false,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        // The password never goes to the connector: the Client Info PDU
        // carries none, CredSSP has already authenticated the session.
        credentials: Credentials::UsernamePassword {
            username: params.auth.username().to_owned(),
            password: String::new(),
        },
        domain: None,
        client_build: 0,
        client_name: params.client_name.clone(),
        keyboard_type: gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: params.keyboard.id(),
        connection_type: gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: None,
        dig_product_id: String::new(),
        client_dir: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: params.remote_app.is_some(),
        rail_support_level: if params.remote_app.is_some() {
            RailSupportLevel::SUPPORTED
        } else {
            RailSupportLevel::empty()
        },
        platform: MajorPlatformType::UNSPECIFIED,
        hardware_id: Some(params.hardware_id),
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        enable_audio_capture: false,
        performance_flags: ironrdp_pdu::rdp::client_info::PerformanceFlags::default(),
        license_cache: Some(licenses),
        timezone_info: ironrdp_pdu::rdp::client_info::TimezoneInfo::default(),
        compression_type: None,
        enable_server_pointer: false,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: params.graphics,
    }
}

/// Maps an error of the connector in `phase`.
fn connector_error(phase: Phase, e: &ConnectorError) -> RdpError {
    let text = e.report().to_string();
    match e.kind() {
        ConnectorErrorKind::AccessDenied => RdpError::AccessDenied,
        ConnectorErrorKind::Negotiation(_) => RdpError::NoNla,
        ConnectorErrorKind::EntraAuth(code) => RdpError::Authentication(entra_refusal(*code)),
        // The connector has no kind for it.
        _ if text.contains("RemoteApp") => RdpError::RemoteApp(
            "la cible ne publie pas d'applications (RemoteApp absent ou désactivé)".into(),
        ),
        _ if phase == Phase::Licensing => RdpError::License(text),
        _ => RdpError::Protocol(text),
    }
}

/// What a refusal of the assertion says ([MS-RDPBCGR] 2.2.18.3).
fn entra_refusal(code: u32) -> String {
    let why = match code {
        0x8009_0308 => "assertion invalide, ou heure de l'agent fausse",
        0x8007_0005 => "compte non autorisé à se connecter à distance",
        0xD000_006D => "ouverture de session refusée",
        0xD000_005E => "Entra ID injoignable depuis la cible",
        0xD000_006F => "horaire non autorisé pour ce compte",
        0xD000_0070 => "poste de travail non autorisé pour ce compte",
        0xD000_0071 => "mot de passe expiré",
        0xD000_0072 => "compte désactivé",
        _ => "refus de la cible",
    };
    format!("Entra ID : {why} (code 0x{code:08x})")
}

/// Reads the next PDU the connector expects, skipping those that do not
/// match its hint; counts a round trip at each wait.
async fn read_hinted(
    transport: &mut Transport,
    hint: &dyn ironrdp_pdu::PduHint,
    clock: &mut Clock,
) -> Result<Vec<u8>, RdpError> {
    loop {
        match hint
            .find_size(transport.pending())
            .map_err(|e| RdpError::Protocol(format!("trame : {e}")))?
        {
            Some((_, 0)) => return Err(RdpError::Protocol("trame de taille nulle".into())),
            Some((_, size)) if size > MAX_PDU => {
                return Err(RdpError::Protocol(format!(
                    "taille de PDU {size} hors bornes"
                )));
            }
            Some((matched, size)) if transport.pending().len() >= size => {
                let pdu = transport.consume(size);
                if matched {
                    return Ok(pdu);
                }
                tracing::debug!(size, "PDU inattendue ignorée pendant la séquence");
            }
            _ => {
                if transport.pending().is_empty() {
                    clock.round_trips = clock.round_trips.saturating_add(1);
                }
                transport.fill().await?;
            }
        }
    }
}

/// Whether `pdu` is a licensing PDU: an indication whose data decodes as
/// one (`SEC_LICENSE_PKT` in its basic security header, [MS-RDPBCGR]
/// 2.2.8.1.1.2.1). The flag alone is not enough: with TLS, a Share Control
/// PDU starts with its length, whose bit 0x0080 may be set.
fn is_license_pdu(pdu: &[u8]) -> bool {
    ironrdp_pdu::mcs::decode_send_data_indication(pdu).is_ok_and(|data| {
        ironrdp_core::decode::<ironrdp_pdu::rdp::server_license::LicensePdu>(data.user_data).is_ok()
    })
}

/// What the sequence observed, for the profile.
#[derive(Default)]
struct Observed {
    confirmed: Option<Confirmed>,
    server: Option<ServerSettings>,
    removed: u32,
    /// The I/O channel, known once the channels are joined.
    io_channel: Option<u16>,
}

/// What the sequence after CredSSP gives.
enum Outcome {
    Connected(Box<ConnectionResult>),
    Redirected(Box<Redirection>),
}

/// The redirection `pdu` carries on the I/O channel, if any.
fn redirection_in(pdu: &[u8], io: Option<u16>) -> Result<Option<Redirection>, RdpError> {
    match ironrdp_pdu::mcs::decode_send_data_indication(pdu) {
        Ok(data) if Some(data.channel_id) == io => redirect::decode(data.user_data),
        _ => Ok(None),
    }
}

/// Declares the static channels of a session: DRDYNVC, `cliprdr` only with
/// a clipboard function, `rdpdr` only with the drive redirection of a
/// native client (refused by default), with `rdpsnd` beside it.
fn declare_channels(
    connector: &mut ClientConnector,
    params: &ConnectParams,
) -> Result<(), RdpError> {
    // One processor type for every declared channel: each instance is
    // attached under its own key (a typed attach would replace it).
    let mut names = Vec::new();
    if params.graphics {
        names.push(DRDYNVC);
    }
    if params.clipboard {
        names.push(crate::cliprdr::CHANNEL);
    }
    if params.drives {
        names.push(crate::rdpdr::CHANNEL);
        // Never served: what the target needs to open `rdpdr`.
        names.push(RDPSND);
    }
    if params.remote_app.is_some() {
        names.push(crate::remote_app::CHANNEL);
    }
    for name in names {
        if !connector.attach_dynamic_static_channel(Declared::new(name)?) {
            return Err(RdpError::Params(format!("canal statique « {name} »")));
        }
    }
    Ok(())
}

/// Runs the whole sequence towards `addr`, a target without farm.
///
/// # Errors
///
/// The [`RdpError`] of the step that failed; nothing is sent after a
/// refusal. [`RdpError::Redirected`] if the target redirects.
pub async fn establish(addr: SocketAddr, params: ConnectParams) -> Result<Established, RdpError> {
    match connect(addr, params, &Route::default(), None).await? {
        Attempt::Established(established) => Ok(*established),
        Attempt::Redirected(_) => Err(RdpError::Redirected),
    }
}

/// The certificate `addr` presents, for an administrator to compare
/// (ADR-0054): the negotiation as for a session that requires `required`,
/// then TLS, and nothing after it. No account is tried.
///
/// The certificate is returned whether `trust` admits it or not.
///
/// # Errors
///
/// The [`RdpError`] of the step that failed before any certificate.
pub async fn certificate(
    addr: SocketAddr,
    server_name: &str,
    trust: &TargetTrust,
    required: Required,
) -> Result<PresentedCertificate, RdpError> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| RdpError::Unreachable(e.kind().to_string()))?;
    let mut transport = Transport::new(tcp);
    let request = guard::connection_request(required)?;
    transport.write_all(&request).await?;
    let mut clock = Clock::new();
    let confirm = read_hinted(&mut transport, &ironrdp_pdu::X224_HINT, &mut clock).await?;
    guard::check_connection_confirm(&confirm, required)?;
    let (config, check) = target_client_config(trust).map_err(|e| RdpError::Tls(e.to_string()))?;
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| RdpError::Params("nom de la cible invalide pour TLS".into()))?;
    let shaken = transport.start_tls(config, name, &check).await;
    match (check.presented(), shaken) {
        (Some(presented), _) => Ok(presented),
        (None, Err(e)) => Err(e),
        (None, Ok(())) => Err(RdpError::Certificate("non vérifié")),
    }
}

/// Runs the whole sequence towards `addr`, by `route`, through the gateway
/// of `upstream` if it covers the target.
///
/// # Errors
///
/// The [`RdpError`] of the step that failed; nothing is sent after a
/// refusal.
pub async fn connect(
    addr: SocketAddr,
    mut params: ConnectParams,
    route: &Route,
    upstream: Option<&dyn Upstream>,
) -> Result<Attempt, RdpError> {
    let mut clock = Clock::new();
    let mut transport = reach(addr, &mut params, upstream).await?;
    clock.round_trips = 1;
    let client_addr = transport
        .local_addr()
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let (tls_config, check) =
        target_client_config(&params.trust).map_err(|e| RdpError::Tls(e.to_string()))?;
    let server_name = ServerName::try_from(params.server_name.clone())
        .map_err(|_| RdpError::Params("nom de la cible invalide pour TLS".into()))?;
    let licenses = params.licenses.clone();
    let mut connector =
        ClientConnector::new(connector_config(&params, licenses.clone()), client_addr);
    if let Some(cluster) = route.cluster_data() {
        connector = connector.with_cluster_data(cluster);
    }
    declare_channels(&mut connector, &params)?;
    if matches!(params.auth, Logon::Entra(_)) {
        connector = connector.with_entra_auth();
    }
    let required = params.auth.required();
    let mut observed = Observed::default();

    let confirmed = negotiate(
        &mut connector,
        &mut transport,
        &mut clock,
        required,
        route.token.as_ref(),
    )
    .await?;
    observed.confirmed = Some(confirmed);

    // TLS: the certificate is checked before any credential.
    clock.enter(Phase::Tls);
    transport.start_tls(tls_config, server_name, &check).await?;
    clock.round_trips = clock.round_trips.saturating_add(2);
    connector.mark_security_upgrade_as_done();
    let outcome = authenticate(
        &params.auth,
        &mut connector,
        &mut transport,
        &mut clock,
        (&check, confirmed),
    )
    .await?;

    let result = match run_to_connected(
        &mut connector,
        &mut transport,
        &mut clock,
        &mut observed,
        params.graphics,
        &licenses,
    )
    .await?
    {
        Outcome::Connected(result) => *result,
        Outcome::Redirected(redirection) => {
            // This connection ends first ([MS-RDPBCGR] 3.2.5.13.1).
            transport.close().await;
            if !route.farm {
                return Err(RdpError::Redirected);
            }
            return Ok(Attempt::Redirected(redirection));
        }
    };

    let profile = observe(&observed, &check, &result);
    let profile_changed = params
        .profile
        .as_ref()
        .map(|old| old.differences(&profile))
        .unwrap_or_default();
    let report = ConnectReport {
        profile,
        profile_changed,
        license_presented: licenses.presented(),
        license_issued: licenses.issued().is_some(),
        phases: clock.finish(),
        ntlm_used: outcome.ntlm_used,
        kdc_exchanges: outcome.kdc_exchanges,
        early_capabilities_removed: observed.removed,
        sessions_logged_off: Vec::new(),
        redirected_to: Vec::new(),
    };
    log_report(&params.label, &report);
    Ok(Attempt::Established(Box::new(Established {
        transport,
        result,
        report,
    })))
}

/// What comes between TLS and the session: the account is authenticated, to
/// a target whose certificate was checked.
async fn authenticate(
    logon: &Logon,
    connector: &mut ClientConnector,
    transport: &mut Transport,
    clock: &mut Clock,
    (check, confirmed): (&TargetCheck, Confirmed),
) -> Result<credssp::Outcome, RdpError> {
    let public_key = check
        .verified_public_key()
        .ok_or(RdpError::Certificate("non vérifié"))?;
    match logon {
        Logon::CredSsp(auth) => {
            if !connector.should_perform_credssp() {
                return Err(RdpError::NoNla);
            }
            clock.enter(Phase::Credssp);
            let hybrid_ex = confirmed.protocol == SecurityProtocol::HYBRID_EX;
            let outcome = credssp::authenticate(transport, auth, public_key, hybrid_ex).await?;
            clock.round_trips = clock.round_trips.saturating_add(outcome.rounds);
            connector.mark_credssp_as_done();
            Ok(outcome)
        }
        Logon::Entra(logon) => {
            assert_identity(connector, transport, clock, logon).await?;
            Ok(credssp::Outcome::default())
        }
    }
}

/// RDS AAD Auth inside TLS ([MS-RDPBCGR] 5.4.5.4.1, steps 4 and 6 to 9).
async fn assert_identity(
    connector: &mut ClientConnector,
    transport: &mut Transport,
    clock: &mut Clock,
    logon: &EntraLogon,
) -> Result<(), RdpError> {
    clock.enter(Phase::Entra);
    let mut buf = WriteBuf::new();
    // A new nonce of Entra ID for each connection.
    let entra_nonce = logon.nonce().await?;
    while connector.should_perform_entra_auth() {
        buf.clear();
        if let Some(server_nonce) = connector.entra_server_nonce() {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| RdpError::Internal)?;
            let assertion = logon.assertion(server_nonce, &entra_nonce, now.as_secs())?;
            // SECRET-EXPOSURE: the assertion, for the machine whose
            // certificate was checked; the buffer is wiped once written.
            #[expect(clippy::disallowed_methods)]
            connector
                .submit_entra_assertion(assertion.expose_secret(), &mut buf)
                .map_err(|e| connector_error(Phase::Entra, &e))?;
            let message = SecretBytes::from(buf.filled().to_vec());
            zeroize::Zeroize::zeroize(buf.filled_mut());
            // SECRET-EXPOSURE: as above.
            #[expect(clippy::disallowed_methods)]
            transport.write_all(message.expose_secret()).await?;
            continue;
        }
        let hint = connector
            .next_pdu_hint()
            .ok_or_else(|| RdpError::Protocol("authentification Entra ID".into()))?;
        let message = read_hinted(transport, hint, clock).await?;
        connector
            .step(&message, Some(clock.now()), &mut buf)
            .map_err(|e| connector_error(Phase::Entra, &e))?;
    }
    Ok(())
}

/// The connection to the target: through its gateway, or directly.
async fn reach(
    addr: SocketAddr,
    params: &mut ConnectParams,
    upstream: Option<&dyn Upstream>,
) -> Result<Transport, RdpError> {
    if let Some(joining) = upstream.and_then(|u| u.join(addr, &params.server_name)) {
        let link = joining.await?;
        // The policy of the customer's gateway holds here too.
        params.clipboard &= link.clipboard;
        params.drives &= link.drives;
        return Ok(Transport::memory(link.stream, addr));
    }
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| RdpError::Unreachable(e.kind().to_string()))?;
    Ok(Transport::new(tcp))
}

/// X.224: the request rewritten by the guard, and the confirmation checked.
async fn negotiate(
    connector: &mut ClientConnector,
    transport: &mut Transport,
    clock: &mut Clock,
    required: Required,
    token: Option<&RoutingToken>,
) -> Result<Confirmed, RdpError> {
    let mut buf = WriteBuf::new();
    clock.enter(Phase::X224);
    connector
        .step_no_input(&mut buf)
        .map_err(|e| connector_error(Phase::X224, &e))?;
    let request = guard::rewrite_connection_request(buf.filled(), required, token)?;
    transport.write_all(&request).await?;
    let hint = connector
        .next_pdu_hint()
        .ok_or_else(|| RdpError::Protocol("pas de confirmation X.224 attendue".into()))?;
    let confirm = read_hinted(transport, hint, clock).await?;
    let confirmed = guard::check_connection_confirm(&confirm, required)?;
    buf.clear();
    connector
        .step(&confirm, Some(clock.now()), &mut buf)
        .map_err(|e| connector_error(Phase::X224, &e))?;
    if !connector.should_perform_security_upgrade() {
        return Err(RdpError::Protocol("TLS non demandée après X.224".into()));
    }
    Ok(confirmed)
}

/// The answer of a server to which the licence kept was presented. One that
/// closes the connection or says nothing refuses it too: what follows is the
/// same, a connection without it.
async fn answer_to_license(
    transport: &mut Transport,
    hint: &dyn ironrdp_pdu::PduHint,
    clock: &mut Clock,
) -> Result<Vec<u8>, RdpError> {
    tokio::time::timeout(license::ANSWER_DELAY, read_hinted(transport, hint, clock))
        .await
        .map_err(|_| RdpError::License("pas de réponse à la licence présentée".into()))?
        .map_err(|e| RdpError::License(format!("après la licence présentée : {e}")))
}

/// After CredSSP: MCS, channels, licences, capabilities, finalization.
async fn run_to_connected(
    connector: &mut ClientConnector,
    transport: &mut Transport,
    clock: &mut Clock,
    observed: &mut Observed,
    graphics: bool,
    licenses: &Licenses,
) -> Result<Outcome, RdpError> {
    let mut buf = WriteBuf::new();
    loop {
        if let Some(outcome) = connector.state.take_outcome() {
            match outcome {
                ConnectionOutcome::Connected(result) => {
                    return Ok(Outcome::Connected(Box::new(result)));
                }
                // The PDU is taken below, before the connector: never reached,
                // and refused if it were.
                ConnectionOutcome::Redirected(_) => return Err(RdpError::Redirected),
            }
        }
        let phase = Phase::of(&connector.state);
        clock.enter(phase);
        if let ClientConnectorState::SecureSettingsExchange { io_channel_id, .. } = &connector.state
        {
            observed.io_channel = Some(*io_channel_id);
        }
        buf.clear();
        if connector.should_perform_multitransport() {
            connector
                .skip_multitransport(&mut buf)
                .map_err(|e| connector_error(phase, &e))?;
        } else if let Some(hint) = connector.next_pdu_hint() {
            let waiting_response = matches!(
                connector.state,
                ClientConnectorState::BasicSettingsExchangeWaitResponse { .. }
            );
            let pdu = if phase == Phase::Licensing && licenses.presented() {
                answer_to_license(transport, hint, clock).await?
            } else {
                read_hinted(transport, hint, clock).await?
            };
            if phase == Phase::Activation {
                let redirection = redirection_in(&pdu, observed.io_channel);
                if !matches!(redirection, Ok(None)) {
                    // The PDU may hold a password.
                    drop(SecretBytes::from(pdu));
                    match redirection? {
                        Some(r) if !r.informational => return Ok(Outcome::Redirected(Box::new(r))),
                        _ => continue,
                    }
                }
            }
            if waiting_response {
                // After RDS AAD Auth, the end of its last message may remain.
                let start = pdu.iter().position(|b| *b == 3).unwrap_or(0);
                observed.server = server_settings(&pdu[start..]);
            }
            // The first licence PDU may arrive while the connector still
            // waits for connect-time Auto-Detect: the phase is that of the PDU.
            // Licensing comes before the capabilities exchange: never after.
            let phase = if matches!(phase, Phase::Mcs | Phase::Licensing) && is_license_pdu(&pdu) {
                clock.enter(Phase::Licensing);
                Phase::Licensing
            } else {
                phase
            };
            if phase == Phase::Licensing {
                license::silenced(|| connector.step(&pdu, Some(clock.now()), &mut buf))
                    .inspect_err(|_| licenses.mark_refused())
            } else {
                connector.step(&pdu, Some(clock.now()), &mut buf)
            }
            .map_err(|e| connector_error(phase, &e))?;
        } else {
            let initial = matches!(
                connector.state,
                ClientConnectorState::BasicSettingsExchangeSendInitial { .. }
            );
            connector
                .step_no_input(&mut buf)
                .map_err(|e| connector_error(phase, &e))?;
            if initial && !buf.filled().is_empty() {
                let (pdu, removed) = guard::rewrite_connect_initial(
                    buf.filled(),
                    guard::allowed_early_capabilities_for(graphics),
                )?;
                observed.removed = u32::from(removed.bits());
                transport.write_all(&pdu).await?;
                continue;
            }
        }
        if !buf.filled().is_empty() {
            transport.write_all(buf.filled()).await?;
        }
    }
}

/// The profile of the target from what the sequence saw.
fn observe(observed: &Observed, check: &TargetCheck, result: &ConnectionResult) -> TargetProfile {
    let server = observed.server.clone();
    let early = server.as_ref().map_or(0, |s| s.early_capabilities);
    let mut static_channels: Vec<(String, u16)> = result
        .static_channels
        .iter_by_key()
        .filter_map(|(_, channel)| {
            let name = channel.channel_name();
            let id = result
                .static_channels
                .get_channel_id_by_channel_name(&name)?;
            Some((name.as_str()?.to_owned(), id))
        })
        .collect();
    static_channels.sort_by_key(|(_, id)| *id);
    TargetProfile {
        rdp_version: server.as_ref().map_or(0, |s| s.rdp_version),
        security_protocol: observed.confirmed.map_or(0, |c| c.protocol.bits()),
        response_flags: observed.confirmed.map_or(0, |c| c.flags.bits()),
        server_early_capabilities: early,
        static_channels,
        skip_channel_join: ServerEarlyCapabilityFlags::from_bits_truncate(early)
            .contains(ServerEarlyCapabilityFlags::SKIP_CHANNELJOIN_SUPPORTED),
        message_channel: server.as_ref().is_some_and(|s| s.message_channel),
        certificate: check
            .presented()
            .map(|p| to_hex(&p.fingerprint))
            .unwrap_or_default(),
    }
}

fn log_report(label: &str, report: &ConnectReport) {
    let phases: Vec<String> = report
        .phases
        .iter()
        .map(|p| format!("{}={}ms/{}", p.phase, p.millis, p.round_trips))
        .collect();
    tracing::info!(
        event = "rdp.connect_phases",
        target = label,
        phases = phases.join(" "),
        kdc_exchanges = report.kdc_exchanges,
        "séquence de connexion RDP établie"
    );
    if report.ntlm_used {
        tracing::warn!(
            event = "rdp.ntlm_used",
            target = label,
            "repli NTLM admis utilisé (Restricted Admin)"
        );
    }
    if !report.profile_changed.is_empty() {
        tracing::info!(
            event = "rdp.profile_changed",
            target = label,
            fields = report.profile_changed.join(","),
            "profil de la cible modifié : remplacé"
        );
    }
    if report.early_capabilities_removed != 0 {
        tracing::debug!(
            target = label,
            removed = format!("0x{:04x}", report.early_capabilities_removed),
            "drapeaux de capacité précoce retirés par la garde"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use ironrdp_core::encode_vec;
    use ironrdp_pdu::mcs::{McsMessage, SendDataIndication};
    use ironrdp_pdu::x224::X224;

    use super::is_license_pdu;

    fn indication(data: &[u8]) -> Vec<u8> {
        encode_vec(&X224(McsMessage::SendDataIndication(SendDataIndication {
            initiator_id: 1002,
            channel_id: 1003,
            user_data: Cow::Borrowed(data),
        })))
        .unwrap()
    }

    /// A Share Control PDU of 0x01a0 bytes: its length has the bit of
    /// `SEC_LICENSE_PKT`, it is not a licence PDU (seen on Windows Server
    /// with a Demand Active).
    #[test]
    fn share_control_length_is_not_a_licence_flag() {
        let mut data = vec![0u8; 0x01a0];
        data[..6].copy_from_slice(&[0xa0, 0x01, 0x11, 0x00, 0xea, 0x03]);
        assert!(!is_license_pdu(&indication(&data)));
    }

    #[test]
    fn licence_pdu_is_recognised() {
        let seed = include_bytes!("../../../fuzz/corpus/rdp_license/seed-autodetect-07");
        assert!(is_license_pdu(seed));
    }
}
