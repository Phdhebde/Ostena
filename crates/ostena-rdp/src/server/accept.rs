//! The accept sequence of the native RDP server (ADR-0028 sections 2, 4
//! and 5), on `ironrdp-acceptor` driven step by step by the agent, with the
//! TLS of `ostena-crypto` and the CredSSP of [`super::nla`]:
//!
//! 1. X.224: only `PROTOCOL_HYBRID_EX` and `PROTOCOL_HYBRID` (NLA); the
//!    Restricted Admin and Remote Credential Guard requests, and a routing
//!    token (redirection), are refused (`RDP-E027`, `RDP-E031`);
//! 2. TLS, profile of the native listeners;
//! 3. CredSSP against the pending direct grant, then the full verification
//!    of the grant by the caller ([`GrantCheck`], `RDP-E030`), before the
//!    Early User Authorization Result of `HYBRID_EX`;
//! 4. MCS, GCC, channels, licences, capabilities, finalization; the client
//!    settings are read from its Connect Initial; a reconnection cookie, a
//!    redirection cookie or a redirected session is refused (`RDP-E031`).
//!    Multitransport is never offered.
//!
//! The inner connection of an RD Gateway channel ([`accept_inner`]) is
//! accepted in memory with TLS alone (`PROTOCOL_SSL`): the grant was
//! verified by the tunnel, there is no CredSSP.
//!
//! Every step up to the verified grant is bounded by the login delay
//! (`RDP-E034`); the slot of the connection not yet authenticated is given
//! back once the grant is verified.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ironrdp_acceptor::{Acceptor, AcceptorResult, DesktopSize};
use ironrdp_connector::Sequence as _;
use ironrdp_core::{WriteBuf, decode};
use ironrdp_pdu::gcc::{ClientEarlyCapabilityFlags, RedirectionFlags};
use ironrdp_pdu::mcs::ConnectInitial;
use ironrdp_pdu::nego::{
    ConnectionConfirm, ConnectionRequest, NegoRequestData, RequestFlags, SecurityProtocol,
};
use ironrdp_pdu::rdp::capability_sets::{
    Bitmap, BitmapDrawingFlags, CapabilitySet, General, GeneralExtraFlags, Input, InputFlags,
    MultifragmentUpdate, Order, OrderFlags, OrderSupportExFlags, Pointer, VirtualChannel,
    VirtualChannelFlags,
};
use ironrdp_pdu::x224::{X224, X224Data};
use ironrdp_pdu::{PduHint, X224_HINT};
use ostena_common::secret::SecretString;
use ostena_crypto::tls::ServerConfig;
use ostena_grant::Rights;
use sspi::credssp::EarlyUserAuthResult;
use tokio::net::TcpStream;

use super::admission::Slot;
use super::login::DirectLogin;
use super::nla;
use super::pending::PendingGrants;
use crate::channels::{DRDYNVC, Declared};
use crate::error::RdpError;
use crate::transport::{MAX_PDU, Transport, read_pdu};

/// Desktop size announced before the client gives its own.
const DEFAULT_DESKTOP: DesktopSize = DesktopSize {
    width: 1024,
    height: 768,
};
/// Largest desktop honoured from a client ([MS-RDPBCGR]).
const MAX_DESKTOP: DesktopSize = DesktopSize {
    width: 8192,
    height: 8192,
};
/// Delay of the connection sequence after the authentication.
pub const SEQUENCE_TIMEOUT: Duration = Duration::from_secs(30);
/// Steps of the acceptor before giving up (a sequence takes about 20).
const MAX_STEPS: usize = 256;

/// The full verification of a grant presented on the direct door
/// (signature, audience, life, jti consumed locally then by the core,
/// binding to the account and to the portal session). The agent provides
/// it; the tests provide a fake.
pub trait GrantCheck: Send + Sync {
    /// What a verified grant gives (the session parameters of the core).
    type Verified: Send;

    /// Verifies `grant`, presented by `client` for `login`.
    ///
    /// # Errors
    ///
    /// `RDP-E030` ([`RdpError::NativeGrant`]) with the code in cause.
    fn verify<'a>(
        &'a self,
        login: &'a DirectLogin,
        grant: &'a SecretString,
        client: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Verified, RdpError>> + Send + 'a>>;

    /// The rights a verified grant carries: they choose the static channels
    /// joined with the client (ADR-0028 section 4). None by default: only
    /// `drdynvc` is joined.
    fn rights(&self, _verified: &Self::Verified) -> Rights {
        Rights::NONE
    }
}

/// Declares to the acceptor the channels the rights allow, before the
/// client asks to join them: `cliprdr` with a clipboard function, `rdpdr`
/// with the drive redirection. A channel not declared is not joined: the
/// client sees it refused.
pub fn declare_granted(acceptor: &mut Acceptor, rights: Rights) {
    let mut names = Vec::new();
    if rights.contains(Rights::CLIPBOARD_TO_TARGET)
        || rights.contains(Rights::CLIPBOARD_FROM_TARGET)
    {
        names.push(crate::cliprdr::CHANNEL);
    }
    if rights.contains(Rights::DRIVE_REDIRECTION) {
        names.push(crate::rdpdr::CHANNEL);
    }
    for name in names {
        if let Ok(channel) = Declared::new(name) {
            acceptor.attach_dynamic_static_channel(channel);
        }
    }
}

/// Logs each static channel the client asked for and was not given
/// (`rdp.device_refused`, `RDP-E033`): printers, audio, ports, smart
/// cards, and the clipboard or the drives without their function.
pub fn log_refused_channels(client: &ClientSettings, result: &AcceptorResult, peer: SocketAddr) {
    let joined = crate::channels::StaticChannels::from_set(&result.static_channels);
    for name in &client.channels {
        if joined.id_of(name).is_some() {
            continue;
        }
        let error = RdpError::DeviceRefused(format!("canal statique « {name} » non accordé"));
        tracing::info!(
            event = error.event(),
            code = error.code(),
            channel = %name.chars().filter(char::is_ascii_graphic).take(8).collect::<String>(),
            peer = %peer,
            "{error}"
        );
    }
}

/// The settings of a listener.
pub struct ListenerSettings {
    /// The TLS of the listener (`ostena_crypto::tls::native`).
    pub tls: Arc<ServerConfig>,
    /// The `subjectPublicKey` of its certificate, bound by CredSSP.
    pub public_key: Vec<u8>,
    /// Delay from the TCP accept to the verified grant.
    pub login_grace: Duration,
}

impl std::fmt::Debug for ListenerSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerSettings")
            .field("login_grace", &self.login_grace)
            .finish_non_exhaustive()
    }
}

/// What the client announced in its Connect Initial.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientSettings {
    /// Client name (sanitised by the caller before any event).
    pub name: String,
    /// Build of the client.
    pub build: u32,
    /// Desktop size requested.
    pub desktop_width: u16,
    /// See [`ClientSettings::desktop_width`].
    pub desktop_height: u16,
    /// Keyboard layout announced, as it came: checked before the target
    /// ([`crate::keyboard::KeyboardLayout::from_native`]).
    pub keyboard_layout: u32,
    /// Early capability flags.
    pub early_capabilities: u32,
    /// Static channels requested, by name.
    pub channels: Vec<String>,
}

/// Reads the client settings from a Connect Initial (X.224 data).
pub fn client_settings(pdu: &[u8]) -> Option<ClientSettings> {
    let X224(data) = decode::<X224<X224Data<'_>>>(pdu).ok()?;
    let initial = decode::<ConnectInitial>(data.data.as_ref()).ok()?;
    let blocks = initial.conference_create_request.gcc_blocks();
    let channels = blocks
        .network
        .as_ref()
        .map(|n| {
            n.channels
                .iter()
                .filter_map(|c| c.name.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Some(ClientSettings {
        name: blocks
            .core
            .client_name
            .chars()
            .filter(|c| !c.is_control())
            .take(32)
            .collect(),
        build: blocks.core.client_build,
        desktop_width: blocks.core.desktop_width,
        desktop_height: blocks.core.desktop_height,
        keyboard_layout: blocks.core.keyboard_layout,
        early_capabilities: blocks
            .core
            .optional_data
            .early_capability_flags
            .unwrap_or_else(ClientEarlyCapabilityFlags::empty)
            .bits()
            .into(),
        channels,
    })
}

/// What the X.224 request asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requested {
    /// The security protocols offered.
    pub protocols: SecurityProtocol,
}

/// Checks the X.224 Connection Request of a client.
///
/// # Errors
///
/// `RDP-E031` for Restricted Admin, Remote Credential Guard or a routing
/// token; `RDP-E027` without NLA; `RDP-E012` if it does not decode.
pub fn check_connection_request(pdu: &[u8]) -> Result<Requested, RdpError> {
    let X224(request) = decode::<X224<ConnectionRequest>>(pdu)
        .map_err(|e| RdpError::Protocol(format!("X.224 du client : {e}")))?;
    if request
        .flags
        .contains(RequestFlags::RESTRICTED_ADMIN_MODE_REQUIRED)
    {
        return Err(RdpError::NativeMode("Restricted Admin".into()));
    }
    if request
        .flags
        .contains(RequestFlags::REDIRECTED_AUTHENTICATION_MODE_REQUIRED)
    {
        return Err(RdpError::NativeMode("Remote Credential Guard".into()));
    }
    if matches!(request.nego_data, Some(NegoRequestData::RoutingToken(_))) {
        return Err(RdpError::NativeMode(
            "jeton de routage (redirection)".into(),
        ));
    }
    if !request
        .protocol
        .intersects(SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX)
    {
        return Err(RdpError::NativeRefused(format!(
            "NLA exigée, le client propose 0x{:x}",
            request.protocol.bits()
        )));
    }
    Ok(Requested {
        protocols: request.protocol,
    })
}

/// The capabilities of the server side, fixed: the agent relays and
/// filters, it does not draw (ADR-0028 section 4).
fn capabilities() -> Vec<CapabilitySet> {
    vec![
        CapabilitySet::General(General {
            extra_flags: GeneralExtraFlags::FASTPATH_OUTPUT_SUPPORTED
                | GeneralExtraFlags::NO_BITMAP_COMPRESSION_HDR,
            ..General::default()
        }),
        CapabilitySet::Bitmap(Bitmap {
            pref_bits_per_pix: 32,
            desktop_width: DEFAULT_DESKTOP.width,
            desktop_height: DEFAULT_DESKTOP.height,
            desktop_resize_flag: true,
            drawing_flags: BitmapDrawingFlags::empty(),
        }),
        CapabilitySet::Order(Order::new(
            OrderFlags::NEGOTIATE_ORDER_SUPPORT | OrderFlags::ZERO_BOUNDS_DELTAS_SUPPORT,
            OrderSupportExFlags::empty(),
            0,
            0,
        )),
        CapabilitySet::Pointer(Pointer {
            color_pointer_cache_size: 25,
            pointer_cache_size: 25,
        }),
        CapabilitySet::Input(Input {
            input_flags: InputFlags::SCANCODES
                | InputFlags::FASTPATH_INPUT
                | InputFlags::FASTPATH_INPUT_2
                | InputFlags::UNICODE
                | InputFlags::MOUSEX,
            keyboard_layout: 0,
            keyboard_type: None,
            keyboard_subtype: 0,
            keyboard_function_key: 0,
            keyboard_ime_filename: String::new(),
        }),
        CapabilitySet::VirtualChannel(VirtualChannel {
            flags: VirtualChannelFlags::NO_COMPRESSION,
            chunk_size: None,
        }),
        CapabilitySet::MultiFragmentUpdate(MultifragmentUpdate {
            max_request_size: 8 * 1024 * 1024,
        }),
    ]
}

/// A native connection, authenticated and through the connection
/// sequence: ready for the relay towards the target.
pub struct Accepted<V> {
    /// The transport, TLS up.
    pub transport: Transport,
    /// What the acceptor negotiated (channels, client capabilities).
    pub result: AcceptorResult,
    /// The pair named by the client.
    pub login: DirectLogin,
    /// What the verification of the grant gave.
    pub verified: V,
    /// The security protocol chosen.
    pub protocol: SecurityProtocol,
    /// The TLS version negotiated.
    pub tls_version: String,
    /// What the client announced.
    pub client: ClientSettings,
    /// The address of the client.
    pub peer: SocketAddr,
    /// Round trips of CredSSP.
    pub credssp_rounds: u32,
}

impl<V> std::fmt::Debug for Accepted<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Accepted")
            .field("login", &self.login)
            .field("protocol", &self.protocol)
            .field("tls_version", &self.tls_version)
            .field("client", &self.client)
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

/// Reads one PDU of the sequence of the client, as `hint` tells.
async fn read_hinted(transport: &mut Transport, hint: &dyn PduHint) -> Result<Vec<u8>, RdpError> {
    loop {
        let pdu = read_pdu(transport, MAX_PDU, |b| {
            hint.find_size(b)
                .map(|found| found.map(|(_, size)| size))
                .map_err(|e| RdpError::Protocol(format!("PDU du client : {e}")))
        })
        .await?;
        // A PDU that does not match the hint (keep-alive) is skipped.
        if matches!(hint.find_size(&pdu), Ok(Some((true, _)))) {
            return Ok(pdu);
        }
    }
}

fn step_error(e: &ironrdp_connector::ConnectorError) -> RdpError {
    RdpError::Protocol(format!("séquence du client : {e}"))
}

/// X.224, TLS, CredSSP and the verification of the grant.
async fn authenticate<C: GrantCheck>(
    transport: &mut Transport,
    acceptor: &mut Acceptor,
    settings: &ListenerSettings,
    pending: &Arc<PendingGrants>,
    check: &C,
    peer: SocketAddr,
) -> Result<(SecurityProtocol, nla::Proved, C::Verified), RdpError> {
    let mut buf = WriteBuf::new();
    let request = read_pdu(transport, MAX_PDU, |b| {
        X224_HINT
            .find_size(b)
            .map(|found| found.map(|(_, size)| size))
            .map_err(|e| RdpError::Protocol(format!("X.224 du client : {e}")))
    })
    .await?;
    let checked = check_connection_request(&request);
    acceptor
        .step(&request, None, &mut buf)
        .map_err(|e| step_error(&e))?;
    buf.clear();
    let confirm = acceptor.step_no_input(&mut buf);
    if let Err(refusal) = checked {
        // The acceptor answers a client without NLA with
        // HYBRID_REQUIRED_BY_SERVER; the other refusals get nothing.
        if refusal.code() == "RDP-E027" && !buf.filled().is_empty() {
            let _ = transport.write_all(buf.filled()).await;
        }
        return Err(refusal);
    }
    confirm.map_err(|e| step_error(&e))?;
    // The protocol chosen is the one of the confirmation sent.
    let protocol = match decode::<X224<ConnectionConfirm>>(buf.filled()) {
        Ok(X224(ConnectionConfirm::Response { protocol, .. }))
            if protocol == SecurityProtocol::HYBRID || protocol == SecurityProtocol::HYBRID_EX =>
        {
            protocol
        }
        _ => return Err(RdpError::NativeRefused("NLA non négociée".into())),
    };
    transport.write_all(buf.filled()).await?;
    if acceptor.reached_security_upgrade().is_none() {
        return Err(RdpError::NativeRefused("NLA non négociée".into()));
    }

    transport.accept_tls(settings.tls.clone()).await?;
    acceptor.mark_security_upgrade_as_done();
    if !acceptor.should_perform_credssp() {
        return Err(RdpError::NativeRefused("CredSSP non engagé".into()));
    }
    let proved = nla::authenticate(
        transport,
        pending,
        settings.public_key.clone(),
        Instant::now(),
    )
    .await?;
    tracing::info!(
        event = "rdp.native_ntlm",
        account = proved.login.account(),
        target = proved.login.target(),
        client = %peer,
        "authentification NTLM de la porte directe contre un grant en attente (écart accepté, ADR-0009)"
    );
    let verified = check.verify(&proved.login, &proved.grant, peer).await;
    let early = protocol == SecurityProtocol::HYBRID_EX;
    if early {
        let result = if verified.is_ok() {
            EarlyUserAuthResult::Success
        } else {
            EarlyUserAuthResult::AccessDenied
        };
        buf.clear();
        result
            .to_buffer(&mut buf)
            .map_err(|e| RdpError::Protocol(format!("résultat d'autorisation : {e}")))?;
        transport
            .write_all(&buf.filled()[..result.buffer_len()])
            .await?;
    }
    let verified = verified?;
    acceptor.mark_credssp_as_done();
    Ok((protocol, proved, verified))
}

/// MCS to the end of the finalization.
async fn sequence(
    transport: &mut Transport,
    acceptor: &mut Acceptor,
) -> Result<(AcceptorResult, ClientSettings), RdpError> {
    let mut buf = WriteBuf::new();
    let mut client = None;
    for _ in 0..MAX_STEPS {
        if let Some(result) = acceptor.get_result() {
            return Ok((result, client.unwrap_or_default()));
        }
        buf.clear();
        let written = match acceptor.next_pdu_hint() {
            Some(hint) => {
                let pdu = read_hinted(transport, hint).await?;
                if client.is_none() {
                    client = client_settings(&pdu);
                }
                acceptor.step(&pdu, None, &mut buf)
            }
            None => acceptor.step_no_input(&mut buf),
        }
        .map_err(|e| step_error(&e))?;
        if let Some(n) = written.size() {
            transport.write_all(&buf.filled()[..n]).await?;
        }
    }
    Err(RdpError::Protocol("séquence de connexion sans fin".into()))
}

/// Refuses what a native client may not ask after the sequence.
fn check_result(result: &AcceptorResult) -> Result<(), RdpError> {
    if result.auto_reconnect.is_some() {
        return Err(RdpError::NativeMode(
            "reconnexion automatique (un nouveau grant est demandé)".into(),
        ));
    }
    if result.password_cookie.is_some() || result.routing_token.is_some() {
        return Err(RdpError::NativeMode("redirection".into()));
    }
    if result.client_cluster_data.as_ref().is_some_and(|c| {
        c.flags
            .contains(RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID)
    }) {
        return Err(RdpError::NativeMode("session redirigée".into()));
    }
    Ok(())
}

/// Accepts one native connection: `slot` is its place among the
/// connections not yet authenticated, given back once the grant is
/// verified.
///
/// # Errors
///
/// The `RDP-E0xx` of the refusal: `RDP-E027`, `RDP-E028`, `RDP-E029`,
/// `RDP-E030`, `RDP-E031`, `RDP-E034` (delay), `RDP-E004` (TLS),
/// `RDP-E012` (sequence), `RDP-E002` (the client left).
pub async fn accept<C: GrantCheck>(
    tcp: TcpStream,
    slot: Slot,
    settings: &ListenerSettings,
    pending: &Arc<PendingGrants>,
    check: &C,
) -> Result<Accepted<C::Verified>, RdpError> {
    let peer = tcp
        .peer_addr()
        .map_err(|e| RdpError::Unreachable(e.kind().to_string()))?;
    let mut transport = Transport::new(tcp);
    let mut acceptor = fuzz_acceptor();
    let authenticated = tokio::time::timeout(
        settings.login_grace,
        authenticate(
            &mut transport,
            &mut acceptor,
            settings,
            pending,
            check,
            peer,
        ),
    )
    .await
    .map_err(|_| RdpError::NativeLimited("délai d'authentification dépassé".into()))?;
    drop(slot);
    let (protocol, proved, verified) = authenticated?;
    declare_granted(&mut acceptor, check.rights(&verified));

    let (result, client) =
        tokio::time::timeout(SEQUENCE_TIMEOUT, sequence(&mut transport, &mut acceptor))
            .await
            .map_err(|_| RdpError::Timeout)??;
    check_result(&result)?;
    log_refused_channels(&client, &result, peer);
    let tls_version = transport.tls_version().unwrap_or_default();
    Ok(Accepted {
        transport,
        result,
        login: proved.login,
        verified,
        protocol,
        tls_version,
        client,
        peer,
        credssp_rounds: proved.rounds,
    })
}

/// Checks the X.224 Connection Request of the inner connection of an RD
/// Gateway channel (ADR-0028 section 2): TLS alone (`PROTOCOL_SSL`), the
/// user being that of the tunnel; Restricted Admin, Remote Credential
/// Guard and a routing token are refused as on the direct door.
///
/// # Errors
///
/// `RDP-E031`, `RDP-E027` without TLS (standard RDP security), `RDP-E012`
/// if it does not decode.
pub fn check_inner_request(pdu: &[u8]) -> Result<Requested, RdpError> {
    let X224(request) = decode::<X224<ConnectionRequest>>(pdu)
        .map_err(|e| RdpError::Protocol(format!("X.224 du client : {e}")))?;
    if request
        .flags
        .contains(RequestFlags::RESTRICTED_ADMIN_MODE_REQUIRED)
    {
        return Err(RdpError::NativeMode("Restricted Admin".into()));
    }
    if request
        .flags
        .contains(RequestFlags::REDIRECTED_AUTHENTICATION_MODE_REQUIRED)
    {
        return Err(RdpError::NativeMode("Remote Credential Guard".into()));
    }
    if matches!(request.nego_data, Some(NegoRequestData::RoutingToken(_))) {
        return Err(RdpError::NativeMode(
            "jeton de routage (redirection)".into(),
        ));
    }
    if !request.protocol.contains(SecurityProtocol::SSL) {
        return Err(RdpError::NativeRefused(format!(
            "TLS seule attendue sur un canal de la passerelle, le client propose 0x{:x}",
            request.protocol.bits()
        )));
    }
    Ok(Requested {
        protocols: request.protocol,
    })
}

/// X.224 and TLS of the inner connection.
async fn inner_tls(
    transport: &mut Transport,
    acceptor: &mut Acceptor,
    settings: &ListenerSettings,
) -> Result<(), RdpError> {
    let mut buf = WriteBuf::new();
    let request = read_pdu(transport, MAX_PDU, |b| {
        X224_HINT
            .find_size(b)
            .map(|found| found.map(|(_, size)| size))
            .map_err(|e| RdpError::Protocol(format!("X.224 du client : {e}")))
    })
    .await?;
    let checked = check_inner_request(&request);
    acceptor
        .step(&request, None, &mut buf)
        .map_err(|e| step_error(&e))?;
    buf.clear();
    let confirm = acceptor.step_no_input(&mut buf);
    checked?;
    confirm.map_err(|e| step_error(&e))?;
    match decode::<X224<ConnectionConfirm>>(buf.filled()) {
        Ok(X224(ConnectionConfirm::Response { protocol, .. }))
            if protocol == SecurityProtocol::SSL => {}
        _ => return Err(RdpError::NativeRefused("TLS seule non négociée".into())),
    }
    transport.write_all(buf.filled()).await?;
    if acceptor.reached_security_upgrade().is_none() {
        return Err(RdpError::NativeRefused("TLS seule non négociée".into()));
    }
    transport.accept_tls(settings.tls.clone()).await?;
    acceptor.mark_security_upgrade_as_done();
    if acceptor.should_perform_credssp() {
        return Err(RdpError::NativeRefused(
            "CredSSP sur un canal de la passerelle".into(),
        ));
    }
    Ok(())
}

/// Accepts the inner connection of an authenticated RD Gateway channel
/// (ADR-0028 section 2), in memory: X.224 with TLS alone, TLS on the
/// listener profile, then the connection sequence. The grant was verified
/// by the tunnel: `login` and `verified` are those of the tunnel, `rights`
/// choose the static channels as on the direct door. Never reachable from
/// the listener of the direct door.
///
/// # Errors
///
/// `RDP-E027` (no TLS), `RDP-E031`, `RDP-E034` (delay of the TLS),
/// `RDP-E004` (TLS), `RDP-E012` (sequence), `RDP-E002` (the client left).
pub async fn accept_inner<V: Send>(
    mut transport: Transport,
    settings: &ListenerSettings,
    login: DirectLogin,
    verified: V,
    rights: Rights,
) -> Result<Accepted<V>, RdpError> {
    let peer = transport
        .peer_addr()
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let mut acceptor = inner_acceptor();
    tokio::time::timeout(
        settings.login_grace,
        inner_tls(&mut transport, &mut acceptor, settings),
    )
    .await
    .map_err(|_| RdpError::NativeLimited("délai de la connexion intérieure dépassé".into()))??;
    declare_granted(&mut acceptor, rights);
    let (result, client) =
        tokio::time::timeout(SEQUENCE_TIMEOUT, sequence(&mut transport, &mut acceptor))
            .await
            .map_err(|_| RdpError::Timeout)??;
    check_result(&result)?;
    log_refused_channels(&client, &result, peer);
    let tls_version = transport.tls_version().unwrap_or_default();
    Ok(Accepted {
        transport,
        result,
        login,
        verified,
        protocol: SecurityProtocol::SSL,
        tls_version,
        client,
        peer,
        credssp_rounds: 0,
    })
}

/// The acceptor of an inner connection: TLS alone.
fn inner_acceptor() -> Acceptor {
    let mut acceptor = Acceptor::new(SecurityProtocol::SSL, DEFAULT_DESKTOP, capabilities(), None);
    acceptor.set_honor_client_desktop_size(Some(MAX_DESKTOP));
    if let Ok(drdynvc) = Declared::new(DRDYNVC) {
        acceptor.attach_dynamic_static_channel(drdynvc);
    }
    acceptor
}

/// A fresh acceptor of the native server: NLA only, the client desktop
/// size honoured, `drdynvc` declared; multitransport never offered.
#[doc(hidden)]
pub fn fuzz_acceptor() -> Acceptor {
    let mut acceptor = Acceptor::new(
        SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX,
        DEFAULT_DESKTOP,
        capabilities(),
        None,
    );
    acceptor.set_honor_client_desktop_size(Some(MAX_DESKTOP));
    if let Ok(drdynvc) = Declared::new(DRDYNVC) {
        acceptor.attach_dynamic_static_channel(drdynvc);
    }
    acceptor
}

/// The sequence after NLA on arbitrary input (fuzz target `rdp_server_mcs`).
#[doc(hidden)]
pub fn fuzz_sequence(data: &[u8]) {
    // X.224 Connection Request offering HYBRID_EX.
    const REQUEST: [u8; 19] = [3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 8, 0, 0, 0];
    let mut acceptor = fuzz_acceptor();
    let mut buf = WriteBuf::new();
    if acceptor.step(&REQUEST, None, &mut buf).is_err()
        || acceptor.step_no_input(&mut buf).is_err()
        || acceptor.reached_security_upgrade().is_none()
    {
        return;
    }
    acceptor.mark_security_upgrade_as_done();
    if !acceptor.should_perform_credssp() {
        return;
    }
    acceptor.mark_credssp_as_done();
    let mut rest = data;
    for _ in 0..MAX_STEPS {
        if acceptor.get_result().is_some() {
            return;
        }
        buf.clear();
        let stepped = match acceptor.next_pdu_hint() {
            Some(hint) => {
                let Ok(Some((_, size))) = hint.find_size(rest) else {
                    return;
                };
                let Some(pdu) = rest.get(..size).filter(|p| !p.is_empty()) else {
                    return;
                };
                rest = &rest[size..];
                let _ = client_settings(pdu);
                acceptor.step(pdu, None, &mut buf)
            }
            None => acceptor.step_no_input(&mut buf),
        };
        if stepped.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use ironrdp_core::encode_vec;
    use ironrdp_pdu::nego::Cookie;

    use super::*;

    fn request(
        flags: RequestFlags,
        protocol: SecurityProtocol,
        nego: Option<NegoRequestData>,
    ) -> Vec<u8> {
        encode_vec(&X224(ConnectionRequest {
            nego_data: nego,
            flags,
            protocol,
            correlation_info: None,
        }))
        .unwrap()
    }

    #[test]
    fn x224_requests() {
        let nla = SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX;
        let cookie = Some(NegoRequestData::Cookie(Cookie("admin#srv01".into())));
        assert!(check_connection_request(&request(RequestFlags::empty(), nla, cookie)).is_ok());
        assert!(
            check_connection_request(&request(
                RequestFlags::empty(),
                SecurityProtocol::HYBRID,
                None
            ))
            .is_ok()
        );
        for protocol in [SecurityProtocol::SSL, SecurityProtocol::empty()] {
            let e = check_connection_request(&request(RequestFlags::empty(), protocol, None))
                .unwrap_err();
            assert_eq!(e.code(), "RDP-E027");
        }
        for flags in [
            RequestFlags::RESTRICTED_ADMIN_MODE_REQUIRED,
            RequestFlags::REDIRECTED_AUTHENTICATION_MODE_REQUIRED,
        ] {
            let e = check_connection_request(&request(flags, nla, None)).unwrap_err();
            assert_eq!(e.code(), "RDP-E031");
        }
        let token = Some(NegoRequestData::routing_token("tsv://x".into()));
        assert_eq!(
            check_connection_request(&request(RequestFlags::empty(), nla, token))
                .unwrap_err()
                .code(),
            "RDP-E031"
        );
        assert_eq!(
            check_connection_request(b"\x03\x00\x00\x04")
                .unwrap_err()
                .code(),
            "RDP-E012"
        );
    }

    #[test]
    fn inner_x224_requests() {
        let ssl = SecurityProtocol::SSL;
        assert!(check_inner_request(&request(RequestFlags::empty(), ssl, None)).is_ok());
        assert!(
            check_inner_request(&request(
                RequestFlags::empty(),
                ssl | SecurityProtocol::HYBRID,
                None
            ))
            .is_ok()
        );
        for protocol in [SecurityProtocol::empty(), SecurityProtocol::HYBRID] {
            let e =
                check_inner_request(&request(RequestFlags::empty(), protocol, None)).unwrap_err();
            assert_eq!(e.code(), "RDP-E027");
        }
        for flags in [
            RequestFlags::RESTRICTED_ADMIN_MODE_REQUIRED,
            RequestFlags::REDIRECTED_AUTHENTICATION_MODE_REQUIRED,
        ] {
            let e = check_inner_request(&request(flags, ssl, None)).unwrap_err();
            assert_eq!(e.code(), "RDP-E031");
        }
        let token = Some(NegoRequestData::routing_token("tsv://x".into()));
        assert_eq!(
            check_inner_request(&request(RequestFlags::empty(), ssl, token))
                .unwrap_err()
                .code(),
            "RDP-E031"
        );
    }

    #[test]
    fn client_settings_of_garbage() {
        assert!(client_settings(&[]).is_none());
        assert!(client_settings(&[3, 0, 0, 7, 2, 0xf0, 0x80]).is_none());
    }
}
