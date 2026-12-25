//! A small RDP target for the tests (ADR-0019 section 7), built on
//! `ironrdp-acceptor` of the same generation as the connector: X.224, TLS
//! (test certificate of `ostena-crypto`), CredSSP server by `sspi` (NTLM),
//! MCS, licences, capabilities, finalization, then a scripted session.
//!
//! It runs on a thread with blocking I/O, independent of the client
//! runtime, and can misbehave on demand ([`Misbehave`]). What it saw is
//! returned in a [`Seen`].

#![allow(
    dead_code,
    unreachable_pub,
    reason = "each test uses a part of the support"
)]
#![allow(clippy::unwrap_used, reason = "test helpers outside #[test] functions")]

pub mod licensing;

use std::borrow::Cow;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use ironrdp_acceptor::{Acceptor, DesktopSize};
use ironrdp_connector::Sequence as _;
use ironrdp_connector::sspi::credssp::EarlyUserAuthResult;
use ironrdp_connector::sspi::credssp::{
    CredSspServer, CredentialsProxy, ServerMode, ServerState, TsRequest,
};
use ironrdp_connector::sspi::generator::GeneratorState;
use ironrdp_connector::sspi::ntlm::NtlmConfig;
use ironrdp_connector::sspi::{AuthIdentity, NegotiateConfig, Username};
use ironrdp_core::{WriteBuf, decode, encode_vec};
use ironrdp_pdu::gcc::ClientEarlyCapabilityFlags;
use ironrdp_pdu::mcs::{ConnectInitial, McsMessage, SendDataIndication};
use ironrdp_pdu::nego::{
    ConnectionConfirm, ConnectionRequest, RequestFlags, ResponseFlags, SecurityProtocol,
};
use ironrdp_pdu::rdp::autodetect::{
    AutoDetectReqPdu, AutoDetectRequest, AutoDetectResponse, AutoDetectRspPdu, BW_START_LOSSY_UDP,
    BW_START_RELIABLE_UDP, BW_STOP_RELIABLE_UDP, RTT_REQUEST_CONTINUOUS,
};
use ironrdp_pdu::rdp::capability_sets::{
    Bitmap, BitmapDrawingFlags, CapabilitySet, General, GeneralExtraFlags, Input, InputFlags,
    MultifragmentUpdate, Order, OrderFlags, OrderSupportExFlags, Pointer, Rail, RailSupportLevel,
    VirtualChannel, VirtualChannelFlags, WindowList, WindowSupportLevel,
};
use ironrdp_pdu::rdp::headers::{
    CompressionFlags, ShareControlHeader, ShareControlPdu, ShareDataHeader, ShareDataPdu,
    StreamPriority,
};
use ironrdp_pdu::rdp::server_error_info::{
    ErrorInfo, ProtocolIndependentCode, ServerSetErrorInfoPdu,
};
use ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu;
use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
use ironrdp_pdu::x224::{X224, X224Data};
use ostena_crypto::tls::ServerConnection;
use ostena_crypto::tls::target::testing::{
    KeyKind, TargetIdentity, Versions, self_signed, server_config,
};
use ostena_rdp::channels::{DRDYNVC, Declared};
use ostena_rdp::credssp::ts_request_size;

/// The account the target accepts.
pub const USER: &str = "admin";
/// Its password.
pub const PASSWORD: &str = "correct horse battery staple";

/// How the target misbehaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Misbehave {
    /// A conforming target.
    None,
    /// Offers TLS only, no NLA.
    NoNla,
    /// Refuses the user after CredSSP (early user authorization).
    AccessDenied,
    /// Announces CredSSP version `n` in its answers.
    CredSspVersion(u8),
    /// Answers the licensing with `ERR_INVALID_CLIENT`.
    LicenseError,
}

/// What the scripted session does once connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Script {
    /// Error information `LogoffByUser`, then disconnection.
    Logoff,
    /// Auto-Detect requests (round trip, bandwidth, unknown), then logoff.
    AutoDetect,
    /// Error information with a failure code, then disconnection.
    ServerError,
    /// Error information with a failure code and the TLS close
    /// notification in one write, without disconnection PDU.
    ServerErrorThenClose,
    /// Waits for the client to disconnect.
    WaitClient,
    /// Logon notification for session [`LOGON_SESSION`] (Save Session
    /// Info PDU), then waits for the client to disconnect.
    LogonThenWait,
    /// Opens the graphics pipeline on `drdynvc`, sends [`GRAPHICS_FRAMES`]
    /// `AVC420` frames, each after the acknowledgement of the previous
    /// one, counts the inputs, then logs off.
    Graphics,
    /// Opens the graphics pipeline as [`Self::Graphics`], then answers each
    /// key pressed with one frame, until the client leaves: a character
    /// typed (two macroblocks), or a whole row of macroblocks (about 31 KB)
    /// for the scan code [`ROW_KEY`]. For the latency bench: nothing of the
    /// session is kept in [`Seen`].
    Echo,
    /// Offers `drdynvc` and `cliprdr`; on `cliprdr`, Monitor Ready, then
    /// copies [`TARGET_TEXT`] (text and an image), serves it when asked,
    /// pastes what the client offers ([`Options::clipboard_paste`]), and
    /// logs off at the first fast-path input.
    Clipboard,
    /// Offers `drdynvc` and `rdpdr`; on `rdpdr`, the initialization of
    /// [MS-RDPEFS], then on the first drive announced: opens
    /// [`DRIVE_FILE`], reads it, tries to write it, queries it, closes it,
    /// and logs off.
    Drives,
    /// A session host that publishes applications: offers `drdynvc` and
    /// `rail`, opens the program asked for unless it is [`UNPUBLISHED`],
    /// describes its window, minimises it once maximised, then logs off
    /// once restored.
    RemoteApp,
}

/// The I/O channel of `ironrdp-acceptor`.
const IO_CHANNEL: u16 = 1003;

/// The file the drive script opens on the drive of the client.
pub const DRIVE_FILE: &str = "\\report.txt";

/// The program that [`Script::RemoteApp`] does not publish.
pub const UNPUBLISHED: &str = "||cmd";

/// The text the clipboard script copies on the target.
pub const TARGET_TEXT: &str = "Get-Service | Where Status -eq 'Running' ✓";

/// Frames the graphics script sends.
pub const GRAPHICS_FRAMES: u32 = 3;

/// The scan code that [`Script::Echo`] answers with a row of macroblocks.
pub const ROW_KEY: u8 = 0x30;

/// The desktop of [`Script::Echo`].
pub const ECHO_DESKTOP: (u16, u16) = (1280, 720);

/// The identifier of the graphics dynamic channel of the target.
pub const GFX_CHANNEL: u32 = 5;

/// The session the target names in its logon notification.
pub const LOGON_SESSION: u32 = 7;

/// Options of the target.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Misbehaviour.
    pub misbehave: Misbehave,
    /// Session script.
    pub script: Script,
    /// A machine joined to Entra ID: RDS AAD Auth only, answering every
    /// assertion with this code ([MS-RDPBCGR] 2.2.18.3).
    pub entra: Option<u32>,
    /// Announce `RESTRICTED_ADMIN_MODE_SUPPORTED`.
    pub restricted_admin: bool,
    /// The clipboard script waits for a text of the client to paste before
    /// it logs off.
    pub clipboard_paste: bool,
    /// The echo script draws the whole desktop before the first key, as a
    /// real target does: a decoder shows nothing before a key picture.
    pub first_picture: bool,
    /// Instead of the activation, redirect the client (ADR-0042) with
    /// these PDUs, then wait for it to leave.
    pub redirect: &'static [ServerRedirectionPdu],
    /// Asks for a licence ([MS-RDPELE]) instead of taking any client.
    pub licensing: Option<licensing::LicenseServer>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            misbehave: Misbehave::None,
            script: Script::Logoff,
            entra: None,
            restricted_admin: false,
            clipboard_paste: false,
            first_picture: false,
            redirect: &[],
            licensing: None,
        }
    }
}

/// What the target saw.
#[derive(Debug, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "observations of a test target"
)]
pub struct Seen {
    /// The X.224 Connection Request, raw.
    pub connection_request: Vec<u8>,
    /// The protocols requested.
    pub requested_protocols: u32,
    /// The early capability flags of the Connect Initial.
    pub early_capabilities: Option<ClientEarlyCapabilityFlags>,
    /// The client name in the Connect Initial.
    pub client_name: String,
    /// The keyboard layout in the Connect Initial.
    pub keyboard_layout: u32,
    /// The assertion received, compact.
    pub assertion: Option<String>,
    /// CredSSP finished.
    pub credssp_done: bool,
    /// Bytes received after TLS, before the end of CredSSP.
    pub credssp_bytes: usize,
    /// Reached the end of the sequence.
    pub accepted: bool,
    /// Auto-Detect responses received.
    pub autodetect_responses: Vec<AutoDetectResponse>,
    /// The Client Cluster Data: flags and session asked for.
    pub cluster: Option<(u32, u32)>,
    /// The licence presented or asked for.
    pub license: Option<licensing::LicenseAsked>,
    /// The client closed the connection after a redirection, saying nothing
    /// more.
    pub left_after_redirection: bool,
    /// Why the target stopped, if early.
    pub error: Option<String>,
    /// Every PDU the target wrote, in clear (seeds of the fuzz corpora).
    pub sent: Vec<Vec<u8>>,
    /// Index in `sent` of the first PDU of the session (after activation).
    pub session_start: Option<usize>,
    /// Every PDU the target read from the client, in clear (seeds of the
    /// corpora of the native server, ADR-0028).
    pub received_pdus: Vec<Vec<u8>>,
    /// The capability sets the client advertised on the graphics channel.
    pub graphics_advertised: Vec<u32>,
    /// Frame acknowledgements received, by frame.
    pub frame_acks: Vec<u32>,
    /// Fast-path input frames received.
    pub fast_path_inputs: Vec<Vec<u8>>,
    /// The client joined `cliprdr`.
    pub cliprdr_joined: bool,
    /// The general capability flags of the client on `cliprdr`.
    pub clipboard_caps: Option<u32>,
    /// The formats of each Format List of the client.
    pub clipboard_offers: Vec<Vec<u32>>,
    /// The formats the client requested from the target.
    pub clipboard_requests: Vec<u32>,
    /// The text the target pasted from the client.
    pub clipboard_pasted: Option<String>,
    /// The client joined `rdpdr`.
    pub rdpdr_joined: bool,
    /// The devices the client announced on `rdpdr`, by type and identifier.
    pub drive_devices: Vec<(u32, u32)>,
    /// The responses of the client on `rdpdr`, whole, by completion
    /// identifier.
    pub drive_responses: Vec<(u32, Vec<u8>)>,
    /// The messages of the client on `rail`.
    pub rail: Vec<Vec<u8>>,
}

/// A running target.
pub struct Target {
    /// Its address.
    pub addr: SocketAddr,
    /// Its identity (certificate and key).
    pub identity: Arc<TargetIdentity>,
    handle: JoinHandle<Seen>,
}

impl Target {
    /// Starts a target with a fresh self-signed RSA 2048 certificate.
    pub fn start(options: Options) -> Self {
        let identity = Arc::new(self_signed(KeyKind::Rsa2048, "target.example.test").unwrap());
        Self::start_with(options, identity)
    }

    /// Starts a target presenting `identity`.
    pub fn start_with(options: Options, identity: Arc<TargetIdentity>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let id = identity.clone();
        let handle = std::thread::spawn(move || {
            let mut seen = Seen::default();
            let Ok((tcp, _)) = listener.accept() else {
                seen.error = Some("accept".into());
                return seen;
            };
            tcp.set_read_timeout(Some(Duration::from_secs(20))).ok();
            serve_connection(tcp, options, &id, seen)
        });
        Self {
            addr,
            identity,
            handle,
        }
    }

    /// Its certificate fingerprint.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.identity.fingerprint()
    }

    /// Waits for the target to stop.
    pub fn join(self) -> Seen {
        self.handle.join().unwrap()
    }
}

/// Plays the whole script on one connection.
pub fn serve_connection(
    tcp: TcpStream,
    options: Options,
    identity: &TargetIdentity,
    mut seen: Seen,
) -> Seen {
    tcp.set_nodelay(true).ok();
    let mut stream = Stream {
        tcp,
        tls: None,
        pending: Vec::new(),
        received: 0,
        sent: Vec::new(),
        received_pdus: Vec::new(),
        keep: true,
    };
    if let Err(e) = serve(&mut stream, options, identity, &mut seen) {
        seen.error = Some(e);
    }
    seen.sent = stream.sent;
    seen.received_pdus = stream.received_pdus;
    seen
}

/// Blocking byte stream, TCP then TLS.
struct Stream {
    tcp: TcpStream,
    tls: Option<ServerConnection>,
    pending: Vec<u8>,
    received: usize,
    sent: Vec<Vec<u8>>,
    received_pdus: Vec<Vec<u8>>,
    /// Whether `sent` and `received_pdus` grow.
    keep: bool,
}

impl Stream {
    fn fill(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 16 * 1024];
        match &mut self.tls {
            None => {
                let n = self.tcp.read(&mut buf)?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                self.received += n;
                self.pending.extend_from_slice(&buf[..n]);
            }
            Some(tls) => loop {
                match tls.reader().read(&mut buf) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => {
                        self.received += n;
                        self.pending.extend_from_slice(&buf[..n]);
                        return Ok(());
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                let (rd, _) = tls.complete_io(&mut self.tcp)?;
                if rd == 0 && !tls.wants_read() {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            },
        }
        Ok(())
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.keep {
            self.sent.push(data.to_vec());
        }
        match &mut self.tls {
            None => self.tcp.write_all(data),
            Some(tls) => {
                tls.writer().write_all(data)?;
                while tls.wants_write() {
                    tls.write_tls(&mut self.tcp)?;
                }
                Ok(())
            }
        }
    }

    /// Writes `data` and the TLS close notification in one TCP write.
    fn write_and_close(&mut self, data: &[u8]) -> io::Result<()> {
        self.sent.push(data.to_vec());
        let Some(tls) = &mut self.tls else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        tls.writer().write_all(data)?;
        tls.send_close_notify();
        let mut out = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut out)?;
        }
        self.tcp.write_all(&out)?;
        self.tcp.shutdown(std::net::Shutdown::Write)
    }

    /// Reads one PDU whose size `size` tells.
    fn read(&mut self, size: impl Fn(&[u8]) -> Option<usize>) -> io::Result<Vec<u8>> {
        loop {
            if let Some(n) = size(&self.pending)
                && self.pending.len() >= n
            {
                let pdu: Vec<u8> = self.pending.drain(..n).collect();
                if self.keep {
                    self.received_pdus.push(pdu.clone());
                }
                return Ok(pdu);
            }
            self.fill()?;
        }
    }

    fn read_hinted(&mut self, hint: &dyn ironrdp_pdu::PduHint) -> io::Result<Vec<u8>> {
        loop {
            match hint.find_size(&self.pending).map_err(io::Error::other)? {
                Some((matched, n)) if self.pending.len() >= n => {
                    let pdu: Vec<u8> = self.pending.drain(..n).collect();
                    if matched {
                        self.received_pdus.push(pdu.clone());
                        return Ok(pdu);
                    }
                }
                _ => self.fill()?,
            }
        }
    }

    fn read_frame(&mut self) -> io::Result<Vec<u8>> {
        self.read(|b| ironrdp_pdu::find_size(b).ok().flatten().map(|i| i.length))
    }
}

fn capabilities(size: DesktopSize, remote_app: bool) -> Vec<CapabilitySet> {
    let mut sets = vec![
        CapabilitySet::General(General {
            extra_flags: GeneralExtraFlags::FASTPATH_OUTPUT_SUPPORTED,
            ..General::default()
        }),
        CapabilitySet::Bitmap(Bitmap {
            pref_bits_per_pix: 32,
            desktop_width: size.width,
            desktop_height: size.height,
            desktop_resize_flag: true,
            drawing_flags: BitmapDrawingFlags::empty(),
        }),
        CapabilitySet::Order(Order::new(
            OrderFlags::empty(),
            OrderSupportExFlags::empty(),
            2048,
            224,
        )),
        CapabilitySet::Pointer(Pointer {
            color_pointer_cache_size: 2048,
            pointer_cache_size: 2048,
        }),
        CapabilitySet::Input(Input {
            input_flags: InputFlags::SCANCODES | InputFlags::FASTPATH_INPUT | InputFlags::UNICODE,
            keyboard_layout: 0,
            keyboard_type: None,
            keyboard_subtype: 0,
            keyboard_function_key: 12,
            keyboard_ime_filename: String::new(),
        }),
        CapabilitySet::VirtualChannel(VirtualChannel {
            flags: VirtualChannelFlags::NO_COMPRESSION,
            chunk_size: None,
        }),
        CapabilitySet::MultiFragmentUpdate(MultifragmentUpdate {
            max_request_size: 8 * 1024 * 1024,
        }),
    ];
    if remote_app {
        sets.push(CapabilitySet::Rail(Rail {
            support_level: RailSupportLevel::SUPPORTED,
        }));
        sets.push(CapabilitySet::WindowList(WindowList {
            support_level: WindowSupportLevel::SupportedEx,
            num_icon_caches: 3,
            num_icon_cache_entries: 12,
        }));
    }
    sets
}

/// The single account of the target.
struct Accounts;

impl CredentialsProxy for Accounts {
    type AuthenticationData = AuthIdentity;

    fn auth_data_by_user(&mut self, username: &Username) -> io::Result<AuthIdentity> {
        if username.account_name() != USER {
            return Err(io::Error::other("unknown user"));
        }
        Ok(AuthIdentity {
            username: username.clone(),
            password: PASSWORD.to_owned().into(),
        })
    }

    fn auth_data(&mut self) -> io::Result<Vec<AuthIdentity>> {
        Ok(vec![AuthIdentity {
            username: Username::new(USER, None).map_err(io::Error::other)?,
            password: PASSWORD.to_owned().into(),
        }])
    }
}

fn err(context: &str, e: impl std::fmt::Display) -> String {
    format!("{context}: {e}")
}

/// Rewrites the server answers of CredSSP to announce `version`.
fn patch_version(bytes: &mut [u8], version: u8) {
    if let Some(i) = bytes.windows(4).position(|w| w == [0xa0, 0x03, 0x02, 0x01]) {
        bytes[i + 4] = version;
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "one scripted target, read top to bottom"
)]
fn serve(
    stream: &mut Stream,
    options: Options,
    identity: &TargetIdentity,
    seen: &mut Seen,
) -> Result<(), String> {
    let size = DesktopSize {
        width: 1280,
        height: 720,
    };
    let security = if options.misbehave == Misbehave::NoNla || options.entra.is_some() {
        SecurityProtocol::SSL
    } else {
        SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX
    };
    let remote_app = options.script == Script::RemoteApp;
    let mut acceptor = Acceptor::new(security, size, capabilities(size, remote_app), None);
    if matches!(
        options.script,
        Script::Graphics | Script::Echo | Script::Clipboard | Script::Drives | Script::RemoteApp
    ) {
        assert!(acceptor.attach_dynamic_static_channel(Declared::new(DRDYNVC).unwrap()));
    }
    if options.script == Script::Clipboard {
        assert!(
            acceptor.attach_dynamic_static_channel(
                Declared::new(ostena_rdp::cliprdr::CHANNEL).unwrap()
            )
        );
    }
    if options.script == Script::Drives {
        assert!(
            acceptor
                .attach_dynamic_static_channel(Declared::new(ostena_rdp::rdpdr::CHANNEL).unwrap())
        );
        assert!(
            acceptor.attach_dynamic_static_channel(
                Declared::new(ostena_rdp::channels::RDPSND).unwrap()
            )
        );
    }
    if remote_app {
        assert!(acceptor.attach_dynamic_static_channel(
            Declared::new(ostena_rdp::remote_app::CHANNEL).unwrap()
        ));
    }
    let mut buf = WriteBuf::new();

    // X.224.
    let request = stream
        .read_hinted(&ironrdp_pdu::X224_HINT)
        .map_err(|e| err("X.224", e))?;
    seen.connection_request.clone_from(&request);
    if let Ok(X224(r)) = decode::<X224<ConnectionRequest>>(&request) {
        seen.requested_protocols = r.protocol.bits();
    }
    // The acceptor does not know RDS AAD Auth: for it, TLS alone.
    let request = if options.entra.is_some() {
        if seen.requested_protocols != SecurityProtocol::RDSAAD.bits() {
            return Err("Entra ID non demandé".into());
        }
        encode_vec(&X224(ConnectionRequest {
            nego_data: None,
            flags: RequestFlags::empty(),
            protocol: SecurityProtocol::SSL,
            correlation_info: None,
        }))
        .unwrap()
    } else {
        request
    };
    acceptor
        .step(&request, None, &mut buf)
        .map_err(|e| err("X.224", e))?;
    buf.clear();
    let confirm = acceptor.step_no_input(&mut buf);
    let mut out = buf.filled().to_vec();
    if options.entra.is_some() {
        out = encode_vec(&X224(ConnectionConfirm::Response {
            flags: ResponseFlags::empty(),
            protocol: SecurityProtocol::RDSAAD,
        }))
        .unwrap();
    }
    if options.restricted_admin
        && let Ok(X224(ConnectionConfirm::Response { flags, protocol })) =
            decode::<X224<ConnectionConfirm>>(&out)
    {
        out = encode_vec(&X224(ConnectionConfirm::Response {
            flags: flags | ResponseFlags::RESTRICTED_ADMIN_MODE_SUPPORTED,
            protocol,
        }))
        .unwrap();
    }
    stream.write_all(&out).map_err(|e| err("X.224", e))?;
    let protocol = confirm.map_err(|e| err("confirmation", e)).and_then(|_| {
        acceptor
            .reached_security_upgrade()
            .ok_or_else(|| "pas de TLS".to_owned())
    })?;

    // TLS.
    let config = server_config(identity, Versions::Both).map_err(|e| err("TLS", e))?;
    let mut tls = ServerConnection::new(config).map_err(|e| err("TLS", e))?;
    while tls.is_handshaking() {
        tls.complete_io(&mut stream.tcp)
            .map_err(|e| err("TLS", e))?;
    }
    stream.tls = Some(tls);
    acceptor.mark_security_upgrade_as_done();
    let start = stream.received;

    if let Some(code) = options.entra {
        return match entra(stream, code, seen)? {
            0 => sequence(stream, options, seen, acceptor),
            _ => Err("Entra ID refusé (scénario)".into()),
        };
    }

    // CredSSP, NTLM.
    let public_key = ostena_crypto::tls::target::subject_public_key(identity.certificate.as_ref())
        .unwrap()
        .to_vec();
    let mut server = CredSspServer::new(
        public_key,
        Accounts,
        ServerMode::Negotiate(NegotiateConfig {
            protocol_config: Box::new(NtlmConfig::new("TARGET".to_owned())),
            package_list: Some("!kerberos,ntlm".to_owned()),
            client_computer_name: "TARGET".to_owned(),
        }),
    )
    .map_err(|e| err("CredSSP", e))?;
    let mut failed = None;
    loop {
        let pdu = stream
            .read(|b| ts_request_size(b).ok().flatten())
            .map_err(|e| err("TSRequest", e))?;
        let request = TsRequest::from_buffer(&pdu).map_err(|e| err("TSRequest", e))?;
        let result = match server.process(request).start() {
            GeneratorState::Completed(r) => r,
            GeneratorState::Suspended(_) => {
                return Err("CredSSP serveur : requête réseau inattendue".into());
            }
        };
        let (answer, done) = match result {
            Ok(ServerState::ReplyNeeded(ts)) => (Some(ts), false),
            Ok(ServerState::Finished(_)) => (None, true),
            Err(e) => {
                failed = Some(format!("CredSSP: {:?}", e.error));
                (e.ts_request.map(|t| *t), true)
            }
        };
        if let Some(ts) = answer {
            let mut bytes = Vec::new();
            ts.encode_ts_request(&mut bytes)
                .map_err(|e| err("TSRequest", e))?;
            if let Misbehave::CredSspVersion(v) = options.misbehave {
                patch_version(&mut bytes, v);
            }
            stream.write_all(&bytes).map_err(|e| err("CredSSP", e))?;
        }
        if done {
            break;
        }
    }
    seen.credssp_bytes = stream.received - start;
    if protocol.contains(SecurityProtocol::HYBRID_EX) {
        let result = if failed.is_some() || options.misbehave == Misbehave::AccessDenied {
            EarlyUserAuthResult::AccessDenied
        } else {
            EarlyUserAuthResult::Success
        };
        buf.clear();
        result.to_buffer(&mut buf).unwrap();
        stream
            .write_all(&buf.filled()[..4])
            .map_err(|e| err("EUAR", e))?;
    }
    if let Some(e) = failed {
        return Err(e);
    }
    if options.misbehave == Misbehave::AccessDenied {
        return Err("accès refusé (scénario)".into());
    }
    seen.credssp_done = true;
    acceptor.mark_credssp_as_done();
    sequence(stream, options, seen, acceptor)
}

/// The messages of RDS AAD Auth, with their final zero as Windows sends them.
fn entra(stream: &mut Stream, code: u32, seen: &mut Seen) -> Result<u32, String> {
    stream
        .write_all(b"{\"ts_nonce\":\"server-nonce\"}\0")
        .map_err(|e| err("nonce", e))?;
    let request = stream
        .read(|b| b.iter().position(|c| *c == 0).map(|i| i + 1))
        .map_err(|e| err("assertion", e))?;
    let request: serde_json::Value =
        serde_json::from_slice(&request[..request.len() - 1]).map_err(|e| err("assertion", e))?;
    seen.assertion = request["rdp_assertion"].as_str().map(str::to_owned);
    stream
        .write_all(format!("{{\"authentication_result\":\"{code}\"}}\0").as_bytes())
        .map_err(|e| err("résultat", e))?;
    Ok(code)
}

/// After the authentication: the sequence, then the script.
#[expect(clippy::too_many_lines, reason = "one step after the other")]
fn sequence(
    stream: &mut Stream,
    options: Options,
    seen: &mut Seen,
    mut acceptor: Acceptor,
) -> Result<(), String> {
    let mut buf = WriteBuf::new();
    // MCS, licences, capabilities, finalization.
    let result = loop {
        if let Some(result) = acceptor.get_result() {
            break result;
        }
        buf.clear();
        if !options.redirect.is_empty() && acceptor.state().name() == "CapabilitiesSendServer" {
            for pdu in options.redirect {
                let pdu = X224(McsMessage::SendDataIndication(SendDataIndication {
                    initiator_id: 1002,
                    channel_id: IO_CHANNEL,
                    user_data: Cow::Owned(ostena_rdp::testing::redirect::enhanced(pdu)),
                }));
                stream
                    .write_all(&encode_vec(&pdu).unwrap())
                    .map_err(|e| err("redirection", e))?;
            }
            if options.redirect.iter().any(|p| !p.is_informational()) {
                // Nothing more is said on this connection.
                seen.left_after_redirection = stream.read_frame().is_err();
                return Ok(());
            }
        }
        let licensing = acceptor.state().name() == "LicensingExchange";
        let licensed = match options.licensing {
            Some(server) if licensing => licensing::serve(stream, server, &mut seen.license)?,
            _ => false,
        };
        let written = match acceptor.next_pdu_hint() {
            Some(hint) => {
                let pdu = stream.read_hinted(hint).map_err(|e| err("séquence", e))?;
                if seen.early_capabilities.is_none()
                    && let Ok(X224(data)) = decode::<X224<X224Data<'_>>>(&pdu)
                    && let Ok(initial) = decode::<ConnectInitial>(data.data.as_ref())
                {
                    let blocks = initial.conference_create_request.gcc_blocks();
                    seen.early_capabilities = blocks.core.optional_data.early_capability_flags;
                    seen.client_name.clone_from(&blocks.core.client_name);
                    seen.cluster = blocks
                        .cluster
                        .as_ref()
                        .map(|c| (c.flags.bits(), c.redirected_session_id));
                    seen.keyboard_layout = blocks.core.keyboard_layout;
                }
                acceptor.step(&pdu, None, &mut buf)
            }
            None => acceptor.step_no_input(&mut buf),
        }
        .map_err(|e| err("séquence", e))?;
        if let Some(n) = written.size()
            && !licensed
        {
            let mut out = buf.filled()[..n].to_vec();
            if licensing && options.misbehave == Misbehave::LicenseError {
                // ERR_INVALID_CLIENT, ST_TOTAL_ABORT: the last fields of
                // the error message (code, transition, empty blob).
                let len = out.len();
                out[len - 12..len - 8].copy_from_slice(&8u32.to_le_bytes());
                out[len - 8..len - 4].copy_from_slice(&1u32.to_le_bytes());
                stream.write_all(&out).map_err(|e| err("licence", e))?;
                // The client stops here.
                let _ = stream.read_frame();
                return Err("licence refusée (scénario)".into());
            }
            stream.write_all(&out).map_err(|e| err("séquence", e))?;
        }
    };
    seen.accepted = true;
    seen.session_start = Some(stream.sent.len());
    let user = result.user_channel_id;
    let io = result.io_channel_id;
    let message = result.message_channel_id;

    let send = |stream: &mut Stream, channel: u16, data: Vec<u8>| -> Result<(), String> {
        let pdu = X224(McsMessage::SendDataIndication(SendDataIndication {
            initiator_id: user,
            channel_id: channel,
            user_data: Cow::Owned(data),
        }));
        stream
            .write_all(&encode_vec(&pdu).unwrap())
            .map_err(|e| err("envoi", e))
    };
    let error_info = |code: ProtocolIndependentCode| {
        encode_vec(&ShareControlHeader {
            share_control_pdu: ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::ServerSetErrorInfo(ServerSetErrorInfoPdu(
                    ErrorInfo::ProtocolIndependentCode(code),
                )),
                stream_priority: StreamPriority::Undefined,
                compression_flags: CompressionFlags::empty(),
                compression_type: ironrdp_pdu::rdp::client_info::CompressionType::K8,
            }),
            pdu_source: user,
            share_id: 0,
        })
        .unwrap()
    };
    let ultimatum = || {
        encode_vec(&X224(McsMessage::DisconnectProviderUltimatum(
            ironrdp_pdu::mcs::DisconnectProviderUltimatum::from_reason(
                ironrdp_pdu::mcs::DisconnectReason::ProviderInitiated,
            ),
        )))
        .unwrap()
    };

    match options.script {
        Script::Graphics => {
            let drdynvc = ostena_rdp::channels::StaticChannels::from_set(&result.static_channels)
                .id_of(DRDYNVC)
                .ok_or("drdynvc non joint")?;
            graphics(stream, seen, user, drdynvc)?;
            send(
                stream,
                io,
                error_info(ProtocolIndependentCode::LogoffByUser),
            )?;
            stream.write_all(&ultimatum()).map_err(|e| err("fin", e))?;
        }
        Script::Echo => {
            let drdynvc = ostena_rdp::channels::StaticChannels::from_set(&result.static_channels)
                .id_of(DRDYNVC)
                .ok_or("drdynvc non joint")?;
            return echo(stream, seen, user, drdynvc, options.first_picture);
        }
        Script::Clipboard => {
            let cliprdr = ostena_rdp::channels::StaticChannels::from_set(&result.static_channels)
                .id_of(ostena_rdp::cliprdr::CHANNEL);
            seen.cliprdr_joined = cliprdr.is_some();
            match cliprdr {
                Some(id) => clipboard(stream, seen, user, id, options.clipboard_paste)?,
                None => wait_input(stream, seen)?,
            }
            send(
                stream,
                io,
                error_info(ProtocolIndependentCode::LogoffByUser),
            )?;
            stream.write_all(&ultimatum()).map_err(|e| err("fin", e))?;
        }
        Script::Drives => {
            let joined = ostena_rdp::channels::StaticChannels::from_set(&result.static_channels);
            let rdpdr = joined.id_of(ostena_rdp::rdpdr::CHANNEL);
            seen.rdpdr_joined = rdpdr.is_some();
            // Like Windows: silent on `rdpdr` without `rdpsnd` ([MS-RDPEFS]
            // product behaviour note 1).
            let rdpdr = rdpdr.filter(|_| joined.id_of(ostena_rdp::channels::RDPSND).is_some());
            match rdpdr {
                Some(id) => drives(stream, seen, user, id)?,
                None => wait_input(stream, seen)?,
            }
            send(
                stream,
                io,
                error_info(ProtocolIndependentCode::LogoffByUser),
            )?;
            stream.write_all(&ultimatum()).map_err(|e| err("fin", e))?;
        }
        Script::RemoteApp => {
            let rail = ostena_rdp::channels::StaticChannels::from_set(&result.static_channels)
                .id_of(ostena_rdp::remote_app::CHANNEL)
                .ok_or("rail non joint")?;
            publish(stream, seen, user, rail)?;
            send(
                stream,
                io,
                error_info(ProtocolIndependentCode::LogoffByUser),
            )?;
            stream.write_all(&ultimatum()).map_err(|e| err("fin", e))?;
        }
        Script::WaitClient => {
            while stream.read_frame().is_ok() {}
            return Ok(());
        }
        Script::LogonThenWait => {
            use ironrdp_pdu::rdp::session_info::{
                InfoData, InfoType, LogonInfo, LogonInfoVersion2, SaveSessionInfoPdu,
            };
            let logon = encode_vec(&ShareControlHeader {
                share_control_pdu: ShareControlPdu::Data(ShareDataHeader {
                    share_data_pdu: ShareDataPdu::SaveSessionInfo(SaveSessionInfoPdu {
                        info_type: InfoType::LogonLong,
                        info_data: InfoData::LogonInfoV2(LogonInfoVersion2 {
                            logon_info: LogonInfo {
                                session_id: LOGON_SESSION,
                                user_name: USER.into(),
                                domain_name: String::new(),
                            },
                        }),
                    }),
                    stream_priority: StreamPriority::Undefined,
                    compression_flags: CompressionFlags::empty(),
                    compression_type: ironrdp_pdu::rdp::client_info::CompressionType::K8,
                }),
                pdu_source: user,
                share_id: 0,
            })
            .unwrap();
            send(stream, io, logon)?;
            while stream.read_frame().is_ok() {}
            return Ok(());
        }
        Script::AutoDetect => {
            let channel = message.ok_or("pas de canal de messages")?;
            let requests = [
                AutoDetectRequest::RttRequest {
                    sequence_number: 1,
                    request_type: RTT_REQUEST_CONTINUOUS,
                },
                AutoDetectRequest::BandwidthMeasureStart {
                    sequence_number: 2,
                    request_type: BW_START_RELIABLE_UDP,
                },
                AutoDetectRequest::BandwidthMeasureStop {
                    sequence_number: 3,
                    request_type: BW_STOP_RELIABLE_UDP,
                    payload: Some(vec![0x5a; 1024]),
                },
                // Lossy UDP: not on this transport, ignored by the client.
                AutoDetectRequest::BandwidthMeasureStart {
                    sequence_number: 4,
                    request_type: BW_START_LOSSY_UDP,
                },
                AutoDetectRequest::RttRequest {
                    sequence_number: 5,
                    request_type: RTT_REQUEST_CONTINUOUS,
                },
            ];
            for request in requests {
                send(
                    stream,
                    channel,
                    encode_vec(&AutoDetectReqPdu::new(request)).unwrap(),
                )?;
            }
            // An undecodable request: ignored, never fatal.
            send(
                stream,
                channel,
                vec![0x00, 0x10, 0x00, 0x00, 0x06, 0x00, 0x09, 0x00, 0xff, 0xff],
            )?;
            while seen.autodetect_responses.len() < 3 {
                let frame = stream.read_frame().map_err(|e| err("réponses", e))?;
                let Ok(X224(McsMessage::SendDataRequest(data))) =
                    decode::<X224<McsMessage<'_>>>(&frame)
                else {
                    continue;
                };
                if data.channel_id == channel
                    && let Ok(rsp) = decode::<AutoDetectRspPdu>(data.user_data.as_ref())
                {
                    seen.autodetect_responses.push(rsp.response);
                }
            }
            send(
                stream,
                io,
                error_info(ProtocolIndependentCode::LogoffByUser),
            )?;
            stream.write_all(&ultimatum()).map_err(|e| err("fin", e))?;
        }
        Script::Logoff => {
            send(
                stream,
                io,
                error_info(ProtocolIndependentCode::LogoffByUser),
            )?;
            stream.write_all(&ultimatum()).map_err(|e| err("fin", e))?;
        }
        Script::ServerError => {
            send(stream, io, error_info(ProtocolIndependentCode::OutOfMemory))?;
            stream.write_all(&ultimatum()).map_err(|e| err("fin", e))?;
        }
        Script::ServerErrorThenClose => {
            let pdu = X224(McsMessage::SendDataIndication(SendDataIndication {
                initiator_id: user,
                channel_id: io,
                user_data: Cow::Owned(error_info(ProtocolIndependentCode::OutOfMemory)),
            }));
            stream
                .write_and_close(&encode_vec(&pdu).unwrap())
                .map_err(|e| err("fin", e))?;
        }
    }
    std::thread::sleep(Duration::from_millis(100));
    Ok(())
}

/// Sends `pdu` on `drdynvc` (`to.1`), from user `to.0`.
fn dvc_send(
    stream: &mut Stream,
    to: (u16, u16),
    pdu: &ironrdp_dvc::pdu::DrdynvcServerPdu,
) -> Result<(), String> {
    channel_send(stream, to, &encode_vec(pdu).unwrap())
}

/// Sends graphics PDUs in one message.
fn gfx_send(
    stream: &mut Stream,
    to: (u16, u16),
    pdus: &[ironrdp_egfx::pdu::GfxPdu],
) -> Result<(), String> {
    use ironrdp_dvc::pdu::{DataPdu, DrdynvcDataPdu, DrdynvcServerPdu};
    dvc_send(
        stream,
        to,
        &DrdynvcServerPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(
            GFX_CHANNEL,
            ostena_rdp::testing::egfx::wrap(pdus).0,
        ))),
    )
}

/// Reads until a graphics PDU of the client comes; counts inputs.
fn gfx_next(
    stream: &mut Stream,
    seen: &mut Seen,
    drdynvc: u16,
) -> Result<ironrdp_egfx::pdu::GfxPdu, String> {
    use ironrdp_dvc::pdu::{DrdynvcClientPdu, DrdynvcDataPdu};
    loop {
        let frame = stream.read_frame().map_err(|e| err("drdynvc", e))?;
        if is_fast_path(&frame) {
            seen.fast_path_inputs.push(frame);
            continue;
        }
        let Ok(X224(McsMessage::SendDataRequest(data))) = decode::<X224<McsMessage<'_>>>(&frame)
        else {
            continue;
        };
        if data.channel_id != drdynvc || data.user_data.len() < 8 {
            continue;
        }
        let pdu: DrdynvcClientPdu = decode(&data.user_data[8..]).map_err(|e| err("drdynvc", e))?;
        if let DrdynvcClientPdu::Data(DrdynvcDataPdu::Data(d)) = pdu {
            return decode(d.data()).map_err(|e| err("EGFX", e));
        }
    }
}

/// Opens the graphics pipeline and creates surface 1.
fn gfx_open(
    stream: &mut Stream,
    seen: &mut Seen,
    to: (u16, u16),
    (width, height): (u16, u16),
) -> Result<bool, String> {
    use ironrdp_dvc::pdu::{
        CapabilitiesRequestPdu, CapsVersion, CreateRequestPdu, DrdynvcServerPdu,
    };
    use ironrdp_egfx::pdu::{CapabilitiesV8Flags, CapabilitiesV81Flags, CapabilitySet, GfxPdu};
    use ostena_rdp::testing::egfx::{confirm, create};

    dvc_send(
        stream,
        to,
        &DrdynvcServerPdu::Capabilities(CapabilitiesRequestPdu::new(CapsVersion::V2, Some([0; 4]))),
    )?;
    dvc_send(
        stream,
        to,
        &DrdynvcServerPdu::Create(CreateRequestPdu::new(
            GFX_CHANNEL,
            ironrdp_egfx::CHANNEL_NAME.into(),
        )),
    )?;
    let GfxPdu::CapabilitiesAdvertise(advertise) = gfx_next(stream, seen, to.1)? else {
        return Err("capacités graphiques attendues".into());
    };
    seen.graphics_advertised = advertise.0.iter().map(|s| s.version.0).collect();
    let v8_1 = CapabilitySet::V8_1 {
        flags: CapabilitiesV81Flags::SMALL_CACHE | CapabilitiesV81Flags::AVC420_ENABLED,
    };
    // A client built without H.264 does not offer it.
    let avc420 = advertise.0.iter().any(|s| s.version == v8_1.version());
    let set = if avc420 {
        v8_1
    } else {
        CapabilitySet::V8 {
            flags: CapabilitiesV8Flags::SMALL_CACHE,
        }
    };
    gfx_send(stream, to, &[confirm(&set), create(1, width, height)])?;
    Ok(avc420)
}

/// The graphics script ([`Script::Graphics`]).
fn graphics(stream: &mut Stream, seen: &mut Seen, user: u16, drdynvc: u16) -> Result<(), String> {
    use ironrdp_egfx::pdu::GfxPdu;
    use ostena_rdp::testing::egfx::{avc420_wire, end, start};

    let to = (user, drdynvc);
    gfx_open(stream, seen, to, (64, 64))?;
    for frame in 1..=GRAPHICS_FRAMES {
        gfx_send(
            stream,
            to,
            &[start(frame), avc420_wire(1, 64, 64), end(frame)],
        )?;
        match gfx_next(stream, seen, drdynvc)? {
            GfxPdu::FrameAcknowledge(ack) => seen.frame_acks.push(ack.frame_id),
            other => return Err(format!("acquittement attendu : {other:?}")),
        }
    }
    Ok(())
}

/// The echo script ([`Script::Echo`]).
fn echo(
    stream: &mut Stream,
    seen: &mut Seen,
    user: u16,
    drdynvc: u16,
    first_picture: bool,
) -> Result<(), String> {
    use ironrdp_egfx::pdu::{
        Avc420Region, Codec1Type, GfxPdu, PixelFormat, WireToSurface1Pdu,
        encode_avc420_bitmap_stream,
    };
    use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags};
    use ostena_rdp::testing::egfx::{end, rect, start};

    let to = (user, drdynvc);
    let (width, height) = ECHO_DESKTOP;
    let avc420 = gfx_open(stream, seen, to, ECHO_DESKTOP)?;
    stream.keep = false;
    let mut encoder = ostena_rdp::testing::h264::Encoder::new(u32::from(width), u32::from(height));
    let row: Vec<(u32, u32)> = (0..u32::from(width) / 16).map(|x| (x, 10)).collect();
    let mut id = 0u32;
    // The rectangle that changed goes with the picture, as from Windows.
    let avc420_picture = |h264: &[u8], changed: Avc420Region| {
        GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id: 1,
            codec_id: Codec1Type::Avc420,
            pixel_format: PixelFormat::XRgb,
            destination_rectangle: rect(0, 0, width, height),
            bitmap_data: encode_avc420_bitmap_stream(&[changed], h264),
        })
    };
    if first_picture && avc420 {
        id += 1;
        let h264 = encoder.grey_idr();
        let whole = Avc420Region::full_frame(width, height, 22);
        gfx_send(
            stream,
            to,
            &[start(id), avc420_picture(&h264, whole), end(id)],
        )?;
    }
    loop {
        // The client leaves: the end of the script.
        let Ok(frame) = stream.read_frame() else {
            return Ok(());
        };
        if !is_fast_path(&frame) {
            continue;
        }
        let input: FastPathInput = decode(&frame).map_err(|e| err("entrée", e))?;
        for event in input.input_events() {
            let FastPathInputEvent::KeyboardEvent(flags, code) = event else {
                continue;
            };
            if flags.contains(KeyboardFlags::RELEASE) {
                continue;
            }
            id += 1;
            if !avc420 {
                let left = u16::try_from(id % 80).unwrap() * 16;
                let block = GfxPdu::WireToSurface1(WireToSurface1Pdu {
                    surface_id: 1,
                    codec_id: Codec1Type::Uncompressed,
                    pixel_format: PixelFormat::XRgb,
                    destination_rectangle: rect(left, 160, left + 16, 176),
                    bitmap_data: vec![0xC0; 16 * 16 * 4],
                });
                gfx_send(stream, to, &[start(id), block, end(id)])?;
                continue;
            }
            let typed = [(id % 80, 10), (id % 80, 11)];
            let blocks: &[(u32, u32)] = if *code == ROW_KEY { &row } else { &typed };
            let h264 = encoder.p_frame(
                &|x: u32, y: u32| ((x ^ y).to_le_bytes()[0] | 1, 128, 128),
                blocks,
            );
            let changed = if *code == ROW_KEY {
                Avc420Region::new(0, 160, width, 176, 22, 100)
            } else {
                let left = u16::try_from(id % 80).unwrap() * 16;
                Avc420Region::new(left, 160, left + 16, 192, 22, 100)
            };
            gfx_send(
                stream,
                to,
                &[start(id), avc420_picture(&h264, changed), end(id)],
            )?;
        }
    }
}

/// Whether `frame` is a fast-path input frame of the client.
fn is_fast_path(frame: &[u8]) -> bool {
    frame.first().is_some_and(|b| b.trailing_zeros() >= 2)
}

/// Reads until a fast-path input frame of the client.
fn wait_input(stream: &mut Stream, seen: &mut Seen) -> Result<(), String> {
    loop {
        let frame = stream.read_frame().map_err(|e| err("entrée", e))?;
        if is_fast_path(&frame) {
            seen.fast_path_inputs.push(frame);
            return Ok(());
        }
    }
}

/// Sends one clipboard PDU on channel `to.1`, from user `to.0`.
fn cliprdr_send(
    stream: &mut Stream,
    to: (u16, u16),
    pdu: &ironrdp_cliprdr::pdu::ClipboardPdu<'_>,
) -> Result<(), String> {
    let message = encode_vec(pdu).unwrap();
    let mut chunk = encode_vec(&ChannelPduHeader {
        length: u32::try_from(message.len()).unwrap(),
        flags: ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
    })
    .unwrap();
    chunk.extend_from_slice(&message);
    let frame = X224(McsMessage::SendDataIndication(SendDataIndication {
        initiator_id: to.0,
        channel_id: to.1,
        user_data: Cow::Owned(chunk),
    }));
    stream
        .write_all(&encode_vec(&frame).unwrap())
        .map_err(|e| err("cliprdr", e))
}

/// The next complete clipboard message of the client on channel `id`, or
/// a fast-path input (`None`).
fn cliprdr_next(
    stream: &mut Stream,
    seen: &mut Seen,
    id: u16,
    pending: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, String> {
    channel_next(stream, seen, id, true, pending)
}

/// The next complete message of the client on channel `id`. Like Windows,
/// the target reads nothing from a channel whose chunks do not carry
/// `CHANNEL_FLAG_SHOW_PROTOCOL` as its endpoint expects (`shown`).
fn channel_next(
    stream: &mut Stream,
    seen: &mut Seen,
    id: u16,
    shown: bool,
    pending: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>, String> {
    loop {
        let frame = stream.read_frame().map_err(|e| err("cliprdr", e))?;
        if is_fast_path(&frame) {
            seen.fast_path_inputs.push(frame);
            return Ok(None);
        }
        let Ok(X224(McsMessage::SendDataRequest(data))) = decode::<X224<McsMessage<'_>>>(&frame)
        else {
            continue;
        };
        if data.channel_id != id || data.user_data.len() < 8 {
            continue;
        }
        let header: ChannelPduHeader = decode(&data.user_data[..8]).unwrap();
        if header
            .flags
            .contains(ChannelControlFlags::FLAG_SHOW_PROTOCOL)
            != shown
        {
            continue;
        }
        pending.extend_from_slice(&data.user_data[8..]);
        if header.flags.contains(ChannelControlFlags::FLAG_LAST) {
            return Ok(Some(std::mem::take(pending)));
        }
    }
}

/// The format identifiers of a Format List.
fn cliprdr_formats(list: &ironrdp_cliprdr::pdu::FormatList<'_>) -> Vec<u32> {
    list.get_formats(true)
        .unwrap()
        .iter()
        .map(|f| f.id().value())
        .collect()
}

/// The clipboard script ([`Script::Clipboard`]) on channel `id`.
fn clipboard(
    stream: &mut Stream,
    seen: &mut Seen,
    user: u16,
    id: u16,
    paste: bool,
) -> Result<(), String> {
    use ironrdp_cliprdr::pdu::{
        Capabilities, ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags,
        ClipboardPdu, ClipboardProtocolVersion, FormatDataRequest, FormatDataResponse, FormatList,
    };

    let mut pending: Vec<u8> = Vec::new();

    cliprdr_send(
        stream,
        (user, id),
        &ClipboardPdu::Capabilities(Capabilities::new(
            ClipboardProtocolVersion::V2,
            ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
                | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED,
        )),
    )?;
    cliprdr_send(stream, (user, id), &ClipboardPdu::MonitorReady)?;
    // The capabilities and the first Format List of the client; the input
    // of the browser can come first (it does not wait for the clipboard).
    let mut input = false;
    loop {
        let Some(message) = cliprdr_next(stream, seen, id, &mut pending)? else {
            input = true;
            continue;
        };
        match decode::<ClipboardPdu<'_>>(&message).map_err(|e| err("cliprdr", e))? {
            ClipboardPdu::Capabilities(c) => seen.clipboard_caps = Some(c.flags().bits()),
            ClipboardPdu::FormatList(list) => {
                seen.clipboard_offers.push(cliprdr_formats(&list));
                break;
            }
            other => return Err(format!("cliprdr inattendu : {other:?}")),
        }
    }
    // The user copies on the target: text and an image.
    let list = FormatList::new_unicode(
        &[
            ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT),
            ClipboardFormat::new(ClipboardFormatId::CF_DIB),
        ],
        true,
    )
    .unwrap();
    cliprdr_send(stream, (user, id), &ClipboardPdu::FormatList(list))?;
    let mut pasted = !paste;
    let mut acked = false;
    let mut draining = false;
    loop {
        if input && pasted && acked && !draining {
            // What the client wrote right after its acknowledgement (a
            // data request) is read before the end.
            stream
                .tcp
                .set_read_timeout(Some(Duration::from_millis(300)))
                .map_err(|e| err("cliprdr", e))?;
            draining = true;
        }
        let message = match cliprdr_next(stream, seen, id, &mut pending) {
            Ok(Some(message)) => message,
            Ok(None) => {
                input = true;
                continue;
            }
            Err(_) if draining => break,
            Err(e) => return Err(e),
        };
        match decode::<ClipboardPdu<'_>>(&message).map_err(|e| err("cliprdr", e))? {
            ClipboardPdu::FormatListResponse(_) => acked = true,
            ClipboardPdu::FormatDataRequest(r) => {
                seen.clipboard_requests.push(r.format.value());
                let data = ostena_rdp::cliprdr::encode_unicode_text(TARGET_TEXT);
                cliprdr_send(
                    stream,
                    (user, id),
                    &ClipboardPdu::FormatDataResponse(FormatDataResponse::new_data(data)),
                )?;
            }
            ClipboardPdu::FormatList(list) => {
                let offered = cliprdr_formats(&list);
                seen.clipboard_offers.push(offered.clone());
                cliprdr_send(
                    stream,
                    (user, id),
                    &ClipboardPdu::FormatListResponse(ironrdp_cliprdr::pdu::FormatListResponse::Ok),
                )?;
                if offered.contains(&13) {
                    // The user pastes on the target.
                    cliprdr_send(
                        stream,
                        (user, id),
                        &ClipboardPdu::FormatDataRequest(FormatDataRequest {
                            format: ClipboardFormatId::CF_UNICODETEXT,
                        }),
                    )?;
                }
            }
            ClipboardPdu::FormatDataResponse(r) if !r.is_error() => {
                seen.clipboard_pasted = ostena_rdp::cliprdr::decode_unicode_text(r.data());
                pasted = true;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Sends one message on the static channel `to.1`, from user `to.0`.
fn channel_send(stream: &mut Stream, to: (u16, u16), message: &[u8]) -> Result<(), String> {
    let mut chunk = encode_vec(&ChannelPduHeader {
        length: u32::try_from(message.len()).unwrap(),
        flags: ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
    })
    .unwrap();
    chunk.extend_from_slice(message);
    let frame = X224(McsMessage::SendDataIndication(SendDataIndication {
        initiator_id: to.0,
        channel_id: to.1,
        user_data: Cow::Owned(chunk),
    }));
    stream
        .write_all(&encode_vec(&frame).unwrap())
        .map_err(|e| err("canal", e))
}

/// An `rdpdr` PDU of the core component.
pub fn rdpdr_pdu(packet_id: u16, body: &[u8]) -> Vec<u8> {
    let mut out = ostena_rdp::rdpdr::COMPONENT_CORE.to_le_bytes().to_vec();
    out.extend_from_slice(&packet_id.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// A Device I/O Request on device `device`.
pub fn rdpdr_request(device: u32, file: u32, completion: u32, major: u32, body: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    for v in [device, file, completion, major, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(body);
    rdpdr_pdu(ostena_rdp::rdpdr::packet::DEVICE_IOREQUEST, &b)
}

/// The next complete `rdpdr` message of the client, its packet identifier
/// first.
fn rdpdr_next(
    stream: &mut Stream,
    seen: &mut Seen,
    id: u16,
    pending: &mut Vec<u8>,
) -> Result<(u16, Vec<u8>), String> {
    loop {
        let Some(message) = channel_next(stream, seen, id, false, pending)? else {
            continue;
        };
        let (header, _) = ostena_rdp::rdpdr::header(&message).map_err(|e| e.to_string())?;
        return Ok((header.packet, message));
    }
}

/// A fast-path frame of one window order for window 9: `fields`, then
/// `body`.
fn window_order(fields: u32, body: &[u8]) -> Vec<u8> {
    use ironrdp_pdu::fast_path::{
        EncryptionFlags, FastPathHeader, FastPathUpdatePdu, Fragmentation, UpdateCode,
    };
    let mut data = 1u16.to_le_bytes().to_vec();
    data.push(0x2e);
    data.extend_from_slice(&u16::try_from(11 + body.len()).unwrap().to_le_bytes());
    data.extend_from_slice(&fields.to_le_bytes());
    data.extend_from_slice(&9u32.to_le_bytes());
    data.extend_from_slice(body);
    let update = encode_vec(&FastPathUpdatePdu {
        fragmentation: Fragmentation::Single,
        update_code: UpdateCode::Orders,
        compression_flags: None,
        compression_type: None,
        data: &data,
    })
    .unwrap();
    let mut frame =
        encode_vec(&FastPathHeader::new(EncryptionFlags::empty(), update.len())).unwrap();
    frame.extend_from_slice(&update);
    frame
}

/// The script of the published applications ([`Script::RemoteApp`]) on
/// channel `id`.
fn publish(stream: &mut Stream, seen: &mut Seen, user: u16, id: u16) -> Result<(), String> {
    let mut pending = Vec::new();
    let mut next = |stream: &mut Stream, seen: &mut Seen| loop {
        if let Some(message) = channel_next(stream, seen, id, false, &mut pending)? {
            seen.rail.push(message.clone());
            return Ok::<_, String>(message);
        }
    };
    // Handshake: build 17763.
    channel_send(stream, (user, id), &[5, 0, 8, 0, 0x63, 0x45, 0, 0])?;
    let program = loop {
        let message = next(stream, seen)?;
        if message[0] == 1 {
            let length = usize::from(u16::from_le_bytes([message[6], message[7]]));
            break message[12..12 + length].to_vec();
        }
    };
    let refused = program
        == UNPUBLISHED
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>();
    let mut result = vec![0x80, 0, 0, 0, 0, 0, if refused { 3 } else { 0 }, 0];
    result.extend_from_slice(&[0; 6]);
    result.extend_from_slice(&u16::try_from(program.len()).unwrap().to_le_bytes());
    result.extend_from_slice(&program);
    result[2] = u8::try_from(result.len()).unwrap();
    channel_send(stream, (user, id), &result)?;
    if refused {
        while stream.read_frame().is_ok() {}
        return Ok(());
    }
    // A new window without owner, that can be maximised, shown.
    let mut body = 0u32.to_le_bytes().to_vec();
    body.extend_from_slice(&0x00cf_0000u32.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.push(5);
    for (fields, body) in [(0x1100_001a, &body[..]), (0x0100_0010, &[2])] {
        stream
            .write_all(&window_order(fields, body))
            .map_err(|e| err("fenêtre", e))?;
        // Maximised, then restored.
        next(stream, seen)?;
    }
    Ok(())
}

/// The drive script ([`Script::Drives`]) on channel `id`.
#[allow(clippy::too_many_lines, reason = "one scripted exchange")]
fn drives(stream: &mut Stream, seen: &mut Seen, user: u16, id: u16) -> Result<(), String> {
    use ostena_rdp::rdpdr::{major, packet};
    let to = (user, id);
    let mut pending = Vec::new();
    // Server Announce: version 1.12, client id 1.
    let mut body = 1u16.to_le_bytes().to_vec();
    body.extend_from_slice(&12u16.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    channel_send(stream, to, &rdpdr_pdu(packet::SERVER_ANNOUNCE, &body))?;
    // Client ID Confirm and Client Name.
    loop {
        let (p, _) = rdpdr_next(stream, seen, id, &mut pending)?;
        if p == packet::CLIENT_NAME {
            break;
        }
    }
    // No capability set: the client answers with its own.
    channel_send(
        stream,
        to,
        &rdpdr_pdu(packet::SERVER_CAPABILITY, &[0, 0, 0, 0]),
    )?;
    loop {
        let (p, _) = rdpdr_next(stream, seen, id, &mut pending)?;
        if p == packet::CLIENT_CAPABILITY {
            break;
        }
    }
    channel_send(stream, to, &rdpdr_pdu(packet::CLIENTID_CONFIRM, &body))?;
    let device = loop {
        let (p, message) = rdpdr_next(stream, seen, id, &mut pending)?;
        if p != packet::DEVICELIST_ANNOUNCE {
            continue;
        }
        let (_, r) = ostena_rdp::rdpdr::header(&message).unwrap();
        let list = ostena_rdp::rdpdr::devices(r).map_err(|e| e.to_string())?;
        seen.drive_devices = list.iter().map(|d| (d.kind, d.id)).collect();
        for d in &list {
            let mut reply = d.id.to_le_bytes().to_vec();
            reply.extend_from_slice(&0u32.to_le_bytes());
            channel_send(stream, to, &rdpdr_pdu(packet::DEVICE_REPLY, &reply))?;
        }
        break list.first().map(|d| d.id).ok_or("aucun lecteur")?;
    };
    // Open the file for reading.
    let path: Vec<u8> = DRIVE_FILE
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut create = Vec::new();
    create.extend_from_slice(&0x8012_0089u32.to_le_bytes()); // GENERIC_READ | read bits
    create.extend_from_slice(&0u64.to_le_bytes());
    create.extend_from_slice(&0u32.to_le_bytes());
    create.extend_from_slice(&7u32.to_le_bytes());
    create.extend_from_slice(&1u32.to_le_bytes()); // FILE_OPEN
    create.extend_from_slice(&0u32.to_le_bytes());
    create.extend_from_slice(&u32::try_from(path.len()).unwrap().to_le_bytes());
    create.extend_from_slice(&path);
    let mut answer = |stream: &mut Stream,
                      seen: &mut Seen,
                      request: Vec<u8>,
                      completion: u32|
     -> Result<Vec<u8>, String> {
        channel_send(stream, to, &request)?;
        loop {
            let (p, message) = rdpdr_next(stream, seen, id, &mut pending)?;
            if p != packet::DEVICE_IOCOMPLETION {
                continue;
            }
            let (r, _) = ostena_rdp::rdpdr::io_response(&message).map_err(|e| e.to_string())?;
            seen.drive_responses.push((r.completion, message.clone()));
            if r.completion == completion {
                return Ok(message);
            }
        }
    };
    let created = answer(
        stream,
        seen,
        rdpdr_request(device, 0, 1, major::CREATE, &create),
        1,
    )?;
    let file = u32::from_le_bytes(created[16..20].try_into().unwrap());
    let mut read = 4096u32.to_le_bytes().to_vec();
    read.extend_from_slice(&0u64.to_le_bytes());
    read.extend_from_slice(&[0; 20]);
    answer(
        stream,
        seen,
        rdpdr_request(device, file, 2, major::READ, &read),
        2,
    )?;
    let mut write = 3u32.to_le_bytes().to_vec();
    write.extend_from_slice(&0u64.to_le_bytes());
    write.extend_from_slice(&[0; 20]);
    write.extend_from_slice(b"bad");
    answer(
        stream,
        seen,
        rdpdr_request(device, file, 3, major::WRITE, &write),
        3,
    )?;
    let mut query = 5u32.to_le_bytes().to_vec(); // FileStandardInformation
    query.extend_from_slice(&0u32.to_le_bytes());
    query.extend_from_slice(&[0; 24]);
    answer(
        stream,
        seen,
        rdpdr_request(device, file, 4, major::QUERY_INFORMATION, &query),
        4,
    )?;
    answer(
        stream,
        seen,
        rdpdr_request(device, file, 5, major::CLOSE, &[0; 32]),
        5,
    )?;
    Ok(())
}

/// The scope of the tests: the loopback allowed on `ports` (and on the
/// SMB port of the session management, ADR-0026), resolved by the system.
///
/// # Panics
///
/// If the policy does not compile.
pub fn scope(ports: &[u16]) -> ostena_scope::Scope<ostena_scope::SystemResolver> {
    use ostena_common::config::Mode;
    use ostena_common::config::scope::{AllowRuleSpec, FloorExceptionSpec, PolicySpec};
    let mut allowed: Vec<String> = ports.iter().map(ToString::to_string).collect();
    allowed.push(ostena_rdp::smb::PORT.to_string());
    let spec = PolicySpec {
        gateway_group: "rdp-tests".into(),
        allow: vec![AllowRuleSpec {
            label: None,
            networks: vec!["127.0.0.0/8".into()],
            ports: allowed,
        }],
        floor_exceptions: vec![FloorExceptionSpec {
            network: "127.0.0.0/8".into(),
            reason: "tests: cible sur la boucle locale".into(),
        }],
        ..PolicySpec::default()
    };
    let policy = ostena_scope::CompiledPolicy::compile(&spec, Mode::Development).unwrap();
    ostena_scope::Scope::new(
        Arc::new(policy),
        ostena_scope::SharedLocalAddresses::new(ostena_scope::LocalAddresses::from_addrs([])),
        ostena_scope::SystemResolver::new(Duration::from_secs(5), 4),
    )
}

/// The loopback allowed on `port`, pinned by its address.
///
/// # Panics
///
/// If the address is refused.
pub async fn loopback(port: u16) -> ostena_scope::PinnedTarget {
    scope(&[port]).pin("127.0.0.1", port).await.unwrap()
}
